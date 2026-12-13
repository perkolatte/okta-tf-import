"""okta-tf-import: write Terraform import blocks for an existing Okta org."""

from __future__ import annotations

import argparse
import fnmatch
import http.client
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .client import OktaClient, OktaError, OktaFeatureUnavailable, OktaForbidden
from .render import import_blocks, provider_block
from .resources import COLLECTORS, OPT_IN, TYPE_KIND, Found, Skipped, scopes_for
from .state import is_managed, load_state


def parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="okta-tf-import",
        description="Generate Terraform import blocks for the objects in an Okta org.",
        epilog=(
            "Auth: an SSWS API token read from the environment (default OKTA_API_TOKEN, never a flag), "
            "or an OAuth service app with --client-id and --private-key-file (needs the [oauth] extra)."
        ),
    )
    p.add_argument("--org-url", required=False, help="e.g. https://dev-123456.okta.com")
    p.add_argument("--token-env", default="OKTA_API_TOKEN", help="environment variable holding the API token")
    p.add_argument("--client-id", help="OAuth service app client ID (use instead of an API token)")
    p.add_argument("--private-key-file", help="PEM private key for the service app (private_key_jwt)")
    p.add_argument("--key-id", help="key ID (kid) of the service app's public key, if it has more than one")
    p.add_argument(
        "--scopes", help="space-separated OAuth scopes (default: the read-only scopes the chosen kinds need)"
    )
    p.add_argument("--out", default="imports.tf", help="file to write import blocks to (default: imports.tf)")
    p.add_argument("--provider-file", help="also write a provider config to this file, e.g. provider.tf")
    p.add_argument(
        "--include",
        help="comma-separated resource kinds to include (see --list-kinds); users and group_memberships need this",
    )
    p.add_argument("--exclude", help="comma-separated resource kinds to skip")
    p.add_argument(
        "--name",
        action="append",
        metavar="GLOB",
        help="only objects whose label matches this pattern, e.g. 'dept-*' (case-insensitive, repeatable)",
    )
    p.add_argument(
        "--exclude-name",
        action="append",
        metavar="GLOB",
        help="skip objects whose label matches this pattern (case-insensitive, repeatable)",
    )
    p.add_argument(
        "--id",
        action="append",
        metavar="GLOB",
        help="only objects whose Okta ID matches, e.g. 00g1abc (any part of a nested ID like policy/rule; repeatable)",
    )
    p.add_argument(
        "--state",
        help="skip objects this Terraform state already manages (`terraform state pull` or `terraform show -json`)",
    )
    p.add_argument(
        "--check",
        action="store_true",
        help=f"with --state: list objects Terraform doesn't manage, write nothing, exit {EXIT_UNMANAGED} if any",
    )
    p.add_argument(
        "--json",
        action="store_true",
        help="with --check: print the unmanaged objects as JSON instead of text",
    )
    p.add_argument(
        "--fix-generated",
        metavar="FILE",
        help="clean up the config terraform plan -generate-config-out wrote, in place",
    )
    p.add_argument(
        "--split",
        action="store_true",
        help="with --fix-generated: write one generated_<kind>.tf per kind instead, and remove FILE",
    )
    p.add_argument("--list-kinds", action="store_true", help="print the resource kinds and exit")
    p.add_argument(
        "--coverage",
        metavar="SCHEMA_JSON",
        help="compare the imported resource types with `terraform providers schema -json` output (- for stdin)",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p.parse_args(argv)


# --check found objects Terraform doesn't manage (1 = error, 2 = usage).
EXIT_UNMANAGED = 3


def _kinds(include: str | None, exclude: str | None) -> list[str]:
    def split(value: str | None) -> list[str]:
        return [k.strip() for k in value.split(",") if k.strip()] if value else []

    chosen = split(include) or [k for k in COLLECTORS if k not in OPT_IN]
    unknown = [k for k in chosen + split(exclude) if k not in COLLECTORS]
    if unknown:
        raise SystemExit(f"Unknown kind(s): {', '.join(unknown)}. Valid: {', '.join(COLLECTORS)}")
    return [k for k in chosen if k not in split(exclude)]


def _label_matches(label: str, patterns: Sequence[str]) -> bool:
    label = label.casefold()
    return any(fnmatch.fnmatchcase(label, p.casefold()) for p in patterns)


def _id_matches(import_id: str, patterns: Sequence[str]) -> bool:
    # Nested IDs look like policy/rule or app/user: a pattern can match the whole ID or any part.
    parts = [import_id, *import_id.split("/")]
    return any(fnmatch.fnmatchcase(part, p) for part in parts for p in patterns)


def filter_by_name(
    found: list[Found],
    names: Sequence[str] | None,
    exclude: Sequence[str] | None,
    ids: Sequence[str] | None = None,
) -> list[Found]:
    """Keep objects whose label matches a --name pattern (if any), whose ID matches
    an --id pattern (if any), and whose label matches no --exclude-name pattern."""
    return [
        f
        for f in found
        if (not names or _label_matches(f.label, names))
        and (not ids or _id_matches(f.import_id, ids))
        and not (exclude and _label_matches(f.label, exclude))
    ]


def run(client: OktaClient, kinds: list[str]) -> tuple[list[Found], list[Skipped]]:
    found: list[Found] = []
    skipped: list[Skipped] = []
    for kind in kinds:
        try:
            f, s = COLLECTORS[kind](client)
        except OktaFeatureUnavailable as e:
            # e.g. group owners need Okta Identity Governance.
            print(f"  {kind}: not available in this org, left out ({e})", file=sys.stderr)
            skipped.append(Skipped(kind, "(all)", "the org doesn't have this Okta feature"))
            continue
        except OktaForbidden as e:
            # e.g. a Read-Only Administrator can't read admin roles or profile schemas.
            print(f"  {kind}: not allowed to read, left out ({e})", file=sys.stderr)
            skipped.append(Skipped(kind, "(all)", "this admin or token isn't allowed to read it (HTTP 403)"))
            continue
        print(f"  {kind}: {len(f)} found, {len(s)} skipped", file=sys.stderr)
        found += f
        skipped += s
    return found, skipped


def _client_from_args(args: argparse.Namespace, kinds: list[str]) -> OktaClient | None:
    if args.client_id or args.private_key_file:
        if not (args.client_id and args.private_key_file):
            raise OktaError("--client-id and --private-key-file go together")
        from .oauth import PrivateKeyJWTAuth

        auth = PrivateKeyJWTAuth(
            args.org_url,
            args.client_id,
            Path(args.private_key_file).read_bytes(),
            scopes=args.scopes.split() if args.scopes else scopes_for(kinds),
            key_id=args.key_id,
        )
        return OktaClient(args.org_url, auth=auth)
    token = os.environ.get(args.token_env)
    return OktaClient(args.org_url, token) if token else None


def main(argv: Sequence[str] | None = None, client: OktaClient | None = None) -> int:
    args = parse_args(argv)
    if args.list_kinds:
        print("\n".join(f"{k} (only with --include)" if k in OPT_IN else k for k in COLLECTORS))
        return 0
    if args.coverage:
        from .coverage import main as coverage_main

        return coverage_main(args.coverage)
    if args.fix_generated:
        if args.check or args.state:
            print("error: --fix-generated doesn't go with --check or --state", file=sys.stderr)
            return 2
        return _fix_generated(args, client)
    if args.split:
        print("error: --split goes with --fix-generated", file=sys.stderr)
        return 2
    if args.json and not args.check:
        print("error: --json goes with --check", file=sys.stderr)
        return 2
    if args.check and not args.state:
        print("error: --check needs --state", file=sys.stderr)
        return 2
    if not args.org_url:
        print("error: --org-url is required", file=sys.stderr)
        return 2
    kinds = _kinds(args.include, args.exclude)
    if client is None:
        try:
            client = _client_from_args(args, kinds)
        except (OSError, OktaError) as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        if client is None:
            print(
                f"error: set the {args.token_env} environment variable to an Okta API token, "
                "or pass --client-id and --private-key-file",
                file=sys.stderr,
            )
            return 2

    print(f"Reading {args.org_url} ...", file=sys.stderr)
    try:
        state = load_state(args.state) if args.state else None
        found, skipped = run(client, kinds)
    except (OktaError, OSError, http.client.HTTPException) as e:  # e.g. the token request couldn't connect
        print(f"error: {e}", file=sys.stderr)
        return 1
    if args.name or args.exclude_name or args.id:
        kept = filter_by_name(found, args.name, args.exclude_name, args.id)
        print(f"  {len(found) - len(kept)} left out by --name/--exclude-name/--id", file=sys.stderr)
        found = kept
    if state is not None:
        managed = [f for f in found if is_managed(f, state)]
        found = [f for f in found if f not in managed]
        print(f"  {len(managed)} already in {args.state}, left out", file=sys.stderr)
    if args.check:
        return _report_unmanaged(found, args.state, as_json=args.json)

    Path(args.out).write_text(import_blocks(found))
    print(f"Wrote {len(found)} import blocks to {args.out}", file=sys.stderr)
    if args.provider_file:
        Path(args.provider_file).write_text(provider_block(args.org_url))
        print(f"Wrote provider config to {args.provider_file}", file=sys.stderr)
    for s in skipped:
        print(f"  skipped {s.kind} {s.label!r}: {s.reason}", file=sys.stderr)
    print(
        "Next: terraform init && terraform plan -generate-config-out=generated.tf, "
        f"then okta-tf-import --org-url {args.org_url} --fix-generated generated.tf",
        file=sys.stderr,
    )
    return 0


def _report_unmanaged(found: list[Found], state_file: str, as_json: bool = False) -> int:
    if as_json:
        # Always a JSON document on stdout, even when empty, so CI can parse it unconditionally.
        objects = [
            {"type": f.tf_type, "id": f.import_id, "label": f.label, "kind": TYPE_KIND.get(f.tf_type, "other")}
            for f in sorted(found, key=lambda f: (f.tf_type, f.label))
        ]
        print(json.dumps({"state": state_file, "unmanaged": len(objects), "objects": objects}, indent=2))
        return EXIT_UNMANAGED if found else 0
    if not found:
        print(f"Everything okta-tf-import can import is managed in {state_file}.", file=sys.stderr)
        return 0
    print(f"{len(found)} objects in Okta aren't managed by Terraform:")
    for f in sorted(found, key=lambda f: (f.tf_type, f.label)):
        print(f"  {f.tf_type}  {f.label}  ({f.import_id})")
    return EXIT_UNMANAGED


def _fix_generated(args: argparse.Namespace, client: OktaClient | None) -> int:
    from .fixup import fix_file

    path = Path(args.fix_generated)
    try:
        if client is None and args.org_url:
            # Only resource sets need the API (to list their resources).
            client = _client_from_args(args, ["admin_roles"])
        done, written = fix_file(path, client, split=args.split)
    except (OktaError, OSError, http.client.HTTPException) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    for line in done:
        print(f"  {line}", file=sys.stderr)
    if args.split:
        print(f"Wrote {', '.join(str(p) for p in written)}; removed {path}", file=sys.stderr)
    else:
        print(f"Fixed {path} ({len(done)} changes)", file=sys.stderr)
    if any("var." in line for line in done):
        print("Set the identity provider secrets, e.g. export TF_VAR_<name>_client_secret=...", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
