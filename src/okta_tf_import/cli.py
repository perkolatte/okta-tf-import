"""okta-tf-import: write Terraform import blocks for an existing Okta org."""

from __future__ import annotations

import argparse
import http.client
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .client import OktaClient, OktaError, OktaForbidden
from .render import import_blocks, provider_block
from .resources import COLLECTORS, OPT_IN, Found, Skipped, scopes_for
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
        "--state",
        help="skip objects this Terraform state already manages (`terraform state pull` or `terraform show -json`)",
    )
    p.add_argument("--list-kinds", action="store_true", help="print the resource kinds and exit")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p.parse_args(argv)


def _kinds(include: str | None, exclude: str | None) -> list[str]:
    def split(value: str | None) -> list[str]:
        return [k.strip() for k in value.split(",") if k.strip()] if value else []

    chosen = split(include) or [k for k in COLLECTORS if k not in OPT_IN]
    unknown = [k for k in chosen + split(exclude) if k not in COLLECTORS]
    if unknown:
        raise SystemExit(f"Unknown kind(s): {', '.join(unknown)}. Valid: {', '.join(COLLECTORS)}")
    return [k for k in chosen if k not in split(exclude)]


def run(client: OktaClient, kinds: list[str]) -> tuple[list[Found], list[Skipped]]:
    found: list[Found] = []
    skipped: list[Skipped] = []
    for kind in kinds:
        try:
            f, s = COLLECTORS[kind](client)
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
    if state is not None:
        managed = [f for f in found if is_managed(f, state)]
        found = [f for f in found if f not in managed]
        print(f"  {len(managed)} already in {args.state}, left out", file=sys.stderr)

    Path(args.out).write_text(import_blocks(found))
    print(f"Wrote {len(found)} import blocks to {args.out}", file=sys.stderr)
    if args.provider_file:
        Path(args.provider_file).write_text(provider_block(args.org_url))
        print(f"Wrote provider config to {args.provider_file}", file=sys.stderr)
    for s in skipped:
        print(f"  skipped {s.kind} {s.label!r}: {s.reason}", file=sys.stderr)
    print("Next: terraform init && terraform plan -generate-config-out=generated.tf", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
