"""okta-tf-import: write Terraform import blocks for an existing Okta org."""

from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .client import OktaClient, OktaError
from .render import import_blocks, provider_block
from .resources import COLLECTORS, Found, Skipped


def parse_args(argv: Sequence[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="okta-tf-import",
        description="Generate Terraform import blocks for the objects in an Okta org.",
        epilog="The API token is read from the environment (default OKTA_API_TOKEN), never from a flag.",
    )
    p.add_argument("--org-url", required=False, help="e.g. https://dev-123456.okta.com")
    p.add_argument("--token-env", default="OKTA_API_TOKEN", help="environment variable holding the API token")
    p.add_argument("--out", default="imports.tf", help="file to write import blocks to (default: imports.tf)")
    p.add_argument("--provider-file", help="also write a provider config to this file, e.g. provider.tf")
    p.add_argument("--include", help="comma-separated resource kinds to include (see --list-kinds)")
    p.add_argument("--exclude", help="comma-separated resource kinds to skip")
    p.add_argument("--list-kinds", action="store_true", help="print the resource kinds and exit")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p.parse_args(argv)


def _kinds(include: str | None, exclude: str | None) -> list[str]:
    def split(value: str | None) -> list[str]:
        return [k.strip() for k in value.split(",") if k.strip()] if value else []

    chosen = split(include) or list(COLLECTORS)
    unknown = [k for k in chosen + split(exclude) if k not in COLLECTORS]
    if unknown:
        raise SystemExit(f"Unknown kind(s): {', '.join(unknown)}. Valid: {', '.join(COLLECTORS)}")
    return [k for k in chosen if k not in split(exclude)]


def run(client: OktaClient, kinds: list[str]) -> tuple[list[Found], list[Skipped]]:
    found: list[Found] = []
    skipped: list[Skipped] = []
    for kind in kinds:
        f, s = COLLECTORS[kind](client)
        print(f"  {kind}: {len(f)} found, {len(s)} skipped", file=sys.stderr)
        found += f
        skipped += s
    return found, skipped


def main(argv: Sequence[str] | None = None, client: OktaClient | None = None) -> int:
    args = parse_args(argv)
    if args.list_kinds:
        print("\n".join(COLLECTORS))
        return 0
    if not args.org_url:
        print("error: --org-url is required", file=sys.stderr)
        return 2
    if client is None:
        token = os.environ.get(args.token_env)
        if not token:
            print(f"error: set the {args.token_env} environment variable to an Okta API token", file=sys.stderr)
            return 2
        client = OktaClient(args.org_url, token)

    print(f"Reading {args.org_url} ...", file=sys.stderr)
    try:
        found, skipped = run(client, _kinds(args.include, args.exclude))
    except OktaError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1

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
