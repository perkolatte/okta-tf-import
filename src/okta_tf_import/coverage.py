"""Compare the resource types okta-tf-import imports with a provider schema.

Reads the output of `terraform providers schema -json`, so it reflects whichever
provider version you have installed rather than a list baked into this tool.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from .resources import TYPE_KIND

# Provider types that manage the same objects as a type okta-tf-import imports.
SAME_OBJECTS = {
    "okta_app_group_assignment": "okta_app_group_assignments",
    "okta_app_oauth_post_logout_redirect_uri": "the post_logout_redirect_uris of okta_app_oauth",
    "okta_app_oauth_redirect_uri": "the redirect_uris of okta_app_oauth",
    "okta_group_owners": "okta_group_owner",
    "okta_user_group_memberships": "okta_group_memberships",
    "okta_request_condition": "okta_request_conditions",
    "okta_app_signon_policy_rules": "okta_app_signon_policy_rule",
    "okta_app_access_policy_assignment": "the authentication_policy of each app",
    # One type per standard role for OAuth service apps; okta_app_oauth_role_assignment covers them all.
    **{
        f"okta_oauth2_v1_clients_role_{role}": "okta_app_oauth_role_assignment"
        for role in (
            "access_certifications_admin",
            "access_requests_admin",
            "api_access_management_admin",
            "app_admin",
            "custom",
            "group_membership_admin",
            "help_desk_admin",
            "org_admin",
            "read_only_admin",
            "report_admin",
            "super_admin",
            "user_admin",
            "workflows_admin",
        )
    },
}


class SchemaError(Exception):
    pass


def okta_resource_schemas(schema: dict) -> dict:
    """The okta provider's resource_schemas from `terraform providers schema -json`."""
    providers = schema.get("provider_schemas") if isinstance(schema, dict) else None
    if not isinstance(providers, dict):
        raise SchemaError("not the output of `terraform providers schema -json` (no provider_schemas)")
    for address, provider in providers.items():
        if address.endswith("/okta/okta") and isinstance(provider, dict):
            resources = provider.get("resource_schemas", {})
            if not isinstance(resources, dict) or not all(
                isinstance(r, dict) and isinstance(r.get("block", {}), dict) for r in resources.values()
            ):
                raise SchemaError("the okta provider's resource_schemas aren't in the expected shape")
            return resources
    raise SchemaError("the schema has no okta/okta provider; run it in a directory that uses the Okta provider")


def report(schema: dict) -> str:
    resources = okta_resource_schemas(schema)
    deprecated = {name for name, r in resources.items() if (r.get("block") or {}).get("deprecated")}
    covered = sorted(set(resources) & set(TYPE_KIND))
    missing = sorted(set(resources) - set(TYPE_KIND))
    unknown = sorted(set(TYPE_KIND) - set(resources))
    lines = [f"okta-tf-import imports {len(covered)} of the {len(resources)} resource types in this provider."]
    old = [t for t in covered if t in deprecated]
    if old:
        lines += ["", "Imported with types the provider marks deprecated:"]
        lines += [f"  {t}  ({TYPE_KIND[t]})" for t in old]
    if unknown:
        lines += ["", "Types okta-tf-import writes that this provider version doesn't have (upgrade the provider):"]
        lines += [f"  {t}  ({TYPE_KIND[t]})" for t in unknown]
    alternatives = [t for t in missing if t in SAME_OBJECTS]
    if alternatives:
        lines += ["", "Not imported, but their objects are, under another type:"]
        lines += [f"  {t}  (as {SAME_OBJECTS[t]})" for t in alternatives]
    rest = [t for t in missing if t not in SAME_OBJECTS]
    if rest:
        lines += ["", f"Not imported ({len(rest)}):"]
        lines += [f"  {t}" + ("  (deprecated)" if t in deprecated else "") for t in rest]
    return "\n".join(lines)


def main(path: str) -> int:
    try:
        text = sys.stdin.read() if path == "-" else Path(path).read_text()
        print(report(json.loads(text)))
    except (OSError, ValueError, SchemaError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    return 0
