"""Find importable Okta objects and map each to a Terraform resource type.

Import ID formats come from the okta/okta provider docs (docs/resources/*.md).
Objects Terraform shouldn't manage (Okta's built-in apps, the Everyone group,
system default policies and zones) are reported as skipped, with a reason.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from .client import OktaClient


@dataclass(frozen=True)
class Found:
    tf_type: str
    import_id: str
    label: str


@dataclass(frozen=True)
class Skipped:
    kind: str
    label: str
    reason: str


Result = tuple[list[Found], list[Skipped]]

# Apps Okta creates and manages itself (Admin Console, Dashboard, Workflows,
# Access Certification Reviews, ...). Most internal names start with "okta_";
# these two don't. Org2Org is a real catalog app people configure, so keep it.
BUILT_IN_APP_NAMES = {"saasure", "flow"}
MANAGEABLE_OKTA_APPS = {"okta_org2org"}


def is_built_in_app(app: dict) -> bool:
    name = app.get("name", "")
    if name in MANAGEABLE_OKTA_APPS:
        return False
    return name in BUILT_IN_APP_NAMES or name.startswith("okta_")


# Okta signOnMode -> provider resource type.
APP_TYPES = {
    "OPENID_CONNECT": "okta_app_oauth",
    "SAML_2_0": "okta_app_saml",
    "AUTO_LOGIN": "okta_app_auto_login",
    "BOOKMARK": "okta_app_bookmark",
    "BASIC_AUTH": "okta_app_basic_auth",
}

POLICY_TYPES = {
    "OKTA_SIGN_ON": "okta_policy_signon",
    "PASSWORD": "okta_policy_password",
    "MFA_ENROLL": "okta_policy_mfa",
    "ACCESS_POLICY": "okta_app_signon_policy",
}


def groups(client: OktaClient) -> Result:
    found, skipped = [], []
    for g in client.get_all("/api/v1/groups"):
        name = g.get("profile", {}).get("name", g["id"])
        if g.get("type") != "OKTA_GROUP":
            # BUILT_IN (Everyone) and APP_GROUP (pushed from AD/Workday etc.)
            skipped.append(Skipped("group", name, f"type {g.get('type')} is not managed by okta_group"))
            continue
        found.append(Found("okta_group", g["id"], name))
    return found, skipped


def group_rules(client: OktaClient) -> Result:
    return [
        Found("okta_group_rule", r["id"], r.get("name", r["id"])) for r in client.get_all("/api/v1/groups/rules")
    ], []


def _app_type(app: dict) -> str | None:
    mode = app.get("signOnMode")
    if mode == "BROWSER_PLUGIN":
        # Custom SWA apps use these template names; anything else is a
        # pre-configured catalog SWA app, which okta_app_swa also covers.
        return "okta_app_three_field" if app.get("name") == "template_swa3field" else "okta_app_swa"
    return APP_TYPES.get(mode)


def apps(client: OktaClient) -> Result:
    found, skipped = [], []
    for app in client.get_all("/api/v1/apps"):
        label = app.get("label", app["id"])
        if is_built_in_app(app):
            skipped.append(Skipped("app", label, "built-in Okta app"))
            continue
        tf_type = _app_type(app)
        if tf_type is None:
            skipped.append(Skipped("app", label, f"signOnMode {app.get('signOnMode')} has no provider resource"))
            continue
        found.append(Found(tf_type, app["id"], label))
    return found, skipped


def app_group_assignments(client: OktaClient) -> Result:
    """One okta_app_group_assignments per app that has any group assigned."""
    found = []
    app_list, _ = apps(client)
    for app in app_list:
        if client.get_all(f"/api/v1/apps/{app.import_id}/groups", {"limit": "1"}):
            found.append(Found("okta_app_group_assignments", app.import_id, app.label))
    return found, []


def _okta_managed_access_policy(client: OktaClient, policy: dict, built_in_app_ids: set[str]) -> str | None:
    """Why an app sign-in policy belongs to Okta rather than the admin, or None.

    Okta creates one per built-in app (Admin Console, Dashboard, ...) without
    marking it `system`, plus policies it won't let you deactivate.
    """
    if "deactivate" not in policy.get("_links", {}):
        return "Okta-managed app sign-in policy (can't be deactivated)"
    mappings = client.get_all(f"/api/v1/policies/{policy['id']}/mappings")
    app_ids = {m.get("_links", {}).get("application", {}).get("href", "").rsplit("/", 1)[-1] for m in mappings}
    app_ids.discard("")
    if app_ids and app_ids <= built_in_app_ids:
        return "sign-in policy for a built-in Okta app"
    return None


def policies(client: OktaClient) -> Result:
    found, skipped = [], []
    built_in_app_ids = {a["id"] for a in client.get_all("/api/v1/apps") if is_built_in_app(a)}
    for okta_type, tf_type in POLICY_TYPES.items():
        for p in client.get_all("/api/v1/policies", {"type": okta_type}):
            name = p.get("name", p["id"])
            if p.get("system"):
                reason = f"system default {okta_type} policy (use {tf_type}_default-style resources)"
                skipped.append(Skipped("policy", name, reason))
                continue
            if okta_type == "ACCESS_POLICY":
                reason = _okta_managed_access_policy(client, p, built_in_app_ids)
                if reason:
                    skipped.append(Skipped("policy", name, reason))
                    continue
            found.append(Found(tf_type, p["id"], name))
    return found, skipped


def network_zones(client: OktaClient) -> Result:
    found, skipped = [], []
    for z in client.get_all("/api/v1/zones"):
        name = z.get("name", z["id"])
        if z.get("system"):
            skipped.append(Skipped("network zone", name, "system zone"))
            continue
        found.append(Found("okta_network_zone", z["id"], name))
    return found, skipped


def auth_servers(client: OktaClient) -> Result:
    found = []
    for s in client.get_all("/api/v1/authorizationServers"):
        name = s.get("name", s["id"])
        # TODO(verify on a real org): confirm okta_auth_server_default imports by the server's ID.
        tf_type = "okta_auth_server_default" if name == "default" else "okta_auth_server"
        found.append(Found(tf_type, s["id"], name))
    return found, []


# Order matters only for output readability.
COLLECTORS: dict[str, Callable[[OktaClient], Result]] = {
    "groups": groups,
    "group_rules": group_rules,
    "apps": apps,
    "app_group_assignments": app_group_assignments,
    "policies": policies,
    "network_zones": network_zones,
    "auth_servers": auth_servers,
}
