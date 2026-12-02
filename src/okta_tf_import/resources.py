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


def _is_built_in_app_id(client: OktaClient, app_id: str, visible_apps: dict[str, dict]) -> bool:
    app = visible_apps.get(app_id)
    if app is None:
        # Okta hides its own apps from read-only admins (e.g. an OAuth service
        # app with READ_ONLY_ADMIN): they're missing from the app list and a
        # direct GET returns 403. An app the admin can't see isn't one they manage.
        app = client.get_one(f"/api/v1/apps/{app_id}")
        if app is None:
            return True
    return is_built_in_app(app)


def _okta_managed_access_policy(client: OktaClient, policy: dict, visible_apps: dict[str, dict]) -> str | None:
    """Why an app sign-in policy belongs to Okta rather than the admin, or None.

    Okta creates one per built-in app (Admin Console, Dashboard, ...) without
    marking it `system`, plus policies it won't let you deactivate.
    """
    if "deactivate" not in policy.get("_links", {}):
        return "Okta-managed app sign-in policy (can't be deactivated)"
    mappings = client.get_all(f"/api/v1/policies/{policy['id']}/mappings")
    app_ids = {m.get("_links", {}).get("application", {}).get("href", "").rsplit("/", 1)[-1] for m in mappings}
    app_ids.discard("")
    if app_ids and all(_is_built_in_app_id(client, a, visible_apps) for a in app_ids):
        return "sign-in policy for a built-in Okta app"
    return None


RULE_TYPES = {
    "OKTA_SIGN_ON": "okta_policy_rule_signon",
    "PASSWORD": "okta_policy_rule_password",
    "MFA_ENROLL": "okta_policy_rule_mfa",
    "ACCESS_POLICY": "okta_app_signon_policy_rule",
}


def _classified_policies(client: OktaClient) -> list[tuple[str, dict, str | None]]:
    """Every policy of the supported types as (okta_type, policy, skip reason or None)."""
    out = []
    visible_apps = {a["id"]: a for a in client.get_all("/api/v1/apps")}
    for okta_type, tf_type in POLICY_TYPES.items():
        for p in client.get_all("/api/v1/policies", {"type": okta_type}):
            reason = None
            if p.get("system"):
                reason = f"system default {okta_type} policy (use {tf_type}_default-style resources)"
            elif okta_type == "ACCESS_POLICY":
                reason = _okta_managed_access_policy(client, p, visible_apps)
            out.append((okta_type, p, reason))
    return out


def policies(client: OktaClient) -> Result:
    found, skipped = [], []
    for okta_type, p, reason in _classified_policies(client):
        name = p.get("name", p["id"])
        if reason:
            skipped.append(Skipped("policy", name, reason))
        else:
            found.append(Found(POLICY_TYPES[okta_type], p["id"], name))
    return found, skipped


def policy_rules(client: OktaClient) -> Result:
    """Custom rules, including ones admins add to Okta's default policies.

    Rules Okta creates (Default Rule, Catch-all Rule) are marked `system` and
    skipped, as are all rules on Okta's own app sign-in policies.
    """
    found, skipped = [], []
    for okta_type, p, reason in _classified_policies(client):
        policy_name = p.get("name", p["id"])
        okta_managed = reason is not None and not p.get("system")
        for r in client.get_all(f"/api/v1/policies/{p['id']}/rules"):
            label = f"{policy_name} - {r.get('name', r['id'])}"
            if okta_managed:
                skipped.append(Skipped("policy rule", label, "rule on an Okta-managed policy"))
            elif r.get("system"):
                skipped.append(Skipped("policy rule", label, "system default rule"))
            else:
                found.append(Found(RULE_TYPES[okta_type], f"{p['id']}/{r['id']}", label))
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
        # Verified on a real org: okta_auth_server_default imports by the server's ID.
        tf_type = "okta_auth_server_default" if name == "default" else "okta_auth_server"
        found.append(Found(tf_type, s["id"], name))
    return found, []


def _auth_server_children(client: OktaClient, child: str, tf_type: str, kind: str) -> Result:
    found, skipped = [], []
    for server in client.get_all("/api/v1/authorizationServers"):
        for c in client.get_all(f"/api/v1/authorizationServers/{server['id']}/{child}"):
            label = f"{server.get('name', server['id'])} - {c.get('name', c['id'])}"
            if c.get("system"):
                skipped.append(Skipped(kind, label, f"built-in {kind}"))
                continue
            found.append(Found(tf_type, f"{server['id']}/{c['id']}", label))
    return found, skipped


def auth_server_scopes(client: OktaClient) -> Result:
    return _auth_server_children(client, "scopes", "okta_auth_server_scope", "scope")


def auth_server_claims(client: OktaClient) -> Result:
    return _auth_server_children(client, "claims", "okta_auth_server_claim", "claim")


def auth_server_policies(client: OktaClient) -> Result:
    """Access policies on authorization servers, and their rules."""
    found, skipped = [], []
    for server in client.get_all("/api/v1/authorizationServers"):
        sid, sname = server["id"], server.get("name", server["id"])
        for p in client.get_all(f"/api/v1/authorizationServers/{sid}/policies"):
            plabel = f"{sname} - {p.get('name', p['id'])}"
            found.append(Found("okta_auth_server_policy", f"{sid}/{p['id']}", plabel))
            for r in client.get_all(f"/api/v1/authorizationServers/{sid}/policies/{p['id']}/rules"):
                found.append(
                    Found(
                        "okta_auth_server_policy_rule",
                        f"{sid}/{p['id']}/{r['id']}",
                        f"{plabel} - {r.get('name', r['id'])}",
                    )
                )
    return found, skipped


def users(client: OktaClient) -> Result:
    """Every user except deprovisioned ones (Okta leaves those out of /users)."""
    found = [
        Found("okta_user", u["id"], u.get("profile", {}).get("login") or u["id"])
        for u in client.get_all("/api/v1/users")
    ]
    return found, []


def _rule_managed_groups(client: OktaClient) -> dict[str, str]:
    """Group ID -> name of a group rule that assigns users to it."""
    out = {}
    for r in client.get_all("/api/v1/groups/rules"):
        for gid in r.get("actions", {}).get("assignUserToGroups", {}).get("groupIds", []):
            out.setdefault(gid, r.get("name", r["id"]))
    return out


def group_memberships(client: OktaClient) -> Result:
    """One okta_group_memberships per Okta group with members, tracking all of them.

    Groups that a group rule fills are skipped: Terraform and the rule would
    both try to own the member list.
    """
    found, skipped = [], []
    ruled = _rule_managed_groups(client)
    for g in client.get_all("/api/v1/groups"):
        if g.get("type") != "OKTA_GROUP":
            continue
        name = g.get("profile", {}).get("name", g["id"])
        if g["id"] in ruled:
            skipped.append(Skipped("group memberships", name, f"members are assigned by group rule {ruled[g['id']]!r}"))
            continue
        if client.get_all(f"/api/v1/groups/{g['id']}/users", {"limit": "1"}):
            # "/true" imports every current member and sets track_all_users.
            found.append(Found("okta_group_memberships", f"{g['id']}/true", name))
    return found, skipped


def authenticators(client: OktaClient) -> Result:
    """Authenticators always exist; Terraform manages their settings and status."""
    return [
        Found("okta_authenticator", a["id"], a.get("name", a["id"])) for a in client.get_all("/api/v1/authenticators")
    ], []


def _idp_type(idp: dict) -> str | None:
    kind = idp.get("type", "")
    if kind == "OIDC":
        return "okta_idp_oidc"
    if kind == "SAML2":
        return "okta_idp_saml"
    # Social IdPs (Google, Microsoft, Apple, ...) sign in over OAuth 2.0 / OIDC.
    # Identity verification vendors (IDV_*) also use OIDC but aren't social IdPs.
    if idp.get("protocol", {}).get("type") in ("OAUTH2", "OIDC") and not kind.startswith("IDV_"):
        return "okta_idp_social"
    return None


def identity_providers(client: OktaClient) -> Result:
    """External IdPs, plus the signing certificates SAML IdPs use."""
    found, skipped = [], []
    for idp in client.get_all("/api/v1/idps"):
        name = idp.get("name", idp["id"])
        tf_type = _idp_type(idp)
        if tf_type is None:
            skipped.append(Skipped("identity provider", name, f"type {idp.get('type')} has no provider resource"))
            continue
        found.append(Found(tf_type, idp["id"], name))
    for key in client.get_all("/api/v1/idps/credentials/keys"):
        found.append(Found("okta_idp_saml_key", key["kid"], f"IdP signing key {key['kid']}"))
    return found, skipped


# Order matters only for output readability.
COLLECTORS: dict[str, Callable[[OktaClient], Result]] = {
    "groups": groups,
    "group_rules": group_rules,
    "apps": apps,
    "app_group_assignments": app_group_assignments,
    "policies": policies,
    "policy_rules": policy_rules,
    "network_zones": network_zones,
    "auth_servers": auth_servers,
    "auth_server_scopes": auth_server_scopes,
    "auth_server_claims": auth_server_claims,
    "auth_server_policies": auth_server_policies,
    "authenticators": authenticators,
    "identity_providers": identity_providers,
    "users": users,
    "group_memberships": group_memberships,
}

# Left out unless named in --include: large orgs have thousands of users, and
# many teams keep users and memberships out of Terraform on purpose.
OPT_IN = {"users", "group_memberships"}
