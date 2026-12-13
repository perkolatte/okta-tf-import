"""Find importable Okta objects and map each to a Terraform resource type.

Import ID formats come from the okta/okta provider docs (docs/resources/*.md).
Objects Terraform shouldn't manage (Okta's built-in apps, the Everyone group,
system default policies and zones) are reported as skipped, with a reason.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from .client import OktaClient, OktaError, OktaFeatureUnavailable, OktaForbidden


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
    # Seen as "Okta_Authenticator" in profile mappings, so ignore case.
    return name in BUILT_IN_APP_NAMES or name.lower().startswith("okta_")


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
    "PROFILE_ENROLLMENT": "okta_policy_profile_enrollment",
    # Every org has exactly one IdP routing policy, which is `system`; only its
    # rules are managed (okta_policy_rule_idp_discovery).
    "IDP_DISCOVERY": None,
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
    "PROFILE_ENROLLMENT": "okta_policy_rule_profile_enrollment",
    "IDP_DISCOVERY": "okta_policy_rule_idp_discovery",
}


def _classified_policies(client: OktaClient) -> list[tuple[str, dict, str | None]]:
    """Every policy of the supported types as (okta_type, policy, skip reason or None)."""
    out = []
    visible_apps = {a["id"]: a for a in client.get_all("/api/v1/apps")}
    for okta_type in POLICY_TYPES:
        for p in client.get_all("/api/v1/policies", {"type": okta_type}):
            reason = None
            if p.get("system"):
                reason = f"system default {okta_type} policy"
            elif okta_type == "ACCESS_POLICY":
                reason = _okta_managed_access_policy(client, p, visible_apps)
            out.append((okta_type, p, reason))
    return out


def policies(client: OktaClient) -> Result:
    found, skipped = [], []
    for okta_type, p, reason in _classified_policies(client):
        name = p.get("name", p["id"])
        tf_type = POLICY_TYPES[okta_type]
        if reason:
            skipped.append(Skipped("policy", name, reason))
        elif tf_type is None:
            skipped.append(Skipped("policy", name, f"{okta_type} policy has no provider resource"))
        else:
            found.append(Found(tf_type, p["id"], name))
            # Which apps use this sign-up policy is a separate resource.
            if okta_type == "PROFILE_ENROLLMENT" and client.get_all(f"/api/v1/policies/{p['id']}/mappings"):
                found.append(Found("okta_policy_profile_enrollment_apps", p["id"], name))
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
            elif r.get("system") and okta_type != "PROFILE_ENROLLMENT":
                # A sign-up policy has only its system Catch-all Rule, which holds all its settings.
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


def group_owners(client: OktaClient) -> Result:
    """Owners of Okta groups (users or groups). Needs Okta Identity Governance;
    without it Okta refuses the first request and the kind is skipped."""
    found = []
    for g in client.get_all("/api/v1/groups"):
        if g.get("type") != "OKTA_GROUP":
            continue
        name = g.get("profile", {}).get("name", g["id"])
        for o in client.get_all(f"/api/v1/groups/{g['id']}/owners"):
            owner = o.get("displayName") or o["id"]
            found.append(Found("okta_group_owner", f"{g['id']}/{o['id']}", f"{name} - {owner}"))
    return found, []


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


# --- Admin roles -------------------------------------------------------------


def _okta_defined(object_id: str) -> bool:
    """Okta's own custom roles and resource sets have fixed IDs like WORKFLOWS_ADMIN;
    ones admins create have generated IDs (cr0..., iam...)."""
    return object_id.replace("_", "").isalnum() and object_id.upper() == object_id


# Custom roles are assigned through resource sets (okta_admin_role_custom_assignments),
# so CUSTOM assignments are left to that resource.
CUSTOM_ROLE = "CUSTOM"


def admin_roles(client: OktaClient) -> Result:
    """Who is an admin: standard roles on groups, users and service apps,
    plus custom roles, resource sets and their assignments."""
    found, skipped = [], []

    for g in client.get_all("/api/v1/groups"):
        name = g.get("profile", {}).get("name", g["id"])
        if g.get("type") == "BUILT_IN":
            continue  # Everyone, Okta Administrators: their roles come with Okta
        for r in client.get_all(f"/api/v1/groups/{g['id']}/roles"):
            label = f"{name} - {r.get('label') or r.get('type')}"
            if r.get("type") == CUSTOM_ROLE:
                skipped.append(Skipped("admin role", label, "custom role: see okta_admin_role_custom_assignments"))
                continue
            found.append(Found("okta_group_role", f"{g['id']}/{r['id']}", label))

    for u in client.get_all("/api/v1/iam/assignees/users", key="value"):
        uid = u["id"]
        # Roles a user gets through a group belong to okta_group_role.
        roles = [r for r in client.get_all(f"/api/v1/users/{uid}/roles") if r.get("assignmentType") != "GROUP"]
        standard = [r for r in roles if r.get("type") != CUSTOM_ROLE]
        user = client.get_one(f"/api/v1/users/{uid}") or {}
        label = user.get("profile", {}).get("login") or uid
        if standard:
            # One resource per user holding all their standard roles.
            found.append(Found("okta_user_admin_roles", uid, label))
        elif roles:
            skipped.append(Skipped("admin role", label, "only custom roles: see okta_admin_role_custom_assignments"))

    app_list, _ = apps(client)
    for app in app_list:
        if app.tf_type != "okta_app_oauth":
            continue
        detail = client.get_one(f"/api/v1/apps/{app.import_id}") or {}
        if detail.get("settings", {}).get("oauthClient", {}).get("application_type") != "service":
            continue  # only API service apps can hold admin roles
        for r in client.get_all(f"/oauth2/v1/clients/{app.import_id}/roles"):
            label = f"{app.label} - {r.get('label') or r.get('type')}"
            if r.get("type") == CUSTOM_ROLE:
                skipped.append(Skipped("admin role", label, "custom role: see okta_admin_role_custom_assignments"))
                continue
            found.append(Found("okta_app_oauth_role_assignment", f"{app.import_id}/{r['id']}", label))

    role_labels = {}
    for role in client.get_all("/api/v1/iam/roles", key="roles"):
        role_labels[role["id"]] = label = role.get("label", role["id"])
        if _okta_defined(role["id"]):
            skipped.append(Skipped("custom role", label, "created by Okta (e.g. for Workflows)"))
            continue
        found.append(Found("okta_admin_role_custom", role["id"], label))
    for rs in client.get_all("/api/v1/iam/resource-sets", key="resource-sets"):
        rs_label = rs.get("label", rs["id"])
        if _okta_defined(rs["id"]):
            skipped.append(Skipped("resource set", rs_label, "created by Okta (e.g. for Workflows)"))
            continue
        found.append(Found("okta_resource_set", rs["id"], rs_label))
        for binding in client.get_all(f"/api/v1/iam/resource-sets/{rs['id']}/bindings", key="roles"):
            label = f"{rs_label} - {role_labels.get(binding['id'], binding['id'])}"
            found.append(Found("okta_admin_role_custom_assignments", f"{rs['id']}/{binding['id']}", label))
    return found, skipped


# --- Custom profile attributes and mappings ----------------------------------


def _custom_properties(schema: dict | None) -> list[str]:
    return list((schema or {}).get("definitions", {}).get("custom", {}).get("properties", {}))


def schema_properties(client: OktaClient) -> Result:
    """Custom attributes on user types, groups and app user profiles.

    Okta's base attributes (login, email, ...) always exist and are left out;
    the okta_*_base_schema_property resources only change their settings.
    A Read-Only Administrator can't read user or group schemas, so each part
    is reported as skipped on a 403 rather than silently coming back empty.
    """
    found, skipped = [], []

    def schema(path: str) -> dict | None:
        return client.get_one(path, forbidden_ok=False)

    try:
        try:
            user_types = client.get_all("/api/v1/meta/types/user")
        except OktaForbidden:
            # Without okta.userTypes.read (or the admin permission behind it), only
            # the default user type's schema can be read; say what was missed.
            user_types = [{"default": True, "_links": {"schema": {"href": "/api/v1/meta/schemas/user/default"}}}]
            skipped.append(
                Skipped("schema", "other user types", "not allowed to list user types (needs okta.userTypes.read)")
            )
        for t in user_types:
            href = t.get("_links", {}).get("schema", {}).get("href")
            for prop in _custom_properties(schema(client.path_of(href)) if href else None):
                # The default user type imports by attribute name, others as <type id>.<name>.
                import_id = prop if t.get("default") else f"{t['id']}.{prop}"
                label = prop if t.get("default") else f"{t.get('displayName') or t.get('name')} - {prop}"
                found.append(Found("okta_user_schema_property", import_id, label))
    except OktaForbidden:
        skipped.append(Skipped("schema", "user profile", "not allowed to read (needs Org or Super Administrator)"))
    try:
        for prop in _custom_properties(schema("/api/v1/meta/schemas/group/default")):
            found.append(Found("okta_group_schema_property", prop, f"group - {prop}"))
    except OktaForbidden:
        skipped.append(Skipped("schema", "group profile", "not allowed to read (needs Org or Super Administrator)"))
    # Every app the admin configures, even ones whose sign-on mode has no app
    # resource (e.g. WS-Fed Office 365): the attributes can still be managed.
    for app in client.get_all("/api/v1/apps"):
        if is_built_in_app(app) or app.get("signOnMode") == "BOOKMARK":
            continue  # bookmarks have no app user profile
        label = app.get("label", app["id"])
        for prop in _custom_properties(client.get_one(f"/api/v1/meta/schemas/apps/{app['id']}/default")):
            found.append(Found("okta_app_user_schema_property", f"{app['id']}/{prop}", f"{label} - {prop}"))
    return found, skipped


def profile_mappings(client: OktaClient) -> Result:
    """Attribute mappings between Okta user profiles and apps or IdPs.

    Okta creates these for every app and IdP (IdPs appear as type "appuser"
    too). Mappings for built-in apps are skipped like the apps themselves.
    """
    found, skipped = [], []
    # Mappings carry internal names (oidc_client, saml_idp); show what admins see.
    names = {a["id"]: a.get("label") for a in client.get_all("/api/v1/apps")}
    names.update({i["id"]: i.get("name") for i in client.get_all("/api/v1/idps")})

    def display(end: dict) -> str:
        if end.get("type") == "user":
            return "Okta user" if end.get("name") == "user" else f"Okta user ({end.get('name')})"
        return names.get(end.get("id", "")) or end.get("name") or end.get("id", "?")

    for m in client.get_all("/api/v1/mappings"):
        src, tgt = m.get("source", {}), m.get("target", {})
        label = f"{display(src)} to {display(tgt)}"
        if any(e.get("type") == "appuser" and is_built_in_app(e) for e in (src, tgt)):
            skipped.append(Skipped("profile mapping", label, "mapping for a built-in Okta app"))
            continue
        found.append(Found("okta_profile_mapping", m["id"], label))
    return found, skipped


# --- Device assurance ----------------------------------------------------------

DEVICE_ASSURANCE_TYPES = {
    "MACOS": "okta_policy_device_assurance_macos",
    "WINDOWS": "okta_policy_device_assurance_windows",
    "IOS": "okta_policy_device_assurance_ios",
    "ANDROID": "okta_policy_device_assurance_android",
    "CHROMEOS": "okta_policy_device_assurance_chromeos",
}


def device_assurance(client: OktaClient) -> Result:
    found, skipped = [], []
    for d in client.get_all("/api/v1/device-assurances"):
        name = d.get("name", d["id"])
        tf_type = DEVICE_ASSURANCE_TYPES.get(d.get("platform", ""))
        if tf_type is None:
            skipped.append(Skipped("device assurance", name, f"platform {d.get('platform')} has no provider resource"))
            continue
        found.append(Found(tf_type, d["id"], name))
    return found, skipped


# --- App details ---------------------------------------------------------------


def app_api_scopes(client: OktaClient) -> Result:
    """Okta API scopes granted to OIDC and service apps (one resource per app)."""
    found = []
    app_list, _ = apps(client)
    for app in app_list:
        if app.tf_type == "okta_app_oauth" and client.get_all(f"/api/v1/apps/{app.import_id}/grants"):
            found.append(Found("okta_app_oauth_api_scope", app.import_id, app.label))
    return found, []


def app_users(client: OktaClient) -> Result:
    """Users assigned to an app directly. Users who get the app through a group
    are covered by okta_app_group_assignments."""
    found, skipped = [], []
    for app in client.get_all("/api/v1/apps"):
        if is_built_in_app(app):
            continue
        label = app.get("label", app["id"])
        for u in client.get_all(f"/api/v1/apps/{app['id']}/users"):
            if u.get("scope") == "GROUP":
                continue
            user_label = u.get("credentials", {}).get("userName") or u["id"]
            found.append(Found("okta_app_user", f"{app['id']}/{u['id']}", f"{label} - {user_label}"))
    return found, skipped


# --- Directory extras --------------------------------------------------------------


def user_types(client: OktaClient) -> Result:
    """User types other than the default one, which always exists."""
    found = [
        Found("okta_user_type", t["id"], t.get("displayName") or t.get("name", t["id"]))
        for t in client.get_all("/api/v1/meta/types/user")
        if not t.get("default")
    ]
    return found, []


def linked_objects(client: OktaClient) -> Result:
    """Linked object definitions (manager/report and the like), imported by primary name."""
    found = []
    for lo in client.get_all("/api/v1/meta/schemas/user/linkedObjects"):
        primary, associated = lo.get("primary", {}), lo.get("associated", {})
        label = f"{primary.get('title') or primary['name']} / {associated.get('title') or associated.get('name')}"
        found.append(Found("okta_link_definition", primary["name"], label))
    return found, []


# --- Org-level settings ------------------------------------------------------------


def _simple(client: OktaClient, path: str, tf_type: str, name_key: str = "name", key: str | None = None) -> list[Found]:
    return [Found(tf_type, o["id"], o.get(name_key) or o["id"]) for o in client.get_all(path, key=key)]


def trusted_origins(client: OktaClient) -> Result:
    return _simple(client, "/api/v1/trustedOrigins", "okta_trusted_origin"), []


def hooks(client: OktaClient) -> Result:
    found = _simple(client, "/api/v1/eventHooks", "okta_event_hook")
    found += _simple(client, "/api/v1/inlineHooks", "okta_inline_hook")
    return found, []


def log_streams(client: OktaClient) -> Result:
    return _simple(client, "/api/v1/logStreams", "okta_log_stream"), []


# Behavior type -> resource (provider 8.0+; okta_behavior is deprecated).
BEHAVIOR_TYPES = {
    "ANOMALOUS_LOCATION": "okta_behavior_anomalous_location",
    "ANOMALOUS_DEVICE": "okta_behavior_anomalous_device",
    "ANOMALOUS_IP": "okta_behavior_anomalous_ip",
    "VELOCITY": "okta_behavior_velocity",
}


def behaviors(client: OktaClient) -> Result:
    """Behavior detection rules. Okta creates a set of these in every org, but
    admins can change or delete them, so they're imported too."""
    found, skipped = [], []
    for b in client.get_all("/api/v1/behaviors"):
        name = b.get("name", b["id"])
        tf_type = BEHAVIOR_TYPES.get(b.get("type", ""))
        if tf_type == "okta_behavior_anomalous_location" and "radiusKilometers" in b.get("settings", {}):
            # Okta sends the radius as a decimal (20.0), which okta_behavior_anomalous_location
            # fails to read (provider 8.0); the deprecated okta_behavior reads it fine.
            tf_type = "okta_behavior"
        if tf_type is None:
            skipped.append(Skipped("behavior", name, f"type {b.get('type')} has no provider resource"))
            continue
        found.append(Found(tf_type, b["id"], name))
    return found, skipped


def brands(client: OktaClient) -> Result:
    """Brands with their themes and customized emails, custom domains and email domains."""
    found, skipped = [], []
    for brand in client.get_all("/api/v1/brands"):
        bid, bname = brand["id"], brand.get("name", brand["id"])
        found.append(Found("okta_brand", bid, bname))
        for theme in client.get_all(f"/api/v1/brands/{bid}/themes"):
            found.append(Found("okta_theme", f"{bid}/{theme['id']}", f"{bname} theme"))
        # Only templates an admin has customized have customizations.
        for template in client.get_all(f"/api/v1/brands/{bid}/templates/email"):
            tname = template["name"]
            for c in client.get_all(f"/api/v1/brands/{bid}/templates/email/{tname}/customizations"):
                label = f"{bname} - {tname} ({c.get('language', c['id'])})"
                found.append(Found("okta_email_customization", f"{c['id']}/{bid}/{tname}", label))
    for d in client.get_all("/api/v1/domains", key="domains"):
        if d.get("id") == "default":
            skipped.append(Skipped("domain", d.get("domain", "default"), "the org's own okta.com domain"))
            continue
        found.append(Found("okta_domain", d["id"], d.get("domain", d["id"])))
    for d in client.get_all("/api/v1/email-domains"):
        found.append(Found("okta_email_domain", d["id"], d.get("domain", d["id"])))
    return found, skipped


def sms_templates(client: OktaClient) -> Result:
    found, skipped = [], []
    for t in client.get_all("/api/v1/templates/sms"):
        name = t.get("name", t["id"])
        if t["id"] == "default":
            skipped.append(Skipped("SMS template", name, "Okta's default template"))
            continue
        found.append(Found("okta_template_sms", t["id"], name))
    return found, skipped


def email_servers(client: OktaClient) -> Result:
    # Documented as {"email-servers": [...]}; some orgs return a bare list.
    return _simple(client, "/api/v1/email-servers", "okta_email_smtp_server", "alias", key="email-servers"), []


def captchas(client: OktaClient) -> Result:
    found = _simple(client, "/api/v1/captchas", "okta_captcha")
    org_wide = client.get_one("/api/v1/org/captcha", forbidden_ok=False) or {}
    if org_wide.get("captchaId"):
        found.append(Found("okta_captcha_org_wide_settings", "_", "org-wide CAPTCHA"))
    return found, []


# Okta Identity Governance (OIG). These endpoints return {"data": [...]} and
# page with _links.next. In an org without OIG they return 404 or E0000015.
GOV = "/governance/api"


def _gov_list(client: OktaClient, path: str, params: dict[str, str] | None = None, *, first: bool = False) -> list:
    """List a governance endpoint. A 404 on the `first` call means the org has
    no OIG; a 404 later means the object (e.g. an app) has nothing configured."""
    try:
        return client.get_all(GOV + path, params, key="data")
    except OktaError as e:
        if e.status != 404:
            raise
        if first:
            raise OktaFeatureUnavailable(f"no Okta Identity Governance: {e}") from e
        return []


# Campaigns that have finished can't be changed, so there's nothing to manage.
FINISHED_CAMPAIGN = {"COMPLETED", "ERROR", "CANCELED", "DELETED"}


def access_certifications(client: OktaClient) -> Result:
    """Access certification campaigns (scheduled and recurring reviews)."""
    found, skipped = [], []
    for c in _gov_list(client, "/v1/campaigns", first=True):
        name = c.get("name", c["id"])
        if c.get("status") in FINISHED_CAMPAIGN:
            skipped.append(Skipped("campaign", name, f"status {c['status']}: finished campaigns can't be changed"))
            continue
        found.append(Found("okta_campaign", c["id"], name))
    return found, skipped


def collections(client: OktaClient) -> Result:
    """Resource collections (bundles of apps and entitlements requested together)."""
    return [
        Found("okta_collection", c["id"], c.get("name", c["id"]))
        for c in _gov_list(client, "/v1/collections", first=True)
    ], []


def entitlements(client: OktaClient) -> Result:
    """Entitlements of each app, and entitlement bundles."""
    found = [
        Found("okta_entitlement_bundle", b["id"], b.get("name", b["id"]))
        for b in _gov_list(client, "/v1/entitlement-bundles", first=True)
    ]
    app_list, _ = apps(client)
    for app in app_list:
        flt = f'parent.externalId eq "{app.import_id}" AND parent.type eq "APPLICATION"'
        for e in _gov_list(client, "/v1/entitlements", {"filter": flt}):
            found.append(Found("okta_entitlement", e["id"], f"{app.label} - {e.get('name', e['id'])}"))
    return found, []


def access_requests(client: OktaClient) -> Result:
    """Access request settings for the org, and for each app that has request
    conditions: its settings, conditions and approval sequences."""
    if client.get_one(GOV + "/v2/request-settings", forbidden_ok=False) is None:
        raise OktaFeatureUnavailable("no Okta Identity Governance access requests (request-settings returned 404)")
    found = [Found("okta_request_setting_organization", "default", "org access request settings")]
    app_list, _ = apps(client)
    for app in app_list:
        if not _gov_list(client, f"/v2/resources/{app.import_id}/request-conditions"):
            continue
        found.append(Found("okta_request_setting_resource", app.import_id, app.label))
        found.append(Found("okta_request_conditions", app.import_id, app.label))
        for seq in _gov_list(client, f"/v2/resources/{app.import_id}/request-sequences"):
            label = f"{app.label} - {seq.get('name', seq['id'])}"
            found.append(Found("okta_request_sequence", f"{app.import_id}/{seq['id']}", label))
    return found, []


# Settings every org has exactly one of: (resource, import ID, label, path that proves read access).
ORG_SINGLETONS = [
    ("okta_org_configuration", "_", "org configuration", "/api/v1/org"),
    ("okta_threat_insight_settings", "_", "ThreatInsight", "/api/v1/threats/configuration"),
    ("okta_rate_limiting", ".", "rate limiting", "/api/v1/rate-limit-settings/per-client"),
]


def org_settings(client: OktaClient) -> Result:
    """Org-wide settings that always exist. Each is checked first, so a token
    that can't read one gets a skip instead of an import Terraform can't do."""
    found, skipped = [], []
    for tf_type, import_id, label, path in ORG_SINGLETONS:
        try:
            client.get_one(path, forbidden_ok=False)
        except OktaForbidden:
            skipped.append(Skipped("org setting", label, "not allowed to read it (HTTP 403)"))
            continue
        found.append(Found(tf_type, import_id, label))
    return found, skipped


# Order matters only for output readability.
COLLECTORS: dict[str, Callable[[OktaClient], Result]] = {
    "groups": groups,
    "group_rules": group_rules,
    "group_owners": group_owners,
    "apps": apps,
    "app_group_assignments": app_group_assignments,
    "app_api_scopes": app_api_scopes,
    "policies": policies,
    "policy_rules": policy_rules,
    "network_zones": network_zones,
    "auth_servers": auth_servers,
    "auth_server_scopes": auth_server_scopes,
    "auth_server_claims": auth_server_claims,
    "auth_server_policies": auth_server_policies,
    "authenticators": authenticators,
    "identity_providers": identity_providers,
    "device_assurance": device_assurance,
    "admin_roles": admin_roles,
    "schema_properties": schema_properties,
    "profile_mappings": profile_mappings,
    "user_types": user_types,
    "linked_objects": linked_objects,
    "trusted_origins": trusted_origins,
    "hooks": hooks,
    "log_streams": log_streams,
    "behaviors": behaviors,
    "brands": brands,
    "sms_templates": sms_templates,
    "email_servers": email_servers,
    "captchas": captchas,
    "org_settings": org_settings,
    "access_certifications": access_certifications,
    "collections": collections,
    "entitlements": entitlements,
    "access_requests": access_requests,
    "users": users,
    "group_memberships": group_memberships,
    "app_users": app_users,
}

# Left out unless named in --include: large orgs have thousands of users, and
# many teams keep users and memberships out of Terraform on purpose. The
# governance kinds need OIG and okta.governance.* scopes; requesting scopes a
# service app wasn't granted fails the whole token request, so they're opt-in too.
OPT_IN = {
    "users",
    "group_memberships",
    "app_users",
    "access_certifications",
    "collections",
    "entitlements",
    "access_requests",
}

# Okta API scopes each kind reads with, for OAuth service apps. Only the scopes
# for the chosen kinds are requested, so an app needs only what's actually used.
KIND_SCOPES: dict[str, tuple[str, ...]] = {
    "groups": ("okta.groups.read",),
    "group_rules": ("okta.groups.read",),
    "group_owners": ("okta.groups.read",),
    "apps": ("okta.apps.read",),
    "app_group_assignments": ("okta.apps.read",),
    "app_api_scopes": ("okta.apps.read", "okta.appGrants.read"),
    "policies": ("okta.policies.read", "okta.apps.read"),
    "policy_rules": ("okta.policies.read", "okta.apps.read"),
    "network_zones": ("okta.networkZones.read",),
    "auth_servers": ("okta.authorizationServers.read",),
    "auth_server_scopes": ("okta.authorizationServers.read",),
    "auth_server_claims": ("okta.authorizationServers.read",),
    "auth_server_policies": ("okta.authorizationServers.read",),
    "authenticators": ("okta.authenticators.read",),
    "identity_providers": ("okta.idps.read",),
    "device_assurance": ("okta.deviceAssurance.read",),
    "admin_roles": ("okta.roles.read", "okta.groups.read", "okta.users.read", "okta.apps.read"),
    "schema_properties": ("okta.schemas.read", "okta.userTypes.read", "okta.apps.read"),
    "profile_mappings": ("okta.profileMappings.read", "okta.apps.read", "okta.idps.read"),
    "user_types": ("okta.userTypes.read",),
    "linked_objects": ("okta.linkedObjects.read",),
    "trusted_origins": ("okta.trustedOrigins.read",),
    "hooks": ("okta.eventHooks.read", "okta.inlineHooks.read"),
    "log_streams": ("okta.logStreams.read",),
    "behaviors": ("okta.behaviors.read",),
    "brands": ("okta.brands.read", "okta.templates.read", "okta.domains.read", "okta.emailDomains.read"),
    "sms_templates": ("okta.templates.read",),
    "email_servers": ("okta.emailServers.read",),
    "captchas": ("okta.captchas.read",),
    "org_settings": ("okta.orgs.read", "okta.threatInsights.read", "okta.rateLimits.read"),
    "access_certifications": ("okta.governance.accessCertifications.read",),
    "collections": ("okta.governance.collections.read",),
    "entitlements": ("okta.governance.entitlements.read", "okta.apps.read"),
    "access_requests": ("okta.governance.accessRequests.read", "okta.apps.read"),
    "users": ("okta.users.read",),
    "group_memberships": ("okta.groups.read",),
    "app_users": ("okta.apps.read",),
}


def scopes_for(kinds: list[str]) -> tuple[str, ...]:
    """The OAuth scopes needed to read these kinds, without duplicates, in a stable order."""
    return tuple(dict.fromkeys(s for k in kinds for s in KIND_SCOPES[k]))


# Resource types each kind produces. Used to split generated config into one
# file per kind; resource types not listed go to other.tf.
KIND_TYPES: dict[str, tuple[str, ...]] = {
    "groups": ("okta_group",),
    "group_rules": ("okta_group_rule",),
    "group_owners": ("okta_group_owner",),
    "apps": (*APP_TYPES.values(), "okta_app_swa", "okta_app_three_field"),
    "app_group_assignments": ("okta_app_group_assignments",),
    "app_api_scopes": ("okta_app_oauth_api_scope",),
    "policies": tuple(t for t in POLICY_TYPES.values() if t) + ("okta_policy_profile_enrollment_apps",),
    "policy_rules": tuple(RULE_TYPES.values()),
    "network_zones": ("okta_network_zone",),
    "auth_servers": ("okta_auth_server", "okta_auth_server_default"),
    "auth_server_scopes": ("okta_auth_server_scope",),
    "auth_server_claims": ("okta_auth_server_claim",),
    "auth_server_policies": ("okta_auth_server_policy", "okta_auth_server_policy_rule"),
    "authenticators": ("okta_authenticator",),
    "identity_providers": ("okta_idp_oidc", "okta_idp_saml", "okta_idp_social", "okta_idp_saml_key"),
    "device_assurance": tuple(DEVICE_ASSURANCE_TYPES.values()),
    "admin_roles": (
        "okta_group_role",
        "okta_user_admin_roles",
        "okta_app_oauth_role_assignment",
        "okta_admin_role_custom",
        "okta_resource_set",
        "okta_admin_role_custom_assignments",
    ),
    "schema_properties": (
        "okta_user_schema_property",
        "okta_group_schema_property",
        "okta_app_user_schema_property",
    ),
    "profile_mappings": ("okta_profile_mapping",),
    "user_types": ("okta_user_type",),
    "linked_objects": ("okta_link_definition",),
    "trusted_origins": ("okta_trusted_origin",),
    "hooks": ("okta_event_hook", "okta_inline_hook"),
    "log_streams": ("okta_log_stream",),
    "behaviors": (*BEHAVIOR_TYPES.values(), "okta_behavior"),
    "brands": ("okta_brand", "okta_theme", "okta_email_customization", "okta_domain", "okta_email_domain"),
    "sms_templates": ("okta_template_sms",),
    "email_servers": ("okta_email_smtp_server",),
    "captchas": ("okta_captcha", "okta_captcha_org_wide_settings"),
    "org_settings": tuple(t for t, *_ in ORG_SINGLETONS),
    "access_certifications": ("okta_campaign",),
    "collections": ("okta_collection",),
    "entitlements": ("okta_entitlement_bundle", "okta_entitlement"),
    "access_requests": (
        "okta_request_setting_organization",
        "okta_request_setting_resource",
        "okta_request_conditions",
        "okta_request_sequence",
    ),
    "users": ("okta_user",),
    "group_memberships": ("okta_group_memberships",),
    "app_users": ("okta_app_user",),
}

TYPE_KIND = {t: kind for kind, types in KIND_TYPES.items() for t in types}
