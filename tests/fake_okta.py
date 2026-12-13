"""A fake Okta API for tests. Response shapes follow Okta's Management API docs."""

from __future__ import annotations

import json
from urllib.parse import parse_qsl, urlencode, urlparse

from okta_tf_import.client import OktaClient, Response

ORG = "https://dev-123456.okta.com"


class FakeOkta:
    """Serves list endpoints from in-memory data, with pagination and injectable 429s."""

    def __init__(self, data: dict[str, list[dict]], page_size: int = 2) -> None:
        # Keys are "path" or "path?query" (query keys sorted, `limit` ignored).
        self.data = data
        self.page_size = page_size
        self.rate_limit_next = 0  # number of upcoming calls that return 429
        self.calls: list[str] = []
        self.forbidden: set[str] = set()  # paths that return 403
        self.errors: dict[str, tuple[int, dict]] = {}  # path -> (status, error body)

    def __call__(self, url: str, headers: dict[str, str]) -> Response:
        self.calls.append(url)
        assert headers["Authorization"] == "SSWS test-token"
        if self.rate_limit_next:
            self.rate_limit_next -= 1
            return Response(429, {"x-rate-limit-reset": "1005"}, b'{"errorSummary": "Too Many Requests"}')

        parsed = urlparse(url)
        query = dict(parse_qsl(parsed.query))
        # Numeric `after` is this fake's own paging; other cursors are part of the key.
        after = int(query.pop("after", 0)) if query.get("after", "0").isdigit() else 0
        query.pop("limit", None)
        key = parsed.path + ("?" + urlencode(sorted(query.items())) if query else "")
        if key in self.errors:
            status, body = self.errors[key]
            return Response(status, {}, json.dumps(body).encode())
        if key in self.forbidden:
            return Response(403, {}, b'{"errorSummary": "You do not have permission to perform the requested action"}')
        if key not in self.data:
            return Response(404, {}, json.dumps({"errorSummary": f"Not found: {key}"}).encode())

        items = self.data[key]
        if isinstance(items, dict):  # a single object, e.g. /api/v1/apps/{id}
            return Response(200, {}, json.dumps(items).encode())
        page = items[after : after + self.page_size]
        headers_out: dict[str, str] = {}
        if after + self.page_size < len(items):
            nxt = dict(parse_qsl(parsed.query), after=str(after + self.page_size))
            headers_out["link"] = (
                f'<{ORG}{parsed.path}?{urlencode(nxt)}>; rel="self", <{ORG}{parsed.path}?{urlencode(nxt)}>; rel="next"'
            )
        return Response(200, headers_out, json.dumps(page).encode())


def client_for(fake: FakeOkta) -> OktaClient:
    sleeps: list[float] = []
    c = OktaClient(ORG, "test-token", transport=fake, sleep=sleeps.append, now=lambda: 1000.0)
    c.sleeps = sleeps  # type: ignore[attr-defined]
    return c


# A small but realistic org.
SAMPLE_ORG: dict[str, list[dict]] = {
    "/api/v1/groups": [
        {"id": "00g1", "type": "BUILT_IN", "profile": {"name": "Everyone"}},
        {"id": "00g2", "type": "OKTA_GROUP", "profile": {"name": "Engineering"}},
        {"id": "00g3", "type": "OKTA_GROUP", "profile": {"name": "IT - Admins"}},
        {"id": "00g4", "type": "APP_GROUP", "profile": {"name": "AD Domain Users"}},
        {"id": "00g5", "type": "OKTA_GROUP", "profile": {"name": "engineering"}},
    ],
    "/api/v1/groups/rules": [
        {
            "id": "0pr1",
            "name": "Engineering by department",
            "actions": {"assignUserToGroups": {"groupIds": ["00g2"]}},
        },
    ],
    "/api/v1/groups/00g2/users": [{"id": "00u1"}],  # filled by the group rule
    "/api/v1/groups/00g3/users": [{"id": "00u1"}, {"id": "00u2"}],
    "/api/v1/groups/00g5/users": [],
    "/api/v1/users": [
        {"id": "00u1", "status": "ACTIVE", "profile": {"login": "ada@example.com"}},
        {"id": "00u2", "status": "STAGED", "profile": {"login": "grace@example.com"}},
    ],
    "/api/v1/authenticators": [
        {"id": "aut1", "key": "okta_password", "name": "Password"},
        {"id": "aut2", "key": "okta_verify", "name": "Okta Verify"},
    ],
    "/api/v1/idps": [
        {"id": "0oa10", "type": "OIDC", "name": "Partner OIDC", "protocol": {"type": "OIDC"}},
        {"id": "0oa11", "type": "SAML2", "name": "Partner SAML", "protocol": {"type": "SAML2"}},
        {"id": "0oa12", "type": "GOOGLE", "name": "Google", "protocol": {"type": "OIDC"}},
        {"id": "0oa13", "type": "FACEBOOK", "name": "Facebook", "protocol": {"type": "OAUTH2"}},
        {"id": "0oa14", "type": "X509", "name": "Smart Card", "protocol": {"type": "MTLS"}},
        {"id": "0oa15", "type": "IDV_PERSONA", "name": "Persona", "protocol": {"type": "OIDC"}},
    ],
    "/api/v1/idps/credentials/keys": [{"kid": "key-1"}],
    "/api/v1/apps": [
        {"id": "0oa1", "name": "saasure", "label": "Okta Admin Console", "signOnMode": "OPENID_CONNECT"},
        {"id": "0oa2", "name": "oidc_client", "label": "Internal Portal", "signOnMode": "OPENID_CONNECT"},
        {"id": "0oa3", "name": "slack", "label": "Slack", "signOnMode": "SAML_2_0"},
        {"id": "0oa4", "name": "template_swa", "label": "Vendor Portal", "signOnMode": "BROWSER_PLUGIN"},
        {"id": "0oa5", "name": "template_swa3field", "label": "Bank Login", "signOnMode": "BROWSER_PLUGIN"},
        {"id": "0oa6", "name": "bookmark", "label": "Benefits Site", "signOnMode": "BOOKMARK"},
        {"id": "0oa7", "name": "office365", "label": "Microsoft Office 365", "signOnMode": "WS_FEDERATION"},
        # Seen in a real Integrator org: Okta-owned apps beyond the classic three.
        {
            "id": "0oa8",
            "name": "okta_iga_reviewer",
            "label": "Okta Access Certification Reviews",
            "signOnMode": "OPENID_CONNECT",
        },
        {"id": "0oa9", "name": "okta_flow_sso", "label": "Okta Workflows", "signOnMode": "OPENID_CONNECT"},
        {"id": "0oaA", "name": "okta_org2org", "label": "Partner Org", "signOnMode": "SAML_2_0"},
        {"id": "0oaB", "name": "oidc_client", "label": "Terraform Reader", "signOnMode": "OPENID_CONNECT"},
    ],
    "/api/v1/apps/0oa2": {"id": "0oa2", "settings": {"oauthClient": {"application_type": "web"}}},
    "/api/v1/apps/0oaB": {"id": "0oaB", "settings": {"oauthClient": {"application_type": "service"}}},
    "/api/v1/apps/0oaB/groups": [],
    "/api/v1/apps/0oa2/groups": [{"id": "00g2"}],
    "/api/v1/apps/0oa3/groups": [{"id": "00g2"}, {"id": "00g3"}],
    "/api/v1/apps/0oa4/groups": [],
    "/api/v1/apps/0oa5/groups": [],
    "/api/v1/apps/0oa6/groups": [{"id": "00g3"}],
    "/api/v1/apps/0oaA/groups": [],
    "/api/v1/policies?type=OKTA_SIGN_ON": [
        {"id": "00p1", "name": "Default Policy", "system": True},
        {"id": "00p2", "name": "Contractors", "system": False},
    ],
    "/api/v1/policies?type=PASSWORD": [
        {"id": "00p3", "name": "Default Policy", "system": True},
    ],
    "/api/v1/policies?type=MFA_ENROLL": [
        {"id": "00p4", "name": "Require Okta Verify", "system": False},
    ],
    "/api/v1/policies?type=ACCESS_POLICY": [
        {"id": "rst0", "name": "Any two factors", "system": True},
        {"id": "rst1", "name": "Engineering apps", "system": False, "_links": {"deactivate": {}}},
        {"id": "rst2", "name": "Okta Admin Console", "system": False, "_links": {"deactivate": {}}},
        {"id": "rst3", "name": "Okta Account Management Policy", "system": False, "_links": {}},
    ],
    "/api/v1/policies/rst1/mappings": [{"_links": {"application": {"href": ORG + "/api/v1/apps/0oa2"}}}],
    "/api/v1/policies/rst2/mappings": [{"_links": {"application": {"href": ORG + "/api/v1/apps/0oa1"}}}],
    # Policy rules: Okta's own are `system`; admins add custom ones, even to default policies.
    "/api/v1/policies/00p1/rules": [
        {"id": "0pr10", "name": "Default Rule", "system": True},
        {"id": "0pr11", "name": "Block outside office", "system": False},
    ],
    "/api/v1/policies/00p2/rules": [{"id": "0pr20", "name": "Contractors MFA", "system": False}],
    "/api/v1/policies/00p3/rules": [{"id": "0pr30", "name": "Default Rule", "system": True}],
    "/api/v1/policies/00p4/rules": [{"id": "0pr40", "name": "Enroll everyone", "system": False}],
    "/api/v1/policies?type=PROFILE_ENROLLMENT": [
        {"id": "rstP0", "name": "Default Policy", "system": True},
        {"id": "rstP1", "name": "Partner sign-up", "system": False, "_links": {"deactivate": {}}},
    ],
    # A sign-up policy has one rule, marked system, holding all its settings.
    "/api/v1/policies/rstP0/rules": [{"id": "rulP0", "name": "Catch-all Rule", "system": True}],
    "/api/v1/policies/rstP1/rules": [{"id": "rulP1", "name": "Catch-all Rule", "system": True}],
    "/api/v1/policies/rstP1/mappings": [{"_links": {"application": {"href": ORG + "/api/v1/apps/0oa2"}}}],
    "/api/v1/policies?type=IDP_DISCOVERY": [{"id": "00pI", "name": "Idp Discovery Policy", "system": True}],
    "/api/v1/policies/00pI/rules": [
        {"id": "0prI0", "name": "Default Rule", "system": True},
        {"id": "0prI1", "name": "Partners to Partner SAML", "system": False},
    ],
    "/api/v1/policies/rst0/rules": [{"id": "rul00", "name": "Catch-all Rule", "system": True}],
    "/api/v1/policies/rst1/rules": [
        {"id": "rul10", "name": "Catch-all Rule", "system": True},
        {"id": "rul11", "name": "Engineers on managed devices", "system": False},
    ],
    "/api/v1/policies/rst2/rules": [{"id": "rul20", "name": "Admin App Policy", "system": False}],
    "/api/v1/policies/rst3/rules": [{"id": "rul30", "name": "Password Expiry Rule", "system": False}],
    "/api/v1/zones": [
        {"id": "nzo1", "name": "LegacyIpZone", "system": True},
        {"id": "nzo2", "name": "Office IPs", "system": False},
    ],
    "/api/v1/authorizationServers": [
        {"id": "aus1", "name": "default"},
        {"id": "aus2", "name": "Internal APIs"},
    ],
    "/api/v1/authorizationServers/aus1/scopes": [{"id": "scp1", "name": "openid", "system": True}],
    "/api/v1/authorizationServers/aus2/scopes": [
        {"id": "scp2", "name": "openid", "system": True},
        {"id": "scp3", "name": "reports:read", "system": False},
    ],
    "/api/v1/authorizationServers/aus1/claims": [{"id": "ocl1", "name": "sub", "system": True}],
    "/api/v1/authorizationServers/aus2/claims": [{"id": "ocl2", "name": "department", "system": False}],
    "/api/v1/authorizationServers/aus1/policies": [],
    "/api/v1/authorizationServers/aus2/policies": [{"id": "00pA", "name": "Service apps"}],
    "/api/v1/authorizationServers/aus2/policies/00pA/rules": [{"id": "0prA", "name": "Client credentials"}],
    # Admin roles
    "/api/v1/groups/00g2/roles": [{"id": "irb1", "type": "CUSTOM", "label": "Group viewer"}],
    "/api/v1/groups/00g3/roles": [{"id": "JBCU1", "type": "HELP_DESK_ADMIN", "label": "Help Desk Administrator"}],
    "/api/v1/groups/00g4/roles": [],
    "/api/v1/groups/00g5/roles": [],
    "/api/v1/iam/assignees/users": {"value": [{"id": "00u1"}, {"id": "00u2"}], "_links": {}},
    "/api/v1/users/00u1": {"id": "00u1", "profile": {"login": "ada@example.com"}},
    "/api/v1/users/00u2": {"id": "00u2", "profile": {"login": "grace@example.com"}},
    "/api/v1/users/00u1/roles": [{"id": "ra0", "type": "SUPER_ADMIN", "assignmentType": "USER"}],
    # Grace's roles all come through groups: those belong to okta_group_role.
    "/api/v1/users/00u2/roles": [
        {"id": "JBCU1", "type": "HELP_DESK_ADMIN", "assignmentType": "GROUP"},
        {"id": "irb1", "type": "CUSTOM", "assignmentType": "GROUP"},
    ],
    "/oauth2/v1/clients/0oaB/roles": [{"id": "ra1", "type": "READ_ONLY_ADMIN", "label": "Read-Only Administrator"}],
    # IAM endpoints wrap their lists and page with _links.next.
    "/api/v1/iam/roles": {
        "roles": [{"id": "WORKFLOWS_ADMIN", "label": "Workflows Administrator"}],
        "_links": {"next": {"href": ORG + "/api/v1/iam/roles?after=page2"}},
    },
    "/api/v1/iam/roles?after=page2": {"roles": [{"id": "cr0A1", "label": "Group viewer"}], "_links": {}},
    "/api/v1/iam/resource-sets": {
        "resource-sets": [
            {"id": "iamA", "label": "Engineering groups"},
            {"id": "WORKFLOWS_IAM_POLICY", "label": "Workflows Resource Set"},
        ],
        "_links": {},
    },
    "/api/v1/iam/resource-sets/iamA/bindings": {"roles": [{"id": "cr0A1"}], "_links": {}},
    # Profile schemas and mappings
    "/api/v1/meta/types/user": [
        {"id": "oty1", "default": True, "_links": {"schema": {"href": ORG + "/api/v1/meta/schemas/user/osc1"}}},
        {
            "id": "oty2",
            "default": False,
            "displayName": "Contractor",
            "_links": {"schema": {"href": ORG + "/api/v1/meta/schemas/user/osc2"}},
        },
    ],
    "/api/v1/meta/schemas/user/osc1": {"definitions": {"custom": {"properties": {"costCenter": {}}}}},
    "/api/v1/meta/schemas/user/osc2": {"definitions": {"custom": {"properties": {"agency": {}}}}},
    "/api/v1/meta/schemas/group/default": {"definitions": {"custom": {"properties": {"ownerTeam": {}}}}},
    "/api/v1/meta/schemas/apps/0oa3/default": {"definitions": {"custom": {"properties": {"slackTeam": {}}}}},
    # WS-Fed has no app resource, but its custom attributes do.
    "/api/v1/meta/schemas/apps/0oa7/default": {"definitions": {"custom": {"properties": {"immutableId": {}}}}},
    "/api/v1/mappings": [
        {
            "id": "prm1",
            "source": {"id": "oty1", "name": "user", "type": "user"},
            "target": {"id": "0oa3", "name": "slack", "type": "appuser"},
        },
        {
            "id": "prm2",
            "source": {"id": "0oa10", "name": "oidc_idp", "type": "appuser"},
            "target": {"id": "oty1", "name": "user", "type": "user"},
        },
        {
            "id": "prm3",
            "source": {"id": "oty1", "name": "user", "type": "user"},
            "target": {"id": "0oaZ", "name": "Okta_Authenticator", "type": "appuser"},
        },
    ],
    "/api/v1/device-assurances": [
        {"id": "dae1", "name": "Managed Macs", "platform": "MACOS"},
        {"id": "dae2", "name": "Windows laptops", "platform": "WINDOWS"},
        {"id": "dae3", "name": "Future platform", "platform": "VISIONOS"},
    ],
    # Group owners (needs Okta Identity Governance)
    "/api/v1/groups/00g2/owners": [{"id": "00u1", "type": "USER", "displayName": "Ada Lovelace"}],
    "/api/v1/groups/00g3/owners": [],
    "/api/v1/groups/00g5/owners": [{"id": "00g3", "type": "GROUP", "displayName": "IT - Admins"}],
    # App details
    "/api/v1/apps/0oa2/grants": [],
    "/api/v1/apps/0oaB/grants": [{"id": "oag1", "scopeId": "okta.groups.read", "issuer": ORG}],
    "/api/v1/apps/0oa2/users": [
        {"id": "00u1", "scope": "USER", "credentials": {"userName": "ada@example.com"}},
        {"id": "00u2", "scope": "GROUP", "credentials": {"userName": "grace@example.com"}},
    ],
    **{f"/api/v1/apps/{a}/users": [] for a in ("0oa3", "0oa4", "0oa5", "0oa6", "0oa7", "0oaA", "0oaB")},
    # Org-level settings
    "/api/v1/meta/schemas/user/linkedObjects": [
        {"primary": {"name": "manager", "title": "Manager"}, "associated": {"name": "reports", "title": "Reports"}},
    ],
    "/api/v1/trustedOrigins": [{"id": "tos1", "name": "Intranet"}],
    "/api/v1/eventHooks": [{"id": "who1", "name": "User created to SIEM"}],
    "/api/v1/inlineHooks": [{"id": "cal1", "name": "Token enrichment"}],
    "/api/v1/logStreams": [{"id": "0oxL", "name": "Splunk"}],
    "/api/v1/behaviors": [
        {"id": "bhv1", "name": "New Country", "type": "ANOMALOUS_LOCATION"},
        {"id": "bhv2", "name": "New ASN", "type": "NEW_ASN"},
        {
            "id": "bhv3",
            "name": "New Geo-Location",
            "type": "ANOMALOUS_LOCATION",
            "settings": {"granularity": "LAT_LONG", "radiusKilometers": 20.0},
        },
    ],
    "/api/v1/brands": [{"id": "bnd1", "name": "Example Co", "isDefault": True}],
    "/api/v1/brands/bnd1/themes": [{"id": "the1"}],
    "/api/v1/brands/bnd1/templates/email": [{"name": "UserActivation"}, {"name": "ForgotPassword"}],
    "/api/v1/brands/bnd1/templates/email/UserActivation/customizations": [{"id": "oel1", "language": "en"}],
    "/api/v1/brands/bnd1/templates/email/ForgotPassword/customizations": [],
    # Domains come wrapped in an object.
    "/api/v1/domains": {
        "domains": [
            {"id": "default", "domain": "dev-123456.okta.com"},
            {"id": "OcD1", "domain": "login.example.com"},
        ]
    },
    "/api/v1/email-domains": [{"id": "OeD1", "domain": "mail.example.com"}],
    "/api/v1/templates/sms": [
        {"id": "default", "name": "Default"},
        {"id": "cstm1", "name": "Branded code"},
    ],
    "/api/v1/email-servers": [{"id": "ems1", "alias": "Corporate relay"}],
    "/api/v1/captchas": [{"id": "cap1", "name": "hCaptcha"}],
    "/api/v1/org/captcha": {"captchaId": "cap1", "enabledPages": ["SIGN_IN"]},
    "/api/v1/org": {"id": "00o1", "companyName": "Example Co"},
    "/api/v1/threats/configuration": {"action": "audit"},
    "/api/v1/rate-limit-settings/per-client": {"defaultMode": "ENFORCE"},
}


def _ent_filter(app_id: str, after: str | None = None) -> str:
    """The fake's key for an app's entitlement list (query keys sorted)."""
    query = {"filter": f'parent.externalId eq "{app_id}" AND parent.type eq "APPLICATION"'}
    if after:
        query["after"] = after
    return "/governance/api/v1/entitlements?" + urlencode(sorted(query.items()))


# Okta Identity Governance, for an org that has it. Lists come back as {"data": [...]}.
SAMPLE_OIG: dict = {
    "/governance/api/v1/campaigns": {
        "data": [
            {"id": "icis1", "name": "Quarterly Slack review", "status": "SCHEDULED"},
            {"id": "icis2", "name": "Q3 Slack review", "status": "COMPLETED"},
        ],
        "_links": {},
    },
    "/governance/api/v1/collections": {"data": [{"id": "0cl1", "name": "Engineering starter kit"}], "_links": {}},
    "/governance/api/v1/entitlement-bundles": {"data": [{"id": "enb1", "name": "Slack admins"}], "_links": {}},
    _ent_filter("0oa3"): {
        "data": [{"id": "esp1", "name": "Workspace role"}],
        "_links": {"next": {"href": ORG + _ent_filter("0oa3", after="esp1")}},
    },
    _ent_filter("0oa3", after="esp1"): {"data": [{"id": "esp2", "name": "Channel access"}], "_links": {}},
    "/governance/api/v2/request-settings": {"subprocessorsAcknowledged": True},
    "/governance/api/v2/resources/0oa3/request-conditions": {"data": [{"id": "rc1", "name": "Engineers"}]},
    "/governance/api/v2/resources/0oa3/request-sequences": {"data": [{"id": "rsq1", "name": "Manager then IT"}]},
    "/governance/api/v2/resources/0oa2/request-conditions": {"data": []},
}
