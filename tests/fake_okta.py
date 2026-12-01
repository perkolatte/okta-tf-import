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

    def __call__(self, url: str, headers: dict[str, str]) -> Response:
        self.calls.append(url)
        assert headers["Authorization"] == "SSWS test-token"
        if self.rate_limit_next:
            self.rate_limit_next -= 1
            return Response(429, {"x-rate-limit-reset": "1005"}, b'{"errorSummary": "Too Many Requests"}')

        parsed = urlparse(url)
        query = dict(parse_qsl(parsed.query))
        after = int(query.pop("after", 0))
        query.pop("limit", None)
        key = parsed.path + ("?" + urlencode(sorted(query.items())) if query else "")
        if key not in self.data:
            return Response(404, {}, json.dumps({"errorSummary": f"Not found: {key}"}).encode())

        items = self.data[key]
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
        {"id": "0pr1", "name": "Engineering by department"},
    ],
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
    ],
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
    "/api/v1/zones": [
        {"id": "nzo1", "name": "LegacyIpZone", "system": True},
        {"id": "nzo2", "name": "Office IPs", "system": False},
    ],
    "/api/v1/authorizationServers": [
        {"id": "aus1", "name": "default"},
        {"id": "aus2", "name": "Internal APIs"},
    ],
}
