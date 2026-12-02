"""OAuth 2.0 service-app auth for the Okta Management API (private_key_jwt).

Okta recommends this over SSWS API tokens: access is limited to the scopes
granted to the app, and each access token expires after an hour. The app
proves its identity by signing a short-lived JWT with its private key.

RSA signing isn't in the standard library, so this module needs the optional
`cryptography` package: pip install "okta-tf-import[oauth]".
"""

from __future__ import annotations

import base64
import json
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable

from .client import OktaError

# Read-only scopes covering every resource kind this tool collects.
DEFAULT_SCOPES = (
    "okta.groups.read",
    "okta.apps.read",
    "okta.policies.read",
    "okta.networkZones.read",
    "okta.authorizationServers.read",
    "okta.authenticators.read",
    "okta.idps.read",
    "okta.users.read",
)

# (url, form fields) -> (status, parsed JSON body)
Post = Callable[[str, dict[str, str]], tuple[int, dict]]


def urllib_post(url: str, form: dict[str, str]) -> tuple[int, dict]:
    data = urllib.parse.urlencode(form).encode()
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"},
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read() or b"{}")
        except ValueError:
            return e.code, {}


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _rs256_signer(private_key_pem: bytes) -> Callable[[bytes], bytes]:
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding, rsa
    except ImportError as e:
        raise OktaError('OAuth auth needs the cryptography package: pip install "okta-tf-import[oauth]"') from e
    key = serialization.load_pem_private_key(private_key_pem, password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise OktaError("The private key must be an RSA key (Okta signs client assertions with RS256 here).")
    return lambda message: key.sign(message, padding.PKCS1v15(), hashes.SHA256())


class PrivateKeyJWTAuth:
    """Returns a current `Authorization` header value, fetching a new access token when needed."""

    def __init__(
        self,
        org_url: str,
        client_id: str,
        private_key_pem: bytes,
        scopes: tuple[str, ...] | list[str] = DEFAULT_SCOPES,
        key_id: str | None = None,
        post: Post = urllib_post,
        now: Callable[[], float] = time.time,
    ) -> None:
        self.token_url = org_url.rstrip("/") + "/oauth2/v1/token"
        self.client_id = client_id
        self.scopes = " ".join(scopes)
        self.key_id = key_id
        self._sign = _rs256_signer(private_key_pem)
        self._post = post
        self._now = now
        self._token: str | None = None
        self._expires_at = 0.0

    def client_assertion(self) -> str:
        now = int(self._now())
        header = {"alg": "RS256", "typ": "JWT"}
        if self.key_id:
            header["kid"] = self.key_id
        claims = {
            "iss": self.client_id,
            "sub": self.client_id,
            "aud": self.token_url,
            "iat": now,
            "exp": now + 300,
            "jti": str(uuid.uuid4()),
        }
        signing_input = f"{_b64url(json.dumps(header).encode())}.{_b64url(json.dumps(claims).encode())}"
        return f"{signing_input}.{_b64url(self._sign(signing_input.encode()))}"

    def _fetch(self) -> None:
        status, body = self._post(
            self.token_url,
            {
                "grant_type": "client_credentials",
                "scope": self.scopes,
                "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
                "client_assertion": self.client_assertion(),
            },
        )
        if status != 200 or "access_token" not in body:
            detail = body.get("error_description") or body.get("error") or f"HTTP {status}"
            raise OktaError(f"Could not get an access token from {self.token_url}: {detail}")
        self._token = body["access_token"]
        # Refresh a minute early so a long run never uses an expired token.
        self._expires_at = self._now() + float(body.get("expires_in", 3600)) - 60

    def __call__(self) -> str:
        if self._token is None or self._now() >= self._expires_at:
            self._fetch()
        return f"Bearer {self._token}"
