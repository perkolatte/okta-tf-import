"""OAuth 2.0 service-app auth for the Okta Management API (private_key_jwt).

Okta recommends this over SSWS API tokens: access is limited to the scopes
granted to the app, and each access token expires after an hour. The app
proves its identity by signing a short-lived JWT with its private key.

If the app has "Require DPoP header in token requests" turned on, Okta issues
DPoP-bound access tokens (RFC 9449). Then every request also carries a DPoP
proof: a JWT signed with a key generated for this run, so a leaked access
token is useless without that key. This is detected from Okta's answer, so
no flag is needed.

RSA signing isn't in the standard library, so this module needs the optional
`cryptography` package: pip install "okta-tf-import[oauth]".
"""

from __future__ import annotations

import base64
import hashlib
import json
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable

from .client import OktaError, Response
from .resources import COLLECTORS, scopes_for

# Read-only scopes covering every resource kind this tool collects. The CLI
# asks only for the scopes of the kinds being read (resources.scopes_for).
DEFAULT_SCOPES = scopes_for(list(COLLECTORS))

# (url, form fields, extra headers) -> (status, parsed JSON body, lower-cased response headers)
Post = Callable[[str, dict[str, str], dict[str, str]], tuple[int, dict, dict[str, str]]]


def urllib_post(url: str, form: dict[str, str], headers: dict[str, str]) -> tuple[int, dict, dict[str, str]]:
    data = urllib.parse.urlencode(form).encode()
    req = urllib.request.Request(
        url,
        data=data,
        method="POST",
        headers={"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded", **headers},
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.status, json.loads(resp.read() or b"{}"), {k.lower(): v for k, v in resp.headers.items()}
    except urllib.error.HTTPError as e:
        out_headers = {k.lower(): v for k, v in e.headers.items()}
        try:
            return e.code, json.loads(e.read() or b"{}"), out_headers
        except ValueError:
            return e.code, {}, out_headers


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def _crypto():
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding, rsa
    except ImportError as e:
        raise OktaError('OAuth auth needs the cryptography package: pip install "okta-tf-import[oauth]"') from e
    return hashes, serialization, padding, rsa


def _rs256_signer(private_key_pem: bytes) -> Callable[[bytes], bytes]:
    hashes, serialization, padding, rsa = _crypto()
    key = serialization.load_pem_private_key(private_key_pem, password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise OktaError("The private key must be an RSA key (Okta signs client assertions with RS256 here).")
    return lambda message: key.sign(message, padding.PKCS1v15(), hashes.SHA256())


def _jwt(header: dict, claims: dict, sign: Callable[[bytes], bytes]) -> str:
    signing_input = f"{_b64url(json.dumps(header).encode())}.{_b64url(json.dumps(claims).encode())}"
    return f"{signing_input}.{_b64url(sign(signing_input.encode()))}"


def _nonce_requested(status: int, body: dict, headers: dict[str, str]) -> bool:
    """Okta asks for a server nonce with error use_dpop_nonce, in the body (token
    endpoint) or in WWW-Authenticate (API), and sends it in DPoP-Nonce."""
    if "dpop-nonce" not in headers:
        return False
    return body.get("error") == "use_dpop_nonce" or "use_dpop_nonce" in headers.get("www-authenticate", "")


class DPoPProver:
    """Signs DPoP proof JWTs (RFC 9449) with an RSA key generated for this run.

    The key never leaves memory: Okta binds the access token to its public
    key (sent as `jwk` in each proof), so it only has to live as long as the token.
    """

    def __init__(self, now: Callable[[], float] = time.time) -> None:
        hashes, _, padding, rsa = _crypto()
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pub = key.public_key().public_numbers()

        def to_b64(n: int) -> str:
            return _b64url(n.to_bytes((n.bit_length() + 7) // 8, "big"))

        self.jwk = {"kty": "RSA", "e": to_b64(pub.e), "n": to_b64(pub.n)}
        self._sign = lambda message: key.sign(message, padding.PKCS1v15(), hashes.SHA256())
        self._now = now
        self.nonce: str | None = None

    def proof(self, method: str, url: str, access_token: str | None = None) -> str:
        parts = urllib.parse.urlsplit(url)
        claims: dict = {
            "htm": method,
            "htu": f"{parts.scheme}://{parts.netloc}{parts.path}",  # no query or fragment (RFC 9449 4.2)
            "iat": int(self._now()),
            "jti": str(uuid.uuid4()),
        }
        if access_token:
            claims["ath"] = _b64url(hashlib.sha256(access_token.encode()).digest())
        if self.nonce:
            claims["nonce"] = self.nonce
        return _jwt({"typ": "dpop+jwt", "alg": "RS256", "jwk": self.jwk}, claims, self._sign)


class PrivateKeyJWTAuth:
    """Supplies auth headers for each request, fetching a new access token when needed."""

    def __init__(
        self,
        org_url: str,
        client_id: str,
        private_key_pem: bytes,
        scopes: tuple[str, ...] | list[str] = DEFAULT_SCOPES,
        key_id: str | None = None,
        post: Post = urllib_post,
        now: Callable[[], float] = time.time,
        dpop: DPoPProver | None = None,
    ) -> None:
        """`dpop` is created automatically if Okta says the app requires DPoP;
        pass one only to force it (or, in tests, to control it)."""
        self.token_url = org_url.rstrip("/") + "/oauth2/v1/token"
        self.client_id = client_id
        self.scopes = " ".join(scopes)
        self.key_id = key_id
        self._sign = _rs256_signer(private_key_pem)
        self._post = post
        self._now = now
        self._token: str | None = None
        self._token_type = "Bearer"
        self._expires_at = 0.0
        self.dpop = dpop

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
        return _jwt(header, claims, self._sign)

    def _request_token(self) -> tuple[int, dict, dict[str, str]]:
        form = {
            "grant_type": "client_credentials",
            "scope": self.scopes,
            "client_assertion_type": "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            "client_assertion": self.client_assertion(),  # new jti each time; Okta rejects reuse
        }
        headers = {"DPoP": self.dpop.proof("POST", self.token_url)} if self.dpop else {}
        return self._post(self.token_url, form, headers)

    def _fetch(self) -> None:
        status, body, headers = self._request_token()
        if self.dpop is None and body.get("error") == "invalid_dpop_proof":
            # The app has "Require DPoP header in token requests" turned on.
            self.dpop = DPoPProver(self._now)
            status, body, headers = self._request_token()
        if self.dpop and _nonce_requested(status, body, headers):
            self.dpop.nonce = headers["dpop-nonce"]
            status, body, headers = self._request_token()
        if status != 200 or "access_token" not in body:
            detail = body.get("error_description") or body.get("error") or f"HTTP {status}"
            if body.get("error") in ("invalid_scope", "consent_required"):
                # Okta drops scopes the app wasn't granted and only fails when none
                # are left, or for a scope name it doesn't know. It doesn't say which.
                detail += f" Scopes requested: {self.scopes}. Grant them on the app's Okta API Scopes tab."
            raise OktaError(f"Could not get an access token from {self.token_url}: {detail}")
        token_type = body.get("token_type") or "Bearer"
        if not isinstance(token_type, str) or token_type.lower() not in ("bearer", "dpop"):
            raise OktaError(f"Unexpected token_type from {self.token_url}: {token_type!r}")
        if token_type.lower() == "dpop" and self.dpop is None:
            raise OktaError("Okta issued a DPoP-bound token for a request without a DPoP proof")
        self._token = body["access_token"]
        self._token_type = token_type
        # Refresh a minute early so a long run never uses an expired token.
        self._expires_at = self._now() + float(body.get("expires_in", 3600)) - 60

    def headers(self, url: str) -> dict[str, str]:
        if self._token is None or self._now() >= self._expires_at:
            self._fetch()
        assert self._token is not None
        if self._token_type.lower() == "dpop" and self.dpop:
            return {"Authorization": f"DPoP {self._token}", "DPoP": self.dpop.proof("GET", url, self._token)}
        return {"Authorization": f"Bearer {self._token}"}

    def should_retry(self, resp: Response) -> bool:
        """True if Okta rejected a request only for a missing or stale DPoP nonce."""
        if self.dpop and resp.status == 401 and _nonce_requested(resp.status, {}, resp.headers):
            new = resp.headers["dpop-nonce"]
            if new != self.dpop.nonce:
                self.dpop.nonce = new
                return True
        return False
