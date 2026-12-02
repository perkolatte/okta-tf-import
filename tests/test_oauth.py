import base64
import json

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from fake_okta import ORG, FakeOkta

from okta_tf_import import cli
from okta_tf_import.client import OktaClient, OktaError
from okta_tf_import.oauth import PrivateKeyJWTAuth

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PEM = KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def _b64decode(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


class FakeTokenEndpoint:
    def __init__(self, status=200, body=None):
        self.requests = []
        self.status = status
        self.body = body or {"access_token": "at-1", "token_type": "Bearer", "expires_in": 3600}

    def __call__(self, url, form):
        self.requests.append((url, form))
        return self.status, self.body


def test_client_assertion_is_signed_and_scoped_to_the_token_url():
    post = FakeTokenEndpoint()
    auth = PrivateKeyJWTAuth(ORG, "0oaSVC", PEM, key_id="kid-1", post=post, now=lambda: 1000.0)
    assert auth() == "Bearer at-1"

    url, form = post.requests[0]
    assert url == f"{ORG}/oauth2/v1/token"
    assert form["grant_type"] == "client_credentials"
    assert "okta.groups.read" in form["scope"]
    header_b64, claims_b64, sig_b64 = form["client_assertion"].split(".")
    header, claims = json.loads(_b64decode(header_b64)), json.loads(_b64decode(claims_b64))
    assert header == {"alg": "RS256", "typ": "JWT", "kid": "kid-1"}
    assert claims["iss"] == claims["sub"] == "0oaSVC"
    assert claims["aud"] == f"{ORG}/oauth2/v1/token"
    assert claims["exp"] - claims["iat"] == 300
    # Raises InvalidSignature if the signature is wrong.
    KEY.public_key().verify(
        _b64decode(sig_b64), f"{header_b64}.{claims_b64}".encode(), padding.PKCS1v15(), hashes.SHA256()
    )


def test_token_is_cached_then_refreshed_before_expiry():
    clock = [1000.0]
    post = FakeTokenEndpoint()
    auth = PrivateKeyJWTAuth(ORG, "0oaSVC", PEM, post=post, now=lambda: clock[0])
    auth()
    auth()
    assert len(post.requests) == 1
    clock[0] += 3600 - 59  # within the last minute of the token's life
    auth()
    assert len(post.requests) == 2


def test_token_error_is_explained():
    post = FakeTokenEndpoint(400, {"error": "invalid_client", "error_description": "Invalid value for 'client_id'"})
    with pytest.raises(OktaError, match="Invalid value for 'client_id'"):
        PrivateKeyJWTAuth(ORG, "bad", PEM, post=post)()


def test_rejects_non_rsa_keys():
    ec_pem = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    with pytest.raises(OktaError, match="RSA"):
        PrivateKeyJWTAuth(ORG, "0oaSVC", ec_pem)


def test_client_sends_bearer_token():
    seen = []

    fake = FakeOkta({"/api/v1/zones": [{"id": "z"}]})
    fake_auth = lambda: "Bearer at-1"  # noqa: E731

    def checking_transport(url, headers):
        seen.append(headers["Authorization"])
        return fake(url, {**headers, "Authorization": "SSWS test-token"})

    client = OktaClient(ORG, auth=fake_auth, transport=checking_transport)
    assert client.get_all("/api/v1/zones") == [{"id": "z"}]
    assert seen == ["Bearer at-1"]


def test_client_needs_exactly_one_auth_method():
    with pytest.raises(ValueError):
        OktaClient(ORG)
    with pytest.raises(ValueError):
        OktaClient(ORG, "tok", auth=lambda: "Bearer x")


def test_cli_requires_both_oauth_flags(capsys, monkeypatch):
    monkeypatch.delenv("OKTA_API_TOKEN", raising=False)
    assert cli.main(["--org-url", ORG, "--client-id", "0oaSVC"]) == 2
    assert "go together" in capsys.readouterr().err
