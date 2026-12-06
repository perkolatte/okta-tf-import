import base64
import hashlib
import json

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from fake_okta import ORG, FakeOkta

from okta_tf_import import cli
from okta_tf_import.client import OktaClient, OktaError, Response
from okta_tf_import.oauth import DPoPProver, PrivateKeyJWTAuth

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PEM = KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def _b64decode(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


class FakeTokenEndpoint:
    def __init__(self, status=200, body=None):
        self.requests = []
        self.status = status
        self.body = body or {"access_token": "at-1", "token_type": "Bearer", "expires_in": 3600}

    def __call__(self, url, form, headers):
        self.requests.append((url, form))
        assert "DPoP" not in headers
        return self.status, self.body, {}


class FakeDPoPTokenEndpoint:
    """Behaves like Okta for an app with "Require DPoP header in token requests" on."""

    def __init__(self):
        self.requests = []

    def __call__(self, url, form, headers):
        self.requests.append((form, headers))
        if "DPoP" not in headers:
            missing = {"error": "invalid_dpop_proof", "error_description": "The DPoP proof JWT header is missing."}
            return 400, missing, {}
        _, claims = _decode_proof(headers["DPoP"])
        if claims.get("nonce") != "n-1":
            return 400, {"error": "use_dpop_nonce"}, {"dpop-nonce": "n-1"}
        return 200, {"access_token": "at-dpop", "token_type": "DPoP", "expires_in": 3600}, {}


def _decode_proof(jwt):
    """Decode a DPoP proof and check its signature against the jwk in its own header."""
    header_b64, claims_b64, sig_b64 = jwt.split(".")
    header, claims = json.loads(_b64decode(header_b64)), json.loads(_b64decode(claims_b64))
    assert header["typ"] == "dpop+jwt" and header["alg"] == "RS256"
    jwk = header["jwk"]
    assert set(jwk) == {"kty", "e", "n"}  # public parts only
    pub = rsa.RSAPublicNumbers(
        int.from_bytes(_b64decode(jwk["e"]), "big"), int.from_bytes(_b64decode(jwk["n"]), "big")
    ).public_key()
    pub.verify(_b64decode(sig_b64), f"{header_b64}.{claims_b64}".encode(), padding.PKCS1v15(), hashes.SHA256())
    return header, claims


def test_client_assertion_is_signed_and_scoped_to_the_token_url():
    post = FakeTokenEndpoint()
    auth = PrivateKeyJWTAuth(ORG, "0oaSVC", PEM, key_id="kid-1", post=post, now=lambda: 1000.0)
    assert auth.headers(ORG + "/api/v1/groups") == {"Authorization": "Bearer at-1"}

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
    auth.headers(ORG)
    auth.headers(ORG)
    assert len(post.requests) == 1
    clock[0] += 3600 - 59  # within the last minute of the token's life
    auth.headers(ORG)
    assert len(post.requests) == 2


def test_token_error_is_explained():
    post = FakeTokenEndpoint(400, {"error": "invalid_client", "error_description": "Invalid value for 'client_id'"})
    with pytest.raises(OktaError, match="Invalid value for 'client_id'"):
        PrivateKeyJWTAuth(ORG, "bad", PEM, post=post).headers(ORG)


def test_rejects_non_rsa_keys():
    ec_pem = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    with pytest.raises(OktaError, match="RSA"):
        PrivateKeyJWTAuth(ORG, "0oaSVC", ec_pem)


def test_client_sends_bearer_token():
    seen = []

    fake = FakeOkta({"/api/v1/zones": [{"id": "z"}]})

    class StaticAuth:
        def headers(self, url):
            return {"Authorization": "Bearer at-1"}

        def should_retry(self, resp):
            return False

    fake_auth = StaticAuth()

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
        OktaClient(ORG, "tok", auth=PrivateKeyJWTAuth(ORG, "0oaSVC", PEM, post=FakeTokenEndpoint()))


def test_cli_requires_both_oauth_flags(capsys, monkeypatch):
    monkeypatch.delenv("OKTA_API_TOKEN", raising=False)
    assert cli.main(["--org-url", ORG, "--client-id", "0oaSVC"]) == 2
    assert "go together" in capsys.readouterr().err


def test_dpop_is_detected_and_proofs_follow_rfc_9449():
    post = FakeDPoPTokenEndpoint()
    auth = PrivateKeyJWTAuth(ORG, "0oaSVC", PEM, post=post, now=lambda: 1000.0)
    url = ORG + "/api/v1/groups?limit=200&after=00g2"
    headers = auth.headers(url)

    # 1) no proof -> invalid_dpop_proof, 2) proof without nonce -> use_dpop_nonce, 3) token.
    assert len(post.requests) == 3
    assert len({form["client_assertion"] for form, _ in post.requests}) == 3  # new jti each time
    _, token_claims = _decode_proof(post.requests[2][1]["DPoP"])
    assert token_claims["htm"] == "POST" and token_claims["htu"] == f"{ORG}/oauth2/v1/token"

    assert headers["Authorization"] == "DPoP at-dpop"
    header, claims = _decode_proof(headers["DPoP"])
    assert header["jwk"] == auth.dpop.jwk  # same key for the token and every request
    assert claims["htm"] == "GET"
    assert claims["htu"] == f"{ORG}/api/v1/groups"  # without the query
    assert claims["ath"] == base64.urlsafe_b64encode(hashlib.sha256(b"at-dpop").digest()).rstrip(b"=").decode()
    assert claims["iat"] == 1000 and claims["jti"]
    _, again = _decode_proof(auth.headers(url)["DPoP"])
    assert again["jti"] != claims["jti"]  # a fresh proof per request
    assert len(post.requests) == 3  # token reused


def test_client_retries_once_when_the_api_asks_for_a_dpop_nonce():
    auth = PrivateKeyJWTAuth(ORG, "0oaSVC", PEM, post=FakeDPoPTokenEndpoint())
    fake = FakeOkta({"/api/v1/zones": [{"id": "z"}]})
    seen_nonces = []

    def transport(url, headers):
        _, claims = _decode_proof(headers["DPoP"])
        seen_nonces.append(claims.get("nonce"))
        if claims.get("nonce") != "api-nonce":
            return Response(401, {"www-authenticate": 'DPoP error="use_dpop_nonce"', "dpop-nonce": "api-nonce"}, b"")
        return fake(url, {**headers, "Authorization": "SSWS test-token"})

    client = OktaClient(ORG, auth=auth, transport=transport)
    assert client.get_all("/api/v1/zones") == [{"id": "z"}]
    assert seen_nonces == ["n-1", "api-nonce"]


def test_repeated_nonce_challenge_is_not_retried_forever():
    prover = DPoPProver()
    prover.nonce = "same"
    auth = PrivateKeyJWTAuth(ORG, "0oaSVC", PEM, post=FakeTokenEndpoint(), dpop=prover)
    challenge = Response(401, {"www-authenticate": 'DPoP error="use_dpop_nonce"', "dpop-nonce": "same"}, b"")
    assert auth.should_retry(challenge) is False


def test_unexpected_token_type_is_an_okta_error():
    for bad in (None, 5, "mac"):
        body = {"access_token": "at-1", "token_type": bad, "expires_in": 3600}
        auth = PrivateKeyJWTAuth(ORG, "0oaSVC", PEM, post=FakeTokenEndpoint(body=body))
        if bad is None:  # missing or null means Bearer
            assert auth.headers(ORG) == {"Authorization": "Bearer at-1"}
        else:
            with pytest.raises(OktaError, match="token_type"):
                auth.headers(ORG)


def test_invalid_scope_error_lists_the_scopes_asked_for():
    post = FakeTokenEndpoint(400, {"error": "invalid_scope", "error_description": "The requested scope is invalid."})
    auth = PrivateKeyJWTAuth(ORG, "0oaSVC", PEM, scopes=("okta.groups.read",), post=post)
    with pytest.raises(OktaError, match="Scopes requested: okta.groups.read. Grant them"):
        auth.headers(ORG)


def test_cli_asks_only_for_the_scopes_of_the_chosen_kinds(tmp_path, monkeypatch):
    key = tmp_path / "k.pem"
    key.write_bytes(PEM)
    args = cli.parse_args(["--org-url", ORG, "--client-id", "0oaSVC", "--private-key-file", str(key)])
    client = cli._client_from_args(args, ["network_zones", "hooks"])
    assert client._auth.scopes == "okta.networkZones.read okta.eventHooks.read okta.inlineHooks.read"
