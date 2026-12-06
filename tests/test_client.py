import pytest
from fake_okta import FakeOkta, client_for

from okta_tf_import.client import OktaError, next_link


def test_next_link_picks_next_not_self():
    header = '<https://x/api/v1/groups?after=1>; rel="self", <https://x/api/v1/groups?after=3>; rel="next"'
    assert next_link(header) == "https://x/api/v1/groups?after=3"


def test_next_link_none():
    assert next_link(None) is None
    assert next_link('<https://x/api/v1/groups>; rel="self"') is None


def test_get_all_follows_pagination():
    fake = FakeOkta({"/api/v1/groups": [{"id": str(i)} for i in range(5)]}, page_size=2)
    items = client_for(fake).get_all("/api/v1/groups")
    assert [i["id"] for i in items] == ["0", "1", "2", "3", "4"]
    assert len(fake.calls) == 3


def test_rate_limit_waits_until_reset_then_retries():
    fake = FakeOkta({"/api/v1/zones": [{"id": "z"}]})
    fake.rate_limit_next = 2
    client = client_for(fake)
    assert client.get_all("/api/v1/zones") == [{"id": "z"}]
    # reset header is 1005, "now" is 1000: wait 5 seconds each time
    assert client.sleeps == [5.0, 5.0]


def test_rate_limit_gives_up_eventually():
    fake = FakeOkta({"/api/v1/zones": []})
    fake.rate_limit_next = 99
    with pytest.raises(OktaError, match="Rate limited"):
        client_for(fake).get_all("/api/v1/zones")


def test_error_includes_okta_summary():
    with pytest.raises(OktaError, match="Not found"):
        client_for(FakeOkta({})).get_all("/api/v1/nope")


def test_network_errors_are_retried_then_reported_cleanly():
    import pytest

    from okta_tf_import.client import OktaClient, OktaError, Response

    calls = []

    def flaky(url, headers):
        calls.append(url)
        if len(calls) < 3:
            raise TimeoutError("The handshake operation timed out")
        return Response(200, {}, b"[]")

    sleeps = []
    c = OktaClient("https://x.okta.com", "t", transport=flaky, sleep=sleeps.append, now=lambda: 0.0)
    assert c.get_all("/api/v1/groups") == []
    assert sleeps == [1.0, 2.0]

    def down(url, headers):
        raise OSError("Network is unreachable")

    c = OktaClient("https://x.okta.com", "t", transport=down, sleep=lambda s: None, now=lambda: 0.0)
    with pytest.raises(OktaError, match="Could not reach https://x.okta.com/api/v1/groups: Network is unreachable"):
        c.get_all("/api/v1/groups")


def test_a_body_cut_off_mid_read_is_retried():
    import http.client

    from okta_tf_import.client import OktaClient, Response

    calls = []

    def cut_off(url, headers):
        calls.append(url)
        if len(calls) == 1:
            raise http.client.IncompleteRead(b"[{", 10)
        return Response(200, {}, b"[]")

    c = OktaClient("https://x.okta.com", "t", transport=cut_off, sleep=lambda s: None, now=lambda: 0.0)
    assert c.get_all("/api/v1/groups") == []
    assert len(calls) == 2


def test_the_nonce_retry_is_covered_by_network_retries():
    from okta_tf_import.client import OktaClient, Response

    calls = []

    class NonceAuth:
        def headers(self, url):
            return {"Authorization": "DPoP t"}

        def should_retry(self, resp):
            return resp.status == 401

    def transport(url, headers):
        calls.append(url)
        if len(calls) == 1:
            return Response(401, {}, b"{}")
        if len(calls) == 2:
            raise ConnectionResetError("reset by peer")
        return Response(200, {}, b"[]")

    c = OktaClient("https://x.okta.com", auth=NonceAuth(), transport=transport, sleep=lambda s: None, now=lambda: 0.0)
    assert c.get_all("/api/v1/groups") == []
