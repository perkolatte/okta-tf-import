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
