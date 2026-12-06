import json

import pytest

from okta_tf_import.client import OktaError
from okta_tf_import.resources import Found
from okta_tf_import.state import is_managed, load_state


def write(tmp_path, data):
    path = tmp_path / "state.json"
    path.write_text(json.dumps(data))
    return str(path)


RAW = {
    "version": 4,
    "resources": [
        {"mode": "managed", "type": "okta_group_memberships", "instances": [{"attributes": {"id": "00g3"}}]},
        {
            "mode": "managed",
            "type": "okta_auth_server_policy_rule",
            "instances": [{"attributes": {"id": "0prA", "auth_server_id": "aus2", "policy_id": "00pA"}}],
        },
        {
            "mode": "managed",
            "type": "okta_app_user_schema_property",
            # `title` happens to equal another app's ID: only *_id attributes count as parents.
            "instances": [{"attributes": {"id": "team", "app_id": "0oa3", "index": "team", "title": "0oa4"}}],
        },
        {
            "mode": "managed",
            "type": "okta_user_schema_property",
            "instances": [
                {"attributes": {"id": "costCenter", "user_type": "default"}},
                {"attributes": {"id": "agency", "user_type": "oty2"}},
            ],
        },
        {
            "mode": "managed",
            "type": "okta_admin_role_custom_assignments",
            "instances": [{"attributes": {"id": "iamA/cr0A1", "resource_set_id": "iamA"}}],
        },
    ],
}


@pytest.mark.parametrize(
    ("found", "managed"),
    [
        (Found("okta_group_memberships", "00g3/true", ""), True),
        (Found("okta_auth_server_policy_rule", "aus2/00pA/0prA", ""), True),
        (Found("okta_auth_server_policy_rule", "aus9/00pA/0prA", ""), False),  # parent must match too
        (Found("okta_app_user_schema_property", "0oa3/team", ""), True),
        (Found("okta_app_user_schema_property", "0oa4/team", ""), False),  # same name, other app
        (Found("okta_user_schema_property", "costCenter", ""), True),
        (Found("okta_user_schema_property", "oty2.agency", ""), True),
        (Found("okta_user_schema_property", "agency", ""), False),  # default type isn't managed
        (Found("okta_admin_role_custom_assignments", "iamA/cr0A1", ""), True),  # ID kept whole
        (Found("okta_group", "00g3", ""), False),  # other type
    ],
)
def test_matching(tmp_path, found, managed):
    assert is_managed(found, load_state(write(tmp_path, RAW))) is managed


def test_reads_terraform_show_json_including_child_modules(tmp_path):
    show = {
        "format_version": "1.0",
        "values": {
            "root_module": {
                "resources": [{"mode": "managed", "type": "okta_group", "values": {"id": "00g2"}}],
                "child_modules": [
                    {"resources": [{"mode": "managed", "type": "okta_network_zone", "values": {"id": "nzo2"}}]}
                ],
            }
        },
    }
    index = load_state(write(tmp_path, show))
    assert is_managed(Found("okta_group", "00g2", ""), index)
    assert is_managed(Found("okta_network_zone", "nzo2", ""), index)


def test_reads_the_prior_state_of_a_plan(tmp_path):
    plan = {
        "format_version": "1.2",
        "prior_state": {
            "format_version": "1.0",
            "values": {
                "root_module": {"resources": [{"mode": "managed", "type": "okta_group", "values": {"id": "00g2"}}]}
            },
        },
        "planned_values": {},
    }
    assert is_managed(Found("okta_group", "00g2", ""), load_state(write(tmp_path, plan)))


def test_non_ascii_state_is_read_as_utf8(tmp_path):
    path = tmp_path / "state.json"
    state = {
        "version": 4,
        "resources": [
            {"mode": "managed", "type": "okta_group", "instances": [{"attributes": {"id": "00g2", "name": "東京"}}]}
        ],
    }
    path.write_bytes(json.dumps(state, ensure_ascii=False).encode("utf-8"))
    assert is_managed(Found("okta_group", "00g2", ""), load_state(str(path)))


def test_rejects_files_that_are_not_state(tmp_path):
    with pytest.raises(OktaError, match="not Terraform state"):
        load_state(write(tmp_path, {"hello": "world"}))
    with pytest.raises(OktaError, match="Could not read"):
        load_state(str(tmp_path / "missing.json"))


def test_org_wide_settings_and_email_customizations(tmp_path):
    def res(tf_type, attrs):
        return {"mode": "managed", "type": tf_type, "instances": [{"attributes": attrs}]}

    index = load_state(
        write(
            tmp_path,
            {
                "version": 4,
                "resources": [
                    # The provider stores its own ID for singletons, not the "." or "_" they import with.
                    res("okta_rate_limiting", {"id": "rate_limiting"}),
                    res(
                        "okta_email_customization",
                        {"id": "oel1", "brand_id": "bnd1", "template_name": "UserActivation"},
                    ),
                ],
            },
        )
    )
    assert is_managed(Found("okta_rate_limiting", ".", "rate limiting"), index)
    assert not is_managed(Found("okta_threat_insight_settings", "_", "ThreatInsight"), index)
    assert is_managed(Found("okta_email_customization", "oel1/bnd1/UserActivation", ""), index)
    assert not is_managed(Found("okta_email_customization", "oel1/bnd1/ForgotPassword", ""), index)


def test_a_behavior_managed_as_the_deprecated_okta_behavior_is_recognized(tmp_path):
    state = {
        "version": 4,
        "resources": [
            {"mode": "managed", "type": "okta_behavior", "instances": [{"attributes": {"id": "bhv1"}}]},
        ],
    }
    index = load_state(write(tmp_path, state))
    assert is_managed(Found("okta_behavior_anomalous_location", "bhv1", "New City"), index)
    assert not is_managed(Found("okta_behavior_velocity", "bhv2", "Velocity"), index)
