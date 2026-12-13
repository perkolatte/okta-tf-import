import json

from fake_okta import ORG, SAMPLE_OIG, SAMPLE_ORG, FakeOkta, client_for

from okta_tf_import import cli
from okta_tf_import.resources import COLLECTORS, Found, scopes_for

OIG_KINDS = ["access_certifications", "collections", "entitlements", "access_requests"]


def _found(kind, data):
    found, skipped = COLLECTORS[kind](client_for(FakeOkta(data)))
    return [(f.tf_type, f.import_id, f.label) for f in found], skipped


def test_governance_objects():
    data = {**SAMPLE_ORG, **SAMPLE_OIG}
    found, skipped = _found("access_certifications", data)
    assert found == [("okta_campaign", "icis1", "Quarterly Slack review")]
    assert [s.label for s in skipped] == ["Q3 Slack review"]
    assert _found("collections", data)[0] == [("okta_collection", "0cl1", "Engineering starter kit")]
    assert _found("entitlements", data)[0] == [
        ("okta_entitlement_bundle", "enb1", "Slack admins"),
        ("okta_entitlement", "esp1", "Slack - Workspace role"),
        ("okta_entitlement", "esp2", "Slack - Channel access"),  # second page via _links.next
    ]
    assert _found("access_requests", data)[0] == [
        ("okta_request_setting_organization", "default", "org access request settings"),
        ("okta_request_setting_resource", "0oa3", "Slack"),
        ("okta_request_conditions", "0oa3", "Slack"),
        ("okta_request_sequence", "0oa3/rsq1", "Slack - Manager then IT"),
    ]


def test_an_org_without_governance_skips_those_kinds(tmp_path, capsys):
    out = tmp_path / "imports.tf"
    args = ["--org-url", ORG, "--out", str(out), "--include", "groups," + ",".join(OIG_KINDS)]
    assert cli.main(args, client=client_for(FakeOkta(SAMPLE_ORG))) == 0
    assert out.read_text().count("import {") == 3  # just the groups
    err = capsys.readouterr().err
    for kind in OIG_KINDS:
        assert f"{kind}: not available in this org" in err


def _state(tmp_path):
    path = tmp_path / "state.json"
    path.write_text(json.dumps({"version": 4, "resources": []}))
    return str(path)


def test_check_json(tmp_path, capsys):
    args = ["--org-url", ORG, "--include", "network_zones", "--state", _state(tmp_path), "--check", "--json"]
    assert cli.main(args, client=client_for(FakeOkta(SAMPLE_ORG))) == cli.EXIT_UNMANAGED
    report = json.loads(capsys.readouterr().out)
    assert report["unmanaged"] == 1
    assert report["objects"] == [
        {"type": "okta_network_zone", "id": "nzo2", "label": "Office IPs", "kind": "network_zones"}
    ]


def test_check_json_when_clean_is_still_json(tmp_path, capsys):
    args = ["--org-url", ORG, "--include", "groups", "--id", "none", "--state", _state(tmp_path), "--check", "--json"]
    assert cli.main(args, client=client_for(FakeOkta(SAMPLE_ORG))) == 0
    assert json.loads(capsys.readouterr().out)["objects"] == []


def test_json_needs_check():
    assert cli.main(["--org-url", ORG, "--json"], client=client_for(FakeOkta(SAMPLE_ORG))) == 2


def test_id_filter_matches_whole_or_part_of_nested_ids():
    found = [
        Found("okta_group", "00g2", "Engineering"),
        Found("okta_policy_rule_signon", "00p1/0pr11", "Default Policy - Block"),
        Found("okta_policy_rule_signon", "00p2/0pr20", "Contractors - MFA"),
    ]
    assert [f.import_id for f in cli.filter_by_name(found, None, None, ["00p1"])] == ["00p1/0pr11"]
    assert [f.import_id for f in cli.filter_by_name(found, None, None, ["00g*", "*/0pr20"])] == ["00g2", "00p2/0pr20"]


def test_governance_kinds_and_scopes_are_opt_in():
    default = cli._kinds(None, None)
    assert not set(OIG_KINDS) & set(default)
    assert not [s for s in scopes_for(default) if s.startswith("okta.governance.")]
