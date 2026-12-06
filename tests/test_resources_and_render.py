import json

from fake_okta import ORG, SAMPLE_ORG, FakeOkta, client_for

from okta_tf_import import cli
from okta_tf_import.naming import Namer, slug
from okta_tf_import.render import import_blocks, provider_block
from okta_tf_import.resources import COLLECTORS, KIND_SCOPES, OPT_IN, Found, scopes_for


def collect(kind):
    return COLLECTORS[kind](client_for(FakeOkta(SAMPLE_ORG)))


def test_slug():
    assert slug("IT - Admins") == "it_admins"
    assert slug("Café Wi-Fi") == "cafe_wi_fi"
    assert slug("2FA Users") == "_2fa_users"
    assert slug("!!!") == "unnamed"


def test_namer_dedupes_per_type():
    n = Namer()
    assert n.name("okta_group", "Engineering") == "engineering"
    assert n.name("okta_group", "engineering") == "engineering_2"
    assert n.name("okta_app_oauth", "Engineering") == "engineering"


def test_groups_skip_builtin_and_app_groups():
    found, skipped = collect("groups")
    assert {f.import_id for f in found} == {"00g2", "00g3", "00g5"}
    assert {s.label for s in skipped} == {"Everyone", "AD Domain Users"}


def test_apps_map_sign_on_modes():
    found, skipped = collect("apps")
    assert {(f.tf_type, f.import_id) for f in found} == {
        ("okta_app_oauth", "0oa2"),
        ("okta_app_saml", "0oa3"),
        ("okta_app_swa", "0oa4"),
        ("okta_app_three_field", "0oa5"),
        ("okta_app_bookmark", "0oa6"),
        ("okta_app_saml", "0oaA"),  # Org2Org is a real, configurable app
        ("okta_app_oauth", "0oaB"),
    }
    reasons = {s.label: s.reason for s in skipped}
    assert reasons["Okta Workflows"] == "built-in Okta app"
    assert reasons["Okta Access Certification Reviews"] == "built-in Okta app"
    assert reasons["Okta Admin Console"] == "built-in Okta app"
    assert "WS_FEDERATION" in reasons["Microsoft Office 365"]


def test_app_group_assignments_only_for_apps_with_groups():
    found, _ = collect("app_group_assignments")
    assert {f.import_id for f in found} == {"0oa2", "0oa3", "0oa6"}


def test_policies_skip_system_defaults():
    found, skipped = collect("policies")
    assert {(f.tf_type, f.import_id) for f in found} == {
        ("okta_policy_signon", "00p2"),
        ("okta_policy_mfa", "00p4"),
        ("okta_app_signon_policy", "rst1"),
        ("okta_policy_profile_enrollment", "rstP1"),
        ("okta_policy_profile_enrollment_apps", "rstP1"),  # the policy has apps
    }
    reasons = {s.label: s.reason for s in skipped}
    assert reasons["Okta Admin Console"] == "sign-in policy for a built-in Okta app"
    assert "can't be deactivated" in reasons["Okta Account Management Policy"]
    assert reasons["Idp Discovery Policy"] == "system default IDP_DISCOVERY policy"
    assert len(skipped) == 7


def test_policy_rules_keep_custom_rules_even_on_default_policies():
    found, skipped = collect("policy_rules")
    assert {(f.tf_type, f.import_id) for f in found} == {
        ("okta_policy_rule_signon", "00p1/0pr11"),  # custom rule on the default policy
        ("okta_policy_rule_signon", "00p2/0pr20"),
        ("okta_policy_rule_mfa", "00p4/0pr40"),
        ("okta_app_signon_policy_rule", "rst1/rul11"),
        # Sign-up policies keep all their settings in their one (system) rule.
        ("okta_policy_rule_profile_enrollment", "rstP0/rulP0"),
        ("okta_policy_rule_profile_enrollment", "rstP1/rulP1"),
        ("okta_policy_rule_idp_discovery", "00pI/0prI1"),
    }
    reasons = {s.label: s.reason for s in skipped}
    assert reasons["Default Policy - Default Rule"] == "system default rule"
    assert reasons["Okta Admin Console - Admin App Policy"] == "rule on an Okta-managed policy"
    assert reasons["Okta Account Management Policy - Password Expiry Rule"] == "rule on an Okta-managed policy"


def test_auth_server_children():
    scopes, sskip = collect("auth_server_scopes")
    assert [(s.tf_type, s.import_id) for s in scopes] == [("okta_auth_server_scope", "aus2/scp3")]
    assert len(sskip) == 2
    claims, _ = collect("auth_server_claims")
    assert [c.import_id for c in claims] == ["aus2/ocl2"]
    pols, _ = collect("auth_server_policies")
    assert {(p.tf_type, p.import_id) for p in pols} == {
        ("okta_auth_server_policy", "aus2/00pA"),
        ("okta_auth_server_policy_rule", "aus2/00pA/0prA"),
    }


def test_zones_and_auth_servers():
    zones, zskip = collect("network_zones")
    assert [z.import_id for z in zones] == ["nzo2"] and len(zskip) == 1
    servers, _ = collect("auth_servers")
    assert {(s.tf_type, s.import_id) for s in servers} == {
        ("okta_auth_server_default", "aus1"),
        ("okta_auth_server", "aus2"),
    }


def test_import_blocks_are_sorted_named_and_escaped():
    out = import_blocks(
        [
            Found("okta_group", "00g2", "Engineering"),
            Found("okta_group", "00g5", "engineering"),
            Found("okta_app_saml", "0oa3", 'Slack "Prod"'),
        ]
    )
    assert out.index("okta_app_saml.slack_prod") < out.index("okta_group.engineering")
    assert "to = okta_group.engineering\n" in out
    assert "to = okta_group.engineering_2\n" in out
    assert 'id = "0oa3"' in out


def test_provider_block_splits_org_url():
    out = provider_block("https://dev-123456.okta.com")
    assert 'org_name = "dev-123456"' in out
    assert 'base_url = "okta.com"' in out
    assert "api_token" not in out  # token comes from the environment


def test_cli_end_to_end(tmp_path, capsys):
    out_file = tmp_path / "imports.tf"
    prov_file = tmp_path / "provider.tf"
    code = cli.main(
        [
            "--org-url",
            ORG,
            "--out",
            str(out_file),
            "--provider-file",
            str(prov_file),
            "--include",
            "groups,group_rules,apps,app_group_assignments,policies,network_zones",
        ],
        client=client_for(FakeOkta(SAMPLE_ORG)),
    )
    assert code == 0
    text = out_file.read_text()
    assert text.count("import {") == 3 + 1 + 7 + 3 + 5 + 1  # groups, rules, apps, assignments, policies, zones
    assert "okta_auth_server" not in text
    assert prov_file.exists()
    err = capsys.readouterr().err
    assert "skipped group 'Everyone'" in err


def test_cli_rejects_unknown_kind(tmp_path):
    try:
        cli.main(["--org-url", ORG, "--include", "devices"], client=client_for(FakeOkta(SAMPLE_ORG)))
    except SystemExit as e:
        assert "Unknown kind" in str(e)
    else:
        raise AssertionError("expected SystemExit")


def test_cli_requires_token(monkeypatch, capsys):
    monkeypatch.delenv("OKTA_API_TOKEN", raising=False)
    assert cli.main(["--org-url", ORG]) == 2
    assert "OKTA_API_TOKEN" in capsys.readouterr().err


def test_label_with_newline_stays_one_comment_line():
    out = import_blocks([Found("okta_group", "00g9", "Line one\nimport {")])
    assert "# Line one import {\nimport {" in out


def test_read_only_admin_cannot_see_built_in_apps_but_policies_are_still_skipped():
    """Real-org behavior: a READ_ONLY_ADMIN service app gets no built-in apps in
    /api/v1/apps and a 403 for each one, yet their sign-in policies are listed."""
    data = dict(SAMPLE_ORG)
    data["/api/v1/apps"] = [a for a in SAMPLE_ORG["/api/v1/apps"] if a["id"] != "0oa1"]
    fake = FakeOkta(data)
    fake.forbidden.add("/api/v1/apps/0oa1")
    found, skipped = COLLECTORS["policies"](client_for(fake))
    assert "rst2" not in {f.import_id for f in found}
    assert {s.label: s.reason for s in skipped}["Okta Admin Console"] == "sign-in policy for a built-in Okta app"


def test_users_and_memberships():
    users, _ = collect("users")
    assert [(u.tf_type, u.import_id, u.label) for u in users] == [
        ("okta_user", "00u1", "ada@example.com"),
        ("okta_user", "00u2", "grace@example.com"),
    ]
    found, skipped = collect("group_memberships")
    # 00g2 is filled by a group rule, 00g5 is empty, Everyone/AD groups aren't Okta groups.
    assert [(f.tf_type, f.import_id) for f in found] == [("okta_group_memberships", "00g3/true")]
    assert [(s.label, s.reason) for s in skipped] == [
        ("Engineering", "members are assigned by group rule 'Engineering by department'")
    ]


def test_authenticators_and_identity_providers():
    auths, _ = collect("authenticators")
    assert {a.import_id for a in auths} == {"aut1", "aut2"}
    found, skipped = collect("identity_providers")
    assert {(f.tf_type, f.import_id) for f in found} == {
        ("okta_idp_oidc", "0oa10"),
        ("okta_idp_saml", "0oa11"),
        ("okta_idp_social", "0oa12"),
        ("okta_idp_social", "0oa13"),
        ("okta_idp_saml_key", "key-1"),
    }
    assert {s.label for s in skipped} == {"Smart Card", "Persona"}


def test_users_and_memberships_are_opt_in(tmp_path, capsys):
    out_file = tmp_path / "imports.tf"
    assert cli.main(["--org-url", ORG, "--out", str(out_file)], client=client_for(FakeOkta(SAMPLE_ORG))) == 0
    text = out_file.read_text()
    assert "okta_user." not in text and "okta_group_memberships." not in text
    assert "okta_authenticator." in text and "okta_idp_saml." in text
    assert cli.main(["--list-kinds"]) == 0
    assert "users (only with --include)" in capsys.readouterr().out
    assert (
        cli.main(
            ["--org-url", ORG, "--out", str(out_file), "--include", "users,group_memberships"],
            client=client_for(FakeOkta(SAMPLE_ORG)),
        )
        == 0
    )
    text = out_file.read_text()
    assert text.count("okta_user.") == 2 and 'id = "00g3/true"' in text


def test_admin_roles():
    found, skipped = collect("admin_roles")
    assert {(f.tf_type, f.import_id) for f in found} == {
        ("okta_group_role", "00g3/JBCU1"),
        ("okta_user_admin_roles", "00u1"),  # grace's roles all come from groups
        ("okta_app_oauth_role_assignment", "0oaB/ra1"),  # only the service app is asked
        ("okta_admin_role_custom", "cr0A1"),  # from the second page of /iam/roles
        ("okta_resource_set", "iamA"),
        ("okta_admin_role_custom_assignments", "iamA/cr0A1"),
    }
    assert {(s.kind, s.label) for s in skipped} == {
        ("admin role", "Engineering - Group viewer"),
        ("custom role", "Workflows Administrator"),
        ("resource set", "Workflows Resource Set"),
    }
    labels = {f.import_id: f.label for f in found}
    assert labels["iamA/cr0A1"] == "Engineering groups - Group viewer"
    assert labels["00u1"] == "ada@example.com"


def test_schema_properties():
    found, skipped = collect("schema_properties")
    assert {(f.tf_type, f.import_id) for f in found} == {
        ("okta_user_schema_property", "costCenter"),  # default user type: just the name
        ("okta_user_schema_property", "oty2.agency"),  # other user types: <type id>.<name>
        ("okta_group_schema_property", "ownerTeam"),
        ("okta_app_user_schema_property", "0oa3/slackTeam"),
        ("okta_app_user_schema_property", "0oa7/immutableId"),
    }
    assert skipped == []


def test_schema_properties_report_what_a_read_only_admin_cannot_see():
    fake = FakeOkta(SAMPLE_ORG)
    fake.forbidden |= {
        "/api/v1/meta/types/user",
        "/api/v1/meta/schemas/user/default",
        "/api/v1/meta/schemas/group/default",
    }
    found, skipped = COLLECTORS["schema_properties"](client_for(fake))
    assert [f.import_id for f in found] == ["0oa3/slackTeam", "0oa7/immutableId"]
    assert {s.label for s in skipped} == {"other user types", "user profile", "group profile"}


def test_default_user_schema_is_still_read_when_user_types_cannot_be_listed():
    data = dict(SAMPLE_ORG)
    data["/api/v1/meta/schemas/user/default"] = SAMPLE_ORG["/api/v1/meta/schemas/user/osc1"]
    fake = FakeOkta(data)
    fake.forbidden.add("/api/v1/meta/types/user")
    found, skipped = COLLECTORS["schema_properties"](client_for(fake))
    assert "costCenter" in {f.import_id for f in found}
    assert [s.label for s in skipped] == ["other user types"]


def test_profile_mappings_use_display_names_and_skip_built_in_apps():
    found, skipped = collect("profile_mappings")
    assert [(f.import_id, f.label) for f in found] == [
        ("prm1", "Okta user to Slack"),
        ("prm2", "Partner OIDC to Okta user"),  # IdPs show up as "appuser" too
    ]
    assert [s.reason for s in skipped] == ["mapping for a built-in Okta app"]


def test_device_assurance():
    found, skipped = collect("device_assurance")
    assert {(f.tf_type, f.import_id) for f in found} == {
        ("okta_policy_device_assurance_macos", "dae1"),
        ("okta_policy_device_assurance_windows", "dae2"),
    }
    assert [s.label for s in skipped] == ["Future platform"]


def test_a_kind_this_admin_cannot_read_is_skipped_not_fatal(tmp_path, capsys):
    fake = FakeOkta(SAMPLE_ORG)
    fake.forbidden.add("/api/v1/groups/00g2/roles")
    out_file = tmp_path / "imports.tf"
    code = cli.main(
        ["--org-url", ORG, "--out", str(out_file), "--include", "groups,admin_roles"], client=client_for(fake)
    )
    assert code == 0
    assert out_file.read_text().count("import {") == 3
    assert "admin_roles: not allowed to read" in capsys.readouterr().err


def test_cli_leaves_out_objects_already_in_state(tmp_path, capsys):
    state = tmp_path / "terraform.tfstate"
    state.write_text(
        json.dumps(
            {
                "version": 4,
                "resources": [
                    {"mode": "managed", "type": "okta_group", "instances": [{"attributes": {"id": "00g2"}}]},
                    {
                        "mode": "managed",
                        "type": "okta_policy_rule_signon",
                        "instances": [{"attributes": {"id": "0pr20", "policy_id": "00p2"}}],
                    },
                    {"mode": "data", "type": "okta_group", "instances": [{"attributes": {"id": "00g3"}}]},
                ],
            }
        )
    )
    out_file = tmp_path / "imports.tf"
    args = ["--org-url", ORG, "--out", str(out_file), "--include", "groups,policy_rules", "--state", str(state)]
    assert cli.main(args, client=client_for(FakeOkta(SAMPLE_ORG))) == 0
    text = out_file.read_text()
    assert 'id = "00g2"' not in text and 'id = "00g3"' in text  # data sources don't count
    assert 'id = "00p2/0pr20"' not in text and 'id = "00p1/0pr11"' in text
    assert "2 already in" in capsys.readouterr().err


def test_app_api_scopes_only_for_oauth_apps_with_grants():
    found, _ = collect("app_api_scopes")
    assert [(f.tf_type, f.import_id) for f in found] == [("okta_app_oauth_api_scope", "0oaB")]


def test_app_users_are_direct_assignments_only_and_opt_in():
    found, _ = collect("app_users")
    assert [(f.import_id, f.label) for f in found] == [("0oa2/00u1", "Internal Portal - ada@example.com")]
    assert "app_users" in OPT_IN


def test_user_types_and_linked_objects():
    types, _ = collect("user_types")
    assert [(t.tf_type, t.import_id, t.label) for t in types] == [("okta_user_type", "oty2", "Contractor")]
    links, _ = collect("linked_objects")
    assert [(f.tf_type, f.import_id, f.label) for f in links] == [
        ("okta_link_definition", "manager", "Manager / Reports")
    ]


def test_org_level_objects():
    got = {}
    skipped = []
    for kind in (
        "trusted_origins",
        "hooks",
        "log_streams",
        "behaviors",
        "brands",
        "sms_templates",
        "email_servers",
        "captchas",
        "org_settings",
    ):
        f, s = collect(kind)
        got.update({(x.tf_type, x.import_id): x.label for x in f})
        skipped += s
    assert got == {
        ("okta_trusted_origin", "tos1"): "Intranet",
        ("okta_event_hook", "who1"): "User created to SIEM",
        ("okta_inline_hook", "cal1"): "Token enrichment",
        ("okta_log_stream", "0oxL"): "Splunk",
        ("okta_behavior_anomalous_location", "bhv1"): "New Country",
        ("okta_behavior", "bhv3"): "New Geo-Location",
        ("okta_brand", "bnd1"): "Example Co",
        ("okta_theme", "bnd1/the1"): "Example Co theme",
        ("okta_email_customization", "oel1/bnd1/UserActivation"): "Example Co - UserActivation (en)",
        ("okta_domain", "OcD1"): "login.example.com",
        ("okta_email_domain", "OeD1"): "mail.example.com",
        ("okta_template_sms", "cstm1"): "Branded code",
        ("okta_email_smtp_server", "ems1"): "Corporate relay",
        ("okta_captcha", "cap1"): "hCaptcha",
        ("okta_captcha_org_wide_settings", "_"): "org-wide CAPTCHA",
        ("okta_org_configuration", "_"): "org configuration",
        ("okta_threat_insight_settings", "_"): "ThreatInsight",
        ("okta_rate_limiting", "."): "rate limiting",
    }
    assert {(s.kind, s.label) for s in skipped} == {
        ("behavior", "New ASN"),
        ("domain", "dev-123456.okta.com"),
        ("SMS template", "Default"),
    }


def test_org_settings_a_token_cannot_read_are_skipped():
    fake = FakeOkta(SAMPLE_ORG)
    fake.forbidden.add("/api/v1/threats/configuration")
    found, skipped = COLLECTORS["org_settings"](client_for(fake))
    assert "okta_threat_insight_settings" not in {f.tf_type for f in found}
    assert [(s.label, s.reason) for s in skipped] == [("ThreatInsight", "not allowed to read it (HTTP 403)")]


def test_no_org_wide_captcha_when_none_is_set():
    data = {**SAMPLE_ORG, "/api/v1/org/captcha": {}}
    found, _ = COLLECTORS["captchas"](client_for(FakeOkta(data)))
    assert [f.tf_type for f in found] == ["okta_captcha"]


def test_every_kind_has_scopes_and_oauth_asks_only_for_the_chosen_kinds():
    assert set(KIND_SCOPES) == set(COLLECTORS)
    assert scopes_for(["groups", "group_rules", "brands"]) == (
        "okta.groups.read",
        "okta.brands.read",
        "okta.templates.read",
        "okta.domains.read",
        "okta.emailDomains.read",
    )


def test_email_servers_come_wrapped_or_bare():
    for body in ({"email-servers": [{"id": "ems1", "alias": "Relay"}]}, [{"id": "ems1", "alias": "Relay"}]):
        found, _ = COLLECTORS["email_servers"](client_for(FakeOkta({**SAMPLE_ORG, "/api/v1/email-servers": body})))
        assert [(f.tf_type, f.import_id, f.label) for f in found] == [("okta_email_smtp_server", "ems1", "Relay")]
    empty, _ = COLLECTORS["email_servers"](
        client_for(FakeOkta({**SAMPLE_ORG, "/api/v1/email-servers": {"email-servers": []}}))
    )
    assert empty == []
