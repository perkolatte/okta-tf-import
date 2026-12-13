import json

from fake_okta import ORG, SAMPLE_OIG, SAMPLE_ORG, FakeOkta, client_for

from okta_tf_import import cli
from okta_tf_import.fixup import fix_file, parse, render
from okta_tf_import.resources import COLLECTORS, KIND_TYPES, TYPE_KIND, Found

FEATURE_OFF = (401, {"errorCode": "E0000015", "errorSummary": "You do not have permission to access the feature"})


def test_group_owners():
    found, _ = COLLECTORS["group_owners"](client_for(FakeOkta(SAMPLE_ORG)))
    assert [(f.tf_type, f.import_id, f.label) for f in found] == [
        ("okta_group_owner", "00g2/00u1", "Engineering - Ada Lovelace"),
        ("okta_group_owner", "00g5/00g3", "engineering - IT - Admins"),
    ]


def test_a_feature_the_org_lacks_skips_the_kind_not_the_run(tmp_path, capsys):
    fake = FakeOkta(SAMPLE_ORG)
    fake.errors["/api/v1/groups/00g2/owners"] = FEATURE_OFF
    out = tmp_path / "imports.tf"
    code = cli.main(["--org-url", ORG, "--out", str(out), "--include", "groups,group_owners"], client=client_for(fake))
    assert code == 0
    assert out.read_text().count("import {") == 3
    assert "group_owners: not available in this org" in capsys.readouterr().err


def test_every_type_maps_to_its_kind():
    assert set(KIND_TYPES) == set(COLLECTORS)
    client = client_for(FakeOkta({**SAMPLE_ORG, **SAMPLE_OIG}))
    for kind, collect in COLLECTORS.items():
        for f in collect(client)[0]:
            assert TYPE_KIND[f.tf_type] == kind, f


def _state(tmp_path, resources):
    path = tmp_path / "state.json"
    path.write_text(json.dumps({"version": 4, "resources": resources}))
    return str(path)


def test_check_lists_unmanaged_objects_and_writes_nothing(tmp_path, capsys):
    state = _state(
        tmp_path,
        [{"mode": "managed", "type": "okta_network_zone", "instances": [{"attributes": {"id": "nzo2"}}]}],
    )
    out = tmp_path / "imports.tf"
    args = ["--org-url", ORG, "--out", str(out), "--include", "network_zones,groups", "--state", state, "--check"]
    code = cli.main(args, client=client_for(FakeOkta(SAMPLE_ORG)))
    assert code == cli.EXIT_UNMANAGED
    assert not out.exists()
    printed = capsys.readouterr().out
    assert "3 objects in Okta aren't managed by Terraform" in printed
    assert "okta_group  Engineering  (00g2)" in printed
    assert "nzo2" not in printed


def test_check_passes_when_everything_is_managed(tmp_path):
    state = _state(
        tmp_path,
        [{"mode": "managed", "type": "okta_network_zone", "instances": [{"attributes": {"id": "nzo2"}}]}],
    )
    args = ["--org-url", ORG, "--include", "network_zones", "--state", state, "--check", "--out", str(tmp_path / "x")]
    assert cli.main(args, client=client_for(FakeOkta(SAMPLE_ORG))) == 0


def test_check_needs_state(capsys):
    assert cli.main(["--org-url", ORG, "--check"], client=client_for(FakeOkta(SAMPLE_ORG))) == 2


GENERATED = """# __generated__ by Terraform
# Please review these resources and move them into your main configuration files.

# __generated__ by Terraform from "00g2"
resource "okta_group" "engineering" {
  name = "Engineering"
}

# __generated__ by Terraform from "aut1"
resource "okta_authenticator" "password" {
  key  = "okta_password"
  name = "Password"
}

# __generated__ by Terraform from "iamA"
resource "okta_resource_set" "engineering_groups" {
  label         = "Engineering groups"
  resources     = null
  resources_orn = null
}

# __generated__ by Terraform from "0oa10"
resource "okta_idp_oidc" "partner_oidc" {
  client_id                = "abc"
  client_secret            = null # sensitive
  client_secret_wo         = null # sensitive
  name                     = "Partner OIDC"
}
"""

RS_RESOURCES = {
    "/api/v1/iam/resource-sets/iamA/resources": {
        "resources": [
            {"orn": "orn:okta:directory:00o1:groups:00g2", "_links": {"self": {"href": ORG + "/api/v1/groups/00g2"}}},
        ],
        "_links": {},
    }
}


def test_fix_generated_applies_every_fix_and_is_idempotent(tmp_path):
    path = tmp_path / "generated.tf"
    path.write_text(GENERATED)
    client = client_for(FakeOkta(RS_RESOURCES))
    done, _ = fix_file(path, client)
    text = path.read_text()
    assert len(done) == 3
    assert (
        'resource "okta_authenticator" "password" {\n  lifecycle {\n'
        "    ignore_changes = [legacy_ignore_name, provider_hostname, provider_user_name_template]\n  }" in text
    )
    assert f'  resources     = ["{ORG}/api/v1/groups/00g2"]' in text
    assert "  resources_orn = null" in text
    assert "  client_secret            = var.idp_oidc_partner_oidc_client_secret\n" in text
    assert 'variable "idp_oidc_partner_oidc_client_secret" {' in text and "sensitive   = true" in text
    assert text.startswith("# __generated__ by Terraform\n# Please review")
    assert '# __generated__ by Terraform from "00g2"\nresource "okta_group" "engineering" {' in text

    again, _ = fix_file(path, client)
    assert again == []
    assert path.read_text() == text


def test_resource_set_falls_back_to_orns_when_a_resource_has_no_link(tmp_path):
    path = tmp_path / "generated.tf"
    path.write_text(GENERATED)
    data = {
        "/api/v1/iam/resource-sets/iamA/resources": {
            "resources": [{"orn": "orn:okta:workflow:00o1:flows"}, {"orn": "orn:okta:directory:00o1:users"}],
            "_links": {},
        }
    }
    fix_file(path, client_for(FakeOkta(data)))
    text = path.read_text()
    assert '  resources_orn = ["orn:okta:directory:00o1:users", "orn:okta:workflow:00o1:flows"]' in text
    assert "  resources     = null" in text


def test_without_a_client_resource_sets_are_left_and_reported(tmp_path):
    path = tmp_path / "generated.tf"
    path.write_text(GENERATED)
    done, _ = fix_file(path, None)
    assert any("resources left empty" in d for d in done)
    assert "resources     = null" in path.read_text()


def test_split_writes_one_file_per_kind_and_removes_the_original(tmp_path):
    path = tmp_path / "generated.tf"
    path.write_text(GENERATED)
    done, written = fix_file(path, client_for(FakeOkta(RS_RESOURCES)), split=True)
    assert not path.exists()
    assert sorted(p.name for p in written) == [
        "generated_admin_roles.tf",
        "generated_authenticators.tf",
        "generated_groups.tf",
        "generated_identity_providers.tf",
        "generated_variables.tf",
    ]
    assert 'resource "okta_group" "engineering"' in (tmp_path / "generated_groups.tf").read_text()
    # Every block lands in exactly one file.
    blocks = [b for p in written for b in parse(p.read_text())[1]]
    assert len(blocks) == 5


def test_split_refuses_to_overwrite(tmp_path):
    path = tmp_path / "generated.tf"
    path.write_text(GENERATED)
    (tmp_path / "generated_groups.tf").write_text("# mine\n")
    try:
        fix_file(path, None, split=True)
    except Exception as e:
        assert "already exist" in str(e)
    else:
        raise AssertionError("expected an error")
    assert path.read_text() == GENERATED


def test_parse_and_render_round_trip():
    preamble, blocks = parse(GENERATED)
    assert render(preamble, blocks) == GENERATED


def test_fix_generated_cli(tmp_path, capsys):
    path = tmp_path / "generated.tf"
    path.write_text(GENERATED)
    code = cli.main(["--fix-generated", str(path)])
    assert code == 0
    err = capsys.readouterr().err
    assert "Fixed" in err and "TF_VAR_" in err


def test_resource_set_id_comes_from_import_blocks_when_terraform_leaves_it_out(tmp_path):
    # Terraform omits "from <id>" for resources whose generated config doesn't validate.
    path = tmp_path / "generated.tf"
    path.write_text(GENERATED.replace('# __generated__ by Terraform from "iamA"', "# __generated__ by Terraform"))
    (tmp_path / "imports.tf").write_text('import {\n  to = okta_resource_set.engineering_groups\n  id = "iamA"\n}\n')
    done, _ = fix_file(path, client_for(FakeOkta(RS_RESOURCES)))
    assert "okta_resource_set.engineering_groups: filled in 1 resources" in done


def test_fix_generated_rejects_check(tmp_path):
    path = tmp_path / "generated.tf"
    path.write_text(GENERATED)
    assert cli.main(["--fix-generated", str(path), "--check", "--state", "s.json"]) == 2
    assert path.read_text() == GENERATED


def _fail_on(monkeypatch, method, name):
    """Make writing a staged file whose name starts with `name`, or Path.<method> on `name`, fail."""
    import pathlib

    import okta_tf_import.fixup as fixup

    if method == "write_text":
        real_fdopen = fixup.os.fdopen

        class Partial:
            def __init__(self, f):
                self.f = f

            def __enter__(self):
                return self

            def __exit__(self, *exc):
                self.f.close()

            def write(self, text):
                self.f.write(text[:10])  # a write that fails halfway
                raise OSError("disk full")

        real_mkstemp = fixup.tempfile.mkstemp
        paths = {}

        def recording_mkstemp(*a, **kw):
            fd, path = real_mkstemp(*a, **kw)
            paths[fd] = path
            return fd, path

        def flaky_fdopen(fd, *a, **kw):
            f = real_fdopen(fd, *a, **kw)
            return Partial(f) if pathlib.Path(paths.get(fd, "")).name.startswith(name) else f

        monkeypatch.setattr(fixup.tempfile, "mkstemp", recording_mkstemp)
        monkeypatch.setattr(fixup.os, "fdopen", flaky_fdopen)
        return

    real = getattr(pathlib.Path, method)

    def flaky(self, *a, **kw):
        if self.name == name:
            raise OSError("disk full")
        return real(self, *a, **kw)

    monkeypatch.setattr(pathlib.Path, method, flaky)


def _split_fails(tmp_path, monkeypatch, method, name):
    path = tmp_path / "generated.tf"
    path.write_text(GENERATED)
    _fail_on(monkeypatch, method, name)
    try:
        fix_file(path, None, split=True)
    except OSError:
        pass
    else:
        raise AssertionError("expected OSError")
    monkeypatch.undo()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["generated.tf"]
    assert path.read_text() == GENERATED


def test_a_failed_split_write_leaves_only_the_original(tmp_path, monkeypatch):
    _split_fails(tmp_path, monkeypatch, "write_text", ".generated_groups.tf.")


def test_failing_to_remove_the_original_undoes_the_split(tmp_path, monkeypatch):
    _split_fails(tmp_path, monkeypatch, "unlink", "generated.tf")


def test_split_refuses_an_input_named_like_a_split_file(tmp_path):
    path = tmp_path / "generated_groups.tf"
    path.write_text(GENERATED)
    try:
        fix_file(path, None, split=True)
    except Exception as e:
        assert "rename it first" in str(e)
    else:
        raise AssertionError("expected an error")
    assert path.read_text() == GENERATED


def test_import_blocks_with_id_before_to(tmp_path):
    from okta_tf_import.fixup import import_ids

    (tmp_path / "imports.tf").write_text(
        'import {\n  id = "iamA"\n  to = okta_resource_set.a\n}\n\nimport {\n  to = okta_group.b\n  id = "00g\\"x"\n}\n'
    )
    assert import_ids(tmp_path) == {"okta_resource_set.a": "iamA", "okta_group.b": '00g"x'}


def test_a_failed_in_place_write_keeps_the_original(tmp_path, monkeypatch):
    path = tmp_path / "generated.tf"
    path.write_text(GENERATED)
    _fail_on(monkeypatch, "write_text", ".generated.tf.")
    try:
        fix_file(path, None)
    except OSError:
        pass
    else:
        raise AssertionError("expected OSError")
    monkeypatch.undo()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["generated.tf"]
    assert path.read_text() == GENERATED


def test_a_variable_declared_elsewhere_in_the_module_is_reused(tmp_path):
    path = tmp_path / "generated.tf"
    path.write_text(GENERATED)
    (tmp_path / "variables.tf").write_text('variable "idp_oidc_partner_oidc_client_secret" {\n  sensitive = true\n}\n')
    fix_file(path, None)
    text = path.read_text()
    assert "var.idp_oidc_partner_oidc_client_secret" in text
    assert "variable " not in text


def test_split_does_not_overwrite_a_file_that_appears_meanwhile(tmp_path, monkeypatch):
    import os as _os

    path = tmp_path / "generated.tf"
    path.write_text(GENERATED)
    real_link = _os.link

    def racing_link(src, dst, *a, **kw):
        if str(dst).endswith("generated_groups.tf"):
            (tmp_path / "generated_groups.tf").write_text("# someone else's\n")
        return real_link(src, dst, *a, **kw)

    monkeypatch.setattr("okta_tf_import.fixup.os.link", racing_link)
    try:
        fix_file(path, None, split=True)
    except Exception as e:
        assert "appeared while writing" in str(e)
    else:
        raise AssertionError("expected an error")
    assert sorted(p.name for p in tmp_path.iterdir()) == ["generated.tf", "generated_groups.tf"]
    assert (tmp_path / "generated_groups.tf").read_text() == "# someone else's\n"
    assert path.read_text() == GENERATED


def test_fixing_keeps_the_file_mode(tmp_path):
    path = tmp_path / "generated.tf"
    path.write_text(GENERATED)
    path.chmod(0o600)
    fix_file(path, None)
    assert path.stat().st_mode & 0o777 == 0o600
    fix_file(path, None, split=True)
    assert {p.stat().st_mode & 0o777 for p in tmp_path.iterdir()} == {0o600}


def test_variables_declared_in_tf_json_are_reused(tmp_path):
    path = tmp_path / "generated.tf"
    path.write_text(GENERATED)
    (tmp_path / "variables.tf.json").write_text(
        json.dumps({"variable": {"idp_oidc_partner_oidc_client_secret": {"sensitive": True}}})
    )
    fix_file(path, None)
    assert "variable " not in path.read_text()


def test_name_filters_pick_objects_by_label(tmp_path, capsys):
    out = tmp_path / "imports.tf"
    args = ["--org-url", ORG, "--out", str(out), "--include", "groups"]
    assert cli.main(args, client=client_for(FakeOkta(SAMPLE_ORG))) == 0
    everything = out.read_text().count("import {")

    assert cli.main(args + ["--name", "ENGINEERING"], client=client_for(FakeOkta(SAMPLE_ORG))) == 0
    text = out.read_text()
    assert text.count("import {") == 2  # "Engineering" and "engineering", case-insensitive
    assert "IT - Admins" not in text

    assert cli.main(args + ["--exclude-name", "eng*"], client=client_for(FakeOkta(SAMPLE_ORG))) == 0
    assert out.read_text().count("import {") == everything - 2
    assert "2 left out by --name/--exclude-name" in capsys.readouterr().err


def test_name_patterns_are_repeatable_globs():
    found = [Found("okta_group", "1", "dept-eng"), Found("okta_group", "2", "dept-test"), Found("okta_group", "3", "x")]
    kept = cli.filter_by_name(found, ["dept-*", "x"], ["*test*"])
    assert [f.import_id for f in kept] == ["1", "3"]
