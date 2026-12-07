import json

import pytest

from okta_tf_import import cli
from okta_tf_import.coverage import SchemaError, report


def schema(resources: dict) -> dict:
    return {"provider_schemas": {"registry.terraform.io/okta/okta": {"resource_schemas": resources}}}


def block(deprecated=False):
    return {"block": {"deprecated": True}} if deprecated else {"block": {}}


SCHEMA = schema(
    {
        "okta_group": block(),
        "okta_behavior": block(deprecated=True),
        "okta_app_group_assignment": block(),
        "okta_api_token": block(),
        "okta_email_sender": block(deprecated=True),
    }
)


def test_report_sections():
    out = report(SCHEMA)
    assert out.startswith("okta-tf-import imports 2 of the 5 resource types")
    assert "deprecated:\n  okta_behavior  (behaviors)" in out
    assert "okta_app_group_assignment  (as okta_app_group_assignments)" in out
    assert "Not imported (2):\n  okta_api_token\n  okta_email_sender  (deprecated)" in out
    # Types this tool writes that the (older) provider lacks are called out.
    assert "doesn't have (upgrade the provider):" in out and "okta_group_owner  (group_owners)" in out


@pytest.mark.parametrize(
    "bad",
    [
        {},
        {"provider_schemas": []},
        {"provider_schemas": {"registry.terraform.io/hashicorp/aws": {}}},
        [],
        schema({"okta_group": None}),
        schema({"okta_group": {"block": []}}),
        schema([]),
    ],
)
def test_rejects_other_input(bad):
    with pytest.raises(SchemaError):
        report(bad)


def test_cli_coverage(tmp_path, capsys):
    f = tmp_path / "schema.json"
    f.write_text(json.dumps(SCHEMA))
    assert cli.main(["--coverage", str(f)]) == 0
    assert "imports 2 of the 5" in capsys.readouterr().out
    f.write_text("not json")
    assert cli.main(["--coverage", str(f)]) == 2
    assert cli.main(["--coverage", str(tmp_path / "missing.json")]) == 2


def test_cli_coverage_stdin(monkeypatch, capsys):
    import io

    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(SCHEMA)))
    assert cli.main(["--coverage", "-"]) == 0
    assert "imports 2 of the 5" in capsys.readouterr().out
