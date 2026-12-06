"""Find which Okta objects an existing Terraform state already manages.

Accepts the raw state (`terraform state pull > state.json`, or a local
terraform.tfstate), `terraform show -json`, or the JSON of a saved plan
(`terraform show -json tfplan`, whose prior state is used). Terraform stores each
resource's own ID, which for nested objects is only the last part of the
import ID (a policy rule's state ID is the rule ID; its policy is in
`policy_id`), so matching checks the parent IDs against the `*_id` attributes.
"""

from __future__ import annotations

import json
from pathlib import Path

from .client import OktaError
from .resources import Found

# tf_type -> attribute dicts of every managed instance of that type
StateIndex = dict[str, list[dict]]


def load_state(path: str) -> StateIndex:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise OktaError(f"Could not read Terraform state from {path}: {e}") from e
    index: StateIndex = {}

    def add(tf_type: str, attrs: dict | None) -> None:
        if attrs:
            index.setdefault(tf_type, []).append(attrs)

    if "resources" in data:  # raw state, format version 4
        for r in data["resources"]:
            if r.get("mode") == "managed":
                for inst in r.get("instances", []):
                    add(r["type"], inst.get("attributes"))
    elif "values" in data or "prior_state" in data or "format_version" in data:  # terraform show -json
        if "values" not in data and "prior_state" in data:  # a plan: use the state it was made from
            data = data["prior_state"]

        def walk(module: dict) -> None:
            for r in module.get("resources", []):
                if r.get("mode") == "managed":
                    add(r["type"], r.get("values"))
            for child in module.get("child_modules", []):
                walk(child)

        walk(data.get("values", {}).get("root_module", {}))
    else:
        raise OktaError(f"{path} is not Terraform state (use `terraform state pull` or `terraform show -json`)")
    return index


def _parent_ids(attrs: dict) -> set[str]:
    """Values of reference attributes (app_id, policy_id, group_id, ...), not names or titles."""
    return {v for k, v in attrs.items() if k.endswith("_id") and isinstance(v, str)}


# Resource types that can manage the same Okta object: a behavior may already be
# in state as the deprecated okta_behavior or as its per-type resource.
SAME_OBJECT = [
    {
        "okta_behavior",
        "okta_behavior_anomalous_location",
        "okta_behavior_anomalous_device",
        "okta_behavior_anomalous_ip",
        "okta_behavior_velocity",
    },
]


def is_managed(found: Found, index: StateIndex) -> bool:
    types = next((group for group in SAME_OBJECT if found.tf_type in group), {found.tf_type})
    candidates = [attrs for t in types for attrs in index.get(t, [])]
    if not candidates:
        return False
    import_id = found.import_id
    if import_id in ("_", "."):
        # An org-wide setting (okta_org_configuration, ...): one per org, whatever
        # ID the provider stored after import.
        return True
    if found.tf_type == "okta_group_memberships":
        import_id = import_id.removesuffix("/true")
    if found.tf_type == "okta_user_schema_property":
        # "<name>" for the default user type, "<user type id>.<name>" for others.
        user_type, _, name = import_id.rpartition(".")
        return any(
            a.get("id") == name and (a.get("user_type") or "default") == (user_type or "default") for a in candidates
        )
    if found.tf_type == "okta_email_customization":
        # "<customization id>/<brand id>/<template name>"
        cid, brand_id, template = import_id.split("/", 2)
        return any(
            a.get("id") == cid and a.get("brand_id") == brand_id and a.get("template_name") == template
            for a in candidates
        )
    *parents, own_id = import_id.split("/")
    for attrs in candidates:
        if attrs.get("id") == found.import_id:
            return True
        if attrs.get("id") == own_id and set(parents) <= _parent_ids(attrs):
            return True
    return False
