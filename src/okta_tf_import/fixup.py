"""Clean up the config `terraform plan -generate-config-out` writes, so the first
plan after import needs no hand edits, and optionally split it into one file per kind.

Fixes, each skipped if already applied:
- okta_authenticator: ignore three attributes the provider leaves unset on import.
- okta_resource_set: fill in `resources`, which the provider doesn't read on import
  (okta/terraform-provider-okta#3057).
- okta_idp_oidc, okta_idp_social: Okta never returns the client secret, so point
  `client_secret` at a sensitive variable instead of leaving it null.
"""

from __future__ import annotations

import json
import os
import re
import stat
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from .client import OktaClient, OktaError
from .resources import TYPE_KIND

HEADER = re.compile(r'^(\w+)((?: "[^"]*")*) \{$')
FROM_ID = re.compile(r'^# __generated__ by Terraform from "(.*)"$')
IMPORT_BLOCK = re.compile(r"^import\s*\{(.*?)^\}", re.MULTILINE | re.DOTALL)
IMPORT_TO = re.compile(r"^\s*to\s*=\s*(\S+)\s*$", re.MULTILINE)
IMPORT_ID = re.compile(r'^\s*id\s*=\s*"((?:[^"\\]|\\.)*)"\s*$', re.MULTILINE)
NULL_SECRET = re.compile(r"^(\s+client_secret\s+=\s+)null(\s+# sensitive)?$")
AUTHENTICATOR_IGNORE = "legacy_ignore_name, provider_hostname, provider_user_name_template"


@dataclass
class Block:
    keyword: str  # resource, variable, ...
    labels: list[str]
    lines: list[str]  # the block itself, header to closing brace
    comments: list[str] = field(default_factory=list)  # comment lines just above it

    @property
    def import_id(self) -> str | None:
        for c in self.comments:
            m = FROM_ID.match(c)
            if m:
                return json.loads(f'"{m.group(1)}"')
        return None

    def text(self) -> str:
        return "\n".join(self.comments + self.lines)


def parse(text: str) -> tuple[list[str], list[Block]]:
    """Split HCL into the lines before the first block and its top-level blocks."""
    preamble: list[str] = []
    blocks: list[Block] = []
    pending: list[str] = []
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        m = HEADER.match(line)
        if m:
            end = i
            while lines[end] != "}":
                end += 1
                if end == len(lines):
                    raise OktaError(f"Unclosed block: {line}")
            labels = re.findall(r'"([^"]*)"', m.group(2))
            blocks.append(Block(m.group(1), labels, lines[i : end + 1], pending))
            pending = []
            i = end + 1
            continue
        if line.startswith("#"):
            pending.append(line)
        elif not blocks:
            preamble += pending + [line]
            pending = []
        i += 1
    if not blocks:
        preamble += pending
    return preamble, blocks


def _var_name(tf_type: str, resource_name: str) -> str:
    # okta_idp_oidc.partner -> idp_oidc_partner_client_secret: unique across IdP types.
    return f"{tf_type.removeprefix('okta_')}_{resource_name}_client_secret"


def _secret_variable(var: str, address: str) -> Block:
    lines = [
        f'variable "{var}" {{',
        f'  description = "Client secret for {address} (Okta never returns it)"',
        "  type        = string",
        "  sensitive   = true",
        "}",
    ]
    return Block("variable", [var], lines)


def _resource_set_resources(client: OktaClient, set_id: str) -> tuple[str, list[str]]:
    """("resources", links) or, if any resource has no link, ("resources_orn", ORNs)."""
    items = client.get_all(f"/api/v1/iam/resource-sets/{set_id}/resources", key="resources")
    links = [r.get("_links", {}).get("self", {}).get("href") for r in items]
    if all(links):
        return "resources", sorted(links)
    return "resources_orn", sorted(r["orn"] for r in items)


def import_ids(directory: Path) -> dict[str, str]:
    """Resource address -> import ID from the import blocks in a directory's .tf files.

    Terraform leaves the ID out of its "# __generated__ by Terraform from" comment
    for resources whose generated config doesn't validate, like an empty resource set.
    """
    ids = {}
    for tf in sorted(directory.glob("*.tf")):
        for body in IMPORT_BLOCK.findall(tf.read_text()):
            to, id_ = IMPORT_TO.search(body), IMPORT_ID.search(body)
            if to and id_:
                ids[to.group(1)] = json.loads(f'"{id_.group(1)}"')
    return ids


VARIABLE = re.compile(r'^variable\s+"([^"]+)"', re.MULTILINE)


def declared_variables(directory: Path, skip: Path) -> set[str]:
    """Variables declared in the module's other files (Terraform reads them as one module)."""
    names = {v for tf in directory.glob("*.tf") if tf != skip for v in VARIABLE.findall(tf.read_text())}
    for tf_json in directory.glob("*.tf.json"):
        try:
            declared = json.loads(tf_json.read_text()).get("variable", {})
        except (ValueError, AttributeError):
            continue
        names |= set(declared) if isinstance(declared, dict) else set()
    return names


def _stage(directory: Path, name: str, text: str, mode: int) -> Path:
    """Write text to a new, uniquely named file in `directory` with `mode`."""
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=f".{name}.", suffix=".tmp")  # created 0600
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.chmod(tmp, mode)
    except OSError:
        Path(tmp).unlink(missing_ok=True)
        raise
    return Path(tmp)


def fix_blocks(
    blocks: list[Block],
    client: OktaClient | None,
    ids: dict[str, str] | None = None,
    module_variables: set[str] | None = None,
) -> tuple[list[Block], list[str]]:
    """Apply the fixes. Returns the blocks (plus any new variables) and what was done."""
    done: list[str] = []
    variables = {b.labels[0] for b in blocks if b.keyword == "variable" and b.labels} | (module_variables or set())
    new_vars: list[Block] = []
    for b in blocks:
        if b.keyword != "resource" or len(b.labels) != 2:
            continue
        tf_type, name = b.labels
        address = f"{tf_type}.{name}"
        if tf_type == "okta_authenticator" and not any(line.strip() == "lifecycle {" for line in b.lines):
            b.lines[1:1] = ["  lifecycle {", f"    ignore_changes = [{AUTHENTICATOR_IGNORE}]", "  }"]
            done.append(f"{address}: ignore attributes the provider doesn't set on import")
        elif tf_type == "okta_resource_set":
            idx = {re.split(r"\s", line.strip(), maxsplit=1)[0]: n for n, line in enumerate(b.lines)}
            if not all(k in idx for k in ("resources", "resources_orn")):
                continue
            if not all(b.lines[idx[k]].rstrip().endswith("= null") for k in ("resources", "resources_orn")):
                continue  # already filled in
            set_id = b.import_id or (ids or {}).get(address)
            if set_id is None:
                done.append(f"{address}: resources left empty (no import block for it found)")
                continue
            if client is None:
                done.append(f"{address}: resources left empty (needs --org-url and a token to look them up)")
                continue
            attr, values = _resource_set_resources(client, set_id)
            line = b.lines[idx[attr]]
            b.lines[idx[attr]] = line[: line.index("=") + 1] + " " + json.dumps(values)
            done.append(f"{address}: filled in {len(values)} {attr}")
        elif tf_type in ("okta_idp_oidc", "okta_idp_social"):
            for n, line in enumerate(b.lines):
                m = NULL_SECRET.match(line)
                if m:
                    var = _var_name(tf_type, name)
                    b.lines[n] = f"{m.group(1)}var.{var}"
                    if var not in variables:
                        variables.add(var)
                        new_vars.append(_secret_variable(var, address))
                    done.append(f"{address}: client_secret now comes from var.{var}")
    return blocks + new_vars, done


def render(preamble: list[str], blocks: list[Block]) -> str:
    parts = ["\n".join(preamble).rstrip()] if any(line.strip() for line in preamble) else []
    parts += [b.text() for b in blocks]
    return "\n\n".join(parts) + "\n"


def split_name(block: Block) -> str:
    if block.keyword == "variable":
        return "generated_variables.tf"
    kind = TYPE_KIND.get(block.labels[0]) if block.keyword == "resource" and block.labels else None
    return f"generated_{kind or 'other'}.tf"


def fix_file(path: Path, client: OktaClient | None, split: bool = False) -> tuple[list[str], list[Path]]:
    """Fix `path` in place, or with split=True write generated_<kind>.tf files next
    to it and remove it. Returns what was done and the files written."""
    preamble, blocks = parse(path.read_text())
    blocks, done = fix_blocks(blocks, client, import_ids(path.parent), declared_variables(path.parent, path))
    mode = stat.S_IMODE(path.stat().st_mode)  # keep e.g. 0600 on the output
    if not split:
        # Write beside it and swap in, so a failed write can't truncate the original.
        tmp = _stage(path.parent, path.name, render(preamble, blocks), mode)
        try:
            tmp.replace(path)
        except OSError:
            tmp.unlink(missing_ok=True)
            raise
        return done, [path]
    groups: dict[str, list[Block]] = {}
    for b in blocks:
        groups.setdefault(split_name(b), []).append(b)
    targets = [path.parent / name for name in sorted(groups)]
    if path in targets:
        raise OktaError(f"Not splitting {path}: rename it first, its name is one of the split files")
    existing = [t for t in targets if t.exists()]
    if existing:
        raise OktaError(f"Not splitting: {', '.join(str(t) for t in existing)} already exist")
    # Stage everything, then publish, then remove the original. On any failure, undo
    # so the original is the only copy: Terraform would otherwise see duplicates.
    staged: list[Path] = []
    published: list[Path] = []
    try:
        for t in targets:
            staged.append(_stage(path.parent, t.name, render(preamble, groups[t.name]), mode))
        for tmp, t in zip(staged, targets, strict=True):
            os.link(tmp, t)  # fails if t appeared meanwhile, instead of overwriting it
            published.append(t)
            tmp.unlink()
        path.unlink()
    except OSError as e:
        for f in staged + published:
            f.unlink(missing_ok=True)
        if isinstance(e, FileExistsError):
            raise OktaError(f"Not splitting: {e.filename2 or e.filename} appeared while writing") from e
        raise
    return done, targets
