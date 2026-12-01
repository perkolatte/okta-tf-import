"""Turn Okta labels into valid, unique Terraform resource names."""

from __future__ import annotations

import re
import unicodedata


def slug(label: str) -> str:
    """'Engineering - Admins' -> 'engineering_admins'.

    Terraform names must start with a letter or underscore and contain only
    letters, digits, underscores and dashes. We use lowercase + underscores.
    """
    text = unicodedata.normalize("NFKD", label).encode("ascii", "ignore").decode()
    text = re.sub(r"[^a-zA-Z0-9]+", "_", text).strip("_").lower()
    if not text:
        return "unnamed"
    if text[0].isdigit():
        text = "_" + text
    return text


class Namer:
    """Hands out unique names per Terraform resource type."""

    def __init__(self) -> None:
        self._used: dict[str, set[str]] = {}

    def name(self, tf_type: str, label: str) -> str:
        used = self._used.setdefault(tf_type, set())
        base = slug(label)
        candidate, n = base, 2
        while candidate in used:
            candidate = f"{base}_{n}"
            n += 1
        used.add(candidate)
        return candidate
