from __future__ import annotations

import hashlib
import hmac
import os
import posixpath


def normalize_relative_path(relative_path: str) -> str:
    normalized = str(relative_path).replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return posixpath.normpath(normalized).lstrip("/")


def fingerprint(rule_family: str, relative_path: str, secret_value: str, key: str | None = None) -> str:
    if key is None:
        key = os.getenv("TRACELENS_FINGERPRINT_KEY", "")
    if not key:
        raise RuntimeError("TRACELENS_FINGERPRINT_KEY is required")
    normalized = normalize_relative_path(relative_path)
    material = f"{rule_family.strip()}|{normalized}|{secret_value}"
    return hmac.new(key.encode("utf-8"), material.encode("utf-8"), hashlib.sha256).hexdigest()
