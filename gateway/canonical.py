"""Canonical JSON digests. Floats are rejected so hashes stay stable."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping
from typing import Any

from gateway.errors import InvalidRequest

_MAX_DEPTH = 8
_MAX_STRING = 4096
_MAX_KEYS = 64
_MAX_ITEMS = 64
_SECRET_KEY = re.compile(
    r"(secret|password|passwd|token|authorization|api[-_]?key|credential|private[-_]?key)",
    re.IGNORECASE,
)


def canonicalize(value: Any, depth: int = 0) -> Any:
    if depth > _MAX_DEPTH:
        raise InvalidRequest("invalid_arguments")
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        if len(value) > _MAX_STRING or "\x00" in value:
            raise InvalidRequest("invalid_arguments")
        return value
    if isinstance(value, list):
        if len(value) > _MAX_ITEMS:
            raise InvalidRequest("invalid_arguments")
        return [canonicalize(item, depth + 1) for item in value]
    if isinstance(value, Mapping):
        if len(value) > _MAX_KEYS or not all(isinstance(key, str) for key in value):
            raise InvalidRequest("invalid_arguments")
        return {key: canonicalize(value[key], depth + 1) for key in sorted(value)}
    raise InvalidRequest("invalid_arguments")


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        canonicalize(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def digest(value: Any) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def redact_for_digest(arguments: Mapping[str, Any]) -> dict[str, Any]:
    """Bind secret-shaped values by hash without putting the raw value in the preimage."""

    redacted: dict[str, Any] = {}
    for key in sorted(arguments):
        value = arguments[key]
        if isinstance(key, str) and _SECRET_KEY.search(key) and isinstance(value, str):
            redacted[key] = {"redacted_sha256": hashlib.sha256(value.encode("utf-8")).hexdigest()}
        else:
            redacted[key] = value
    return redacted


def arguments_digest(arguments: Mapping[str, Any]) -> str:
    return digest(redact_for_digest(arguments))
