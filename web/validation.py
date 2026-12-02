from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from .errors import BadRequest

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_INT64_MIN = -(2**63)
_INT64_MAX = 2**63 - 1


def canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def require_uuid(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise BadRequest(f"{field} must be a UUID string")
    try:
        return str(uuid.UUID(value))
    except (ValueError, AttributeError, TypeError) as exc:
        raise BadRequest(f"{field} must be a valid UUID") from exc


def optional_uuid(value: Any, field: str) -> str | None:
    if value is None:
        return None
    return require_uuid(value, field)


def require_string(value: Any, field: str, *, max_length: int = 512) -> str:
    if not isinstance(value, str) or not value.strip():
        raise BadRequest(f"{field} must be a non-empty string")
    if len(value) > max_length:
        raise BadRequest(f"{field} exceeds {max_length} characters")
    return value


def optional_string(value: Any, field: str, *, max_length: int = 512) -> str | None:
    if value is None:
        return None
    return require_string(value, field, max_length=max_length)


def require_hex(value: Any, field: str, *, max_length: int = 256) -> str:
    text = require_string(value, field, max_length=max_length)
    if len(text) % 2 != 0 or not _HEX_RE.fullmatch(text):
        raise BadRequest(f"{field} must be an even-length hex string")
    return text.lower()


def optional_hex(value: Any, field: str, *, max_length: int = 256) -> str | None:
    if value is None:
        return None
    return require_hex(value, field, max_length=max_length)


def parse_rfc3339_utc(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise BadRequest(f"{field} must be an RFC 3339 UTC timestamp")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise BadRequest(f"{field} must be an RFC 3339 UTC timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise BadRequest(f"{field} must include an explicit UTC timezone")
    if parsed.utcoffset().total_seconds() != 0:
        raise BadRequest(f"{field} must use UTC")
    return parsed.astimezone(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def require_int(
    value: Any,
    field: str,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
    int64: bool = False,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise BadRequest(f"{field} must be an integer")
    if int64 and not (_INT64_MIN <= value <= _INT64_MAX):
        raise BadRequest(f"{field} is outside int64 range")
    if minimum is not None and value < minimum:
        raise BadRequest(f"{field} must be >= {minimum}")
    if maximum is not None and value > maximum:
        raise BadRequest(f"{field} must be <= {maximum}")
    return value


def optional_int(value: Any, field: str, **kwargs: Any) -> int | None:
    if value is None:
        return None
    return require_int(value, field, **kwargs)


def string_array(value: Any, field: str) -> list[str]:
    if not isinstance(value, list):
        raise BadRequest(f"{field} must be an array of strings")
    result: list[str] = []
    for index, item in enumerate(value):
        result.append(require_string(item, f"{field}[{index}]"))
    return result


def validate_scope(value: Any) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise BadRequest("scope must be an object")
    for key in ("op", "target", "resource"):
        if key not in value:
            raise BadRequest(f"scope.{key} is required")
    scope: dict[str, Any] = {
        "op": string_array(value["op"], "scope.op"),
        "target": string_array(value["target"], "scope.target"),
        "resource": string_array(value["resource"], "scope.resource"),
    }
    if "role" in value and value["role"] is not None:
        scope["role"] = string_array(value["role"], "scope.role")
    else:
        scope["role"] = None
    return scope
