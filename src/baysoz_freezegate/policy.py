"""Policy loading and validation.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from datetime import datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import yaml

from .errors import PolicyLoadError
from .model import Decision, Exemption, Policy, Severity, Window


def load_policy(path: str | Path) -> Policy:
    policy_path = Path(path)
    if not policy_path.exists():
        raise PolicyLoadError(f"Policy file not found: {policy_path}")
    try:
        raw = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise PolicyLoadError(f"Cannot read policy file: {policy_path}: {exc}") from exc
    except yaml.YAMLError as exc:
        raise PolicyLoadError(f"Invalid YAML in policy file: {policy_path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise PolicyLoadError("Policy root must be a mapping")
    return parse_policy(raw)


def parse_policy(raw: dict[str, Any]) -> Policy:
    version = _expect_int(raw, "version")
    if version != 1:
        raise PolicyLoadError(f"Unsupported policy version: {version}; expected 1")

    tz_name = _expect_str(raw, "timezone", default="UTC")
    _validate_timezone(tz_name)

    default_decision_raw = str(raw.get("default_decision", "allow")).lower()
    try:
        default_decision = Decision(default_decision_raw)
    except ValueError as exc:
        raise PolicyLoadError(
            f"Invalid default_decision: {default_decision_raw!r}; expected allow or deny"
        ) from exc

    windows_raw = raw.get("windows", [])
    if not isinstance(windows_raw, list):
        raise PolicyLoadError("windows must be a list")
    windows = tuple(_parse_window(item, idx, tz_name) for idx, item in enumerate(windows_raw))

    exemptions_raw = raw.get("exemptions", [])
    if not isinstance(exemptions_raw, list):
        raise PolicyLoadError("exemptions must be a list")
    exemptions = tuple(
        _parse_exemption(item, idx, tz_name) for idx, item in enumerate(exemptions_raw)
    )

    _validate_window_overlaps(windows)

    return Policy(
        version=version,
        timezone=tz_name,
        windows=windows,
        exemptions=exemptions,
        default_decision=default_decision,
    )


def _parse_window(item: Any, idx: int, tz_name: str) -> Window:
    if not isinstance(item, dict):
        raise PolicyLoadError(f"windows[{idx}] must be a mapping")
    name = _expect_str(item, "name", ctx=f"windows[{idx}]")
    start = _parse_datetime(item.get("start"), f"windows[{idx}].start", tz_name)
    end = _parse_datetime(item.get("end"), f"windows[{idx}].end", tz_name)
    if end <= start:
        raise PolicyLoadError(f"windows[{idx}] end must be after start")
    environments = _parse_str_list(item.get("environments", ["*"]), f"windows[{idx}].environments")
    services = _parse_str_list(item.get("services", ["*"]), f"windows[{idx}].services")
    reason = _expect_str(item, "reason", ctx=f"windows[{idx}]")
    severity_raw = str(item.get("severity", "error")).lower()
    try:
        severity = Severity(severity_raw)
    except ValueError as exc:
        raise PolicyLoadError(
            f"windows[{idx}].severity invalid: {severity_raw!r}; expected info|warning|error"
        ) from exc
    allow_emergency = _expect_bool(item, "allow_emergency", default=True, ctx=f"windows[{idx}]")
    return Window(
        name=name,
        start=start,
        end=end,
        environments=environments,
        services=services,
        reason=reason,
        severity=severity,
        allow_emergency=allow_emergency,
    )


def _parse_exemption(item: Any, idx: int, tz_name: str) -> Exemption:
    if not isinstance(item, dict):
        raise PolicyLoadError(f"exemptions[{idx}] must be a mapping")
    name = _expect_str(item, "name", ctx=f"exemptions[{idx}]")
    ticket = _expect_str(item, "ticket", ctx=f"exemptions[{idx}]")
    reason = _expect_str(item, "reason", ctx=f"exemptions[{idx}]")
    environments = _parse_str_list(
        item.get("environments", ["*"]), f"exemptions[{idx}].environments"
    )
    services = _parse_str_list(item.get("services", ["*"]), f"exemptions[{idx}].services")
    expires_raw = item.get("expires_at")
    expires_at = (
        _parse_datetime(expires_raw, f"exemptions[{idx}].expires_at", tz_name)
        if expires_raw is not None
        else None
    )
    return Exemption(
        name=name,
        environments=environments,
        services=services,
        ticket=ticket,
        expires_at=expires_at,
        reason=reason,
    )


def _parse_datetime(value: Any, ctx: str, tz_name: str) -> datetime:
    if not isinstance(value, str):
        raise PolicyLoadError(f"{ctx} must be an ISO-8601 datetime string")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError as exc:
        raise PolicyLoadError(f"{ctx} is not a valid ISO-8601 datetime: {value!r}") from exc
    if dt.tzinfo is None:
        try:
            dt = dt.replace(tzinfo=ZoneInfo(tz_name))
        except ZoneInfoNotFoundError as exc:
            raise PolicyLoadError(f"Unknown timezone: {tz_name}") from exc
    return dt


def _validate_timezone(tz_name: str) -> None:
    try:
        ZoneInfo(tz_name)
    except ZoneInfoNotFoundError as exc:
        raise PolicyLoadError(f"Unknown timezone: {tz_name}") from exc


def _parse_str_list(value: Any, ctx: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise PolicyLoadError(f"{ctx} must be a non-empty list of strings")
    out: list[str] = []
    for i, item in enumerate(value):
        if not isinstance(item, str) or not item.strip():
            raise PolicyLoadError(f"{ctx}[{i}] must be a non-empty string")
        out.append(item.strip())
    return tuple(out)


def _expect_str(raw: dict[str, Any], key: str, *, default: str | None = None, ctx: str = "") -> str:
    value = raw.get(key, default)
    prefix = f"{ctx}.{key}" if ctx else key
    if not isinstance(value, str) or not value.strip():
        raise PolicyLoadError(f"{prefix} must be a non-empty string")
    return value.strip()


def _expect_int(raw: dict[str, Any], key: str, *, ctx: str = "") -> int:
    value = raw.get(key)
    prefix = f"{ctx}.{key}" if ctx else key
    if not isinstance(value, int) or isinstance(value, bool):
        raise PolicyLoadError(f"{prefix} must be an integer")
    return value


def _expect_bool(raw: dict[str, Any], key: str, *, default: bool, ctx: str = "") -> bool:
    value = raw.get(key, default)
    prefix = f"{ctx}.{key}" if ctx else key
    if not isinstance(value, bool):
        raise PolicyLoadError(f"{prefix} must be a boolean")
    return value


def _validate_window_overlaps(windows: tuple[Window, ...]) -> None:
    for i, left in enumerate(windows):
        for right in windows[i + 1 :]:
            if left.name == right.name:
                raise PolicyLoadError(f"Duplicate window name: {left.name}")
            # Overlap validation is informational only in v1; overlapping windows
            # are allowed because they can target different scopes or severities.
            _ = right
