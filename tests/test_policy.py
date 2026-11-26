"""Policy loading tests.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from pathlib import Path

import pytest

from baysoz_freezegate.errors import PolicyLoadError
from baysoz_freezegate.policy import load_policy


def write_policy(tmp_path: Path, content: str) -> Path:
    path = tmp_path / "policy.yaml"
    path.write_text(content, encoding="utf-8")
    return path


def test_load_valid_policy(tmp_path: Path) -> None:
    path = write_policy(
        tmp_path,
        """
version: 1
timezone: UTC
windows:
  - name: holiday-freeze
    start: "2026-12-24T00:00:00Z"
    end: "2026-12-27T00:00:00Z"
    environments: [production]
    services: ["*"]
    reason: Holiday freeze
    severity: error
    allow_emergency: true
""",
    )
    policy = load_policy(path)
    assert policy.version == 1
    assert len(policy.windows) == 1
    assert policy.windows[0].name == "holiday-freeze"


def test_rejects_invalid_timezone(tmp_path: Path) -> None:
    path = write_policy(
        tmp_path,
        """
version: 1
timezone: Mars/Olympus
windows: []
""",
    )
    with pytest.raises(PolicyLoadError, match="Unknown timezone"):
        load_policy(path)


def test_rejects_end_before_start(tmp_path: Path) -> None:
    path = write_policy(
        tmp_path,
        """
version: 1
timezone: UTC
windows:
  - name: bad
    start: "2026-12-27T00:00:00Z"
    end: "2026-12-24T00:00:00Z"
    environments: [production]
    services: ["*"]
    reason: bad window
""",
    )
    with pytest.raises(PolicyLoadError, match="end must be after start"):
        load_policy(path)


def test_rejects_missing_file(tmp_path: Path) -> None:
    with pytest.raises(PolicyLoadError, match="not found"):
        load_policy(tmp_path / "missing.yaml")
