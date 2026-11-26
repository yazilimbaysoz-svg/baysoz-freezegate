"""CLI tests.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import json
from pathlib import Path

from baysoz_freezegate.cli import main


POLICY = """
version: 1
timezone: UTC
windows:
  - name: freeze
    start: "2026-12-24T00:00:00Z"
    end: "2026-12-27T00:00:00Z"
    environments: [production]
    services: ["*"]
    reason: Freeze
    severity: error
    allow_emergency: true
"""


def write_policy(tmp_path: Path) -> Path:
    p = tmp_path / "policy.yaml"
    p.write_text(POLICY, encoding="utf-8")
    return p


def test_cli_check_json_deny(tmp_path: Path, capsys) -> None:
    policy = write_policy(tmp_path)
    rc = main(
        [
            "check",
            "--policy",
            str(policy),
            "--env",
            "production",
            "--service",
            "api",
            "--at",
            "2026-12-25T12:00:00Z",
            "--format",
            "json",
        ]
    )
    out = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert out["decision"] == "deny"


def test_cli_fail_on_deny(tmp_path: Path) -> None:
    policy = write_policy(tmp_path)
    rc = main(
        [
            "check",
            "--policy",
            str(policy),
            "--env",
            "production",
            "--service",
            "api",
            "--at",
            "2026-12-25T12:00:00Z",
            "--fail-on-deny",
        ]
    )
    assert rc == 2


def test_cli_validate(tmp_path: Path, capsys) -> None:
    policy = write_policy(tmp_path)
    rc = main(["validate", "--policy", str(policy), "--format", "json"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert out["valid"] is True
    assert out["windows"] == 1


def test_cli_sarif_output(tmp_path: Path, capsys) -> None:
    policy = write_policy(tmp_path)
    rc = main(
        [
            "check",
            "--policy",
            str(policy),
            "--env",
            "production",
            "--service",
            "api",
            "--at",
            "2026-12-25T12:00:00Z",
            "--format",
            "sarif",
        ]
    )
    out = json.loads(capsys.readouterr().out)
    assert rc == 0
    assert out["version"] == "2.1.0"
    assert out["runs"][0]["tool"]["driver"]["name"] == "baysoz-freezegate"


def test_cli_version(capsys) -> None:
    try:
        main(["--version"])
    except SystemExit as exc:
        assert exc.code == 0
    captured = capsys.readouterr()
    text = captured.out + captured.err
    assert "Baysöz Labs" in text
    assert "baysozlabs@proton.me" in text
