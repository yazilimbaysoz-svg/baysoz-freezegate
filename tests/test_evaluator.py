"""Evaluator tests.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from datetime import datetime

from baysoz_freezegate.evaluator import evaluate
from baysoz_freezegate.model import Decision, EvaluationContext
from baysoz_freezegate.policy import parse_policy


def base_policy() -> dict:
    return {
        "version": 1,
        "timezone": "UTC",
        "default_decision": "allow",
        "windows": [
            {
                "name": "prod-freeze",
                "start": "2026-12-24T00:00:00Z",
                "end": "2026-12-27T00:00:00Z",
                "environments": ["production"],
                "services": ["*"],
                "reason": "Year-end freeze",
                "severity": "error",
                "allow_emergency": True,
            }
        ],
        "exemptions": [],
    }


def ctx(at: str, env: str = "production", service: str = "api", emergency: bool = False):
    return EvaluationContext(
        environment=env,
        service=service,
        at=datetime.fromisoformat(at.replace("Z", "+00:00")),
        emergency=emergency,
        change_ticket="CHG-1" if emergency else None,
    )


def test_deny_inside_window() -> None:
    result = evaluate(parse_policy(base_policy()), ctx("2026-12-25T12:00:00Z"))
    assert result.decision == Decision.DENY
    assert "prod-freeze" in result.matched_windows


def test_allow_outside_window() -> None:
    result = evaluate(parse_policy(base_policy()), ctx("2026-12-20T12:00:00Z"))
    assert result.decision == Decision.ALLOW


def test_allow_with_exemption() -> None:
    policy = base_policy()
    policy["exemptions"] = [
        {
            "name": "hotfix",
            "ticket": "INC-99",
            "environments": ["production"],
            "services": ["api"],
            "reason": "Critical security hotfix",
            "expires_at": "2026-12-31T00:00:00Z",
        }
    ]
    result = evaluate(parse_policy(policy), ctx("2026-12-25T12:00:00Z"))
    assert result.decision == Decision.ALLOW
    assert "hotfix" in result.matched_exemptions


def test_emergency_override_allowed() -> None:
    result = evaluate(parse_policy(base_policy()), ctx("2026-12-25T12:00:00Z", emergency=True))
    assert result.decision == Decision.ALLOW
    assert any(f.rule_id == "FG102" for f in result.findings)


def test_emergency_override_blocked_when_disallowed() -> None:
    policy = base_policy()
    policy["windows"][0]["allow_emergency"] = False
    result = evaluate(parse_policy(policy), ctx("2026-12-25T12:00:00Z", emergency=True))
    assert result.decision == Decision.DENY
    assert any(f.rule_id == "FG003" for f in result.findings)


def test_non_matching_environment_allowed() -> None:
    result = evaluate(parse_policy(base_policy()), ctx("2026-12-25T12:00:00Z", env="staging"))
    assert result.decision == Decision.ALLOW
