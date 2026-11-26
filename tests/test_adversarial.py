"""Adversarial and edge-case tests.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from baysoz_freezegate.evaluator import evaluate
from baysoz_freezegate.errors import EvaluationError, PolicyLoadError
from baysoz_freezegate.model import Decision, EvaluationContext
from baysoz_freezegate.policy import parse_policy


def test_rejects_naive_datetime_context() -> None:
    policy = parse_policy({"version": 1, "timezone": "UTC", "windows": []})
    ctx = EvaluationContext(
        environment="production",
        service="api",
        at=datetime(2026, 12, 25),  # naive
    )
    with pytest.raises(EvaluationError, match="timezone-aware"):
        evaluate(policy, ctx)


def test_rejects_invalid_yaml_structure() -> None:
    with pytest.raises(PolicyLoadError):
        parse_policy({"version": 1, "timezone": "UTC", "windows": "nope"})  # type: ignore[arg-type]


def test_expired_exemption_does_not_apply() -> None:
    policy = parse_policy(
        {
            "version": 1,
            "timezone": "UTC",
            "windows": [
                {
                    "name": "freeze",
                    "start": "2026-12-24T00:00:00Z",
                    "end": "2026-12-27T00:00:00Z",
                    "environments": ["production"],
                    "services": ["*"],
                    "reason": "freeze",
                }
            ],
            "exemptions": [
                {
                    "name": "old",
                    "ticket": "INC-1",
                    "environments": ["production"],
                    "services": ["api"],
                    "reason": "old",
                    "expires_at": "2026-12-24T12:00:00Z",
                }
            ],
        }
    )
    ctx = EvaluationContext(
        environment="production",
        service="api",
        at=datetime(2026, 12, 25, tzinfo=timezone.utc),
    )
    result = evaluate(policy, ctx)
    assert result.decision == Decision.DENY


def test_invalid_emergency_context_empty_env() -> None:
    policy = parse_policy({"version": 1, "timezone": "UTC", "windows": []})
    ctx = EvaluationContext(
        environment="",
        service="api",
        at=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )
    with pytest.raises(EvaluationError, match="environment must be non-empty"):
        evaluate(policy, ctx)
