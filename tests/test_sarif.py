"""SARIF tests.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from datetime import datetime, timezone

from baysoz_freezegate.evaluator import evaluate
from baysoz_freezegate.model import EvaluationContext
from baysoz_freezegate.policy import parse_policy
from baysoz_freezegate.sarif import to_sarif


def test_sarif_contains_rule_and_result() -> None:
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
                    "reason": "Freeze",
                }
            ],
        }
    )
    ctx = EvaluationContext(
        environment="production",
        service="api",
        at=datetime(2026, 12, 25, tzinfo=timezone.utc),
    )
    sarif = to_sarif(evaluate(policy, ctx))
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["organization"] == "Baysöz Labs"
    assert any(r["ruleId"] == "FG001" for r in run["results"])
