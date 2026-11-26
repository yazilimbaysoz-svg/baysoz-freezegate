"""SARIF output for baysoz-freezegate.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from typing import Any

from . import __version__
from .model import Decision, EvaluationResult, Severity

_SEVERITY_TO_SARIF = {
    Severity.INFO: "note",
    Severity.WARNING: "warning",
    Severity.ERROR: "error",
}


def to_sarif(result: EvaluationResult) -> dict[str, Any]:
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for finding in result.findings:
        rules.setdefault(
            finding.rule_id,
            {
                "id": finding.rule_id,
                "name": finding.rule_id,
                "shortDescription": {"text": _rule_name(finding.rule_id)},
                "defaultConfiguration": {"level": _SEVERITY_TO_SARIF[finding.severity]},
            },
        )
        sarif_result: dict[str, Any] = {
            "ruleId": finding.rule_id,
            "level": _SEVERITY_TO_SARIF[finding.severity],
            "message": {"text": finding.message},
            "properties": {
                "decision": result.decision.value,
                "environment": result.context.environment,
                "service": result.context.service,
                "window": finding.window,
            },
        }
        results.append(sarif_result)

    if not results:
        results.append(
            {
                "ruleId": "FG000",
                "level": "note",
                "message": {"text": result.reason},
                "properties": {
                    "decision": result.decision.value,
                    "environment": result.context.environment,
                    "service": result.context.service,
                },
            }
        )
        rules["FG000"] = {
            "id": "FG000",
            "name": "FG000",
            "shortDescription": {"text": "No freeze window matched"},
            "defaultConfiguration": {"level": "note"},
        }

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "baysoz-freezegate",
                        "informationUri": "https://github.com/yazilimbaysoz-svg/baysoz-freezegate",
                        "version": __version__,
                        "organization": "Baysöz Labs",
                        "rules": list(rules.values()),
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": result.decision == Decision.ALLOW,
                        "properties": {
                            "decision": result.decision.value,
                            "reason": result.reason,
                            "matchedWindows": list(result.matched_windows),
                            "matchedExemptions": list(result.matched_exemptions),
                        },
                    }
                ],
                "results": results,
            }
        ],
    }


def _rule_name(rule_id: str) -> str:
    names = {
        "FG000": "No freeze window matched",
        "FG001": "Active freeze window",
        "FG003": "Emergency override blocked",
        "FG101": "Exemption applied",
        "FG102": "Emergency override applied",
    }
    return names.get(rule_id, rule_id)
