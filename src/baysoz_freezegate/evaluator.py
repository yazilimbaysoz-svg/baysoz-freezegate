"""Policy evaluation engine.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from datetime import datetime
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .errors import EvaluationError
from .model import Decision, EvaluationContext, EvaluationResult, Finding, Policy, Severity


def evaluate(policy: Policy, context: EvaluationContext) -> EvaluationResult:
    _validate_context(context, policy.timezone)
    at = _normalize_to_tz(context.at, policy.timezone)

    matched_windows = [
        w
        for w in policy.windows
        if w.start <= at < w.end and w.matches(context.environment, context.service)
    ]
    matched_exemptions = [
        e for e in policy.exemptions if e.matches(context.environment, context.service, at)
    ]

    findings: list[Finding] = []
    for window in matched_windows:
        findings.append(
            Finding(
                rule_id="FG001",
                severity=window.severity,
                message=f"Active freeze window '{window.name}': {window.reason}",
                window=window.name,
            )
        )

    if not matched_windows:
        return EvaluationResult(
            decision=Decision.ALLOW if policy.default_decision == Decision.ALLOW else Decision.DENY,
            reason="No active freeze window matched.",
            findings=tuple(findings),
            matched_windows=(),
            matched_exemptions=tuple(e.name for e in matched_exemptions),
            context=context,
        )

    if matched_exemptions:
        names = ", ".join(e.name for e in matched_exemptions)
        findings.append(
            Finding(
                rule_id="FG101",
                severity=Severity.INFO,
                message=f"Deployment allowed by exemption: {names}.",
            )
        )
        return EvaluationResult(
            decision=Decision.ALLOW,
            reason=f"Active freeze window exempted by: {names}.",
            findings=tuple(findings),
            matched_windows=tuple(w.name for w in matched_windows),
            matched_exemptions=tuple(e.name for e in matched_exemptions),
            context=context,
        )

    if context.emergency:
        emergency_ok = all(w.allow_emergency for w in matched_windows)
        if emergency_ok:
            ticket_note = f" ticket={context.change_ticket}" if context.change_ticket else ""
            findings.append(
                Finding(
                    rule_id="FG102",
                    severity=Severity.WARNING,
                    message=f"Emergency override applied.{ticket_note}".strip(),
                )
            )
            return EvaluationResult(
                decision=Decision.ALLOW,
                reason="Emergency override applied for active freeze window(s).",
                findings=tuple(findings),
                matched_windows=tuple(w.name for w in matched_windows),
                matched_exemptions=(),
                context=context,
            )
        blocked = [w.name for w in matched_windows if not w.allow_emergency]
        findings.append(
            Finding(
                rule_id="FG003",
                severity=Severity.ERROR,
                message=f"Emergency override not permitted for window(s): {', '.join(blocked)}.",
            )
        )
        return EvaluationResult(
            decision=Decision.DENY,
            reason=f"Emergency override blocked by window(s): {', '.join(blocked)}.",
            findings=tuple(findings),
            matched_windows=tuple(w.name for w in matched_windows),
            matched_exemptions=(),
            context=context,
        )

    names = ", ".join(w.name for w in matched_windows)
    return EvaluationResult(
        decision=Decision.DENY,
        reason=f"Deployment blocked by active freeze window(s): {names}.",
        findings=tuple(findings),
        matched_windows=tuple(w.name for w in matched_windows),
        matched_exemptions=(),
        context=context,
    )


def _validate_context(context: EvaluationContext, tz_name: str) -> None:
    if not context.environment.strip():
        raise EvaluationError("environment must be non-empty")
    if not context.service.strip():
        raise EvaluationError("service must be non-empty")
    if context.at.tzinfo is None:
        raise EvaluationError("evaluation time must be timezone-aware")
    try:
        ZoneInfo(tz_name)
    except ZoneInfoNotFoundError as exc:
        raise EvaluationError(f"Unknown policy timezone: {tz_name}") from exc


def _normalize_to_tz(dt: datetime, tz_name: str) -> datetime:
    try:
        tz = ZoneInfo(tz_name)
    except ZoneInfoNotFoundError as exc:
        raise EvaluationError(f"Unknown policy timezone: {tz_name}") from exc
    return dt.astimezone(tz)
