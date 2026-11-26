"""CLI for baysoz-freezegate.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __author__, __email__, __version__
from .errors import EvaluationError, FreezeGateError
from .evaluator import evaluate
from .model import Decision, EvaluationContext
from .policy import load_policy
from .sarif import to_sarif


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="freezegate",
        description=(
            "Offline deployment freeze-window policy gate with deterministic CI decisions "
            "and SARIF output by Baysöz Labs."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"freezegate {__version__} — {__author__} <{__email__}>",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="Evaluate a deployment against freeze windows")
    check.add_argument("--policy", required=True, help="Path to freeze policy YAML")
    check.add_argument("--env", required=True, help="Target environment, e.g. production")
    check.add_argument("--service", required=True, help="Service or application name")
    check.add_argument(
        "--at",
        help="Evaluation time in ISO-8601 (defaults to current UTC time)",
    )
    check.add_argument("--ticket", help="Change ticket/reference for audit trail")
    check.add_argument("--actor", help="Actor requesting deployment")
    check.add_argument(
        "--emergency",
        action="store_true",
        help="Request emergency override (allowed only when policy permits)",
    )
    check.add_argument("--format", choices=["text", "json", "sarif"], default="text")
    check.add_argument("--output", help="Write output to file instead of stdout")
    check.add_argument(
        "--fail-on-deny",
        action="store_true",
        help="Exit with code 2 when decision is deny",
    )

    validate = sub.add_parser("validate", help="Validate a freeze policy file")
    validate.add_argument("--policy", required=True, help="Path to freeze policy YAML")
    validate.add_argument("--format", choices=["text", "json"], default="text")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "check":
            return _cmd_check(args)
        if args.command == "validate":
            return _cmd_validate(args)
        parser.error(f"Unknown command: {args.command}")
    except FreezeGateError as exc:
        print(f"freezegate: error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("freezegate: interrupted", file=sys.stderr)
        return 130
    return 1


def _cmd_check(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    at = _parse_at(args.at)
    context = EvaluationContext(
        environment=args.env.strip(),
        service=args.service.strip(),
        at=at,
        change_ticket=args.ticket.strip() if args.ticket else None,
        emergency=bool(args.emergency),
        actor=args.actor.strip() if args.actor else None,
    )
    result = evaluate(policy, context)
    payload = _render_result(result, args.format)
    _emit(payload, args.output)
    if args.fail_on_deny and result.decision == Decision.DENY:
        return 2
    return 0


def _cmd_validate(args: argparse.Namespace) -> int:
    policy = load_policy(args.policy)
    data = {
        "valid": True,
        "version": policy.version,
        "timezone": policy.timezone,
        "windows": len(policy.windows),
        "exemptions": len(policy.exemptions),
        "default_decision": policy.default_decision.value,
        "author": f"{__author__} <{__email__}>",
    }
    if args.format == "json":
        print(json.dumps(data, indent=2, sort_keys=True))
    else:
        print(f"Policy valid: {args.policy}")
        print(f"  version: {policy.version}")
        print(f"  timezone: {policy.timezone}")
        print(f"  windows: {len(policy.windows)}")
        print(f"  exemptions: {len(policy.exemptions)}")
        print(f"  default_decision: {policy.default_decision.value}")
    return 0


def _parse_at(value: str | None) -> datetime:
    if value is None:
        return datetime.now(timezone.utc)
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError as exc:
        raise EvaluationError(f"--at is not valid ISO-8601: {value!r}") from exc
    if dt.tzinfo is None:
        raise EvaluationError("--at must include timezone offset or Z")
    return dt


def _render_result(result: Any, fmt: str) -> str:
    if fmt == "json":
        return json.dumps(_result_to_dict(result), indent=2, sort_keys=True)
    if fmt == "sarif":
        return json.dumps(to_sarif(result), indent=2, sort_keys=True)
    return _render_text(result)


def _result_to_dict(result: Any) -> dict[str, Any]:
    return {
        "decision": result.decision.value,
        "reason": result.reason,
        "matched_windows": list(result.matched_windows),
        "matched_exemptions": list(result.matched_exemptions),
        "context": {
            "environment": result.context.environment,
            "service": result.context.service,
            "at": result.context.at.isoformat(),
            "change_ticket": result.context.change_ticket,
            "emergency": result.context.emergency,
            "actor": result.context.actor,
        },
        "findings": [
            {
                "rule_id": f.rule_id,
                "severity": f.severity.value,
                "message": f.message,
                "window": f.window,
            }
            for f in result.findings
        ],
        "tool": {
            "name": "baysoz-freezegate",
            "version": __version__,
            "author": __author__,
            "email": __email__,
        },
    }


def _render_text(result: Any) -> str:
    lines = [
        f"Decision: {result.decision.value.upper()}",
        f"Reason: {result.reason}",
        f"Environment: {result.context.environment}",
        f"Service: {result.context.service}",
        f"At: {result.context.at.isoformat()}",
        f"Matched windows: {', '.join(result.matched_windows) if result.matched_windows else '-'}",
        (
            "Matched exemptions: "
            f"{', '.join(result.matched_exemptions) if result.matched_exemptions else '-'}"
        ),
    ]
    if result.context.change_ticket:
        lines.append(f"Ticket: {result.context.change_ticket}")
    if result.context.emergency:
        lines.append("Emergency: true")
    if result.findings:
        lines.append("Findings:")
        for finding in result.findings:
            lines.append(f"  - [{finding.severity.value}] {finding.rule_id}: {finding.message}")
    return "\n".join(lines)


def _emit(payload: str, output: str | None) -> None:
    if output:
        Path(output).write_text(payload + "\n", encoding="utf-8")
        return
    print(payload)


if __name__ == "__main__":
    raise SystemExit(main())
