"""Data models for baysoz-freezegate.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum


class Decision(str, Enum):
    ALLOW = "allow"
    DENY = "deny"


class Severity(str, Enum):
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class Window:
    name: str
    start: datetime
    end: datetime
    environments: tuple[str, ...]
    services: tuple[str, ...]
    reason: str
    severity: Severity = Severity.ERROR
    allow_emergency: bool = True

    def matches(self, environment: str, service: str) -> bool:
        env_ok = (
            not self.environments
            or "*" in self.environments
            or environment in self.environments
        )
        svc_ok = not self.services or "*" in self.services or service in self.services
        return env_ok and svc_ok


@dataclass(frozen=True, slots=True)
class Exemption:
    name: str
    environments: tuple[str, ...]
    services: tuple[str, ...]
    ticket: str
    expires_at: datetime | None
    reason: str

    def matches(self, environment: str, service: str, at: datetime) -> bool:
        if self.expires_at is not None and at > self.expires_at:
            return False
        env_ok = (
            not self.environments
            or "*" in self.environments
            or environment in self.environments
        )
        svc_ok = not self.services or "*" in self.services or service in self.services
        return env_ok and svc_ok


@dataclass(frozen=True, slots=True)
class Policy:
    version: int
    timezone: str
    windows: tuple[Window, ...]
    exemptions: tuple[Exemption, ...] = field(default_factory=tuple)
    default_decision: Decision = Decision.ALLOW


@dataclass(frozen=True, slots=True)
class EvaluationContext:
    environment: str
    service: str
    at: datetime
    change_ticket: str | None = None
    emergency: bool = False
    actor: str | None = None


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    severity: Severity
    message: str
    window: str | None = None


@dataclass(frozen=True, slots=True)
class EvaluationResult:
    decision: Decision
    reason: str
    findings: tuple[Finding, ...]
    matched_windows: tuple[str, ...]
    matched_exemptions: tuple[str, ...]
    context: EvaluationContext
