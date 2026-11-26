"""Domain errors for baysoz-freezegate.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations


class FreezeGateError(Exception):
    """Base error for freeze gate failures."""


class PolicyLoadError(FreezeGateError):
    """Raised when a policy file cannot be loaded or validated."""


class EvaluationError(FreezeGateError):
    """Raised when evaluation input is invalid."""
