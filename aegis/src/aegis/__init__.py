# Aegis package initialization

"""Aegis - AI-Enabled Guard for Integrated Security."""

from aegis.models import (
    Severity,
    Domain,
    FixStrategy,
    ValidationStatus,
    ConfidenceClass,
    BlastRadius,
    AegisFinding,
    TriagedFinding,
    FixProposal,
    ValidationResult,
    ValidatedFix,
    FailedFix,
    ApprovalToken,
    DecisionEvent,
    DecisionRecord,
    MROutcome,
    EscalationTrigger,
    DeveloperGuide,
    EscalationEmail,
    GitLabIssue,
)

__all__ = [
    "Severity",
    "Domain",
    "FixStrategy",
    "ValidationStatus",
    "ConfidenceClass",
    "BlastRadius",
    "AegisFinding",
    "TriagedFinding",
    "FixProposal",
    "ValidationResult",
    "ValidatedFix",
    "FailedFix",
    "ApprovalToken",
    "DecisionEvent",
    "DecisionRecord",
    "MROutcome",
    "EscalationTrigger",
    "DeveloperGuide",
    "EscalationEmail",
    "GitLabIssue",
]

# Version
__version__ = "0.1.0"
