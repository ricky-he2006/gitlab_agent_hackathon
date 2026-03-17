"""
Data models for Aegis Auto-Fix Decision System
"""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum, auto
from typing import Optional, List, Dict, Any, Set


class FixStatus(Enum):
    PENDING = auto()
    AUTO_APPLIED = auto()
    HUMAN_REVIEW = auto()
    MANUAL_REQUIRED = auto()
    APPROVED = auto()
    REJECTED = auto()
    VALIDATED = auto()
    FAILED = auto()


class DomainCluster(Enum):
    SAST = "sast"
    DAST = "dast"
    SCA = "sca"
    SECRETS = "secrets"
    IAC = "iac"


class FixSource(Enum):
    RULE_BASED = "rule_based"
    AI_GENERATED = "ai_generated"
    CLAUDE_GENERATED = "claude_generated"


class ValidationStatus(Enum):
    PASS = "pass"
    FAIL = "fail"
    WARNING = "warning"
    PENDING = "pending"


@dataclass
class SecurityFinding:
    """Represents a security finding from any scanner"""
    finding_id: str
    domain: DomainCluster
    cwe_id: Optional[str]
    severity: str  # critical, high, medium, low
    risk_score: float
    file_path: str
    line_number: int
    function_name: Optional[str]
    description: str
    snippet: str
    branch: str
    commit_sha: str
    blast_radius: str = "low"  # low, medium, high


@dataclass
class ProposedFix:
    """Represents a proposed security fix"""
    fix_id: str
    finding: SecurityFinding
    source: FixSource
    confidence_score: float
    original_code: str
    fixed_code: str
    lines_changed: int
    explanation: str
    transform_rule: Optional[str] = None
    validation_status: ValidationStatus = ValidationStatus.PENDING
    validation_warnings: List[str] = field(default_factory=list)
    validation_errors: List[str] = field(default_factory=list)
    iac_impact: Optional[str] = None  # For IaC: destroy, recreate, update, none
    dependency_change: Optional[Dict[str, Any]] = None  # For SCA


@dataclass
class DecisionResult:
    """Result of the auto-fix decision process"""
    fix_id: str
    status: FixStatus
    decision_reason: str
    criteria_met: Dict[str, bool]
    criteria_failed: List[str]
    claude_second_opinion: Optional[Dict[str, Any]] = None
    timestamp: datetime = field(default_factory=datetime.utcnow)
    mr_iid: Optional[int] = None
    branch_name: Optional[str] = None


@dataclass
class GitLabContext:
    """GitLab repository context"""
    project_id: int
    project_path: str
    default_branch: str
    current_branch: str
    current_commit: str
    mr_iid: Optional[int] = None
    pipeline_id: Optional[int] = None


# Safe CWEs for auto-fix
SAFE_AUTO_FIX_CWES: Set[str] = {
    "CWE-89",    # SQL injection → parameterized queries
    "CWE-79",    # XSS → output encoding
    "CWE-798",   # Hardcoded secret → env var
    "CWE-327",   # Weak crypto → algorithm upgrade
    "CWE-1004",  # Missing httponly flag
    "CWE-614",   # Missing secure flag
}

# Sensitive keywords that require human review
SENSITIVE_KEYWORDS: Set[str] = {
    "auth", "login", "token", "session", "permission", "role",
    "password", "payment", "billing", "admin", "encrypt", "oauth", "jwt",
    "authentication", "authorization", "credential", "secret", "key",
    "private", "certificate", "hash", "salt", "2fa", "mfa", "sso",
}

# Severity thresholds
CRITICAL_SEVERITY = "critical"
HIGH_SEVERITY_THRESHOLD = 7.0
MAX_LINES_CHANGED = 10
MIN_CONFIDENCE_AUTO_APPLY = 0.95
MIN_CONFIDENCE_BORDERLINE = 0.90
MIN_CLAUDE_OVERRIDE_CONFIDENCE = 0.98
