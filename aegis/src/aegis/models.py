# Core data models for Aegis agent system

"""
Base types and schemas used throughout the Aegis security automation system.
"""

from datetime import datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field

# Re-export utility functions for convenient imports
from aegis.utils import (  # noqa: F401
    calculate_risk_score,
    classify_confidence,
    generate_finding_hash,
    generate_cross_domain_hash,
    detect_language_from_extension,
    extract_function_from_code,
)


# ============================================================================
# enums
# ============================================================================


class Severity(Enum):
    """Vulnerability severity levels."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Domain(Enum):
    """Domain clusters in Aegis."""
    SAST = "sast"
    DAST = "dast"
    SCA = "sca"
    SECRETS = "secrets"
    IAC = "iac"


class FixStrategy(Enum):
    """Strategy for generating fixes."""
    AUTO_FIX = "auto_fix"  # Rule-based AST transformation
    AI_ASSISTED = "ai_assisted"  # Claude 3.5 Sonnet
    MANUAL_REQUIRED = "manual_required"  # Only provide guidance


class ValidationStatus(Enum):
    """Status of fix validation."""
    PASS = "pass"
    WARN = "warn"
    FAIL = "fail"


class ConfidenceClass(Enum):
    """Confidence level for fix automation."""
    AUTO_FIX_SAFE = "auto_fix_safe"  # >= 95% confidence
    AI_ASSISTED = "ai_assisted"  # 70-94% confidence
    MANUAL_REQUIRED = "manual_required"  # < 70% confidence


class BlastRadius(Enum):
    """Blast radius assessment for secrets."""
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class EscalationTier(Enum):
    """Escalation tier for human review."""
    TIER_1 = "tier_1"  # Automated handling
    TIER_2 = "tier_2"  # Developer guide
    TIER_3 = "tier_3"  # Security team email


# ============================================================================
# Core Finding Schema
# ============================================================================


class AegisFinding(BaseModel):
    """
    Canonical finding schema used throughout Aegis.
    This is the normalized output from the Orchestrator.
    """
    id: str = Field(description="Unique finding ID")
    domain: Domain = Field(description="Domain cluster for dispatch")

    # Vulnerability details
    vuln_type: str = Field(description="Vulnerability category (e.g., 'SQL Injection')")
    cwe_id: Optional[str] = Field(default=None, description="CWE identifier")
    severity: Severity = Field(description="Risk severity")
    scanner_message: str = Field(description="Original scanner message")

    # Location
    file_path: Optional[str] = Field(default=None, description="Source file path")
    line_start: Optional[int] = Field(default=None, description="Start line number")
    line_end: Optional[int] = Field(default=None, description="End line number")
    column_start: Optional[int] = Field(default=None)
    column_end: Optional[int] = Field(default=None)

    # Additional context
    code_snippet: Optional[str] = Field(default=None, description="Vulnerable code snippet")
    repository_url: Optional[str] = Field(default=None, description="GitLab repository URL")
    commit_sha: Optional[str] = Field(default=None, description="Commit SHA where finding occurs")
    branch: Optional[str] = Field(default=None, description="Branch containing finding")

    # Scanner metadata
    scanner_name: str = Field(description="Original scanner name")
    scanner_rules: list[str] = Field(default_factory=list, description="Rule IDs that triggered")
    evidence_sources: list[str] = Field(default_factory=list, description="Source scanners for dedup")

    # Risk assessment (from Orchestrator)
    risk_score: float = Field(ge=0, le=10, description="Calculated risk score", default=0.0)
    confidence: float = Field(ge=0, le=1, description="Fix automation confidence (0-1)", default=0.0)
    confidence_class: ConfidenceClass = Field(description="Confidence classification", default=ConfidenceClass.AI_ASSISTED)
    cross_domain: bool = Field(default=False, description="Merged from cross-domain findings")

    # Timestamps
    created_at: datetime = Field(default_factory=datetime.utcnow)
    found_at: datetime = Field(default_factory=datetime.utcnow)


class TriagedFinding(BaseModel):
    """
    Enriched finding with domain-specific analysis.
    Output from S-1, D-1, C-1, K-1, I-1 triage agents.
    """
    base_finding: AegisFinding = Field(description="Original finding")

    # Domain-specific context
    code_context: Optional[str] = Field(default=None, description="Full code snippet with context")
    framework: Optional[str] = Field(default=None, description="Detected framework")
    language: Optional[str] = Field(default=None, description="Detected language")
    sub_type: Optional[str] = Field(default=None, description="Vulnerability sub-type")

    # Analysis results
    fix_strategy: FixStrategy = Field(description="Assigned fix strategy")
    confidence_adjusted: float = Field(ge=0, le=1, description="Adjusted confidence score")
    analysis_notes: list[str] = Field(default_factory=list, description="Analysis notes")

    # Fix strategy details
    rule_id: Optional[str] = Field(default=None, description="Rule-based fix rule ID")

    # Domain-specific fields
    # SAST
    imports: Optional[list[str]] = Field(default=None, description="File imports")
    # DAST
    injection_vector: Optional[str] = Field(default=None, description="Injection parameter")
    http_context: Optional[dict] = Field(default=None, description="HTTP request/response")
    # SCA
    package_name: Optional[str] = Field(default=None, description="Affected package")
    current_version: Optional[str] = Field(default=None, description="Current version")
    safe_version: Optional[str] = Field(default=None, description="Safe version to upgrade to")
    # Secrets
    secret_type: Optional[str] = Field(default=None, description="Type of secret detected")
    provider: Optional[str] = Field(default=None, description="Provider (AWS, GitHub, etc.)")
    blast_radius_report: Optional[dict] = Field(default=None, description="Blast radius assessment")
    escalate: bool = Field(default=False, description="Always escalate this finding")
    # IaC
    resource_type: Optional[str] = Field(default=None, description="Cloud resource type")
    resource_name: Optional[str] = Field(default=None, description="Resource identifier")
    compliance_violations: list[str] = Field(default_factory=list, description="Compliance frameworks violated")
    deployment_status: Optional[str] = Field(default=None, description="Deployed vs in-code-only")


class FixProposal(BaseModel):
    """
    Proposed fix for a vulnerability.
    Output from S-2, D-2, C-2, K-2, I-2 fix agents.
    """
    finding_id: str = Field(description="ID of the finding being fixed")
    domain: Domain = Field(description="Domain of the finding")

    # Fix details
    fix_type: str = Field(description="Type of fix: 'rule_based' or 'ai_assisted'")
    original_code: str = Field(description="Original vulnerable code")
    fixed_code: str = Field(description="Fixed code (may be empty for manual_required)")

    # Output format
    diff: str = Field(description="Unified diff format")
    explanation: str = Field(description="Explanation of the fix")

    # Metadata
    lines_changed: int = Field(description="Number of lines changed")
    ai_model_used: Optional[str] = Field(default=None, description="Model used: 'claude_3_5_sonnet', 'gemini_1_5_pro'")
    confidence: float = Field(ge=0, le=1, description="Confidence in fix correctness")

    # Domain-specific fields
    # SAST
    rule_id: Optional[str] = Field(default=None)
    # DAST
    runtime_evidence: Optional[dict] = Field(default=None, description="HTTP request/response evidence")
    # SCA
    manifest_diff: Optional[str] = Field(default=None, description="Dependency manifest diff")
    code_changes_required: Optional[list[dict]] = Field(
        default=None,
        description="Code changes needed alongside manifest update"
    )
    # Secrets
    env_var_name: Optional[str] = Field(default=None, description="Generated env var name")
    rotation_checklist: Optional[dict] = Field(default=None, description="Rotation instructions")
    git_history_instructions: Optional[str] = Field(default=None, description="Git history scrub instructions")
    # IaC
    iac_diff: Optional[str] = Field(default=None, description="IaC diff")
    plan_diff: Optional[str] = Field(default=None, description="Terraform plan diff")
    destroy_recreate_flag: bool = Field(default=False, description="Resource will be destroyed/recreated")


class ValidationResult(BaseModel):
    """
    Validation result for a fix proposal.
    Output from S-3, D-3, C-3, K-3, I-3 validation agents.
    """
    fix_id: str = Field(description="ID of the fix being validated")
    domain: Domain = Field(description="Domain of the fix")

    # Overall status
    status: ValidationStatus = Field(description="Validation result: PASS, WARN, or FAIL")

    # Check results
    syntax_check: bool = Field(description="Syntax validation passed", default=False)
    syntax_error: Optional[str] = Field(default=None, description="Syntax error message if failed")

    security_rescan: bool = Field(description="Security re-scan passed", default=False)
    new_findings: list[dict] = Field(default_factory=list, description="New findings introduced")

    import_validation: bool = Field(description="Import validation passed", default=False)
    auth_change_warning: bool = Field(default=False, description="Auth/authz code was modified")

    tests_run: bool = Field(description="Tests were executed", default=False)
    tests_passed: bool = Field(default=True, description="Test execution passed")
    test_timeout: bool = Field(default=False, description="Test execution timed out")

    # Domain-specific
    # DAST
    staging_deployed: bool = Field(default=False, description="Deployed to staging for DAST")
    staging_scan_evidence: Optional[dict] = Field(default=None, description="ZAP re-scan evidence")
    # SCA
    install_log: Optional[str] = Field(default=None, description="Install simulation log")
    new_cve_found: list[dict] = Field(default_factory=list, description="New CVEs introduced")
    # Secrets
    residual_occurrences: list[str] = Field(default_factory=list, description="Secret found in other files")
    git_history_affected: bool = Field(default=False, description="Secret in git history")
    ci_action_required: bool = Field(default=False, description="CI variable needs manual setup")
    # IaC
    plan_analysis: list[dict] = Field(default_factory=list, description="Plan analysis results")
    destroy_recreate_details: list[dict] = Field(default_factory=list, description="Resources to destroy/recreate")
    compliance_verified: bool = Field(default=True, description="Compliance controls verified")

    # General flags
    oversized_fix: bool = Field(default=False, description="Fix exceeds line limit")
    multi_function_change: bool = Field(default=False, description="Multiple functions changed")

    # Validation timestamp
    validated_at: datetime = Field(default_factory=datetime.utcnow)
    validation_notes: list[str] = Field(default_factory=list, description="Validation notes")


class ValidatedFix(BaseModel):
    """Fix that passed validation (PASS or WARN status)."""
    fix_proposal: FixProposal = Field(description="Original fix proposal")
    validation_result: ValidationResult = Field(description="Validation result")


class FailedFix(BaseModel):
    """Fix that failed validation."""
    fix_proposal: FixProposal = Field(description="Original fix proposal")
    validation_result: ValidationResult = Field(description="Validation result")
    failure_reason: str = Field(description="Reason for failure")


# ============================================================================
# Approval & Application
# ============================================================================


class ApprovalToken(BaseModel):
    """Cryptographically signed approval token."""
    fix_ids: list[str] = Field(description="IDs of approved fixes")
    approved_by: str = Field(description="GitLab username of approver")
    approval_timestamp: datetime = Field(description="Approval timestamp")
    token_signature: str = Field(description="HMAC signature")


class RemediationBranch(BaseModel):
    """Created remediation branch."""
    name: str = Field(description="Branch name")
    commit_shas: list[str] = Field(description="Commit SHAs in branch")
    source_branch: str = Field(description="Source branch")


class RemediationMR(BaseModel):
    """Created remediation MR."""
    iid: str = Field(description="MR IID")
    url: str = Field(description="MR URL")
    source_mr_iid: str = Field(description="Source MR IID")
    fixes_applied: int = Field(description="Number of fixes applied")


class DecisionEvent(Enum):
    """Types of human decisions."""
    APPROVE = "approve"
    REJECT = "reject"
    CUSTOMISE = "customise"


class DecisionRecord(BaseModel):
    """Record of a human decision."""
    fix_id: str = Field(description="Fix that was decided on")
    domain: Domain = Field(description="Domain of the fix")
    event_type: DecisionEvent = Field(description="Type of decision")
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    user: str = Field(description="GitLab username of decision maker")
    time_to_decision: float = Field(description="Time from fix ready to decision (seconds)")
    modification_diff: Optional[str] = Field(default=None, description="Customisation diff")
    rejection_reason: Optional[str] = Field(default=None, description="Reason for rejection")
    approved_by: Optional[str] = Field(default=None, description="GitLab username")


class MRResult(Enum):
    """Result of remediation MR."""
    MERGED = "merged"
    CLOSED = "closed"


class MROutcome(BaseModel):
    """Outcome of a remediation MR."""
    fix_ids: list[str] = Field(description="Fixes in the MR")
    result: MRResult = Field(description="Final result")
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    close_reason: Optional[str] = Field(default=None, description="Reason for closing")


# ============================================================================
# Escalation
# ============================================================================


class EscalationTrigger(BaseModel):
    """Trigger for escalation."""
    finding: AegisFinding = Field(description="Triggering finding")
    reason: str = Field(description="Reason for escalation")
    blast_radius_report: Optional[dict] = Field(default=None, description="Secrets blast radius")
    compliance_violations: Optional[list[str]] = Field(default=None, description="Compliance violations")


class DeveloperGuide(BaseModel):
    """Developer-friendly remediation guide."""
    title: str = Field(description="Guide title")
    content: str = Field(description="Markdown content")
    finding_id: str = Field(description="Associated finding ID")


class EscalationEmail(BaseModel):
    """Security team escalation email."""
    to: list[str] = Field(description="Recipients")
    subject: str = Field(description="Email subject")
    html_body: str = Field(description="HTML email body")
    finding_id: str = Field(description="Associated finding ID")


class GitLabIssue(BaseModel):
    """Created GitLab issue."""
    iid: str = Field(description="Issue IID")
    url: str = Field(description="Issue URL")
    title: str = Field(description="Issue title")
    labels: list[str] = Field(default_factory=list, description="Issue labels")
    due_date: Optional[datetime] = Field(default=None, description="Due date")
