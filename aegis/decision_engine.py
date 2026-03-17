"""
Decision Engine for Aegis Auto-Fix System

Evaluates security fixes against auto-apply criteria.
Defaults to human review whenever there's any doubt.
"""

import logging
import re
from typing import Dict, List, Tuple, Optional, Any
from dataclasses import dataclass

from aegis.models import (
    ProposedFix,
    SecurityFinding,
    DecisionResult,
    FixStatus,
    FixSource,
    ValidationStatus,
    DomainCluster,
    SAFE_AUTO_FIX_CWES,
    SENSITIVE_KEYWORDS,
    HIGH_SEVERITY_THRESHOLD,
    MAX_LINES_CHANGED,
    MIN_CONFIDENCE_AUTO_APPLY,
    MIN_CONFIDENCE_BORDERLINE,
)

logger = logging.getLogger(__name__)


@dataclass
class CriteriaCheck:
    """Result of a single criteria check"""
    name: str
    passed: bool
    message: str
    details: Optional[Dict[str, Any]] = None


class DecisionEngine:
    """
    Evaluates security fixes against auto-apply criteria.

    Philosophy: When in doubt, require human review.
    False negatives (unnecessary review) are far better than
    false positives (auto-applying a bad fix).
    """

    def __init__(self, strict_mode: bool = True):
        self.strict_mode = strict_mode
        self.logger = logging.getLogger(self.__class__.__name__)

    async def evaluate_fix(self, fix: ProposedFix) -> DecisionResult:
        """
        Evaluate a proposed fix against all auto-apply criteria.

        Returns DecisionResult with status and detailed reasoning.
        """
        self.logger.info(f"Evaluating fix {fix.fix_id} for finding {fix.finding.finding_id}")

        criteria_results = []
        criteria_failed = []
        criteria_met = {}

        # Run all criteria checks
        checks = [
            self._check_confidence_score(fix),
            self._check_risk_score(fix),
            self._check_lines_changed(fix),
            self._check_fix_source(fix),
            self._check_validation_status(fix),
            self._check_sensitive_files(fix),
            self._check_cwe_allowlist(fix),
            self._check_dast_exclusion(fix),
            self._check_iac_impact(fix),
            self._check_dependency_bump(fix),
            self._check_secret_blast_radius(fix),
        ]

        for check in checks:
            criteria_results.append(check)
            criteria_met[check.name] = check.passed
            if not check.passed:
                criteria_failed.append(f"{check.name}: {check.message}")
                self.logger.warning(f"Criteria failed: {check.name} - {check.message}")

        # Determine final status
        all_passed = all(check.passed for check in criteria_results)

        if all_passed:
            status = FixStatus.AUTO_APPLIED
            reason = "All auto-apply criteria met"
            self.logger.info(f"Fix {fix.fix_id} approved for auto-apply")
        else:
            # Check if this is a borderline case for second opinion
            if self._is_borderline_case(fix, criteria_results):
                status = FixStatus.PENDING  # Will get second opinion
                reason = "Borderline case - requires second opinion from Claude"
                self.logger.info(f"Fix {fix.fix_id} is borderline, requesting second opinion")
            else:
                status = FixStatus.HUMAN_REVIEW
                reason = f"Failed criteria: {', '.join(criteria_failed[:3])}"
                self.logger.info(f"Fix {fix.fix_id} requires human review")

        return DecisionResult(
            fix_id=fix.fix_id,
            status=status,
            decision_reason=reason,
            criteria_met=criteria_met,
            criteria_failed=criteria_failed,
        )

    def _check_confidence_score(self, fix: ProposedFix) -> CriteriaCheck:
        """Check if confidence score meets threshold"""
        passed = fix.confidence_score >= MIN_CONFIDENCE_AUTO_APPLY
        return CriteriaCheck(
            name="confidence_score",
            passed=passed,
            message=f"Confidence {fix.confidence_score:.2%} >= {MIN_CONFIDENCE_AUTO_APPLY:.2%}"
            if passed else
            f"Confidence {fix.confidence_score:.2%} below threshold {MIN_CONFIDENCE_AUTO_APPLY:.2%}",
            details={"score": fix.confidence_score, "threshold": MIN_CONFIDENCE_AUTO_APPLY}
        )

    def _check_risk_score(self, fix: ProposedFix) -> CriteriaCheck:
        """Check if risk score is below critical threshold"""
        passed = fix.finding.risk_score < HIGH_SEVERITY_THRESHOLD
        return CriteriaCheck(
            name="risk_score",
            passed=passed,
            message=f"Risk score {fix.finding.risk_score} < {HIGH_SEVERITY_THRESHOLD}"
            if passed else
            f"Risk score {fix.finding.risk_score} is critical/high (>= {HIGH_SEVERITY_THRESHOLD})",
            details={"score": fix.finding.risk_score, "threshold": HIGH_SEVERITY_THRESHOLD}
        )

    def _check_lines_changed(self, fix: ProposedFix) -> CriteriaCheck:
        """Check if lines changed is within limit"""
        passed = fix.lines_changed <= MAX_LINES_CHANGED
        return CriteriaCheck(
            name="lines_changed",
            passed=passed,
            message=f"Lines changed {fix.lines_changed} <= {MAX_LINES_CHANGED}"
            if passed else
            f"Lines changed {fix.lines_changed} exceeds limit {MAX_LINES_CHANGED}",
            details={"lines": fix.lines_changed, "limit": MAX_LINES_CHANGED}
        )

    def _check_fix_source(self, fix: ProposedFix) -> CriteriaCheck:
        """Check if fix was generated by rule-based transform, not AI"""
        passed = fix.source == FixSource.RULE_BASED
        return CriteriaCheck(
            name="fix_source",
            passed=passed,
            message=f"Fix source is {fix.source.value}"
            if passed else
            f"Fix source is {fix.source.value} (must be rule_based for auto-apply)",
            details={"source": fix.source.value}
        )

    def _check_validation_status(self, fix: ProposedFix) -> CriteriaCheck:
        """Check if validation passed with zero warnings"""
        passed = (
            fix.validation_status == ValidationStatus.PASS and
            len(fix.validation_warnings) == 0
        )

        if fix.validation_status != ValidationStatus.PASS:
            message = f"Validation status is {fix.validation_status.value}"
        elif len(fix.validation_warnings) > 0:
            message = f"Validation has {len(fix.validation_warnings)} warning(s)"
        else:
            message = "Validation passed with zero warnings"

        return CriteriaCheck(
            name="validation_status",
            passed=passed,
            message=message,
            details={
                "status": fix.validation_status.value,
                "warnings_count": len(fix.validation_warnings),
                "warnings": fix.validation_warnings,
            }
        )

    def _check_sensitive_files(self, fix: ProposedFix) -> CriteriaCheck:
        """Check if fix touches sensitive files/functions"""
        file_path_lower = fix.finding.file_path.lower()
        function_name_lower = (fix.finding.function_name or "").lower()
        code_lower = fix.fixed_code.lower()

        # Check file path
        found_keywords = set()
        for keyword in SENSITIVE_KEYWORDS:
            if keyword in file_path_lower:
                found_keywords.add(f"path:{keyword}")
            if keyword in function_name_lower:
                found_keywords.add(f"function:{keyword}")
            # Check if keyword appears in the fixed code (new code)
            if keyword in code_lower:
                found_keywords.add(f"code:{keyword}")

        passed = len(found_keywords) == 0

        return CriteriaCheck(
            name="sensitive_files",
            passed=passed,
            message="No sensitive keywords found"
            if passed else
            f"Found sensitive keywords: {', '.join(sorted(found_keywords))}",
            details={
                "file_path": fix.finding.file_path,
                "function_name": fix.finding.function_name,
                "keywords_found": sorted(found_keywords),
            }
        )

    def _check_cwe_allowlist(self, fix: ProposedFix) -> CriteriaCheck:
        """Check if CWE is in safe auto-fix list"""
        cwe = fix.finding.cwe_id
        passed = cwe is not None and cwe.upper() in SAFE_AUTO_FIX_CWES

        return CriteriaCheck(
            name="cwe_allowlist",
            passed=passed,
            message=f"CWE {cwe} is in safe auto-fix list"
            if passed else
            f"CWE {cwe} not in safe auto-fix list: {SAFE_AUTO_FIX_CWES}",
            details={"cwe": cwe, "safe_list": list(SAFE_AUTO_FIX_CWES)}
        )

    def _check_dast_exclusion(self, fix: ProposedFix) -> CriteriaCheck:
        """Check if finding is NOT from DAST (DAST fixes always AI-generated)"""
        passed = fix.finding.domain != DomainCluster.DAST

        return CriteriaCheck(
            name="dast_exclusion",
            passed=passed,
            message="Finding is not from DAST"
            if passed else
            "DAST findings are always AI-generated and require human review",
            details={"domain": fix.finding.domain.value}
        )

    def _check_iac_impact(self, fix: ProposedFix) -> CriteriaCheck:
        """Check if IaC fix causes resource destroy/recreate"""
        if fix.finding.domain != DomainCluster.IAC:
            return CriteriaCheck(
                name="iac_impact",
                passed=True,
                message="Not an IaC fix",
                details={"domain": fix.finding.domain.value}
            )

        destructive_impacts = {"destroy", "recreate"}
        passed = fix.iac_impact is None or fix.iac_impact.lower() not in destructive_impacts

        return CriteriaCheck(
            name="iac_impact",
            passed=passed,
            message=f"IaC impact: {fix.iac_impact} (no destructive changes)"
            if passed else
            f"IaC fix causes {fix.iac_impact} - requires human review",
            details={"impact": fix.iac_impact, "destructive": not passed}
        )

    def _check_dependency_bump(self, fix: ProposedFix) -> CriteriaCheck:
        """Check if SCA fix is not a major version bump"""
        if fix.finding.domain != DomainCluster.SCA:
            return CriteriaCheck(
                name="dependency_bump",
                passed=True,
                message="Not an SCA fix",
                details={"domain": fix.finding.domain.value}
            )

        if fix.dependency_change is None:
            return CriteriaCheck(
                name="dependency_bump",
                passed=True,
                message="No dependency change info",
                details={}
            )

        old_version = fix.dependency_change.get("old_version", "")
        new_version = fix.dependency_change.get("new_version", "")

        # Check for major version bump (first number changed)
        old_major = old_version.split(".")[0] if "." in old_version else old_version
        new_major = new_version.split(".")[0] if "." in new_version else new_version

        try:
            is_major_bump = int(old_major) != int(new_major)
        except ValueError:
            is_major_bump = old_major != new_major

        passed = not is_major_bump

        return CriteriaCheck(
            name="dependency_bump",
            passed=passed,
            message=f"Dependency update {old_version} -> {new_version} is not major"
            if passed else
            f"Major version bump {old_version} -> {new_version} requires human review",
            details={
                "old_version": old_version,
                "new_version": new_version,
                "is_major_bump": is_major_bump,
            }
        )

    def _check_secret_blast_radius(self, fix: ProposedFix) -> CriteriaCheck:
        """Check if secret on main/master/production branch with HIGH blast radius"""
        if fix.finding.domain != DomainCluster.SECRETS:
            return CriteriaCheck(
                name="secret_blast_radius",
                passed=True,
                message="Not a secret finding",
                details={"domain": fix.finding.domain.value}
            )

        protected_branches = {"main", "master", "production", "prod"}
        is_protected = fix.finding.branch.lower() in protected_branches
        is_high_blast = fix.finding.blast_radius.lower() == "high"

        passed = not (is_protected and is_high_blast)

        return CriteriaCheck(
            name="secret_blast_radius",
            passed=passed,
            message="Secret not on protected branch with high blast radius"
            if passed else
            f"HIGH blast radius secret on {fix.finding.branch} requires human review",
            details={
                "branch": fix.finding.branch,
                "blast_radius": fix.finding.blast_radius,
                "is_protected": is_protected,
                "is_high_blast": is_high_blast,
            }
        )

    def _is_borderline_case(self, fix: ProposedFix, checks: List[CriteriaCheck]) -> bool:
        """
        Determine if this is a borderline case that warrants a second opinion.

        Borderline: confidence 90-95% and only minor criteria failures
        """
        # Must be in the confidence borderline range
        if not (MIN_CONFIDENCE_BORDERLINE <= fix.confidence_score < MIN_CONFIDENCE_AUTO_APPLY):
            return False

        # Check which criteria failed
        failed_critical = []
        failed_minor = []

        for check in checks:
            if not check.passed:
                if check.name in ["fix_source", "dast_exclusion", "cwe_allowlist"]:
                    failed_critical.append(check.name)
                else:
                    failed_minor.append(check.name)

        # Borderline if only minor criteria failed (not critical ones)
        return len(failed_critical) == 0 and len(failed_minor) <= 2

    async def batch_evaluate(self, fixes: List[ProposedFix]) -> List[DecisionResult]:
        """Evaluate multiple fixes in parallel"""
        results = []
        for fix in fixes:
            result = await self.evaluate_fix(fix)
            results.append(result)
        return results
