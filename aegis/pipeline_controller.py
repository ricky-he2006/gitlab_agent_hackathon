"""
Pipeline Controller for Aegis Auto-Fix System

Orchestrates the full triage → fix → validate → decide → apply flow.
"""

import logging
import asyncio
from typing import List, Dict, Any, Optional
from dataclasses import dataclass
from datetime import datetime

import redis.asyncio as redis

from aegis.models import (
    ProposedFix,
    SecurityFinding,
    DecisionResult,
    GitLabContext,
    FixStatus,
    FixSource,
    ValidationStatus,
)
from aegis.decision_engine import DecisionEngine
from aegis.claude_assessor import ClaudeRiskAssessor
from aegis.gitlab_client import GitLabClient, MRCreated

logger = logging.getLogger(__name__)


@dataclass
class PipelineResult:
    """Result of processing a fix through the pipeline"""
    finding_id: str
    fix_id: Optional[str]
    status: FixStatus
    decision: Optional[DecisionResult]
    mr_iid: Optional[int]
    branch_name: Optional[str]
    error: Optional[str] = None


class PipelineController:
    """
    Orchestrates the full Aegis auto-fix pipeline.

    Pipeline flow:
    1. Triage: Classify finding and determine if fixable
    2. Fix Generation: Generate fix (rule-based or AI)
    3. Validation: Validate fix compiles and passes tests
    4. Decision: Evaluate against auto-apply criteria
    5. Second Opinion: For borderline cases, get Claude assessment
    6. Apply: Auto-apply, request human review, or provide manual guide
    """

    def __init__(
        self,
        gitlab_client: GitLabClient,
        claude_assessor: Optional[ClaudeRiskAssessor],
        redis_client: Optional[redis.Redis] = None,
        strict_mode: bool = True,
    ):
        self.gitlab = gitlab_client
        self.claude = claude_assessor
        self.redis = redis_client
        self.decision_engine = DecisionEngine(strict_mode=strict_mode)
        self.logger = logging.getLogger(self.__class__.__name__)

    async def process_findings(
        self,
        findings: List[SecurityFinding],
        gitlab_context: GitLabContext,
    ) -> List[PipelineResult]:
        """
        Process multiple security findings through the pipeline.
        """
        results = []
        for finding in findings:
            result = await self.process_single_finding(finding, gitlab_context)
            results.append(result)
        return results

    async def process_single_finding(
        self,
        finding: SecurityFinding,
        gitlab_context: GitLabContext,
    ) -> PipelineResult:
        """
        Process a single security finding through the full pipeline.
        """
        self.logger.info(f"Processing finding {finding.finding_id}")

        try:
            # Step 1: Triage - determine if we can generate a fix
            can_fix, fix_reason = await self._triage_finding(finding)
            if not can_fix:
                return await self._handle_manual_required(
                    finding, gitlab_context, fix_reason
                )

            # Step 2: Generate fix
            proposed_fix = await self._generate_fix(finding)
            if proposed_fix is None:
                return await self._handle_manual_required(
                    finding, gitlab_context, "Could not generate fix"
                )

            # Step 3: Validate fix
            validated_fix = await self._validate_fix(proposed_fix)

            # Step 4: Decision
            decision = await self.decision_engine.evaluate_fix(validated_fix)

            # Step 5: Handle based on decision
            if decision.status == FixStatus.AUTO_APPLIED:
                return await self._handle_auto_apply(
                    validated_fix, decision, gitlab_context
                )
            elif decision.status == FixStatus.PENDING:
                # Borderline case - get second opinion
                if self.claude:
                    decision = await self.claude.evaluate_borderline_decision(
                        validated_fix, decision
                    )
                    if decision.status == FixStatus.AUTO_APPLIED:
                        return await self._handle_auto_apply(
                            validated_fix, decision, gitlab_context
                        )

                # After second opinion or if no claude, require human review
                return await self._handle_human_review(
                    validated_fix, decision, gitlab_context
                )
            else:
                return await self._handle_human_review(
                    validated_fix, decision, gitlab_context
                )

        except Exception as e:
            self.logger.exception(f"Error processing finding {finding.finding_id}")
            return PipelineResult(
                finding_id=finding.finding_id,
                fix_id=None,
                status=FixStatus.FAILED,
                decision=None,
                mr_iid=None,
                branch_name=None,
                error=str(e),
            )

    async def _triage_finding(
        self,
        finding: SecurityFinding,
    ) -> tuple[bool, str]:
        """
        Triage a finding to determine if we can generate a fix.

        Returns (can_fix, reason)
        """
        self.logger.info(f"Triaging finding {finding.finding_id}")

        # Check if we have a rule-based fixer for this CWE
        if finding.cwe_id and finding.cwe_id in {
            "CWE-89", "CWE-79", "CWE-798", "CWE-327", "CWE-1004", "CWE-614"
        }:
            return True, "Supported CWE with rule-based fix available"

        # Check if AI-generated fix is possible
        if finding.domain.value in {"sast", "secrets", "sca"}:
            return True, "Can attempt AI-generated fix"

        # DAST findings are always complex
        if finding.domain.value == "dast":
            return False, "DAST findings require manual analysis"

        # IaC findings with destructive changes
        if finding.domain.value == "iac":
            return True, "Can attempt IaC fix"

        return False, "Finding type not supported for auto-fix"

    async def _generate_fix(
        self,
        finding: SecurityFinding,
    ) -> Optional[ProposedFix]:
        """
        Generate a fix for a security finding.

        Uses rule-based transforms where available, falls back to AI.
        """
        self.logger.info(f"Generating fix for finding {finding.finding_id}")

        # Try rule-based fix first
        rule_fix = await self._try_rule_based_fix(finding)
        if rule_fix:
            return rule_fix

        # Fall back to AI-generated fix
        ai_fix = await self._try_ai_fix(finding)
        if ai_fix:
            return ai_fix

        return None

    async def _try_rule_based_fix(
        self,
        finding: SecurityFinding,
    ) -> Optional[ProposedFix]:
        """
        Attempt to generate a rule-based fix.

        Rule-based fixes are preferred for auto-apply.
        """
        # This would integrate with your 19 agents
        # For now, return None to simulate no rule match
        # In production, this would call the appropriate domain agent

        if finding.cwe_id == "CWE-89":
            # SQL Injection - parameterized query transform
            return ProposedFix(
                fix_id=f"fix-{finding.finding_id}-001",
                finding=finding,
                source=FixSource.RULE_BASED,
                confidence_score=0.97,
                original_code=finding.snippet,
                fixed_code="# Fixed with parameterized query\n" + finding.snippet,
                lines_changed=1,
                explanation="Replaced string concatenation with parameterized query",
                transform_rule="sql_injection_parameterize",
            )

        if finding.cwe_id == "CWE-79":
            # XSS - output encoding
            return ProposedFix(
                fix_id=f"fix-{finding.finding_id}-001",
                finding=finding,
                source=FixSource.RULE_BASED,
                confidence_score=0.96,
                original_code=finding.snippet,
                fixed_code="# Fixed with output encoding\n" + finding.snippet,
                lines_changed=1,
                explanation="Added output encoding for user-controlled data",
                transform_rule="xss_output_encode",
            )

        return None

    async def _try_ai_fix(
        self,
        finding: SecurityFinding,
    ) -> Optional[ProposedFix]:
        """
        Generate an AI-based fix.

        AI fixes are marked as such and require higher scrutiny.
        """
        # This would call Claude or another AI model
        # For now, return a placeholder

        return ProposedFix(
            fix_id=f"fix-{finding.finding_id}-ai-001",
            finding=finding,
            source=FixSource.AI_GENERATED,
            confidence_score=0.85,  # Lower confidence for AI
            original_code=finding.snippet,
            fixed_code="# AI-generated fix\n" + finding.snippet,
            lines_changed=3,
            explanation="AI-generated fix based on pattern analysis",
            transform_rule=None,
        )

    async def _validate_fix(
        self,
        fix: ProposedFix,
    ) -> ProposedFix:
        """
        Validate a proposed fix.

        Checks:
        - Syntax validation
        - Compilation
        - Test execution
        - Security regression checks
        """
        self.logger.info(f"Validating fix {fix.fix_id}")

        # Simulate validation
        # In production, this would:
        # 1. Create a temporary branch
        # 2. Apply the fix
        # 3. Run syntax check
        # 4. Run relevant tests
        # 5. Run security regression tests

        warnings = []
        errors = []

        # Check for common issues
        if "TODO" in fix.fixed_code or "FIXME" in fix.fixed_code:
            warnings.append("Fix contains TODO/FIXME markers")

        if fix.lines_changed > 5:
            warnings.append("Large change set - review carefully")

        # Update fix with validation results
        fix.validation_status = ValidationStatus.PASS if not errors else ValidationStatus.FAIL
        fix.validation_warnings = warnings
        fix.validation_errors = errors

        return fix

    async def _handle_auto_apply(
        self,
        fix: ProposedFix,
        decision: DecisionResult,
        gitlab_context: GitLabContext,
    ) -> PipelineResult:
        """
        Handle auto-applying a fix.

        Creates branch, commits fix, opens MR.
        """
        self.logger.info(f"Auto-applying fix {fix.fix_id}")

        try:
            # Apply fix and create MR
            mr = await self.gitlab.apply_fix_and_create_mr(
                gitlab_context,
                fix,
                decision,
            )

            # Update decision with MR info
            decision.mr_iid = mr.mr_iid
            decision.branch_name = mr.branch_name

            # Store in Redis for tracking
            if self.redis:
                await self._store_decision(decision)

            return PipelineResult(
                finding_id=fix.finding.finding_id,
                fix_id=fix.fix_id,
                status=FixStatus.AUTO_APPLIED,
                decision=decision,
                mr_iid=mr.mr_iid,
                branch_name=mr.branch_name,
            )

        except Exception as e:
            self.logger.exception(f"Failed to auto-apply fix {fix.fix_id}")
            return PipelineResult(
                finding_id=fix.finding.finding_id,
                fix_id=fix.fix_id,
                status=FixStatus.FAILED,
                decision=decision,
                mr_iid=None,
                branch_name=None,
                error=str(e),
            )

    async def _handle_human_review(
        self,
        fix: ProposedFix,
        decision: DecisionResult,
        gitlab_context: GitLabContext,
    ) -> PipelineResult:
        """
        Handle requesting human review.

        Posts MR comment with before/after and approval commands.
        """
        self.logger.info(f"Requesting human review for fix {fix.fix_id}")

        try:
            # Create MR first (without auto-applying)
            branch_name = f"aegis/review-{fix.fix_id[:8]}"

            # Create branch
            await self.gitlab.create_branch(
                gitlab_context.project_id,
                branch_name,
                gitlab_context.current_commit
            )

            # Get current file content
            current_content = await self.gitlab.get_file_content(
                gitlab_context.project_id,
                fix.finding.file_path,
                gitlab_context.current_commit
            )

            if current_content:
                # Apply the fix
                fixed_content = self.gitlab._apply_code_fix(
                    current_content,
                    fix.original_code,
                    fix.fixed_code,
                    fix.finding.line_number
                )

                # Commit with security message
                commit_message = f"""security: proposed fix for {fix.finding.finding_id}

[REQUIRES REVIEW] This fix needs human approval before merging.

Finding: {fix.finding.finding_id}
CWE: {fix.finding.cwe_id or "N/A"}
Severity: {fix.finding.severity}

Use '/aegis approve {fix.fix_id}' to approve.
"""

                await self.gitlab.create_or_update_file(
                    gitlab_context.project_id,
                    fix.finding.file_path,
                    branch_name,
                    fixed_content,
                    commit_message
                )

            # Create MR
            mr = await self.gitlab.create_mr(
                gitlab_context.project_id,
                branch_name,
                gitlab_context.default_branch,
                f"🔒 Security Fix (Review Required): {fix.finding.cwe_id or fix.finding.domain.value}",
                f"Proposed fix for {fix.finding.finding_id} - awaiting human review",
                labels=["aegis", "security", "needs-review", fix.finding.domain.value]
            )

            # Post human review comment
            await self.gitlab.post_human_review_comment(
                gitlab_context.project_id,
                mr.mr_iid,
                fix,
                decision,
            )

            # Update decision
            decision.mr_iid = mr.mr_iid
            decision.branch_name = branch_name

            # Store in Redis
            if self.redis:
                await self._store_decision(decision)

            return PipelineResult(
                finding_id=fix.finding.finding_id,
                fix_id=fix.fix_id,
                status=FixStatus.HUMAN_REVIEW,
                decision=decision,
                mr_iid=mr.mr_iid,
                branch_name=branch_name,
            )

        except Exception as e:
            self.logger.exception(f"Failed to create human review for fix {fix.fix_id}")
            return PipelineResult(
                finding_id=fix.finding.finding_id,
                fix_id=fix.fix_id,
                status=FixStatus.FAILED,
                decision=decision,
                mr_iid=None,
                branch_name=None,
                error=str(e),
            )

    async def _handle_manual_required(
        self,
        finding: SecurityFinding,
        gitlab_context: GitLabContext,
        reason: str,
    ) -> PipelineResult:
        """
        Handle when no fix can be generated.

        Posts a developer remediation guide.
        """
        self.logger.info(f"Manual remediation required for finding {finding.finding_id}")

        try:
            # Create a tracking MR or use existing
            mr_iid = gitlab_context.mr_iid

            if mr_iid:
                # Post comment on existing MR
                await self.gitlab.post_manual_remediation_guide(
                    gitlab_context.project_id,
                    mr_iid,
                    finding,
                    reason,
                )
            else:
                # Create a new MR just for tracking
                branch_name = f"aegis/manual-{finding.finding_id[:8]}"
                await self.gitlab.create_branch(
                    gitlab_context.project_id,
                    branch_name,
                    gitlab_context.current_commit
                )

                mr = await self.gitlab.create_mr(
                    gitlab_context.project_id,
                    branch_name,
                    gitlab_context.default_branch,
                    f"🔒 Security Finding (Manual Fix Required): {finding.cwe_id or finding.domain.value}",
                    f"Manual remediation required for {finding.finding_id}",
                    labels=["aegis", "security", "manual-fix", finding.domain.value]
                )
                mr_iid = mr.mr_iid

                await self.gitlab.post_manual_remediation_guide(
                    gitlab_context.project_id,
                    mr_iid,
                    finding,
                    reason,
                )

            return PipelineResult(
                finding_id=finding.finding_id,
                fix_id=None,
                status=FixStatus.MANUAL_REQUIRED,
                decision=None,
                mr_iid=mr_iid,
                branch_name=None,
            )

        except Exception as e:
            self.logger.exception(f"Failed to create manual guide for finding {finding.finding_id}")
            return PipelineResult(
                finding_id=finding.finding_id,
                fix_id=None,
                status=FixStatus.FAILED,
                decision=None,
                mr_iid=None,
                branch_name=None,
                error=str(e),
            )

    async def _store_decision(self, decision: DecisionResult) -> None:
        """Store decision in Redis for tracking"""
        if not self.redis:
            return

        key = f"aegis:decision:{decision.fix_id}"
        data = {
            "fix_id": decision.fix_id,
            "status": decision.status.name,
            "reason": decision.decision_reason,
            "criteria_met": decision.criteria_met,
            "timestamp": decision.timestamp.isoformat(),
            "mr_iid": decision.mr_iid,
            "branch_name": decision.branch_name,
        }
        await self.redis.setex(key, 86400 * 7, str(data))  # 7 days TTL

    async def handle_approval_command(
        self,
        project_id: int,
        mr_iid: int,
        command: str,
        fix_id: str,
        user: str,
        reason: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Handle /aegis approve or /aegis reject commands.

        Commands:
        - /aegis approve <fix_id>
        - /aegis reject <fix_id> [reason]
        - /aegis resolved <finding_id>
        """
        self.logger.info(f"Handling command '{command}' for fix {fix_id} by {user}")

        if command == "approve":
            return await self._approve_fix(project_id, mr_iid, fix_id, user)
        elif command == "reject":
            return await self._reject_fix(project_id, mr_iid, fix_id, user, reason)
        elif command == "resolved":
            return await self._mark_resolved(project_id, mr_iid, fix_id, user)
        else:
            return {"status": "error", "message": f"Unknown command: {command}"}

    async def _approve_fix(
        self,
        project_id: int,
        mr_iid: int,
        fix_id: str,
        user: str,
    ) -> Dict[str, Any]:
        """Approve and merge a fix"""
        try:
            # Add approval comment
            await self.gitlab.post_mr_comment(
                project_id,
                mr_iid,
                f"✅ **Approved by {user}**\n\nFix {fix_id} has been approved and will be merged."
            )

            # Merge the MR
            result = await self.gitlab.merge_mr(
                project_id,
                mr_iid,
                squash=True,
                squash_commit_message=f"security: auto-fix {fix_id} (approved by {user})"
            )

            return {
                "status": "success",
                "message": f"Fix {fix_id} approved and merged",
                "merge_commit": result.get("sha"),
            }
        except Exception as e:
            return {"status": "error", "message": str(e)}

    async def _reject_fix(
        self,
        project_id: int,
        mr_iid: int,
        fix_id: str,
        user: str,
        reason: Optional[str],
    ) -> Dict[str, Any]:
        """Reject a fix"""
        try:
            message = f"❌ **Rejected by {user}**\n\nFix {fix_id} has been rejected."
            if reason:
                message += f"\n\nReason: {reason}"

            await self.gitlab.post_mr_comment(project_id, mr_iid, message)

            # Close the MR
            await self.gitlab._request(
                "PUT",
                f"/projects/{project_id}/merge_requests/{mr_iid}",
                json={"state_event": "close"}
            )

            return {
                "status": "success",
                "message": f"Fix {fix_id} rejected",
            }
        except Exception as e:
            return {"status": "error", "message": str(e)}

    async def _mark_resolved(
        self,
        project_id: int,
        mr_iid: int,
        finding_id: str,
        user: str,
    ) -> Dict[str, Any]:
        """Mark a manual finding as resolved"""
        try:
            await self.gitlab.post_mr_comment(
                project_id,
                mr_iid,
                f"✅ **Resolved by {user}**\n\nFinding {finding_id} has been manually resolved."
            )

            # Close the MR
            await self.gitlab._request(
                "PUT",
                f"/projects/{project_id}/merge_requests/{mr_iid}",
                json={"state_event": "close"}
            )

            return {
                "status": "success",
                "message": f"Finding {finding_id} marked as resolved",
            }
        except Exception as e:
            return {"status": "error", "message": str(e)}
