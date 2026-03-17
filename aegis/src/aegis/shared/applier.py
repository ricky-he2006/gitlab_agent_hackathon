# Applier Agent (APP)

"""
The Applier Agent is the only agent with write access to the source repository.
It creates the remediation branch, applies all approved fixes atomically, and opens
the remediation MR.
"""

from typing import Optional

from aegis.models import (
    ApprovalToken,
    ValidatedFix,
    RemediationBranch,
    RemediationMR,
    DecisionEvent,
    DecisionRecord,
)
from aegis.claude import ClaudeClient
from aegis.gitlab import GitLabClient
from aegis.queue import RedisQueue
from aegis.database import LearningDatabase


class ApplierAgent:
    """Applier Agent - APP"""

    def __init__(
        self,
        gitlab_client: Optional[GitLabClient] = None,
        claude_client: Optional[ClaudeClient] = None,
        redis_client=None,
        db_client=None,
    ):
        self.gitlab = gitlab_client or GitLabClient()
        self.claude = claude_client or ClaudeClient()
        self.redis = redis_client
        self.queue = RedisQueue(self.redis) if self.redis else None
        self.db = db_client or LearningDatabase()

    async def apply_fixes(self, token: ApprovalToken, approved_fixes: list[ValidatedFix], source_branch: str, mr_metadata: dict) -> tuple[RemediationBranch, RemediationMR]:
        """Apply approved fixes and create remediation MR."""
        # Step 1: Verify token
        self._verify_token(token)

        # Step 2: Merge customizations
        fixes_with_customizations = self._merge_customizations(token, approved_fixes)

        # Step 3: Create branch
        branch_name = self._create_branch(source_branch)
        branch = RemediationBranch(
            name=branch_name,
            commit_shas=[],
            source_branch=source_branch,
        )

        # Step 4: Apply fixes
        fix_results = await self._apply_fixes(branch_name, fixes_with_customizations, mr_metadata)

        # Step 5: Create MR
        mr = await self._create_remediation_mr(
            branch_name,
            source_branch,
            fixes_with_customizations,
            mr_metadata,
        )

        # Step 6: Record decisions
        await self._record_decisions(fixes_with_customizations, token)

        # Step 7: Post comment on source MR
        await self._post_source_mr_comment(mr, mr_metadata)

        return branch, mr

    def _verify_token(self, token: ApprovalToken) -> None:
        """Verify the approval token is valid."""
        # In real implementation, verify HMAC signature
        # Verify timestamp is within 24 hours
        # Verify fix_ids match

        import hmac
        import hashlib

        secret = "your-secret-key"  # Would use config
        expected_sig = hmac.new(
            secret.encode(),
            f"{token.fix_ids}{token.approved_by}{token.approval_timestamp}".encode(),
            hashlib.sha256,
        ).hexdigest()

        if token.token_signature != expected_sig:
            raise ValueError("Invalid token signature")

        # Check timestamp (simplified)
        from datetime import datetime, timedelta
        cutoff = datetime.utcnow() - timedelta(hours=24)
        if token.approval_timestamp < cutoff:
            raise ValueError("Token expired")

    def _merge_customizations(self, token: ApprovalToken, approved_fixes: list[ValidatedFix]) -> list[ValidatedFix]:
        """Merge any customizations made by the developer."""
        # In real implementation, apply customisation diffs to fixes
        return approved_fixes

    def _create_branch(self, source_branch: str) -> str:
        """Create a new remediation branch."""
        import time
        timestamp = int(time.time())
        branch_name = f"refs/heads/aegis-fixes-{timestamp}"

        # Create branch via GitLab API
        try:
            project_id = "123"  # Would use actual project
            self.gitlab.create_branch(project_id, f"aegis-fixes-{timestamp}", source_branch)
        except Exception:
            pass  # Branch may already exist

        return f"aegis-fixes-{timestamp}"

    async def _apply_fixes(self, branch_name: str, fixes: list[ValidatedFix], mr_metadata: dict) -> list[dict]:
        """Apply fixes to the branch."""
        results = []
        project_id = mr_metadata.get("project_id", "123")

        for fix in fixes:
            fix_proposal = fix.fix_proposal
            file_path = fix_proposal.finding_id  # Would use actual file path

            try:
                # Apply fix to file
                self.gitlab.create_commit(
                    project_id=project_id,
                    branch_name=branch_name,
                    file_path=file_path,
                    content=fix_proposal.fixed_code,
                    message=self._format_commit_message(fix_proposal, mr_metadata),
                )
                results.append({
                    "status": "success",
                    "fix_id": fix_proposal.finding_id,
                })
            except Exception as e:
                results.append({
                    "status": "failed",
                    "fix_id": fix_proposal.finding_id,
                    "error": str(e),
                })

        return results

    def _format_commit_message(self, fix_proposal, mr_metadata: dict) -> str:
        """Format commit message with security context."""
        return f"""security({fix_proposal.domain.value}): fix {fix_proposal.finding_id}

- {fix_proposal.explanation}
- Resolves: {fix_proposal.finding_id}
- Approved-by: @{mr_metadata.get('author_username', 'unknown')}
"""

    async def _create_remediation_mr(
        self,
        branch_name: str,
        source_branch: str,
        fixes: list[ValidatedFix],
        mr_metadata: dict,
    ) -> RemediationMR:
        """Create the remediation merge request."""
        project_id = mr_metadata.get("project_id", "123")

        # Build MR description
        description = self._build_mr_description(fixes, mr_metadata)

        try:
            mr = self.gitlab.create_merge_request(
                project_id=project_id,
                source_branch=branch_name,
                target_branch=source_branch,
                title=f"Aegis: Fix {len(fixes)} security findings from !{mr_metadata.get('mr_iid', 'unknown')}",
                description=description,
            )

            return RemediationMR(
                iid=str(mr.get("iid", "")) if mr else "",
                url=mr.get("web_url", "") if mr else "",
                source_mr_iid=mr_metadata.get("mr_iid", ""),
                fixes_applied=len(fixes),
            )
        except Exception:
            return RemediationMR(
                iid="",
                url="",
                source_mr_iid=mr_metadata.get("mr_iid", ""),
                fixes_applied=len(fixes),
            )

    def _build_mr_description(self, fixes: list[ValidatedFix], mr_metadata: dict) -> str:
        """Build the MR description."""
        lines = [
            "# Aegis Security Remediation",
            "",
            f"**Source MR:** !{mr_metadata.get('mr_iid', 'unknown')}",
            "",
            "## Fix Summary",
            "",
        ]

        for fix in fixes:
            fp = fix.fix_proposal
            lines.append(f"- **{fp.finding_id}**: {fp.explanation} (`{fp.domain.value}`)")

        lines.extend([
            "",
            "## Validation Status",
            "",
        ])

        for fix in fixes:
            status = fix.validation_result.status.value.upper()
            lines.append(f"- {fix.fix_proposal.finding_id}: [{status}](link)")

        return "\n".join(lines)

    async def _record_decisions(self, fixes: list[ValidatedFix], token: ApprovalToken) -> None:
        """Record approval decisions in the learning database."""
        for fix in fixes:
            record = DecisionRecord(
                fix_id=fix.fix_proposal.finding_id,
                domain=fix.fix_proposal.domain,
                event_type=DecisionEvent.APPROVE,
                user=token.approved_by,
                time_to_decision=0.0,  # Would track actual time
                approved_by=token.approved_by,
            )
            await self.db.record_decision(record)

    async def _post_source_mr_comment(self, mr: RemediationMR, mr_metadata: dict) -> None:
        """Post comment on the source MR referencing the remediation MR."""
        project_id = mr_metadata.get("project_id", "123")
        note = f"Aegis created remediation MR !{mr.iid or 'new-mr'} with {mr.fixes_applied} approved fixes."

        try:
            self.gitlab.post_comment(
                project_id=project_id,
                noteable_type="merge_request",
                noteable_iid=int(mr_metadata.get("mr_iid", 0)),
                note=note,
            )
        except Exception:
            pass  # Comment may fail if MR no longer exists

    async def run(self) -> None:
        """Run the applier agent continuously."""
        print("Applier Agent (APP) running...")
        queue_name = "aegis:queue:apply"

        while True:
            message = await self.queue.pop(queue_name, timeout=1)
            if message:
                token_data = message.get("approval_token", {})
                token = ApprovalToken(**token_data)

                fixes_data = message.get("approved_fixes", [])
                fixes = [ValidatedFix(**f) for f in fixes_data]

                source_branch = message.get("source_branch", "main")
                mr_meta = message.get("mr_metadata", {})

                try:
                    branch, mr = await self.apply_fixes(token, fixes, source_branch, mr_meta)
                    print(f"Applied fixes: {mr.fixes_applied}, branch={branch.name}")
                except ValueError as e:
                    print(f"Token verification failed: {e}")
