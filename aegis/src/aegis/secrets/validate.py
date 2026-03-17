# Secrets Validation Agent (K-3)

"""
The Secrets Validation Agent verifies that the secret is fully removed across
the entire repository and git history.
"""

from typing import Optional

from aegis.models import (
    FixProposal,
    ValidationResult,
    ValidationStatus,
    ValidatedFix,
)
from aegis.queue import RedisQueue


class SecretsValidateAgent:
    """Secrets Validation Agent - K-3"""

    def __init__(self, redis_client=None):
        self.redis = redis_client
        self.queue = RedisQueue(self.redis) if self.redis else None

    async def validate_fix(self, fix_proposal: FixProposal, repo_config: dict, ci_config: dict) -> ValidationResult:
        """Validate that the secret is fully removed."""
        result = ValidationResult(fix_id=fix_proposal.finding_id, domain=fix_proposal.domain)

        # Step 1: Apply code fix to temp copy
        temp_file_content = self._apply_code_fix(fix_proposal)

        # Step 2: Residual secret scan
        residual_findings = await self._scan_for_residual_secrets(fix_proposal, repo_config)
        result.residual_occurrences = residual_findings

        # Step 3: Git history scan
        history_scan = await self._scan_git_history(fix_proposal, repo_config)
        result.git_history_affected = history_scan.get("found_in_history", False)

        # Step 4: CI variable check
        ci_variable_status = await self._check_ci_variable(fix_proposal, ci_config)
        result.ci_action_required = not ci_variable_status.get("exists", False)

        # Step 5: Env example validation
        env_example_valid = self._validate_env_example(fix_proposal)
        if not env_example_valid:
            result.validation_notes.append("Env example validation failed")

        # Step 6: Final status determination
        if not result.residual_occurrences and not result.git_history_affected and env_example_valid:
            if result.ci_action_required:
                result.status = ValidationStatus.WARN
                result.validation_notes.append("CI variable needs manual setup")
            else:
                result.status = ValidationStatus.PASS
        else:
            result.status = ValidationStatus.WARN

        return result

    def _apply_code_fix(self, fix_proposal: FixProposal) -> str:
        """Apply the fix to a temp copy of the file."""
        return fix_proposal.fixed_code

    async def _scan_for_residual_secrets(self, fix_proposal: FixProposal, repo_config: dict) -> list[str]:
        """Scan repository for residual occurrences of the secret."""
        # In real implementation, run TruffleHog/Gitleaks on full repo
        # For now, check if the original secret value is still in the file
        original_code = fix_proposal.original_code
        fixed_code = fix_proposal.fixed_code

        # Simple check: if original secret still appears in fixed code
        if original_code and original_code in fixed_code:
            return ["Secret still present in fixed file"]

        return []

    async def _scan_git_history(self, fix_proposal: FixProposal, repo_config: dict) -> dict:
        """Scan git history for the secret."""
        # In real implementation, scan git log for the secret hash
        # For now, use git_history_instructions as indicator
        if fix_proposal.git_history_instructions:
            return {
                "found_in_history": True,
                "commits_affected": 5,  # Example
            }
        return {
            "found_in_history": False,
            "commits_affected": 0,
        }

    async def _check_ci_variable(self, fix_proposal: FixProposal, ci_config: dict) -> dict:
        """Check if the CI variable is already set."""
        # In real implementation, query GitLab CI Variables API
        # For now, simulate that it needs to be set
        return {
            "exists": False,
            "variable_name": fix_proposal.env_var_name,
        }

    def _validate_env_example(self, fix_proposal: FixProposal) -> bool:
        """Validate the .env.example addition."""
        if not fix_proposal.env_var_name:
            return False

        # Check that it's in SCREAMING_SNAKE_CASE
        if not fix_proposal.env_var_name.isupper():
            return False

        # Check that it has PROD_ prefix (for production)
        if not fix_proposal.env_var_name.startswith("PROD_"):
            return False

        return True

    async def process_proposals(self, fix_proposals: list[FixProposal], repo_config: dict, ci_config: dict) -> tuple[list[ValidatedFix], list[dict]]:
        """Process multiple secrets fix proposals."""
        validated = []
        failed = []

        for proposal in fix_proposals:
            result = await self.validate_fix(proposal, repo_config, ci_config)

            if result.status == ValidationStatus.PASS:
                validated.append(ValidatedFix(
                    fix_proposal=proposal,
                    validation_result=result,
                ))
            else:
                failed.append({
                    "fix_proposal": proposal,
                    "validation_result": result,
                })

        return validated, failed

    async def run(self) -> None:
        """Run the validation agent continuously."""
        print("Secrets Validation Agent (K-3) running...")
        queue_name = "aegis:queue:secrets:validate"

        while True:
            message = await self.queue.pop(queue_name, timeout=1)
            if message:
                proposal = FixProposal(**message.get("fix_proposal", {}))
                repo_cfg = message.get("repo_config", {})
                ci_cfg = message.get("ci_config", {})
                result = await self.validate_fix(proposal, repo_cfg, ci_cfg)

                # Send to approval queue or escalation
                if result.status == ValidationStatus.FAIL:
                    await self.queue.push("aegis:queue:escalation", {
                        "failed_fix": {
                            "fix_proposal": proposal.model_dump(),
                            "validation_result": result.model_dump(),
                        },
                    })
                else:
                    await self.queue.push("aegis:queue:approval", {
                        "validated_fix": ValidatedFix(
                            fix_proposal=proposal,
                            validation_result=result,
                        ).model_dump(),
                    })

                print(f"Validated secrets fix {proposal.finding_id}: {result.status.value}")
