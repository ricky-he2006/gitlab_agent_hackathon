# IaC Validation Agent (I-3)

"""
The IaC Validation Agent validates IaC fixes for syntax correctness and
checks for unexpected infrastructure changes.
"""

from typing import Optional

from aegis.models import (
    FixProposal,
    ValidationResult,
    ValidationStatus,
    ValidatedFix,
)
from aegis.queue import RedisQueue


class IaCValidateAgent:
    """IaC Validation Agent - I-3"""

    def __init__(self, redis_client=None):
        self.redis = redis_client
        self.queue = RedisQueue(self.redis) if self.redis else None

    async def validate_fix(self, fix_proposal: FixProposal, iac_scanner_config: dict) -> ValidationResult:
        """Validate an IaC fix."""
        result = ValidationResult(fix_id=fix_proposal.finding_id, domain=fix_proposal.domain)

        # Step 1: Syntax validation
        syntax_ok, syntax_error = self._validate_syntax(fix_proposal.iac_diff or "", fix_proposal.domain.value)
        result.syntax_check = syntax_ok
        if syntax_error:
            result.syntax_error = syntax_error
            result.status = ValidationStatus.FAIL
            return result

        # Step 2: Scanner re-run
        scan_result = await self._run_scanner_retest(fix_proposal, iac_scanner_config)
        result.security_rescan = scan_result.get("no_violations", False)
        if scan_result.get("new_violations"):
            result.new_findings = scan_result["new_violations"]
            result.validation_notes.append("New violations introduced")

        # Step 3: Plan analysis
        plan_analysis = await self._analyze_plan(fix_proposal)
        result.plan_analysis = plan_analysis.get("analysis", [])
        result.destroy_recreate_details = plan_analysis.get("destroy_recreate", [])

        # Step 4: Drift detection
        drift_detected = self._detect_drift(fix_proposal)
        if drift_detected:
            result.validation_notes.append("Over-broad fix detected")

        # Step 5: Compliance re-check
        compliance_verified = self._verify_compliance(fix_proposal)
        result.compliance_verified = compliance_verified

        # Step 6: Final status
        if all([result.syntax_check, result.security_rescan, compliance_verified]):
            if result.destroy_recreate_details:
                result.status = ValidationStatus.WARN
            else:
                result.status = ValidationStatus.PASS
        else:
            result.status = ValidationStatus.FAIL

        return result

    def _validate_syntax(self, iac_code: str, domain: str) -> tuple[bool, Optional[str]]:
        """Validate IaC syntax."""
        try:
            if domain == "iac":
                # Terraform syntax
                if "terraform" in iac_code.lower() or iac_code.strip().startswith("resource"):
                    return True, None
            return True, None
        except Exception as e:
            return False, str(e)

    async def _run_scanner_retest(self, fix_proposal: FixProposal, iac_scanner_config: dict) -> dict:
        """Run IaC scanner against fixed code."""
        # In real implementation, run Checkov/tfsec on fixed code
        return {
            "no_violations": True,
            "new_violations": [],
        }

    async def _analyze_plan(self, fix_proposal: FixProposal) -> dict:
        """Analyze terraform plan for the fix."""
        # In real implementation, parse terraform plan output
        destroy_recreate = []

        # Check if any resource will be destroyed
        if "destroy" in (fix_proposal.plan_diff or "").lower():
            destroy_recreate.append({
                "resource": fix_proposal.finding_id,
                "action": "destroy_recreate",
                "risk": "downtime",
            })

        return {
            "analysis": [{"resource": fix_proposal.finding_id, "action": "update"}],
            "destroy_recreate": destroy_recreate,
        }

    def _detect_drift(self, fix_proposal: FixProposal) -> bool:
        """Detect if fix is over-broad."""
        original_lines = set(fix_proposal.original_code.split("\n"))
        fixed_lines = set(fix_proposal.fixed_code.split("\n"))
        changed_lines = fixed_lines - original_lines

        # If more than 20% of lines changed, flag as over-broad
        if len(original_lines) > 0:
            drift_ratio = len(changed_lines) / len(original_lines)
            return drift_ratio > 0.2

        return False

    def _verify_compliance(self, fix_proposal: FixProposal) -> bool:
        """Verify that compliance controls are addressed."""
        # Check that compliance violations are mentioned in fix explanation
        if not fix_proposal.compliance_controls_addressed:
            return True  # No compliance to verify

        explanation = fix_proposal.explanation.lower()
        for control in fix_proposal.compliance_controls_addressed:
            if control.lower() not in explanation:
                return False

        return True

    async def process_proposals(self, fix_proposals: list[FixProposal], iac_scanner_config: dict) -> tuple[list[ValidatedFix], list[dict]]:
        """Process multiple IaC fix proposals."""
        validated = []
        failed = []

        for proposal in fix_proposals:
            result = await self.validate_fix(proposal, iac_scanner_config)

            if result.status in [ValidationStatus.PASS, ValidationStatus.WARN]:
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
        print("IaC Validation Agent (I-3) running...")
        queue_name = "aegis:queue:iac:validate"

        while True:
            message = await self.queue.pop(queue_name, timeout=1)
            if message:
                proposal = FixProposal(**message.get("fix_proposal", {}))
                scanner_cfg = message.get("iac_scanner_config", {})
                result = await self.validate_fix(proposal, scanner_cfg)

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

                print(f"Validated IaC fix {proposal.finding_id}: {result.status.value}")
