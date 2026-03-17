# IaC Fix Agent (I-2)

"""
The IaC Fix Agent generates corrected IaC configuration blocks.
"""

from typing import Optional

from aegis.models import (
    FixProposal,
    TriagedFinding,
)
from aegis.claude import ClaudeClient
from aegis.prompts import iac_fix_user, SYSTEM_IAC_FIX
from aegis.gitlab import GitLabClient


class IaCFixAgent:
    """IaC Fix Agent - I-2"""

    def __init__(self, claude_client: Optional[ClaudeClient] = None, gitlab_client: Optional[GitLabClient] = None):
        self.claude = claude_client or ClaudeClient()
        self.gitlab = gitlab_client or GitLabClient()

    async def process_finding(self, triaged_finding: TriagedFinding, iac_source: str, full_context: str, variable_defs: str) -> FixProposal:
        """Process an IaC finding and generate a fix."""
        # Step 1: Determine fix type
        if triaged_finding.confidence_adjusted >= 0.9:
            fix_code = await self._rule_based_fix(triaged_finding, iac_source)
        else:
            fix_code = await self._claude_fix(triaged_finding, full_context, variable_defs)

        # Step 2: Generate diff
        diff = self._generate_diff(iac_source, fix_code)

        # Step 3: Simulate terraform plan
        plan_result = await self._simulate_terraform_plan(fix_code, triaged_finding)

        # Step 4: Check for destroy/recreate
        destroy_recreate = self._detect_destroy_recreate(plan_result)

        return FixProposal(
            finding_id=triaged_finding.base_finding.id,
            domain=triaged_finding.base_finding.domain,
            fix_type="rule_based" if triaged_finding.confidence_adjusted >= 0.9 else "ai_assisted",
            original_code=iac_source,
            fixed_code=fix_code,
            diff=diff,
            explanation=f"Fixed IaC misconfiguration: {triaged_finding.base_finding.scanner_message}",
            lines_changed=fix_code.count("\n") - iac_source.count("\n"),
            ai_model_used=None if triaged_finding.confidence_adjusted >= 0.9 else "claude_3_5_sonnet",
            confidence=triaged_finding.confidence_adjusted,
            iac_diff=fix_code,
            plan_diff=str(plan_result),
            destroy_recreate_flag=destroy_recreate,
            compliance_controls_addressed=triaged_finding.compliance_violations,
        )

    async def _rule_based_fix(self, triaged_finding: TriagedFinding, iac_source: str) -> str:
        """Apply rule-based fix for simple attribute changes."""
        # In real implementation, use HCL parser to make precise changes
        # This is a simplified example
        return iac_source.replace("public = true", "public = false")

    async def _claude_fix(self, triaged_finding: TriagedFinding, full_context: str, variable_defs: str) -> str:
        """Generate IaC fix using Claude."""
        b = triaged_finding.base_finding
        prompt = iac_fix_user(
            framework=triaged_finding.framework or "terraform",
            scanner_message=b.scanner_message,
            cwe=b.cwe_id or "unknown",
            blast_radius=triaged_finding.blast_radius,
            resource_type=triaged_finding.resource_type or "unknown",
            full_context=full_context,
            variable_defs=variable_defs,
        )
        response = await self.claude.generate_with_code(prompt, "hcl", system_prompt=SYSTEM_IAC_FIX)
        return response[0]

    async def _simulate_terraform_plan(self, fixed_code: str, triaged_finding: TriagedFinding) -> dict:
        """Simulate terraform plan for the fixed code."""
        # In real implementation, run terraform plan on the fixed IaC
        return {
            "resources": [
                {
                    "action": "update",
                    "name": triaged_finding.resource_name or "unknown",
                    "type": triaged_finding.resource_type or "unknown",
                }
            ],
            "plan_output": "Terraform plan simulated successfully",
        }

    def _detect_destroy_recreate(self, plan_result: dict) -> bool:
        """Check if plan includes destroy/recreate operations."""
        for resource in plan_result.get("resources", []):
            if resource.get("action") == "destroy":
                return True
        return False

    def _generate_diff(self, original: str, fixed: str) -> str:
        """Generate unified diff format."""
        import difflib
        diff = difflib.unified_diff(
            original.splitlines(keepends=True),
            fixed.splitlines(keepends=True),
            fromfile="original",
            tofile="fixed",
            lineterm="",
        )
        return "".join(diff)

    async def run(self) -> None:
        """Run the fix agent continuously."""
        print("IaC Fix Agent (I-2) running...")
        queue_name = "aegis:queue:iac:fix"

        while True:
            message = await self.queue.pop(queue_name, timeout=1)
            if message:
                triaged = TriagedFinding(**message.get("triaged_finding", {}))
                iac_src = message.get("iac_source", "")
                ctx = message.get("full_context", "")
                vars = message.get("variable_defs", "")
                fix = await self.process_finding(triaged, iac_src, ctx, vars)

                # Send to I-3 validation queue
                await self.queue.push("aegis:queue:iac:validate", {
                    "fix_proposal": fix.model_dump(),
                })

                print(f"Generated IaC fix for {triaged.base_finding.id}")
