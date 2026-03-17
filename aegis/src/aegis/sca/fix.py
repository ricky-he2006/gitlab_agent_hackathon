# SCA Fix Agent (C-2)

"""
The SCA Fix Agent generates manifest patches for dependency upgrades.
For major version bumps, it analyzes changelogs for breaking changes.
"""

from typing import Optional

from aegis.models import (
    FixProposal,
    TriagedFinding,
)
from aegis.claude import ClaudeClient
from aegis.prompts import sca_fix_user, SYSTEM_SCA_FIX


class SCAFixAgent:
    """SCA Fix Agent - C-2"""

    def __init__(self, claude_client: Optional[ClaudeClient] = None):
        self.claude = claude_client or ClaudeClient()

    async def process_finding(self, triaged_finding: TriagedFinding, manifest_content: str, lockfile_content: str) -> FixProposal:
        """Process a triaged SCA finding and generate a manifest fix."""
        # Step 1: Check if minor/patch or major version bump
        upgrade_path = triaged_finding.upgrade_path or {}

        if upgrade_path.get("is_patch"):
            # Minor/patch: Rule-based manifest update
            return await self._rule_based_update(triaged_finding, manifest_content, upgrade_path)
        else:
            # Major version: Claude analysis needed
            return await self._claude_analysis(triaged_finding, manifest_content, lockfile_content)

    async def _rule_based_update(self, triaged_finding: TriagedFinding, manifest_content: str, upgrade_path: dict) -> FixProposal:
        """Generate rule-based manifest update for patch/minor versions."""
        safe_version = upgrade_path.get("safe_version", "1.0.0")
        package_name = triaged_finding.package_name or "unknown"

        # Parse manifest and update version
        lines = manifest_content.split("\n")
        updated_lines = []

        for line in lines:
            if package_name in line and not line.strip().startswith("#"):
                # Update version
                parts = line.split("==")
                if len(parts) == 2:
                    updated_lines.append(f"{parts[0]}=={safe_version}")
                    continue
                parts = line.split(">=")
                if len(parts) == 2:
                    updated_lines.append(f"{parts[0]}>={safe_version}")
                    continue
            updated_lines.append(line)

        updated_manifest = "\n".join(updated_lines)

        return FixProposal(
            finding_id=triaged_finding.base_finding.id,
            domain=triaged_finding.base_finding.domain,
            fix_type="rule_based",
            original_code=manifest_content,
            fixed_code=updated_manifest,
            diff=self._generate_diff(manifest_content, updated_manifest),
            explanation=f"Updated {package_name} from {triaged_finding.current_version} to {safe_version} to fix CVE",
            lines_changed=len(updated_lines),
            ai_model_used=None,
            confidence=0.95,
            manifest_diff=updated_manifest,
        )

    async def _claude_analysis(self, triaged_finding: TriagedFinding, manifest_content: str, lockfile_content: str) -> FixProposal:
        """Generate major version upgrade analysis with Claude."""
        package_name = triaged_finding.package_name or "unknown"
        current = triaged_finding.current_version or "unknown"
        safe_version = triaged_finding.safe_version or "unknown"
        cwe_id = triaged_finding.base_finding.cwe_id or "unknown"
        cve_desc = triaged_finding.base_finding.scanner_message

        prompt = sca_fix_user(
            package_name=package_name,
            current_version=current,
            safe_version=safe_version,
            cwe_id=cwe_id,
            cve_desc=cve_desc,
            manifest_content=manifest_content,
        )

        try:
            response = await self.claude.generate(prompt, system_prompt=SYSTEM_SCA_FIX)

            # Parse JSON response
            import json
            try:
                analysis = json.loads(response)
            except json.JSONDecodeError:
                analysis = {"breaking_changes": [], "migration_notes": "Could not parse analysis"}

            # Generate manifest diff
            lines = manifest_content.split("\n")
            updated_lines = []

            for line in lines:
                if package_name in line and not line.strip().startswith("#"):
                    updated_lines.append(f"{package_name}>={safe_version}")
                else:
                    updated_lines.append(line)

            updated_manifest = "\n".join(updated_lines)

            return FixProposal(
                finding_id=triaged_finding.base_finding.id,
                domain=triaged_finding.base_finding.domain,
                fix_type="ai_assisted",
                original_code=manifest_content,
                fixed_code=updated_manifest,
                diff=self._generate_diff(manifest_content, updated_manifest),
                explanation=f"Major version upgrade of {package_name}. Review breaking changes below.",
                lines_changed=len(updated_lines),
                ai_model_used="claude_3_5_sonnet",
                confidence=0.75,
                manifest_diff=updated_manifest,
                code_changes_required=analysis.get("breaking_changes", []),
                migration_notes=analysis.get("migration_notes", ""),
            )
        except Exception as e:
            return FixProposal(
                finding_id=triaged_finding.base_finding.id,
                domain=triaged_finding.base_finding.domain,
                fix_type="failed",
                original_code=manifest_content,
                fixed_code="",
                diff="",
                explanation=f"Analysis failed: {str(e)}",
                lines_changed=0,
                ai_model_used="claude_3_5_sonnet",
                confidence=0.0,
            )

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
        print("SCA Fix Agent (C-2) running...")
        queue_name = "aegis:queue:sca:fix"

        while True:
            message = await self.queue.pop(queue_name, timeout=1)
            if message:
                triaged = TriagedFinding(**message.get("triaged_finding", {}))
                fix = await self.process_finding(triaged, "", "")

                # Send to C-3 validation queue
                await self.queue.push("aegis:queue:sca:validate", {
                    "fix_proposal": fix.model_dump(),
                })

                print(f"Generated SCA fix for {triaged.base_finding.id}")
