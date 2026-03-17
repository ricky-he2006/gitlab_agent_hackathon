# SCA Triage Agent (C-1)

"""
The SCA Triage Agent parses dependency trees, cross-references CVEs, scores findings
by reachability, and determines safe upgrade paths.
"""

from typing import Optional

from aegis.models import (
    AegisFinding,
    TriagedFinding,
    FixStrategy,
)
from aegis.queue import RedisQueue


class SCATriageAgent:
    """SCA Triage Agent - C-1"""

    def __init__(self, redis_client=None):
        self.redis = redis_client
        self.queue = RedisQueue(self.redis) if self.redis else None

        # OSV API client (in real implementation)
        self.osv_api = "https://api.osv.dev/v1"

    async def process_findings(self, findings: list[AegisFinding], dependency_manifests: list[str], osv_data: dict) -> list[TriagedFinding]:
        """Process SCA findings and triage them."""
        triaged = []

        for finding in findings:
            # Step 1: Parse manifest and build dependency tree
            dep_info = await self._parse_manifest(finding.file_path or "", dependency_manifests)

            # Step 2: Enrich with CVE data from OSV
            cve_data = osv_data.get(finding.cwe_id, {}) if finding.cwe_id else {}

            # Step 3: Calculate reachability score
            reachability = self._calculate_reachability(finding, dep_info)

            # Step 4: Determine upgrade path
            upgrade_path = self._determine_upgrade_path(finding, dep_info, cve_data)

            # Step 5: Check for conflicts
            has_conflict = self._check_conflicts(upgrade_path, dep_info)

            # Step 6: Assign fix strategy
            fix_strategy = self._assign_fix_strategy(finding, upgrade_path, has_conflict)

            # Create triaged finding
            triaged_finding = TriagedFinding(
                base_finding=finding,
                code_context="Dependency manifest analysis",
                language="manifest",
                framework=dep_info.get("package_manager", "unknown"),
                sub_type="dependency_vulnerability",
                fix_strategy=fix_strategy,
                confidence_adjusted=0.85 if upgrade_path else 0.5,
                package_name=dep_info.get("package_name", finding.vuln_type),
                current_version=dep_info.get("current_version", "unknown"),
                safe_version=upgrade_path.get("safe_version") if upgrade_path else None,
                cvss=cve_data.get("cvss", 0),
                epss=cve_data.get("epss", 0),
                reachability=reachability,
                has_conflict=has_conflict,
                upgrade_path=upgrade_path,
            )

            triaged.append(triaged_finding)

        return triaged

    async def _parse_manifest(self, file_path: str, manifests: list[str]) -> dict:
        """Parse dependency manifest and build dependency tree."""
        # In real implementation, parse requirements.txt, package.json, etc.
        return {
            "package_manager": "pip" if file_path.endswith("requirements.txt") else "npm",
            "package_name": "unknown",
            "current_version": "unknown",
            "dependencies": [],
        }

    def _calculate_reachability(self, finding: AegisFinding, dep_info: dict) -> str:
        """Calculate reachability score for the vulnerability."""
        # High: Vulnerable function is reachable from public endpoint
        # Medium: Only reachable from internal code
        # Low: Only in test code or dead code
        return "medium"

    def _determine_upgrade_path(self, finding: AegisFinding, dep_info: dict, cve_data: dict) -> Optional[dict]:
        """Determine safe upgrade path for the vulnerable package."""
        # In real implementation, query package registry for patched versions
        current = dep_info.get("current_version", "0.0.0")

        # Simple version bump logic (would use semver library in real impl)
        if current.startswith("0."):
            return {"safe_version": "0.1.0", "is_patch": True}
        elif current.startswith("1."):
            return {"safe_version": "1.0.1", "is_patch": True}

        return None

    def _check_conflicts(self, upgrade_path: Optional[dict], dep_info: dict) -> bool:
        """Check if the upgrade would cause dependency conflicts."""
        # In real implementation, simulate dependency resolution
        return False

    def _assign_fix_strategy(self, finding: AegisFinding, upgrade_path: Optional[dict], has_conflict: bool) -> FixStrategy:
        """Assign fix strategy based on upgrade availability."""
        if not upgrade_path:
            return FixStrategy.MANUAL_REQUIRED

        if has_conflict:
            return FixStrategy.MANUAL_REQUIRED

        if upgrade_path.get("is_patch"):
            return FixStrategy.AUTO_FIX

        return FixStrategy.AI_ASSISTED  # Major version needs analysis

    async def run(self) -> None:
        """Run the triage agent continuously."""
        print("SCA Triage Agent (C-1) running...")
        queue_name = "aegis:queue:sca:triage"

        while True:
            message = await self.queue.pop(queue_name, timeout=1)
            if message:
                findings = [AegisFinding(**message.get("finding_data", {}))]
                triaged = await self.process_findings(findings, [], {})

                # Send to C-2 fix queue
                for triaged_finding in triaged:
                    await self.queue.push("aegis:queue:sca:fix", {
                        "triaged_finding": triaged_finding.model_dump(),
                    })

                print(f"Processed {len(triaged)} SCA findings")
