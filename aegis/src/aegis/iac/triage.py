# IaC Triage Agent (I-1)

"""
The IaC Triage Agent maps infrastructure misconfigurations to cloud resources,
assesses blast radius, and maps to compliance frameworks.
"""

from typing import Optional

from aegis.models import (
    AegisFinding,
    TriagedFinding,
    FixStrategy,
)
from aegis.queue import RedisQueue


class IaCTriageAgent:
    """IaC Triage Agent - I-1"""

    def __init__(self, redis_client=None):
        self.redis = redis_client
        self.queue = RedisQueue(self.redis) if self.redis else None

        # Compliance mapping
        self.compliance_mapping = {
            "CIS-1.1": ["CIS", "SOC2", "PCI-DSS"],
            "CIS-1.2": ["CIS", "SOC2"],
            "CIS-2.1": ["CIS", "SOC2", "HIPAA"],
            "CIS-2.2": ["CIS", "SOC2"],
            "CIS-2.3": ["CIS", "SOC2", "PCI-DSS"],
        }

    async def process_findings(self, findings: list[AegisFinding], iac_files: list[str], cloud_inventory: dict, compliance_db: dict) -> list[TriagedFinding]:
        """Process IaC findings and triage them."""
        triaged = []

        for finding in findings:
            # Step 1: Detect IaC type
            iac_type = self._detect_iac_type(finding.file_path or "")

            # Step 2: Identify resource and blast radius
            resource_info = self._identify_resource(finding, iac_files, iac_type)

            # Step 3: Assess blast radius
            blast_radius = self._assess_blast_radius(resource_info, cloud_inventory)

            # Step 4: Map to compliance frameworks
            compliance = self._map_to_compliance(finding, compliance_db)

            # Step 5: Check deployment status
            deployment_status = self._check_deployment_status(resource_info, cloud_inventory)

            # Step 6: Assign fix strategy
            fix_strategy = self._assign_fix_strategy(finding, resource_info, compliance)

            # Create triaged finding
            triaged_finding = TriagedFinding(
                base_finding=finding,
                code_context=f"File: {finding.file_path}\nLine: {finding.line_start}",
                language="hcl" if iac_type == "terraform" else "yaml",
                framework=iac_type,
                sub_type="iac_misconfiguration",
                fix_strategy=fix_strategy,
                confidence_adjusted=0.85,
                resource_type=resource_info.get("resource_type", "unknown"),
                resource_name=resource_info.get("resource_name", "unknown"),
                blast_radius=blast_radius,
                compliance_violations=compliance,
                deployment_status=deployment_status,
            )

            triaged.append(triaged_finding)

        return triaged

    def _detect_iac_type(self, file_path: str) -> str:
        """Detect IaC format from file path."""
        if file_path.endswith(".tf") or file_path.endswith(".tf.json"):
            return "terraform"
        elif file_path.endswith(".yaml") or file_path.endswith(".yml"):
            return "kubernetes"
        elif file_path.endswith(".json"):
            return "cloudformation"
        elif file_path.endswith(".tfvars"):
            return "terraform"
        elif "docker" in file_path.lower() or file_path.endswith("dockerfile"):
            return "dockerfile"
        return "unknown"

    def _identify_resource(self, finding: AegisFinding, iac_files: list[str], iac_type: str) -> dict:
        """Identify the IaC resource containing the misconfiguration."""
        # In real implementation, parse the IaC file and locate the resource
        return {
            "resource_type": "aws_s3_bucket",
            "resource_name": "example_bucket",
            "provider": "aws",
            "file_path": finding.file_path,
            "line_start": finding.line_start,
            "line_end": finding.line_end,
        }

    def _assess_blast_radius(self, resource_info: dict, cloud_inventory: dict) -> str:
        """Assess the blast radius of the misconfiguration."""
        # High: Production resource with sensitive data
        # Medium: Non-production resource or limited access
        # Low: Test/resource with minimal impact

        if resource_info.get("resource_name", "").lower().startswith("prod"):
            return "high"

        if resource_info.get("resource_type", "").lower().startswith("iam"):
            return "high"

        return "medium"

    def _map_to_compliance(self, finding: AegisFinding, compliance_db: dict) -> list[str]:
        """Map finding to compliance frameworks."""
        rules = finding.scanner_message or ""

        for rule_id, frameworks in self.compliance_mapping.items():
            if rule_id in rules:
                return frameworks

        return ["Generic"]

    def _check_deployment_status(self, resource_info: dict, cloud_inventory: dict) -> str:
        """Check if resource is already deployed."""
        # In real implementation, check cloud provider API
        resource_id = f"{resource_info.get('resource_type', '')}.{resource_info.get('resource_name', '')}"

        if resource_id in cloud_inventory.get("resources", []):
            return "deployed_misconfigured"

        return "in_code_only"

    def _assign_fix_strategy(self, finding: AegisFinding, resource_info: dict, compliance: list[str]) -> FixStrategy:
        """Assign fix strategy based on resource complexity."""
        if len(compliance) > 2:
            # Complex compliance requirements
            return FixStrategy.AI_ASSISTED

        if resource_info.get("resource_type", "").lower().startswith("iam"):
            # IAM changes need careful review
            return FixStrategy.AI_ASSISTED

        # Simple attribute changes can be auto-fixed
        return FixStrategy.AUTO_FIX

    async def run(self) -> None:
        """Run the triage agent continuously."""
        print("IaC Triage Agent (I-1) running...")
        queue_name = "aegis:queue:iac:triage"

        while True:
            message = await self.queue.pop(queue_name, timeout=1)
            if message:
                findings = [AegisFinding(**message.get("finding_data", {}))]
                triaged = await self.process_findings(findings, [], {}, {})

                # Send to I-2 fix queue
                for triaged_finding in triaged:
                    await self.queue.push("aegis:queue:iac:fix", {
                        "triaged_finding": triaged_finding.model_dump(),
                    })

                print(f"Processed {len(triaged)} IaC findings")
