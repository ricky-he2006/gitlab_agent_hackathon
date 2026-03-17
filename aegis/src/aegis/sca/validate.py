# SCA Validation Agent (C-3)

"""
The SCA Validation Agent validates dependency upgrades by running install simulation
and test suite execution in an isolated container.
"""

import asyncio
from typing import Optional

from aegis.models import (
    FixProposal,
    ValidationResult,
    ValidationStatus,
    ValidatedFix,
)
from aegis.queue import RedisQueue


class SCAValidateAgent:
    """SCA Validation Agent - C-3"""

    def __init__(self, redis_client=None):
        self.redis = redis_client
        self.queue = RedisQueue(self.redis) if self.redis else None

    async def validate_fix(self, fix_proposal: FixProposal, container_config: dict, test_config: dict) -> ValidationResult:
        """Validate an SCA fix by simulating install and running tests."""
        result = ValidationResult(fix_id=fix_proposal.finding_id, domain=fix_proposal.domain)

        # Step 1: Install simulation
        install_result = await self._simulate_install(fix_proposal, container_config)
        result.validation_notes.extend(install_result.get("notes", []))

        if not install_result.get("success"):
            result.status = ValidationStatus.FAIL
            result.validation_notes.append("Install simulation failed")
            return result

        result.install_log = install_result.get("log", "")

        # Step 2: CVE re-check
        cve_still_present = await self._check_cve_status(fix_proposal, install_result.get("resolved_versions", {}))
        if cve_still_present:
            result.status = ValidationStatus.FAIL
            result.validation_notes.append("Original CVE still present after upgrade")
            return result

        # Check for new CVEs
        new_cves = install_result.get("new_cves", [])
        if new_cves:
            result.validation_notes.append(f"New CVEs introduced: {new_cves}")
            result.new_cve_found = new_cves

        # Step 3: Test execution
        if test_config.get("run_tests", True):
            test_result = await self._run_tests(fix_proposal, test_config)
            result.tests_run = True
            result.tests_passed = test_result.get("passed", False)
            result.validation_notes.extend(test_result.get("notes", []))

            if not result.tests_passed:
                result.status = ValidationStatus.WARN

        # Step 4: Import smoke test
        smoke_test_passed = await self._run_import_test(fix_proposal, container_config)
        if not smoke_test_passed:
            result.validation_notes.append("Import smoke test failed")

        # Step 5: Final status
        if result.status != ValidationStatus.FAIL:
            if result.tests_passed and not new_cves:
                result.status = ValidationStatus.PASS
            elif result.tests_passed or result.tests_run:
                result.status = ValidationStatus.WARN

        return result

    async def _simulate_install(self, fix_proposal: FixProposal, container_config: dict) -> dict:
        """Simulate package installation in isolated container."""
        # In real implementation:
        # 1. Spin up container
        # 2. Apply manifest diff
        # 3. Run package manager install
        # 4. Capture output
        # 5. Resolve versions

        return {
            "success": True,
            "log": "Install simulation completed successfully",
            "resolved_versions": {"package": "1.0.1"},
            "new_cves": [],
            "notes": ["Install simulation passed"],
        }

    async def _check_cve_status(self, fix_proposal: FixProposal, resolved_versions: dict) -> bool:
        """Check if the original CVE is still present after upgrade."""
        # In real implementation, query OSV for resolved version
        return False  # Assume CVE is fixed

    async def _run_tests(self, fix_proposal: FixProposal, test_config: dict) -> dict:
        """Run test suite in isolated container."""
        # In real implementation:
        # 1. Run test command in container
        # 2. Capture results
        # 3. Compare to baseline

        return {
            "passed": True,
            "notes": ["Tests passed"],
        }

    async def _run_import_test(self, fix_proposal: FixProposal, container_config: dict) -> bool:
        """Run import smoke test for upgraded packages."""
        # In real implementation:
        # 1. Attempt to import upgraded packages
        # 2. Check for runtime errors

        return True

    async def process_proposals(self, fix_proposals: list[FixProposal], container_config: dict, test_config: dict) -> tuple[list[ValidatedFix], list[dict]]:
        """Process multiple SCA fix proposals."""
        validated = []
        failed = []

        for proposal in fix_proposals:
            result = await self.validate_fix(proposal, container_config, test_config)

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
        print("SCA Validation Agent (C-3) running...")
        queue_name = "aegis:queue:sca:validate"

        while True:
            message = await self.queue.pop(queue_name, timeout=1)
            if message:
                proposal = FixProposal(**message.get("fix_proposal", {}))
                container_cfg = message.get("container_config", {})
                test_cfg = message.get("test_config", {})
                result = await self.validate_fix(proposal, container_cfg, test_cfg)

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

                print(f"Validated SCA fix {proposal.finding_id}: {result.status.value}")
