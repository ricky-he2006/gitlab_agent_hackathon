# Secrets Triage Agent (K-1)

"""
The Secrets Triage Agent classifies secrets by type and provider, assesses blast radius,
and scans git history depth.
"""

import re
from typing import Optional

from aegis.models import (
    AegisFinding,
    TriagedFinding,
    FixStrategy,
    BlastRadius,
)
from aegis.queue import RedisQueue


class SecretsTriageAgent:
    """Secrets Triage Agent - K-1"""

    def __init__(self, redis_client=None):
        self.redis = redis_client
        self.queue = RedisQueue(self.redis) if self.redis else None

        # Secret pattern library
        self.secret_patterns = {
            "aws_access_key": {
                "pattern": r"AKIA[0-9A-Z]{16}",
                "provider": "AWS",
                "type": "access_key",
            },
            "aws_secret_key": {
                "pattern": r"[0-9a-zA-Z/+]{40}",
                "provider": "AWS",
                "type": "secret_key",
            },
            "github_token": {
                "pattern": r"ghp_[0-9a-zA-Z]{36}",
                "provider": "GitHub",
                "type": "personal_token",
            },
            "github_pat": {
                "pattern": r"ghp_[0-9a-zA-Z]{36}",
                "provider": "GitHub",
                "type": "personal_access_token",
            },
            "generic_api_key": {
                "pattern": r"(?i)(api[_-]?key|apikey)[\s]*[=:][\s]*['\"]?([a-zA-Z0-9]{20,})['\"]?",
                "provider": "Generic",
                "type": "api_key",
            },
            "generic_secret": {
                "pattern": r"(?i)(secret[_-]?key|secretkey)[\s]*[=:][\s]*['\"]?([a-zA-Z0-9]{16,})['\"]?",
                "provider": "Generic",
                "type": "secret",
            },
            "db_connection": {
                "pattern": r"(?i)(postgres|mysql|mongodb|redis)://[^:]+:[^@]+@[^\s]+",
                "provider": "Database",
                "type": "connection_string",
            },
        }

    async def process_findings(self, findings: list[AegisFinding], git_log: dict, secret_pattern_library: dict) -> list[TriagedFinding]:
        """Process secrets findings and triage them."""
        triaged = []

        for finding in findings:
            # Step 1: Classify secret type
            secret_type, provider = self._classify_secret(finding)

            # Step 2: Verify entropy
            entropy = self._calculate_entropy(finding.scanner_message)
            is_real_secret = entropy > 3.5

            # Step 3: Scan git history depth
            history_info = self._scan_git_history(finding, git_log)

            # Step 4: Assess blast radius
            blast_radius = self._assess_blast_radius(finding, secret_type, provider, history_info, is_real_secret)

            # Step 5: Check rotation feasibility
            rotation_feasible = self._check_rotation_feasibility(provider)

            # Step 6: Determine if always escalate
            should_escalate = self._should_escalate(blast_radius, secret_type, provider)

            # Create triaged finding
            triaged_finding = TriagedFinding(
                base_finding=finding,
                code_context=f"Found in {finding.file_path}:{finding.line_start}",
                language="config",
                framework="none",
                sub_type=secret_type,
                fix_strategy=FixStrategy.AUTO_FIX if rotation_feasible else FixStrategy.MANUAL_REQUIRED,
                confidence_adjusted=0.9 if is_real_secret else 0.6,
                secret_type=secret_type,
                provider=provider,
                entropy=entropy,
                is_real_secret=is_real_secret,
                blast_radius_report={
                    "radius": blast_radius.value,
                    "days_exposed": history_info.get("days_exposed", 0),
                    "commits_exposed": history_info.get("commits", 0),
                    "branch_exposed": history_info.get("branch", "unknown"),
                },
                blast_radius=blast_radius,
                rotation_feasible=rotation_feasible,
                escalate=should_escalate,
            )

            triaged.append(triaged_finding)

        return triaged

    def _classify_secret(self, finding: AegisFinding) -> tuple[str, str]:
        """Classify the secret type and provider."""
        message = finding.scanner_message

        for name, config in self.secret_patterns.items():
            if re.search(config["pattern"], message):
                return name, config["provider"]

        return "generic_secret", "Generic"

    def _calculate_entropy(self, text: str) -> float:
        """Calculate Shannon entropy of a string."""
        if not text:
            return 0.0

        import math
        from collections import Counter

        counter = Counter(text)
        length = len(text)

        entropy = 0.0
        for count in counter.values():
            if count > 0:
                probability = count / length
                entropy -= probability * math.log2(probability)

        return round(entropy, 2)

    def _scan_git_history(self, finding: AegisFinding, git_log: dict) -> dict:
        """Scan git history for secret exposure."""
        # In real implementation, query git log for the file
        return {
            "first_commit": git_log.get("first_commit", "unknown"),
            "first_seen": git_log.get("first_seen", "unknown"),
            "commits": git_log.get("commits", 0),
            "days_exposed": git_log.get("days_exposed", 0),
            "branch": git_log.get("branch", "unknown"),
        }

    def _assess_blast_radius(self, finding: AegisFinding, secret_type: str, provider: str, history_info: dict, is_real_secret: bool) -> BlastRadius:
        """Assess blast radius of the secret exposure."""
        if not is_real_secret:
            return BlastRadius.LOW

        # Check if on main branch (higher risk)
        if history_info.get("branch") == "main":
            return BlastRadius.HIGH

        # Check exposure duration
        days_exposed = history_info.get("days_exposed", 0)
        if days_exposed > 30:
            return BlastRadius.HIGH
        elif days_exposed > 7:
            return BlastRadius.MEDIUM

        return BlastRadius.LOW

    def _check_rotation_feasibility(self, provider: str) -> bool:
        """Check if the provider supports automated rotation."""
        rotatable_providers = ["AWS", "GitHub", "GCP", "Azure", "Stripe"]
        return provider in rotatable_providers

    def _should_escalate(self, blast_radius: BlastRadius, secret_type: str, provider: str) -> bool:
        """Determine if this finding should always escalate."""
        # Always escalate for HIGH blast radius
        if blast_radius == BlastRadius.HIGH:
            return True

        # Always escalate for production secrets
        production_keywords = ["prod", "live", "production", "main"]
        if any(kw in secret_type.lower() or kw in provider.lower() for kw in production_keywords):
            return blast_radius == BlastRadius.MEDIUM

        return False

    async def run(self) -> None:
        """Run the triage agent continuously."""
        print("Secrets Triage Agent (K-1) running...")
        queue_name = "aegis:queue:secrets:triage"

        while True:
            message = await self.queue.pop(queue_name, timeout=1)
            if message:
                findings = [AegisFinding(**message.get("finding_data", {}))]
                triaged = await self.process_findings(findings, {}, {})

                # Send to K-2 fix queue
                for triaged_finding in triaged:
                    await self.queue.push("aegis:queue:secrets:fix", {
                        "triaged_finding": triaged_finding.model_dump(),
                    })

                print(f"Processed {len(triaged)} secrets findings")
