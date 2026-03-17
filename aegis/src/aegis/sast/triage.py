# SAST Triage Agent (S-1)

"""
The SAST Triage Agent classifies SAST findings by vulnerability sub-type and assigns
rule-based or AI fix strategy.
"""

import re
from typing import Optional

from aegis.models import (
    TriagedFinding,
    FixStrategy,
    ConfidenceClass,
)
from aegis.utils import (
    detect_language_from_extension,
    detect_framework_from_imports,
    extract_function_from_code,
)
from aegis.config import redis_config, postgres_config
from aegis.database import LearningDatabase
from aegis.queue import RedisQueue


class SASTTriageAgent:
    """SAST Triage Agent - S-1"""

    def __init__(
        self,
        redis_client=None,
        db_client=None,
    ):
        self.redis = redis_client or redis.from_url(redis_config.get_url())
        self.db = db_client or LearningDatabase()
        self.queue = RedisQueue(self.redis)

    async def process_findings(self, findings: list[dict]) -> list[TriagedFinding]:
        """Process incoming SAST findings and triage them."""
        triaged = []

        for finding_data in findings:
            finding = TriagedFinding(**finding_data)

            # Step 1: Extract source context
            code_context = await self._extract_source_context(finding)

            # Step 2: Detect language and framework
            language, framework = self._detect_language_and_framework(finding, code_context)

            # Step 3: Classify vulnerability sub-type
            sub_type = self._classify_sub_type(finding, language, framework)

            # Step 4: Score confidence
            confidence = self._calculate_confidence(finding, language, framework, sub_type)

            # Step 5: Assign fix strategy
            fix_strategy = self._assign_fix_strategy(finding, confidence)

            # Create triaged finding
            triaged_finding = TriagedFinding(
                base_finding=finding,
                code_context=code_context,
                language=language,
                framework=framework,
                sub_type=sub_type,
                fix_strategy=fix_strategy,
                confidence_adjusted=confidence,
            )

            triaged.append(triaged_finding)

        return triaged

    async def _extract_source_context(self, finding: TriagedFinding) -> str:
        """Extract source file context around the finding."""
        # In a real implementation, this would fetch from GitLab API
        # For now, return a placeholder
        return f"File: {finding.base_finding.file_path}\nLine {finding.base_finding.line_start}-{finding.base_finding.line_end}\n[Source code would be fetched here]"

    def _detect_language_and_framework(self, finding: TriagedFinding, code_context: str) -> tuple[str, Optional[str]]:
        """Detect programming language and framework from context."""
        # Detect language from file extension
        language = detect_language_from_extension(finding.base_finding.file_path or "")

        # If not detected, try to infer from code context
        if not language:
            if "def " in code_context or "import " in code_context:
                language = "python"
            elif "function " in code_context or "const " in code_context:
                language = "javascript"
            elif "public " in code_context or "import " in code_context:
                language = "java"
            else:
                language = "unknown"

        # Detect framework from imports in context
        imports = re.findall(r"import (\w+)|from (\w+)", code_context)
        all_imports = [imp[0] or imp[1] for imp in imports if imp[0] or imp[1]]
        framework = detect_framework_from_imports(all_imports, language)

        return language, framework

    def _classify_sub_type(self, finding: TriagedFinding, language: str, framework: Optional[str]) -> str:
        """Classify the vulnerability sub-type."""
        vuln_type = finding.base_finding.vuln_type.lower()
        sub_type = "generic"

        # SAST-specific sub-type classification
        if "sql" in vuln_type or "injection" in vuln_type:
            sub_type = "sql_injection"
            if language == "python":
                if "f-string" in vuln_type or "fstring" in vuln_type:
                    sub_type = "sql_injection_fstring"
                elif ".format(" in vuln_type:
                    sub_type = "sql_injection_format"
                else:
                    sub_type = "sql_injection_parameterized"
        elif "xss" in vuln_type or "cross-site" in vuln_type:
            sub_type = "xss_reflected"
            if "template" in vuln_type.lower():
                sub_type = "xss_template"
        elif "path" in vuln_type or "directory" in vuln_type:
            sub_type = "path_traversal"
        elif "command" in vuln_type or "shell" in vuln_type:
            sub_type = "command_injection"

        return sub_type

    def _calculate_confidence(self, finding: TriagedFinding, language: str, framework: Optional[str], sub_type: str) -> float:
        """Calculate confidence score for the fix."""
        # Base confidence from Orchestrator
        confidence = finding.base_finding.confidence

        # Adjust based on detected framework
        if framework:
            confidence += 0.05

        # Adjust based on known patterns
        known_patterns = {
            ("python", "sql_injection_fstring"): 0.10,
            ("python", "xss_template"): 0.08,
            ("javascript", "xss_reflected"): 0.08,
        }
        key = (language, sub_type)
        if key in known_patterns:
            confidence += known_patterns[key]

        # Clamp to valid range
        return min(0.99, max(0.01, confidence))

    def _assign_fix_strategy(self, finding: TriagedFinding, confidence: float) -> FixStrategy:
        """Assign fix strategy based on confidence and pattern availability."""
        if confidence >= 0.90:
            return FixStrategy.AUTO_FIX
        elif confidence >= 0.70:
            return FixStrategy.AI_ASSISTED
        else:
            return FixStrategy.MANUAL_REQUIRED

    async def run(self) -> None:
        """Run the triage agent continuously."""
        print("SAST Triage Agent (S-1) running...")
        queue_name = "aegis:queue:sast:triage"

        while True:
            message = await self.queue.pop(queue_name, timeout=1)
            if message:
                findings = [message.get("finding_data", {})]
                triaged = await self.process_findings(findings)

                # Send to S-2 fix queue
                for triaged_finding in triaged:
                    await self.queue.push("aegis:queue:sast:fix", {
                        "triaged_finding": triaged_finding.model_dump(),
                    })

                print(f"Processed {len(triaged)} findings")
