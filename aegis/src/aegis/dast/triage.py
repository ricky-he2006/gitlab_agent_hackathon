# DAST Triage Agent (D-1)

"""
The DAST Triage Agent bridges the gap between runtime DAST findings and source code
by mapping DAST findings back to source locations using URL routing analysis.
"""

import re
from typing import Optional

from aegis.models import (
    AegisFinding,
    TriagedFinding,
    FixStrategy,
    detect_language_from_extension,
    extract_function_from_code,
)
from aegis.queue import RedisQueue


class DASTTriageAgent:
    """DAST Triage Agent - D-1"""

    def __init__(self, redis_client=None):
        self.redis = redis_client
        self.queue = RedisQueue(self.redis) if self.redis else None

        # Known false positive patterns
        self.known_fps = {
            "302 redirect": "Redirects are not open redirects",
            "cookie without secure flag": "May be on localhost",
            "missing strict transport security": "May be internal only",
        }

    async def process_findings(self, findings: list[AegisFinding], routing_manifest: dict, source_tree: dict) -> list[TriagedFinding]:
        """Process DAST findings and map them to source code."""
        triaged = []

        for finding in findings:
            # Step 1: False positive filter
            if self._is_false_positive(finding):
                continue  # Skip false positives

            # Step 2: URL to route resolution
            route_info = self._resolve_route(finding.file_path or "", routing_manifest)

            # Step 3: Parameter attribution
            injection_vector = self._identify_injection_vector(finding)

            # Step 4: Source location mapping
            source_location = self._map_source_location(route_info, source_tree)

            # Step 5: Vulnerability sub-type classification
            sub_type = self._classify_sub_type(finding)

            # Step 6: Fix strategy assignment
            fix_strategy = self._assign_fix_strategy(finding, source_location)

            # Create triaged finding
            triaged_finding = TriagedFinding(
                base_finding=finding,
                code_context=source_location.get("code", "") if source_location else "",
                language=source_location.get("language") if source_location else None,
                framework=source_location.get("framework") if source_location else None,
                sub_type=sub_type,
                fix_strategy=fix_strategy,
                confidence_adjusted=0.75 if source_location else 0.5,
                injection_vector=injection_vector,
                http_context={
                    "method": finding.scanner_message,
                    "url": finding.file_path,
                },
            )

            triaged.append(triaged_finding)

        return triaged

    def _is_false_positive(self, finding: AegisFinding) -> bool:
        """Check if the finding is a known false positive."""
        message = finding.scanner_message.lower()
        for fp_pattern, fp_reason in self.known_fps.items():
            if fp_pattern in message:
                return True
        return False

    def _resolve_route(self, url: str, routing_manifest: dict) -> Optional[dict]:
        """Resolve URL to route and handler function."""
        # Parse URL
        url_path = url.split("?")[0].rstrip("/")

        # Match against routing manifest
        for route_pattern, handler_info in routing_manifest.items():
            # Convert route pattern to regex
            regex_pattern = re.sub(r"\{(\w+)\}", r"(?P<\1>[^/]+)", route_pattern)
            match = re.match(f"^{regex_pattern}$", url_path)
            if match:
                handler_info["url_params"] = match.groupdict()
                return handler_info

        return None

    def _identify_injection_vector(self, finding: AegisFinding) -> str:
        """Identify the injection vector from the DAST finding."""
        message = finding.scanner_message.lower()

        if "query parameter" in message or "query string" in message:
            return "query"
        elif "post body" in message or "form data" in message:
            return "body"
        elif "header" in message:
            return "header"
        elif "cookie" in message:
            return "cookie"
        elif "path" in message:
            return "path"
        return "unknown"

    def _map_source_location(self, route_info: Optional[dict], source_tree: dict) -> Optional[dict]:
        """Map route to source file location."""
        if not route_info:
            return None

        handler = route_info.get("handler", "")
        if not handler:
            return None

        # Try to find the handler in source tree
        for file_path, file_info in source_tree.items():
            if handler in file_info.get("functions", []):
                return {
                    "file_path": file_path,
                    "line_start": file_info.get("line_start"),
                    "line_end": file_info.get("line_end"),
                    "code": file_info.get("code", ""),
                    "language": file_info.get("language"),
                    "framework": file_info.get("framework"),
                }

        return None

    def _classify_sub_type(self, finding: AegisFinding) -> str:
        """Classify the DAST vulnerability sub-type."""
        vuln_type = finding.vuln_type.lower()

        if "xss" in vuln_type:
            return "reflected_xss"
        elif "sql injection" in vuln_type or "sqli" in vuln_type:
            return "sql_injection"
        elif "csrf" in vuln_type:
            return "csrf"
        elif "ssrf" in vuln_type:
            return "ssrf"
        elif "open redirect" in vuln_type:
            return "open_redirect"
        elif "header injection" in vuln_type:
            return "header_injection"
        elif "command injection" in vuln_type:
            return "command_injection"

        return "generic"

    def _assign_fix_strategy(self, finding: AegisFinding, source_location: Optional[dict]) -> FixStrategy:
        """Assign fix strategy based on source location availability."""
        if source_location:
            return FixStrategy.AI_ASSISTED  # DAST fixes typically need AI
        else:
            return FixStrategy.MANUAL_REQUIRED  # Can't fix without source location

    async def run(self) -> None:
        """Run the triage agent continuously."""
        print("DAST Triage Agent (D-1) running...")
        queue_name = "aegis:queue:dast:triage"

        while True:
            message = await self.queue.pop(queue_name, timeout=1)
            if message:
                findings = [AegisFinding(**message.get("finding_data", {}))]
                triaged = await self.process_findings(findings, {}, {})

                # Send to D-2 fix queue
                for triaged_finding in triaged:
                    await self.queue.push("aegis:queue:dast:fix", {
                        "triaged_finding": triaged_finding.model_dump(),
                    })

                print(f"Processed {len(triaged)} DAST findings")
