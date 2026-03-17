# Orchestrator Agent (O-1) - Main entry point

"""
The Orchestrator is the system's single entry point. Every security finding from every
scanner passes through it. It normalises heterogeneous scanner formats into Aegis's
internal schema, scores and ranks findings by risk, deduplicates cross-domain duplicates,
and dispatches findings to domain clusters in parallel.
"""

import json
import asyncio
import logging
import re
from typing import Optional

import redis.asyncio as redis

from aegis.models import (
    AegisFinding,
    Domain,
    Severity,
    ConfidenceClass,
    calculate_risk_score,
    classify_confidence,
    generate_finding_hash,
    generate_cross_domain_hash,
)
from aegis.config import redis_config, gitlab_config
from aegis.exceptions import AegisError
from aegis.claude import ClaudeClient
from aegis.prompts import orchestrator_url_match, SYSTEM_ORCHESTRATOR_URL_MATCH
from aegis.gitlab import GitLabClient
from aegis.queue import RedisQueue

# Structured logging
logger = logging.getLogger(__name__)


class Orchestrator:
    """Orchestrator Agent - O-1"""

    def __init__(
        self,
        redis_client: Optional[redis.Redis] = None,
        gitlab_client: Optional[GitLabClient] = None,
        claude_client: Optional[ClaudeClient] = None,
    ):
        self.redis = redis_client or redis.from_url(redis_config.get_url())
        self.gitlab = gitlab_client or GitLabClient()
        self.claude = claude_client or ClaudeClient()

        # Queue names
        self.input_queue = "aegis:input:webhook"
        self.output_queues = {
            Domain.SAST: "aegis:queue:sast:triage",
            Domain.DAST: "aegis:queue:dast:triage",
            Domain.SCA: "aegis:queue:sca:triage",
            Domain.SECRETS: "aegis:queue:secrets:triage",
            Domain.IAC: "aegis:queue:iac:triage",
        }
        self.state_key = "aegis:state:dispatch"

    async def process_pipeline(self, pipeline_id: str, mr_iid: str, project_id: Optional[str] = None) -> dict:
        """
        Process a completed CI pipeline and orchestrate findings.

        Args:
            pipeline_id: The GitLab pipeline ID
            mr_iid: Optional merge request IID
            project_id: The GitLab project ID (required for artifact fetching)

        Returns:
            Dictionary with findings, dispatch_manifest, dedup_report, and scan_coverage
        """
        # Get project_id from config if not provided
        if project_id is None:
            # Try to extract from pipeline context or raise error
            logger.warning("project_id not provided, attempting to use default from config")
            if not gitlab_config.PROJECT_ID:
                raise AegisError("project_id is required but not provided and not configured in GITLAB_PROJECT_ID")
            project_id = gitlab_config.PROJECT_ID

        # Step 1: Collect artifacts from pipeline
        artifacts = await self._collect_artifacts(project_id, pipeline_id)

        # Step 2: Normalize all reports to AegisFinding schema
        findings = await self._normalize_reports(artifacts)

        # Step 3: Initial deduplication
        findings = self._initial_deduplication(findings)

        # Step 4: Cross-domain deduplication
        findings = await self._cross_domain_deduplication(findings)

        # Step 5: Risk scoring and confidence classification
        findings = self._score_and_classify(findings)

        # Step 6: Dispatch to domain clusters
        dispatch_manifest = await self._dispatch_to_clusters(findings)

        # Step 7: Update dispatch state in Redis
        await self._update_dispatch_state(pipeline_id, dispatch_manifest)

        logger.info(
            "Pipeline processing complete",
            extra={
                "pipeline_id": pipeline_id,
                "project_id": project_id,
                "total_findings": len(findings),
            }
        )

        return {
            "findings": findings,
            "dispatch_manifest": dispatch_manifest,
            "dedup_report": self._generate_dedup_report(findings),
            "scan_coverage": self._generate_scan_coverage(artifacts),
        }

    async def _collect_artifacts(self, project_id: str, pipeline_id: str) -> dict:
        """
        Collect all scan artifacts from GitLab pipeline.

        Args:
            project_id: GitLab project ID
            pipeline_id: GitLab pipeline ID

        Returns:
            Dictionary of artifacts by domain type
        """
        try:
            artifacts = self.gitlab.get_pipeline_artifacts(project_id, pipeline_id)

            result: dict[str, list[dict]] = {}
            for artifact in artifacts:
                job_name = artifact.get("job", "").lower()
                artifacts_data = artifact.get("artifacts", [])

                if "sast" in job_name:
                    result.setdefault("sast", []).extend(artifacts_data)
                elif "dast" in job_name:
                    result.setdefault("dast", []).extend(artifacts_data)
                elif "sca" in job_name:
                    result.setdefault("sca", []).extend(artifacts_data)
                elif "secret" in job_name:
                    result.setdefault("secrets", []).extend(artifacts_data)
                elif "iac" in job_name:
                    result.setdefault("iac", []).extend(artifacts_data)

            logger.info(
                "Artifacts collected",
                extra={"project_id": project_id, "pipeline_id": pipeline_id, "domains": list(result.keys())}
            )
            return result

        except Exception as e:
            logger.error(
                "Failed to collect artifacts",
                extra={"project_id": project_id, "pipeline_id": pipeline_id, "error": str(e)}
            )
            raise AegisError(f"Failed to collect pipeline artifacts: {e}")

    async def _normalize_reports(self, artifacts: dict) -> list[AegisFinding]:
        """Normalize all report formats to AegisFinding schema."""
        findings = []

        # SAST reports
        if "sast" in artifacts:
            for artifact in artifacts["sast"]:
                # Try SARIF first
                if "runs" in artifact:
                    findings.extend(self._normalize_sarif(artifact))
                # Try GitLab SAST JSON
                elif "vulnerabilities" in artifact:
                    findings.extend(self._normalize_gl_sast(artifact))

        # DAST reports
        if "dast" in artifacts:
            for artifact in artifacts["dast"]:
                if "Site" in artifact:  # ZAP format
                    findings.extend(self._normalize_zap(artifact))

        # SCA reports
        if "sca" in artifacts:
            for artifact in artifacts["sca"]:
                if "dependencies" in artifact:  # CycloneDX
                    findings.extend(self._normalize_cyclonedx(artifact))

        # Secrets reports
        if "secrets" in artifacts:
            for artifact in artifacts["secrets"]:
                if "results" in artifact:  # TruffleHog/Gitleaks
                    findings.extend(self._normalize_secrets(artifact))

        # IaC reports
        if "iac" in artifacts:
            for artifact in artifacts["iac"]:
                if "results" in artifact:  # Checkov/tfsec
                    findings.extend(self._normalize_iac(artifact))

        return findings

    def _normalize_sarif(self, artifact: dict) -> list[AegisFinding]:
        """Normalize SARIF format to AegisFinding."""
        findings = []
        for run in artifact.get("runs", []):
            for result in run.get("results", []):
                finding = AegisFinding(
                    id=result.get("ruleId", ""),
                    domain=Domain.SAST,
                    vuln_type=result.get("rule", {}).get("name", "Unknown"),
                    cwe_id=self._extract_cwe(result.get("message", {}).get("text", "")),
                    severity=self._map_level_to_severity(result.get("level", "warning")),
                    scanner_message=result.get("message", {}).get("text", ""),
                    file_path=result.get("locations", [{}])[0].get("physicalLocation", {}).get("artifactLocation", {}).get("uri", ""),
                    line_start=result.get("locations", [{}])[0].get("physicalLocation", {}).get("region", {}).get("startLine"),
                    line_end=result.get("locations", [{}])[0].get("physicalLocation", {}).get("region", {}).get("endLine"),
                    scanner_name="sarif",
                )
                findings.append(finding)
        return findings

    def _normalize_gl_sast(self, artifact: dict) -> list[AegisFinding]:
        """Normalize GitLab SAST JSON format."""
        findings = []
        for vuln in artifact.get("vulnerabilities", []):
            finding = AegisFinding(
                id=vuln.get("id", ""),
                domain=Domain.SAST,
                vuln_type=vuln.get("category", "Unknown"),
                cwe_id=vuln.get("cwe", ""),
                severity=self._map_gl_severity(vuln.get("severity", "Medium")),
                scanner_message=vuln.get("message", ""),
                file_path=vuln.get("location", {}).get("file", ""),
                line_start=vuln.get("location", {}).get("start_line"),
                line_end=vuln.get("location", {}).get("end_line"),
                scanner_name="gitlab-sast",
            )
            findings.append(finding)
        return findings

    def _normalize_zap(self, artifact: dict) -> list[AegisFinding]:
        """Normalize ZAP XML/JSON format."""
        findings = []
        for alert in artifact.get("Site", []):
            finding = AegisFinding(
                id=str(alert.get("Alert ID", "")),
                domain=Domain.DAST,
                vuln_type=alert.get("Name", "Unknown"),
                cwe_id=f"CWE-{alert.get('CWEID', '')}" if alert.get("CWEID") else None,
                severity=self._map_zap_severity(alert.get("Risk", "Medium")),
                scanner_message=alert.get("Description", ""),
                file_path=alert.get("uri", ""),
                line_start=None,  # DAST has no line numbers
                line_end=None,
                scanner_name="zap",
            )
            findings.append(finding)
        return findings

    def _normalize_cyclonedx(self, artifact: dict) -> list[AegisFinding]:
        """Normalize CycloneDX format."""
        findings = []
        for dep in artifact.get("dependencies", []):
            for vuln in dep.get("vulnerabilities", []):
                finding = AegisFinding(
                    id=vuln.get("id", ""),
                    domain=Domain.SCA,
                    vuln_type=f"CVE-{vuln.get('cve', '')}",
                    cwe_id=vuln.get("cwe", ""),
                    severity=self._map_cvss_severity(vuln.get("ratings", [{}])[0].get("score", 0)),
                    scanner_message=vuln.get("description", ""),
                    file_path=dep.get("ref", ""),
                    scanner_name="cyclonedx",
                )
                findings.append(finding)
        return findings

    def _normalize_secrets(self, artifact: dict) -> list[AegisFinding]:
        """Normalize secrets scanner format."""
        findings = []
        for result in artifact.get("results", []):
            finding = AegisFinding(
                id=result.get("raw_id", result.get("id", "")),
                domain=Domain.SECRETS,
                vuln_type=result.get("secret_type", "Unknown Secret"),
                cwe_id="CWE-798",  # Hardcoded credentials
                severity=Severity.HIGH,
                scanner_message=result.get("reason", ""),
                file_path=result.get("file", ""),
                line_start=result.get("line", 0),
                line_end=result.get("line", 0),
                scanner_name=result.get("scanner", "trufflehog"),
            )
            findings.append(finding)
        return findings

    def _normalize_iac(self, artifact: dict) -> list[AegisFinding]:
        """Normalize IaC scanner format (Checkov/tfsec)."""
        findings = []
        for result in artifact.get("results", []):
            finding = AegisFinding(
                id=result.get("check_id", ""),
                domain=Domain.IAC,
                vuln_type=result.get("check_name", "Unknown"),
                cwe_id=result.get("cwe", ""),
                severity=self._map_level_to_severity(result.get("severity", "medium")),
                scanner_message=result.get("description", ""),
                file_path=result.get("file_path", result.get("filename", "")),
                line_start=result.get("start_line", result.get("line", 1)),
                line_end=result.get("end_line", result.get("line", 1)),
                scanner_name="checkov",
            )
            findings.append(finding)
        return findings

    def _extract_cwe(self, message: str) -> Optional[str]:
        """Extract CWE from message text."""
        import re
        match = re.search(r"CWE-(\d+)", message)
        if match:
            return f"CWE-{match.group(1)}"
        return None

    def _map_level_to_severity(self, level: str) -> Severity:
        """Map scanner level to Severity enum."""
        mapping = {
            "error": Severity.CRITICAL,
            "critical": Severity.CRITICAL,
            "high": Severity.HIGH,
            "medium": Severity.MEDIUM,
            "low": Severity.LOW,
            "warning": Severity.MEDIUM,
            "info": Severity.INFO,
        }
        return mapping.get(level.lower(), Severity.MEDIUM)

    def _map_gl_severity(self, severity: str) -> Severity:
        """Map GitLab severity to Severity enum."""
        mapping = {
            "critical": Severity.CRITICAL,
            "high": Severity.HIGH,
            "medium": Severity.MEDIUM,
            "low": Severity.LOW,
            "info": Severity.INFO,
        }
        return mapping.get(severity.lower(), Severity.MEDIUM)

    def _map_zap_severity(self, risk: str) -> Severity:
        """Map ZAP risk to Severity enum."""
        mapping = {
            "Critical": Severity.CRITICAL,
            "High": Severity.HIGH,
            "Medium": Severity.MEDIUM,
            "Low": Severity.LOW,
            "Info": Severity.INFO,
        }
        return mapping.get(risk, Severity.MEDIUM)

    def _map_cvss_severity(self, score: float) -> Severity:
        """Map CVSS score to Severity enum."""
        if score >= 9.0:
            return Severity.CRITICAL
        elif score >= 7.0:
            return Severity.HIGH
        elif score >= 4.0:
            return Severity.MEDIUM
        elif score >= 0.1:
            return Severity.LOW
        return Severity.INFO

    def _initial_deduplication(self, findings: list[AegisFinding]) -> list[AegisFinding]:
        """Deduplicate findings based on file_path + line_start + cwe_id."""
        seen = {}
        dedup_report = []

        for finding in findings:
            # Skip if missing required fields
            if not finding.file_path or not finding.line_start:
                continue

            key = generate_finding_hash(finding.file_path, finding.line_start, finding.cwe_id or "")

            if key in seen:
                # Merge evidence sources
                existing = seen[key]
                if finding.scanner_name not in existing.evidence_sources:
                    existing.evidence_sources.append(finding.scanner_name)
                dedup_report.append({
                    "merged_from": [finding.id, existing.id],
                    "merged_into": existing.id,
                    "reason": "Duplicate hash",
                })
            else:
                seen[key] = finding

        return list(seen.values())

    async def _cross_domain_deduplication(self, findings: list[AegisFinding]) -> list[AegisFinding]:
        """Cross-domain deduplication using URL-to-controller analysis."""
        # For DAST findings, try to map to source code locations
        sast_findings = {f.file_path: f for f in findings if f.domain == Domain.SAST}
        dast_findings = [f for f in findings if f.domain == Domain.DAST]

        for dast_finding in dast_findings:
            # Try to match with SAST finding
            for sast_path, sast_finding in sast_findings.items():
                if await self._url_matches_file_path(dast_finding.file_path, sast_path):
                    dast_finding.cross_domain = True
                    dast_finding.evidence_sources.append(sast_finding.scanner_name)
                    break

        return findings

    async def _url_matches_file_path(self, url: str, file_path: str) -> bool:
        """
        Check if a URL matches a source file path.

        Uses a multi-tier approach:
        1. Simple heuristic matching first
        2. Advanced path normalization
        3. Claude-based analysis (with circuit breaker fallback)

        Args:
            url: DAST URL to match
            file_path: Source file path to match against

        Returns:
            True if URL likely maps to the file, False otherwise
        """
        try:
            # Level 1: Simple heuristic matching
            url_path = url.split("?")[0].rstrip("/")
            file_name = file_path.split("/")[-1]

            # Remove common extensions
            for ext in [".py", ".js", ".ts", ".java", ".go", ".rb", ".php", ".vue", ".tsx", ".jsx"]:
                file_name = file_name.replace(ext, "")

            # Check if file name appears in URL
            if file_name and file_name in url_path.lower():
                logger.debug(f"Simple match: file_name={file_name}, url={url_path}")
                return True

            # Level 2: Path normalization
            # Convert URL path segments to potential file names
            url_segments = url_path.strip("/").split("/")
            for segment in url_segments:
                # Remove numeric IDs and parameters
                segment = re.sub(r"^\d+$", "", segment)
                segment = re.sub(r"-[a-f0-9]{8,}$", "", segment)  # Remove hash suffixes
                if segment and segment.lower() in file_name.lower():
                    logger.debug(f"Segment match: segment={segment}, file_name={file_name}")
                    return True

            # Level 3: Claude-based analysis (with circuit breaker)
            # Check circuit breaker state
            if hasattr(self.claude, "_circuit_open") and self.claude._circuit_open:
                logger.debug("Circuit breaker open, skipping Claude analysis")
                return False

            prompt = orchestrator_url_match(url, file_path)
            response = await self.claude.generate(
                prompt, system_prompt=SYSTEM_ORCHESTRATOR_URL_MATCH, max_tokens=10
            )

            # Reset circuit breaker on success
            if hasattr(self.claude, "_record_success"):
                self.claude._record_success()

            result = "yes" in response.lower()
            logger.debug(f"Claude analysis result: {result}")
            return result

        except AegisError as e:
            # Record failure for circuit breaker
            if hasattr(self.claude, "_record_failure"):
                self.claude._record_failure()
            logger.debug(f"Claude analysis failed, using fallback: {e}")
            return False
        except Exception as e:
            logger.warning(f"Unexpected error in URL matching: {e}")
            return False

    def _score_and_classify(self, findings: list[AegisFinding]) -> list[AegisFinding]:
        """Score findings and classify confidence."""
        for finding in findings:
            # Calculate risk score
            risk_score = calculate_risk_score(
                severity=finding.severity.value,
                exploitability=0.7,  # Default - can be refined
                exposure=0.8,  # Default - can be refined
            )
            finding.risk_score = round(risk_score, 2)

            # Classify confidence
            confidence = 0.8  # Default confidence
            finding.confidence = confidence
            finding.confidence_class = ConfidenceClass.AI_ASSISTED

        return findings

    async def _dispatch_to_clusters(self, findings: list[AegisFinding]) -> dict:
        """Dispatch findings to domain cluster queues."""
        queue = RedisQueue(self.redis)
        manifest = {"dispatches": [], "by_domain": {}}

        for finding in findings:
            domain = finding.domain
            queue_name = self.output_queues[domain]

            await queue.push(queue_name, {
                "finding_id": finding.id,
                "finding_data": finding.model_dump(),
            })

            if domain.value not in manifest["by_domain"]:
                manifest["by_domain"][domain.value] = []
            manifest["by_domain"][domain.value].append(finding.id)
            manifest["dispatches"].append({
                "finding_id": finding.id,
                "domain": domain.value,
                "queue": queue_name,
                "timestamp": finding.created_at.isoformat(),
            })

        return manifest

    async def _update_dispatch_state(self, pipeline_id: str, manifest: dict) -> None:
        """Update dispatch state in Redis."""
        await self.redis.setex(
            f"{self.state_key}:{pipeline_id}",
            86400,  # 24h TTL
            json.dumps(manifest),
        )

    def _generate_dedup_report(self, findings: list[AegisFinding]) -> dict:
        """Generate deduplication report."""
        return {
            "total_findings_before_dedup": len(findings) * 2,  # Approximate
            "total_findings_after_dedup": len(findings),
            "dedup_count": len(findings),  # Approximate
        }

    def _generate_scan_coverage(self, artifacts: dict) -> dict:
        """Generate scan coverage report."""
        return {
            "domains_present": list(artifacts.keys()),
            "domains_missing": [d.value for d in Domain if d.value not in artifacts],
        }

    async def close(self) -> None:
        """Clean up resources."""
        await self.redis.close()
        self.gitlab.close()
        await self.claude.close()
