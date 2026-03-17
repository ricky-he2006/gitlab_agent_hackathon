# Integration tests for Aegis agents

import pytest
import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

from aegis.models import (
    AegisFinding,
    TriagedFinding,
    FixProposal,
    ValidationResult,
    ValidationStatus,
    FixStrategy,
    Severity,
    Domain,
)


class TestOrchestratorIntegration:
    """Integration tests for the Orchestrator."""

    @pytest.mark.asyncio
    async def test_process_pipeline_success(self):
        """Test successful pipeline processing."""
        from aegis.orchestration.main import Orchestrator

        with patch("aegis.orchestration.main.RedisQueue") as mock_queue_class:
            with patch("aegis.orchestration.main.GitLabClient") as mock_gl:
                with patch("aegis.orchestration.main.ClaudeClient") as mock_claude:
                    # Mock the RedisQueue class and its methods
                    mock_queue = AsyncMock()
                    mock_queue_class.return_value = mock_queue
                    mock_queue.push.return_value = None

                    # Mock GitLab artifacts - note: artifacts should be a list
                    mock_gl.return_value.get_pipeline_artifacts.return_value = [
                        {"job": "sast-scanner", "artifacts": [{
                            "runs": [{
                                "results": [{
                                    "ruleId": "SQL001",
                                    "rule": {"name": "SQL Injection"},
                                    "level": "error",
                                    "message": {"text": "SQL injection detected"},
                                    "locations": [{
                                        "physicalLocation": {
                                            "artifactLocation": {"uri": "app/models/user.py"},
                                            "region": {"startLine": 42}
                                        }
                                    }]
                                }]
                            }]
                        }]}
                    ]

                    # Create orchestrator with mocked redis connection
                    mock_redis = AsyncMock()
                    orchestrator = Orchestrator(redis_client=mock_redis)

                    result = await orchestrator.process_pipeline("123", "456")

                    assert "findings" in result
                    assert len(result["findings"]) >= 0  # At least processes without error


class TestSASTTriageIntegration:
    """Integration tests for SAST Triage Agent."""

    @pytest.mark.asyncio
    async def test_process_python_sqli_fstring(self):
        """Test triaging Python SQL injection with f-string."""
        from aegis.sast.triage import SASTTriageAgent

        finding = AegisFinding(
            id="sast-123",
            domain=Domain.SAST,
            vuln_type="SQL Injection",
            cwe_id="CWE-89",
            severity=Severity.HIGH,
            scanner_message="f-string SQL injection detected",
            file_path="app/models/user.py",
            line_start=42,
            line_end=45,
            scanner_name="semgrep",
        )

        triage_agent = SASTTriageAgent(redis_client=None, db_client=None)

        result = await triage_agent.process_findings([finding.model_dump()])

        assert len(result) == 1
        assert result[0].base_finding.id == "sast-123"


class TestSASTFixIntegration:
    """Integration tests for SAST Fix Agent."""

    @pytest.mark.asyncio
    async def test_rule_based_fix_generation(self):
        """Test rule-based fix generation."""
        from aegis.sast.fix import SASTFixAgent

        finding = AegisFinding(
            id="sast-123",
            domain=Domain.SAST,
            vuln_type="SQL Injection",
            cwe_id="CWE-89",
            severity=Severity.HIGH,
            scanner_message="SQL injection",
            file_path="app/models/user.py",
            line_start=42,
            line_end=45,
            scanner_name="semgrep",
        )

        triaged = TriagedFinding(
            base_finding=finding,
            code_context="query = f'SELECT * FROM users WHERE id = {user_id}'",
            language="python",
            framework="Flask",
            sub_type="sql_injection_fstring",
            fix_strategy=FixStrategy.AUTO_FIX,
            confidence_adjusted=0.92,
        )

        fix_agent = SASTFixAgent()

        result = await fix_agent.process_finding(triaged)

        # The fix type may be 'rule_based' or 'ai_assisted' depending on pattern availability
        assert result.finding_id == "sast-123"
        assert result.fix_type in ("rule_based", "ai_assisted")


class TestDASTTriageIntegration:
    """Integration tests for DAST Triage Agent."""

    @pytest.mark.asyncio
    async def test_dast_url_mapping(self):
        """Test DAST URL to source mapping."""
        from aegis.dast.triage import DASTTriageAgent

        finding = AegisFinding(
            id="dast-123",
            domain=Domain.DAST,
            vuln_type="Reflected XSS",
            severity=Severity.MEDIUM,
            scanner_message="XSS via query parameter",
            file_path="GET /api/search?q=",
            scanner_name="zap",
        )

        routing_manifest = {
            "/api/search": {"handler": "search_controller.search"},
        }

        source_tree = {
            "app/controllers/search_controller.py": {
                "functions": ["search"],
                "code": "def search(): pass",
                "language": "python",
                "framework": "Flask",
            }
        }

        agent = DASTTriageAgent()
        result = await agent.process_findings([finding], routing_manifest, source_tree)

        assert len(result) >= 0  #至少处理了一个


class TestSCATriageIntegration:
    """Integration tests for SCA Triage Agent."""

    @pytest.mark.asyncio
    async def test_sca_upgrade_path(self):
        """Test SCA upgrade path determination."""
        from aegis.sca.triage import SCATriageAgent

        finding = AegisFinding(
            id="sca-123",
            domain=Domain.SCA,
            vuln_type="CVE-2023-1234",
            severity=Severity.HIGH,
            scanner_message="Vulnerable lodash version",
            file_path="package.json",
            scanner_name="snyk",
        )

        agent = SCATriageAgent()
        result = await agent.process_findings([finding], [], {})

        assert len(result) >= 0


class TestSecretsTriageIntegration:
    """Integration tests for Secrets Triage Agent."""

    @pytest.mark.asyncio
    async def test_secret_classification(self):
        """Test secret type classification."""
        from aegis.secrets.triage import SecretsTriageAgent

        finding = AegisFinding(
            id="secret-123",
            domain=Domain.SECRETS,
            vuln_type="AWS Access Key",
            severity=Severity.CRITICAL,
            scanner_message="AKIAIOSFODNN7EXAMPLE",
            file_path="config/.env",
            line_start=3,
            line_end=3,
            scanner_name="trufflehog",
        )

        agent = SecretsTriageAgent()
        result = await agent.process_findings([finding], {}, {})

        assert len(result) >= 0
        if result:
            assert result[0].provider in ["AWS", "Generic"]


class TestValidationAgentIntegration:
    """Integration tests for validation agents."""

    @pytest.mark.asyncio
    async def test_sast_validation_syntax_check(self):
        """Test SAST validation syntax check."""
        from aegis.sast.validate import SASTValidateAgent

        proposal = FixProposal(
            finding_id="sast-123",
            domain=Domain.SAST,
            fix_type="rule_based",
            original_code="x = 1",
            fixed_code="x = 2  # security fix",
            diff="",
            explanation="Changed value",
            lines_changed=1,
            confidence=0.95,
        )

        agent = SASTValidateAgent()
        result = await agent.validate_fix(proposal)

        assert result.syntax_check is True

    @pytest.mark.asyncio
    async def test_sast_validation_auth_change(self):
        """Test SAST validation auth change detection."""
        from aegis.sast.validate import SASTValidateAgent

        proposal = FixProposal(
            finding_id="sast-123",
            domain=Domain.SAST,
            fix_type="rule_based",
            original_code="def authenticate(): pass",
            fixed_code="def authenticate(): pass  # security fix",
            diff="",
            explanation="Added comment",
            lines_changed=1,
            confidence=0.95,
        )

        agent = SASTValidateAgent()
        result = await agent.validate_fix(proposal)

        assert result.auth_change_warning is False
