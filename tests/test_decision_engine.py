"""
Tests for Aegis Decision Engine
"""

import pytest
import asyncio

from aegis.models import (
    SecurityFinding,
    ProposedFix,
    DomainCluster,
    FixSource,
    ValidationStatus,
    FixStatus,
)
from aegis.decision_engine import DecisionEngine


@pytest.fixture
def decision_engine():
    return DecisionEngine(strict_mode=True)


@pytest.fixture
def sample_finding():
    return SecurityFinding(
        finding_id="TEST-001",
        domain=DomainCluster.SAST,
        cwe_id="CWE-89",
        severity="high",
        risk_score=6.5,
        file_path="src/db.py",
        line_number=42,
        function_name="get_user",
        description="SQL injection vulnerability",
        snippet="cursor.execute(f'SELECT * FROM users WHERE id = {user_id}')",
        branch="feature-branch",
        commit_sha="abc123",
    )


@pytest.fixture
def rule_based_fix(sample_finding):
    return ProposedFix(
        fix_id="fix-001",
        finding=sample_finding,
        source=FixSource.RULE_BASED,
        confidence_score=0.97,
        original_code="cursor.execute(f'SELECT * FROM users WHERE id = {user_id}')",
        fixed_code="cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))",
        lines_changed=1,
        explanation="Replaced string concatenation with parameterized query",
        transform_rule="sql_injection_parameterize",
        validation_status=ValidationStatus.PASS,
        validation_warnings=[],
    )


class TestDecisionEngine:
    """Test cases for the DecisionEngine"""

    @pytest.mark.asyncio
    async def test_auto_apply_all_criteria_met(self, decision_engine, rule_based_fix):
        """Test that a fix meeting all criteria is approved for auto-apply"""
        result = await decision_engine.evaluate_fix(rule_based_fix)

        assert result.status == FixStatus.AUTO_APPLIED
        assert result.fix_id == "fix-001"
        assert all(result.criteria_met.values())
        assert len(result.criteria_failed) == 0

    @pytest.mark.asyncio
    async def test_reject_low_confidence(self, decision_engine, rule_based_fix):
        """Test that low confidence requires human review"""
        rule_based_fix.confidence_score = 0.85

        result = await decision_engine.evaluate_fix(rule_based_fix)

        assert result.status == FixStatus.HUMAN_REVIEW
        assert "confidence_score" in str(result.criteria_failed)

    @pytest.mark.asyncio
    async def test_reject_critical_risk(self, decision_engine, rule_based_fix):
        """Test that critical risk requires human review"""
        rule_based_fix.finding.risk_score = 8.5

        result = await decision_engine.evaluate_fix(rule_based_fix)

        assert result.status == FixStatus.HUMAN_REVIEW
        assert "risk_score" in str(result.criteria_failed)

    @pytest.mark.asyncio
    async def test_reject_too_many_lines(self, decision_engine, rule_based_fix):
        """Test that large changes require human review"""
        rule_based_fix.lines_changed = 15

        result = await decision_engine.evaluate_fix(rule_based_fix)

        assert result.status == FixStatus.HUMAN_REVIEW
        assert "lines_changed" in str(result.criteria_failed)

    @pytest.mark.asyncio
    async def test_reject_ai_generated(self, decision_engine, rule_based_fix):
        """Test that AI-generated fixes require human review"""
        rule_based_fix.source = FixSource.AI_GENERATED

        result = await decision_engine.evaluate_fix(rule_based_fix)

        assert result.status == FixStatus.HUMAN_REVIEW
        assert "fix_source" in str(result.criteria_failed)

    @pytest.mark.asyncio
    async def test_reject_validation_warnings(self, decision_engine, rule_based_fix):
        """Test that validation warnings require human review"""
        rule_based_fix.validation_warnings = ["Large change set"]

        result = await decision_engine.evaluate_fix(rule_based_fix)

        assert result.status == FixStatus.HUMAN_REVIEW
        assert "validation_status" in str(result.criteria_failed)

    @pytest.mark.asyncio
    async def test_reject_sensitive_file(self, decision_engine, rule_based_fix):
        """Test that fixes touching auth code require human review"""
        rule_based_fix.finding.file_path = "src/auth/login.py"

        result = await decision_engine.evaluate_fix(rule_based_fix)

        assert result.status == FixStatus.HUMAN_REVIEW
        assert "sensitive_files" in str(result.criteria_failed)

    @pytest.mark.asyncio
    async def test_reject_unsafe_cwe(self, decision_engine, rule_based_fix):
        """Test that unsafe CWEs require human review"""
        rule_based_fix.finding.cwe_id = "CWE-94"  # Code injection

        result = await decision_engine.evaluate_fix(rule_based_fix)

        assert result.status == FixStatus.HUMAN_REVIEW
        assert "cwe_allowlist" in str(result.criteria_failed)

    @pytest.mark.asyncio
    async def test_reject_dast_finding(self, decision_engine, rule_based_fix):
        """Test that DAST findings always require human review"""
        rule_based_fix.finding.domain = DomainCluster.DAST

        result = await decision_engine.evaluate_fix(rule_based_fix)

        assert result.status == FixStatus.HUMAN_REVIEW
        assert "dast_exclusion" in str(result.criteria_failed)

    @pytest.mark.asyncio
    async def test_reject_iac_destructive(self, decision_engine, rule_based_fix):
        """Test that IaC destructive changes require human review"""
        rule_based_fix.finding.domain = DomainCluster.IAC
        rule_based_fix.iac_impact = "destroy"

        result = await decision_engine.evaluate_fix(rule_based_fix)

        assert result.status == FixStatus.HUMAN_REVIEW
        assert "iac_impact" in str(result.criteria_failed)

    @pytest.mark.asyncio
    async def test_reject_major_version_bump(self, decision_engine, rule_based_fix):
        """Test that major version bumps require human review"""
        rule_based_fix.finding.domain = DomainCluster.SCA
        rule_based_fix.dependency_change = {
            "old_version": "1.2.3",
            "new_version": "2.0.0",
        }

        result = await decision_engine.evaluate_fix(rule_based_fix)

        assert result.status == FixStatus.HUMAN_REVIEW
        assert "dependency_bump" in str(result.criteria_failed)

    @pytest.mark.asyncio
    async def test_reject_high_blast_radius_secret(self, decision_engine, rule_based_fix):
        """Test that high blast radius secrets on protected branches require review"""
        rule_based_fix.finding.domain = DomainCluster.SECRETS
        rule_based_fix.finding.branch = "main"
        rule_based_fix.finding.blast_radius = "high"

        result = await decision_engine.evaluate_fix(rule_based_fix)

        assert result.status == FixStatus.HUMAN_REVIEW
        assert "secret_blast_radius" in str(result.criteria_failed)

    @pytest.mark.asyncio
    async def test_borderline_case(self, decision_engine, rule_based_fix):
        """Test that borderline confidence triggers second opinion"""
        rule_based_fix.confidence_score = 0.92  # Between 90-95%

        result = await decision_engine.evaluate_fix(rule_based_fix)

        assert result.status == FixStatus.PENDING  # Borderline, needs second opinion


class TestBatchEvaluation:
    """Test batch processing"""

    @pytest.mark.asyncio
    async def test_batch_evaluate(self, decision_engine, sample_finding):
        """Test evaluating multiple fixes"""
        fixes = [
            ProposedFix(
                fix_id=f"fix-{i}",
                finding=sample_finding,
                source=FixSource.RULE_BASED,
                confidence_score=0.97,
                original_code="old",
                fixed_code="new",
                lines_changed=1,
                explanation="test",
                validation_status=ValidationStatus.PASS,
            )
            for i in range(5)
        ]

        results = await decision_engine.batch_evaluate(fixes)

        assert len(results) == 5
        assert all(r.status == FixStatus.AUTO_APPLIED for r in results)


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
