# Tests for Aegis data models

import pytest
from aegis.models import (
    AegisFinding,
    TriagedFinding,
    FixProposal,
    ValidationResult,
    ValidationStatus,
    FixStrategy,
    Severity,
    Domain,
    ConfidenceClass,
)


class TestAegisFinding:
    """Tests for AegisFinding model."""

    def test_create_finding(self):
        """Test creating a basic finding."""
        finding = AegisFinding(
            id="test-123",
            domain=Domain.SAST,
            vuln_type="SQL Injection",
            cwe_id="CWE-89",
            severity=Severity.HIGH,
            scanner_message="Detected SQL injection vulnerability",
            file_path="app/models/user.py",
            line_start=42,
            line_end=45,
            scanner_name="semgrep",
        )

        assert finding.id == "test-123"
        assert finding.domain == Domain.SAST
        assert finding.severity == Severity.HIGH
        assert finding.file_path == "app/models/user.py"

    def test_finding_with_missing_fields(self):
        """Test finding with optional fields."""
        finding = AegisFinding(
            id="test-456",
            domain=Domain.SCA,
            vuln_type="Dependency Vulnerability",
            severity=Severity.MEDIUM,
            scanner_message="Vulnerable package detected",
            scanner_name="snyk",
        )

        assert finding.file_path is None
        assert finding.cwe_id is None


class TestTriagedFinding:
    """Tests for TriagedFinding model."""

    def test_create_triaged_finding(self):
        """Test creating a triaged finding."""
        base_finding = AegisFinding(
            id="test-123",
            domain=Domain.SAST,
            vuln_type="XSS",
            severity=Severity.MEDIUM,
            scanner_message="Detected XSS",
            file_path="app/views/template.py",
            line_start=10,
            line_end=15,
            scanner_name="bandit",
        )

        triaged = TriagedFinding(
            base_finding=base_finding,
            code_context="render(name)",
            language="python",
            framework="Flask",
            sub_type="xss_template",
            fix_strategy=FixStrategy.AUTO_FIX,
            confidence_adjusted=0.85,
        )

        assert triaged.language == "python"
        assert triaged.framework == "Flask"
        assert triaged.sub_type == "xss_template"

    def test_triaged_finding_domain_specific_fields(self):
        """Test domain-specific fields in triaged finding."""
        base = AegisFinding(
            id="sca-1",
            domain=Domain.SCA,
            vuln_type="CVE-2023-1234",
            severity=Severity.HIGH,
            scanner_message="Vulnerable dependency",
            scanner_name="snyk",
        )

        triaged = TriagedFinding(
            base_finding=base,
            package_name="lodash",
            current_version="4.17.20",
            safe_version="4.17.21",
            fix_strategy=FixStrategy.AUTO_FIX,
            confidence_adjusted=0.95,
        )

        assert triaged.package_name == "lodash"
        assert triaged.current_version == "4.17.20"


class TestFixProposal:
    """Tests for FixProposal model."""

    def test_create_fix_proposal(self):
        """Test creating a fix proposal."""
        proposal = FixProposal(
            finding_id="test-123",
            domain=Domain.SAST,
            fix_type="rule_based",
            original_code="query = f'SELECT * FROM users WHERE id = {user_id}'",
            fixed_code="query = 'SELECT * FROM users WHERE id = ?'",
            diff="-query = f'SELECT * FROM users WHERE id = {user_id}'\n+query = 'SELECT * FROM users WHERE id = ?'",
            explanation="Converted f-string to parameterized query",
            lines_changed=1,
            ai_model_used=None,
            confidence=0.95,
        )

        assert proposal.fix_type == "rule_based"
        assert proposal.lines_changed == 1


class TestValidationResult:
    """Tests for ValidationResult model."""

    def test_validation_pass(self):
        """Test validation result with PASS status."""
        result = ValidationResult(
            fix_id="test-123",
            domain=Domain.SAST,
            status=ValidationStatus.PASS,
            syntax_check=True,
            security_rescan=True,
            import_validation=True,
            tests_passed=True,
        )

        assert result.status == ValidationStatus.PASS

    def test_validation_warn(self):
        """Test validation result with WARN status."""
        result = ValidationResult(
            fix_id="test-456",
            domain=Domain.SAST,
            status=ValidationStatus.WARN,
            syntax_check=True,
            security_rescan=True,
            auth_change_warning=True,  # Flag for attention
            tests_run=True,
            tests_passed=False,  # Tests failed
        )

        assert result.status == ValidationStatus.WARN

    def test_validation_fail(self):
        """Test validation result with FAIL status."""
        result = ValidationResult(
            fix_id="test-789",
            domain=Domain.SAST,
            status=ValidationStatus.FAIL,
            syntax_check=False,
            syntax_error="SyntaxError: invalid syntax",
        )

        assert result.status == ValidationStatus.FAIL
        assert result.syntax_error is not None


class TestDomain:
    """Tests for Domain enum."""

    def test_domain_values(self):
        """Test all domain values exist."""
        assert Domain.SAST.value == "sast"
        assert Domain.DAST.value == "dast"
        assert Domain.SCA.value == "sca"
        assert Domain.SECRETS.value == "secrets"
        assert Domain.IAC.value == "iac"


class TestFixStrategy:
    """Tests for FixStrategy enum."""

    def test_strategy_values(self):
        """Test all strategy values."""
        assert FixStrategy.AUTO_FIX.value == "auto_fix"
        assert FixStrategy.AI_ASSISTED.value == "ai_assisted"
        assert FixStrategy.MANUAL_REQUIRED.value == "manual_required"
