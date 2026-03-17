# Tests for Aegis utils

import pytest
from aegis.utils import (
    calculate_risk_score,
    classify_confidence,
    generate_finding_hash,
    normalize_url_to_route,
    detect_language_from_extension,
    detect_framework_from_imports,
)


class TestRiskScoring:
    """Tests for risk scoring functions."""

    def test_calculate_risk_score_critical(self):
        """Test risk score calculation for critical severity."""
        score = calculate_risk_score("critical", 0.8, 0.9)
        # Score = 10 * 0.8 * 0.9 = 7.2
        assert score == pytest.approx(7.2)

    def test_calculate_risk_score_high(self):
        """Test risk score calculation for high severity."""
        score = calculate_risk_score("high", 0.6, 0.7)
        # Score = 7 * 0.6 * 0.7 = 2.94
        assert score == pytest.approx(2.94)

    def test_calculate_risk_score_low(self):
        """Test risk score calculation for low severity."""
        score = calculate_risk_score("low", 0.3, 0.2)
        # Score = 1 * 0.3 * 0.2 = 0.06
        assert score == pytest.approx(0.06)


class TestConfidenceClassification:
    """Tests for confidence classification."""

    def test_auto_fix_safe(self):
        """Test AUTO_FIX_SAFE classification."""
        assert classify_confidence(0.95) == "auto_fix_safe"
        assert classify_confidence(0.99) == "auto_fix_safe"
        assert classify_confidence(1.0) == "auto_fix_safe"

    def test_ai_assisted(self):
        """Test AI_ASSISTED classification."""
        assert classify_confidence(0.70) == "ai_assisted"
        assert classify_confidence(0.85) == "ai_assisted"
        assert classify_confidence(0.94) == "ai_assisted"

    def test_manual_required(self):
        """Test MANUAL_REQUIRED classification."""
        assert classify_confidence(0.69) == "manual_required"
        assert classify_confidence(0.50) == "manual_required"
        assert classify_confidence(0.0) == "manual_required"


class TestDeduplication:
    """Tests for deduplication functions."""

    def test_generate_finding_hash(self):
        """Test finding hash generation."""
        hash1 = generate_finding_hash("file.py", 10, "CWE-89")
        hash2 = generate_finding_hash("file.py", 10, "CWE-89")
        hash3 = generate_finding_hash("file.py", 11, "CWE-89")

        assert hash1 == hash2  # Same inputs = same hash
        assert hash1 != hash3  # Different line = different hash

    def test_normalize_url_to_route(self):
        """Test URL normalization."""
        assert normalize_url_to_route("/api/users/123") == "/api/users/{id}"
        assert normalize_url_to_route("/api/users/456/profile") == "/api/users/{id}/profile"
        assert normalize_url_to_route("/search?q=test") == "/search"


class TestLanguageDetection:
    """Tests for language detection."""

    def test_detect_language_from_extension(self):
        """Test language detection from file extension."""
        assert detect_language_from_extension("app.py") == "python"
        assert detect_language_from_extension("main.js") == "javascript"
        assert detect_language_from_extension("App.java") == "java"
        assert detect_language_from_extension("script.rb") == "ruby"
        assert detect_language_from_extension("main.go") == "go"

    def test_detect_language_unknown_extension(self):
        """Test unknown extension returns None."""
        assert detect_language_from_extension("file.txt") is None

    def test_detect_framework_from_imports(self):
        """Test framework detection from imports."""
        imports = ["from flask import Flask", "from flask_sqlalchemy import SQLAlchemy"]
        assert detect_framework_from_imports(imports, "python") == "Flask"

        imports = ["import express", "import router"]
        assert detect_framework_from_imports(imports, "javascript") == "Express.js"

        imports = ["import sys", "import os"]
        assert detect_framework_from_imports(imports, "python") is None
