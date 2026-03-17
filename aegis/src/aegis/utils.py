# Shared utilities for Aegis

"""
Shared utilities used across all Aegis agents.
"""

import re
from typing import Optional


# ============================================================================
# Format Converters
# ============================================================================


def sarif_to_aegis_finding(sarif_findings: list[dict]) -> list[dict]:
    """Convert SARIF format to AegisFinding schema."""
    findings = []
    for run in sarif_findings.get("runs", []):
        for result in run.get("results", []):
            finding = {
                "id": result.get("ruleId", result.get("rule", {}).get("id", "")),
                "domain": "sast",
                "vuln_type": result.get("rule", {}).get("name", "Unknown"),
                "cwe_id": extract_cwe_from_message(result.get("message", {})),
                "severity": map_sarif_level_to_severity(result.get("level", "warning")),
                "scanner_message": result.get("message", {}).get("text", ""),
                "file_path": result.get("locations", [{}])[0].get("physicalLocation", {}).get("artifactLocation", {}).get("uri", ""),
                "line_start": result.get("locations", [{}])[0].get("physicalLocation", {}).get("region", {}).get("startLine"),
                "line_end": result.get("locations", [{}])[0].get("physicalLocation", {}).get("region", {}).get("endLine"),
                "scanner_name": "sarif",
            }
            findings.append(finding)
    return findings


def map_sarif_level_to_severity(level: str) -> str:
    """Map SARIF level to Aegis severity."""
    mapping = {
        "error": "critical",
        "warning": "high",
        "note": "medium",
        "none": "low",
    }
    return mapping.get(level, "medium")


def extract_cwe_from_message(message: dict) -> Optional[str]:
    """Extract CWE from SARIF message."""
    text = message.get("text", "")
    match = re.search(r"CWE-(\d+)", text)
    if match:
        return f"CWE-{match.group(1)}"
    return None


# ============================================================================
# Risk Scoring
# ============================================================================


def calculate_risk_score(severity: str, exploitability: float, exposure: float) -> float:
    """
    Calculate risk score.

    Score = (severity_weight × exploitability × exposure_factor)
    """
    severity_weights = {
        "critical": 10,
        "high": 7,
        "medium": 4,
        "low": 1,
        "info": 0.1,
    }
    weight = severity_weights.get(severity.lower(), 4)  # default medium
    return weight * exploitability * exposure


def classify_confidence(confidence: float) -> str:
    """
    Classify confidence level.

    AUTO_FIX_SAFE: >= 95%
    AI_ASSISTED: 70-94%
    MANUAL_REQUIRED: < 70%
    """
    if confidence >= 0.95:
        return "auto_fix_safe"
    elif confidence >= 0.70:
        return "ai_assisted"
    else:
        return "manual_required"


# ============================================================================
# Deduplication
# ============================================================================


def generate_finding_hash(file_path: str, line_start: int, cwe_id: str) -> str:
    """Generate hash for deduplication."""
    key = f"{file_path}:{line_start}:{cwe_id}"
    import hashlib
    return hashlib.sha256(key.encode()).hexdigest()[:16]


def generate_cross_domain_hash(url: str, vuln_type: str) -> str:
    """Generate hash for cross-domain deduplication."""
    # Normalize URL to controller route
    route = normalize_url_to_route(url)
    key = f"{route}:{vuln_type}"
    import hashlib
    return hashlib.sha256(key.encode()).hexdigest()[:16]


def normalize_url_to_route(url: str) -> str:
    """Normalize URL to controller route pattern."""
    # Replace numeric parameters with placeholders
    url = re.sub(r"/\d+", "/{id}", url)
    # Remove query strings for comparison
    url = url.split("?")[0]
    return url


# ============================================================================
# Code Analysis
# ============================================================================


def extract_function_from_code(code: str, language: str) -> Optional[str]:
    """Extract the function/method containing a line."""
    if language == "python":
        return extract_python_function(code)
    elif language == "javascript":
        return extract_javascript_function(code)
    elif language == "java":
        return extract_java_function(code)
    return code


def extract_python_function(code: str) -> Optional[str]:
    """Extract Python function from code snippet."""
    lines = code.split("\n")
    # Find function definition
    for i, line in enumerate(lines):
        if line.strip().startswith("def "):
            # Find the function end (next def or class at same indent level)
            indent = len(line) - len(line.lstrip())
            function_lines = []
            for j in range(i, len(lines)):
                curr_line = lines[j]
                if curr_line.strip() and not curr_line.startswith(" " * (indent + 1)) and j > i:
                    break
                function_lines.append(curr_line)
            return "\n".join(function_lines)
    return None


def extract_javascript_function(code: str) -> Optional[str]:
    """Extract JavaScript function from code snippet."""
    lines = code.split("\n")
    for i, line in enumerate(lines):
        if "function " in line or "=> " in line:
            # Simple extraction - find closing brace
            brace_count = 0
            function_lines = []
            started = False
            for j in range(i, len(lines)):
                for char in lines[j]:
                    if char == "{":
                        brace_count += 1
                        started = True
                    elif char == "}":
                        brace_count -= 1
                function_lines.append(lines[j])
                if started and brace_count == 0:
                    break
            return "\n".join(function_lines)
    return None


def extract_java_function(code: str) -> Optional[str]:
    """Extract Java method from code snippet."""
    lines = code.split("\n")
    for i, line in enumerate(lines):
        if re.search(r"^\s*(public|private|protected)\s+\w+.*\(.*\)", line):
            brace_count = 0
            function_lines = []
            for j in range(i, len(lines)):
                for char in lines[j]:
                    if char == "{":
                        brace_count += 1
                    elif char == "}":
                        brace_count -= 1
                function_lines.append(lines[j])
                if brace_count == 0:
                    break
            return "\n".join(function_lines)
    return None


# ============================================================================
# Framework Detection
# ============================================================================


def detect_framework_from_imports(imports: list[str], language: str) -> Optional[str]:
    """Detect framework from import statements."""
    if language == "python":
        framework_map = {
            "flask": "Flask",
            "django": "Django",
            "fastapi": "FastAPI",
            "pyramid": "Pyramid",
            "tornado": "Tornado",
            "bottle": "Bottle",
        }
        for imp in imports:
            for keyword, framework in framework_map.items():
                if keyword in imp.lower():
                    return framework
    elif language == "javascript":
        framework_map = {
            "express": "Express.js",
            "next": "Next.js",
            "nuxt": "Nuxt.js",
            "react": "React",
            "angular": "Angular",
            "vue": "Vue.js",
            "svelte": "Svelte",
        }
        for imp in imports:
            for keyword, framework in framework_map.items():
                if keyword in imp.lower():
                    return framework
    elif language == "java":
        framework_map = {
            "spring": "Spring Boot",
            "jersey": "Jersey",
            "spark": "Spark Java",
        }
        for imp in imports:
            for keyword, framework in framework_map.items():
                if keyword in imp.lower():
                    return framework
    return None


def detect_language_from_extension(file_path: str) -> Optional[str]:
    """Detect programming language from file extension."""
    extension_map = {
        "py": "python",
        "js": "javascript",
        "ts": "typescript",
        "jsx": "javascript",
        "tsx": "typescript",
        "java": "java",
        "go": "go",
        "rb": "ruby",
        "php": "php",
        "c": "c",
        "cpp": "cpp",
        "cs": "csharp",
        "rs": "rust",
        "swift": "swift",
        "kt": "kotlin",
    }
    ext = file_path.split(".")[-1] if "." in file_path else ""
    return extension_map.get(ext)


# ============================================================================
# Auth Change Detection
# ============================================================================


AUTH_PATTERN_KEYWORDS = [
    "auth", "login", "token", "session", "permission", "role", "acl",
    "middleware", "decorator", "authenticate", "authorize", "password",
    "credential", "api_key", "secret", "bearer", "cookie", "header",
]


def is_auth_change(diff: str) -> bool:
    """Check if diff touches auth/authz code."""
    diff_lower = diff.lower()
    for keyword in AUTH_PATTERN_KEYWORDS:
        if keyword in diff_lower:
            return True
    return False
