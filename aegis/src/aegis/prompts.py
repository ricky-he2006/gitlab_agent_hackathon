# Central prompt design for Claude invocations in Aegis
#
# All prompts that invoke Claude are defined here so they can be reviewed,
# versioned, and tuned in one place. Agents pass context into the template
# functions and receive the final prompt string.

from typing import Optional

# ============================================================================
# CWE-SPECIFIC FIX GUIDANCE
# ============================================================================

CWE_FIX_GUIDANCE = {
    "CWE-89": {
        "name": "SQL Injection",
        "description": "Improper neutralization of special elements in SQL commands",
        "fix_approach": """
- Use parameterized queries/prepared statements with ? or %s placeholders
- NEVER use string concatenation, f-strings, .format(), or % formatting for SQL
- Use ORM methods that automatically parameterize (e.g., SQLAlchemy's filter_by())
- If dynamic table/column names are needed, use allow-list validation""",
        "validation": "The fix uses parameterized queries with placeholders, not string interpolation",
    },
    "CWE-79": {
        "name": "Cross-site Scripting (XSS)",
        "description": "Improper neutralization of input during web page generation",
        "fix_approach": """
- Use context-aware output encoding (HTML entity encoding for HTML context)
- For JavaScript context, use JSON serialization with proper escaping
- Use framework's auto-escaping template engine (Django templates, Jinja2 with autoescape)
- Validate input with allow-list approach, not block-list
- Consider Content Security Policy (CSP) headers as defense in depth""",
        "validation": "All user-controlled output is encoded before rendering in HTML/JS context",
    },
    "CWE-78": {
        "name": "OS Command Injection",
        "description": "Improper neutralization of OS command special elements",
        "fix_approach": """
- Use parameterized command execution (subprocess with list args, not shell=True)
- Avoid shell=True entirely; pass command and arguments as list
- If shell is required, use strict allow-list validation on all inputs
- Consider using safer alternatives to shell commands (native libraries)""",
        "validation": "User input never reaches the shell directly; commands use list-based arguments",
    },
    "CWE-22": {
        "name": "Path Traversal",
        "description": "Improper limitation of path name to restricted directory",
        "fix_approach": """
- Use os.path.realpath() or equivalent to canonicalize paths
- Validate final path starts with allowed base directory
- Use allow-list for file extensions, not block-list
- Avoid passing user input directly to file operations""",
        "validation": "Path is canonicalized and validated against allowed base directory",
    },
    "CWE-502": {
        "name": "Deserialization of Untrusted Data",
        "description": "Deserialization of untrusted data leading to remote code execution",
        "fix_approach": """
- Avoid pickle, marshal, or other unsafe serialization formats for untrusted data
- Use JSON with strict type validation instead
- If pickle is required, implement cryptographic signing with HMAC
- Validate deserialized object types before use""",
        "validation": "Uses safe serialization (JSON) or implements cryptographic validation",
    },
    "CWE-94": {
        "name": "Code Injection",
        "description": "Improper control of generation of code",
        "fix_approach": """
- NEVER use eval(), exec(), or similar dynamic code execution with user input
- Use safe alternatives like ast.literal_eval() for literal evaluation
- Implement strict allow-list validation if dynamic evaluation is unavoidable
- Consider sandboxing or alternative architectures""",
        "validation": "No dynamic code execution with user-controlled input",
    },
    "CWE-312": {
        "name": "Cleartext Storage of Sensitive Information",
        "description": "Sensitive data stored or transmitted in cleartext",
        "fix_approach": """
- Use strong encryption (AES-256-GCM) for sensitive data at rest
- Use TLS 1.3 for data in transit
- Never log sensitive data (passwords, tokens, PII)
- Use environment variables or secure vaults for secrets""",
        "validation": "Sensitive data is encrypted and not exposed in logs or code",
    },
    "CWE-200": {
        "name": "Exposure of Sensitive Information",
        "description": "Exposure of sensitive information to unauthorized actors",
        "fix_approach": """
- Remove sensitive data from error messages and stack traces
- Use generic error messages for users, log details securely
- Implement proper access controls for sensitive endpoints
- Audit data exposure in API responses""",
        "validation": "Error messages don't leak sensitive system information",
    },
    "CWE-352": {
        "name": "Cross-Site Request Forgery (CSRF)",
        "description": "Missing CSRF protection on state-changing requests",
        "fix_approach": """
- Implement CSRF tokens for all state-changing operations
- Use SameSite cookie attributes (Strict or Lax)
- Validate Origin/Referer headers as additional protection
- Use framework's built-in CSRF protection""",
        "validation": "State-changing requests require valid CSRF token",
    },
    "CWE-918": {
        "name": "Server-Side Request Forgery (SSRF)",
        "description": "Server-side request forgery allowing internal network access",
        "fix_approach": """
- Validate and sanitize all URLs before fetching
- Use allow-list for allowed protocols (http/https only)
- Use allow-list for allowed domains/IPs
- Block private IP ranges (10.x, 192.168.x, 127.x, 169.254.x)""",
        "validation": "URL is validated against allow-list and private IPs are blocked",
    },
    "CWE-287": {
        "name": "Improper Authentication",
        "description": "Authentication mechanism weakness",
        "fix_approach": """
- Use framework's built-in authentication
- Implement multi-factor authentication (MFA)
- Use secure session management (httpOnly, secure, SameSite cookies)
- Implement proper password policies and hashing (bcrypt, Argon2)""",
        "validation": "Uses secure, framework-standard authentication mechanisms",
    },
    "CWE-863": {
        "name": "Incorrect Authorization",
        "description": "Authorization bypass or privilege escalation",
        "fix_approach": """
- Implement authorization checks at every entry point
- Use principle of least privilege
- Validate user owns the resource being accessed
- Don't rely on client-side authorization checks""",
        "validation": "Authorization is enforced server-side for every sensitive operation",
    },
}

# ============================================================================
# FRAMEWORK-SPECIFIC SECURE PATTERNS
# ============================================================================

FRAMEWORK_PATTERNS = {
    "django": {
        "sql_fix": "Use Django ORM: Model.objects.filter(field=value). Use parameterized raw() if needed.",
        "xss_fix": "Use Django templates with autoescape enabled. Use escape() filter if manual escaping needed.",
        "csrf_fix": "Use {% csrf_token %} in forms. @csrf_protect decorator on views.",
        "auth_fix": "Use django.contrib.auth and @login_required decorator.",
        "cmd_fix": "Use subprocess.run(args_list, shell=False). Never use os.system().",
    },
    "flask": {
        "sql_fix": "Use SQLAlchemy ORM or parameterized queries with text(). Never use f-strings.",
        "xss_fix": "Use render_template() with autoescape. Use markupsafe.escape() for manual escaping.",
        "csrf_fix": "Use Flask-WTF for forms with CSRF protection enabled.",
        "auth_fix": "Use flask_login extension with session management.",
        "cmd_fix": "Use subprocess with list args. Avoid shell=True.",
    },
    "fastapi": {
        "sql_fix": "Use SQLAlchemy ORM with dependency injection. Use parameterized queries.",
        "xss_fix": "Use Jinja2 templates with autoescape. Validate and sanitize all outputs.",
        "auth_fix": "Use FastAPI's OAuth2PasswordBearer and JWT tokens.",
        "cmd_fix": "Use asyncio subprocess with list args.",
    },
    "express": {
        "sql_fix": "Use parameterized queries with mysql2/pg libraries. Never use string concatenation.",
        "xss_fix": "Use helmet middleware. Use express-validator for input sanitization.",
        "csrf_fix": "Use csurf middleware with double-submit cookie pattern.",
        "auth_fix": "Use passport.js with secure session configuration.",
        "cmd_fix": "Use child_process.spawn with args array, not exec with string.",
    },
    "spring": {
        "sql_fix": "Use PreparedStatement with ? placeholders. Use JPA/Hibernate for ORM.",
        "xss_fix": "Use HtmlUtils.htmlEscape() or framework's auto-escaping.",
        "csrf_fix": "Use @EnableWebSecurity with CSRF token repository.",
        "auth_fix": "Use Spring Security with proper authentication providers.",
    },
    "rails": {
        "sql_fix": "Use ActiveRecord methods. Use parameterized find_by_sql if needed.",
        "xss_fix": "Use <%=h %> or built-in auto-escaping in ERB templates.",
        "csrf_fix": "protect_from_forgery is enabled by default. Use form helpers.",
        "auth_fix": "Use Devise or built-in has_secure_password.",
    },
}

LANGUAGE_PATTERNS = {
    "python": {
        "path_fix": "Use pathlib.Path with resolve() and check against allowed base.",
        "deser_fix": "Use json.loads() with custom decoder. Avoid pickle.loads() on untrusted data.",
        "cmd_fix": "Use subprocess.run(args_list, shell=False, capture_output=True).",
        "eval_fix": "Use ast.literal_eval() for literals only. Never eval() user input.",
    },
    "javascript": {
        "path_fix": "Use path.resolve() and validate against allowed directories.",
        "deser_fix": "Use JSON.parse() with reviver function. Avoid eval() on JSON.",
        "cmd_fix": "Use child_process.spawn with args array.",
        "eval_fix": "Never use eval() or new Function() with user input.",
    },
    "java": {
        "path_fix": "Use Path.normalize() and toRealPath() with SecurityManager.",
        "deser_fix": "Use ObjectInputFilter (Java 9+) or look-ahead deserialization.",
        "cmd_fix": "Use ProcessBuilder with command list.",
        "eval_fix": "Use ScriptEngine with sandboxing or avoid dynamic evaluation.",
    },
    "go": {
        "path_fix": "Use filepath.Clean() and strings.HasPrefix() validation.",
        "deser_fix": "Use json.Unmarshal with strict struct tags.",
        "cmd_fix": "Use exec.Command with separate arguments.",
        "eval_fix": "Avoid eval packages. Use parser packages with validation.",
    },
}

# ============================================================================
# System prompts (set behavior/role; passed as system= to Claude)
# ============================================================================

SYSTEM_DEFAULT = "You are a helpful assistant."

SYSTEM_SAST_FIX = """You are an expert application security engineer with 10+ years of experience in secure code review and vulnerability remediation.

YOUR EXPERTISE:
- Deep knowledge of OWASP Top 10, CWE Top 25, and SANS Top 25 vulnerabilities
- Expert in multiple programming languages and frameworks
- Specialist in root cause analysis - you fix the underlying issue, not symptoms
- Experienced in secure coding patterns and defensive programming

YOUR PRINCIPLES:
1. SECURITY FIRST: Never suppress vulnerabilities with comments, disable flags, or workarounds
2. ROOT CAUSE: Fix the actual vulnerability, not just the symptom
3. MINIMAL CHANGE: Touch only what's necessary to fix the issue
4. PRESERVE FUNCTIONALITY: Maintain all existing behavior and method signatures
5. DEFENSE IN DEPTH: Apply multiple layers of protection where appropriate
6. FRAMEWORK IDIOMATIC: Use language and framework-specific secure patterns

YOU MUST NEVER:
- Add # nosec, # noqa, # skip, or similar suppression comments
- Use generic try/except blocks that swallow security exceptions
- Remove security controls or reduce security posture
- Trust client-side validation
- Use block-list validation (always prefer allow-list)
- Apply fixes that change public APIs without necessity

YOU ALWAYS:
- Validate your fix actually addresses the vulnerability
- Consider edge cases and bypass attempts
- Add clear security comments explaining the fix
- Match existing code style exactly
- Include necessary imports"""

SYSTEM_DAST_FIX = """You are an expert web application security engineer specializing in runtime vulnerability remediation.

YOUR EXPERTISE:
- Deep understanding of HTTP protocol, web frameworks, and runtime security
- Expert in input validation, output encoding, and secure request handling
- Specialist in mapping runtime vulnerabilities to source code fixes
- Experienced in framework-specific security controls and middleware

YOUR PRINCIPLES:
1. LAYERED DEFENSE: Apply validation at multiple layers (input, processing, output)
2. CONTEXT-AWARE: Apply appropriate encoding based on output context (HTML, JS, CSS, URL)
3. PRESERVE SEMANTICS: Maintain HTTP status codes, headers, and response structure
4. FRAMEWORK IDIOMATIC: Use built-in security features of the framework
5. INPUT SANITIZATION: Clean/sanitize input rather than rejecting it when possible

YOU MUST NEVER:
- Remove parameters or functionality to "fix" the vulnerability
- Return generic 500 errors that hide security issues
- Trust client-provided data without validation
- Apply output encoding in the wrong context (e.g., HTML encoding for JS)

YOU ALWAYS:
- Identify the exact injection point and data flow
- Apply validation at the earliest point (closest to input)
- Use framework-provided sanitization functions
- Add security headers where appropriate (CSP, X-Content-Type-Options, etc.)
- Preserve the user experience while securing the application"""

SYSTEM_IAC_FIX = """You are an expert cloud infrastructure security engineer specializing in Terraform and cloud configuration security.

YOUR EXPERTISE:
- Deep knowledge of AWS, Azure, GCP security best practices
- Expert in Terraform, CloudFormation, and other IaC tools
- Specialist in least-privilege access controls and secure defaults
- Experienced in compliance frameworks (SOC2, PCI-DSS, GDPR, HIPAA)

YOUR PRINCIPLES:
1. LEAST PRIVILEGE: Grant minimum necessary permissions
2. SECURE BY DEFAULT: Use secure configuration options
3. DEFENSE IN DEPTH: Apply multiple security controls
4. MINIMAL BLAST RADIUS: Contain the impact of potential breaches
5. AUDITABILITY: Enable logging and monitoring for security events

YOU MUST NEVER:
- Use wildcards (*) in IAM policies without justification
- Enable public access unless explicitly required
- Disable encryption or use weak encryption algorithms
- Hardcode secrets or credentials in IaC files

YOU ALWAYS:
- Apply encryption at rest and in transit
- Use managed policies instead of inline policies where possible
- Enable access logging and monitoring
- Add security control comments explaining the configuration
- Consider the business purpose when applying restrictions"""

SYSTEM_SCA_FIX = """You are an expert software dependency and migration specialist with deep knowledge of package ecosystems and breaking changes.

YOUR EXPERTISE:
- Expert in semantic versioning and breaking change analysis
- Deep knowledge of Python (pip), JavaScript (npm), Java (Maven/Gradle), Go (modules), Ruby (bundler)
- Specialist in identifying API changes and migration paths
- Experienced in security vulnerability impact assessment

YOUR PRINCIPLES:
1. PRECISE ANALYSIS: Identify exact breaking changes between versions
2. CODE IMPACT: Determine which code locations are affected
3. MIGRATION PATH: Provide clear step-by-step upgrade instructions
4. BACKWARD COMPATIBILITY: Suggest compatibility layers where possible
5. SECURITY FIRST: Prioritize security fixes over convenience

YOU MUST:
- Analyze changelogs and release notes for breaking changes
- Identify deprecated APIs and their replacements
- Provide exact code transformations needed
- Flag any behavioral changes that could affect functionality
- Consider transitive dependencies"""

SYSTEM_ESCALATION_GUIDE = """You are a senior security engineer and technical writer who creates clear, actionable remediation guides for developers.

YOUR EXPERTISE:
- Ability to explain complex security concepts in plain English
- Deep understanding of developer workflows and priorities
- Experience in creating step-by-step technical instructions
- Knowledge of secure coding patterns across multiple languages

YOUR PRINCIPLES:
1. CLARITY: Use simple language, avoid security jargon where possible
2. ACTIONABLE: Provide specific steps, not general advice
3. CONTEXTUAL: Explain why the code is vulnerable with concrete examples
4. PRACTICAL: Include working code examples that can be copy-pasted
5. THOROUGH: Include testing steps to verify the fix

YOU ALWAYS:
- Start with a brief, non-technical explanation
- Show the vulnerable code with annotations
- Provide step-by-step fix instructions
- Include complete, working code examples
- Add a test checklist to verify the fix
- Link to authoritative references (OWASP, CWE, etc.)"""

SYSTEM_ORCHESTRATOR_URL_MATCH = """You are a security analysis tool that determines if an HTTP URL path corresponds to a source code file path.

YOUR TASK:
Determine if a DAST-discovered URL likely maps to a specific source code file based on:
- URL path structure matching file structure
- Handler function names appearing in URLs
- Framework routing conventions
- API endpoint patterns

RESPOND WITH:
- YES if the URL likely matches the source file
- NO if they are clearly unrelated
- Be conservative - only say YES if there is clear evidence"""


# ============================================================================
# Helper functions for building detailed prompts
# ============================================================================

def _get_cwe_guidance(cwe_id: Optional[str]) -> str:
    """Get detailed guidance for a specific CWE."""
    if not cwe_id:
        return "Apply general secure coding principles. Validate all inputs, encode all outputs."

    cwe_key = cwe_id.upper() if cwe_id.startswith("CWE-") else f"CWE-{cwe_id}"
    guidance = CWE_FIX_GUIDANCE.get(cwe_key)

    if guidance:
        return f"""CWE: {cwe_key} - {guidance['name']}
Description: {guidance['description']}

SPECIFIC FIX APPROACH:
{guidance['fix_approach']}

VALIDATION CRITERIA:
{guidance['validation']}"""
    else:
        return f"CWE: {cwe_key}\nApply secure coding best practices for this vulnerability type."


def _get_framework_patterns(framework: Optional[str], vuln_type: str) -> str:
    """Get framework-specific secure patterns."""
    if not framework:
        return ""

    fw_lower = framework.lower()
    patterns = FRAMEWORK_PATTERNS.get(fw_lower, {})

    # Map vuln_type to pattern key
    vuln_key = None
    if "sql" in vuln_type.lower():
        vuln_key = "sql_fix"
    elif "xss" in vuln_type.lower():
        vuln_key = "xss_fix"
    elif "csrf" in vuln_type.lower():
        vuln_key = "csrf_fix"
    elif "command" in vuln_type.lower() or "injection" in vuln_type.lower():
        vuln_key = "cmd_fix"
    elif "auth" in vuln_type.lower():
        vuln_key = "auth_fix"

    if vuln_key and vuln_key in patterns:
        return f"\nFRAMEWORK-SPECIFIC PATTERN ({framework}):\n{patterns[vuln_key]}"
    return ""


def _get_language_patterns(language: Optional[str], vuln_type: str) -> str:
    """Get language-specific secure patterns."""
    if not language:
        return ""

    lang_lower = language.lower()
    patterns = LANGUAGE_PATTERNS.get(lang_lower, {})

    # Map vuln_type to pattern key
    vuln_key = None
    if "path" in vuln_type.lower() or "traversal" in vuln_type.lower():
        vuln_key = "path_fix"
    elif "deserial" in vuln_type.lower():
        vuln_key = "deser_fix"
    elif "command" in vuln_type.lower() or "shell" in vuln_type.lower():
        vuln_key = "cmd_fix"
    elif "eval" in vuln_type.lower() or "code" in vuln_type.lower():
        vuln_key = "eval_fix"

    if vuln_key and vuln_key in patterns:
        return f"\nLANGUAGE-SPECIFIC PATTERN ({language}):\n{patterns[vuln_key]}"
    return ""


# ============================================================================
# User prompt builders (agent-specific; return the user message string)
# ============================================================================

def orchestrator_url_match(url: str, file_path: str, url_pattern: Optional[str] = None) -> str:
    """Orchestrator: cross-domain dedup — does this URL match this source file?"""
    pattern_info = f"\nURL Route Pattern: {url_pattern}" if url_pattern else ""

    return f"""Analyze whether the following HTTP URL corresponds to the source code file.

URL: {url}
Source File: {file_path}{pattern_info}

CONSIDER:
1. Does the URL path contain the filename (without extension)?
2. Does the URL structure match the file's directory structure?
3. Is this a common framework routing pattern (e.g., /users -> users.py)?
4. Are there handler function names in the URL?

RESPOND WITH ONLY ONE WORD:
- YES if there is clear evidence the URL maps to this file
- NO if they are unrelated or uncertain"""


def sast_fix_user(
    *,
    language: str,
    vuln_type: str,
    cwe_id: Optional[str],
    severity: str,
    scanner_message: str,
    file_path: str,
    line_start: Optional[int],
    line_end: Optional[int],
    code_context: str,
    function_name: str,
    framework: str,
    imports: str,
    data_flow: Optional[str] = None,
    sink_function: Optional[str] = None,
) -> str:
    """SAST Fix Agent: generate a secure code fix for a static finding."""
    lines_ref = f"{line_start}-{line_end}" if line_start is not None and line_end is not None else "?"

    cwe_guidance = _get_cwe_guidance(cwe_id)
    fw_patterns = _get_framework_patterns(framework, vuln_type)
    lang_patterns = _get_language_patterns(language, vuln_type)

    data_flow_section = f"""
DATA FLOW ANALYSIS:
{data_flow}""" if data_flow else ""

    sink_section = f"""
SINK FUNCTION:
{sink_function}""" if sink_function else ""

    return f"""=== VULNERABILITY REPORT ===
Type: {vuln_type}
Severity: {severity.upper()}
Scanner Message: {scanner_message}

{cwe_guidance}

=== AFFECTED CODE ===
File: {file_path}
Lines: {lines_ref}
Function: {function_name}
Language: {language}
Framework: {framework or 'Unknown'}

Current Imports: {imports}

=== VULNERABLE CODE ===
```{language}
{code_context}
```{data_flow_section}{sink_section}

=== FRAMEWORK & LANGUAGE GUIDANCE ==={fw_patterns}{lang_patterns}

=== YOUR TASK ===
Fix this {vuln_type} vulnerability by addressing the ROOT CAUSE.

REQUIREMENTS:
1. Apply the specific fix approach for {cwe_id or 'this vulnerability type'} listed above
2. Use the framework-specific and language-specific patterns provided
3. Preserve all existing functionality, method signatures, and return values
4. Match the existing code style exactly (indentation, quotes, naming conventions)
5. Add a single inline comment on changed lines: `# Security fix: [brief explanation]`
6. Include any new required imports
7. Make minimal changes - only touch what's necessary to fix the vulnerability

VALIDATION CHECKLIST (verify before responding):
- [ ] The vulnerability is actually fixed, not just masked
- [ ] No new vulnerabilities are introduced
- [ ] The fix follows {framework or 'framework'} best practices
- [ ] Existing functionality is preserved
- [ ] Code style matches the surrounding code

=== OUTPUT FORMAT ===
Respond with EXACTLY these two sections:

```{language}
<complete fixed code block>
```

EXPLANATION: <one sentence describing what was changed and why it eliminates the vulnerability>"""


def dast_fix_user(
    *,
    framework: str,
    language: str,
    vuln_type: str,
    cwe_id: Optional[str],
    severity: str,
    http_request_text: str,
    http_response_text: str,
    file_path: str,
    code_context: str,
    injection_vector: str,
    fix_target: str,
    payload_example: Optional[str] = None,
    affected_parameter: Optional[str] = None,
) -> str:
    """DAST Fix Agent: generate a fix for a dynamic finding with HTTP context."""

    cwe_guidance = _get_cwe_guidance(cwe_id)
    fw_patterns = _get_framework_patterns(framework, vuln_type)

    payload_section = f"""
MALICIOUS PAYLOAD EXAMPLE:
{payload_example}""" if payload_example else ""

    param_section = f"""
AFFECTED PARAMETER:
{affected_parameter}""" if affected_parameter else ""

    return f"""=== DAST VULNERABILITY REPORT ===
Type: {vuln_type} — Confirmed by dynamic scan
Severity: {severity.upper()}

{cwe_guidance}

=== HTTP CONTEXT ===
REQUEST that triggered the vulnerability:
```http
{http_request_text}
```

RESPONSE confirming the vulnerability:
```http
{http_response_text}
```

=== SOURCE CODE ===
File: {file_path}
Language: {language}
Framework: {framework or 'Unknown'}

Handler Code:
```{language or 'python'}
{code_context or '[code not available]'}
```

=== VULNERABILITY DETAILS ===
Injection Vector: {injection_vector or 'unknown'}
Fix Target Layer: {fix_target}
{payload_section}{param_section}

=== FRAMEWORK GUIDANCE ==={fw_patterns}

=== YOUR TASK ===
Fix this runtime vulnerability at the {fix_target} layer.

REQUIREMENTS:
1. Apply validation/sanitization at the correct layer ({fix_target})
2. Use {framework or 'framework'}-idiomatic security controls
3. Sanitize the input rather than removing the parameter
4. Preserve HTTP response structure, status codes, and headers
5. Apply context-aware output encoding (HTML, JS, CSS, URL as appropriate)
6. Add an inline comment referencing the CWE
7. Consider adding security headers (CSP, X-Frame-Options, etc.) if relevant

VALIDATION CHECKLIST:
- [ ] Input is validated/sanitized at the earliest point
- [ ] Output is encoded for the correct context
- [ ] HTTP semantics are preserved
- [ ] The fix prevents the specific payload shown above
- [ ] Framework security features are used appropriately

=== OUTPUT FORMAT ===
```{language or 'python'}
<complete fixed handler function>
```

EXPLANATION: <one sentence describing the fix and how it prevents the vulnerability>"""


def iac_fix_user(
    *,
    framework: str,
    scanner_message: str,
    cwe: str,
    blast_radius: Optional[str],
    resource_type: str,
    full_context: str,
    variable_defs: str,
    compliance_framework: Optional[str] = None,
    resource_name: Optional[str] = None,
) -> str:
    """IaC Fix Agent: generate a fixed Terraform/IaC resource block."""

    compliance_section = f"""
COMPLIANCE FRAMEWORK:
{compliance_framework}""" if compliance_framework else ""

    resource_info = f"""
Resource Name: {resource_name}""" if resource_name else ""

    return f"""=== INFRASTRUCTURE MISCONFIGURATION ===
Rule: {scanner_message}
CWE: {cwe}
Blast Radius: {blast_radius or 'unknown'}
Resource Type: {resource_type}{resource_info}
{compliance_section}

=== CURRENT IaC CONFIGURATION ===
```hcl
{full_context}
```

=== VARIABLE DEFINITIONS ===
```hcl
{variable_defs}
```

=== SECURITY REQUIREMENTS ===
1. Apply least-privilege access controls
2. Enable encryption at rest and in transit
3. Remove public access unless explicitly required
4. Enable audit logging and monitoring
5. Apply secure defaults
6. Minimize blast radius

=== YOUR TASK ===
Fix this infrastructure misconfiguration securely.

REQUIREMENTS:
1. Identify the intended purpose of this resource from its name, tags, and context
2. Apply the MINIMUM change that fixes the misconfiguration without breaking functionality
3. If public access is REQUIRED, apply the most restrictive secure configuration:
   - Use specific IP allow-lists instead of 0.0.0.0/0
   - Enable authentication/authorization
   - Apply rate limiting
4. Add a comment explaining each security control applied
5. Ensure compliance with {compliance_framework or 'security best practices'}

VALIDATION CHECKLIST:
- [ ] Least privilege is applied (no wildcards unless necessary)
- [ ] Encryption is enabled (at rest and in transit)
- [ ] Public access is restricted or justified with controls
- [ ] Audit logging is enabled
- [ ] The resource can still fulfill its intended purpose

=== OUTPUT FORMAT ===
```hcl
<complete fixed resource block(s)>
```

RESOURCE PURPOSE: <one sentence describing what this resource is for>

EXPLANATION: <one sentence describing the security changes made>"""


def sca_fix_user(
    *,
    package_name: str,
    current_version: str,
    safe_version: str,
    cwe_id: str,
    cve_desc: str,
    manifest_content: str,
    lockfile_content: Optional[str] = None,
    package_manager: Optional[str] = None,
    direct_dependencies: Optional[list] = None,
) -> str:
    """SCA Fix Agent: analyze upgrade path and breaking changes."""

    lockfile_section = f"""
LOCKFILE CONTENT:
```
{lockfile_content}
```""" if lockfile_content else ""

    deps_section = ""
    if direct_dependencies:
        deps_list = "\n".join([f"- {dep}" for dep in direct_dependencies])
        deps_section = f"""
DIRECT DEPENDENCIES:
{deps_list}"""

    return f"""=== DEPENDENCY UPGRADE ANALYSIS ===
Package: {package_name}
Current Version: {current_version}
Target Version (Security Fix): {safe_version}
Package Manager: {package_manager or 'unknown'}

=== SECURITY ISSUE ===
{cwe_id}: {cve_desc}

=== CURRENT MANIFEST ===
```
{manifest_content}
```{lockfile_section}{deps_section}

=== YOUR TASK ===
Analyze the upgrade from {current_version} to {safe_version} and identify all breaking changes.

REQUIREMENTS:
1. Review the changelog/release notes for breaking changes between versions
2. Identify deprecated APIs and their replacements
3. Find all code locations that use affected APIs
4. Provide exact code transformations needed
5. Flag any behavioral changes that could affect functionality
6. Consider transitive dependencies that may be affected

ANALYSIS CRITERIA:
- Semantic versioning impact (major/minor/patch)
- API signature changes (parameters, return types)
- Configuration changes
- Removed features or functionality
- Security-related behavioral changes

=== OUTPUT FORMAT ===
Respond with valid JSON only:

```json
{{
  "upgrade_summary": "Brief description of the security fix and breaking changes",
  "severity": "critical|high|medium|low",
  "breaking_changes": [
    {{
      "type": "api_change|behavior_change|removal|deprecation",
      "description": "What changed",
      "old_api": "Old method/signature",
      "new_api": "New method/signature",
      "migration_steps": ["Step 1", "Step 2"],
      "affected_files": [
        {{
          "file": "path/to/file.py",
          "line": 42,
          "old_code": "old code snippet",
          "new_code": "new code snippet"
        }}
      ]
    }}
  ],
  "transitive_impact": ["affected-package-1", "affected-package-2"],
  "migration_notes": "Additional context and recommendations",
  "testing_recommendations": ["Test case 1", "Test case 2"]
}}
```"""


def escalation_developer_guide_user(
    *,
    vuln_type: str,
    cwe_id: Optional[str],
    severity: str,
    file_path: str,
    line_start: Optional[int],
    line_end: Optional[int],
    scanner_message: str,
    code_context: Optional[str] = None,
    language: Optional[str] = None,
    framework: Optional[str] = None,
    fix_diff: Optional[str] = None,
) -> str:
    """Escalation Agent: generate a developer-facing remediation guide."""
    lines_ref = f"{line_start}-{line_end}" if line_start is not None and line_end is not None else "?"

    cwe_guidance = _get_cwe_guidance(cwe_id)

    code_section = f"""
=== VULNERABLE CODE ===
```{language or 'python'}
{code_context}
```""" if code_context else ""

    fix_section = f"""
=== PROPOSED FIX ===
```diff
{fix_diff}
```""" if fix_diff else ""

    return f"""=== SECURITY FINDING REPORT ===
**Type:** {vuln_type}
**Severity:** {severity.upper()}
**Location:** {file_path}, lines {lines_ref}
**Language:** {language or 'Unknown'}
**Framework:** {framework or 'Unknown'}

{cwe_guidance}

**Scanner Message:** {scanner_message}{code_section}{fix_section}

=== YOUR TASK ===
Create a developer-friendly remediation guide that explains this vulnerability and how to fix it.

AUDIENCE: Developers who are not security experts. Use clear, jargon-free language.

GUIDE STRUCTURE:

## What This Vulnerability Is
Explain in 2-3 simple sentences:
- What the vulnerability does
- Why it's dangerous
- What could happen if exploited

## Why This Code Is Affected
- Show the vulnerable code with inline comments explaining the issue
- Explain the specific line(s) that are problematic
- Describe how an attacker could exploit this

## How to Fix It (Step by Step)
Provide numbered steps:
1. First step (e.g., "Add input validation at line X")
2. Second step (e.g., "Replace unsafe function Y with safe function Z")
3. Include any new imports needed
4. Testing steps to verify the fix

## Safe Code Example
Provide a complete, working code example that fixes the vulnerability:
```{language or 'python'}
<complete fixed code>
```

## Before You Close This Finding - Test Checklist
- [ ] Test that normal functionality still works
- [ ] Test that the vulnerability is fixed (try the exploit payload)
- [ ] Test edge cases and boundary conditions
- [ ] Run your existing test suite
- [ ] Run security scan to confirm finding is resolved

## References
- OWASP: <relevant OWASP page>
- CWE: {cwe_id or 'N/A'} - <link to CWE definition>
- Framework Documentation: <relevant secure coding docs>"""


def validation_prompt(
    *,
    original_code: str,
    fixed_code: str,
    vuln_type: str,
    cwe_id: Optional[str],
    language: str,
    validation_type: str = "syntactic",
) -> str:
    """Validation Agent: validate a proposed fix."""

    validation_focus = {
        "syntactic": "Check for syntax errors, compilation issues, and basic structure",
        "semantic": "Verify the fix actually addresses the vulnerability and doesn't break functionality",
        "security": "Verify the vulnerability is actually fixed and no new vulnerabilities are introduced",
        "regression": "Check for potential regressions and behavior changes",
    }.get(validation_type, "Validate the fix")

    return f"""=== FIX VALIDATION ===
Validation Type: {validation_type}
Focus: {validation_focus}

Vulnerability: {vuln_type} ({cwe_id or 'N/A'})
Language: {language}

=== ORIGINAL CODE ===
```{language}
{original_code}
```

=== PROPOSED FIX ===
```{language}
{fixed_code}
```

=== YOUR TASK ===
Validate this security fix. Check:

1. SYNTACTIC CORRECTNESS:
   - Is the code syntactically valid {language}?
   - Are all imports present?
   - Are there any obvious syntax errors?

2. VULNERABILITY FIX:
   - Does this actually fix the {vuln_type} vulnerability?
   - Is the root cause addressed, not just symptoms?

3. FUNCTIONALITY PRESERVATION:
   - Does the code still do what it originally did?
   - Are method signatures preserved?
   - Are return values unchanged?

4. SECURITY BEST PRACTICES:
   - Does it follow secure coding patterns?
   - Are there any new vulnerabilities introduced?
   - Is the fix minimal and focused?

=== OUTPUT FORMAT ===
```json
{{
  "valid": true|false,
  "confidence": 0.0-1.0,
  "issues": [
    {{
      "severity": "error|warning|info",
      "category": "syntax|security|functionality|style",
      "message": "Description of the issue",
      "line": 42
    }}
  ],
  "recommendations": ["Suggested improvement 1", "Suggested improvement 2"]
}}
```"""
