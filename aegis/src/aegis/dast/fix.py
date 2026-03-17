# DAST Fix Agent (D-2)

"""
The DAST Fix Agent generates source-level fixes for runtime DAST vulnerabilities.
Since DAST findings are runtime observations, almost all DAST fixes require AI.
"""

from typing import Optional

from aegis.models import (
    FixProposal,
    TriagedFinding,
)
from aegis.claude import ClaudeClient


class DASTFixAgent:
    """DAST Fix Agent - D-2"""

    def __init__(self, claude_client: Optional[ClaudeClient] = None):
        self.claude = claude_client or ClaudeClient()

    async def process_finding(self, triaged_finding: TriagedFinding, http_request: Optional[dict] = None, http_response: Optional[dict] = None) -> FixProposal:
        """Process a triaged DAST finding and generate a fix."""
        # Step 1: Assemble HTTP context
        http_context = self._assemble_http_context(http_request, http_response)

        # Step 2: Determine fix location target
        fix_target = self._determine_fix_target(triaged_finding)

        # Step 3: Generate fix with Claude
        fix_code, explanation = await self._generate_fix(triaged_finding, http_context, fix_target)

        # Step 4: Apply framework-specific post-processing
        fixed_code = self._apply_framework_patterns(fix_code, triaged_finding.framework)

        # Step 5: Generate diff
        original = triaged_finding.code_context or ""
        diff = self._generate_diff(original, fixed_code)

        return FixProposal(
            finding_id=triaged_finding.base_finding.id,
            domain=triaged_finding.base_finding.domain,
            fix_type="ai_assisted",
            original_code=original,
            fixed_code=fixed_code,
            diff=diff,
            explanation=explanation,
            lines_changed=fixed_code.count("\n") - original.count("\n"),
            ai_model_used="claude_3_5_sonnet",
            confidence=0.8,
            runtime_evidence={
                "http_request": http_request,
                "http_response": http_response,
                "injection_vector": triaged_finding.injection_vector,
            },
        )

    def _assemble_http_context(self, http_request: Optional[dict], http_response: Optional[dict]) -> dict:
        """Assemble HTTP context for Claude prompt."""
        return {
            "method": http_request.get("method", "GET") if http_request else "GET",
            "url": http_request.get("url", "") if http_request else "",
            "headers": http_request.get("headers", {}) if http_request else {},
            "body": http_request.get("body", "") if http_request else "",
            "status_code": http_response.get("status_code", 0) if http_response else 0,
            "response_headers": http_response.get("headers", {}) if http_response else {},
            "response_body": http_response.get("body", "") if http_response else "",
        }

    def _determine_fix_target(self, triaged_finding: TriagedFinding) -> str:
        """Determine where the fix should be applied."""
        sub_type = triaged_finding.sub_type or ""
        injection_vector = triaged_finding.injection_vector or "unknown"

        # Determine fix layer based on vulnerability type
        if "xss" in sub_type:
            return "output_encoding"
        elif "csrf" in sub_type:
            return "middleware"
        elif "ssrf" in sub_type:
            return "url_validation"
        elif "injection" in sub_type:
            return "input_validation"
        elif "redirect" in sub_type:
            return "redirect_validation"
        else:
            return "input_validation"

    async def _generate_fix(self, triaged_finding: TriagedFinding, http_context: dict, fix_target: str) -> tuple[str, str]:
        """Generate fix using Claude."""
        prompt = f"""You are a web application security engineer specializing in {triaged_finding.framework or 'web'} ({triaged_finding.language or 'generic'}).

DAST FINDING
Type: {triaged_finding.base_finding.vuln_type} — detected by dynamic scan
CWE: {triaged_finding.base_finding.cwe_id} | Severity: {triaged_finding.base_finding.severity.value}

HTTP REQUEST that triggered the finding:
{self._format_http_request(http_context)}

HTTP RESPONSE confirming the vulnerability:
{self._format_http_response(http_context)}

SOURCE CODE — handler function in {triaged_finding.base_finding.file_path}
```{triaged_finding.language or 'python'}
{triaged_finding.code_context or '[code not available]'}
```

Injection vector: {triaged_finding.injection_vector or 'unknown'}
Fix layer: {fix_target}

TASK
Fix the vulnerability at the correct layer ({fix_target}).
- Apply {triaged_finding.framework or 'framework'}-idiomatic encoding/validation
- Do not remove the parameter — sanitise it.
- Preserve the HTTP response structure and status codes.
- Add an inline comment referencing the CWE.

OUTPUT
```{triaged_finding.language or 'python'}
<complete fixed handler function>
```
EXPLANATION: <one sentence>
"""

        response = await self.claude.generate_with_code(prompt, triaged_finding.language or "python")
        return response

    def _format_http_request(self, http_context: dict) -> str:
        """Format HTTP request for Claude prompt."""
        method = http_context.get("method", "GET")
        url = http_context.get("url", "/")
        headers = http_context.get("headers", {})
        body = http_context.get("body", "")

        lines = [f"{method} {url} HTTP/1.1"]
        for key, value in headers.items():
            lines.append(f"{key}: {value}")
        if body:
            lines.append("")
            lines.append(body)
        return "\n".join(lines)

    def _format_http_response(self, http_context: dict) -> str:
        """Format HTTP response for Claude prompt."""
        status = http_context.get("status_code", 200)
        headers = http_context.get("response_headers", {})
        body = http_context.get("response_body", "")

        lines = [f"HTTP/1.1 {status}"]
        for key, value in headers.items():
            lines.append(f"{key}: {value}")
        if body:
            lines.append("")
            lines.append(body)
        return "\n".join(lines)

    def _apply_framework_patterns(self, code: str, framework: Optional[str]) -> str:
        """Apply framework-specific patterns to the generated fix."""
        if not framework:
            return code

        # Framework-specific upgrades
        if "flask" in framework.lower():
            # Upgrade generic escape to markupsafe
            code = code.replace("escape(", "markupsafe.escape(")
        elif "express" in framework.lower():
            # Use he.encode for XSS
            code = code.replace("encode(", "he.encode(")
        elif "spring" in framework.lower():
            # Use HtmlUtils.htmlEscape
            code = code.replace("escape(", "HtmlUtils.htmlEscape(")

        return code

    def _generate_diff(self, original: str, fixed: str) -> str:
        """Generate unified diff format."""
        import difflib
        diff = difflib.unified_diff(
            original.splitlines(keepends=True),
            fixed.splitlines(keepends=True),
            fromfile="original",
            tofile="fixed",
            lineterm="",
        )
        return "".join(diff)

    async def run(self) -> None:
        """Run the fix agent continuously."""
        print("DAST Fix Agent (D-2) running...")
        queue_name = "aegis:queue:dast:fix"

        while True:
            message = await self.queue.pop(queue_name, timeout=1)
            if message:
                triaged = TriagedFinding(**message.get("triaged_finding", {}))
                http_req = message.get("http_request")
                http_resp = message.get("http_response")
                fix = await self.process_finding(triaged, http_req, http_resp)

                # Send to D-3 validation queue
                await self.queue.push("aegis:queue:dast:validate", {
                    "fix_proposal": fix.model_dump(),
                })

                print(f"Generated DAST fix for {triaged.base_finding.id}")
