"""
GitLab API Client for Aegis Auto-Fix System

Handles branch creation, commits, MRs, and comments.
"""

import logging
import base64
from typing import Optional, Dict, Any, List
from dataclasses import dataclass

import httpx

from aegis.models import GitLabContext, ProposedFix, DecisionResult, FixStatus

logger = logging.getLogger(__name__)


@dataclass
class MRCreated:
    """Result of MR creation"""
    mr_iid: int
    web_url: str
    branch_name: str
    commit_sha: str


class GitLabClient:
    """
    Async GitLab API client for Aegis operations.
    """

    def __init__(self, gitlab_url: str, private_token: str):
        self.gitlab_url = gitlab_url.rstrip("/")
        self.private_token = private_token
        self.headers = {
            "Private-Token": private_token,
            "Content-Type": "application/json",
        }
        self.logger = logging.getLogger(self.__class__.__name__)

    async def _request(
        self,
        method: str,
        endpoint: str,
        **kwargs
    ) -> Dict[str, Any]:
        """Make an authenticated request to GitLab API"""
        url = f"{self.gitlab_url}/api/v4{endpoint}"

        async with httpx.AsyncClient() as client:
            response = await client.request(
                method=method,
                url=url,
                headers=self.headers,
                **kwargs
            )
            response.raise_for_status()
            return response.json()

    async def create_branch(
        self,
        project_id: int,
        branch_name: str,
        ref: str
    ) -> str:
        """Create a new branch from ref"""
        self.logger.info(f"Creating branch {branch_name} from {ref}")

        try:
            result = await self._request(
                "POST",
                f"/projects/{project_id}/repository/branches",
                json={
                    "branch": branch_name,
                    "ref": ref,
                }
            )
            self.logger.info(f"Branch created: {result.get('web_url', 'N/A')}")
            return result["commit"]["id"]
        except httpx.HTTPStatusError as e:
            if e.response.status_code == 400 and "already exists" in str(e.response.text):
                self.logger.warning(f"Branch {branch_name} already exists")
                # Get the existing branch's commit
                branch = await self._request(
                    "GET",
                    f"/projects/{project_id}/repository/branches/{branch_name}"
                )
                return branch["commit"]["id"]
            raise

    async def get_file_content(
        self,
        project_id: int,
        file_path: str,
        ref: str
    ) -> Optional[str]:
        """Get file content from repository"""
        try:
            result = await self._request(
                "GET",
                f"/projects/{project_id}/repository/files/{file_path}",
                params={"ref": ref}
            )
            content = base64.b64decode(result["content"]).decode("utf-8")
            return content
        except httpx.HTTPStatusError as e:
            if e.response.status_code == 404:
                return None
            raise

    async def create_or_update_file(
        self,
        project_id: int,
        file_path: str,
        branch: str,
        content: str,
        commit_message: str,
        last_commit_id: Optional[str] = None
    ) -> str:
        """Create or update a file in a branch"""
        # Check if file exists
        existing = await self.get_file_content(project_id, file_path, branch)

        if existing is not None:
            action = "update"
        else:
            action = "create"

        # Create commit with file change
        commit = await self._request(
            "POST",
            f"/projects/{project_id}/repository/commits",
            json={
                "branch": branch,
                "commit_message": commit_message,
                "actions": [
                    {
                        "action": action,
                        "file_path": file_path,
                        "content": content,
                    }
                ],
            }
        )

        return commit["id"]

    def _build_security_commit_message(
        self,
        fix: ProposedFix,
        decision: DecisionResult
    ) -> str:
        """Build a detailed commit message with security context"""

        cwe_info = f" ({fix.finding.cwe_id})" if fix.finding.cwe_id else ""

        message = f"""security: auto-fix {fix.finding.domain.value.upper()} finding{fix.finding.finding_id}

Aegis Auto-Fix
==============
Finding: {fix.finding.finding_id}
Domain: {fix.finding.domain.value.upper()}
Severity: {fix.finding.severity}
CWE: {fix.finding.cwe_id or "N/A"}{cwe_info}
File: {fix.finding.file_path}:{fix.finding.line_number}

Auto-Apply Criteria Met:
"""

        for criterion, met in decision.criteria_met.items():
            status = "✓" if met else "✗"
            message += f"- {status} {criterion}\n"

        message += f"""
Fix Explanation:
{fix.explanation}

Confidence: {fix.confidence_score:.2%}
Risk Score: {fix.finding.risk_score}
Lines Changed: {fix.lines_changed}

Generated by: {fix.source.value}
Validation: {fix.validation_status.value}

This fix was automatically applied by Aegis security remediation platform.
Review at: {decision.mr_iid or 'MR pending'}
"""

        return message

    async def create_mr(
        self,
        project_id: int,
        source_branch: str,
        target_branch: str,
        title: str,
        description: str,
        labels: Optional[List[str]] = None
    ) -> MRCreated:
        """Create a merge request"""
        self.logger.info(f"Creating MR from {source_branch} to {target_branch}")

        result = await self._request(
            "POST",
            f"/projects/{project_id}/merge_requests",
            json={
                "source_branch": source_branch,
                "target_branch": target_branch,
                "title": title,
                "description": description,
                "labels": labels or ["aegis", "security", "auto-fix"],
                "remove_source_branch": False,
            }
        )

        return MRCreated(
            mr_iid=result["iid"],
            web_url=result["web_url"],
            branch_name=source_branch,
            commit_sha=result.get("sha", ""),
        )

    async def post_mr_comment(
        self,
        project_id: int,
        mr_iid: int,
        body: str
    ) -> Dict[str, Any]:
        """Post a comment on an MR"""
        return await self._request(
            "POST",
            f"/projects/{project_id}/merge_requests/{mr_iid}/notes",
            json={"body": body}
        )

    async def get_mr_changes(
        self,
        project_id: int,
        mr_iid: int
    ) -> List[Dict[str, Any]]:
        """Get the changes in an MR"""
        return await self._request(
            "GET",
            f"/projects/{project_id}/merge_requests/{mr_iid}/changes"
        )

    async def approve_mr(
        self,
        project_id: int,
        mr_iid: int,
        sha: Optional[str] = None
    ) -> Dict[str, Any]:
        """Approve an MR (requires maintainer permissions)"""
        payload = {}
        if sha:
            payload["sha"] = sha

        return await self._request(
            "POST",
            f"/projects/{project_id}/merge_requests/{mr_iid}/approve",
            json=payload
        )

    async def merge_mr(
        self,
        project_id: int,
        mr_iid: int,
        squash: bool = True,
        squash_commit_message: Optional[str] = None
    ) -> Dict[str, Any]:
        """Merge an MR"""
        return await self._request(
            "PUT",
            f"/projects/{project_id}/merge_requests/{mr_iid}/merge",
            json={
                "squash": squash,
                "squash_commit_message": squash_commit_message,
                "should_remove_source_branch": True,
            }
        )

    async def apply_fix_and_create_mr(
        self,
        gitlab_context: GitLabContext,
        fix: ProposedFix,
        decision: DecisionResult,
    ) -> MRCreated:
        """
        Apply a fix and create an MR with full security context.
        """
        project_id = gitlab_context.project_id

        # Create branch name
        branch_name = f"aegis/auto-fix-{fix.fix_id[:8]}"

        # Create branch
        await self.create_branch(
            project_id,
            branch_name,
            gitlab_context.current_commit
        )

        # Get current file content
        current_content = await self.get_file_content(
            project_id,
            fix.finding.file_path,
            gitlab_context.current_commit
        )

        if current_content is None:
            raise ValueError(f"File {fix.finding.file_path} not found")

        # Apply the fix (simple line replacement for now)
        # In production, this would use AST-based transformations
        fixed_content = self._apply_code_fix(
            current_content,
            fix.original_code,
            fix.fixed_code,
            fix.finding.line_number
        )

        # Build commit message
        commit_message = self._build_security_commit_message(fix, decision)

        # Commit the fix
        commit_sha = await self.create_or_update_file(
            project_id,
            fix.finding.file_path,
            branch_name,
            fixed_content,
            commit_message
        )

        # Build MR description
        mr_description = self._build_auto_apply_mr_description(fix, decision)

        # Create MR
        mr = await self.create_mr(
            project_id,
            branch_name,
            gitlab_context.default_branch,
            f"🔒 Security Fix: {fix.finding.cwe_id or fix.finding.domain.value} in {fix.finding.file_path}",
            mr_description,
            labels=["aegis", "security", "auto-fix", fix.finding.domain.value]
        )

        return mr

    def _apply_code_fix(
        self,
        content: str,
        original_code: str,
        fixed_code: str,
        line_number: int
    ) -> str:
        """
        Apply a code fix by replacing the original code with fixed code.

        This is a simplified implementation. In production, use AST-based
        transformations for more reliable results.
        """
        lines = content.split("\n")

        # Find the line (1-indexed)
        if line_number < 1 or line_number > len(lines):
            raise ValueError(f"Line number {line_number} out of range")

        # Simple replacement - find and replace the original code
        # This is naive and should be replaced with AST-based transformation
        original_lines = original_code.strip().split("\n")
        fixed_lines = fixed_code.strip().split("\n")

        # Replace lines
        start_idx = line_number - 1
        end_idx = start_idx + len(original_lines)

        new_lines = lines[:start_idx] + fixed_lines + lines[end_idx:]

        return "\n".join(new_lines)

    def _build_auto_apply_mr_description(
        self,
        fix: ProposedFix,
        decision: DecisionResult
    ) -> str:
        """Build MR description for auto-applied fix"""

        criteria_list = "\n".join([
            f"- [{'x' if met else ' '}] **{name}**"
            for name, met in decision.criteria_met.items()
        ])

        return f"""## 🔒 Aegis Auto-Fix

This security fix was automatically applied by Aegis because it met all auto-apply criteria.

### Finding Details
| Field | Value |
|-------|-------|
| **Finding ID** | `{fix.finding.finding_id}` |
| **Domain** | {fix.finding.domain.value.upper()} |
| **CWE** | {fix.finding.cwe_id or "N/A"} |
| **Severity** | {fix.finding.severity} |
| **Risk Score** | {fix.finding.risk_score} |
| **File** | `{fix.finding.file_path}:{fix.finding.line_number}` |

### Auto-Apply Criteria
{criteria_list}

### Fix Details
- **Confidence**: {fix.confidence_score:.2%}
- **Lines Changed**: {fix.lines_changed}
- **Source**: {fix.source.value}
- **Validation**: {fix.validation_status.value}

### Changes
**Before:**
```
{fix.original_code}
```

**After:**
```
{fix.fixed_code}
```

### Fix Explanation
{fix.explanation}

---
*This MR was created automatically by Aegis. Manual review is optional but recommended.*

**To reject this fix, comment:** `/aegis reject {fix.fix_id}`
**To request changes, comment:** `/aegis revise {fix.fix_id} <feedback>`
"""

    async def post_human_review_comment(
        self,
        project_id: int,
        mr_iid: int,
        fix: ProposedFix,
        decision: DecisionResult
    ) -> Dict[str, Any]:
        """Post a comment requesting human review with before/after code"""

        failed_criteria = "\n".join([
            f"- ❌ {criterion}"
            for criterion in decision.criteria_failed[:5]
        ])

        claude_opinion = ""
        if decision.claude_second_opinion:
            opinion = decision.claude_second_opinion
            claude_opinion = f"""
### 🤖 Claude Second Opinion
- **Safe to Auto-Apply**: {opinion.get('safe_to_auto_apply', 'N/A')}
- **Confidence**: {opinion.get('confidence', 0):.2%}
- **Reasoning**: {opinion.get('reasoning', 'N/A')}
- **Concerns**: {', '.join(opinion.get('concerns', [])) or 'None'}
"""

        body = f"""## 🔒 Aegis Security Fix - Human Review Required

A security fix has been proposed for finding `{fix.finding.finding_id}`, but it requires human review before application.

### Finding Details
| Field | Value |
|-------|-------|
| **Domain** | {fix.finding.domain.value.upper()} |
| **CWE** | {fix.finding.cwe_id or "N/A"} |
| **Severity** | {fix.finding.severity} |
| **Risk Score** | {fix.finding.risk_score} |
| **File** | `{fix.finding.file_path}:{fix.finding.line_number}` |
| **Function** | {fix.finding.function_name or "N/A"} |

### Why Human Review is Required
{failed_criteria}

{claude_opinion}

### Proposed Fix
**Before:**
```
{fix.original_code}
```

**After:**
```
{fix.fixed_code}
```

### Fix Explanation
{fix.explanation}

### Decision Reason
{decision.decision_reason}

---

**To approve and apply this fix, comment:** `/aegis approve {fix.fix_id}`
**To reject this fix, comment:** `/aegis reject {fix.fix_id} [optional reason]`

*Please review carefully. When in doubt, reject and request manual remediation.*
"""

        return await self.post_mr_comment(project_id, mr_iid, body)

    async def post_manual_remediation_guide(
        self,
        project_id: int,
        mr_iid: int,
        finding: Any,  # SecurityFinding
        reason: str
    ) -> Dict[str, Any]:
        """Post a developer remediation guide when no fix could be generated"""

        # Generate remediation guidance based on CWE
        remediation_guide = self._generate_remediation_guide(finding)

        body = f"""## 🔒 Aegis Security Finding - Manual Remediation Required

A security finding was detected, but Aegis could not automatically generate a fix.

### Finding Details
| Field | Value |
|-------|-------|
| **Finding ID** | `{finding.finding_id}` |
| **Domain** | {finding.domain.value.upper()} |
| **CWE** | {finding.cwe_id or "N/A"} |
| **Severity** | {finding.severity} |
| **Risk Score** | {finding.risk_score} |
| **File** | `{finding.file_path}:{finding.line_number}` |
| **Function** | {finding.function_name or "N/A"} |

### Why No Fix Was Generated
{reason}

### Current Code
```
{finding.snippet}
```

### Developer Remediation Guide
{remediation_guide}

### References
- [OWASP Cheat Sheets](https://cheatsheetseries.owasp.org/)
- [CWE Details](https://cwe.mitre.org/data/definitions/{finding.cwe_id.replace('CWE-', '') if finding.cwe_id else ''}.html)

---

**After fixing, comment:** `/aegis resolved {finding.finding_id}`

*Need help? Tag @security-team for assistance.*
"""

        return await self.post_mr_comment(project_id, mr_iid, body)

    def _generate_remediation_guide(self, finding: Any) -> str:
        """Generate remediation guidance based on CWE"""

        guides = {
            "CWE-89": """
**SQL Injection Remediation**
1. Use parameterized queries/prepared statements
2. Never concatenate user input into SQL strings
3. Use ORM methods that automatically parameterize
4. Validate and sanitize all inputs

**Example (Python):**
```python
# ❌ Vulnerable
cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")

# ✅ Safe
cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
```
""",
            "CWE-79": """
**XSS Remediation**
1. Encode all output based on context (HTML, JS, CSS, URL)
2. Use auto-escaping template engines
3. Implement Content Security Policy (CSP)
4. Validate and sanitize inputs

**Example:**
```python
# ❌ Vulnerable
html = f"<div>{user_input}</div>"

# ✅ Safe (with proper encoding)
from html import escape
html = f"<div>{escape(user_input)}</div>"
```
""",
            "CWE-798": """
**Hardcoded Secret Remediation**
1. Move secrets to environment variables
2. Use secret management tools (Vault, AWS Secrets Manager)
3. Never commit secrets to version control
4. Rotate exposed secrets immediately

**Example:**
```python
# ❌ Vulnerable
API_KEY = "sk-1234567890abcdef"

# ✅ Safe
import os
API_KEY = os.environ.get("API_KEY")
```
""",
        }

        if finding.cwe_id and finding.cwe_id in guides:
            return guides[finding.cwe_id]

        return f"""
**General Remediation for {finding.cwe_id}**
1. Review the finding details carefully
2. Research the specific CWE remediation patterns
3. Apply the fix following security best practices
4. Test thoroughly to ensure no regressions
5. Consider adding automated tests to prevent recurrence

See [CWE Details](https://cwe.mitre.org/data/definitions/{finding.cwe_id.replace('CWE-', '') if finding.cwe_id else ''}.html) for specific guidance.
"""
