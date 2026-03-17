# Escalation Agent (ESC)

"""
The Escalation Agent handles findings requiring human expert involvement beyond
standard approve/reject flow. It generates developer guides, sends escalation emails,
and creates GitLab issues.
"""

from typing import Optional

from aegis.models import (
    AegisFinding,
    EscalationTrigger,
    DeveloperGuide,
    EscalationEmail,
    GitLabIssue,
    DecisionEvent,
)
from aegis.claude import ClaudeClient
from aegis.prompts import escalation_developer_guide_user, SYSTEM_ESCALATION_GUIDE
from aegis.gitlab import GitLabClient
from aegis.queue import RedisQueue


class EscalationAgent:
    """Escalation Agent - ESC"""

    def __init__(
        self,
        claude_client: Optional[ClaudeClient] = None,
        gitlab_client: Optional[GitLabClient] = None,
        redis_client=None,
    ):
        self.claude = claude_client or ClaudeClient()
        self.gitlab = gitlab_client or GitLabClient()
        self.redis = redis_client
        self.queue = RedisQueue(self.redis) if self.redis else None

        # Email templates
        self.email_templates = {
            "critical": self._critical_email_template,
            "high": self._high_email_template,
            "medium": self._medium_email_template,
        }

    async def process_escalation(self, trigger: EscalationTrigger) -> dict:
        """Process an escalation trigger and generate outputs."""
        finding = trigger.finding

        # Step 1: Determine escalation tier
        tier = self._determine_tier(finding, trigger.reason)

        # Step 2: Generate developer guide (Tier 2)
        guide = await self._generate_developer_guide(finding)

        # Step 3: Generate escalation email (Tier 3)
        email = await self._generate_escalation_email(finding, trigger)

        # Step 4: Create GitLab issue
        issue = await self._create_gitlab_issue(finding, trigger)

        return {
            "guide": guide,
            "email": email,
            "issue": issue,
            "tier": tier,
        }

    def _determine_tier(self, finding: AegisFinding, reason: str) -> str:
        """Determine escalation tier based on severity and confidence."""
        if finding.severity.value == "critical":
            return "tier_3"  # Security team email

        if finding.confidence < 0.7:
            return "tier_2"  # Developer guide

        # Both critical and low confidence
        if finding.severity.value == "critical" and finding.confidence < 0.7:
            return "tier_3"  # Both outputs

        return "tier_1"  # Automated handling

    async def _generate_developer_guide(self, finding: AegisFinding) -> DeveloperGuide:
        """Generate a developer-friendly remediation guide."""
        prompt = escalation_developer_guide_user(
            vuln_type=finding.vuln_type,
            cwe_id=finding.cwe_id,
            severity=finding.severity.value,
            file_path=finding.file_path,
            line_start=finding.line_start,
            line_end=finding.line_end,
            scanner_message=finding.scanner_message,
        )
        try:
            content = await self.claude.generate(prompt, system_prompt=SYSTEM_ESCALATION_GUIDE)
        except Exception:
            # Fallback to template-based guide
            content = self._template_guide(finding)

        return DeveloperGuide(
            title=f"Fix {finding.vuln_type} in {finding.file_path}",
            content=content,
            finding_id=finding.id,
        )

    def _template_guide(self, finding: AegisFinding) -> str:
        """Generate template-based guide when Claude fails."""
        return f"""# Fix {finding.vuln_type}

## What This Vulnerability Is
This is a security vulnerability detected by Aegis scanner.

## Why This Code Is Affected
The vulnerability was detected at {finding.file_path}:{finding.line_start}

## How to Fix It (Step by Step)
1. Review the affected code at: {finding.file_path}
2. Apply the appropriate fix based on {finding.cwe_id}
3. Run tests to verify the fix
4. Re-run the security scan to confirm

## Safe Code Example
Review the original code and apply appropriate security fix.

## Before You Close This Finding - Test Checklist
- [ ] Run unit tests
- [ ] Run integration tests
- [ ] Run security scan

## References
- {finding.cwe_id}: https://cwe.mitre.org/data/definitions/{finding.cwe_id.replace('CWE-', '')}.html
"""

    async def _generate_escalation_email(self, finding: AegisFinding, trigger: EscalationTrigger) -> EscalationEmail:
        """Generate security team escalation email."""
        # Determine email template
        if finding.severity.value == "critical":
            template_func = self.email_templates["critical"]
        elif finding.severity.value == "high":
            template_func = self.email_templates["high"]
        else:
            template_func = self.email_templates["medium"]

        email_body = template_func(finding, trigger)

        return EscalationEmail(
            to=["security-team@example.com"],  # Would use real config
            subject=f"AEGIS ESCALATION [{finding.severity.value.upper()}]: {finding.vuln_type} in {finding.file_path}",
            html_body=email_body,
            finding_id=finding.id,
        )

    def _critical_email_template(self, finding: AegisFinding, trigger: EscalationTrigger) -> str:
        """Generate critical severity email."""
        return f"""<html><body>
<h1 style="color: #d32f2f;">CRITICAL SECURITY ESCALATION</h1>
<p><strong>Severity:</strong> {finding.severity.value.upper()}</p>
<p><strong>Vulnerability:</strong> {finding.vuln_type} ({finding.cwe_id})</p>
<p><strong>File:</strong> {finding.file_path}:{finding.line_start}-{finding.line_end}</p>
<p><strong>Scanner Message:</strong> {finding.scanner_message}</p>
<p><strong>Trigger Reason:</strong> {trigger.reason}</p>
<p><strong>SLA Deadline:</strong> 48 hours</p>
<p>A critical security vulnerability has been detected. Immediate action is required.</p>
<p>Please review the remediation guide in the attached GitLab issue.</p>
</body></html>"""

    def _high_email_template(self, finding: AegisFinding, trigger: EscalationTrigger) -> str:
        """Generate high severity email."""
        return f"""<html><body>
<h2 style="color: #f57c00;">HIGH PRIORITY SECURITY ESCALATION</h2>
<p><strong>Severity:</strong> {finding.severity.value.upper()}</p>
<p><strong>Vulnerability:</strong> {finding.vuln_type} ({finding.cwe_id})</p>
<p><strong>File:</strong> {finding.file_path}:{finding.line_start}-{finding.line_end}</p>
<p><strong>Scanner Message:</strong> {finding.scanner_message}</p>
<p><strong>Trigger Reason:</strong> {trigger.reason}</p>
<p>Please review and schedule remediation within 1 week.</p>
</body></html>"""

    def _medium_email_template(self, finding: AegisFinding, trigger: EscalationTrigger) -> str:
        """Generate medium severity email."""
        return f"""<html><body>
<h3>SECURITY ESCALATION</h3>
<p><strong>Severity:</strong> {finding.severity.value.upper()}</p>
<p><strong>Vulnerability:</strong> {finding.vuln_type} ({finding.cwe_id})</p>
<p><strong>File:</strong> {finding.file_path}:{finding.line_start}-{finding.line_end}</p>
<p><strong>Scanner Message:</strong> {finding.scanner_message}</p>
<p><strong>Trigger Reason:</strong> {trigger.reason}</p>
<p>This issue requires developer attention.</p>
</body></html>"""

    async def _create_gitlab_issue(self, finding: AegisFinding, trigger: EscalationTrigger) -> GitLabIssue:
        """Create a GitLab issue for the escalation."""
        try:
            issue = self.gitlab.create_issue(
                project_id="123",  # Would use actual project
                title=f"security[{finding.severity.value}]: {finding.vuln_type} in {finding.file_path}",
                description=self._issue_description(finding, trigger),
                labels=["security", f"severity:{finding.severity.value}", "auto-escalated"],
                due_date=None,  # Would calculate from SLA
            )

            return GitLabIssue(
                iid=str(issue.get("iid", "")) if issue else "",
                url=issue.get("web_url", "") if issue else "",
                title=issue.get("title", "") if issue else "",
                labels=["security", f"severity:{finding.severity.value}"],
                due_date=None,
            )
        except Exception:
            return GitLabIssue(
                iid="",
                url="",
                title=f"security[{finding.severity.value}]: {finding.vuln_type}",
                labels=[],
                due_date=None,
            )

    def _issue_description(self, finding: AegisFinding, trigger: EscalationTrigger) -> str:
        """Generate issue description."""
        return f"""**Security Vulnerability Escalation**

**Type:** {finding.vuln_type} ({finding.cwe_id})
**Severity:** {finding.severity.value.upper()}
**File:** {finding.file_path}:{finding.line_start}-{finding.line_end}
**Scanner:** {finding.scanner_name}
**Message:** {finding.scanner_message}

**Trigger Reason:** {trigger.reason}

**Confidence:** {finding.confidence:.0%}

**Action Required:** Review and remediate this security vulnerability.

**Auto-generated by Aegis**
"""

    async def run(self) -> None:
        """Run the escalation agent continuously."""
        print("Escalation Agent (ESC) running...")
        queue_name = "aegis:queue:escalation"

        while True:
            message = await self.queue.pop(queue_name, timeout=1)
            if message:
                trigger_data = message.get("escalation_trigger", {})
                trigger = EscalationTrigger(**trigger_data)

                results = await self.process_escalation(trigger)

                # Record in database
                print(f"Escalated {trigger.finding.id}: tier={results['tier']}")
