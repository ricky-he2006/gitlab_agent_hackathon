# Secrets Fix Agent (K-2)

"""
The Secrets Fix Agent generates env var replacement fix and provider-specific
credential rotation checklist.
"""

import re
from typing import Optional

from aegis.models import (
    FixProposal,
    TriagedFinding,
)
from aegis.gitlab import GitLabClient


class SecretsFixAgent:
    """Secrets Fix Agent - K-2"""

    def __init__(self, gitlab_client: Optional[GitLabClient] = None):
        self.gitlab = gitlab_client or GitLabClient()

        # Rotation templates
        self.rotation_templates = {
            "AWS": self._aws_rotation_checklist,
            "GitHub": self._github_rotation_checklist,
            "GCP": self._gcp_rotation_checklist,
            "Azure": self._azure_rotation_checklist,
            "Stripe": self._stripe_rotation_checklist,
            "Database": self._db_rotation_checklist,
        }

        # Env var naming patterns
        self.env_patterns = {
            "AWS": "PROD_AWS_{key_name}",
            "GitHub": "PROD_GITHUB_{key_name}",
            "GCP": "PROD_GCP_{key_name}",
            "Azure": "PROD_AZURE_{key_name}",
            "Stripe": "PROD_STRIPE_{key_name}",
            "Database": "PROD_DB_{key_name}",
        }

    async def process_finding(self, triaged_finding: TriagedFinding, git_history_info: dict) -> FixProposal:
        """Process a secrets finding and generate a fix."""
        # Step 1: Generate env var name
        env_var_name = self._generate_env_var_name(triaged_finding)

        # Step 2: Create code replacement fix
        code_fix, original_value = self._generate_code_fix(triaged_finding, env_var_name)

        # Step 3: Generate rotation checklist
        rotation_checklist = self._generate_rotation_checklist(triaged_finding)

        # Step 4: Generate git history scrub instructions if needed
        git_instructions = None
        if git_history_info.get("days_exposed", 0) > 0:
            git_instructions = self._generate_git_instructions(triaged_finding, original_value)

        # Step 5: Generate diff
        original = triaged_finding.code_context or ""
        diff = self._generate_diff(original, code_fix)

        return FixProposal(
            finding_id=triaged_finding.base_finding.id,
            domain=triaged_finding.base_finding.domain,
            fix_type="rule_based",
            original_code=original,
            fixed_code=code_fix,
            diff=diff,
            explanation=f"Replaced hardcoded secret with env var {env_var_name}",
            lines_changed=code_fix.count("\n") - original.count("\n"),
            ai_model_used=None,
            confidence=0.95,
            env_var_name=env_var_name,
            rotation_checklist=rotation_checklist,
            git_history_instructions=git_instructions,
            blast_radius_summary=triaged_finding.blast_radius_report,
            provider=triaged_finding.provider,
        )

    def _generate_env_var_name(self, triaged_finding: TriagedFinding) -> str:
        """Generate a standardised environment variable name."""
        file_path = triaged_finding.base_finding.file_path or ""
        secret_type = triaged_finding.secret_type or "secret"

        # Extract key name from secret type
        key_name = secret_type.replace("_", "").upper()

        # Generate env var name based on provider
        provider = triaged_finding.provider or "Generic"
        template = self.env_patterns.get(provider, "PROD_{key_name}")

        return template.format(key_name=key_name)

    def _generate_code_fix(self, triaged_finding: TriagedFinding, env_var_name: str) -> tuple[str, str]:
        """Generate the code replacement fix."""
        original_code = triaged_finding.code_context or ""

        # Find the secret value in the code
        secret_value = self._extract_secret_value(triaged_finding)

        if not secret_value:
            return original_code, ""

        # Determine language from file extension
        file_path = triaged_finding.base_finding.file_path or ""
        if file_path.endswith(".py"):
            replacement = f"os.environ.get('{env_var_name}')"
        elif file_path.endswith(".js") or file_path.endswith(".ts"):
            replacement = f"process.env.{env_var_name}"
        elif file_path.endswith(".java"):
            replacement = f"System.getenv('{env_var_name}')"
        elif file_path.endswith(".go"):
            replacement = f"os.Getenv('{env_var_name}')"
        else:
            replacement = f"${env_var_name}"  # Generic shell syntax

        # Replace the secret value
        fixed_code = original_code.replace(secret_value, replacement)
        fixed_code = fixed_code.replace(f'"{secret_value}"', replacement)
        fixed_code = fixed_code.replace(f"'{secret_value}'", replacement)

        return fixed_code, secret_value

    def _extract_secret_value(self, triaged_finding: TriagedFinding) -> Optional[str]:
        """Extract the secret value from the code context."""
        code = triaged_finding.code_context or ""

        # Try to find the secret value in common patterns
        patterns = [
            r'["\']([^"\'\\s]{16,})["\']',
            r'=\s*["\']([^"\'\\s]{16,})["\']',
            r'\$\{([^}]+)\}',
        ]

        for pattern in patterns:
            match = re.search(pattern, code)
            if match:
                value = match.group(1)
                # Check if it looks like a secret (alphanumeric, not a word)
                if re.match(r'^[a-zA-Z0-9_\-]{16,}$', value):
                    return value

        return None

    def _generate_rotation_checklist(self, triaged_finding: TriagedFinding) -> dict:
        """Generate provider-specific rotation checklist."""
        provider = triaged_finding.provider or "Generic"
        rotation_func = self.rotation_templates.get(provider, self._generic_rotation_checklist)

        return rotation_func(triaged_finding)

    def _aws_rotation_checklist(self, triaged_finding: TriagedFinding) -> dict:
        """Generate AWS rotation checklist."""
        return {
            "provider": "AWS",
            "steps": [
                "Go to IAM console (https://console.aws.amazon.com/iam/)",
                "Find the access key",
                "Set key status to Inactive",
                "Create new access key",
                "Update all environments with new key",
                "Delete old key after 24 hours",
                "Rotate any other keys that may have been compromised",
            ],
            "key_prefix": self._get_key_prefix(triaged_finding.scanner_message),
            "revoke_timestamp": triaged_finding.base_finding.created_at.isoformat() if triaged_finding.base_finding.created_at else "",
        }

    def _github_rotation_checklist(self, triaged_finding: TriagedFinding) -> dict:
        """Generate GitHub rotation checklist."""
        return {
            "provider": "GitHub",
            "steps": [
                "Go to GitHub Settings (https://github.com/settings/tokens)",
                "Find the compromised token",
                "Revoke the token",
                "Generate a new token with appropriate scopes",
                "Update all environments with new token",
                "Review token activity before revocation",
            ],
            "token_type": triaged_finding.secret_type,
        }

    def _gcp_rotation_checklist(self, triaged_finding: TriagedFinding) -> dict:
        """Generate GCP rotation checklist."""
        return {
            "provider": "GCP",
            "steps": [
                "Go to GCP Console (https://console.cloud.google.com/iam-admin/serviceaccounts)",
                "Find the service account",
                "Create new key",
                "Update all environments",
                "Delete old key",
            ],
            "service_account": triaged_finding.base_finding.file_path or "unknown",
        }

    def _azure_rotation_checklist(self, triaged_finding: TriagedFinding) -> dict:
        """Generate Azure rotation checklist."""
        return {
            "provider": "Azure",
            "steps": [
                "Go to Azure Portal (https://portal.azure.com/)",
                "Navigate to App Registrations",
                "Find the app with compromised credentials",
                "Create new client secret",
                "Update all environments",
                "Delete old secret",
            ],
        }

    def _stripe_rotation_checklist(self, triaged_finding: TriagedFinding) -> dict:
        """Generate Stripe rotation checklist."""
        return {
            "provider": "Stripe",
            "steps": [
                "Go to Stripe Dashboard (https://dashboard.stripe.com/apikeys)",
                "Revoke the compromised key",
                "Generate a new key",
                "Update all environments",
                "Check for suspicious activity in Stripe dashboard",
            ],
        }

    def _db_rotation_checklist(self, triaged_finding: TriagedFinding) -> dict:
        """Generate database rotation checklist."""
        return {
            "provider": "Database",
            "steps": [
                "Identify the database instance",
                "Change the connection password",
                "Update all connection strings",
                "Update any stored credentials",
                "Rotate SSL certificates if compromised",
            ],
            "db_type": triaged_finding.secret_type,
        }

    def _generic_rotation_checklist(self, triaged_finding: TriagedFinding) -> dict:
        """Generate generic rotation checklist."""
        return {
            "provider": "Generic",
            "steps": [
                "Identify where the secret is used",
                "Contact the service provider for rotation procedures",
                "Update all environments",
                "Audit access logs for unauthorized use",
            ],
        }

    def _get_key_prefix(self, message: str) -> str:
        """Extract key prefix from message."""
        match = re.search(r'(AKIA[A-Z0-9]{8})', message)
        if match:
            return match.group(1)[:8]
        return "UNKNOWN"

    def _generate_git_instructions(self, triaged_finding: TriagedFinding, original_value: str) -> str:
        """Generate git history scrub instructions."""
        return f"""# Git History Instructions

This secret has been exposed in git history. To fully remove it:

1. Install git-filter-repo (if not already installed):
   pip install git-filter-repo

2. Run the following command to replace the secret:
   git filter-repo --replace-text <(echo "{original_value}===>[REDACTED]")

3. Force push the changes:
   git push --force

4. Inform all collaborators that they must re-clone the repository.

WARNING: This rewrites git history. All collaborators must re-clone after this change.
"""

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
        print("Secrets Fix Agent (K-2) running...")
        queue_name = "aegis:queue:secrets:fix"

        while True:
            message = await self.queue.pop(queue_name, timeout=1)
            if message:
                triaged = TriagedFinding(**message.get("triaged_finding", {}))
                git_info = message.get("git_history", {})
                fix = await self.process_finding(triaged, git_info)

                # Send to K-3 validation queue
                await self.queue.push("aegis:queue:secrets:validate", {
                    "fix_proposal": fix.model_dump(),
                })

                print(f"Generated secrets fix for {triaged.base_finding.id}")
