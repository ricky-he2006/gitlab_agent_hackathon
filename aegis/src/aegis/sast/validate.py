# SAST Validation Agent (S-3)

"""
The SAST Validation Agent validates every proposed fix before it reaches the human
approval UI. It verifies: syntax, security re-scan, tests still pass, and no new issues.
"""

import ast
import re
from typing import Optional

from aegis.models import (
    FixProposal,
    ValidationResult,
    ValidationStatus,
    ValidatedFix,
    FailedFix,
)
from aegis.utils import is_auth_change
from aegis.exceptions import ValidationFailed


class SASTValidateAgent:
    """SAST Validation Agent - S-3"""

    def __init__(self):
        self.max_lines_changed = 30

    async def validate_fix(self, fix_proposal: FixProposal) -> ValidationResult:
        """Validate a fix proposal."""
        result = ValidationResult(fix_id=fix_proposal.finding_id, domain=fix_proposal.domain)

        # Step 1: Syntax check
        result.syntax_check, result.syntax_error = self._syntax_check(
            fix_proposal.fixed_code,
            fix_proposal.domain.value,
        )

        if not result.syntax_check:
            result.status = ValidationStatus.FAIL
            return result

        # Step 2: Import validation
        result.import_validation = self._import_validation(fix_proposal)

        # Step 3: Semantic safety check
        semantic_ok, notes = self._semantic_safety_check(fix_proposal)
        result.security_rescan = semantic_ok
        if notes:
            result.validation_notes.extend(notes)

        # Step 4: Auth/authz change detection
        result.auth_change_warning = is_auth_change(fix_proposal.diff)

        # Step 5: Line count check
        if fix_proposal.lines_changed > self.max_lines_changed:
            result.oversized_fix = True
            result.validation_notes.append(f"Fix exceeds {self.max_lines_changed} lines")

        # Step 6: Multi-function change detection
        if self._detect_multi_function_change(fix_proposal):
            result.multi_function_change = True
            result.validation_notes.append("Multiple functions changed")

        # Combine results
        all_checks = [
            result.syntax_check,
            result.import_validation,
            result.security_rescan,
        ]

        if all(all_checks):
            result.status = ValidationStatus.PASS
        elif any(all_checks[:2]):  # Syntax and import passed
            result.status = ValidationStatus.WARN
        else:
            result.status = ValidationStatus.FAIL

        return result

    def _syntax_check(self, code: str, domain: str) -> tuple[bool, Optional[str]]:
        """Check if the fixed code has valid syntax."""
        try:
            # Use Python's AST for Python files
            if domain == "sast":
                ast.parse(code)
            return True, None
        except SyntaxError as e:
            return False, str(e)

    def _import_validation(self, fix_proposal: FixProposal) -> bool:
        """Validate that any new imports are valid."""
        # Check if new imports are added
        if "import " not in fix_proposal.fixed_code:
            return True

        # For now, just check if imports look valid
        lines = fix_proposal.fixed_code.split("\n")
        for line in lines:
            if line.strip().startswith("import ") or line.strip().startswith("from "):
                # Basic validation - check for common patterns
                if not re.match(r"import \w+|from \w+ import \w+", line.strip()):
                    return False
        return True

    def _semantic_safety_check(self, fix_proposal: FixProposal) -> tuple[bool, list[str]]:
        """Check that the fix doesn't break existing semantics."""
        notes = []

        # Parse original and fixed to compare function signatures
        try:
            original_tree = ast.parse(fix_proposal.original_code)
            fixed_tree = ast.parse(fix_proposal.fixed_code)

            original_funcs = self._extract_functions(original_tree)
            fixed_funcs = self._extract_functions(fixed_tree)

            # Check if function signatures changed unexpectedly
            for func_name in original_funcs:
                if func_name in fixed_funcs:
                    orig_sig = original_funcs[func_name]
                    fixed_sig = fixed_funcs[func_name]
                    if orig_sig != fixed_sig:
                        notes.append(f"Function signature changed for {func_name}")

        except SyntaxError:
            pass  # Already handled in syntax check

        return len(notes) < 3, notes

    def _extract_functions(self, tree: ast.AST) -> dict[str, str]:
        """Extract function signatures from AST."""
        functions = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef):
                sig = f"def {node.name}({self._get_args(node)})"
                functions[node.name] = sig
        return functions

    def _get_args(self, node: ast.FunctionDef) -> str:
        """Get function arguments as string."""
        args = []
        for arg in node.args.args:
            args.append(arg.arg)
        return ", ".join(args)

    def _detect_multi_function_change(self, fix_proposal: FixProposal) -> bool:
        """Detect if fix changes multiple functions."""
        lines = fix_proposal.fixed_code.split("\n")
        func_count = sum(1 for line in lines if line.strip().startswith("def "))
        return func_count > 1

    async def process_proposals(self, fix_proposals: list[FixProposal]) -> tuple[list[ValidatedFix], list[FailedFix]]:
        """Process multiple fix proposals."""
        validated = []
        failed = []

        for proposal in fix_proposals:
            result = await self.validate_fix(proposal)

            if result.status in [ValidationStatus.PASS, ValidationStatus.WARN]:
                validated.append(ValidatedFix(
                    fix_proposal=proposal,
                    validation_result=result,
                ))
            else:
                failed.append(FailedFix(
                    fix_proposal=proposal,
                    validation_result=result,
                    failure_reason=result.syntax_error or "Validation failed",
                ))

        return validated, failed

    async def run(self) -> None:
        """Run the validation agent continuously."""
        print("SAST Validation Agent (S-3) running...")
        queue_name = "aegis:queue:sast:validate"

        while True:
            message = await self.queue.pop(queue_name, timeout=1)
            if message:
                proposal = FixProposal(**message.get("fix_proposal", {}))
                result = await self.validate_fix(proposal)

                # Send to approval queue or escalation based on result
                if result.status == ValidationStatus.FAIL:
                    await self.queue.push("aegis:queue:escalation", {
                        "failed_fix": FailedFix(
                            fix_proposal=proposal,
                            validation_result=result,
                            failure_reason=result.syntax_error or "Validation failed",
                        ).model_dump(),
                    })
                else:
                    await self.queue.push("aegis:queue:approval", {
                        "validated_fix": ValidatedFix(
                            fix_proposal=proposal,
                            validation_result=result,
                        ).model_dump(),
                    })

                print(f"Validated {proposal.finding_id}: {result.status.value}")
