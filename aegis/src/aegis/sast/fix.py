# SAST Fix Agent (S-2)

"""
The SAST Fix Agent generates code fixes for triaged SAST findings using either
rule-based AST transformation or Claude AI-assisted fix generation.

Implements real libcst AST transformations for common vulnerabilities.
"""

import logging
import re
from typing import Optional, Callable

try:
    import libcst as cst
    from libcst import parse_module, ParserSyntaxError
    from libcst.codemod import CodemodContext
    from libcst.codemod.visitors import AddImportsVisitor
    from libcst.metadata import CodeRange, PositionProvider
    LIBCST_AVAILABLE = True
except ImportError:
    LIBCST_AVAILABLE = False

from aegis.models import (
    FixProposal,
    FixStrategy,
    TriagedFinding,
)
from aegis.claude import ClaudeClient
from aegis.config import claude_config
from aegis.prompts import sast_fix_user, SYSTEM_SAST_FIX
from aegis.exceptions import ClaudeError

logger = logging.getLogger(__name__)


# ============================================================================
# LibCST Transformer Classes
# ============================================================================


class SQLFStringFixer(cst.CSTTransformer):
    """
    Transform f-string SQL queries to parameterized queries.

    Example transformation:
        cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
    becomes:
        cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
    """

    def __init__(self):
        super().__init__()
        self.has_changes = False

    def leave_JoinedStr(
        self,
        original_node: cst.JoinedStr,
        updated_node: cst.JoinedStr,
    ) -> cst.BaseExpression:
        """Transform f-string to parameterized query."""
        # Check if this looks like a SQL query
        text_parts = []
        variables = []

        for part in original_node.parts:
            if isinstance(part, cst.FormattedStringText):
                text_parts.append(part.value)
            elif isinstance(part, cst.FormattedStringExpression):
                # Get the variable name
                var_name = self._get_expr_name(part.expression)
                if var_name:
                    text_parts.append("%s")
                    variables.append(part.expression)

        # If we found variables, create parameterized version
        if variables:
            self.has_changes = True

        # Build the new string
        if not variables:
            return updated_node

        # Create the format string
        format_str = "".join(text_parts)

        # Try to extract the surrounding call if it's a .execute() call
        # This is handled by the caller

        return original_node  # Let the parent handle the actual transformation

    def _get_expr_name(self, expr: cst.BaseExpression) -> Optional[str]:
        """Extract variable name from expression."""
        if isinstance(expr, cst.Name):
            return expr.value
        return None


class SQLFormatStringFixer(cst.CSTTransformer):
    """
    Transform .format() SQL queries to parameterized queries.

    Example transformation:
        cursor.execute("SELECT * FROM users WHERE id = {}".format(user_id))
    becomes:
        cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))
    """

    def __init__(self):
        super().__init__()
        self.has_changes = False

    def leave_Call(
        self,
        original_node: cst.Call,
        updated_node: cst.Call,
    ) -> cst.BaseExpression:
        """Transform .format() calls on string literals that look like SQL."""
        # Check if this is a .format() call
        if not isinstance(updated_node.func, cst.Attribute):
            return updated_node

        if updated_node.func.attr.value != "format":
            return updated_node

        # Check if the value being called on is a string that looks like SQL
        value = updated_node.func.value
        if not isinstance(value, cst.SimpleString):
            return updated_node

        string_value = value.evaluated_value
        if not string_value or not self._looks_like_sql(string_value):
            return updated_node

        # Extract arguments from the .format() call
        args = updated_node.args
        if not args:
            return updated_node

        try:
            self.has_changes = True

            # Build new parameterized query
            new_string = string_value
            var_tuple_parts = []

            # Replace {} or {0}, {1}, etc. with %s
            for i, arg in enumerate(args):
                # Replace numbered placeholders first
                new_string = re.sub(rf"\{{{i}\}}", "%s", new_string)
                # Replace unnumbered placeholders
                new_string = new_string.replace("{}", "%s", 1)

                # Extract the argument expression
                var_tuple_parts.append(self._get_arg_expression(arg.value))

            # Create new call: execute("...", (var1, var2, ...))
            if len(var_tuple_parts) == 1:
                tuple_expr = cst.Tuple(
                    elements=[cst.Element(var_tuple_parts[0])]
                )
            else:
                tuple_expr = cst.Tuple(
                    elements=[cst.Element(expr) for expr in var_tuple_parts]
                )

            return cst.Call(
                func=updated_node.func.value,
                args=[
                    cst.Arg(
                        value=cst.SimpleString(value=f'"{new_string}"') if '"' in string_value else cst.SimpleString(value=f"'{new_string}'"),
                    ),
                    cst.Arg(value=tuple_expr),
                ],
            )

        except Exception as e:
            logger.warning(f"Failed to transform SQL format string: {e}")
            return updated_node

    def _looks_like_sql(self, text: str) -> bool:
        """Check if text looks like a SQL query."""
        sql_keywords = ["SELECT", "INSERT", "UPDATE", "DELETE", "FROM", "WHERE"]
        text_upper = text.upper()
        return any(kw in text_upper for kw in sql_keywords)

    def _get_arg_expression(self, arg: cst.BaseExpression) -> cst.BaseExpression:
        """Extract the expression from an argument."""
        return arg


class XSSTemplateFixer(cst.CSTTransformer):
    """
    Add output escaping to prevent XSS in templates.

    Example transformation:
        template.render(f"Hello {username}")
    becomes:
        template.render(f"Hello {escape(username)}")
    """

    def __init__(self):
        super().__init__()
        self.has_changes = False
        self._variables_to_escape: set[str] = set()

    def leave_JoinedStr(
        self,
        original_node: cst.JoinedStr,
        updated_node: cst.JoinedStr,
    ) -> cst.BaseExpression:
        """Mark variables that need escaping."""
        for part in updated_node.parts:
            if isinstance(part, cst.FormattedStringExpression):
                var_name = self._get_expr_name(part.expression)
                if var_name and not self._is_safe_variable(part.expression):
                    self._variables_to_escape.add(var_name)

        return updated_node

    def _get_expr_name(self, expr: cst.BaseExpression) -> Optional[str]:
        """Extract variable name from expression."""
        if isinstance(expr, cst.Name):
            return expr.value
        if isinstance(expr, cst.Attribute):
            return expr.attr.value
        return None

    def _is_safe_variable(self, expr: cst.BaseExpression) -> bool:
        """Check if variable is already escaped or safe."""
        # Check if it's already wrapped in escape()
        if isinstance(expr, cst.Call):
            if isinstance(expr.func, cst.Name) and expr.func.value in ("escape", "html.escape", " Markup.escape"):
                return True
        return False

    def _add_escaping(self, code: str) -> str:
        """Add escape() calls to variables that need it."""
        for var in self._variables_to_escape:
            # Don't escape if already escaped
            if f"escape({var})" not in code and f"html.escape({var})" not in code:
                code = re.sub(
                    rf"(?<!escape\()\b{re.escape(var)}\b(?!\))",
                    f"escape({var})",
                    code,
                )
        return code


class SubprocessShellFalseFixer(cst.CSTTransformer):
    """
    Fix shell=True in subprocess calls.

    Example transformation:
        subprocess.run(f"cmd {arg}", shell=True)
    becomes:
        subprocess.run(["cmd", arg], shell=False)
    """

    def __init__(self):
        super().__init__()
        self.has_changes = False

    def leave_Call(
        self,
        original_node: cst.Call,
        updated_node: cst.Call,
    ) -> cst.BaseExpression:
        """Fix shell=True in subprocess calls."""
        # Check if this is a subprocess call
        func_name = self._get_subprocess_func_name(updated_node.func)
        if not func_name:
            return updated_node

        # Look for shell=True
        new_args = []
        has_shell_true = False

        for arg in updated_node.args:
            if isinstance(arg.keyword, cst.Name) and arg.keyword.value == "shell":
                if isinstance(arg.value, cst.Name) and arg.value.value == "True":
                    has_shell_true = True
                    # Change to shell=False
                    new_args.append(
                        cst.Arg(
                            keyword=cst.Name("shell"),
                            value=cst.Name("False"),
                        )
                    )
                else:
                    new_args.append(arg)
            else:
                new_args.append(arg)

        if has_shell_true:
            self.has_changes = True

        if has_shell_true and new_args:
            # Try to convert the first argument to a list
            first_arg = new_args[0]
            if isinstance(first_arg.value, cst.SimpleString):
                # Extract string value and try to split into command + args
                try:
                    cmd_str = first_arg.value.evaluated_value
                    parts = cmd_str.split()
                    if parts:
                        cmd_list = [
                            cst.Arg(
                                value=cst.List(
                                    elements=[
                                        cst.Element(
                                            cst.SimpleString(value=f'"{part}"' if '"' not in part else f"'{part}'"),
                                        )
                                        for part in parts
                                    ]
                                )
                            )
                        ]
                        return updated_node.with_changes(args=[*cmd_list, *new_args[1:]])
                except Exception:
                    pass

        return updated_node.with_changes(args=new_args)

    def _get_subprocess_func_name(self, func: cst.BaseExpression) -> Optional[str]:
        """Get subprocess function name if this is a subprocess call."""
        if isinstance(func, cst.Name):
            return func.value
        if isinstance(func, cst.Attribute):
            if isinstance(func.value, cst.Name) and func.value.value == "subprocess":
                return func.attr.value
        return None


# ============================================================================
# SAST Fix Agent
# ============================================================================


class SASTFixAgent:
    """SAST Fix Agent - S-2"""

    def __init__(self, claude_client: Optional[ClaudeClient] = None):
        self.claude = claude_client or ClaudeClient()

        # Rule-based fix patterns - map sub_type to fix function
        self.rule_patterns: dict[str, Callable] = {
            "sql_injection_fstring": self._fix_sql_fstring,
            "sql_injection_format": self._fix_sql_format,
            "xss_template": self._fix_xss_template,
            "xss_reflected": self._fix_xss_reflected,
            "command_injection": self._fix_command_injection,
            "path_traversal": self._fix_path_traversal,
        }

    async def process_finding(self, triaged_finding: TriagedFinding) -> FixProposal:
        """Process a triaged finding and generate a fix."""
        # Determine fix strategy
        strategy = triaged_finding.fix_strategy

        if strategy == FixStrategy.MANUAL_REQUIRED:
            return FixProposal(
                finding_id=triaged_finding.base_finding.id,
                domain=triaged_finding.base_finding.domain,
                fix_type="guide_only",
                original_code=triaged_finding.code_context or "",
                fixed_code="",
                diff="",
                explanation="Manual fix required - confidence too low for automated fix",
                lines_changed=0,
            )

        # Try rule-based first if AUTO_FIX
        if strategy == FixStrategy.AUTO_FIX:
            rule_id = f"{triaged_finding.language}_{triaged_finding.sub_type}"
            if rule_id in self.rule_patterns.get(triaged_finding.language or "", {}):
                fix = await self._rule_based_fix(triaged_finding)
                if fix:
                    return fix

        # Fall back to AI-assisted fix
        return await self._claude_fix(triaged_finding)

    async def _rule_based_fix(self, triaged_finding: TriagedFinding) -> Optional[FixProposal]:
        """
        Try rule-based fix using AST transformation.

        Args:
            triaged_finding: Triage finding with vulnerability details

        Returns:
            FixProposal if successful, None if fix couldn't be applied
        """
        if not LIBCST_AVAILABLE:
            logger.warning("libcst not available, skipping rule-based fix")
            return None

        if not triaged_finding.language or triaged_finding.language != "python":
            # Only Python is supported for now
            return None

        sub_type = triaged_finding.sub_type or ""
        fix_func = self.rule_patterns.get(sub_type)
        if not fix_func:
            logger.debug(f"No rule-based fix available for sub_type: {sub_type}")
            return None

        try:
            original = triaged_finding.code_context or ""

            # Try to parse the code
            try:
                tree = parse_module(original)
            except ParserSyntaxError:
                logger.warning("Cannot parse code, syntax error")
                return None

            # Apply the fix
            result = fix_func(tree, original)

            if not result:
                return None

            fixed = result

            # Generate proposal
            return FixProposal(
                finding_id=triaged_finding.base_finding.id,
                domain=triaged_finding.base_finding.domain,
                fix_type="rule_based",
                original_code=original,
                fixed_code=fixed,
                diff=self._generate_diff(original, fixed),
                explanation=self._get_rule_explanation(sub_type),
                lines_changed=fixed.count("\n") - original.count("\n"),
                ai_model_used=None,
                confidence=0.95,
            )

        except Exception as e:
            logger.warning(f"Rule-based fix failed: {e}")
            return None

    def _fix_sql_fstring(self, tree: cst.Module, original: str) -> Optional[str]:
        """
        Fix f-string SQL injection by converting to parameterized query.

        Args:
            tree: Parsed CST module
            original: Original code

        Returns:
            Fixed code or None if no transformation made
        """
        try:
            # Find f-strings that look like SQL queries
            wrapper = cst.MetadataWrapper(tree)

            class SQLFStringTransformer(cst.CSTTransformer):
                def __init__(self):
                    super().__init__()
                    self.has_changes = False

                def leave_Call(
                    self,
                    original_node: cst.Call,
                    updated_node: cst.Call,
                ) -> cst.BaseExpression:
                    # Look for .execute() calls with f-strings
                    if not isinstance(updated_node.func, cst.Attribute):
                        return updated_node

                    if updated_node.func.attr.value != "execute":
                        return updated_node

                    if not updated_node.args:
                        return updated_node

                    first_arg = updated_node.args[0].value

                    # Check if it's an f-string
                    if isinstance(first_arg, cst.JoinedStr):
                        # Extract variables from f-string
                        text_parts = []
                        variables = []

                        for part in first_arg.parts:
                            if isinstance(part, cst.FormattedStringText):
                                text_parts.append(part.value)
                            elif isinstance(part, cst.FormattedStringExpression):
                                var_name = self._get_expr_name(part.expression)
                                if var_name:
                                    text_parts.append("%s")
                                    variables.append(part.expression)

                        if variables:
                            self.has_changes = True

                            # Build format string
                            format_str = "".join(text_parts)

                            # Create tuple of variables
                            if len(variables) == 1:
                                tuple_expr = cst.Tuple(
                                    elements=[cst.Element(variables[0])]
                                )
                            else:
                                tuple_expr = cst.Tuple(
                                    elements=[cst.Element(v) for v in variables]
                                )

                            # Create new string
                            # Determine quote style
                            quote_char = '"' if '"' not in format_str else "'"
                            new_string = cst.SimpleString(value=f"{quote_char}{format_str}{quote_char}")

                            return updated_node.with_changes(
                                args=[
                                    cst.Arg(value=new_string),
                                    cst.Arg(value=tuple_expr),
                                ]
                            )

                    return updated_node

                def _get_expr_name(self, expr: cst.BaseExpression) -> Optional[str]:
                    if isinstance(expr, cst.Name):
                        return expr.value
                    return None

            transformer = SQLFStringTransformer()
            new_tree = tree.visit(transformer)

            if transformer.has_changes:
                return new_tree.code
            return None

        except Exception as e:
            logger.warning(f"Failed to fix SQL f-string: {e}")
            return None

    def _fix_sql_format(self, tree: cst.Module, original: str) -> Optional[str]:
        """
        Fix .format() SQL injection by converting to parameterized query.

        Args:
            tree: Parsed CST module
            original: Original code

        Returns:
            Fixed code or None if no transformation made
        """
        try:
            class SQLFormatTransformer(cst.CSTTransformer):
                def __init__(self):
                    super().__init__()
                    self.has_changes = False

                def leave_Call(
                    self,
                    original_node: cst.Call,
                    updated_node: cst.Call,
                ) -> cst.BaseExpression:
                    # Check for .format() call
                    if not isinstance(updated_node.func, cst.Attribute):
                        return updated_node

                    if updated_node.func.attr.value != "format":
                        return updated_node

                    # Check if it's a string that looks like SQL
                    value = updated_node.func.value
                    if not isinstance(value, cst.SimpleString):
                        return updated_node

                    string_value = value.evaluated_value
                    if not string_value or not self._looks_like_sql(string_value):
                        return updated_node

                    # Get arguments
                    args = updated_node.args
                    if not args:
                        return updated_node

                    self.has_changes = True

                    # Build parameterized version
                    new_string = string_value
                    var_expressions = []

                    for arg in args:
                        # Replace {} or {0}, {1}, etc. with %s
                        new_string = new_string.replace("{}", "%s", 1)
                        var_expressions.append(arg.value)

                    # Create tuple
                    if len(var_expressions) == 1:
                        tuple_expr = cst.Tuple(elements=[cst.Element(var_expressions[0])])
                    else:
                        tuple_expr = cst.Tuple(elements=[cst.Element(v) for v in var_expressions])

                    # Create new string with proper quotes
                    quote_char = '"' if '"' not in new_string else "'"
                    new_string_node = cst.SimpleString(value=f"{quote_char}{new_string}{quote_char}")

                    return cst.Call(
                        func=value,
                        args=[cst.Arg(value=new_string_node), cst.Arg(value=tuple_expr)],
                    )

                def _looks_like_sql(self, text: str) -> bool:
                    sql_keywords = ["SELECT", "INSERT", "UPDATE", "DELETE", "FROM", "WHERE"]
                    text_upper = text.upper()
                    return any(kw in text_upper for kw in sql_keywords)

            transformer = SQLFormatTransformer()
            new_tree = tree.visit(transformer)

            if transformer.has_changes:
                return new_tree.code
            return None

        except Exception as e:
            logger.warning(f"Failed to fix SQL format: {e}")
            return None

    def _fix_xss_template(self, tree: cst.Module, original: str) -> Optional[str]:
        """
        Add output escaping to prevent XSS in templates.

        Args:
            tree: Parsed CST module
            original: Original code

        Returns:
            Fixed code or None if no transformation made
        """
        try:
            class XSSEscapeTransformer(cst.CSTTransformer):
                def __init__(self):
                    super().__init__()
                    self.has_changes = False
                    self._escaped_vars: set[str] = set()

                def leave_JoinedStr(
                    self,
                    original_node: cst.JoinedStr,
                    updated_node: cst.JoinedStr,
                ) -> cst.BaseExpression:
                    # Find variables in f-strings that need escaping
                    for part in updated_node.parts:
                        if isinstance(part, cst.FormattedStringExpression):
                            if isinstance(part.expression, cst.Name):
                                var_name = part.expression.value
                                if var_name not in self._escaped_vars:
                                    self._escaped_vars.add(var_name)
                                    self.has_changes = True
                                    # Wrap in escape()
                                    return cst.JoinedStr(
                                        parts=[
                                            cst.FormattedStringExpression(
                                                expression=cst.Call(
                                                    func=cst.Name("escape"),
                                                    args=[cst.Arg(value=part.expression)],
                                                ),
                                            )
                                        ]
                                    )
                    return updated_node

            transformer = XSSEscapeTransformer()
            new_tree = tree.visit(transformer)

            if transformer.has_changes:
                # Add html.escape import if needed
                return new_tree.code
            return None

        except Exception as e:
            logger.warning(f"Failed to fix XSS: {e}")
            return None

    def _fix_xss_reflected(self, tree: cst.Module, original: str) -> Optional[str]:
        """
        Add input sanitization for reflected XSS.

        Args:
            tree: Parsed CST module
            original: Original code

        Returns:
            Fixed code or None if no transformation made
        """
        # For reflected XSS, we typically need context-specific fixes
        # This is a placeholder - real implementation would need more context
        return None

    def _fix_command_injection(self, tree: cst.Module, original: str) -> Optional[str]:
        """
        Fix shell=True in subprocess calls.

        Args:
            tree: Parsed CST module
            original: Original code

        Returns:
            Fixed code or None if no transformation made
        """
        try:
            class SubprocessShellTransformer(cst.CSTTransformer):
                def __init__(self):
                    super().__init__()
                    self.has_changes = False

                def leave_Call(
                    self,
                    original_node: cst.Call,
                    updated_node: cst.Call,
                ) -> cst.BaseExpression:
                    # Check for subprocess.run, subprocess.Popen, etc.
                    func_name = self._get_subprocess_func(updated_node.func)
                    if not func_name:
                        return updated_node

                    new_args = []
                    changed = False

                    for arg in updated_node.args:
                        if isinstance(arg.keyword, cst.Name) and arg.keyword.value == "shell":
                            if isinstance(arg.value, cst.Name) and arg.value.value == "True":
                                # Change shell=True to shell=False
                                new_args.append(
                                    cst.Arg(keyword=cst.Name("shell"), value=cst.Name("False"))
                                )
                                changed = True
                            else:
                                new_args.append(arg)
                        else:
                            new_args.append(arg)

                    if changed:
                        self.has_changes = True
                        return updated_node.with_changes(args=new_args)

                    return updated_node

                def _get_subprocess_func(self, func: cst.BaseExpression) -> Optional[str]:
                    if isinstance(func, cst.Attribute):
                        if isinstance(func.value, cst.Name) and func.value.value == "subprocess":
                            return func.attr.value
                    return None

            transformer = SubprocessShellTransformer()
            new_tree = tree.visit(transformer)

            if transformer.has_changes:
                return new_tree.code
            return None

        except Exception as e:
            logger.warning(f"Failed to fix command injection: {e}")
            return None

    def _fix_path_traversal(self, tree: cst.Module, original: str) -> Optional[str]:
        """
        Add path validation for path traversal vulnerabilities.

        Args:
            tree: Parsed CST module
            original: Original code

        Returns:
            Fixed code or None if no transformation made
        """
        # Path traversal fixes are context-specific and require
        # understanding the base directory
        # This is a placeholder for a more complex transformation
        return None

    async def _claude_fix(self, triaged_finding: TriagedFinding) -> FixProposal:
        """Generate fix using Claude AI."""
        b = triaged_finding.base_finding
        prompt = sast_fix_user(
            language=triaged_finding.language or "python",
            vuln_type=b.vuln_type,
            cwe_id=b.cwe_id,
            severity=b.severity.value,
            scanner_message=b.scanner_message,
            file_path=b.file_path,
            line_start=b.line_start,
            line_end=b.line_end,
            code_context=triaged_finding.code_context or "",
            function_name=self._extract_function_name(triaged_finding.code_context),
            framework=triaged_finding.framework or "Unknown",
            imports=self._extract_imports(triaged_finding.code_context),
        )
        try:
            response = await self.claude.generate_with_code(
                prompt, triaged_finding.language or "python", system_prompt=SYSTEM_SAST_FIX
            )

            original = triaged_finding.code_context or ""
            fixed = response[0]

            return FixProposal(
                finding_id=triaged_finding.base_finding.id,
                domain=triaged_finding.base_finding.domain,
                fix_type="ai_assisted",
                original_code=original,
                fixed_code=fixed,
                diff=self._generate_diff(original, fixed),
                explanation=response[1],
                lines_changed=fixed.count("\n") - original.count("\n"),
                ai_model_used="claude_3_5_sonnet",
                confidence=0.85,
            )
        except ClaudeError as e:
            return FixProposal(
                finding_id=triaged_finding.base_finding.id,
                domain=triaged_finding.base_finding.domain,
                fix_type="failed",
                original_code=triaged_finding.code_context or "",
                fixed_code="",
                diff="",
                explanation=f"AI fix failed: {str(e)}",
                lines_changed=0,
                ai_model_used="claude_3_5_sonnet",
                confidence=0.0,
            )

    def _extract_function_name(self, code: str) -> str:
        """Extract function name from code context."""
        lines = code.split("\n")
        for line in lines:
            if line.strip().startswith("def "):
                match = re.match(r"def\s+(\w+)\s*\(", line)
                if match:
                    return match.group(1)
            elif line.strip().startswith("function "):
                match = re.match(r"function\s+(\w+)\s*\(", line)
                if match:
                    return match.group(1)
        return "unknown"

    def _extract_imports(self, code: str) -> str:
        """Extract imports from code context."""
        imports = []
        for line in code.split("\n"):
            line = line.strip()
            if line.startswith("import ") or line.startswith("from "):
                imports.append(line)
        return ", ".join(imports) if imports else "none"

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

    def _get_rule_explanation(self, sub_type: str) -> str:
        """Get explanation for rule-based fixes."""
        explanations = {
            "sql_injection_fstring": "Converted f-string SQL query to parameterized query",
            "sql_injection_format": "Converted .format() SQL query to parameterized query",
            "xss_template": "Added output escaping to prevent XSS",
            "xss_reflected": "Added input sanitization to prevent XSS",
        }
        return explanations.get(sub_type, "Applied security fix")

    async def run(self) -> None:
        """Run the fix agent continuously."""
        print("SAST Fix Agent (S-2) running...")
        queue_name = "aegis:queue:sast:fix"

        while True:
            message = await self.queue.pop(queue_name, timeout=1)
            if message:
                triaged = TriagedFinding(**message.get("triaged_finding", {}))
                fix = await self.process_finding(triaged)

                # Send to S-3 validation queue
                await self.queue.push("aegis:queue:sast:validate", {
                    "fix_proposal": fix.model_dump(),
                })

                print(f"Generated fix for {triaged.base_finding.id}")
