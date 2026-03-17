"""
Claude Risk Assessor for Aegis Auto-Fix System

Provides second opinion for borderline cases using Claude API.
Only overrides to auto-apply if Claude says safe AND is >98% confident.
"""

import logging
import json
from dataclasses import dataclass
from typing import Dict, Any, Optional

from anthropic import AsyncAnthropic

from aegis.models import (
    ProposedFix,
    DecisionResult,
    FixStatus,
    MIN_CLAUDE_OVERRIDE_CONFIDENCE,
)

logger = logging.getLogger(__name__)


@dataclass
class RiskAssessment:
    """Result of Claude's risk assessment"""
    safe_to_auto_apply: bool
    confidence: float
    reasoning: str
    concerns: list[str]
    recommendations: list[str]


class ClaudeRiskAssessor:
    """
    Second opinion provider for borderline auto-fix cases.

    Uses Claude to provide additional risk assessment for fixes that
    are close to meeting auto-apply criteria but have minor concerns.
    """

    def __init__(self, api_key: str, model: str = "claude-opus-4-6"):
        self.client = AsyncAnthropic(api_key=api_key)
        self.model = model
        self.logger = logging.getLogger(self.__class__.__name__)

    async def assess_fix(self, fix: ProposedFix, decision: DecisionResult) -> RiskAssessment:
        """
        Get Claude's second opinion on a borderline fix.

        Returns RiskAssessment with safety determination and confidence.
        """
        self.logger.info(f"Requesting second opinion for fix {fix.fix_id}")

        prompt = self._build_assessment_prompt(fix, decision)

        try:
            response = await self.client.messages.create(
                model=self.model,
                max_tokens=2000,
                temperature=0.0,  # Deterministic for safety decisions
                system=self._get_system_prompt(),
                messages=[
                    {"role": "user", "content": prompt}
                ]
            )

            assessment = self._parse_response(response.content[0].text)
            self.logger.info(
                f"Claude assessment for {fix.fix_id}: "
                f"safe={assessment.safe_to_auto_apply}, "
                f"confidence={assessment.confidence:.2%}"
            )

            return assessment

        except Exception as e:
            self.logger.error(f"Claude API error for fix {fix.fix_id}: {e}")
            # On error, default to unsafe
            return RiskAssessment(
                safe_to_auto_apply=False,
                confidence=0.0,
                reasoning=f"Error during assessment: {str(e)}",
                concerns=["Assessment failed"],
                recommendations=["Require human review due to assessment error"]
            )

    def _get_system_prompt(self) -> str:
        """System prompt for risk assessment"""
        return """You are a security expert AI acting as a second opinion reviewer for an automated security fix system called Aegis.

Your job is to evaluate whether a borderline security fix should be auto-applied or require human review.

CONTEXT:
- The fix has already been evaluated by a rule-based system and narrowly missed auto-apply criteria
- You are the final safety gate before auto-application
- When in doubt, ALWAYS recommend human review
- False negatives (unnecessary review) are far better than false positives (auto-applying a bad fix)

EVALUATION CRITERIA:
1. Code correctness - Is the fix technically correct?
2. Security impact - Could this fix introduce new vulnerabilities?
3. Side effects - Could this break functionality?
4. Context awareness - Does the fix make sense in this specific context?

OUTPUT FORMAT:
You MUST respond with a JSON object containing:
{
    "safe_to_auto_apply": boolean,
    "confidence": float (0.0 to 1.0),
    "reasoning": "detailed explanation of your assessment",
    "concerns": ["list of any concerns"],
    "recommendations": ["list of recommendations"]
}

IMPORTANT:
- Only recommend auto-apply if you are >98% confident
- If confidence is below 98%, recommend human review
- Be conservative - security is paramount
"""

    def _build_assessment_prompt(self, fix: ProposedFix, decision: DecisionResult) -> str:
        """Build the assessment prompt for Claude"""

        # Build criteria that failed
        failed_criteria = "\n".join([
            f"- {name}: {met}"
            for name, met in decision.criteria_met.items()
            if not met
        ])

        # Build validation warnings if any
        warnings = "\n".join(fix.validation_warnings) if fix.validation_warnings else "None"

        return f"""Please assess this security fix for auto-application.

## FINDING DETAILS
- Finding ID: {fix.finding.finding_id}
- Domain: {fix.finding.domain.value}
- CWE: {fix.finding.cwe_id or "N/A"}
- Severity: {fix.finding.severity}
- Risk Score: {fix.finding.risk_score}
- File: {fix.finding.file_path}:{fix.finding.line_number}
- Function: {fix.finding.function_name or "N/A"}
- Branch: {fix.finding.branch}

## PROPOSED FIX
- Fix ID: {fix.fix_id}
- Source: {fix.source.value}
- Confidence Score: {fix.confidence_score:.2%}
- Lines Changed: {fix.lines_changed}
- Validation Status: {fix.validation_status.value}
- Validation Warnings: {warnings}

## ORIGINAL CODE
```
{fix.original_code}
```

## FIXED CODE
```
{fix.fixed_code}
```

## FIX EXPLANATION
{fix.explanation}

## CRITERIA THAT FAILED
{failed_criteria}

## ASSESSMENT TASK
1. Analyze the original vulnerability and the proposed fix
2. Evaluate if the fix correctly addresses the security issue
3. Check for any potential side effects or new vulnerabilities
4. Consider the context (file path, function, domain)
5. Determine if this is safe to auto-apply

Remember: Only approve for auto-apply if you are >98% confident. When in doubt, recommend human review.

Respond with the JSON format specified in your instructions."""

    def _parse_response(self, response_text: str) -> RiskAssessment:
        """Parse Claude's response into RiskAssessment"""
        try:
            # Extract JSON from response (handle markdown code blocks)
            json_str = response_text
            if "```json" in response_text:
                json_str = response_text.split("```json")[1].split("```")[0].strip()
            elif "```" in response_text:
                json_str = response_text.split("```")[1].split("```")[0].strip()

            data = json.loads(json_str)

            return RiskAssessment(
                safe_to_auto_apply=bool(data.get("safe_to_auto_apply", False)),
                confidence=float(data.get("confidence", 0.0)),
                reasoning=str(data.get("reasoning", "No reasoning provided")),
                concerns=list(data.get("concerns", [])),
                recommendations=list(data.get("recommendations", []))
            )

        except (json.JSONDecodeError, KeyError, ValueError) as e:
            self.logger.error(f"Failed to parse Claude response: {e}")
            # If parsing fails, default to unsafe
            return RiskAssessment(
                safe_to_auto_apply=False,
                confidence=0.0,
                reasoning=f"Failed to parse assessment: {response_text[:500]}",
                concerns=["Response parsing failed"],
                recommendations=["Require human review due to parsing error"]
            )

    async def evaluate_borderline_decision(
        self,
        fix: ProposedFix,
        decision: DecisionResult
    ) -> DecisionResult:
        """
        Evaluate a borderline decision with Claude's second opinion.

        Only overrides to auto-apply if Claude is >98% confident.
        """
        assessment = await self.assess_fix(fix, decision)

        # Only override if Claude says safe AND is >98% confident
        if assessment.safe_to_auto_apply and assessment.confidence >= MIN_CLAUDE_OVERRIDE_CONFIDENCE:
            self.logger.info(
                f"Claude override approved for {fix.fix_id}: "
                f"confidence={assessment.confidence:.2%}"
            )
            return DecisionResult(
                fix_id=fix.fix_id,
                status=FixStatus.AUTO_APPLIED,
                decision_reason=f"Claude second opinion approved: {assessment.reasoning}",
                criteria_met=decision.criteria_met,
                criteria_failed=decision.criteria_failed,
                claude_second_opinion={
                    "safe_to_auto_apply": assessment.safe_to_auto_apply,
                    "confidence": assessment.confidence,
                    "reasoning": assessment.reasoning,
                    "concerns": assessment.concerns,
                    "recommendations": assessment.recommendations,
                }
            )
        else:
            self.logger.info(
                f"Claude override denied for {fix.fix_id}: "
                f"safe={assessment.safe_to_auto_apply}, "
                f"confidence={assessment.confidence:.2%}"
            )
            return DecisionResult(
                fix_id=fix.fix_id,
                status=FixStatus.HUMAN_REVIEW,
                decision_reason=f"Claude second opinion: {assessment.reasoning}",
                criteria_met=decision.criteria_met,
                criteria_failed=decision.criteria_failed + ["claude_second_opinion"],
                claude_second_opinion={
                    "safe_to_auto_apply": assessment.safe_to_auto_apply,
                    "confidence": assessment.confidence,
                    "reasoning": assessment.reasoning,
                    "concerns": assessment.concerns,
                    "recommendations": assessment.recommendations,
                }
            )
