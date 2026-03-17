# Learning Agent (LRN)

"""
The Learning Agent records all decisions, updates confidence models, extracts
customization patterns, and generates weekly reports.
"""

from typing import Optional

from aegis.models import (
    DecisionRecord,
    MROutcome,
    ValidatedFix,
    DecisionEvent,
)
from aegis.database import LearningDatabase
from aegis.queue import RedisQueue


class LearningAgent:
    """Learning Agent - LRN"""

    def __init__(self, db_client=None, redis_client=None):
        self.db = db_client or LearningDatabase()
        self.redis = redis_client
        self.queue = RedisQueue(self.redis) if self.redis else None

    async def record_decision(self, decision: DecisionRecord) -> None:
        """Record a decision event."""
        await self.db.record_decision(decision)

        # Update confidence model
        await self._update_confidence_model(decision)

        # Extract customization pattern
        if decision.event_type == DecisionEvent.CUSTOMISE:
            await self._extract_customization_pattern(decision)

    async def record_mr_outcome(self, outcome: MROutcome) -> None:
        """Record an MR outcome."""
        await self.db.record_mr_outcome(outcome)

        # Update confidence based on outcome
        await self._update_confidence_from_mr(outcome)

    async def _update_confidence_model(self, decision: DecisionRecord) -> None:
        """Update confidence scores based on decision."""
        # APPROVED_NO_CHANGES: increment confidence
        if decision.event_type == DecisionEvent.APPROVE and not decision.modification_diff:
            await self.db.update_pattern_confidence(
                decision.domain.value,
                decision.fix_id,
                None,
                None,
                "rule",
                0.02,
            )

        # APPROVED_WITH_MODIFICATION: increment slightly
        elif decision.event_type == DecisionEvent.APPROVE:
            await self.db.update_pattern_confidence(
                decision.domain.value,
                decision.fix_id,
                None,
                None,
                "rule",
                0.005,
            )

        # REJECTED: decrement confidence
        elif decision.event_type == DecisionEvent.REJECT:
            await self.db.update_pattern_confidence(
                decision.domain.value,
                decision.fix_id,
                None,
                None,
                "rule",
                -0.05,
            )

    async def _extract_customization_pattern(self, decision: DecisionRecord) -> None:
        """Extract a customization pattern from modified fix."""
        # In real implementation, analyze the modification diff
        # and store as a pattern for future fixes
        print(f"Extracted customization pattern from {decision.fix_id}")

    async def _update_confidence_from_mr(self, outcome: MROutcome) -> None:
        """Update confidence based on MR outcome."""
        if outcome.result.value == "merged":
            # Fixes that were merged are more reliable
            for fix_id in outcome.fix_ids:
                await self.db.update_pattern_confidence(
                    "sast",  # Would use actual domain
                    fix_id,
                    None,
                    None,
                    "rule",
                    0.01,
                )
        elif outcome.result.value == "closed":
            # Abandoned fixes reduce confidence
            for fix_id in outcome.fix_ids:
                await self.db.update_pattern_confidence(
                    "sast",
                    fix_id,
                    None,
                    None,
                    "rule",
                    -0.08,
                )

    async def generate_weekly_report(self, week_start: str, week_end: str) -> dict:
        """Generate a weekly learning report."""
        # Query decision records
        decisions = await self._get_decisions(week_start, week_end)

        # Calculate metrics
        total_findings = len(decisions)
        approved = sum(1 for d in decisions if d.event_type == DecisionEvent.APPROVE)
        rejected = sum(1 for d in decisions if d.event_type == DecisionEvent.REJECT)
        customised = sum(1 for d in decisions if d.event_type == DecisionEvent.CUSTOMISE)

        # Calculate time saved (simplified)
        avg_decision_time = 300.0  # 5 minutes
        total_time_saved = total_findings * avg_decision_time

        return {
            "week_start": week_start,
            "week_end": week_end,
            "total_findings": total_findings,
            "approved": approved,
            "rejected": rejected,
            "customised": customised,
            "approval_rate": approved / total_findings if total_findings > 0 else 0,
            "time_saved_seconds": total_time_saved,
            "top_vulnerabilities": self._get_top_vulnerabilities(decisions),
            "fix_accuracy_trend": self._calculate_accuracy_trend(decisions),
            "energy_usage": {
                "rule_based": self._count_rule_based(decisions),
                "ai_assisted": self._count_ai_assisted(decisions),
            },
        }

    async def _get_decisions(self, week_start: str, week_end: str) -> list:
        """Get decisions within date range."""
        # In real implementation, query database
        return []

    def _get_top_vulnerabilities(self, decisions: list) -> list:
        """Get top vulnerability types by count."""
        # In real implementation, aggregate by vuln_type
        return []

    def _calculate_accuracy_trend(self, decisions: list) -> dict:
        """Calculate fix accuracy trend."""
        # In real implementation, calculate over time
        return {"daily": []}

    def _count_rule_based(self, decisions: list) -> int:
        """Count rule-based fix applications."""
        return sum(1 for d in decisions if "rule" in str(d.fix_id).lower())

    def _count_ai_assisted(self, decisions: list) -> int:
        """Count AI-assisted fix applications."""
        return sum(1 for d in decisions if "claude" in str(d.fix_id).lower())

    async def generate_report(self, week_start: str, week_end: str) -> dict:
        """Generate and return a weekly report."""
        return await self.generate_weekly_report(week_start, week_end)

    async def run(self) -> None:
        """Run the learning agent."""
        print("Learning Agent (LRN) running...")
        queue_name = "aegis:queue:learning"

        while True:
            message = await self.queue.pop(queue_name, timeout=1)
            if message:
                event_type = message.get("event_type")

                if event_type == "decision":
                    decision = DecisionRecord(**message.get("data", {}))
                    await self.record_decision(decision)
                elif event_type == "mr_outcome":
                    outcome = MROutcome(**message.get("data", {}))
                    await self.record_mr_outcome(outcome)

                print(f"Processed learning event: {event_type}")
