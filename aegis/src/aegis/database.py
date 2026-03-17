# PostgreSQL database client for Aegis learning DB

"""
PostgreSQL client with connection pooling, proper resource management, and structured logging.
Implements repository pattern for decision records and learning data.
"""

import asyncio
import logging
from contextlib import asynccontextmanager
from typing import Optional, AsyncGenerator

import asyncpg
from asyncpg import Pool, Connection, PoolConnectionProxy

from aegis.config import postgres_config
from aegis.exceptions import DatabaseError
from aegis.models import DecisionRecord, MROutcome


logger = logging.getLogger(__name__)


class LearningDatabase:
    """
    PostgreSQL client for the learning database with connection pooling.

    Implements proper async context manager support for resource management.
    """

    def __init__(
        self,
        dsn: Optional[str] = None,
        min_size: int = 5,
        max_size: int = 20,
        max_queries: int = 50,
        max_inactive_connection_lifetime: float = 300.0,
    ):
        """
        Initialize the database client.

        Args:
            dsn: PostgreSQL connection string
            min_size: Minimum pool size
            max_size: Maximum pool size
            max_queries: Max queries per connection before recycling
            max_inactive_connection_lifetime: Seconds before inactive connection closed
        """
        self.dsn = dsn or postgres_config.get_url()
        self.min_size = min_size
        self.max_size = max_size
        self.max_queries = max_queries
        self.max_inactive_connection_lifetime = max_inactive_connection_lifetime

        self._pool: Optional[Pool] = None
        self._initialized = False

    @property
    def is_connected(self) -> bool:
        """Check if database pool is connected."""
        return self._pool is not None and not self._pool.closed

    async def connect(self) -> None:
        """
        Initialize the connection pool.

        Raises:
            DatabaseError: If connection fails
        """
        if self.is_connected:
            logger.warning("Database already connected")
            return

        try:
            self._pool = await asyncpg.create_pool(
                dsn=self.dsn,
                min_size=self.min_size,
                max_size=self.max_size,
                max_queries=self.max_queries,
                max_inactive_connection_lifetime=self.max_inactive_connection_lifetime,
            )

            # Initialize schema
            async with self._pool.acquire() as conn:
                await self._ensure_schema(conn)

            self._initialized = True
            logger.info(
                "Database pool initialized",
                extra={"min_size": self.min_size, "max_size": self.max_size}
            )

        except Exception as e:
            logger.error(f"Failed to initialize database pool: {e}")
            raise DatabaseError(f"Failed to connect to database: {e}")

    async def _ensure_schema(self, conn: Connection) -> None:
        """
        Create database schema if it doesn't exist.

        Args:
            conn: Active database connection
        """
        try:
            # Decision records table
            await conn.execute("""
                CREATE TABLE IF NOT EXISTS decision_records (
                    id SERIAL PRIMARY KEY,
                    fix_id TEXT NOT NULL,
                    domain TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    timestamp TIMESTAMPTZ NOT NULL,
                    user TEXT NOT NULL,
                    time_to_decision REAL,
                    modification_diff TEXT,
                    rejection_reason TEXT,
                    approved_by TEXT,
                    created_at TIMESTAMPTZ DEFAULT NOW()
                )
            """)

            # MR outcomes table
            await conn.execute("""
                CREATE TABLE IF NOT EXISTS mr_outcomes (
                    id SERIAL PRIMARY KEY,
                    fix_ids TEXT[] NOT NULL,
                    result TEXT NOT NULL,
                    timestamp TIMESTAMPTZ NOT NULL,
                    close_reason TEXT,
                    created_at TIMESTAMPTZ DEFAULT NOW()
                )
            """)

            # Confidence patterns table
            await conn.execute("""
                CREATE TABLE IF NOT EXISTS confidence_patterns (
                    id SERIAL PRIMARY KEY,
                    domain TEXT NOT NULL,
                    cwe_id TEXT,
                    vuln_type TEXT NOT NULL,
                    language TEXT,
                    framework TEXT,
                    fix_type TEXT NOT NULL,
                    pattern_hash TEXT NOT NULL,
                    confidence REAL NOT NULL DEFAULT 0.5,
                    approved_count INTEGER NOT NULL DEFAULT 0,
                    rejected_count INTEGER NOT NULL DEFAULT 0,
                    modified_count INTEGER NOT NULL DEFAULT 0,
                    last_updated TIMESTAMPTZ DEFAULT NOW(),
                    UNIQUE(domain, cwe_id, vuln_type, language, framework, fix_type, pattern_hash)
                )
            """)

            # Escalation records table
            await conn.execute("""
                CREATE TABLE IF NOT EXISTS escalation_records (
                    id SERIAL PRIMARY KEY,
                    finding_id TEXT NOT NULL,
                    trigger_reason TEXT NOT NULL,
                    tier INTEGER NOT NULL,
                    email_sent BOOLEAN NOT NULL DEFAULT FALSE,
                    email_timestamp TIMESTAMPTZ,
                    issue_created BOOLEAN NOT NULL DEFAULT FALSE,
                    issue_iid TEXT,
                    created_at TIMESTAMPTZ DEFAULT NOW()
                )
            """)

            logger.info("Database schema verified")

        except Exception as e:
            logger.error(f"Failed to ensure database schema: {e}")
            raise DatabaseError(f"Failed to create schema: {e}")

    async def close(self) -> None:
        """
        Close the database pool and all connections.

        Safely called even if not connected.
        """
        if self._pool is not None and not self._pool.closed:
            logger.info("Closing database pool")
            await self._pool.close()
            self._pool = None
            self._initialized = False

    async def __aenter__(self) -> "LearningDatabase":
        """Async context manager entry."""
        await self.connect()
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        """Async context manager exit."""
        await self.close()

    @asynccontextmanager
    async def connection(self) -> AsyncGenerator[Connection, None]:
        """
        Acquire a connection from the pool.

        Usage:
            async with db.connection() as conn:
                await conn.execute("SELECT * FROM table")

        Yields:
            Database connection

        Raises:
            DatabaseError: If not connected
        """
        if not self.is_connected:
            raise DatabaseError("Database not connected, call connect() first")

        async with self._pool.acquire() as conn:
            yield conn

    async def record_decision(self, record: DecisionRecord) -> int:
        """
        Record a decision event.

        Args:
            record: Decision record to store

        Returns:
            ID of inserted record
        """
        try:
            async with self.connection() as conn:
                query = """
                    INSERT INTO decision_records (
                        fix_id, domain, event_type, timestamp, user,
                        time_to_decision, modification_diff, rejection_reason, approved_by
                    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
                    RETURNING id
                """
                row = await conn.fetchrow(
                    query,
                    record.fix_id,
                    record.domain.value,
                    record.event_type.value,
                    record.timestamp,
                    record.user,
                    record.time_to_decision,
                    record.modification_diff,
                    record.rejection_reason,
                    record.approved_by,
                )
                logger.debug(f"Recorded decision: {row['id']}")
                return row["id"]

        except Exception as e:
            logger.error(f"Failed to record decision: {e}")
            raise DatabaseError(f"Failed to record decision: {e}")

    async def record_mr_outcome(self, outcome: MROutcome) -> int:
        """
        Record an MR outcome.

        Args:
            outcome: MR outcome to store

        Returns:
            ID of inserted record
        """
        try:
            async with self.connection() as conn:
                query = """
                    INSERT INTO mr_outcomes (fix_ids, result, timestamp, close_reason)
                    VALUES ($1, $2, $3, $4)
                    RETURNING id
                """
                row = await conn.fetchrow(
                    query,
                    outcome.fix_ids,
                    outcome.result.value,
                    outcome.timestamp,
                    outcome.close_reason,
                )
                logger.debug(f"Recorded MR outcome: {row['id']}")
                return row["id"]

        except Exception as e:
            logger.error(f"Failed to record MR outcome: {e}")
            raise DatabaseError(f"Failed to record MR outcome: {e}")

    async def get_pattern_confidence(
        self,
        domain: str,
        vuln_type: str,
        language: Optional[str] = None,
        framework: Optional[str] = None,
    ) -> float:
        """
        Get confidence for a pattern.

        Args:
            domain: Domain name
            vuln_type: Vulnerability type
            language: Optional programming language
            framework: Optional framework

        Returns:
            Confidence score (0.0-1.0), default 0.5 if not found
        """
        try:
            async with self.connection() as conn:
                query = """
                    SELECT confidence FROM confidence_patterns
                    WHERE domain = $1 AND vuln_type = $2
                    AND ($3 IS NULL OR language = $3)
                    AND ($4 IS NULL OR framework = $4)
                    ORDER BY last_updated DESC
                    LIMIT 1
                """
                row = await conn.fetchrow(query, domain, vuln_type, language, framework)
                return row["confidence"] if row else 0.5

        except Exception as e:
            logger.error(f"Failed to get pattern confidence: {e}")
            return 0.5  # Default on error

    async def update_pattern_confidence(
        self,
        domain: str,
        vuln_type: str,
        language: Optional[str],
        framework: Optional[str],
        fix_type: str,
        increment: float,
    ) -> None:
        """
        Update confidence for a pattern.

        Args:
            domain: Domain name
            vuln_type: Vulnerability type
            language: Programming language
            framework: Framework
            fix_type: Type of fix
            increment: Confidence increment value
        """
        try:
            async with self.connection() as conn:
                query = """
                    INSERT INTO confidence_patterns (
                        domain, vuln_type, language, framework, fix_type,
                        pattern_hash, confidence, cwe_id
                    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                    ON CONFLICT (domain, cwe_id, vuln_type, language, framework, fix_type, pattern_hash)
                    DO UPDATE SET
                        confidence = confidence + $7,
                        last_updated = NOW()
                """
                pattern_hash = f"{domain}:{vuln_type}:{language or 'all'}:{framework or 'all'}"
                await conn.execute(
                    query,
                    domain,
                    vuln_type,
                    language,
                    framework,
                    fix_type,
                    pattern_hash,
                    increment,
                    None,  # cwe_id
                )
                logger.debug(f"Updated pattern confidence for {pattern_hash}")

        except Exception as e:
            logger.error(f"Failed to update pattern confidence: {e}")
            raise DatabaseError(f"Failed to update pattern confidence: {e}")

    async def record_escalation(
        self,
        finding_id: str,
        trigger_reason: str,
        tier: int,
    ) -> int:
        """
        Record an escalation event.

        Args:
            finding_id: Finding identifier
            trigger_reason: Reason for escalation
            tier: Escalation tier

        Returns:
            ID of inserted record
        """
        try:
            async with self.connection() as conn:
                query = """
                    INSERT INTO escalation_records (finding_id, trigger_reason, tier)
                    VALUES ($1, $2, $3)
                    RETURNING id
                """
                row = await conn.fetchrow(query, finding_id, trigger_reason, tier)
                logger.debug(f"Recorded escalation: {row['id']}")
                return row["id"]

        except Exception as e:
            logger.error(f"Failed to record escalation: {e}")
            raise DatabaseError(f"Failed to record escalation: {e}")

    async def get_decision_history(
        self,
        fix_id: Optional[str] = None,
        limit: int = 100,
    ) -> list[dict]:
        """
        Get decision history, optionally filtered by fix_id.

        Args:
            fix_id: Optional fix ID to filter by
            limit: Maximum number of records to return

        Returns:
            List of decision records
        """
        try:
            async with self.connection() as conn:
                if fix_id:
                    query = """
                        SELECT * FROM decision_records
                        WHERE fix_id = $1
                        ORDER BY timestamp DESC
                        LIMIT $2
                    """
                    rows = await conn.fetch(query, fix_id, limit)
                else:
                    query = """
                        SELECT * FROM decision_records
                        ORDER BY timestamp DESC
                        LIMIT $1
                    """
                    rows = await conn.fetch(query, limit)

                return [dict(row) for row in rows]

        except Exception as e:
            logger.error(f"Failed to get decision history: {e}")
            return []

    async def get_pattern_statistics(self) -> dict:
        """
        Get statistics about confidence patterns.

        Returns:
            Dictionary with pattern statistics
        """
        try:
            async with self.connection() as conn:
                # Get total patterns
                total = await conn.fetchval("SELECT COUNT(*) FROM confidence_patterns")

                # Get average confidence
                avg_conf = await conn.fetchval("SELECT AVG(confidence) FROM confidence_patterns")

                # Get approval rate
                total_approvals = await conn.fetchval("SELECT SUM(approved_count) FROM confidence_patterns")
                total_rejections = await conn.fetchval("SELECT SUM(rejected_count) FROM confidence_patterns")

                return {
                    "total_patterns": total,
                    "average_confidence": avg_conf or 0.5,
                    "total_approvals": total_approvals or 0,
                    "total_rejections": total_rejections or 0,
                    "approval_rate": (
                        total_approvals / (total_approvals + total_rejections) if (total_approvals + total_rejections) > 0 else 0.0
                    ),
                }

        except Exception as e:
            logger.error(f"Failed to get pattern statistics: {e}")
            return {
                "total_patterns": 0,
                "average_confidence": 0.5,
                "total_approvals": 0,
                "total_rejections": 0,
                "approval_rate": 0.0,
            }
