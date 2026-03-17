# Redis-based queue and state store implementations

"""
Redis queue implementation with TTL, idempotency support, and dead-letter queue.
Implements proper message processing with retry logic.
"""

import hashlib
import json
import logging
import time
from typing import Optional

import asyncio
import redis.asyncio as redis

logger = logging.getLogger(__name__)


class RedisQueue:
    """
    Redis-based message queue with TTL, idempotency, and dead-letter queue support.

    Features:
    - Message TTL to prevent stale messages
    - Idempotency keys to prevent duplicate processing
    - Dead-letter queue for failed messages
    - Retry count tracking
    """

    DEFAULT_TTL = 3600  # 1 hour
    DEFAULT_MAX_RETRIES = 3
    PROCESSING_PREFIX = "aegis:processing:"
    DEAD_LETTER_QUEUE = "aegis:queue:dead"
    IDEMPOTENCY_SET_PREFIX = "aegis:idempotency:"

    def __init__(
        self,
        redis_client: redis.Redis,
        default_ttl: int = DEFAULT_TTL,
        max_retries: int = DEFAULT_MAX_RETRIES,
    ):
        """
        Initialize the Redis queue.

        Args:
            redis_client: Redis client instance
            default_ttl: Default message TTL in seconds
            max_retries: Maximum retry attempts before dead-letter
        """
        self.redis = redis_client
        self.default_ttl = default_ttl
        self.max_retries = max_retries

    async def push(
        self,
        queue_name: str,
        message: dict,
        ttl: Optional[int] = None,
        idempotency_key: Optional[str] = None,
    ) -> bool:
        """
        Push a message to a queue with optional TTL and idempotency.

        Args:
            queue_name: Name of the queue
            message: Message to push
            ttl: TTL in seconds (uses default if not specified)
            idempotency_key: Optional key to prevent duplicates

        Returns:
            True if message was pushed, False if duplicate rejected
        """
        # Check idempotency if key provided
        if idempotency_key:
            if not await self._check_idempotency(queue_name, idempotency_key):
                logger.debug(f"Duplicate message rejected: {idempotency_key}")
                return False

        # Add metadata to message
        enriched_message = self._enrich_message(message, idempotency_key)

        # Push to queue
        await self.redis.rpush(queue_name, json.dumps(enriched_message))

        # Set queue TTL (applies to the list itself via periodic cleanup)
        if ttl:
            await self.redis.expire(queue_name, ttl)

        logger.debug(f"Message pushed to {queue_name}")
        return True

    async def pop(
        self,
        queue_name: str,
        timeout: int = 0,
        auto_ack: bool = True,
    ) -> Optional[dict]:
        """
        Pop a message from a queue.

        Args:
            queue_name: Name of the queue
            timeout: Blocking timeout in seconds (0 = non-blocking)
            auto_ack: If False, caller must call acknowledge()

        Returns:
            Message dict or None if queue empty
        """
        if timeout > 0:
            result = await self.redis.blpop(queue_name, timeout=timeout)
        else:
            result = await self.redis.lpop(queue_name)
            if result:
                result = (queue_name, result)

        if not result:
            return None

        _, message_data = result
        message = json.loads(message_data)

        # Track processing if not auto-ack
        if not auto_ack and message.get("idempotency_key"):
            processing_key = f"{self.PROCESSING_PREFIX}{message['idempotency_key']}"
            await self.redis.setex(
                processing_key,
                self.default_ttl,
                json.dumps({"queue": queue_name, "started_at": time.time()}),
            )

        return message

    async def acknowledge(self, idempotency_key: str) -> None:
        """
        Acknowledge successful processing of a message.

        Args:
            idempotency_key: Key of the processed message
        """
        # Remove from processing set
        processing_key = f"{self.PROCESSING_PREFIX}{idempotency_key}"
        await self.redis.delete(processing_key)

        # Keep idempotency set active briefly to prevent replays
        idempotency_set = f"{self.IDEMPOTENCY_SET_PREFIX}{idempotency_key[:8]}"
        await self.redis.sadd(idempotency_set, idempotency_key)
        await self.redis.expire(idempotency_set, 3600)  # 1 hour

    async def _check_idempotency(self, queue_name: str, idempotency_key: str) -> bool:
        """
        Check if message is a duplicate.

        Args:
            queue_name: Name of the queue
            idempotency_key: Key to check

        Returns:
            True if message is new, False if duplicate
        """
        idempotency_set = f"{self.IDEMPOTENCY_SET_PREFIX}{idempotency_key[:8]}"
        exists = await self.redis.sismember(idempotency_set, idempotency_key)

        if exists:
            return False

        # Add to set
        await self.redis.sadd(idempotency_set, idempotency_key)
        await self.redis.expire(idempotency_set, self.default_ttl)

        return True

    def _enrich_message(self, message: dict, idempotency_key: Optional[str]) -> dict:
        """
        Add metadata to message.

        Args:
            message: Original message
            idempotency_key: Optional idempotency key

        Returns:
            Enriched message with metadata
        """
        # Generate idempotency key if not provided
        if not idempotency_key:
            idempotency_key = self._generate_idempotency_key(message)

        message["_idempotency_key"] = idempotency_key
        message["_timestamp"] = time.time()
        message["_retry_count"] = 0

        return message

    def _generate_idempotency_key(self, message: dict) -> str:
        """
        Generate idempotency key from message content.

        Args:
            message: Message to generate key for

        Returns:
            Unique idempotency key
        """
        # Use hash of relevant message content
        content = json.dumps(message, sort_keys=True)
        return hashlib.sha256(content.encode()).hexdigest()[:16]

    async def retry_if_needed(
        self,
        message: dict,
        queue_name: str,
        error: str,
    ) -> bool:
        """
        Retry a failed message or send to dead-letter queue.

        Args:
            message: Failed message
            queue_name: Original queue name
            error: Error message

        Returns:
            True if message was retried, False if sent to dead-letter
        """
        retry_count = message.get("_retry_count", 0) + 1

        if retry_count >= self.max_retries:
            # Send to dead-letter queue
            dead_message = {
                **message,
                "_error": error,
                "_failed_at": time.time(),
                "_retry_count": retry_count,
            }
            await self.redis.rpush(self.DEAD_LETTER_QUEUE, json.dumps(dead_message))
            logger.warning(
                f"Message sent to dead-letter queue after {retry_count} retries: {message.get('idempotency_key')}"
            )
            return False

        # Re-queue with backoff
        backoff = min(30 * (2 ** retry_count), 300)  # Max 5 minutes
        await asyncio.sleep(backoff)

        message["_retry_count"] = retry_count
        message["_last_error"] = error

        await self.redis.rpush(queue_name, json.dumps(message))
        logger.info(f"Message re-queued (attempt {retry_count}/{self.max_retries})")
        return True

    async def size(self, queue_name: str) -> int:
        """
        Get the size of a queue.

        Args:
            queue_name: Name of the queue

        Returns:
            Number of messages in queue
        """
        return await self.redis.llen(queue_name)

    async def exists(self, queue_name: str) -> bool:
        """
        Check if a queue exists.

        Args:
            queue_name: Name of the queue

        Returns:
            True if queue exists
        """
        return await self.redis.exists(queue_name) > 0

    async def delete(self, queue_name: str) -> None:
        """
        Delete a queue.

        Args:
            queue_name: Name of the queue to delete
        """
        await self.redis.delete(queue_name)
        logger.info(f"Queue deleted: {queue_name}")

    async def get_dead_letter_count(self) -> int:
        """
        Get the number of messages in the dead-letter queue.

        Returns:
            Number of dead-letter messages
        """
        return await self.redis.llen(self.DEAD_LETTER_QUEUE)

    async def peek_dead_letter(self, count: int = 10) -> list[dict]:
        """
        Peek at messages in the dead-letter queue.

        Args:
            count: Number of messages to peek

        Returns:
            List of dead-letter messages
        """
        items = await self.redis.lrange(self.DEAD_LETTER_QUEUE, 0, count - 1)
        return [json.loads(item) for item in items]

    async def close(self) -> None:
        """Close the Redis connection."""
        await self.redis.close()


class RedisStateStore:
    """
    Redis-based state store with TTL and versioning support.
    """

    def __init__(self, redis_client: redis.Redis, default_ttl: int = 86400):
        """
        Initialize the state store.

        Args:
            redis_client: Redis client instance
            default_ttl: Default TTL in seconds (default 24h)
        """
        self.redis = redis_client
        self.default_ttl = default_ttl

    async def get(self, key: str) -> Optional[dict]:
        """
        Get a value by key.

        Args:
            key: State key

        Returns:
            Value dict or None if not found
        """
        value = await self.redis.get(key)
        if value:
            return json.loads(value)
        return None

    async def set(
        self,
        key: str,
        value: dict,
        ttl: Optional[int] = None,
        version: Optional[int] = None,
    ) -> None:
        """
        Set a value with optional TTL and version.

        Args:
            key: State key
            value: Value to store
            ttl: TTL in seconds (uses default if not specified)
            version: Optional version number for optimistic locking
        """
        stored_value = value.copy()
        if version is not None:
            stored_value["_version"] = version

        ttl_to_use = ttl if ttl is not None else self.default_ttl
        await self.redis.setex(key, ttl_to_use, json.dumps(stored_value))

    async def update(
        self,
        key: str,
        updates: dict,
        expected_version: Optional[int] = None,
    ) -> bool:
        """
        Update a value with optional version check.

        Args:
            key: State key
            updates: Fields to update
            expected_version: Expected version for optimistic locking

        Returns:
            True if update succeeded, False if version mismatch
        """
        current = await self.get(key)
        if current is None:
            return False

        if expected_version is not None:
            current_version = current.get("_version", 0)
            if current_version != expected_version:
                logger.warning(
                    f"Version mismatch for key {key}: expected {expected_version}, got {current_version}"
                )
                return False

        # Update and increment version
        current.update(updates)
        current["_version"] = current.get("_version", 0) + 1
        current["_updated_at"] = time.time()

        await self.redis.setex(
            key,
            self.default_ttl,
            json.dumps(current),
        )
        return True

    async def delete(self, key: str) -> None:
        """
        Delete a key.

        Args:
            key: State key to delete
        """
        await self.redis.delete(key)
        logger.debug(f"State deleted: {key}")

    async def exists(self, key: str) -> bool:
        """
        Check if a key exists.

        Args:
            key: State key

        Returns:
            True if key exists
        """
        return bool(await self.redis.exists(key))

    async def get_many(self, *keys: str) -> dict[str, Optional[dict]]:
        """
        Get multiple values at once.

        Args:
            keys: Keys to fetch

        Returns:
            Dictionary mapping keys to values (or None if not found)
        """
        values = await self.redis.mget(keys)
        result = {}
        for key, value in zip(keys, values):
            if value:
                result[key] = json.loads(value)
            else:
                result[key] = None
        return result

    async def close(self) -> None:
        """Close the Redis connection."""
        await self.redis.close()
