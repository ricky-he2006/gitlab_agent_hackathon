# Claude API client for Aegis

"""
Claude API client with circuit breaker, rate limiting, retry logic, and fallback.
Implements proper async patterns and structured logging.
"""

import asyncio
import logging
import time
from enum import Enum
from typing import Optional

import anthropic
from anthropic import APIError, APIStatusError

from aegis.config import claude_config, gemini_config
from aegis.exceptions import ClaudeError


logger = logging.getLogger(__name__)


class CircuitState(Enum):
    """Circuit breaker states."""
    CLOSED = "closed"       # Normal operation
    OPEN = "open"          # Failing, reject immediately
    HALF_OPEN = "half_open"  # Testing if recovered


class RateLimiter:
    """
    Token bucket rate limiter.
    """

    def __init__(self, rate: float = 10.0, burst: int = 20):
        """
        Initialize rate limiter.

        Args:
            rate: Requests per second
            burst: Maximum burst size
        """
        self.rate = rate
        self.burst = burst
        self.tokens = float(burst)
        self.last_update = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self) -> None:
        """Acquire a token, waiting if necessary."""
        async with self._lock:
            now = time.monotonic()
            # Refill tokens based on elapsed time
            elapsed = now - self.last_update
            self.tokens = min(self.burst, self.tokens + elapsed * self.rate)
            self.last_update = now

            if self.tokens < 1.0:
                # Wait for tokens to refill
                wait_time = (1.0 - self.tokens) / self.rate
                await asyncio.sleep(wait_time)
                self.tokens = 0.0
            else:
                self.tokens -= 1.0


class ClaudeClient:
    """
    Client for Claude API with circuit breaker, rate limiting, and fallback.

    Features:
    - Circuit breaker pattern for resilience
    - Token bucket rate limiting
    - Exponential backoff retries
    - Fallback to Gemini when Claude fails
    """

    def __init__(
        self,
        api_key: Optional[str] = None,
        model: Optional[str] = None,
        rate_limit: float = 10.0,
        max_retries: int = 3,
        initial_delay: float = 1.0,
        max_delay: float = 60.0,
    ):
        """
        Initialize the Claude client.

        Args:
            api_key: Claude API key
            model: Claude model to use
            rate_limit: Requests per second
            max_retries: Maximum retry attempts
            initial_delay: Initial backoff delay in seconds
            max_delay: Maximum backoff delay in seconds
        """
        self.api_key = api_key or claude_config.API_KEY
        self.model = model or claude_config.MODEL
        self.timeout = claude_config.TIMEOUT
        self.max_retries = max_retries
        self.initial_delay = initial_delay
        self.max_delay = max_delay

        if not self.api_key:
            raise ClaudeError("ANTHROPIC_API_KEY not configured")

        # Rate limiter
        self.rate_limiter = RateLimiter(rate=rate_limit)

        # Circuit breaker state
        self._circuit_state = CircuitState.CLOSED
        self._failure_count = 0
        self._success_count = 0
        self._last_failure_time: Optional[float] = None
        self._half_open_requests = 0
        self._max_failures = 5
        self._reset_timeout = 30.0  # Seconds before half-open

        # Fallback client (Gemini)
        self._fallback_available = bool(gemini_config.API_KEY)
        if self._fallback_available:
            logger.info("Gemini fallback configured")

        # Create async client
        self.client = anthropic.AsyncAnthropic(api_key=self.api_key)

        # Circuit breaker property for orchestrator access
        self._circuit_open = self._circuit_state == CircuitState.OPEN

    @property
    def circuit_state(self) -> CircuitState:
        """Get current circuit breaker state."""
        return self._circuit_state

    def _record_success(self) -> None:
        """Record a successful request."""
        self._success_count += 1
        if self._circuit_state == CircuitState.HALF_OPEN:
            self._half_open_requests += 1
            # Close circuit after successful half-open request
            if self._half_open_requests >= 2:
                self._circuit_state = CircuitState.CLOSED
                self._failure_count = 0
                self._half_open_requests = 0
                logger.info("Circuit breaker closed")
        elif self._circuit_state == CircuitState.CLOSED:
            # Gradually reduce failure count on success
            self._failure_count = max(0, self._failure_count - 1)

    def _record_failure(self) -> None:
        """Record a failed request."""
        self._failure_count += 1
        self._last_failure_time = time.monotonic()

        if self._circuit_state == CircuitState.CLOSED:
            if self._failure_count >= self._max_failures:
                self._circuit_state = CircuitState.OPEN
                logger.warning(f"Circuit breaker opened after {self._failure_count} failures")
        elif self._circuit_state == CircuitState.HALF_OPEN:
            # Immediate open on failure in half-open
            self._circuit_state = CircuitState.OPEN
            logger.warning("Circuit breaker reopened in half-open state")

    def _check_circuit_reset(self) -> None:
        """Check if circuit should transition from open to half-open."""
        if self._circuit_state == CircuitState.OPEN and self._last_failure_time:
            elapsed = time.monotonic() - self._last_failure_time
            if elapsed >= self._reset_timeout:
                self._circuit_state = CircuitState.HALF_OPEN
                self._half_open_requests = 0
                logger.info("Circuit breaker in half-open state")

    async def _sleep_with_jitter(self, delay: float) -> None:
        """Sleep with exponential backoff and jitter."""
        import random
        jitter = random.uniform(0.5, 1.5)
        actual_delay = min(delay * jitter, self.max_delay)
        await asyncio.sleep(actual_delay)

    async def _generate_with_retry(
        self,
        prompt: str,
        system_prompt: Optional[str],
        max_tokens: int,
        temperature: float,
    ) -> str:
        """
        Generate text with retry logic and circuit breaker.

        Args:
            prompt: User prompt
            system_prompt: System prompt
            max_tokens: Maximum tokens to generate
            temperature: Sampling temperature

        Returns:
            Generated text

        Raises:
            ClaudeError: If all retries fail
        """
        # Check circuit state
        self._check_circuit_reset()

        if self._circuit_state == CircuitState.OPEN:
            logger.warning("Circuit breaker open, using fallback")
            if self._fallback_available:
                return await self._generate_fallback(prompt, system_prompt, max_tokens)
            raise ClaudeError("Circuit breaker open and no fallback available")

        # Rate limit
        await self.rate_limiter.acquire()

        last_error: Optional[Exception] = None

        for attempt in range(self.max_retries + 1):
            try:
                message = await self.client.messages.create(
                    model=self.model,
                    max_tokens=max_tokens,
                    temperature=temperature,
                    system=system_prompt or "You are a helpful assistant.",
                    messages=[{"role": "user", "content": prompt}],
                    timeout=self.timeout,
                )

                # Record success
                self._record_success()

                text = message.content[0].text if message.content else ""
                return text

            except APIStatusError as e:
                last_error = e
                logger.warning(f"Claude API status error (attempt {attempt + 1}/{self.max_retries + 1}): {e.status_code} - {e.message}")

                # Don't retry on client errors (4xx)
                if 400 <= e.status_code < 500 and e.status_code != 429:
                    raise ClaudeError(f"Claude API error (status {e.status_code}): {e.message}")

                self._record_failure()

            except APIError as e:
                last_error = e
                logger.warning(f"Claude API error (attempt {attempt + 1}/{self.max_retries + 1}): {e.message}")
                self._record_failure()

            except Exception as e:
                last_error = e
                logger.error(f"Unexpected error (attempt {attempt + 1}/{self.max_retries + 1}): {e}")
                self._record_failure()

            # Backoff and retry (except for last attempt)
            if attempt < self.max_retries:
                delay = self.initial_delay * (2 ** attempt)
                await self._sleep_with_jitter(delay)

        # All retries exhausted
        logger.error(f"All {self.max_retries + 1} attempts failed")

        # Try fallback
        if self._fallback_available:
            logger.info("Attempting fallback to Gemini")
            try:
                return await self._generate_fallback(prompt, system_prompt, max_tokens)
            except Exception as fallback_error:
                logger.error(f"Fallback also failed: {fallback_error}")

        raise ClaudeError(f"All retries failed: {last_error}")

    async def _generate_fallback(
        self,
        prompt: str,
        system_prompt: Optional[str],
        max_tokens: int,
    ) -> str:
        """
        Generate using fallback model (Gemini).

        Args:
            prompt: User prompt
            system_prompt: System prompt
            max_tokens: Maximum tokens to generate

        Returns:
            Generated text
        """
        # This is a placeholder for Gemini integration
        # In production, implement actual Gemini API call
        logger.warning("Using Gemini fallback - implementation required")

        # For now, return a placeholder
        raise ClaudeError("Gemini fallback not yet implemented")

    async def generate(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        max_tokens: int = 4096,
        temperature: float = 0.1,
    ) -> str:
        """
        Generate text using Claude.

        Args:
            prompt: User prompt
            system_prompt: System prompt (optional)
            max_tokens: Maximum tokens to generate
            temperature: Sampling temperature

        Returns:
            Generated text

        Raises:
            ClaudeError: If generation fails
        """
        return await self._generate_with_retry(prompt, system_prompt, max_tokens, temperature)

    async def generate_with_code(
        self,
        prompt: str,
        language: str,
        system_prompt: Optional[str] = None,
    ) -> tuple[str, str]:
        """
        Generate code and explanation.

        Args:
            prompt: User prompt
            language: Programming language
            system_prompt: System prompt (optional)

        Returns:
            (code, explanation) tuple

        Raises:
            ClaudeError: If generation fails
        """
        full_prompt = f"""{prompt}

IMPORTANT: Your response must have exactly two sections:

1. CODE BLOCK - The complete fixed code:
```{language}
<your code here>
```

2. EXPLANATION - A one-sentence explanation of what was changed:
EXPLANATION: <explanation>
"""
        response = await self.generate(full_prompt, system_prompt, max_tokens=2048)

        # Parse code block
        code = ""
        explanation = ""
        lines = response.split("\n")

        in_code_block = False
        code_lines = []

        for line in lines:
            if line.startswith(f"```{language}"):
                in_code_block = True
                continue
            elif line.startswith("```"):
                in_code_block = False
                continue

            if in_code_block:
                code_lines.append(line)
            elif line.startswith("EXPLANATION:"):
                explanation = line.replace("EXPLANATION:", "").strip()

        code = "\n".join(code_lines).strip()
        return code, explanation

    async def close(self) -> None:
        """Close the Claude client."""
        await self.client.close()
        logger.info("Claude client closed")
