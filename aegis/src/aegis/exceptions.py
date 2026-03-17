# Base exception classes for Aegis agent system


class AegisError(Exception):
    """Base exception for Aegis agent errors."""
    pass


class AgentError(AegisError):
    """Error in agent execution."""
    def __init__(self, message: str, agent_id: str):
        self.agent_id = agent_id
        super().__init__(f"[{agent_id}] {message}")


class ScannerError(AegisError):
    """Error from external scanner."""
    pass


class ClaudeError(AegisError):
    """Error from Claude API."""
    pass


class GitLabError(AegisError):
    """Error from GitLab API."""
    pass


class ValidationFailed(AegisError):
    """Fix validation failed."""
    pass


class TokenVerificationError(AegisError):
    """Approval token verification failed."""
    pass


class RepositoryError(AegisError):
    """Error accessing or modifying repository."""
    pass


class QueueError(AegisError):
    """Error accessing message queue."""
    pass


class DatabaseError(AegisError):
    """Error accessing database."""
    pass


class GCPError(AegisError):
    """Error from Google Cloud Platform API."""
    pass
