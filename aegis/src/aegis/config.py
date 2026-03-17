# Configuration for Aegis agent system

"""
Configuration management for Aegis agents.
"""

import os
from pathlib import Path
from typing import Optional

from dotenv import load_dotenv

# Load environment variables
load_dotenv()


class GitLabConfig:
    """GitLab API configuration."""
    URL: str = os.getenv("GITLAB_URL", "https://gitlab.com")
    TOKEN: str = os.getenv("GITLAB_TOKEN")
    API_VERSION: str = os.getenv("GITLAB_API_VERSION", "4")

    @classmethod
    def validate(cls) -> bool:
        """Validate GitLab configuration is complete."""
        return bool(cls.URL and cls.TOKEN)


class ClaudeConfig:
    """Claude API configuration."""
    API_KEY: str = os.getenv("ANTHROPIC_API_KEY")
    MODEL: str = os.getenv("CLAUDE_MODEL", "claude-3-5-sonnet-20240620")
    TIMEOUT: int = int(os.getenv("CLAUDE_TIMEOUT", "30"))

    @classmethod
    def validate(cls) -> bool:
        """Validate Claude configuration is complete."""
        return bool(cls.API_KEY)


class GeminiConfig:
    """Gemini API configuration (fallback for Claude)."""
    API_KEY: str = os.getenv("GEMINI_API_KEY")
    MODEL: str = os.getenv("GEMINI_MODEL", "gemini-1.5-pro")
    TIMEOUT: int = int(os.getenv("GEMINI_TIMEOUT", "30"))

    @classmethod
    def validate(cls) -> bool:
        """Validate Gemini configuration is complete."""
        return bool(cls.API_KEY)


class RedisConfig:
    """Redis configuration for message queues and state."""
    HOST: str = os.getenv("REDIS_HOST", "localhost")
    PORT: int = int(os.getenv("REDIS_PORT", "6379"))
    DB: int = int(os.getenv("REDIS_DB", "0"))
    PASSWORD: Optional[str] = os.getenv("REDIS_PASSWORD")

    @classmethod
    def get_url(cls) -> str:
        """Get Redis connection URL."""
        if cls.PASSWORD:
            return f"redis://:{cls.PASSWORD}@{cls.HOST}:{cls.PORT}/{cls.DB}"
        return f"redis://{cls.HOST}:{cls.PORT}/{cls.DB}"


class PostgreSQLConfig:
    """PostgreSQL configuration for learning DB."""
    HOST: str = os.getenv("POSTGRES_HOST", "localhost")
    PORT: int = int(os.getenv("POSTGRES_PORT", "5432"))
    DATABASE: str = os.getenv("POSTGRES_DB", "aegis")
    USER: str = os.getenv("POSTGRES_USER", "aegis")
    PASSWORD: Optional[str] = os.getenv("POSTGRES_PASSWORD")

    @classmethod
    def get_url(cls) -> str:
        """Get PostgreSQL connection URL."""
        if cls.PASSWORD:
            return f"postgresql://{cls.USER}:{cls.PASSWORD}@{cls.HOST}:{cls.PORT}/{cls.DATABASE}"
        return f"postgresql://{cls.USER}@{cls.HOST}:{cls.PORT}/{cls.DATABASE}"


class SendGridConfig:
    """SendGrid email configuration."""
    API_KEY: str = os.getenv("SENDGRID_API_KEY")
    FROM_EMAIL: str = os.getenv("SENDGRID_FROM_EMAIL", "security@aegis.local")
    TO_EMAILS: str = os.getenv("SENDGRID_TO_EMAILS", "")

    @classmethod
    def get_to_emails(cls) -> list[str]:
        """Get list of recipient emails."""
        if cls.TO_EMAILS:
            return [email.strip() for email in cls.TO_EMAILS.split(",")]
        return []


class GCPConfig:
    """Google Cloud Platform configuration."""
    PROJECT_ID: str = os.getenv("GCP_PROJECT_ID")
    CREDENTIALS_PATH: str = os.getenv("GCP_CREDENTIALS_PATH")
    ARTIFACTS_BUCKET: str = os.getenv("GCP_ARTIFACTS_BUCKET")

    @classmethod
    def validate(cls) -> bool:
        """Validate GCP configuration is complete."""
        return bool(cls.PROJECT_ID and cls.ARTIFACTS_BUCKET)


class AegisConfig:
    """Aegis system-wide configuration."""
    # Approval token secret key
    TOKEN_SECRET: str = os.getenv("AEGIS_TOKEN_SECRET", "dev-secret-change-in-production")

    # Branch naming
    BRANCH_PREFIX: str = os.getenv("AEGIS_BRANCH_PREFIX", "aegis-fixes")

    # Commit message
    CO_AUTHOR: str = os.getenv("AEGIS_CO_AUTHOR", "Aegis <aegis@gitlab>")

    # Validation thresholds
    MAX_LINES_CHANGED: int = int(os.getenv("AEGIS_MAX_LINES_CHANGED", "30"))
    VALIDATION_TIMEOUT: int = int(os.getenv("AEGIS_VALIDATION_TIMEOUT", "120"))

    # Debug
    DEBUG: bool = os.getenv("AEGIS_DEBUG", "false").lower() == "true"


# Configuration instances
gitlab_config = GitLabConfig()
claude_config = ClaudeConfig()
gemini_config = GeminiConfig()
redis_config = RedisConfig()
postgres_config = PostgreSQLConfig()
sendgrid_config = SendGridConfig()
gcp_config = GCPConfig()
aegis_config = AegisConfig()

# Validate critical configuration
_critical_configs = [
    ("GitLab", gitlab_config),
    ("Claude", claude_config),
    ("Redis", redis_config),
    ("PostgreSQL", postgres_config),
    ("GCP", gcp_config),
]


def validate_all_configs() -> list[str]:
    """Validate all configurations, return list of missing config issues."""
    issues = []
    for name, config in _critical_configs:
        if hasattr(config, "validate") and not config.validate():
            issues.append(f"{name} configuration is incomplete")
    return issues
