# Aegis Auto-Fix Decision System - Claude Instructions

## Project Overview

Aegis is an AI-powered security remediation platform that integrates with GitLab CI/CD. It uses a sophisticated decision engine to determine whether security fixes can be auto-applied or require human review.

## Architecture

```
aegis/
├── __init__.py           # Package initialization
├── models.py             # Data models and enums
├── decision_engine.py    # Core decision logic
├── claude_assessor.py    # Second opinion for borderline cases
├── gitlab_client.py      # GitLab API integration
├── pipeline_controller.py # Orchestrates the full flow
└── api.py                # FastAPI application
```

## Key Design Principles

1. **Safety First**: Default to human review whenever there's any doubt
2. **No AI Auto-Apply**: Only rule-based transforms can auto-apply
3. **Conservative**: False negatives (unnecessary review) are better than false positives
4. **Audit Trail**: All decisions logged with full criteria evaluation

## Auto-Apply Criteria (ALL must be true)

- Confidence >= 95%
- Risk score < 7.0
- Lines changed <= 10
- Fix source is RULE_BASED (not AI)
- Validation PASS with zero warnings
- Does NOT touch sensitive files (auth, login, token, etc.)
- CWE in safe list: CWE-89, CWE-79, CWE-798, CWE-327, CWE-1004, CWE-614
- NOT a DAST finding
- NOT IaC destroy/recreate
- NOT major version dependency bump
- NOT high blast radius secret on protected branch

## Development Commands

```bash
# Run locally
uvicorn aegis.api:app --reload

# Run with Docker
docker-compose up -d

# Run tests
pytest

# Run with coverage
pytest --cov=aegis --cov-report=html

# Format code
black aegis/ tests/
ruff check --fix aegis/ tests/

# Type check
mypy aegis/
```

## Environment Variables

- `GITLAB_URL` - GitLab instance URL
- `GITLAB_TOKEN` - GitLab API token
- `ANTHROPIC_API_KEY` - Anthropic API key
- `REDIS_URL` - Redis connection URL
- `CLAUDE_MODEL` - Claude model (default: claude-opus-4-6)
- `AEGIS_STRICT_MODE` - Strict decision mode (default: true)

## API Endpoints

- `GET /health` - Health check
- `POST /process` - Process security findings
- `POST /webhook/gitlab` - GitLab webhook handler
- `POST /command` - Handle approval commands
- `GET /status/{fix_id}` - Get fix status
- `GET /criteria` - Get auto-apply criteria

## Common Tasks

### Adding a new CWE to the safe list

Edit `aegis/models.py`:
```python
SAFE_AUTO_FIX_CWES: Set[str] = {
    "CWE-89",
    "CWE-79",
    # ... add new CWE here
}
```

### Adding a new sensitive keyword

Edit `aegis/models.py`:
```python
SENSITIVE_KEYWORDS: Set[str] = {
    "auth", "login",
    # ... add new keyword here
}
```

### Modifying decision criteria

Edit `aegis/decision_engine.py` and update the relevant `_check_*` method.

### Adding a new command

Edit `aegis/pipeline_controller.py` in `handle_approval_command()` method.

## Testing

Always add tests for new criteria in `tests/test_decision_engine.py`.

## Deployment

Google Cloud Run:
```bash
gcloud builds submit --config cloudbuild.yaml
```

## Important Notes

- Never allow AI-generated fixes to auto-apply
- Always validate fixes before applying
- Log all decisions for audit purposes
- When in doubt, require human review
