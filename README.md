# Aegis Auto-Fix Decision System

AI-powered security remediation platform with intelligent auto-fix decision engine for GitLab CI/CD.

## Overview

Aegis is a security remediation platform that integrates with GitLab CI/CD to automatically fix security vulnerabilities. It uses a sophisticated decision engine to determine whether fixes can be auto-applied or require human review.

### Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        AEGIS PLATFORM                           │
├─────────────────────────────────────────────────────────────────┤
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────┐             │
│  │   SAST      │  │   DAST      │  │    SCA      │             │
│  │   Agents    │  │   Agents    │  │   Agents    │             │
│  └──────┬──────┘  └──────┬──────┘  └──────┬──────┘             │
│         │                │                │                       │
│  ┌──────┴────────────────┴────────────────┴──────┐               │
│  │           TRIAGE → FIX → VALIDATE            │               │
│  └──────────────────┬───────────────────────────┘               │
│                     │                                          │
│         ┌───────────▼────────────┐                           │
│         │   DECISION ENGINE        │                           │
│         │  - Confidence check      │                           │
│         │  - Risk assessment       │                           │
│         │  - CWE allowlist         │                           │
│         │  - Sensitive file check  │                           │
│         └───────────┬────────────┘                           │
│                     │                                          │
│         ┌───────────▼────────────┐                           │
│         │  CLAUDE RISK ASSESSOR    │                           │
│         │  (Second opinion for      │                           │
│         │   borderline cases)      │                           │
│         └───────────┬────────────┘                           │
│                     │                                          │
│     ┌───────────────┼───────────────┐                       │
│     │               │               │                       │
│ ┌───▼───┐    ┌─────▼─────┐   ┌─────▼─────┐                 │
│ │ AUTO  │    │  HUMAN    │   │  MANUAL   │                 │
│ │ APPLY │    │  REVIEW   │   │  GUIDE    │                 │
│ └───┬───┘    └─────┬─────┘   └─────┬─────┘                 │
│     │              │               │                       │
│     ▼              ▼               ▼                       │
│  Create MR    Post comment    Post guide                  │
│  Auto-merge   /aegis approve  Developer fix               │
└─────────────────────────────────────────────────────────────────┘
```

## Auto-Apply Criteria

For a fix to be auto-applied, **ALL** of the following must be true:

| Criterion | Requirement |
|-----------|-------------|
| **Confidence** | ≥ 95% |
| **Risk Score** | < 7.0 (not critical) |
| **Lines Changed** | ≤ 10 |
| **Fix Source** | Rule-based transform (not AI) |
| **Validation** | PASS with zero warnings |
| **Sensitive Files** | Does NOT touch auth, login, token, session, permission, role, password, payment, billing, admin, encrypt, oauth, jwt |
| **CWE** | In safe list: CWE-89, CWE-79, CWE-798, CWE-327, CWE-1004, CWE-614 |
| **DAST** | NOT a DAST finding |
| **IaC** | Does NOT cause resource destroy/recreate |
| **Dependencies** | NOT a major version bump |
| **Secrets** | NOT a high blast radius secret on protected branch |

## Installation

### Prerequisites

- Python 3.11+
- Redis 7+
- PostgreSQL 15+
- GitLab account with API access
- Anthropic API key

### Local Development

```bash
# Clone the repository
git clone https://gitlab.com/your-org/aegis.git
cd aegis

# Create virtual environment
python -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Set environment variables
export GITLAB_URL=https://gitlab.com
export GITLAB_TOKEN=your_gitlab_token
export ANTHROPIC_API_KEY=your_anthropic_key
export REDIS_URL=redis://localhost:6379

# Run with Docker Compose
docker-compose up -d

# Or run directly
uvicorn aegis.api:app --reload
```

### Google Cloud Run Deployment

```bash
# Set up Google Cloud project
gcloud config set project YOUR_PROJECT_ID

# Create secrets
gcloud secrets create aegis-gitlab-token --data-file=- <<< "your_gitlab_token"
gcloud secrets create aegis-anthropic-key --data-file=- <<< "your_anthropic_key"

# Deploy
gcloud builds submit --config cloudbuild.yaml
```

## API Usage

### Process Security Findings

```bash
curl -X POST http://localhost:8080/process \
  -H "Content-Type: application/json" \
  -d '{
    "gitlab_context": {
      "project_id": 12345678,
      "project_path": "my-org/my-project",
      "default_branch": "main",
      "current_branch": "feature-branch",
      "current_commit": "abc123def456"
    },
    "findings": [
      {
        "finding_id": "SAST-001",
        "domain": "sast",
        "cwe_id": "CWE-89",
        "severity": "high",
        "risk_score": 6.5,
        "file_path": "src/db.py",
        "line_number": 42,
        "description": "SQL injection vulnerability",
        "snippet": "cursor.execute(f'SELECT * FROM users WHERE id = {user_id}')",
        "branch": "feature-branch",
        "commit_sha": "abc123def456"
      }
    ]
  }'
```

### Response

```json
{
  "results": [
    {
      "finding_id": "SAST-001",
      "fix_id": "fix-SAST-001-001",
      "status": "AUTO_APPLIED",
      "mr_iid": 42,
      "branch_name": "aegis/auto-fix-fix-SAST-0"
    }
  ],
  "summary": {
    "total": 1,
    "auto_applied": 1,
    "human_review": 0,
    "manual_required": 0,
    "failed": 0
  }
}
```

## GitLab CI/CD Integration

Add to your `.gitlab-ci.yml`:

```yaml
include:
  - remote: 'https://raw.githubusercontent.com/your-org/aegis/main/examples/gitlab-ci-example.yml'
```

Or manually integrate the `aegis-process` job from `examples/gitlab-ci-example.yml`.

## Commands

Developers can use these commands in MR comments:

| Command | Description |
|---------|-------------|
| `/aegis approve <fix_id>` | Approve and merge a proposed fix |
| `/aegis reject <fix_id> [reason]` | Reject a proposed fix |
| `/aegis resolved <finding_id>` | Mark a manual finding as resolved |

## Configuration

Environment variables:

| Variable | Description | Default |
|----------|-------------|---------|
| `GITLAB_URL` | GitLab instance URL | `https://gitlab.com` |
| `GITLAB_TOKEN` | GitLab API token | Required |
| `ANTHROPIC_API_KEY` | Anthropic API key | Required |
| `REDIS_URL` | Redis connection URL | `redis://localhost:6379` |
| `CLAUDE_MODEL` | Claude model for second opinion | `claude-opus-4-6` |
| `AEGIS_STRICT_MODE` | Strict decision mode | `true` |

## Architecture Components

### DecisionEngine

Evaluates fixes against auto-apply criteria. Located in `aegis/decision_engine.py`.

Key methods:
- `evaluate_fix()` - Evaluate a single fix
- `batch_evaluate()` - Evaluate multiple fixes

### ClaudeRiskAssessor

Provides second opinion for borderline cases. Located in `aegis/claude_assessor.py`.

Key methods:
- `assess_fix()` - Get Claude's risk assessment
- `evaluate_borderline_decision()` - Override decision with Claude's opinion

### PipelineController

Orchestrates the full pipeline. Located in `aegis/pipeline_controller.py`.

Key methods:
- `process_findings()` - Process multiple findings
- `handle_approval_command()` - Handle MR comment commands

### GitLabClient

GitLab API integration. Located in `aegis/gitlab_client.py`.

Key methods:
- `apply_fix_and_create_mr()` - Apply fix and create MR
- `post_human_review_comment()` - Request human review
- `post_manual_remediation_guide()` - Post developer guide

## Testing

```bash
# Run tests
pytest

# Run with coverage
pytest --cov=aegis --cov-report=html

# Run specific test
pytest tests/test_decision_engine.py -v
```

## Security Considerations

1. **Default to human review** - When in doubt, require human approval
2. **No AI-generated auto-apply** - Only rule-based transforms can auto-apply
3. **Sensitive file protection** - Auth, crypto, payment code always requires review
4. **Claude second opinion** - Borderline cases get expert AI review
5. **Audit trail** - All decisions logged with full criteria evaluation

## License

MIT License - See LICENSE file

## Support

For issues and feature requests, please use the GitLab issue tracker.
