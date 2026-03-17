"""
FastAPI Application for Aegis Auto-Fix System

Provides webhooks and API endpoints for GitLab CI/CD integration.
"""

import logging
import os
from contextlib import asynccontextmanager
from typing import List, Optional

import redis.asyncio as redis
from fastapi import FastAPI, HTTPException, Depends, BackgroundTasks
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from aegis.models import (
    SecurityFinding,
    DomainCluster,
    GitLabContext,
    FixStatus,
)
from aegis.gitlab_client import GitLabClient
from aegis.claude_assessor import ClaudeRiskAssessor
from aegis.pipeline_controller import PipelineController, PipelineResult

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger(__name__)


# Configuration from environment
class Config:
    GITLAB_URL = os.getenv("GITLAB_URL", "https://gitlab.com")
    GITLAB_TOKEN = os.getenv("GITLAB_TOKEN", "")
    ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY", "")
    REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379")
    CLAUDE_MODEL = os.getenv("CLAUDE_MODEL", "claude-opus-4-6")
    STRICT_MODE = os.getenv("AEGIS_STRICT_MODE", "true").lower() == "true"


# Global clients
redis_client: Optional[redis.Redis] = None
gitlab_client: Optional[GitLabClient] = None
claude_assessor: Optional[ClaudeRiskAssessor] = None
pipeline_controller: Optional[PipelineController] = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Manage application lifecycle"""
    global redis_client, gitlab_client, claude_assessor, pipeline_controller

    # Startup
    logger.info("Starting Aegis Auto-Fix System")

    # Initialize Redis
    redis_client = redis.from_url(Config.REDIS_URL, decode_responses=True)

    # Initialize GitLab client
    if Config.GITLAB_TOKEN:
        gitlab_client = GitLabClient(Config.GITLAB_URL, Config.GITLAB_TOKEN)
    else:
        logger.warning("GITLAB_TOKEN not set - GitLab operations will fail")

    # Initialize Claude assessor
    if Config.ANTHROPIC_API_KEY:
        claude_assessor = ClaudeRiskAssessor(
            api_key=Config.ANTHROPIC_API_KEY,
            model=Config.CLAUDE_MODEL
        )
    else:
        logger.warning("ANTHROPIC_API_KEY not set - second opinion unavailable")

    # Initialize pipeline controller
    if gitlab_client:
        pipeline_controller = PipelineController(
            gitlab_client=gitlab_client,
            claude_assessor=claude_assessor,
            redis_client=redis_client,
            strict_mode=Config.STRICT_MODE,
        )

    yield

    # Shutdown
    logger.info("Shutting down Aegis Auto-Fix System")
    if redis_client:
        await redis_client.close()


app = FastAPI(
    title="Aegis Auto-Fix Decision System",
    description="AI-powered security remediation platform with auto-fix decision engine",
    version="1.0.0",
    lifespan=lifespan,
)


# Pydantic models for API
class FindingInput(BaseModel):
    finding_id: str
    domain: str = Field(..., description="sast, dast, sca, secrets, or iac")
    cwe_id: Optional[str] = None
    severity: str = Field(..., description="critical, high, medium, or low")
    risk_score: float = Field(..., ge=0.0, le=10.0)
    file_path: str
    line_number: int
    function_name: Optional[str] = None
    description: str
    snippet: str
    branch: str
    commit_sha: str
    blast_radius: str = "low"


class GitLabContextInput(BaseModel):
    project_id: int
    project_path: str
    default_branch: str
    current_branch: str
    current_commit: str
    mr_iid: Optional[int] = None
    pipeline_id: Optional[int] = None


class ProcessRequest(BaseModel):
    findings: List[FindingInput]
    gitlab_context: GitLabContextInput


class ProcessResponse(BaseModel):
    results: List[dict]
    summary: dict


class WebhookPayload(BaseModel):
    object_kind: str
    project: Optional[dict] = None
    object_attributes: Optional[dict] = None
    merge_request: Optional[dict] = None


class CommandRequest(BaseModel):
    project_id: int
    mr_iid: int
    command: str = Field(..., description="approve, reject, or resolved")
    fix_id: str
    user: str
    reason: Optional[str] = None


def convert_finding(input_finding: FindingInput) -> SecurityFinding:
    """Convert API input to internal model"""
    domain_map = {
        "sast": DomainCluster.SAST,
        "dast": DomainCluster.DAST,
        "sca": DomainCluster.SCA,
        "secrets": DomainCluster.SECRETS,
        "iac": DomainCluster.IAC,
    }

    return SecurityFinding(
        finding_id=input_finding.finding_id,
        domain=domain_map.get(input_finding.domain.lower(), DomainCluster.SAST),
        cwe_id=input_finding.cwe_id,
        severity=input_finding.severity,
        risk_score=input_finding.risk_score,
        file_path=input_finding.file_path,
        line_number=input_finding.line_number,
        function_name=input_finding.function_name,
        description=input_finding.description,
        snippet=input_finding.snippet,
        branch=input_finding.branch,
        commit_sha=input_finding.commit_sha,
        blast_radius=input_finding.blast_radius,
    )


def convert_gitlab_context(input_ctx: GitLabContextInput) -> GitLabContext:
    """Convert API input to internal model"""
    return GitLabContext(
        project_id=input_ctx.project_id,
        project_path=input_ctx.project_path,
        default_branch=input_ctx.default_branch,
        current_branch=input_ctx.current_branch,
        current_commit=input_ctx.current_commit,
        mr_iid=input_ctx.mr_iid,
        pipeline_id=input_ctx.pipeline_id,
    )


@app.get("/health")
async def health_check():
    """Health check endpoint"""
    return {
        "status": "healthy",
        "version": "1.0.0",
        "services": {
            "redis": redis_client is not None,
            "gitlab": gitlab_client is not None,
            "claude": claude_assessor is not None,
        }
    }


@app.post("/process", response_model=ProcessResponse)
async def process_findings(request: ProcessRequest, background_tasks: BackgroundTasks):
    """
    Process security findings through the auto-fix pipeline.

    This is the main API endpoint for submitting findings from CI/CD pipelines.
    """
    if not pipeline_controller:
        raise HTTPException(status_code=503, detail="Pipeline controller not initialized")

    # Convert input models
    findings = [convert_finding(f) for f in request.findings]
    gitlab_context = convert_gitlab_context(request.gitlab_context)

    logger.info(f"Processing {len(findings)} findings for project {gitlab_context.project_path}")

    # Process findings
    results = await pipeline_controller.process_findings(findings, gitlab_context)

    # Build response
    result_dicts = []
    summary = {
        "total": len(results),
        "auto_applied": 0,
        "human_review": 0,
        "manual_required": 0,
        "failed": 0,
    }

    for result in results:
        result_dicts.append({
            "finding_id": result.finding_id,
            "fix_id": result.fix_id,
            "status": result.status.name,
            "mr_iid": result.mr_iid,
            "branch_name": result.branch_name,
            "error": result.error,
        })

        if result.status == FixStatus.AUTO_APPLIED:
            summary["auto_applied"] += 1
        elif result.status == FixStatus.HUMAN_REVIEW:
            summary["human_review"] += 1
        elif result.status == FixStatus.MANUAL_REQUIRED:
            summary["manual_required"] += 1
        elif result.status == FixStatus.FAILED:
            summary["failed"] += 1

    return ProcessResponse(results=result_dicts, summary=summary)


@app.post("/webhook/gitlab")
async def gitlab_webhook(payload: WebhookPayload):
    """
    Handle GitLab webhooks.

    Supports:
    - merge_request events (for comment commands)
    - pipeline events (for triggering analysis)
    """
    if not pipeline_controller:
        raise HTTPException(status_code=503, detail="Pipeline controller not initialized")

    if payload.object_kind == "merge_request":
        # Handle MR events - check for comments with commands
        mr_data = payload.object_attributes or {}
        project_data = payload.project or {}

        # This would parse MR comments for /aegis commands
        # For now, just acknowledge
        return {"status": "received", "type": "merge_request"}

    elif payload.object_kind == "pipeline":
        # Handle pipeline events
        return {"status": "received", "type": "pipeline"}

    return {"status": "ignored", "type": payload.object_kind}


@app.post("/command")
async def handle_command(request: CommandRequest):
    """
    Handle Aegis commands from MR comments.

    Commands:
    - /aegis approve <fix_id>
    - /aegis reject <fix_id> [reason]
    - /aegis resolved <finding_id>
    """
    if not pipeline_controller:
        raise HTTPException(status_code=503, detail="Pipeline controller not initialized")

    result = await pipeline_controller.handle_approval_command(
        project_id=request.project_id,
        mr_iid=request.mr_iid,
        command=request.command,
        fix_id=request.fix_id,
        user=request.user,
        reason=request.reason,
    )

    if result.get("status") == "error":
        raise HTTPException(status_code=400, detail=result.get("message"))

    return result


@app.get("/status/{fix_id}")
async def get_fix_status(fix_id: str):
    """Get the status of a fix from Redis"""
    if not redis_client:
        raise HTTPException(status_code=503, detail="Redis not available")

    key = f"aegis:decision:{fix_id}"
    data = await redis_client.get(key)

    if not data:
        raise HTTPException(status_code=404, detail=f"Fix {fix_id} not found")

    return {"fix_id": fix_id, "data": data}


@app.get("/criteria")
async def get_auto_apply_criteria():
    """Get the current auto-apply criteria configuration"""
    from aegis.models import (
        SAFE_AUTO_FIX_CWES,
        SENSITIVE_KEYWORDS,
        MIN_CONFIDENCE_AUTO_APPLY,
        MIN_CONFIDENCE_BORDERLINE,
        MIN_CLAUDE_OVERRIDE_CONFIDENCE,
        HIGH_SEVERITY_THRESHOLD,
        MAX_LINES_CHANGED,
    )

    return {
        "auto_apply_requirements": {
            "confidence_score": f">= {MIN_CONFIDENCE_AUTO_APPLY:.0%}",
            "risk_score": f"< {HIGH_SEVERITY_THRESHOLD}",
            "lines_changed": f"<= {MAX_LINES_CHANGED}",
            "fix_source": "rule_based (not AI-generated)",
            "validation": "PASS with zero warnings",
            "sensitive_files": "Must not touch auth, login, token, etc.",
            "cwe_allowlist": list(SAFE_AUTO_FIX_CWES),
            "dast_exclusion": "DAST findings always require human review",
            "iac_exclusion": "No destroy/recreate operations",
            "dependency_exclusion": "No major version bumps",
            "secret_exclusion": "No high blast radius secrets on protected branches",
        },
        "borderline_criteria": {
            "confidence_range": f"{MIN_CONFIDENCE_BORDERLINE:.0%} - {MIN_CONFIDENCE_AUTO_APPLY:.0%}",
            "claude_override": f"Requires >{MIN_CLAUDE_OVERRIDE_CONFIDENCE:.0%} confidence",
        },
        "sensitive_keywords": list(SENSITIVE_KEYWORDS),
        "strict_mode": Config.STRICT_MODE,
    }


# Error handlers
@app.exception_handler(Exception)
async def generic_exception_handler(request, exc):
    logger.exception("Unhandled exception")
    return JSONResponse(
        status_code=500,
        content={"detail": "Internal server error", "type": type(exc).__name__}
    )
