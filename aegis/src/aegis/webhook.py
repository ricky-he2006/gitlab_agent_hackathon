# Webhook handler for GitLab events in Aegis

"""
Webhook handler for GitLab events (pipelines, merge requests, etc.)
Uses FastAPI for receiving and processing GitLab webhook events.
"""

import hmac
import hashlib
import json
from datetime import datetime
from typing import Optional

from fastapi import FastAPI, HTTPException, Request, Header
from pydantic import BaseModel, Field

from aegis.config import gitlab_config, aegis_config
from aegis.exceptions import GitLabError

# FastAPI application
app = FastAPI(
    title="Aegis Webhook Handler",
    description="GitLab webhook handler for pipeline and MR events",
    version="0.1.0",
)


# ============================================================================
# Pydantic Models for GitLab Webhook Events
# ============================================================================


class GitLabUser(BaseModel):
    """GitLab user model."""
    id: int
    name: str
    username: str
    email: Optional[str] = None


class GitLabProject(BaseModel):
    """GitLab project model."""
    id: int
    name: str
    path_with_namespace: str
    namespace: dict
    web_url: str
    avatar_url: Optional[str] = None
    description: Optional[str] = None


class GitLabPipeline(BaseModel):
    """GitLab pipeline model."""
    id: int
    iid: int
    project_id: int
    sha: str
    ref: str
    status: str  # created, waiting_for_resource, preparing, pending, running, success, failed, canceled, skipped, manual
    web_url: str
    created_at: str
    updated_at: str


class GitLabMergeRequest(BaseModel):
    """GitLab merge request model."""
    iid: int
    project_id: int
    title: str
    description: str
    state: str  # opened, closed, merged
    web_url: str
    source_branch: str
    target_branch: str
    author: GitLabUser


# ============================================================================
# Webhook Event Models
# ============================================================================


class PipelineEvent(BaseModel):
    """GitLab pipeline event."""
    object_kind: str = Field(default="pipeline")
    event_name: str = Field(default="pipeline_event")
    object_attributes: GitLabPipeline
    merge_request: Optional[GitLabMergeRequest] = None
    project: GitLabProject
    user: Optional[GitLabUser] = None
    commits: list[dict] = Field(default_factory=list)
    builds: list[dict] = Field(default_factory=list)


class MergeRequestEvent(BaseModel):
    """GitLab merge request event."""
    object_kind: str = Field(default="merge_request")
    event_type: str = Field(default="merge_request")
    object_attributes: GitLabMergeRequest
    project: GitLabProject
    user: GitLabUser
    changes: dict = Field(default_factory=dict)


class PushEvent(BaseModel):
    """GitLab push event."""
    object_kind: str = Field(default="push")
    event_name: str = Field(default="push")
    before: str
    after: str
    ref: str
    checkout_sha: str
    project: GitLabProject
    user: GitLabUser
    commits: list[dict]
    total_commits_count: int


# ============================================================================
# Webhook Signature Verification
# ============================================================================


def verify_webhook_signature(payload: bytes, signature: str) -> bool:
    """
    Verify GitLab webhook signature.

    Args:
        payload: Raw request body
        signature: X-GitLab-Token header value

    Returns:
        True if signature is valid
    """
    if not gitlab_config.TOKEN:
        raise GitLabError("GITLAB_TOKEN not configured for webhook verification")

    # GitLab uses HMAC SHA256 for webhook tokens
    expected_signature = hmac.new(
        gitlab_config.TOKEN.encode(),
        payload,
        hashlib.sha256
    ).hexdigest()

    return hmac.compare_digest(signature, expected_signature)


def get_webhook_secret() -> str:
    """Get the webhook secret from environment or config."""
    return aegis_config.TOKEN_SECRET


# ============================================================================
# GitLab Webhook Handlers
# ============================================================================


class WebhookHandler:
    """Handler for GitLab webhook events."""

    def __init__(self):
        self.app = app

        # Register event handlers
        self._event_handlers = {
            "pipeline": self.handle_pipeline_event,
            "merge_request": self.handle_merge_request_event,
            "push": self.handle_push_event,
        }

    async def handle_event(self, request: Request) -> dict:
        """
        Handle an incoming GitLab webhook event.

        Args:
            request: FastAPI Request object

        Returns:
            Response dictionary
        """
        # Get the webhook signature
        signature = request.headers.get("X-GitLab-Token", "")

        # Read raw body for signature verification
        body_bytes = await request.body()

        # Verify signature if configured
        if gitlab_config.TOKEN:
            if not signature:
                raise HTTPException(
                    status_code=401,
                    detail="Missing X-GitLab-Token header"
                )
            if not verify_webhook_signature(body_bytes, signature):
                raise HTTPException(
                    status_code=403,
                    detail="Invalid webhook signature"
                )

        # Parse JSON payload
        try:
            payload = json.loads(body_bytes.decode("utf-8"))
        except json.JSONDecodeError:
            raise HTTPException(status_code=400, detail="Invalid JSON payload")

        # Get event type
        event_type = payload.get("object_kind", "unknown")

        # Route to appropriate handler
        handler = self._event_handlers.get(event_type)

        if handler:
            return await handler(payload)
        else:
            # Log unknown event type but don't fail
            return {"status": "ignored", "event_type": event_type}

    async def handle_pipeline_event(self, payload: dict) -> dict:
        """
        Handle pipeline completion event.

        Triggers Aegis orchestrator after all pipeline jobs complete.
        """
        attributes = payload.get("object_attributes", {})
        status = attributes.get("status", "")
        pipeline_id = attributes.get("iid")
        project_id = attributes.get("project_id")
        ref = attributes.get("ref")

        # Only trigger on pipeline completion
        if status not in ("success", "failed", "canceled"):
            return {"status": "skipped", "reason": "pipeline not completed"}

        # Get merge request info if available
        mr_iid = None
        if payload.get("merge_request"):
            mr_iid = payload["merge_request"].get("iid")

        # Trigger Aegis orchestrator
        try:
            from aegis.orchestration.main import Orchestrator

            context = {
                "pipeline_id": pipeline_id,
                "mr_iid": mr_iid,
                "project_id": project_id,
                "project_path": payload.get("project", {}).get("path_with_namespace"),
                "branch": ref,
                "commit_sha": payload.get("checkout_sha"),
                "status": status,
                "event_type": "pipeline_complete",
            }

            orchestrator = Orchestrator()
            result = orchestrator.run(context)

            return {
                "status": "processed",
                "event_type": "pipeline_complete",
                "pipeline_id": pipeline_id,
                "result": str(result),
            }
        except Exception as e:
            return {
                "status": "error",
                "event_type": "pipeline_complete",
                "error": str(e),
            }

    async def handle_merge_request_event(self, payload: dict) -> dict:
        """
        Handle merge request event.

        Tracks MR status changes and can trigger fixes on merge.
        """
        attributes = payload.get("object_attributes", {})
        action = attributes.get("action", "unknown")
        mr_iid = attributes.get("iid")
        state = attributes.get("state", "")

        if action not in ("open", "update", "merge"):
            return {"status": "ignored", "action": action}

        # Trigger Aegis if MR is merged
        if action == "merge" and state == "merged":
            try:
                from aegis.orchestration.main import Orchestrator

                context = {
                    "mr_iid": mr_iid,
                    "project_id": payload.get("project", {}).get("id"),
                    "project_path": payload.get("project", {}).get("path_with_namespace"),
                    "source_branch": attributes.get("source"),
                    "target_branch": attributes.get("target"),
                    "event_type": "mr_merged",
                }

                orchestrator = Orchestrator()
                result = orchestrator.run(context)

                return {
                    "status": "processed",
                    "event_type": "mr_merged",
                    "mr_iid": mr_iid,
                    "result": str(result),
                }
            except Exception as e:
                return {
                    "status": "error",
                    "event_type": "mr_merged",
                    "error": str(e),
                }

        return {"status": "processed", "event_type": "mr_event", "action": action}

    async def handle_push_event(self, payload: dict) -> dict:
        """
        Handle push event.

        Can trigger security scans or Aegis processing on pushes.
        """
        ref = payload.get("ref", "")
        before = payload.get("before")
        after = payload.get("after")

        # Skip branch creation/deletion events
        if before == "0" * 40 or after == "0" * 40:
            return {"status": "skipped", "reason": "branch creation/deletion"}

        # Trigger Aegis for pushes to protected branches
        if ref.startswith("refs/heads/"):
            branch = ref.replace("refs/heads/", "")
            if branch in ("main", "master", "develop"):
                try:
                    from aegis.orchestration.main import Orchestrator

                    context = {
                        "branch": branch,
                        "commit_sha": after,
                        "project_id": payload.get("project", {}).get("id"),
                        "event_type": "push_to_protected",
                    }

                    orchestrator = Orchestrator()
                    result = orchestrator.run(context)

                    return {
                        "status": "processed",
                        "event_type": "push_to_protected",
                        "branch": branch,
                        "result": str(result),
                    }
                except Exception as e:
                    return {
                        "status": "error",
                        "event_type": "push_to_protected",
                        "error": str(e),
                    }

        return {"status": "ignored", "reason": "branch not protected"}


# ============================================================================
# FastAPI Endpoints
# ============================================================================


@app.get("/")
async def root():
    """Health check endpoint."""
    return {
        "service": "aegis-webhook",
        "status": "healthy",
        "version": "0.1.0",
    }


@app.post("/webhook/gitlab")
async def gitlab_webhook(
    request: Request,
    x_gitlab_token: Optional[str] = Header(None, alias="X-GitLab-Token"),
) -> dict:
    """
    GitLab webhook endpoint.

    Receives and processes GitLab webhook events (pipelines, merge requests, etc.)
    """
    handler = WebhookHandler()
    return await handler.handle_event(request)


@app.post("/webhook/register")
async def register_webhook(
    url: str,
    project_id: Optional[str] = None,
    events: list[str] = ["push", "merge_request", "pipeline"],
) -> dict:
    """
    Register a webhook with GitLab.

    Args:
        url: The webhook URL to register
        project_id: Optional GitLab project ID (register for all projects if not specified)
        events: List of events to subscribe to

    Returns:
        Webhook registration details
    """
    if not gitlab_config.URL or not gitlab_config.TOKEN:
        raise HTTPException(
            status_code=500,
            detail="GitLab configuration is incomplete",
        )

    try:
        from aegis.gitlab import GitLabClient

        client = GitLabClient()

        if project_id:
            # Register webhook for specific project
            project = client.gl.projects.get(project_id)
            webhook = project.webhooks.create({
                "url": url,
                "events": {
                    "push_events": "push" in events,
                    "merge_requests_events": "merge_request" in events,
                    "pipeline_events": "pipeline" in events,
                },
                "token": aegis_config.TOKEN_SECRET,
            })

            return {
                "status": "registered",
                "webhook_id": webhook.id,
                "url": url,
                "project_id": project_id,
            }
        else:
            # Register as system webhook (requires admin token)
            webhook = client.gl.system_hooks.create({
                "url": url,
                "events": {
                    "push_events": "push" in events,
                    "merge_requests_events": "merge_request" in events,
                    "pipeline_events": "pipeline" in events,
                },
                "token": aegis_config.TOKEN_SECRET,
            })

            return {
                "status": "registered",
                "webhook_id": webhook.id,
                "url": url,
                "type": "system",
            }

    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to register webhook: {e}")


# ============================================================================
# Utility Functions
# ============================================================================


def register_webhook(
    url: str,
    project_id: Optional[str] = None,
    events: list[str] = ["push", "merge_request", "pipeline"],
) -> dict:
    """
    Register a webhook with GitLab (synchronous version).

    Args:
        url: The webhook URL to register
        project_id: Optional GitLab project ID
        events: List of events to subscribe to

    Returns:
        Webhook registration details
    """
    import asyncio

    handler = WebhookHandler()
    return asyncio.run(
        register_webhook(url=url, project_id=project_id, events=events)
    )


# ============================================================================
# Main Entry Point
# ============================================================================


def run_server(
    host: str = "0.0.0.0",
    port: int = 8000,
    reload: bool = False,
) -> None:
    """
    Run the webhook server.

    Args:
        host: Host to bind to
        port: Port to listen on
        reload: Enable auto-reload for development
    """
    import uvicorn

    uvicorn.run(
        "aegis.webhook:app",
        host=host,
        port=port,
        reload=reload,
    )


if __name__ == "__main__":
    import sys

    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    run_server(port=port)
