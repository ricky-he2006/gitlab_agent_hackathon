# GitLab API client for Aegis

"""
GitLab API client for Aegis security automation system.
Provides methods for interacting with GitLab API.
"""

from typing import Optional, Any

import gitlab
from gitlab import GitlabError

from aegis.config import gitlab_config
from aegis.exceptions import GitLabError


class GitLabClient:
    """Client for GitLab API with error handling."""

    def __init__(self, url: Optional[str] = None, token: Optional[str] = None):
        self.url = url or gitlab_config.URL
        self.token = token or gitlab_config.TOKEN
        self.api_version = gitlab_config.API_VERSION

        if not self.token:
            raise GitLabError("GITLAB_TOKEN not configured")

        self.gl = gitlab.Gitlab(self.url, private_token=self.token, api_version=self.api_version)

    def get_project(self, project_id: str) -> Any:
        """Get a GitLab project by ID."""
        try:
            return self.gl.projects.get(project_id)
        except GitlabError as e:
            raise GitLabError(f"GitLab API error: {e.error_message}")

    def get_pipeline_artifacts(self, project_id: str, pipeline_id: str) -> list[dict]:
        """Get artifacts from a pipeline."""
        try:
            project = self.gl.projects.get(project_id)
            pipeline = project.pipelines.get(pipeline_id)
            # List artifacts
            artifacts = []
            for job in pipeline.jobs.list():
                try:
                    job_artifacts = job.artifacts()
                    if job_artifacts:
                        artifacts.append({
                            "job": job.name,
                            "artifacts": job_artifacts
                        })
                except GitlabError:
                    continue
            return artifacts
        except GitlabError as e:
            raise GitLabError(f"GitLab API error: {e.error_message}")

    def create_branch(
        self,
        project_id: str,
        branch_name: str,
        ref: str = "main",
    ) -> Any:
        """Create a new branch."""
        try:
            project = self.gl.projects.get(project_id)
            return project.branches.create({
                "branch": branch_name,
                "ref": ref,
            })
        except GitlabError as e:
            raise GitLabError(f"GitLab API error: {e.error_message}")

    def create_commit(
        self,
        project_id: str,
        branch_name: str,
        file_path: str,
        content: str,
        message: str,
    ) -> dict:
        """Create a commit with a file."""
        try:
            project = self.gl.projects.get(project_id)
            return project.files.create({
                "file_path": file_path,
                "branch": branch_name,
                "content": content,
                "commit_message": message,
            })
        except GitlabError as e:
            raise GitLabError(f"GitLab API error: {e.error_message}")

    def create_merge_request(
        self,
        project_id: str,
        source_branch: str,
        target_branch: str,
        title: str,
        description: str,
    ) -> Any:
        """Create a merge request."""
        try:
            project = self.gl.projects.get(project_id)
            return project.mergerequests.create({
                "source_branch": source_branch,
                "target_branch": target_branch,
                "title": title,
                "description": description,
            })
        except GitlabError as e:
            raise GitLabError(f"GitLab API error: {e.error_message}")

    def create_issue(
        self,
        project_id: str,
        title: str,
        description: str,
        labels: Optional[list[str]] = None,
        due_date: Optional[str] = None,
    ) -> Any:
        """Create an issue."""
        try:
            project = self.gl.projects.get(project_id)
            data = {
                "title": title,
                "description": description,
            }
            if labels:
                data["labels"] = ",".join(labels)
            if due_date:
                data["due_date"] = due_date
            return project.issues.create(data)
        except GitlabError as e:
            raise GitLabError(f"GitLab API error: {e.error_message}")

    def post_comment(
        self,
        project_id: str,
        noteable_type: str,  # "merge_request" or "issue"
        noteable_iid: int,
        note: str,
    ) -> Any:
        """Post a comment on a noteable (MR or issue)."""
        try:
            project = self.gl.projects.get(project_id)
            if noteable_type == "merge_request":
                mr = project.mergerequests.get(noteable_iid)
                return mr.notes.create({"body": note})
            elif noteable_type == "issue":
                issue = project.issues.get(noteable_iid)
                return issue.notes.create({"body": note})
            raise GitLabError(f"Unknown noteable_type: {noteable_type}")
        except GitlabError as e:
            raise GitLabError(f"GitLab API error: {e.error_message}")

    def get_source_file(
        self,
        project_id: str,
        file_path: str,
        ref: str,
    ) -> str:
        """Get the content of a source file at a specific ref."""
        try:
            project = self.gl.projects.get(project_id)
            file = project.files.get(file_path, ref)
            return file.decode()
        except GitlabError as e:
            raise GitLabError(f"GitLab API error: {e.error_message}")

    def close(self) -> None:
        """Close the GitLab connection."""
        self.gl.session.close()
