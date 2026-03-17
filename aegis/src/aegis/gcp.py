# Google Cloud Platform integration for Aegis

"""
GCP integration module for Aegis security automation system.
Provides Google Cloud Storage operations, IAM management, and artifact handling.
"""

import os
import base64
import hashlib
from datetime import datetime, timedelta
from typing import Optional

from google.cloud import storage
from google.api_core.exceptions import GoogleAPIError, NotFound, Forbidden

from aegis.config import gcp_config
from aegis.exceptions import GCPError


class GCPClient:
    """Client for Google Cloud Platform operations."""

    def __init__(
        self,
        project_id: Optional[str] = None,
        credentials_path: Optional[str] = None,
        artifacts_bucket: Optional[str] = None,
    ):
        self.project_id = project_id or gcp_config.PROJECT_ID
        self.credentials_path = credentials_path or gcp_config.CREDENTIALS_PATH
        self.artifacts_bucket = artifacts_bucket or gcp_config.ARTIFACTS_BUCKET

        # Validate required configuration
        if not self.project_id:
            raise GCPError("GCP_PROJECT_ID not configured")
        if not self.artifacts_bucket:
            raise GCPError("GCP_ARTIFACTS_BUCKET not configured")

        # Initialize storage client
        self._client = None

    @property
    def client(self) -> storage.Client:
        """Get or create Google Cloud Storage client."""
        if self._client is None:
            try:
                if self.credentials_path:
                    self._client = storage.Client.from_service_account_json(
                        self.credentials_path
                    )
                else:
                    self._client = storage.Client(project=self.project_id)
            except Exception as e:
                raise GCPError(f"Failed to initialize GCP client: {e}")
        return self._client

    def get_bucket(self, bucket_name: Optional[str] = None) -> storage.Bucket:
        """Get a bucket reference."""
        try:
            bucket = self.client.bucket(bucket_name or self.artifacts_bucket)
            # Test bucket access
            bucket.reload()
            return bucket
        except NotFound:
            raise GCPError(f"Bucket not found: {bucket_name or self.artifacts_bucket}")
        except Forbidden:
            raise GCPError(
                f"Access denied to bucket: {bucket_name or self.artifacts_bucket}"
            )
        except GoogleAPIError as e:
            raise GCPError(f"GCP API error: {e}")

    def upload_artifact(
        self,
        source_path: str,
        destination_blob_name: str,
        bucket_name: Optional[str] = None,
        content_type: Optional[str] = None,
    ) -> str:
        """
        Upload an artifact to GCS.

        Args:
            source_path: Local path to the file to upload
            destination_blob_name: Name for the blob in GCS
            bucket_name: Optional bucket name, uses default if not specified
            content_type: Optional MIME type

        Returns:
            The GCS blob name (path) of the uploaded artifact
        """
        try:
            bucket = self.get_bucket(bucket_name)
            blob = bucket.blob(destination_blob_name)

            if content_type:
                blob.content_type = content_type

            blob.upload_from_filename(source_path)

            return destination_blob_name
        except FileNotFoundError:
            raise GCPError(f"Source file not found: {source_path}")
        except GoogleAPIError as e:
            raise GCPError(f"Failed to upload artifact: {e}")

    def download_artifact(
        self,
        destination_blob_name: str,
        destination_path: str,
        bucket_name: Optional[str] = None,
    ) -> str:
        """
        Download an artifact from GCS.

        Args:
            destination_blob_name: Name of the blob in GCS
            destination_path: Local path to save the file
            bucket_name: Optional bucket name, uses default if not specified

        Returns:
            The local path where the artifact was saved
        """
        try:
            bucket = self.get_bucket(bucket_name)
            blob = bucket.blob(destination_blob_name)

            if not blob.exists():
                raise GCPError(f"Artifact not found: {destination_blob_name}")

            blob.download_to_filename(destination_path)

            return destination_path
        except GoogleAPIError as e:
            raise GCPError(f"Failed to download artifact: {e}")

    def generate_signed_url(
        self,
        blob_name: str,
        expiration_seconds: int = 3600,
        bucket_name: Optional[str] = None,
        method: str = "GET",
    ) -> str:
        """
        Generate a signed URL for secure access to an artifact.

        Args:
            blob_name: Name of the blob in GCS
            expiration_seconds: URL expiration time in seconds (default: 1 hour)
            bucket_name: Optional bucket name, uses default if not specified
            method: HTTP method (GET, PUT, DELETE)

        Returns:
            Signed URL string
        """
        try:
            bucket = self.get_bucket(bucket_name)
            blob = bucket.blob(blob_name)

            if not blob.exists():
                raise GCPError(f"Blob not found: {blob_name}")

            url = blob.generate_signed_url(
                version="v4",
                expiration=timedelta(seconds=expiration_seconds),
                method=method,
            )

            return url
        except GoogleAPIError as e:
            raise GCPError(f"Failed to generate signed URL: {e}")

    def list_artifacts(
        self,
        prefix: str = "",
        bucket_name: Optional[str] = None,
    ) -> list[str]:
        """
        List artifacts in GCS with an optional prefix.

        Args:
            prefix: Optional prefix to filter blobs
            bucket_name: Optional bucket name, uses default if not specified

        Returns:
            List of blob names
        """
        try:
            bucket = self.get_bucket(bucket_name)
            blobs = self.client.list_blobs(bucket, prefix=prefix)

            return [blob.name for blob in blobs]
        except GoogleAPIError as e:
            raise GCPError(f"Failed to list artifacts: {e}")

    def delete_artifact(
        self,
        blob_name: str,
        bucket_name: Optional[str] = None,
    ) -> bool:
        """
        Delete an artifact from GCS.

        Args:
            blob_name: Name of the blob to delete
            bucket_name: Optional bucket name, uses default if not specified

        Returns:
            True if deletion succeeded
        """
        try:
            bucket = self.get_bucket(bucket_name)
            blob = bucket.blob(blob_name)

            if not blob.exists():
                raise GCPError(f"Blob not found: {blob_name}")

            blob.delete()

            return True
        except GoogleAPIError as e:
            raise GCPError(f"Failed to delete artifact: {e}")

    def upload_security_report(
        self,
        report_data: dict,
        report_type: str,
        pipeline_id: str,
        project_id: str,
    ) -> str:
        """
        Upload a security report to GCS with standardized naming.

        Args:
            report_data: Dictionary containing report data
            report_type: Type of report (sast, dast, sca, secrets, iac)
            pipeline_id: GitLab pipeline ID
            project_id: GitLab project ID

        Returns:
            GCS blob name of the uploaded report
        """
        # Generate deterministic blob name
        timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        report_hash = hashlib.md5(
            f"{pipeline_id}_{report_type}_{timestamp}".encode()
        ).hexdigest()[:8]

        blob_name = f"security-reports/{project_id}/{report_type}/{timestamp}_{report_hash}.json"

        # Convert report data to JSON string
        import json

        temp_path = f"/tmp/security_report_{report_type}_{pipeline_id}.json"
        with open(temp_path, "w") as f:
            json.dump(report_data, f, indent=2, default=str)

        try:
            self.upload_artifact(temp_path, blob_name, content_type="application/json")
            return blob_name
        finally:
            # Cleanup temp file
            if os.path.exists(temp_path):
                os.remove(temp_path)

    def create_iam_binding(
        self,
        bucket_name: str,
        member: str,
        role: str,
        condition: Optional[dict] = None,
    ) -> bool:
        """
        Create an IAM binding for a bucket.

        Args:
            bucket_name: Name of the GCS bucket
            member: IAM member (user, service account, etc.)
            role: IAM role to grant
            condition: Optional IAM condition

        Returns:
            True if binding was created
        """
        try:
            bucket = self.get_bucket(bucket_name)

            # Get current IAM policy
            policy = bucket.get_iam_policy()

            # Add new binding
            binding = {"role": role, "members": {member}}
            if condition:
                binding["condition"] = condition

            policy.bindings.append(binding)

            # Update policy
            bucket.set_iam_policy(policy)

            return True
        except GoogleAPIError as e:
            raise GCPError(f"Failed to create IAM binding: {e}")

    def get_artifact_url(
        self,
        blob_name: str,
        bucket_name: Optional[str] = None,
    ) -> str:
        """
        Get the public URL for an artifact.

        Args:
            blob_name: Name of the blob
            bucket_name: Optional bucket name

        Returns:
            Public URL to the artifact
        """
        bucket = self.get_bucket(bucket_name)
        return f"https://storage.googleapis.com/{bucket.name}/{blob_name}"


# Convenience function for getting the GCP client
def get_gcp_client() -> GCPClient:
    """Get a configured GCPClient instance."""
    return GCPClient()
