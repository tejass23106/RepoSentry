"""Artifact storage abstraction: local filesystem (Docker Compose) or S3-compatible / Cloudflare R2."""
from __future__ import annotations

import os
from pathlib import Path
from typing import Protocol

import boto3
from botocore.config import Config
from botocore.exceptions import ClientError

from app.core.config import settings
from app.services.paths import artifact_dir


class ArtifactStorage(Protocol):
    def write(self, key: str, data: bytes) -> str: ...
    def read(self, key: str) -> bytes: ...
    def exists(self, key: str) -> bool: ...
    def delete_scan(self, scan_id: str) -> None: ...


class LocalArtifactStorage:
    def __init__(self, root: Path | None = None) -> None:
        self.root = (root or (Path(settings.data_root) / "artifacts")).resolve()

    def _path(self, key: str) -> Path:
        target = (self.root / key.lstrip("/")).resolve()
        if target != self.root and self.root not in target.parents:
            raise ValueError(f"Invalid artifact key: {key}")
        return target

    def write(self, key: str, data: bytes) -> str:
        path = self._path(key)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        os.chmod(path, 0o600)
        return key

    def read(self, key: str) -> bytes:
        return self._path(key).read_bytes()

    def exists(self, key: str) -> bool:
        return self._path(key).is_file()

    def delete_scan(self, scan_id: str) -> None:
        from app.services.cleanup import force_rmtree

        force_rmtree(artifact_dir(scan_id))


class S3ArtifactStorage:
    """S3-compatible object storage (tested against Cloudflare R2)."""

    def __init__(
        self,
        *,
        bucket: str | None = None,
        endpoint_url: str | None = None,
        access_key_id: str | None = None,
        secret_access_key: str | None = None,
        region: str | None = None,
        client=None,
    ) -> None:
        self.bucket = bucket or settings.s3_bucket
        if not self.bucket:
            raise RuntimeError("RS_S3_BUCKET is required when RS_STORAGE_BACKEND=s3.")
        if client is not None:
            self._client = client
        else:
            ak = access_key_id or settings.s3_access_key_id
            sk = secret_access_key or settings.s3_secret_access_key
            if not ak or not sk:
                raise RuntimeError("RS_S3_ACCESS_KEY_ID and RS_S3_SECRET_ACCESS_KEY are required for S3 storage.")
            self._client = boto3.client(
                "s3",
                endpoint_url=endpoint_url or settings.s3_endpoint_url,
                aws_access_key_id=ak,
                aws_secret_access_key=sk,
                region_name=region or settings.s3_region or "auto",
                config=Config(signature_version="s3v4"),
            )

    @staticmethod
    def _object_key(key: str) -> str:
        clean = key.lstrip("/")
        if ".." in Path(clean).parts:
            raise ValueError(f"Invalid artifact key: {key}")
        return f"artifacts/{clean}"

    def write(self, key: str, data: bytes) -> str:
        self._client.put_object(
            Bucket=self.bucket,
            Key=self._object_key(key),
            Body=data,
            ContentType="application/json",
        )
        return key

    def read(self, key: str) -> bytes:
        resp = self._client.get_object(Bucket=self.bucket, Key=self._object_key(key))
        return resp["Body"].read()

    def exists(self, key: str) -> bool:
        try:
            self._client.head_object(Bucket=self.bucket, Key=self._object_key(key))
            return True
        except ClientError as exc:
            code = str(exc.response.get("Error", {}).get("Code", ""))
            if code in ("404", "NoSuchKey", "NotFound"):
                return False
            raise

    def delete_scan(self, scan_id: str) -> None:
        prefix = f"artifacts/{str(scan_id).strip('/')}/"
        token: str | None = None
        while True:
            kwargs: dict = {"Bucket": self.bucket, "Prefix": prefix}
            if token:
                kwargs["ContinuationToken"] = token
            resp = self._client.list_objects_v2(**kwargs)
            objects = [{"Key": obj["Key"]} for obj in resp.get("Contents", [])]
            if objects:
                self._client.delete_objects(Bucket=self.bucket, Delete={"Objects": objects, "Quiet": True})
            if not resp.get("IsTruncated"):
                break
            token = resp.get("NextContinuationToken")


def get_storage() -> ArtifactStorage:
    backend = settings.storage_backend.strip().lower()
    if backend == "local":
        return LocalArtifactStorage()
    if backend == "s3":
        return S3ArtifactStorage()
    raise ValueError(f"Unsupported RS_STORAGE_BACKEND: {settings.storage_backend}")
