import io
from unittest.mock import MagicMock

import httpx
import pytest
from botocore.exceptions import ClientError

from app.core.config import settings
from app.services import queue
from app.services.storage import LocalArtifactStorage, S3ArtifactStorage, get_storage


def test_local_artifact_storage_crud(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "data_root", str(tmp_path))
    monkeypatch.setattr(settings, "storage_backend", "local")
    storage = get_storage()
    assert isinstance(storage, LocalArtifactStorage)

    key = "scan-123/semgrep.json"
    storage.write(key, b'{"results": []}')
    assert storage.exists(key)
    assert storage.read(key) == b'{"results": []}'

    with pytest.raises(ValueError):
        storage.read("../../etc/passwd")

    storage.delete_scan("scan-123")
    assert not storage.exists(key)


def test_s3_artifact_storage_crud_mocked(monkeypatch):
    objects: dict[str, bytes] = {}
    client = MagicMock()

    def put_object(Bucket, Key, Body, ContentType=None):
        objects[Key] = Body

    def get_object(Bucket, Key):
        return {"Body": io.BytesIO(objects[Key])}

    def head_object(Bucket, Key):
        if Key not in objects:
            raise ClientError({"Error": {"Code": "404", "Message": "Not Found"}}, "HeadObject")
        return {}

    def list_objects_v2(Bucket, Prefix, ContinuationToken=None):
        matched = [{"Key": k} for k in objects if k.startswith(Prefix)]
        return {"Contents": matched, "IsTruncated": False}

    def delete_objects(Bucket, Delete):
        for obj in Delete["Objects"]:
            objects.pop(obj["Key"], None)

    client.put_object.side_effect = put_object
    client.get_object.side_effect = get_object
    client.head_object.side_effect = head_object
    client.list_objects_v2.side_effect = list_objects_v2
    client.delete_objects.side_effect = delete_objects

    storage = S3ArtifactStorage(bucket="test-bucket", client=client)
    key = "scan-456/gitleaks.json"
    storage.write(key, b"[]")
    assert storage.exists(key)
    assert storage.read(key) == b"[]"

    storage.delete_scan("scan-456")
    assert not storage.exists(key)


def test_northflank_dispatch_triggers_manual_job(monkeypatch):
    monkeypatch.setattr(settings, "worker_dispatch_mode", "northflank_job")
    monkeypatch.setattr(settings, "northflank_api_token", "nf-secret-token")
    monkeypatch.setattr(settings, "northflank_project_id", "proj-1")
    monkeypatch.setattr(settings, "northflank_job_id", "job-1")
    monkeypatch.setattr(settings, "northflank_api_base", "https://api.northflank.com/v1")

    fake_queue = MagicMock()
    monkeypatch.setattr(queue, "Queue", lambda *a, **k: fake_queue)
    monkeypatch.setattr(queue.Redis, "from_url", lambda *a, **k: MagicMock())

    posted = {}

    def fake_post(url, headers=None, json=None, timeout=None):
        posted["url"] = url
        posted["headers"] = headers
        return httpx.Response(202, request=httpx.Request("POST", url))

    monkeypatch.setattr(queue.httpx, "post", fake_post)

    queue.enqueue_scan("scan-789")
    fake_queue.enqueue.assert_called_once_with("app.worker.jobs.run_scan", "scan-789", job_timeout=1800)
    assert posted["url"] == "https://api.northflank.com/v1/projects/proj-1/jobs/job-1/runs"
    assert posted["headers"]["Authorization"] == "Bearer nf-secret-token"


def test_northflank_dispatch_failure_raises_so_scan_not_left_queued(monkeypatch):
    monkeypatch.setattr(settings, "worker_dispatch_mode", "northflank_job")
    monkeypatch.setattr(settings, "northflank_api_token", "nf-secret-token")
    monkeypatch.setattr(settings, "northflank_project_id", "proj-1")
    monkeypatch.setattr(settings, "northflank_job_id", "job-1")

    fake_queue = MagicMock()
    monkeypatch.setattr(queue, "Queue", lambda *a, **k: fake_queue)
    monkeypatch.setattr(queue.Redis, "from_url", lambda *a, **k: MagicMock())
    monkeypatch.setattr(
        queue.httpx,
        "post",
        lambda url, **k: httpx.Response(502, request=httpx.Request("POST", url)),
    )

    with pytest.raises(RuntimeError, match="HTTP 502"):
        queue.enqueue_scan("scan-999")
