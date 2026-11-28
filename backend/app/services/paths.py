from pathlib import Path

from app.core.config import settings


def workspace_dir(scan_id) -> Path:
    return Path(settings.data_root) / "workspaces" / str(scan_id)


def artifact_dir(scan_id) -> Path:
    return Path(settings.data_root) / "artifacts" / str(scan_id)
