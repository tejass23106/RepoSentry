"""SEC-07 / FR-022: disposable workspaces and retention-bound artifacts."""
import os
import shutil
import stat
import time
from pathlib import Path

from app.core.config import settings
from app.services.paths import artifact_dir, workspace_dir
from app.services.storage import get_storage


def force_rmtree(path: Path) -> None:
    """Remove a tree even if the source was made read-only."""
    def _onerror(func, p, _exc):
        os.chmod(p, stat.S_IRWXU)
        os.chmod(os.path.dirname(p), stat.S_IRWXU)
        func(p)
    if path.exists():
        shutil.rmtree(path, onerror=_onerror)


def remove_scan_data(scan_id) -> None:
    force_rmtree(workspace_dir(scan_id))
    if settings.storage_backend.strip().lower() == "local":
        force_rmtree(artifact_dir(scan_id))
    else:
        get_storage().delete_scan(str(scan_id))


def _purge_older_than(root: Path, max_age_seconds: float) -> int:
    removed = 0
    if root.is_dir():
        for child in root.iterdir():
            if time.time() - child.stat().st_mtime > max_age_seconds:
                force_rmtree(child)
                removed += 1
    return removed


def purge_stale() -> dict:
    """Run at job start: also recovers workspaces orphaned by a worker restart."""
    root = Path(settings.data_root)
    artifacts_removed = (
        _purge_older_than(root / "artifacts", settings.artifact_retention_days * 86400)
        if settings.storage_backend.strip().lower() == "local"
        else 0
    )
    return {
        "workspaces": _purge_older_than(root / "workspaces", settings.workspace_ttl_minutes * 60),
        "artifacts": artifacts_removed,
    }
