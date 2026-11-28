"""Repository acquisition. Never runs repository code: no hooks, no submodules, no build tools (SEC-04)."""
import os
import re
import stat
from pathlib import Path

from app.core.cancel import ScanCancelled
from app.core.config import settings
from app.core.errors import AppError
from app.core.proc import run_process

_SHA = re.compile(r"^[0-9a-f]{40}$")
_SAFE = ["-c", "protocol.allow=never", "-c", "protocol.https.allow=always", "-c", "http.followRedirects=false",
         "-c", "core.hooksPath=/dev/null", "-c", "init.templateDir=", "-c", "core.fsmonitor=false",
         "-c", "submodule.recurse=false"]


def _git(args: list[str], timeout: int, cancel=None) -> None:
    env = {"PATH": os.defpath, "HOME": "/tmp", "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1"}
    res = run_process([settings.git_bin, *_SAFE, *args], timeout=timeout, env=env, max_output=65536, cancel=cancel)
    if res.cancelled:
        raise ScanCancelled()
    if res.timed_out:
        raise AppError("CLONE_TIMEOUT", "Timed out while downloading the repository.", 504)
    if res.exit_code != 0:  # stderr is deliberately discarded
        raise AppError("CLONE_FAILED", "The repository could not be downloaded.", 502)


def clone_at_commit(url: str, sha: str, dest: Path, cancel=None) -> None:
    if not _SHA.match(sha):
        raise AppError("COMMIT_NOT_RESOLVED", "Invalid commit identifier.", 502)
    dest.parent.mkdir(parents=True, exist_ok=True)
    _git(["clone", "--no-tags", "--no-recurse-submodules", "--depth", str(settings.clone_depth), url, str(dest)],
         settings.clone_timeout_seconds, cancel)
    try:
        _git(["-C", str(dest), "checkout", "--detach", "--force", sha], settings.git_timeout_seconds, cancel)
    except AppError:  # branch moved past the shallow window: fetch the pinned commit directly
        _git(["-C", str(dest), "fetch", "--depth", "1", "origin", sha], settings.clone_timeout_seconds, cancel)
        _git(["-C", str(dest), "checkout", "--detach", "--force", sha], settings.git_timeout_seconds, cancel)


def check_limits(dest: Path) -> None:
    files = size = 0
    for root, dirs, names in os.walk(dest):
        if ".git" in dirs and Path(root) == dest:
            dirs.remove(".git")
        for n in names:
            files += 1
            p = os.path.join(root, n)
            if not os.path.islink(p):
                size += os.path.getsize(p)
            if files > settings.max_repo_files or size > settings.max_repo_mb * 1024 * 1024:
                raise AppError("REPO_TOO_LARGE", "The repository exceeds the configured size limits.", 413)


def make_read_only(dest: Path) -> None:
    """Strip write bits from the working tree. Stage 5 adds a true read-only container mount."""
    for root, dirs, names in os.walk(dest):
        for n in [*dirs, *names]:
            p = os.path.join(root, n)
            if not os.path.islink(p):
                os.chmod(p, os.stat(p).st_mode & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))
