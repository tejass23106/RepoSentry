import os
import stat
import time

import pytest

from app.core.config import settings
from app.core.errors import AppError
from app.services import cleanup
from app.services.workspace import _SAFE, check_limits, clone_at_commit, make_read_only


def test_clone_rejects_bad_sha(tmp_path):
    with pytest.raises(AppError):
        clone_at_commit("https://github.com/a/b", "main; rm -rf /", tmp_path / "x")


def test_git_flags_disable_hooks_submodules_and_non_https():
    flat = " ".join(_SAFE)
    assert "core.hooksPath=/dev/null" in flat and "protocol.allow=never" in flat
    assert "submodule.recurse=false" in flat and "http.followRedirects=false" in flat


def test_size_and_file_limits(tmp_path, monkeypatch):
    (tmp_path / "a").write_bytes(b"x" * 2048)
    monkeypatch.setattr(settings, "max_repo_files", 0)
    with pytest.raises(AppError) as e:
        check_limits(tmp_path)
    assert e.value.code == "REPO_TOO_LARGE"


def test_read_only_tree_can_still_be_force_removed(tmp_path):
    d = tmp_path / "ws"
    (d / "sub").mkdir(parents=True)
    f = d / "sub" / "f.txt"
    f.write_text("x")
    make_read_only(d)
    assert not os.stat(f).st_mode & stat.S_IWUSR
    cleanup.force_rmtree(d)
    assert not d.exists()


def test_purge_stale_removes_old_workspaces_only(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "data_root", str(tmp_path))
    old, new = tmp_path / "workspaces" / "old", tmp_path / "workspaces" / "new"
    old.mkdir(parents=True), new.mkdir(parents=True)
    stale = time.time() - 3 * 3600
    os.utime(old, (stale, stale))
    assert cleanup.purge_stale()["workspaces"] == 1
    assert not old.exists() and new.exists()
