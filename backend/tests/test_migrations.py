import os
import subprocess
import sys
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]


def alembic(*args, url):
    return subprocess.run([sys.executable, "-m", "alembic", *args], cwd=BACKEND, capture_output=True, text=True,
                          env={**os.environ, "RS_DATABASE_URL": url})


def test_whole_chain_renders_as_valid_looking_postgresql():
    r = alembic("upgrade", "head", "--sql", url="postgresql+psycopg://u:p@h/db")
    assert r.returncode == 0, r.stderr[-500:]
    sql = r.stdout
    for bad in ("DEFAULT 0", "DEFAULT 1", "AUTOINCREMENT", "PRAGMA"):
        assert bad not in sql, f"SQLite-only construct in PostgreSQL DDL: {bad}"
    assert "BOOLEAN DEFAULT false NOT NULL" in sql and "UUID NOT NULL" in sql and "CREATE TABLE policies" in sql


def test_sqlite_upgrade_has_no_drift_and_downgrades_cleanly(tmp_path):
    url = f"sqlite:///{tmp_path}/m.db"
    assert alembic("upgrade", "head", url=url).returncode == 0
    check = alembic("check", url=url)
    assert check.returncode == 0 and "No new upgrade operations" in check.stdout + check.stderr
    assert alembic("downgrade", "base", url=url).returncode == 0
    assert alembic("upgrade", "head", url=url).returncode == 0
