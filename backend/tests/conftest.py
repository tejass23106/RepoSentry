import os

import tempfile

os.environ["RS_DATABASE_URL"] = os.environ.get("RS_TEST_DATABASE_URL", "sqlite+pysqlite:///:memory:")  # set it to run the suite on PostgreSQL
os.environ["RS_DATA_ROOT"] = tempfile.mkdtemp(prefix="rs-test-")
os.environ["RS_SCANNER_HOME"] = tempfile.mkdtemp(prefix="rs-home-")

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.core.config import settings  # noqa: E402
from app.core.auth import get_current_user  # noqa: E402
from app.db.session import SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.models import Base, User  # noqa: E402


@pytest.fixture()
def database(monkeypatch):
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    monkeypatch.setattr(settings, "rate_limit_enabled", False)
    yield
    Base.metadata.drop_all(engine)


@pytest.fixture()
def client(monkeypatch, database):
    with SessionLocal() as db:
        user = User(email="test@example.com", password_hash="test-hash")
        db.add(user)
        db.commit()
        db.refresh(user)
    monkeypatch.setitem(app.dependency_overrides, get_current_user, lambda: user)
    monkeypatch.setattr("app.services.queue.enqueue_scan", lambda scan_id: None)
    with TestClient(app) as c:
        yield c


@pytest.fixture()
def real_client(database, monkeypatch):
    monkeypatch.setattr("app.services.queue.enqueue_scan", lambda scan_id: None)
    with TestClient(app) as c:
        yield c


@pytest.fixture(autouse=True)
def no_network_feeds(monkeypatch):
    """Tests never touch EPSS/KEV endpoints; the live fetcher behaves as if the feeds were down."""
    from app.intelligence.feeds import FeedError

    def down(self, *a, **k):
        raise FeedError("offline in tests")
    monkeypatch.setattr("app.intelligence.feeds.LiveFetcher.kev", down)
    monkeypatch.setattr("app.intelligence.feeds.LiveFetcher.epss", down)
