import os

import tempfile

os.environ["RS_DATABASE_URL"] = os.environ.get("RS_TEST_DATABASE_URL", "sqlite+pysqlite:///:memory:")  # set it to run the suite on PostgreSQL
os.environ["RS_DATA_ROOT"] = tempfile.mkdtemp(prefix="rs-test-")
os.environ["RS_SCANNER_HOME"] = tempfile.mkdtemp(prefix="rs-home-")

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app.db.session import engine  # noqa: E402
from app.main import app  # noqa: E402
from app.models import Base  # noqa: E402


@pytest.fixture()
def client(monkeypatch):
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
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
