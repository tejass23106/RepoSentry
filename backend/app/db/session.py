from sqlalchemy import create_engine, event
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.core.config import settings

if settings.database_url.startswith("sqlite"):  # tests and the local end-to-end stack only
    if ":memory:" in settings.database_url:
        engine = create_engine(settings.database_url, connect_args={"check_same_thread": False}, poolclass=StaticPool)
    else:  # a file database: normal pool, WAL so the API can read while a scan thread writes
        engine = create_engine(settings.database_url, connect_args={"check_same_thread": False, "timeout": 15})

        @event.listens_for(engine, "connect")
        def _wal(conn, _):
            conn.execute("PRAGMA journal_mode=WAL")
else:
    engine = create_engine(settings.database_url, pool_pre_ping=True)

SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)


def get_db():
    with SessionLocal() as db:
        yield db
