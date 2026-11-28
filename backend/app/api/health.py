from fastapi import APIRouter
from fastapi.responses import JSONResponse
from redis import Redis
from sqlalchemy import text

from app.core.config import settings
from app.db.session import engine

router = APIRouter()


def _redis_ping() -> None:
    Redis.from_url(settings.redis_url, socket_connect_timeout=2).ping()


@router.get("/health")
def health():
    return {"status": "ok"}  # liveness; no sensitive data


@router.get("/health/ready")
def ready():
    parts = {}
    for name, check in (("database", lambda: engine.connect().execute(text("select 1")).close()),
                        ("queue", _redis_ping)):
        try:
            check()
            parts[name] = "ok"
        except Exception:
            parts[name] = "unavailable"  # never echo connection strings or error text
    ok = all(v == "ok" for v in parts.values())
    return JSONResponse(status_code=200 if ok else 503, content={"status": "ready" if ok else "degraded", "components": parts})
