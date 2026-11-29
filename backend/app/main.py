import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware

from app.api import auth, exports, findings, health, policies, projects, remediation, scans
from app.core.config import settings
from app.core.errors import install_error_handlers
from app.db.session import SessionLocal, engine
from app.models import Base
from app.services.recovery import recover_stale_scans


@asynccontextmanager
async def lifespan(_: FastAPI):
    if engine.dialect.name == "sqlite":  # tests only; PostgreSQL schema comes from Alembic
        Base.metadata.create_all(engine)
    try:
        with SessionLocal() as db:
            recover_stale_scans(db)
    except Exception:
        pass  # a missing table or database must not stop the API from starting
    yield


app = FastAPI(title="RepoSentry API", version="0.1.0", lifespan=lifespan)
_cors_origins = [origin.strip() for origin in settings.cors_origins if origin and origin.strip()]
if not _cors_origins or "*" in _cors_origins:
    raise RuntimeError("RS_CORS_ORIGINS must contain explicit, non-wildcard origins.")
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Content-Type", "Authorization", "Idempotency-Key", "X-Requested-With", "X-CSRF-Token"],
)
install_error_handlers(app)

@app.middleware("http")
async def request_id(request: Request, call_next):
    request.state.request_id = str(uuid.uuid4())
    response = await call_next(request)
    response.headers["X-Request-ID"] = request.state.request_id
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault("Cache-Control", "no-store")
    if not request.url.path.startswith(("/docs", "/redoc", "/openapi")):
        response.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
    return response


for r in (health.router, auth.router, projects.router, scans.router, findings.router, remediation.router, exports.router,
          policies.router):
    app.include_router(r, prefix="/api/v1")
