from fastapi import APIRouter, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text

from app.api.v1 import alerts, analytics, audit, auth, detections, events, incidents, rules, sources, users
from app.core import ratelimit
from app.core.config import get_settings
from app.core.errors import register_handlers
from app.core.logging import setup_logging
from app.core.middleware import GuardMiddleware
from app.db.session import get_engine
from app.schemas.common import ErrorResponse
from app.services import search


def create_app() -> FastAPI:
    settings = get_settings()
    setup_logging()
    docs = settings.environment != "production"
    app = FastAPI(
        title="SentinelOps API", version="0.1.0",
        description="SIEM backend. Detections are suspicious indicators, not confirmed incidents.",
        docs_url="/docs" if docs else None, redoc_url=None,
        openapi_url="/openapi.json" if docs else None,
    )
    register_handlers(app)
    app.add_middleware(GuardMiddleware)
    app.add_middleware(CORSMiddleware, allow_origins=settings.cors_origin_list,
                       allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
                       allow_headers=["Authorization", "Content-Type", "X-API-Key"],
                       expose_headers=["X-Request-ID", "Retry-After"])
    api = APIRouter(prefix="/api/v1", responses={c: {"model": ErrorResponse} for c in (401, 403, 404, 409, 422, 429)})
    for module in (auth, users, sources, events, detections, rules, alerts, incidents, analytics, audit):
        api.include_router(module.router)
    app.include_router(api)

    @app.get("/health/live", tags=["health"])
    def live():
        return {"status": "ok"}

    @app.get("/health/ready", tags=["health"])
    def ready():
        checks = {}
        try:
            with get_engine().connect() as conn:
                conn.execute(text("select 1 from alembic_version"))
            checks["database"] = "ok"
        except Exception:
            checks["database"] = "unavailable"
        try:
            ratelimit.redis_client().ping()
            checks["redis"] = "ok"
        except Exception:
            checks["redis"] = "unavailable"
        os_client = search.client()
        checks["opensearch"] = "disabled" if os_client is None else "ok" if os_client.ping() else "unavailable"
        ok = checks["database"] == "ok"
        status = "ok" if ok and "unavailable" not in checks.values() else "degraded" if ok else "unavailable"
        return JSONResponse({"status": status, "checks": checks}, status_code=200 if ok else 503)

    return app
