"""Application errors and centralized exception handlers."""
import logging

from fastapi import FastAPI, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy.exc import DataError, IntegrityError, OperationalError
from starlette.exceptions import HTTPException as StarletteHTTPException

log = logging.getLogger("sentinelops")


class AppError(Exception):
    status = 400
    code = "bad_request"

    def __init__(self, message: str, details=None, headers: dict | None = None):
        super().__init__(message)
        self.message, self.details, self.headers = message, details, headers


class Unauthorized(AppError):
    status, code = 401, "unauthorized"


class Forbidden(AppError):
    status, code = 403, "forbidden"


class NotFound(AppError):
    status, code = 404, "not_found"


class Conflict(AppError):
    status, code = 409, "conflict"


class Invalid(AppError):
    status, code = 422, "validation_error"


class RateLimited(AppError):
    status, code = 429, "rate_limited"


class Unavailable(AppError):
    status, code = 503, "service_unavailable"


def error_body(code: str, message: str, request: Request | None = None, details=None) -> dict:
    rid = getattr(request.state, "request_id", None) if request else None
    return {"error": {"code": code, "message": message, "details": details, "request_id": rid}}


def safe_validation_errors(errors) -> list[dict]:
    """Location and reason only: never echo submitted values (they may hold secrets)."""
    return [{"field": ".".join(str(p) for p in e.get("loc", ())), "type": e.get("type"),
             "message": e.get("msg")} for e in errors]


def register_handlers(app: FastAPI) -> None:
    def reply(request, status, code, message, details=None, headers=None):
        body = error_body(code, message, request, details)
        return JSONResponse(jsonable_encoder(body), status_code=status, headers=headers)

    @app.exception_handler(AppError)
    def app_error(request: Request, exc: AppError):
        headers = exc.headers or ({"WWW-Authenticate": "Bearer"} if exc.status == 401 else None)
        return reply(request, exc.status, exc.code, exc.message, exc.details, headers)

    @app.exception_handler(RequestValidationError)
    def validation(request: Request, exc: RequestValidationError):
        return reply(request, 422, "validation_error", "Request validation failed",
                     safe_validation_errors(exc.errors()))

    @app.exception_handler(StarletteHTTPException)
    def http_error(request: Request, exc: StarletteHTTPException):
        return reply(request, exc.status_code, "http_error", str(exc.detail), headers=exc.headers)

    @app.exception_handler(IntegrityError)
    def integrity(request: Request, exc: IntegrityError):
        log.warning("integrity_error", extra={"error_type": type(exc.orig).__name__})
        return reply(request, 409, "conflict", "The change conflicts with existing data")

    @app.exception_handler(DataError)
    @app.exception_handler(UnicodeError)
    def unstorable(request: Request, exc: Exception):
        return reply(request, 422, "validation_error", "Input contains characters or values that cannot be stored")

    @app.exception_handler(OperationalError)
    def database_down(request: Request, exc: OperationalError):
        log.error("database_unavailable", extra={"error_type": type(exc.orig).__name__})
        return reply(request, 503, "service_unavailable", "Database unavailable")
