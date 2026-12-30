"""Pure ASGI middleware: request id, body-size cap, security headers, access log."""
import json
import logging
import time
import uuid

from app.core.config import get_settings

log = logging.getLogger("sentinelops")


class GuardMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        request_id, started, status = uuid.uuid4().hex, time.monotonic(), [500]
        scope.setdefault("state", {})["request_id"] = request_id
        limit = get_settings().max_body_bytes

        async def reply(message):
            if message["type"] == "http.response.start":
                status[0] = message["status"]
                message["headers"] = [*message.get("headers", []),
                                      (b"x-request-id", request_id.encode()),
                                      (b"x-content-type-options", b"nosniff"),
                                      (b"x-frame-options", b"DENY"),
                                      (b"referrer-policy", b"no-referrer"),
                                      (b"cache-control", b"no-store")]
            await send(message)

        async def fail(code, name, text):
            body = json.dumps({"error": {"code": name, "message": text, "details": None,
                                         "request_id": request_id}}).encode()
            await reply({"type": "http.response.start", "status": code,
                         "headers": [(b"content-type", b"application/json")]})
            await reply({"type": "http.response.body", "body": body})

        try:
            # Buffer the body ourselves: Content-Length may be absent or false.
            chunks, size, more = [], 0, True
            while more:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                chunks.append(message.get("body", b""))
                size += len(chunks[-1])
                if size > limit:
                    return await fail(413, "payload_too_large", f"Body exceeds {limit} bytes")
                more = message.get("more_body", False)
            body, sent = b"".join(chunks), False

            async def replay():
                nonlocal sent
                if not sent:
                    sent = True
                    return {"type": "http.request", "body": body, "more_body": False}
                return await receive()

            try:
                await self.app(scope, replay, reply)
            except RecursionError:
                await fail(400, "bad_request", "Payload is nested too deeply")
            except Exception as exc:
                log.error("unhandled_error", extra={"request_id": request_id, "error_type": type(exc).__name__})
                await fail(500, "internal_error", "An unexpected error occurred")
        finally:
            log.info("request", extra={
                "request_id": request_id, "method": scope["method"], "path": scope["path"],
                "status": status[0], "duration_ms": round((time.monotonic() - started) * 1000, 1)})
