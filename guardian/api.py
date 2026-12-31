"""Local-only HTTP interface. Every HTTP attempt receives a sanitized audit event."""

import asyncio
import json
import os
import re
import uuid
from pathlib import Path

from fastapi import FastAPI, Request
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool
from starlette.responses import JSONResponse

from guardian import __version__
from guardian.identity import Configuration, LiveIdentityRegistry
from guardian.models import ToolCall
from guardian.service import Gateway, Reply
from guardian.storage import Store

MAX_BODY_BYTES = 16_384
BODY_READ_TIMEOUT_SECONDS = 2.0


def runtime_home() -> Path:
    return Path(os.environ.get("GUARDIAN_HOME", ".guardian"))


def response(reply: Reply) -> JSONResponse:
    headers = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}
    if reply.status == 401:
        headers["WWW-Authenticate"] = "Bearer"
    return JSONResponse(reply.body, status_code=reply.status, headers=headers)


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate_json_key")
        result[key] = value
    return result


def reject_constant(value):
    raise ValueError("invalid_json_constant")


class SecurityBoundary:
    def __init__(self, app, registry: LiveIdentityRegistry, gateway: Gateway):
        self.app, self.registry, self.gateway = app, registry, gateway

    async def __call__(self, scope, receive, send):
        if scope["type"] == "websocket":
            reply = await run_in_threadpool(
                self.gateway.refuse, uuid.uuid4().hex, None, "unsupported_transport", 403
            )
            await send({"type": "websocket.close", "code": 1011 if reply.status == 503 else 1008})
            return
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        request = Request(scope, receive=receive)
        request_id = uuid.uuid4().hex
        principal = None

        async def refuse(reason, status):
            reply = await run_in_threadpool(self.gateway.refuse, request_id, principal, reason, status)
            await response(reply)(scope, receive, send)

        headers = request.headers
        try:
            credentials = headers.getlist("authorization")
            if len(credentials) == 1:
                principal = self.registry.authenticate(credentials[0])
        except Exception:
            await refuse("identity_unavailable", 503)
            return
        if principal is None:
            await refuse("authentication_required", 401)
            return
        hosts = headers.getlist("host")
        if len(hosts) != 1 or not re.fullmatch(r"(localhost|127\.0\.0\.1)(:[0-9]{1,5})?", hosts[0]):
            await refuse("invalid_host", 400)
            return
        if "origin" in headers:
            await refuse("browser_origin_rejected", 403)
            return
        if scope["path"] != "/v1/tool-calls" or scope["method"] != "POST":
            await refuse("route_not_available", 404)
            return
        if scope.get("query_string"):
            await refuse("query_parameters_rejected", 400)
            return
        content_types = headers.getlist("content-type")
        if len(content_types) != 1 or content_types[0].split(";")[0].strip().lower() != "application/json":
            await refuse("json_required", 415)
            return
        try:
            body = bytearray()
            async with asyncio.timeout(BODY_READ_TIMEOUT_SECONDS):
                async for chunk in request.stream():
                    if len(body) + len(chunk) > MAX_BODY_BYTES:
                        await refuse("request_too_large", 413)
                        return
                    body.extend(chunk)
            payload = json.loads(body.decode("utf-8"), object_pairs_hook=unique_object, parse_constant=reject_constant)
            call = ToolCall.model_validate(payload)
        except TimeoutError:
            await refuse("request_body_timeout", 408)
            return
        except (ValueError, UnicodeError, RecursionError, ValidationError):
            await refuse("invalid_request", 422)
            return
        except Exception:
            await refuse("request_unavailable", 503)
            return
        request.state.principal = principal
        request.state.call = call
        request.state.request_id = request_id
        await self.app(scope, receive, send)


def create_app(home: Path | None = None) -> FastAPI:
    home = home if home is not None else runtime_home()
    try:
        configuration = Configuration.model_validate_json((home / "config.json").read_text(encoding="utf-8"))
        store = Store(home / "guardian.sqlite3")
        registry = LiveIdentityRegistry(store)
        store.events(limit=1)  # Refuse startup when storage is missing or inaccessible.
        store.verify_audit()
    except Exception:
        raise RuntimeError("Guardian state is missing or invalid. Use the trusted local init command first.") from None
    gateway = Gateway(store)
    app = FastAPI(title="AI Agent Guardian", version=__version__, docs_url=None, redoc_url=None, openapi_url=None, debug=False)
    app.state.gateway = gateway
    app.add_middleware(SecurityBoundary, registry=registry, gateway=gateway)

    @app.post("/v1/tool-calls")
    async def tool_call(request: Request):
        try:
            reply = await run_in_threadpool(
                gateway.call, request.state.principal, request.state.call, request.state.request_id
            )
        except Exception:
            reply = await run_in_threadpool(
                gateway.refuse, request.state.request_id, request.state.principal, "gateway_unavailable", 503
            )
        return response(reply)

    return app
