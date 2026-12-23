"""The MCP server over HTTP (Streamable HTTP), for assistants that are not on this machine.

    python -m app.mcp_server --http

Every request must carry "Authorization: Bearer <MCP_TOKEN>". The token may be left out only on a public demo (DEMO_ACCOUNT),
where the data is a sample anyone may read, and then a rate limit is required instead. Each request stands alone (no sessions),
so any number of instances can serve it and an idle one can be stopped.
"""

import hmac
import ipaddress
import os
import sys
import time
from collections.abc import Callable

import uvicorn
from mcp.server.transport_security import TransportSecuritySettings
from starlette.datastructures import Headers
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from . import db
from .config import settings

PORT = 8001
MIN_TOKEN_LENGTH = 32
MAX_BODY = 64 * 1024  # Tool calls are small. The SDK's default is 4 MiB
HOUR_FACTOR = 10      # An address may make this many times its per-minute limit in an hour,
TOTAL_FACTOR = 4      # and all addresses together this many times it in a minute


def client_ip(headers: Headers, hops: int) -> str:
    """The client's address: the entry of X-Forwarded-For that the outermost trusted proxy appended. Same rule as the web's."""
    parts = [p.strip() for p in headers.get("x-forwarded-for", "").split(",")]
    if hops < 1 or len(parts) < hops:
        return ""
    try:
        return str(ipaddress.ip_address(parts[-hops]))
    except ValueError:
        return ""


def rate_limiter(limit: int, window: float = 60, max_keys: int = 20_000) -> Callable[..., int]:
    """Counts requests per key in this process's memory: 0 while the key is within `limit` per window, otherwise the seconds
    until it may try again. Memory stays bounded: at `max_keys` keys, ended windows are dropped, then everything."""
    seen: dict[str, list[float]] = {}  # key -> [window start, count]

    def hit(key: str, now: float | None = None) -> int:
        now = time.monotonic() if now is None else now
        entry = seen.get(key)
        if not entry or now - entry[0] >= window:
            if len(seen) >= max_keys:
                for k in [k for k, v in seen.items() if now - v[0] >= window]:
                    del seen[k]
                if len(seen) >= max_keys:
                    seen.clear()
            entry = seen[key] = [now, 0]
        entry[1] += 1
        return max(1, int(entry[0] + window - now + 0.999)) if entry[1] > limit else 0

    return hit


class Guard:
    """Checks every request before the MCP server sees it: the rate limit first, so that guessing tokens is limited too."""

    def __init__(self, app: ASGIApp, token: str, limit: int, hops: int) -> None:
        self.app, self.token, self.hops = app, token.encode(), hops
        # A request counts against the next limit only if it passed the one before, so one noisy address cannot use up
        # the hour or the total for everyone else
        self.limits = [] if not limit else [
            (rate_limiter(limit), True), (rate_limiter(limit * HOUR_FACTOR, 3600), True),
            (rate_limiter(limit * TOTAL_FACTOR, max_keys=1), False)]

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        refusal = self.refuse(scope["path"], Headers(scope=scope))
        if refusal:
            return await refusal(scope, receive, send)
        await self.app(scope, receive, send)

    def refuse(self, path: str, headers: Headers) -> JSONResponse | None:
        if path == "/health":
            return JSONResponse({"status": "ok"})
        if self.limits:
            ip = client_ip(headers, self.hops)
            if not ip:
                return JSONResponse({"error": "The rate limit needs the client's address: check TRUSTED_PROXY_HOPS"}, 500)
            for hit, per_address in self.limits:
                wait = hit(ip if per_address else "")
                if wait:
                    return JSONResponse({"error": f"Too many requests. Try again in {wait} seconds"}, 429,
                                        {"retry-after": str(wait)})
        if self.token:
            scheme, _, given = headers.get("authorization", "").partition(" ")
            if scheme.lower() != "bearer" or not hmac.compare_digest(given.strip().encode(), self.token):
                return JSONResponse({"error": "Send the MCP token as: Authorization: Bearer <token>"}, 401,
                                    {"www-authenticate": "Bearer"})
        return None


def check_settings() -> str | None:
    """Why the server must not start with these settings, or None."""
    s = settings
    if s.mcp_token and len(s.mcp_token) < MIN_TOKEN_LENGTH:
        return f"MCP_TOKEN must be at least {MIN_TOKEN_LENGTH} characters (for example: openssl rand -hex 32)"
    if not s.mcp_token and not s.demo_account:
        return "MCP_TOKEN is required: without it anyone who can reach this port could read the data"
    if not s.mcp_token and s.mcp_rate_limit < 1:
        return "A public demo without MCP_TOKEN needs MCP_RATE_LIMIT_PER_MINUTE"
    if s.mcp_rate_limit > 0 and s.trusted_proxy_hops < 1:
        return ("MCP_RATE_LIMIT_PER_MINUTE needs TRUSTED_PROXY_HOPS: the number of proxies in front that append the client's "
                "address to X-Forwarded-For")
    return None


def build() -> ASGIApp:
    from .mcp_server import server

    hosts = [h.strip() for h in settings.mcp_allowed_hosts.split(",") if h.strip()]
    # Origin is not checked: the token travels in a header that a web page cannot make a browser send
    security = TransportSecuritySettings(enable_dns_rebinding_protection=bool(hosts), allowed_hosts=hosts, validate_origin=False)
    app = server.streamable_http_app(stateless_http=True, json_response=True, max_request_body_size=MAX_BODY,
                                     transport_security=security, host="0.0.0.0")
    return Guard(app, settings.mcp_token, max(settings.mcp_rate_limit, 0), settings.trusted_proxy_hops)


def serve() -> None:
    problem = check_settings()
    if problem:
        sys.exit(f"MCP over HTTP is not started. {problem}")
    os.environ["PGOPTIONS"] = "-c default_transaction_read_only=on"
    if settings.mcp_db_password:
        db.connect_as_reader()
    db.pool.open(wait=True, timeout=60)
    with db.pool:
        uvicorn.run(build(), host="0.0.0.0", port=int(os.getenv("PORT") or PORT), log_level="warning", access_log=False,
                    proxy_headers=False, server_header=False)
