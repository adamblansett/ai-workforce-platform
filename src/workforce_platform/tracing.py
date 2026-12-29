"""W3C Trace Context (`traceparent`) propagation middleware and helpers."""

from __future__ import annotations

import re
import secrets
from collections.abc import Awaitable, Callable

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware

TRACEPARENT_HEADER = "traceparent"
_TRACEPARENT_RE = re.compile(
    r"^(?P<version>[0-9a-f]{2})-(?P<trace_id>[0-9a-f]{32})-"
    r"(?P<span_id>[0-9a-f]{16})-(?P<flags>[0-9a-f]{2})$"
)
_ZERO_TRACE = "0" * 32
_ZERO_SPAN = "0" * 16


def normalize_or_create_traceparent(incoming: str | None) -> tuple[str, str]:
    """Validate incoming W3C `traceparent` or create a new trace context.

    Returns `(traceparent_header, trace_id)`.
    """
    if incoming:
        match = _TRACEPARENT_RE.match(incoming.strip().lower())
        if match:
            version = match.group("version")
            trace_id = match.group("trace_id")
            span_id = match.group("span_id")
            flags = match.group("flags")
            if version != "ff" and trace_id != _ZERO_TRACE and span_id != _ZERO_SPAN:
                return f"{version}-{trace_id}-{span_id}-{flags}", trace_id

    trace_id = secrets.token_hex(16)
    span_id = secrets.token_hex(8)
    return f"00-{trace_id}-{span_id}-01", trace_id


class TraceparentMiddleware(BaseHTTPMiddleware):
    """Propagate W3C `traceparent` header across requests and responses."""

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        header_val, trace_id = normalize_or_create_traceparent(
            request.headers.get(TRACEPARENT_HEADER)
        )
        request.state.traceparent = header_val
        request.state.trace_id = trace_id
        response = await call_next(request)
        response.headers[TRACEPARENT_HEADER] = header_val
        return response
