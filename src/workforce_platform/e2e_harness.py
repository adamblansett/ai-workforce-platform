"""Live multi-service HTTP E2E harness for signed Phase 3 inter-agent handoffs."""

from __future__ import annotations

import json
import socket
import threading
import time
from collections.abc import Generator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any

import httpx
import uvicorn

from workforce_platform.api import create_app
from workforce_platform.signing import build_signed_headers


def _pick_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@dataclass(frozen=True)
class LiveOrchestratorInstance:
    """Handle pointing to an ephemeral live HTTP uvicorn instance."""

    base_url: str
    signing_secret: str

    def send_signed_handoff(
        self,
        workflow: str,
        payload: dict[str, Any],
        *,
        traceparent: str | None = None,
    ) -> httpx.Response:
        raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
        headers = build_signed_headers(raw, self.signing_secret)
        if traceparent:
            headers["traceparent"] = traceparent
        with httpx.Client(timeout=10.0) as client:
            return client.post(
                f"{self.base_url}/api/v1/handoffs/{workflow}",
                content=raw,
                headers=headers,
            )


@contextmanager
def run_live_orchestrator(
    *,
    signing_secret: str = "e2e-live-signing-secret-2026",
) -> Generator[LiveOrchestratorInstance, None, None]:
    """Boot the FastAPI orchestrator over real TCP HTTP in a background thread."""
    port = _pick_free_port()
    app = create_app(signing_secret=signing_secret)
    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        log_level="warning",
    )
    server = uvicorn.Server(config)
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()

    base_url = f"http://127.0.0.1:{port}"
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        try:
            with httpx.Client(timeout=1.0) as client:
                if client.get(f"{base_url}/health").status_code == 200:
                    break
        except httpx.HTTPError:
            time.sleep(0.05)
    else:
        server.should_exit = True
        thread.join(timeout=3.0)
        raise RuntimeError(f"Live orchestrator failed to start at {base_url}")

    try:
        yield LiveOrchestratorInstance(base_url=base_url, signing_secret=signing_secret)
    finally:
        server.should_exit = True
        thread.join(timeout=5.0)
