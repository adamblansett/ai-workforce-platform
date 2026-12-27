"""FastAPI service exposing signed Phase 3 inter-agent handoffs, DLQ, audit, and metrics."""

from __future__ import annotations

import os
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse

from workforce_platform.handoffs import (
    ContractValidationError,
    HandoffEngine,
    HITLGateError,
    WorkflowName,
)
from workforce_platform.models import AuditVerificationResult, HandoffResponse
from workforce_platform.signing import SIGNATURE_HEADER, TIMESTAMP_HEADER, SignatureError

DEFAULT_SIGNING_SECRET = "dev-workforce-signing-secret-do-not-use-in-prod"
PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"


def create_app(
    *,
    signing_secret: str | None = None,
    engine: HandoffEngine | None = None,
) -> FastAPI:
    """Create a configured FastAPI instance for the AI Workforce Platform."""
    resolved_secret = (
        signing_secret
        or os.getenv("WORKFORCE_SIGNING_SECRET")
        or DEFAULT_SIGNING_SECRET
    )
    active_engine = engine or HandoffEngine(signing_secret=resolved_secret)

    application = FastAPI(
        title="AI Workforce Platform — Phase 3 Orchestration & Observability",
        version="0.1.0",
        description=(
            "Signed inter-agent event handoffs with HTTP 409 HITL/SoD gating, "
            "idempotency ledger, DLQ, SHA-256 audit chain, and Prometheus metrics."
        ),
    )
    application.state.engine = active_engine

    async def _handle_handoff(workflow: WorkflowName, request: Request) -> HandoffResponse:
        raw_body = await request.body()
        ts_header = request.headers.get(TIMESTAMP_HEADER)
        sig_header = request.headers.get(SIGNATURE_HEADER)
        try:
            return active_engine.process_handoff(
                workflow=workflow,
                raw_body=raw_body,
                timestamp_header=ts_header,
                signature_header=sig_header,
            )
        except SignatureError as exc:
            raise HTTPException(
                status_code=401,
                detail={"error": "signature_verification_failed", "reason": str(exc)},
            ) from exc
        except ContractValidationError as exc:
            raise HTTPException(
                status_code=422,
                detail={
                    "error": "contract_validation_failed",
                    "dlq_id": exc.dlq_id,
                    "reason": str(exc),
                },
            ) from exc
        except HITLGateError as exc:
            raise HTTPException(
                status_code=409,
                detail=exc.detail.model_dump(mode="json"),
            ) from exc

    @application.get("/health")
    async def health() -> dict[str, Any]:
        verification = active_engine.audit_chain.verify()
        return {
            "status": "ok" if verification.valid else "degraded",
            "service": "ai-workforce-platform",
            "version": "0.1.0",
            "audit_chain_valid": verification.valid,
            "audit_chain_entries": verification.total_entries,
            "dlq_depth": len(active_engine.dlq_entries),
            "hitl_pending": active_engine.pending_hitl_count,
        }

    @application.get("/metrics")
    async def metrics() -> PlainTextResponse:
        return PlainTextResponse(
            content=active_engine.render_metrics(),
            media_type=PROMETHEUS_CONTENT_TYPE,
        )

    @application.post(
        "/api/v1/handoffs/procurement-to-finance",
        response_model=HandoffResponse,
    )
    async def handoff_procurement_to_finance(request: Request) -> HandoffResponse:
        return await _handle_handoff(WorkflowName.PROCUREMENT_TO_FINANCE, request)

    @application.post(
        "/api/v1/handoffs/compliance-to-governance",
        response_model=HandoffResponse,
    )
    async def handoff_compliance_to_governance(request: Request) -> HandoffResponse:
        return await _handle_handoff(WorkflowName.COMPLIANCE_TO_GOVERNANCE, request)

    @application.post(
        "/api/v1/handoffs/qa-to-it-admin",
        response_model=HandoffResponse,
    )
    async def handoff_qa_to_it_admin(request: Request) -> HandoffResponse:
        return await _handle_handoff(WorkflowName.QA_TO_IT_ADMIN, request)

    @application.get("/api/v1/dlq")
    async def list_dlq() -> JSONResponse:
        entries = [entry.model_dump(mode="json") for entry in active_engine.dlq_entries]
        return JSONResponse(content={"count": len(entries), "entries": entries})

    @application.get("/api/v1/audit/verify", response_model=AuditVerificationResult)
    async def verify_audit_chain() -> AuditVerificationResult:
        return active_engine.audit_chain.verify()

    return application


app = create_app()
