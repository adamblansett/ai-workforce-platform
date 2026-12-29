"""FastAPI service exposing signed Phase 3/4 handoffs, Policy Control Plane, tracing, & DLQ."""

from __future__ import annotations

import os
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse
from pydantic import BaseModel, ConfigDict, Field

from workforce_platform.handoffs import (
    ContractValidationError,
    HandoffEngine,
    HITLGateError,
    WorkflowName,
)
from workforce_platform.models import AuditVerificationResult, HandoffResponse, HITLApproval
from workforce_platform.policy import (
    PolicyControlPlane,
    PolicyEvaluationRequest,
    PolicyEvaluationResult,
    TenantPolicy,
)
from workforce_platform.signing import SIGNATURE_HEADER, TIMESTAMP_HEADER, SignatureError
from workforce_platform.tracing import TraceparentMiddleware

DEFAULT_SIGNING_SECRET = "dev-workforce-signing-secret-do-not-use-in-prod"
PROMETHEUS_CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"
APP_VERSION = "0.3.0"


class DLQReplayRequest(BaseModel):
    """Request payload for safe DLQ replay."""

    model_config = ConfigDict(extra="forbid")

    actor: str = Field(default="operator", min_length=2)


class HandoffApproveRequest(BaseModel):
    """Request payload for explicit SoD-checked HITL approval."""

    model_config = ConfigDict(extra="forbid")

    correlation_id: str = Field(..., min_length=4, max_length=128)
    initiator_id: str = Field(..., min_length=2)
    approval: HITLApproval


def create_app(
    *,
    signing_secret: str | None = None,
    engine: HandoffEngine | None = None,
    policy_plane: PolicyControlPlane | None = None,
) -> FastAPI:
    """Create a configured FastAPI instance for the AI Workforce Platform."""
    resolved_secret = (
        signing_secret or os.getenv("WORKFORCE_SIGNING_SECRET") or DEFAULT_SIGNING_SECRET
    )
    active_engine = engine or HandoffEngine(signing_secret=resolved_secret)
    active_policies = policy_plane or PolicyControlPlane()

    application = FastAPI(
        title="AI Workforce Platform — Phase 3/4 Orchestration & Control Plane",
        version=APP_VERSION,
        description=(
            "Signed inter-agent event handoffs with HTTP 409 HITL/SoD gating, "
            "Policy Control Plane, W3C traceparent propagation, DLQ replay, "
            "SHA-256 audit chain, and Prometheus metrics."
        ),
    )
    application.add_middleware(TraceparentMiddleware)
    application.state.engine = active_engine
    application.state.policy_plane = active_policies

    async def _handle_handoff(workflow: WorkflowName, request: Request) -> HandoffResponse:
        raw_body = await request.body()
        ts_header = request.headers.get(TIMESTAMP_HEADER)
        sig_header = request.headers.get(SIGNATURE_HEADER)
        try:
            response = active_engine.process_handoff(
                workflow=workflow,
                raw_body=raw_body,
                timestamp_header=ts_header,
                signature_header=sig_header,
            )
            trace_id = getattr(request.state, "trace_id", None)
            if trace_id:
                response.details["trace_id"] = trace_id
            return response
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
            "version": APP_VERSION,
            "audit_chain_valid": verification.valid,
            "audit_chain_entries": verification.total_entries,
            "dlq_depth": len(active_engine.dlq_entries),
            "hitl_pending": active_engine.pending_hitl_count,
            "policy_count": len(active_policies.list_policies()),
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

    @application.post("/api/v1/handoffs/{workflow}/approve")
    async def approve_handoff(workflow: str, payload: HandoffApproveRequest) -> JSONResponse:
        try:
            wf = WorkflowName(workflow)
        except ValueError as exc:
            raise HTTPException(
                status_code=404,
                detail={"error": "unknown_workflow", "workflow": workflow},
            ) from exc
        try:
            result = active_engine.approve_handoff(
                wf,
                correlation_id=payload.correlation_id,
                initiator_id=payload.initiator_id,
                approval=payload.approval,
            )
        except PermissionError as exc:
            raise HTTPException(
                status_code=409,
                detail={"error": "sod_violation", "reason": str(exc)},
            ) from exc
        return JSONResponse(content=result)

    @application.get("/api/v1/dlq")
    async def list_dlq() -> JSONResponse:
        entries = [entry.model_dump(mode="json") for entry in active_engine.dlq_entries]
        return JSONResponse(content={"count": len(entries), "entries": entries})

    @application.post("/api/v1/dlq/{dlq_id}/replay")
    async def replay_dlq(
        dlq_id: str,
        payload: DLQReplayRequest | None = None,
    ) -> JSONResponse:
        actor = payload.actor if payload is not None else "operator"
        try:
            result = active_engine.replay_dlq(dlq_id, actor=actor)
        except KeyError as exc:
            raise HTTPException(
                status_code=404,
                detail={"error": "dlq_entry_not_found", "dlq_id": dlq_id},
            ) from exc
        return JSONResponse(content=result)

    @application.get("/api/v1/policies")
    async def list_policies() -> JSONResponse:
        return JSONResponse(content=active_policies.snapshot())

    @application.post("/api/v1/policies", response_model=TenantPolicy, status_code=201)
    async def upsert_policy(policy: TenantPolicy) -> TenantPolicy:
        return active_policies.upsert_policy(policy)

    @application.post("/api/v1/policies/evaluate", response_model=PolicyEvaluationResult)
    async def evaluate_policy(req: PolicyEvaluationRequest) -> PolicyEvaluationResult:
        return active_policies.evaluate(req)

    @application.get("/api/v1/audit/verify", response_model=AuditVerificationResult)
    async def verify_audit_chain() -> AuditVerificationResult:
        return active_engine.audit_chain.verify()

    return application


app = create_app()
