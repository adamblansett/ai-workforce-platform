"""Pydantic v2 models for inter-agent handoffs, HITL gates, DLQ, and audit chain."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


class HITLApproval(BaseModel):
    """Human-in-the-Loop approval metadata enforcing Segregation of Duties (SoD)."""

    model_config = ConfigDict(extra="forbid")

    approver_id: str = Field(..., min_length=2)
    approver_role: str = Field(..., min_length=2)
    approved_at: datetime
    ticket_id: str = Field(..., min_length=3)
    rationale: str | None = None


class POLineItem(BaseModel):
    """Line item within an approved purchase order."""

    model_config = ConfigDict(extra="forbid")

    sku: str = Field(..., min_length=1)
    description: str = Field(..., min_length=1)
    quantity: int = Field(..., ge=1)
    unit_price_usd: float = Field(..., gt=0)


class ProcurementPOPayload(BaseModel):
    """Payload for `procurement.po.approved.v1` events."""

    model_config = ConfigDict(extra="forbid")

    po_number: str = Field(..., pattern=r"^PO-[0-9]{4,10}$")
    vendor_id: str = Field(..., min_length=3)
    vendor_name: str = Field(..., min_length=2)
    cost_center: str = Field(..., min_length=2)
    currency: Literal["USD", "EUR", "GBP"]
    amount_usd: float = Field(..., gt=0)
    requester_id: str = Field(..., min_length=2)
    payment_terms: Literal["NET15", "NET30", "NET45", "NET60"]
    three_way_match_ready: bool = True
    line_items: list[POLineItem] = Field(..., min_length=1)


class ProcurementPOEvent(BaseModel):
    """Envelope for `ai-procurement-manager` -> `ai-finance-ops` handoff."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"]
    event_type: Literal["procurement.po.approved.v1"]
    delivery_id: str = Field(..., min_length=8, max_length=128)
    correlation_id: str = Field(..., min_length=4, max_length=128)
    source_agent: Literal["ai-procurement-manager"]
    target_agent: Literal["ai-finance-ops"]
    occurred_at: datetime
    approval: HITLApproval | None = None
    payload: ProcurementPOPayload


class ComplianceDSARPayload(BaseModel):
    """Payload for `compliance.dsar.triggered.v1` events."""

    model_config = ConfigDict(extra="forbid")

    dsar_id: str = Field(..., pattern=r"^DSAR-[0-9]{4,10}$")
    subject_id_hash: str = Field(..., min_length=16)
    jurisdiction: Literal["GDPR", "CCPA", "CPRA", "UK-GDPR"]
    request_type: Literal["access", "portability", "rectification", "erasure"]
    initiator_id: str = Field(..., min_length=2)
    sla_due_at: datetime
    identity_verified: bool
    legal_hold: bool = False
    target_datastores: list[str] = Field(..., min_length=1)


class ComplianceDSAREvent(BaseModel):
    """Envelope for `ai-compliance-auditor` -> `ai-data-governance` handoff."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"]
    event_type: Literal["compliance.dsar.triggered.v1"]
    delivery_id: str = Field(..., min_length=8, max_length=128)
    correlation_id: str = Field(..., min_length=4, max_length=128)
    source_agent: Literal["ai-compliance-auditor"]
    target_agent: Literal["ai-data-governance"]
    occurred_at: datetime
    approval: HITLApproval | None = None
    payload: ComplianceDSARPayload


class QAReleaseIncidentPayload(BaseModel):
    """Payload for `qa.release.incident.v1` events."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str = Field(..., pattern=r"^INC-[0-9]{4,10}$")
    release_version: str = Field(..., min_length=2)
    service_name: str = Field(..., min_length=2)
    environment: Literal["staging", "canary", "production"]
    severity: Literal["SEV1", "SEV2", "SEV3", "SEV4"]
    triggered_by: str = Field(..., min_length=2)
    recommended_action: Literal["triage", "scale_out", "feature_flag_disable", "rollback"]
    runbook_id: str = Field(..., min_length=3)
    error_rate_pct: float = Field(default=0.0, ge=0.0, le=100.0)
    failing_checks: list[str] = Field(..., min_length=1)


class QAReleaseIncidentEvent(BaseModel):
    """Envelope for `ai-qa-release-engineer` -> `ai-it-admin` handoff."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["1.0"]
    event_type: Literal["qa.release.incident.v1"]
    delivery_id: str = Field(..., min_length=8, max_length=128)
    correlation_id: str = Field(..., min_length=4, max_length=128)
    source_agent: Literal["ai-qa-release-engineer"]
    target_agent: Literal["ai-it-admin"]
    occurred_at: datetime
    approval: HITLApproval | None = None
    payload: QAReleaseIncidentPayload


class HandoffResponse(BaseModel):
    """Successful handoff dispatch response."""

    status: Literal["accepted"] = "accepted"
    workflow: str
    delivery_id: str
    correlation_id: str
    source_agent: str
    target_agent: str
    idempotent_replay: bool
    action_taken: str
    audit_index: int
    audit_hash: str
    sla_remaining_hours: float | None = None
    details: dict[str, Any] = Field(default_factory=dict)


class HITLGateErrorDetail(BaseModel):
    """Structured HTTP 409 payload returned when HITL approval or SoD is required."""

    error: Literal["hitl_approval_required"] = "hitl_approval_required"
    workflow: str
    delivery_id: str
    correlation_id: str
    required_role: str
    policy_rule: str
    hitl_ticket_id: str
    reason: str
    audit_hash: str


class DeadLetterEntry(BaseModel):
    """Record captured in the Dead-Letter Queue (DLQ) for failed deliveries."""

    dlq_id: str
    received_at: str
    workflow: str
    error_code: str
    reason: str
    delivery_id: str | None = None
    correlation_id: str | None = None
    raw_body_sha256: str
    payload_preview: str


class AuditRecord(BaseModel):
    """Single immutable record in the SHA-256 hash-chained audit ledger."""

    index: int
    timestamp: str
    workflow: str
    event_type: str
    delivery_id: str
    correlation_id: str
    source_agent: str
    target_agent: str
    outcome: str
    details: dict[str, Any]
    prev_hash: str
    entry_hash: str


class AuditVerificationResult(BaseModel):
    """Verification result returned by `/api/v1/audit/verify`."""

    valid: bool
    total_entries: int
    head_hash: str
    broken_index: int | None = None
    reason: str | None = None
