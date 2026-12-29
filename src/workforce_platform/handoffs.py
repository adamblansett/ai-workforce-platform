"""Event router, JSON Schema validation, DLQ, idempotency, HITL gating, and audit chain."""

from __future__ import annotations

import hashlib
import json
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker
from pydantic import ValidationError

from workforce_platform.models import (
    AuditRecord,
    AuditVerificationResult,
    ComplianceDSAREvent,
    DeadLetterEntry,
    HandoffResponse,
    HITLApproval,
    HITLGateErrorDetail,
    ProcurementPOEvent,
    QAReleaseIncidentEvent,
)
from workforce_platform.signing import (
    DEFAULT_REPLAY_WINDOW_SECONDS,
    SignatureError,
    verify_signature,
)

GENESIS_HASH = "0" * 64
PROCUREMENT_HITL_THRESHOLD_USD = 10_000.0

DEFAULT_CONTRACTS_DIR = Path(__file__).resolve().parents[2] / "contracts"

PHASE_AGENTS: tuple[tuple[str, str], ...] = (
    ("ai-executive-assistant", "phase1"),
    ("ai-sales-sdr", "phase1"),
    ("ai-customer-support", "phase1"),
    ("ai-procurement-manager", "phase2"),
    ("ai-finance-ops", "phase2"),
    ("ai-compliance-auditor", "phase2"),
    ("ai-data-governance", "phase2"),
    ("ai-qa-release-engineer", "phase2"),
    ("ai-it-admin", "phase2"),
    ("ai-workforce-orchestrator", "phase3"),
)


class WorkflowName(StrEnum):
    """Supported Phase 3 inter-agent handoff routes."""

    PROCUREMENT_TO_FINANCE = "procurement-to-finance"
    COMPLIANCE_TO_GOVERNANCE = "compliance-to-governance"
    QA_TO_IT_ADMIN = "qa-to-it-admin"


@dataclass(frozen=True)
class WorkflowSpec:
    """Metadata binding a workflow to its contract schema and agent pair."""

    schema_filename: str
    event_type: str
    source_agent: str
    target_agent: str


WORKFLOW_SPECS: dict[WorkflowName, WorkflowSpec] = {
    WorkflowName.PROCUREMENT_TO_FINANCE: WorkflowSpec(
        schema_filename="procurement_po_approved.v1.json",
        event_type="procurement.po.approved.v1",
        source_agent="ai-procurement-manager",
        target_agent="ai-finance-ops",
    ),
    WorkflowName.COMPLIANCE_TO_GOVERNANCE: WorkflowSpec(
        schema_filename="compliance_dsar_triggered.v1.json",
        event_type="compliance.dsar.triggered.v1",
        source_agent="ai-compliance-auditor",
        target_agent="ai-data-governance",
    ),
    WorkflowName.QA_TO_IT_ADMIN: WorkflowSpec(
        schema_filename="qa_release_incident.v1.json",
        event_type="qa.release.incident.v1",
        source_agent="ai-qa-release-engineer",
        target_agent="ai-it-admin",
    ),
}


class ContractValidationError(ValueError):
    """Raised when an event fails JSON parsing or JSON Schema contract validation."""

    def __init__(self, message: str, *, dlq_id: str) -> None:
        super().__init__(message)
        self.dlq_id = dlq_id


class HITLGateError(RuntimeError):
    """Raised when a handoff is paused for Human-in-the-Loop approval (HTTP 409)."""

    def __init__(self, detail: HITLGateErrorDetail) -> None:
        super().__init__(detail.reason)
        self.detail = detail


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _compute_audit_hash(record_payload: dict[str, Any]) -> str:
    canonical = json.dumps(record_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class AuditChain:
    """Append-only SHA-256 tamper-evident audit ledger."""

    def __init__(self) -> None:
        self._entries: list[AuditRecord] = []
        self._lock = threading.Lock()

    @property
    def entries(self) -> list[AuditRecord]:
        with self._lock:
            return list(self._entries)

    def append(
        self,
        *,
        workflow: str,
        event_type: str,
        delivery_id: str,
        correlation_id: str,
        source_agent: str,
        target_agent: str,
        outcome: str,
        details: dict[str, Any],
    ) -> AuditRecord:
        with self._lock:
            index = len(self._entries)
            prev_hash = self._entries[-1].entry_hash if self._entries else GENESIS_HASH
            timestamp = _utc_now_iso()
            hash_input = {
                "index": index,
                "timestamp": timestamp,
                "workflow": workflow,
                "event_type": event_type,
                "delivery_id": delivery_id,
                "correlation_id": correlation_id,
                "source_agent": source_agent,
                "target_agent": target_agent,
                "outcome": outcome,
                "details": details,
                "prev_hash": prev_hash,
            }
            entry_hash = _compute_audit_hash(hash_input)
            record = AuditRecord(
                index=index,
                timestamp=timestamp,
                workflow=workflow,
                event_type=event_type,
                delivery_id=delivery_id,
                correlation_id=correlation_id,
                source_agent=source_agent,
                target_agent=target_agent,
                outcome=outcome,
                details=details,
                prev_hash=prev_hash,
                entry_hash=entry_hash,
            )
            self._entries.append(record)
            return record

    def verify(self) -> AuditVerificationResult:
        with self._lock:
            expected_prev = GENESIS_HASH
            for idx, entry in enumerate(self._entries):
                if entry.index != idx:
                    return AuditVerificationResult(
                        valid=False,
                        total_entries=len(self._entries),
                        head_hash=self._entries[-1].entry_hash,
                        broken_index=idx,
                        reason=f"Index mismatch at {idx}: found {entry.index}",
                    )
                if entry.prev_hash != expected_prev:
                    return AuditVerificationResult(
                        valid=False,
                        total_entries=len(self._entries),
                        head_hash=self._entries[-1].entry_hash,
                        broken_index=idx,
                        reason=f"Broken prev_hash link at index {idx}",
                    )
                recomputed = _compute_audit_hash(
                    {
                        "index": entry.index,
                        "timestamp": entry.timestamp,
                        "workflow": entry.workflow,
                        "event_type": entry.event_type,
                        "delivery_id": entry.delivery_id,
                        "correlation_id": entry.correlation_id,
                        "source_agent": entry.source_agent,
                        "target_agent": entry.target_agent,
                        "outcome": entry.outcome,
                        "details": entry.details,
                        "prev_hash": entry.prev_hash,
                    }
                )
                if recomputed != entry.entry_hash:
                    return AuditVerificationResult(
                        valid=False,
                        total_entries=len(self._entries),
                        head_hash=self._entries[-1].entry_hash,
                        broken_index=idx,
                        reason=f"SHA-256 hash tamper detected at index {idx}",
                    )
                expected_prev = entry.entry_hash

            head_hash = self._entries[-1].entry_hash if self._entries else GENESIS_HASH
            return AuditVerificationResult(
                valid=True,
                total_entries=len(self._entries),
                head_hash=head_hash,
                broken_index=None,
                reason=None,
            )


class ContractRegistry:
    """Loads and validates canonical JSON Schema contracts from `contracts/`."""

    def __init__(self, contracts_dir: Path | None = None) -> None:
        self._contracts_dir = contracts_dir or DEFAULT_CONTRACTS_DIR
        self._validators: dict[WorkflowName, Draft202012Validator] = {}
        self._schemas: dict[WorkflowName, dict[str, Any]] = {}
        for workflow, spec in WORKFLOW_SPECS.items():
            schema_path = self._contracts_dir / spec.schema_filename
            schema_data: dict[str, Any] = json.loads(schema_path.read_text(encoding="utf-8"))
            Draft202012Validator.check_schema(schema_data)
            self._schemas[workflow] = schema_data
            self._validators[workflow] = Draft202012Validator(
                schema_data,
                format_checker=FormatChecker(),
            )

    def validate(self, workflow: WorkflowName, payload: Any) -> list[str]:
        validator = self._validators[workflow]
        errors = sorted(validator.iter_errors(payload), key=lambda err: list(err.path))
        return [
            f"{'.'.join(str(p) for p in err.path) or '<root>'}: {err.message}"
            for err in errors
        ]

    def get_schema(self, workflow: WorkflowName) -> dict[str, Any]:
        return self._schemas[workflow]


class PrometheusMetrics:
    """Thread-safe in-memory Prometheus exposition collector."""

    DURATION_BUCKETS: tuple[float, ...] = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5)
    HITL_WAIT_BUCKETS: tuple[float, ...] = (1.0, 10.0, 60.0, 300.0, 900.0, 3600.0, 14400.0)

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._handoff_counts: dict[tuple[str, str, str, str], int] = {}
        self._duration_buckets: dict[str, list[int]] = {}
        self._duration_sum: dict[str, float] = {}
        self._duration_count: dict[str, int] = {}
        self._hitl_wait_buckets: dict[tuple[str, str], list[int]] = {}
        self._hitl_wait_sum: dict[tuple[str, str], float] = {}
        self._hitl_wait_count: dict[tuple[str, str], int] = {}
        self._dsar_sla_seconds: dict[tuple[str, str], float] = {}

    def inc_handoff(
        self,
        workflow: str,
        source_agent: str,
        target_agent: str,
        status: str,
    ) -> None:
        key = (workflow, source_agent, target_agent, status)
        with self._lock:
            self._handoff_counts[key] = self._handoff_counts.get(key, 0) + 1

    def observe_duration(self, workflow: str, duration_seconds: float) -> None:
        with self._lock:
            buckets = self._duration_buckets.setdefault(
                workflow, [0] * len(self.DURATION_BUCKETS)
            )
            for idx, bound in enumerate(self.DURATION_BUCKETS):
                if duration_seconds <= bound:
                    buckets[idx] += 1
            self._duration_sum[workflow] = self._duration_sum.get(workflow, 0.0) + duration_seconds
            self._duration_count[workflow] = self._duration_count.get(workflow, 0) + 1

    def observe_hitl_wait(self, workflow: str, required_role: str, wait_seconds: float) -> None:
        key = (workflow, required_role)
        with self._lock:
            buckets = self._hitl_wait_buckets.setdefault(
                key, [0] * len(self.HITL_WAIT_BUCKETS)
            )
            for idx, bound in enumerate(self.HITL_WAIT_BUCKETS):
                if wait_seconds <= bound:
                    buckets[idx] += 1
            self._hitl_wait_sum[key] = self._hitl_wait_sum.get(key, 0.0) + wait_seconds
            self._hitl_wait_count[key] = self._hitl_wait_count.get(key, 0) + 1

    def set_dsar_sla(self, dsar_id: str, jurisdiction: str, remaining_seconds: float) -> None:
        with self._lock:
            self._dsar_sla_seconds[(dsar_id, jurisdiction)] = max(0.0, remaining_seconds)

    def render(
        self,
        *,
        dlq_by_workflow: dict[str, int],
        hitl_pending_by_key: dict[tuple[str, str], int],
        audit_valid: bool,
        audit_length: int,
    ) -> str:
        lines: list[str] = []
        with self._lock:
            lines.append(
                "# HELP workforce_handoffs_total Total signed inter-agent handoffs processed."
            )
            lines.append("# TYPE workforce_handoffs_total counter")
            for (wf, src, dst, status), count in sorted(self._handoff_counts.items()):
                lines.append(
                    f'workforce_handoffs_total{{workflow="{wf}",source_agent="{src}",'
                    f'target_agent="{dst}",status="{status}"}} {count}'
                )

            lines.append(
                "# HELP workforce_handoff_duration_seconds End-to-end handoff processing latency."
            )
            lines.append("# TYPE workforce_handoff_duration_seconds histogram")
            for wf in sorted(self._duration_count.keys()):
                buckets = self._duration_buckets[wf]
                for idx, bound in enumerate(self.DURATION_BUCKETS):
                    lines.append(
                        f'workforce_handoff_duration_seconds_bucket{{workflow="{wf}",'
                        f'le="{bound}"}} {buckets[idx]}'
                    )
                total_count = self._duration_count[wf]
                lines.append(
                    f'workforce_handoff_duration_seconds_bucket{{workflow="{wf}",'
                    f'le="+Inf"}} {total_count}'
                )
                lines.append(
                    f'workforce_handoff_duration_seconds_sum{{workflow="{wf}"}} '
                    f"{self._duration_sum[wf]:.6f}"
                )
                lines.append(
                    f'workforce_handoff_duration_seconds_count{{workflow="{wf}"}} {total_count}'
                )

            lines.append(
                "# HELP workforce_hitl_pending Current inter-agent handoffs awaiting HITL approval."
            )
            lines.append("# TYPE workforce_hitl_pending gauge")
            for (wf, role), count in sorted(hitl_pending_by_key.items()):
                lines.append(
                    f'workforce_hitl_pending{{workflow="{wf}",required_role="{role}"}} {count}'
                )

            lines.append(
                "# HELP workforce_hitl_wait_seconds Time spent waiting in the HTTP 409 HITL queue."
            )
            lines.append("# TYPE workforce_hitl_wait_seconds histogram")
            for (wf, role) in sorted(self._hitl_wait_count.keys()):
                buckets = self._hitl_wait_buckets[(wf, role)]
                for idx, bound in enumerate(self.HITL_WAIT_BUCKETS):
                    lines.append(
                        f'workforce_hitl_wait_seconds_bucket{{workflow="{wf}",'
                        f'required_role="{role}",le="{bound}"}} {buckets[idx]}'
                    )
                total_count = self._hitl_wait_count[(wf, role)]
                lines.append(
                    f'workforce_hitl_wait_seconds_bucket{{workflow="{wf}",'
                    f'required_role="{role}",le="+Inf"}} {total_count}'
                )
                lines.append(
                    f'workforce_hitl_wait_seconds_sum{{workflow="{wf}",'
                    f'required_role="{role}"}} {self._hitl_wait_sum[(wf, role)]:.6f}'
                )
                lines.append(
                    f'workforce_hitl_wait_seconds_count{{workflow="{wf}",'
                    f'required_role="{role}"}} {total_count}'
                )

            lines.append(
                "# HELP workforce_dlq_depth Current dead-letter queue depth by workflow."
            )
            lines.append("# TYPE workforce_dlq_depth gauge")
            for wf, count in sorted(dlq_by_workflow.items()):
                lines.append(f'workforce_dlq_depth{{workflow="{wf}"}} {count}')

            lines.append(
                "# HELP workforce_audit_chain_valid SHA-256 audit chain integrity status (1=valid)."
            )
            lines.append("# TYPE workforce_audit_chain_valid gauge")
            lines.append(f"workforce_audit_chain_valid {1 if audit_valid else 0}")

            lines.append(
                "# HELP workforce_audit_chain_entries_total Total records in the SHA-256 chain."
            )
            lines.append("# TYPE workforce_audit_chain_entries_total gauge")
            lines.append(f"workforce_audit_chain_entries_total {audit_length}")

            lines.append(
                "# HELP workforce_dsar_sla_remaining_seconds Seconds remaining until DSAR SLA due."
            )
            lines.append("# TYPE workforce_dsar_sla_remaining_seconds gauge")
            for (dsar_id, jurisdiction), secs in sorted(self._dsar_sla_seconds.items()):
                lines.append(
                    f'workforce_dsar_sla_remaining_seconds{{dsar_id="{dsar_id}",'
                    f'jurisdiction="{jurisdiction}"}} {secs:.2f}'
                )

            lines.append(
                "# HELP workforce_agent_up Availability gauge for Phase 1-3 AI Workforce agents."
            )
            lines.append("# TYPE workforce_agent_up gauge")
            for agent_name, phase in PHASE_AGENTS:
                lines.append(
                    f'workforce_agent_up{{agent="{agent_name}",phase="{phase}"}} 1'
                )

        return "\n".join(lines) + "\n"


@dataclass
class _PendingHITL:
    ticket_id: str
    workflow: str
    required_role: str
    created_monotonic: float


class HandoffEngine:
    """Core orchestrator for Phase 3 signed inter-agent event handoffs."""

    def __init__(
        self,
        signing_secret: str,
        *,
        contracts_dir: Path | None = None,
        replay_window_seconds: int = DEFAULT_REPLAY_WINDOW_SECONDS,
    ) -> None:
        if not signing_secret:
            raise ValueError("signing_secret must not be empty")
        self._signing_secret = signing_secret
        self._replay_window_seconds = replay_window_seconds
        self.contracts = ContractRegistry(contracts_dir=contracts_dir)
        self.audit_chain = AuditChain()
        self.metrics = PrometheusMetrics()
        self._lock = threading.Lock()
        self._dlq: list[DeadLetterEntry] = []
        self._idempotency_by_delivery: dict[tuple[str, str], HandoffResponse] = {}
        self._idempotency_by_correlation: dict[tuple[str, str], HandoffResponse] = {}
        self._pending_hitl: dict[tuple[str, str], _PendingHITL] = {}

    @property
    def dlq_entries(self) -> list[DeadLetterEntry]:
        with self._lock:
            return list(self._dlq)

    @property
    def pending_hitl_count(self) -> int:
        with self._lock:
            return len(self._pending_hitl)

    def _record_dlq(
        self,
        *,
        workflow: WorkflowName,
        error_code: str,
        reason: str,
        raw_body: bytes,
        delivery_id: str | None = None,
        correlation_id: str | None = None,
    ) -> DeadLetterEntry:
        entry = DeadLetterEntry(
            dlq_id=f"dlq-{uuid.uuid4().hex[:12]}",
            received_at=_utc_now_iso(),
            workflow=workflow.value,
            error_code=error_code,
            reason=reason,
            delivery_id=delivery_id,
            correlation_id=correlation_id,
            raw_body_sha256=hashlib.sha256(raw_body).hexdigest(),
            payload_preview=raw_body.decode("utf-8", errors="replace")[:256],
        )
        with self._lock:
            self._dlq.append(entry)
        return entry

    def _validate_hitl_approval(
        self,
        *,
        workflow: WorkflowName,
        spec: WorkflowSpec,
        delivery_id: str,
        correlation_id: str,
        approval: HITLApproval | None,
        required_role: str,
        initiator_id: str,
        policy_rule: str,
        reason: str,
    ) -> None:
        sod_violation = approval is not None and approval.approver_id == initiator_id
        role_mismatch = (
            approval is not None and approval.approver_role.lower() != required_role.lower()
        )
        if approval is None or sod_violation or role_mismatch:
            key = (workflow.value, correlation_id)
            with self._lock:
                pending = self._pending_hitl.get(key)
                if pending is None:
                    pending = _PendingHITL(
                        ticket_id=f"HITL-{uuid.uuid4().hex[:8].upper()}",
                        workflow=workflow.value,
                        required_role=required_role,
                        created_monotonic=time.monotonic(),
                    )
                    self._pending_hitl[key] = pending
            if approval is not None and sod_violation:
                full_reason = (
                    f"Segregation of Duties violation: approver_id '{approval.approver_id}' "
                    f"cannot match initiator '{initiator_id}'. {reason}"
                )
            elif approval is not None and role_mismatch:
                full_reason = (
                    f"Insufficient approval role '{approval.approver_role}'; "
                    f"required '{required_role}'. {reason}"
                )
            else:
                full_reason = reason

            audit_rec = self.audit_chain.append(
                workflow=workflow.value,
                event_type=spec.event_type,
                delivery_id=delivery_id,
                correlation_id=correlation_id,
                source_agent=spec.source_agent,
                target_agent=spec.target_agent,
                outcome="hitl_blocked",
                details={
                    "policy_rule": policy_rule,
                    "required_role": required_role,
                    "hitl_ticket_id": pending.ticket_id,
                    "reason": full_reason,
                },
            )
            self.metrics.inc_handoff(
                workflow.value, spec.source_agent, spec.target_agent, "hitl_blocked"
            )
            raise HITLGateError(
                HITLGateErrorDetail(
                    workflow=workflow.value,
                    delivery_id=delivery_id,
                    correlation_id=correlation_id,
                    required_role=required_role,
                    policy_rule=policy_rule,
                    hitl_ticket_id=pending.ticket_id,
                    reason=full_reason,
                    audit_hash=audit_rec.entry_hash,
                )
            )

        # Valid approval received: clear pending HITL entry if present and record wait time.
        key = (workflow.value, correlation_id)
        with self._lock:
            resolved = self._pending_hitl.pop(key, None)
        if resolved is not None:
            wait_seconds = max(0.0, time.monotonic() - resolved.created_monotonic)
            self.metrics.observe_hitl_wait(workflow.value, required_role, wait_seconds)

    def process_handoff(
        self,
        workflow: WorkflowName,
        raw_body: bytes,
        timestamp_header: str | None,
        signature_header: str | None,
        *,
        now: int | None = None,
    ) -> HandoffResponse:
        """Verify, validate, gate, route, and audit a signed inter-agent event."""
        start_time = time.monotonic()
        spec = WORKFLOW_SPECS[workflow]

        # 1. Verify HMAC-SHA256 signature and 300s replay window.
        try:
            verify_signature(
                raw_body,
                self._signing_secret,
                timestamp_header,
                signature_header,
                now=now,
                max_age_seconds=self._replay_window_seconds,
            )
        except SignatureError as exc:
            self._record_dlq(
                workflow=workflow,
                error_code="signature_verification_failed",
                reason=str(exc),
                raw_body=raw_body,
            )
            self.audit_chain.append(
                workflow=workflow.value,
                event_type=spec.event_type,
                delivery_id="unverified",
                correlation_id="unverified",
                source_agent=spec.source_agent,
                target_agent=spec.target_agent,
                outcome="auth_rejected",
                details={"reason": str(exc)},
            )
            self.metrics.inc_handoff(
                workflow.value, spec.source_agent, spec.target_agent, "auth_rejected"
            )
            self.metrics.observe_duration(workflow.value, time.monotonic() - start_time)
            raise

        # 2. Parse JSON and validate against canonical JSON Schema contract.
        try:
            parsed: Any = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            dlq_entry = self._record_dlq(
                workflow=workflow,
                error_code="invalid_json",
                reason=str(exc),
                raw_body=raw_body,
            )
            self.audit_chain.append(
                workflow=workflow.value,
                event_type=spec.event_type,
                delivery_id="malformed",
                correlation_id="malformed",
                source_agent=spec.source_agent,
                target_agent=spec.target_agent,
                outcome="dlq_rejected",
                details={"dlq_id": dlq_entry.dlq_id, "reason": str(exc)},
            )
            self.metrics.inc_handoff(
                workflow.value, spec.source_agent, spec.target_agent, "dlq_rejected"
            )
            self.metrics.observe_duration(workflow.value, time.monotonic() - start_time)
            raise ContractValidationError(
                f"Malformed JSON payload: {exc}", dlq_id=dlq_entry.dlq_id
            ) from exc

        delivery_id_hint = parsed.get("delivery_id") if isinstance(parsed, dict) else None
        correlation_id_hint = parsed.get("correlation_id") if isinstance(parsed, dict) else None

        schema_errors = self.contracts.validate(workflow, parsed)
        if schema_errors:
            reason = "; ".join(schema_errors)
            dlq_entry = self._record_dlq(
                workflow=workflow,
                error_code="schema_validation_failed",
                reason=reason,
                raw_body=raw_body,
                delivery_id=str(delivery_id_hint) if delivery_id_hint is not None else None,
                correlation_id=(
                    str(correlation_id_hint) if correlation_id_hint is not None else None
                ),
            )
            self.audit_chain.append(
                workflow=workflow.value,
                event_type=spec.event_type,
                delivery_id=str(delivery_id_hint or "unknown"),
                correlation_id=str(correlation_id_hint or "unknown"),
                source_agent=spec.source_agent,
                target_agent=spec.target_agent,
                outcome="dlq_rejected",
                details={"dlq_id": dlq_entry.dlq_id, "errors": schema_errors},
            )
            self.metrics.inc_handoff(
                workflow.value, spec.source_agent, spec.target_agent, "dlq_rejected"
            )
            self.metrics.observe_duration(workflow.value, time.monotonic() - start_time)
            raise ContractValidationError(
                f"Contract schema validation failed: {reason}", dlq_id=dlq_entry.dlq_id
            )

        # 3. Parse strongly-typed Pydantic model and check idempotency ledger.
        try:
            event = self._parse_event(workflow, parsed)
        except ValidationError as exc:
            dlq_entry = self._record_dlq(
                workflow=workflow,
                error_code="model_validation_failed",
                reason=str(exc),
                raw_body=raw_body,
                delivery_id=str(delivery_id_hint) if delivery_id_hint is not None else None,
                correlation_id=(
                    str(correlation_id_hint) if correlation_id_hint is not None else None
                ),
            )
            self.metrics.inc_handoff(
                workflow.value, spec.source_agent, spec.target_agent, "dlq_rejected"
            )
            raise ContractValidationError(
                f"Pydantic validation failed: {exc}", dlq_id=dlq_entry.dlq_id
            ) from exc

        with self._lock:
            existing = self._idempotency_by_delivery.get(
                (workflow.value, event.delivery_id)
            ) or self._idempotency_by_correlation.get((workflow.value, event.correlation_id))

        if existing is not None:
            replay_audit = self.audit_chain.append(
                workflow=workflow.value,
                event_type=spec.event_type,
                delivery_id=event.delivery_id,
                correlation_id=event.correlation_id,
                source_agent=spec.source_agent,
                target_agent=spec.target_agent,
                outcome="idempotent_replay",
                details={"original_audit_hash": existing.audit_hash},
            )
            self.metrics.inc_handoff(
                workflow.value, spec.source_agent, spec.target_agent, "idempotent_replay"
            )
            self.metrics.observe_duration(workflow.value, time.monotonic() - start_time)
            return existing.model_copy(
                update={
                    "idempotent_replay": True,
                    "audit_index": replay_audit.index,
                    "audit_hash": replay_audit.entry_hash,
                }
            )

        # 4. Evaluate HITL policy gates and route to downstream workflow handler.
        try:
            action_taken, details, sla_remaining_hours = self._route_event(workflow, spec, event)
        except HITLGateError:
            self.metrics.observe_duration(workflow.value, time.monotonic() - start_time)
            raise

        # 5. Append to SHA-256 tamper-evident audit chain and persist idempotency record.
        audit_rec = self.audit_chain.append(
            workflow=workflow.value,
            event_type=spec.event_type,
            delivery_id=event.delivery_id,
            correlation_id=event.correlation_id,
            source_agent=spec.source_agent,
            target_agent=spec.target_agent,
            outcome="accepted",
            details={
                "action_taken": action_taken,
                "approved_by": event.approval.approver_id if event.approval else None,
                "approver_role": event.approval.approver_role if event.approval else None,
                **details,
            },
        )
        response = HandoffResponse(
            workflow=workflow.value,
            delivery_id=event.delivery_id,
            correlation_id=event.correlation_id,
            source_agent=spec.source_agent,
            target_agent=spec.target_agent,
            idempotent_replay=False,
            action_taken=action_taken,
            audit_index=audit_rec.index,
            audit_hash=audit_rec.entry_hash,
            sla_remaining_hours=sla_remaining_hours,
            details=details,
        )
        with self._lock:
            self._idempotency_by_delivery[(workflow.value, event.delivery_id)] = response
            self._idempotency_by_correlation[(workflow.value, event.correlation_id)] = response

        self.metrics.inc_handoff(
            workflow.value, spec.source_agent, spec.target_agent, "accepted"
        )
        self.metrics.observe_duration(workflow.value, time.monotonic() - start_time)
        return response

    def _parse_event(
        self,
        workflow: WorkflowName,
        parsed: dict[str, Any],
    ) -> ProcurementPOEvent | ComplianceDSAREvent | QAReleaseIncidentEvent:
        if workflow is WorkflowName.PROCUREMENT_TO_FINANCE:
            return ProcurementPOEvent.model_validate(parsed)
        if workflow is WorkflowName.COMPLIANCE_TO_GOVERNANCE:
            return ComplianceDSAREvent.model_validate(parsed)
        return QAReleaseIncidentEvent.model_validate(parsed)

    def _route_event(
        self,
        workflow: WorkflowName,
        spec: WorkflowSpec,
        event: ProcurementPOEvent | ComplianceDSAREvent | QAReleaseIncidentEvent,
    ) -> tuple[str, dict[str, Any], float | None]:
        if isinstance(event, ProcurementPOEvent):
            payload = event.payload
            if payload.amount_usd > PROCUREMENT_HITL_THRESHOLD_USD:
                self._validate_hitl_approval(
                    workflow=workflow,
                    spec=spec,
                    delivery_id=event.delivery_id,
                    correlation_id=event.correlation_id,
                    approval=event.approval,
                    required_role="cfo",
                    initiator_id=payload.requester_id,
                    policy_rule="PO_AMOUNT_GT_10000_CFO_REQUIRED",
                    reason=(
                        f"Purchase order {payload.po_number} for ${payload.amount_usd:,.2f} "
                        f"exceeds the ${PROCUREMENT_HITL_THRESHOLD_USD:,.2f} autonomous limit "
                        "and requires CFO approval before AP booking."
                    ),
                )
            voucher_id = f"APV-{payload.po_number.split('-')[-1]}"
            return (
                "ap_booking_scheduled",
                {
                    "po_number": payload.po_number,
                    "vendor_id": payload.vendor_id,
                    "amount_usd": payload.amount_usd,
                    "cost_center": payload.cost_center,
                    "ap_voucher_id": voucher_id,
                    "hitl_approved": event.approval is not None,
                },
                None,
            )

        if isinstance(event, ComplianceDSAREvent):
            dsar = event.payload
            due_dt = (
                dsar.sla_due_at
                if dsar.sla_due_at.tzinfo is not None
                else dsar.sla_due_at.replace(tzinfo=UTC)
            )
            remaining_seconds = max(0.0, (due_dt - datetime.now(UTC)).total_seconds())
            remaining_hours = round(remaining_seconds / 3600.0, 2)
            self.metrics.set_dsar_sla(dsar.dsar_id, dsar.jurisdiction, remaining_seconds)

            if dsar.request_type == "erasure":
                self._validate_hitl_approval(
                    workflow=workflow,
                    spec=spec,
                    delivery_id=event.delivery_id,
                    correlation_id=event.correlation_id,
                    approval=event.approval,
                    required_role="dpo",
                    initiator_id=dsar.initiator_id,
                    policy_rule="DSAR_ERASURE_DPO_REQUIRED",
                    reason=(
                        f"DSAR erasure request {dsar.dsar_id} ({dsar.jurisdiction}) requires "
                        "Data Protection Officer (DPO) sign-off before irreversible deletion."
                    ),
                )
                action = "dsar_erasure_dispatched"
            else:
                action = f"dsar_{dsar.request_type}_dispatched"

            return (
                action,
                {
                    "dsar_id": dsar.dsar_id,
                    "jurisdiction": dsar.jurisdiction,
                    "request_type": dsar.request_type,
                    "target_datastores": dsar.target_datastores,
                    "legal_hold": dsar.legal_hold,
                    "hitl_approved": event.approval is not None,
                },
                remaining_hours,
            )

        # QAReleaseIncidentEvent
        inc = event.payload
        if inc.environment == "production" and inc.recommended_action == "rollback":
            self._validate_hitl_approval(
                workflow=workflow,
                spec=spec,
                delivery_id=event.delivery_id,
                correlation_id=event.correlation_id,
                approval=event.approval,
                required_role="it-lead",
                initiator_id=inc.triggered_by,
                policy_rule="PROD_ROLLBACK_IT_LEAD_REQUIRED",
                reason=(
                    f"Production rollback for {inc.service_name} ({inc.release_version}) "
                    f"under runbook {inc.runbook_id} requires IT Lead approval."
                ),
            )
            action = "production_rollback_executed"
        else:
            action = f"incident_{inc.recommended_action}_dispatched"

        return (
            action,
            {
                "incident_id": inc.incident_id,
                "service_name": inc.service_name,
                "release_version": inc.release_version,
                "environment": inc.environment,
                "severity": inc.severity,
                "runbook_id": inc.runbook_id,
                "hitl_approved": event.approval is not None,
            },
            None,
        )

    def render_metrics(self) -> str:
        """Render Prometheus exposition metrics reflecting current engine state."""
        verification = self.audit_chain.verify()
        dlq_by_wf: dict[str, int] = {wf.value: 0 for wf in WorkflowName}
        hitl_by_key: dict[tuple[str, str], int] = {
            (WorkflowName.PROCUREMENT_TO_FINANCE.value, "cfo"): 0,
            (WorkflowName.COMPLIANCE_TO_GOVERNANCE.value, "dpo"): 0,
            (WorkflowName.QA_TO_IT_ADMIN.value, "it-lead"): 0,
        }
        with self._lock:
            for item in self._dlq:
                dlq_by_wf[item.workflow] = dlq_by_wf.get(item.workflow, 0) + 1
            for pending in self._pending_hitl.values():
                key = (pending.workflow, pending.required_role)
                hitl_by_key[key] = hitl_by_key.get(key, 0) + 1

        return self.metrics.render(
            dlq_by_workflow=dlq_by_wf,
            hitl_pending_by_key=hitl_by_key,
            audit_valid=verification.valid,
            audit_length=verification.total_entries,
        )

    def replay_dlq(self, dlq_id: str, *, actor: str = "operator") -> dict[str, Any]:
        """Mark a DLQ entry as replayed and append a tamper-evident audit entry."""
        with self._lock:
            target_idx: int | None = None
            target: DeadLetterEntry | None = None
            for idx, entry in enumerate(self._dlq):
                if entry.dlq_id == dlq_id:
                    target_idx = idx
                    target = entry
                    break
            if target_idx is None or target is None:
                raise KeyError(f"Unknown DLQ entry '{dlq_id}'")
            self._dlq.pop(target_idx)

        audit_rec = self.audit_chain.append(
            workflow=target.workflow,
            event_type="dlq.replay.v1",
            delivery_id=target.delivery_id or target.dlq_id,
            correlation_id=target.correlation_id or target.dlq_id,
            source_agent="ai-workforce-platform",
            target_agent=target.workflow,
            outcome="dlq_replayed",
            details={
                "dlq_id": target.dlq_id,
                "original_error_code": target.error_code,
                "replayed_by": actor,
            },
        )
        return {
            "status": "replayed",
            "dlq_id": target.dlq_id,
            "workflow": target.workflow,
            "replayed_by": actor,
            "audit_index": audit_rec.index,
            "audit_hash": audit_rec.entry_hash,
        }

    def approve_handoff(
        self,
        workflow: WorkflowName,
        *,
        correlation_id: str,
        initiator_id: str,
        approval: HITLApproval,
    ) -> dict[str, Any]:
        """Record an explicit SoD-checked HITL approval for a pending handoff."""
        if approval.approver_id == initiator_id:
            raise PermissionError(
                f"Segregation of Duties violation: approver '{approval.approver_id}' "
                f"cannot match initiator '{initiator_id}'."
            )
        spec = WORKFLOW_SPECS[workflow]
        key = (workflow.value, correlation_id)
        with self._lock:
            resolved = self._pending_hitl.pop(key, None)
        if resolved is not None:
            wait_seconds = max(0.0, time.monotonic() - resolved.created_monotonic)
            self.metrics.observe_hitl_wait(workflow.value, resolved.required_role, wait_seconds)

        audit_rec = self.audit_chain.append(
            workflow=workflow.value,
            event_type="hitl.approved.v1",
            delivery_id=approval.ticket_id,
            correlation_id=correlation_id,
            source_agent=spec.source_agent,
            target_agent=spec.target_agent,
            outcome="hitl_approved",
            details={
                "approver_id": approval.approver_id,
                "approver_role": approval.approver_role,
                "ticket_id": approval.ticket_id,
                "initiator_id": initiator_id,
                "had_pending_gate": resolved is not None,
            },
        )
        return {
            "status": "approved",
            "workflow": workflow.value,
            "correlation_id": correlation_id,
            "ticket_id": approval.ticket_id,
            "approver_id": approval.approver_id,
            "approver_role": approval.approver_role,
            "had_pending_gate": resolved is not None,
            "audit_index": audit_rec.index,
            "audit_hash": audit_rec.entry_hash,
        }

