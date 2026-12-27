"""Comprehensive tests for Phase 3 signed inter-agent event handoffs."""

from __future__ import annotations

import json
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
from jsonschema import Draft202012Validator

from workforce_platform.api import create_app
from workforce_platform.handoffs import DEFAULT_CONTRACTS_DIR, HandoffEngine
from workforce_platform.signing import (
    DEFAULT_REPLAY_WINDOW_SECONDS,
    SIGNATURE_HEADER,
    TIMESTAMP_HEADER,
    build_signed_headers,
)

TEST_SECRET = "pytest-workforce-hmac-secret-key-2026"


def _now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _signed_post(
    client: TestClient,
    path: str,
    payload: dict[str, Any],
    *,
    secret: str = TEST_SECRET,
    timestamp: int | None = None,
) -> Any:
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    headers = build_signed_headers(raw, secret, timestamp=timestamp)
    return client.post(path, content=raw, headers=headers)


def _make_po_event(
    *,
    delivery_id: str = "deliv-po-0001",
    correlation_id: str = "corr-po-0001",
    amount_usd: float = 4500.0,
    requester_id: str = "buyer.alex",
    approval: dict[str, Any] | None = None,
) -> dict[str, Any]:
    event: dict[str, Any] = {
        "schema_version": "1.0",
        "event_type": "procurement.po.approved.v1",
        "delivery_id": delivery_id,
        "correlation_id": correlation_id,
        "source_agent": "ai-procurement-manager",
        "target_agent": "ai-finance-ops",
        "occurred_at": _now_iso(),
        "payload": {
            "po_number": "PO-20261001",
            "vendor_id": "VEND-100",
            "vendor_name": "Acme Cloud Corp",
            "cost_center": "CC-ENG-01",
            "currency": "USD",
            "amount_usd": amount_usd,
            "requester_id": requester_id,
            "payment_terms": "NET30",
            "three_way_match_ready": True,
            "line_items": [
                {
                    "sku": "SRV-01",
                    "description": "Compute reservation",
                    "quantity": 1,
                    "unit_price_usd": amount_usd,
                }
            ],
        },
    }
    if approval is not None:
        event["approval"] = approval
    return event


def _make_dsar_event(
    *,
    delivery_id: str = "deliv-dsar-0001",
    correlation_id: str = "corr-dsar-0001",
    request_type: str = "access",
    initiator_id: str = "auditor.sam",
    approval: dict[str, Any] | None = None,
) -> dict[str, Any]:
    due = (datetime.now(UTC) + timedelta(days=20)).isoformat().replace("+00:00", "Z")
    event: dict[str, Any] = {
        "schema_version": "1.0",
        "event_type": "compliance.dsar.triggered.v1",
        "delivery_id": delivery_id,
        "correlation_id": correlation_id,
        "source_agent": "ai-compliance-auditor",
        "target_agent": "ai-data-governance",
        "occurred_at": _now_iso(),
        "payload": {
            "dsar_id": "DSAR-20265501",
            "subject_id_hash": "9f86d081884c7d659a2feaa0c55ad015",
            "jurisdiction": "GDPR",
            "request_type": request_type,
            "initiator_id": initiator_id,
            "sla_due_at": due,
            "identity_verified": True,
            "legal_hold": False,
            "target_datastores": ["snowflake_crm", "postgres_orders"],
        },
    }
    if approval is not None:
        event["approval"] = approval
    return event


def _make_incident_event(
    *,
    delivery_id: str = "deliv-inc-0001",
    correlation_id: str = "corr-inc-0001",
    environment: str = "staging",
    recommended_action: str = "triage",
    triggered_by: str = "qa.release.bot",
    approval: dict[str, Any] | None = None,
) -> dict[str, Any]:
    event: dict[str, Any] = {
        "schema_version": "1.0",
        "event_type": "qa.release.incident.v1",
        "delivery_id": delivery_id,
        "correlation_id": correlation_id,
        "source_agent": "ai-qa-release-engineer",
        "target_agent": "ai-it-admin",
        "occurred_at": _now_iso(),
        "payload": {
            "incident_id": "INC-20268801",
            "release_version": "v3.2.0",
            "service_name": "billing-api",
            "environment": environment,
            "severity": "SEV1",
            "triggered_by": triggered_by,
            "recommended_action": recommended_action,
            "runbook_id": "RB-BILLING-01",
            "error_rate_pct": 4.2,
            "failing_checks": ["checkout_latency_p99", "stripe_webhook_200"],
        },
    }
    if approval is not None:
        event["approval"] = approval
    return event


def test_contract_schemas_are_valid_draft_2020_12() -> None:
    expected = {
        "procurement_po_approved.v1.json",
        "compliance_dsar_triggered.v1.json",
        "qa_release_incident.v1.json",
    }
    found = {p.name for p in Path(DEFAULT_CONTRACTS_DIR).glob("*.json")}
    assert expected.issubset(found)
    for filename in expected:
        schema = json.loads((DEFAULT_CONTRACTS_DIR / filename).read_text(encoding="utf-8"))
        Draft202012Validator.check_schema(schema)
        assert schema["$schema"] == "https://json-schema.org/draft/2020-12/schema"


def test_procurement_low_value_auto_approved_and_idempotent() -> None:
    app = create_app(signing_secret=TEST_SECRET)
    client = TestClient(app)

    event = _make_po_event(amount_usd=4500.0)
    resp = _signed_post(client, "/api/v1/handoffs/procurement-to-finance", event)
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "accepted"
    assert body["action_taken"] == "ap_booking_scheduled"
    assert body["idempotent_replay"] is False
    assert body["details"]["ap_voucher_id"] == "APV-20261001"

    # Duplicate delivery returns idempotent replay without double-processing
    replay = _signed_post(client, "/api/v1/handoffs/procurement-to-finance", event)
    assert replay.status_code == 200
    assert replay.json()["idempotent_replay"] is True

    # Same correlation_id with a new delivery_id is also deduplicated
    second_delivery = _make_po_event(
        delivery_id="deliv-po-0002",
        correlation_id="corr-po-0001",
        amount_usd=4500.0,
    )
    corr_replay = _signed_post(
        client, "/api/v1/handoffs/procurement-to-finance", second_delivery
    )
    assert corr_replay.status_code == 200
    assert corr_replay.json()["idempotent_replay"] is True


def test_procurement_high_value_hitl_gate_sod_and_cfo_approval() -> None:
    app = create_app(signing_secret=TEST_SECRET)
    client = TestClient(app)

    # 1. PO > $10,000 without approval -> HTTP 409 HITL block
    event = _make_po_event(
        delivery_id="deliv-po-big-1",
        correlation_id="corr-po-big",
        amount_usd=25000.0,
        requester_id="buyer.alex",
    )
    blocked = _signed_post(client, "/api/v1/handoffs/procurement-to-finance", event)
    assert blocked.status_code == 409
    detail = blocked.json()["detail"]
    assert detail["required_role"] == "cfo"
    assert detail["policy_rule"] == "PO_AMOUNT_GT_10000_CFO_REQUIRED"
    ticket_id = detail["hitl_ticket_id"]

    # 2. Segregation of Duties violation (requester self-approving) -> HTTP 409
    sod_event = _make_po_event(
        delivery_id="deliv-po-big-2",
        correlation_id="corr-po-big",
        amount_usd=25000.0,
        requester_id="buyer.alex",
        approval={
            "approver_id": "buyer.alex",
            "approver_role": "cfo",
            "approved_at": _now_iso(),
            "ticket_id": ticket_id,
        },
    )
    sod_resp = _signed_post(client, "/api/v1/handoffs/procurement-to-finance", sod_event)
    assert sod_resp.status_code == 409
    assert "Segregation of Duties" in sod_resp.json()["detail"]["reason"]

    # 3. Wrong role -> HTTP 409
    wrong_role_event = _make_po_event(
        delivery_id="deliv-po-big-3",
        correlation_id="corr-po-big",
        amount_usd=25000.0,
        requester_id="buyer.alex",
        approval={
            "approver_id": "manager.pat",
            "approver_role": "vp-eng",
            "approved_at": _now_iso(),
            "ticket_id": ticket_id,
        },
    )
    wrong_role_resp = _signed_post(
        client, "/api/v1/handoffs/procurement-to-finance", wrong_role_event
    )
    assert wrong_role_resp.status_code == 409
    assert "Insufficient approval role" in wrong_role_resp.json()["detail"]["reason"]

    # 4. Valid CFO approval -> HTTP 200
    approved_event = _make_po_event(
        delivery_id="deliv-po-big-4",
        correlation_id="corr-po-big",
        amount_usd=25000.0,
        requester_id="buyer.alex",
        approval={
            "approver_id": "cfo.elena",
            "approver_role": "cfo",
            "approved_at": _now_iso(),
            "ticket_id": ticket_id,
            "rationale": "Board-approved Q2 cloud spend",
        },
    )
    ok_resp = _signed_post(client, "/api/v1/handoffs/procurement-to-finance", approved_event)
    assert ok_resp.status_code == 200
    assert ok_resp.json()["details"]["hitl_approved"] is True
    assert client.get("/health").json()["hitl_pending"] == 0


def test_compliance_dsar_access_autonomous_and_erasure_dpo_hitl() -> None:
    app = create_app(signing_secret=TEST_SECRET)
    client = TestClient(app)

    # Access DSAR proceeds autonomously with SLA countdown
    access_event = _make_dsar_event(request_type="access")
    access_resp = _signed_post(
        client, "/api/v1/handoffs/compliance-to-governance", access_event
    )
    assert access_resp.status_code == 200
    assert access_resp.json()["action_taken"] == "dsar_access_dispatched"
    assert access_resp.json()["sla_remaining_hours"] > 0

    # Erasure DSAR requires DPO HTTP 409 gate
    erasure_event = _make_dsar_event(
        delivery_id="deliv-dsar-erase-1",
        correlation_id="corr-dsar-erase",
        request_type="erasure",
        initiator_id="auditor.sam",
    )
    blocked = _signed_post(
        client, "/api/v1/handoffs/compliance-to-governance", erasure_event
    )
    assert blocked.status_code == 409
    assert blocked.json()["detail"]["required_role"] == "dpo"
    ticket_id = blocked.json()["detail"]["hitl_ticket_id"]

    # Approved by DPO -> HTTP 200
    approved_erasure = _make_dsar_event(
        delivery_id="deliv-dsar-erase-2",
        correlation_id="corr-dsar-erase",
        request_type="erasure",
        initiator_id="auditor.sam",
        approval={
            "approver_id": "dpo.marcus",
            "approver_role": "dpo",
            "approved_at": _now_iso(),
            "ticket_id": ticket_id,
        },
    )
    ok_resp = _signed_post(
        client, "/api/v1/handoffs/compliance-to-governance", approved_erasure
    )
    assert ok_resp.status_code == 200
    assert ok_resp.json()["action_taken"] == "dsar_erasure_dispatched"


def test_qa_incident_triage_autonomous_and_prod_rollback_it_lead_hitl() -> None:
    app = create_app(signing_secret=TEST_SECRET)
    client = TestClient(app)

    # Staging triage dispatches autonomously
    triage_event = _make_incident_event(environment="staging", recommended_action="triage")
    triage_resp = _signed_post(client, "/api/v1/handoffs/qa-to-it-admin", triage_event)
    assert triage_resp.status_code == 200
    assert triage_resp.json()["action_taken"] == "incident_triage_dispatched"

    # Production rollback requires IT Lead approval
    rollback_event = _make_incident_event(
        delivery_id="deliv-inc-rb-1",
        correlation_id="corr-inc-rb",
        environment="production",
        recommended_action="rollback",
        triggered_by="qa.release.bot",
    )
    blocked = _signed_post(client, "/api/v1/handoffs/qa-to-it-admin", rollback_event)
    assert blocked.status_code == 409
    assert blocked.json()["detail"]["required_role"] == "it-lead"
    ticket_id = blocked.json()["detail"]["hitl_ticket_id"]

    # Valid IT Lead approval executes rollback
    approved_rollback = _make_incident_event(
        delivery_id="deliv-inc-rb-2",
        correlation_id="corr-inc-rb",
        environment="production",
        recommended_action="rollback",
        triggered_by="qa.release.bot",
        approval={
            "approver_id": "itlead.priya",
            "approver_role": "it-lead",
            "approved_at": _now_iso(),
            "ticket_id": ticket_id,
        },
    )
    ok_resp = _signed_post(client, "/api/v1/handoffs/qa-to-it-admin", approved_rollback)
    assert ok_resp.status_code == 200
    assert ok_resp.json()["action_taken"] == "production_rollback_executed"


def test_hmac_signature_verification_and_replay_window_protection() -> None:
    app = create_app(signing_secret=TEST_SECRET)
    client = TestClient(app)
    event = _make_po_event()
    raw = json.dumps(event).encode("utf-8")

    # Missing signature headers -> 401
    missing = client.post("/api/v1/handoffs/procurement-to-finance", content=raw)
    assert missing.status_code == 401

    # Wrong signing secret -> 401
    bad_sig = _signed_post(
        client,
        "/api/v1/handoffs/procurement-to-finance",
        event,
        secret="wrong-secret-key",
    )
    assert bad_sig.status_code == 401

    # Expired timestamp (>300s old) -> 401
    stale_ts = int(time.time()) - (DEFAULT_REPLAY_WINDOW_SECONDS + 30)
    stale = _signed_post(
        client,
        "/api/v1/handoffs/procurement-to-finance",
        event,
        timestamp=stale_ts,
    )
    assert stale.status_code == 401
    assert "replay window" in stale.json()["detail"]["reason"].lower()

    # Future timestamp (>300s ahead) -> 401
    future_ts = int(time.time()) + (DEFAULT_REPLAY_WINDOW_SECONDS + 60)
    future = _signed_post(
        client,
        "/api/v1/handoffs/procurement-to-finance",
        event,
        timestamp=future_ts,
    )
    assert future.status_code == 401

    # Bad prefix -> 401
    headers = {
        TIMESTAMP_HEADER: str(int(time.time())),
        SIGNATURE_HEADER: "sha256=deadbeef",
        "Content-Type": "application/json",
    }
    bad_prefix = client.post(
        "/api/v1/handoffs/procurement-to-finance", content=raw, headers=headers
    )
    assert bad_prefix.status_code == 401

    # All 5 rejected auth attempts captured in DLQ
    dlq = client.get("/api/v1/dlq").json()
    assert dlq["count"] == 5


def test_contract_validation_failures_captured_in_dlq() -> None:
    app = create_app(signing_secret=TEST_SECRET)
    client = TestClient(app)

    # 1. Invalid JSON body (validly signed)
    malformed = b"{not-valid-json"
    headers = build_signed_headers(malformed, TEST_SECRET)
    resp_json = client.post(
        "/api/v1/handoffs/procurement-to-finance", content=malformed, headers=headers
    )
    assert resp_json.status_code == 422
    assert resp_json.json()["detail"]["dlq_id"].startswith("dlq-")

    # 2. Schema violation (invalid po_number pattern and negative amount)
    bad_event = _make_po_event()
    bad_event["payload"]["po_number"] = "INVALID-PO"
    bad_event["payload"]["amount_usd"] = -50.0
    resp_schema = _signed_post(client, "/api/v1/handoffs/procurement-to-finance", bad_event)
    assert resp_schema.status_code == 422

    dlq = client.get("/api/v1/dlq").json()
    assert dlq["count"] == 2
    codes = {entry["error_code"] for entry in dlq["entries"]}
    assert codes == {"invalid_json", "schema_validation_failed"}


def test_audit_chain_verification_and_tamper_detection() -> None:
    engine = HandoffEngine(signing_secret=TEST_SECRET)
    app = create_app(engine=engine)
    client = TestClient(app)

    resp = _signed_post(client, "/api/v1/handoffs/procurement-to-finance", _make_po_event())
    assert resp.status_code == 200

    verify_ok = client.get("/api/v1/audit/verify").json()
    assert verify_ok["valid"] is True
    assert verify_ok["total_entries"] == 1
    assert verify_ok["broken_index"] is None

    # Simulate direct tampering with an immutable audit record
    engine.audit_chain._entries[0].details["amount_usd"] = 999999.0

    verify_tampered = client.get("/api/v1/audit/verify").json()
    assert verify_tampered["valid"] is False
    assert verify_tampered["broken_index"] == 0
    assert "tamper" in verify_tampered["reason"].lower()

    health = client.get("/health").json()
    assert health["status"] == "degraded"
    assert health["audit_chain_valid"] is False

    metrics_text = client.get("/metrics").text
    assert "workforce_audit_chain_valid 0" in metrics_text


def test_prometheus_metrics_and_health_endpoints() -> None:
    app = create_app(signing_secret=TEST_SECRET)
    client = TestClient(app)

    _signed_post(client, "/api/v1/handoffs/procurement-to-finance", _make_po_event())
    _signed_post(client, "/api/v1/handoffs/compliance-to-governance", _make_dsar_event())
    _signed_post(client, "/api/v1/handoffs/qa-to-it-admin", _make_incident_event())

    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert health.json()["audit_chain_entries"] == 3

    metrics = client.get("/metrics")
    assert metrics.status_code == 200
    assert "text/plain" in metrics.headers["content-type"]
    body = metrics.text
    for expected_metric in (
        "workforce_handoffs_total",
        "workforce_handoff_duration_seconds_bucket",
        "workforce_hitl_pending",
        "workforce_dlq_depth",
        "workforce_audit_chain_valid 1",
        "workforce_audit_chain_entries_total 3",
        "workforce_dsar_sla_remaining_seconds",
        'workforce_agent_up{agent="ai-procurement-manager",phase="phase2"} 1',
        'workforce_agent_up{agent="ai-workforce-orchestrator",phase="phase3"} 1',
    ):
        assert expected_metric in body
