"""Live multi-service HTTP E2E and Phase 4 Control Plane tests."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import httpx
import yaml

from workforce_platform.e2e_harness import run_live_orchestrator
from workforce_platform.policy import (
    PolicyControlPlane,
    PolicyEvaluationRequest,
    TenantPolicy,
)
from workforce_platform.tracing import normalize_or_create_traceparent


def _now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _future_iso(hours: int = 48) -> str:
    return (datetime.now(UTC) + timedelta(hours=hours)).isoformat().replace("+00:00", "Z")


def test_live_http_e2e_signed_handoffs_dlq_replay_hitl_and_tracing() -> None:
    incoming_tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"

    with run_live_orchestrator(signing_secret="live-e2e-secret-999") as orch:
        # 1. Procurement -> Finance (auto-accepted <= $10k)
        po_ok = {
            "schema_version": "1.0",
            "event_type": "procurement.po.approved.v1",
            "delivery_id": "deliv-po-ok-1001",
            "correlation_id": "corr-po-1001",
            "source_agent": "ai-procurement-manager",
            "target_agent": "ai-finance-ops",
            "occurred_at": _now_iso(),
            "payload": {
                "po_number": "PO-1001",
                "vendor_id": "VND-01",
                "vendor_name": "Acme Cloud",
                "cost_center": "ENG-01",
                "currency": "USD",
                "amount_usd": 4500.0,
                "requester_id": "alice",
                "payment_terms": "NET30",
                "three_way_match_ready": True,
                "line_items": [
                    {
                        "sku": "CLD-1",
                        "description": "Compute",
                        "quantity": 1,
                        "unit_price_usd": 4500,
                    }
                ],
            },
        }
        res_po_ok = orch.send_signed_handoff(
            "procurement-to-finance", po_ok, traceparent=incoming_tp
        )
        assert res_po_ok.status_code == 200
        assert res_po_ok.headers["traceparent"] == incoming_tp
        assert res_po_ok.json()["details"]["trace_id"] == "4bf92f3577b34da6a3ce929d0e0e4736"

        # 2. Procurement -> Finance (>$10k -> HTTP 409 HITL, then approve endpoint)
        po_high = {
            **po_ok,
            "delivery_id": "deliv-po-high-1002",
            "correlation_id": "corr-po-1002",
            "payload": {**po_ok["payload"], "po_number": "PO-1002", "amount_usd": 25000.0},
        }
        res_409 = orch.send_signed_handoff("procurement-to-finance", po_high)
        assert res_409.status_code == 409
        assert res_409.json()["detail"]["required_role"] == "cfo"

        with httpx.Client(timeout=10.0) as client:
            sod_fail = client.post(
                f"{orch.base_url}/api/v1/handoffs/procurement-to-finance/approve",
                json={
                    "correlation_id": "corr-po-1002",
                    "initiator_id": "alice",
                    "approval": {
                        "approver_id": "alice",
                        "approver_role": "cfo",
                        "approved_at": _now_iso(),
                        "ticket_id": "APR-1002",
                    },
                },
            )
            assert sod_fail.status_code == 409

            approved = client.post(
                f"{orch.base_url}/api/v1/handoffs/procurement-to-finance/approve",
                json={
                    "correlation_id": "corr-po-1002",
                    "initiator_id": "alice",
                    "approval": {
                        "approver_id": "cfo-bob",
                        "approver_role": "cfo",
                        "approved_at": _now_iso(),
                        "ticket_id": "APR-1002",
                    },
                },
            )
            assert approved.status_code == 200
            assert approved.json()["had_pending_gate"] is True

        # 3. Compliance -> Governance DSAR access flow
        dsar = {
            "schema_version": "1.0",
            "event_type": "compliance.dsar.triggered.v1",
            "delivery_id": "deliv-dsar-2001",
            "correlation_id": "corr-dsar-2001",
            "source_agent": "ai-compliance-auditor",
            "target_agent": "ai-data-governance",
            "occurred_at": _now_iso(),
            "payload": {
                "dsar_id": "DSAR-2001",
                "subject_id_hash": "a1b2c3d4e5f60718293a",
                "jurisdiction": "GDPR",
                "request_type": "access",
                "initiator_id": "privacy-bot",
                "sla_due_at": _future_iso(72),
                "identity_verified": True,
                "legal_hold": False,
                "target_datastores": ["postgres-users"],
            },
        }
        assert orch.send_signed_handoff("compliance-to-governance", dsar).status_code == 200

        # 4. QA -> IT Admin staging incident flow
        qa_inc = {
            "schema_version": "1.0",
            "event_type": "qa.release.incident.v1",
            "delivery_id": "deliv-inc-3001",
            "correlation_id": "corr-inc-3001",
            "source_agent": "ai-qa-release-engineer",
            "target_agent": "ai-it-admin",
            "occurred_at": _now_iso(),
            "payload": {
                "incident_id": "INC-3001",
                "release_version": "v2.4.1",
                "service_name": "billing-api",
                "environment": "staging",
                "severity": "SEV2",
                "triggered_by": "qa-bot",
                "recommended_action": "triage",
                "runbook_id": "RB-404",
                "error_rate_pct": 12.5,
                "failing_checks": ["checkout-smoke"],
            },
        }
        assert orch.send_signed_handoff("qa-to-it-admin", qa_inc).status_code == 200

        # 5. Unsigned request -> 401 + DLQ capture -> replay -> audit verify -> /metrics
        with httpx.Client(timeout=10.0) as client:
            unauth = client.post(
                f"{orch.base_url}/api/v1/handoffs/qa-to-it-admin",
                json={"bad": True},
            )
            assert unauth.status_code == 401

            dlq_list = client.get(f"{orch.base_url}/api/v1/dlq").json()
            assert dlq_list["count"] == 1
            dlq_id = dlq_list["entries"][0]["dlq_id"]

            replay = client.post(
                f"{orch.base_url}/api/v1/dlq/{dlq_id}/replay",
                json={"actor": "sre-lead"},
            )
            assert replay.status_code == 200
            assert replay.json()["status"] == "replayed"

            audit = client.get(f"{orch.base_url}/api/v1/audit/verify").json()
            assert audit["valid"] is True
            assert audit["total_entries"] >= 6

            metrics = client.get(f"{orch.base_url}/metrics")
            assert metrics.status_code == 200
            assert "workforce_handoffs_total" in metrics.text

            # 6. Policy Control Plane API
            pol_create = client.post(
                f"{orch.base_url}/api/v1/policies",
                json={
                    "tenant_id": "acme",
                    "max_autonomous_po_usd": 5000.0,
                    "daily_budget_usd": 20000.0,
                    "allowed_workflows": ["procurement-to-finance"],
                },
            )
            assert pol_create.status_code == 201

            pol_eval = client.post(
                f"{orch.base_url}/api/v1/policies/evaluate",
                json={
                    "tenant_id": "acme",
                    "workflow": "procurement-to-finance",
                    "amount_usd": 7500.0,
                    "initiator_id": "alice",
                },
            )
            assert pol_eval.status_code == 200
            assert pol_eval.json()["decision"] == "hitl_required"


def test_policy_control_plane_and_tracing_unit() -> None:
    tp, tid = normalize_or_create_traceparent("invalid-header")
    assert tp.startswith(f"00-{tid}-")

    plane = PolicyControlPlane()
    plane.upsert_policy(
        TenantPolicy(
            tenant_id="beta",
            max_autonomous_po_usd=1000.0,
            daily_budget_usd=2500.0,
            allowed_workflows=["procurement-to-finance"],
        )
    )
    assert (
        plane.evaluate(
            PolicyEvaluationRequest(
                tenant_id="beta",
                workflow="qa-to-it-admin",
            )
        ).decision
        == "deny"
    )
    assert (
        plane.evaluate(
            PolicyEvaluationRequest(
                tenant_id="beta",
                workflow="procurement-to-finance",
                amount_usd=3000.0,
            )
        ).decision
        == "deny"
    )
    assert (
        plane.evaluate(
            PolicyEvaluationRequest(
                tenant_id="beta",
                workflow="procurement-to-finance",
                amount_usd=500.0,
                initiator_id="u1",
                approver_id="u1",
            )
        ).decision
        == "deny"
    )


def test_argocd_and_ghcr_manifests_valid_yaml() -> None:
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    argo = yaml.safe_load((root / "deploy/argocd/applicationset.yaml").read_text(encoding="utf-8"))
    assert argo["kind"] == "ApplicationSet"
    ghcr = yaml.safe_load(
        (root / ".github/workflows/publish-ghcr.yml").read_text(encoding="utf-8")
    )
    assert "publish-ghcr" in ghcr["jobs"]
