#!/usr/bin/env python3
"""Deterministic 3-minute prospect walkthrough simulator against the live FastAPI ASGI app.

Runs all three Phase 3 signed inter-agent event handoffs:
  1. ai-procurement-manager -> ai-finance-ops (PO > $10k CFO HITL gate + idempotent retry)
  2. ai-compliance-auditor  -> ai-data-governance (GDPR erasure DPO HITL gate + SLA tracking)
  3. ai-qa-release-engineer -> ai-it-admin (production rollback IT Lead HITL gate)

Demonstrates timestamp-bound HMAC-SHA256 signing, HTTP 409 HITL pause/approval with SoD,
idempotent duplicate delivery handling, Prometheus /metrics, and SHA-256 audit chain verification.
"""

from __future__ import annotations

import asyncio
import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx

REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from workforce_platform.api import create_app  # noqa: E402
from workforce_platform.signing import build_signed_headers  # noqa: E402

DEMO_SIGNING_SECRET = "walkthrough-demo-hmac-secret-2026"


async def _post_signed(
    client: httpx.AsyncClient,
    path: str,
    event: dict[str, Any],
) -> httpx.Response:
    raw = json.dumps(event, separators=(",", ":"), sort_keys=True).encode("utf-8")
    headers = build_signed_headers(raw, DEMO_SIGNING_SECRET)
    return await client.post(path, content=raw, headers=headers)


async def run_walkthrough() -> dict[str, Any]:
    """Execute all 3 prospect walkthrough scenarios end-to-end and return summary."""
    app = create_app(signing_secret=DEMO_SIGNING_SECRET)
    now_iso = datetime.now(UTC).isoformat().replace("+00:00", "Z")
    dsar_due_iso = (datetime.now(UTC) + timedelta(days=25)).isoformat().replace("+00:00", "Z")

    summary: dict[str, Any] = {"scenarios": []}

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://workforce.local") as client:
        # ------------------------------------------------------------------
        # Scenario 1: ai-procurement-manager -> ai-finance-ops ($18,500 PO)
        # ------------------------------------------------------------------
        po_event: dict[str, Any] = {
            "schema_version": "1.0",
            "event_type": "procurement.po.approved.v1",
            "delivery_id": "deliv-po-20260401-001",
            "correlation_id": "corr-po-20260401",
            "source_agent": "ai-procurement-manager",
            "target_agent": "ai-finance-ops",
            "occurred_at": now_iso,
            "payload": {
                "po_number": "PO-20260401",
                "vendor_id": "VEND-CLOUD-01",
                "vendor_name": "CloudScale Compute Inc.",
                "cost_center": "CC-ENG-INFRA",
                "currency": "USD",
                "amount_usd": 18500.0,
                "requester_id": "buyer.jordan",
                "payment_terms": "NET30",
                "three_way_match_ready": True,
                "line_items": [
                    {
                        "sku": "GPU-A100-RES",
                        "description": "Reserved inference nodes (Q2)",
                        "quantity": 10,
                        "unit_price_usd": 1850.0,
                    }
                ],
            },
        }
        po_blocked = await _post_signed(
            client, "/api/v1/handoffs/procurement-to-finance", po_event
        )
        assert po_blocked.status_code == 409, (
            f"Expected 409 HITL block, got {po_blocked.status_code}"
        )
        po_ticket = po_blocked.json()["detail"]["hitl_ticket_id"]

        po_event_approved = {
            **po_event,
            "delivery_id": "deliv-po-20260401-002",
            "approval": {
                "approver_id": "cfo.elena",
                "approver_role": "cfo",
                "approved_at": now_iso,
                "ticket_id": po_ticket,
                "rationale": "Budget approved for Q2 capacity expansion",
            },
        }
        po_ok = await _post_signed(
            client, "/api/v1/handoffs/procurement-to-finance", po_event_approved
        )
        assert po_ok.status_code == 200, f"Expected 200 after CFO approval, got {po_ok.text}"
        po_retry = await _post_signed(
            client, "/api/v1/handoffs/procurement-to-finance", po_event_approved
        )
        assert po_retry.status_code == 200 and po_retry.json()["idempotent_replay"] is True

        summary["scenarios"].append(
            {
                "workflow": "procurement-to-finance",
                "hitl_blocked_status": po_blocked.status_code,
                "hitl_ticket_id": po_ticket,
                "approved_action": po_ok.json()["action_taken"],
                "idempotent_replay": po_retry.json()["idempotent_replay"],
            }
        )

        # ------------------------------------------------------------------
        # Scenario 2: ai-compliance-auditor -> ai-data-governance (GDPR Erasure)
        # ------------------------------------------------------------------
        dsar_event: dict[str, Any] = {
            "schema_version": "1.0",
            "event_type": "compliance.dsar.triggered.v1",
            "delivery_id": "deliv-dsar-20260912-001",
            "correlation_id": "corr-dsar-20260912",
            "source_agent": "ai-compliance-auditor",
            "target_agent": "ai-data-governance",
            "occurred_at": now_iso,
            "payload": {
                "dsar_id": "DSAR-20260912",
                "subject_id_hash": "e3b0c44298fc1c149afbf4c8996fb924",
                "jurisdiction": "GDPR",
                "request_type": "erasure",
                "initiator_id": "auditor.sam",
                "sla_due_at": dsar_due_iso,
                "identity_verified": True,
                "legal_hold": False,
                "target_datastores": ["snowflake_crm", "postgres_orders", "s3_support_exports"],
            },
        }
        dsar_blocked = await _post_signed(
            client, "/api/v1/handoffs/compliance-to-governance", dsar_event
        )
        assert dsar_blocked.status_code == 409
        dsar_ticket = dsar_blocked.json()["detail"]["hitl_ticket_id"]

        dsar_event_approved = {
            **dsar_event,
            "delivery_id": "deliv-dsar-20260912-002",
            "approval": {
                "approver_id": "dpo.marcus",
                "approver_role": "dpo",
                "approved_at": now_iso,
                "ticket_id": dsar_ticket,
                "rationale": "Identity verified; no active litigation hold",
            },
        }
        dsar_ok = await _post_signed(
            client, "/api/v1/handoffs/compliance-to-governance", dsar_event_approved
        )
        assert dsar_ok.status_code == 200
        dsar_retry = await _post_signed(
            client, "/api/v1/handoffs/compliance-to-governance", dsar_event_approved
        )
        assert dsar_retry.status_code == 200 and dsar_retry.json()["idempotent_replay"] is True

        summary["scenarios"].append(
            {
                "workflow": "compliance-to-governance",
                "hitl_blocked_status": dsar_blocked.status_code,
                "hitl_ticket_id": dsar_ticket,
                "approved_action": dsar_ok.json()["action_taken"],
                "sla_remaining_hours": dsar_ok.json()["sla_remaining_hours"],
                "idempotent_replay": dsar_retry.json()["idempotent_replay"],
            }
        )

        # ------------------------------------------------------------------
        # Scenario 3: ai-qa-release-engineer -> ai-it-admin (Prod Rollback)
        # ------------------------------------------------------------------
        inc_event: dict[str, Any] = {
            "schema_version": "1.0",
            "event_type": "qa.release.incident.v1",
            "delivery_id": "deliv-inc-20260777-001",
            "correlation_id": "corr-inc-20260777",
            "source_agent": "ai-qa-release-engineer",
            "target_agent": "ai-it-admin",
            "occurred_at": now_iso,
            "payload": {
                "incident_id": "INC-20260777",
                "release_version": "v2.14.0",
                "service_name": "checkout-api",
                "environment": "production",
                "severity": "SEV1",
                "triggered_by": "qa.release.bot",
                "recommended_action": "rollback",
                "runbook_id": "RB-ROLLBACK-CHECKOUT",
                "error_rate_pct": 5.4,
                "failing_checks": ["synthetic_checkout_e2e", "payment_webhook_p99"],
            },
        }
        inc_blocked = await _post_signed(client, "/api/v1/handoffs/qa-to-it-admin", inc_event)
        assert inc_blocked.status_code == 409
        inc_ticket = inc_blocked.json()["detail"]["hitl_ticket_id"]

        inc_event_approved = {
            **inc_event,
            "delivery_id": "deliv-inc-20260777-002",
            "approval": {
                "approver_id": "itlead.priya",
                "approver_role": "it-lead",
                "approved_at": now_iso,
                "ticket_id": inc_ticket,
                "rationale": "Confirmed checkout regression; executing rollback to v2.13.9",
            },
        }
        inc_ok = await _post_signed(client, "/api/v1/handoffs/qa-to-it-admin", inc_event_approved)
        assert inc_ok.status_code == 200
        inc_retry = await _post_signed(
            client, "/api/v1/handoffs/qa-to-it-admin", inc_event_approved
        )
        assert inc_retry.status_code == 200 and inc_retry.json()["idempotent_replay"] is True

        summary["scenarios"].append(
            {
                "workflow": "qa-to-it-admin",
                "hitl_blocked_status": inc_blocked.status_code,
                "hitl_ticket_id": inc_ticket,
                "approved_action": inc_ok.json()["action_taken"],
                "idempotent_replay": inc_retry.json()["idempotent_replay"],
            }
        )

        # ------------------------------------------------------------------
        # Verify SHA-256 Audit Chain, Health, DLQ, and Prometheus Metrics
        # ------------------------------------------------------------------
        audit_resp = await client.get("/api/v1/audit/verify")
        assert audit_resp.status_code == 200
        audit_data = audit_resp.json()
        assert audit_data["valid"] is True
        assert audit_data["total_entries"] == 9  # 3 blocked + 3 approved + 3 idempotent replays

        health_resp = await client.get("/health")
        assert health_resp.status_code == 200
        assert health_resp.json()["audit_chain_valid"] is True

        metrics_resp = await client.get("/metrics")
        assert metrics_resp.status_code == 200
        assert "workforce_audit_chain_valid 1" in metrics_resp.text

        dlq_resp = await client.get("/api/v1/dlq")
        assert dlq_resp.status_code == 200
        assert dlq_resp.json()["count"] == 0

        summary["audit"] = audit_data
        summary["health"] = health_resp.json()
        summary["metrics_lines"] = len(metrics_resp.text.strip().splitlines())

    return summary


def main() -> int:
    result = asyncio.run(run_walkthrough())
    print("=== AI Workforce Platform Phase 3 — 3-Minute Walkthrough Simulation ===")
    for item in result["scenarios"]:
        print(
            f"[PASS] {item['workflow']}: "
            f"HTTP {item['hitl_blocked_status']} HITL ({item['hitl_ticket_id']}) -> "
            f"{item['approved_action']} | idempotent_replay={item['idempotent_replay']}"
        )
    audit = result["audit"]
    print(
        f"[PASS] SHA-256 Audit Chain: valid={audit['valid']} "
        f"entries={audit['total_entries']} head={audit['head_hash'][:16]}..."
    )
    print(f"[PASS] Prometheus /metrics exported ({result['metrics_lines']} lines)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
