# 3-Minute Prospect Walkthrough: Procurement to Finance AP Handoff

**Workflow:** `ai-procurement-manager` -> `ai-finance-ops`  
**Contract:** `contracts/procurement_po_approved.v1.json`  
**Endpoint:** `POST /api/v1/handoffs/procurement-to-finance`  
**Control Objective:** Autonomous AP booking for low-risk spend, with hard HTTP 409 Human-in-the-Loop (HITL) CFO gating and Segregation of Duties (SoD) for POs above `$10,000`.

---

## Minute 0:00 - 0:45 — Cryptographically Signed Delivery

1. `ai-procurement-manager` approves PO `PO-20260401` (`$18,500.00`) for cloud infrastructure capacity.
2. Before dispatching to `ai-finance-ops`, the event payload is signed with timestamp-bound HMAC-SHA256 (`{timestamp}.{raw_body}`):
   - `X-Workforce-Timestamp`: UNIX epoch seconds (enforced within a 300s replay window)
   - `X-Workforce-Signature`: `v1=<hex-hmac-sha256>` (verified in constant time via `hmac.compare_digest`)
3. The orchestrator validates the JSON body against `procurement_po_approved.v1.json`. Any schema mismatch or bad signature is rejected and persisted in `/api/v1/dlq`.

## Minute 0:45 - 1:45 — HTTP 409 HITL Pause & Segregation of Duties

1. Because `amount_usd` (`18500.00`) exceeds the `$10,000` autonomous threshold and no CFO approval is attached, the orchestrator returns **HTTP 409 Conflict**:
   - `policy_rule`: `PO_AMOUNT_GT_10000_CFO_REQUIRED`
   - `required_role`: `cfo`
   - `hitl_ticket_id`: `HITL-...`
2. If the requester attempts self-approval (`approver_id == requester_id`), the SoD guard rejects the request with HTTP 409.
3. The CFO (`cfo.elena`) reviews ticket `HITL-...` and attaches signed approval metadata.

## Minute 1:45 - 2:30 — Approved AP Booking & Idempotent Retry

1. `ai-procurement-manager` re-submits the signed handoff with CFO approval attached.
2. `ai-finance-ops` returns **HTTP 200 OK** with `action_taken: "ap_booking_scheduled"` and voucher `APV-20260401`.
3. To demonstrate network-retry safety, the identical `delivery_id` is sent a second time: the idempotency ledger returns `idempotent_replay: true` without creating a duplicate AP voucher.

## Minute 2:30 - 3:00 — Audit Verification & Executive Dashboards

1. Call `GET /api/v1/audit/verify` to prove the SHA-256 hash chain is intact (`valid: true`).
2. Call `GET /metrics` (or open Grafana dashboard `hitl-audit-sla.json`) to show:
   - `workforce_handoffs_total{workflow="procurement-to-finance",status="hitl_blocked"}`
   - `workforce_handoffs_total{workflow="procurement-to-finance",status="accepted"}`
   - `workforce_hitl_wait_seconds` and `workforce_audit_chain_valid == 1`

## Run Locally

```bash
python scripts/run_walkthrough_demo.py
```
