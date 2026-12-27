# 3-Minute Prospect Walkthrough: Compliance DSAR to Data Governance Handoff

**Workflow:** `ai-compliance-auditor` -> `ai-data-governance`  
**Contract:** `contracts/compliance_dsar_triggered.v1.json`  
**Endpoint:** `POST /api/v1/handoffs/compliance-to-governance`  
**Control Objective:** Automated GDPR/CCPA DSAR orchestration with live SLA countdown tracking and mandatory HTTP 409 Data Protection Officer (DPO) sign-off before irreversible erasure.

---

## Minute 0:00 - 0:45 — Signed DSAR Trigger & SLA Registration

1. `ai-compliance-auditor` verifies a customer's identity and emits `DSAR-20260912` (`jurisdiction: "GDPR"`, `request_type: "erasure"`, targeting `snowflake_crm`, `postgres_orders`, and `s3_support_exports`).
2. The event is HMAC-SHA256 signed with timestamp binding and validated against `compliance_dsar_triggered.v1.json`.
3. The orchestrator computes remaining SLA hours from `sla_due_at` and publishes `workforce_dsar_sla_remaining_seconds{dsar_id="DSAR-20260912",jurisdiction="GDPR"}` to Prometheus.

## Minute 0:45 - 1:45 — HTTP 409 DPO Gate on Irreversible Erasure

1. Read-only `access` or `portability` DSARs proceed autonomously, but `request_type: "erasure"` triggers policy rule `DSAR_ERASURE_DPO_REQUIRED`.
2. Without DPO authorization, `ai-data-governance` pauses execution and responds with **HTTP 409 Conflict** (`required_role: "dpo"`, `hitl_ticket_id: "HITL-..."`), recording the blocked event into the SHA-256 audit ledger.
3. The Data Protection Officer (`dpo.marcus`, distinct from `initiator_id` per SoD) signs off on the erasure scope.

## Minute 1:45 - 2:30 — Controlled Erasure Dispatch & Idempotency

1. Resubmitting the signed DSAR event with DPO approval returns **HTTP 200 OK** with `action_taken: "dsar_erasure_dispatched"` and `sla_remaining_hours`.
2. Replaying the same `delivery_id` returns `idempotent_replay: true`, guaranteeing downstream purge jobs are never double-dispatched.

## Minute 2:30 - 3:00 — Regulator-Ready Audit Proof

1. `GET /api/v1/audit/verify` confirms zero tampering across every blocked, approved, and replayed DSAR transition.
2. Grafana dashboard `observability/grafana/dashboards/hitl-audit-sla.json` displays live DSAR SLA countdowns and triggers `AuditChainTamperDetected` immediately if `workforce_audit_chain_valid == 0`.

## Run Locally

```bash
python scripts/run_walkthrough_demo.py
```
