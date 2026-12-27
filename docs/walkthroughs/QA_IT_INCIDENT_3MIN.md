# 3-Minute Prospect Walkthrough: QA Release Incident to IT Admin Triage & Rollback

**Workflow:** `ai-qa-release-engineer` -> `ai-it-admin`  
**Contract:** `contracts/qa_release_incident.v1.json`  
**Endpoint:** `POST /api/v1/handoffs/qa-to-it-admin`  
**Control Objective:** Sub-second SEV1 release incident escalation from QA telemetry to IT Operations, with HTTP 409 IT Lead gating before any production rollback runbook executes.

---

## Minute 0:00 - 0:45 — Automated Regression Detection & Signed Escalation

1. `ai-qa-release-engineer` detects a post-deploy `5.4%` error spike on `checkout-api` (`v2.14.0`) in `production` (`SEV1`) with failing synthetic checkout and payment-webhook checks.
2. It emits a signed `qa.release.incident.v1` event (`INC-20260777`, `recommended_action: "rollback"`, `runbook_id: "RB-ROLLBACK-CHECKOUT"`) to `ai-it-admin`.
3. Replay-window protection (300s) and strict JSON Schema validation ensure spoofed or malformed incident alerts cannot trigger operational runbooks.

## Minute 0:45 - 1:45 — HTTP 409 Production Rollback Gate

1. Non-production or triage-only alerts dispatch immediately, whereas `environment: "production"` combined with `recommended_action: "rollback"` enforces policy rule `PROD_ROLLBACK_IT_LEAD_REQUIRED`.
2. The first signed attempt returns **HTTP 409 Conflict** (`required_role: "it-lead"`, `hitl_ticket_id: "HITL-..."`) and increments `workforce_hitl_pending{workflow="qa-to-it-admin",required_role="it-lead"}`.
3. IT Lead (`itlead.priya`, distinct from `triggered_by`) approves rollback execution in the incident bridge.

## Minute 1:45 - 2:30 — Rollback Execution & Retry Safety

1. Re-sending the signed incident handoff with IT Lead approval returns **HTTP 200 OK** with `action_taken: "production_rollback_executed"`.
2. A simulated webhook retry with the same `delivery_id` returns `idempotent_replay: true`, preventing cascading double rollbacks.

## Minute 2:30 - 3:00 — SRE Observability & Postmortem Evidence

1. `GET /api/v1/audit/verify` provides a cryptographically linked timeline of detection, HITL pause, approval, and rollback execution.
2. `observability/grafana/dashboards/ai-workforce-overview.json` and `observability/prometheus/alerts.yml` monitor handoff p95 latency (`HandoffLatencyP95High`), DLQ growth (`InterAgentDLQGrowing`), and HITL queue backlogs (`HITLQueueBacklogHigh`).

## Run Locally

```bash
python scripts/run_walkthrough_demo.py
```
