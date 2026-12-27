# Changelog

All notable changes to `ai-workforce-platform` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-27

### Added
- **Signed Inter-Agent Event Handoffs (`src/workforce_platform/`, `contracts/`):**
  - Canonical Draft 2020-12 JSON Schemas for `procurement_po_approved.v1.json`, `compliance_dsar_triggered.v1.json`, and `qa_release_incident.v1.json`.
  - Timestamp-bound HMAC-SHA256 `{timestamp}.{raw_body}` signer and constant-time verifier with 300-second replay-window protection (`signing.py`).
  - Event router, dead-letter queue (DLQ), `delivery_id`/`correlation_id` idempotency ledger, SHA-256 tamper-evident audit chain, and HTTP 409 HITL/SoD gating (`handoffs.py`).
  - FastAPI application exposing `/health`, `/metrics`, `/api/v1/handoffs/*`, `/api/v1/dlq`, and `/api/v1/audit/verify` (`api.py`).
- **Shared Kubernetes/Helm Umbrella Chart (`deploy/helm/ai-workforce-umbrella/`):**
  - Hardened security posture (`runAsNonRoot`, `readOnlyRootFilesystem`, `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`), `NetworkPolicy`, `ServiceMonitor`, `HPA`, `PDB`, `Ingress`, `Secret` (`secrets.enforceNonDefault` guard), liveness/readiness probes, Helm connection test, and Phase 1–3 agent enablement flags.
- **Observability Stack (`observability/`):**
  - Grafana dashboards (`ai-workforce-overview.json`, `hitl-audit-sla.json`), Prometheus alert rules (`alerts.yml`), and OpenTelemetry Collector config (`otel-collector-config.yaml`).
- **3-Minute Prospect Walkthroughs (`docs/walkthroughs/`, `scripts/run_walkthrough_demo.py`):**
  - Playbooks for Procurement->Finance, Compliance->Data Governance, and QA->IT Admin plus an executable deterministic ASGI simulator.
- **Testing & CI (`tests/`, `.github/workflows/ci.yml`):**
  - End-to-end test suite covering handoffs, signing, HITL/SoD gates, audit tampering, Helm chart posture, observability artifacts, and demo execution.
