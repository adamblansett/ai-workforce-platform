# Changelog

All notable changes to `ai-workforce-platform` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-12-29

### Added
- **Phase 4 Policy & RBAC Control Plane (`src/workforce_platform/policy.py`):** Declarative tenant budget caps, allowed workflow pairs, and SoD rules exposed at `GET /api/v1/policies`, `POST /api/v1/policies`, and `POST /api/v1/policies/evaluate`.
- **W3C Distributed Tracing (`src/workforce_platform/tracing.py`):** `TraceparentMiddleware` validating and propagating `traceparent` headers across all requests and handoff responses.
- **DLQ Replay & HITL Approval Endpoints:** Added `POST /api/v1/dlq/{dlq_id}/replay` and SoD-checked `POST /api/v1/handoffs/{workflow}/approve`.
- **GitOps Phase 4 Starter (`deploy/argocd/applicationset.yaml`):** ArgoCD `ApplicationSet` manifest targeting the Helm umbrella chart.

## [0.2.0] - 2026-12-29

### Added
- **Live Multi-Service HTTP E2E Harness (`src/workforce_platform/e2e_harness.py`, `docker-compose.e2e.yml`, `tests/test_e2e_multi_service.py`):** Real TCP HTTP `uvicorn` harness testing all 3 signed `v1=` HMAC-SHA256 handoff flows, HTTP `409` HITL/SoD gating, DLQ capture & replay, SHA-256 audit chain integrity, and `/metrics`.
- **Container & Supply Chain:** Added non-root Python 3.12 `Dockerfile`, `.github/workflows/publish-ghcr.yml` (GHCR push + SPDX SBOM + signed build provenance & SBOM attestations), and full 17-agent `ghcrImages` registry map in `deploy/helm/ai-workforce-umbrella/values.yaml`.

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
