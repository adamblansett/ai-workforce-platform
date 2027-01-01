# ai-workforce-platform

Phase 3 Autonomous AI Workforce platform delivering **cryptographically signed inter-agent event handoffs**, a **hardened Kubernetes/Helm umbrella chart**, **Grafana/Prometheus/OpenTelemetry observability**, and **executable 3-minute prospect walkthrough demos**.

> **Important Platform Disclaimer (No Compliance or Security Warranty):**
> `ai-workforce-platform`—including its inter-agent handoff orchestration, Helm umbrella chart, and observability stack—is provided **"as is"**, without warranty of any kind, under the MIT License. Users are solely responsible for tenant isolation, secret management, human-in-the-loop (HITL) approval enforcement, and regulatory compliance in downstream domains.
> **AI & Automated Output Notice:** AI models and automated tools can make mistakes—outputs may be inaccurate, incomplete, outdated, or hallucinated and do not constitute financial, investment, accounting, tax, legal, or other professional advice. Always verify results independently with a qualified professional before acting or relying on them.
> **No Liability (Use at Your Own Risk):** Neither the author nor any contributors shall be held liable for any direct, indirect, incidental, consequential, financial, or other damages, losses, penalties, or decisions arising from the use of or reliance on this software or its outputs.

## Architecture Overview

| Pillar | Path | Capabilities |
|---|---|---|
| **Signed Inter-Agent Contracts** | `contracts/` | Draft 2020-12 JSON Schemas for Procurement->Finance (`procurement_po_approved.v1.json`), Compliance->Data Governance (`compliance_dsar_triggered.v1.json`), and QA->IT Admin (`qa_release_incident.v1.json`). |
| **Orchestration & HITL Service** | `src/workforce_platform/` | Timestamp-bound HMAC-SHA256 `{timestamp}.{raw_body}` signing with 300s replay protection (`signing.py`), FastAPI router (`api.py`), idempotency ledger, DLQ, SHA-256 tamper-evident audit chain, HTTP 409 HITL/SoD gating, and Prometheus `/metrics` (`handoffs.py`). |
| **Kubernetes / Helm Umbrella** | `deploy/helm/ai-workforce-umbrella/` | Production-hardened chart (`runAsNonRoot`, `readOnlyRootFilesystem`, `drop: ["ALL"]`, `NetworkPolicy`, `ServiceMonitor`, `HPA`, `PDB`, probes, `secrets.enforceNonDefault` guard, and Phase 1–3 agent flags). |
| **Observability Stack** | `observability/` | Grafana dashboards (`ai-workforce-overview.json`, `hitl-audit-sla.json`), Prometheus alert rules (`alerts.yml`), and OpenTelemetry Collector pipeline (`otel-collector-config.yaml`). |
| **3-Minute Prospect Walkthroughs** | `docs/walkthroughs/`, `scripts/run_walkthrough_demo.py` | Step-by-step executive demo scripts and a deterministic ASGI simulator covering all 3 handoffs, HTTP 409 HITL pause/approval, idempotent retries, and audit verification. |

## Signed Inter-Agent Handoff Routes & HITL Gates

| Endpoint | Source -> Target | HTTP 409 HITL + SoD Policy |
|---|---|---|
| `POST /api/v1/handoffs/procurement-to-finance` | `ai-procurement-manager` -> `ai-finance-ops` | POs above `$10,000` require CFO (`cfo`) approval (`approver_id != requester_id`) prior to AP booking. |
| `POST /api/v1/handoffs/compliance-to-governance` | `ai-compliance-auditor` -> `ai-data-governance` | DSAR `erasure` requests require DPO (`dpo`) approval (`approver_id != initiator_id`); tracks GDPR/CCPA SLA countdowns. |
| `POST /api/v1/handoffs/qa-to-it-admin` | `ai-qa-release-engineer` -> `ai-it-admin` | `production` `rollback` runbooks require IT Lead (`it-lead`) approval (`approver_id != triggered_by`). |

Supporting platform endpoints:
- `GET /health` — Service readiness, audit chain integrity status, DLQ depth, and pending HITL count
- `GET /metrics` — Prometheus exposition format metrics
- `GET /api/v1/dlq` — Dead-letter queue entries for rejected signatures and schema violations
- `GET /api/v1/audit/verify` — Full SHA-256 hash-chain tamper verification

## Quick Start

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"

# Run linters, strict type checks, and full test suite
ruff check src tests scripts
mypy src
pytest -v

# Execute the 3-minute prospect walkthrough simulation
python scripts/run_walkthrough_demo.py
```

## Helm Deployment

By default, `secrets.enforceNonDefault: true` prevents deploying with placeholder credentials. Supply production secrets via `--set` or `secrets.existingSecret`:

```bash
helm lint deploy/helm/ai-workforce-umbrella \
  --set secrets.signingSecret="<32-byte-random-secret>" \
  --set secrets.webhookApiKey="<api-key>"

helm upgrade --install ai-workforce deploy/helm/ai-workforce-umbrella \
  --namespace ai-workforce --create-namespace \
  --set secrets.existingSecret=ai-workforce-prod-secrets
```

## License

MIT License — Copyright (c) 2026 Adam Blansett. See [LICENSE](LICENSE).
