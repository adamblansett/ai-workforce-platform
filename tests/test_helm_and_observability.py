"""Validation tests for Helm umbrella chart, Grafana/Prometheus observability, and walkthroughs."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
HELM_DIR = REPO_ROOT / "deploy" / "helm" / "ai-workforce-umbrella"
OBSERVABILITY_DIR = REPO_ROOT / "observability"
WALKTHROUGHS_DIR = REPO_ROOT / "docs" / "walkthroughs"
DEMO_SCRIPT = REPO_ROOT / "scripts" / "run_walkthrough_demo.py"


def test_helm_chart_structure_and_metadata() -> None:
    required_files = [
        "Chart.yaml",
        "values.yaml",
        "templates/_helpers.tpl",
        "templates/deployment.yaml",
        "templates/service.yaml",
        "templates/hpa.yaml",
        "templates/pdb.yaml",
        "templates/networkpolicy.yaml",
        "templates/servicemonitor.yaml",
        "templates/ingress.yaml",
        "templates/secret.yaml",
        "templates/tests/test-connection.yaml",
    ]
    for rel_path in required_files:
        assert (HELM_DIR / rel_path).is_file(), f"Missing Helm chart file: {rel_path}"

    chart = yaml.safe_load((HELM_DIR / "Chart.yaml").read_text(encoding="utf-8"))
    assert chart["apiVersion"] == "v2"
    assert chart["name"] == "ai-workforce-umbrella"
    assert chart["version"] == "0.3.0"
    assert chart["appVersion"] == "0.3.0"


def test_helm_values_security_posture_and_phase_agents() -> None:
    values = yaml.safe_load((HELM_DIR / "values.yaml").read_text(encoding="utf-8"))

    # Hardened container & pod security defaults
    pod_sec = values["podSecurityContext"]
    assert pod_sec["runAsNonRoot"] is True
    assert pod_sec["seccompProfile"]["type"] == "RuntimeDefault"

    sec = values["securityContext"]
    assert sec["runAsNonRoot"] is True
    assert sec["readOnlyRootFilesystem"] is True
    assert sec["allowPrivilegeEscalation"] is False
    assert sec["capabilities"]["drop"] == ["ALL"]

    # Non-default secret enforcement guard
    assert values["secrets"]["enforceNonDefault"] is True

    # Liveness and readiness probes
    assert values["probes"]["liveness"]["path"] == "/health"
    assert values["probes"]["readiness"]["path"] == "/health"

    # Phase 1-3 configurable agent enablement flags
    agents = values["agents"]
    assert {"aiExecutiveAssistant", "aiSalesSdr", "aiCustomerSupport"} <= set(
        agents["phase1"].keys()
    )
    assert {
        "aiProcurementManager",
        "aiFinanceOps",
        "aiComplianceAuditor",
        "aiDataGovernance",
        "aiQaReleaseEngineer",
        "aiItAdmin",
    } <= set(agents["phase2"].keys())
    assert "aiWorkforceOrchestrator" in agents["phase3"]


def test_helm_templates_security_and_optional_helm_lint() -> None:
    deployment_tpl = (HELM_DIR / "templates" / "deployment.yaml").read_text(encoding="utf-8")
    assert "livenessProbe:" in deployment_tpl
    assert "readinessProbe:" in deployment_tpl
    assert "securityContext:" in deployment_tpl
    assert "mountPath: /tmp" in deployment_tpl

    secret_tpl = (HELM_DIR / "templates" / "secret.yaml").read_text(encoding="utf-8")
    assert "enforceNonDefault" in secret_tpl
    assert "fail " in secret_tpl

    netpol_tpl = (HELM_DIR / "templates" / "networkpolicy.yaml").read_text(encoding="utf-8")
    assert "kind: NetworkPolicy" in netpol_tpl
    assert "Ingress" in netpol_tpl and "Egress" in netpol_tpl

    sm_tpl = (HELM_DIR / "templates" / "servicemonitor.yaml").read_text(encoding="utf-8")
    assert "kind: ServiceMonitor" in sm_tpl

    helm_bin = shutil.which("helm")
    if helm_bin is not None:
        # Guard must reject default placeholder secrets
        default_fail = subprocess.run(
            [helm_bin, "template", "workforce", str(HELM_DIR)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert default_fail.returncode != 0
        assert "enforceNonDefault" in default_fail.stderr

        # Lint & render must succeed when valid non-default secrets are supplied
        lint_ok = subprocess.run(
            [
                helm_bin,
                "lint",
                str(HELM_DIR),
                "--set",
                "secrets.signingSecret=ci-valid-signing-secret-32chars",
                "--set",
                "secrets.webhookApiKey=ci-valid-webhook-key-2026",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert lint_ok.returncode == 0, f"helm lint failed: {lint_ok.stdout}\n{lint_ok.stderr}"


def test_grafana_dashboards_structure_and_promql_queries() -> None:
    overview_path = OBSERVABILITY_DIR / "grafana" / "dashboards" / "ai-workforce-overview.json"
    hitl_path = OBSERVABILITY_DIR / "grafana" / "dashboards" / "hitl-audit-sla.json"

    overview = json.loads(overview_path.read_text(encoding="utf-8"))
    hitl = json.loads(hitl_path.read_text(encoding="utf-8"))

    assert overview["uid"] == "ai-workforce-overview"
    assert len(overview["panels"]) >= 5
    overview_exprs = " ".join(
        t["expr"] for p in overview["panels"] for t in p.get("targets", [])
    )
    assert "workforce_handoffs_total" in overview_exprs
    assert "workforce_handoff_duration_seconds_bucket" in overview_exprs
    assert "workforce_dlq_depth" in overview_exprs
    assert "workforce_agent_up" in overview_exprs

    assert hitl["uid"] == "ai-workforce-hitl-audit-sla"
    assert len(hitl["panels"]) >= 5
    hitl_exprs = " ".join(t["expr"] for p in hitl["panels"] for t in p.get("targets", []))
    assert "workforce_audit_chain_valid" in hitl_exprs
    assert "workforce_hitl_pending" in hitl_exprs
    assert "workforce_hitl_wait_seconds_bucket" in hitl_exprs
    assert "workforce_dsar_sla_remaining_seconds" in hitl_exprs


def test_prometheus_alerts_and_otel_config_valid_yaml() -> None:
    alerts_doc = yaml.safe_load(
        (OBSERVABILITY_DIR / "prometheus" / "alerts.yml").read_text(encoding="utf-8")
    )
    assert "groups" in alerts_doc and len(alerts_doc["groups"]) >= 1
    alert_names = {
        rule["alert"]
        for group in alerts_doc["groups"]
        for rule in group.get("rules", [])
    }
    assert {
        "AuditChainTamperDetected",
        "HITLQueueBacklogHigh",
        "InterAgentDLQGrowing",
        "HandoffLatencyP95High",
    }.issubset(alert_names)

    otel_doc = yaml.safe_load(
        (OBSERVABILITY_DIR / "otel" / "otel-collector-config.yaml").read_text(encoding="utf-8")
    )
    assert "otlp" in otel_doc["receivers"]
    assert "prometheus" in otel_doc["exporters"]
    assert {"metrics", "traces", "logs"} <= set(otel_doc["service"]["pipelines"].keys())


def test_walkthrough_docs_exist_and_demo_executes_end_to_end() -> None:
    for doc_name in (
        "FINANCE_PROCUREMENT_3MIN.md",
        "COMPLIANCE_DSAR_3MIN.md",
        "QA_IT_INCIDENT_3MIN.md",
    ):
        doc_path = WALKTHROUGHS_DIR / doc_name
        assert doc_path.is_file(), f"Missing walkthrough doc: {doc_name}"
        content = doc_path.read_text(encoding="utf-8")
        assert "HTTP 409" in content

    result = subprocess.run(
        [sys.executable, str(DEMO_SCRIPT)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, (
        f"Demo failed:\nSTDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}"
    )
    assert "procurement-to-finance" in result.stdout
    assert "compliance-to-governance" in result.stdout
    assert "qa-to-it-admin" in result.stdout
    assert "SHA-256 Audit Chain: valid=True entries=9" in result.stdout
