"""Phase 4 Policy & RBAC Control Plane for tenant budgets, workflow pairs, and SoD rules."""

from __future__ import annotations

import threading
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class TenantPolicy(BaseModel):
    """Declarative governance policy evaluated prior to inter-agent handoff execution."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(..., min_length=2)
    max_autonomous_po_usd: float = Field(default=10_000.0, gt=0)
    allowed_workflows: list[str] = Field(
        default_factory=lambda: [
            "procurement-to-finance",
            "compliance-to-governance",
            "qa-to-it-admin",
        ]
    )
    enforce_sod: bool = True
    require_dpo_for_erasure: bool = True
    require_it_lead_for_prod_rollback: bool = True
    daily_budget_usd: float = Field(default=100_000.0, gt=0)


class PolicyEvaluationRequest(BaseModel):
    """Evaluation request submitted to `/api/v1/policies/evaluate`."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: str = Field(default="default", min_length=2)
    workflow: str = Field(..., min_length=3)
    amount_usd: float = Field(default=0.0, ge=0.0)
    initiator_id: str | None = None
    approver_id: str | None = None
    request_type: str | None = None
    environment: str | None = None
    recommended_action: str | None = None


class PolicyEvaluationResult(BaseModel):
    """Structured decision produced by `PolicyControlPlane.evaluate()`."""

    tenant_id: str
    workflow: str
    decision: str
    allowed: bool
    hitl_required: bool
    required_role: str | None = None
    matched_rules: list[str] = Field(default_factory=list)
    reasons: list[str] = Field(default_factory=list)


class PolicyControlPlane:
    """Thread-safe in-memory declarative policy store and evaluator."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._policies: dict[str, TenantPolicy] = {
            "default": TenantPolicy(tenant_id="default"),
        }

    def list_policies(self) -> list[TenantPolicy]:
        with self._lock:
            return [self._policies[k] for k in sorted(self._policies)]

    def get_policy(self, tenant_id: str) -> TenantPolicy:
        with self._lock:
            return self._policies.get(tenant_id) or self._policies["default"]

    def upsert_policy(self, policy: TenantPolicy) -> TenantPolicy:
        with self._lock:
            self._policies[policy.tenant_id] = policy
        return policy

    def evaluate(self, req: PolicyEvaluationRequest) -> PolicyEvaluationResult:
        policy = self.get_policy(req.tenant_id)
        matched_rules: list[str] = []
        reasons: list[str] = []
        hitl_required = False
        required_role: str | None = None

        if req.workflow not in policy.allowed_workflows:
            matched_rules.append("WORKFLOW_NOT_ALLOWED")
            reasons.append(
                f"Workflow '{req.workflow}' is not permitted for tenant '{policy.tenant_id}'."
            )
            return PolicyEvaluationResult(
                tenant_id=policy.tenant_id,
                workflow=req.workflow,
                decision="deny",
                allowed=False,
                hitl_required=False,
                matched_rules=matched_rules,
                reasons=reasons,
            )

        if policy.enforce_sod and req.initiator_id and req.approver_id:
            if req.initiator_id == req.approver_id:
                matched_rules.append("SOD_VIOLATION")
                reasons.append(
                    f"Segregation of Duties violation: approver '{req.approver_id}' "
                    f"cannot match initiator '{req.initiator_id}'."
                )
                return PolicyEvaluationResult(
                    tenant_id=policy.tenant_id,
                    workflow=req.workflow,
                    decision="deny",
                    allowed=False,
                    hitl_required=True,
                    matched_rules=matched_rules,
                    reasons=reasons,
                )

        if req.workflow == "procurement-to-finance":
            if req.amount_usd > policy.daily_budget_usd:
                matched_rules.append("DAILY_BUDGET_CAP_EXCEEDED")
                reasons.append(
                    f"Amount ${req.amount_usd:,.2f} exceeds tenant daily budget "
                    f"${policy.daily_budget_usd:,.2f}."
                )
                return PolicyEvaluationResult(
                    tenant_id=policy.tenant_id,
                    workflow=req.workflow,
                    decision="deny",
                    allowed=False,
                    hitl_required=True,
                    required_role="cfo",
                    matched_rules=matched_rules,
                    reasons=reasons,
                )
            if req.amount_usd > policy.max_autonomous_po_usd and not req.approver_id:
                matched_rules.append("PO_HITL_THRESHOLD_EXCEEDED")
                reasons.append(
                    f"Amount ${req.amount_usd:,.2f} exceeds autonomous cap "
                    f"${policy.max_autonomous_po_usd:,.2f}."
                )
                hitl_required = True
                required_role = "cfo"

        if (
            req.workflow == "compliance-to-governance"
            and policy.require_dpo_for_erasure
            and req.request_type == "erasure"
            and not req.approver_id
        ):
            matched_rules.append("DSAR_ERASURE_DPO_REQUIRED")
            reasons.append("DSAR erasure requires explicit DPO sign-off.")
            hitl_required = True
            required_role = "dpo"

        if (
            req.workflow == "qa-to-it-admin"
            and policy.require_it_lead_for_prod_rollback
            and req.environment == "production"
            and req.recommended_action == "rollback"
            and not req.approver_id
        ):
            matched_rules.append("PROD_ROLLBACK_IT_LEAD_REQUIRED")
            reasons.append("Production rollback requires IT Lead approval.")
            hitl_required = True
            required_role = "it-lead"

        decision = "hitl_required" if hitl_required else "allow"
        if not matched_rules:
            matched_rules.append("DEFAULT_ALLOW")
        return PolicyEvaluationResult(
            tenant_id=policy.tenant_id,
            workflow=req.workflow,
            decision=decision,
            allowed=not hitl_required,
            hitl_required=hitl_required,
            required_role=required_role,
            matched_rules=matched_rules,
            reasons=reasons,
        )

    def snapshot(self) -> dict[str, Any]:
        return {
            "count": len(self._policies),
            "policies": [p.model_dump(mode="json") for p in self.list_policies()],
        }
