"""Deterministic Policy-as-Code Gate for Agentic SOAR Remediation.

Ensures AI-assisted triage proposals can NEVER bypass blast-radius limits,
action allowlists, or human-in-the-loop approval gates for production assets.
"""

from __future__ import annotations

from enum import Enum
import hashlib
from pydantic import BaseModel, Field

from .models import FindingSeverity, SecurityFinding


class BlastRadius(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class PolicyAction(str, Enum):
    AUTO_APPROVE = "AUTO_APPROVE"
    REQUIRE_HUMAN_APPROVAL = "REQUIRE_HUMAN_APPROVAL"
    DENY = "DENY"


ALLOWED_ACTIONS: frozenset[str] = frozenset({
    "s3:PutBucketPublicAccessBlock",
    "iam:UpdateAccessKeyInactive",
    "ec2:QuarantineSecurityGroup",
    "k8s:IsolatePodNetworkPolicy",
    "kms:EnableKeyRotation",
    "rds:RequireEncryptionReview",
})

REVERSIBLE_LOW_RISK_ACTIONS: frozenset[str] = frozenset({
    "s3:PutBucketPublicAccessBlock",
    "kms:EnableKeyRotation",
})


class PolicyDecision(BaseModel):
    finding_id: str
    proposed_action: str
    blast_radius: BlastRadius
    decision: PolicyAction
    idempotency_key: str
    reasons: list[str] = Field(default_factory=list)


class RemediationPolicyGate:
    """Deterministic guardrail sitting between AI triage and cloud remediators."""

    def __init__(
        self,
        *,
        allowed_actions: frozenset[str] = ALLOWED_ACTIONS,
        allow_auto_in_prod: bool = False,
    ) -> None:
        self.allowed_actions = allowed_actions
        self.allow_auto_in_prod = allow_auto_in_prod

    def _is_production(self, finding: SecurityFinding) -> bool:
        env = str(finding.details.get("environment", "")).lower()
        tags = finding.details.get("tags", {})
        tag_env = str(tags.get("Environment", tags.get("env", ""))).lower() if isinstance(tags, dict) else ""
        rid = finding.resource_id.lower()
        return any(tok in (env, tag_env) for tok in ("prod", "production")) or "prod" in rid

    def classify_blast_radius(self, finding: SecurityFinding, proposed_action: str) -> BlastRadius:
        is_prod = self._is_production(finding)
        if proposed_action not in self.allowed_actions:
            return BlastRadius.CRITICAL
        if is_prod and proposed_action not in REVERSIBLE_LOW_RISK_ACTIONS:
            return BlastRadius.HIGH
        if finding.severity == FindingSeverity.CRITICAL and proposed_action not in REVERSIBLE_LOW_RISK_ACTIONS:
            return BlastRadius.HIGH
        if proposed_action in REVERSIBLE_LOW_RISK_ACTIONS:
            return BlastRadius.LOW
        return BlastRadius.MEDIUM

    def evaluate(self, finding: SecurityFinding, proposed_action: str) -> PolicyDecision:
        key_material = f"{finding.id}:{finding.resource_id}:{proposed_action}".encode("utf-8")
        idem_key = hashlib.sha256(key_material).hexdigest()[:16]
        reasons: list[str] = []

        if proposed_action not in self.allowed_actions:
            reasons.append(f"Action '{proposed_action}' is outside the explicit SOAR allowlist")
            return PolicyDecision(
                finding_id=finding.id,
                proposed_action=proposed_action,
                blast_radius=BlastRadius.CRITICAL,
                decision=PolicyAction.DENY,
                idempotency_key=idem_key,
                reasons=reasons,
            )

        blast = self.classify_blast_radius(finding, proposed_action)
        is_prod = self._is_production(finding)

        if blast in (BlastRadius.HIGH, BlastRadius.CRITICAL):
            reasons.append(f"Blast radius {blast.value} requires human-in-the-loop approval")
            return PolicyDecision(
                finding_id=finding.id,
                proposed_action=proposed_action,
                blast_radius=blast,
                decision=PolicyAction.REQUIRE_HUMAN_APPROVAL,
                idempotency_key=idem_key,
                reasons=reasons,
            )

        if is_prod and not self.allow_auto_in_prod and proposed_action not in REVERSIBLE_LOW_RISK_ACTIONS:
            reasons.append("Production resource mutations require explicit operator sign-off")
            return PolicyDecision(
                finding_id=finding.id,
                proposed_action=proposed_action,
                blast_radius=BlastRadius.HIGH,
                decision=PolicyAction.REQUIRE_HUMAN_APPROVAL,
                idempotency_key=idem_key,
                reasons=reasons,
            )

        reasons.append(f"Allowlisted reversible action within {blast.value} blast-radius boundary")
        return PolicyDecision(
            finding_id=finding.id,
            proposed_action=proposed_action,
            blast_radius=blast,
            decision=PolicyAction.AUTO_APPROVE,
            idempotency_key=idem_key,
            reasons=reasons,
        )
