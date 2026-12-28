"""SARIF 2.1.0 & Cloud Alert Triage Engine with MITRE ATT&CK mapping and PolicyGate."""

from __future__ import annotations

from typing import Any
from pydantic import BaseModel, Field

from ..core.models import FindingSeverity, SecurityFinding
from ..core.policy_gate import PolicyDecision, RemediationPolicyGate


class TriageProposal(BaseModel):
    finding_id: str
    mitre_techniques: list[str] = Field(default_factory=list)
    proposed_action: str
    rationale: str
    reversible: bool
    policy_decision: PolicyDecision


RULE_TO_TRIAGE: tuple[tuple[str, list[str], str, bool, str], ...] = (
    (
        "s3",
        ["T1530"],
        "s3:PutBucketPublicAccessBlock",
        True,
        "Block public bucket ACLs/policies to eliminate exposed storage data (MITRE T1530).",
    ),
    (
        "iam",
        ["T1078.004", "T1098"],
        "iam:UpdateAccessKeyInactive",
        True,
        "Deactivate compromised IAM access key while preserving forensic audit trail.",
    ),
    (
        "kms",
        ["T1486"],
        "kms:EnableKeyRotation",
        True,
        "Enable annual CMK rotation per CIS AWS 2.8 without disrupting existing ciphertexts.",
    ),
    (
        "ec2",
        ["T1190", "T1021"],
        "ec2:QuarantineSecurityGroup",
        True,
        "Move compromised EC2 instance into an isolated quarantine security group.",
    ),
    (
        "k8s",
        ["T1611", "T1610"],
        "k8s:IsolatePodNetworkPolicy",
        True,
        "Apply default-deny isolation NetworkPolicy to contain suspicious Kubernetes workload.",
    ),
    (
        "rds",
        ["T1530"],
        "rds:RequireEncryptionReview",
        False,
        "RDS encryption migration requires snapshot rebuild; escalate for planned maintenance.",
    ),
)

SARIF_LEVEL_MAP: dict[str, FindingSeverity] = {
    "error": FindingSeverity.HIGH,
    "warning": FindingSeverity.MEDIUM,
    "note": FindingSeverity.LOW,
}


class SarifAndAlertTriager:
    """Converts SARIF 2.1.0 or cloud security findings into policy-gated TriageProposals."""

    def __init__(self, policy_gate: RemediationPolicyGate | None = None) -> None:
        self.policy_gate = policy_gate or RemediationPolicyGate()

    def triage_finding(
        self,
        finding: SecurityFinding,
        *,
        override_action: str | None = None,
    ) -> TriageProposal:
        haystack = f"{finding.resource_type} {finding.title} {finding.source}".lower()
        mitre = ["T1059"]
        proposed_action = "rds:RequireEncryptionReview"
        reversible = False
        rationale = "Unclassified security finding escalated for manual triage."

        for keyword, techniques, action, is_rev, desc in RULE_TO_TRIAGE:
            if keyword in haystack:
                mitre = list(techniques)
                proposed_action = action
                reversible = is_rev
                rationale = desc
                break

        if override_action is not None:
            proposed_action = override_action

        decision = self.policy_gate.evaluate(finding, proposed_action)
        return TriageProposal(
            finding_id=finding.id,
            mitre_techniques=mitre,
            proposed_action=proposed_action,
            rationale=rationale,
            reversible=reversible,
            policy_decision=decision,
        )

    def parse_sarif(self, sarif_doc: dict[str, Any], *, environment: str = "staging") -> list[SecurityFinding]:
        findings: list[SecurityFinding] = []
        runs = sarif_doc.get("runs", [])
        if not isinstance(runs, list):
            return findings
        for r_idx, run in enumerate(runs):
            if not isinstance(run, dict):
                continue
            tool_name = str(run.get("tool", {}).get("driver", {}).get("name", "sarif-scanner"))
            results = run.get("results", [])
            if not isinstance(results, list):
                continue
            for idx, item in enumerate(results):
                if not isinstance(item, dict):
                    continue
                rule_id = str(item.get("ruleId", f"rule-{idx}"))
                msg = str(item.get("message", {}).get("text", rule_id))
                level = str(item.get("level", "warning")).lower()
                severity = SARIF_LEVEL_MAP.get(level, FindingSeverity.MEDIUM)
                uri = "unknown"
                locs = item.get("locations")
                if isinstance(locs, list) and locs and isinstance(locs[0], dict):
                    uri = str(
                        locs[0]
                        .get("physicalLocation", {})
                        .get("artifactLocation", {})
                        .get("uri", "unknown")
                    )
                findings.append(
                    SecurityFinding(
                        id=f"sarif-{r_idx}-{idx}-{rule_id}",
                        title=f"[{rule_id}] {msg[:120]}",
                        source=f"sarif.{tool_name}",
                        severity=severity,
                        resource_type=f"SARIF::{rule_id}",
                        resource_id=uri,
                        details={"environment": environment, "rule_id": rule_id},
                    )
                )
        return findings

    def triage_sarif(self, sarif_doc: dict[str, Any], *, environment: str = "staging") -> list[TriageProposal]:
        return [self.triage_finding(f) for f in self.parse_sarif(sarif_doc, environment=environment)]
