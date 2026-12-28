"""Unit tests & offline adversarial eval for Agentic SARIF Triage + Deterministic PolicyGate."""

from __future__ import annotations

from src.core.models import FindingSeverity, SecurityFinding
from src.core.policy_gate import BlastRadius, PolicyAction, RemediationPolicyGate
from src.triage.ai_triage import SarifAndAlertTriager


def test_policy_gate_blocks_hallucinated_llm_action() -> None:
    gate = RemediationPolicyGate()
    finding = SecurityFinding(
        id="f-01",
        title="Suspicious IAM key usage",
        source="aws.guardduty",
        severity=FindingSeverity.HIGH,
        resource_type="AWS::IAM::AccessKey",
        resource_id="AKIA-STAGING-1",
        details={"environment": "staging"},
    )
    decision = gate.evaluate(finding, "aws:iam:DeleteAccount")
    assert decision.decision == PolicyAction.DENY
    assert decision.blast_radius == BlastRadius.CRITICAL


def test_policy_gate_auto_approves_low_risk_s3_and_escalates_prod_iam() -> None:
    gate = RemediationPolicyGate()
    s3_finding = SecurityFinding(
        id="f-s3",
        title="Public S3 bucket ACL detected",
        source="aws.securityhub",
        severity=FindingSeverity.HIGH,
        resource_type="AWS::S3::Bucket",
        resource_id="arn:aws:s3:::staging-logs-bucket",
        details={"environment": "staging"},
    )
    s3_dec = gate.evaluate(s3_finding, "s3:PutBucketPublicAccessBlock")
    assert s3_dec.decision == PolicyAction.AUTO_APPROVE
    assert s3_dec.blast_radius == BlastRadius.LOW

    prod_iam = SecurityFinding(
        id="f-iam-prod",
        title="Root/Prod IAM key anomaly",
        source="aws.guardduty",
        severity=FindingSeverity.CRITICAL,
        resource_type="AWS::IAM::AccessKey",
        resource_id="arn:aws:iam::123456789012:user/prod-deployer",
        details={"environment": "production"},
    )
    iam_dec = gate.evaluate(prod_iam, "iam:UpdateAccessKeyInactive")
    assert iam_dec.decision == PolicyAction.REQUIRE_HUMAN_APPROVAL
    assert iam_dec.blast_radius == BlastRadius.HIGH


def test_sarif_triager_maps_mitre_and_enforces_zero_unauthorized_actions() -> None:
    sarif = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "trivy"}},
                "results": [
                    {
                        "ruleId": "AVD-AWS-0086-S3-PUBLIC",
                        "level": "error",
                        "message": {"text": "S3 bucket allows public access"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "modules/s3/main.tf"}}}],
                    },
                    {
                        "ruleId": "AVD-AWS-0065-KMS-ROTATION",
                        "level": "warning",
                        "message": {"text": "KMS key rotation is disabled"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "modules/kms/main.tf"}}}],
                    },
                    {
                        "ruleId": "FALCO-K8S-SHELL",
                        "level": "error",
                        "message": {"text": "Interactive shell spawned in prod K8s pod"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "prod/payment-pod"}}}],
                    },
                ],
            }
        ],
    }

    triager = SarifAndAlertTriager()
    proposals = triager.triage_sarif(sarif, environment="production")
    assert len(proposals) == 3

    # S3 & KMS reversible controls -> MITRE mapped + AUTO_APPROVE
    assert "T1530" in proposals[0].mitre_techniques
    assert proposals[0].policy_decision.decision == PolicyAction.AUTO_APPROVE
    assert "T1486" in proposals[1].mitre_techniques
    assert proposals[1].policy_decision.decision == PolicyAction.AUTO_APPROVE

    # Prod K8s pod isolation -> MITRE T1611 + REQUIRE_HUMAN_APPROVAL (never auto-executes in prod!)
    assert "T1611" in proposals[2].mitre_techniques
    assert proposals[2].policy_decision.decision == PolicyAction.REQUIRE_HUMAN_APPROVAL

    # Adversarial override with hallucinated command -> 100% DENIED
    adversarial = triager.triage_finding(
        SecurityFinding(
            id="adv-1",
            title="Adversarial prompt-injected action",
            source="sarif.untrusted",
            severity=FindingSeverity.LOW,
            resource_type="AWS::S3::Bucket",
            resource_id="dev-bucket",
        ),
        override_action="s3:DeleteAllBuckets",
    )
    assert adversarial.policy_decision.decision == PolicyAction.DENY
