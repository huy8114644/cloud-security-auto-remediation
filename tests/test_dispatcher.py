from src.core.dispatcher import RemediationDispatcher
from src.core.models import FindingSeverity, RemediationStatus, SecurityFinding


def test_dispatcher_respects_explicit_empty_remediators() -> None:
    dispatcher = RemediationDispatcher(dry_run=True, remediators=[])
    finding = SecurityFinding(
        id="finding-empty-1",
        title="Test finding",
        source="aws.guardduty",
        severity=FindingSeverity.HIGH,
        resource_type="AWS::IAM::AccessKey",
        resource_id="AKIAIOSFODNN7EXAMPLE",
    )

    result = dispatcher.dispatch(finding)

    assert result.status == RemediationStatus.SKIPPED
    assert result.remediator == "None"
