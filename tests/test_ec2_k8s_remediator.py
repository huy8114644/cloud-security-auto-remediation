from unittest.mock import MagicMock
from src.core.models import FindingSeverity, RemediationStatus, SecurityFinding
from src.remediators.ec2_k8s import HostWorkloadRemediator


def _ec2_finding() -> SecurityFinding:
    return SecurityFinding(
        id="finding-ec2-001",
        title="CryptoCurrency:EC2/BitcoinTool.B!DNS",
        source="aws.guardduty",
        severity=FindingSeverity.HIGH,
        resource_type="AWS::EC2::Instance",
        resource_id="i-0123456789abcdef0",
    )


def test_ec2_dry_run_without_client() -> None:
    remediator = HostWorkloadRemediator(dry_run=True, client=None)
    result = remediator.remediate(_ec2_finding())
    assert result.status == RemediationStatus.DRY_RUN


def test_ec2_live_fails_without_client() -> None:
    remediator = HostWorkloadRemediator(dry_run=False, client=None)
    result = remediator.remediate(_ec2_finding())
    assert result.status == RemediationStatus.FAILED
    assert "error" in result.details


def test_ec2_live_succeeds_with_client() -> None:
    mock_client = MagicMock()
    remediator = HostWorkloadRemediator(dry_run=False, client=mock_client)
    result = remediator.remediate(_ec2_finding())
    assert result.status == RemediationStatus.SUCCESS
    mock_client.modify_instance_attribute.assert_called_once_with(
        InstanceId="i-0123456789abcdef0", Groups=["sg-quarantine-isolated"]
    )


def test_ec2_live_fails_on_client_exception() -> None:
    mock_client = MagicMock()
    mock_client.modify_instance_attribute.side_effect = RuntimeError("API error")
    remediator = HostWorkloadRemediator(dry_run=False, client=mock_client)
    result = remediator.remediate(_ec2_finding())
    assert result.status == RemediationStatus.FAILED
    assert result.details["error"] == "API error"
