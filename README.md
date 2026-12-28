# Cloud Security Auto-Remediation (Agentic SOAR + Policy Gate)

[![CI](https://github.com/huy8114644/cloud-security-auto-remediation/actions/workflows/ci.yml/badge.svg)](https://github.com/huy8114644/cloud-security-auto-remediation/actions/workflows/ci.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/huy8114644/cloud-security-auto-remediation/badge)](https://scorecard.dev/viewer/?uri=github.com/huy8114644/cloud-security-auto-remediation)

A strongly-typed Python 3.12 **Agentic SOAR & SARIF Triage Engine** with a **Deterministic Blast-Radius Policy Gate** (`src/core/policy_gate.py`) and MITRE ATT&CK alert triager (`src/triage/ai_triage.py`). AI or alert-driven remediation proposals are never allowed to bypass action allowlists, idempotency keys, or human-in-the-loop production approval gates.

## Architecture

```mermaid
flowchart LR
  AWS[GuardDuty or Security Hub] -. adapter required .-> Finding[Pydantic SecurityFinding]
  Falco[Falco event] -. adapter required .-> Finding
  Sample[Two sample findings] --> Finding
  Finding --> Dispatcher[Resource type dispatcher]
  Dispatcher --> IAM[IAM handler]
  Dispatcher --> S3[S3 handler]
  Dispatcher --> Host[EC2 or Pod handler]
  IAM & S3 & Host --> Result[RemediationResult]
  Result --> Card[Slack card formatter and log]
  Card -. transport unimplemented .-> Alert[Slack or Telegram]
  PR[Pull request] --> Checks[Ruff, mypy and mocked tests]
  Checks --> Image[Docker build and advisory image scan]
  Image --> Review[Operator review]
  Review -. future integration .-> Runtime[External event runner]
```

CI enforces Ruff, strict Mypy (`src/`), Pytest with coverage (`tests/` including offline adversarial triage & PolicyGate tests), Gitleaks SARIF, Trivy Container SARIF, and on `main` publishes a Cosign Keyless OIDC signed image with SLSA build provenance to `ghcr.io/huy8114644/cloud-security-auto-remediation`.

The scheduled `daily-remediation-simulation.yml` workflow publishes a GitHub Job Summary and 30-day validation artifact without creating noisy git commits. Live AWS account credentials and network webhooks remain intentionally decoupled behind injected clients and dry-run defaults.

## Scope and implementation limits

| Component | Current scope |
|---|---|
| `src/core/` | Pydantic v2 models, synchronous dispatcher, and `RemediationPolicyGate` (allowlist + blast-radius + prod human approval) |
| `src/triage/` | `SarifAndAlertTriager` — SARIF 2.1.0 & cloud alert MITRE ATT&CK mapping gated by `RemediationPolicyGate` |
| `iam.py` | Injected client can call `update_access_key`; quarantine policy text is not an API call |
| `s3.py` | Injected client can block public access; encryption is described, not applied |
| `ec2_k8s.py` | EC2 example uses placeholder SG; Pod isolation/forensics are descriptive |
| `kms.py`, `rds.py` | Standalone examples, not registered by default dispatcher |
| `src/notifiers/` | Formats/logs Slack payloads; no network delivery |
| `tests/` | Mocked call, dispatch and formatting checks; no live AWS coverage |

Some handlers report non-dry-run success even without a client; result text is not proof of an AWS change. Do not use them for unattended response. Production integration still needs authenticated ingestion, approvals, idempotency, retries, scoped accounts/resources, durable audit storage, real transports and tested reversal playbooks.

## Local quickstart

Requires Python 3.11+ (CI 3.12), Make and optionally Docker. No cloud credentials or notification secrets are needed.

```bash
make setup
make lint typecheck test
make plan        # Two synthetic IAM/S3 findings with dry_run=True
make scan        # Gitleaks v8 required; missing CLI/findings fail
make build
docker run --rm --network none --read-only --cap-drop ALL cloud-soar-remediator:local
```

`make plan` runs the sample, not an AWS change plan; `make run-demo` is an alias. Tests report coverage without a percentage gate. Legacy `reports/` JSON contains fixed counts, not proven remediations.

## Configuration

No application environment variables are currently read by `src/`. Names such as `DRY_RUN`, `SLACK_WEBHOOK_URL` and `QUARANTINE_SECURITY_GROUP` are not implemented settings.

| Setting | Default | Purpose |
|---|---|---|
| `PYTHON` (Make) | `.venv/bin/python` | Interpreter/dependency environment |
| `IMAGE` (Make) | `cloud-soar-remediator:local` | Container build tag |
| `PYTHONUNBUFFERED` (image env) | `1` | Immediate output |
| `PYTHONDONTWRITEBYTECODE` (image env) | `1` | Avoid runtime bytecode writes |
| `dry_run` (Python constructor) | `False`; sample sets `True` | Prefer sample; do not infer safety from constructor defaults |

## Delivery and rollback

The supported delivery is the offline sample container. No Lambda handler, Kubernetes deployment or GitOps reconciliation is supplied. Implement missing safeguards before a sandbox integration, then mock success/failure and validate with scoped temporary credentials. Do not expose the prototype as an unauthenticated endpoint.

Revert faulty library/container code to its last reviewed version. This does not undo IAM/S3/EC2 changes: restoring keys, policies or security groups needs incident review and saved prior state.

## Contributions

See [CONTRIBUTING.md](CONTRIBUTING.md). Record the use case, tested SHA, CI link and remaining limits in real PRs. A passing mocked suite does not establish production readiness.
