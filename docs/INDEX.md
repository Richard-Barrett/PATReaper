# Documentation map

Start here if you are evaluating, deploying, operating, or contributing to PATReaper. The project enforces **classic PAT** governance by default. Optional **fine-grained PAT** organization-access governance must be enabled explicitly and separately accepted in the target environment.

```mermaid
flowchart TD
    Start[Select your role] --> Operator{What do you need?}
    Operator -->|Evaluate| Quick[README and Windows quickstart]
    Operator -->|Deploy| Config[Configuration and installation]
    Operator -->|Approve| Policy[Token types and policy decisions]
    Operator -->|Operate| Ops[Operations and incident response]
    Operator -->|Contribute| Dev[Contributing and CI/CD]
    Config --> Gate[Release gates and acceptance tests]
    Policy --> Gate
    Ops --> Gate
```

## Choose a guide

| Goal | Primary documentation |
| --- | --- |
| First offline evaluation | [README](../README.md), [Windows/PowerShell quickstart](QUICKSTART-POWERSHELL.md) |
| How credentials are classified | [Token types](TOKEN-TYPES.md), [limitations](LIMITATIONS.md) |
| Configuration keys and target binding | [Configuration](CONFIGURATION.md) |
| GitHub App installation / GHES setup | [Install](INSTALL.md) |
| Components and data flow | [Architecture](ARCHITECTURE.md) |
| Exceptions and hold/revoke decisions | [Policy decision engine](POLICY-DECISIONS.md) |
| CLI/API operations and observability | [Operations](OPERATIONS.md), [API reference](API-REFERENCE.md) |
| On-call and break-glass response | [Incident response](INCIDENT-RESPONSE.md), [security policy](../SECURITY.md) |
| Verify change safety | [Acceptance tests](ACCEPTANCE-TESTS.md), [validation status](VALIDATION.md), [release gates](RELEASE-GATES.md) |
| GitHub Actions and updates | [CI/CD](CI-CD.md), [CI troubleshooting](CI-TROUBLESHOOTING.md), [upgrading](UPGRADING.md) |
| Publication and source references | [Publish](PUBLISH.md), [sources](SOURCES.md) |

The CI postmortems in `CI-SECURITY-HOTFIX.md` and `CI-TESTCLIENT-FOLLOWUP.md` are historical context. The test report in `evidence/` records historical execution, **not** current release proof.

## Reading conventions

- **Read-only** means PATReaper does not send a GitHub mutation; it may still retrieve identity and authorization metadata.
- **Revoke organization access** means an organization's authorization is removed. It **does not mean global token destruction**.
- **Classic** is a user-issued classic PAT, **fine-grained** is a user-issued fine-grained PAT, and a **GitHub App installation token** is an application credential, *not* a PAT being governed.
- Examples use placeholders. Do not paste live PAT values, client secrets, private keys, proprietary data, or service URLs into tickets or source files.

## Evidence required for production

A passing local test suite supports implementation quality, not automatic approval for a real enterprise. Complete the release gates with sandbox endpoint verification, full-inventory reconciliation, owner notifications, Splunk evidence, monitored incident response and independent Cyber/Platform signoff.
