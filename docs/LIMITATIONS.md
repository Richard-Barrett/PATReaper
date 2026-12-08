# Explicit limitations and release disposition

## Coverage boundaries

```mermaid
flowchart LR
    Cloud[Cloud SAML] --> SSO[Observed organization authorizations only]
    FG[Opt-in fine-grained] --> Org[Approved org-member token access only]
    GHES[GHES admin] --> Site[Version-specific classic deletion]
    SSO --> Gap[No blanket enterprise guarantee]
    Org --> Gap
    Site --> Gap
```


This delivery is a runnable source repository, not a claim that Lilly's compensating controls are approved or that all original acceptance items have been completed.

- **Remote publication:** a public `Richard-Barrett/PATReaper` repository currently exists, but this documentation/feature patch has not been pushed through the read-only integration. App registration, real installation and production acceptance are not demonstrated. Confirm repository visibility and approved sharing policy with the owner.
- **Platform coverage:** Classic-only Cloud SAML inventory/action covers the configured organizations' visible authorizations. It cannot prove no unauthorized PAT exists globally or enterprise-only access is disabled. GHES operations require a site-admin classic token. EMU enterprise-wide discovery/destruction/completion is not implemented. Do not silently extend tested contracts to a different product/version.
- **Fine-grained opt-in:** only approved organization-member PAT grants visible via the GitHub App organization API. Requires `Personal access tokens` read/write permission, new target-bound database and signatures. A `204` may only indicate organization access was revoked. Pending approvals, enterprise-wide credentials and persistent SSH keys are not guaranteed covered; GHES fine-grained mode is rejected.
- **Baseline meaning:** all visible in-scope classic credentials except protected ones, not a universal enterprise reset. Fine-grained-inclusive configurations cannot run baseline mode. Protected credentials and metadata holds remain explicit exceptions requiring resolution. Approximately 1,700 is the user's estimate, not an observed count. No real credentials have been revoked here.
- **External controls:** actual Akeyless delivery, corporate OIDC setup, notification recipient mapping, Wiz provenance, native GitHub audit streaming, Splunk indexing/retention, managed execution and trained on-call response require target-environment integration/evidence. The supplied interfaces do not certify those systems.
- **Local validation:** the tested interpreter was Python 3.13.5 with installed dependencies. Real HTTP/CLI and wheel smoke tests can run locally without network. No Docker/PostgreSQL service or outbound package installation was available in the authoring container. Pre-commit, Ruff, mypy, Bandit, pip-audit, Gitleaks and actionlint could not be executed here. They are wired into CI, not reported as passing. The first hosted run may expose issues requiring review.
- **Dependencies:** runtime versions are constrained, not hash-locked. Full dev dependency resolution, vulnerability results, base-image approval, hosted publication and generated release attestations remain unverified until their jobs run. Do not treat a workflow definition as a signed/scanned artifact.
- **Hosting:** GitHub.com publication uses GHCR and GitHub attestations; GHES hosting requires approved runner/network/registry/artifact adaptation. The application can target GHES independently of repository hosting.
- **Operations:** no user-facing administration SPA, multi-tenant SaaS isolation, HA certification, automatic DB retention, externally anchored immutable audit storage or automatic re-approval workflow is claimed. The authenticated API/CLI provides operational administration. PostgreSQL restore, migration upgrade, lock-loss, rate-budget and 1,700-token load tests remain acceptance work.
- **Trust:** approver public keys and configuration are privileged operator inputs. Two signatures alone do not establish independent human custody. A compromised privileged host can modify code/configuration; deployment integrity and external evidence protection are essential.
- **Residual risk:** polling leaves a window, and stopping unsafe deletion during failures does not revoke GitHub access by itself. Independent monitoring and preapproved containment are required. No zero-exposure guarantee is made.

**Disposition:** suitable for installation and controlled sandbox testing within the documented modes; production enforcement remains gated on external release evidence and live acceptance. This is not rated 10/10 production-complete.
