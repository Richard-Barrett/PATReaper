# Workflow execution status and evidence

```mermaid
flowchart LR
    PR[Pull request] --> CI[Required CI tests]
    PR --> App[Offline App readiness]
    PR --> Offline[Offline enterprise smoke]
    PR --> ReleaseDry[Release preflight - no publish]
    CI --> Approval{Independent review and approval}
    Approval -->|Yes| Merge[Main]
    Merge --> Security[Scheduled security checks]
    Merge --> Live[Optional protected live GitHub probe]
    Live --> Gate[Production readiness evidence]
    Gate --> Tagged[Approved tagged release]
```

**Current source review: 22 December 2026.** This table records actual past GitHub Actions
results observed during the review. It is not a promise that the latest proposed changes have
run, nor proof that corporate integration prerequisites are configured.

| Workflow | Last verified run | Result | Meaning |
| --- | --- | --- | --- |
| [CI](https://github.com/Richard-Barrett/PATReaper/actions/workflows/ci.yml) | [18 Dec](https://github.com/Richard-Barrett/PATReaper/actions/runs/50395957852) | Passed | Includes unit, PostgreSQL, container, dependency/security and reusable checks. |
| [Overall security](https://github.com/Richard-Barrett/PATReaper/actions/workflows/security.yml) | [22 Dec](https://github.com/Richard-Barrett/PATReaper/actions/runs/51102796552) | Passed | Scheduled checks; optional CodeQL still requires repository entitlement/variable. |
| [Docker security](https://github.com/Richard-Barrett/PATReaper/actions/workflows/docker-security.yml) | [22 Dec](https://github.com/Richard-Barrett/PATReaper/actions/runs/51113431912) | Passed | Nonroot/read-only Docker security checks. |
| [Trivy security scans](https://github.com/Richard-Barrett/PATReaper/actions/workflows/trivy.yml) | [22 Dec](https://github.com/Richard-Barrett/PATReaper/actions/runs/51113603294) | Passed | Source and both images. |
| Pre-commit checks | Invoked by CI | Included in successful CI | Can also be manually dispatched. |
| [Enterprise read-only smoke](https://github.com/Richard-Barrett/PATReaper/actions/workflows/enterprise-smoke.yml) | [22 Dec](https://github.com/Richard-Barrett/PATReaper/actions/runs/51113471840) | Failed | Three protected environment secrets were absent; it failed before live inventory. |
| [Release](https://github.com/Richard-Barrett/PATReaper/actions/workflows/release.yml) | No verified tagged release run | Not run | Intentionally requires an approved `v*` tag and protected release environment. |
| GitHub App readiness / Release preflight | New in this update | Pending new PR and CI | Safe, no-secret checks triggered by PR and main pushes. |

## Safe commands to review current runs

Run on a machine authenticated to the repository with GitHub CLI (not inside the app image):

```bash
gh run list -R Richard-Barrett/PATReaper --limit 30
gh workflow list -R Richard-Barrett/PATReaper
gh pr checks -R Richard-Barrett/PATReaper --watch
```

`Release preflight` now validates the release path without publishing anything. **Do not create
a fake release tag just to make the actual `Release` workflow appear green.** The release
workflow intentionally creates distributions and publishes an image when an approved tag is
pushed and the protected `release` environment approves it.

## Enterprise probe: offline vs live

A normal PR/main run performs an **offline demo and API smoke** under the Enterprise workflow.
That does not claim a live tenant was contacted. To run the live probe, open the workflow's
Run workflow UI, select `live=true`, and supply the `enterprise-test` environment secrets:

- `PATREAPER_TEST_CONFIGURATION` — approved JSON for the target; no embedded secret values.
- `PATREAPER_TEST_PRIVATE_KEY` — **Cloud mode only**, approved installation App private key.
- `PATREAPER_TEST_GHES_PAT` — **GHES mode only**, separately approved read-only-capable admin credential.

The live probe enforces `mutations_enabled: false`; it never calls revoke. Its results must be
reviewed by the environment owner. If a secret is absent or malformed, the improved script
reports a stable reason code, not a misleading JSON parser exception. Never set fake secrets
just to turn a badge green.

## Review before merging

1. Confirm new PR's CI, GitHub App readiness, enterprise offline, and release preflight checks.
2. Inspect all reusable security jobs and their artifacts; confirm no job was silently skipped.
3. Confirm scheduled security, Docker security and Trivy success on the merged commit.
4. Independently verify protected enterprise live integration when authorized.
5. Carry out a real release **only** with version/tag, approvals and independent go-live evidence.

A green Actions badge reflects the **last eligible run** for the branch. It does not imply that
all historical runs passed, that optional CodeQL ran, or that privileged/live acceptance is done.
