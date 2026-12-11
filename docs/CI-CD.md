# Pre-commit, CI/CD, repository protection and release

## CI protection graph

```mermaid
flowchart TD
    PR[PR or main push] --> Q[Quality and actionlint]
    PR --> Tests[Python 3.12 and 3.13]
    PR --> PG[PostgreSQL integration]
    PR --> Package[Wheel and installed smoke]
    PR --> Container[Docker and Compose]
    PR --> Security[Bandit, audit and Gitleaks]
    Q --> Gate[Required aggregator]
    Tests --> Gate
    PG --> Gate
    Package --> Gate
    Container --> Gate
    Security --> Gate
    Gate --> Review[Protected branch and release review]
```


## Local gates

Install Python development dependencies with `python -m pip install -c constraints.txt -e '.[dev,postgres]'`, activate the same environment when committing, then run `python -m pre_commit install --install-hooks`.

The local hooks use `language: system`, deliberately reusing reviewed project dependencies instead of silently downloading a second toolchain. Both commit and push hooks are installed. Commit hooks validate structured files, Python syntax, accidental secret/runtime files, whitespace, workflow pinning and Ruff correctness. Push hooks run strict type checking on the security/policy/configuration core, unit/contract tests with branch-inclusive coverage >=85%, and Bandit medium/high checks. Type checking is not claimed for every adapter/API module.

Run `python -m pre_commit run --all-files` and `python -m pre_commit run --all-files --hook-stage pre-push` explicitly. Local hooks can be bypassed, so enforce checks on the GitHub server too.

## Required CI

`ci.yml` handles pull requests, main pushes, manual dispatch and reusable release validation. It has separate quality, Python-version test, PostgreSQL, package, container and security jobs. The `required` aggregation job fails on failure or a skipped prerequisite; protect main with the actual emitted check name, usually `CI / required` in the UI. No enterprise credentials are needed for ordinary CI.

Real PostgreSQL tests require `CPATREAPER_REQUIRE_POSTGRES_TESTS=1` and a dedicated database ending `_test`. They exercise Alembic upgrades, advisory lock exclusion, transaction rollback, concurrent audit writes, duplicate enqueue, policy storage, full enforcement using synthetic GitHub, and restart recovery. They skip only in local runs without PostgreSQL; CI fails rather than hiding a missing service.

The package job builds a wheel and source distribution and tests the installed wheel in a fresh virtual environment. The container job executes the installed package as nonroot under a read-only filesystem and then exercises the complete PostgreSQL/Compose stack. Pytest reports and coverage are retained as GitHub.com workflow artifacts. Dependency vulnerabilities are blocking, not silently waived. Fix an advisory through a reviewed dependency update rather than adding broad ignores.

Secret scanning uses full Git history with Gitleaks; Bandit and pip-audit are required jobs. The separate scheduled workflow repeats dependency/source checks weekly. CodeQL is opt-in with repository variable `ENABLE_CODEQL=true` and appropriate GitHub entitlement; optional CodeQL does not substitute for mandatory scans. Go tools use fixed reviewed module versions; review those versions periodically. External Action refs use exact commits. Dependabot proposes Python, Docker and Action updates.

Runtime dependencies have tested exact version constraints, but this is **not a complete hash-locked supply chain**. Developer dependencies have bounded ranges. The Docker base and PostgreSQL service use versioned tags, not certified digests. Production builds must select approved immutable base/service images, audit their dependency resolution, review SBOMs and preserve resulting image digests. The release build emits SBOM/provenance; that output must be inspected, not assumed safe.

## GitHub settings an administrator must configure

Protect main and release tags; require PRs, independent approvals, CODEOWNERS review for privileged source/workflows/trust configuration, resolved conversations and passing checks. Disable force pushes/deletions and restrict bypass rights. Replace the commented CODEOWNERS examples with actual authorized teams. A file alone does not establish branch protection or create teams.

Set Actions default permissions to read-only; restrict allowed actions and writable jobs. Protect `release` and `enterprise-test` environments with reviewers and branch restrictions. Do not allow a tag from an arbitrary branch to unlock production credentials. `release.yml` verifies a matching package version and ancestry on main and re-runs all CI before publication. Configure these settings before enabling workflows that publish artifacts; a named environment without reviewers is not an approval barrier.

Use ephemeral, isolated runners for untrusted PR code. Never run fork PRs on a privileged internal runner with network/secrets access. The repository does not use `pull_request_target` and checkout does not persist credentials. Never reuse the CPATReaper App private key as a CI publishing credential.

## Release process

Update version/changelog through a reviewed PR. Merge only after required checks pass. Push the matching protected `v0.2.0`-style tag. The release workflow reruns CI, waits for the protected environment, builds distributions, emits checksums and provenance, publishes an image to GHCR with SBOM/provenance, then creates a **draft** release. Review before making the release final. It does not automatically deploy or enable token revocation.

Attestations use GitHub OIDC, not a long-lived signing secret. Required GitHub permissions/plan features must be available. Confirm registry package visibility remains private; repository privacy is not a substitute for inspecting package settings. Deployment should pull the immutable published digest, not a mutable `latest` tag.

## Real enterprise smoke test

`enterprise-smoke.yml` is manual only and uses the `enterprise-test` environment. Configure `CPATREAPER_TEST_CONFIGURATION` with non-secret lab JSON, and separate `CPATREAPER_TEST_PRIVATE_KEY` (Cloud) or `CPATREAPER_TEST_GHES_PAT` (GHES). It creates temporary credential files, forces mutations off, invokes inventory only, prints counts, and deletes temporary files. It does not import policies or call revoke APIs.

The workflow as shipped uses an ubuntu-latest hosted runner. For a private GHES host, use an isolated approved internal runner and appropriate CA trust; don't expose the enterprise simply to make the test reachable. For the organization's policy, prefer the approved Akeyless workload-identity delivery mechanism over copying long-lived credentials into Actions secrets. That organization-specific mechanism must be integrated before adopting the live workflow.

## Hosting on GHES

Application target and repository hosting are independent. The supplied CI uses GitHub-hosted Linux runner labels and downloaded public Actions/Go/Python dependencies. On a GHES-hosted repository, choose actual approved runner labels, mirror or allow required dependencies, verify the runner supports pinned Action runtimes, and provision Docker/PostgreSQL services.

`upload-artifact@v4` and GitHub.com attestations/GHCR are not represented as GHES-native. Artifact uploads are explicitly skipped on GHES; the GitHub.com publication job is disabled there. Use the enterprise-approved artifact/registry and attestation equivalents before claiming GHES CI/CD publication is complete. Core tests/checks remain required. These differences are not bypasses for test failures.

## Validation distinction

See `evidence/TEST-REPORT.md` for checks actually executed in the authoring environment. Workflow YAML, hook installation instructions and test definitions are delivered, but a GitHub-hosted run cannot exist until the repository is published and Actions enabled. Never substitute a local mock test report for the first hosted CI result.

## Documentation as a maintained test contract

The unit suite includes `tests/test_documentation.py`: each current Markdown guide must contain a Mermaid diagram with correctly paired code fences; internal documentation links must resolve and the sample fine-grained config must remain dry-run-first. When changing API routes or credential types, update relevant architecture, installation, policy, limits and runbook pages in the same PR. The hosted CI validates Python behavior; it does **not** prove Mermaid visual rendering, which should also be inspected in the PR's GitHub Markdown preview.

## Cyber Risk-808 test coverage and CI contracts

The unit suite now includes UTC schedule buckets, heartbeat age, missed cycle detection, stuck jobs, signed go-live evidence, 90-day rotation review, and bounded GitHub native audit classification. The CI preflight and pre-commit checks must reject a mistakenly marked sample evidence PASS. The installed `cpatreaper-audit-bridge` entrypoint is exercised via package/wheel smoke.

**CI cannot establish** a real managed host, actual independent pager acknowledgment, Splunk delivery, approved Akeyless tenant, SAE change, GitHub classic-PAT creation coverage, or CAPA closure. Those require retained enterprise acceptance evidence under [Cyber Risk-808](CYBER-RISK-808.md).

## New handoff and S3/SQS automated checks

The test suite includes `test_operator_handoff.py` and `test_audit_sqs.py`
with blocked evidence generation, SQS acknowledgement on verified HEC
acceptance, retry on failure, strict bucket/prefix validation, and external
metrics probing. `cpatreaper-operator` and `cpatreaper-audit-sqs` are available
from the installed wheel. The security job scans optional AWS dependencies from
`requirements-aws.txt` and installs the optional `[aws]` extra. Hosted CI
success is required; these tests are offline synthetic contracts, not a live
S3/SQS or Splunk acceptance test.
