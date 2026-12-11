# Development validation and remaining acceptance work

This page distinguishes **locally tested behavior** from future GitHub Actions and enterprise signoff. It is a check plan for the unreleased documentation and fine-grained PAT opt-in, not production proof. The historical report in `evidence/TEST-REPORT.md` remains unaltered.

```mermaid
flowchart TD
    Unit[Offline unit and doc tests] --> Mock[Mock GitHub App endpoint contracts]
    Mock --> Migration[Alembic migration backfill test]
    Migration --> CI[Hosted Python and Postgres CI]
    CI --> Sandbox[GitHub sandbox acceptance]
    Sandbox --> Cyber[Cyber and Platform release review]
    Cyber --> Enforce[Production enforcement approval]
```

## December 11 source-review and hardening patch

This review adds no production certification. It specifically tests the non-replay of ambiguous GitHub actions, signature signer-alias rejection, documentation consistency and the scheduled optional-AWS dependency audit. Updated local test/coverage results are recorded in the patch delivery and [source review](SECURITY-REVIEW-2026-12-11.md); hosted CI, PostgreSQL, Docker, enterprise and Cyber acceptance remain separate requirements.

### Historical validation results

## Local checks in the documentation/opt-in patch

| Check | Outcome at authoring time |
| --- | --- |
| Unit, policy, adapter, API and documentation suite | 230 passed; five PostgreSQL integration/live tests deselected in the offline run |
| Branch-inclusive coverage (`--cov-fail-under=85`) | 90.79% measured with branch coverage (threshold: 85%); further hosted verification pending |
| Mock Cloud fine-grained PAT inventory and per-grant action | Passes for all/selected repositories, separate ID fields and protected class rejection |
| Alembic 0001 → 0002 upgrade in disposable SQLite | Backfills historical finding types as classic and retains old records |
| Markdown diagrams and relative link references | Static checks pass; visual GitHub rendering still needs PR inspection |
| Repository safety contracts / CI preflight / installed package smoke | Tested locally; host package environment is not a fresh resolver run |

## Hosted checks still required

`quality`, Python `3.12`/`3.13` unit tests, PostgreSQL integration, package, Docker/Compose, security and the `required` aggregator must all be green after this feature patch. The CI pipeline includes warnings-as-errors, dependency consistency, pinned Actions, Bandit, Gitleaks, audit and at least 85% branch-aware coverage. Do **not** disable any check to obtain a passing status.

## Live target controls still required

1. Validate exact enterprise deployment/version/organization permissions and response ID mapping against disposable classic and fine-grained PATs.
2. Demonstrate type-specific exception approval when both PAT types belong to one owner, including numeric ID collision and repository-scope changes.
3. Confirm individual access removal and fresh observation of absence, retaining proof that global token destruction was **not** claimed for Cloud org revocation.
4. Establish trust-store custody, Akeyless delivery, Splunk and notification evidence, independent monitor/pager response and approval of the widened scope.
5. Run any initial baseline **only** under a separate, classic-only configuration and approvals.

See [Acceptance tests](ACCEPTANCE-TESTS.md) for the full matrix and [Release gates](RELEASE-GATES.md) for ownership/evidence obligations.

## Prior Cyber Risk-808 engineering verification (December 10, 2026)

- **269** offline unit, policy, audit-stream, API, lifecycle, release-gate and regression tests pass; **5** integration/live tests were deselected.
- **89.92%** branch-inclusive local coverage; minimum required **85%**.
- Repository safety, CI contract preflight, Cyber Risk-808 configuration contract, Python compilation, wheel build without build isolation and `git diff --check` pass in this authoring environment.
- The authoring environment lacks Ruff, mypy, Bandit, pytest-timeout, PostgreSQL, Docker and the updated CI dependency stack; do not equate these local tests with a clean hosted CI pass.
- The new seven-condition release example starts **BLOCKED**, and the app does not automatically satisfy or falsify approvals; real hosted and enterprise tests remain mandatory.

## Cyber Risk-808 additions (engineering validation, not deployment proof)

The current local validation exercises 12-hour scheduling, independent heartbeat state, remote-action safety, rotation registration/reminders/independent review, go-live gate completeness and audit file classification. Actual GitHub, PostgreSQL, Docker, corporate Akeyless, Splunk, SAE, change and on-call verification remain external acceptance tasks. See [dated screenshot mapping](CYBER-RISK-808.md).

## Operator handoff and AWS bridge verification

`tests/test_operator_handoff.py` verifies that generated Cyber and release
attestations start BLOCKED, are bound to the intended target, and never overwrite
an existing private handoff folder. The read-only operator preflight detects
missing hosting/owner/notification controls; the HTTPS metrics probe rejects
unhealthy, redirected and insecure endpoints. `tests/test_audit_sqs.py` checks
synthetic S3 event allowlisting, bounded object reads, HEC batching, retry on
failure and SQS acknowledgement only after forwarding succeeds. AWS and Splunk
production credentials are not part of the offline test environment.

The hosted CI security job now audits optional AWS dependencies. The following
**still require real evidence**: AWS role and S3/SQS queue, classic PAT event
coverage, Splunk indexed alerts, Akeyless, two 12-hour cycles, independent
paging/backup response, change/SAE approval, CAPA closure and real revocation
probes. See [handoff recipes](HANDOFF-RECIPES.md).

## Current operator handoff verification (December 10, 2026)

- **308 offline tests passed**, **5 integration/live tests deselected**, with **88.16% branch-inclusive coverage** (minimum 85%).
- Repository safety, Cyber Risk-808 sample gates, CI preflight, documentation links and paired Mermaid charts, Python compilation and clean Git diff checks passed.
- Built an installable wheel and exercised its three installed operator/audit command entry points. Local compatibility used a preinstalled dependency stack; the **optional boto3 dependencies were not installed** from a network repository.
- Ruff, mypy, Bandit, actionlint, Docker, PostgreSQL, vulnerability audit, Python 3.12 and new hosted CI require real runners and package resolution. These are NOT marked green.
- S3/SQS, Splunk, Akeyless and independent pager integrations were tested with synthetic in-process substitutes only. No real PAT was issued or revoked; Cyber Risk-808's six go-live requirements remain **unproven**.
