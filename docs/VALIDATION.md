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
