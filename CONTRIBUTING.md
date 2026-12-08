# Contributing

## Contribution process

```mermaid
flowchart LR
    Issue[Issue and scope] --> Branch[Feature branch]
    Branch --> Tests[Code and negative tests]
    Tests --> Docs[Documentation and Mermaid]
    Docs --> Lint[Pre-commit and CI]
    Lint --> Review[Independent security review]
    Review --> Merge[Protected merge]
```


Keep this repository private until the owner assigns licensing and sharing policy. Use Python 3.12/3.13 and the documented virtual environment; install both pre-commit and pre-push hooks. Create a branch and a reviewed PR. Do not use bypasses to merge a failing security control.

Every documentation page under `docs/`, as well as `README.md`, `SECURITY.md`, `CONTRIBUTING.md` and `CHANGELOG.md`, includes a relevant Mermaid flowchart or sequence diagram. Keep diagrams aligned with the actual code and link new pages from `docs/INDEX.md`; `tests/test_documentation.py` checks this contract. Every behavior change needs a test. When extending token types, preserve classic-only defaults, ensure the approval matches `token_type`, test repository-scope inventory/ID mapping and keep baseline classic-only until independently approved. Changes to credential classification, scope, revocation, identity mapping, approvals, migrations, health, workflows or secret handling require security-owner review. Include negative/failure tests and keep branch-inclusive coverage >=85%. Never put real tokens, private keys, live payloads containing secrets, or database URLs into tests or evidence.

Run `make check`, `make security`, `python scripts/smoke.py` and the relevant integration tests. PostgreSQL tests are destructive and must use a disposable database ending `_test`. Test Docker/Compose before proposing deployment changes. Do not test against production or create real credentials without explicit authorization.

Database evolution requires a new immutable Alembic revision; do not edit a revision after deployment. Approval-policy semantics and audit schemas require compatibility/retention review. Do not add a force-success path, silent skip, indefinite allowlist, automatic protected-credential deletion, disabled TLS verification or arbitrary outbound URL input.

Runtime dependencies are constrained in requirements/constraints files. Keep dependency metadata synchronized, review generated SBOM/advisories, and resolve vulnerability failures rather than broad ignores. Public Action references must remain full commit SHAs. The initial pinned tool versions should receive ongoing security review.
