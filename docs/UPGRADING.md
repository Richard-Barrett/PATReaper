# Database and prototype compatibility

## Target-safe upgrade

```mermaid
flowchart LR
    Backup[Backup and preserve audit] --> Stage[Stage new code/config]
    Stage --> Diff{Target fingerprint changed?}
    Diff -->|Yes| New[New database and signed policy]
    Diff -->|No| Migrate[Reviewed Alembic migration]
    New --> Validate[Read-only inventory check]
    Migrate --> Validate
    Validate --> Rollout[Approved rollout]
```


Version 0.2.0 originally started at Alembic revision `0001`. This unreleased opt-in token-type update adds **revision `0002`**, which adds `findings.token_type` and backfills historical findings as `classic` for backward compatibility. Run migrations before launching the updated API/worker and verify `alembic_version = 0002` in a sandbox. A dedicated target-bound database remains mandatory. Do not point it at an earlier prototype database and assume automatic compatibility. The prior prototype schema/policies have not been migrated or validated by this delivery.

For a prior experiment, preserve read-only evidence and backups, create a new database, run migrations, independently revalidate scope/identities and import a newly signed current policy. Reconcile actual GitHub state before enforcement. Do not copy old baseline approvals or uncertain action state into the new schema.

A **classic-to-fine-grained scope expansion** changes the cryptographic target fingerprint by design. Provision a separate target-bound database, new independently signed policy and new release evidence; do not copy the old database or modify its `target` state to bypass the check. Switching back to classic-only also requires a controlled cutover and reconciliation.

For future upgrades, retain immutable migration revisions, add an explicit reviewed new revision, test upgrades and backups/restores in a sandbox, and deploy the migration under a separate controlled job. Restoring application state never restores a revoked credential.
