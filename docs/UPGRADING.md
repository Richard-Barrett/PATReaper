# Database and prototype compatibility

Version 0.2.0 starts with Alembic revision `0001` and a dedicated target-bound database. Do not point it at an earlier prototype database and assume automatic compatibility. The prior prototype schema/policies have not been migrated or validated by this delivery.

For a prior experiment, preserve read-only evidence and backups, create a new database, run migrations, independently revalidate scope/identities and import a newly signed current policy. Reconcile actual GitHub state before enforcement. Do not copy old baseline approvals or uncertain action state into the new schema.

For future upgrades, retain immutable migration revisions, add an explicit reviewed new revision, test upgrades and backups/restores in a sandbox, and deploy the migration under a separate controlled job. Restoring application state never restores a revoked credential.
