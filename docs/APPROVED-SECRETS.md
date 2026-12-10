# Akeyless-approved vault delivery and runtime custody

The screenshot's no-alternative item explicitly names the **approved vault** for the classic PAT. The repo supports **secret file injection** (`/run/secrets/cpatreaper/...`) and does **not** directly authenticate to the enterprise Akeyless tenant. This is a deployment boundary—not completed vault integration.

```mermaid
sequenceDiagram
    participant Owner as Authorized secret owner
    participant Vault as Approved Akeyless instance
    participant Host as Managed host identity
    participant App as PATReaper
    Owner->>Vault: Approve issuance and storage
    Host->>Vault: Authenticate managed workload
    Vault-->>Host: Deliver short-lived authorized secret
    Host->>App: Mount read-only secret file
    App->>App: Validate secret presence and least privilege
    App-->>Owner: Non-secret audit event
```

## Required deployment contract

- The managed execution platform authenticates to the **approved Akeyless instance** using its own named, non-personal identity and injects secrets as **read-only files** into the `CPATREAPER_SECRETS_DIR` mount. No PAT, App key, webhook HMAC, Splunk HEC token or DB password is checked into Git, placed in Compose environment values, or emitted in logs.
- The current `deploy/compose.enterprise.yaml` references `/run/secrets/cpatreaper/database-url` and exposes only local loopback API. The application also expects App private key, webhook HMAC and outbound notification/Splunk tokens to come from approved file paths in configuration. **The runtime code does not verify Akeyless provenance**; infrastructure owners must supply that evidence.
- Restrict mounts to the application UID, audit access, use TLS and approved CA certificates, and test boot failure with missing/empty secrets. Rotate/mount new values through an approved change plan and verify old credentials no longer work before closing the ticket.
- For GHES site-admin classic PATs, create a dedicated service identity separate from routine operations, register a rotation obligation and protect the reaper credential from self-revocation until a signed replacement has been proven. Protection is a visible hold, not evidence of compliance.
- Verify managed endpoints/runner security, network egress, image immutability, key custody and incident response. A local file path is not itself proof the vault is approved.

Required evidence: Akeyless tenant and access-policy reference; mapped workload identity; approved secret record; rotation/cutover test; restricted file/volume access; no-secret CI scans and audit receipt. This remains a **Cyber go-live blocker** until independently verified.

## Separate AWS and GitHub secret domains

The optional S3/SQS ingestion worker must run with its own least-privilege
AWS workload role and read-only Akeyless-injected Splunk HEC file. Do not
mount GitHub App private keys, classic PATs, PostgreSQL credentials or
migration credentials into that worker. Approved AWS STS/instance/pod role
identity is an external integration and must be demonstrated, not inferred
from an `AWS_` environment variable or local file presence. See
[S3/SQS operations](S3-SQS-OPERATIONS.md). The operator preflight only checks
secret file accessibility and conservative permissions; it cannot certify
that Akeyless actually delivered or rotated the value.
