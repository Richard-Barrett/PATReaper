# Configuration contract and environment isolation

The authoritative schema is `src/cpatreaper/config.py` (`Settings`). Configuration is a JSON file loaded with `--config PATH` or `CPATREAPER_CONFIG`. Pydantic rejects unknown fields. Secret **paths** are allowed in config; secret **values** must be supplied by an approved secret manager such as Akeyless. No example file is a completed production configuration.

```mermaid
flowchart LR
    JSON[Reviewed config JSON] --> Validation[Settings validation]
    Secrets[Approved secret mount] --> Runtime[Worker and API]
    Validation --> Target[Target fingerprint]
    Target --> Database[Target-bound PostgreSQL]
    Validation --> Runtime
    Runtime --> Github[GitHub provider]
    Github --> Audit[Audit and delivery outbox]
```

## Required selection fields

| Setting | Default | Purpose / caution |
| --- | --- | --- |
| `environment` | required | Unique logical target, included in target fingerprint |
| `deployment` | `lab` | `production` rejects demo/SQLite/dev API key and requires OIDC |
| `mode` | `demo` | `demo`, `cloud_saml`, or `ghes` |
| `token_types` | `["classic"]` | Optional `["fine_grained"]` or both **only for Cloud** |
| `enterprise` | required | Provider enterprise/namespace label |
| `api_base` | `https://api.github.com` | Restricted HTTPS URL; Cloud hosts and GHES `/api/v3` validated |
| `organizations` | empty | Cloud org slug + GitHub App installation ID pairs |
| `app_id`, `app_key_file` | unset | Cloud App identity and mounted private key |
| `ghes_admin_token_file`, `ghes_admin_token_id` | unset | GHES-only reviewed admin classic PAT and protected ID |
| `protected_token_ids` | empty | Protected **classic** PAT IDs, visible holds |
| `protected_fine_grained_token_ids` | empty | Protected **fine-grained** PAT IDs, visible holds |
| `mutations_enabled` | `false` | Independent explicit gate, not an approval substitute |
| `scan_interval_seconds` | `300` | Polling cadence; no guaranteed revocation SLA |
| `max_revocations`, `max_revocation_fraction` | `25`, `0.1` | Bounded ordinary blast radius; baseline has separate limit |
| `database_url_file` | unset | Approved database secret file; production PostgreSQL required |
| `trusted_approvers` | empty | Independent Cyber/Platform public verification keys |
| `release_evidence_file`, `release_signatures_file` | unset | Required for production destructive operation |
| `destinations` | empty | Signed notification webhook and/or Splunk HEC endpoint |

Other limits govern retry, pagination, timeouts, notification delivery, OIDC and webhook secrets. Check the model and example JSON before adding custom settings; do not invent environment-variable overrides that the application does not read.

## Safe rollout from classic-only to an opt-in Cloud target

1. Record current target fingerprint (`cpatreaper --config config.json target`), approved policy version and database backup location.
2. Create a **separate target database** or explicitly approved migration plan. The target fingerprint changes when fine-grained scope is enabled; the existing database must not be silently repurposed.
3. Clone `config/cloud.fine-grained.example.json`, set only approved organization installations and secret paths, and keep `mutations_enabled: false`.
4. Have GitHub administrators grant the additional Organization `Personal access tokens` permissions to the App and approve installation changes.
5. Run `migrate`, `doctor`, and a read-only `scan`. Reconcile both inventories independently and check selected-repository enumeration.
6. Create and independently sign a new policy containing type-specific exceptions. Do not copy a classic approval to a fine-grained token without review.
7. Complete the expanded acceptance tests and release evidence, enable mutations through change control, and monitor first enforcement.

## Secrets and logging

Store private keys, admin classic PAT, notification HMAC secrets and DB credentials only in approved external storage. The application never needs user PAT secret values for its routine inventory. Do not log GitHub response bodies, keep verbose traces containing headers, or commit `.local` files. `doctor` is a read-only provider probe; use it before any real enforcement.

## Failure modes

Invalid configuration fails before scanning. A target mismatch or missing current policy fails before mutation. Incomplete pagination is a failure, not an empty set. When in doubt, pause enforcement, retain the last complete inventory and refer to [Incident response](INCIDENT-RESPONSE.md), [Operations](OPERATIONS.md) and [Token types](TOKEN-TYPES.md).
