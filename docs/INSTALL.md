# Installation and supported GitHub Enterprise modes

## Installation sequence

```mermaid
flowchart TD
    Target[Confirm product/account model] --> Mode[Select classic or opt-in fine-grained]
    Mode --> App[Register App or approved GHES admin identity]
    App --> Secrets[Inject secrets via approved store]
    Secrets --> DB[Initialize target-bound DB]
    DB --> Policy[Import independently signed policy]
    Policy --> Doctor[Read-only doctor and scan]
    Doctor --> Gate[Release evidence and approval]
    Gate --> Enforce[Controlled enforcement]
```


See the [GitHub App setup and read-only preflight](GITHUB-APP-READINESS.md) before requesting credentials.

## 1. Identify the environment before granting write authority

Record the real host/product/version, account model, enterprise slug, SSO configuration and organizations in scope. "GitHub 1.0" and "GitHub 2.0" are project labels, not API capability declarations.

Cloud SAML mode reads organization credential authorizations and removes individual authorizations. It does not discover every classic token owned by an account, prevent account-level creation, or prove that enterprise-level/non-SSO access was blocked. GHES mode uses documented site-admin token operations. Its contract was compared with GHES 3.19 documentation, but no live GHES version has been certified in this delivery. Current EMU global destruction is not implemented.

Classic-only behavior is the default (`token_types: ["classic"]`). Opt-in fine-grained Cloud governance uses `token_types: ["classic", "fine_grained"]` or `["fine_grained"]`; GHES fine-grained is rejected by this adapter. The initial baseline remains classic-only. See [Token types](TOKEN-TYPES.md) and [Configuration](CONFIGURATION.md). Start with disposable sandbox identities/tokens and require Cyber agreement on these limits. Never use a production token as a detection experiment or publish it to test a leak detector.

## 2. Register the private GitHub App for Cloud SAML

An authorized organization or enterprise administrator registers the App through GitHub settings. Requested display name: **PATReaper**; name availability is not verified. Prefer organizational ownership and named app managers over an employee-owned app.

Set a real internal service/homepage URL. No user OAuth callback is used by this worker. Installation lifecycle webhooks are optional; when enabled, use the public HTTPS reverse-proxy URL ending `/hooks/github` and a strong random webhook secret. The webhook handler validates GitHub's HMAC signature and deduplicates delivery IDs. It never trusts a webhook to install an unknown organization or enable enforcement. Installation lifecycle notifications are not classic-PAT-creation webhooks.

For default **classic** observation, request **Organization permissions / Administration / Read-only**. For individually approved enforcement, upgrade to **Read and write** and have the installation administrator accept the permission change. If fine-grained PAT governance is explicitly approved, also request **Organization / Personal access tokens / Read-only** for inventory and **Read and write** for individual organization access revocation. This API uses GitHub App installation tokens, not a PAT. The reviewed App permission change must be accepted before probing. Do not grant repository contents, packages, workflows, SCIM or Enterprise credentials merely because they sound relevant. GitHub's unavoidable Metadata permission is separate from those requests.

Install only into the approved organizations and record the App ID and installation IDs. An enterprise installation is not a substitute for each organization installation used here. The `organizations` configuration explicitly maps slug to installation ID; tokens are minted and cached separately for those installations. The implementation does not automatically expand scope to new installations.

Generate a private key in GitHub, move it directly to approved Akeyless storage, and use the approved injector/agent/workload identity to mount it into the runtime. PATReaper reads a configured file and keeps generated installation tokens in memory; it does not implement an Akeyless SDK. Never commit the PEM file or place its contents into environment examples, tickets, logs or workflow files.

Set `webhook_secret_file` only when configuring the matching webhook secret. Keep that secret separate from the App private key and approval signing keys.

## 3. GHES administrative adapter

The documented `/api/v3/admin/tokens` inventory and per-token DELETE endpoints require an authenticated site administrator using a classic PAT. Installing a GitHub App does not grant this API capability. Use `config/ghes.example.json`, the actual supported API version, an explicitly approved dedicated site-admin identity, and a short-lived secret mounted through Akeyless.

Set `ghes_admin_token_id` to the actual administrative token ID. It is a visible protected credential and cannot be destroyed by its own worker. Rotate/cut over that identity through a reviewed external procedure. A reset retaining it must not be described as deleting all legacy tokens. Unknown token types abort inventory; raw token/hash/last-eight response fields are discarded. A missing expiry on an otherwise approved token is a HOLD requiring investigation, not an automatic permanent exception.

For private corporate CAs set `ca_bundle_file`; never disable TLS verification. An enterprise-internal runner must be able to reach the server. Installing the repository on GitHub.com does not give a hosted runner access to the organization's private network.

## 4. Configure runtime and database

Copy an example to a protected configuration path outside source control. Replace every placeholder. Default `deployment` is `lab` and `mutations_enabled` is false so sandbox validation does not require fabricated production signoffs.

Create a dedicated PostgreSQL database for this target. Inject its URL through `PATREAPER_DATABASE_URL_FILE` or `PATREAPER_DATABASE_URL`; production requires the `postgresql+psycopg://` driver. Configure verified TLS, least-privilege database roles, backup/restore and approved retention in the infrastructure. The application does not configure those database controls for you.

Use a separately authorized migration job:

```sh
patreaper --config /etc/patreaper/config.json migrate
patreaper --config /etc/patreaper/config.json target
patreaper --config /etc/patreaper/config.json doctor
```

`doctor` makes read requests only and reports counts/effects, not secret values. It does not certify complete enterprise coverage. Use the target fingerprint printed by `target` when constructing the policy and release evidence. Database target binding prevents one deployment accidentally reading another target's policy state.

## 5. Approvals and first dry run

Generate Cyber and Platform **Ed25519** approval keys separately, within their authorized managed signing environments. Each private key remains with its approver; only the public key and verified subject/role mapping belong in the worker's trust configuration. A private key from the GitHub App is an RSA App credential, not an approval key.

Create the policy from `config/policy.example.json`. Resolve numeric GitHub owner IDs and exact token IDs from the tested inventory; never treat usernames or organization authorization IDs as PAT IDs. Supply confirmed dates, exact scopes, tickets and accountable owners. Token-specific approvals are preferred; owner-level approvals require `user_wide: true`, no token ID, and an approved maximum token count.

Each independent approver signs the identical reviewed document:

```sh
patreaper sign policy.json --key-id cyber --private-key /approved/cyber-signing-key --output cyber.signature.json
patreaper sign policy.json --key-id platform --private-key /approved/platform-signing-key --output platform.signature.json
python - <<'PY'
import json
from pathlib import Path
signatures = [json.loads(Path(name).read_text()) for name in ('cyber.signature.json', 'platform.signature.json')]
Path('policy.signatures.json').write_text(json.dumps(signatures, indent=2) + '\n')
PY
patreaper --config /etc/patreaper/config.json policy-import policy.json --signatures policy.signatures.json
patreaper --config /etc/patreaper/config.json scan
```

Review inventory coverage, candidates, metadata holds and request budgets before any mutation. Updating a policy requires a greater version and fresh independent signatures; do not edit the database. Keep installed signing tools and trust-store updates under change control.

## 6. Production deployment

Set `deployment: production`; supply verified OIDC issuer, audience and JWKS URL; remove lab API-key/SQLite settings. The API accepts RS256 bearer tokens with `sub`, `iss`, `aud`, `exp`, `iat`, `nbf` and approved roles. Restrict JWKS/issuer configuration, keys and runtime configuration to authorized operators. Expose only required routes through TLS; health and metrics stay on the monitoring network.

`deploy/compose.enterprise.yaml` shows runtime separation with an external database and injected configuration/secrets. Choose an approved image digest; it is a deployment pattern, not evidence of the organization hosting, endpoint security or high availability. A managed orchestrator can run the same migration, API and worker commands. One worker executor is coordinated by a PostgreSQL advisory lock; do not assume this is a fully certified distributed-HA service.

Start API and worker with `mutations_enabled: false`. Complete release evidence, independently sign it, configure actual downstream notification/Splunk destinations, demonstrate outages and revocation with disposable test tokens, then enable enforcement only through an approved change. Production startup is not equivalent to Cyber approval. See OPERATIONS and RELEASE-GATES.
