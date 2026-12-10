# Token-type selection: classic by default, fine-grained by exception

PATReaper governs **classic personal access tokens (PATs)** by default. A separate `token_types` configuration may opt into **fine-grained PAT** organization-access inventory and revocation for GitHub Enterprise Cloud organizations with suitable App permissions. This setting selects the **credentials being governed**; it does not replace the authentication PATReaper uses to call GitHub.

```mermaid
flowchart TD
    C[Read token_types] --> K{Classic enabled?}
    K -->|Yes| SAML[Cloud SAML authorization API or GHES admin API]
    K -->|No| FG
    SAML --> FG{Fine-grained enabled?}
    FG -->|Yes, Cloud only| List[Organization fine-grained PAT access API]
    FG -->|No| Finish[Evaluate selected credentials]
    List --> Finish
    Finish --> G{Valid matching approval?}
    G -->|Yes| Keep[Keep in-scope access]
    G -->|No| Revoke[Policy candidate for supported revocation]
    G -->|Missing trusted metadata| Hold[Hold and alert]
```

## Supported contract

| Choice | Configuration | Inventory | Action | Important boundary |
| --- | --- | --- | --- | --- |
| Default classic | omitted or `["classic"]` | Cloud: `/orgs/{org}/credential-authorizations`; GHES: `/admin/tokens` | Cloud: DELETE authorization; GHES: DELETE identified classic token | Cloud SAML removal is organization-local; GHES administrative operation is actual token deletion |
| Fine-grained only | `["fine_grained"]` | Cloud: `GET /orgs/{org}/personal-access-tokens` | Cloud: `POST /orgs/{org}/personal-access-tokens/{pat_id}` with `{"action":"revoke"}` | Removes organization's fine-grained PAT access; not global deletion; excludes unapproved/pending and other invisible tokens |
| Both (opt-in) | `["classic", "fine_grained"]` | Cloud calls both endpoint families | Type-specific individual actions | Both APIs and App permissions must be accepted; ordinary classic approvals do not apply to fine-grained PATs |
| GHES fine-grained | any setting containing `fine_grained` | **Unsupported by this GHES adapter** | **Rejected at configuration validation** | Do not use an unsupported site-admin token endpoint as a replacement |

The GitHub App uses a JWT to obtain installation tokens for Cloud. The GHES administrative adapter requires its own approved **classic** site-admin PAT under the verified API contract. **Fine-grained PATs cannot authenticate to the Cloud fine-grained PAT management endpoints**: GitHub documents those management calls as GitHub-App-only. Fine-grained PATs may be suitable for some unrelated integration workflows, but that requires testing the exact endpoint permissions.

## Configuration and operator activation

Default (`config/cloud.example.json`):

```json
{"mode": "cloud_saml", "token_types": ["classic"], "mutations_enabled": false}
```

Opt-in example (`config/cloud.fine-grained.example.json`):

```json
{"mode": "cloud_saml", "token_types": ["classic", "fine_grained"], "mutations_enabled": false}
```

These snippets show only the selection fields. Use the complete configuration example for actual installation, replacing placeholder values in approved secret storage. To use fine-grained governance, request Organization **Personal access tokens: read** for inventory and **write** for access revocation. Classic SAML governance separately needs Organization **Administration: read/write**. A permission update must be installed/approved by the organization administrator.

**Changing `token_types` changes the target fingerprint.** Use a separately approved target-bound database and new signed policy, not the existing database/policy. Review inventory before enabling mutations; do not simply edit a production config and restart. Fine-grained opt-in **does not expand the initial-clean-slate baseline**: `baseline-plan`, `baseline-submit` and baseline execution reject any configuration other than classic-only.

## Fine-grained metadata and exceptions

The API returns a grant ID (`id`) and the underlying token ID (`token_id`). PATReaper uses the grant ID for organization access actions and the token ID for exception matching, keeping both identifiers distinct. It records only normalized metadata; no PAT secret values are needed.

Fine-grained approval `scopes` is an **exact permission fingerprint**, not classic scopes. Examples:

```json
{
  "token_type": "fine_grained",
  "token_id": 98716,
  "scopes": [
    "org:members:read",
    "repo:metadata:read",
    "repo_selection:selected",
    "repo_id:12345678"
  ]
}
```

This is a **partial example of a grant**, not an entire valid signed policy. Fill in the owner, organization, time-bound window, purpose, ticket and approver data required by `ExceptionGrant`, and sign the enclosing policy. For selected-repository tokens the adapter reads the repository IDs through the additional GitHub endpoint; an inventory failure there **fails the whole scan** rather than silently widening an approval. Missing permission/expiry metadata cannot prove an approved credential is compliant and yields a visible **hold**. A missing exception remains a revocation candidate even when the metadata is incomplete, subject to the normal safety gates.

### Operational limits

- Inventory lists **approved fine-grained tokens owned by organization members with current access**. Pending requests, disallowed/unapproved tokens, and access outside configured organizations are not proven covered.
- The requested individual revocation is scoped to an organization; tokens can still exist and may retain public-resource or other organization access. GitHub documents that SSH keys created by a fine-grained PAT can continue to work.
- The API's successful response or a 404 is not proof that access disappeared; the engine re-inventories and records confirmed absence only after the credential is no longer visible.
- Type-specific protection IDs exist: `protected_token_ids` (classic) and `protected_fine_grained_token_ids` (fine-grained); neither is a permanent Cyber approval.
- A GitHub App is preferred over a PAT for the control itself. Do not automatically create a classic PAT solely because classic PAT *governance* is the default.

Compromise findings now carry `token_type` (default `classic` for existing inbound integrations). Alembic revision `0002` adds the typed database column, backfilling historical findings to `classic`. A trusted incident relay must explicitly identify fine-grained findings; numeric ID collision between two PAT types must not cross-contaminate compromises.

## Required test evidence before enabling fine-grained mutation

In a disposable organization, test an approved classic PAT and a separately approved fine-grained PAT owned by the same user, plus unapproved credentials. Verify stable ID mapping, selected-repository enumeration, exact approval precedence, org-scoped revocation only, re-inventory, notification wording, identity/collision isolation, monitoring, and 403/404/429 failure behavior. Retain evidence and have Cyber accept the additional scope explicitly.

References: [GitHub organization PAT endpoints](https://docs.github.com/en/rest/orgs/personal-access-tokens?apiVersion=2026-03-10), [credential revocation limitations](https://docs.github.com/en/organizations/managing-programmatic-access-to-your-organization/reviewing-and-revoking-personal-access-tokens-in-your-organization), [GitHub App authentication](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/about-authentication-with-a-github-app).
