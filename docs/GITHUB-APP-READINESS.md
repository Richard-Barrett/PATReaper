# GitHub App registration and readiness

> **Security boundary:** PATReaper is an installable program, but the GitHub App registration,
> install authorization, vault, independent alerting, and Cyber acceptance require authorized
> action in the target environment. This document does **not** claim that an App is installed.

```mermaid
flowchart TD
    Choice[Select GitHub product] --> Cloud{Cloud SAML?}
    Cloud -->|Yes| Perm[Plan least-privilege App permissions]
    Cloud -->|No| GHES[Separate GHES admin credential contract]
    Perm --> Register[Org-owned private GitHub App]
    Register --> Install[Install approved organizations]
    Install --> Local[Validate local App key and configuration]
    Local --> Live[GET-only App and installation preflight]
    Live --> Evidence[Independent acceptance evidence]
    Evidence --> Gate{Approved production release?}
    Gate -->|No| Dry[Maintain dry-run]
    Gate -->|Yes| Change[Controlled enforcement change]
```

## Step 1 — Choose the deployment mode

- `demo`: no GitHub account or credentials; simulate inventory and policy decisions.
- `cloud_saml`: use a **GitHub App** owned by an approved organization. Each in-scope
  organization must grant its own installation. App installation tokens, not PATs, are used.
- `ghes`: the separate site-admin `/admin/tokens` adapter **does require an approved classic
  admin PAT**; a GitHub App alone cannot substitute for that documented GHES API.

The Cloud SAML adapter removes **organization SSO authorizations**, not the user's PAT
worldwide. Neither the App nor the installation webhook is a classic-PAT creation event
source. Confirm API availability, rate limits, and real audit events in the target tenant.

## Step 2 — Calculate least-privilege permissions (no PAT needed)

```bash
patreaper app-permissions --token-types classic
patreaper app-permissions --token-types classic --enforcement
patreaper app-permissions --token-types both
patreaper app-permissions --token-types both --enforcement
```

| Feature | Organization permission in GitHub App settings | Minimum |
| --- | --- | --- |
| Classic PAT SAML inventory | Administration | Read-only |
| Classic authorization removal | Administration | Read and write; separately approved |
| Fine-grained PAT organization access (opt-in) | Personal access tokens | Read-only |
| Fine-grained organization grant removal | Personal access tokens | Read and write; separately approved |
| Repository contents/workflows/SCIM | Not required for Cloud SAML adapter | None |

The API permission identifiers are `organization_administration` and
`organization_personal_access_tokens`. **Do not grant write permissions just to test.**

## Step 3 — Register the app in GitHub

1. Choose **ownership and visibility for the actual organization scope**. For a **single
   organization**, an organization-owned **private** App is appropriate. A private App can
   only be installed on its owner's account. For **multiple organizations in the same
   enterprise**, prefer an authorized **enterprise-owned internal** App when supported;
   alternatively, seek a separately reviewed public-App model. Do **not** assume a private,
   organization-owned App can be installed across other organizations. Record two App managers.
2. Name it `PATReaper` (or an approved unique suffix). Set the homepage URL to the
   approved internal documentation/service URL. This repository is **not** a hosted
   production instance.
3. Set organization permissions from Step 2, beginning with **read-only**. Enable no
   unnecessary repository, enterprise or account permissions.
4. If GitHub can reach an approved HTTPS `/hooks/github` endpoint, configure a distinct,
   random webhook secret (32+ bytes) and subscribe only to `installation` and
   `installation_repositories`. Otherwise leave webhooks disabled and rely on scans.
5. Create an App **private key**, store it in approved vault storage, and mount it as a
   read-only file. Do not put the PEM in a repository, workflow variable, Docker image,
   terminal history, or support ticket. The client ID is **not** the App ID.
6. Install into each approved organization, and record the numerical **installation IDs**.
   Do not conflate an installation ID with a GitHub PAT/credential ID.
7. Fill the fields in `config/cloud.example.json`: `app_id`, `app_key_file`,
   `organizations[*].slug`, `organizations[*].installation_id`, and approved API base.
   Retain `mutations_enabled: false`. Provision the policy, database, OIDC and release
   evidence separately using [INSTALL](INSTALL.md).

GitHub App manifest registration is **not** automated here. That flow requires a
registered redirect callback and exchange of a temporary code containing initial
private material; a static JSON file is not sufficient to complete it safely.

## Step 4 — Check the local configuration and key (no network)

```bash
patreaper --config /etc/patreaper/config.json app-check
```

This checks the RSA signing key, installation mapping, webhook secret availability,
and configured permissions. It prints **reason codes only**; no key/JWT/PAT or URL is
returned. `ready: true` here means **local configuration checks passed** — **not** that
GitHub connectivity, inventory completeness, or Cyber approval was established.

## Step 5 — Confirm installed App identity (read-only GitHub calls)

Only when authorized, and after the private key is delivered to the runtime:

```bash
patreaper --config /etc/patreaper/config.json app-check --live
patreaper --config /etc/patreaper/config.json app-check --live --expect-enforcement
```

`--live` signs a short-lived JWT and sends **GET /app** and
**GET /app/installations/{installation_id}**. It checks App ID, installation ownership,
suspended state, and minimum permissions. It sends **zero mutations** and never requests
an installation token. The second command examines *future* write requirements without
switching on enforcement.

Only after these checks pass should an authorized operator run the existing `doctor`
command, which **does** request installation tokens to perform read-only inventory.
Do not assume either check proves that every classic PAT can be seen or destroyed.

## Step 6 — Handoff and runbooks

Complete [Installation](INSTALL.md), [Release gates](RELEASE-GATES.md),
[Cyber Risk-808 evidence](CYBER-RISK-808.md), and
[Operator handoff](HANDOFF-RECIPES.md). Verify real installation permissions, approved
secrets delivery, 12-hour heartbeat, notifications, Splunk event coverage and
primary/backup response before enabling mutation.

## CI and workflow interpretation

- `GitHub App readiness` exercises App configuration and mocked GET-only checks **without secrets**.
- `Enterprise read-only smoke` automatically tests an offline demo on PRs and main.
- To check a *real* enterprise, dispatch `Enterprise read-only smoke` with `live=true`
  in its protected `enterprise-test` environment, after provisioning its three secrets.
- A successful **offline** badge is never proof that live GitHub installation, classic
  PAT creation detection, or production acceptance has been demonstrated.

References: [GitHub App permissions](https://docs.github.com/en/apps/creating-github-apps/registering-a-github-app/choosing-permissions-for-a-github-app),
[App authentication](https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app),
[GitHub App API](https://docs.github.com/en/rest/apps/apps), and
[App manifest limitations](https://docs.github.com/en/apps/sharing-github-apps/registering-a-github-app-from-a-manifest), and
[GitHub App visibility](https://docs.github.com/en/enterprise-cloud@latest/apps/creating-github-apps/registering-a-github-app/making-a-github-app-public-or-private).
