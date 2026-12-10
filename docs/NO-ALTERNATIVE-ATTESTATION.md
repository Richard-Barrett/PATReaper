# Classic PAT no-alternative statement: technical evidence contract

Cyber Risk-808 calls for a written vendor-supported statement addressing the requested assessment, migration and provisioning use cases. A blanket claim that all work requires classic PATs is **not established** by the current repository. Different endpoint families support different credentials.

```mermaid
flowchart TD
    Use[Exact use case and required endpoint] --> Candidate{App / fine-grained PAT supported?}
    Candidate -->|Yes| Least[Prefer supported least-privilege credential]
    Candidate -->|No, proven| Classic[Justify temporary classic PAT]
    Candidate -->|Unknown| Test[Vendor/IdP confirmation and sandbox test]
    Test --> Candidate
    Classic --> Vault[Akeyless custody and rotation]
    Vault --> Cyber[Independent Cyber compensating-control signoff]
```

## Required documented matrix before signoff

| Use case | Known published boundary | Outstanding local evidence |
| --- | --- | --- |
| Organization SAML authorization inventory and removal | Supported GitHub App installation tokens with required organization administration permissions. This removes org authorization, **not token value globally**. | GitHub Cloud/SAML organization, exact installation rights, token visibility and end-to-end test |
| GHES site-admin `/admin/tokens` deletion | The reviewed GHES site-admin endpoint uses site-admin classic PAT, not GitHub App token in tested documentation. | Actual GHES release/version, dedicated service identity, deletion scope proof and safe self-exemption |
| GitHub Enterprise Importer migration | GitHub's migration documentation specifies classic PAT scopes for supported scenarios. | Actual GitHub importer version, tool identity, source/destination roles and written vendor statement |
| EMU enterprise-wide credential revocation/destruction | Enterprise credential endpoints expose asynchronous operations and have broad blast radius. Selective same-owner token exclusions are not documented for bulk operations. | Exact EMU environment, non-EMU impact, independent inventory and effect verification; **not implemented as production selective deletion** |
| IAM SCIM provisioning | Vendor endpoint documentation and actual IdP connector credential support can differ. Some endpoint sections list GitHub App permissions, but that alone does not prove the IdP supports them. | Actual provisioning product/connector/version, tested App authentication and rotation; written confirmation if unsupported |
| Assessment inventory/enterprise endpoints | Classic PAT, fine-grained PAT, Apps and GraphQL have different privilege/visibility contracts. | Endpoint-level success/403 list from assessment appendix, scope inclusion and authorized least-privilege role |

**Required final statement:** name the real tool/build, endpoint(s), target, supported alternatives, denied alternatives with test evidence, why the exact classic PAT scope is necessary, owner, expiry, vault path, permitted workstation/runner, audit coverage, and revocation date. Keep migration planning and migration execution identities distinct. A short narrative without endpoint-level reproducibility is not enough.

Vendor sources: [Cloud organization SAML credential endpoints](https://docs.github.com/en/enterprise-cloud@latest/rest/orgs/orgs); [Enterprise credential endpoints](https://docs.github.com/en/enterprise-cloud@latest/rest/enterprise-admin/credential-authorizations); [GitHub credential types](https://docs.github.com/en/organizations/managing-programmatic-access-to-your-organization/github-credential-types). See [scope decision](SCOPE-DECISION.md) and [secrets](APPROVED-SECRETS.md).
