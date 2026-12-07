# Required live/sandbox acceptance

Use disposable sandbox credentials, retained redacted evidence and independent reviewers. Mock tests are necessary but do not prove these outcomes in GitHub.

| Scenario | Evidence required |
| --- | --- |
| Supported target | Exact product/version/account model, permissions and tested endpoint response shapes |
| Inventory coverage | Reconcile unique PATs and organization authorizations against independent evidence; disclose enterprise-only, non-SSO and never-authorized gaps |
| Unauthorized token | Observe, decide, perform supported removal, independently verify denial/absence and notify owner/SPE/Cyber |
| Same owner, mixed approval | Remove only the unapproved token; demonstrate token-specific selection actually works with the chosen adapter |
| Approved expiry/scopes | Reject expired grants, excess scopes, wrong org, owner reassignment and tokens that outlive their exception; unknown metadata must be visibly held |
| Negative controls | Fine-grained PATs, SSH keys, OAuth/App tokens and unrelated credentials remain outside classic-only actions |
| Baseline | Exact reviewed inventory, independent signatures, dependencies/cutover, no silent protected exemptions, safe uncertain-result handling and final reconciliation |
| App and approval key rotation | No unmanaged copies; independent custody, replacement and revocation without losing monitoring |
| OIDC/RBAC | Correct issuer/audience/expiry, unauthorized role denial, no self-approval or trust-store privilege escalation |
| Queue crash recovery | Kill worker before/after provider write; reconcile actual outcome; routine work survives; baseline does not blindly replay |
| Database and locks | Real PostgreSQL migrations, rollback, concurrent enqueue/audit, failover, lock-loss behavior, restore and target-binding validation |
| Inventory/API failure | Pagination failure, schema drift, 401/403/404, primary/secondary throttling and transport ambiguity cannot become empty-success or mass deletion |
| Independent monitoring | Kill API and worker; external pager detects stale/absent enforcement and trained named responders acknowledge/escalate |
| Delivery outage | Durable outbox, no leaked secrets, retries/deduplication/dead-letter response and actual recipient/index receipts |
| Compromised approved token | Trusted finding provenance and exact identity; ordinary approval cannot preserve compromise; protected services use coordinated containment |
| Scale and latency | Measured approximately 1700-token inventory (not assumed), batch duration, request headroom, queue bursts and agreed remediation window |
| Managed execution | Approved Akeyless delivery, endpoint controls, network restrictions, nonroot runtime and audit of named handlers |
| Migration closeout | Actual end and at-most-90-day limits, named revokers, complete partner/source/destination token inventory and acceptance closure |
| IAM SCIM | Actual connector rotation/cutover and service continuity; limitations trigger fresh acceptance review |

Acceptance targets must be approved by Cyber/SPE. The default five-minute schedule is not a measured SLA, and the supplied local test report does not prove scale, real provider enforcement or trained response.
