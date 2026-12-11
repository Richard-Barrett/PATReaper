# Release gates and lifecycle obligations

## Production release gate

```mermaid
flowchart TD
    Code[Code and CI evidence] --> Gate{All required gates met?}
    Ops[Named responders and monitoring] --> Gate
    Cyber[Cyber-approved policy and exceptions] --> Gate
    Provider[Live API capability tests] --> Gate
    Gate -->|No| Stop[No production mutation]
    Gate -->|Yes| Signed[Independent release signatures]
    Signed --> Deploy[Controlled deployment]
```


**NO-GO for production enforcement until actual independently reviewed evidence exists.** All 30 pre-release controls in the supplied example remain BLOCKED. These are requirement mappings, not claims of implementation acceptance. Go-live and migration-end dates are unconfirmed.

Production mutation requires this record to match the target, be current, contain every required passing control, identify separate owner/reviewer and evidence, and have independent Cyber and Platform signatures. A populated field does not prove evidence authenticity; reviewers remain accountable.

| ID | Before-go-live outcome | Accountable role; actual names required | Required evidence |
| --- | --- | --- | --- |
| G01 | GitHub written tool-authentication confirmation | GitHub + assessment/migration owners | Exact tools, versions, roles and non-classic alternatives; keep assessment and partner production access separate |
| G02 | Provisioning authentication and enterprise-control coverage | IAM + GitHub + Cyber | Actual IdP connector support, SCIM rotation, App alternative and enterprise-level access tests |
| G03 | Actual deployment/account-model inventory | Platform Engineering | Cloud/GHES/EMU/SAML host, version, organizations and supported endpoint/authentication matrix |
| G04 | Contradictory policy wording resolved | Cyber | Creation versus access versus deletion; enabled uses and native restrictions reconciled in approved acceptance |
| G05 | Complete intended credential inventory reconciled | Platform Engineering | Observed unique tokens versus authorization rows, approximate 1700 reconciled, unobservable scope resolved |
| G06 | Baseline dependency/freeze/recovery approval | SPE + IAM + Cyber | SCIM/migration/automation dependencies, protected credentials, maintenance freeze and forward recovery |
| G07 | Initial cleanup independently verified | SPE | Measured approved plan, real effects, unresolved holds, credential-class negative controls and post-action probes |
| G08 | Cyber exception process operational | Cyber | Independent approvers, exact user/token IDs, ticket, purpose, scope, expiry and accountable owner |
| G09 | New-token detection and selective enforcement proved | SPE | Approved and unapproved tokens belonging to the same user handled correctly; scoped limitations accepted |
| G10 | Fixed cadence and residual exposure accepted | Cyber + SPE | Measured latency/rate budget, between-scan and outage risk, monitoring and containment targets |
| G11 | Expiration controls effective | Platform Engineering | Actual token expiry, native policy, exception cutoff and no unlimited approvals |
| G12 | GitHub native audit feed in Splunk | Cyber logging owner | Creation/authorization/use/admin coverage samples where available, request auditing and missing-event disclosures |
| G13 | CPATReaper evidence retained externally | Cyber logging owner | Indexed events, trusted chain anchors/WORM protection, retention and tamper tests |
| G14 | Compromised-token detection tested | Cyber + Wiz service owner | Provenance/mapping/false positives, approved-token override, protected-service incident response and verified disabling |
| G15 | Failure response and staff training proved | SPE | Independent monitoring, primary/backup named rota, outage exercise and acknowledgement evidence |
| G16 | Named discovery/migration revocation owners | Assessment and migration leads | Actual individual ownership for use cases 1 and 2, including partner responsibilities |
| G17 | Dedicated non-operational identities | Platform Engineering | Source/destination identity and entitlement evidence separate from routine accounts |
| G18 | Minimum scopes and roles validated | Platform Engineering + Cyber | Source repo/admin:org; destination migrator repo/read:org/workflow where applicable; destructive scopes excluded and enterprise access justified |
| G19 | Temporary migration tokens not reused | Platform Engineering | Issue/expiry/purpose records, no routine automation reuse and no permanent migration tokens |
| G20 | Akeyless and authorized handling integrated | Secrets owner + SPE | Approved workload identity/injection/storage, named handlers, rotation and no secret leakage |
| G21 | Managed execution controls enforced | Endpoint security + Platform Engineering | organization-managed endpoints/runners, endpoint controls, network and administrative access evidence |
| G22 | Audit review responsibilities active | Cyber | Dated creation/use/migration-admin reviews, investigation and retained evidence |
| G23 | Routine classic-token dependencies retired | Platform Engineering | Apps/fine-grained tokens wherever supported; any remaining exceptions explicitly governed |
| G24 | GitHub 1.0 and 2.0 actual policy settings proved | Platform Engineering + Cyber | Configuration and functional probes matching the revised acceptance, not creation/access conflation |
| G25 | Dates, acceptance sunset and deadlines confirmed | Migration program owner + Cyber | Confirmed go-live/end, earlier required migration revocation and GitHub 1.0 acceptance end |
| G26 | Supply-chain and application security reviewed | SPE + application security | Passing hosted CI, dependency/container scans, reviewed immutable images, provenance, independent security assessment |
| G27 | Production database and recovery tested | Database owner + SPE | PostgreSQL TLS/grants, migrations, concurrency, failover, backup/restore, retention and target binding |
| G28 | Baseline outcome and restart safety proved | SPE | Exact plan scope, uncertain write recovery, no blind replay, protected cutover and new-credential handling |
| G29 | App/runtime/trust-store administration established | Platform Engineering | Actual installation permissions, ownership, key custody/rotation, OIDC, independent approval trust and uninstall response |
| G30 | Notification and complete sandbox acceptance passed | SPE + Cyber | Correct owner/SPE/Cyber delivery, end-to-end receipts, replay tests, expected-scale load and all critical test scenarios |

## Time-bound closeout

| ID | Obligation | Evidence |
| --- | --- | --- |
| D01 | Revoke all discovery/migration classic tokens by their applicable end or 90-day deadline, whichever requires earlier action | Verified token-specific closeout signed by the named revoker |
| D02 | Publish actual migration end and close GitHub 1.0 acceptance on that date | Program completion and Cyber closure record; no silent acceptance extension |

## Ongoing

| ID | Obligation | Evidence |
| --- | --- | --- |
| O01 | Fixed monitored cleanup schedule and remediation of non-approved classic access within agreed scope | Fresh enforcement, coverage and latency records |
| O02 | Revoke all migration tokens when migration completes, including partner-controlled credentials | Complete independently reconciled end inventory |
| O03 | Review creation/use and administrative audit logs | Dated reviews, investigations and retained evidence |
| O04 | Review/rotate retained IAM SCIM tokens every 90 days | Actual connector cutover, service continuity and named IAM ownership |
| O05 | Re-review acceptance if SCIM rotation testing finds a technical limitation | Fresh Cyber decision, not a permanent exception |

A release can prove readiness for a future deadline without falsely marking the future revocation complete. Schedule and exercise the mechanism, name the owner, then attach actual completion evidence when the obligation becomes due.

Run `cpatreaper --config YOUR-CONFIG check-release config/release-gates.example.json`. It must fail until the target, dates and evidence are genuinely completed. The packaged example must never be used as a production attestation.

## Additional release conditions when fine-grained governance is enabled

Adding `fine_grained` to `token_types` is a scope expansion, not a documentation-only choice. Reconfirm GitHub's API contract/version for the actual enterprise, grant Organization `Personal access tokens` read/write to the installed App, reconcile inventory against native admin evidence, test `id` versus `token_id` and repository IDs, and update notices to say "organization access revoked". Record dual approval of a new target fingerprint, fresh database and signed policy; retain evidence of selective revocation with same-owner mixed PAT types. The original classic-only baseline must remain a separate approved operation.

## Additional dated Cyber Risk-808 gate

Production enforcement now requires **both** the existing Cyber/Platform-signed 30-gate release record and a separately signed `config/cyber-risk-808.example.json`-shaped record covering all six December 10 screenshot requirements plus the unresolved migration-planning assessment inventory scope question. The `reviewed_at` age cannot exceed 30 days. Every example starts BLOCKED; completeness checks never verify evidence authenticity. See [go-live evidence](GO-LIVE-EVIDENCE.md).
