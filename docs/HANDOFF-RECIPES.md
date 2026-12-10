# Copy/paste handoff for SPE, Cyber, SAE, IAM and migration program

## Seven-condition evidence progression

```mermaid
flowchart TD
    Source[Cyber Risk-808 screenshot] --> Code[Engineered dry-run controls]
    Code --> Handoff[Generate private owner kits]
    Handoff --> External[Live integrations and tests]
    External --> Review[Independent Cyber and Platform review]
    Review -->|Blocked| Stop[No production mutation]
    Review -->|Approved and signed| Window[Approved change window]
    Window --> Verify[Measured live acceptance]
```

These commands require the installed wheel with the Cyber Risk-808 patch and
follow-up handoff components. They are safe to demonstrate in a disposable lab.

### 1. Create the operator packet

```bash
# No config needed; creates placeholder target and all conditions BLOCKED.
cpatreaper-operator prepare --output /secure/handoff/cyber-risk-808-first-pass
# With an authorized production config, binds the templates to its target ID.
cpatreaper-operator prepare --config /etc/cpatreaper/config.json \
  --output /secure/handoff/cyber-risk-808-review
```

An existing directory is NEVER overwritten. The generated forms include:
`00-START-HERE.md`, SPE hosting, Cyber Splunk, owner acknowledgement, GitHub
capability/scope, change request, 90-day CAPA, `status.csv`, the seven BLOCKED
Cyber conditions and the thirty BLOCKED release-gate records.

Keep the generated directory on approved private infrastructure. Filling in a
document or placing `PASS` in a JSON file is **not** proof an enterprise test
occurred. The application checks target, freshness, owner/reviewer independence
and independent signatures before any production mutation.

### 2. SPE deploys read-only

```bash
# Verify startup contracts; no external requests made by this command:
cpatreaper-operator check --config /etc/cpatreaper/config.json
# Connect ONLY to the configured DB for safe status inspection:
cpatreaper-operator check --config /etc/cpatreaper/config.json --database
# Credential inventory itself remains read-only (separate tool, with GitHub access):
cpatreaper --config /etc/cpatreaper/config.json doctor
```

SPE should carry the `01-SPE-HOSTING.md` packet into the approved change
request. Do not turn on `mutations_enabled` until Cyber and Platform sign both
the 30 original release gates and the 7 Cyber Risk-808 conditions, with an
approved destructive change.

### 3. Cyber validates native audit events

Follow [S3/SQS operations](S3-SQS-OPERATIONS.md). Use disposable classic PATs
created by approved test identities, with stable correlation IDs. If a GitHub
classic-token creation event is unavailable, open an exception/risk decision;
do not silently classify fine-grained PAT creation as classic creation.

### 4. SPE and Cyber prove independent monitoring

The external monitor must reside outside PATReaper's failure domain. Configure
actual Alertmanager routes, pages and secondary escalation, kill the worker
and retain pager acknowledgements. The repo only ships templates.

```bash
cpatreaper-operator probe \
  --url https://approved-internal-monitor.example.invalid/metrics \
  --ca-bundle /etc/ssl/certs/approved-ca.pem
```

### 5. Close owner, no-alternative, SAE and CAPA records

Use the generated forms and existing guides:
[no-alternative statement](NO-ALTERNATIVE-ATTESTATION.md),
[Akeyless secrets](APPROVED-SECRETS.md),
[SAE/change package](CHANGE-REQUEST-PACKAGE.md),
[90-day CAPA](CAPA-ROTATION-90D.md), and
[scope decision](SCOPE-DECISION.md).

### 6. Sign and validate the real evidence

Use an access-controlled evidence system to store true approval references.
The `cpatreaper check-go-live` and `check-release` commands only check
*declaration completeness*, not authenticity. The production mutation gate
verifies signed documents, and human reviewers must validate the referenced
records. Run fresh negative tests and explicitly authorize the destructive
change before enabling enforcement.

## Windows operator / PR instructions

```powershell
Set-Location "$HOME\PATReaper"
git status --short
# On the code branch with the earlier Cyber Risk-808 patch applied:
git apply --check "$HOME\Downloads\PATReaper-Operator-Handoff.patch"
git apply "$HOME\Downloads\PATReaper-Operator-Handoff.patch"
git diff --check
python -m pre_commit run --all-files --show-diff-on-failure
git add -A
git commit -m "feat(ops): package external handoff, audit ingestion and readiness probes"
git push -u origin HEAD
```

Do not paste real named approvers, audit extracts, S3 account data, source
inventory, PATs, or Akeyless configuration into a **public** repository.

### 7. Capture a non-secret live operational observation

When the service has a real database and performed at least two approved
12-hour enforcement cycles, an operator can save a read-only observation:

```bash
cpatreaper-operator evidence --config /etc/cpatreaper/config.json \
  --output /secure/handoff/observations-2026-12-10.json
```

The file includes only target fingerprint, run IDs/timestamps, worker/schedule
metrics and **explicitly false** independent attestations; it contains no token
values, selected repositories, user IDs or audit payloads. It never overwrites
an existing record. Two appropriately spaced runs can help the reviewer, but
**do not** prove correctness, authorization, live revocation or external paging.

### 8. Run explicitly authorized synthetic delivery drills

Use a **real** change or incident ticket and the approved configured destination
name. The command prints a unique ID but no PAT/owner identity or HEC secret.
It defaults to no network delivery. `--send` is deliberate and should only be
used during an approved drill; the notification relay could page responders.

```bash
# Inspect generated synthetic metadata without sending anything:
cpatreaper-operator drill --config /etc/cpatreaper/config.json \
  --destination owner-and-security-relay --ticket CHG-REPLACE

# After permission is granted, send the synthetic test to the real relay:
cpatreaper-operator drill --config /etc/cpatreaper/config.json \
  --destination owner-and-security-relay --ticket CHG-REPLACE --send
# Repeat with --destination splunk after Cyber authorizes the HEC test.
```

A successful command means **HTTP accepted the test**. It explicitly returns
`human_acknowledgement_verified: false`, `splunk_indexing_verified: false` and
`cyber_condition_passed: false`. Cyber must independently match the `drill_id`
to the saved search / pager acknowledgement before signing the condition.

### 9. Combine independently issued signatures without manual JSON edits

Cyber and Platform independently create their signatures with their respective
approved private keys using the existing `cpatreaper sign` command. After the
owners validate the **actual** evidence, an operator can check and combine them:

```bash
cpatreaper-operator assemble-signatures \
  --config /etc/cpatreaper/config.json \
  --document /secure/handoff/cyber-risk-808.json \
  --cyber /secure/handoff/cyber.signature.json \
  --platform /secure/handoff/platform.signature.json \
  --output /secure/handoff/cyber-risk-808.signatures.json
```

Repeat for the separate 30-gate release document. The command verifies that
both signature roles are trusted, that distinct keys/subjects signed the same
unchanged document, and that the target fingerprint matches. It refuses to
overwrite any existing combined signature file and never holds a signer private
key. Signature validity does **not** certify the truth of external evidence;
the authorized reviewers must still confirm real live controls.
