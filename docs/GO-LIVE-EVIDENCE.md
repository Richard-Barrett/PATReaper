# Signed Cyber Risk-808 go-live evidence and no-go conditions

The six conditions and open scope decision in the December 10 screenshot must be separately verified by Cyber. This is **in addition to** the existing 30 pre-release gates. The source screenshot says the risk acceptance itself was accepted on December 9; that does not change the condition statuses.

```mermaid
flowchart LR
    Example[All conditions BLOCKED] --> Evidence[Named owner and independent reviewer]
    Evidence --> Link[Real ticket and test evidence]
    Link --> Sign[Cyber and Platform signatures]
    Sign --> Check[Target and date validation]
    Check -->|PASS| Release[Existing 30 signed release gates]
    Check -->|BLOCK| Stop[No production mutation]
    Release --> Deployment[Authorized change and live verification]
```

## Evidence procedure

1. Copy `config/cyber-risk-808.example.json` into an approved **non-repository** evidence location, replace its zero target with `cpatreaper --config PRODUCTION_CONFIG target`, and fill `requested_by` and an actual `reviewed_at` timestamp. The target fingerprints the configured GitHub environment and token-type scope.
2. Retain each condition's exact key and add a named accountable owner and **different** independent reviewer, one or more non-placeholder evidence references, and `status: PASS` **only after the actual enterprise test or approval happened**. Resolve `assessment_inventory_scope` in writing before declaring a complete assessment control.
3. Use `cpatreaper --config PRODUCTION_CONFIG check-go-live /etc/cpatreaper/cyber-risk-808.json` to check completeness. This checker does **not** authenticate tickets, validate Splunk delivery or confirm people actually accepted responsibility.
4. Have independent authorized Cyber and Platform approvers sign the complete evidence document with distinct Ed25519 keys. The existing `cpatreaper sign` command signs a document with one `--key-id` and its private key path; produce two records and combine into a JSON array without putting private keys in source control. Store approved public keys in operator configuration.
5. Configure `cyber_risk_808_evidence_file` and `cyber_risk_808_signatures_file`, plus the existing `release_evidence_file` and `release_signatures_file`. The application verifies signatures, target, review age and all seven conditions before a **production** mutation.
6. Keep `mutations_enabled: false` until SAE and the destructive-action change record are approved. After approval, run controlled sandbox tests, confirm full GitHub effect and independently verify the first production cycle. The code never changes the value of `mutations_enabled` automatically.

## Seven condition keys

| Key | Evidence required |
| --- | --- |
| `cleanup_12h_and_failure_alert` | Two real 12-hour runs, killed-worker page/acknowledgement, restart reconciliation |
| `classic_pat_creation_splunk_alert` | Native classic creation event probes, S3-to-Splunk proof, alerts on approved and unapproved test tokens |
| `primary_secondary_ownership` | Primary/backup acknowledgement, rota, escalation drill |
| `no_alternative_and_approved_vault` | Vendor/IdP authentication matrix and tested Akeyless secret integration |
| `change_requests_and_sae` | Approved change record(s), SAE approval, rollback/forward-recovery evidence |
| `rotation_90_day_capa` | Accepted CAPA and actual 90-day rotation demonstration |
| `assessment_inventory_scope` | Written scope decision on migration planning and assessment inventory |

**Release blocker warning:** The sample remains `BLOCKED`. No local test, documentation edit or signed placeholder can substitute for real Cyber signoff, enterprise hosting, native audit creation events, the actual managed vault, or the change and CAPA records. A signature authenticates a statement, not its factual truth.
