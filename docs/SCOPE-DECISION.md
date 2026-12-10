# Open scope decision: migration planning versus assessment inventory

The screenshot asks whether “migration planning” under the risk acceptance covers the assessment inventory, specifically the enterprise endpoints described in the technical assessment appendix. A written decision was requested on December 8. The screenshot does **not** report their answer.

```mermaid
flowchart LR
    Source[Risk acceptance wording] --> Decision{Inventory included?}
    Decision -->|Yes, in writing| Assessment[Document discovery endpoint/token scope]
    Decision -->|No, in writing| NewRisk[Separate risk/control decision]
    Decision -->|Unknown| Block[Go-live evidence remains BLOCKED]
    Assessment --> Sign[Cyber/Platform signoff]
    NewRisk --> Sign
```

Document the written decision maker, date, explicit scope of GitHub 1.0/2.0 discovery inventory, data collection endpoints, blocked fine-grained/App operations, approval of classic PAT scopes and expiration, and whether this is separate from the partner's production migration execution. Link the accepted statement to `assessment_inventory_scope` in Cyber Risk-808 evidence, and reconcile the existing 30 release gates.

Do not infer a scope decision from the fact that another risk acceptance was granted or that the application already has inventory code.
