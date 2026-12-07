## Change and scope

Describe the behavior changed and any credential/API permissions affected.

## Evidence

Record unit/contract, PostgreSQL, package/container and security results. Clearly label checks not executed. Do not attach real credentials or sensitive production payloads.

## Safety review

- [ ] No silent expansion of inventory/enforcement scope or protected-token bypass.
- [ ] Failure, restart and uncertain-provider-outcome tests included where relevant.
- [ ] No real keys/tokens/secret-bearing connection strings committed.
- [ ] Migration/compatibility/runbook and release-control implications reviewed.
- [ ] Required independent Cyber/Platform review obtained for privileged changes.
