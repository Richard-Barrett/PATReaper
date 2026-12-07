# Security policy

Do not file a public issue containing tokens, private keys, personal data or internal enterprise details. Use the repository owner's private vulnerability reporting channel or the approved internal security process. Configure a real reporting destination before deployment; none is invented in this repository.

Treat a compromised App key, GHES site-admin token, approver key, configuration store, database operator or runtime host as a high-impact incident. Pause mutations, preserve external evidence, rotate/revoke affected credentials using an independently controlled path and review all actions/policy changes. A compromised protected credential must not remain exempt from incident response simply because it maintains a service.

This source is supplied for controlled evaluation and has not received independent penetration testing or production accreditation. No guaranteed remediation SLA or list of supported production versions is asserted. The supported API contracts and unverified areas are documented in docs/LIMITATIONS.md and evidence/TEST-REPORT.md.
