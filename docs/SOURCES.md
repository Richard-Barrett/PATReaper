# Primary documentation reviewed December 8, 2026

## Evidence provenance

```mermaid
flowchart LR
    Vendor[GitHub published contracts] --> Assumptions[Adapter assumptions]
    Assumptions --> Sandbox[Sandbox validation]
    Sandbox --> Record[Retained acceptance evidence]
    Record --> Approval[Cyber acceptance]
    Vendor --> Recheck[Periodic API version review]
    Recheck --> Sandbox
```


The implementation uses public GitHub API contracts. These references are not written vendor approval for the organization's actual account model, deployment version, migration tool or IdP connector.

| Source | Contract used |
| --- | --- |
| https://docs.github.com/en/rest/orgs/personal-access-tokens?apiVersion=2026-03-10 | Fine-grained PAT listing, selected repositories and individual organization access revocation; GitHub App only |
| https://docs.github.com/en/organizations/managing-programmatic-access-to-your-organization/reviewing-and-revoking-personal-access-tokens-in-your-organization | Fine-grained organization-only revocation limits and persistent SSH keys |
| https://docs.github.com/en/enterprise-cloud@latest/rest/orgs/orgs | Cloud SAML authorization list/delete; App authentication; organization Administration read/write; authorization ID versus token ID |
| https://docs.github.com/en/enterprise-server@3.19/rest/enterprise-admin/users | GHES site-admin token inventory/deletion, classic PAT authentication and classic token marker |
| https://docs.github.com/en/enterprise-cloud@latest/rest/enterprise-admin/credential-authorizations | Enterprise credential-type batch actions and EMU destruction; deliberately not implemented as an unverified global reset |
| https://docs.github.com/en/organizations/managing-programmatic-access-to-your-organization/github-credential-types | Credential types and SSO revocation scope |
| https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-a-json-web-token-jwt-for-a-github-app | RS256 App JWT and validity |
| https://docs.github.com/en/apps/creating-github-apps/authenticating-with-a-github-app/generating-an-installation-access-token-for-a-github-app | Installation token lifecycle |
| https://docs.github.com/en/apps/sharing-github-apps/registering-a-github-app-from-a-manifest | Registration semantics; a settings example is not a completed manifest handshake |
| https://docs.github.com/en/actions/reference/security/secure-use | Action SHA pinning, read-only defaults, secret handling and workflow trust boundaries |
| https://github.com/actions/checkout | Official action repository; exact v4 commit resolved through GitHub API |
| https://github.com/actions/setup-python | Official action repository; exact v5 commit resolved through GitHub API |
| https://github.com/actions/upload-artifact | Official v4 commit and GitHub.com/GHES compatibility boundary |
| https://github.com/docker/build-push-action | Official build action; exact v6 commit resolved |
| https://github.com/docker/setup-buildx-action | Official setup action; exact v3 commit resolved |
| https://github.com/actions/attest-build-provenance | Official provenance action; v2 annotated tag resolved to actual commit |
| https://github.com/github/codeql-action | Official code scanning action; v3 annotated tag resolved to actual commit |
| https://github.com/rhysd/actionlint/tree/v1.7.7 | Verified Go module/version for CI workflow linting |
| https://github.com/gitleaks/gitleaks/tree/v8.24.3 | Verified Go module/version for CI full-history secret scanning |

Python runtime constraints reflect installed versions used for local testing. Psycopg 3.3.9 and pre-commit 4.7.0 existence was checked against PyPI, but neither was installed in the authoring container because network access was unavailable. Installed package versions are not a vulnerability assessment.
