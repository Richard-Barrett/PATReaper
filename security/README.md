# Trivy exceptions

All HIGH and CRITICAL findings block by default. Only unfixed HIGH findings may
receive an exception. Never approve a finding solely to make CI green.
Each entry in trivy-exceptions.json requires type (e.g. debian), cve, package,
version (exact installed version), reason, approval (review ticket or PR), and
expires (ISO date). Expired exceptions and findings with a fix block again.
Require security-owner review of changes to this file and the gate via branch
protection/CODEOWNERS. The gate checks the approval reference is present, not
that an external reviewer actually approved it. No exceptions are preapproved.
JSON, SARIF and CycloneDX reports are retained on GitHub.com. Secret scanning
remains separate and blocking. The scanner upgrade requires a fresh CI run.

Production images omit pip, setuptools and ensurepip after dependency installation.
The audit worker mounts pip from a Python build stage only while installing AWS
dependencies. This avoids shipping pip's vendored packages and embedded SBOM.
Do not skip embedded SBOMs or approve CVEs merely because a newer standalone
package is installed. Gate logs include target, package path when available,
fixed version, status and advisory URL. Debian findings remain blocking unless
remediated or explicitly approved under the existing exception policy.
