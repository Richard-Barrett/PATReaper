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

## Runtime base migration (v4)

The default is Python 3.13 Alpine (musl), rather than Debian 13 (glibc).
This is a candidate remediation for the Debian-only findings, not a claim
that Alpine is vulnerability-free. Both images must build and pass the same
strict gate before merging. Third-party dependencies require binary wheels;
missing musllinux wheels fail the build rather than silently compiling code.
The project wheel is built separately. SQLite/HTTP smoke, PostgreSQL driver
imports and AWS imports are checked; the existing Compose and PostgreSQL CI
checks must also pass. To compare Debian, pass the same approved
`--build-arg PYTHON_IMAGE=python:3.13-slim-trixie` to both Docker builds.
For production, pass the same reviewed immutable Python image digest to both
builds. Tags remain mutable by default; daily security scans and Dependabot
updates help detect drift. The release job scans the exact locally built image
before pushing it and retains a Trivy SBOM artifact; GitHub provenance
attestation remains, but BuildKit registry-attached SBOM/provenance is replaced
by these reports and the GitHub attestation. No exceptions are added.

### CI image resolution

Both container security workflows use `scripts/build-security-images.sh`. The
engine-backed builder loads the runtime into the local image store before the
sidecar build. Only public upstream images are refreshed; the sidecar must not
use `--pull` because that also attempts to pull `patreaper:security` from a
registry. Production sidecar builds still require an approved runtime digest.
