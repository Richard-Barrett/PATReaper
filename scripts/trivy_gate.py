"""Fail closed on high/critical findings; allow reviewed, expiring unfixed HIGH exceptions."""
import json
import sys
from datetime import date
from pathlib import Path


def main():
    report = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    exceptions = json.loads(Path(sys.argv[2]).read_text(encoding="utf-8"))
    results = report["Results"]
    if not isinstance(results, list) or not results or not isinstance(exceptions, list):
        raise ValueError("Invalid scan report or exception list")
    approved = set()
    for entry in exceptions:
        if not entry["approval"].strip() or not entry["reason"].strip():
            raise ValueError("Exception requires approval reference and reason")
        if date.fromisoformat(entry["expires"]) >= date.today():
            approved.add((entry["type"], entry["cve"], entry["package"], entry["version"]))
    blocked = 0
    for result in results:
        for finding in result.get("Vulnerabilities") or []:
            severity = finding["Severity"]
            if severity not in {"HIGH", "CRITICAL"}:
                continue
            key = (result["Type"], finding["VulnerabilityID"], finding["PkgName"], finding["InstalledVersion"])
            allowed = severity == "HIGH" and not finding.get("FixedVersion") and key in approved
            details = {
                "target": result.get("Target"),
                "path": finding.get("PkgPath") or finding.get("PkgIdentifier", {}).get("PURL"),
                "fixed_version": finding.get("FixedVersion") or None,
                "status": finding.get("Status"),
                "url": finding.get("PrimaryURL"),
            }
            print(f"{'EXCEPTION' if allowed else 'BLOCK'} {severity}: {key} {json.dumps(details)}")
            blocked += not allowed
    return int(blocked > 0)


if __name__ == "__main__":
    sys.exit(main())
