#!/usr/bin/env python3
"""Wait for the disposable Compose API and a genuinely completed worker scan."""
import time
from pathlib import Path

import httpx


def main() -> None:
    headers = {"Authorization": "Bearer " + Path(".local/api-key").read_text().strip()}
    with httpx.Client(base_url="http://127.0.0.1:8080", timeout=3, trust_env=False) as client:
        for _ in range(120):
            try:
                response = client.get("/v1/status", headers=headers)
                if response.status_code == 200 and response.json().get("ready"):
                    if response.json().get("enforcement_healthy"):
                        raise RuntimeError("dry_run_must_not_claim_enforcement")
                    print("Compose PostgreSQL, migration, API and worker dry-run smoke passed.")
                    return
            except httpx.HTTPError:
                pass
            time.sleep(2)
    raise SystemExit("Compose worker did not complete a successful dry-run scan")


if __name__ == "__main__":
    main()
