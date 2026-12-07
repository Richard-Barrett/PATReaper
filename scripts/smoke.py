#!/usr/bin/env python3
"""Run the installed package and HTTP server against an offline disposable lab."""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx


def execute(*args: str) -> dict:
    result = subprocess.run([sys.executable, "-m", "cpatreaper.cli", *args], check=True, capture_output=True, text=True)
    return json.loads(result.stdout) if result.stdout.strip() else {}


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="cpatreaper-smoke-") as temporary:
        lab = Path(temporary) / "lab"
        execute("demo-init", "--directory", str(lab))
        config = lab / "config.json"
        result = execute("--config", str(config), "scan")
        if result["mutations"] != 0 or result["candidate_count"] != 1:
            raise RuntimeError("dry_run_contract_failed")
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        environment = {**os.environ, "CPATREAPER_CONFIG": str(config)}
        process = subprocess.Popen([sys.executable, "-m", "uvicorn", "cpatreaper.api:create_app", "--factory",
            "--host", "127.0.0.1", "--port", str(port), "--no-access-log"], env=environment,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            with httpx.Client(base_url=f"http://127.0.0.1:{port}", timeout=2, trust_env=False) as client:
                for _ in range(100):
                    if process.poll() is not None:
                        raise RuntimeError("api_process_exited")
                    try:
                        if client.get("/healthz").status_code == 200:
                            break
                    except httpx.HTTPError:
                        pass
                    time.sleep(0.1)
                else:
                    raise RuntimeError("api_did_not_become_live")
                if client.get("/v1/status").status_code != 401:
                    raise RuntimeError("unauthenticated_control_api")
                headers = {"Authorization": "Bearer " + (lab / "api-key").read_text()}
                response = client.get("/v1/status", headers=headers)
                response.raise_for_status()
                if response.json()["enforcement_healthy"]:
                    raise RuntimeError("dry_run_reported_as_enforcing")
                queued = client.post("/v1/scans", json={"enforce": False}, headers=headers)
                if queued.status_code != 202:
                    raise RuntimeError("job_not_queued")
            execute("--config", str(config), "worker", "--once")
            print("Installed-package, HTTP authentication, durable-job and offline dry-run smoke tests passed.")
        finally:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)


if __name__ == "__main__":
    main()
