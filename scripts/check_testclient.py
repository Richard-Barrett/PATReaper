#!/usr/bin/env python3
"""Smoke-test the Starlette/FastAPI test client under warning-as-error semantics.

This probe runs in the same installed environment as the tests. It is intentionally
not part of the production runtime and must not be satisfied by suppressing warnings.
"""
from __future__ import annotations

from importlib.metadata import version

import httpx2  # noqa: F401  # Starlette 1.x requires this package for its TestClient.
from fastapi import FastAPI
from fastapi.testclient import TestClient

app = FastAPI()


@app.get("/__ci_testclient")
def _probe() -> dict[str, str]:
    return {"status": "ok"}


def main() -> None:
    with TestClient(app) as client:
        response = client.get("/__ci_testclient")
        if response.status_code != 200 or response.json() != {"status": "ok"}:
            raise SystemExit("FastAPI/Starlette test client smoke request failed")
    print(
        "FastAPI/Starlette TestClient OK:",
        "fastapi", version("fastapi"),
        "starlette", version("starlette"),
        "httpx2", version("httpx2"),
    )


if __name__ == "__main__":
    main()
