#!/usr/bin/env python3
"""Explicitly requested READ-ONLY probe. No persistence, approvals or mutation."""
import json
import os
import tempfile
from pathlib import Path

from cpatreaper.config import Settings
from cpatreaper.github import provider_for
from cpatreaper.demo import write_private


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="cpatreaper-probe-") as directory:
        document = json.loads(os.environ["TEST_CONFIGURATION"])
        document["mutations_enabled"] = False
        document["destinations"] = []
        if document["mode"] == "cloud_saml":
            path = Path(directory) / "app-key"
            write_private(path, os.environ["TEST_PRIVATE_KEY"].encode())
            document["app_key_file"] = str(path)
        elif document["mode"] == "ghes":
            path = Path(directory) / "admin-credential"
            write_private(path, os.environ["TEST_GHES_PAT"].encode())
            document["ghes_admin_token_file"] = str(path)
        else:
            raise SystemExit("Only cloud_saml or ghes is allowed for this explicit live probe")
        settings = Settings.model_validate(document)
        provider = provider_for(settings)
        try:
            result = provider.inventory()
            print(json.dumps({"mode": settings.mode, "observed_credentials": len(result),
                              "github_mutations": 0, "target": settings.target()}))
        finally:
            provider.close()


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # Do not print validation inputs or provider response bodies.
        raise SystemExit(type(error).__name__) from None
