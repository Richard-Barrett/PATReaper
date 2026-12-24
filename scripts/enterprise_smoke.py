#!/usr/bin/env python3
"""Explicitly requested READ-ONLY probe. No persistence, approvals or mutation."""
import json
import os
import tempfile
from pathlib import Path

from patreaper.config import Settings
from patreaper.github import provider_for
from patreaper.demo import write_private


def main() -> None:
    with tempfile.TemporaryDirectory(prefix="patreaper-probe-") as directory:
        raw = os.environ.get("TEST_CONFIGURATION", "")
        if not raw.strip():
            raise SystemExit("enterprise_test_configuration_not_provisioned")
        try:
            document = json.loads(raw)
        except ValueError:
            raise SystemExit("enterprise_test_configuration_invalid_json") from None
        if not isinstance(document, dict):
            raise SystemExit("enterprise_test_configuration_invalid_schema")
        document["mutations_enabled"] = False
        document["destinations"] = []
        if document["mode"] == "cloud_saml":
            path = Path(directory) / "app-key"
            key = os.environ.get("TEST_PRIVATE_KEY", "")
            if not key.strip():
                raise SystemExit("enterprise_github_app_private_key_not_provisioned")
            write_private(path, key.encode())
            document["app_key_file"] = str(path)
        elif document["mode"] == "ghes":
            path = Path(directory) / "admin-credential"
            token = os.environ.get("TEST_GHES_PAT", "")
            if not token.strip():
                raise SystemExit("enterprise_ghes_admin_credential_not_provisioned")
            write_private(path, token.encode())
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
    except SystemExit:
        raise
    except Exception as error:
        # Do not print validation inputs or provider response bodies.
        raise SystemExit(type(error).__name__) from None
