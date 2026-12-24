"""Fail-closed GitHub App registration readiness without credential mutation.

Offline mode performs no network requests. Live mode only sends GET requests authenticated
by a short-lived GitHub App JWT; it never requests installation tokens or lists PATs.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from patreaper.config import Settings
from patreaper.github import GitHubProvider
from patreaper.security import secret_file


def permission_plan(token_types: tuple[str, ...] = ("classic",), enforce: bool = False) -> dict[str, Any]:
    if not token_types or set(token_types) - {"classic", "fine_grained"}:
        raise ValueError("unsupported_token_type")
    permissions: dict[str, str] = {}
    if "classic" in token_types:
        permissions["organization_administration"] = "write" if enforce else "read"
    if "fine_grained" in token_types:
        permissions["organization_personal_access_tokens"] = "write" if enforce else "read"
    return {
        "permissions": permissions,
        "optional_events": ["installation", "installation_repositories"],
        "repository_permissions_required": [],
        "default_enforcement": False,
        "note": "Organization Administration is sensitive; approve a permission upgrade before enforcement.",
    }


def _require_permission(actual: dict[str, Any], required: dict[str, str], errors: list[str], prefix: str) -> None:
    order = {"read": 1, "write": 2, "admin": 3}
    for key, minimum in required.items():
        value = actual.get(key)
        if not isinstance(value, str) or value not in order or order[value] < order[minimum]:
            errors.append(prefix + "_permission_missing_" + key)


def check_app(settings: Settings, live: bool = False, expect_enforcement: bool = False,
              client: httpx.Client | None = None) -> dict[str, Any]:
    """Check GitHub App key, installation mapping and (optionally) GitHub read-only endpoints.

    Output contains reason codes, organization slugs and permission levels, never PEMs, PATs,
    JWTs, installation tokens, raw HTTP responses or database URLs.
    """
    errors: list[str] = []
    warnings: list[str] = []
    plan = permission_plan(settings.token_types, settings.mutations_enabled or expect_enforcement)
    result: dict[str, Any] = {
        "mode": settings.mode, "target": settings.target(),
        "github_mutations": 0, "installation_tokens_requested": 0,
        "network_probe": "not_requested", "required_permissions": plan["permissions"],
        "organizations_checked": 0,
    }
    if settings.mode != "cloud_saml":
        errors.append("github_app_not_used_for_this_mode")
    if not settings.app_id or not settings.app_key_file:
        errors.append("github_app_identity_or_key_not_configured")
    elif not settings.app_id.isdecimal() or int(settings.app_id) <= 0:
        errors.append("github_app_id_must_be_numeric")
    if not settings.organizations:
        errors.append("github_app_installations_not_configured")
    if len({x.installation_id for x in settings.organizations}) != len(settings.organizations):
        errors.append("duplicate_github_app_installation_id")
    if settings.webhook_secret_file:
        try:
            if len(secret_file(settings.webhook_secret_file)) < 32:
                errors.append("webhook_secret_too_short")
        except (OSError, ValueError):
            errors.append("webhook_secret_unavailable")
    else:
        warnings.append("webhooks_disabled_polling_still_supported")
    if settings.ca_bundle_file and not Path(settings.ca_bundle_file).is_file():
        errors.append("ca_bundle_unavailable")

    # Test real RS256 signing locally, not just a file's existence or extension.
    token: str | None = None
    provider: GitHubProvider | None = None
    if settings.mode == "cloud_saml" and settings.app_id and settings.app_key_file:
        try:
            key = serialization.load_pem_private_key(secret_file(settings.app_key_file), password=None)
            if not isinstance(key, rsa.RSAPrivateKey) or key.key_size < 2048:
                errors.append("github_app_rsa_key_too_weak_or_wrong_type")
            else:
                provider = GitHubProvider(settings, client=client)
                token = provider._app_jwt()
        except Exception:
            # Never include PEM parsing exception messages or cryptography internals.
            errors.append("github_app_private_key_unavailable_or_invalid")
    if live and not errors and provider is not None and token is not None:
        result["network_probe"] = "attempted"
        headers = provider._headers(token)
        try:
            response = provider.client.get(provider._url("/app"), headers=headers)
            if response.status_code != 200:
                errors.append("github_app_identity_http_" + str(response.status_code))
            else:
                app = response.json()
                if not isinstance(app, dict) or str(app.get("id")) != str(settings.app_id):
                    errors.append("github_app_identity_mismatch")
                else:
                    _require_permission(app.get("permissions") if isinstance(app.get("permissions"), dict) else {},
                                        plan["permissions"], errors, "app")
                    for org in settings.organizations:
                        response = provider.client.get(provider._url(f"/app/installations/{org.installation_id}"),
                                                       headers=headers)
                        if response.status_code != 200:
                            errors.append("installation_http_" + str(response.status_code) + ":" + org.slug)
                            continue
                        record = response.json()
                        if not isinstance(record, dict):
                            errors.append("installation_invalid_response:" + org.slug)
                            continue
                        account = record.get("account")
                        if (not isinstance(account, dict) or
                                str(account.get("login", "")).casefold() != org.slug.casefold() or
                                record.get("id") != org.installation_id or
                                record.get("suspended_at") is not None):
                            errors.append("installation_not_active_or_wrong_organization:" + org.slug)
                            continue
                        actual = record.get("permissions")
                        _require_permission(actual if isinstance(actual, dict) else {},
                                            plan["permissions"], errors, "installation_" + org.slug)
                        result["organizations_checked"] += 1
        except (httpx.HTTPError, ValueError, TypeError, KeyError):
            errors.append("github_app_read_only_probe_failed")
    elif live:
        result["network_probe"] = "blocked_by_local_preflight"
    if provider is not None:
        # Caller-supplied client is still owned by provider (consistent with other adapters).
        provider.close()
    result.update({"ready": not errors, "errors": sorted(set(errors)), "warnings": warnings,
                   "live_verified": live and not errors and result["network_probe"] == "attempted"})
    return result
