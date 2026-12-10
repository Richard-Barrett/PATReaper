"""GitHub Cloud and GHES adapters; no raw provider responses enter the audit log."""
from __future__ import annotations

import json
import ssl
import time
from datetime import datetime
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import urlsplit

import httpx
import jwt

from cpatreaper.config import Settings
from cpatreaper.domain import Credential, SafetyError, instant, now
from cpatreaper.security import secret_file


class Provider(Protocol):
    def inventory(self) -> list[Credential]: ...
    def revoke(self, credential: Credential) -> str | None: ...
    def close(self) -> None: ...


def tls_client(settings: Settings, timeout: float = 30.0) -> httpx.Client:
    context = ssl.create_default_context(cafile=settings.ca_bundle_file)
    return httpx.Client(verify=context, timeout=httpx.Timeout(timeout, connect=10),
                        follow_redirects=False, trust_env=False)


class GitHubProvider:
    def __init__(self, settings: Settings, client: httpx.Client | None = None):
        if settings.mode == "demo":
            raise SafetyError("demo_must_not_use_github_provider")
        self.settings = settings
        self.client = client or tls_client(settings)
        self.tokens: dict[int, tuple[str, datetime]] = {}
        self.remaining: dict[int, int] = {}
        self.sleep = time.sleep

    def close(self) -> None:
        self.tokens.clear()
        self.client.close()

    def _url(self, path: str) -> str:
        if path.startswith("//") or "\\" in path:
            raise SafetyError("unsafe_api_url")
        url = path if "://" in path else self.settings.api_base + "/" + path.lstrip("/")
        base, candidate = urlsplit(self.settings.api_base), urlsplit(url)
        if (candidate.scheme, candidate.netloc) != (base.scheme, base.netloc) or candidate.username or candidate.fragment:
            raise SafetyError("cross_origin_request_forbidden")
        if base.path and not candidate.path.startswith(base.path + "/"):
            raise SafetyError("api_path_escape_forbidden")
        if any(segment in {".", ".."} or "%" in segment for segment in candidate.path.split("/")):
            raise SafetyError("noncanonical_api_path")
        return url

    def _headers(self, token: str) -> dict[str, str]:
        return {"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": self.settings.api_version, "User-Agent": "CPATReaper/0.2.0"}

    def _app_jwt(self) -> str:
        timestamp = int(now().timestamp())
        return str(jwt.encode({"iat": timestamp - 60, "exp": timestamp + 540, "iss": self.settings.app_id},
                              secret_file(self.settings.app_key_file), algorithm="RS256"))

    def token(self, installation: int) -> str:
        if self.settings.mode == "ghes":
            return secret_file(self.settings.ghes_admin_token_file).decode()
        cached = self.tokens.get(installation)
        if cached and (cached[1] - now()).total_seconds() > 120:
            return cached[0]
        try:
            response = self.client.post(self._url(f"/app/installations/{installation}/access_tokens"),
                                        headers=self._headers(self._app_jwt()), json={})
        except httpx.HTTPError as exc:
            raise SafetyError("app_authentication_transport_error") from exc
        if response.status_code != 201:
            raise SafetyError("app_authentication_failed")
        try:
            data = response.json()
            token, expiration = data["token"], instant(data["expires_at"])
            if not isinstance(token, str) or not token or expiration <= now():
                raise ValueError("invalid_installation_token")
        except (ValueError, TypeError, KeyError) as exc:
            raise SafetyError("app_authentication_schema_error") from exc
        self.tokens[installation] = (token, expiration)
        return token

    def _delay(self, response: httpx.Response, attempt: int) -> float:
        retry_after = response.headers.get("retry-after")
        try:
            if retry_after:
                try:
                    delay = float(retry_after)
                except ValueError:
                    delay = (parsedate_to_datetime(retry_after) - now()).total_seconds()
            elif response.headers.get("x-ratelimit-remaining") == "0":
                delay = float(response.headers.get("x-ratelimit-reset", 0)) - now().timestamp() + 1
            else:
                delay = 60.0 if response.status_code in {403, 429} else float(2 ** attempt)
        except (ValueError, TypeError) as exc:
            raise SafetyError("invalid_retry_metadata") from exc
        if delay > self.settings.max_retry_wait:
            raise SafetyError("provider_retry_window_exceeded")
        return max(1.0, delay)

    def request(self, method: str, path: str, installation: int = 0,
                expected: tuple[int, ...] = (200,), payload: dict[str, str] | None = None) -> httpx.Response:
        url = self._url(path)
        token = self.token(installation)
        attempts = self.settings.read_retries + 1 if method == "GET" else 1
        for attempt in range(attempts):
            try:
                kwargs: dict[str, Any] = {"headers": self._headers(token)}
                if payload is not None:
                    kwargs["json"] = payload
                response = self.client.request(method, url, **kwargs)
            except httpx.HTTPError as exc:
                if method == "GET" and attempt + 1 < attempts:
                    self.sleep(float(2 ** attempt))
                    continue
                raise SafetyError("provider_transport_error") from exc
            remaining = response.headers.get("x-ratelimit-remaining")
            if remaining is not None:
                try:
                    self.remaining[installation] = int(remaining)
                except ValueError as exc:
                    raise SafetyError("invalid_rate_metadata") from exc
            if response.status_code in expected:
                return response
            retryable = response.status_code in {429, 500, 502, 503, 504} or (
                response.status_code == 403 and ("retry-after" in response.headers or remaining == "0"))
            if method == "GET" and retryable and attempt + 1 < attempts:
                self.sleep(self._delay(response, attempt))
                continue
            raise SafetyError("provider_http_" + str(response.status_code))
        raise SafetyError("read_attempts_exhausted")

    def pages(self, path: str, installation: int) -> list[dict[str, Any]]:
        url: str | None = self._url(path)
        original_path = urlsplit(url).path
        seen: set[str] = set()
        rows: list[dict[str, Any]] = []
        while url:
            validated = self._url(url)
            if urlsplit(validated).path != original_path:
                raise SafetyError("pagination_resource_changed")
            if validated in seen or len(seen) >= self.settings.max_pages:
                raise SafetyError("pagination_loop_or_limit")
            seen.add(validated)
            response = self.request("GET", validated, installation)
            data = response.json()
            if not isinstance(data, list) or not all(isinstance(row, dict) for row in data):
                raise SafetyError("inventory_schema_error")
            rows.extend(data)
            url = response.links.get("next", {}).get("url")
        return rows

    def _fine_grained_permissions(self, row: dict[str, Any], organization: str, installation: int) -> tuple[str, ...] | None:
        """Type-specific, exact permissions including repository-selection boundaries."""
        permissions = row.get("permissions")
        selection = row.get("repository_selection")
        if permissions is None or selection is None:
            return None  # Policy holds an otherwise approved token with incomplete metadata.
        if not isinstance(permissions, dict) or set(permissions) - {"organization", "repository"}:
            raise SafetyError("fine_grained_permission_schema_error")
        if selection not in {"all", "selected"}:
            raise SafetyError("fine_grained_repository_selection_unknown")
        values = ["repo_selection:" + selection]
        for category, prefix in (("organization", "org"), ("repository", "repo")):
            details = permissions.get(category, {})
            if not isinstance(details, dict):
                raise SafetyError("fine_grained_permission_schema_error")
            for name, level in details.items():
                if not isinstance(name, str) or not isinstance(level, str) or not name or not level:
                    raise SafetyError("fine_grained_permission_schema_error")
                values.append(f"{prefix}:{name}:{level}")
        if selection == "selected":
            # A permission approval for selected repositories must bind immutable repo IDs.
            pat_id = row["id"]
            if type(pat_id) is not int or pat_id <= 0:
                raise SafetyError("fine_grained_pat_id_invalid")
            repositories = self.pages(f"/orgs/{organization}/personal-access-tokens/{pat_id}/repositories?per_page=100", installation)
            for repo in repositories:
                repo_id = repo.get("id")
                if type(repo_id) is not int or repo_id <= 0:
                    raise SafetyError("fine_grained_repository_id_invalid")
                values.append(f"repo_id:{repo_id}")
        if len(values) != len(set(values)):
            raise SafetyError("fine_grained_duplicate_permission_or_repository")
        return tuple(sorted(values))

    def inventory(self) -> list[Credential]:
        result: list[Credential] = []
        try:
            if self.settings.mode == "ghes":
                rows = self.pages("/admin/tokens?per_page=100", 0)
                for row in rows:
                    # This documented classic-PAT app marker is a compatibility gate.
                    # Unknown/fine-grained variants never silently enter deletion.
                    if row.get("app", {}).get("client_id") != "00000000000000000000":
                        raise SafetyError("ghes_unknown_token_class_requires_review")
                    result.append(Credential(organization=self.settings.enterprise,
                        credential_id=row["id"], token_id=row["id"], owner_id=row["user"]["id"],
                        login=row["user"]["login"], scopes=row.get("scopes"),
                        expires_at=row.get("expires_at"), effect="delete_pat"))
            else:
                identities: dict[str, int] = {}
                for org in self.settings.organizations:
                    if "classic" in self.settings.token_types:
                        classic_rows = self.pages(f"/orgs/{org.slug}/credential-authorizations?per_page=100", org.installation_id)
                    else:
                        classic_rows = []
                    for row in classic_rows:
                        kind = row.get("credential_type")
                        if not isinstance(kind, str):
                            raise SafetyError("credential_type_missing")
                        if kind != "personal access token":
                            continue
                        login = row["login"]
                        # Validate before interpolating a provider-returned path segment.
                        if not isinstance(login, str) or not __import__("re").fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,99}", login):
                            raise SafetyError("invalid_github_login")
                        if login.lower() not in identities:
                            user = self.request("GET", f"/users/{login}", org.installation_id).json()
                            if str(user["login"]).lower() != login.lower() or type(user["id"]) is not int:
                                raise SafetyError("github_identity_unresolved")
                            identities[login.lower()] = user["id"]
                        result.append(Credential(organization=org.slug, credential_id=row["credential_id"],
                            token_id=row["authorized_credential_id"], owner_id=identities[login.lower()],
                            login=login, scopes=row.get("scopes"),
                            expires_at=row.get("authorized_credential_expires_at"), effect="remove_organization_sso"))
                    if "fine_grained" in self.settings.token_types:
                        for row in self.pages(f"/orgs/{org.slug}/personal-access-tokens?per_page=100", org.installation_id):
                            owner = row["owner"]
                            result.append(Credential(
                                organization=org.slug, credential_id=row["id"], token_id=row["token_id"],
                                owner_id=owner["id"], login=owner["login"],
                                scopes=self._fine_grained_permissions(row, org.slug, org.installation_id),
                                expires_at=row.get("token_expires_at"),
                                effect="remove_organization_fine_grained", token_type="fine_grained"))
        except (KeyError, TypeError, ValueError) as exc:
            raise SafetyError("inventory_schema_error") from exc
        seen: set[tuple[str, int]] = set()
        for credential in result:
            key = (credential.organization.lower(), credential.token_type, credential.credential_id)
            if key in seen:
                raise SafetyError("duplicate_inventory_record")
            seen.add(key)
        return result

    def revoke(self, credential: Credential) -> str | None:
        if credential.token_type not in self.settings.token_types:
            raise SafetyError("credential_token_type_not_enabled")
        method, payload = "DELETE", None
        if self.settings.mode == "ghes":
            installation = 0
            path = f"/admin/tokens/{credential.token_id}"
            if credential.token_type != "classic" or credential.effect != "delete_pat" or credential.organization != self.settings.enterprise:
                raise SafetyError("credential_effect_mismatch")
        else:
            installation = next((org.installation_id for org in self.settings.organizations
                                 if org.slug.lower() == credential.organization.lower()), 0)
            if not installation:
                raise SafetyError("credential_effect_mismatch")
            if credential.token_type == "classic" and credential.effect == "remove_organization_sso":
                path = f"/orgs/{credential.organization}/credential-authorizations/{credential.credential_id}"
            elif credential.token_type == "fine_grained" and credential.effect == "remove_organization_fine_grained":
                # GitHub's pat_id identifies the organization-scoped grant (inventory id),
                # not token_id. The separate token_id is used for exception matching.
                path = f"/orgs/{credential.organization}/personal-access-tokens/{credential.credential_id}"
                method, payload = "POST", {"action": "revoke"}
            else:
                raise SafetyError("credential_effect_mismatch")
        if self.settings.is_protected(credential.token_id, credential.token_type):
            raise SafetyError("protected_credential_requires_cutover")
        if self.remaining.get(installation, 0) < self.settings.min_rate_remaining:
            raise SafetyError("rate_budget_not_proven")
        response = self.request(method, path, installation, expected=(204, 404), payload=payload)
        # Neither a successful submission nor 404 is proof of absence; re-inventory.
        return response.headers.get("x-github-request-id")


class DemoProvider:
    """Explicitly offline simulator; never used by production settings."""
    def __init__(self, settings: Settings):
        if settings.mode != "demo" or settings.deployment != "lab":
            raise SafetyError("demo_provider_forbidden")
        self.path = Path(settings.demo_fixture)

    def inventory(self) -> list[Credential]:
        rows = json.loads(self.path.read_text())
        return [Credential.model_validate(row) for row in rows]

    def revoke(self, credential: Credential) -> str:
        rows = [row.model_dump(mode="json") for row in self.inventory() if row.identity() != credential.identity()]
        temporary = self.path.with_suffix(".tmp")
        temporary.write_text(json.dumps(rows, indent=2) + "\n")
        temporary.replace(self.path)
        return "SIMULATED-NO-GITHUB-REQUEST"

    def close(self) -> None:
        return None


def provider_for(settings: Settings) -> Provider:
    return DemoProvider(settings) if settings.mode == "demo" else GitHubProvider(settings)
