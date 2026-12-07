from datetime import timedelta
import httpx
import jwt
import pytest
from cpatreaper.config import Settings
from cpatreaper.domain import SafetyError, now
from cpatreaper.github import DemoProvider, GitHubProvider, provider_for

def rows():
    return [{'credential_type': 'personal access token', 'credential_id': 10, 'authorized_credential_id': 900, 'login': 'alice', 'scopes': ['repo'], 'authorized_credential_expires_at': (now() + timedelta(hours=1)).isoformat(), 'token_last_eight': 'NOT_RETAINED'}]

class GitHubHTTP:

    def __init__(self):
        self.records = rows()
        self.calls = []
        self.delete_status = 204
        self.get_status = 200
        self.token_count = 0

    def __call__(self, request):
        self.calls.append(request)
        headers = {'x-ratelimit-remaining': '14999', 'x-github-request-id': 'TEST-ID'}
        if request.url.path.endswith('/access_tokens'):
            self.token_count += 1
            return httpx.Response(201, json={'token': 'synthetic-installation-token', 'expires_at': (now() + timedelta(hours=1)).isoformat()}, headers=headers)
        if request.url.path == '/users/alice':
            return httpx.Response(200, json={'login': 'alice', 'id': 100}, headers=headers)
        if request.method == 'DELETE':
            return httpx.Response(self.delete_status, headers=headers)
        return httpx.Response(self.get_status, json=self.records, headers=headers)

@pytest.fixture
def github(cloud_settings):
    handler = GitHubHTTP()
    provider = GitHubProvider(cloud_settings, httpx.Client(transport=httpx.MockTransport(handler)))
    provider.sleep = lambda _: None
    yield (provider, handler)
    provider.close()

def test_cloud_inventory_preserves_both_identifiers(github):
    provider, _ = github
    record = provider.inventory()[0]
    assert record.credential_id == 10 and record.token_id == 900 and (record.owner_id == 100)
    assert 'NOT_RETAINED' not in record.model_dump_json()
    assert record.effect == 'remove_organization_sso'

def test_classic_only_not_ssh_or_oauth_or_apps(github):
    provider, handler = github
    handler.records.extend([{'credential_type': kind} for kind in ('SSH key', 'OAuth app token', 'GitHub app token', 'fine-grained personal access token')])
    assert len(provider.inventory()) == 1

def test_auth_jwt_and_installation_cache(github):
    provider, handler = github
    provider.inventory()
    provider.inventory()
    assert handler.token_count == 1
    token = handler.calls[0].headers['authorization'].removeprefix('Bearer ')
    claims = jwt.decode(token, options={'verify_signature': False})
    assert claims['exp'] - claims['iat'] == 600 and claims['iss'] == '123'
    provider.tokens[1234] = ('expiring', now() + timedelta(seconds=20))
    provider.inventory()
    assert handler.token_count == 2

def test_correct_authorization_id_used_for_delete(github):
    provider, handler = github
    credential = provider.inventory()[0]
    assert provider.revoke(credential) == 'TEST-ID'
    assert handler.calls[-1].url.path.endswith('/credential-authorizations/10')

def test_404_is_not_proof_of_deletion(github):
    provider, handler = github
    credential = provider.inventory()[0]
    handler.delete_status = 404
    assert provider.revoke(credential) == 'TEST-ID'
    assert provider.inventory()[0] == credential

@pytest.mark.parametrize('field', ['credential_id', 'authorized_credential_id', 'login', 'credential_type'])
def test_missing_identity_or_type_aborts(github, field):
    provider, handler = github
    handler.records[0].pop(field)
    with pytest.raises(SafetyError):
        provider.inventory()

def test_duplicate_inventory_aborts(github):
    provider, handler = github
    handler.records += list(handler.records)
    with pytest.raises(SafetyError, match='duplicate_inventory'):
        provider.inventory()

def test_unknown_expiration_remains_unknown(github):
    provider, handler = github
    handler.records[0].pop('authorized_credential_expires_at')
    assert provider.inventory()[0].expires_at is None

def test_invalid_login_cannot_inject_paths(github):
    provider, handler = github
    handler.records[0]['login'] = '../../admin'
    with pytest.raises(SafetyError, match='invalid_github_login'):
        provider.inventory()
    assert not any(('/users/' in str(request.url) for request in handler.calls))

def test_rate_reserve_prohibits_unbudgeted_delete(github):
    provider, handler = github
    credential = provider.inventory()[0]
    provider.remaining[1234] = 0
    with pytest.raises(SafetyError, match='budget_not_proven'):
        provider.revoke(credential)
    assert not any((request.method == 'DELETE' for request in handler.calls))

def client(cloud_settings, handler):
    provider = GitHubProvider(cloud_settings, httpx.Client(transport=httpx.MockTransport(handler)))
    provider.tokens[1234] = ('synthetic', now() + timedelta(hours=1))
    provider.sleep = lambda _: None
    return provider

def test_complete_pagination(cloud_settings):

    def handler(request):
        if 'page=2' in str(request.url):
            return httpx.Response(200, json=[{'id': 2}])
        return httpx.Response(200, json=[{'id': 1}], headers={'link': '<https://api.github.com/test?page=2>; rel="next"'})
    provider = client(cloud_settings, handler)
    try:
        assert provider.pages('/test', 1234) == [{'id': 1}, {'id': 2}]
    finally:
        provider.close()

@pytest.mark.parametrize('next_url', ['https://evil.example/test?page=2', 'https://api.github.com/other', 'https://api.github.com/test'])
def test_unsafe_or_looped_pagination_rejected(cloud_settings, next_url):
    provider = client(cloud_settings, lambda _: httpx.Response(200, json=[], headers={'link': f'<{next_url}>; rel="next"'}))
    try:
        with pytest.raises(SafetyError):
            provider.pages('/test', 1234)
    finally:
        provider.close()

@pytest.mark.parametrize('url', ['//evil.example', 'https://evil.example/test', '/../secret', '/%2e%2e/secret', '/bad\\path'])
def test_origin_and_path_guards(github, url):
    with pytest.raises(SafetyError):
        github[0]._url(url)

@pytest.mark.parametrize('status', [401, 403, 404, 422])
def test_permission_failures_are_not_empty_inventory(github, status):
    provider, handler = github
    handler.get_status = status
    with pytest.raises(SafetyError, match='http_'):
        provider.inventory()

def test_get_retries_transient_errors(cloud_settings):
    calls = []

    def handler(_):
        calls.append(1)
        return httpx.Response(503 if len(calls) < 3 else 200, json=[])
    provider = client(cloud_settings, handler)
    try:
        assert provider.pages('/test', 1234) == [] and len(calls) == 3
    finally:
        provider.close()

def test_reads_retry_transport_writes_do_not(cloud_settings):
    calls = []

    def handler(request):
        calls.append(request.method)
        raise httpx.ReadTimeout('synthetic', request=request)
    provider = client(cloud_settings, handler)
    try:
        with pytest.raises(SafetyError):
            provider.request('GET', '/test', 1234)
        assert len(calls) == 3
        calls.clear()
        with pytest.raises(SafetyError):
            provider.request('DELETE', '/test', 1234)
        assert len(calls) == 1
    finally:
        provider.close()

def test_long_retry_after_stops_without_hammering(cloud_settings):
    provider = client(cloud_settings, lambda _: httpx.Response(429, headers={'retry-after': '300'}))
    try:
        with pytest.raises(SafetyError, match='retry_window'):
            provider.pages('/test', 1234)
    finally:
        provider.close()

def test_short_retry_after_and_invalid_headers(cloud_settings):
    provider = client(cloud_settings, lambda _: httpx.Response(200, json=[]))
    try:
        assert provider._delay(httpx.Response(429, headers={'retry-after': '1'}), 1) == 1
        with pytest.raises(SafetyError):
            provider._delay(httpx.Response(429, headers={'retry-after': 'invalid'}), 1)
    finally:
        provider.close()

def test_ghes_uses_site_admin_token_and_excludes_secret_fields(tmp_path):
    secret = tmp_path / 'admin-secret'
    secret.write_text('synthetic-admin-credential')
    settings = Settings(environment='ghes-test', mode='ghes', enterprise='ghes-test', api_base='https://github.example/api/v3', api_version='2022-11-28', ghes_admin_token_file=str(secret), ghes_admin_token_id=99)
    calls = []
    data = [{'id': 17, 'app': {'client_id': '00000000000000000000'}, 'user': {'id': 100, 'login': 'alice'}, 'scopes': ['repo'], 'token': 'MUST-NOT-BE-RETAINED', 'hashed_token': 'MUST-NOT-BE-RETAINED'}]

    def handler(request):
        calls.append(request)
        return httpx.Response(204 if request.method == 'DELETE' else 200, json=data, headers={'x-ratelimit-remaining': '4000'})
    provider = GitHubProvider(settings, httpx.Client(transport=httpx.MockTransport(handler)))
    try:
        credential = provider.inventory()[0]
        assert credential.effect == 'delete_pat' and credential.expires_at is None
        assert 'MUST-NOT' not in credential.model_dump_json()
        provider.revoke(credential)
        assert calls[-1].url.path == '/api/v3/admin/tokens/17'
        assert all((request.headers['authorization'] == 'Bearer synthetic-admin-credential' for request in calls))
        with pytest.raises(SafetyError):
            provider._url('https://github.example/admin/tokens')
        data[0]['app']['client_id'] = 'unexpected'
        with pytest.raises(SafetyError, match='unknown_token_class'):
            provider.inventory()
    finally:
        provider.close()

def test_demo_simulates_without_github(lab):
    provider = provider_for(lab.settings)
    assert isinstance(provider, DemoProvider)
    provider.revoke(provider.inventory()[1])
    assert len(provider.inventory()) == 1
    provider.close()
    with pytest.raises(SafetyError):
        GitHubProvider(lab.settings)
