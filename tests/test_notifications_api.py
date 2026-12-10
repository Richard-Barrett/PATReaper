import hashlib
import hmac
import json
from datetime import timedelta
import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select, update
from cpatreaper import schema as s
from cpatreaper.api import create_app
from cpatreaper.config import Destination
from cpatreaper.domain import SafetyError, canonical, now
from cpatreaper.engine import scan
from cpatreaper.notifications import deliver

def configure_delivery(lab, kind='signed_webhook', attempts=3):
    path = lab.path / 'delivery-key'
    path.write_text('synthetic-key-' + 'x' * 40)
    destination = Destination(name='test', kind=kind, url='https://relay.example/events', secret_file=str(path))
    lab.update_settings(destinations=(destination,), notification_max_attempts=attempts)
    with lab.store.transaction() as tx:
        identifier = lab.store.audit(tx, 'action_test', {'token_id': 1001, 'effect': 'simulation'})
    return (identifier, path.read_bytes())

def test_signed_delivery_and_deduplication_id(lab):
    identifier, key = configure_delivery(lab)
    seen = []

    def handler(request):
        seen.append(request)
        timestamp = request.headers['x-cpatreaper-timestamp']
        expected = hmac.new(key, timestamp.encode() + b'.' + request.content, hashlib.sha256).hexdigest()
        assert request.headers['x-cpatreaper-signature'] == 'sha256=' + expected
        assert request.headers['x-cpatreaper-event-id'] == identifier
        return httpx.Response(202)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert deliver(lab.settings, lab.store, client) == {'delivered': 1, 'failed': 0}
        assert deliver(lab.settings, lab.store, client) == {'delivered': 0, 'failed': 0}
    assert len(seen) == 1

def test_retry_and_dead_letter_do_not_lose_event(lab):
    identifier, _ = configure_delivery(lab, attempts=2)
    seen = []

    def handler(request):
        seen.append(request.headers['x-cpatreaper-event-id'])
        return httpx.Response(503, text='sensitive-response-must-not-be-logged')
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert deliver(lab.settings, lab.store, client)['failed'] == 1
        with lab.store.transaction() as tx:
            tx.execute(update(s.outbox).values(available_at=(now() - timedelta(seconds=1)).isoformat()))
        assert deliver(lab.settings, lab.store, client)['failed'] == 1
    assert seen == [identifier, identifier]
    with lab.store.engine.connect() as tx:
        row = tx.execute(select(s.outbox)).mappings().one()
        assert row['state'] == 'dead' and row['last_error'] == 'delivery_http_503'
    assert lab.store.status()['dead_notifications'] == 1
    lab.update_settings(mutations_enabled=True)
    with pytest.raises(SafetyError, match='delivery_not_healthy'):
        scan(lab.settings, lab.store, lab.provider, enforce=True)

@pytest.mark.parametrize('response,success', [(200, False), (202, False), (302, False)])
def test_splunk_requires_success_code_and_no_redirect(lab, response, success):
    configure_delivery(lab, 'splunk_hec')

    def handler(request):
        assert request.headers['authorization'].startswith('Splunk ')
        assert json.loads(request.content)['source'] == 'cpatreaper'
        return httpx.Response(response, json={'code': 6})
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert deliver(lab.settings, lab.store, client)['delivered'] == int(success)

def test_splunk_acceptance(lab):
    configure_delivery(lab, 'splunk_hec')
    with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(200, json={'code': 0}))) as client:
        assert deliver(lab.settings, lab.store, client)['delivered'] == 1

def test_removed_destination_is_visible_failure(lab):
    configure_delivery(lab)
    lab.update_settings(destinations=())
    with httpx.Client(transport=httpx.MockTransport(lambda _: httpx.Response(200))) as client:
        assert deliver(lab.settings, lab.store, client)['failed'] == 1

def test_network_delivery_error_durable(lab):
    configure_delivery(lab)

    def handler(request):
        raise httpx.ReadTimeout('not-logged', request=request)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert deliver(lab.settings, lab.store, client)['failed'] == 1

@pytest.fixture
def api(lab):
    app = create_app(lab.settings)
    with TestClient(app, raise_server_exceptions=False) as client:
        yield (client, app)

def auth(lab):
    return {'Authorization': 'Bearer ' + (lab.path / 'api-key').read_text()}

def github_headers(lab, body, identifier='delivery-1', event='installation'):
    key = (lab.path / 'webhook-secret').read_bytes()
    return {'X-Hub-Signature-256': 'sha256=' + hmac.new(key, body, hashlib.sha256).hexdigest(), 'X-GitHub-Delivery': identifier, 'X-GitHub-Event': event, 'Content-Type': 'application/json'}

def test_health_and_authentication_boundaries(lab, api):
    client, _ = api
    assert client.get('/').status_code == 200
    assert client.get('/healthz').json()['alive']
    assert client.get('/readyz').status_code == 503
    assert client.get('/v1/status').status_code == 401
    assert client.get('/v1/status', headers=auth(lab)).status_code == 200
    assert client.get('/v1/openapi', headers=auth(lab)).status_code == 200
    assert client.get('/v1/runs', headers=auth(lab)).json() == []
    assert client.get('/v1/policies', headers=auth(lab)).status_code == 409
    assert 'api-key' not in client.get('/metrics').text
    scan(lab.settings, lab.store, lab.provider)
    ready = client.get('/readyz')
    assert ready.status_code == 200 and ready.json()['enforcement_healthy'] is False

def test_api_scan_enqueues_instead_of_running_network_work(lab, api):
    client, _ = api
    response = client.post('/v1/scans', headers=auth(lab), json={'enforce': False})
    assert response.status_code == 202 and response.json()['status'] == 'queued'
    assert lab.store.recent('jobs')[0]['state'] == 'queued'
    assert client.post('/v1/scans', headers=auth(lab), json={'enforce': True}).status_code == 409
    assert not lab.provider.calls

def test_operator_cannot_import_policy_or_unpause(lab, api):
    client, _ = api
    policy = {'document': lab.policy, 'signatures': lab.signatures(lab.policy)}
    assert client.post('/v1/policies', headers=auth(lab), json=policy).status_code == 403
    assert client.post('/v1/control', headers=auth(lab), json={'paused': True}).status_code == 200
    assert client.post('/v1/control', headers=auth(lab), json={'paused': False}).status_code == 403

def test_cyber_can_import_signed_policy_not_single_approval(lab, api):
    client, app = api
    app.state.authentication.authenticate = lambda _: ('corporate-cyber', {'cyber', 'viewer'})
    doc = {**lab.policy, 'version': 2}
    payload = {'document': doc, 'signatures': lab.signatures(doc)}
    assert client.post('/v1/policies', headers=auth(lab), json=payload).status_code == 201
    payload['signatures'] = payload['signatures'][:1]
    assert client.post('/v1/policies', headers=auth(lab), json=payload).status_code == 409
    assert client.post('/v1/control', headers=auth(lab), json={'paused': False}).status_code == 200

def test_validation_error_does_not_echo_sensitive_payload(lab, api):
    client, _ = api
    response = client.post('/v1/scans', headers=auth(lab), json={'unknown': 'PRIVATE-SENTINEL'})
    assert response.status_code == 422 and 'PRIVATE-SENTINEL' not in response.text

def test_webhook_signature_deduplication_and_scope(lab, api):
    client, _ = api
    body = canonical({'action': 'created', 'installation': {'id': 999999}})
    bad = client.post('/hooks/github', content=body, headers={'X-GitHub-Delivery': 'x'})
    assert bad.status_code == 409
    headers = github_headers(lab, body)
    accepted = client.post('/hooks/github', content=body, headers=headers)
    assert accepted.status_code == 202 and (not accepted.json()['trusted_installation'])
    assert client.post('/hooks/github', content=body, headers=headers).json()['status'] == 'duplicate'
    changed = canonical({'action': 'deleted', 'installation': {'id': 999999}})
    assert client.post('/hooks/github', content=changed, headers=github_headers(lab, changed)).status_code == 409
    assert lab.store.recent('jobs') == []

def test_ping_and_unknown_events(lab, api):
    client, _ = api
    body = canonical({'zen': 'test'})
    assert client.post('/hooks/github', content=body, headers=github_headers(lab, body, event='ping')).status_code == 202
    assert client.post('/hooks/github', content=body, headers=github_headers(lab, body, 'd-2', 'push')).json()['status'] == 'ignored_event'
    headers = github_headers(lab, body, identifier='invalid/identifier')
    assert client.post('/hooks/github', content=body, headers=headers).status_code == 400

def test_security_finding_is_signed_time_bounded_and_deduplicated(lab, api):
    client, _ = api
    body = canonical({'id': 'finding-1', 'source': 'wiz-relay', 'owner_id': 100, 'token_id': 1001, 'target': lab.settings.target(), 'classification': 'confirmed_compromise'})
    timestamp = str(int(now().timestamp()))
    signature = 'sha256=' + hmac.new((lab.path / 'finding-secret').read_bytes(), timestamp.encode() + b'.' + body, hashlib.sha256).hexdigest()
    headers = {'X-CPATReaper-Timestamp': timestamp, 'X-CPATReaper-Signature': signature}
    assert client.post('/hooks/security-findings', content=body, headers=headers).json()['status'] == 'accepted'
    assert client.post('/hooks/security-findings', content=body, headers=headers).json()['status'] == 'duplicate'
    with lab.store.engine.connect() as tx:
        assert len(tx.execute(select(s.findings)).all()) == 1
    assert lab.store.recent('jobs')[0]['kind'] == 'scan'
    headers['X-CPATReaper-Timestamp'] = '1'
    assert client.post('/hooks/security-findings', content=body, headers=headers).status_code == 400

def test_body_limit(lab, api):
    client, _ = api
    response = client.post('/hooks/github', content=b'x' * (2 * 1024 * 1024 + 1), headers=auth(lab))
    assert response.status_code == 413


def test_short_notification_hmac_never_sent(lab):
    configure_delivery(lab)
    (lab.path / 'delivery-key').write_text('short')
    sent = []
    def handler(request):
        sent.append(request)
        return httpx.Response(200)
    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        assert deliver(lab.settings, lab.store, client)['failed'] == 1
    assert sent == []


def test_unexpected_exception_cannot_echo_or_reraise_sensitive_body(lab, monkeypatch):
    app = create_app(lab.settings)
    def fail():
        raise ValueError('synthetic-sensitive-payload-never-log-this')
    monkeypatch.setattr(app.state.store, 'status', fail)
    with TestClient(app, raise_server_exceptions=True) as client:
        response = client.get('/v1/status', headers=auth(lab))
    assert response.status_code == 500
    assert response.json() == {'error': 'internal_error_see_control_health'}
    assert 'sensitive' not in response.text


def test_rotation_api_requires_independent_cyber_review(lab, api):
    client, app = api
    t = now()
    document = {"id": "provisioning-rotation-001",
        "token_reference": "approved-reference:iamSCIM001", "token_type": "scim",
        "purpose": "provisioning", "owner_subject": "iam-provisioning-owner",
        "change_ticket": "CHG-ROT-2026", "issued_at": (t - timedelta(days=80)).isoformat(),
        "due_at": (t + timedelta(days=10)).isoformat()}
    assert client.post('/v1/rotations', json=document).status_code == 401
    assert client.post('/v1/rotations', headers=auth(lab), json=document).status_code == 201
    assert len(client.get('/v1/rotations', headers=auth(lab)).json()) == 1
    assert client.post('/v1/rotations/provisioning-rotation-001/evidence',
        headers=auth(lab), json={'evidence': 'CHG-ROT-2026-verified-replacement'}).status_code == 200
    assert client.post('/v1/rotations/provisioning-rotation-001/verify',
        headers=auth(lab)).status_code == 403
    app.state.authentication.authenticate = lambda _: ('cyber-independent', {'cyber', 'viewer'})
    assert client.post('/v1/rotations/provisioning-rotation-001/verify',
        headers=auth(lab)).json()['status'] == 'verified'
    assert client.get('/v1/status', headers=auth(lab)).json()['rotation_overdue_count'] == 0


def test_metrics_separately_track_worker_and_schedule(lab, api):
    client, _ = api
    first = client.get('/metrics').text
    assert 'cpatreaper_worker_healthy 0' in first
    assert 'cpatreaper_enforcement_overdue 1' in first
    lab.store.heartbeat_worker()
    second = client.get('/metrics').text
    assert 'cpatreaper_worker_healthy 1' in second
    assert 'cpatreaper_scan_interval_seconds ' in second
