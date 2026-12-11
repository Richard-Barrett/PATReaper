from copy import deepcopy
import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from sqlalchemy import update
from cpatreaper import schema as s
from cpatreaper.domain import SafetyError, now
from cpatreaper.security import Authenticator, secret_file, sign, verify
from cpatreaper.store import Store

def test_dual_signed_policy_imported(lab):
    policy, sha = lab.store.policy()
    assert policy.version == 1 and len(sha) == 64
    assert lab.store.import_policy(lab.policy, lab.signatures(lab.policy)) == sha

@pytest.mark.parametrize('alteration', ['content', 'signature', 'single', 'duplicate', 'requester', 'unknown', 'schema'])
def test_bad_approvals_rejected(lab, alteration):
    doc = deepcopy(lab.policy)
    signatures = lab.signatures(doc)
    if alteration == 'content':
        doc['exceptions'] = []
    elif alteration == 'signature':
        signatures[0]['signature'] = 'A' * 88
    elif alteration == 'single':
        signatures = signatures[:1]
    elif alteration == 'duplicate':
        signatures = [signatures[0], signatures[0]]
    elif alteration == 'requester':
        doc['requested_by'] = 'lab-cyber'
        signatures = lab.signatures(doc)
    elif alteration == 'unknown':
        signatures[0]['key_id'] = 'outsider'
    else:
        signatures[0]['extra'] = 'invalid'
    with pytest.raises(SafetyError):
        verify(doc, signatures, lab.settings)

def test_same_key_cannot_impersonate_two_approvers(lab):
    approvers = dict(lab.settings.trusted_approvers)
    approvers['platform'] = approvers['platform'].model_copy(update={'public_key_file': str(lab.path / 'cyber.pub')})
    settings = lab.settings.model_copy(update={'trusted_approvers': approvers})
    signatures = [sign(lab.policy, role, str(lab.path / 'cyber.pem')) for role in ('cyber', 'platform')]
    with pytest.raises(SafetyError, match='independent_approval_keys'):
        verify(lab.policy, signatures, settings)

def test_same_subject_with_distinct_keys_rejected(lab):
    approvers = dict(lab.settings.trusted_approvers)
    approvers['platform'] = approvers['platform'].model_copy(update={'subject': 'lab-cyber'})
    settings = lab.settings.model_copy(update={'trusted_approvers': approvers})
    with pytest.raises(SafetyError, match='independent_approvers'):
        verify(lab.policy, lab.signatures(lab.policy), settings)

@pytest.mark.parametrize('duplicate', ['same_subject', 'requester'])
def test_dual_approval_refuses_case_and_whitespace_identity_aliases(lab, duplicate):
    document = deepcopy(lab.policy)
    approvers = dict(lab.settings.trusted_approvers)
    if duplicate == 'same_subject':
        approvers['platform'] = approvers['platform'].model_copy(
            update={'subject': '  LAB-CYBER  '})
    else:
        document['requested_by'] = '  LAB-CYBER  '
    settings = lab.settings.model_copy(update={'trusted_approvers': approvers})
    with pytest.raises(SafetyError, match='independent_approvers_required'):
        verify(document, lab.signatures(document), settings)


def test_policy_versions_are_monotonic(lab):
    doc = deepcopy(lab.policy)
    doc['version'] = 2
    lab.store.import_policy(doc, lab.signatures(doc))
    with pytest.raises(SafetyError, match='version_must_increase'):
        lab.store.import_policy(lab.policy, lab.signatures(lab.policy))

def test_policy_db_tampering_fails_closed(lab):
    with lab.store.transaction() as tx:
        tx.execute(update(s.policies).values(document={'tampered': True}))
    with pytest.raises(SafetyError, match='integrity'):
        lab.store.policy()

def test_missing_policy_is_not_empty_allowlist(lab):
    from sqlalchemy import delete
    with lab.store.transaction() as tx:
        tx.execute(delete(s.policies))
    with pytest.raises(SafetyError, match='no_approved_policy'):
        lab.store.policy()

def test_audit_chain_and_export(lab):
    with lab.store.transaction() as tx:
        lab.store.audit(tx, 'test', {'safe': True})
    output = lab.path / 'audit.jsonl'
    lab.store.export_jsonl(output)
    assert len(output.read_text().splitlines()) == 2
    with lab.store.transaction() as tx:
        tx.execute(update(s.events).where(s.events.c.seq == 1).values(document={'edited': True}))
    with pytest.raises(SafetyError, match='audit_chain_invalid'):
        lab.store.audit_export()

def test_sqlite_lock_blocks_another_writer(lab):
    with lab.store.lock('control'):
        with pytest.raises(SafetyError, match='holds_lock'), lab.store.lock('control'):
            pass

def test_job_deduplication_and_crash_recovery(lab):
    a = lab.store.enqueue('scan', {'enforce': False}, 'a' * 64)
    assert lab.store.enqueue('scan', {'enforce': False}, 'a' * 64) == a
    assert lab.store.claim_job()['id'] == a
    lab.store.recover_jobs()
    assert lab.store.claim_job()['id'] == a
    lab.store.finish_job(a, 'completed', {'status': 'complete'})
    assert lab.store.claim_job() is None
    b = lab.store.enqueue('baseline', {})
    lab.store.claim_job()
    lab.store.recover_jobs()
    assert next((row for row in lab.store.recent('jobs') if row['id'] == b))['state'] == 'failed'

def test_state_and_target_isolation(lab):
    lab.store.set_state('paused', True, 'test')
    assert lab.store.get_state('paused') is True
    lab.store.set_state('paused', False, 'test')
    assert lab.store.get_state('paused') is False
    different = lab.settings.model_copy(update={'enterprise': 'another'})
    store = Store(different)
    try:
        with pytest.raises(SafetyError, match='target'):
            store.check_target()
        with pytest.raises(SafetyError, match='other_target'):
            store.migrate()
    finally:
        store.close()

def test_no_secret_material_in_audit(lab):
    with pytest.raises(SafetyError, match='secret_material'), lab.store.transaction() as tx:
        lab.store.audit(tx, 'unsafe', {'token': 'ghp_' + 'SYNTHETIC' * 5})
    assert len(lab.store.audit_export()) == 1

def test_secret_file_errors(tmp_path):
    with pytest.raises(SafetyError):
        secret_file(None)
    with pytest.raises(SafetyError):
        secret_file(str(tmp_path / 'missing'))
    empty = tmp_path / 'empty'
    empty.write_text('')
    with pytest.raises(SafetyError):
        secret_file(str(empty))

def test_lab_key_has_no_cyber_role(lab):
    authenticator = Authenticator(lab.settings)
    key = (lab.path / 'api-key').read_text()
    subject, roles = authenticator.authenticate('Bearer ' + key)
    assert subject == 'local-lab-operator' and 'cyber' not in roles
    for value in ('', 'Basic wrong', 'Bearer wrong', 'Bearer ' + 'X' * 17000):
        with pytest.raises(SafetyError):
            authenticator.authenticate(value)

def test_oidc_verifies_claims_and_never_trusts_token_roles_without_signature(lab, rsa_key):
    settings = lab.settings.model_copy(update={'dev_api_key_file': None, 'oidc_issuer': 'https://id.example', 'oidc_audience': 'cpatreaper', 'oidc_jwks_url': 'https://id.example/jwks'})
    authentication = Authenticator(settings)

    class Keys:

        def get_signing_key_from_jwt(self, _):
            return type('Key', (), {'key': rsa_key.public_key()})()
    authentication.jwks = Keys()
    timestamp = int(now().timestamp())
    claims = {'sub': 'alice', 'iss': 'https://id.example', 'aud': 'cpatreaper', 'iat': timestamp, 'nbf': timestamp, 'exp': timestamp + 300, 'roles': ['cyber']}
    token = jwt.encode(claims, rsa_key, algorithm='RS256')
    assert authentication.authenticate('Bearer ' + token) == ('alice', {'viewer', 'cyber'})
    for change in ({'aud': 'wrong'}, {'iss': 'https://evil.example'}, {'exp': timestamp - 60}, {'roles': 'cyber'}):
        with pytest.raises(SafetyError):
            authentication.authenticate('Bearer ' + jwt.encode({**claims, **change}, rsa_key, algorithm='RS256'))
    unsigned = jwt.encode(claims, key='', algorithm='none')
    with pytest.raises(SafetyError):
        authentication.authenticate('Bearer ' + unsigned)

def test_rsa_key_not_accepted_for_approvals(lab, rsa_key):
    path = lab.path / 'rsa.pem'
    path.write_bytes(rsa_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    with pytest.raises(SafetyError, match='ed25519'):
        sign(lab.policy, 'rsa', str(path))

def test_listing_is_bounded(lab):
    for name, limit in (('policies', 10), ('runs', 1000), ('events', 0)):
        with pytest.raises(SafetyError):
            lab.store.recent(name, limit)
