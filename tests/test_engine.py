from copy import deepcopy
from datetime import timedelta
import pytest
from sqlalchemy import insert, update
from cpatreaper import schema as s
from cpatreaper.domain import SafetyError, now
from cpatreaper.engine import baseline_plan, scan, submit_baseline
from cpatreaper.worker import process_job, tick

def enable(lab):
    lab.update_settings(mutations_enabled=True)

def test_dry_run_has_no_mutations(lab):
    result = scan(lab.settings, lab.store, lab.provider)
    assert result['candidate_count'] == 1 and result['mutations'] == 0 and (not lab.provider.calls)
    assert lab.store.status()['ready'] is True
    assert lab.store.status()['enforcement_healthy'] is False

def test_only_unauthorized_token_is_removed(lab):
    enable(lab)
    result = scan(lab.settings, lab.store, lab.provider, enforce=True)
    assert result['status'] == 'complete' and lab.provider.calls == [2002]
    assert lab.provider.credentials[0].token_id == 1001
    assert lab.store.recent('actions')[0]['state'] == 'confirmed_absent'
    assert lab.store.status()['enforcement_healthy'] is True

def test_repeat_scan_idempotent(lab):
    enable(lab)
    scan(lab.settings, lab.store, lab.provider, enforce=True)
    result = scan(lab.settings, lab.store, lab.provider, enforce=True)
    assert result['mutations'] == 0 and lab.provider.calls == [2002]

def test_explicit_enablement_required(lab):
    with pytest.raises(SafetyError, match='mutations_disabled'):
        scan(lab.settings, lab.store, lab.provider, enforce=True)
    assert lab.provider.calls == []

def test_pause_stops_enforcement(lab):
    enable(lab)
    lab.store.set_state('paused', True, 'test')
    with pytest.raises(SafetyError, match='paused'):
        scan(lab.settings, lab.store, lab.provider, enforce=True)
    assert not lab.provider.calls and (not lab.store.status()['ready'])

def test_incomplete_inventory_never_becomes_empty_success(lab):
    enable(lab)
    lab.provider.fail_inventory = True
    with pytest.raises(SafetyError):
        scan(lab.settings, lab.store, lab.provider, enforce=True)
    assert not lab.provider.calls and lab.store.status()['last_run_status'] == 'failed'

@pytest.mark.parametrize('cap', ['count', 'fraction'])
def test_blast_radius_gate_before_first_delete(lab, cap):
    enable(lab)
    if cap == 'count':
        extra = lab.provider.credentials[1].model_copy(update={'credential_id': 2003, 'token_id': 2003})
        lab.provider.credentials.append(extra)
        lab.update_settings(max_revocations=1)
    else:
        lab.update_settings(max_revocation_fraction=0.1)
    with pytest.raises(SafetyError, match='budget_exceeded'):
        scan(lab.settings, lab.store, lab.provider, enforce=True)
    assert not lab.provider.calls

def test_unknown_write_outcome_is_not_success(lab):
    enable(lab)
    lab.provider.fail_revoke = True
    with pytest.raises(SafetyError):
        scan(lab.settings, lab.store, lab.provider, enforce=True)
    assert lab.store.recent('actions')[0]['state'] == 'uncertain'
    assert not lab.store.status()['enforcement_healthy']
    lab.provider.fail_revoke = False
    result = scan(lab.settings, lab.store, lab.provider, enforce=True)
    assert result['status'] == 'verification_pending'
    assert result['unresolved_retained'] == 1
    assert result['mutations'] == 0
    assert lab.provider.calls == [2002]  # An uncertain destructive action is NEVER replayed.
    assert lab.store.recent('actions')[0]['state'] == 'uncertain'
    assert not lab.store.status()['enforcement_healthy']

@pytest.mark.parametrize('state', ['dispatching', 'uncertain', 'verification_pending'])
def test_unresolved_action_is_not_redispatched_while_still_visible(lab, state):
    enable(lab)
    lab.provider.remove_on_revoke = False
    first = scan(lab.settings, lab.store, lab.provider, enforce=True)
    assert first['status'] == 'verification_pending'
    action = lab.store.recent('actions')[0]
    lab.store.action_state(action['id'], state)
    follow_up = scan(lab.settings, lab.store, lab.provider, enforce=True)
    assert follow_up['status'] == 'verification_pending'
    assert follow_up['mutations'] == 0
    assert follow_up['unresolved_retained'] == 1
    assert lab.provider.calls == [2002]
    assert lab.store.recent('actions')[0]['state'] == state


def test_unresolved_action_reconciles_when_fresh_inventory_proves_absence(lab):
    enable(lab)
    lab.provider.fail_revoke = True
    with pytest.raises(SafetyError):
        scan(lab.settings, lab.store, lab.provider, enforce=True)
    assert lab.store.recent('actions')[0]['state'] == 'uncertain'
    lab.provider.credentials = lab.provider.credentials[:1]
    lab.provider.fail_revoke = False
    result = scan(lab.settings, lab.store, lab.provider, enforce=True)
    assert result['mutations'] == 0
    assert result['status'] == 'complete'
    assert lab.store.recent('actions')[0]['state'] == 'confirmed_absent'
    assert lab.provider.calls == [2002]


def test_remote_success_then_crash_reconciles_absence(lab):
    enable(lab)
    lab.provider.fail_revoke = True
    with pytest.raises(SafetyError):
        scan(lab.settings, lab.store, lab.provider, enforce=True)
    lab.provider.credentials = lab.provider.credentials[:1]
    lab.provider.fail_revoke = False
    result = scan(lab.settings, lab.store, lab.provider, enforce=True)
    assert result['mutations'] == 0
    assert lab.store.recent('actions')[0]['state'] == 'confirmed_absent'

def test_provider_response_without_absence_is_pending(lab):
    enable(lab)
    lab.provider.remove_on_revoke = False
    result = scan(lab.settings, lab.store, lab.provider, enforce=True)
    assert result['status'] == 'verification_pending'
    assert not lab.store.status()['enforcement_healthy']

def test_hold_never_counts_as_compliant(lab):
    enable(lab)
    lab.provider.credentials[0] = lab.provider.credentials[0].model_copy(update={'expires_at': None})
    result = scan(lab.settings, lab.store, lab.provider, enforce=True)
    assert result['status'] == 'degraded' and result['hold_count'] == 1
    assert not lab.store.status()['ready']

def test_protected_token_visible_hold(lab):
    lab.update_settings(mutations_enabled=True, protected_token_ids=(2002,))
    result = scan(lab.settings, lab.store, lab.provider, enforce=True)
    assert result['hold_count'] == 1 and (not lab.provider.calls)

def test_compromise_overrides_approved_token(lab):
    enable(lab)
    with lab.store.transaction() as tx:
        tx.execute(insert(s.findings).values(id='finding-1', owner_id=100, token_id=1001, target=lab.settings.target(), source='test', received_at=now().isoformat()))
    result = scan(lab.settings, lab.store, lab.provider, enforce=True)
    assert result['mutations'] == 2 and (not lab.provider.credentials)

def plan(lab):
    return baseline_plan(lab.settings, lab.store, lab.provider, 'requester', 'CHANGE-1', 'evidence://dependencies')

def test_baseline_preserves_no_ordinary_exception(lab):
    enable(lab)
    document = plan(lab)
    result = scan(lab.settings, lab.store, lab.provider, enforce=True, baseline=document, signatures=lab.signatures(document))
    assert result['mutations'] == 2 and (not lab.provider.credentials)
    assert lab.store.status()['enforcement_healthy'] is False

def test_baseline_dual_signature_and_inventory_binding(lab):
    enable(lab)
    document = plan(lab)
    with pytest.raises(SafetyError):
        scan(lab.settings, lab.store, lab.provider, True, document, lab.signatures(document)[:1])
    lab.provider.credentials[0] = lab.provider.credentials[0].model_copy(update={'scopes': ('repo', 'admin:org')})
    with pytest.raises(SafetyError, match='inventory_changed'):
        scan(lab.settings, lab.store, lab.provider, True, document, lab.signatures(document))
    assert not lab.provider.calls

def test_baseline_rejects_expired_plan_and_changed_policy(lab):
    enable(lab)
    document = plan(lab)
    document['created_at'] = (now() - timedelta(hours=1)).isoformat()
    document['expires_at'] = (now() - timedelta(minutes=50)).isoformat()
    with pytest.raises(SafetyError, match='expired'):
        scan(lab.settings, lab.store, lab.provider, True, document, lab.signatures(document))
    document = plan(lab)
    newer = deepcopy(lab.policy)
    newer['version'] = 2
    lab.store.import_policy(newer, lab.signatures(newer))
    with pytest.raises(SafetyError, match='binding_changed'):
        scan(lab.settings, lab.store, lab.provider, True, document, lab.signatures(document))

def test_baseline_submission_is_durable_deduplicated_and_confirmation_bound(lab):
    enable(lab)
    document = plan(lab)
    signatures = lab.signatures(document)
    with pytest.raises(SafetyError, match='confirmation'):
        submit_baseline(lab.settings, lab.store, document, signatures, 'wrong')
    job = submit_baseline(lab.settings, lab.store, document, signatures, lab.settings.environment)
    assert submit_baseline(lab.settings, lab.store, document, signatures, lab.settings.environment) == job
    assert not lab.provider.calls
    result = process_job(lab.settings, lab.store, lab.provider)
    assert result['status'] == 'complete' and len(lab.provider.calls) == 2
    assert process_job(lab.settings, lab.store, lab.provider) is None

def test_worker_records_failure_and_schedule_deduplication(lab):
    lab.provider.fail_inventory = True
    result = tick(lab.settings, lab.store, lab.provider)
    assert result['status'] == 'failed'
    assert tick(lab.settings, lab.store, lab.provider) is None
    assert len(lab.store.recent('jobs')) == 1
    lab.store.enqueue('invalid', {})
    assert process_job(lab.settings, lab.store, lab.provider)['error'] == 'unknown_job_kind'

def test_expired_policy_blocks_all_actions(lab):
    enable(lab)
    doc = deepcopy(lab.policy)
    doc['starts_at'] = (now() - timedelta(days=2)).isoformat()
    doc['ends_at'] = (now() - timedelta(days=1)).isoformat()
    doc['exceptions'] = []
    from cpatreaper.domain import digest
    with lab.store.transaction() as tx:
        tx.execute(update(s.policies).values(document=doc, signatures=lab.signatures(doc), digest=digest(doc)))
    with pytest.raises(SafetyError, match='not_current'):
        scan(lab.settings, lab.store, lab.provider, True)
    assert not lab.provider.calls
