from copy import deepcopy
from datetime import datetime, timedelta
import pytest
from pydantic import ValidationError
from cpatreaper.config import Settings
from cpatreaper.domain import BaselinePlan, Credential, ExceptionGrant, Policy, SafetyError, evaluate, instant, now

def test_approved_exact_token(lab):
    policy = Policy.model_validate(lab.policy)
    assert evaluate(lab.provider.credentials[0], policy, now(), lab.provider.credentials).action == 'keep'

@pytest.mark.parametrize('update,action,reason', [({'owner_id': 999}, 'revoke', 'exception_expired_or_missing'), ({'token_id': 999}, 'revoke', 'exception_expired_or_missing'), ({'organization': 'different'}, 'revoke', 'exception_expired_or_missing'), ({'scopes': ('repo', 'delete_repo')}, 'revoke', 'scope_not_approved'), ({'scopes': None}, 'hold', 'approved_token_metadata_unproven'), ({'expires_at': None}, 'hold', 'approved_token_metadata_unproven'), ({'expires_at': now() - timedelta(seconds=1)}, 'revoke', 'token_expired'), ({'expires_at': now() + timedelta(days=2)}, 'revoke', 'token_outlives_exception')])
def test_policy_decision_bounds(lab, update, action, reason):
    token = lab.provider.credentials[0].model_copy(update=update)
    result = evaluate(token, Policy.model_validate(lab.policy), now(), [token])
    assert (result.action, result.reason) == (action, reason)

def test_rename_cannot_transfer_approval(lab):
    token = lab.provider.credentials[0].model_copy(update={'login': 'new-login'})
    assert evaluate(token, Policy.model_validate(lab.policy), now(), [token]).action == 'keep'
    reassigned = token.model_copy(update={'owner_id': 333})
    assert evaluate(reassigned, Policy.model_validate(lab.policy), now(), [reassigned]).action == 'revoke'

@pytest.mark.parametrize('scope', ['delete_repo', 'write:packages', 'delete:packages', 'admin:enterprise', 'admin:business'])
def test_prohibited_or_unjustified_scope(lab, scope):
    grant = deepcopy(lab.policy['exceptions'][0])
    grant['scopes'].append(scope)
    with pytest.raises(ValidationError):
        ExceptionGrant.model_validate(grant)

def test_enterprise_scope_requires_separate_justification(lab):
    grant = deepcopy(lab.policy['exceptions'][0])
    grant['scopes'].append('admin:enterprise')
    grant['enterprise_justification'] = 'A separately approved enterprise requirement in change TEST-1'
    assert ExceptionGrant.model_validate(grant)

@pytest.mark.parametrize('update', [{'token_id': None}, {'user_wide': True}, {'ends_at': (now() + timedelta(days=91)).isoformat()}, {'max_tokens': 0}, {'owner_id': '100'}])
def test_exception_schema_bounds(lab, update):
    grant = {**lab.policy['exceptions'][0], **update}
    with pytest.raises(ValidationError):
        ExceptionGrant.model_validate(grant)

def test_user_wide_token_count_never_chooses_arbitrary_survivor(lab):
    document = deepcopy(lab.policy)
    document['exceptions'][0].update(token_id=None, user_wide=True, max_tokens=1)
    token = lab.provider.credentials[0]
    extra = token.model_copy(update={'token_id': 333, 'credential_id': 333})
    result = evaluate(token, Policy.model_validate(document), now(), [token, extra])
    assert result.action == 'hold' and result.reason == 'owner_token_limit_requires_selection'
    assert evaluate(token, Policy.model_validate(document), now(), [token]).action == 'keep'

def test_compromise_overrides_approved_exception(lab):
    token = lab.provider.credentials[0]
    policy = Policy.model_validate(lab.policy)
    assert evaluate(token, policy, now(), [token], compromised=True).action == 'revoke'
    assert evaluate(token, policy, now(), [token], compromised=True, protected=True).action == 'hold'

def test_baseline_ignores_ordinary_exceptions_but_reports_protection(lab):
    token = lab.provider.credentials[0]
    policy = Policy.model_validate(lab.policy)
    assert evaluate(token, policy, now(), [token], baseline=True).action == 'revoke'
    assert evaluate(token, policy, now(), [token], baseline=True, protected=True).action == 'hold'
    assert evaluate(lab.provider.credentials[1], policy, now(), lab.provider.credentials, protected=True).action == 'hold'

def test_expired_exact_grant_does_not_fall_back_to_owner_grant(lab):
    document = deepcopy(lab.policy)
    broad = {**document['exceptions'][0], 'id': 'broad', 'token_id': None, 'user_wide': True}
    document['exceptions'].append(broad)
    document['exceptions'][0]['ends_at'] = (now() - timedelta(seconds=1)).isoformat()
    document['exceptions'][0]['starts_at'] = (now() - timedelta(seconds=30)).isoformat()
    token = lab.provider.credentials[0]
    assert evaluate(token, Policy.model_validate(document), now(), [token]).action == 'revoke'

@pytest.mark.parametrize('mutate', ['no_dates', 'bad_end', 'over_cutoff', 'duplicate', 'too_long', 'outside'])
def test_policy_validation(lab, mutate):
    document = deepcopy(lab.policy)
    if mutate == 'no_dates':
        document['migration_go_live'] = None
    elif mutate == 'bad_end':
        document['migration_end'] = (now() - timedelta(days=3)).isoformat()
    elif mutate == 'over_cutoff':
        document['migration_end'] = (now() + timedelta(hours=1)).isoformat()
    elif mutate == 'duplicate':
        document['exceptions'].append(deepcopy(document['exceptions'][0]))
    elif mutate == 'too_long':
        document['ends_at'] = (now() + timedelta(days=91)).isoformat()
    else:
        document['exceptions'][0]['starts_at'] = (now() - timedelta(days=1)).isoformat()
    with pytest.raises(ValidationError):
        Policy.model_validate(document)

def test_policy_target_and_expiry(lab):
    policy = Policy.model_validate(lab.policy)
    with pytest.raises(SafetyError, match='target'):
        policy.validate_target('wrong', now())
    with pytest.raises(SafetyError, match='not_current'):
        policy.validate_target(lab.settings.target(), now() + timedelta(days=2))

def test_naive_timestamps_rejected():
    with pytest.raises(ValueError, match='timezone'):
        instant(datetime(2026, 12, 5))

@pytest.mark.parametrize('url', ['http://api.github.com', 'https://u:p@api.github.com', 'https://api.github.com?x=1', 'https://api.github.com/#f'])
def test_https_config_only(url):
    with pytest.raises(ValidationError):
        Settings(environment='test', enterprise='test', api_base=url)

def test_demo_forbidden_in_production(lab):
    with pytest.raises(ValidationError):
        Settings.model_validate({**lab.settings.model_dump(), 'deployment': 'production'})

def test_ghes_requires_protected_admin_id():
    with pytest.raises(ValidationError):
        Settings(environment='test', enterprise='test', mode='ghes', api_base='https://github.example/api/v3')

def test_baseline_rejects_unbounded_lifetime(lab):
    with pytest.raises(ValidationError):
        BaselinePlan(target=lab.settings.target(), requested_by='requester', policy_digest='a' * 64, created_at=now(), expires_at=now() + timedelta(hours=1), change_ticket='TEST', dependency_evidence='TEST', credentials=tuple(lab.provider.credentials))

def test_credential_is_strict_and_normalizes_scopes(lab):
    data = lab.provider.credentials[0].model_dump()
    data['scopes'] = ('repo', 'repo', 'read:org')
    assert Credential.model_validate(data).scopes == ('read:org', 'repo')
    with pytest.raises(ValidationError):
        Credential.model_validate({**data, 'token': 'must-not-retain'})
