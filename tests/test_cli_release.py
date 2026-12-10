import json
import sys
from copy import deepcopy
from datetime import timedelta
import pytest
from cpatreaper.cli import main
from cpatreaper.domain import SafetyError, now
from cpatreaper.release import REQUIRED_GATES, check_release, require_release
from cpatreaper.go_live import CONDITIONS, check_go_live

def invoke(lab, monkeypatch, arguments):
    (lab.path / 'config.json').write_text(lab.settings.model_dump_json())
    monkeypatch.setattr(sys, 'argv', ['cpatreaper', '--config', str(lab.path / 'config.json'), *arguments])
    return main()

@pytest.mark.parametrize('command', ['migrate', 'target', 'scan', 'doctor'])
def test_cli_read_only_commands(lab, monkeypatch, capsys, command):
    assert invoke(lab, monkeypatch, [command]) == 0
    assert capsys.readouterr().out.startswith('{')

def test_cli_status_nonzero_before_first_scan(lab, monkeypatch):
    assert invoke(lab, monkeypatch, ['status']) == 2

def test_cli_enforce_disabled(lab, monkeypatch, capsys):
    assert invoke(lab, monkeypatch, ['scan', '--enforce']) == 1
    assert 'mutations_disabled' in capsys.readouterr().out

def test_cli_sign_and_import(lab, monkeypatch):
    output = lab.path / 'approval.json'
    assert invoke(lab, monkeypatch, ['sign', str(lab.path / 'policy.json'), '--key-id', 'cyber', '--private-key', str(lab.path / 'cyber.pem'), '--output', str(output)]) == 0
    assert json.loads(output.read_text())['key_id'] == 'cyber'
    assert invoke(lab, monkeypatch, ['policy-import', str(lab.path / 'policy.json'), '--signatures', str(lab.path / 'signatures.json')]) == 0

def test_cli_audit_and_pause(lab, monkeypatch):
    output = lab.path / 'audit.jsonl'
    assert invoke(lab, monkeypatch, ['audit-export', '--output', str(output)]) == 0
    assert output.exists()
    assert invoke(lab, monkeypatch, ['pause', '--subject', 'test']) == 0
    assert invoke(lab, monkeypatch, ['pause', '--subject', 'test', '--off']) == 0

def test_cli_baseline_and_worker(lab, monkeypatch):
    lab.update_settings(mutations_enabled=True)
    output = lab.path / 'plan.json'
    assert invoke(lab, monkeypatch, ['baseline-plan', '--requested-by', 'requester', '--ticket', 'TEST', '--dependency-evidence', 'evidence-ref', '--output', str(output)]) == 0
    signatures = lab.path / 'plan-signatures.json'
    signatures.write_text(json.dumps(lab.signatures(json.loads(output.read_text()))))
    assert invoke(lab, monkeypatch, ['baseline-submit', str(output), '--signatures', str(signatures), '--confirm-environment', lab.settings.environment]) == 0
    assert invoke(lab, monkeypatch, ['worker', '--once']) == 0
    assert json.loads((lab.path / 'credentials.json').read_text()) == []

def test_cli_demo_refuses_overwrite_and_leaks_no_key(lab, monkeypatch, capsys):
    assert invoke(lab, monkeypatch, ['demo-init', '--directory', str(lab.path)]) == 1
    output = capsys.readouterr().out
    assert 'FileExistsError' in output and 'BEGIN' not in output

def evidence(lab):
    timestamp = now()
    return {'kind': 'cpatreaper-release', 'target': lab.settings.target(), 'requested_by': 'requester', 'starts_at': (timestamp - timedelta(minutes=1)).isoformat(), 'ends_at': (timestamp + timedelta(days=1)).isoformat(), 'go_live': timestamp.isoformat(), 'migration_end': (timestamp + timedelta(days=20)).isoformat(), 'gates': {key: {'status': 'PASS', 'owner': 'Named owner', 'reviewer': 'Independent reviewer', 'evidence': 'evidence://verified/test'} for key in REQUIRED_GATES}}

def test_release_register_checks_status_and_independence(lab):
    document = evidence(lab)
    assert not check_release(document, lab.settings)
    for update in ({'status': 'PENDING'}, {'reviewer': 'Named owner'},
                   {'reviewer': '  NAMED OWNER  '}, {'evidence': 'TBD'}):
        changed = deepcopy(document)
        changed['gates']['G01'].update(update)
        assert 'G01_not_verified' in check_release(changed, lab.settings)
    assert check_release({}, lab.settings)

def cyber_evidence(lab):
    return {'kind': 'cpatreaper-cyber-risk-808', 'target': lab.settings.target(),
            'requested_by': 'requester', 'reviewed_at': now().isoformat(),
            'conditions': {key: {'status': 'PASS', 'owner': 'Named SPE owner',
                'reviewer': 'Independent Cyber reviewer',
                'evidence_refs': ['evidence://independently-reviewed/example']}
                for key in CONDITIONS}}


def test_production_gate_requires_trusted_signatures(lab):
    document = evidence(lab)
    docfile, sigfile = (lab.path / 'release.json', lab.path / 'release-signatures.json')
    docfile.write_text(json.dumps(document))
    sigfile.write_text(json.dumps(lab.signatures(document)))
    cyber_document = cyber_evidence(lab)
    cyber_file, cyber_sigfile = lab.path / 'cyber-risk.json', lab.path / 'cyber-risk-signatures.json'
    cyber_file.write_text(json.dumps(cyber_document))
    cyber_sigfile.write_text(json.dumps(lab.signatures(cyber_document)))
    settings = lab.settings.model_copy(update={'deployment': 'production',
        'release_evidence_file': str(docfile), 'release_signatures_file': str(sigfile),
        'cyber_risk_808_evidence_file': str(cyber_file),
        'cyber_risk_808_signatures_file': str(cyber_sigfile)})
    require_release(settings)
    cyber_document['conditions']['classic_pat_creation_splunk_alert']['status'] = 'BLOCKED'
    cyber_file.write_text(json.dumps(cyber_document))
    cyber_sigfile.write_text(json.dumps(lab.signatures(cyber_document)))
    with pytest.raises(SafetyError, match='cyber_risk_808_gates_not_satisfied'):
        require_release(settings)
    cyber_document['conditions']['classic_pat_creation_splunk_alert']['status'] = 'PASS'
    cyber_file.write_text(json.dumps(cyber_document))
    cyber_sigfile.write_text(json.dumps(lab.signatures(cyber_document)))
    document['gates']['G01']['status'] = 'PENDING'
    docfile.write_text(json.dumps(document))
    sigfile.write_text(json.dumps(lab.signatures(document)))
    with pytest.raises(SafetyError, match='not_satisfied'):
        require_release(settings)

def test_cli_release_fails_for_unverified_document(lab, monkeypatch):
    file = lab.path / 'release.json'
    file.write_text('{}')
    assert invoke(lab, monkeypatch, ['check-release', str(file)]) == 1


def test_unconfirmed_release_example_is_blocked(lab):
    from pathlib import Path
    import json
    from cpatreaper.release import check_release
    example = Path(__file__).resolve().parents[1] / 'config/release-gates.example.json'
    problems = check_release(json.loads(example.read_text()), lab.settings)
    assert 'release_dates_unconfirmed' in problems
    assert len([problem for problem in problems if problem.startswith('G')]) == 30


def test_cyber_go_live_evidence_rejects_missing_and_unverified(lab):
    document = cyber_evidence(lab)
    assert check_go_live(document, lab.settings) == []
    document['conditions']['rotation_90_day_capa']['status'] = 'NOT STARTED'
    assert 'rotation_90_day_capa_not_accepted' in check_go_live(document, lab.settings)
