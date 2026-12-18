"""Offline contracts for distribution, pre-commit and CI configuration."""
import ast
from pathlib import Path
import re
import subprocess
import sys
import yaml
ROOT = Path(__file__).resolve().parents[1]

def test_every_external_action_is_immutable():
    for file in (ROOT / '.github/workflows').glob('*.yml'):
        text = file.read_text()
        assert 'pull_request_target:' not in text
        for action in re.findall('^\\s*(?:- )?uses:\\s*([^\\s#]+)', text, re.M):
            assert action.startswith('./') or re.fullmatch('[\\w./-]+@[a-f0-9]{40}', action)
        assert 'persist-credentials: false' in text

def test_precommit_and_prepush_have_enforced_hooks():
    config = yaml.safe_load((ROOT / '.pre-commit-config.yaml').read_text())
    assert set(config['default_install_hook_types']) == {'pre-commit', 'pre-push'}
    hooks = {hook['id'] for repository in config['repos'] for hook in repository['hooks']}
    assert {'repository-safety', 'cyber-risk-808', 'ruff', 'core-typecheck', 'safety-tests', 'bandit'} <= hooks

def test_live_probe_never_invokes_mutation():
    tree = ast.parse((ROOT / 'scripts/enterprise_smoke.py').read_text())
    attributes = {node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)}
    assert 'inventory' in attributes
    assert not attributes & {'revoke', 'submit_baseline'}
    assert 'document["mutations_enabled"] = False' in (ROOT / 'scripts/enterprise_smoke.py').read_text()

def test_postgres_job_cannot_silently_skip():
    workflow = yaml.safe_load((ROOT / '.github/workflows/ci.yml').read_text())
    assert workflow['jobs']['postgres']['env']['PATREAPER_REQUIRE_POSTGRES_TESTS'] == '1'
    assert 'postgres' in workflow['jobs']['required']['needs']
    assert 'security' in workflow['jobs']['required']['needs']
    assert workflow['permissions'] == {'contents': 'read'}

def test_publisher_never_uses_public_or_force_push():
    source = (ROOT / 'scripts/publish_repository.py').read_text()
    tree = ast.parse(source)
    strings = [item.value for item in ast.walk(tree) if isinstance(item, ast.Constant) and isinstance(item.value, str)]
    assert '--private' in strings
    assert not {'--public', '--force', '-f'} & set(strings)

def test_release_requires_full_ci_and_review_environment():
    release = yaml.safe_load((ROOT / '.github/workflows/release.yml').read_text())
    assert release['jobs']['validate']['uses'] == './.github/workflows/ci.yml'
    assert release['jobs']['publish']['needs'] == 'validate'
    assert release['jobs']['publish']['environment'] == 'release'

def test_cli_help_does_not_require_credentials():
    result = subprocess.run([sys.executable, '-m', 'patreaper.cli', '--help'], capture_output=True, text=True, check=True)
    assert 'baseline-submit' in result.stdout
    assert 'doctor' in result.stdout


def test_ci_preflight_detects_broken_required_gate():
    import importlib.util
    specification = importlib.util.spec_from_file_location('ci_preflight', ROOT / 'scripts/ci_preflight.py')
    assert specification is not None and specification.loader is not None
    module = importlib.util.module_from_spec(specification)
    specification.loader.exec_module(module)
    assert module.validate() == []
    assert 'on' in yaml.load((ROOT / '.github/workflows/ci.yml').read_text(), Loader=module.GithubActionsLoader)


def test_security_workflows_are_required_and_scheduled():
    ci = yaml.safe_load((ROOT / '.github/workflows/ci.yml').read_text())
    scheduled = yaml.safe_load((ROOT / '.github/workflows/security.yml').read_text())
    for name in ('trivy', 'docker-security', 'pre-commit'):
        target = f'./.github/workflows/{name}.yml'
        assert ci['jobs'][name]['uses'] == target
        assert scheduled['jobs'][name]['uses'] == target
        assert name in ci['jobs']['required']['needs']
        workflow = yaml.safe_load((ROOT / target).read_text())
        assert workflow['permissions'] == {'contents': 'read'}
        assert 'workflow_call' in workflow[True]
