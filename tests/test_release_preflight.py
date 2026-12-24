"""Release publication remains strictly separate from validation."""
import importlib.util
from pathlib import Path


def test_release_preflight_contract():
    file = Path(__file__).resolve().parents[1] / 'scripts/release_preflight.py'
    spec = importlib.util.spec_from_file_location('patreaper_release_preflight', file)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert module.validate() == []


def test_release_preflight_installs_dependencies_before_execution():
    import yaml

    root = Path(__file__).resolve().parents[1]
    workflow = yaml.safe_load((root / '.github/workflows/release-preflight.yml').read_text())
    steps = workflow['jobs']['preflight']['steps']
    install = next(i for i, step in enumerate(steps)
                   if 'PyYAML>=6,<7' in step.get('run', ''))
    verify = next(i for i, step in enumerate(steps)
                  if 'python scripts/release_preflight.py' in step.get('run', ''))
    package = next(i for i, step in enumerate(steps)
                   if 'python -m build' in step.get('run', ''))
    assert 'build>=1.2,<2' in steps[install]['run']
    assert install < verify < package
