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
