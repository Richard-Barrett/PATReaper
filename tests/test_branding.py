"""Prevent a partial rename from breaking installed CLIs, images and operators."""
from __future__ import annotations

from pathlib import Path
import tomllib

ROOT = Path(__file__).resolve().parents[1]


def test_distribution_entrypoints_and_python_imports_use_patreaper() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())
    assert project["project"]["name"] == "patreaper"
    assert project["project"]["version"] == "0.3.0"
    assert project["project"]["scripts"] == {
        "patreaper": "patreaper.cli:main",
        "patreaper-audit-bridge": "patreaper.audit_bridge_cli:main",
        "patreaper-audit-sqs": "patreaper.audit_sqs:main",
        "patreaper-operator": "patreaper.operator_cli:main",
    }
    assert (ROOT / "src/patreaper/cli.py").is_file()
    assert (ROOT / "src/patreaper/__init__.py").is_file()
    assert not (ROOT / "src" / ("c" + "patreaper")).exists()


def test_application_commands_and_config_names_are_consistent() -> None:
    compose = (ROOT / "compose.yaml").read_text()
    ci = (ROOT / ".github/workflows/ci.yml").read_text()
    dockerfile = (ROOT / "Dockerfile").read_text()
    assert "PATREAPER_CONFIG" in compose
    assert "patreaper:local" in compose
    assert "patreaper:ci" in ci
    assert 'ENTRYPOINT ["patreaper"]' in dockerfile
    assert "patreaper[postgres]" in dockerfile
    assert "docs/DOCKER-TESTING.md" in (ROOT / "README.md").read_text()
    assert "patreaper demo-init" in (ROOT / "docs/DOCKER-TESTING.md").read_text()


def test_no_legacy_brand_remains_in_active_source_or_instructions() -> None:
    # Historical evidence must remain unaltered; old CLI build output is not a
    # current instruction and must never be falsified by a text replacement.
    legacy = "c" + "patreaper"
    for path in ROOT.rglob("*"):
        if not path.is_file() or any(part in {".git", "evidence", ".venv", "__pycache__", ".pytest_cache"}
                                         for part in path.relative_to(ROOT).parts):
            continue
        if path.suffix not in {".py", ".md", ".toml", ".json", ".yml", ".yaml", ".txt", ".spl", ".mako"}:
            continue
        assert legacy not in path.read_text(encoding="utf-8").lower(), str(path)
