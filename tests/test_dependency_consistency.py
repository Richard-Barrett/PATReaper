"""Validate the pins, project requirements and known security floors offline."""
from pathlib import Path
import tomllib
from packaging.requirements import Requirement
from packaging.version import Version

ROOT = Path(__file__).resolve().parents[1]


def pinned(path):
    return {line.split("==", 1)[0].lower().replace("_", "-"): line.split("==", 1)[1]
            for line in path.read_text().splitlines() if "==" in line and not line.startswith("#")}


def test_runtime_and_constraints_pins_stay_synchronized():
    runtime = pinned(ROOT / "requirements-runtime.txt")
    constraints = pinned(ROOT / "constraints.txt")
    assert runtime.items() <= constraints.items()
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())
    for item in project["project"]["dependencies"]:
        requirement = Requirement(item)
        name = requirement.name.lower().replace("_", "-")
        assert name in runtime, f"Missing runtime pin for {requirement.name}"
        assert Version(runtime[name]) in requirement.specifier, f"{name} pin violates pyproject: {runtime[name]}"


def test_security_floor_regressions_are_rejected():
    runtime = pinned(ROOT / "requirements-runtime.txt")
    floors = {
        "anyio": "4.14.2",
        "certifi": "2026.10.18",
        "cryptography": "50.0.0",
        "pydantic-settings": "2.14.2",
        "pyjwt": "2.15.0",
        "starlette": "1.3.1",
    }
    for name, floor in floors.items():
        assert name in runtime
        assert Version(runtime[name]) >= Version(floor), name
