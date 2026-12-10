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
        "idna": "3.18",
    }
    for name, floor in floors.items():
        assert name in runtime
        assert Version(runtime[name]) >= Version(floor), name


def test_starlette_testclient_chain_is_declared_and_compatible():
    """Prevent repeat failures caused by Starlette's httpx2 migration."""
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())
    requirements = {
        requirement.name.lower().replace("_", "-"): requirement
        for entry in project["project"]["optional-dependencies"]["dev"]
        for requirement in [Requirement(entry)]
    }
    constraints = pinned(ROOT / "constraints.txt")
    runtime = pinned(ROOT / "requirements-runtime.txt")
    assert "httpx2" in requirements, "Starlette TestClient needs httpx2 in dev extras"
    assert "httpx2" in constraints
    assert Version(constraints["httpx2"]) in requirements["httpx2"].specifier
    assert constraints["httpcore2"] == constraints["httpx2"], "httpx2 pins httpcore2 exactly"
    assert Version(constraints["truststore"]) >= Version("0.10")
    assert Version(runtime["idna"]) >= Version("3.18"), "httpx2 requires idna>=3.18"
    assert constraints["idna"] == runtime["idna"]


def test_ci_checks_testclient_before_pytest():
    ci = (ROOT / ".github/workflows/ci.yml").read_text()
    assert ci.count("python -W error scripts/check_testclient.py") == 3
    assert (ROOT / "scripts/check_testclient.py").exists()


def test_optional_aws_ingress_and_audit_contracts():
    """AWS bridge must be separately installable and vulnerability-scanned."""
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())
    aws = project["project"]["optional-dependencies"]["aws"]
    assert len(aws) == 1
    dependency = Requirement(aws[0])
    assert dependency.name.lower() == "boto3"
    assert Version("1.44.22") in dependency.specifier
    requirements = (ROOT / "requirements-aws.txt").read_text()
    assert "-r requirements-postgres.txt" in requirements
    assert "boto3>=1.44.22,<2" in requirements
    ci = (ROOT / ".github/workflows/ci.yml").read_text()
    assert "pip_audit -r requirements-aws.txt" in ci
    assert "cpatreaper-audit-sqs" in project["project"]["scripts"]
    assert "cpatreaper-operator" in project["project"]["scripts"]
