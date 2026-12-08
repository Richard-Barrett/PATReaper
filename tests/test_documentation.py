"""Documentation is an ongoing interface: diagrams, links and safe examples."""
from pathlib import Path
import re
from urllib.parse import unquote

import pytest

from cpatreaper.config import Settings

ROOT = Path(__file__).resolve().parents[1]
GUIDES = [ROOT / name for name in ("README.md", "CONTRIBUTING.md", "SECURITY.md", "CHANGELOG.md")]
GUIDES += sorted((ROOT / "docs").glob("*.md"))
LINK = re.compile(r"(?<!!)[^\[]*\[[^\]]+\]\(([^)]+)\)")


@pytest.mark.parametrize("guide", GUIDES, ids=lambda f: f.name)
def test_all_documentation_has_mermaid_charts(guide):
    text = guide.read_text()
    assert re.search(r"(?m)^# ", text), guide
    assert text.count("```mermaid") >= 1, guide
    assert text.count("```mermaid") <= text.count("\n```\n"), guide
    for chart in re.findall(r"```mermaid\n(.*?)\n```", text, re.S):
        assert chart.startswith(("flowchart ", "sequenceDiagram", "stateDiagram", "classDiagram", "erDiagram")), guide
        assert len(chart.splitlines()) >= 3, guide


@pytest.mark.parametrize("guide", GUIDES, ids=lambda f: f.name)
def test_relative_documentation_links_resolve(guide):
    for url in LINK.findall(guide.read_text()):
        url = unquote(url.split("#", 1)[0].split("?", 1)[0])
        if not url or url.startswith(("http://", "https://", "mailto:", "#")):
            continue
        assert (guide.parent / url).exists(), f"{guide.relative_to(ROOT)} -> {url}"


def test_default_and_opt_in_configs_are_safe():
    for name, expected in (("cloud.example.json", ("classic",)),
                           ("cloud.fine-grained.example.json", ("classic", "fine_grained")),
                           ("ghes.example.json", ("classic",))):
        config = Settings.model_validate_json((ROOT / "config" / name).read_text())
        assert config.token_types == expected
        assert not config.mutations_enabled
        assert config.deployment == "lab"


def test_navigation_and_historical_evidence_distinction():
    index = (ROOT / "docs/INDEX.md").read_text()
    for name in ("TOKEN-TYPES.md", "POLICY-DECISIONS.md", "API-REFERENCE.md", "CONFIGURATION.md",
                 "INCIDENT-RESPONSE.md", "QUICKSTART-POWERSHELL.md"):
        assert name in index
    assert "historical" in index.lower()
    # Never overwrite test-output evidence merely to satisfy documentation style.
    assert "```mermaid" not in (ROOT / "evidence/TEST-REPORT.md").read_text()
