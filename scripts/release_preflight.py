#!/usr/bin/env python3
"""Read-only release workflow contract validator; NEVER publishes or tags anything."""
from pathlib import Path
import re
import tomllib

import yaml

ROOT = Path(__file__).resolve().parents[1]


class ActionsLoader(yaml.SafeLoader):
    pass


ActionsLoader.yaml_implicit_resolvers = {
    first: [(tag, pattern) for tag, pattern in rows if tag != 'tag:yaml.org,2002:bool']
    for first, rows in yaml.SafeLoader.yaml_implicit_resolvers.items()
}


def validate() -> list[str]:
    errors: list[str] = []
    wf = yaml.load((ROOT / '.github/workflows/release.yml').read_text(), Loader=ActionsLoader)
    meta = tomllib.loads((ROOT / 'pyproject.toml').read_text())
    version = meta.get('project', {}).get('version', '')
    if not re.fullmatch(r'\d+\.\d+\.\d+(?:[a-zA-Z0-9_.-]*)?', version):
        errors.append('invalid_project_version')
    if wf.get('on', {}).get('push', {}).get('tags') != ['v*']:
        errors.append('release_tag_trigger_not_restricted')
    jobs = wf.get('jobs', {})
    if jobs.get('validate', {}).get('uses') != './.github/workflows/ci.yml':
        errors.append('release_must_rerun_ci')
    publish = jobs.get('publish', {})
    if publish.get('needs') != 'validate':
        errors.append('release_publish_must_wait_for_ci')
    if publish.get('environment') != 'release':
        errors.append('release_environment_approval_required')
    if publish.get('if') != "github.server_url == 'https://github.com'":
        errors.append('release_platform_guard_modified')
    source = (ROOT / '.github/workflows/release.yml').read_text()
    for required in ('--verify-tag', '--draft', 'attest-build-provenance'):
        if required not in source:
            errors.append('release_integrity_control_missing:' + required)
    return errors


if __name__ == '__main__':
    problems = validate()
    print('\n'.join(problems) if problems else 'Release workflow contract valid; no release was published.')
    raise SystemExit(bool(problems))
