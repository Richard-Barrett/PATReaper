#!/usr/bin/env python3
"""Validate CI contracts before fetching tools or starting Docker.

Offline only. This does not replace actionlint or a hosted GitHub Actions run.
"""
from __future__ import annotations

import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / '.github' / 'workflows'


class GithubActionsLoader(yaml.SafeLoader):
    """Read GitHub's `on` key correctly rather than YAML 1.1 boolean True."""


GithubActionsLoader.yaml_implicit_resolvers = {
    first: [
        (tag, regex)
        for tag, regex in resolvers
        if tag != 'tag:yaml.org,2002:bool'
    ]
    for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}


def validate() -> list[str]:
    failures: list[str] = []
    required = {'ci.yml', 'security.yml', 'release.yml', 'enterprise-smoke.yml', 'trivy.yml', 'docker-security.yml', 'pre-commit.yml'}
    found = {file.name for file in WORKFLOWS.glob('*.yml')}
    if not required <= found:
        failures.append(f'Missing workflows: {sorted(required - found)}')
    documents: dict[str, dict] = {}
    for filename in sorted(found):
        try:
            document = yaml.load((WORKFLOWS / filename).read_text(), Loader=GithubActionsLoader)
            if not isinstance(document, dict):
                raise ValueError('workflow must be a mapping')
            if not isinstance(document.get('on'), dict):
                failures.append(f'{filename}: missing GitHub Actions triggers')
            if not isinstance(document.get('jobs'), dict):
                failures.append(f'{filename}: missing jobs')
            documents[filename] = document
        except (yaml.YAMLError, ValueError) as error:
            failures.append(f'{filename}: {error}')
    ci = documents.get('ci.yml', {})
    jobs = ci.get('jobs', {})
    for name in ('quality', 'tests', 'postgres', 'package', 'container', 'security', 'pre-commit', 'trivy', 'docker-security'):
        if name not in jobs:
            failures.append(f'ci.yml: missing required job {name}')
    gate = jobs.get('required', {})
    prerequisites = set(gate.get('needs', []))
    expected = {'quality', 'tests', 'postgres', 'package', 'container', 'security', 'pre-commit', 'trivy', 'docker-security'}
    if prerequisites != expected:
        failures.append(f'ci.yml: required gate must depend on all nine checks: {sorted(expected - prerequisites)}')
    if gate.get('if') != 'always()':
        failures.append('ci.yml: required aggregation must run after failures')
    if ci.get('permissions') != {'contents': 'read'}:
        failures.append('ci.yml: default permissions must be read-only')
    release = documents.get('release.yml', {}).get('jobs', {})
    if release.get('validate', {}).get('uses') != './.github/workflows/ci.yml':
        failures.append('release.yml: releases must rerun all CI gates')
    if release.get('publish', {}).get('needs') != 'validate':
        failures.append('release.yml: publication must depend on validation')
    return failures


if __name__ == '__main__':
    problems = validate()
    print('\n'.join(problems) if problems else 'CI configuration preflight passed.')
    sys.exit(bool(problems))
