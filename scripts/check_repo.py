#!/usr/bin/env python3
"""Offline repository contracts; invoked by pre-commit and required CI.

Does not replace Gitleaks or a full secret scan. It catches accidental private-key
files/token literals, mutable Action refs, dangerous triggers, invalid structured
files, syntax errors, whitespace, and accidental runtime-state commits.
"""
from __future__ import annotations

import ast
import json
import re
import subprocess
import tomllib
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
EXCLUDED = {".git", ".venv", ".local", ".smoke", "smoke-venv", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache", "build", "dist"}
PRIVATE_KEY = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----\s*$", re.M)
TOKEN = re.compile(r"(?:gh[pousr]_|github_pat_)[A-Za-z0-9_]{30,}")


def paths() -> list[Path]:
    command = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True, check=False)
    if command.returncode == 0 and command.stdout:
        return [ROOT / name.decode() for name in command.stdout.split(b"\0") if name and (ROOT / name.decode()).is_file()]
    return [path for path in ROOT.rglob("*") if path.is_file() and not any(
        part in EXCLUDED or part.endswith(".egg-info") for part in path.relative_to(ROOT).parts)]


def check() -> list[str]:
    errors = []
    for path in paths():
        name = path.relative_to(ROOT).as_posix()
        if any(part in {".local", "secrets", ".env"} for part in path.relative_to(ROOT).parts) or path.suffix in {".pem", ".key", ".db", ".sqlite"}:
            errors.append(name + ": runtime state or secret file must not be tracked")
        if path.suffix not in {".py", ".md", ".toml", ".json", ".yml", ".yaml", ".txt", ".sh", ".mako", ".spl"} and path.name not in {"Dockerfile", "Makefile", ".gitignore", ".dockerignore", ".editorconfig"}:
            continue
        try:
            content = path.read_text()
            if content and not content.endswith("\n"):
                errors.append(name + ": final newline missing")
            if any(line != line.rstrip(" \t") for line in content.splitlines()):
                errors.append(name + ": trailing whitespace")
            if "\r" in content:
                errors.append(name + ": CRLF not allowed")
            if PRIVATE_KEY.search(content) or TOKEN.search(content):
                errors.append(name + ": possible secret material")
            if re.search(r"^(?:<{7}|={7}|>{7}) ", content, re.M):
                errors.append(name + ": merge conflict marker")
            if path.suffix == ".py":
                ast.parse(content, filename=name)
            elif path.suffix == ".json":
                json.loads(content)
            elif path.suffix == ".toml":
                tomllib.loads(content)
            elif path.suffix in {".yml", ".yaml"}:
                list(yaml.safe_load_all(content))
            if name.startswith(".github/workflows/"):
                if "pull_request_target:" in content:
                    errors.append(name + ": privileged PR trigger prohibited")
                for action in re.findall(r"^\s*(?:- )?uses:\s*([^\s#]+)", content, re.M):
                    if not action.startswith("./") and not re.fullmatch(r"[\w.-]+/[\w./-]+@[a-f0-9]{40}", action):
                        errors.append(name + ": third-party actions must use full commit SHA: " + action)
                if "persist-credentials: false" not in content:
                    errors.append(name + ": checkout credentials must not persist")
        except (UnicodeError, SyntaxError, ValueError, yaml.YAMLError) as exc:
            errors.append(name + ": invalid structured source: " + type(exc).__name__)
    return errors


if __name__ == "__main__":
    problems = check()
    print("\n".join(problems) if problems else "Repository safety contracts passed.")
    raise SystemExit(1 if problems else 0)
