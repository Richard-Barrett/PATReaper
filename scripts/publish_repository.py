#!/usr/bin/env python3
"""Create a NEW PRIVATE repository using the operator's authenticated gh CLI.

Never reads a token, never overwrites an existing repository, never force-pushes.
No GitHub account access is embedded in this source archive.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def run(args: list[str], *, env: dict[str, str], check: bool = True) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, cwd=ROOT, env=env, check=check, text=True, capture_output=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--owner", help="GitHub user or organization; defaults to authenticated user")
    parser.add_argument("--name", default="CPATReaper")
    parser.add_argument("--host", default="github.com")
    args = parser.parse_args()
    if not shutil.which("gh") or not shutil.which("git"):
        parser.error("Install Git and the GitHub CLI, then authenticate with gh auth login.")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]*", args.host) or not re.fullmatch(r"[A-Za-z0-9_.-]+", args.name):
        parser.error("Invalid host or repository name")
    env = {**os.environ, "GH_HOST": args.host}
    try:
        run(["gh", "auth", "status", "--hostname", args.host], env=env)
        login = run(["gh", "api", "user", "--jq", ".login"], env=env).stdout.strip()
        owner = args.owner or login
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]*", owner):
            parser.error("Invalid owner")
        existing = run(["gh", "api", f"repos/{owner}/{args.name}", "--silent"], env=env, check=False)
        if existing.returncode == 0:
            parser.error("Repository already exists; no changes made. Choose another name or review it manually.")
        if "404" not in existing.stderr:
            parser.error("Cannot establish that the repository is absent; check access and connectivity.")
        if not (ROOT / ".git").exists():
            run(["git", "init", "-b", "main"], env=env)
            run(["git", "add", "."], env=env)
            run(["git", "-c", "user.name=CPATReaper initial import", "-c", "user.email=cpatreaper@users.noreply.github.com",
                 "commit", "-m", "Initialize CPATReaper application, tests and guarded release workflows"], env=env)
        if run(["git", "status", "--porcelain"], env=env).stdout.strip():
            parser.error("Working tree is not clean. Review and commit local changes before publishing.")
        if run(["git", "remote"], env=env).stdout.strip():
            parser.error("Existing Git remotes detected; no remote will be changed automatically.")
        run(["gh", "repo", "create", f"{owner}/{args.name}", "--private", "--source", str(ROOT),
             "--remote", "origin", "--push", "--description", "Classic PAT governance with signed approvals and verified enforcement"], env=env)
        print(f"Created and pushed PRIVATE repository: https://{args.host}/{owner}/{args.name}")
        print("Enable required CI checks, configure CODEOWNERS and protect the release environment before accepting changes.")
        return 0
    except subprocess.CalledProcessError as exc:
        print(f"Publishing stopped: {exc.cmd[0]} returned {exc.returncode}. Inspect your local Git/gh authentication and repository state.")
        print("A remote may have been created before a push failure. The script will not overwrite or delete it on retry.")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
