# Windows PowerShell quickstart and Git PR workflow

The PATReaper application is tested in Linux. On Windows, use **WSL2** for Python/worker execution or run the supplied Linux containers. PowerShell is suitable for downloading changes, reviewing diffs, pushing a branch and opening a pull request. **Never test destructive actions against production as a first-run exercise.**

```mermaid
flowchart LR
    Install[Install Git and GitHub CLI] --> Clone[Clone repository]
    Clone --> Branch[Create docs feature branch]
    Branch --> Apply[Apply reviewed patch]
    Apply --> Test[Run offline tests in WSL2]
    Test --> Commit[Commit and push]
    Commit --> PR[Open PR to main]
    PR --> CI[Review required checks]
```

## Install and authenticate once

Open regular PowerShell (not `C:\Windows\System32` as a working directory):

```powershell
winget install --id Git.Git -e
winget install --id GitHub.cli -e
```

Close and reopen PowerShell to refresh PATH. Then run `git --version`, `gh --version` and `gh auth login`. Select GitHub.com and HTTPS, then complete browser sign-in. If prompted, configure your name and GitHub-provided no-reply email for commits.

## Clone and create a feature branch

```powershell
Set-Location $HOME
git clone https://github.com/Richard-Barrett/PATReaper.git
Set-Location PATReaper
git switch main
git pull --ff-only origin main
git switch -c docs/mermaid-token-types
```

Do not commit directly to `main`, overwrite `.git`, or use `--force`.

## Apply a patch delivered with a release

Save the `.patch` to your Downloads folder (substitute its exact filename):

```powershell
$patch = Join-Path $HOME 'Downloads\PATReaper-docs-token-types.patch'
git apply --check $patch
git apply $patch
git diff --check
git status --short
```

If `git apply --check` fails, inspect local changes with `git status` and compare the patch's baseline instead of applying with `--reject` or force.

## Validate in WSL2, then publish the PR

From the equivalent repository folder in WSL2 (or a Linux build container):

```bash
python -m venv .venv
. .venv/bin/activate
python -m pip install -c constraints.txt -e '.[dev,postgres]'
python scripts/check_repo.py
python scripts/ci_preflight.py
python -m pytest -m 'not integration and not live' --cov=cpatreaper --cov-fail-under=85
```

Back in PowerShell:

```powershell
git add -- README.md CHANGELOG.md CONTRIBUTING.md SECURITY.md docs config src tests
git diff --cached --check
git commit -m 'docs: expand Mermaid guides and opt-in fine-grained PAT governance'
git push -u origin docs/mermaid-token-types
gh pr create --repo Richard-Barrett/PATReaper --base main --head docs/mermaid-token-types --fill
gh pr checks --watch
```

A passing local test does not establish GitHub-hosted CI or external security review. Keep required checks enabled and review the resulting pull request before merge.
