# Publish the supplied local repository

## Pull request lifecycle

```mermaid
flowchart LR
    Main[Current main] --> Branch[Feature branch]
    Branch --> Patch[Apply reviewed patch]
    Patch --> Validate[Local validation]
    Validate --> Push[Push to origin]
    Push --> PR[Open reviewed PR]
    PR --> CI[Required CI and approval]
    CI --> Merge[Controlled merge]
```


The public `Richard-Barrett/PATReaper` repository exists. PRs #15 and #16 were merged into `main` in December 2026, and hosted CI has executed. Future changes should be delivered as reviewed feature-branch pull requests. The instructions below for *creating an entirely new repository* do not apply to the current remote. Do not publish actual enterprise credentials, user inventories, internal audit extracts, or signed approvals.

## Update the existing PATReaper repository safely

Use [the PowerShell guide](QUICKSTART-POWERSHELL.md) to create a feature branch from `main`, apply the verified patch with `git apply --check`, run tests, commit, push and open a PR. Do not use the brand-new-repository publishing script on an existing remote; it refuses an existing repository by design. Protect `main` and do not force-push or bypass CI. Public visibility is a repository owner decision; do not assume the existing repository is private.

## Create a completely new repository (only if explicitly required)

The simplest route for a new repository is to extract the original ZIP, enter `CPATReaper/`, review source, and use authenticated GitHub CLI:

```sh
gh auth login
python scripts/publish_repository.py --owner YOUR-ORGANIZATION --name CPATReaper
```

Omitting `--owner` uses the authenticated account. `--host github.example.com` selects GHES after authenticating to that host. The script creates a new **private** repository and pushes main. It never overwrites an existing repository or uses force-push. A partial GitHub failure can create a repository before pushing fails; inspect it rather than rerunning with destructive options.

The `.bundle` alternative contains the source commit and main ref with integrity-verifiable Git history. Cloning a bundle creates a local `origin` remote pointing at that bundle. Review `git remote -v`; deliberately remove that local bundle remote before using the publication helper, which refuses any existing remote. The helper does not silently change existing remotes.

After the first push, inspect **every CI job**, configure branch/tag/environment protection and actual CODEOWNERS teams, and resolve failures before deployment. Configure private package visibility and release approvals. Hosted checks and organization settings cannot be attested by a locally generated archive.
