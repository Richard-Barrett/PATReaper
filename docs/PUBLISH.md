# Publish the supplied local repository

The GitHub tools available during creation exposed no repository write/create function, and no authenticated `gh` CLI was available in the runtime. No remote repository was created. No GitHub secrets or credentials are embedded in the source, archive or bundle.

The simplest route is to extract the ZIP, enter `CPATReaper/`, review the source, and use your authenticated GitHub CLI:

```sh
gh auth login
python scripts/publish_repository.py --owner YOUR-ORGANIZATION --name CPATReaper
```

Omitting `--owner` uses the authenticated account. `--host github.example.com` selects GHES after authenticating to that host. The script creates a new **private** repository and pushes main. It never overwrites an existing repository or uses force-push. A partial GitHub failure can create a repository before pushing fails; inspect it rather than rerunning with destructive options.

The `.bundle` alternative contains the source commit and main ref with integrity-verifiable Git history. Cloning a bundle creates a local `origin` remote pointing at that bundle. Review `git remote -v`; deliberately remove that local bundle remote before using the publication helper, which refuses any existing remote. The helper does not silently change existing remotes.

After the first push, inspect **every CI job**, configure branch/tag/environment protection and actual CODEOWNERS teams, and resolve failures before deployment. Configure private package visibility and release approvals. Hosted checks and organization settings cannot be attested by a locally generated archive.
