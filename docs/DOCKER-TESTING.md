# PATReaper: Docker testing without a GitHub PAT

This guide separates **commands run inside a PATReaper container** from commands
run on the **Docker host**. The offline demo never calls GitHub and never revokes
real credentials. Do not use `scan --enforce` or `baseline-submit` for these checks.

```mermaid
flowchart LR
    Host[Docker host] --> Container[PATReaper runtime container]
    Container --> Demo[Disposable /tmp demo]
    Demo --> Scan[Read-only simulated scan]
    Scan --> Status[Local status and audit]
    Status --> Handoff[Blocked handoff templates]
```

## Inside an already-running container

The shell prompt typically looks like `patreaper@container-id:/app$`. Docker and
PowerShell commands **do not run inside** the minimal runtime image. Neither
Ruff nor pytest is installed in this production-sized image.

Start by checking that the CLI is installed:

```sh
patreaper --help
patreaper-operator --help
pwd
printf 'Configured path: %s\n' "${PATREAPER_CONFIG:-NOT SET}"
```

If `patreaper target` reports `FileNotFoundError`, no configuration file was
mounted or `PATREAPER_CONFIG` is unset. The default path is `./config.json`
(usually `/app/config.json`). Never paste a real configuration or secrets into a
public issue or chat. Check file presence only:

```sh
python - <<'PY'
import os
from pathlib import Path
path = Path(os.environ.get('PATREAPER_CONFIG') or 'config.json')
print('Expected path:', path.resolve())
print('Configuration present:', path.is_file())
print('Lab mount present:', Path('/app/.local/config.json').is_file())
print('Enterprise mount present:', Path('/etc/patreaper/config.json').is_file())
PY
```

### Create a disposable offline lab without a PAT

All demo data is synthetic. `/tmp` must be writable (the provided Compose
runtime uses a tmpfs). Use a fresh directory so no existing files are overwritten.

```sh
LAB="/tmp/patreaper-demo-$(date +%Y%m%d%H%M%S)-$$"
patreaper demo-init --directory "$LAB"
export PATREAPER_CONFIG="$LAB/config.json"
patreaper target
patreaper doctor
patreaper scan
patreaper status
patreaper worker --once
```

The demo has two synthetic credentials: one approved and one unauthorized.
A normal dry-run reports **zero mutations**. The production enforcement-health
flag is not proof of success in this offline demo.

Prepare reviewer templates, still entirely offline:

```sh
patreaper-operator prepare --output "/tmp/patreaper-handoff-$$"
```

For a container built without developer extras, `python -m ruff`, `pytest`,
`docker compose` and `Invoke-RestMethod` are **not** available. Run developer
validation in the CI job or a separate development image instead; do not add
those tools to a running enterprise container.

## On the Docker host (outside the container)

The supplied offline Compose stack uses the `api`, `worker`, `postgres`,
`migrate`, and `seed` services. From the repository checkout:

```sh
python scripts/prepare_compose.py
# Start the disposable lab, if not already started:
docker compose --env-file .local/compose.env up --build -d
docker compose --env-file .local/compose.env ps
docker compose --env-file .local/compose.env exec -T worker patreaper target
docker compose --env-file .local/compose.env exec -T worker patreaper status
docker compose --env-file .local/compose.env exec -T worker patreaper scan
docker compose --env-file .local/compose.env logs --tail=100 api worker
```

On Windows, host API checks are PowerShell commands, **not** container Bash:

```powershell
Invoke-RestMethod http://localhost:8080/healthz
Invoke-RestMethod http://localhost:8080/metrics
```

If you used an existing volume created with an older database username, a
Compose environment-variable change **does not rename the PostgreSQL role or
database**. For a *disposable* lab only, explicitly reinitialize the database
volume after preserving any data you care about; `docker compose down -v`
destroys that lab data. Never run `down -v` against production or an unverified
persistent volume. See [Upgrading](UPGRADING.md).

## Enterprise-style Compose deployment

A managed deployment uses `deploy/compose.enterprise.yaml`, an approved image,
mounted configuration and external PostgreSQL. Do not assume it has a PAT-free
GitHub adapter: `doctor` and `scan` would query real GitHub unless its mode is
`demo`. Safe local checks are `patreaper --help`, `patreaper target`, and
`patreaper status` provided their configuration and database are available.

The secure external observability commands are described in
[operations](OPERATIONS.md) and [handoff recipes](HANDOFF-RECIPES.md).
