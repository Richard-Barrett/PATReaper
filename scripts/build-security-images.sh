#!/usr/bin/env bash
# Use the engine-backed builder so the sidecar can resolve the local runtime.
set -euo pipefail
builder=$(docker context show)
docker buildx build --builder "$builder" --load --pull --no-cache -t patreaper:security .
docker image inspect patreaper:security --format '{{.Id}}'
# Refresh the external installer separately; never force a registry pull of the local base.
docker pull python:3.13-alpine
docker buildx build --builder "$builder" --load --pull=false --no-cache \
  -f deploy/Dockerfile.audit-sqs \
  --build-arg PATREAPER_BASE_IMAGE=patreaper:security \
  -t patreaper-audit:security .
docker image inspect patreaper-audit:security --format '{{.Id}}'
