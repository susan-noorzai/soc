#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

exec docker compose \
    --env-file /dev/null \
    -p sentinelsoc-deploy \
    -f compose.deploy.yml \
    "$@"
