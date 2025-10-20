#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

compose_file="demos/docker-compose.yml"
if ! command -v docker >/dev/null 2>&1; then
  echo "Docker is required to run this demo." >&2
  exit 1
fi

DC="docker compose"
if ! docker compose version >/dev/null 2>&1; then
  if command -v docker-compose >/dev/null 2>&1; then
    DC="docker-compose"
  else
    echo "docker compose or docker-compose is required." >&2
    exit 1
  fi
fi

echo "Starting Traefik demo with local plugin..."
$DC -f "$compose_file" up --build --remove-orphans

