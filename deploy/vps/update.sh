#!/usr/bin/env bash
# Zero-drama update script for Keyveil VPS deployment
set -euo pipefail

INSTALL_DIR="${KEYVEIL_INSTALL_DIR:-/opt/keyveil}"
cd "${INSTALL_DIR}"

echo "==> Pulling latest Keyveil & Caddy images..."
docker compose pull

echo "==> Recreating containers..."
docker compose up -d --remove-orphans

echo "==> Waiting for Keyveil healthcheck..."
for _ in $(seq 1 30); do
  STATUS="$(docker inspect --format '{{.State.Health.Status}}' keyveil 2>/dev/null || echo 'unknown')"
  if [[ "$STATUS" == "healthy" ]]; then
    echo "Keyveil is healthy and up to date!"
    docker compose ps
    exit 0
  fi
  sleep 1
done

echo "Warning: Keyveil did not report healthy within 30s. Recent logs:" >&2
docker compose logs --tail=40 keyveil >&2
exit 1
