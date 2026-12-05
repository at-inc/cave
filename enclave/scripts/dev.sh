#!/usr/bin/env bash
# One command for a local CAVE (spec §12 "Dev mode"): MinIO with Object Lock, then cave --mode dev
# on 127.0.0.1:8790. cave creates the buckets and the dev KMS key (~/.aside-vault-dev/kms.key) itself.
#   enclave/scripts/dev.sh [cave dev flags, e.g. --version 2 --listen 127.0.0.1:8791]
set -euo pipefail
cd "$(dirname "$0")/.."

log() { printf '==> %s\n' "$*" >&2; }

log "starting MinIO (dev/docker-compose.yml)"
docker compose -f dev/docker-compose.yml up -d --wait 2>/dev/null || docker compose -f dev/docker-compose.yml up -d
for _ in $(seq 1 60); do
  curl -fsS -o /dev/null http://127.0.0.1:9000/minio/health/live && break
  sleep 0.5
done
curl -fsS -o /dev/null http://127.0.0.1:9000/minio/health/live || { echo "MinIO did not become healthy" >&2; exit 1; }

log "building cave (release profile)"
cargo build --release -p cave --bin cave

log "cave --mode dev $*"
exec target/release/cave --mode dev "$@"
