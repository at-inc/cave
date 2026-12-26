#!/usr/bin/env bash
# Build the cave EIF (aarch64 / Graviton) reproducibly and print PCR0-2.
#
# Outputs (in enclave/out/):
#   cave.eif   the enclave image file
#   pcrs.json        {"PCR0","PCR1","PCR2"} from nitro-cli describe-eif
#   cave       the enclave binary (static aarch64 musl), for hashing
#   cave-parent     the parent proxy (static aarch64 musl), for the EC2 parent
#   sha256.txt       sha256 of the two binaries and the EIF
#
# Env:
#   BIN=cave            workspace binary to put at /cave (cave-parent proves the pipeline)
#   SOURCE_DATE_EPOCH=<secs>  default: commit time of HEAD
#   NO_CACHE=1                build with --no-cache and prune the builder cache first
#   OUT=out                   output directory
#   DOCKER_SOCK=/var/run/docker.sock  daemon socket path as seen by containers (OrbStack and Linux)
set -euo pipefail

cd "$(dirname "$0")"

BIN="${BIN:-cave}"
# PROFILE=production (default), production-cloud or staging. Staging compiles in the Shipside staging (dev) root and verifies channel
# staging; it is tagged in the image name and outputs. A production image refuses a root with dev keys at boot.
# VAULT_RELEASE_VERSION is compiled in and must equal the release bundle's Shipside sequence.
PROFILE="${PROFILE:-production}"
VAULT_RELEASE_VERSION="${VAULT_RELEASE_VERSION:-1}"
case "$PROFILE" in
  production) FEATURES="" ;;
  production-cloud)
    FEATURES=production-cloud
    for input in deploy/{shipside-root,cave-keys}-production-cloud.json; do
      [ -s "$input" ] || { echo "missing approved $input" >&2; exit 1; }
    done ;;
  staging) FEATURES="staging" ;;
  *) echo "PROFILE must be production, production-cloud or staging" >&2; exit 2 ;;
esac
OUT="${OUT:-out}"
DOCKER_SOCK="${DOCKER_SOCK:-/var/run/docker.sock}"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"
export SOURCE_DATE_EPOCH

# BuildKit v0.35.1, linux/arm64 manifest (index sha256:baf6138eb8c37644800c7c913fba051e840ebb9ba13eaf92d92ef9a1712d0b4c).
BUILDKIT_IMAGE="moby/buildkit:v0.35.1@sha256:dcd3c9ec3a20b8a38ef81bd2cc09e7e89d47d48b6dc29145755e18cc2c9cca26"
BUILDER="aside-vault-eif"
IMAGE="aside-cave:eif-${BIN}-${PROFILE}"
NITRO_IMAGE="aside-nitro-cli:1.5.3"

log() { printf '==> %s\n' "$*" >&2; }

if ! docker buildx inspect "$BUILDER" >/dev/null 2>&1; then
  log "creating buildx builder $BUILDER ($BUILDKIT_IMAGE)"
  docker buildx create --name "$BUILDER" --driver docker-container \
    --driver-opt "image=$BUILDKIT_IMAGE" --platform linux/arm64 >/dev/null
fi
docker buildx inspect --bootstrap "$BUILDER" >/dev/null

cache_flags=()
if [[ "${NO_CACHE:-0}" == "1" ]]; then
  log "pruning builder cache"
  docker buildx prune --builder "$BUILDER" --all --force >/dev/null
  cache_flags=(--no-cache)
fi

rm -rf "$OUT"
mkdir -p "$OUT"

common=(
  --builder "$BUILDER"
  --platform linux/arm64
  --file Dockerfile.enclave
  --build-arg "SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH"
  --build-arg "BIN=$BIN"
  --build-arg "FEATURES=$FEATURES"
  --build-arg "VAULT_RELEASE_VERSION=$VAULT_RELEASE_VERSION"
  --provenance=false
  --sbom=false
)

log "building enclave image $IMAGE (BIN=$BIN, SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH)"
docker buildx build "${common[@]}" "${cache_flags[@]}" --target enclave \
  --output "type=docker,name=$IMAGE,rewrite-timestamp=true" .

# Same build graph, served from the cache the build above just filled.
log "exporting binaries"
docker buildx build "${common[@]}" --target artifacts \
  --output "type=local,dest=$OUT" .

log "building pinned nitro-cli image $NITRO_IMAGE"
docker build --quiet --platform linux/arm64 -t "$NITRO_IMAGE" - < Dockerfile.nitro-cli >/dev/null

log "nitro-cli build-enclave"
abs_out="$(cd "$OUT" && pwd)"
docker run --rm --platform linux/arm64 \
  -v "$DOCKER_SOCK:/var/run/docker.sock" \
  -v "$abs_out:/out" \
  "$NITRO_IMAGE" build-enclave --docker-uri "$IMAGE" --output-file /out/cave.eif \
  > "$OUT/build-enclave.json"

docker run --rm --platform linux/arm64 -v "$abs_out:/out" \
  "$NITRO_IMAGE" describe-eif --eif-path /out/cave.eif > "$OUT/describe-eif.json"

python3 - "$OUT" <<'PY'
import json, sys
out = sys.argv[1]
m = json.load(open(f"{out}/describe-eif.json"))["Measurements"]
b = json.load(open(f"{out}/build-enclave.json"))["Measurements"]
pcrs = {k: m[k] for k in ("HashAlgorithm", "PCR0", "PCR1", "PCR2")}
for k in ("PCR0", "PCR1", "PCR2"):
    assert b[k] == m[k], f"build-enclave and describe-eif disagree on {k}"
json.dump(pcrs, open(f"{out}/pcrs.json", "w"), indent=2)
open(f"{out}/pcrs.json", "a").write("\n")
for k in ("PCR0", "PCR1", "PCR2"):
    print(f"{k} {pcrs[k]}")
PY

(cd "$OUT" && shasum -a 256 cave cave-parent cave.eif > sha256.txt && cat sha256.txt)
file "$OUT/cave" "$OUT/cave-parent" >&2 || true
