#!/usr/bin/env bash
# build.sh [<sequence> <channel>]: the CAVE build step run by the Shipside builder (and by each signer's rebuild,
# targets policy §5.4). Without arguments (the builder passes none) both come from the committed cave-release.json,
# which the release workflow also hands to `shipside draft`, so the statement and the image always agree.
# Reproducible EIF from this clean checkout. The sequence and channel are compiled into the image
# (VAULT_RELEASE_VERSION, PROFILE), so they are PCR inputs.
# Output in enclave/out: cave.eif, cave-parent, pcrs.json, and custom.json = {"nitro":{pcr0,pcr1,pcr2}} for
# `shipside draft --custom` (FORMAT Appendix A.1, lowercase hex).
set -euo pipefail
cd "$(dirname "$0")/.."
sequence=${1:-$(jq -r .sequence cave-release.json)}
channel=${2:-$(jq -r .channel cave-release.json)}
[[ $sequence =~ ^[1-9][0-9]*$ ]] || { echo "build.sh: sequence must be a positive integer" >&2; exit 2; }
case "$channel" in production|production-cloud|staging) ;; *) echo "build.sh: channel is production, production-cloud or staging" >&2; exit 2 ;; esac
[ -z "$(git status --porcelain --untracked-files=no)" ] || { echo "build.sh: tree has local changes" >&2; exit 1; }
PROFILE=$channel VAULT_RELEASE_VERSION=$sequence ./enclave/build-eif.sh
jq '{nitro: {pcr0: (.PCR0 | ascii_downcase), pcr1: (.PCR1 | ascii_downcase), pcr2: (.PCR2 | ascii_downcase)}}' \
  enclave/out/pcrs.json > enclave/out/custom.json
