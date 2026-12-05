#!/usr/bin/env bash
# Build the EIF twice from clean (pruned builder cache, --no-cache, fresh output dir) and fail
# unless PCR0/1/2 and the binary sha256 match.
#   BIN=cave scripts/check-reproducible.sh
set -euo pipefail
cd "$(dirname "$0")/.."

export BIN="${BIN:-cave}"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"

for run in 1 2; do
  echo "==> reproducibility build $run/2 (BIN=$BIN)" >&2
  docker image rm -f "aside-cave:eif-${BIN}" >/dev/null 2>&1 || true
  OUT="out/repro-$run" NO_CACHE=1 ./build-eif.sh
done

python3 - <<'PY'
import json, sys
a, b = (json.load(open(f"out/repro-{i}/pcrs.json")) for i in (1, 2))
sha = lambda i: dict(l.split()[::-1] for l in open(f"out/repro-{i}/sha256.txt"))
sa, sb = sha(1), sha(2)
ok = True
for k in ("PCR0", "PCR1", "PCR2"):
    same = a[k] == b[k]
    ok &= same
    print(f"{k:5} {'match' if same else 'MISMATCH'} {a[k]}" + ("" if same else f" != {b[k]}"))
for f in ("cave", "cave-parent"):
    same = sa[f] == sb[f]
    ok &= same
    print(f"{f:12} sha256 {'match' if same else 'MISMATCH'} {sa[f]}" + ("" if same else f" != {sb[f]}"))
print(f"cave.eif sha256 {'match' if sa['cave.eif'] == sb['cave.eif'] else 'differs (EIF metadata carries build time; PCRs are what count)'}")
sys.exit(0 if ok else 1)
PY
