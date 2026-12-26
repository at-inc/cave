#!/usr/bin/env bash
# deploy.sh <channel> <sequence>   (channel: production | production-cloud | staging)
# Ships a CAVE release that Shipside published: <ledger>/releases/cave/<channel>/<sequence>/bundle.json (ledger/ here
# for staging, $PRODUCTION_LEDGER, a checkout of at-inc/shipside-ledger, for production), assembled by
# Shipside's publish workflow once 2 of 3 signers signed (at-inc/shipside spec/FORMAT.md; signing, Rekor and the
# bundle are Shipside's, not this script's). The deployed release.json goes next to the staging bundle, and to
# deployments/production/<sequence>/release.json here for production.
# Steps: verify the bundle with the enclave's own verifier (`cave --example verify-bundle`, same compiled-in root,
# product and channel), check the built artifacts against the statement and their PCRs against custom.nitro, rebuild
# and compare (always for production), per-release KMS key from the fixed E1 template, write-once upload, restart
# the enclaves via SSM.
# A staging image can never become production here: staging bundles are signed under the dev root, which production
# images do not compile in (E_TARGETS_SIGNATURES), production always rebuilds, and a PCR0 ever deployed as staging
# is refused.
# Env:
#   PRODUCTION_LEDGER=<dir>, a checkout of at-inc/shipside-ledger (production only; the bundle is verified here anyway).
#   PRODUCTION_CLOUD_LEDGER=<dir>, the independent production-cloud checkout at its signed release tag.
#   ARTIFACTS=<dir> with cave.eif and cave-parent from the builder run the statement attests (default enclave/out).
#   GENESIS=1 for legacy first boot. Cloud derives its first boot from the verified bundle.
#   PREDECESSOR_INSTANCE=<id> for a successor (E2 key forwarding): a parent still running the predecessor. Every
#     other parent boots the new release with predecessorUrl http://<that parent's private IP>:8443 (added to
#     allow.txt), then that parent boots it in sealed mode from the bundle the successor sealed.
#   PREDECESSOR_URL overrides the URL.
# None of these steps is a security boundary: the enclave (E2) and clients (L5) verify the bundle themselves.
set -euo pipefail
cd "$(dirname "$0")/.."
channel=${1:?<channel>}
sequence=${2:?<sequence>}
case "$channel" in
  production) features=""; px=aside-vault-production; instance_stack=vault-production ;;
  production-cloud) features="--features production-cloud"; px=aside-vault-cloud; instance_stack=vault-production-cloud ;;
  staging) features="--features staging"; px=aside-vault; instance_stack=vault ;;
  *) echo "deploy.sh: channel must be production, production-cloud or staging" >&2; exit 2 ;;
esac
[[ $sequence =~ ^[1-9][0-9]*$ ]] || { echo "deploy.sh: sequence must be a positive integer" >&2; exit 2; }
name="$channel-$sequence"
: "${AWS_REGION:=us-east-1}" "${ACCOUNT_ID:=617255150927}"
# A cloud rollout must never inherit an override targeting an existing service.
if [ "$channel" = production-cloud ]; then
  unset PARENT_ROLE_ARN DEPLOY_ROLE_ARN RELEASES_BUCKET STAGING_RELEASES_BUCKET
fi
: "${PARENT_ROLE_ARN:=arn:aws:iam::$ACCOUNT_ID:role/aside-vault/$px-parent}"
: "${DEPLOY_ROLE_ARN:=arn:aws:iam::$ACCOUNT_ID:role/aside-vault/$px-release-deploy}"
: "${DEPLOYER_ARN:=arn:aws:iam::$ACCOUNT_ID:user/jun-mbp14-2026}"
: "${RELEASES_BUCKET:=$px-releases-$ACCOUNT_ID}"
: "${STAGING_RELEASES_BUCKET:=aside-vault-releases-$ACCOUNT_ID}"
export AWS_REGION AWS_DEFAULT_REGION=$AWS_REGION
# One ledger per channel (each has its own root chain): ledger/ here for staging, at-inc/shipside-ledger for production.
if [ "$channel" = production ]; then
  ledger=${PRODUCTION_LEDGER:?deploy.sh: PRODUCTION_LEDGER must name a checkout of at-inc/shipside-ledger}
  record="deployments/production/$sequence"
elif [ "$channel" = production-cloud ]; then
  ledger=${PRODUCTION_CLOUD_LEDGER:?deploy.sh: supply the independent production-cloud ledger checkout}
  record="deployments/production-cloud/$sequence"
else
  ledger=ledger
  record="ledger/releases/cave/$channel/$sequence"
fi
bundle="$ledger/releases/cave/$channel/$sequence/bundle.json"
[ -f "$bundle" ] || { echo "deploy.sh: $bundle missing (Shipside publishes it at the threshold)" >&2; exit 1; }
# Absolute, because the steps below change directory and may check out another commit here.
bundle="$(cd "$(dirname "$bundle")" && pwd)/bundle.json"
work=$(mktemp -d)
trap 'rm -rf "$work"; git worktree prune' EXIT

# 1. The bundle, verified exactly as the enclave will verify it at boot.
# shellcheck disable=SC2086
(cd enclave && cargo run -q --release --locked -p cave $features --example verify-bundle -- "$bundle") > "$work/verified.json" \
  || { echo "deploy.sh: bundle refused: $(cat "$work/verified.json")" >&2; exit 1; }
v() { jq -r "$1" "$work/verified.json"; }
[ "$(v .ok)" = true ] && [ "$(v .channel)" = "$channel" ] && [ "$(v .sequence)" = "$sequence" ] \
  || { echo "deploy.sh: bundle is not $name: $(cat "$work/verified.json")" >&2; exit 1; }
release_id=$(v .releaseId)
pcr0=$(v .pcr0)
commit=$(v .commit)
initial_mode=default
if [ "$channel" = production-cloud ]; then
  # Use the verified predecessor list. Genesis is a one-time SSM action and is never written to release.json.
  [ -z "${GENESIS:-}" ] || { echo "deploy.sh: cannot force production-cloud genesis" >&2; exit 1; }
  if [ "$sequence" = 1 ]; then
    [ "$(v '.predecessors | length')" = 0 ] && [ -z "${PREDECESSOR_INSTANCE:-}${PREDECESSOR_URL:-}" ] || exit 1
    initial_mode=genesis
  else
    [ "$(v '.predecessors | length')" -gt 0 ] && [ -n "${PREDECESSOR_INSTANCE:-}" ] \
      || { echo "deploy.sh: production-cloud successor needs a predecessor" >&2; exit 1; }
  fi

  # Cloud writes current only after SSM succeeds. A failed GitHub record must never repeat boot or create a key.
  first_key() {
    aws s3api list-objects-v2 --bucket "$RELEASES_BUCKET" --prefix "$1" --max-keys 1 --no-paginate \
      --query 'Contents[0].Key' --output text
  }
  pointer=$(first_key current)
  if [ "$pointer" = current ]; then
    current=$(aws s3 cp --only-show-errors "s3://$RELEASES_BUCKET/current" -)
    if [ "$current" = "$name" ]; then
      aws s3 cp --only-show-errors "s3://$RELEASES_BUCKET/releases/$name/release.json" "$work/release.json"
      jq -e --argjson n "$sequence" --arg id "$release_id" --arg pcr "$pcr0" --slurpfile expected "$bundle" '
        .version == $n and .releaseId == $id and .pcr0 == $pcr and
        .channel == "production-cloud" and .profile == .channel and (has("genesis") | not) and
        .bundle == ($expected[0] | del(.attachments))' "$work/release.json" >/dev/null
      mkdir -p "$record"
      cp "$work/release.json" "$record/release.json"
      echo "$name is current. Recovered the deployment record without restarting parents."
      exit 0
    fi
    [[ "$current" =~ ^production-cloud-([1-9][0-9]*)$ ]] && [ "${BASH_REMATCH[1]}" -lt "$sequence" ] \
      || { echo "deploy.sh: unexpected Cloud current version" >&2; exit 1; }
  elif [ "$pointer" != None ] || [ "$sequence" != 1 ]; then
    echo "deploy.sh: missing or ambiguous Cloud current version" >&2; exit 1
  fi
  existing=$(first_key "releases/$name/")
  [ "$existing" = None ] || { echo "deploy.sh: partial $name deployment. Inspect S3 and SSM before recovery." >&2; exit 1; }
fi
statement() { jq -r '.release.payload' "$bundle" | base64 -d | jq -r "$1"; }

# 1b. The caller and capability keys (CAVE caller auth) compiled into the signed image must be the ones this channel
# expects: every caller key with its service and the exact methods it may sign, a key for every service, never empty,
# never the public dev keys in production, equal to deploy/cave-keys.<channel>.json. They are read from a checkout of
# the statement's source.commit, the tree the image was built from, not this checkout's HEAD. This does not see the
# services' secrets: a secret that differs from the expected keys still fails at the first call, which the enclave
# refuses.
git worktree add -q --detach "$work/src" "$commit"
# shellcheck disable=SC2086
(cd "$work/src/enclave" && cargo run -q --release --locked -p cave $features --example print-keys) > "$work/keys.json" \
  || { echo "deploy.sh: print-keys failed at $commit" >&2; exit 1; }
git worktree remove --force "$work/src"
callers='[.callers[] | {service, public, methods}] | sort_by(.public)'
got=$(jq -c "$callers" "$work/keys.json")
want=$(jq -c "$callers" "deploy/cave-keys.$channel.json")
[ "$got" = "$want" ] || { echo "deploy.sh: caller keys in the image $got differ from deploy/cave-keys.$channel.json $want" >&2; exit 1; }
for service in api cloud-vault cloud-agent; do
  jq -e --arg s "$service" 'any(.callers[]; .service == $s)' "$work/keys.json" >/dev/null \
    || { echo "deploy.sh: the image compiles in no caller key for $service" >&2; exit 1; }
done
got=$(jq -c '[.capabilityKeys[].public] | sort' "$work/keys.json")
want=$(jq -c '.capabilityKeys | sort' "deploy/cave-keys.$channel.json")
[ "$got" != "[]" ] || { echo "deploy.sh: the image compiles in no capability key" >&2; exit 1; }
[ "$got" = "$want" ] || { echo "deploy.sh: capability keys in the image $got differ from deploy/cave-keys.$channel.json $want" >&2; exit 1; }
if [ "$channel" != staging ] && [ "$(jq -r .dev "$work/keys.json")" != false ]; then
  echo "deploy.sh: a production image compiles in dev caller or capability keys" >&2; exit 1
fi

# 2. Never promote: refuse a PCR0 that any staging release ever shipped.
if [ "$channel" = production-cloud ]; then
  # A failed history read cannot establish that this measurement is safe to use.
  history=$(aws s3api list-objects-v2 --bucket "$STAGING_RELEASES_BUCKET" --prefix releases/staging- \
    --query 'Contents[?ends_with(Key, `release.json`)].Key' --output json | jq -r '.[]?')
  while IFS= read -r k; do
    [ -n "$k" ] || continue
    previous=$(aws s3 cp --only-show-errors "s3://$STAGING_RELEASES_BUCKET/$k" - | jq -er '.pcr0 | ascii_downcase | select(test("^[0-9a-f]{96}$"))')
    [ "$previous" != "$pcr0" ] || { echo "deploy.sh: PCR0 $pcr0 was deployed as staging" >&2; exit 1; }
  done <<< "$history"
elif [ "$channel" = production ]; then
  if aws s3api list-objects-v2 --bucket "$STAGING_RELEASES_BUCKET" --prefix releases/staging- --query 'Contents[?ends_with(Key, `release.json`)].Key' --output text \
    | tr '\t' '\n' | grep . | while read -r k; do aws s3 cp --only-show-errors "s3://$STAGING_RELEASES_BUCKET/$k" - | jq -r .pcr0; done | grep -qx "$pcr0"; then
    echo "deploy.sh: PCR0 $pcr0 was deployed as staging; it can never be production" >&2; exit 1
  fi
fi

# 3. Artifacts: the files must be the ones the statement lists (size and SHA-256, FORMAT §7.7), and the EIF must
# measure to custom.nitro. Production also rebuilds from source.commit and compares PCRs (the §5.4 policy the
# signers already applied, run once more here).
out=${ARTIFACTS:-enclave/out}
if [ "$channel" != staging ] || [ ! -f "$out/cave.eif" ]; then
  [ "$(git rev-parse HEAD)" = "$commit" ] || git checkout --detach "$commit"
  PROFILE=$channel VAULT_RELEASE_VERSION=$sequence ./enclave/build-eif.sh
  rebuilt=enclave/out
  for k in pcr0 pcr1 pcr2; do
    [ "$(jq -r ".$(echo $k | tr a-z A-Z)" "$rebuilt/pcrs.json" | tr A-Z a-z)" = "$(v .$k)" ] \
      || { echo "deploy.sh: rebuilt $k differs from the signed statement" >&2; exit 1; }
  done
fi
for f in cave.eif cave-parent; do
  want=$(statement ".artifacts[] | select(.name == \"$f\") | .sha256")
  size=$(statement ".artifacts[] | select(.name == \"$f\") | .size")
  [ -n "$want" ] || { echo "deploy.sh: the statement does not list $f" >&2; exit 1; }
  [ "$(shasum -a 256 "$out/$f" | cut -d' ' -f1)" = "$want" ] && [ "$(wc -c < "$out/$f" | tr -d ' ')" = "$size" ] \
    || { echo "deploy.sh: $out/$f is not the artifact the statement lists" >&2; exit 1; }
done
docker image inspect aside-nitro-cli:1.5.3 >/dev/null 2>&1 \
  || docker build --quiet --platform linux/arm64 -t aside-nitro-cli:1.5.3 - < enclave/Dockerfile.nitro-cli >/dev/null
docker run --rm --platform linux/arm64 -v "$(cd "$out" && pwd):/in:ro" aside-nitro-cli:1.5.3 describe-eif --eif-path /in/cave.eif > "$work/describe.json"
for k in PCR0 PCR1 PCR2; do
  [ "$(jq -r ".Measurements.$k" "$work/describe.json" | tr A-Z a-z)" = "$(v ".$(echo $k | tr A-Z a-z)")" ] \
    || { echo "deploy.sh: cave.eif $k differs from custom.nitro" >&2; exit 1; }
done

# 4. E1: a key per release, policy fixed by the template, no administrator, no PutKeyPolicy, no grants.
node tools/kms-policy.mjs --template deploy/kms-key-policy.template.json --account "$ACCOUNT_ID" \
  --parent-role "$PARENT_ROLE_ARN" --deploy-role "$DEPLOY_ROLE_ARN" --deployer "$DEPLOYER_ARN" --pcr0 "$pcr0" > "$work/policy.json"
key=$(aws kms create-key --bypass-policy-lockout-safety-check --policy "file://$work/policy.json" \
  --key-spec SYMMETRIC_DEFAULT --key-usage ENCRYPT_DECRYPT --origin AWS_KMS --no-multi-region \
  --description "CAVE $channel release $sequence pcr0 ${pcr0:0:16}" \
  --tags TagKey=aside:stack,TagValue=vault TagKey=aside:release,TagValue="$sequence" TagKey=aside:profile,TagValue="$channel" \
  --query KeyMetadata.Arn --output text)
# The same checks the enclave makes before sealing (F3), here only to fail early.
aws kms describe-key --key-id "$key" --query 'KeyMetadata.[Origin,KeySpec,KeyUsage,MultiRegion,Enabled,CustomKeyStoreId]' --output text \
  | awk -F'\t' '$1=="AWS_KMS" && $2=="SYMMETRIC_DEFAULT" && $3=="ENCRYPT_DECRYPT" && $4=="False" && $5=="True" && $6=="None" {ok=1} END {exit !ok}' \
  || { echo "deploy.sh: key metadata unexpected" >&2; exit 1; }
[ "$(aws kms list-grants --key-id "$key" --query 'length(Grants)' --output text)" = 0 ] || { echo "deploy.sh: key has grants" >&2; exit 1; }
# The enclave's own E1 policy check, before any parent restarts: a policy it would refuse fails here, not at boot.
aws kms get-key-policy --key-id "$key" --policy-name default --query Policy --output text > "$work/actual-policy.json"
# shellcheck disable=SC2086
(cd enclave && cargo run -q --release --locked -p cave $features --example check-key-policy -- "$pcr0" "$work/actual-policy.json") \
  || { echo "deploy.sh: the enclave would refuse this key's policy (E1)" >&2; exit 1; }

# 5. release.json for the parent (untrusted; the enclave re-verifies the bundle and compares pcr0 with its NSM).
pred_url=${PREDECESSOR_URL:-}
if [ -n "${PREDECESSOR_INSTANCE:-}" ] && [ -z "$pred_url" ]; then
  ip=$(aws ec2 describe-instances --instance-ids "$PREDECESSOR_INSTANCE" --query 'Reservations[0].Instances[0].PrivateIpAddress' --output text)
  pred_url="http://$ip:8443"
fi
# The enclave and the parent read release.json in at most 64 KiB. Attachments (the provenance copies signers check)
# are OPTIONAL and ignored by verifiers (FORMAT §6.1 bundle), and public-good provenance makes them large, so the
# enclave gets the bundle without them; the full bundle stays in the ledger and in the releases bucket.
jq -c 'del(.attachments)' "$bundle" > "$work/bundle-enclave.json"
jq -n --argjson version "$sequence" --arg pcr0 "$pcr0" --arg key "$key" --arg channel "$channel" --arg id "$release_id" \
  --slurpfile bundle "$work/bundle-enclave.json" --arg genesis "${GENESIS:-}" --arg pred "$pred_url" \
  '{version: $version, pcr0: $pcr0, releaseId: $id, kmsKeyArn: $key, profile: $channel, channel: $channel, bundle: $bundle[0]}
   + (if $genesis == "1" then {genesis: true} else {} end)
   + (if $pred != "" then {predecessorUrl: $pred} else {} end)' > "$work/release.json"
# The parents' aside-vault-deploy reads `.pcr0` from statement.json to check the EIF before switching.
jq -n --arg pcr0 "$pcr0" --arg id "$release_id" --argjson sequence "$sequence" '{pcr0: $pcr0, releaseId: $id, sequence: $sequence}' > "$work/statement.json"

put() { aws s3api put-object --bucket "$RELEASES_BUCKET" --key "releases/$name/$1" --body "$2" --if-none-match '*' >/dev/null; }
put cave.eif "$out/cave.eif"
put cave-parent "$out/cave-parent"
# Parents launched before the CAVE rename run an aside-vault-deploy that reads the old names. Drop these two after
# an instance refresh puts every parent on the current launch template.
put vault-node.eif "$out/cave.eif"
put vault-parent "$out/cave-parent"
put bundle.json "$bundle"
put statement.json "$work/statement.json"
put release.json "$work/release.json"
# The sample names the staging buckets; a production enclave reaches its own (enclave/crates/cave/src/nitro.rs).
sed -e "s/aside-vault-log-$ACCOUNT_ID/$px-log-$ACCOUNT_ID/" -e "s/aside-vault-sealed-$ACCOUNT_ID/$px-sealed-$ACCOUNT_ID/" \
  enclave/deploy/allow.txt > "$work/allow.txt"
if [ -n "$pred_url" ]; then hp=${pred_url#http://}; printf '\n# E2 predecessor for this release\n%s\n' "${hp%%/*}" >> "$work/allow.txt"; fi
put allow.txt "$work/allow.txt"
printf '%s' "$name" > "$work/current"
set_current() { aws s3api put-object --bucket "$RELEASES_BUCKET" --key current --body "$work/current" >/dev/null; }
if [ "$channel" != production-cloud ]; then set_current; fi

# 6. Restart the enclaves through SSM.
# run_on <targets args...> <mode>: aside-vault-deploy on those parents, wait for the result.
run_on() {
  local mode=${!#} cid status
  cid=$(aws ssm send-command --document-name "$px-deploy" "${@:1:$#-1}" \
    --parameters "version=$name,mode=$mode" --timeout-seconds 900 --query Command.CommandId --output text)
  echo "ssm command $cid ($mode)"
  for _ in $(seq 1 90); do
    status=$(aws ssm list-commands --command-id "$cid" --query 'Commands[0].Status' --output text)
    case "$status" in Success) return 0 ;; Failed|Cancelled|TimedOut) echo "deploy.sh: SSM $status" >&2; return 1 ;; esac
    sleep 10
  done
  echo "deploy.sh: SSM timeout" >&2; return 1
}
if [ -n "${PREDECESSOR_INSTANCE:-}" ]; then
  others=$(aws ec2 describe-instances --filters Name=tag:aside:stack,Values=$instance_stack Name=instance-state-name,Values=running \
    --query 'Reservations[].Instances[].InstanceId' --output text | tr '\t' '\n' | grep -vx "$PREDECESSOR_INSTANCE" | tr '\n' ' ')
  [ -n "$others" ] || { echo "deploy.sh: no other parent to boot the successor on" >&2; exit 1; }
  # shellcheck disable=SC2086
  run_on --instance-ids $others default
  # aside-vault-deploy returns only once the parent's own /healthz reports the new PCR0, so the successor is
  # serving (with the forwarded keys) before the predecessor goes down. The first sealed boot on staging-3 hung
  # before its first IMDS call and passed on a retry; retry once.
  run_on --instance-ids "$PREDECESSOR_INSTANCE" sealed || { echo "deploy.sh: retrying the sealed boot once" >&2; run_on --instance-ids "$PREDECESSOR_INSTANCE" sealed; }
else
  run_on --targets "Key=tag:aside:stack,Values=$instance_stack" "$initial_mode"
fi
# Replacement cloud parents boot sealed. Point them at this version only once it has sealed its keys.
if [ "$channel" = production-cloud ]; then set_current; fi
mkdir -p "$record"
cp "$work/release.json" "$record/release.json"
echo "deployed $name release $release_id pcr0 $pcr0 key $key"
