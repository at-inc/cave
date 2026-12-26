# CAVE deploy notes

## Target

- Arch: **aarch64** (Graviton). Instance: **c6g.large** (2 vCPU, 4 GiB), Amazon Linux 2023, Nitro Enclaves enabled on the instance (`EnclaveOptions.Enabled=true`).
- Allocator (`/etc/nitro_enclaves/allocator.yaml`): `cpu_count: 1`, `memory_mib: 1536`.
- Two or more parents in two AZs behind the NLB (Aside Vault spec §5; the spec is internal). The NLB terminates TLS and forwards plain TCP to the parent on 8443.

## Run the enclave

```sh
nitro-cli run-enclave --cpu-count 1 --memory 1536 --enclave-cid 16 \
  --eif-path /opt/vault/cave.eif
```

Production must **not** pass `--debug-mode` and must not attach a console: debug mode zeroes PCR0-2 in the attestation document, so KMS (whose key policy pins the PCRs) refuses to unseal. The image's entrypoint is `/cave --mode nitro`.

## Run the parent proxy

`out/cave-parent` is a static aarch64 musl binary; install it at `/usr/local/bin/cave-parent`, run under systemd with `Restart=always`.

```sh
cave-parent --listen 0.0.0.0:8443 --enclave-cid 16 --enclave-port 5000 \
  --egress-port 8000 --allow /etc/cave-parent/allow.txt \
  --config-port 8001 --release-json /opt/aside-vault/current/release.json
```

| Port | Where | What |
| --- | --- | --- |
| TCP 8443 | parent, from the NLB | Copied byte for byte to vsock 16:5000 |
| vsock 5000 | enclave listens | HTTP/1.1 (incl. `GET /healthz` for NLB health checks) |
| vsock 8000 | parent listens (CID any) | Enclave egress: first line `host:port\n` (max 300 bytes), then raw bytes |
| vsock 8001 | parent listens (CID any) | Config: writes the current `release.json` (max 64 KiB) and closes. Untrusted by the enclave: it checks `pcr0` against the NSM, `version` against the compiled-in version, the KMS key policy against the template (E1) and `bundle` against the compiled-in Shipside root |

- Egress connects to the exact `host:port` pairs in `/etc/cave-parent/allow.txt` (sample: `deploy/allow.txt`; one per line, `#` comments, a malformed line fails startup) as named, at any port and address.
- Egress also connects to a host that is not listed, because `secretFetch` and `onceSecretFetch` must reach whatever host a key is saved for, as on the user's computer. The parent allows it only on port 443 and by name, not by IP address. It resolves the name once, refuses it if any answer is not a public address (loopback, private, link-local with instance metadata, CGNAT, multicast, unspecified, documentation, reserved, IPv6 unique-local, or the IPv4-mapped form of one), and connects to the addresses it checked. At most 256 such connections are open at a time, and one is closed after 60 to 120 seconds without a byte. Which host a key may go to is the enclave's check, not the parent's. Every other enclave call goes to a compiled-in host or, for E2, to the predecessor the deploy adds to the list.
- A refused target, an over-long line or a missing newline closes the vsock stream; nothing is written back. TLS to every host runs inside the enclave, against the public roots compiled into it.
- The list includes `169.254.169.254:80` so the enclave can fetch instance-role credentials for its own KMS calls; IMDSv2 with hop limit 1 works because the parent itself opens the TCP connection.
- Logs go to stderr (journald), one line per connection: peer or `host:port`, `listed` or `open` (not in `allow.txt`), allowed/refused with the reason, byte counts. No payloads. An `open` line names an API a user has a key for.
- The parent needs no AWS permissions beyond what the enclave uses through IMDS; it holds no secrets.

## Build

On any arm64 Docker host (Mac with OrbStack, or an arm64 CI runner):

```sh
cd enclave
./build-eif.sh                          # BIN=cave by default
scripts/check-reproducible.sh           # two clean builds, fails on any PCR / binary mismatch
```

Outputs in `enclave/out/`: `cave.eif`, `pcrs.json`, `cave` (enclave binary), `cave-parent`, `sha256.txt`.

Pinned inputs (change only in a reviewed commit; any change moves the PCRs):

- `rust:1.99.0-alpine3.24@sha256:484dce46…2779a` (arm64), toolchain for both binaries, `--release --locked --target aarch64-unknown-linux-musl`, static.
- `moby/buildkit:v0.35.1@sha256:dcd3c9ec…cca26` (arm64), the BuildKit that assembles the image with `rewrite-timestamp=true`.
- `amazonlinux:2023@sha256:0b351e14…85e1c5f` (2023.12.20261120, arm64) with `aws-nitro-enclaves-cli` and `-devel` `1.5.3-0.amzn2023` from releasever `2023.12.20261120`. The `-devel` package carries the enclave kernel, init and nsm.ko that PCR0/PCR1 measure.
- `SOURCE_DATE_EPOCH` = commit time of HEAD (override with the env var). It sets every file mtime in the image, so it is a PCR2 input: build releases from a clean checkout of the release commit.

### Production vs staging

Releases are Shipside bundles (at-inc/shipside `spec/FORMAT.md` v1), verified inside the enclave by the vendored `crates/shipside-verify` for product `cave`.

- `PROFILE=production` (default): compiles in `deploy/shipside-root.json` and verifies channel `production`. No production root exists yet (no key ceremony), so the file is a placeholder and a production image refuses to boot until the production root payload replaces it in a reviewed commit (this moves PCR0). It refuses any root with a dev key (`x-shipside-hardware: "dev"` or a public dev key) ever.
- `PROFILE=staging`: `--features staging`, compiles in `deploy/shipside-root-staging.json` (the CAVE staging ledger's root 1 payload, `ledger/trust/root/1.payload.json` in the release repository, public dev keys signer-1..3 at 2-of-3, dev log `shipside-dev-log - 0`) and verifies channel `staging`. Image tag `aside-cave:eif-cave-staging`; the enclave logs `STAGING BUILD` at boot. Never production: anyone can sign a successor for it. `deploy/shipside-targets-staging.json` (targets 1) is used only by dev mode and tests to build dev bundles.
- Caller and capability keys: every `POST /v1/<method>` but `forwardKeys` must carry `x-cave-key`, `x-cave-ts`, `x-cave-nonce` and `x-cave-sig` (Ed25519 by a compiled-in caller key, ±60 s of the enclave clock, nonce once per 120 s per process), and the release methods a `capability` (EdDSA JWT by a compiled-in capability key, `iss` `aside.app`, `aud` `aside-cloud-vault`, `sub` = `userId`, at most 1 h). Each caller key belongs to one service and may sign only that service's methods (`cave_core::auth::SERVICE_METHODS`: `api` the device methods, `sealCookies` and the connector methods; `cloud-vault` overview, reveal, totp, passkeySign, secretFetch, itemWrite, onceReveal, onceSecretFetch and closeOnce; `cloud-agent` cookies, sealCookies and profileKey); any other method is `FORBIDDEN caller may not call this method`, before the body is read. The services call CAVE directly, with no Worker in front. Production compiles in `deploy/cave-keys.json` (`{"callers": [{"service", "public": <64 hex>}], "capabilityKeys": [<64 hex>]}`), which ships with empty lists, so a production image refuses to boot until every service has a real key and there is a capability key (this moves PCR0); it also refuses any public dev key. Dev mode compiles in the public dev keys (seed = SHA-256 of `aside-vault-dev/cave-caller/<service>` and `aside-vault-dev/cave-capability`). Staging images accept those and the staging keys in `deploy/cave-keys-staging.json` (same format, every service and a capability key, no dev key): the deployed staging Workers refuse dev seeds as secrets, so they sign with these. Their private halves live only in Aside's secret manager. A production image refuses to boot if it shares any key with the staging file. Keys never come from `release.json`, the parent or a request. `cargo run -q -p cave [--features staging] --example print-keys` prints `{channel, callers: [{service, kid, public, methods}], capabilityKeys: [{kid, public}], dev}` for the deploy pre-flight.
- `VAULT_RELEASE_VERSION` (default 1) is compiled in; `release.json` `version` and the bundle's Shipside `sequence` must equal it.
- To check a bundle with the same root, product and channel as the image: `cargo run -q -p cave --example verify-bundle [--features staging] -- bundle.json [--now SECS]` (one JSON line; exit 1 with `{"ok":false,"error":"E_..."}` on failure).

### Independent production-cloud service

`PROFILE=production-cloud` selects the Cargo feature of the same name. It requires an approved canonical root bound to `production-cloud` in `enclave/deploy/shipside-root-production-cloud.json` and separate caller and capability public keys in `enclave/deploy/cave-keys-production-cloud.json`. The independent review file `deploy/cave-keys.production-cloud.json` includes the expected service methods. None of these files are generated by the build.

The independent ledger named by `PRODUCTION_CLOUD_LEDGER_REPO` must already have its own approved root, targets and release workflows. The release workflow can push a draft with the scoped `PRODUCTION_CLOUD_LEDGER_TOKEN`. If the token is missing or the ledger denies the push, wait for the independent check to pass. Follow the job summary to put the unsigned draft artifact on a branch from the recorded ledger commit. Only a release commit selecting `production-cloud` in `cave-release.json` builds this profile through the workflow. Two of the three Mac Secure Enclave holders each rebuild on a separate machine, sign with their enrolled Cloud key and push only the signature file to the draft branch. An operator requests publication from the ledger's default branch with the reviewed sequence and release ID. The CAVE deployment requires a separate manual dispatch.

Deployment uses the `release-production-cloud` environment and its own `aside-vault-cloud-*` resources. Release 1 uses a one-time genesis action. Later releases receive keys from a predecessor in the same service. A restart reads the sealed keys.

The deployment summary links to a review branch or a saved release file for a manual PR. A missing Git record does not require redeployment. When S3 already points to the signed release, a retry retrieves the matching record. An incomplete upload requires investigation before any further boot.

To exercise this profile offline, build `shipside/ts` and run `node --test tools/test-production-cloud.mjs` at the repository root. The test builds an isolated source copy with ephemeral fixtures.

## How PCRs are produced

`build-eif.sh` runs `nitro-cli build-enclave` inside the pinned AL2023 container against the host Docker socket, then `nitro-cli describe-eif`, and writes `out/pcrs.json`:

```json
{ "HashAlgorithm": "Sha384 { ... }", "PCR0": "…", "PCR1": "…", "PCR2": "…" }
```

PCR0 covers the whole image (kernel, cmdline, ramdisks), PCR1 the kernel and bootstrap ramdisk, PCR2 the application ramdisk (our binary). PCR8 is not used (the EIF is unsigned; the Shipside release statement carries PCR0-2 in `custom.nitro` instead). The `.eif` file's own sha256 differs between builds because its metadata section records build time; the PCRs do not.

## KMS and S3 layout

**KMS (E1).** Before its first `Decrypt` or `GenerateDataKey` the enclave requires: `DescribeKey` shows Origin AWS_KMS, no CustomKeyStoreId, MultiRegion false, SYMMETRIC_DEFAULT, ENCRYPT_DECRYPT, Enabled; `ListGrants` is empty; `GetKeyPolicy` equals the template exactly (the parent role needs `kms:DescribeKey`, `kms:GetKeyPolicy`, `kms:ListGrants`). One key per release, created from the template (`deploy/kms-key-policy.template.json`, compiled into the image). Allowed crypto actions: `Decrypt` and `GenerateDataKey` only, by the parent role, with `kms:RecipientAttestation:ImageSha384 = <PCR0>`; no `Encrypt`, `ReEncrypt*`, `CreateGrant`, `PutKeyPolicy`. Before its first `GenerateDataKey` the enclave calls `kms:GetKeyPolicy` on `kmsKeyArn` from `release.json` and refuses to seal unless the policy equals the template rendered for its own PCR0. Every KMS call carries `Recipient {RSAES_OAEP_SHA_256, AttestationDocument}`; the plaintext comes back only as `CiphertextForRecipient` (CMS) and is opened inside the enclave.

**Sealed store** `aside-vault-sealed-617255150927` (versioned, no Object Lock: expired epoch keys are deleted). Per image (image id = lowercase hex PCR0, also the `release` in log entries and healthz; not the Shipside release id):

| Key | Content |
| --- | --- |
| `v1/<pcr0>/bundle` | Service keys: Ed25519 signing seed, challenge MAC key, log-state X25519 key, profile root, OPAQUE `ServerSetup` |
| `v1/<pcr0>/epochs/<YYYY-Www>` | One weekly epoch X25519 private key; deleted after `epochEnd + 7 d` |

Each object is `JCS({v:1, kmsKeyId, blob, nonce, ct})`: `blob` = KMS `CiphertextBlob` of a fresh `GenerateDataKey` (AES_256), `ct` = XChaCha20-Poly1305(data key, nonce, plaintext, aad = the object key). All base64url. Objects are written with `If-None-Match: *` (two replicas booting at once converge on one value).

**Log** `aside-vault-log-617255150927`: versioning on, Object Lock **COMPLIANCE**, default retention 400 days (G3). Entries at `v1/<userId>/<seq, 20 digits>`, written only with `If-None-Match: *` and `x-amz-expected-bucket-owner: 617255150927`. The bucket policy should deny `s3:DeleteObject*` and `s3:PutObject` without `If-None-Match` (defence in depth; the enclave freezes a user on any delete marker or second version anyway, G4). No lifecycle expiration on current or noncurrent versions (a lifecycle delete marker freezes the user).

**Parent role** (via IMDSv2 through the egress tunnel; untrusted, availability only): `kms:Decrypt`, `kms:GenerateDataKey` (both only effective with the attestation condition), `kms:GetKeyPolicy` on the release key; `s3:GetObject`, `s3:GetObjectVersion`, `s3:PutObject`, `s3:ListBucketVersions` on the log bucket; the same plus `s3:DeleteObject` on the sealed bucket.

**release.json** (written by the deploy, served on vsock 8001): `{version, pcr0, kmsKeyArn, bundle, genesis?: true, predecessorUrl?}`. `bundle` is required: the release's Shipside bundle file bytes in url-safe unpadded base64 (`base64 < bundle.json | tr '+/' '-_' | tr -d '=\n'`). At boot the enclave verifies it under the compiled-in root (state {0, 0, floor 0}, NSM-checked clock), requires `custom.nitro` PCR0-2 to equal its own and `sequence` to equal the compiled-in version, and returns it with every challenge. First release: `genesis: true` (creates the service keys). Later releases: `predecessorUrl` (an internal URL of a running predecessor, also listed in `allow.txt`) and a bundle whose `predecessors` lists that predecessor's release id; the new enclave attests (user_data = its release id), asks the predecessor's `forwardKeys` (E2), checks the answer comes from a listed predecessor with a lower sequence, then re-seals under its own key. Without either, it boots only from an existing sealed bundle. `GET /healthz` returns `{ok, release: <PCR0 hex>, releaseId: <Shipside release id>}`.

**Ports and resources.** Enclave memory use is well under 512 MiB; 1536 MiB and 1 vCPU are fine. NLB health check: `GET /healthz` on 8443 (answered by the enclave).

## Boot and latency notes

- Boot watchdog: a Nitro boot that has not finished in 180 s exits (code 3), so `nitro-cli describe-enclaves` shows it gone and the deploy can retry. Egress dials to the parent time out after 10 s.
- Two parents serve the same users. Each enclave keeps a warm view per user and relies on the conditional put at `head + 1`; when the other parent wrote first it catches up with one `ListObjectVersions` (key-marker = its head) and concurrent GETs. A warm release costs one `PutObject` (If-None-Match) plus one `ListObjectVersions` on that key (F2).
- Each service (api, cloud-vault, cloud-agent) calls CAVE directly with its own caller key. Workers placement moves only fetch handlers, not RPC entrypoints (probe 2026-11-26: RPC to an `aws:us-east-1`-placed Worker still ran in SJC). A reveal from SJC costs about 82 ms p50 to the enclave either way; a placed fetch handler reaches it in 8 ms, but the hop to that handler costs more than it saves (93 ms per call).
