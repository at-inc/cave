# CAVE releases

This is the release repository for CAVE (Confidential And Verifiable Enclave), the keyless Aside Vault enclave. It holds the deploy side; signing comes from **Shipside**, Aside's general 2-of-3 release chain (at-inc/shipside):

- Shipside's spec and verifiers cover the statement, signatures, TUF trust, Rekor and the bundle (`spec/FORMAT.md`, profile `nitro` in Appendix A.1).
- The key ceremony is Shipside's guide, [`docs/CEREMONY.md`](https://github.com/at-inc/shipside/blob/main/docs/CEREMONY.md).
- Day-to-day release operation is Shipside's [`docs/OPERATOR.md`](https://github.com/at-inc/shipside/blob/main/docs/OPERATOR.md).

What stays CAVE-specific is in this repository: the reproducible EIF build, the per-release KMS key (E1), key forwarding between releases (E2, in the enclave) and the deploy to the Nitro parents. The Aside Vault design spec, which is internal, covers this in §12 "Release chain"; labels such as E1, E2, F3, G3 or L5 here and in the code name its rules, and each one is described where it is used.

These files are maintained in Aside's private infrastructure repository and copied into at-inc/cave, together with the enclave source in `enclave/`.

```text
shipside/                       vendored Shipside tooling (ts, tools, rust, cpp) at the pinned commit; see shipside/VENDORED.md
ledger/                         staging Shipside ledger for product cave (FORMAT §9): trust/ (dev root), releases/cave/staging/<sequence>/, devlog/
deployments/production/         (in at-inc/cave only) release.json of each deployed production release, committed by deploy.yml
ledger-workflows/               collect.yml and publish.yml for the production ledger repository at-inc/shipside-ledger (not copied to at-inc/cave)
cave-release.json               {channel, sequence} of the next release: the build compiles both in, the draft uses both
shipside.inputs.json            the builder's inputs file: script tools/build.sh, outputs cave.eif, cave-parent, pcrs.json, custom.json
tools/build.sh                  the build step: PROFILE=<channel> VAULT_RELEASE_VERSION=<sequence> enclave/build-eif.sh, custom.json
tools/deploy.sh                 verify the bundle (enclave verifier), check and rebuild artifacts, KMS key, upload, SSM restart
tools/kms-policy.mjs            renders the E1 key policy for one PCR0
deploy/kms-key-policy.template.json   E1 policy for each release's KMS key
.github/workflows/release.yml   Shipside template: pinned builder (ubuntu-24.04-arm, docker mode), draft, pull request for the signers
.github/workflows/collect.yml   Shipside template: collects signatures from pushes and PR comments
.github/workflows/publish.yml   Shipside template: Rekor or dev log, bundle, tag, deploy hook
.github/workflows/deploy.yml    runs deploy.sh on Shipside's deploy hook (repository_dispatch shipside-release)
```

## Flow

1. **Build.** `release.yml` calls the approved reusable builder (`at-inc/shipside/.github/workflows/build.yml@<commit approved in targets>`, `runner: ubuntu-24.04-arm`, `docker: true`). The builder runs `tools/build.sh`, which takes the sequence and channel from `cave-release.json`, and attests `cave.eif` and `cave-parent` with GitHub Artifact Attestations. Then `shipside draft --custom enclave/out/custom.json` writes the statement:
   - product `cave`, channel `production` or `staging`;
   - `sequence` = the compiled-in release version;
   - `custom.nitro` = PCR0-2;
   - `predecessors` = the release ids allowed to forward keys (E2).
2. **Sign.** Signers review and sign with Shipside's signer tools. For production, targets' product policy (§5.4) makes every signer rebuild with `tools/build.sh` (which runs `enclave/build-eif.sh`) and refuse unless all three PCRs equal `custom.nitro`. The rebuild runs Docker, which is root-equivalent, so it happens on a separate machine or VM with no signer material: `shipside-signer rebuild … --out rebuild-N.json` there, then `sign … --rebuild-output rebuild-N.json` on the signing machine (Shipside `docs/OPERATOR.md`). Staging rebuilds in-process, or not at all.
3. **Publish.** At 2 of 3, Shipside uploads to Rekor and assembles `bundle.json`. Production uses the public Rekor; staging uses the dev log in `ledger/devlog`. Shipside then commits the bundle and fires `repository_dispatch shipside-release`.
4. **Deploy.** `deploy.yml` runs `tools/deploy.sh <channel> <sequence>`. For production it reads the bundle from at-inc/shipside-ledger at the tag `shipside/cave/production/<sequence>` and records the deployed `release.json` in `deployments/production/<sequence>/` here. The release lands in `s3://aside-vault-releases-617255150927/releases/<channel>-<sequence>/`:
   - `release.json` = `{version, pcr0, releaseId, kmsKeyArn, profile, channel, bundle, genesis? | predecessorUrl?}`;
   - the parents then run the `aside-vault-deploy` SSM document.
5. **Enclave boot.**
   1. The enclave verifies the bundle against its compiled-in Shipside root, for product `cave` and its own channel.
   2. It checks that `custom.nitro` equals its NSM PCRs and that `sequence` equals its compiled-in version.
   3. A first release creates its service keys. A successor receives them from a predecessor after E2: the successor's `predecessors` lists the giver's release id, its sequence is greater, and its attestation carries its release id.

## Repository setup (at-inc/cave)

Set these once, by hand:

- **Shipside access.** at-inc/shipside's Actions access is set to "organization", so `uses: at-inc/shipside/.github/workflows/build.yml@…` resolves. That is the only use of the private Shipside repository: the tooling is vendored in `shipside/`.
- **Variable `DEPLOY_ROLE_ARN`.** Set it to `arn:aws:iam::617255150927:role/aside-vault/aside-vault-release-deploy` (staging). Production deploys assume `aside-vault/aside-vault-production-release-deploy`, named in `deploy.yml`: the production CAVE has its own VPC, buckets, roles, SSM document and parents (`aside-vault-production-*`, instances tagged `aside:stack=vault-production`), and its NLB serves `cave.aside.com`.
- **Environment `release`.** It must exist; it is the only one the deploy role trusts.
- **Deploy hook (staging).** It needs no token: publish dispatches `shipside-release` to this repository with `github.token`. GitHub lets that event start a run.
- **Secret `SHIPSIDE_LEDGER_TOKEN`.** A fine-grained token with Contents and Pull requests write on at-inc/shipside-ledger only. `release.yml` uses it to push the production release branch and open its pull request there. Reading the ledger (public) needs no token.

## Production ledger repository (at-inc/shipside-ledger)

Production releases are signed, collected and published in at-inc/shipside-ledger, not here. Its top level is the ledger: `trust/` (root 1 and targets 1 from the 2026-12-04 key ceremony), `keys/`, `builders/`, `ceremonies/` and `releases/cave/production/<sequence>/`. Its `.github/workflows/collect.yml` and `publish.yml` are copies of `ledger-workflows/` here. They run the vendored tooling and the pinned root `enclave/deploy/shipside-root.json` from at-inc/cave's default branch (public, no token), log to the public Rekor, and accept only product `cave` for now.

Set there, by hand:

- **Variable `SHIPSIDE_DEPLOY_REPO`** = `at-inc/cave`, and **secret `SHIPSIDE_DEPLOY_TOKEN`**: a fine-grained token with Contents write on at-inc/cave only, for the `repository_dispatch` that starts `deploy.yml`. Without them publish skips the hook.
- **Optional:** `SLACK_BOT_TOKEN`, `SLACK_RELEASE_WEBHOOK` and variable `SLACK_NOTIFY_USERS` for the bot. Without them the notices only print.

Production signers work in a clone of at-inc/shipside-ledger:

```sh
git clone https://github.com/at-inc/shipside-ledger && cd shipside-ledger
git fetch origin shipside/cave/production/<n> && git switch shipside/cave/production/<n>
shipside-signer sign --ledger . --product cave --channel production --sequence <n> --release <id> --yubikey
```

When the newest targets' product policy requires a rebuild for production, rebuild on a separate machine first and add `--rebuild-output rebuild-<n>.json`.

Then push `releases/cave/production/<n>/sigs/` to that branch, or paste the `shipside-sig/v1` line on its pull request. The draft notice lists the exact commands.
- **Optional:** `SLACK_BOT_TOKEN` and `SLACK_NOTIFY_USERS` for the Shipside bot.

To release:
1. Commit `cave-release.json` with the next sequence.
2. Run `release` with a display version.
3. Signers sign on the pull request.
4. At the threshold, publish and deploy run by themselves.

The pinned Shipside builder commit (now `4b84a0d`) appears in the three template workflows. It must equal the builder approved in the latest targets of both ledgers (`ledger/` and at-inc/shipside-ledger), which also pins the build mode (`ubuntu-24.04-arm`, docker); signer tools refuse a build whose attested `build-manifest.json` shows another mode. Signers pin CAVE's root per channel once: `shipside-signer config --channel staging --root enclave/deploy/shipside-root-staging.json`, and for production the root/1 payload from the ceremony record. The vendored tooling in `shipside/` may be newer than the builder commit (see `shipside/VENDORED.md`); the builder pin moves only with a new targets version in each ledger.

## Channels and trust

- **Production:** images compile in only the Shipside production root (`enclave/deploy/shipside-root.json`). There is no production root until the Shipside ceremony, so a production image refuses to boot until then.
- **One ledger per channel.** Each channel has its own root chain (FORMAT §8.1 channel binding), so production lives in its own repository, at-inc/shipside-ledger, and staging in `ledger/` here. Release branches are `shipside/cave/<channel>/<sequence>`, in the repository of their ledger; this repository's collect and publish handle staging only. The dev keys never touch the production ledger: its trust comes only from the ceremony's hardware keys and the public Rekor.

## Production key ceremony (once)

Done on 2026-12-04, following Shipside's `docs/CEREMONY.md` §1 in a checkout of at-inc/shipside-ledger (the ledger is its top level):

1. Builder entry, the same one staging approves (`4b84a0d`, `ubuntu-24.04-arm`, docker):
   `shipside trust builder github --workflow at-inc/shipside/.github/workflows/build.yml --commit 4b84a0d17a284659d88196b9d38456d428c5ed8f --products cave --sigstore github --mode ubuntu-24.04-arm,docker > builders/github-build.json`
2. CAVE's product policy, `cave-policy.json`:
   `{"rebuild": {"channels": ["production"], "command": ["tools/build.sh"], "compare": {"kind": "nitro-pcrs", "path": "enclave/out/pcrs.json"}}}`
3. `shipside trust init --ledger . --channel production … --role cave … --role-full-review production --builder builders/github-build.json --product-policy cave=cave-policy.json` (needs Shipside tooling with `--product-policy`, at-inc/shipside#39), then sign, `rekor upload` and `trust envelope` root 1 and targets 1.
4. Commit trust/, the enrolment evidence and `ceremonies/<date>.md` in at-inc/shipside-ledger, and tag `shipside/root/1` and `shipside/targets/1` there. In a reviewed change here, replace `enclave/deploy/shipside-root.json` with the exact bytes of its `trust/root/1.payload.json` (this moves PCR0).
5. Each signer pins the production root: `shipside-signer config --channel production --root trust/root/1.payload.json` (from the ceremony record in at-inc/shipside-ledger).

The first production release still needs `deploy/cave-keys.production.json` (caller and capability keys) and the production AWS stack; `deploy.sh production` refuses without them.
- **Staging:** images (`PROFILE=staging`, `--features staging`, logging `STAGING BUILD`) compile in the dev root of `ledger/trust/root/1.json`. That root uses Shipside's public dev keys, so anyone can sign under it. A staging bundle checked under production trust fails with `E_TARGETS_SIGNATURES`, and a production-signed statement for channel `staging` fails with `E_CHANNEL`. `deploy.sh production` always rebuilds, and it refuses any PCR0 ever deployed as staging. Each release key is bound to one PCR0.

## What the deploy role can do

`aside-vault-release-deploy` (Pulumi, in Aside's private infrastructure repository) is trusted only by `repo:at-inc@132670547/cave@1471714225:environment:release` (GitHub's immutable subject for at-inc/cave). It may:

- `kms:CreateKey` for symmetric keys tagged `aside:stack=vault`, with `BypassPolicyLockoutSafetyCheck`. It gets no rights on existing keys beyond what each key's policy grants (DescribeKey, GetKeyPolicy).
- Write release objects and the `current` pointer. Versioned paths are write-once through `If-None-Match`.
- `ssm:SendCommand` with the `aside-vault-deploy` document, on instances tagged `aside:stack=vault` only.

IAM cannot constrain the policy body passed to `CreateKey`. So the enclave reads its own key before its first `Decrypt` or `GenerateDataKey` (F3):
- `GetKeyPolicy` must equal the template rendered for its own PCR0;
- `DescribeKey` must show AWS_KMS origin, no custom key store, not multi-region, SYMMETRIC_DEFAULT, ENCRYPT_DECRYPT, and enabled;
- `ListGrants` must be empty.

## Threat table

This adds the CAVE-specific rows to Shipside's threat model (`spec/THREAT-MODEL.md`), which covers CI, the source host, the signers, Rekor and chat.

| Compromised | Can do | Cannot do | Why |
| --- | --- | --- | --- |
| `aside-vault-release-deploy` role / GitHub OIDC | Deploy any EIF to the parents, create keys with any policy, restart or stop enclaves | Get service keys or user secrets into an unsigned image, or sneak a reader onto a release key | Old enclaves forward keys only to a successor with a verified Shipside bundle (E2). Clients seal only to one (L5). A new enclave refuses a key that differs from the template or has grants (F3). |
| Pipeline confusion: staging deployed as production | Nothing | Run a staging image with production trust | The PCRs differ (channel and sequence are compiled in). The roots are separate. The production rebuild policy holds. `deploy.sh` refuses staging PCR0s. A production enclave has no dev root. |
| AWS deployer or a SecurityAdmins session | Everything the deploy role can, plus delete keys, delete sealed state, stop instances | Decrypt with a release key, read entry bodies, rewrite log entries within retention | Key policies allow Decrypt only with an attestation of the release's PCR0. The log is Object Lock COMPLIANCE and HPKE-sealed. |
| Parent instance (root on the host) | Drop, delay or replay traffic; stop the enclave | Read enclave memory, get KMS plaintext, forge attestations | Nitro isolation. KMS returns `CiphertextForRecipient`. |
| NLB / ACM / TLS at the NLB | See request metadata | Read secrets | Every secret is sealed at the application layer to an attested key (Aside Vault spec §12, Transport). |

Expected result for every operator piece: deny service, never disclose.

## Needs from other lanes

- **enclave:** keep `enclave/deploy/kms-key-policy.template.json` byte-identical to `deploy/kms-key-policy.template.json` here. `enclave/build-eif.sh` must stay reproducible on `ubuntu-24.04-arm` and Apple Silicon. The `verify-bundle` example must use the enclave's compiled-in root.
- **Shipside:** the reusable builder needs an `ubuntu-24.04-arm` runner and a Docker mode for `build-eif.sh`. The production root comes from the ceremony.

## License

MIT, see `LICENSE`. The vendored Shipside code in `shipside/` and `enclave/crates/shipside-verify/` is Apache-2.0; see `NOTICE` and `shipside/LICENSE`.
