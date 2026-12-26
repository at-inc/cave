# Shipside release tooling

`shipside` drafts release statements, collects signatures, records envelopes in a transparency log,
assembles and cross-checks bundles, watches the log, and notifies the signers. It never holds a
signer's key: humans sign with `shipside-signer` (macOS, YubiKey or Secure Enclave) or the iOS app.
The normative format is `spec/FORMAT.md`; the design is `spec/DESIGN.md`.

```sh
(cd ts && npm ci && npm run build)        # @shipside/verify, used by every check here
(cd tools && npm ci && npm test)          # builds dist/ and runs the tests
node tools/bin/shipside --help
tools/e2e-dev.sh                          # the whole chain offline, dev keys, every verifier CLI
```

Node 22 or newer. Dependencies are exact-pinned (`package-lock.json`): `@noble/curves`,
`@noble/hashes` and the local `@shipside/verify` (`file:../ts`).

For a new root, `trust init --rekor-v1 POINT` explicitly approves the Rekor v1 service and its
P-256 key across signed numeric tree IDs. Use `origin: "rekor.sigstore.dev"` and that key in
the monitor and signer endpoint configuration. Existing `--log ORIGIN=POINT` entries stay exact.
A root bump can use `--remove-rekor-v1` to retire a service key. Its own proof must still verify
against the previous root.

## Commands

All commands that take `--ledger DIR` read and write the ledger layout of FORMAT §9. Diagnostics go
to stderr; stdout carries the result.

| Command | What it does |
| --- | --- |
| `draft --ledger D --product P --channel C --version V (--artifacts-dir DIR \| --artifact F... \| --digests F) [--provenance F \| NAME=F] --repository URL --commit SHA [--ref REF] --builder-id ID [--sequence N] [--floor N] [--custom F]` | Writes `releases/P/C/N/statement.json` (canonical, §6) and `provenance/<artifact>.sigstore.json`. The predecessor is the newest release of P/C with a `bundle.json`; its release id goes in `predecessors`, its commit in `previousCommit`. Refuses a builder not approved for P in the newest targets. For `github-actions` builders the attested `build-manifest.json` must be among the artifact files (with provenance, an approved mode and `hostedRunner: true`); it is listed in `artifacts` and stored as `releases/P/C/N/build-manifest.json`. Prints the release id. |
| `collect --ledger D --product P --channel C --sequence N [--comments F\|-] [--json] [--require-threshold]` | Verifies `sigs/*.json` and comment lines `shipside-sig/v1 <release id> <key id> <base64 sig>` against the statement and the product role; writes valid ones to `sigs/<keyid>.json`; prints `n of t holders` (thresholds count holders, FORMAT §3.1: one person's two keys count once). |
| `rekor upload\|proof --ledger D (--product P --channel C --sequence N \| --kind root\|targets --version N) [--url URL] [--devlog DIR] [--uuid U \| --log-index N] [--dry-run]` | Uploads a `hashedrekord` v0.0.1 entry for the signing digest for EVERY counted signer's signature (the monitor dates an envelope by the entry that completes its threshold), fetches the inclusion proof and checkpoint, checks them as a verifier would, and writes the §4 `rekor` object (`releases/.../rekor.json` or `trust/<kind>/<N>.rekor.json`). **The log is chosen from the parsed statement's channel** (dev/staging: the dev log `D/devlog`; anything else: `https://rekor.sigstore.dev`), or for root/targets from whether the root is a dev root. Dev material is refused for the public Rekor, and non-dev material for the dev log. A new root is logged under a key that counted against the old root (§7.3 step 2.5). |
| `devlog init\|append\|entry\|checkpoint\|serve --dir DIR` | File-backed append-only RFC 6962 log for dev and staging with Rekor v1 shapes (bodies, `/api/v1` LogEntry JSON, C2SP checkpoints with origin `shipside-dev-log - 0`, signed by the public dev key `log`). `serve --port N` answers the Rekor v1 API subset Shipside uses (entries, retrieve, index search, log info) on 127.0.0.1, e.g. as a local mock for `rekor --url` and `monitor --rekor-url`. |
| `assemble --ledger D --product P --channel C --sequence N --trusted-root F [--require ts,rust,cpp,swift] [--now N]` | Builds `bundle.json` (all roots, newest targets, the release with its valid signatures and `rekor`, provenance attachments) and checks it with `@shipside/verify` in-process and with every verifier CLI found; fails on any disagreement or rejection. |
| `verifiers` | Lists the verifier CLIs found: `ts/bin/shipside-verify`, `rust/target/{release,debug}/shipside-verify`, `cpp/out/shipside-verify`, `swift/.build/{release,debug}/shipside-signer verify`. Override with `SHIPSIDE_VERIFY_TS/RUST/CPP/SWIFT` (a command; `skip` to skip). |
| `sign-dev key\|release\|metadata\|provenance\|hashedrekord --label L ...` | DEV ONLY. Signs with public test keys (below). Refuses unless the statement's parsed channel is `dev` or `staging` and the ledger's newest root is a dev root (only `x-shipside-hardware: "dev"` keys and dev logs), or the root/targets payload belongs to a dev root. |
| `trust init\|bump root\|bump targets\|envelope\|builder github\|builder dsse` | Ceremony helpers (`bump --kind root\|targets` works too). Roots carry a holder registry `x-shipside.holders`: `--holder ID=KEY[,KEY2]` (one or two keys per holder), `--key KEY` (its own holder), `--root-only ID`; root bumps also take `--add-key ID=KEY`, `--remove-key ID=KEY`, `--replace-key ID=OLD,NEW`, `--recover ID=KEY[,KEY2]` (sets `"recovery": true` on that holder only), `--remove-holder ID`, and print what the new root needs: old and new holder thresholds, each new key's proof of possession, and each changed holder's consent (FORMAT §7.3 step 2.5, §8.3 item 4); `trust envelope` refuses until they are there. Both follow the verifier's holder rules (and use its `checkHolderRules` with the chain's history): the first registry keeps every legacy key under its own holder and every legacy key signs; a holder cannot be removed and another added in one root; a recovery marker excuses consent only if the previous root did not already carry one for that holder; a key never moves between holders, even over several versions. Targets delegations may only use keys registered under a non-root-only holder; `--role-key KEY+full` marks `x-shipside-review: "full"` and `--role-full-review CHANNEL` sets the role's `x-shipside-full-review`. `--product-policy P=FILE` (or inline JSON) writes product P's signer policy `x-shipside.products.P` (FORMAT §5.4: `{"rebuild": {channels, command, env, compare}}`, checked as strictly as the signer tools read it) and `--remove-product-policy P` drops it; bumps carry policies over. A note is printed when a policy skips the targets' channel or names a product no role is delegated. `init`/`bump` write draft payloads `trust/<kind>/<N>.payload.json` bound to a channel (`--channel C` is required and written as `x-shipside.channel`; a bump cannot change it) (keys from key-object files or `dev:<label>`, roles, thresholds, `x-shipside` logs, product delegations, builder entries, expiry: root at most 730 days, targets at most 365). They never sign. Signers put signatures in `trust/<kind>/sigs/<N>/<keyid>.json`; `rekor upload --kind` logs it; `envelope` checks the thresholds and writes `trust/<kind>/<N>.json`. `builder github ... --mode RUNNER[,docker]` (repeatable) prints a §5.3 builder entry with its approved `modes`. Duplicate delegations (B.15) are refused when writing or bumping targets. |
| `provenance check --ledger D --product P --channel C --sequence N [--artifacts DIR] [--allow-partial]` | For each artifact: the provenance file hashes to `builder.provenance[].sha256`, and verifies against the builder entry. `github-actions`: `gh attestation verify <artifact> --bundle F --repo <source repo> --signer-workflow <workflow> --signer-digest <approved commit> --source-digest <statement commit> --deny-self-hosted-runners --format json`, then explicit checks of the certificate fields gh returns (issuer, Build Signer URI and Digest, Runner Environment `github-hosted`, Source Repository URI and Digest, predicate type, subject digest); and the ledger's `build-manifest.json` (`{runner, docker, hostedRunner, inputsPath, inputsSha256}`) must match its statement entry, be bound to each artifact's attestation by exactly one subject named `build-manifest.json` with its digest, name an approved `github.modes` mode and say `hostedRunner: true`. Without the artifact files only the bundle hash and subject digest are checked (`PART`). `dsse-key`: envelope, threshold of distinct builder keys, Rekor proof, in-toto fields, with `@shipside/verify`. |
| `monitor --ledger D --trusted-root F [--logs F] [--devlog DIR] [--out F.md] [--json F]` | Pins the root (no default), walks the chain of root and targets envelopes stored at their own §9 paths in tagged commits, and watches every key of every verified root and targets version (including all delegated roles). Logs are searched through endpoints keyed by origin AND public key (`--logs`: `{"logs":[{"origin","public","url" or "devlog"}]}`; the standard dev log maps to `D/devlog`); a listed log without an endpoint is a finding, and so is any change to a root's log list. An entry is explained only by an envelope at its own path (never an attachment) in a tagged commit that verifies under the chain: roots by both thresholds; targets and releases in LOG order, not git order (by log index, or integrated time across logs): an envelope's position is where its threshold of logged signatures is reached (per counted key its earliest entry, then the k-th of those; an earlier entry by one key cannot move it earlier), and a targets version must meet the targets threshold of the root governing at that position, the governing root never decreases as targets versions increase, and a release must pass §7.3 from the pinned root with expiry ignored using exactly the newest root and targets logged before it (`stale-trust` otherwise). Channel binding: roots, targets and releases must carry the pinned root's `x-shipside.channel` (a missing one is a warning, a different one a finding). Holders: thresholds count holders; a release counted with fewer than 2 distinct holders is a finding; every holder change a person must confirm is a `holder-change` finding (a recovery marker, a holder added or removed, the first registry, a key added to a holder, a key ever under two holders over the whole chain), and all holder changes are listed in the report. Other findings: entries whose log id is not the listed key, tags whose envelope is missing or does not verify, conflicting versions, release forks. Exit 0 none, 1 findings, 2 the monitor could not run. |
| `bot <event> --ledger D --product P --channel C --sequence N [--pr URL] [--run URL] [--artifacts DIR] [--trusted-root F] [--print] [--json] [--no-send] [--strict]` | Chat notifications, below. |
| `info (--branch shipside/P/C/N \| --product P --channel C --sequence N) [--ledger D]` | Validated `key=value` lines from the parsed statement, for workflows. |

### Dev keys (public test keys)

`sign-dev` and the dev log use software keys whose secret is `SHA-256("shipside-dev/<label>")`.
**Anyone can recompute them; they protect nothing.** Labels: `signer-1`, `signer-2`, `signer-3`,
`signer-4`, `signer-5`, `signer-6` (dev signers; the e2e gives holder alice two of them), `log` (dev log checkpoints), `builder` (dev `dsse-key` builder). Dev roots
list only such keys; production roots never do, so a dev signature can never count for production.

### The bot (DESIGN D8)

`shipside bot draft|signature|threshold|rekor|published|deploy --status start|success|failure|monitor-alarm --report F|test`.

- Messages are Slack Block Kit: a header that says what happened and what to do, the key facts in
  fields, the independent check as its own line, and buttons for the PR, the run and the iOS app.
  `text` holds a one-line summary for notifications. If Slack refuses the blocks, the bot posts the
  same content again as plain text. `--print` (and `--no-send`) writes the message as text, `--json`
  the Slack payload. Payload snapshots of every event are in `test/snapshots/bot/`; after an
  intended change, run `UPDATE_SNAPSHOTS=1 npm test` and review their diff.
- Draft messages carry the release id, product, channel, version, sequence, the commit range with a
  compare link, the builder id (and runner/mode from `build-manifest.json` when at hand), a deep link
  `shipside://review?ledger=<url>&product=…&channel=…&sequence=…&release=<id>` for the iOS app, and the
  exact `shipside-signer sign …` command, without trust flags: signers' tools use the root they
  pinned at enrollment (`shipside-signer config --channel C --root FILE`). For dev/staging it adds
  `--devlog <ledger>/devlog` (the dev log origin has no URL). For a first release it posts a warning
  instead of adding the signer's first-release flag: the signer decides.
- When the newest targets' product policy requires a rebuild for a channel that is not dev or
  staging (FORMAT §5.4), the draft gives three steps instead: fetch the branch and take the targets
  payload, `shipside-signer rebuild …` on a separate machine with no signer material, then
  `sign … --rebuild-output rebuild-<n>.json`. It leaves out the iOS link (the app refuses such
  releases). Statement values that are not plainly shell-safe become placeholders in commands.
- At every event the bot independently re-verifies what exists so far (statement well-formed,
  delegation and builder approval, predecessor link with a historical bundle check, provenance,
  signatures and the bundle with `@shipside/verify`) and says whether that check passed or failed
  (with the code). It never approves, and nothing reads its output; the draft says so.
- Message text is built only from parsed values (printable-ASCII Shipside JSON, escaped for Slack)
  and URLs it validated; links that fail validation get no button.
- Delivery: a DM to each member id in `SLACK_NOTIFY_USERS` with `SLACK_BOT_TOKEN`
  (`conversations.open` + `chat.postMessage`, bot scopes `chat:write`, `im:write`); otherwise the
  incoming webhook `SLACK_RELEASE_WEBHOOK`. A failed post never fails a step unless `--strict`.

## Environment variables

| Variable | Used by | Meaning |
| --- | --- | --- |
| `SLACK_BOT_TOKEN` | bot | Slack bot token (secret). Never printed. |
| `SLACK_NOTIFY_USERS` | bot | Comma-separated Slack member ids to DM. |
| `SLACK_RELEASE_WEBHOOK` | bot | Incoming webhook URL (secret), fallback when there is no bot token. |
| `SHIPSIDE_TRUSTED_ROOT` | assemble, bot, monitor | Pinned root payload file (from the ceremony record). Required unless `--trusted-root` is given; never defaults to the ledger. |
| `SHIPSIDE_REKOR_URL` | rekor | Log URL override (a local mock); dev material is still refused for the public Rekor. |
| `SHIPSIDE_VERIFY_TS`, `_RUST`, `_CPP`, `_SWIFT` | assemble, verifiers | Verifier CLI commands, or `skip`. |
| `SHIPSIDE_GH` | provenance | `gh` binary (default `gh`); needs `GH_TOKEN` for GitHub's Sigstore instance. |
| `GITHUB_SERVER_URL`, `GITHUB_REPOSITORY`, `GITHUB_RUN_ID` | bot | Links (set by Actions). |
| `E2E_SKIP_BUILD`, `E2E_REQUIRE`, `E2E_MAKE_ARGS` | e2e-dev.sh | Use prebuilt CLIs; fail if one is missing; extra `make` arguments. |

## Workflows, secrets and variables

Every action is pinned by commit SHA; every workflow has `permissions: {}` at the top and minimal
per-job permissions; there are no caches and no `pull_request_target`.

| Workflow | Trigger | Job permissions | Secrets | Variables |
| --- | --- | --- | --- | --- |
| `build.yml` | `workflow_call` (inputs `config`, `runner` in {`ubuntu-24.04`, `ubuntu-24.04-arm`}, `docker`) | check: none; build: `contents: read`; attest: `id-token: write, attestations: write, contents: read, actions: read` (finds its own job record, then the build job by name, and requires runner group id 0 and exactly the requested label) | none | none |
| `release.yml` | `workflow_dispatch` | build: as above; draft: `contents: write, pull-requests: write`; notify: `contents: read, attestations: read` | `SLACK_BOT_TOKEN`, `SLACK_RELEASE_WEBHOOK` (optional) | `SLACK_NOTIFY_USERS` |
| `collect.yml` | push to `shipside/**` touching `sigs/`; `issue_comment` with `shipside-sig/v1` | collect: `contents: write, pull-requests: read, issues: read`; notify: `contents: read`; publish: as below | the bot's, `SHIPSIDE_DEPLOY_TOKEN` (passed to publish) | `SLACK_NOTIFY_USERS` |
| `publish.yml` | `workflow_call` from collect; `workflow_dispatch` | publish: `contents: write, pull-requests: write`; deploy-hook: none (uses its own token); notify: `contents: read` | `SHIPSIDE_DEPLOY_TOKEN` (optional; fine-grained token with Contents write on the deploy repository, for `repository_dispatch`), the bot's | `SHIPSIDE_DEPLOY_REPO` (optional, `owner/repo`), `SLACK_NOTIFY_USERS` |
| `monitor.yml` | schedule (every 6 h), `workflow_dispatch` | monitor: `contents: read`; alarm: `issues: write`; notify: `contents: read` | the bot's | `SLACK_NOTIFY_USERS` |
| `notify.yml` | `workflow_dispatch` | `contents: read` | `SLACK_BOT_TOKEN`, `SLACK_RELEASE_WEBHOOK` | `SLACK_NOTIFY_USERS` |
| `ci.yml` | push to main, pull_request | `contents: read` | none | none |

Workflows read the pinned root from the default branch's checkout (`PINNED_ROOT`, here
`examples/demo/pinned-root.json`, written by `tools/e2e-dev.sh` for the dev demo), never from the
ledger or a release branch.

The deploy hook sends `repository_dispatch` with event type `shipside-release` and payload
`{product, channel, sequence, releaseId, bundle, ledger, tag}`. It is a trigger, not trust: the
deploy side must fetch the bundle and verify it itself with a pinned root.

The monitor is meant to run in an account the release operators do not control (a fork or mirror in
a separate organization with its own webhook); the copy here is a convenience.
