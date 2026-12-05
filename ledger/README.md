# CAVE staging ledger (Shipside, dev root)

Shipside ledger (`spec/FORMAT.md` §9 in at-inc/shipside) for CAVE's **staging** channel. It was made with `shipside trust init --dev-log` and signed with the PUBLIC dev test keys `signer-1..3` (secret = SHA-256("shipside-dev/<label>")). The dev log key is `log`, with origin `shipside-dev-log - 0`. Anyone can sign under this root, so it is trusted only by staging images (`--features staging`) and by Debug or dev clients. Production images compile in only the production root, and a staging bundle fails there with `E_TARGETS_SIGNATURES`.

- `trust/root/1.json`: dev root 1, expires 2028-11-25. Its payload (`1.payload.json`) is compiled into staging images as `enclave/deploy/shipside-root-staging.json`, and into bro and iOS dev trust.
- `trust/targets/1.json`: targets 1, expires 2027-11-25. It delegates `cave` to signer-1..3 (2 of 3) and approves the dev builder `dsse:dev-builder@93aed2…`.
- `devlog/`: the file-backed dev log (entries and checkpoint key config).
- `releases/cave/staging/<sequence>/`: one directory per staging release (statement, sigs, provenance, bundle).
