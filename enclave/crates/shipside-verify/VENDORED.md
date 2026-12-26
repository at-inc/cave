# Vendored: shipside-verify

- Upstream: https://github.com/at-inc/shipside, directory `rust/shipside-verify`
- Commit: `4c2d611f81804e82f1658c6a7d921188083ccee6`
- License: Apache-2.0 (upstream `LICENSE`)

Vendored as a path dependency so the EIF build (`cargo fetch --locked`, then `cargo build --offline`) needs no git
or network access for it. Its two dependencies (`p256`, `sha2`) come from crates.io and are pinned in
`enclave/Cargo.lock` like every other crate.

## What differs from upstream

- `src/` is byte-identical (hashes below).
- `Cargo.toml`: the `[workspace.package]` values (`version`, `edition`, `license`, `rust-version`, `repository`) are
  written out instead of inherited from the upstream workspace, and `publish = false` is added. Dependencies are
  unchanged.
- `tests/` is not vendored: upstream tests read the full `vectors/v1` tree. A subset of those vectors runs in
  `enclave/crates/cave-core/tests/shipside.rs` instead.

## Source hashes (`shasum -a 256 src/*.rs`)

```text
c6aef6093132ce253ba61075d2a4e0c3bbd2a5e50395070a42e11c8fe5835300  src/crypto.rs
00fa94fc9d65a37308a21199cc7db04e359287eab161389e7491016a9bbc0e54  src/encoding.rs
12455b5bd90e79a3ec6c10c4f78a7da5d16ac79b20928becc1146c572abcf512  src/error.rs
13d6720c5145d39b57f592e9433b09bf47887a38397d79a29821b2e5498115bd  src/json.rs
f21b72f7f82650f3afe613b9e8a7c116f9c3f27582b1c299be214a0e3907a111  src/lib.rs
634d55f86f5b4a899826eb9f2f2d7a0539b45989eb7cce5a293acc104630159b  src/metadata.rs
e0eecae3cb6f7e7ec5c40abb8f00c3c7fd1fbf7d5c333a64bff002c0312e8eec  src/transparency.rs
43da5f08d6fe070d24dd3fe79976e8af8b266cedef44fa7e7e1bf0a12398f40d  src/verify.rs
```
