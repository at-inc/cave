# Vendored: Shipside tooling

Copied from https://github.com/at-inc/shipside at commit `6fb2641a8d68546cb185729071d0eab96728c179`: `ts/` (@shipside/verify), `tools/` (the `shipside` CLI: draft, collect, rekor, assemble, bot), `rust/` and `cpp/` (the verifier CLIs that `assemble --require ts,rust,cpp` cross-checks), and `LICENSE` (Apache-2.0). The files are unmodified.

The workflows run this copy from the default branch, never from a release branch. That keeps the tooling reviewed and pinned without a token for the private at-inc/shipside repository.

The builder the workflows run (`uses: at-inc/shipside/.github/workflows/build.yml@4b84a0d17a284659d88196b9d38456d428c5ed8f`) is pinned separately: `build.yml` is unchanged between that commit and this one, and moving the pin needs a new targets version, signed by the threshold, in each ledger (`ledger/` and at-inc/shipside-ledger). Until then the tooling here may be newer than the builder.

To update the tooling, copy a new commit. To move the builder, also change the commit in the workflows' `uses:` line and in `release.yml`'s `BUILDER_COMMIT`, after the latest targets of both ledgers approve it:

    git -C <shipside> archive <commit> ts tools rust cpp LICENSE | tar -x -C shipside

The tree hash of this copy is the commit's `git rev-parse <commit>:ts` (and so on) for each directory.
ts 5302fd298dbfd7cbbddcab01ba2e80e8c1d5f246
tools 6b0942ff9346c45511c85d6bbdecdcf4a736d490
rust a17dae64170e79e4990a3281c4d99f70fc7d1804
cpp b74128965456ba138a7c8b5c8a93caeee22c33bf
