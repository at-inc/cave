# Vendored: Shipside tooling

Copied from https://github.com/at-inc/shipside at commit `4c2d611f81804e82f1658c6a7d921188083ccee6`: `ts/` (@shipside/verify), `tools/` (the `shipside` CLI: draft, collect, rekor, assemble, bot), `rust/` and `cpp/` (the verifier CLIs that `assemble --require ts,rust,cpp` cross-checks), and `LICENSE` (Apache-2.0). The files are unmodified.

The workflows run this copy from the default branch, never from a release branch. That keeps the tooling reviewed and pinned without a token for the private at-inc/shipside repository.

The builder the workflows run (`uses: at-inc/shipside/.github/workflows/build.yml@4b84a0d17a284659d88196b9d38456d428c5ed8f`) is pinned separately: `build.yml` is unchanged between that commit and this one, and moving the pin needs a new targets version, signed by the threshold, in each ledger (`ledger/` and at-inc/shipside-ledger). Until then the tooling here may be newer than the builder.

To update the tooling, copy a new commit. To move the builder, also change the commit in the workflows' `uses:` line and in `release.yml`'s `BUILDER_COMMIT`, after the latest targets of both ledgers approve it:

    git -C <shipside> archive <commit> ts tools rust cpp LICENSE | tar -x -C shipside

The tree hash of this copy is the commit's `git rev-parse <commit>:ts` (and so on) for each directory.
ts bc3aa282a19d4d501d17c0295831c41c4168f3af
tools 4a0c686cdcf52d99a38915deb6390006d3aeddb6
rust 40528e8c9f6d7ba55ce4bf357ba8a3f770c3ef90
cpp 5b4d78e8ec7465735a0a0c291b74cd48b6ed81ea
