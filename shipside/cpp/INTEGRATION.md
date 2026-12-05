# Integrating the Shipside verifier into a Chromium fork

This explains how a Chromium-based browser checks Shipside bundles for the
components it installs (CRX3 packages delivered by an Omaha-protocol server)
and for its own updates. It describes changes made **in the fork**. Nothing
here edits Chromium upstream.

Shipside is **an extra check on top of CRX3. It never replaces it.** CRX3
still proves which publisher key signed the package (the component's
`GetHash()` / the updater's pinned key). Shipside adds that two of three human
signers approved this exact file, that an approved builder built it, and that
the approval is in Rekor. An install goes ahead only if both checks pass.

## 1. Add the library

- Copy `cpp/` to `//third_party/shipside/` (keep `include/`, `src/`, `BUILD.gn`,
  and `tests/` if you want the tests) and add a `README.chromium` and the
  `LICENSE`.
- Depend on `//third_party/shipside:shipside_verify`. It is a `source_set`
  that depends only on `//third_party/boringssl` and uses only BoringSSL APIs
  that OpenSSL 3 also has (`EC_KEY`, `ECDSA_do_verify`, `SHA256`).
- The code builds with `-fno-exceptions -fno-rtti`, has no static
  initializers and allocates in proportion to its input. Inputs are capped at
  an 8 MiB bundle and 1 MiB per payload. JSON is never turned into a tree:
  values are views into the input buffer, and nesting is capped at 32.
- Run `shipside_verify_tests` (GN target) against `vectors/v1` in CI. The
  vectors are the cross-language contract.

## 2. Compile in the trust anchors

For each channel the browser accepts (D9: production builds carry only the
production root):

- **Trusted root.** Put the canonical payload bytes of root metadata version
  N in a generated header, for example
  `constexpr uint8_t kShipsideProductionRoot[] = {...};`. Generate it with a
  GN `action` from a checked-in `root.json` so reviewers see the JSON.
  Changing it is a reviewed source change.
- **Compiled-in floors.** Add a table `{product, channel, min_sequence}`, for
  example `{"cave", "production", 12}`, for releases that must never be
  installed again.
- **Product ids.** Map each component (by its CRX id) to its Shipside product
  id and channel. The browser itself is product `browser` (or whatever the
  targets delegate).

## 3. Per-product state

Keep one record per (product, channel) in **Local State** (the browser-wide
`PrefService`, not a profile), registered as a dictionary pref, for example
`shipside.state.<product>.<channel>`:

```json
{"rootVersion": 3, "targetsVersion": 7, "floor": 12, "trustedRoot": "<base64 root payload>"}
```

- **Trusted root to pass in.** Use the stored `trustedRoot` if its version is
  at least the compiled-in root's version. Otherwise use the compiled-in
  bytes. If the stored value is missing or corrupt, fall back to the
  compiled-in root. Never fall back to "no check".
- **State to pass in.** `rootVersion` and `targetsVersion` come from the
  record (0 if none). `floor` is the larger of the stored floor, the
  compiled-in floor and, if you require strict upgrades, the installed
  sequence + 1.
- **Write back** `Verified::new_state` and `Verified::root_payload` only after
  the install has finished (FORMAT.md §7.2), not when verification succeeds.
- The standalone updater (`//chrome/updater`) has no Local State. Keep the
  same record in the updater's own persisted prefs, keyed by app id.

## 4. Order of operations (every install and update)

```text
1. update check (Omaha)  ->  package URL + bundle URL (same version)
2. download package (.crx3) and bundle (.shipside.json)
3. VerifyBundle(bundle, {trustedRoot, state, now, product, channel})
4. VerifyArtifact(statement, <crx file name>, <crx bytes>)    // or the digest form
5. CRX3 verification (publisher key) and unpack                // unchanged
6. install (OnCustomInstall / installer)
7. on success: persist new_state + root_payload
```

Steps 3 and 4 run **before** the CRX is unpacked or any byte of it is
interpreted. If any step fails, the whole install fails. Do not retry without
Shipside, and do not install "but warn".

`now` is `base::Time::Now().ToTimeT()`. A wrong clock can only make
verification fail, by making the root or targets look expired. It cannot make
an unapproved release pass, because thresholds, the Rekor log and the floors
do not depend on time.

## 5. Where to hook it in

### Components (component updater)

`component_updater::ComponentInstallerPolicy` receives the component only
after `update_client` has verified the CRX3 signature and unpacked it.
`OnCustomInstall(manifest, install_dir)` and `VerifyInstallation(manifest,
install_dir)` get the unpacked directory, not the CRX file. That leaves two
options. Use the first, and add the second for defence in depth:

1. **Check the CRX bytes in the update pipeline (preferred).** In the fork's
   `update_client`, right after the download finishes and before the unpack
   step, fetch the bundle and run steps 3 and 4 on the downloaded file. The
   statement's artifact `name` is the CRX file name. Its `sha256` and `size`
   are the same values the Omaha response already gives for the package.
   Choose the product and channel from the component id. If verification
   fails, report it as an install error and stop. The unpacker never runs.
   Pass the `Verified` result (or just `release_id` and `new_state`) forward
   with the component.
2. **Check the unpacked files in the policy.** In `OnCustomInstall`, which
   runs on a task runner that allows blocking, re-run `VerifyBundle` on the
   bundle saved next to the CRX. Then hash each installed file that the
   statement lists, using `VerifyArtifactDigest` with a streamed SHA-256, and
   return an error result on any mismatch. `VerifyInstallation` should
   re-hash the listed files so the component is not reported ready if they
   were changed on disk. It should **not** re-run `VerifyBundle`: an expired
   root must not stop software that is already installed (D10).

After `ComponentReady(...)` runs, write the new state (section 3) on the UI
sequence.

### The browser updater

In the fork's updater (`//chrome/updater` on macOS and Windows, or your own
updater), add the same steps 2 to 4 between "download complete" and "run the
installer". The product is the browser's product id, the channel is the
install's channel, and the artifact is the update package (CRX3 wrapping the
installer). Also set `floor` = installed sequence + 1 so the updater refuses
to downgrade. Keep the updater's existing CRX3 key pinning.

### Key forwarding and other uses

`Verified::custom_canonical` holds the product-defined data. For the
`nitro` profile (FORMAT.md Appendix A.1), use `GetNitroMeasurements()`,
which parses it strictly and fails with `E_SCHEMA`. Do not read `custom`
yourself.

## 6. What the update server must serve

The Omaha server is untrusted, the same as CI and the CDN. It can withhold
updates but cannot get one accepted. It must:

- serve the bundle for each package version at a URL derived from the
  package URL, `<package url>.shipside.json` (same host and path, same
  version), or as a second URL in the update response if you extend it;
- keep the package's `hash_sha256` and `size` in the update response equal to
  the statement's artifact (`sha256`, `size`);
- serve the bundle as `application/json` over HTTPS. The bundle checks itself
  (signatures, Rekor proofs), so no extra hash of it is needed in the
  response.

A missing bundle, an error response or a bundle larger than 8 MiB is treated
like a failed verification: the update is skipped and the client keeps the
installed version.

## 7. Fail-closed checklist

- Every `VerifyBundle` or `VerifyArtifact` failure stops the install. Log the
  code (`ErrorCode(error)`, for example `E_FLOOR`) and the release id if
  known, and report it through the component's install error.
- Never persist state from a failed or unfinished install.
- Never let a pref, policy or command-line switch turn Shipside off in
  release builds. A developer override, if you add one, must be compiled out
  of official builds.
- An expired root or targets blocks new installs only. Installed components
  keep loading.
