//! Bundle vectors (`vectors/v1/bundles/*.json`).
//!
//! Each invalid vector changes exactly one thing relative to a valid
//! scenario, and expects the code of the first failing check of
//! FORMAT.md §7.3.

use std::rc::Rc;

use shipside_verify::primitives::json::{canonicalize, Value};
use shipside_verify::primitives::{base64_encode, hex_encode, key_id, parse_timestamp};
use shipside_verify::{State, BUNDLE_MEDIA_TYPE};

use crate::*;

pub const NOW: &str = "2026-11-25T00:00:00Z";
pub const ROOT_EXPIRES: &str = "2028-02-29T00:00:00Z";
pub const TARGETS_EXPIRES: &str = "2027-11-25T00:00:00Z";
pub const BUILDER_WORKFLOW: &str = "at-inc/shipside/.github/workflows/build.yml";
pub const OTHER_WORKFLOW: &str = "at-inc/browser/.github/workflows/build.yml";

pub fn ts(t: &str) -> u64 {
    parse_timestamp(t).expect("valid timestamp")
}

pub fn builder_id() -> String {
    format!("github:{BUILDER_WORKFLOW}@{}", fake_hex("builder-commit", 40))
}

pub fn other_builder_id() -> String {
    format!("github:{OTHER_WORKFLOW}@{}", fake_hex("browser-builder-commit", 40))
}

/// Bytes of the test artifact `cave.eif`.
pub fn artifact_bytes() -> Vec<u8> {
    b"shipside test artifact cave.eif\n".repeat(8)
}

// ---------------------------------------------------------------------------
// Documents

pub(crate) fn key_map(labels: &[&str]) -> Value {
    let mut m = std::collections::BTreeMap::new();
    for l in labels {
        m.insert(kid(l), key_obj(l));
    }
    Value::Object(m)
}

pub(crate) fn role(labels: &[&str], threshold: u64) -> Value {
    obj(vec![("keyids", arr(labels.iter().map(|l| s(&kid(l))).collect())), ("threshold", n(threshold))])
}

pub(crate) fn log_entry(origin: &str, label: &str) -> Value {
    obj(vec![("origin", s(origin)), ("public", s(&tkey(label).public_hex()))])
}

/// A root document; keys are the union of the root and targets keys.
pub fn root_doc(version: u64, expires: &str, root: &[&str], root_th: u64, targets: &[&str], targets_th: u64) -> Value {
    let mut all: Vec<&str> = root.to_vec();
    all.extend_from_slice(targets);
    obj(vec![
        ("_type", s("root")),
        ("spec_version", s("1.0.31")),
        ("version", n(version)),
        ("expires", s(expires)),
        ("consistent_snapshot", b(false)),
        ("keys", key_map(&all)),
        ("roles", obj(vec![("root", role(root, root_th)), ("targets", role(targets, targets_th))])),
        ("x-shipside", obj(vec![("logs", arr(vec![log_entry(LOG_ORIGIN, "log")]))])),
    ])
}

pub fn set_logs(doc: &mut Value, logs: &[(&str, &str)]) {
    set(doc, &["x-shipside"], "logs", arr(logs.iter().map(|(o, l)| log_entry(o, l)).collect()));
}

const PROD_ROOT_KEYS: [&str; 3] = ["root-a", "root-b", "root-c"];
const PROD_TARGETS_KEYS: [&str; 3] = ["targets-a", "targets-b", "targets-c"];

pub fn root_v(version: u64) -> Value {
    match version {
        1 => root_doc(1, ROOT_EXPIRES, &PROD_ROOT_KEYS, 2, &PROD_TARGETS_KEYS, 2),
        2 => root_doc(2, "2028-06-30T00:00:00Z", &["root-b", "root-c", "root-d"], 2, &PROD_TARGETS_KEYS, 2),
        3 => root_doc(3, "2028-11-25T00:00:00Z", &["root-c", "root-d", "root-e"], 2, &PROD_TARGETS_KEYS, 2),
        _ => panic!("no root v{version}"),
    }
}

pub fn dev_root() -> Value {
    root_doc(
        1,
        ROOT_EXPIRES,
        &["dev-root-a", "dev-root-b", "dev-root-c"],
        2,
        &["dev-targets-a", "dev-targets-b", "dev-targets-c"],
        2,
    )
}

pub(crate) fn builder_entry(workflow: &str, commit_label: &str, products: &[&str]) -> Value {
    let commit = fake_hex(commit_label, 40);
    obj(vec![
        ("id", s(&format!("github:{workflow}@{commit}"))),
        ("kind", s("github-actions")),
        ("products", arr(products.iter().map(|p| s(p)).collect())),
        (
            "github",
            obj(vec![
                ("workflow", s(workflow)),
                ("commit", s(&commit)),
                ("issuer", s("https://token.actions.githubusercontent.com")),
                ("runnerEnvironment", s("github-hosted")),
                ("sigstore", s("public-good")),
            ]),
        ),
    ])
}

/// A delegated role entry.
pub fn delegation(name: &str, labels: &[&str], threshold: u64, paths: &[&str]) -> Value {
    obj(vec![
        ("name", s(name)),
        ("keyids", arr(labels.iter().map(|l| s(&kid(l))).collect())),
        ("threshold", n(threshold)),
        ("paths", arr(paths.iter().map(|p| s(p)).collect())),
        ("terminating", b(true)),
    ])
}

pub(crate) fn product_policy() -> Value {
    obj(vec![(
        "cave",
        obj(vec![(
            "rebuild",
            obj(vec![
                ("channels", arr(vec![s("production")])),
                ("command", arr(vec![s("enclave/build-eif.sh")])),
                ("env", obj(vec![("PROFILE", s("channel")), ("VAULT_RELEASE_VERSION", s("sequence"))])),
                ("compare", obj(vec![("kind", s("nitro-pcrs")), ("path", s("enclave/out/pcrs.json"))])),
            ]),
        )]),
    )])
}

/// Production targets: delegations for cave and browser, two builders and
/// a product policy (`x-shipside.products`, ignored by verifiers).
pub fn targets_doc() -> Value {
    obj(vec![
        ("_type", s("targets")),
        ("spec_version", s("1.0.31")),
        ("version", n(4)),
        ("expires", s(TARGETS_EXPIRES)),
        ("targets", obj(vec![])),
        (
            "delegations",
            obj(vec![
                ("keys", key_map(&["cave-a", "cave-b", "cave-c", "browser-a", "browser-b"])),
                (
                    "roles",
                    arr(vec![
                        delegation("cave", &["cave-a", "cave-b", "cave-c"], 2, &["cave"]),
                        delegation("browser", &["browser-a", "browser-b"], 2, &["browser"]),
                    ]),
                ),
            ]),
        ),
        (
            "x-shipside",
            obj(vec![
                (
                    "builders",
                    arr(vec![
                        builder_entry(BUILDER_WORKFLOW, "builder-commit", &["cave"]),
                        builder_entry(OTHER_WORKFLOW, "browser-builder-commit", &["browser"]),
                    ]),
                ),
                ("products", product_policy()),
            ]),
        ),
    ])
}

pub fn dev_targets_doc() -> Value {
    obj(vec![
        ("_type", s("targets")),
        ("spec_version", s("1.0.31")),
        ("version", n(2)),
        ("expires", s(TARGETS_EXPIRES)),
        ("targets", obj(vec![])),
        (
            "delegations",
            obj(vec![
                ("keys", key_map(&["dev-cave-a", "dev-cave-b"])),
                ("roles", arr(vec![delegation("cave", &["dev-cave-a", "dev-cave-b"], 2, &["cave"])])),
            ]),
        ),
        (
            "x-shipside",
            obj(vec![("builders", arr(vec![builder_entry(BUILDER_WORKFLOW, "builder-commit", &["cave"])]))]),
        ),
    ])
}

/// The default release statement.
pub fn statement_doc() -> Value {
    let art = artifact_bytes();
    obj(vec![
        ("_type", s("shipside/release/v1")),
        ("product", s("cave")),
        ("channel", s("production")),
        ("version", s("1.4.0")),
        ("sequence", n(17)),
        ("floor", n(15)),
        (
            "artifacts",
            arr(vec![obj(vec![
                ("name", s("cave.eif")),
                ("sha256", s(&hex_encode(&sha256(&art)))),
                ("size", n(art.len() as u64)),
            ])]),
        ),
        (
            "source",
            obj(vec![
                ("repository", s("https://github.com/example-org/cave")),
                ("commit", s(&fake_hex("cave-commit-17", 40))),
                ("previousCommit", s(&fake_hex("cave-commit-16", 40))),
                ("ref", s("refs/tags/v1.4.0")),
            ]),
        ),
        (
            "builder",
            obj(vec![
                ("id", s(&builder_id())),
                (
                    "provenance",
                    arr(vec![obj(vec![
                        ("artifact", s("cave.eif")),
                        ("sha256", s(&fake_hex("provenance-cave.eif", 64))),
                    ])]),
                ),
            ]),
        ),
        ("predecessors", arr(vec![s(&fake_hex("release-16", 64))])),
        (
            "custom",
            obj(vec![
                ("buildNote", s("test vector")),
                ("nested", obj(vec![("list", arr(vec![n(1), n(2), obj(vec![("flag", b(true))])]))])),
            ]),
        ),
    ])
}

fn sha384_hex(label: &str) -> String {
    use sha2::Sha384;
    hex_encode(&Sha384::digest(format!("shipside-test/{label}").as_bytes()))
}

pub fn nitro_custom() -> Value {
    obj(vec![(
        "nitro",
        obj(vec![("pcr0", s(&sha384_hex("pcr0"))), ("pcr1", s(&sha384_hex("pcr1"))), ("pcr2", s(&sha384_hex("pcr2")))]),
    )])
}

// ---------------------------------------------------------------------------
// Envelopes of the default world

pub fn root_env(version: u64) -> EnvSpec {
    match version {
        1 => EnvSpec::new(TUF, root_v(1), &["root-a", "root-b"], RekorSpec::tree(2, 0)),
        2 => {
            // The log entry is under root-a, the first signer: a key of the old root.
            EnvSpec::new(TUF, root_v(2), &["root-a", "root-b", "root-d"], RekorSpec::tree(2, 1))
        }
        3 => {
            // The log entry is under root-b, a key of the old root v2.
            EnvSpec::new(TUF, root_v(3), &["root-b", "root-d", "root-e"], RekorSpec::tree(7, 2))
        }
        _ => panic!("no root v{version}"),
    }
}

pub fn targets_env(doc: Value) -> EnvSpec {
    EnvSpec::new(TUF, doc, &["targets-a", "targets-b"], RekorSpec::tree(7, 3))
}

pub fn release_env(doc: Value) -> EnvSpec {
    EnvSpec::new(RELEASE, doc, &["cave-a", "cave-b"], RekorSpec::tree(13, 9))
}

// ---------------------------------------------------------------------------
// Scenarios

pub enum Expect {
    Ok { root_version: u64, targets_version: u64, floor: u64 },
    Err(&'static str),
}

pub fn ok(root_version: u64, targets_version: u64, floor: u64) -> Expect {
    Expect::Ok { root_version, targets_version, floor }
}

pub type BundleBytes = Rc<dyn Fn(&Value) -> Vec<u8>>;

pub struct Scenario {
    pub name: String,
    pub description: String,
    pub trusted_root: Vec<u8>,
    pub roots: Vec<EnvSpec>,
    pub targets: EnvSpec,
    pub release: EnvSpec,
    pub bundle_edit: Option<Edit>,
    pub bundle_bytes: Option<BundleBytes>,
    pub state: State,
    pub now: u64,
    pub product: String,
    pub channel: String,
    pub expect: Expect,
}

impl Scenario {
    /// The default scenario: production root v1 trusted, no root chain.
    pub fn base(name: &str, description: &str, expect: Expect) -> Scenario {
        Scenario {
            name: name.to_string(),
            description: description.to_string(),
            trusted_root: canonicalize(&root_v(1)),
            roots: Vec::new(),
            targets: targets_env(targets_doc()),
            release: release_env(statement_doc()),
            bundle_edit: None,
            bundle_bytes: None,
            state: State { root_version: 1, targets_version: 3, floor: 12 },
            now: ts(NOW),
            product: "cave".to_string(),
            channel: "production".to_string(),
            expect,
        }
    }

    /// The staging world: a separate dev root, dev keys, a nitro statement.
    pub fn staging(name: &str, description: &str, expect: Expect) -> Scenario {
        let mut stmt = statement_doc();
        set(&mut stmt, &[], "channel", s("staging"));
        set(&mut stmt, &[], "version", s("1.4.0-staging.3"));
        set(&mut stmt, &[], "custom", nitro_custom());
        let mut sc = Scenario::base(name, description, expect);
        sc.trusted_root = canonicalize(&dev_root());
        sc.targets = EnvSpec::new(TUF, dev_targets_doc(), &["dev-targets-a", "dev-targets-c"], RekorSpec::tree(5, 4));
        sc.release = EnvSpec::new(RELEASE, stmt, &["dev-cave-a", "dev-cave-b"], RekorSpec::tree(13, 2));
        sc.state = State { root_version: 1, targets_version: 2, floor: 0 };
        sc.channel = "staging".to_string();
        sc
    }

    pub fn bundle(&self) -> Vec<u8> {
        let mut bundle = obj(vec![
            ("mediaType", s(BUNDLE_MEDIA_TYPE)),
            ("root", arr(self.roots.iter().map(|e| e.build()).collect())),
            ("targets", self.targets.build()),
            ("release", self.release.build()),
            (
                "attachments",
                obj(vec![(
                    "cave.eif",
                    s(&base64_encode(b"{\"mediaType\":\"application/vnd.dev.sigstore.bundle.v0.3+json\"}")),
                )]),
            ),
        ]);
        if let Some(e) = &self.bundle_edit {
            e(&mut bundle);
        }
        match &self.bundle_bytes {
            Some(f) => f(&bundle),
            None => canonicalize(&bundle),
        }
    }

    pub fn vector(&self) -> Value {
        let state = |st: &State| {
            obj(vec![
                ("rootVersion", n(st.root_version)),
                ("targetsVersion", n(st.targets_version)),
                ("floor", n(st.floor)),
            ])
        };
        let expect = match &self.expect {
            Expect::Ok { root_version, targets_version, floor } => obj(vec![
                ("ok", b(true)),
                ("releaseId", s(&hex_encode(&self.release.digest()))),
                ("sequence", self.release.doc.get("sequence").cloned().expect("sequence")),
                (
                    "newState",
                    state(&State { root_version: *root_version, targets_version: *targets_version, floor: *floor }),
                ),
            ]),
            Expect::Err(code) => obj(vec![("ok", b(false)), ("error", s(code))]),
        };
        obj(vec![
            ("name", s(&self.name)),
            ("description", s(&self.description)),
            (
                "input",
                obj(vec![
                    ("bundle", s(&base64_encode(&self.bundle()))),
                    ("trustedRoot", s(&base64_encode(&self.trusted_root))),
                    ("state", state(&self.state)),
                    ("now", n(self.now)),
                    ("product", s(&self.product)),
                    ("channel", s(&self.channel)),
                ]),
            ),
            ("expect", expect),
        ])
    }
}

pub(crate) fn err(code: &'static str) -> Expect {
    Expect::Err(code)
}

pub(crate) fn edit(f: impl Fn(&mut Value) + 'static) -> Option<Edit> {
    Some(Rc::new(f))
}

/// Replace the canonical payload with `bytes`.
fn raw_payload(e: &mut EnvSpec, bytes: Vec<u8>) {
    e.raw = Some(bytes);
}

/// Insert `ins` right after the first occurrence of `needle` in `hay`.
fn insert_after(hay: &[u8], needle: &[u8], ins: &[u8]) -> Vec<u8> {
    let pos = hay.windows(needle.len()).position(|w| w == needle).expect("needle") + needle.len();
    let mut out = hay[..pos].to_vec();
    out.extend_from_slice(ins);
    out.extend_from_slice(&hay[pos..]);
    out
}

fn replace_first(hay: &[u8], needle: &[u8], with: &[u8]) -> Vec<u8> {
    let pos = hay.windows(needle.len()).position(|w| w == needle).expect("needle");
    let mut out = hay[..pos].to_vec();
    out.extend_from_slice(with);
    out.extend_from_slice(&hay[pos + needle.len()..]);
    out
}

/// Grow `custom.pad` until the canonical statement length mod 3 is `rem`.
fn pad_statement(doc: &mut Value, rem: usize) {
    for k in 0..3 {
        set(doc, &["custom"], "pad", s(&"x".repeat(k + 1)));
        if canonicalize(doc).len() % 3 == rem {
            return;
        }
    }
    panic!("cannot pad");
}

/// A key object of `label` with unknown members in the object and keyval.
fn key_obj_extra(label: &str) -> Value {
    let mut o = key_obj(label);
    set(&mut o, &[], "x-note", s("unknown members are part of the key id"));
    set(&mut o, &["keyval"], "x-extra", n(1));
    o
}

/// Replace key `label` in a key map at `keys_path` (and in the role at
/// `role_path`) by `new_obj` stored under `new_id`.
pub(crate) fn rekey(
    doc: &mut Value,
    keys_path: &[&str],
    role_path: &[&str],
    label: &str,
    new_id: &str,
    new_obj: Value,
) {
    let old = kid(label);
    remove(doc, keys_path, &old);
    set(doc, keys_path, new_id, new_obj);
    if let Value::Array(ids) = at(doc, &[role_path, &["keyids"]].concat()) {
        for id in ids.iter_mut() {
            if *id == s(&old) {
                *id = s(new_id);
            }
        }
    }
}

pub(crate) fn hashes_edit(f: impl Fn(&mut Vec<Value>) + 'static) -> Option<Edit> {
    edit(move |e| {
        if let Value::Array(h) = at(e, &["rekor", "hashes"]) {
            f(h)
        }
    })
}

/// All bundle vectors.
pub fn scenarios() -> Vec<Scenario> {
    let mut out: Vec<Scenario> = Vec::new();
    let mut add = |sc: Scenario| out.push(sc);
    let v = |name: &str, desc: &str, expect: Expect, f: &dyn Fn(&mut Scenario)| {
        let mut sc = Scenario::base(name, desc, expect);
        f(&mut sc);
        sc
    };
    let release_digest = release_env(statement_doc()).digest();

    // ---- Valid ------------------------------------------------------------
    add(v(
        "valid-basic",
        "A basic release: empty root array, so the fixed trusted root is used without refresh; targets carries x-shipside.products, which verifiers ignore; new floor is max(state 12, statement 15).",
        ok(1, 4, 15),
        &|_| {},
    ));
    add(v(
        "valid-first-run-no-refresh",
        "Empty root array, state all zero (first verification with a compiled-in root).",
        ok(1, 4, 15),
        &|sc| sc.state = State { root_version: 0, targets_version: 0, floor: 0 },
    ));
    add(v(
        "valid-root-rotation-two-step",
        "Trusted root v1, chain v2 then v3; each new root meets the old and its own root threshold, and each log entry is under a key counted by the old root (root-a for v2, root-b for v3).",
        ok(3, 4, 15),
        &|sc| sc.roots = vec![root_env(2), root_env(3)],
    ));
    add(v(
        "valid-root-chain-skips-old",
        "Trusted root v2; the chain v1, v2, v3 skips v1 and v2 (version <= trusted) and applies v3.",
        ok(3, 4, 15),
        &|sc| {
            sc.trusted_root = canonicalize(&root_v(2));
            sc.roots = vec![root_env(1), root_env(2), root_env(3)];
            sc.state.root_version = 2;
        },
    ));
    add(v(
        "valid-root-chain-all-skipped",
        "Trusted root v1 and a chain holding only v1: it is skipped and v1 stays current.",
        ok(1, 4, 15),
        &|sc| sc.roots = vec![root_env(1)],
    ));
    add(v(
        "valid-root-skipped-not-verified",
        "A skipped root envelope (version <= trusted) is opened and schema-checked but its signatures are never counted; here none of them verifies.",
        ok(3, 4, 15),
        &|sc| {
            let mut old = root_env(1);
            old.sigs = vec![SigSpec::mode("root-a", SigMode::OtherDigest), SigSpec::mode("root-b", SigMode::OtherDigest)];
            sc.trusted_root = canonicalize(&root_v(2));
            sc.roots = vec![old, root_env(3)];
            sc.state.root_version = 2;
        },
    ));
    add(v(
        "valid-intermediate-root-expired",
        "Root v2 in the chain is already expired; only the newest root's expiry is checked.",
        ok(3, 4, 15),
        &|sc| {
            let mut r2 = root_env(2);
            set(&mut r2.doc, &[], "expires", s("2026-01-01T00:00:00Z"));
            let mut r3 = root_env(3);
            r3.sigs = vec![SigSpec::new("root-b"), SigSpec::new("root-d"), SigSpec::new("root-e")];
            sc.roots = vec![r2, r3];
        },
    ));
    add(v(
        "valid-high-s",
        "Both release signatures and the log entry signature are high-S (s > n/2); verifiers must accept them.",
        ok(1, 4, 15),
        &|sc| {
            sc.release.sigs = vec![SigSpec::mode("cave-a", SigMode::HighS), SigSpec::mode("cave-b", SigMode::HighS)];
            sc.release.rekor.entry_mode = SigMode::HighS;
        },
    ));
    add(v(
        "valid-floor-equal",
        "state.floor equals the sequence and the stored versions equal the bundle's: accepted.",
        ok(1, 4, 17),
        &|sc| sc.state = State { root_version: 1, targets_version: 4, floor: 17 },
    ));
    add(v(
        "valid-bundle-not-canonical",
        "The bundle itself has whitespace and unsorted members; only payloads must be canonical.",
        ok(1, 4, 15),
        &|sc| {
            sc.bundle_bytes = Some(Rc::new(|b: &Value| {
                let mut out = b"\n\t ".to_vec();
                out.extend_from_slice(&serialize_reversed(b));
                let out = replace_first(&out, b",", b" ,\r\n ");
                let mut out = replace_first(&out, b":", b" : ");
                out.extend_from_slice(b"\n");
                out
            }))
        },
    ));
    add(v(
        "valid-extra-signatures",
        "Besides two valid release signatures: an unknown key id, a signature that is not DER and a signature by a key outside the role. None counts and none is an error.",
        ok(1, 4, 15),
        &|sc| {
            sc.release.sigs = vec![
                SigSpec::new("cave-a"),
                SigSpec { key: "outsider".into(), keyid: kid("outsider"), mode: SigMode::Normal },
                SigSpec::mode("cave-c", SigMode::Text("AAAA".into())),
                SigSpec::new("cave-b"),
            ];
        },
    ));
    add(v(
        "valid-unknown-members",
        "Unknown members in key objects (and keyval), metadata, the bundle, envelopes, signature objects and the rekor object are ignored (FORMAT.md Appendix B.2).",
        ok(1, 4, 15),
        &|sc| {
            let mut t = targets_doc();
            let extra = key_obj_extra("cave-a");
            let id = key_id(&extra);
            rekey(&mut t, &["delegations", "keys"], &["delegations", "roles", "0"], "cave-a", &id, extra);
            set(&mut t, &[], "x-note", s("ignored"));
            sc.targets = targets_env(t);
            sc.release.sigs[0].keyid = id;
            let mut r = root_v(1);
            set(&mut r, &[], "x-note", s("ignored"));
            sc.trusted_root = canonicalize(&r);
            sc.release.edit = edit(|e| {
                set(e, &[], "x-envelope-note", s("ignored"));
                set(e, &["signatures", "0"], "x-signer", s("ignored"));
                set(e, &["rekor"], "x-integratedTime", n(1_795_000_000));
            });
            sc.bundle_edit = edit(|b| set(b, &[], "x-bundle-note", s("ignored")));
        },
    ));
    add(v(
        "valid-first-release",
        "First release of a product: no predecessors and an empty previousCommit.",
        ok(1, 4, 15),
        &|sc| {
            set(&mut sc.release.doc, &[], "predecessors", arr(vec![]));
            set(&mut sc.release.doc, &["source"], "previousCommit", s(""));
        },
    ));
    add(v(
        "valid-first-release-continued-history",
        "No predecessors but a 40-hex previousCommit (first release under Shipside of an existing history, Appendix B.3).",
        ok(1, 4, 15),
        &|sc| set(&mut sc.release.doc, &[], "predecessors", arr(vec![])),
    ));
    add(v(
        "valid-custom-depth-32",
        "custom nests arrays so that the payload reaches exactly depth 32.",
        ok(1, 4, 15),
        &|sc| {
            let mut deep = arr(vec![]);
            for _ in 0..29 {
                deep = arr(vec![deep]);
            }
            set(&mut sc.release.doc, &["custom"], "deep", deep);
        },
    ));
    add(v(
        "valid-checkpoint-variants",
        "Checkpoint with an extra text line, a leading signature line by an unknown log, a signature line name that differs from the origin, and no final newline.",
        ok(1, 4, 15),
        &|sc| {
            let c = &mut sc.release.rekor.ckpt;
            c.extra_text_lines = vec!["Timestamp: 1795000000".into()];
            c.leading_sig_lines_by = vec!["other-log".into()];
            c.name = Some("any-name-is-fine".into());
            c.final_newline = false;
        },
    ));
    add(v(
        "valid-second-log",
        "The trusted root lists two logs; the release checkpoint comes from the second one.",
        ok(1, 4, 15),
        &|sc| {
            let mut r = root_v(1);
            set_logs(&mut r, &[(LOG_ORIGIN, "log"), (OTHER_LOG_ORIGIN, "other-log")]);
            sc.trusted_root = canonicalize(&r);
            sc.release.rekor.ckpt.origin = OTHER_LOG_ORIGIN.into();
            sc.release.rekor.ckpt.signer = "other-log".into();
        },
    ));
    add(v(
        "valid-same-origin-two-logs",
        "Two trusted logs share an origin; the first has another key, so the verifier must also try the second (Appendix B.7).",
        ok(1, 4, 15),
        &|sc| {
            let mut r = root_v(1);
            set_logs(&mut r, &[(LOG_ORIGIN, "other-log"), (LOG_ORIGIN, "log")]);
            sc.trusted_root = canonicalize(&r);
        },
    ));
    add(v(
        "valid-pem-single-line",
        "The log entry's PEM key has its base64 on one 124-character line and no final newline (Appendix B.5).",
        ok(1, 4, 15),
        &|sc| {
            let k = tkey("cave-a");
            let pem = format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----", base64_encode(&k.spki()));
            sc.release.rekor.pem_raw = Some(pem.into_bytes());
        },
    ));
    add(v(
        "valid-pem-short-lines",
        "The log entry's PEM key has base64 lines of 10 characters (Appendix B.5).",
        ok(1, 4, 15),
        &|sc| {
            let b64 = base64_encode(&tkey("cave-a").spki());
            let lines: Vec<&str> = b64.as_bytes().chunks(10).map(|c| std::str::from_utf8(c).unwrap()).collect();
            let pem = format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n", lines.join("\n"));
            sc.release.rekor.pem_raw = Some(pem.into_bytes());
        },
    ));
    for (size, index) in [(1u64, 0u64), (2, 0), (2, 1), (7, 0), (7, 6), (13, 0), (13, 7), (13, 12)] {
        add(v(
            &format!("valid-tree-{size}-leaf-{index}"),
            &format!("Release log entry at leaf {index} of a tree of size {size}."),
            ok(1, 4, 15),
            &|sc| sc.release.rekor = RekorSpec::tree(size, index),
        ));
    }
    add(Scenario::staging(
        "valid-nitro-staging",
        "Staging release under a separate dev root with dev keys, channel staging, custom in the nitro profile (Appendix A.1).",
        ok(1, 2, 15),
    ));

    // ---- E_PARSE ----------------------------------------------------------
    add(v("bundle-truncated", "The bundle misses its final byte.", err("E_PARSE"), &|sc| {
        sc.bundle_bytes = Some(Rc::new(|b: &Value| {
            let mut out = canonicalize(b);
            out.pop();
            out
        }))
    }));
    add(v("bundle-top-level-array", "The bundle is wrapped in an array.", err("E_PARSE"), &|sc| {
        sc.bundle_bytes = Some(Rc::new(|b: &Value| [b"[".to_vec(), canonicalize(b), b"]".to_vec()].concat()))
    }));
    add(v("bundle-duplicate-member", "The bundle has mediaType twice.", err("E_PARSE"), &|sc| {
        sc.bundle_bytes = Some(Rc::new(|b: &Value| {
            insert_after(&canonicalize(b), b"{", format!("\"mediaType\":\"{BUNDLE_MEDIA_TYPE}\",").as_bytes())
        }))
    }));
    add(v("bundle-float", "A logIndex is written as a fraction.", err("E_PARSE"), &|sc| {
        sc.bundle_bytes = Some(Rc::new(|b: &Value| {
            let c = canonicalize(b);
            let pos = c.windows(11).position(|w| w == b"\"logIndex\":").unwrap() + 11;
            let end = pos + c[pos..].iter().position(|x| !x.is_ascii_digit()).unwrap();
            [c[..end].to_vec(), b".0".to_vec(), c[end..].to_vec()].concat()
        }))
    }));
    add(v(
        "trusted-root-not-shipside-json",
        "The trusted root has a non-ASCII byte inside a string.",
        err("E_PARSE"),
        &|sc| {
            sc.trusted_root = replace_first(&sc.trusted_root, b"shipside-test-log", b"shipside-test-l\xc3\xb6g");
        },
    ));
    add(v("release-payload-not-json", "The release payload is not JSON.", err("E_PARSE"), &|sc| {
        raw_payload(&mut sc.release, b"not json".to_vec())
    }));
    add(v("release-payload-duplicate-key", "The release payload has _type twice.", err("E_PARSE"), &|sc| {
        let c = canonicalize(&sc.release.doc);
        raw_payload(&mut sc.release, insert_after(&c, b"{", b"\"_type\":\"shipside/release/v1\","))
    }));
    add(v("release-payload-negative-number", "The release payload has a negative sequence.", err("E_PARSE"), &|sc| {
        let c = canonicalize(&sc.release.doc);
        raw_payload(&mut sc.release, replace_first(&c, b"\"sequence\":17", b"\"sequence\":-17"))
    }));
    add(v(
        "release-payload-depth-33",
        "custom nests arrays so that the payload reaches depth 33.",
        err("E_PARSE"),
        &|sc| {
            let mut deep = arr(vec![]);
            for _ in 0..30 {
                deep = arr(vec![deep]);
            }
            set(&mut sc.release.doc, &["custom"], "deep", deep);
        },
    ));
    add(v("targets-payload-null", "The targets payload contains null.", err("E_PARSE"), &|sc| {
        let c = canonicalize(&sc.targets.doc);
        raw_payload(&mut sc.targets, replace_first(&c, b"\"targets\":{}", b"\"targets\":null"))
    }));

    // ---- E_NONCANONICAL ---------------------------------------------------
    add(v(
        "trusted-root-trailing-newline",
        "The trusted root payload ends with a newline.",
        err("E_NONCANONICAL"),
        &|sc| sc.trusted_root.push(b'\n'),
    ));
    add(v(
        "release-payload-whitespace",
        "The release payload has a space after a colon.",
        err("E_NONCANONICAL"),
        &|sc| {
            let c = canonicalize(&sc.release.doc);
            raw_payload(&mut sc.release, replace_first(&c, b":", b": "))
        },
    ));
    add(v(
        "targets-payload-key-order",
        "The targets payload has its members in reverse order.",
        err("E_NONCANONICAL"),
        &|sc| {
            let r = serialize_reversed(&sc.targets.doc);
            raw_payload(&mut sc.targets, r)
        },
    ));
    add(v(
        "root-payload-noncanonical",
        "The v2 root payload in the chain has a leading space.",
        err("E_NONCANONICAL"),
        &|sc| {
            let mut r2 = root_env(2);
            r2.raw = Some([b" ".to_vec(), canonicalize(&r2.doc)].concat());
            sc.roots = vec![r2];
        },
    ));

    // ---- E_SCHEMA ---------------------------------------------------------
    add(v("bundle-wrong-media-type", "mediaType names another format.", err("E_SCHEMA"), &|sc| {
        sc.bundle_edit = edit(|b| set(b, &[], "mediaType", s("application/vnd.dev.sigstore.bundle.v0.3+json")))
    }));
    add(v("bundle-root-not-array", "root is an object.", err("E_SCHEMA"), &|sc| {
        sc.bundle_edit = edit(|b| set(b, &[], "root", obj(vec![])))
    }));
    add(v(
        "bundle-root-65-elements",
        "root has 65 elements (the limit is 64; elements are not opened yet).",
        err("E_SCHEMA"),
        &|sc| sc.bundle_edit = edit(|b| set(b, &[], "root", arr(vec![obj(vec![]); 65]))),
    ));
    add(v("bundle-missing-release", "The bundle has no release member.", err("E_SCHEMA"), &|sc| {
        sc.bundle_edit = edit(|b| {
            remove(b, &[], "release");
        })
    }));
    add(v("trusted-root-threshold-zero", "The trusted root's root role threshold is 0.", err("E_SCHEMA"), &|sc| {
        let mut r = root_v(1);
        set(&mut r, &["roles", "root"], "threshold", n(0));
        sc.trusted_root = canonicalize(&r);
    }));
    add(v("trusted-root-no-logs", "The trusted root lists no logs.", err("E_SCHEMA"), &|sc| {
        let mut r = root_v(1);
        set(&mut r, &["x-shipside"], "logs", arr(vec![]));
        sc.trusted_root = canonicalize(&r);
    }));
    add(v(
        "trusted-root-log-key-off-curve",
        "The log key in the trusted root is not on the curve.",
        err("E_SCHEMA"),
        &|sc| {
            let mut r = root_v(1);
            let mut p = tkey("log").point;
            p[64] ^= 1;
            set(&mut r, &["x-shipside", "logs", "0"], "public", s(&hex_encode(&p)));
            sc.trusted_root = canonicalize(&r);
        },
    ));
    add(v(
        "trusted-root-hardware-label-unknown",
        "A key object in the trusted root has an x-shipside-hardware value outside the allowed set.",
        err("E_SCHEMA"),
        &|sc| {
            let mut r = root_v(1);
            let mut o = key_obj("root-c");
            set(&mut o, &[], "x-shipside-hardware", s("software"));
            let id = key_id(&o);
            rekey(&mut r, &["keys"], &["roles", "root"], "root-c", &id, o);
            sc.trusted_root = canonicalize(&r);
        },
    ));
    add(v("schema-before-keyid", "The targets document has both a key id mismatch and a role threshold of 0; schema checks run first (Appendix B.1).", err("E_SCHEMA"), &|sc| {
        let mut t = targets_doc();
        let o = key_obj("cave-c");
        rekey(&mut t, &["delegations", "keys"], &["delegations", "roles", "0"], "cave-c", &fake_hex("wrong-id", 64), o);
        set(&mut t, &["delegations", "roles", "1"], "threshold", n(0));
        sc.targets = targets_env(t);
    }));
    add(v("envelope-missing-rekor", "The release envelope has no rekor member.", err("E_SCHEMA"), &|sc| {
        sc.release.edit = edit(|e| {
            remove(e, &[], "rekor");
        })
    }));
    add(v("envelope-no-signatures", "The release envelope has an empty signatures array.", err("E_SCHEMA"), &|sc| {
        sc.release.edit = edit(|e| set(e, &[], "signatures", arr(vec![])))
    }));
    add(v(
        "envelope-17-signatures",
        "The release envelope has 17 signatures (the limit is 16).",
        err("E_SCHEMA"),
        &|sc| {
            sc.release.edit = edit(|e| {
                let first = at(e, &["signatures", "0"]).clone();
                set(e, &[], "signatures", arr(vec![first; 17]));
            })
        },
    ));
    add(v("envelope-signature-keyid-not-string", "A signature object has an integer keyid.", err("E_SCHEMA"), &|sc| {
        sc.release.edit = edit(|e| set(e, &["signatures", "1"], "keyid", n(7)))
    }));
    add(v(
        "payload-base64-missing-padding",
        "The release payload base64 lacks its == padding.",
        err("E_SCHEMA"),
        &|sc| {
            pad_statement(&mut sc.release.doc, 1);
            sc.release.edit = edit(|e| {
                let p = at(e, &["payload"]).as_str().unwrap().trim_end_matches('=').to_string();
                set(e, &[], "payload", s(&p));
            });
        },
    ));
    add(v(
        "payload-base64-nonzero-trailing-bits",
        "The release payload base64 has non-zero bits before its padding.",
        err("E_SCHEMA"),
        &|sc| {
            pad_statement(&mut sc.release.doc, 1);
            sc.release.edit = edit(|e| {
                let p = b64_nonzero_trailing_bits(at(e, &["payload"]).as_str().unwrap());
                set(e, &[], "payload", s(&p));
            });
        },
    ));
    add(v(
        "root-slot-holds-targets",
        "The root chain holds the targets envelope (same payload type, wrong _type).",
        err("E_SCHEMA"),
        &|sc| sc.roots = vec![sc.targets.clone()],
    ));
    add(v(
        "release-unknown-member",
        "The release statement has an unknown top-level member.",
        err("E_SCHEMA"),
        &|sc| set(&mut sc.release.doc, &[], "notes", s("not allowed")),
    ));
    add(v("release-artifact-unknown-member", "An artifact object has an unknown member.", err("E_SCHEMA"), &|sc| {
        set(&mut sc.release.doc, &["artifacts", "0"], "url", s("https://example.com/cave.eif"))
    }));
    add(v("release-artifact-name-dot", "An artifact is named \".\".", err("E_SCHEMA"), &|sc| {
        set(&mut sc.release.doc, &["artifacts", "0"], "name", s("."));
        set(&mut sc.release.doc, &["builder"], "provenance", arr(vec![]));
    }));
    add(v("release-artifact-name-dot-dot", "An artifact is named \"..\".", err("E_SCHEMA"), &|sc| {
        set(&mut sc.release.doc, &["artifacts", "0"], "name", s(".."));
        set(&mut sc.release.doc, &["builder"], "provenance", arr(vec![]));
    }));
    add(v("valid-artifact-name-dots", "Artifact names may contain dots, such as ...eif and cave..eif, as long as the whole name is neither \".\" nor \"..\".", ok(1, 4, 15), &|sc| {
        let a = at(&mut sc.release.doc, &["artifacts", "0"]).clone();
        let mut b1 = a.clone();
        set(&mut b1, &[], "name", s("...eif"));
        let mut b2 = a.clone();
        set(&mut b2, &[], "name", s("cave..eif"));
        set(&mut sc.release.doc, &[], "artifacts", arr(vec![a, b1, b2]));
    }));
    add(v("release-duplicate-artifact-names", "Two artifacts have the same name.", err("E_SCHEMA"), &|sc| {
        let a = at(&mut sc.release.doc, &["artifacts", "0"]).clone();
        set(&mut sc.release.doc, &[], "artifacts", arr(vec![a.clone(), a]));
    }));
    add(v(
        "release-previous-commit-empty-with-predecessors",
        "previousCommit is empty although predecessors is not.",
        err("E_SCHEMA"),
        &|sc| set(&mut sc.release.doc, &["source"], "previousCommit", s("")),
    ));
    add(v("release-floor-above-sequence", "floor 18 exceeds sequence 17.", err("E_SCHEMA"), &|sc| {
        set(&mut sc.release.doc, &[], "floor", n(18))
    }));
    add(v("release-sequence-zero", "sequence is 0 (floor 0).", err("E_SCHEMA"), &|sc| {
        set(&mut sc.release.doc, &[], "sequence", n(0));
        set(&mut sc.release.doc, &[], "floor", n(0));
    }));
    add(v("release-product-not-id", "product contains uppercase letters.", err("E_SCHEMA"), &|sc| {
        set(&mut sc.release.doc, &[], "product", s("Cave"))
    }));
    add(v("release-artifact-digest-uppercase", "An artifact sha256 is uppercase hex.", err("E_SCHEMA"), &|sc| {
        let up = at(&mut sc.release.doc, &["artifacts", "0", "sha256"]).as_str().unwrap().to_uppercase();
        set(&mut sc.release.doc, &["artifacts", "0"], "sha256", s(&up));
    }));
    add(v(
        "release-provenance-unknown-artifact",
        "A provenance record names an artifact that is not listed.",
        err("E_SCHEMA"),
        &|sc| set(&mut sc.release.doc, &["builder", "provenance", "0"], "artifact", s("other.eif")),
    ));
    add(v("release-duplicate-predecessors", "predecessors lists the same release id twice.", err("E_SCHEMA"), &|sc| {
        let p = s(&fake_hex("release-16", 64));
        set(&mut sc.release.doc, &[], "predecessors", arr(vec![p.clone(), p]));
    }));
    add(v("targets-builder-duplicate-id", "Two builder entries have the same id.", err("E_SCHEMA"), &|sc| {
        let mut t = targets_doc();
        let first = at(&mut t, &["x-shipside", "builders", "0"]).clone();
        let mut second = first.clone();
        set(&mut second, &[], "products", arr(vec![s("browser")]));
        set(&mut t, &["x-shipside"], "builders", arr(vec![first, second]));
        sc.targets = targets_env(t);
    }));
    add(v(
        "targets-role-threshold-above-keyids",
        "The cave role has threshold 4 with 3 key ids.",
        err("E_SCHEMA"),
        &|sc| {
            let mut t = targets_doc();
            set(&mut t, &["delegations", "roles", "0"], "threshold", n(4));
            sc.targets = targets_env(t);
        },
    ));
    add(v(
        "targets-expires-invalid-date",
        "targets expires on 2027-02-29, which does not exist.",
        err("E_SCHEMA"),
        &|sc| {
            let mut t = targets_doc();
            set(&mut t, &[], "expires", s("2027-02-29T00:00:00Z"));
            sc.targets = targets_env(t);
        },
    ));
    add(v(
        "targets-role-keyid-not-in-keys",
        "The cave role names a key id missing from delegations.keys.",
        err("E_SCHEMA"),
        &|sc| {
            let mut t = targets_doc();
            remove(&mut t, &["delegations", "keys"], &kid("cave-c"));
            sc.targets = targets_env(t);
        },
    ));
    add(v("rekor-root-hash-uppercase", "The release rekor rootHash is uppercase hex.", err("E_SCHEMA"), &|sc| {
        sc.release.edit = edit(|e| {
            let up = at(e, &["rekor", "rootHash"]).as_str().unwrap().to_uppercase();
            set(e, &["rekor"], "rootHash", s(&up));
        })
    }));
    add(v("rekor-proof-hash-uppercase", "A release proof hash is uppercase hex.", err("E_SCHEMA"), &|sc| {
        sc.release.edit = hashes_edit(|h| {
            let up = h[0].as_str().unwrap().to_uppercase();
            h[0] = s(&up);
        })
    }));
    add(v(
        "rekor-body-base64-stray-space",
        "The release rekor body base64 contains a space.",
        err("E_SCHEMA"),
        &|sc| {
            sc.release.edit = edit(|e| {
                let mut t = at(e, &["rekor", "body"]).as_str().unwrap().to_string();
                t.insert(8, ' ');
                set(e, &["rekor"], "body", s(&t));
            })
        },
    ));
    add(v("rekor-missing-checkpoint", "The release rekor object has no checkpoint.", err("E_SCHEMA"), &|sc| {
        sc.release.edit = edit(|e| {
            remove(e, &["rekor"], "checkpoint");
        })
    }));
    add(v("rekor-65-hashes", "The release proof has 65 hashes (the limit is 64).", err("E_SCHEMA"), &|sc| {
        sc.release.edit = hashes_edit(|h| {
            let first = h[0].clone();
            *h = vec![first; 65];
        })
    }));
    add(v("rekor-tree-size-string", "The release rekor treeSize is a string.", err("E_SCHEMA"), &|sc| {
        sc.release.edit = edit(|e| set(e, &["rekor"], "treeSize", s("13")))
    }));

    // ---- E_KEYID ----------------------------------------------------------
    add(v(
        "trusted-root-keyid-mismatch",
        "A trusted root key is stored under an id that is not its hash.",
        err("E_KEYID"),
        &|sc| {
            let mut r = root_v(1);
            rekey(&mut r, &["keys"], &["roles", "root"], "root-c", &fake_hex("wrong-id", 64), key_obj("root-c"));
            sc.trusted_root = canonicalize(&r);
        },
    ));
    add(v(
        "targets-keyid-uppercase",
        "A delegated key is stored under the uppercase form of its id.",
        err("E_KEYID"),
        &|sc| {
            let mut t = targets_doc();
            rekey(
                &mut t,
                &["delegations", "keys"],
                &["delegations", "roles", "0"],
                "cave-c",
                &kid("cave-c").to_uppercase(),
                key_obj("cave-c"),
            );
            sc.targets = targets_env(t);
        },
    ));
    add(v(
        "root-chain-keyid-mismatch",
        "Root v2 in the chain stores root-d under the id of the same key with another hardware label.",
        err("E_KEYID"),
        &|sc| {
            let mut r2 = root_env(2);
            let wrong = key_id(&key_obj_hw("root-d", "dev"));
            rekey(&mut r2.doc, &["keys"], &["roles", "root"], "root-d", &wrong, key_obj("root-d"));
            sc.roots = vec![r2];
        },
    ));

    // ---- E_PAYLOAD_TYPE ---------------------------------------------------
    add(v(
        "targets-slot-holds-release",
        "The targets member holds the release envelope.",
        err("E_PAYLOAD_TYPE"),
        &|sc| sc.targets = sc.release.clone(),
    ));
    add(v(
        "release-slot-holds-targets",
        "The release member holds the targets envelope.",
        err("E_PAYLOAD_TYPE"),
        &|sc| sc.release = sc.targets.clone(),
    ));
    add(v("root-slot-holds-release", "The root chain holds the release envelope.", err("E_PAYLOAD_TYPE"), &|sc| {
        sc.roots = vec![sc.release.clone()]
    }));
    add(v(
        "release-signed-as-tuf",
        "A correctly signed release statement whose envelope says application/vnd.tuf+json.",
        err("E_PAYLOAD_TYPE"),
        &|sc| sc.release.payload_type = TUF.to_string(),
    ));

    // ---- Root chain -------------------------------------------------------
    add(v("root-version-gap", "Trusted root v1, chain holds only v3.", err("E_ROOT_VERSION"), &|sc| {
        sc.roots = vec![root_env(3)]
    }));
    add(v("root-chain-out-of-order", "Trusted root v1, chain v3 then v2.", err("E_ROOT_VERSION"), &|sc| {
        sc.roots = vec![root_env(3), root_env(2)]
    }));
    add(v(
        "root-new-lacks-old-threshold",
        "Root v2 is signed by root-c and root-d: only one key of the old root role.",
        err("E_ROOT_SIGNATURES"),
        &|sc| {
            let mut r2 = root_env(2);
            r2.sigs = vec![SigSpec::new("root-c"), SigSpec::new("root-d")];
            sc.roots = vec![r2];
        },
    ));
    add(v(
        "root-new-lacks-own-threshold",
        "Root v2 is signed by root-a and root-b: only one key of its own root role.",
        err("E_ROOT_SIGNATURES"),
        &|sc| {
            let mut r2 = root_env(2);
            r2.sigs = vec![SigSpec::new("root-a"), SigSpec::new("root-b")];
            r2.rekor.entry_key = None;
            sc.roots = vec![r2];
        },
    ));
    add(v(
        "root-signed-by-targets-keys",
        "Root v2 is signed by two targets keys under their own ids.",
        err("E_ROOT_SIGNATURES"),
        &|sc| {
            let mut r2 = root_env(2);
            r2.sigs = vec![SigSpec::new("targets-a"), SigSpec::new("targets-b")];
            r2.rekor.entry_key = None;
            sc.roots = vec![r2];
        },
    ));
    add(v("root-rekor-entry-under-new-only-key", "Root v2 meets both thresholds, but its log entry is under root-d, a signer that only the new root lists (FORMAT.md 7.3 step 2.5).", err("E_REKOR_SIGNER"), &|sc| {
        let mut r2 = root_env(2);
        r2.rekor.entry_key = Some("root-d".into());
        sc.roots = vec![r2];
    }));
    add(v(
        "root-chain-rekor-entry-other-digest",
        "Root v2's log entry records another digest.",
        err("E_REKOR_ENTRY"),
        &|sc| {
            let mut r2 = root_env(2);
            r2.rekor.entry_digest = Some(sha256(b"shipside-test/another-envelope"));
            sc.roots = vec![r2];
        },
    ));
    add(v(
        "root-chain-bad-inclusion",
        "Root v2's inclusion proof has a corrupted hash.",
        err("E_REKOR_INCLUSION"),
        &|sc| {
            let mut r2 = root_env(2);
            r2.edit = hashes_edit(|h| h[0] = s(&fake_hex("corrupt", 64)));
            sc.roots = vec![r2];
        },
    ));
    add(v("root-expired", "The trusted root expired a day before now.", err("E_ROOT_EXPIRED"), &|sc| {
        let mut r = root_v(1);
        set(&mut r, &[], "expires", s("2026-11-24T00:00:00Z"));
        sc.trusted_root = canonicalize(&r);
    }));
    add(v(
        "root-expires-at-now",
        "The trusted root expires exactly at now (now < expires is required).",
        err("E_ROOT_EXPIRED"),
        &|sc| sc.now = ts(ROOT_EXPIRES),
    ));
    add(v("root-rotated-expired", "The newest root (v2, from the chain) is expired.", err("E_ROOT_EXPIRED"), &|sc| {
        let mut r2 = root_env(2);
        set(&mut r2.doc, &[], "expires", s("2026-01-01T00:00:00Z"));
        sc.roots = vec![r2];
    }));
    add(v("root-rollback", "The state saw root v2; the bundle ends at v1.", err("E_ROOT_ROLLBACK"), &|sc| {
        sc.state.root_version = 2
    }));

    // ---- Targets ----------------------------------------------------------
    add(v("targets-below-threshold", "Targets is signed by targets-a only.", err("E_TARGETS_SIGNATURES"), &|sc| {
        sc.targets.sigs = vec![SigSpec::new("targets-a")]
    }));
    add(v(
        "targets-signed-by-root-keys",
        "Targets is signed by two root keys under their own ids.",
        err("E_TARGETS_SIGNATURES"),
        &|sc| sc.targets.sigs = vec![SigSpec::new("root-a"), SigSpec::new("root-b")],
    ));
    add(v(
        "targets-signature-wrong-key-for-keyid",
        "One targets signature is made by root-a but names targets-b's key id.",
        err("E_TARGETS_SIGNATURES"),
        &|sc| {
            sc.targets.sigs = vec![
                SigSpec::new("targets-a"),
                SigSpec { key: "root-a".into(), keyid: kid("targets-b"), mode: SigMode::Normal },
            ]
        },
    ));
    add(Scenario {
        trusted_root: canonicalize(&root_v(1)),
        ..Scenario::staging(
            "staging-bundle-production-root",
            "A valid staging bundle (dev root, dev keys) verified with the production trusted root: the first failing check is the targets threshold under the production root (E_TARGETS_SIGNATURES).",
            err("E_TARGETS_SIGNATURES"),
        )
    });
    add(v(
        "targets-rekor-entry-of-release",
        "The targets log entry records the release's digest.",
        err("E_REKOR_ENTRY"),
        &|sc| sc.targets.rekor.entry_digest = Some(release_digest),
    ));
    add(v(
        "targets-rekor-entry-under-root-key",
        "The targets log entry is under root-a, which did not count for targets.",
        err("E_REKOR_SIGNER"),
        &|sc| sc.targets.rekor.entry_key = Some("root-a".into()),
    ));
    add(v(
        "targets-checkpoint-unknown-origin",
        "The targets checkpoint names a log the root does not trust.",
        err("E_REKOR_CHECKPOINT"),
        &|sc| sc.targets.rekor.ckpt.origin = OTHER_LOG_ORIGIN.into(),
    ));
    add(v("targets-expired", "Targets expired a day before now.", err("E_TARGETS_EXPIRED"), &|sc| {
        let mut t = targets_doc();
        set(&mut t, &[], "expires", s("2026-11-24T00:00:00Z"));
        sc.targets = targets_env(t);
    }));
    add(v("targets-expires-at-now", "Targets expires exactly at now.", err("E_TARGETS_EXPIRED"), &|sc| {
        sc.now = ts(TARGETS_EXPIRES)
    }));
    add(v("targets-rollback", "The state saw targets v5; the bundle has v4.", err("E_TARGETS_ROLLBACK"), &|sc| {
        sc.state.targets_version = 5
    }));

    // ---- Release ----------------------------------------------------------
    add(v("product-mismatch", "The caller installs browser; the release is for cave.", err("E_PRODUCT"), &|sc| {
        sc.product = "browser".into()
    }));
    add(v(
        "channel-mismatch",
        "The caller installs channel staging; the release is for production.",
        err("E_CHANNEL"),
        &|sc| sc.channel = "staging".into(),
    ));
    add(v(
        "staging-statement-production-root",
        "A statement for channel staging, correctly signed under the production root, verified for channel production.",
        err("E_CHANNEL"),
        &|sc| set(&mut sc.release.doc, &[], "channel", s("staging")),
    ));
    add(v(
        "no-delegation-near-miss-paths",
        "The only candidate paths are cave*, cav, caves and CAVE: paths match exactly.",
        err("E_NO_DELEGATION"),
        &|sc| {
            let mut t = targets_doc();
            set(
                &mut t,
                &["delegations", "roles", "0"],
                "paths",
                arr(vec![s("cave*"), s("cav"), s("caves"), s("CAVE")]),
            );
            sc.targets = targets_env(t);
        },
    ));
    add(v("no-delegation-empty-roles", "Targets delegates no roles at all.", err("E_NO_DELEGATION"), &|sc| {
        let mut t = targets_doc();
        set(&mut t, &["delegations"], "roles", arr(vec![]));
        sc.targets = targets_env(t);
    }));
    add(v("delegation-product-in-two-roles", "Two roles list path cave (the first with keys cave-c and cave-d); a role could hide behind another, so the targets document is invalid (Appendix B.15).", err("E_SCHEMA"), &|sc| {
        let mut t = targets_doc();
        let mut keys = at(&mut t, &["delegations", "keys"]).clone();
        set(&mut keys, &[], &kid("cave-d"), key_obj("cave-d"));
        set(&mut t, &["delegations"], "keys", keys);
        let roles = vec![
            delegation("cave-legacy", &["cave-c", "cave-d"], 2, &["cave"]),
            delegation("cave", &["cave-a", "cave-b", "cave-c"], 2, &["cave"]),
        ];
        set(&mut t, &["delegations"], "roles", arr(roles));
        sc.targets = targets_env(t);
    }));
    add(v(
        "delegation-duplicate-role-name",
        "Two roles are named cave; the second, hidden one has other keys and other paths (Appendix B.15).",
        err("E_SCHEMA"),
        &|sc| {
            let mut t = targets_doc();
            let mut keys = at(&mut t, &["delegations", "keys"]).clone();
            set(&mut keys, &[], &kid("cave-d"), key_obj("cave-d"));
            set(&mut t, &["delegations"], "keys", keys);
            let roles = vec![
                delegation("cave", &["cave-a", "cave-b", "cave-c"], 2, &["cave"]),
                delegation("cave", &["cave-d"], 1, &["cave-beta"]),
            ];
            set(&mut t, &["delegations"], "roles", arr(roles));
            sc.targets = targets_env(t);
        },
    ));
    add(v(
        "delegation-duplicate-path-in-role",
        "The cave role lists path cave twice (Appendix B.15).",
        err("E_SCHEMA"),
        &|sc| {
            let mut t = targets_doc();
            set(&mut t, &["delegations", "roles", "0"], "paths", arr(vec![s("cave"), s("cave")]));
            sc.targets = targets_env(t);
        },
    ));
    add(v("release-below-threshold", "The release is signed by cave-a only.", err("E_RELEASE_SIGNATURES"), &|sc| {
        sc.release.sigs = vec![SigSpec::new("cave-a")]
    }));
    add(v(
        "release-one-key-two-keyids",
        "cave-a is listed under two key ids (two hardware labels) and signs under both; it counts once.",
        err("E_RELEASE_SIGNATURES"),
        &|sc| {
            let mut t = targets_doc();
            let dup = key_obj_hw("cave-a", "dev");
            let dup_id = key_id(&dup);
            set(&mut t, &["delegations", "keys"], &dup_id, dup);
            let role = obj(vec![
                ("name", s("cave")),
                ("keyids", arr(vec![s(&kid("cave-a")), s(&dup_id), s(&kid("cave-b"))])),
                ("threshold", n(2)),
                ("paths", arr(vec![s("cave")])),
                ("terminating", b(true)),
            ]);
            if let Value::Array(r) = at(&mut t, &["delegations", "roles"]) {
                r[0] = role;
            }
            sc.targets = targets_env(t);
            sc.release.sigs = vec![
                SigSpec::new("cave-a"),
                SigSpec { key: "cave-a".into(), keyid: dup_id.clone(), mode: SigMode::Normal },
            ];
        },
    ));
    add(v(
        "release-same-signature-twice",
        "The same cave-a signature appears twice.",
        err("E_RELEASE_SIGNATURES"),
        &|sc| sc.release.sigs = vec![SigSpec::new("cave-a"), SigSpec::new("cave-a")],
    ));
    add(v(
        "release-der-nonminimal-r",
        "cave-b's signature encodes r with a superfluous leading zero byte (BER, not DER).",
        err("E_RELEASE_SIGNATURES"),
        &|sc| sc.release.sigs[1].mode = SigMode::DerNonMinimalR,
    ));
    add(v(
        "release-der-long-form-length",
        "cave-b's signature uses a long-form (0x81) sequence length.",
        err("E_RELEASE_SIGNATURES"),
        &|sc| sc.release.sigs[1].mode = SigMode::DerLongLength,
    ));
    add(v(
        "release-der-trailing-byte",
        "cave-b's signature has a byte after the sequence.",
        err("E_RELEASE_SIGNATURES"),
        &|sc| sc.release.sigs[1].mode = SigMode::DerTrailing,
    ));
    add(v(
        "release-sig-base64-noncanonical",
        "cave-b's signature base64 has non-zero trailing bits.",
        err("E_RELEASE_SIGNATURES"),
        &|sc| {
            let key = tkey("cave-b");
            let mut text = SigMode::Normal.text(&key, &sc.release.digest());
            if !text.ends_with('=') {
                // DER signatures are 70 to 72 bytes; 70 and 71 have padding.
                text = SigMode::HighS.text(&key, &sc.release.digest());
            }
            sc.release.sigs[1].mode = SigMode::Text(b64_nonzero_trailing_bits(&text));
        },
    ));
    add(v(
        "release-signed-by-targets-key",
        "The release is signed by cave-a and by targets-a under its own id.",
        err("E_RELEASE_SIGNATURES"),
        &|sc| sc.release.sigs = vec![SigSpec::new("cave-a"), SigSpec::new("targets-a")],
    ));
    add(v(
        "release-other-role-key-under-delegated-keyid",
        "One release signature is made by targets-a but names cave-b's key id.",
        err("E_RELEASE_SIGNATURES"),
        &|sc| sc.release.sigs[1] = SigSpec { key: "targets-a".into(), keyid: kid("cave-b"), mode: SigMode::Normal },
    ));
    add(v(
        "builder-unapproved",
        "The builder id pins a workflow commit that targets does not approve.",
        err("E_BUILDER"),
        &|sc| {
            let id = format!("github:{BUILDER_WORKFLOW}@{}", fake_hex("unreviewed-commit", 40));
            set(&mut sc.release.doc, &["builder"], "id", s(&id));
        },
    ));
    add(v(
        "builder-approved-for-other-product",
        "The builder is approved only for browser.",
        err("E_BUILDER"),
        &|sc| set(&mut sc.release.doc, &["builder"], "id", s(&other_builder_id())),
    ));
    add(v("floor-below", "state.floor is 18; the sequence is 17.", err("E_FLOOR"), &|sc| sc.state.floor = 18));

    // ---- Rekor (release) --------------------------------------------------
    add(v(
        "rekor-entry-other-digest",
        "The release log entry records another digest (signed by cave-a).",
        err("E_REKOR_ENTRY"),
        &|sc| sc.release.rekor.entry_digest = Some(sha256(b"shipside-test/another-envelope")),
    ));
    add(v("rekor-entry-not-json", "The release log entry body is not JSON.", err("E_REKOR_ENTRY"), &|sc| {
        sc.release.rekor.body_raw = Some(b"hashedrekord".to_vec())
    }));
    add(v("rekor-entry-wrong-kind", "The release log entry is an intoto entry.", err("E_REKOR_ENTRY"), &|sc| {
        sc.release.rekor.body_edit = edit(|b| set(b, &[], "kind", s("intoto")))
    }));
    add(v(
        "rekor-entry-wrong-api-version",
        "The release log entry is hashedrekord 0.0.2.",
        err("E_REKOR_ENTRY"),
        &|sc| sc.release.rekor.body_edit = edit(|b| set(b, &[], "apiVersion", s("0.0.2"))),
    ));
    add(v(
        "rekor-entry-digest-uppercase",
        "The release log entry records the digest in uppercase hex.",
        err("E_REKOR_ENTRY"),
        &|sc| {
            sc.release.rekor.body_edit = edit(|b| {
                let up = at(b, &["spec", "data", "hash", "value"]).as_str().unwrap().to_uppercase();
                set(b, &["spec", "data", "hash"], "value", s(&up));
            })
        },
    ));
    add(v(
        "rekor-entry-non-counted-key",
        "The release log entry is under cave-c with a valid signature, but cave-c did not sign the envelope.",
        err("E_REKOR_SIGNER"),
        &|sc| sc.release.rekor.entry_key = Some("cave-c".into()),
    ));
    add(v("rekor-entry-key-envelope-signature-failed", "cave-c's envelope signature does not verify, so cave-c is not counted; the log entry is under cave-c with a valid signature.", err("E_REKOR_SIGNER"), &|sc| {
        sc.release.sigs.push(SigSpec::mode("cave-c", SigMode::OtherDigest));
        sc.release.rekor.entry_key = Some("cave-c".into());
    }));
    add(v(
        "rekor-entry-bad-signature",
        "The release log entry is under cave-a but its signature is over another digest.",
        err("E_REKOR_SIGNER"),
        &|sc| sc.release.rekor.entry_mode = SigMode::OtherDigest,
    ));
    add(v(
        "rekor-entry-outside-key",
        "The release log entry is under a key outside every role.",
        err("E_REKOR_SIGNER"),
        &|sc| sc.release.rekor.entry_key = Some("outsider".into()),
    ));
    add(v(
        "rekor-entry-pem-crlf",
        "The release log entry's PEM uses CRLF line breaks.",
        err("E_REKOR_SIGNER"),
        &|sc| sc.release.rekor.pem_line_end = "\r\n".into(),
    ));
    add(v(
        "rekor-entry-pem-empty-line",
        "The release log entry's PEM has an empty line before the footer.",
        err("E_REKOR_SIGNER"),
        &|sc| {
            let pem = String::from_utf8(tkey("cave-a").pem("\n")).unwrap().replace("\n-----END", "\n\n-----END");
            sc.release.rekor.pem_raw = Some(pem.into_bytes());
        },
    ));
    add(v(
        "rekor-entry-missing-public-key",
        "The release log entry has no spec.signature.publicKey.",
        err("E_REKOR_SIGNER"),
        &|sc| {
            sc.release.rekor.body_edit = edit(|b| {
                remove(b, &["spec", "signature"], "publicKey");
            })
        },
    ));
    add(v("rekor-proof-corrupted-hash", "A release proof hash is corrupted.", err("E_REKOR_INCLUSION"), &|sc| {
        sc.release.edit = hashes_edit(|h| h[1] = s(&fake_hex("corrupt", 64)))
    }));
    add(v("rekor-proof-extra-hash", "The release proof has one hash too many.", err("E_REKOR_INCLUSION"), &|sc| {
        sc.release.edit = hashes_edit(|h| h.push(s(&fake_hex("extra", 64))))
    }));
    add(v("rekor-proof-missing-hash", "The release proof lacks its last hash.", err("E_REKOR_INCLUSION"), &|sc| {
        sc.release.edit = hashes_edit(|h| {
            h.pop();
        })
    }));
    add(v(
        "rekor-proof-wrong-leaf-index",
        "The release proof claims leaf 8 instead of 9.",
        err("E_REKOR_INCLUSION"),
        &|sc| sc.release.edit = edit(|e| set(e, &["rekor"], "leafIndex", n(8))),
    ));
    add(v("rekor-proof-leaf-index-equals-tree-size", "leafIndex equals treeSize.", err("E_REKOR_INCLUSION"), &|sc| {
        sc.release.edit = edit(|e| set(e, &["rekor"], "leafIndex", n(13)))
    }));
    add(v(
        "rekor-proof-root-hash-mismatch",
        "rootHash is not the root the proof leads to (the checkpoint signs the same wrong hash).",
        err("E_REKOR_INCLUSION"),
        &|sc| {
            let wrong = sha256(b"shipside-test/wrong-root");
            sc.release.rekor.ckpt.root = Some(wrong);
            sc.release.edit = edit(move |e| set(e, &["rekor"], "rootHash", s(&hex_encode(&wrong))));
        },
    ));
    add(v(
        "checkpoint-unknown-origin",
        "The release checkpoint's origin is not a trusted log (signed by the trusted log key).",
        err("E_REKOR_CHECKPOINT"),
        &|sc| sc.release.rekor.ckpt.origin = OTHER_LOG_ORIGIN.into(),
    ));
    add(v(
        "checkpoint-wrong-size",
        "The release checkpoint is for tree size 14, the proof for 13.",
        err("E_REKOR_CHECKPOINT"),
        &|sc| sc.release.rekor.ckpt.size_text = Some("14".into()),
    ));
    add(v(
        "checkpoint-size-leading-zero",
        "The release checkpoint writes the tree size as 013.",
        err("E_REKOR_CHECKPOINT"),
        &|sc| sc.release.rekor.ckpt.size_text = Some("013".into()),
    ));
    add(v(
        "checkpoint-wrong-root",
        "The release checkpoint signs another root hash.",
        err("E_REKOR_CHECKPOINT"),
        &|sc| sc.release.rekor.ckpt.root = Some(sha256(b"shipside-test/other-root")),
    ));
    add(v(
        "checkpoint-bad-signature",
        "The release checkpoint signature line has the log's key hint but is signed by another key.",
        err("E_REKOR_CHECKPOINT"),
        &|sc| {
            sc.release.rekor.ckpt.signer = "other-log".into();
            sc.release.rekor.ckpt.hint_of = Some("log".into());
        },
    ));
    add(v(
        "checkpoint-wrong-key-hint",
        "The release checkpoint is signed by the log key but carries another key's hint.",
        err("E_REKOR_CHECKPOINT"),
        &|sc| sc.release.rekor.ckpt.hint_of = Some("other-log".into()),
    ));
    add(v(
        "checkpoint-unknown-log-key",
        "The release checkpoint has the trusted origin but is signed only by an untrusted key (with its own hint).",
        err("E_REKOR_CHECKPOINT"),
        &|sc| sc.release.rekor.ckpt.signer = "other-log".into(),
    ));
    add(v(
        "checkpoint-no-blank-line",
        "The release checkpoint has no blank line between text and signatures.",
        err("E_REKOR_CHECKPOINT"),
        &|sc| sc.release.rekor.ckpt.blank_line = false,
    ));
    add(v("checkpoint-signature-line-without-name", "The release checkpoint's only signature line is an em dash, a space and the base64, without a name; it is ignored (Appendix B.9).", err("E_REKOR_CHECKPOINT"), &|sc| {
        sc.release.rekor.ckpt.name = Some(String::new())
    }));
    add(v(
        "checkpoint-name-with-space",
        "The release checkpoint's only signature line has a name containing a space; it is ignored (Appendix B.9).",
        err("E_REKOR_CHECKPOINT"),
        &|sc| sc.release.rekor.ckpt.name = Some("shipside test-log".into()),
    ));
    add(v(
        "checkpoint-hyphen-instead-of-em-dash",
        "The release checkpoint signature line starts with '- ' instead of an em dash.",
        err("E_REKOR_CHECKPOINT"),
        &|sc| sc.release.rekor.ckpt.prefix = "- ".into(),
    ));

    out
}

/// Write every bundle vector.
pub fn generate(files: &mut Files) {
    let mut names = std::collections::BTreeSet::new();
    for sc in scenarios().into_iter().chain(crate::holders::scenarios()) {
        assert!(names.insert(sc.name.clone()), "duplicate vector name {}", sc.name);
        assert!(sc.description.bytes().all(|c| (0x20..=0x7e).contains(&c)), "non-ASCII description");
        files.insert(format!("bundles/{}.json", sc.name), pretty(&sc.vector()));
    }
}
