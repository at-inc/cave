//! Bundle vectors for holder-based threshold counting (FORMAT.md §3.1,
//! §7.3 steps 2.4-2.5, 3 and 4.3; Appendix B.17).
//!
//! The holder world: a root with a registry of four holders, `alice`
//! (`alice-laptop`, `alice-phone`), `bob` (`bob-laptop`), `carol`
//! (`carol-laptop`, `carol-phone`) and the rootOnly `breakglass`. The same
//! five personal keys form the targets role and the delegated `cave` role,
//! which requires a full-review key (`*-laptop`) on channel `production`.

use shipside_verify::primitives::json::{canonicalize, Value};

use crate::bundles::*;
use crate::*;

/// Every key of the legacy root v1: in the first registry each must sign.
pub const LEGACY_ROOT_KEYS: [&str; 6] = ["root-a", "root-b", "root-c", "targets-a", "targets-b", "targets-c"];

pub const PEOPLE: [&str; 5] = ["alice-laptop", "alice-phone", "bob-laptop", "carol-laptop", "carol-phone"];

/// A holder of the registry.
#[derive(Clone)]
pub struct H {
    pub id: &'static str,
    pub keys: Vec<&'static str>,
    pub root_only: bool,
    pub recovery: bool,
}

pub fn h(id: &'static str, keys: &[&'static str]) -> H {
    H { id, keys: keys.to_vec(), root_only: false, recovery: false }
}

/// A root with a holder registry.
#[derive(Clone)]
pub struct HRoot {
    pub version: u64,
    pub expires: &'static str,
    pub holders: Vec<H>,
    pub root_role: Vec<&'static str>,
    pub targets_role: Vec<&'static str>,
    /// Keys in `keys` that no holder lists.
    pub extra_keys: Vec<&'static str>,
}

impl HRoot {
    /// Root v1 of the holder world.
    pub fn default_v1() -> HRoot {
        let mut root_role = PEOPLE.to_vec();
        root_role.push("breakglass");
        HRoot {
            version: 1,
            expires: ROOT_EXPIRES,
            holders: vec![
                h("alice", &["alice-laptop", "alice-phone"]),
                h("bob", &["bob-laptop"]),
                h("carol", &["carol-laptop", "carol-phone"]),
                H { root_only: true, ..h("breakglass", &["breakglass"]) },
            ],
            root_role,
            targets_role: PEOPLE.to_vec(),
            extra_keys: Vec::new(),
        }
    }

    /// The same root as version 2.
    pub fn v2(mut self) -> HRoot {
        self.version = 2;
        self.expires = "2028-06-30T00:00:00Z";
        self
    }

    pub fn holder(&mut self, id: &str) -> &mut H {
        self.holders.iter_mut().find(|x| x.id == id).expect("holder")
    }

    pub fn doc(&self) -> Value {
        let mut labels: Vec<&str> = self.holders.iter().flat_map(|x| x.keys.iter().copied()).collect();
        labels.extend(self.extra_keys.iter().copied());
        let registry: Vec<(&str, Value)> = self
            .holders
            .iter()
            .map(|x| {
                let mut members = vec![("keys", arr(x.keys.iter().map(|l| s(&kid(l))).collect()))];
                if x.root_only {
                    members.push(("rootOnly", b(true)));
                }
                if x.recovery {
                    members.push(("recovery", b(true)));
                }
                (x.id, obj(members))
            })
            .collect();
        obj(vec![
            ("_type", s("root")),
            ("spec_version", s("1.0.31")),
            ("version", n(self.version)),
            ("expires", s(self.expires)),
            ("consistent_snapshot", b(false)),
            ("keys", key_map(&labels)),
            ("roles", obj(vec![("root", role(&self.root_role, 2)), ("targets", role(&self.targets_role, 2))])),
            ("x-shipside", obj(vec![("logs", arr(vec![log_entry(LOG_ORIGIN, "log")])), ("holders", obj(registry))])),
        ])
    }

    pub fn env(&self, signers: &[&str]) -> EnvSpec {
        EnvSpec::new(TUF, self.doc(), signers, RekorSpec::tree(2, 1))
    }
}

/// Targets of the holder world: role `cave` with the given keys, threshold
/// 2, full review required on channel production.
pub fn htargets_doc(keys: &[&str]) -> Value {
    let mut cave = delegation("cave", keys, 2, &["cave"]);
    set(&mut cave, &[], "x-shipside-full-review", arr(vec![s("production")]));
    obj(vec![
        ("_type", s("targets")),
        ("spec_version", s("1.0.31")),
        ("version", n(4)),
        ("expires", s(TARGETS_EXPIRES)),
        ("targets", obj(vec![])),
        ("delegations", obj(vec![("keys", key_map(keys)), ("roles", arr(vec![cave]))])),
        (
            "x-shipside",
            obj(vec![
                ("builders", arr(vec![builder_entry(BUILDER_WORKFLOW, "builder-commit", &["cave"])])),
                ("products", product_policy()),
            ]),
        ),
    ])
}

fn hbase(name: &str, description: &str, expect: Expect) -> Scenario {
    let mut sc = Scenario::base(name, description, expect);
    sc.trusted_root = canonicalize(&HRoot::default_v1().doc());
    sc.targets = EnvSpec::new(TUF, htargets_doc(&PEOPLE), &["alice-laptop", "bob-laptop"], RekorSpec::tree(7, 3));
    sc.release = EnvSpec::new(RELEASE, statement_doc(), &["alice-laptop", "bob-laptop"], RekorSpec::tree(13, 9));
    sc
}

/// All holder vectors.
pub fn scenarios() -> Vec<Scenario> {
    let mut out: Vec<Scenario> = Vec::new();
    let mut add = |sc: Scenario| out.push(sc);
    let v = |name: &str, desc: &str, expect: Expect, f: &dyn Fn(&mut Scenario)| {
        let mut sc = hbase(name, desc, expect);
        f(&mut sc);
        sc
    };
    let trusted = |sc: &mut Scenario, r: HRoot| sc.trusted_root = canonicalize(&r.doc());
    let signers = |labels: &[&str]| labels.iter().map(|l| SigSpec::new(l)).collect::<Vec<_>>();

    // ---- Counting by holder ------------------------------------------------
    add(v(
        "holders-valid-one-of-two-keys",
        "Holder registry: alice has two keys and signs with only one (alice-phone), bob signs with his: two holders.",
        ok(1, 4, 15),
        &|sc| sc.release.sigs = signers(&["alice-phone", "bob-laptop"]),
    ));
    add(v(
        "holders-release-same-holder-two-keys",
        "The only release signers are alice-laptop and alice-phone, two keys of one holder: one holder counts.",
        err("E_RELEASE_SIGNATURES"),
        &|sc| sc.release.sigs = signers(&["alice-laptop", "alice-phone"]),
    ));
    add(v(
        "holders-targets-same-holder-two-keys",
        "Targets is signed only by carol-laptop and carol-phone, two keys of one holder.",
        err("E_TARGETS_SIGNATURES"),
        &|sc| sc.targets.sigs = signers(&["carol-laptop", "carol-phone"]),
    ));
    add(v(
        "holders-root-same-holder-two-keys",
        "Root v2 (unchanged registry) is signed only by alice-laptop and alice-phone, two keys of one holder.",
        err("E_ROOT_SIGNATURES"),
        &|sc| sc.roots = vec![HRoot::default_v1().v2().env(&["alice-laptop", "alice-phone"])],
    ));
    add(v(
        "holders-valid-breakglass-counts",
        "Root v2 is signed by the rootOnly breakglass holder and alice: the break-glass key counts toward root thresholds; the log entry is under breakglass.",
        ok(2, 4, 15),
        &|sc| sc.roots = vec![HRoot::default_v1().v2().env(&["breakglass", "alice-laptop"])],
    ));

    // ---- Full review --------------------------------------------------------
    add(v(
        "holders-valid-full-review",
        "Channel production requires a full-review key: alice-laptop (x-shipside-review full) and carol-phone sign.",
        ok(1, 4, 15),
        &|sc| sc.release.sigs = signers(&["alice-laptop", "carol-phone"]),
    ));
    add(v(
        "holders-full-review-unsatisfied",
        "Two holders sign (alice-phone, carol-phone) but neither key has x-shipside-review full, which production requires.",
        err("E_RELEASE_SIGNATURES"),
        &|sc| sc.release.sigs = signers(&["alice-phone", "carol-phone"]),
    ));
    add(v(
        "holders-valid-full-review-unlisted-channel",
        "A staging release signed by two phone keys: the full-review rule lists only production, so it does not apply.",
        ok(1, 4, 15),
        &|sc| {
            set(&mut sc.release.doc, &[], "channel", s("staging"));
            sc.channel = "staging".into();
            sc.release.sigs = signers(&["alice-phone", "carol-phone"]);
        },
    ));

    // ---- Registry schema ----------------------------------------------------
    add(v(
        "holders-point-under-two-holders",
        "bob-laptop is listed under holders bob and dave.",
        err("E_SCHEMA"),
        &|sc| {
            let mut r = HRoot::default_v1();
            r.holders.push(h("dave", &["bob-laptop"]));
            trusted(sc, r);
        },
    ));
    add(v(
        "holders-point-under-two-holders-two-keyids",
        "bob-laptop's point is stored under a second key id (another hardware label) that holder dave lists.",
        err("E_SCHEMA"),
        &|sc| {
            let mut doc = HRoot::default_v1().doc();
            let alias = key_obj_hw("bob-laptop", "dev");
            let alias_id = shipside_verify::primitives::key_id(&alias);
            set(&mut doc, &["keys"], &alias_id, alias);
            set(&mut doc, &["x-shipside", "holders"], "dave", obj(vec![("keys", arr(vec![s(&alias_id)]))]));
            sc.trusted_root = canonicalize(&doc);
        },
    ));
    add(v("holders-holder-three-keys", "Holder alice lists three keys.", err("E_SCHEMA"), &|sc| {
        let mut r = HRoot::default_v1();
        r.holder("alice").keys.push("alice-tablet");
        trusted(sc, r);
    }));
    add(v("holders-unknown-keyid", "Holder dave lists a key id that is not in keys.", err("E_SCHEMA"), &|sc| {
        let mut doc = HRoot::default_v1().doc();
        set(
            &mut doc,
            &["x-shipside", "holders"],
            "dave",
            obj(vec![("keys", arr(vec![s(&fake_hex("no-such-key", 64))]))]),
        );
        sc.trusted_root = canonicalize(&doc);
    }));
    add(v(
        "holders-root-key-without-holder",
        "keys contains dave-laptop, which no holder lists.",
        err("E_SCHEMA"),
        &|sc| {
            let mut r = HRoot::default_v1();
            r.extra_keys.push("dave-laptop");
            trusted(sc, r);
        },
    ));
    add(v(
        "holders-rootonly-in-targets-role",
        "The rootOnly breakglass key is listed in roles.targets.",
        err("E_SCHEMA"),
        &|sc| {
            let mut r = HRoot::default_v1();
            r.targets_role.push("breakglass");
            trusted(sc, r);
        },
    ));
    add(v(
        "holders-rootonly-in-delegation",
        "The delegated role cave lists the rootOnly breakglass key (step 3 checks delegations against the root).",
        err("E_SCHEMA"),
        &|sc| {
            let mut keys = PEOPLE.to_vec();
            keys.push("breakglass");
            sc.targets.doc = htargets_doc(&keys);
        },
    ));
    add(v(
        "holders-delegation-key-unregistered",
        "The delegated role cave lists dave-laptop, which the root's registry does not know.",
        err("E_SCHEMA"),
        &|sc| {
            let mut keys = PEOPLE.to_vec();
            keys.push("dave-laptop");
            sc.targets.doc = htargets_doc(&keys);
        },
    ));
    add(v(
        "holders-order-keyid-before-registry",
        "The trusted root has a key id mismatch (carol-phone under a wrong id) and a holder listing an unknown key id: key id checks run before the registry checks (Appendix B.17).",
        err("E_KEYID"),
        &|sc| {
            let mut doc = HRoot::default_v1().doc();
            let wrong = fake_hex("wrong-id", 64);
            let old = kid("carol-phone");
            remove(&mut doc, &["keys"], &old);
            set(&mut doc, &["keys"], &wrong, key_obj("carol-phone"));
            for path in [&["roles", "root", "keyids"][..], &["roles", "targets", "keyids"], &["x-shipside", "holders", "carol", "keys"]] {
                if let Value::Array(ids) = at(&mut doc, path) {
                    for id in ids.iter_mut() {
                        if *id == s(&old) {
                            *id = s(&wrong);
                        }
                    }
                }
            }
            set(&mut doc, &["x-shipside", "holders"], "dave", obj(vec![("keys", arr(vec![s(&fake_hex("no-such-key", 64))]))]));
            sc.trusted_root = canonicalize(&doc);
        },
    ));

    add(v(
        "holders-order-shape-before-keyid",
        "The trusted root has a key id mismatch (carol-phone under a wrong id) and a holder with an empty keys array: registry shape checks are part of the first schema pass (Appendix B.18).",
        err("E_SCHEMA"),
        &|sc| {
            let mut doc = HRoot::default_v1().doc();
            let wrong = fake_hex("wrong-id", 64);
            let old = kid("carol-phone");
            remove(&mut doc, &["keys"], &old);
            set(&mut doc, &["keys"], &wrong, key_obj("carol-phone"));
            for path in [&["roles", "root", "keyids"][..], &["roles", "targets", "keyids"], &["x-shipside", "holders", "carol", "keys"]] {
                if let Value::Array(ids) = at(&mut doc, path) {
                    for id in ids.iter_mut() {
                        if *id == s(&old) {
                            *id = s(&wrong);
                        }
                    }
                }
            }
            set(&mut doc, &["x-shipside", "holders"], "dave", obj(vec![("keys", arr(vec![]))]));
            sc.trusted_root = canonicalize(&doc);
        },
    ));
    add(v(
        "holders-duplicate-keyid-in-holder",
        "Holder bob lists the key id of bob-laptop twice.",
        err("E_SCHEMA"),
        &|sc| {
            let mut r = HRoot::default_v1();
            r.holder("bob").keys = vec!["bob-laptop", "bob-laptop"];
            trusted(sc, r);
        },
    ));
    add(v(
        "holders-review-value-invalid",
        "A delegated key object carries x-shipside-review \"partial\"; only \"full\" is allowed (Appendix B.18).",
        err("E_SCHEMA"),
        &|sc| {
            let mut t = htargets_doc(&PEOPLE);
            let mut o = key_obj("alice-phone");
            set(&mut o, &[], "x-shipside-review", s("partial"));
            let id = shipside_verify::primitives::key_id(&o);
            rekey(&mut t, &["delegations", "keys"], &["delegations", "roles", "0"], "alice-phone", &id, o);
            sc.targets.doc = t;
        },
    ));
    add(v(
        "holders-full-review-other-keyid",
        "bob-laptop's point is in the cave role under its full-review key id and under a second key id without x-shipside-review; bob signs under the second id and alice with alice-phone, so no signature names a full-review key id (Appendix B.21).",
        err("E_RELEASE_SIGNATURES"),
        &|sc| {
            let mut t = htargets_doc(&PEOPLE);
            let alias = key_obj_hw("bob-laptop", "secure-enclave");
            let alias_id = shipside_verify::primitives::key_id(&alias);
            set(&mut t, &["delegations", "keys"], &alias_id, alias);
            if let Value::Array(ids) = at(&mut t, &["delegations", "roles", "0", "keyids"]) {
                ids.push(s(&alias_id));
            }
            sc.targets.doc = t;
            sc.release.sigs = vec![
                SigSpec::new("alice-phone"),
                SigSpec { key: "bob-laptop".into(), keyid: alias_id.clone(), mode: SigMode::Normal },
            ];
        },
    ));
    add(v(
        "holders-full-review-17-channels",
        "x-shipside-full-review lists 17 channels (the limit is 16, Appendix B.18).",
        err("E_SCHEMA"),
        &|sc| {
            let channels: Vec<Value> = (0..17).map(|i| s(&format!("channel-{i}"))).collect();
            set(&mut sc.targets.doc, &["delegations", "roles", "0"], "x-shipside-full-review", arr(channels));
        },
    ));

    // ---- Root changes -------------------------------------------------------
    add(v(
        "holders-rootonly-flag-removed",
        "Root v2 removes rootOnly from the breakglass holder (keys and roles unchanged, signed by alice, bob and breakglass); rootOnly is permanent (Appendix B.20).",
        err("E_HOLDERS"),
        &|sc| {
            let mut r = HRoot::default_v1().v2();
            r.holder("breakglass").root_only = false;
            sc.roots = vec![r.env(&["alice-laptop", "bob-laptop", "breakglass"])];
        },
    ));
    add(v(
        "holders-registry-dropped",
        "Root v2 keeps every key and role but has no holder registry, while root v1 has one (Appendix B.19).",
        err("E_HOLDERS"),
        &|sc| {
            let mut env = HRoot::default_v1().v2().env(&["alice-laptop", "bob-laptop"]);
            remove(&mut env.doc, &["x-shipside"], "holders");
            sc.roots = vec![env];
        },
    ));
    let bob_two_keys = || {
        let mut r = HRoot::default_v1().v2();
        r.holder("bob").keys.push("bob-phone");
        r.root_role.push("bob-phone");
        r
    };
    add(v(
        "holders-valid-add-second-key",
        "Root v2 gives bob a second key, bob-phone: signed by alice and bob (bob's consent) and by bob-phone (proof of possession).",
        ok(2, 4, 15),
        &|sc| sc.roots = vec![bob_two_keys().env(&["alice-laptop", "bob-laptop", "bob-phone"])],
    ));
    add(v(
        "holders-add-key-missing-pop",
        "Root v2 gives bob a second key, but bob-phone does not sign it (no proof of possession).",
        err("E_HOLDERS"),
        &|sc| sc.roots = vec![bob_two_keys().env(&["alice-laptop", "bob-laptop"])],
    ));
    add(v(
        "holders-add-key-missing-consent",
        "Root v2 gives bob a second key, signed by alice, carol and bob-phone but by no existing key of bob (no consent).",
        err("E_HOLDERS"),
        &|sc| sc.roots = vec![bob_two_keys().env(&["alice-laptop", "carol-laptop", "bob-phone"])],
    ));
    add(v(
        "holders-key-moved",
        "Root v2 moves carol-phone from holder carol to holder bob.",
        err("E_HOLDERS"),
        &|sc| {
            let mut r = HRoot::default_v1().v2();
            r.holder("bob").keys.push("carol-phone");
            r.holder("carol").keys = vec!["carol-laptop"];
            sc.roots = vec![r.env(&["alice-laptop", "bob-laptop", "carol-laptop"])];
        },
    ));
    let carol_recovered = |marked: bool, keep_old: bool| {
        let mut r = HRoot::default_v1().v2();
        let new_keys: Vec<&'static str> = if keep_old {
            vec!["carol-laptop", "carol-new-phone"]
        } else {
            vec!["carol-new-laptop", "carol-new-phone"]
        };
        let c = r.holder("carol");
        c.keys = new_keys.clone();
        c.recovery = marked;
        let mut people: Vec<&'static str> = vec!["alice-laptop", "alice-phone", "bob-laptop"];
        people.extend(new_keys.iter().copied());
        r.targets_role = people.clone();
        people.push("breakglass");
        r.root_role = people;
        (r, new_keys)
    };
    add(v(
        "holders-valid-recovery",
        "carol lost both keys: root v2 replaces them with carol-new-laptop and carol-new-phone, marks carol recovery, is signed by alice and bob and by both new keys.",
        ok(2, 4, 15),
        &|sc| {
            let (r, new_keys) = carol_recovered(true, false);
            let mut sigs = vec!["alice-laptop", "bob-laptop"];
            sigs.extend(new_keys.iter().copied());
            sc.roots = vec![r.env(&sigs)];
            let mut dele = vec!["alice-laptop", "alice-phone", "bob-laptop"];
            dele.extend(new_keys.iter().copied());
            sc.targets.doc = htargets_doc(&dele);
        },
    ));
    add(v(
        "holders-recovery-without-marker",
        "As holders-valid-recovery, but carol is not marked recovery.",
        err("E_HOLDERS"),
        &|sc| {
            let (r, new_keys) = carol_recovered(false, false);
            let mut sigs = vec!["alice-laptop", "bob-laptop"];
            sigs.extend(new_keys.iter().copied());
            sc.roots = vec![r.env(&sigs)];
        },
    ));
    add(v(
        "holders-recovery-not-disjoint",
        "carol is marked recovery but keeps carol-laptop next to the new carol-new-phone, and carol-laptop does not sign.",
        err("E_HOLDERS"),
        &|sc| {
            let (r, _) = carol_recovered(true, true);
            sc.roots = vec![r.env(&["alice-laptop", "bob-laptop", "carol-new-phone"])];
        },
    ));

    // ---- First registry over a legacy root ----------------------------------
    let first_registry = |drop: Option<&str>| {
        let one = |l: &'static str| h(l, &[l]);
        let holders = vec![
            h("root-a", &["root-a", "root-a-phone"]),
            one("root-b"),
            one("root-c"),
            one("targets-a"),
            one("targets-b"),
            one("targets-c"),
            one("cave-a"),
            one("cave-b"),
            one("cave-c"),
            one("browser-a"),
            one("browser-b"),
        ];
        let r = HRoot {
            version: 2,
            expires: "2028-06-30T00:00:00Z",
            holders,
            root_role: vec!["root-a", "root-a-phone", "root-b", "root-c"],
            targets_role: vec!["targets-a", "targets-b", "targets-c"],
            extra_keys: Vec::new(),
        };
        let sigs: Vec<&str> =
            [LEGACY_ROOT_KEYS.as_slice(), &["root-a-phone", "cave-a", "cave-b", "cave-c", "browser-a", "browser-b"]]
                .concat()
                .into_iter()
                .filter(|l| Some(*l) != drop)
                .collect();
        r.env(&sigs)
    };
    add(Scenario {
        roots: vec![first_registry(None)],
        ..Scenario::base(
            "holders-valid-first-registry",
            "Legacy root v1 (no registry) is followed by root v2, the first with holders: every legacy key signs it, and every key new to the root (root-a-phone and the delegated keys it now registers) signs it as proof of possession.",
            ok(2, 4, 15),
        )
    });
    // A first registry with extra holders and an explicit signer list.
    let first_registry_with = |extra: Vec<H>, replace_b: Option<H>, sigs: &[&str]| {
        let mut env = first_registry(None);
        let mut r = HRoot {
            version: 2,
            expires: "2028-06-30T00:00:00Z",
            holders: Vec::new(),
            root_role: vec!["root-a", "root-a-phone", "root-b", "root-c"],
            targets_role: vec!["targets-a", "targets-b", "targets-c"],
            extra_keys: Vec::new(),
        };
        let one = |l: &'static str| h(l, &[l]);
        r.holders = vec![
            h("root-a", &["root-a", "root-a-phone"]),
            replace_b.unwrap_or_else(|| one("root-b")),
            one("root-c"),
            one("targets-a"),
            one("targets-b"),
            one("targets-c"),
            one("cave-a"),
            one("cave-b"),
            one("cave-c"),
            one("browser-a"),
            one("browser-b"),
        ];
        for x in &extra {
            r.root_role.extend(x.keys.iter().copied());
        }
        r.holders.extend(extra);
        if r.holders.iter().any(|x| x.keys.contains(&"mallory-phone")) {
            r.root_role.push("mallory-phone");
        }
        env.doc = r.doc();
        env.sigs = sigs.iter().map(|l| SigSpec::new(l)).collect();
        env
    };
    add(Scenario {
        roots: vec![first_registry_with(
            Vec::new(),
            Some(h("root-b", &["root-b", "mallory-phone"])),
            &["root-a", "root-c", "targets-a", "targets-b", "targets-c", "root-a-phone", "mallory-phone", "cave-a", "cave-b", "cave-c", "browser-a", "browser-b"],
        )],
        ..Scenario::base(
            "holders-first-registry-missing-consent",
            "The first registry groups an attacker's new key (mallory-phone, which proves possession) with the legacy key root-b, but root-b does not sign: every legacy key must sign the first registry (FORMAT.md 7.3 step 2.5).",
            err("E_HOLDERS"),
        )
    });
    add(Scenario {
        roots: vec![first_registry_with(
            vec![h("dave", &["dave-laptop", "dave-phone"])],
            None,
            &[
                "root-a",
                "root-b",
                "root-c",
                "targets-a",
                "targets-b",
                "targets-c",
                "root-a-phone",
                "dave-laptop",
                "dave-phone",
                "cave-a",
                "cave-b",
                "cave-c",
                "browser-a",
                "browser-b",
            ],
        )],
        ..Scenario::base(
            "holders-first-registry-new-holder",
            "The first registry keeps every legacy key, all of which sign, and adds holder dave, a new signer made only of new keys (dave-laptop, dave-phone) that prove possession.",
            ok(2, 4, 15),
        )
    });
    add(Scenario {
        roots: vec![first_registry(Some("cave-c"))],
        ..Scenario::base(
            "holders-first-registry-missing-pop",
            "As holders-valid-first-registry, but cave-c, newly registered, does not sign root v2.",
            err("E_HOLDERS"),
        )
    });

    // ---- Review findings: first registry, renames, fresh recovery, history --
    let one = |l: &'static str| h(l, &[l]);
    // A first registry: the given root holders plus one holder per legacy
    // targets and delegated key.
    let first_reg = |version: u64, mut holders: Vec<H>, root_role: Vec<&'static str>| {
        for l in ["targets-a", "targets-b", "targets-c", "cave-a", "cave-b", "cave-c", "browser-a", "browser-b"] {
            holders.push(one(l));
        }
        HRoot {
            version,
            expires: "2028-06-30T00:00:00Z",
            holders,
            root_role,
            targets_role: vec!["targets-a", "targets-b", "targets-c"],
            extra_keys: Vec::new(),
        }
    };
    let with_pop = |base: &[&'static str]| {
        let mut v = base.to_vec();
        v.extend(["targets-a", "targets-b", "targets-c", "cave-a", "cave-b", "cave-c", "browser-a", "browser-b"]);
        v
    };
    let t1 = first_reg(
        2,
        vec![h("root-a", &["mallory"]), one("root-b"), one("root-c")],
        vec!["mallory", "root-b", "root-c"],
    );
    add(Scenario {
        roots: vec![t1.env(&with_pop(&["root-c", "root-b", "root-a", "mallory"]))],
        ..Scenario::base(
            "holders-first-registry-drops-legacy-key",
            "The first registry names holder root-a with only an attacker's new key (mallory) and drops the legacy key root-a, although every legacy key signs: every point of the legacy root must stay (FORMAT.md 7.3 step 2.5).",
            err("E_HOLDERS"),
        )
    });
    let mut t1v3 = t1.clone();
    t1v3.version = 3;
    t1v3.expires = "2028-07-30T00:00:00Z";
    add(Scenario {
        roots: vec![t1.env(&with_pop(&["root-c", "root-b", "mallory"])), {
            let mut e = t1v3.env(&["root-c", "mallory"]);
            e.rekor = RekorSpec::tree(3, 2);
            e
        }],
        ..Scenario::base(
            "holders-first-registry-attacker-takes-over",
            "Attack in two steps: the first registry replaces root-a by an attacker key without root-a's signature, then root v3 is signed only by the attacker's root-c and mallory. Refused at v2.",
            err("E_HOLDERS"),
        )
    });
    add(Scenario {
        roots: vec![first_reg(2, vec![h("root-a", &["root-a", "root-b"]), one("root-c")], vec!["root-a", "root-b", "root-c"])
            .env(&with_pop(&["root-c", "root-a", "root-b"]))],
        ..Scenario::base(
            "holders-first-registry-merges-legacy-keys",
            "The first registry puts the legacy keys root-a and root-b under one holder (both sign): no holder may hold two legacy points, which would merge two signers into one.",
            err("E_HOLDERS"),
        )
    });
    add(Scenario {
        roots: vec![first_reg(
            2,
            vec![one("root-a"), one("root-b"), one("root-c")],
            vec!["root-a", "root-b", "root-c"],
        )
        .env(&with_pop(&["root-a", "root-b", "root-c"]).into_iter().filter(|l| *l != "targets-c").collect::<Vec<_>>())],
        ..Scenario::base(
            "holders-first-registry-legacy-key-not-signing",
            "The first registry keeps every legacy key unchanged, but the legacy key targets-c does not sign it.",
            err("E_HOLDERS"),
        )
    });
    {
        // Consent through an alias key id: root-b signs under a second key id
        // of its point that only the new root lists.
        let t6 = first_reg(
            2,
            vec![one("root-a"), h("root-b", &["root-b", "bob-phone"]), one("root-c")],
            vec!["root-a", "root-b", "root-c"],
        );
        let mut env = t6.env(&[]);
        let alias = key_obj_hw("root-b", "secure-enclave");
        let alias_id = shipside_verify::primitives::key_id(&alias);
        set(&mut env.doc, &["keys"], &alias_id, alias);
        let mut sigs: Vec<SigSpec> = ["root-a", "root-c", "bob-phone"].iter().map(|l| SigSpec::new(l)).collect();
        sigs.push(SigSpec { key: "root-b".into(), keyid: alias_id, mode: SigMode::Normal });
        for l in ["targets-a", "targets-b", "targets-c", "cave-a", "cave-b", "cave-c", "browser-a", "browser-b"] {
            sigs.push(SigSpec::new(l));
        }
        env.sigs = sigs;
        add(Scenario {
            roots: vec![env],
            ..Scenario::base(
                "holders-valid-first-registry-alias-keyid",
                "First registry where root-b's agreement is a signature under a second key id of root-b's point that only the new root lists; a signature is valid by a point through a key id in either root.",
                ok(2, 4, 15),
            )
        });
    }
    add(v(
        "holders-valid-holder-lists-alias-keyid",
        "Root v2 gives bob bob-phone; bob's holder entry lists a second key id of bob-laptop's point (another hardware label) instead of the original id. Holders resolve by point, so bob-laptop's signature is bob's consent.",
        ok(2, 4, 15),
        &|sc| {
            let mut r = HRoot::default_v1().v2();
            r.holder("bob").keys.push("bob-phone");
            r.root_role.push("bob-phone");
            let mut env = r.env(&["alice-laptop", "bob-laptop", "bob-phone"]);
            let alias = key_obj_hw("bob-laptop", "dev");
            let alias_id = shipside_verify::primitives::key_id(&alias);
            set(&mut env.doc, &["keys"], &alias_id, alias);
            set(&mut env.doc, &["x-shipside", "holders"], "bob", obj(vec![("keys", arr(vec![s(&alias_id), s(&kid("bob-phone"))]))]));
            sc.roots = vec![env];
        },
    ));
    add(v(
        "holders-rename-holder",
        "Root v2 removes holder carol and adds holder carol2 with new keys in the same version, which would replace carol without consent or a recovery marker.",
        err("E_HOLDERS"),
        &|sc| {
            let mut r = HRoot::default_v1().v2();
            r.holders.retain(|x| x.id != "carol");
            r.holders.push(h("carol2", &["mallory-laptop", "mallory-phone"]));
            let people = vec!["alice-laptop", "alice-phone", "bob-laptop", "mallory-laptop", "mallory-phone"];
            r.targets_role = people.clone();
            r.root_role = [people.as_slice(), &["breakglass"]].concat();
            sc.roots = vec![r.env(&["alice-laptop", "bob-laptop", "mallory-laptop", "mallory-phone"])];
            sc.targets.doc = htargets_doc(&people);
        },
    ));
    add(v(
        "holders-remove-then-readd-under-new-holder",
        "Root v2 drops alice-phone from alice; root v3 adds alice-phone back as a new holder dave, so alice's two keys would count as two holders. A point is only ever under one holder id.",
        err("E_HOLDERS"),
        &|sc| {
            let mut v2 = HRoot::default_v1().v2();
            v2.holder("alice").keys = vec!["alice-laptop"];
            let people2 = vec!["alice-laptop", "bob-laptop", "carol-laptop", "carol-phone"];
            v2.targets_role = people2.clone();
            v2.root_role = [people2.as_slice(), &["breakglass"]].concat();
            let mut v3 = v2.clone();
            v3.version = 3;
            v3.expires = "2028-07-30T00:00:00Z";
            v3.holders.push(h("dave", &["alice-phone"]));
            let people3 = vec!["alice-laptop", "bob-laptop", "carol-laptop", "carol-phone", "alice-phone"];
            v3.targets_role = people3.clone();
            v3.root_role = [people3.as_slice(), &["breakglass"]].concat();
            let mut e3 = v3.env(&["alice-laptop", "bob-laptop", "alice-phone"]);
            e3.rekor = RekorSpec::tree(3, 2);
            sc.roots = vec![v2.env(&["alice-laptop", "bob-laptop"]), e3];
            sc.targets.doc = htargets_doc(&people3);
            sc.release.sigs = vec![SigSpec::new("alice-laptop"), SigSpec::new("alice-phone")];
        },
    ));
    add(v(
        "holders-recovery-marker-not-fresh",
        "Root v2 recovers carol (marked recovery); root v3 replaces carol's keys again by mallory-laptop without carol's consent, relying on the marker left from v2.",
        err("E_HOLDERS"),
        &|sc| {
            let mut v2 = HRoot::default_v1().v2();
            {
                let c = v2.holder("carol");
                c.keys = vec!["carol-new-laptop", "carol-new-phone"];
                c.recovery = true;
            }
            let people2 = vec!["alice-laptop", "alice-phone", "bob-laptop", "carol-new-laptop", "carol-new-phone"];
            v2.targets_role = people2.clone();
            v2.root_role = [people2.as_slice(), &["breakglass"]].concat();
            let mut v3 = v2.clone();
            v3.version = 3;
            v3.expires = "2028-07-30T00:00:00Z";
            v3.holder("carol").keys = vec!["mallory-laptop"];
            let people3 = vec!["alice-laptop", "alice-phone", "bob-laptop", "mallory-laptop"];
            v3.targets_role = people3.clone();
            v3.root_role = [people3.as_slice(), &["breakglass"]].concat();
            let mut e3 = v3.env(&["alice-laptop", "bob-laptop", "mallory-laptop"]);
            e3.rekor = RekorSpec::tree(3, 2);
            sc.roots = vec![v2.env(&["alice-laptop", "bob-laptop", "carol-new-laptop", "carol-new-phone"]), e3];
            sc.targets.doc = htargets_doc(&people3);
        },
    ));
    add(v(
        "holders-valid-add-then-remove-person",
        "Root v2 adds a person (holder dave, dave-laptop proves possession); root v3 removes another (carol). Adding and removing people in separate versions is allowed.",
        ok(3, 4, 15),
        &|sc| {
            let mut v2 = HRoot::default_v1().v2();
            v2.holders.push(h("dave", &["dave-laptop"]));
            v2.targets_role.push("dave-laptop");
            v2.root_role.push("dave-laptop");
            let mut v3 = v2.clone();
            v3.version = 3;
            v3.expires = "2028-07-30T00:00:00Z";
            v3.holders.retain(|x| x.id != "carol");
            let people3 = vec!["alice-laptop", "alice-phone", "bob-laptop", "dave-laptop"];
            v3.targets_role = people3.clone();
            v3.root_role = [people3.as_slice(), &["breakglass"]].concat();
            let mut e3 = v3.env(&["alice-laptop", "bob-laptop"]);
            e3.rekor = RekorSpec::tree(3, 2);
            sc.roots = vec![v2.env(&["alice-laptop", "bob-laptop", "dave-laptop"]), e3];
            sc.targets.doc = htargets_doc(&people3);
        },
    ));
    let carol_returns = |id: &'static str| {
        move |sc: &mut Scenario| {
            let mut v2 = HRoot::default_v1().v2();
            v2.holders.retain(|x| x.id != "carol");
            let people2 = vec!["alice-laptop", "alice-phone", "bob-laptop"];
            v2.targets_role = people2.clone();
            v2.root_role = [people2.as_slice(), &["breakglass"]].concat();
            let mut v3 = v2.clone();
            v3.version = 3;
            v3.expires = "2028-07-30T00:00:00Z";
            v3.holders.push(h(id, &["carol-new-laptop"]));
            let people3 = vec!["alice-laptop", "alice-phone", "bob-laptop", "carol-new-laptop"];
            v3.targets_role = people3.clone();
            v3.root_role = [people3.as_slice(), &["breakglass"]].concat();
            let mut e3 = v3.env(&["alice-laptop", "bob-laptop", "carol-new-laptop"]);
            e3.rekor = RekorSpec::tree(3, 2);
            sc.roots = vec![v2.env(&["alice-laptop", "bob-laptop"]), e3];
            sc.targets.doc = htargets_doc(&people3);
        }
    };
    add(v(
        "holders-id-reused",
        "Root v2 removes holder carol; root v3 adds a holder again named carol, with a new key that proves possession and both thresholds met. A removed holder id never reappears.",
        err("E_HOLDERS"),
        &carol_returns("carol"),
    ));
    add(v(
        "holders-valid-id-fresh",
        "As holders-id-reused, but root v3 names the new person carol2, an id never used before.",
        ok(3, 4, 15),
        &carol_returns("carol2"),
    ));
    add(v(
        "holders-valid-consent-by-retiring-key",
        "Root v2 sets alice to alice-phone and alice-new-laptop, dropping alice-laptop; it is signed by alice-laptop (the retiring key, which gives alice's consent), alice-new-laptop (proof of possession) and bob.",
        ok(2, 4, 15),
        &|sc| {
            let mut v2 = HRoot::default_v1().v2();
            v2.holder("alice").keys = vec!["alice-phone", "alice-new-laptop"];
            let people = vec!["alice-new-laptop", "alice-phone", "bob-laptop", "carol-laptop", "carol-phone"];
            v2.targets_role = people.clone();
            v2.root_role = [people.as_slice(), &["breakglass"]].concat();
            sc.roots = vec![v2.env(&["alice-laptop", "alice-new-laptop", "bob-laptop"])];
            sc.targets.doc = htargets_doc(&people);
            sc.targets.sigs = vec![SigSpec::new("alice-new-laptop"), SigSpec::new("bob-laptop")];
            sc.release.sigs = vec![SigSpec::new("alice-new-laptop"), SigSpec::new("bob-laptop")];
        },
    ));
    out
}
