//! F5: the Shipside root compiled into a production Nitro image never accepts releases anyone can sign.
use cave::nitro;
use cave_core::release::{self, dev};

/// 2026-11-25 12:00 UTC.
const NOW_MS: u64 = 1_795_608_000_000;

#[test]
fn e2_f5_production_trust_rejects_publicly_derivable_signers() {
    // A dev-keyed root (the staging root) is never production trust, and the placeholder is no root at all.
    assert!(nitro::trust_for(dev::STAGING_ROOT, "production", false).is_err());
    assert!(nitro::trust_for(br#"{"_type":"placeholder"}"#, "production", false).is_err());
    assert!(nitro::trust_for(dev::STAGING_ROOT, "staging", true).is_ok());
    let root = include_bytes!("../../../deploy/shipside-root.json");
    let trust = nitro::trust_for(root, "production", false).unwrap();
    assert!(!trust.has_dev_keys());
    let bundle = dev::bundle(999, &[[0xEE; 48]; 3], &[]);
    assert!(release::verify(&bundle, &trust, NOW_MS).is_err());
    if cfg!(feature = "production-cloud") {
        let compiled = nitro::release_trust().unwrap();
        assert_eq!(compiled.channel(), "production-cloud");
        assert_ne!(compiled.root(), root);
        assert!(!compiled.has_dev_keys());
        assert!(release::verify(&bundle, &compiled, NOW_MS).is_err());
    } else if !cfg!(feature = "staging") {
        let compiled = nitro::release_trust().unwrap();
        assert_eq!(compiled.channel(), "production");
        assert_eq!(compiled.root(), root);
    }
}

#[cfg(feature = "staging")]
#[test]
fn staging_build_is_marked_and_uses_dev_trust() {
    let trust = nitro::release_trust().unwrap();
    assert!(trust.has_dev_keys());
    assert_eq!(trust.channel(), "staging");
    assert_eq!(trust.root(), dev::STAGING_ROOT);
    let bundle = dev::bundle(3, &cave::dev::dev_pcrs(3), &[]);
    assert_eq!(nitro::verify_own_release(&bundle, &trust, NOW_MS, &cave::dev::dev_pcrs(3), 3).unwrap().sequence, 3);
}

/// Caller and capability keys: a production image refuses to boot with empty lists or a dev key; a staging image
/// accepts the public dev keys alongside the staging keys.
#[test]
fn production_auth_keys_refuse_dev_and_empty_sets() {
    use cave_core::auth::{self, AuthKeys};
    let callers: Vec<_> = auth::SERVICE_METHODS
        .iter()
        .map(|(s, _)| serde_json::json!({"service": s, "public": cave_core::traits::hex(&auth::dev::caller_public(s))}))
        .collect();
    let dev_file = serde_json::json!({
        "callers": callers,
        "capabilityKeys": [cave_core::traits::hex(&auth::dev::public(auth::dev::CAPABILITY_LABEL))],
    })
    .to_string();
    assert!(nitro::auth_keys_for(Some(dev_file.as_bytes()), nitro::CAVE_KEYS_STAGING).is_err());
    let empty = br#"{"callers":[],"capabilityKeys":[]}"#;
    let err = nitro::auth_keys_for(Some(empty), nitro::CAVE_KEYS_STAGING).unwrap_err();
    assert!(err.message.contains("refusing to boot"));
    let production = nitro::auth_keys_for(Some(include_bytes!("../../../deploy/cave-keys.json")), nitro::CAVE_KEYS_STAGING).unwrap();
    assert!(!production.has_dev_key() && !production.caller.is_empty() && !production.capability.is_empty());
    let staging = nitro::auth_keys_for(None, nitro::CAVE_KEYS_STAGING).unwrap();
    assert!(staging.has_dev_key());
    // A production file that reuses a staging key is refused.
    let reused = nitro::auth_keys_for(Some(nitro::CAVE_KEYS_STAGING), nitro::CAVE_KEYS_STAGING).unwrap_err();
    assert!(reused.message.contains("staging"), "{}", reused.message);
    assert!(!production.shares_key_with(&staging));
    let compiled = nitro::auth_keys().unwrap();
    if cfg!(feature = "staging") {
        assert_eq!(compiled.describe(), AuthKeys::staging(nitro::CAVE_KEYS_STAGING).unwrap().describe());
        assert_eq!(compiled.caller.len(), 6);
    } else if cfg!(feature = "production-cloud") {
        assert!(!compiled.has_dev_key() && !compiled.shares_key_with(&staging) && !compiled.shares_key_with(&production));
    } else {
        assert_eq!(compiled.describe(), production.describe());
    }
}
