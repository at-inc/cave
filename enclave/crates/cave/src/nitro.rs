//! Nitro mode (the EIF entrypoint, `/cave --mode nitro`, no other input): NSM attestor, the NSM-checked clock,
//! release.json from the parent (untrusted), and the AWS wiring through the vsock egress tunnel.

use std::sync::Mutex;
use std::time::{Duration, Instant};

use ciborium::value::Value as Cbor;
use serde::Deserialize;
use serde_json::Value;

use cave_core::error::{Result, VaultError};
use cave_core::release::{Release, Trust};
use cave_core::traits::{hex, AttestRequest, Attestor, Clock};

/// SHA-256 of the AWS_NitroEnclaves_Root-G1 certificate DER (docs.aws.amazon.com/enclaves/latest/user/verify-root.html),
/// the same pin the Aside clients use to verify attestations.
pub const AWS_NITRO_ROOT_G1_SHA256: &str = "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b";

pub const ACCOUNT_ID: &str = "617255150927";
pub const REGION: &str = "us-east-1";
#[cfg(all(feature = "staging", feature = "production-cloud"))]
compile_error!("staging and production-cloud are mutually exclusive");

// Each profile owns an independent append-only log and sealed key store.
#[cfg(feature = "staging")]
pub const LOG_BUCKET: &str = "aside-vault-log-617255150927";
#[cfg(feature = "staging")]
pub const SEALED_BUCKET: &str = "aside-vault-sealed-617255150927";
#[cfg(not(any(feature = "staging", feature = "production-cloud")))]
pub const LOG_BUCKET: &str = "aside-vault-production-log-617255150927";
#[cfg(not(any(feature = "staging", feature = "production-cloud")))]
pub const SEALED_BUCKET: &str = "aside-vault-production-sealed-617255150927";
#[cfg(feature = "production-cloud")]
pub const LOG_BUCKET: &str = "aside-vault-cloud-log-617255150927";
#[cfg(feature = "production-cloud")]
pub const SEALED_BUCKET: &str = "aside-vault-cloud-sealed-617255150927";
pub const LISTEN_PORT: u32 = 5000;
pub const PARENT_CID: u32 = 3;
pub const EGRESS_PORT: u32 = 8000;
pub const CONFIG_PORT: u32 = 8001;
/// Shipside root compiled into the image (payload bytes). Production: `deploy/shipside-root.json`, a placeholder
/// until the production root ceremony, so a production image refuses to boot; replacing the file moves PCR0, which is
/// the point.
#[cfg(not(any(feature = "staging", feature = "production-cloud")))]
pub const SHIPSIDE_ROOT: &[u8] = include_bytes!("../../../deploy/shipside-root.json");
#[cfg(feature = "production-cloud")]
pub const SHIPSIDE_ROOT: &[u8] = include_bytes!("../../../deploy/shipside-root-production-cloud.json");
/// Staging builds only (`--features staging`): the CAVE staging dev root. Clearly not production (F5).
#[cfg(feature = "staging")]
pub const SHIPSIDE_ROOT: &[u8] = include_bytes!("../../../deploy/shipside-root-staging.json");

/// Caller and capability keys compiled into a production image (`deploy/cave-keys.json`): each caller key names its
/// service, whose methods (`cave_core::auth::SERVICE_METHODS`) are the only ones it may sign. It ships with empty
/// lists until the production keys exist, so a production image refuses to boot; filling it in moves PCR0.
#[cfg(not(any(feature = "staging", feature = "production-cloud")))]
pub const CAVE_KEYS: &[u8] = include_bytes!("../../../deploy/cave-keys.json");

#[cfg(feature = "production-cloud")]
pub const CAVE_KEYS: &[u8] = include_bytes!("../../../deploy/cave-keys-production-cloud.json");
/// The staging keys (`deploy/cave-keys-staging.json`): what the deployed staging Workers sign with, since they refuse
/// dev seeds as secrets. A staging image accepts them next to the public dev keys; a production image compiles them in
/// only to refuse to boot if it shares a key with them.
pub const CAVE_KEYS_STAGING: &[u8] = include_bytes!("../../../deploy/cave-keys-staging.json");

/// The compiled-in caller and capability keys. Production: `CAVE_KEYS`, refused when a service has no caller key,
/// there is no capability key, a dev key is listed, or a key is also a staging key. Staging: the dev keys and
/// `CAVE_KEYS_STAGING`.
pub fn auth_keys() -> Result<cave_core::auth::AuthKeys> {
    #[cfg(feature = "staging")]
    return auth_keys_for(None, CAVE_KEYS_STAGING);
    #[cfg(not(feature = "staging"))]
    {
        let keys = auth_keys_for(Some(CAVE_KEYS), CAVE_KEYS_STAGING)?;
        #[cfg(feature = "production-cloud")]
        if keys.shares_key_with(&cave_core::auth::AuthKeys::parse(include_bytes!("../../../deploy/cave-keys.json"))?) {
            return Err(VaultError::forbidden("production-cloud shares a production caller or capability key"));
        }
        Ok(keys)
    }
}

/// The rule behind `auth_keys`: `None` (a staging build) is the dev keys plus `staging`; a production file must
/// pass `AuthKeys::production` and share no key with `staging`.
pub fn auth_keys_for(production: Option<&[u8]>, staging: &[u8]) -> Result<cave_core::auth::AuthKeys> {
    use cave_core::auth::AuthKeys;
    match production {
        None => AuthKeys::staging(staging),
        Some(json) => {
            let keys = AuthKeys::production(json)?;
            let staging = AuthKeys::parse(staging).map_err(|e| VaultError::forbidden(format!("{}; refusing to boot", e.message)))?;
            if keys.shares_key_with(&staging) {
                return Err(VaultError::forbidden("production image with a staging caller or capability key; refusing to boot"));
            }
            Ok(keys)
        }
    }
}

/// The Shipside channel is compiled into the image, independent of the parent.
pub const CHANNEL: &str = if cfg!(feature = "staging") {
    "staging"
} else if cfg!(feature = "production-cloud") {
    "production-cloud"
} else {
    "production"
};

/// This image's release version, compiled in (`VAULT_RELEASE_VERSION` at build time); never taken from the parent.
/// The release bundle's `sequence` must equal it.
pub const RELEASE_VERSION: &str = match option_env!("VAULT_RELEASE_VERSION") {
    Some(v) => v,
    None => "1",
};

pub fn release_version() -> Result<u64> {
    RELEASE_VERSION.parse().map_err(|_| VaultError::internal("bad compiled-in release version"))
}

/// The compiled-in trust. A production build refuses a missing (placeholder) root and any root with a dev key (F5).
pub fn release_trust() -> Result<Trust> {
    let trust = trust_for(SHIPSIDE_ROOT, CHANNEL, cfg!(feature = "staging"))?;
    #[cfg(feature = "production-cloud")]
    {
        let root: Value = serde_json::from_slice(trust.root()).map_err(|_| VaultError::forbidden("invalid root"))?;
        if root["x-shipside"]["channel"] != CHANNEL {
            return Err(VaultError::forbidden("expected a root bound to production-cloud"));
        }
    }
    Ok(trust)
}

/// The trust rule behind `release_trust`: the root must be a Shipside root, and only a staging build may hold one
/// with dev keys.
pub fn trust_for(root: &[u8], channel: &str, staging: bool) -> Result<Trust> {
    let trust =
        Trust::new(root, channel).map_err(|_| VaultError::forbidden("no Shipside root compiled into this image; refusing to boot"))?;
    if trust.has_dev_keys() && !staging {
        return Err(VaultError::forbidden("production image with a dev Shipside root; refusing to boot"));
    }
    Ok(trust)
}

/// Verifies this image's bundle: Shipside verification under the compiled-in root and channel at enclave time, then
/// PCR0-2 equal to the NSM's own and `sequence` equal to the compiled-in version.
pub fn verify_own_release(bundle: &[u8], trust: &Trust, now_ms: u64, pcrs: &[[u8; 48]; 3], version: u64) -> Result<Release> {
    let r = cave_core::release::verify(bundle, trust, now_ms)?;
    if &r.pcrs != pcrs {
        return Err(VaultError::forbidden("the release bundle is for another image (PCRs differ from the NSM's)"));
    }
    if r.sequence != version {
        return Err(VaultError::forbidden("the release bundle's sequence is not this image's compiled-in version"));
    }
    #[cfg(feature = "production-cloud")]
    if trust.channel() == CHANNEL && (r.sequence == 1) != r.predecessors.is_empty() {
        return Err(VaultError::forbidden("only production-cloud release 1 can omit a predecessor"));
    }
    Ok(r)
}

/// Monotonic drift worth a log line when re-anchoring.
const CLOCK_DRIFT_WARN_MS: u64 = 1_000;
pub const CLOCK_CHECK_EVERY: Duration = Duration::from_secs(600);
/// How long the last NSM anchor stays usable when re-anchoring fails (three missed checks).
const CLOCK_ANCHOR_MAX_AGE: Duration = Duration::from_secs(1_800);

/// Extracts the attestation document payload from a COSE_Sign1 (tagged or not). The NSM is trusted, so the
/// signature is not checked here.
pub fn cose_payload(cose: &[u8]) -> Result<cave_core::attest::AttestationDoc> {
    let bad = || VaultError::internal("NSM returned a malformed attestation");
    let v: Cbor = ciborium::from_reader(cose).map_err(|_| bad())?;
    let v = match v {
        Cbor::Tag(18, inner) => *inner,
        other => other,
    };
    let Cbor::Array(parts) = v else { return Err(bad()) };
    let Some(Cbor::Bytes(payload)) = parts.get(2) else { return Err(bad()) };
    cave_core::attest::decode_doc(payload)
}

/// Enclave time, anchored to the NSM attestation timestamp (spec L2). A Nitro enclave has no time sync, so its
/// system clock drifts from real time (on staging-9 one parent's enclave passed the old 5 s system-vs-NSM check
/// after about three days, and from then on every call failed with "clock check failed"). So the enclave never reads its system clock: each check takes
/// the NSM timestamp and the monotonic instant it was read at, and `now_ms` is that timestamp plus the monotonic time
/// since. Between checks the error is the monotonic drift over `CLOCK_CHECK_EVERY` (milliseconds). A failed check
/// keeps the last anchor until it is `CLOCK_ANCHOR_MAX_AGE` old, then the clock refuses to answer.
pub struct NitroClock {
    anchor: Mutex<Option<(u64, Instant)>>,
}

impl Default for NitroClock {
    fn default() -> Self {
        Self { anchor: Mutex::new(None) }
    }
}

#[cfg(test)]
fn system_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

impl NitroClock {
    /// Re-anchors to a fresh NSM timestamp. Returns whether the clock can answer afterwards.
    pub async fn check(&self, attestor: &dyn Attestor) -> bool {
        let fresh = match attestor.attest(AttestRequest { user_data: None, nonce: None, public_key: None }).await {
            Ok(doc) => cose_payload(&doc).ok().map(|d| (d.timestamp, Instant::now())),
            Err(_) => None,
        };
        let mut anchor = self.anchor.lock().unwrap_or_else(|e| e.into_inner());
        match fresh {
            Some(next) => {
                if let Some(prev) = *anchor {
                    let drift = Self::read(prev).abs_diff(next.0);
                    if drift > CLOCK_DRIFT_WARN_MS {
                        eprintln!("clock: re-anchored to NSM time, monotonic estimate was off by {drift} ms");
                    }
                }
                *anchor = Some(next);
                true
            }
            None => {
                eprintln!("clock: NSM time unavailable, keeping the previous anchor");
                anchor.is_some_and(|(_, at)| at.elapsed() <= CLOCK_ANCHOR_MAX_AGE)
            }
        }
    }

    fn read((nsm_ms, at): (u64, Instant)) -> u64 {
        nsm_ms + at.elapsed().as_millis() as u64
    }
}

impl Clock for NitroClock {
    fn now_ms(&self) -> Result<u64> {
        match *self.anchor.lock().unwrap_or_else(|e| e.into_inner()) {
            Some(a) if a.1.elapsed() <= CLOCK_ANCHOR_MAX_AGE => Ok(Self::read(a)),
            _ => Err(VaultError::unavailable("clock check failed")),
        }
    }
}

/// `release.json` as the parent serves it. Untrusted: `pcr0` is compared with the NSM's own, `version` with the
/// compiled-in one, the key policy is checked before sealing (E1), and `bundle` (the Shipside bundle bytes in wire
/// base64, url-safe unpadded; required) is verified against the compiled-in root.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReleaseJson {
    pub version: u64,
    pub pcr0: String,
    pub kms_key_arn: String,
    /// The Shipside bundle: its JSON object, or base64 of the file bytes.
    pub bundle: Value,
    #[serde(default)]
    pub genesis: Option<bool>,
    #[serde(default)]
    pub predecessor_url: Option<String>,
}

pub fn parse_release_json(bytes: &[u8], own_pcr0: &[u8; 48]) -> Result<ReleaseJson> {
    let r: ReleaseJson = serde_json::from_slice(bytes).map_err(|_| VaultError::invalid("release.json does not parse"))?;
    if !r.pcr0.eq_ignore_ascii_case(&hex(own_pcr0)) {
        return Err(VaultError::forbidden("release.json is for another image (pcr0 differs from the NSM's)"));
    }
    if !r.kms_key_arn.starts_with(&format!("arn:aws:kms:{REGION}:{ACCOUNT_ID}:key/")) {
        return Err(VaultError::invalid("release.json kmsKeyArn is not a key in the vault account"));
    }
    #[cfg(feature = "production-cloud")]
    if r.genesis == Some(true) && (r.version != 1 || r.predecessor_url.is_some()) {
        return Err(VaultError::forbidden("production-cloud genesis requires the first release"));
    }
    Ok(r)
}

#[cfg(target_os = "linux")]
pub use linux::*;

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::sync::Arc;

    use async_trait::async_trait;
    use sha2::{Digest, Sha256};
    use aws_nitro_enclaves_nsm_api::api::{Request, Response};
    use aws_nitro_enclaves_nsm_api::driver::{nsm_init, nsm_process_request};
    use serde_bytes::ByteBuf;
    use tokio::io::AsyncReadExt;

    use crate::creds::ImdsCreds;
    use crate::kms_aws::AwsKms;
    use crate::net::{HttpClient, HttpsEgress, VsockTunnel};
    use crate::s3::{Endpoint, S3Store};
    use cave_core::node::{Boot, Config, Env};

    pub struct NsmAttestor {
        fd: i32,
        pcrs: [[u8; 48]; 3],
    }

    impl NsmAttestor {
        pub fn open() -> Result<Self> {
            let fd = nsm_init();
            if fd < 0 {
                return Err(VaultError::internal("cannot open /dev/nsm"));
            }
            let mut pcrs = [[0u8; 48]; 3];
            for (i, slot) in pcrs.iter_mut().enumerate() {
                match nsm_process_request(fd, Request::DescribePCR { index: i as u16 }) {
                    Response::DescribePCR { data, .. } if data.len() == 48 => slot.copy_from_slice(&data),
                    _ => return Err(VaultError::internal("NSM DescribePCR failed")),
                }
            }
            Ok(Self { fd, pcrs })
        }
    }

    #[async_trait]
    impl Attestor for NsmAttestor {
        async fn attest(&self, req: AttestRequest<'_>) -> Result<Vec<u8>> {
            let r = Request::Attestation {
                user_data: req.user_data.map(|b| ByteBuf::from(b.to_vec())),
                nonce: req.nonce.map(|b| ByteBuf::from(b.to_vec())),
                public_key: req.public_key.map(|b| ByteBuf::from(b.to_vec())),
            };
            match nsm_process_request(self.fd, r) {
                Response::Attestation { document } => Ok(document),
                _ => Err(VaultError::unavailable("NSM attestation failed")),
            }
        }

        fn pcrs(&self) -> [[u8; 48]; 3] {
            self.pcrs
        }
    }

    /// Reads release.json from the parent (`cave-parent --config-port 8001`).
    pub async fn fetch_release_json() -> Result<Vec<u8>> {
        let read = async {
            let mut s = tokio_vsock::VsockStream::connect(tokio_vsock::VsockAddr::new(PARENT_CID, CONFIG_PORT)).await?;
            let mut buf = Vec::new();
            (&mut s).take(64 * 1024 + 1).read_to_end(&mut buf).await?;
            Ok::<_, std::io::Error>(buf)
        };
        let buf = tokio::time::timeout(Duration::from_secs(10), read)
            .await
            .map_err(|_| VaultError::unavailable("release.json: timeout"))?
            .map_err(|_| VaultError::unavailable("release.json: parent config port unreachable"))?;
        if buf.len() > 64 * 1024 {
            return Err(VaultError::invalid("release.json over 64 KiB"));
        }
        Ok(buf)
    }

    pub struct Wired {
        pub env: Env,
        pub clock: Arc<NitroClock>,
        pub attestor: Arc<NsmAttestor>,
        pub make: Box<dyn FnMut() -> Result<(Config, Boot)> + Send>,
    }

    pub async fn wire() -> Result<Wired> {
        let attestor = Arc::new(NsmAttestor::open()?);
        let clock = Arc::new(NitroClock::default());
        if !clock.check(&*attestor).await {
            return Err(VaultError::unavailable("clock check failed at boot"));
        }
        let me = cose_payload(&attestor.attest(AttestRequest { user_data: None, nonce: None, public_key: None }).await?)?;
        let root = me.cabundle.first().cloned().ok_or_else(|| VaultError::internal("NSM document has no cabundle"))?;
        if hex(&Sha256::digest(&root)) != AWS_NITRO_ROOT_G1_SHA256 {
            return Err(VaultError::forbidden("NSM chain does not start at the AWS Nitro root"));
        }
        if attestor.pcrs[0] == [0u8; 48] {
            eprintln!("warning: PCR0 is zero (debug mode); KMS will refuse this enclave");
        }

        let release = parse_release_json(&fetch_release_json().await?, &attestor.pcrs[0])?;
        let trust = release_trust()?;
        let auth = auth_keys()?;
        if cfg!(feature = "staging") {
            eprintln!("STAGING BUILD: Shipside staging (dev) root, channel staging, dev caller and capability keys; this image is not production");
        }
        let version = release_version()?;
        if release.version != version {
            return Err(VaultError::forbidden("release.json version is not this image's compiled-in version"));
        }
        let bundle = cave_core::release::bundle_bytes(&release.bundle, "release.json bundle")?;
        let own = verify_own_release(&bundle, &trust, clock.now_ms()?, &attestor.pcrs, version)?;
        eprintln!("release {} sequence {} (channel {CHANNEL})", own.id_hex(), own.sequence);

        let client = Arc::new(HttpClient::new(Arc::new(VsockTunnel { cid: PARENT_CID, port: EGRESS_PORT })));
        let creds = Arc::new(ImdsCreds::new(client.clone()));
        let store = Arc::new(S3Store {
            client: client.clone(),
            creds: creds.clone(),
            region: REGION.into(),
            endpoint: Endpoint::VirtualHosted,
            expected_owner: Some(ACCOUNT_ID.into()),
            list_page_size: None,
        });
        let kms = Arc::new(AwsKms::new(client.clone(), creds, REGION, attestor.clone()));
        let env = Env {
            store,
            clock: clock.clone(),
            attestor: attestor.clone(),
            kms,
            egress: Arc::new(HttpsEgress(client.clone())),
        };
        let make = move || -> Result<(Config, Boot)> {
            let boot = match (&release.genesis, &release.predecessor_url) {
                (Some(true), _) => Boot::Genesis,
                (_, Some(url)) => crate::forward_boot(client.clone(), format!("{}/v1/forwardKeys", url.trim_end_matches('/'))),
                _ => Boot::Sealed,
            };
            let cfg = Config {
                log_bucket: LOG_BUCKET.into(),
                sealed_bucket: SEALED_BUCKET.into(),
                kms_key_id: release.kms_key_arn.clone(),
                trust: trust.clone(),
                release: own.clone(),
                attestation_root: root.clone(),
                auth: auth.clone(),
                dev: false,
            };
            Ok((cfg, boot))
        };
        Ok(Wired { env, clock, attestor, make: Box::new(make) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    #[test]
    fn release_json_is_checked() {
        let pcr0 = [0xabu8; 48];
        let ok = format!(
            r#"{{"version":3,"pcr0":"{}","kmsKeyArn":"arn:aws:kms:us-east-1:617255150927:key/1234","bundle":"e30"}}"#,
            hex(&pcr0).to_uppercase()
        );
        let r = parse_release_json(ok.as_bytes(), &pcr0).unwrap();
        assert_eq!(r.version, 3);
        assert!(r.genesis.is_none() && r.predecessor_url.is_none());
        assert!(parse_release_json(ok.as_bytes(), &[0u8; 48]).is_err());
        #[cfg(feature = "production-cloud")]
        {
            let mut boot: Value = serde_json::from_str(&ok).unwrap();
            boot["genesis"] = Value::Bool(true);
            assert!(parse_release_json(&serde_json::to_vec(&boot).unwrap(), &pcr0).is_err());
            boot["version"] = Value::from(1);
            assert!(parse_release_json(&serde_json::to_vec(&boot).unwrap(), &pcr0).is_ok());
        }
        let foreign = ok.replace("617255150927:key", "111111111111:key");
        assert!(parse_release_json(foreign.as_bytes(), &pcr0).is_err());
        let unbundled = ok.replace(r#","bundle":"e30""#, "");
        assert!(parse_release_json(unbundled.as_bytes(), &pcr0).is_err(), "the bundle is required");
        assert!(parse_release_json(b"{}", &pcr0).is_err());
    }

    #[test]
    fn compiled_trust_is_refused_or_has_no_dev_keys() {
        // A production build's root is either missing (boot refuses) or free of dev keys; never the staging root.
        match release_trust() {
            Ok(t) => assert!(cfg!(feature = "staging") || !t.has_dev_keys()),
            Err(e) => assert!(!cfg!(feature = "staging"), "{}", e.message),
        }
        #[cfg(not(feature = "production-cloud"))]
        assert_eq!(CHANNEL, if cfg!(feature = "staging") { "staging" } else { "production" });
        #[cfg(feature = "production-cloud")]
        {
            assert_eq!(CHANNEL, "production-cloud");
            assert_eq!(LOG_BUCKET, "aside-vault-cloud-log-617255150927");
            assert_eq!(SEALED_BUCKET, "aside-vault-cloud-sealed-617255150927");
        }
    }

    #[test]
    fn own_release_must_match_the_nsm_pcrs_and_compiled_version() {
        let now = 1_795_608_000_000;
        let pcrs = crate::dev::dev_pcrs(4);
        let bundle = cave_core::release::dev::bundle(4, &pcrs, &[]);
        let trust = cave_core::release::dev::staging_trust();
        assert_eq!(verify_own_release(&bundle, &trust, now, &pcrs, 4).unwrap().sequence, 4);
        assert!(verify_own_release(&bundle, &trust, now, &crate::dev::dev_pcrs(5), 4).is_err());
        assert!(verify_own_release(&bundle, &trust, now, &pcrs, 5).is_err());
        let production = Trust::new(cave_core::release::dev::STAGING_ROOT, "production").unwrap();
        assert!(verify_own_release(&bundle, &production, now, &pcrs, 4).is_err());
    }

    struct Fixed(u64);
    impl cave_core::traits::Clock for Fixed {
        fn now_ms(&self) -> Result<u64> {
            Ok(self.0)
        }
    }

    #[tokio::test]
    async fn clock_follows_nsm_time_not_the_system_clock() {
        let now = system_ms();
        let c = NitroClock::default();
        assert!(c.now_ms().is_err(), "unanchored clock must not answer");
        // NSM a minute ahead of the system clock (a drifted enclave): the clock follows the NSM.
        let ahead = crate::dev::DevAttestor::new(1, Arc::new(Fixed(now + 60_000))).unwrap();
        assert!(c.check(&ahead).await);
        assert!(c.now_ms().unwrap().abs_diff(now + 60_000) < 1_000);
        let behind = crate::dev::DevAttestor::new(1, Arc::new(Fixed(now - 60_000))).unwrap();
        assert!(c.check(&behind).await);
        assert!(c.now_ms().unwrap().abs_diff(now - 60_000) < 1_000);
    }

    struct Down;
    #[async_trait::async_trait]
    impl Attestor for Down {
        async fn attest(&self, _: AttestRequest<'_>) -> Result<Vec<u8>> {
            Err(VaultError::unavailable("nsm down"))
        }
        fn pcrs(&self) -> [[u8; 48]; 3] {
            [[0; 48]; 3]
        }
    }

    #[tokio::test]
    async fn a_failed_check_keeps_a_fresh_anchor_only() {
        let c = NitroClock::default();
        assert!(!c.check(&Down).await, "no anchor yet");
        assert_eq!(c.now_ms().unwrap_err().message, "clock check failed");
        let good = crate::dev::DevAttestor::new(1, Arc::new(Fixed(system_ms()))).unwrap();
        assert!(c.check(&good).await);
        assert!(c.check(&Down).await, "a fresh anchor survives one failed check");
        *c.anchor.lock().unwrap() = Some((system_ms(), Instant::now() - CLOCK_ANCHOR_MAX_AGE - Duration::from_secs(1)));
        assert!(!c.check(&Down).await);
        assert!(c.now_ms().is_err(), "a stale anchor must not answer");
    }
}
