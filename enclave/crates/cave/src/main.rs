//! cave: the CAVE process (Confidential And Verifiable Enclave, the Aside Vault enclave).
//!
//! Nitro (the EIF entrypoint; takes no other arguments or environment):
//!   cave --mode nitro
//! Dev (a normal process with MinIO, a file KMS and the mock NSM; spec §12 "Dev mode"):
//!   cave [--mode dev] [--listen 127.0.0.1:8790] [--version 1] [--s3 http://127.0.0.1:9000]
//!              [--kms-key ~/.aside-vault-dev/kms.key] [--dev-clock-offset-ms N] [--no-bucket-setup]
//!              [--boot genesis | --boot sealed | --boot forward --predecessor http://127.0.0.1:8791 [--statement FILE]]
//!              [--write-bundle FILE]
//!
//! Dev releases are Shipside bundles signed with the public dev keys under the staging root (channel staging):
//! sequence = --version, PCRs = the dev PCRs of that version. `--statement FILE` uses that bundle file instead of
//! building one. Without it, `--boot forward` builds a bundle listing the predecessor's release id (its /healthz
//! `releaseId`). `--write-bundle FILE` writes this release's bundle to FILE and exits without booting.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use serde_json::Value;

use cave_core::attest::pem_to_der;
use cave_core::error::{Result, VaultError};
use cave_core::node::{Boot, Config, Env};
use cave_core::traits::{hex, Attestor, Clock, HttpRequest};

use cave::creds::StaticCreds;
use cave::dev::{self, DevAttestor, SystemClock};
use cave::kms_dev::{load_or_create_master, FileKms};
use cave::net::{DirectDialer, HttpClient, HttpsEgress};
use cave::s3::{Endpoint, S3Store};
use cave::sigv4::Creds;
use cave::{boot_with_retry, forward_boot, server};

const USAGE: &str = "usage: cave --mode nitro\n       cave [--mode dev] [--listen ADDR] [--version N] [--s3 URL] \
[--kms-key FILE] [--dev-clock-offset-ms N] [--no-bucket-setup] [--boot genesis|sealed|forward] [--predecessor URL] [--statement FILE] \
[--write-bundle FILE]";

#[derive(Debug)]
struct DevArgs {
    listen: SocketAddr,
    version: u64,
    s3: String,
    kms_key: PathBuf,
    clock_offset_ms: i64,
    bucket_setup: bool,
    boot: String,
    predecessor: Option<String>,
    statement: Option<PathBuf>,
    write_bundle: Option<PathBuf>,
}

#[derive(Debug)]
enum Mode {
    Nitro,
    Dev(DevArgs),
}

fn default_kms_key() -> PathBuf {
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    home.join(".aside-vault-dev").join("kms.key")
}

fn parse_args(args: Vec<String>) -> std::result::Result<Mode, String> {
    if args.first().map(String::as_str) == Some("--mode") && args.get(1).map(String::as_str) == Some("nitro") {
        if args.len() != 2 {
            return Err("--mode nitro takes no other arguments".into());
        }
        return Ok(Mode::Nitro);
    }
    let mut a = DevArgs {
        listen: "127.0.0.1:8790".parse().unwrap(),
        version: 1,
        s3: "http://127.0.0.1:9000".into(),
        kms_key: default_kms_key(),
        clock_offset_ms: 0,
        bucket_setup: true,
        boot: "genesis".into(),
        predecessor: None,
        statement: None,
        write_bundle: None,
    };
    let mut it = args.into_iter();
    while let Some(flag) = it.next() {
        if flag == "-h" || flag == "--help" {
            return Err(String::new());
        }
        if flag == "--no-bucket-setup" {
            a.bucket_setup = false;
            continue;
        }
        let val = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        let bad = |what: &str| format!("{flag}: bad {what} {val:?}");
        match flag.as_str() {
            "--mode" if val == "dev" => {}
            "--mode" => return Err("--mode is dev or nitro (nitro alone)".into()),
            "--listen" => a.listen = val.parse().map_err(|_| bad("address"))?,
            "--version" => a.version = val.parse().map_err(|_| bad("version"))?,
            "--s3" => a.s3 = val,
            "--kms-key" => a.kms_key = PathBuf::from(val),
            "--dev-clock-offset-ms" => a.clock_offset_ms = val.parse().map_err(|_| bad("offset"))?,
            "--boot" if matches!(val.as_str(), "genesis" | "sealed" | "forward") => a.boot = val,
            "--boot" => return Err(bad("boot source")),
            "--predecessor" => a.predecessor = Some(val),
            "--statement" => a.statement = Some(PathBuf::from(val)),
            "--write-bundle" => a.write_bundle = Some(PathBuf::from(val)),
            _ => return Err(format!("unknown flag {flag}")),
        }
    }
    if a.boot == "forward" && a.predecessor.is_none() {
        return Err("--boot forward needs --predecessor".into());
    }
    if a.boot != "forward" && a.predecessor.is_some() {
        return Err("--predecessor goes with --boot forward".into());
    }
    Ok(Mode::Dev(a))
}

/// The predecessor's Shipside release id, from its `/healthz` (dev only: the giver checks the bundle anyway).
async fn predecessor_release_id(client: &HttpClient, url: &str) -> Result<[u8; 32]> {
    let req = HttpRequest { method: "GET".into(), url: format!("{}/healthz", url.trim_end_matches('/')), headers: vec![], body: vec![] };
    let r = client.send(req, true).await?;
    let v: Value = serde_json::from_slice(&r.body).map_err(|_| VaultError::unavailable("predecessor /healthz: bad response"))?;
    v["releaseId"]
        .as_str()
        .and_then(cave_core::release::parse_id)
        .ok_or_else(|| VaultError::unavailable("predecessor /healthz has no releaseId"))
}

async fn run_dev(a: DevArgs) -> Result<()> {
    let clock: Arc<SystemClock> = Arc::new(SystemClock { offset_ms: a.clock_offset_ms });
    let attestor = Arc::new(DevAttestor::new(a.version, clock.clone())?);
    let client = Arc::new(HttpClient::new(Arc::new(DirectDialer)));
    // Dev and staging share the Shipside staging root and channel; dev bundles use the public dev keys.
    let trust = cave_core::release::dev::staging_trust();
    let bundle = match &a.statement {
        Some(p) => std::fs::read(p).map_err(|e| VaultError::invalid(format!("--statement: {:?}", e.kind())))?,
        None => {
            let predecessors = match (&a.boot[..], &a.predecessor) {
                ("forward", Some(url)) => vec![predecessor_release_id(&client, url).await?],
                _ => vec![],
            };
            cave_core::release::dev::bundle(a.version, &attestor.pcrs(), &predecessors)
        }
    };
    let own = cave::nitro::verify_own_release(&bundle, &trust, clock.now_ms()?, &attestor.pcrs(), a.version)?;
    let predecessors: Vec<String> = own.predecessors.iter().map(|p| hex(p)).collect();
    eprintln!("cave dev: version {} image {} release {} predecessors {predecessors:?}", a.version, hex(&attestor.pcrs()[0]), own.id_hex());
    if let Some(path) = &a.write_bundle {
        std::fs::write(path, &own.bundle).map_err(|e| VaultError::internal(format!("--write-bundle: {:?}", e.kind())))?;
        eprintln!("cave dev: wrote the release bundle to {}", path.display());
        return Ok(());
    }
    let s3 = Arc::new(S3Store {
        client: client.clone(),
        creds: Arc::new(StaticCreds(Creds {
            access_key: dev::DEV_S3_ACCESS_KEY.into(),
            secret_key: zeroize::Zeroizing::new(dev::DEV_S3_SECRET_KEY.into()),
            token: None,
        })),
        region: "us-east-1".into(),
        endpoint: Endpoint::PathStyle { base: a.s3.clone() },
        expected_owner: None,
        list_page_size: None,
    });
    if a.bucket_setup {
        s3.ensure_bucket(dev::DEV_LOG_BUCKET, Some(dev::DEV_LOCK_DAYS)).await?;
        s3.ensure_bucket(dev::DEV_SEALED_BUCKET, None).await?;
        match s3.object_lock(dev::DEV_LOG_BUCKET).await? {
            Some((mode, days)) if mode == "COMPLIANCE" => eprintln!("dev log bucket: Object Lock {mode} {days} d"),
            other => return Err(VaultError::internal(format!("dev log bucket has no COMPLIANCE lock: {other:?}"))),
        }
    }
    let master = load_or_create_master(&a.kms_key).map_err(|e| VaultError::internal(format!("dev KMS key file: {:?}", e.kind())))?;
    let kms = Arc::new(FileKms::new(master, attestor.pcrs()[0]));
    let env = Env { store: s3, clock, attestor: attestor.clone(), kms, egress: Arc::new(HttpsEgress(client.clone())) };
    let root = pem_to_der(dev::DEV_ROOT_CRT)?;
    let make = || -> Result<(Config, Boot)> {
        let cfg = Config {
            log_bucket: dev::DEV_LOG_BUCKET.into(),
            sealed_bucket: dev::DEV_SEALED_BUCKET.into(),
            kms_key_id: dev::DEV_KMS_KEY_ID.into(),
            trust: trust.clone(),
            release: own.clone(),
            attestation_root: root.clone(),
            // Dev mode accepts the public dev caller and capability keys (bro's local dev signs with them).
            auth: cave_core::auth::AuthKeys::dev(),
            dev: true,
        };
        let boot = match a.boot.as_str() {
            "sealed" => Boot::Sealed,
            "forward" => {
                let url = format!("{}/v1/forwardKeys", a.predecessor.as_deref().unwrap_or("").trim_end_matches('/'));
                forward_boot(client.clone(), url)
            }
            _ => Boot::Genesis,
        };
        Ok((cfg, boot))
    };
    let node = boot_with_retry(env, make).await?;
    let listener = tokio::net::TcpListener::bind(a.listen)
        .await
        .map_err(|e| VaultError::internal(format!("bind {}: {:?}", a.listen, e.kind())))?;
    eprintln!("cave dev: listening on http://{} (image {}, release {})", a.listen, node.release_id(), node.shipside_release_id());
    server::serve_tcp(listener, node).await.map_err(|e| VaultError::internal(format!("serve: {:?}", e.kind())))
}

#[cfg(target_os = "linux")]
async fn run_nitro() -> Result<()> {
    use cave::nitro;
    // Boot watchdog: a boot that makes no progress must die so nitro-cli (and the deploy) see it, instead of the
    // enclave sitting RUNNING without listening.
    const BOOT_DEADLINE: std::time::Duration = std::time::Duration::from_secs(180);
    let boot = async {
        let wired = nitro::wire().await?;
        let (clock, attestor) = (wired.clock.clone(), wired.attestor.clone());
        let node = boot_with_retry(wired.env, wired.make).await?;
        Ok::<_, VaultError>((node, clock, attestor))
    };
    let (node, clock, attestor) = match tokio::time::timeout(BOOT_DEADLINE, boot).await {
        Ok(r) => r?,
        Err(_) => {
            eprintln!("cave nitro: boot did not finish in {} s; exiting", BOOT_DEADLINE.as_secs());
            std::process::exit(3);
        }
    };
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(nitro::CLOCK_CHECK_EVERY).await;
            clock.check(&*attestor).await;
        }
    });
    eprintln!("cave nitro: release {} listening on vsock port {}", node.release_id(), nitro::LISTEN_PORT);
    server::serve_vsock(nitro::LISTEN_PORT, node).await.map_err(|e| VaultError::internal(format!("serve: {:?}", e.kind())))
}

#[cfg(not(target_os = "linux"))]
async fn run_nitro() -> Result<()> {
    Err(VaultError::internal("--mode nitro runs only inside a Nitro Enclave (Linux)"))
}

fn main() -> ExitCode {
    let mode = match parse_args(std::env::args().skip(1).collect()) {
        Ok(m) => m,
        Err(e) => {
            if !e.is_empty() {
                eprintln!("cave: {e}");
            }
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let rt = match tokio::runtime::Builder::new_multi_thread().worker_threads(4).enable_all().build() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("cave: runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let res = rt.block_on(async {
        match mode {
            Mode::Nitro => run_nitro().await,
            Mode::Dev(a) => run_dev(a).await,
        }
    });
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("cave: {} {}", e.code_str(), e.message);
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> std::result::Result<Mode, String> {
        parse_args(s.split_whitespace().map(String::from).collect())
    }

    #[test]
    fn args() {
        assert!(matches!(p("--mode nitro"), Ok(Mode::Nitro)));
        assert!(p("--mode nitro --listen 1.2.3.4:5").is_err());
        let Ok(Mode::Dev(d)) = p("") else { panic!() };
        assert_eq!((d.listen.port(), d.version, d.boot.as_str()), (8790, 1, "genesis"));
        assert!(matches!(p("--mode dev --version 2 --listen 127.0.0.1:8791"), Ok(Mode::Dev(DevArgs { version: 2, .. }))));
        assert!(p("--boot forward").is_err());
        assert!(p("--boot forward --predecessor http://127.0.0.1:8791 --statement s.json").is_ok());
        assert!(p("--boot forward --predecessor http://127.0.0.1:8791").is_ok());
        let Ok(Mode::Dev(d)) = p("--version 2 --write-bundle b.json") else { panic!() };
        assert_eq!(d.write_bundle.as_deref(), Some(std::path::Path::new("b.json")));
        assert!(p("--predecessor http://x").is_err());
        assert!(p("--bogus 1").is_err());
        assert!(p("--mode prod").is_err());
    }
}
