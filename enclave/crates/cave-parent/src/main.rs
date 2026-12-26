//! cave-parent binary. See lib.rs for the contract.
//!
//! Production (Linux parent):
//!   cave-parent --listen 0.0.0.0:8443 --enclave-cid 16 --enclave-port 5000 \
//!                --egress-port 8000 --allow /etc/cave-parent/allow.txt \
//!                --config-port 8001 [--release-json /opt/aside-vault/current/release.json]
//! Dev (macOS, no vsock):
//!   cave-parent --listen 127.0.0.1:8443 --dev-tcp-enclave 127.0.0.1:8790 \
//!                [--dev-tcp-egress 127.0.0.1:8791 --allow deploy/allow.txt]
//!                [--dev-tcp-config 127.0.0.1:8792 --release-json release.json]

use std::net::SocketAddr;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use cave_parent::{handle_egress, pipe, serve_config_once, Allowlist};

const DEFAULT_RELEASE_JSON: &str = "/opt/aside-vault/current/release.json";

const USAGE: &str = "usage: cave-parent --listen ADDR \
(--enclave-cid CID --enclave-port PORT | --dev-tcp-enclave ADDR) \
[--egress-port PORT | --dev-tcp-egress ADDR] [--allow FILE] \
[--config-port PORT | --dev-tcp-config ADDR] [--release-json FILE]";

#[derive(Debug, Default)]
struct Args {
    listen: Option<SocketAddr>,
    enclave_cid: Option<u32>,
    enclave_port: Option<u32>,
    dev_tcp_enclave: Option<SocketAddr>,
    egress_port: Option<u32>,
    dev_tcp_egress: Option<SocketAddr>,
    allow: Option<String>,
    config_port: Option<u32>,
    dev_tcp_config: Option<SocketAddr>,
    release_json: Option<String>,
}

fn parse_args(mut it: impl Iterator<Item = String>) -> Result<Args, String> {
    let mut a = Args::default();
    while let Some(flag) = it.next() {
        if flag == "-h" || flag == "--help" {
            return Err(String::new());
        }
        let val = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
        let bad = |what: &str| format!("{flag}: bad {what} {val:?}");
        match flag.as_str() {
            "--listen" => a.listen = Some(val.parse().map_err(|_| bad("address"))?),
            "--enclave-cid" => a.enclave_cid = Some(val.parse().map_err(|_| bad("cid"))?),
            "--enclave-port" => a.enclave_port = Some(val.parse().map_err(|_| bad("port"))?),
            "--dev-tcp-enclave" => {
                a.dev_tcp_enclave = Some(val.parse().map_err(|_| bad("address"))?)
            }
            "--egress-port" => a.egress_port = Some(val.parse().map_err(|_| bad("port"))?),
            "--dev-tcp-egress" => a.dev_tcp_egress = Some(val.parse().map_err(|_| bad("address"))?),
            "--allow" => a.allow = Some(val),
            "--config-port" => a.config_port = Some(val.parse().map_err(|_| bad("port"))?),
            "--dev-tcp-config" => a.dev_tcp_config = Some(val.parse().map_err(|_| bad("address"))?),
            "--release-json" => a.release_json = Some(val),
            _ => return Err(format!("unknown flag {flag}")),
        }
    }
    let vsock_in = a.enclave_cid.is_some() || a.enclave_port.is_some();
    if a.listen.is_none() {
        return Err("--listen is required".into());
    }
    if vsock_in == a.dev_tcp_enclave.is_some() {
        return Err("give either --enclave-cid/--enclave-port or --dev-tcp-enclave".into());
    }
    if vsock_in && (a.enclave_cid.is_none() || a.enclave_port.is_none()) {
        return Err("--enclave-cid and --enclave-port go together".into());
    }
    if a.egress_port.is_some() && a.dev_tcp_egress.is_some() {
        return Err("give at most one of --egress-port / --dev-tcp-egress".into());
    }
    let egress = a.egress_port.is_some() || a.dev_tcp_egress.is_some();
    if egress != a.allow.is_some() {
        return Err("--allow is required with (and only with) an egress listener".into());
    }
    if a.config_port.is_some() && a.dev_tcp_config.is_some() {
        return Err("give at most one of --config-port / --dev-tcp-config".into());
    }
    if a.release_json.is_some() && a.config_port.is_none() && a.dev_tcp_config.is_none() {
        return Err("--release-json goes with --config-port or --dev-tcp-config".into());
    }
    if !cfg!(target_os = "linux") && (vsock_in || a.egress_port.is_some() || a.config_port.is_some()) {
        return Err("vsock flags need Linux; use --dev-tcp-enclave / --dev-tcp-egress".into());
    }
    Ok(a)
}

/// Where ingress connections go.
#[derive(Clone, Copy)]
enum EnclaveTarget {
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    Vsock {
        cid: u32,
        port: u32,
    },
    Tcp(SocketAddr),
}

async fn ingress_one(client: TcpStream, peer: SocketAddr, target: EnclaveTarget) {
    let _ = client.set_nodelay(true);
    let res = match target {
        EnclaveTarget::Tcp(addr) => match TcpStream::connect(addr).await {
            Ok(up) => {
                let _ = up.set_nodelay(true);
                pipe(client, up).await
            }
            Err(e) => Err(e),
        },
        #[cfg(target_os = "linux")]
        EnclaveTarget::Vsock { cid, port } => {
            match tokio_vsock::VsockStream::connect(tokio_vsock::VsockAddr::new(cid, port)).await {
                Ok(up) => pipe(client, up).await,
                Err(e) => Err(e),
            }
        }
        #[cfg(not(target_os = "linux"))]
        EnclaveTarget::Vsock { .. } => unreachable!("rejected in parse_args"),
    };
    match res {
        Ok((up, down)) => eprintln!("ingress {peer} in={up} out={down}"),
        Err(e) => eprintln!("ingress {peer} error={:?}", e.kind()),
    }
}

async fn serve_ingress(listener: TcpListener, target: EnclaveTarget) {
    loop {
        match listener.accept().await {
            Ok((client, peer)) => {
                tokio::spawn(ingress_one(client, peer, target));
            }
            Err(e) => {
                eprintln!("ingress accept error={:?}", e.kind());
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn serve_egress_tcp(listener: TcpListener, allow: Arc<Allowlist>) {
    loop {
        match listener.accept().await {
            Ok((s, _)) => {
                let allow = allow.clone();
                tokio::spawn(async move { eprintln!("{}", handle_egress(s, &allow).await) });
            }
            Err(e) => {
                eprintln!("egress accept error={:?}", e.kind());
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn serve_config_tcp(listener: TcpListener, path: Arc<std::path::PathBuf>) {
    loop {
        match listener.accept().await {
            Ok((s, _)) => {
                let path = path.clone();
                tokio::spawn(async move { eprintln!("{}", serve_config_once(s, &path).await) });
            }
            Err(e) => {
                eprintln!("config accept error={:?}", e.kind());
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

#[cfg(target_os = "linux")]
async fn serve_config_vsock(port: u32, path: Arc<std::path::PathBuf>) -> std::io::Result<()> {
    use tokio_vsock::{VsockAddr, VsockListener, VMADDR_CID_ANY};
    let listener = VsockListener::bind(VsockAddr::new(VMADDR_CID_ANY, port))?;
    loop {
        match listener.accept().await {
            Ok((s, _)) => {
                let path = path.clone();
                tokio::spawn(async move { eprintln!("{}", serve_config_once(s, &path).await) });
            }
            Err(e) => {
                eprintln!("config accept error={:?}", e.kind());
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

#[cfg(target_os = "linux")]
async fn serve_egress_vsock(port: u32, allow: Arc<Allowlist>) -> std::io::Result<()> {
    use tokio_vsock::{VsockAddr, VsockListener, VMADDR_CID_ANY};
    let listener = VsockListener::bind(VsockAddr::new(VMADDR_CID_ANY, port))?;
    loop {
        match listener.accept().await {
            Ok((s, _)) => {
                let allow = allow.clone();
                tokio::spawn(async move { eprintln!("{}", handle_egress(s, &allow).await) });
            }
            Err(e) => {
                eprintln!("egress accept error={:?}", e.kind());
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

async fn run(a: Args) -> Result<(), String> {
    let target = match (a.dev_tcp_enclave, a.enclave_cid, a.enclave_port) {
        (Some(addr), _, _) => EnclaveTarget::Tcp(addr),
        (None, Some(cid), Some(port)) => EnclaveTarget::Vsock { cid, port },
        _ => unreachable!("checked in parse_args"),
    };
    let allow = match &a.allow {
        Some(path) => {
            let text = std::fs::read_to_string(path)
                .map_err(|e| format!("read {path}: {:?}", e.kind()))?;
            Some(Arc::new(Allowlist::parse(&text)?))
        }
        None => None,
    };
    let listen = a.listen.expect("checked");
    let listener = TcpListener::bind(listen)
        .await
        .map_err(|e| format!("bind {listen}: {:?}", e.kind()))?;
    eprintln!(
        "cave-parent ingress {listen} -> {}",
        match target {
            EnclaveTarget::Tcp(t) => format!("tcp {t}"),
            EnclaveTarget::Vsock { cid, port } => format!("vsock {cid}:{port}"),
        }
    );
    let mut tasks = tokio::task::JoinSet::new();
    tasks.spawn(serve_ingress(listener, target));

    if let (Some(addr), Some(allow)) = (a.dev_tcp_egress, allow.clone()) {
        let l = TcpListener::bind(addr)
            .await
            .map_err(|e| format!("bind {addr}: {:?}", e.kind()))?;
        eprintln!(
            "cave-parent egress tcp {addr}, {} listed, other public hosts on port 443",
            allow.len()
        );
        tasks.spawn(serve_egress_tcp(l, allow));
    }
    #[cfg(target_os = "linux")]
    if let (Some(port), Some(allow)) = (a.egress_port, allow) {
        eprintln!(
            "cave-parent egress vsock any:{port}, {} listed, other public hosts on port 443",
            allow.len()
        );
        tasks.spawn(async move {
            if let Err(e) = serve_egress_vsock(port, allow).await {
                eprintln!("egress vsock bind error={:?}", e.kind());
                std::process::exit(1);
            }
        });
    }
    let release_json = Arc::new(std::path::PathBuf::from(
        a.release_json.clone().unwrap_or_else(|| DEFAULT_RELEASE_JSON.to_string()),
    ));
    if let Some(addr) = a.dev_tcp_config {
        let l = TcpListener::bind(addr)
            .await
            .map_err(|e| format!("bind {addr}: {:?}", e.kind()))?;
        eprintln!("cave-parent config tcp {addr} serves {}", release_json.display());
        tasks.spawn(serve_config_tcp(l, release_json.clone()));
    }
    #[cfg(target_os = "linux")]
    if let Some(port) = a.config_port {
        eprintln!("cave-parent config vsock any:{port} serves {}", release_json.display());
        let path = release_json.clone();
        tasks.spawn(async move {
            if let Err(e) = serve_config_vsock(port, path).await {
                eprintln!("config vsock bind error={:?}", e.kind());
                std::process::exit(1);
            }
        });
    }
    // Listeners never return; if one does, exit so systemd restarts us.
    tasks.join_next().await;
    Err("listener exited".into())
}

fn main() -> ExitCode {
    let args = match parse_args(std::env::args().skip(1)) {
        Ok(a) => a,
        Err(e) => {
            if !e.is_empty() {
                eprintln!("cave-parent: {e}");
            }
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("cave-parent: runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(run(args)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("cave-parent: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> Result<Args, String> {
        parse_args(s.split_whitespace().map(String::from))
    }

    #[test]
    fn args() {
        assert!(p("--listen 127.0.0.1:1 --dev-tcp-enclave 127.0.0.1:2").is_ok());
        assert!(p("--listen 127.0.0.1:1").is_err());
        assert!(p("--dev-tcp-enclave 127.0.0.1:2").is_err());
        assert!(p(
            "--listen 127.0.0.1:1 --dev-tcp-enclave 127.0.0.1:2 --dev-tcp-egress 127.0.0.1:3"
        )
        .is_err());
        assert!(p("--listen 127.0.0.1:1 --dev-tcp-enclave 127.0.0.1:2 --dev-tcp-egress 127.0.0.1:3 --allow x").is_ok());
        assert!(p("--listen 127.0.0.1:1 --dev-tcp-enclave 127.0.0.1:2 --bogus 1").is_err());
        let vs = p("--listen 0.0.0.0:8443 --enclave-cid 16 --enclave-port 5000 --egress-port 8000 --allow /etc/a");
        assert_eq!(vs.is_ok(), cfg!(target_os = "linux"));
        assert!(p("--listen 0.0.0.0:8443 --enclave-cid 16").is_err());
        assert!(p("--listen 127.0.0.1:1 --dev-tcp-enclave 127.0.0.1:2 --dev-tcp-config 127.0.0.1:3 --release-json r.json").is_ok());
        assert!(p("--listen 127.0.0.1:1 --dev-tcp-enclave 127.0.0.1:2 --release-json r.json").is_err());
        let cfg = p("--listen 0.0.0.0:8443 --enclave-cid 16 --enclave-port 5000 --config-port 8001");
        assert_eq!(cfg.is_ok(), cfg!(target_os = "linux"));
    }
}
