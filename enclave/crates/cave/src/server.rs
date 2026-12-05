//! The node's HTTP/1.1 surface, the same over TCP (dev) and vsock (Nitro):
//! `POST /v1/<method>` (JSON in, JSON out; errors as `{code, message}`) and `GET /healthz`.
//! Bodies are never logged: one line per request with method, status and duration. Every method but `forwardKeys`
//! needs the caller signature headers (`cave_core::auth`). Missing or malformed headers, an unknown key id and a `ts`
//! outside ±60 s are refused before the body is read; the body hash, signature and nonce are checked over the raw
//! body bytes before they are parsed. Caller refusals log at most one line per second, with a count of the rest, and
//! no per-request line.

use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Incoming;
use hyper::{Request, Response};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncWrite};

use cave_core::auth::{CallHeaders, Refusal, HEADER_KEY, HEADER_NONCE, HEADER_SIG, HEADER_TS};
use cave_core::error::VaultError;
use cave_core::node::Node;

pub const MAX_BODY: usize = 1 << 20;
const BODY_TIMEOUT: Duration = Duration::from_secs(30);

fn reply(status: u16, body: &Value) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .header("cache-control", "no-store")
        .body(Full::new(Bytes::from(serde_json::to_vec(body).unwrap_or_default())))
        .expect("static response parts")
}

fn error(err: &VaultError) -> Response<Full<Bytes>> {
    reply(err.http_status(), &json!({"code": err.code_str(), "message": err.message}))
}

/// One header's value: `None` when absent, sent more than once, or not visible ASCII.
fn one_header(headers: &hyper::HeaderMap, name: &str) -> Option<String> {
    let mut all = headers.get_all(name).iter();
    let v = all.next()?;
    if all.next().is_some() {
        return None;
    }
    v.to_str().ok().map(str::to_string)
}

fn caller_headers(headers: &hyper::HeaderMap) -> CallHeaders {
    CallHeaders {
        key: one_header(headers, HEADER_KEY),
        ts: one_header(headers, HEADER_TS),
        nonce: one_header(headers, HEADER_NONCE),
        sig: one_header(headers, HEADER_SIG),
    }
}

fn valid_method(m: &str) -> bool {
    !m.is_empty() && m.len() <= 64 && m.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// At most one line per `every`; the lines it holds back are counted and reported with the next one it lets through.
pub struct LogLimiter {
    every: Duration,
    last: Option<Instant>,
    held: u64,
}

impl LogLimiter {
    pub const fn new(every: Duration) -> Self {
        Self { every, last: None, held: 0 }
    }

    /// `Some(lines held back since the last one)` when a line may be written at `now`; `None` when it is held back.
    pub fn admit(&mut self, now: Instant) -> Option<u64> {
        if self.last.is_some_and(|last| now.saturating_duration_since(last) < self.every) {
            self.held += 1;
            return None;
        }
        self.last = Some(now);
        Some(std::mem::take(&mut self.held))
    }
}

/// Unauthenticated traffic must not flood the enclave's log: one `caller refused` line per second for the process.
static REFUSAL_LOG: Mutex<LogLimiter> = Mutex::new(LogLimiter::new(Duration::from_secs(1)));

/// Logs a caller refusal (rate-limited). The caller learns nothing about which check failed; the reason stays here.
fn log_refusal(method: &str, headers: &CallHeaders, r: &Refusal) {
    let Some(held) = REFUSAL_LOG.lock().unwrap_or_else(|e| e.into_inner()).admit(Instant::now()) else { return };
    let key = headers.key.as_deref().filter(|k| k.len() == 16 && k.bytes().all(|b| b.is_ascii_hexdigit()));
    eprintln!("caller refused: method={method} key={} reason={} suppressed={held}", key.unwrap_or("-"), r.reason);
}

/// A response, and whether to write the per-request line (not for caller refusals: `log_refusal` covers them).
type Handled = (Response<Full<Bytes>>, bool);

fn refused(method: &str, headers: &CallHeaders, r: Refusal) -> Handled {
    log_refusal(method, headers, &r);
    (error(&r.into()), false)
}

/// `POST /v1/<method>`: the cheap caller checks, then the body (bounded in size and time), then the full check over
/// its bytes, then the method.
async fn handle_call(node: &Node, method: &str, req: Request<Incoming>) -> Handled {
    let headers = caller_headers(req.headers());
    if let Err(r) = node.precheck(method, &headers) {
        // Before reading the body: hyper discards it (or closes the connection) when the response is sent.
        return refused(method, &headers, r);
    }
    let bytes = match tokio::time::timeout(BODY_TIMEOUT, Limited::new(req.into_body(), MAX_BODY).collect()).await {
        Err(_) => return (error(&VaultError::invalid("request body timed out")), true),
        Ok(Err(_)) => return (reply(413, &json!({"code": "INVALID", "message": "request body over 1 MiB"})), true),
        Ok(Ok(body)) => body.to_bytes(),
    };
    match node.authenticate(method, &headers, &bytes) {
        Err(r) => refused(method, &headers, r),
        Ok(caller) => match node.call_as(caller, &bytes).await {
            Ok(out) => (reply(200, &out), true),
            Err(e) => (error(&e), true),
        },
    }
}

async fn handle(node: Arc<Node>, req: Request<Incoming>) -> (String, Handled) {
    let path = req.uri().path().to_string();
    let label = format!("{} {}", req.method(), if path.len() > 80 { &path[..80] } else { &path });
    let handled = match (req.method().as_str(), path.as_str()) {
        // `release`: the image id (PCR0 hex) used in log entries; `releaseId`: the Shipside release id.
        // 503 while the trusted clock cannot answer, so the NLB takes this parent out instead of sending it calls
        // that would all fail.
        ("GET", "/healthz") => {
            let ok = node.clock_ok();
            let body = json!({"ok": ok, "release": node.release_id(), "releaseId": node.shipside_release_id()});
            (reply(if ok { 200 } else { 503 }, &body), true)
        }
        ("POST", p) if p.starts_with("/v1/") => {
            let method = p[4..].to_string();
            if !valid_method(&method) {
                (error(&VaultError::not_found("no such method")), true)
            } else {
                handle_call(&node, &method, req).await
            }
        }
        _ => (error(&VaultError::not_found("not found")), true),
    };
    (label, handled)
}

/// Serves one connection until the peer closes it.
pub async fn serve_conn<I>(io: I, node: Arc<Node>)
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let svc = hyper::service::service_fn(move |req| {
        let node = node.clone();
        async move {
            let start = Instant::now();
            let (label, (resp, log)) = handle(node, req).await;
            if log {
                eprintln!("{label} {} {}ms", resp.status().as_u16(), start.elapsed().as_millis());
            }
            Ok::<_, Infallible>(resp)
        }
    });
    let _ = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(30))
        .max_buf_size(64 * 1024)
        .serve_connection(TokioIo::new(io), svc)
        .await;
}

pub async fn serve_tcp(listener: tokio::net::TcpListener, node: Arc<Node>) -> std::io::Result<()> {
    loop {
        match listener.accept().await {
            Ok((s, _)) => {
                let _ = s.set_nodelay(true);
                tokio::spawn(serve_conn(s, node.clone()));
            }
            Err(e) => {
                eprintln!("accept error={:?}", e.kind());
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub async fn serve_vsock(port: u32, node: Arc<Node>) -> std::io::Result<()> {
    use tokio_vsock::{VsockAddr, VsockListener, VMADDR_CID_ANY};
    let listener = VsockListener::bind(VsockAddr::new(VMADDR_CID_ANY, port))?;
    loop {
        match listener.accept().await {
            Ok((s, _)) => {
                tokio::spawn(serve_conn(s, node.clone()));
            }
            Err(e) => {
                eprintln!("accept error={:?}", e.kind());
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use cave_core::auth::{self, AuthKeys};
    use cave_core::node::{Boot, Config, Env};
    use cave_core::testing::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// 2026-11-25 12:00 UTC.
    const T0: u64 = 1_795_608_000_000;

    async fn node() -> Arc<Node> {
        let clock = TestClock::new(T0);
        let pcrs = dev_pcrs(1);
        let env = Env {
            store: Arc::new(MemStore::default()),
            clock: clock.clone(),
            attestor: Arc::new(TestAttestor::new(1, clock.clone())),
            kms: Arc::new(TestKms { master: [42; 32], image: cave_core::traits::hex(&pcrs[0]) }),
            egress: Arc::new(TestEgress::default()),
        };
        let cfg = Config {
            log_bucket: "log".into(),
            sealed_bucket: "sealed".into(),
            kms_key_id: "k".into(),
            trust: cave_core::release::dev::staging_trust(),
            release: dev_release(1, &[], T0),
            attestation_root: cave_core::attest::pem_to_der(DEV_ROOT_CRT).unwrap(),
            auth: AuthKeys::dev(),
            dev: true,
        };
        Node::boot(env, cfg, Boot::Genesis).await.unwrap()
    }

    /// Sends a request head announcing `content_length` body bytes, then `body` (possibly fewer), and reads the
    /// response head. Fails if no response comes within 5 s (the body timeout is 30 s).
    async fn exchange(node: Arc<Node>, method: &str, headers: &CallHeaders, content_length: usize, body: &[u8]) -> String {
        let (mut client, server) = tokio::io::duplex(1 << 16);
        tokio::spawn(serve_conn(server, node));
        let extra: String = headers.pairs().into_iter().map(|(n, v)| format!("{n}: {v}\r\n")).collect();
        let head = format!("POST /v1/{method} HTTP/1.1\r\nHost: cave\r\ncontent-type: application/json\r\n{extra}content-length: {content_length}\r\n\r\n");
        client.write_all(head.as_bytes()).await.unwrap();
        client.write_all(body).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(5), client.read(&mut buf)).await.expect("a response before the body arrives").unwrap();
        String::from_utf8_lossy(&buf[..n]).into_owned()
    }

    #[tokio::test]
    async fn refuses_before_reading_the_body() {
        let node = node().await;
        let body = br#"{"userId":"7f9c2ba4-e88f-4d2a-9b6f-000000000001","deviceNonce":"BwcHBwcHBwcHBwcHBwcHBw"}"#;
        let stranger = auth::sign_call(&auth::dev::capability_key(), "challenge", body, T0, &[1; 16]); // not a caller key
        let stale = auth::sign_call(&auth::dev::caller_key("api"), "challenge", body, T0 - 60_000, &[2; 16]);
        let future = auth::sign_call(&auth::dev::caller_key("api"), "challenge", body, T0 + 60_001, &[3; 16]);
        let mut malformed = auth::sign_call(&auth::dev::caller_key("api"), "challenge", body, T0, &[4; 16]);
        malformed.sig = Some("=".into());
        // The head promises a body that never comes: only a refusal before reading it answers in time.
        for h in [CallHeaders::default(), stranger, stale, future, malformed] {
            let resp = exchange(node.clone(), "challenge", &h, body.len(), b"").await;
            assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
            assert!(resp.contains("caller not authenticated"), "{resp}");
        }
        // Good headers wait for the body, then check it and answer.
        let good = auth::sign_call(&auth::dev::caller_key("api"), "challenge", body, T0, &[5; 16]);
        let resp = exchange(node.clone(), "challenge", &good, body.len(), body).await;
        assert!(resp.starts_with("HTTP/1.1 200"), "{resp}");
        // Good headers over other bytes: refused after reading (body hash and signature).
        let other = br#"{"userId":"someone-else-0001","deviceNonce":"BwcHBwcHBwcHBwcHBwcHBw"}"#;
        let good = auth::sign_call(&auth::dev::caller_key("api"), "challenge", body, T0, &[6; 16]);
        let resp = exchange(node.clone(), "challenge", &good, other.len(), other).await;
        assert!(resp.starts_with("HTTP/1.1 403"), "{resp}");
    }

    #[test]
    fn log_limiter_writes_one_line_per_second_and_counts_the_rest() {
        let mut l = LogLimiter::new(Duration::from_secs(1));
        let t = Instant::now();
        assert_eq!(l.admit(t), Some(0));
        for i in 1..=500u64 {
            assert_eq!(l.admit(t + Duration::from_micros(i)), None);
        }
        assert_eq!(l.admit(t + Duration::from_millis(999)), None);
        assert_eq!(l.admit(t + Duration::from_secs(1)), Some(501), "the next line reports what was held back");
        assert_eq!(l.admit(t + Duration::from_millis(1500)), None);
        assert_eq!(l.admit(t + Duration::from_secs(3)), Some(1));
        assert_eq!(l.admit(t + Duration::from_secs(5)), Some(0));
    }
}
