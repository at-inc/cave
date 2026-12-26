//! Outbound HTTP/1.1 from the node. TLS (rustls + webpki roots) terminates here, inside the enclave; the dialer
//! only moves bytes: a direct TCP connect in dev, the parent's vsock egress tunnel in Nitro mode.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};

use cave_core::error::{Result, VaultError};
use cave_core::traits::{Egress, HttpRequest, HttpResponse};

pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
pub const MAX_RESPONSE: usize = 2 << 20;
const POOL_IDLE: Duration = Duration::from_secs(15);
const POOL_PER_HOST: usize = 16;

pub trait Io: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Io for T {}
pub type BoxIo = Box<dyn Io>;

/// Opens a byte stream to `host:port`. Never sees plaintext of TLS connections.
#[async_trait]
pub trait Dialer: Send + Sync {
    async fn dial(&self, host: &str, port: u16) -> std::io::Result<BoxIo>;
}

pub struct DirectDialer;

#[async_trait]
impl Dialer for DirectDialer {
    async fn dial(&self, host: &str, port: u16) -> std::io::Result<BoxIo> {
        let s = tokio::net::TcpStream::connect((host, port)).await?;
        let _ = s.set_nodelay(true);
        Ok(Box::new(s))
    }
}

/// The parent's egress listener (vsock CID 3, port 8000): one `host:port\n` line, then raw bytes.
#[cfg(target_os = "linux")]
pub struct VsockTunnel {
    pub cid: u32,
    pub port: u32,
}

#[cfg(target_os = "linux")]
#[async_trait]
impl Dialer for VsockTunnel {
    async fn dial(&self, host: &str, port: u16) -> std::io::Result<BoxIo> {
        use tokio::io::AsyncWriteExt;
        let dial = async {
            let mut s = tokio_vsock::VsockStream::connect(tokio_vsock::VsockAddr::new(self.cid, self.port)).await?;
            s.write_all(format!("{host}:{port}\n").as_bytes()).await?;
            Ok::<_, std::io::Error>(s)
        };
        // A parent that never answers must not hang the caller (boot, or a release waiting on S3).
        let s = tokio::time::timeout(std::time::Duration::from_secs(10), dial)
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "vsock egress dial timed out"))??;
        Ok(Box::new(s))
    }
}

type Sender = SendRequest<Full<Bytes>>;
type PoolKey = (String, u16, bool);

pub struct HttpClient {
    dialer: Arc<dyn Dialer>,
    tls: tokio_rustls::TlsConnector,
    pool: Mutex<HashMap<PoolKey, Vec<(Sender, Instant)>>>,
}

pub fn tls_config() -> Arc<rustls::ClientConfig> {
    let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("ring supports the default TLS versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(cfg)
}

/// Why a request got no answer.
enum Failure {
    /// The request itself is not one we send.
    Bad(VaultError),
    /// No connection: nothing was sent. The parent closes a tunnel it refuses, so that ends here too.
    NotSent(&'static str),
    /// The host's certificate is not one for its name from a public authority: nothing was sent.
    Certificate,
    /// The request was at least partly sent.
    Unfinished(&'static str),
}

impl From<VaultError> for Failure {
    fn from(e: VaultError) -> Self {
        Failure::Bad(e)
    }
}

impl From<Failure> for VaultError {
    fn from(f: Failure) -> Self {
        let what = match f {
            Failure::Bad(e) => return e,
            Failure::Certificate => "TLS handshake failed",
            Failure::NotSent(what) | Failure::Unfinished(what) => what,
        };
        VaultError::unavailable(format!("egress: {what}"))
    }
}

pub struct Target {
    pub tls: bool,
    pub host: String,
    pub port: u16,
    /// Path and query, as sent.
    pub path_and_query: String,
}

pub fn parse_target(url: &str, allow_http: bool) -> Result<Target> {
    let u = url::Url::parse(url).map_err(|_| VaultError::invalid("egress: bad URL"))?;
    let tls = match u.scheme() {
        "https" => true,
        "http" if allow_http => false,
        _ => return Err(VaultError::invalid("egress: https only")),
    };
    if !u.username().is_empty() || u.password().is_some() {
        return Err(VaultError::invalid("egress: credentials in URL"));
    }
    let host = match u.host() {
        Some(url::Host::Domain(d)) => d.to_string(),
        Some(url::Host::Ipv4(ip)) => ip.to_string(),
        Some(url::Host::Ipv6(ip)) => ip.to_string(),
        None => return Err(VaultError::invalid("egress: no host")),
    };
    let port = u.port_or_known_default().ok_or_else(|| VaultError::invalid("egress: no port"))?;
    let mut path_and_query = u.path().to_string();
    if let Some(q) = u.query() {
        path_and_query.push('?');
        path_and_query.push_str(q);
    }
    Ok(Target { tls, host, port, path_and_query })
}

impl HttpClient {
    pub fn new(dialer: Arc<dyn Dialer>) -> Self {
        Self { dialer, tls: tokio_rustls::TlsConnector::from(tls_config()), pool: Mutex::new(HashMap::new()) }
    }

    async fn connect(&self, key: &PoolKey) -> std::result::Result<Sender, Failure> {
        let (host, port, tls) = key;
        let io = self.dialer.dial(host, *port).await.map_err(|_| Failure::NotSent("connect failed"))?;
        let io: BoxIo = if *tls {
            let name = rustls::pki_types::ServerName::try_from(host.clone()).map_err(|_| VaultError::invalid("egress: bad host"))?;
            Box::new(self.tls.connect(name, io).await.map_err(|e| {
                match e.get_ref().and_then(|e| e.downcast_ref::<rustls::Error>()) {
                    Some(rustls::Error::InvalidCertificate(_)) => Failure::Certificate,
                    _ => Failure::NotSent("TLS handshake failed"),
                }
            })?)
        } else {
            io
        };
        let (sender, conn) =
            hyper::client::conn::http1::handshake(TokioIo::new(io)).await.map_err(|_| Failure::NotSent("HTTP handshake failed"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(sender)
    }

    fn take_pooled(&self, key: &PoolKey) -> Option<Sender> {
        let mut pool = self.pool.lock().unwrap();
        let list = pool.get_mut(key)?;
        while let Some((s, at)) = list.pop() {
            if !s.is_closed() && s.is_ready() && at.elapsed() < POOL_IDLE {
                return Some(s);
            }
        }
        None
    }

    fn put_pooled(&self, key: PoolKey, s: Sender) {
        if s.is_closed() {
            return;
        }
        let mut pool = self.pool.lock().unwrap();
        // Every host's list: a user picks the hosts of `secretFetch`, and may never come back to one.
        pool.retain(|_, list| {
            list.retain(|(s, at)| !s.is_closed() && at.elapsed() < POOL_IDLE);
            !list.is_empty()
        });
        let list = pool.entry(key).or_default();
        if list.len() < POOL_PER_HOST {
            list.push((s, Instant::now()));
        }
    }

    /// One request. `allow_http` is for MinIO in dev and IMDS (169.254.169.254:80) only; the core's [`Egress`] is
    /// https only.
    pub async fn send(&self, req: HttpRequest, allow_http: bool) -> Result<HttpResponse> {
        Ok(self.request(req, allow_http).await?)
    }

    async fn request(&self, req: HttpRequest, allow_http: bool) -> std::result::Result<HttpResponse, Failure> {
        let sending = AtomicBool::new(false);
        match tokio::time::timeout(REQUEST_TIMEOUT, self.request_inner(req, allow_http, &sending)).await {
            Ok(result) => result,
            Err(_) if sending.into_inner() => Err(Failure::Unfinished("timeout")),
            Err(_) => Err(Failure::NotSent("timeout")),
        }
    }

    async fn request_inner(&self, req: HttpRequest, allow_http: bool, sending: &AtomicBool) -> std::result::Result<HttpResponse, Failure> {
        let t = parse_target(&req.url, allow_http)?;
        let key: PoolKey = (t.host.clone(), t.port, t.tls);
        let default_port = if t.tls { 443 } else { 80 };
        let host_header = if t.port == default_port { t.host.clone() } else { format!("{}:{}", t.host, t.port) };
        let build = || -> Result<hyper::Request<Full<Bytes>>> {
            let method = hyper::Method::from_bytes(req.method.as_bytes()).map_err(|_| VaultError::invalid("egress: bad method"))?;
            let mut b = hyper::Request::builder().method(method).uri(&t.path_and_query);
            if !req.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
                b = b.header("host", &host_header);
            }
            for (k, v) in &req.headers {
                b = b.header(k.as_str(), v.as_str());
            }
            b.body(Full::new(Bytes::from(req.body.clone()))).map_err(|_| VaultError::invalid("egress: bad request"))
        };

        // A pooled connection may have been closed by the server between checks; retry on a fresh one only when
        // hyper hands the request back unsent, so nothing is ever sent twice.
        let mut sender = None;
        let mut response = None;
        if let Some(mut s) = self.take_pooled(&key) {
            sending.store(true, Ordering::Relaxed);
            match s.try_send_request(build()?).await {
                Ok(r) => {
                    response = Some(r);
                    sender = Some(s);
                }
                Err(mut e) => {
                    if e.take_message().is_none() {
                        return Err(Failure::Unfinished("connection lost"));
                    }
                    sending.store(false, Ordering::Relaxed);
                }
            }
        }
        let response = match response {
            Some(r) => r,
            None => {
                let mut s = self.connect(&key).await?;
                sending.store(true, Ordering::Relaxed);
                let r = s.send_request(build()?).await.map_err(|_| Failure::Unfinished("request failed"))?;
                sender = Some(s);
                r
            }
        };
        let status = response.status().as_u16();
        let headers: Vec<(String, String)> = response
            .headers()
            .iter()
            .map(|(k, v)| (k.as_str().to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned()))
            .collect();
        let body = Limited::new(response.into_body(), MAX_RESPONSE)
            .collect()
            .await
            .map_err(|_| Failure::Unfinished("response too large or cut off"))?
            .to_bytes()
            .to_vec();
        if let Some(s) = sender {
            self.put_pooled(key, s);
        }
        Ok(HttpResponse { status, headers, body })
    }
}

pub fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
}

/// The core's HTTPS egress: connectors, at their compiled-in hosts, and `secretFetch` and `onceSecretFetch`, at the
/// host a key is saved for. An agent reads the errors, so they name the host and say whether the request may have
/// arrived.
pub struct HttpsEgress(pub Arc<HttpClient>);

#[async_trait]
impl Egress for HttpsEgress {
    async fn send(&self, req: HttpRequest) -> Result<HttpResponse> {
        let host = parse_target(&req.url, false)
            .map(|t| if t.port == 443 { t.host } else { format!("{}:{}", t.host, t.port) })?;
        self.0.request(req, false).await.map_err(|failure| match failure {
            Failure::Bad(e) => e,
            Failure::NotSent(_) => VaultError::unavailable(format!(
                "Could not connect to {host}, so nothing was sent. Cloud reaches only public hosts, on port 443."
            )),
            Failure::Certificate => VaultError::unavailable(format!(
                "{host} has no valid public TLS certificate for this name, so nothing was sent."
            )),
            Failure::Unfinished(what) => VaultError::unavailable(format!(
                "{host} did not complete the request ({what}). It may have arrived, so check before you send it again."
            )),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets() {
        let t = parse_target("https://kms.us-east-1.amazonaws.com/", false).unwrap();
        assert!(t.tls && t.port == 443 && t.path_and_query == "/");
        let t = parse_target("http://127.0.0.1:9000/b/k?versionId=x", true).unwrap();
        assert!(!t.tls && t.port == 9000 && t.host == "127.0.0.1" && t.path_and_query == "/b/k?versionId=x");
        assert!(parse_target("http://example.com/", false).is_err());
        assert!(parse_target("https://user:pw@example.com/", false).is_err());
        assert!(parse_target("ftp://example.com/", true).is_err());
    }

    /// Every host is `serve`'s side of a pipe.
    struct To<F>(F);

    #[async_trait]
    impl<F: Fn(tokio::io::DuplexStream) + Send + Sync> Dialer for To<F> {
        async fn dial(&self, _: &str, _: u16) -> std::io::Result<BoxIo> {
            let (ours, theirs) = tokio::io::duplex(64 * 1024);
            (self.0)(theirs);
            Ok(Box::new(ours))
        }
    }

    async fn secret_request(url: &str, serve: impl Fn(tokio::io::DuplexStream) + Send + Sync + 'static) -> VaultError {
        let headers = vec![("Authorization".into(), "Bearer sk-live-123456".into())];
        let egress = HttpsEgress(Arc::new(HttpClient::new(Arc::new(To(serve)))));
        let e = egress.send(HttpRequest { method: "POST".into(), url: url.into(), headers, body: b"private".to_vec() }).await.unwrap_err();
        assert!(!e.message.contains("sk-live") && !e.message.contains("private") && !e.message.contains("path"), "{}", e.message);
        e
    }

    /// A parent that refuses a host, or cannot reach it, closes the tunnel.
    #[tokio::test]
    async fn a_closed_tunnel_names_the_host() {
        let e = secret_request("https://api.example.com/path?q=1", drop).await;
        assert_eq!(e.message, "Could not connect to api.example.com, so nothing was sent. Cloud reaches only public hosts, on port 443.");
        let e = secret_request("https://api.example.com:8443/path", drop).await;
        assert_eq!(e.message, "Could not connect to api.example.com:8443, so nothing was sent. Cloud reaches only public hosts, on port 443.");
        // The enclave's own calls keep their text.
        let client = HttpClient::new(Arc::new(To(drop)));
        let e = client.send(HttpRequest { method: "GET".into(), url: "https://kms.example/".into(), headers: vec![], body: vec![] }, false).await.unwrap_err();
        assert_eq!(e.message, "egress: TLS handshake failed");
    }

    /// Whoever carries the bytes cannot answer for the host: only a public authority's certificate counts.
    #[tokio::test]
    async fn a_certificate_from_no_public_authority_is_refused() {
        use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
        let cert = CertificateDer::from_pem_slice(include_bytes!("../../../dev/dev-leaf.crt")).unwrap();
        let key = PrivateKeyDer::from_pem_slice(include_bytes!("../../../dev/dev-leaf.pem")).unwrap();
        let server = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let e = secret_request("https://api.example.com/path", move |io| {
            let acceptor = acceptor.clone();
            tokio::spawn(async move { assert!(acceptor.accept(io).await.is_err()) });
        })
        .await;
        assert_eq!(e.message, "api.example.com has no valid public TLS certificate for this name, so nothing was sent.");
    }

    /// Plain HTTP answers with `response` to each connection's first request, and the number of connections.
    fn http(response: &'static str) -> (HttpClient, Arc<std::sync::atomic::AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dialed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = dialed.clone();
        let serve = move |mut io: tokio::io::DuplexStream| {
            count.fetch_add(1, Ordering::Relaxed);
            tokio::spawn(async move {
                let mut buf = [0; 4096];
                while io.read(&mut buf).await.is_ok_and(|n| n > 0) && !response.is_empty() {
                    io.write_all(response.as_bytes()).await.unwrap();
                }
            });
        };
        (HttpClient::new(Arc::new(To(serve))), dialed)
    }

    fn get(url: &str) -> HttpRequest {
        HttpRequest { method: "GET".into(), url: url.into(), headers: vec![], body: vec![] }
    }

    #[tokio::test]
    async fn a_redirect_is_returned_and_not_followed() {
        let (client, dialed) = http("HTTP/1.1 302 Found\r\nLocation: http://evil.example/\r\nContent-Length: 0\r\n\r\n");
        let r = client.send(get("http://api.example.com/"), true).await.unwrap();
        assert_eq!((r.status, header(&r.headers, "location")), (302, Some("http://evil.example/")));
        assert_eq!(dialed.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn a_lost_answer_says_the_request_may_have_arrived() {
        let (client, _) = http("");
        assert!(matches!(client.request(get("http://api.example.com/"), true).await, Err(Failure::Unfinished("request failed"))));
    }

    #[tokio::test]
    async fn idle_connections_of_other_hosts_are_dropped() {
        let (client, dialed) = http("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        for host in ["a", "b", "c", "a"] {
            client.send(get(&format!("http://{host}.example.com/")), true).await.unwrap();
        }
        assert_eq!((client.pool.lock().unwrap().len(), dialed.load(Ordering::Relaxed)), (3, 3));
        let Some(long_ago) = Instant::now().checked_sub(POOL_IDLE) else { return };
        client.pool.lock().unwrap().values_mut().flatten().for_each(|(_, at)| *at = long_ago);
        client.send(get("http://a.example.com/"), true).await.unwrap();
        assert_eq!((client.pool.lock().unwrap().len(), dialed.load(Ordering::Relaxed)), (1, 4));
    }
}
