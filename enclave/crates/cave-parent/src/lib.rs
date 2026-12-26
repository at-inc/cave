//! cave-parent: the only process on the EC2 parent that touches enclave traffic.
//!
//! Two byte pipes, no payload parsing:
//! - ingress: TCP (from the NLB, TLS already terminated there) -> enclave vsock HTTP listener.
//! - egress: the enclave dials vsock, sends one `host:port\n` line, the parent dials TCP and copies
//!   bytes both ways. A pair in the allowlist is reached as named. Any other host is open on port
//!   443 at a public address only: `secretFetch` sends a key to the host it is saved for, whatever
//!   that is. TLS runs end to end inside the enclave, so the parent only ever sees ciphertext.
//!
//! Logs carry one line per connection (target, listed or open, verdict, byte counts), never payloads.

use std::collections::HashSet;
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::io::{copy_bidirectional, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::timeout;

/// Longest accepted target line, newline included.
pub const MAX_LINE: usize = 300;
/// How long the enclave has to send its target line.
pub const LINE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the parent waits for an upstream TCP connect.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// The only port of a host outside the allowlist.
const OPEN_PORT: u16 = 443;
/// Connections to such hosts at a time. A user picks them, so slow ones must not take every file
/// descriptor from KMS, S3 and ingress.
const OPEN_CONNECTIONS: usize = 256;
/// Silence after which such a connection is closed. The enclave gives a request 30 seconds.
const OPEN_IDLE: Duration = Duration::from_secs(60);

/// A normalized `host:port` pair. Hosts are lowercased; ports are 1..=65535.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Target {
    pub host: String,
    pub port: u16,
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.host.contains(':') {
            write!(f, "[{}]:{}", self.host, self.port)
        } else {
            write!(f, "{}:{}", self.host, self.port)
        }
    }
}

impl Target {
    /// Parse `host:port` (or `[v6]:port`). Only DNS-name / IP characters are accepted so the
    /// value is always safe to log.
    pub fn parse(s: &str) -> Result<Target, &'static str> {
        let (host, port) = s.rsplit_once(':').ok_or("missing port")?;
        let host = match host.strip_prefix('[') {
            Some(rest) => rest.strip_suffix(']').ok_or("unbalanced brackets")?,
            None => host,
        };
        if host.is_empty() || host.len() > 253 {
            return Err("bad host length");
        }
        if !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':'))
        {
            return Err("bad host characters");
        }
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return Err("bad port");
        }
        let port: u16 = port.parse().map_err(|_| "bad port")?;
        if port == 0 {
            return Err("bad port");
        }
        Ok(Target {
            host: host.to_ascii_lowercase(),
            port,
        })
    }
}

/// The egress allowlist: exact `host:port` matches only, no wildcards. Its pairs may use any port and
/// address (instance metadata, a predecessor enclave); other hosts go through [`open_addrs`].
#[derive(Clone, Debug, Default)]
pub struct Allowlist {
    entries: HashSet<Target>,
}

impl Allowlist {
    /// One `host:port` per line. `#` starts a comment; blank lines are ignored.
    /// Any malformed line fails the whole file so a typo can't silently widen or narrow egress.
    pub fn parse(text: &str) -> Result<Allowlist, String> {
        let mut entries = HashSet::new();
        for (i, raw) in text.lines().enumerate() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            let t = Target::parse(line).map_err(|e| format!("allowlist line {}: {e}", i + 1))?;
            entries.insert(t);
        }
        Ok(Allowlist { entries })
    }

    pub fn contains(&self, t: &Target) -> bool {
        self.entries.contains(t)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum LineError {
    /// No newline within `MAX_LINE` bytes.
    TooLong,
    /// The stream ended before a newline.
    Eof,
    /// The line is not valid `host:port`.
    Invalid(&'static str),
    Io(std::io::ErrorKind),
}

impl fmt::Display for LineError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LineError::TooLong => write!(f, "line too long"),
            LineError::Eof => write!(f, "eof before newline"),
            LineError::Invalid(why) => write!(f, "invalid target ({why})"),
            LineError::Io(k) => write!(f, "io error ({k:?})"),
        }
    }
}

/// Read exactly one `host:port\n` line. Reads one byte at a time so nothing after the newline
/// (the enclave's TLS ClientHello) is consumed.
pub async fn read_target_line<R: AsyncRead + Unpin>(r: &mut R) -> Result<Target, LineError> {
    let mut buf = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    loop {
        let n = r
            .read(&mut byte)
            .await
            .map_err(|e| LineError::Io(e.kind()))?;
        if n == 0 {
            return Err(LineError::Eof);
        }
        if byte[0] == b'\n' {
            break;
        }
        buf.push(byte[0]);
        if buf.len() >= MAX_LINE {
            return Err(LineError::TooLong);
        }
    }
    let s = std::str::from_utf8(&buf).map_err(|_| LineError::Invalid("not utf-8"))?;
    let s = s.strip_suffix('\r').unwrap_or(s);
    Target::parse(s).map_err(LineError::Invalid)
}

/// One proxied ingress connection: copy both ways until either side closes.
/// Returns (bytes client->enclave, bytes enclave->client).
pub async fn pipe<A, B>(mut a: A, mut b: B) -> std::io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    copy_bidirectional(&mut a, &mut b).await
}

/// Why an address is not a public one.
fn not_public(ip: IpAddr) -> Option<&'static str> {
    match ip.to_canonical() {
        IpAddr::V4(ip) => match ip.octets() {
            [0, ..] => Some("unspecified"),
            [10, ..] | [172, 16..=31, ..] | [192, 168, ..] => Some("private"),
            [100, 64..=127, ..] => Some("cgnat"),
            [127, ..] => Some("loopback"),
            [169, 254, ..] => Some("link-local"),
            [192, 0, 2, _] | [198, 51, 100, _] | [203, 0, 113, _] => Some("documentation"),
            [224..=239, ..] => Some("multicast"),
            [192, 0, 0, _] | [192, 88, 99, _] | [198, 18..=19, ..] | [240..=255, ..] => {
                Some("reserved")
            }
            _ => None,
        },
        IpAddr::V6(ip) if ip.is_loopback() => Some("loopback"),
        IpAddr::V6(ip) if ip.is_unspecified() => Some("unspecified"),
        IpAddr::V6(ip) => match ip.segments() {
            [0xfc00..=0xfdff, ..] => Some("unique-local"),
            [0xfe80..=0xfebf, ..] => Some("link-local"),
            [0xff00..=0xffff, ..] => Some("multicast"),
            [0x2001, 0xdb8, ..] | [0x3fff, 0..=0xfff, ..] => Some("documentation"),
            // Protocol assignments and 6to4, both of which can carry an IPv4 address.
            [0x2001, 0..=0x1ff, ..] | [0x2002, ..] => Some("reserved"),
            [0x2000..=0x3fff, ..] => None,
            _ => Some("reserved"),
        },
    }
}

/// An address in any spelling a resolver takes for one (`127.1`, `0x7f.1`, `2130706433`, `::1`).
fn is_ip_literal(host: &str) -> bool {
    let last = host.trim_end_matches('.').rsplit('.').next().unwrap_or("");
    let hex = last
        .strip_prefix("0x")
        .is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()));
    host.contains(':') || hex || (!last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()))
}

/// The addresses a host outside the allowlist may be reached at. The name is resolved here once, and
/// the caller connects to these addresses, so no later answer can change what was checked. One
/// address that is not public refuses them all.
async fn open_addrs<F, R>(target: &Target, resolve: F) -> Result<Vec<SocketAddr>, OpenError>
where
    F: FnOnce(String) -> R,
    R: Future<Output = std::io::Result<Vec<IpAddr>>>,
{
    if target.port != OPEN_PORT {
        return Err(OpenError::Refused(format!("port is not {OPEN_PORT}")));
    }
    if is_ip_literal(&target.host) {
        return Err(OpenError::Refused("host is an IP address".into()));
    }
    let ips = resolve(target.host.clone())
        .await
        .map_err(|e| OpenError::Failed(format!("resolve-failed {:?}", e.kind())))?;
    if let Some((ip, why)) = ips.iter().find_map(|ip| Some((ip, not_public(*ip)?))) {
        return Err(OpenError::Refused(format!("resolves to {why} {ip}")));
    }
    Ok(ips
        .into_iter()
        .map(|ip| SocketAddr::new(ip, target.port))
        .collect())
}

async fn lookup(host: String) -> std::io::Result<Vec<IpAddr>> {
    Ok(tokio::net::lookup_host((host, OPEN_PORT))
        .await?
        .map(|addr| addr.ip())
        .collect())
}

enum OpenError {
    /// Against the rule.
    Refused(String),
    /// Allowed, but not reached.
    Failed(String),
}

async fn open_connect(target: &Target) -> Result<TcpStream, OpenError> {
    let connect = async {
        let addrs = open_addrs(target, lookup).await?;
        TcpStream::connect(&addrs[..])
            .await
            .map_err(|e| OpenError::Failed(format!("connect-failed {:?}", e.kind())))
    };
    timeout(CONNECT_TIMEOUT, connect)
        .await
        .unwrap_or_else(|_| Err(OpenError::Failed("connect-failed timeout".into())))
}

/// Copy both ways between the enclave and a host a user picked, which may never close or read. Ends
/// when the enclave closes its side (it does so after the response), or when nothing moved for
/// `idle` (at most twice that). Returns the bytes to upstream and to the enclave.
async fn copy_open<A, B>(enclave: A, upstream: B, idle: Duration) -> (u64, u64, std::io::Result<()>)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    async fn one_way<R, W>(mut from: R, mut to: W, bytes: &AtomicU64) -> std::io::Result<()>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut buf = vec![0; 16 * 1024];
        loop {
            let n = from.read(&mut buf).await?;
            if n == 0 {
                return to.shutdown().await;
            }
            to.write_all(&buf[..n]).await?;
            bytes.fetch_add(n as u64, Ordering::Relaxed);
        }
    }
    let (out, inb) = (AtomicU64::new(0), AtomicU64::new(0));
    let moved = || (out.load(Ordering::Relaxed), inb.load(Ordering::Relaxed));
    let (enclave_r, enclave_w) = tokio::io::split(enclave);
    let (upstream_r, upstream_w) = tokio::io::split(upstream);
    let to_upstream = one_way(enclave_r, upstream_w, &out);
    let to_enclave = async {
        match one_way(upstream_r, enclave_w, &inb).await {
            // The enclave still has to read the end of it, and then closes.
            Ok(()) => std::future::pending().await,
            Err(e) => Err(e),
        }
    };
    let silence = async {
        let mut before = moved();
        loop {
            tokio::time::sleep(idle).await;
            if moved() == before {
                return Err(std::io::ErrorKind::TimedOut.into());
            }
            before = moved();
        }
    };
    let end = tokio::select! {
        end = to_upstream => end,
        end = to_enclave => end,
        end = silence => end,
    };
    let (out, inb) = moved();
    (out, inb, end)
}

/// Outcome of one egress connection, for the log line. `open` tells a host outside the allowlist from
/// a listed pair.
#[derive(Debug)]
pub enum EgressOutcome {
    BadLine(LineError),
    Refused(Target, String),
    ConnectFailed {
        target: Target,
        open: bool,
        error: String,
    },
    Done {
        target: Target,
        open: bool,
        to_upstream: u64,
        to_enclave: u64,
        error: Option<std::io::ErrorKind>,
    },
}

impl fmt::Display for EgressOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let rule = |open: &bool| if *open { "open" } else { "listed" };
        match self {
            EgressOutcome::BadLine(e) => write!(f, "egress - refused {e}"),
            EgressOutcome::Refused(t, why) => write!(f, "egress {t} open refused {why}"),
            EgressOutcome::ConnectFailed {
                target,
                open,
                error,
            } => {
                write!(f, "egress {target} {} allowed {error}", rule(open))
            }
            EgressOutcome::Done {
                target,
                open,
                to_upstream,
                to_enclave,
                error,
            } => {
                write!(
                    f,
                    "egress {target} {} allowed out={to_upstream} in={to_enclave}",
                    rule(open)
                )?;
                if let Some(k) = error {
                    write!(f, " error={k:?}")?;
                }
                Ok(())
            }
        }
    }
}

/// Handle one egress stream from the enclave. Dropping the stream on any refusal closes it;
/// nothing is ever written back before the upstream is connected.
pub async fn handle_egress<S>(mut enclave: S, allow: &Allowlist) -> EgressOutcome
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    static OPEN: Semaphore = Semaphore::const_new(OPEN_CONNECTIONS);
    let target = match timeout(LINE_TIMEOUT, read_target_line(&mut enclave)).await {
        Err(_) => return EgressOutcome::BadLine(LineError::Io(std::io::ErrorKind::TimedOut)),
        Ok(Err(e)) => return EgressOutcome::BadLine(e),
        Ok(Ok(t)) => t,
    };
    if !allow.contains(&target) {
        return open_egress(enclave, target, &OPEN).await;
    }
    let mut upstream = match timeout(
        CONNECT_TIMEOUT,
        TcpStream::connect((target.host.as_str(), target.port)),
    )
    .await
    {
        Err(_) => {
            return EgressOutcome::ConnectFailed {
                target,
                open: false,
                error: "connect-failed timeout".into(),
            }
        }
        Ok(Err(e)) => {
            return EgressOutcome::ConnectFailed {
                target,
                open: false,
                error: format!("connect-failed {:?}", e.kind()),
            }
        }
        Ok(Ok(s)) => s,
    };
    let _ = upstream.set_nodelay(true);
    match copy_bidirectional(&mut enclave, &mut upstream).await {
        Ok((out, inb)) => EgressOutcome::Done {
            target,
            open: false,
            to_upstream: out,
            to_enclave: inb,
            error: None,
        },
        Err(e) => EgressOutcome::Done {
            target,
            open: false,
            to_upstream: 0,
            to_enclave: 0,
            error: Some(e.kind()),
        },
    }
}

/// The rest of [`handle_egress`] for a host outside the allowlist.
async fn open_egress<S>(enclave: S, target: Target, connections: &Semaphore) -> EgressOutcome
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Ok(_held) = connections.try_acquire() else {
        return EgressOutcome::Refused(target, "too many open connections".into());
    };
    let upstream = match open_connect(&target).await {
        Ok(s) => s,
        Err(OpenError::Refused(why)) => return EgressOutcome::Refused(target, why),
        Err(OpenError::Failed(error)) => {
            return EgressOutcome::ConnectFailed {
                target,
                open: true,
                error,
            }
        }
    };
    let _ = upstream.set_nodelay(true);
    let (to_upstream, to_enclave, end) = copy_open(enclave, upstream, OPEN_IDLE).await;
    EgressOutcome::Done {
        target,
        open: true,
        to_upstream,
        to_enclave,
        error: end.err().map(|e| e.kind()),
    }
}

/// Largest release.json served to the enclave.
pub const MAX_CONFIG: u64 = 64 * 1024;

/// Config port: writes the current bytes of `path` (release.json) and closes. The file is read per connection so a
/// new `current` pointer applies to the next enclave boot. The enclave treats the content as untrusted.
pub async fn serve_config_once<S>(mut enclave: S, path: &std::path::Path) -> String
where
    S: AsyncWrite + Unpin,
{
    let bytes = match std::fs::read(path) {
        Ok(b) if b.len() as u64 <= MAX_CONFIG => b,
        Ok(b) => return format!("config refused: {} is {} bytes", path.display(), b.len()),
        Err(e) => return format!("config error: {} {:?}", path.display(), e.kind()),
    };
    match enclave.write_all(&bytes).await {
        Ok(()) => {
            let _ = enclave.shutdown().await;
            format!("config served {} bytes", bytes.len())
        }
        Err(e) => format!("config write error={:?}", e.kind()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allowlist_parses_comments_and_blanks() {
        let a = Allowlist::parse(
            "# header\n\nkms.us-east-1.amazonaws.com:443\n  S3.us-east-1.amazonaws.com:443  # trailing\n169.254.169.254:80\n",
        )
        .unwrap();
        assert_eq!(a.len(), 3);
        assert!(a.contains(&Target::parse("kms.us-east-1.amazonaws.com:443").unwrap()));
        assert!(a.contains(&Target::parse("s3.us-east-1.amazonaws.com:443").unwrap()));
        assert!(a.contains(&Target::parse("169.254.169.254:80").unwrap()));
        assert!(!a.contains(&Target::parse("169.254.169.254:443").unwrap()));
        assert!(!a.contains(&Target::parse("evil.us-east-1.amazonaws.com:443").unwrap()));
    }

    #[test]
    fn allowlist_rejects_malformed_lines() {
        for bad in [
            "example.com",
            "example.com:",
            "example.com:0",
            "example.com:65536",
            "example.com:44a",
            ":443",
            "exa mple.com:443",
            "*.example.com:443",
            "example.com:443 other.com:443",
        ] {
            assert!(Allowlist::parse(bad).is_err(), "accepted {bad:?}");
        }
    }

    #[test]
    fn sample_allowlist_parses() {
        let text = include_str!("../../../deploy/allow.txt");
        let a = Allowlist::parse(text).unwrap();
        assert_eq!(a.len(), 12);
        assert!(a.contains(&Target::parse("kms.us-east-1.amazonaws.com:443").unwrap()));
    }

    #[test]
    fn target_ipv6() {
        let t = Target::parse("[::1]:8443").unwrap();
        assert_eq!(t.host, "::1");
        assert_eq!(t.to_string(), "[::1]:8443");
    }

    async fn line(input: &[u8]) -> Result<Target, LineError> {
        let mut r = input;
        read_target_line(&mut r).await
    }

    #[tokio::test]
    async fn line_reader_accepts_and_stops_at_newline() {
        let mut r: &[u8] = b"kms.us-east-1.amazonaws.com:443\n\x16\x03\x01rest";
        let t = read_target_line(&mut r).await.unwrap();
        assert_eq!(t.to_string(), "kms.us-east-1.amazonaws.com:443");
        // Nothing after the newline was consumed.
        assert_eq!(r, b"\x16\x03\x01rest");
        assert_eq!(
            line(b"Slack.com:443\r\n").await.unwrap().to_string(),
            "slack.com:443"
        );
    }

    #[tokio::test]
    async fn line_reader_rejects_too_long() {
        let mut long = vec![b'a'; MAX_LINE];
        long.extend_from_slice(b":443\n");
        assert_eq!(line(&long).await, Err(LineError::TooLong));
        // No newline at all, endless input.
        let endless = vec![b'a'; 10_000];
        assert_eq!(line(&endless).await, Err(LineError::TooLong));
        // The longest valid DNS name plus a port fits under the limit.
        let mut ok = vec![b'a'; 253];
        ok.extend_from_slice(b":65535\n");
        assert!(ok.len() <= MAX_LINE);
        assert_eq!(line(&ok).await.unwrap().port, 65535);
    }

    #[tokio::test]
    async fn line_reader_rejects_missing_newline_and_garbage() {
        assert_eq!(line(b"slack.com:443").await, Err(LineError::Eof));
        assert_eq!(line(b"").await, Err(LineError::Eof));
        assert!(matches!(
            line(b"slack.com\n").await,
            Err(LineError::Invalid(_))
        ));
        assert!(matches!(
            line(b"\xff\xfe:443\n").await,
            Err(LineError::Invalid(_))
        ));
    }

    #[tokio::test]
    async fn egress_refuses_unlisted_target_without_writing() {
        let allow = Allowlist::parse("slack.com:443\n").unwrap();
        let (mut client, server) = tokio::io::duplex(1024);
        client.write_all(b"slack.com:80\n").await.unwrap();
        let outcome = handle_egress(server, &allow).await;
        assert_eq!(
            outcome.to_string(),
            "egress slack.com:80 open refused port is not 443"
        );
        let (mut other, server) = tokio::io::duplex(1024);
        other.write_all(b"localhost:443\n").await.unwrap();
        let outcome = handle_egress(server, &allow).await.to_string();
        assert!(
            outcome.starts_with("egress localhost:443 open refused resolves to loopback "),
            "{outcome}"
        );
        // Server side dropped: client reads EOF, no bytes.
        let mut buf = Vec::new();
        client.read_to_end(&mut buf).await.unwrap();
        assert!(buf.is_empty());
    }

    /// The verdict on a host outside the allowlist whose name resolves to `ips`.
    async fn verdict(target: &str, ips: &[&str]) -> Result<Vec<String>, String> {
        let ips: Vec<IpAddr> = ips.iter().map(|ip| ip.parse().unwrap()).collect();
        match open_addrs(&Target::parse(target).unwrap(), |_| async { Ok(ips) }).await {
            Ok(addrs) => Ok(addrs.iter().map(|a| a.to_string()).collect()),
            Err(OpenError::Refused(why)) => Err(why),
            Err(OpenError::Failed(why)) => panic!("{why}"),
        }
    }

    #[tokio::test]
    async fn open_host_is_reached_at_the_addresses_that_were_checked() {
        assert_eq!(
            verdict(
                "api.example.com:443",
                &["8.8.8.8", "2606:4700::1111", "::ffff:1.1.1.1"]
            )
            .await
            .unwrap(),
            [
                "8.8.8.8:443",
                "[2606:4700::1111]:443",
                "[::ffff:1.1.1.1]:443"
            ]
        );
        // The neighbours of every refused range.
        for ip in [
            "1.0.0.0",
            "9.255.255.255",
            "11.0.0.0",
            "100.63.255.255",
            "100.128.0.0",
            "126.255.255.255",
            "128.0.0.0",
            "169.253.255.255",
            "169.255.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.0.1.0",
            "192.0.3.0",
            "192.88.98.255",
            "192.167.255.255",
            "192.169.0.0",
            "198.17.255.255",
            "198.20.0.0",
            "198.51.99.255",
            "198.51.101.0",
            "203.0.112.255",
            "203.0.114.0",
            "223.255.255.255",
            "2000::",
            "2001:200::",
            "2001:db7:ffff::",
            "2001:db9::",
            "2003::",
            "3fff:1000::",
            "3ffe::1",
        ] {
            assert!(verdict("api.example.com:443", &[ip]).await.is_ok(), "{ip}");
        }
    }

    #[tokio::test]
    async fn open_host_must_resolve_to_public_addresses_only() {
        for (why, ips) in [
            ("loopback", &["127.0.0.1", "127.255.255.255", "::1"][..]),
            (
                "private",
                &[
                    "10.0.0.1",
                    "10.255.255.255",
                    "172.16.0.1",
                    "172.31.255.255",
                    "192.168.0.1",
                    "192.168.255.255",
                ],
            ),
            (
                "link-local",
                &[
                    "169.254.169.254",
                    "169.254.0.1",
                    "169.254.255.255",
                    "fe80::1",
                    "febf::1",
                ],
            ),
            ("cgnat", &["100.64.0.1", "100.127.255.255"]),
            ("multicast", &["224.0.0.1", "239.255.255.255", "ff02::1"]),
            ("unspecified", &["0.0.0.0", "0.1.2.3", "::"]),
            (
                "documentation",
                &[
                    "192.0.2.1",
                    "198.51.100.1",
                    "203.0.113.1",
                    "2001:db8::1",
                    "3fff:fff::1",
                ],
            ),
            ("unique-local", &["fc00::1", "fd00:ec2::254"]),
            // Broadcast, benchmarking, NAT64, IPv4-compatible, site-local, Teredo and 6to4 (to 10.0.0.1).
            (
                "reserved",
                &[
                    "255.255.255.255",
                    "240.0.0.1",
                    "192.0.0.1",
                    "192.88.99.1",
                    "198.18.0.1",
                    "64:ff9b::a00:1",
                    "::a00:1",
                    "fec0::1",
                    "2001::1",
                    "2002:a00:1::",
                ],
            ),
        ] {
            for ip in ips {
                assert_eq!(
                    verdict("api.example.com:443", &[ip]).await,
                    Err(format!("resolves to {why} {ip}"))
                );
                // One public answer does not help, in either order.
                assert_eq!(
                    verdict("api.example.com:443", &["8.8.8.8", ip]).await,
                    Err(format!("resolves to {why} {ip}"))
                );
                assert_eq!(
                    verdict("api.example.com:443", &[ip, "8.8.8.8"]).await,
                    Err(format!("resolves to {why} {ip}"))
                );
                if ip.parse::<std::net::Ipv4Addr>().is_ok() {
                    let mapped = format!("::ffff:{ip}");
                    assert_eq!(
                        verdict("api.example.com:443", &[&mapped]).await,
                        Err(format!("resolves to {why} {mapped}"))
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn open_host_needs_a_name_and_port_443() {
        let unasked = |target: &str| {
            let target = Target::parse(target).unwrap();
            async move { open_addrs(&target, |host| async move { panic!("looked up {host}") }).await }
        };
        for port in [80, 22, 444, 8443] {
            let refused = unasked(&format!("api.example.com:{port}")).await;
            assert!(
                matches!(refused, Err(OpenError::Refused(why)) if why == "port is not 443"),
                "{port}"
            );
        }
        for host in [
            "8.8.8.8",
            "169.254.169.254",
            "127.1",
            "2130706433",
            "0x7f.1",
            "0x7f000001",
            "127.0.0.0x1",
            "0X",
            "8.8.8.8.",
            "[::1]",
            "[2606:4700::1111]",
            "[::ffff:8.8.8.8]",
        ] {
            let refused = unasked(&format!("{host}:443")).await;
            assert!(
                matches!(refused, Err(OpenError::Refused(why)) if why == "host is an IP address"),
                "{host}"
            );
        }
        for name in [
            "1password.com",
            "api.0xproject.example",
            "0xdeadbeef.example",
            "a1.b2.c3",
            "xn--9n2bp8q.xn--3e0b707e",
        ] {
            assert!(
                verdict(&format!("{name}:443"), &["8.8.8.8"]).await.is_ok(),
                "{name}"
            );
        }
    }

    #[tokio::test]
    async fn egress_log_tells_open_from_listed() {
        let target = || Target::parse("api.example.com:443").unwrap();
        let (_enclave, server) = tokio::io::duplex(64);
        let refused = open_egress(server, target(), &Semaphore::new(0)).await;
        assert_eq!(
            refused.to_string(),
            "egress api.example.com:443 open refused too many open connections"
        );
        for (open, rule) in [(true, "open"), (false, "listed")] {
            let failed = EgressOutcome::ConnectFailed {
                target: target(),
                open,
                error: "connect-failed ConnectionRefused".into(),
            };
            assert_eq!(
                failed.to_string(),
                format!(
                    "egress api.example.com:443 {rule} allowed connect-failed ConnectionRefused"
                )
            );
            let done = EgressOutcome::Done {
                target: target(),
                open,
                to_upstream: 5,
                to_enclave: 7,
                error: None,
            };
            assert_eq!(
                done.to_string(),
                format!("egress api.example.com:443 {rule} allowed out=5 in=7")
            );
        }
    }

    #[tokio::test]
    async fn open_connection_ends_with_the_enclave_or_in_silence() {
        const IDLE: Duration = Duration::from_millis(100);
        let long = Duration::from_secs(600);
        // A host that answers and stays open: the enclave closing is the end.
        let (mut enclave, a) = tokio::io::duplex(1024);
        let (mut host, b) = tokio::io::duplex(1024);
        let copy = tokio::spawn(copy_open(a, b, long));
        enclave.write_all(b"hello").await.unwrap();
        let mut buf = [0; 5];
        host.read_exact(&mut buf).await.unwrap();
        host.write_all(b"world!!").await.unwrap();
        let mut buf = [0; 7];
        enclave.read_exact(&mut buf).await.unwrap();
        drop(enclave);
        let (out, inb, end) = copy.await.unwrap();
        assert_eq!((out, inb, end.is_ok(), &buf), (5, 7, true, b"world!!"));

        // A host that closes first: the enclave reads all of it, and may still take its time.
        let (mut enclave, a) = tokio::io::duplex(1024);
        let (mut host, b) = tokio::io::duplex(1024);
        let copy = tokio::spawn(copy_open(a, b, long));
        host.write_all(b"bye").await.unwrap();
        drop(host);
        let mut read = Vec::new();
        enclave.read_to_end(&mut read).await.unwrap();
        assert_eq!(read, b"bye");
        assert!(!copy.is_finished());
        drop(enclave);
        assert!(copy.await.unwrap().2.is_ok());

        // A host that says nothing, and one that also reads nothing while the enclave is long gone.
        let (_enclave, a) = tokio::io::duplex(1024);
        let (_host, b) = tokio::io::duplex(1024);
        let (_, _, end) = copy_open(a, b, IDLE).await;
        assert_eq!(end.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        let (mut enclave, a) = tokio::io::duplex(64 * 1024);
        let (_host, b) = tokio::io::duplex(16);
        enclave.write_all(&[7; 4096]).await.unwrap();
        drop(enclave);
        let (_, _, end) = copy_open(a, b, IDLE).await;
        assert_eq!(end.unwrap_err().kind(), std::io::ErrorKind::TimedOut);

        // Bytes now and then keep it open past the limit.
        let (mut enclave, a) = tokio::io::duplex(1024);
        let (mut host, b) = tokio::io::duplex(1024);
        let copy = tokio::spawn(copy_open(a, b, IDLE));
        for _ in 0..10 {
            host.write_all(b".").await.unwrap();
            tokio::time::sleep(IDLE / 3).await;
        }
        let mut buf = [0; 10];
        enclave.read_exact(&mut buf).await.unwrap();
        assert!(!copy.is_finished());
    }

    #[tokio::test]
    async fn config_serves_file_and_closes() {
        let dir = std::env::temp_dir().join(format!("cave-parent-cfg-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("release.json");
        std::fs::write(&p, br#"{"version":1}"#).unwrap();
        let (mut client, server) = tokio::io::duplex(1024);
        let line = serve_config_once(server, &p).await;
        assert!(line.starts_with("config served 13"), "{line}");
        let mut buf = Vec::new();
        client.read_to_end(&mut buf).await.unwrap();
        assert_eq!(buf, br#"{"version":1}"#);
        let (_c, server) = tokio::io::duplex(1024);
        assert!(serve_config_once(server, &dir.join("missing"))
            .await
            .starts_with("config error"));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
