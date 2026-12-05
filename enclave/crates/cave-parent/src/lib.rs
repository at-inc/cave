//! cave-parent: the only process on the EC2 parent that touches enclave traffic.
//!
//! Two byte pipes, no payload parsing:
//! - ingress: TCP (from the NLB, TLS already terminated there) -> enclave vsock HTTP listener.
//! - egress: the enclave dials vsock, sends one `host:port\n` line, and if the pair is in the
//!   allowlist the parent dials TCP and copies bytes both ways. TLS runs end to end inside the
//!   enclave, so the parent only ever sees ciphertext.
//!
//! Logs carry one line per connection (target, verdict, byte counts), never payloads.

use std::collections::HashSet;
use std::fmt;
use std::time::Duration;

use tokio::io::{copy_bidirectional, AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::TcpStream;
use tokio::time::timeout;

/// Longest accepted target line, newline included.
pub const MAX_LINE: usize = 300;
/// How long the enclave has to send its target line.
pub const LINE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the parent waits for an upstream TCP connect.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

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

/// The egress allowlist: exact `host:port` matches only, no wildcards.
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

/// Outcome of one egress connection, for the log line.
#[derive(Debug)]
pub enum EgressOutcome {
    BadLine(LineError),
    Refused(Target),
    ConnectFailed(Target, String),
    Done {
        target: Target,
        to_upstream: u64,
        to_enclave: u64,
        error: Option<std::io::ErrorKind>,
    },
}

impl fmt::Display for EgressOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EgressOutcome::BadLine(e) => write!(f, "egress - refused {e}"),
            EgressOutcome::Refused(t) => write!(f, "egress {t} refused not-allowlisted"),
            EgressOutcome::ConnectFailed(t, e) => {
                write!(f, "egress {t} allowed connect-failed {e}")
            }
            EgressOutcome::Done {
                target,
                to_upstream,
                to_enclave,
                error,
            } => {
                write!(
                    f,
                    "egress {target} allowed out={to_upstream} in={to_enclave}"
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
    let target = match timeout(LINE_TIMEOUT, read_target_line(&mut enclave)).await {
        Err(_) => return EgressOutcome::BadLine(LineError::Io(std::io::ErrorKind::TimedOut)),
        Ok(Err(e)) => return EgressOutcome::BadLine(e),
        Ok(Ok(t)) => t,
    };
    if !allow.contains(&target) {
        return EgressOutcome::Refused(target);
    }
    let upstream = match timeout(
        CONNECT_TIMEOUT,
        TcpStream::connect((target.host.as_str(), target.port)),
    )
    .await
    {
        Err(_) => return EgressOutcome::ConnectFailed(target, "timeout".into()),
        Ok(Err(e)) => return EgressOutcome::ConnectFailed(target, format!("{:?}", e.kind())),
        Ok(Ok(s)) => s,
    };
    let _ = upstream.set_nodelay(true);
    let mut upstream = upstream;
    match copy_bidirectional(&mut enclave, &mut upstream).await {
        Ok((out, inb)) => EgressOutcome::Done {
            target,
            to_upstream: out,
            to_enclave: inb,
            error: None,
        },
        Err(e) => EgressOutcome::Done {
            target,
            to_upstream: 0,
            to_enclave: 0,
            error: Some(e.kind()),
        },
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
    use tokio::io::AsyncWriteExt;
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
        use tokio::io::AsyncWriteExt;
        client.write_all(b"evil.example:443\n").await.unwrap();
        let outcome = handle_egress(server, &allow).await;
        assert!(matches!(outcome, EgressOutcome::Refused(_)), "{outcome}");
        // Server side dropped: client reads EOF, no bytes.
        let mut buf = Vec::new();
        client.read_to_end(&mut buf).await.unwrap();
        assert!(buf.is_empty());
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
        assert!(serve_config_once(server, &dir.join("missing")).await.starts_with("config error"));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
