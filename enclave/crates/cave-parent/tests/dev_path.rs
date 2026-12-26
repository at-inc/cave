//! Runs the real binary over the TCP dev paths against a local echo server.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

fn echo_server() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    thread::spawn(move || {
        for s in l.incoming() {
            let mut s = s.unwrap();
            thread::spawn(move || {
                let mut buf = [0u8; 4096];
                loop {
                    match s.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(n) => s.write_all(&buf[..n]).unwrap(),
                    }
                }
                let _ = s.shutdown(Shutdown::Write);
            });
        }
    });
    port
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct Proc(Child);
impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_listening(port: u16) {
    let start = Instant::now();
    while TcpStream::connect(("127.0.0.1", port)).is_err() {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "port {port} never opened"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

fn roundtrip(port: u16, prefix: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    c.write_all(prefix).unwrap();
    c.write_all(payload).unwrap();
    c.shutdown(Shutdown::Write).unwrap();
    let mut out = Vec::new();
    c.read_to_end(&mut out).unwrap();
    out
}

/// A refused stream is closed without a byte written back. Closing with unread input may
/// surface as a reset rather than a clean EOF; both count as closed.
fn refused(port: u16, input: &[u8]) -> bool {
    let mut c = TcpStream::connect(("127.0.0.1", port)).unwrap();
    c.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let _ = c.write_all(input);
    let _ = c.shutdown(Shutdown::Write);
    let mut out = Vec::new();
    match c.read_to_end(&mut out) {
        Ok(_) => out.is_empty(),
        Err(e) => {
            matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe
            ) && out.is_empty()
        }
    }
}

#[test]
fn ingress_and_egress_over_tcp_dev_paths() {
    let echo = echo_server();
    let listen = free_port();
    let egress = free_port();
    let dir = std::env::temp_dir().join(format!("cave-parent-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let allow = dir.join("allow.txt");
    std::fs::write(&allow, format!("# test\n127.0.0.1:{echo}\n")).unwrap();

    let _p = Proc(
        Command::new(env!("CARGO_BIN_EXE_cave-parent"))
            .args(["--listen", &format!("127.0.0.1:{listen}")])
            .args(["--dev-tcp-enclave", &format!("127.0.0.1:{echo}")])
            .args(["--dev-tcp-egress", &format!("127.0.0.1:{egress}")])
            .args(["--allow", allow.to_str().unwrap()])
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_listening(listen);
    wait_listening(egress);

    // Ingress: bytes pass through untouched, both directions, including a large body.
    let req = b"GET /healthz HTTP/1.1\r\nHost: x\r\n\r\n";
    assert_eq!(roundtrip(listen, b"", req), req);
    let big: Vec<u8> = (0..1_000_000u32).map(|i| (i % 251) as u8).collect();
    assert_eq!(roundtrip(listen, b"", &big), big);

    // Egress: allowlisted target, the line is consumed and nothing is written back but the echo.
    let line = format!("127.0.0.1:{echo}\n");
    assert_eq!(
        roundtrip(egress, line.as_bytes(), b"\x16\x03\x01hello"),
        b"\x16\x03\x01hello"
    );

    // Egress: outside the allowlist, a name that is this machine, an address and another port are all
    // closed with no bytes. So are a line that is too long and one without an end.
    assert!(refused(egress, b"localhost:443\ndata"));
    assert!(refused(egress, b"8.8.8.8:443\ndata"));
    assert!(refused(egress, b"example.com:80\ndata"));
    assert!(refused(egress, b"127.0.0.1:1\ndata"));
    assert!(refused(egress, &[b'a'; 400]));
    assert!(refused(egress, b"127.0.0.1"));

    std::fs::remove_dir_all(&dir).ok();
}
