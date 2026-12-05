//! AWS Signature Version 4 (header auth) for S3, KMS and nothing else. Credentials are availability-only: the
//! enclave's secrets never depend on them (KMS releases plaintext only to the attested recipient key).

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use cave_core::traits::hex;

#[derive(Clone)]
pub struct Creds {
    pub access_key: String,
    pub secret_key: Zeroizing<String>,
    pub token: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for Creds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Creds").field("access_key", &self.access_key).finish_non_exhaustive()
    }
}

pub const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

pub fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut m = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes any key length");
    m.update(data);
    m.finalize().into_bytes().into()
}

/// RFC 3986 unreserved characters stay; everything else is `%XX` (upper case). `/` stays only when `keep_slash`.
pub fn uri_encode(s: &str, keep_slash: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            b'/' if keep_slash => out.push('/'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Canonical query string from raw (unencoded) pairs. Also the query string we send, so both agree.
pub fn canonical_query(query: &[(&str, &str)]) -> String {
    let mut q: Vec<(String, String)> = query.iter().map(|(k, v)| (uri_encode(k, false), uri_encode(v, false))).collect();
    q.sort();
    q.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&")
}

/// `YYYYMMDDTHHMMSSZ` for a Unix time in milliseconds.
pub fn amz_date(ms: u64) -> String {
    let secs = ms / 1000;
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z", rem / 3600, (rem / 60) % 60, rem % 60)
}

/// Howard Hinnant's days-to-civil.
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// `2026-11-25T12:34:56Z` (fraction ignored) to Unix ms.
pub fn parse_iso8601_ms(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let n = |r: std::ops::Range<usize>| s.get(r)?.parse::<i64>().ok();
    let days = days_from_civil(n(0..4)?, n(5..7)? as u32, n(8..10)? as u32);
    let secs = days * 86_400 + n(11..13)? * 3600 + n(14..16)? * 60 + n(17..19)?;
    u64::try_from(secs).ok().map(|s| s * 1000)
}

pub struct SignInput<'a> {
    pub method: &'a str,
    /// Host header value (with `:port` when non-default).
    pub host: &'a str,
    /// Already URI-encoded absolute path.
    pub path: &'a str,
    /// Canonical query string (see [`canonical_query`]).
    pub query: &'a str,
    pub payload_sha256: &'a str,
    pub region: &'a str,
    pub service: &'a str,
    pub now_ms: u64,
}

/// Adds `host`, `x-amz-date`, `x-amz-security-token` and `authorization` to `headers`; every header in `headers`
/// is signed.
pub fn sign(input: &SignInput<'_>, headers: &mut Vec<(String, String)>, creds: &Creds) {
    let date = amz_date(input.now_ms);
    headers.retain(|(k, _)| !k.eq_ignore_ascii_case("authorization"));
    if !headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host")) {
        headers.push(("host".into(), input.host.into()));
    }
    headers.push(("x-amz-date".into(), date.clone()));
    if let Some(t) = &creds.token {
        headers.push(("x-amz-security-token".into(), t.to_string()));
    }
    let auth = authorization(input, headers, creds, &date);
    headers.push(("authorization".into(), auth));
}

fn authorization(input: &SignInput<'_>, headers: &[(String, String)], creds: &Creds, date: &str) -> String {
    let mut canon: Vec<(String, String)> = headers
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.split_whitespace().collect::<Vec<_>>().join(" ")))
        .collect();
    canon.sort();
    let signed: Vec<&str> = canon.iter().map(|(k, _)| k.as_str()).collect();
    let signed = signed.join(";");
    let canonical_headers: String = canon.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
    let creq = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        input.method, input.path, input.query, canonical_headers, signed, input.payload_sha256
    );
    let day = &date[..8];
    let scope = format!("{day}/{}/{}/aws4_request", input.region, input.service);
    let sts = format!("AWS4-HMAC-SHA256\n{date}\n{scope}\n{}", sha256_hex(creq.as_bytes()));
    let k_date = Zeroizing::new(hmac(format!("AWS4{}", &*creds.secret_key).as_bytes(), day.as_bytes()));
    let k_region = Zeroizing::new(hmac(&*k_date, input.region.as_bytes()));
    let k_service = Zeroizing::new(hmac(&*k_region, input.service.as_bytes()));
    let k_signing = Zeroizing::new(hmac(&*k_service, b"aws4_request"));
    let sig = hex(&hmac(&*k_signing, sts.as_bytes()));
    format!("AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed}, Signature={sig}", creds.access_key)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example_creds() -> Creds {
        Creds {
            access_key: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_key: Zeroizing::new("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into()),
            token: None,
        }
    }

    fn sig_of(headers: &[(String, String)]) -> String {
        let auth = &headers.iter().find(|(k, _)| k == "authorization").unwrap().1;
        auth.rsplit_once("Signature=").unwrap().1.to_string()
    }

    // 20130524T000000Z = 1369353600 s.
    const T: u64 = 1_369_353_600_000;

    /// AWS S3 docs, "Signature Calculations for the Authorization Header: Transferring Payload in a Single Chunk",
    /// example GET Object (with a Range header).
    #[test]
    fn aws_example_get_object() {
        let mut h = vec![
            ("Range".to_string(), "bytes=0-9".to_string()),
            ("x-amz-content-sha256".to_string(), EMPTY_SHA256.to_string()),
        ];
        let input = SignInput {
            method: "GET",
            host: "examplebucket.s3.amazonaws.com",
            path: "/test.txt",
            query: "",
            payload_sha256: EMPTY_SHA256,
            region: "us-east-1",
            service: "s3",
            now_ms: T,
        };
        sign(&input, &mut h, &example_creds());
        assert_eq!(sig_of(&h), "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41");
        let auth = &h.iter().find(|(k, _)| k == "authorization").unwrap().1;
        assert!(auth.contains("SignedHeaders=host;range;x-amz-content-sha256;x-amz-date"));
        assert!(auth.contains("Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request"));
    }

    /// Same doc, example GET Bucket (List Objects) with `max-keys=2&prefix=J`.
    #[test]
    fn aws_example_list_objects() {
        let mut h = vec![("x-amz-content-sha256".to_string(), EMPTY_SHA256.to_string())];
        let q = canonical_query(&[("prefix", "J"), ("max-keys", "2")]);
        assert_eq!(q, "max-keys=2&prefix=J");
        let input = SignInput {
            method: "GET",
            host: "examplebucket.s3.amazonaws.com",
            path: "/",
            query: &q,
            payload_sha256: EMPTY_SHA256,
            region: "us-east-1",
            service: "s3",
            now_ms: T,
        };
        sign(&input, &mut h, &example_creds());
        assert_eq!(sig_of(&h), "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7");
    }

    /// Same doc, example GET Bucket Lifecycle (`?lifecycle`, a value-less parameter).
    #[test]
    fn aws_example_get_lifecycle() {
        let mut h = vec![("x-amz-content-sha256".to_string(), EMPTY_SHA256.to_string())];
        let q = canonical_query(&[("lifecycle", "")]);
        let input = SignInput {
            method: "GET",
            host: "examplebucket.s3.amazonaws.com",
            path: "/",
            query: &q,
            payload_sha256: EMPTY_SHA256,
            region: "us-east-1",
            service: "s3",
            now_ms: T,
        };
        sign(&input, &mut h, &example_creds());
        assert_eq!(sig_of(&h), "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543");
    }

    #[test]
    fn dates() {
        assert_eq!(amz_date(T), "20130524T000000Z");
        assert_eq!(amz_date(1_764_072_000_123), "20251125T120000Z");
        assert_eq!(parse_iso8601_ms("2025-11-25T12:00:00Z"), Some(1_764_072_000_000));
        assert_eq!(parse_iso8601_ms("2025-11-25T12:00:00.5Z"), Some(1_764_072_000_000));
        assert_eq!(parse_iso8601_ms("garbage"), None);
        for days in [-1000i64, 0, 59, 60, 11_000, 20_417, 40_000] {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days);
        }
    }

    #[test]
    fn encoding() {
        assert_eq!(uri_encode("v1/u 1/0001", true), "v1/u%201/0001");
        assert_eq!(uri_encode("a/b~c*", false), "a%2Fb~c%2A");
    }
}
