//! S3 [`ObjectStore`]: SigV4, `If-None-Match: *` puts, `ListObjectVersions` (versions and delete markers), versioned
//! gets. Path-style for MinIO (dev), virtual-hosted for AWS (Nitro). The bucket owner is pinned on every request when
//! configured (`x-amz-expected-bucket-owner`).

use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use sha2::{Digest, Sha256};

use cave_core::error::{Result, VaultError};
use cave_core::traits::{hex, HttpRequest, HttpResponse, ObjectStore, ObjectVersion, PutOutcome};

use crate::creds::{wall_ms, CredsProvider};
use crate::net::{header, HttpClient};
use crate::sigv4::{self, canonical_query, uri_encode, SignInput, EMPTY_SHA256};
use crate::xml;

#[derive(Clone)]
pub enum Endpoint {
    /// `http://127.0.0.1:9000/<bucket>/<key>` (MinIO).
    PathStyle { base: String },
    /// `https://<bucket>.s3.<region>.amazonaws.com/<key>`.
    VirtualHosted,
}

pub struct S3Store {
    pub client: Arc<HttpClient>,
    pub creds: Arc<dyn CredsProvider>,
    pub region: String,
    pub endpoint: Endpoint,
    pub expected_owner: Option<String>,
    /// `max-keys` for ListObjectVersions (tests force pagination with it); S3's default (1000) when `None`.
    pub list_page_size: Option<u32>,
}

fn s3_unavailable(what: &str, status: u16) -> VaultError {
    VaultError::unavailable(format!("S3 {what}: HTTP {status}"))
}

/// `<Code>` of an S3 XML error body (safe to report: a fixed AWS vocabulary).
fn error_code(body: &[u8]) -> String {
    let text = String::from_utf8_lossy(body);
    xml::child(&text, "Code").filter(|c| c.len() < 64 && c.bytes().all(|b| b.is_ascii_alphanumeric())).unwrap_or_default()
}

fn unexpected(what: &str, r: &HttpResponse) -> VaultError {
    if r.status >= 500 || r.status == 429 || r.status == 409 {
        // 409 here is ConditionalRequestConflict / OperationAborted: a concurrent writer, retry later.
        return s3_unavailable(what, r.status);
    }
    VaultError::internal(format!("S3 {what}: HTTP {} {}", r.status, error_code(&r.body)))
}

pub struct ListPage {
    pub versions: Vec<ObjectVersion>,
    pub next: Option<(String, String)>,
}

/// Parses one `ListVersionsResult` page: `<Version>` and `<DeleteMarker>` in document order, and the next
/// `(key-marker, version-id-marker)` when `IsTruncated`.
pub fn parse_list_versions(body: &str) -> Result<ListPage> {
    let bad = || VaultError::unavailable("S3 ListObjectVersions: malformed response");
    if !body.contains("<ListVersionsResult") {
        return Err(bad());
    }
    let mut versions = Vec::new();
    for (name, inner) in xml::elements(body, &["Version", "DeleteMarker"]).ok_or_else(bad)? {
        let key = xml::child(inner, "Key").ok_or_else(bad)?;
        let version_id = xml::child(inner, "VersionId").ok_or_else(bad)?;
        versions.push(ObjectVersion { key, version_id, is_delete_marker: name == "DeleteMarker" });
    }
    let truncated = xml::child(body, "IsTruncated").as_deref() == Some("true");
    let next = if truncated {
        let k = xml::child(body, "NextKeyMarker").filter(|k| !k.is_empty()).ok_or_else(bad)?;
        let v = xml::child(body, "NextVersionIdMarker").unwrap_or_default();
        Some((k, v))
    } else {
        None
    };
    Ok(ListPage { versions, next })
}

impl S3Store {
    /// `ListObjectVersions` under `prefix`, all pages, starting after `key_marker` when given.
    async fn list_from(&self, bucket: &str, prefix: &str, key_marker: Option<String>) -> Result<Vec<ObjectVersion>> {
        let mut all = Vec::new();
        let mut marker: Option<(String, String)> = key_marker.map(|k| (k, String::new()));
        loop {
            let page_size = self.list_page_size.map(|n| n.to_string());
            let mut q: Vec<(&str, &str)> = vec![("versions", ""), ("prefix", prefix)];
            if let Some(n) = &page_size {
                q.push(("max-keys", n));
            }
            if let Some((k, v)) = &marker {
                q.push(("key-marker", k));
                if !v.is_empty() {
                    q.push(("version-id-marker", v));
                }
            }
            let r = self.request("GET", bucket, "", &q, vec![], vec![]).await?;
            if r.status != 200 {
                return Err(unexpected("ListObjectVersions", &r));
            }
            let page = parse_list_versions(&String::from_utf8_lossy(&r.body))?;
            if page.versions.iter().any(|v| !v.key.starts_with(prefix)) {
                return Err(VaultError::unavailable("S3 ListObjectVersions: key outside the prefix"));
            }
            all.extend(page.versions);
            match page.next {
                Some(next) if Some(&next) != marker.as_ref() => marker = Some(next),
                Some(_) => return Err(VaultError::unavailable("S3 ListObjectVersions: pagination does not advance")),
                None => break,
            }
        }
        // Key order (S3 already lists that way; versions of one key keep S3's newest-first order).
        all.sort_by(|a, b| a.key.cmp(&b.key));
        Ok(all)
    }

    fn locate(&self, bucket: &str, key: &str) -> (String, String, String) {
        let key_path = uri_encode(key, true);
        match &self.endpoint {
            Endpoint::PathStyle { base } => {
                let base = base.trim_end_matches('/');
                let host = base.split_once("://").map(|(_, h)| h).unwrap_or(base).to_string();
                let path = if key.is_empty() { format!("/{bucket}") } else { format!("/{bucket}/{key_path}") };
                (format!("{base}{path}"), host, path)
            }
            Endpoint::VirtualHosted => {
                let host = format!("{bucket}.s3.{}.amazonaws.com", self.region);
                let path = format!("/{key_path}");
                (format!("https://{host}{path}"), host, path)
            }
        }
    }

    pub async fn request(
        &self,
        method: &str,
        bucket: &str,
        key: &str,
        query: &[(&str, &str)],
        mut headers: Vec<(String, String)>,
        body: Vec<u8>,
    ) -> Result<HttpResponse> {
        let (base_url, host, path) = self.locate(bucket, key);
        let q = canonical_query(query);
        let url = if q.is_empty() { base_url } else { format!("{base_url}?{q}") };
        let payload = if body.is_empty() { EMPTY_SHA256.to_string() } else { hex(&Sha256::digest(&body)) };
        headers.push(("x-amz-content-sha256".into(), payload.clone()));
        if let Some(owner) = &self.expected_owner {
            headers.push(("x-amz-expected-bucket-owner".into(), owner.clone()));
        }
        let creds = self.creds.get().await?;
        let input = SignInput {
            method,
            host: &host,
            path: &path,
            query: &q,
            payload_sha256: &payload,
            region: &self.region,
            service: "s3",
            now_ms: wall_ms(),
        };
        sigv4::sign(&input, &mut headers, &creds);
        self.client.send(HttpRequest { method: method.into(), url, headers, body }, true).await
    }

    /// Dev only: a versioned bucket, optionally with Object Lock (COMPLIANCE, `retention_days`). Idempotent.
    pub async fn ensure_bucket(&self, bucket: &str, object_lock_days: Option<u32>) -> Result<()> {
        let mut h = vec![];
        if object_lock_days.is_some() {
            h.push(("x-amz-bucket-object-lock-enabled".to_string(), "true".to_string()));
        }
        let r = self.request("PUT", bucket, "", &[], h, vec![]).await?;
        let code = error_code(&r.body);
        if r.status != 200 && !(r.status == 409 && code == "BucketAlreadyOwnedByYou") {
            return Err(unexpected("CreateBucket", &r));
        }
        let ns = r#"xmlns="http://s3.amazonaws.com/doc/2006-03-01/""#;
        let versioning = format!("<VersioningConfiguration {ns}><Status>Enabled</Status></VersioningConfiguration>");
        self.put_config(bucket, "versioning", versioning).await?;
        if let Some(days) = object_lock_days {
            let lock = format!(
                "<ObjectLockConfiguration {ns}><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention>\
                 <Mode>COMPLIANCE</Mode><Days>{days}</Days></DefaultRetention></Rule></ObjectLockConfiguration>"
            );
            self.put_config(bucket, "object-lock", lock).await?;
        }
        Ok(())
    }

    async fn put_config(&self, bucket: &str, which: &str, body: String) -> Result<()> {
        use md5::Digest as _;
        let md5 = base64::engine::general_purpose::STANDARD.encode(md5::Md5::digest(body.as_bytes()));
        let h = vec![("content-md5".to_string(), md5), ("content-type".to_string(), "application/xml".to_string())];
        let r = self.request("PUT", bucket, "", &[(which, "")], h, body.into_bytes()).await?;
        if r.status != 200 {
            return Err(unexpected(which, &r));
        }
        Ok(())
    }

    /// Dev and tests: the bucket's Object Lock rule as `(mode, days)`.
    pub async fn object_lock(&self, bucket: &str) -> Result<Option<(String, u32)>> {
        let r = self.request("GET", bucket, "", &[("object-lock", "")], vec![], vec![]).await?;
        if r.status == 404 {
            return Ok(None);
        }
        if r.status != 200 {
            return Err(unexpected("GetObjectLockConfiguration", &r));
        }
        let text = String::from_utf8_lossy(&r.body);
        let mode = xml::child(&text, "Mode");
        let days = xml::child(&text, "Days").and_then(|d| d.parse().ok());
        Ok(mode.zip(days))
    }
}

#[async_trait]
impl ObjectStore for S3Store {
    async fn put_if_absent(&self, bucket: &str, key: &str, body: Vec<u8>) -> Result<PutOutcome> {
        let checksum = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(&body));
        let h = vec![
            ("if-none-match".to_string(), "*".to_string()),
            // Object Lock buckets refuse puts without an integrity checksum.
            ("x-amz-checksum-sha256".to_string(), checksum),
            ("content-type".to_string(), "application/octet-stream".to_string()),
        ];
        let r = self.request("PUT", bucket, key, &[], h, body).await?;
        match r.status {
            200 => Ok(PutOutcome::Created),
            412 => Ok(PutOutcome::Exists),
            _ => Err(unexpected("PutObject", &r)),
        }
    }

    async fn list_versions(&self, bucket: &str, prefix: &str) -> Result<Vec<ObjectVersion>> {
        self.list_from(bucket, prefix, None).await
    }

    async fn list_versions_after(&self, bucket: &str, prefix: &str, after: &str) -> Result<Vec<ObjectVersion>> {
        let all = self.list_from(bucket, prefix, Some(after.to_string())).await?;
        Ok(all.into_iter().filter(|v| v.key.as_str() > after).collect())
    }

    async fn get(&self, bucket: &str, key: &str, version_id: Option<&str>) -> Result<Option<Vec<u8>>> {
        let q: Vec<(&str, &str)> = version_id.map(|v| vec![("versionId", v)]).unwrap_or_default();
        let r = self.request("GET", bucket, key, &q, vec![], vec![]).await?;
        match r.status {
            200 => Ok(Some(r.body)),
            404 => Ok(None),
            // GET of a delete marker by version id.
            405 if header(&r.headers, "x-amz-delete-marker") == Some("true") => Ok(None),
            400 if matches!(error_code(&r.body).as_str(), "NoSuchVersion" | "InvalidArgument") => Ok(None),
            _ => Err(unexpected("GetObject", &r)),
        }
    }

    async fn delete(&self, bucket: &str, key: &str) -> Result<()> {
        let r = self.request("DELETE", bucket, key, &[], vec![], vec![]).await?;
        match r.status {
            200 | 204 | 404 => Ok(()),
            _ => Err(unexpected("DeleteObject", &r)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE1: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>aside-vault-log-dev</Name><Prefix>v1/u1/</Prefix><KeyMarker></KeyMarker><VersionIdMarker></VersionIdMarker>
  <NextKeyMarker>v1/u1/00000000000000000002</NextKeyMarker>
  <NextVersionIdMarker>3HL4kqtJlcpXroDTDmJ+rmSpXd3dIbrHY</NextVersionIdMarker>
  <MaxKeys>3</MaxKeys><IsTruncated>true</IsTruncated>
  <Version>
    <Key>v1/u1/00000000000000000001</Key><VersionId>null</VersionId><IsLatest>true</IsLatest>
    <LastModified>2026-11-25T00:00:00.000Z</LastModified><ETag>&quot;abc&quot;</ETag><Size>10</Size>
    <Owner><ID>617255150927</ID></Owner><StorageClass>STANDARD</StorageClass>
  </Version>
  <DeleteMarker>
    <Owner><ID>617255150927</ID></Owner><Key>v1/u1/00000000000000000002</Key>
    <VersionId>dm-1</VersionId><IsLatest>true</IsLatest><LastModified>2026-11-25T00:00:01.000Z</LastModified>
  </DeleteMarker>
  <Version>
    <Key>v1/u1/00000000000000000002</Key><VersionId>3HL4kqtJlcpXroDTDmJ+rmSpXd3dIbrHY</VersionId>
    <IsLatest>false</IsLatest><Size>10</Size>
  </Version>
</ListVersionsResult>"#;

    const PAGE2: &str = r#"<ListVersionsResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <IsTruncated>false</IsTruncated>
  <Version><Key>v1/u1/00000000000000000003</Key><VersionId>v&amp;3</VersionId></Version>
</ListVersionsResult>"#;

    #[test]
    fn list_versions_pages() {
        let p = parse_list_versions(PAGE1).unwrap();
        assert_eq!(p.versions.len(), 3);
        assert_eq!(p.versions[0], ObjectVersion {
            key: "v1/u1/00000000000000000001".into(),
            version_id: "null".into(),
            is_delete_marker: false
        });
        assert!(p.versions[1].is_delete_marker && p.versions[1].version_id == "dm-1");
        assert!(!p.versions[2].is_delete_marker);
        assert_eq!(p.next, Some(("v1/u1/00000000000000000002".into(), "3HL4kqtJlcpXroDTDmJ+rmSpXd3dIbrHY".into())));
        let p = parse_list_versions(PAGE2).unwrap();
        assert_eq!(p.versions[0].version_id, "v&3");
        assert!(p.next.is_none());
        let empty = parse_list_versions(r#"<ListVersionsResult><IsTruncated>false</IsTruncated></ListVersionsResult>"#);
        assert!(empty.unwrap().versions.is_empty());
        assert!(parse_list_versions("<Error><Code>AccessDenied</Code></Error>").is_err());
        assert!(parse_list_versions("<ListVersionsResult><IsTruncated>true</IsTruncated></ListVersionsResult>").is_err());
        assert!(parse_list_versions("<ListVersionsResult><Version><Key>a</Key></Version></ListVersionsResult>").is_err());
    }

    #[test]
    fn locations() {
        let client = Arc::new(HttpClient::new(Arc::new(crate::net::DirectDialer)));
        let creds = Arc::new(crate::creds::StaticCreds(crate::sigv4::Creds {
            access_key: "a".into(),
            secret_key: zeroize::Zeroizing::new("b".into()),
            token: None,
        }));
        let mut s = S3Store {
            client,
            creds,
            region: "us-east-1".into(),
            endpoint: Endpoint::PathStyle { base: "http://127.0.0.1:9000".into() },
            expected_owner: None,
            list_page_size: None,
        };
        assert_eq!(s.locate("b", "v1/u 1/x"), (
            "http://127.0.0.1:9000/b/v1/u%201/x".to_string(),
            "127.0.0.1:9000".to_string(),
            "/b/v1/u%201/x".to_string()
        ));
        assert_eq!(s.locate("b", "").2, "/b");
        s.endpoint = Endpoint::VirtualHosted;
        assert_eq!(s.locate("aside-vault-log-617255150927", "v1/a").0, "https://aside-vault-log-617255150927.s3.us-east-1.amazonaws.com/v1/a");
        assert_eq!(s.locate("b", "").2, "/");
    }
}
