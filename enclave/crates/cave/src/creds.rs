//! AWS credentials. Untrusted, availability only: they let the enclave call S3 and KMS, but KMS hands plaintext
//! only to the attested recipient key and S3 objects are sealed or signed by the enclave.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use zeroize::Zeroizing;

use cave_core::error::{Result, VaultError};
use cave_core::traits::HttpRequest;

use crate::net::HttpClient;
use crate::sigv4::{parse_iso8601_ms, Creds};

#[async_trait]
pub trait CredsProvider: Send + Sync {
    async fn get(&self) -> Result<Creds>;
}

pub struct StaticCreds(pub Creds);

#[async_trait]
impl CredsProvider for StaticCreds {
    async fn get(&self) -> Result<Creds> {
        Ok(self.0.clone())
    }
}

/// Wall time for credential expiry only (never for policy decisions).
pub fn wall_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// IMDSv2 instance-role credentials, fetched through the egress tunnel (`169.254.169.254:80`, plain HTTP; the parent
/// opens the TCP connection, so hop limit 1 holds). Refreshed 5 minutes before expiry.
pub struct ImdsCreds {
    client: Arc<HttpClient>,
    cache: tokio::sync::Mutex<Option<(Creds, u64)>>,
}

const IMDS: &str = "http://169.254.169.254";
const REFRESH_BEFORE_MS: u64 = 5 * 60 * 1000;

impl ImdsCreds {
    pub fn new(client: Arc<HttpClient>) -> Self {
        Self { client, cache: tokio::sync::Mutex::new(None) }
    }

    async fn call(&self, method: &str, path: &str, headers: Vec<(String, String)>) -> Result<Vec<u8>> {
        let r = self
            .client
            .send(HttpRequest { method: method.into(), url: format!("{IMDS}{path}"), headers, body: vec![] }, true)
            .await?;
        if r.status != 200 {
            return Err(VaultError::unavailable(format!("IMDS {path}: HTTP {}", r.status)));
        }
        Ok(r.body)
    }

    async fn fetch(&self) -> Result<(Creds, u64)> {
        let token = self
            .call("PUT", "/latest/api/token", vec![("x-aws-ec2-metadata-token-ttl-seconds".into(), "21600".into())])
            .await?;
        let token = Zeroizing::new(String::from_utf8(token).map_err(|_| VaultError::unavailable("IMDS token"))?);
        let auth = || vec![("x-aws-ec2-metadata-token".to_string(), token.to_string())];
        let roles = self.call("GET", "/latest/meta-data/iam/security-credentials/", auth()).await?;
        let roles = String::from_utf8(roles).map_err(|_| VaultError::unavailable("IMDS role list"))?;
        let role = roles.lines().next().map(str::trim).filter(|r| !r.is_empty() && !r.contains('/'))
            .ok_or_else(|| VaultError::unavailable("IMDS: no instance role"))?;
        let body = Zeroizing::new(self.call("GET", &format!("/latest/meta-data/iam/security-credentials/{role}"), auth()).await?);
        let v: serde_json::Value = serde_json::from_slice(&body).map_err(|_| VaultError::unavailable("IMDS credentials"))?;
        let s = |k: &str| v[k].as_str().map(str::to_string).ok_or_else(|| VaultError::unavailable("IMDS credentials"));
        let expiry = parse_iso8601_ms(&s("Expiration")?).ok_or_else(|| VaultError::unavailable("IMDS expiry"))?;
        let creds = Creds {
            access_key: s("AccessKeyId")?,
            secret_key: Zeroizing::new(s("SecretAccessKey")?),
            token: Some(Zeroizing::new(s("Token")?)),
        };
        Ok((creds, expiry))
    }
}

#[async_trait]
impl CredsProvider for ImdsCreds {
    async fn get(&self) -> Result<Creds> {
        let mut cache = self.cache.lock().await;
        if let Some((c, exp)) = &*cache {
            if wall_ms() + REFRESH_BEFORE_MS < *exp {
                return Ok(c.clone());
            }
        }
        match self.fetch().await {
            Ok((c, exp)) => {
                *cache = Some((c.clone(), exp));
                Ok(c)
            }
            // Keep using unexpired credentials if a refresh fails.
            Err(e) => match &*cache {
                Some((c, exp)) if wall_ms() < *exp => Ok(c.clone()),
                _ => Err(e),
            },
        }
    }
}
