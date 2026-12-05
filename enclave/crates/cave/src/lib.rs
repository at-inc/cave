//! CAVE runtime around `cave-core`: dev mode (TCP, MinIO, file KMS, mock NSM) and Nitro mode (vsock,
//! S3 and KMS through the parent's egress tunnel, NSM). See `enclave/DEPLOY.md` and the Aside Vault spec (internal) §5, §12.

pub mod cms;
pub mod creds;
pub mod dev;
pub mod kms_aws;
pub mod kms_dev;
pub mod net;
pub mod nitro;
pub mod policy;
pub mod s3;
pub mod server;
pub mod sigv4;
pub mod xml;

use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;

use cave_core::error::{Result, VaultError};
use cave_core::node::{futures_lite::BoxedResult, Boot, Config, Env, Node};
use cave_core::traits::HttpRequest;

/// `Boot::Forward` whose request goes to `<predecessor>/v1/forwardKeys`. The exchange is sealed at the application
/// layer (attestation + ephemeral key), so plain HTTP between dev releases or through the egress tunnel is fine.
pub fn forward_boot(client: Arc<net::HttpClient>, url: String) -> Boot {
    let send = move |body: Value| -> BoxedResult {
        Box::pin(async move {
            let req = HttpRequest {
                method: "POST".into(),
                url,
                headers: vec![("content-type".into(), "application/json".into())],
                body: serde_json::to_vec(&body).map_err(|_| VaultError::internal("forwardKeys request"))?,
            };
            let r = client.send(req, true).await?;
            let v: Value = serde_json::from_slice(&r.body).map_err(|_| VaultError::unavailable("forwardKeys: bad response"))?;
            if r.status != 200 {
                let msg = v["message"].as_str().unwrap_or("").chars().take(200).collect::<String>();
                return Err(VaultError::unavailable(format!("predecessor refused forwardKeys: HTTP {} {msg}", r.status)));
            }
            Ok(v)
        })
    };
    Boot::Forward { send: Box::new(send) }
}

/// Boots, retrying while a dependency is unavailable (S3, KMS, IMDS, the predecessor). Other errors are final.
/// `make` builds a fresh config and boot source per attempt (a forward attempt uses a fresh ephemeral key).
pub async fn boot_with_retry(env: Env, mut make: impl FnMut() -> Result<(Config, Boot)>) -> Result<Arc<Node>> {
    let mut delay = Duration::from_millis(500);
    loop {
        let (cfg, boot) = make()?;
        match Node::boot(env.clone(), cfg, boot).await {
            Ok(node) => return Ok(node),
            Err(e) if e.code_str() == "UNAVAILABLE" => {
                eprintln!("boot: {} (retrying in {} ms)", e.message, delay.as_millis());
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(30));
            }
            Err(e) => return Err(e),
        }
    }
}
