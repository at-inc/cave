//! Against MinIO from `enclave/dev/docker-compose.yml`. Runs only with `VAULT_MINIO=1`:
//!   docker compose -f enclave/dev/docker-compose.yml up -d
//!   VAULT_MINIO=1 cargo test -p cave --test minio
//! Checks the S3 behaviour the log design depends on (spec G4): conditional puts, delete markers on unversioned
//! DELETE, and that a put at a deleted key then succeeds (which is why the enclave reads versions, not the current
//! object).

use std::sync::Arc;

use cave_core::traits::{ObjectStore, PutOutcome};
use cave::creds::StaticCreds;
use cave::dev;
use cave::net::{DirectDialer, HttpClient};
use cave::s3::{Endpoint, S3Store};
use cave::sigv4::Creds;

fn store(page: Option<u32>) -> S3Store {
    S3Store {
        client: Arc::new(HttpClient::new(Arc::new(DirectDialer))),
        creds: Arc::new(StaticCreds(Creds {
            access_key: dev::DEV_S3_ACCESS_KEY.into(),
            secret_key: zeroize::Zeroizing::new(dev::DEV_S3_SECRET_KEY.into()),
            token: None,
        })),
        region: "us-east-1".into(),
        endpoint: Endpoint::PathStyle {
            base: std::env::var("VAULT_MINIO_URL").unwrap_or_else(|_| "http://127.0.0.1:9000".into()),
        },
        expected_owner: None,
        list_page_size: page,
    }
}

fn enabled() -> bool {
    let on = std::env::var("VAULT_MINIO").as_deref() == Ok("1");
    if !on {
        eprintln!("skipped: set VAULT_MINIO=1 with dev MinIO running");
    }
    on
}

fn unique() -> String {
    format!("{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos())
}

#[tokio::test]
async fn conditional_put_delete_marker_and_reput() {
    if !enabled() {
        return;
    }
    let s = store(None);
    let bucket = dev::DEV_LOG_BUCKET;
    s.ensure_bucket(bucket, Some(dev::DEV_LOCK_DAYS)).await.unwrap();
    assert_eq!(s.object_lock(bucket).await.unwrap(), Some(("COMPLIANCE".into(), dev::DEV_LOCK_DAYS)));

    let prefix = format!("itest/{}/", unique());
    let key = format!("{prefix}00000000000000000001");
    assert_eq!(s.put_if_absent(bucket, &key, b"first".to_vec()).await.unwrap(), PutOutcome::Created);
    assert_eq!(s.put_if_absent(bucket, &key, b"second".to_vec()).await.unwrap(), PutOutcome::Exists);
    assert_eq!(s.get(bucket, &key, None).await.unwrap().as_deref(), Some(&b"first"[..]));

    let v = s.list_versions(bucket, &prefix).await.unwrap();
    assert_eq!(v.len(), 1);
    let first_version = v[0].version_id.clone();
    assert!(!v[0].is_delete_marker);

    // DELETE without a version id on a versioned (locked) bucket adds a delete marker; the data version stays.
    s.delete(bucket, &key).await.unwrap();
    let v = s.list_versions(bucket, &prefix).await.unwrap();
    assert_eq!(v.len(), 2, "{v:?}");
    assert_eq!(v.iter().filter(|x| x.is_delete_marker).count(), 1);
    assert_eq!(s.get(bucket, &key, None).await.unwrap(), None, "current object is the delete marker");
    assert_eq!(s.get(bucket, &key, Some(&first_version)).await.unwrap().as_deref(), Some(&b"first"[..]));
    let marker = v.iter().find(|x| x.is_delete_marker).unwrap().version_id.clone();
    assert_eq!(s.get(bucket, &key, Some(&marker)).await.unwrap(), None);

    // The G4 attack: with the delete marker current, a conditional put at the same key succeeds.
    assert_eq!(s.put_if_absent(bucket, &key, b"replacement".to_vec()).await.unwrap(), PutOutcome::Created);
    let v = s.list_versions(bucket, &prefix).await.unwrap();
    assert_eq!(v.len(), 3);
    assert_eq!(v.iter().filter(|x| !x.is_delete_marker).count(), 2);
    assert_eq!(s.get(bucket, &key, Some(&first_version)).await.unwrap().as_deref(), Some(&b"first"[..]));
}

#[tokio::test]
async fn list_versions_paginates_in_key_order() {
    if !enabled() {
        return;
    }
    let s = store(Some(2));
    let bucket = dev::DEV_SEALED_BUCKET;
    s.ensure_bucket(bucket, None).await.unwrap();
    let prefix = format!("itest/{}/", unique());
    for i in [3u32, 1, 5, 2, 4] {
        let k = format!("{prefix}{i:020}");
        assert_eq!(s.put_if_absent(bucket, &k, vec![i as u8]).await.unwrap(), PutOutcome::Created);
    }
    s.delete(bucket, &format!("{prefix}{:020}", 2)).await.unwrap();
    let v = s.list_versions(bucket, &prefix).await.unwrap();
    assert_eq!(v.len(), 6, "{v:?}");
    let keys: Vec<&str> = v.iter().map(|x| &x.key[prefix.len()..]).collect();
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(keys, sorted);
    assert_eq!(v.iter().filter(|x| x.is_delete_marker).count(), 1);
    assert!(v.iter().any(|x| x.is_delete_marker && x.key.ends_with(&format!("{:020}", 2))));
    for x in v.iter().filter(|x| !x.is_delete_marker) {
        assert!(s.get(bucket, &x.key, Some(&x.version_id)).await.unwrap().is_some());
    }
}
