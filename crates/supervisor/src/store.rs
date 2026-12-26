//! The supervisor's state store: grants, in-flight jobs, thread locks, webhook delivery ids, rate
//! limit counters and catch-up bookkeeping.
//!
//! Two backends behind one small key-value interface (partition key, sort key, string value,
//! version, optional expiry):
//!
//! * a JSON file, for local development (server mode),
//! * a DynamoDB table, for AWS Lambda,
//! * a Cloud Storage bucket, for Cloud Run (objects with generation preconditions).
//!
//! Writes can be conditional (absent / at a version), which is how concurrent instances
//! coordinate. A version is opaque: callers only pass back what they read. Values that hold secrets are encrypted by the caller ([`StateCipher`]).

// aes-gcm 0.10 exposes generic-array 0.14, whose `from_slice` is flagged deprecated upstream.
#![allow(deprecated)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use anyhow::{anyhow, Context, Result};
use base64::Engine;
use ellmender_core::now_unix;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::Mutex;

use crate::aws::{Aws, AwsError};
use crate::google::Google;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub value: String,
    pub version: u64,
}

/// Condition for a write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expect {
    /// The key must not exist (or must have expired).
    Absent,
    /// The item must exist at exactly this version.
    Version(u64),
}

pub enum Store {
    File(FileStore),
    Dynamo(DynamoStore),
    Gcs(GcsStore),
}

impl Store {
    pub async fn get(&self, pk: &str, sk: &str) -> Result<Option<Item>> {
        match self {
            Store::File(s) => s.get(pk, sk).await,
            Store::Dynamo(s) => s.get(pk, sk).await,
            Store::Gcs(s) => s.get(pk, sk).await,
        }
    }

    /// Write `value`; `Ok(false)` if the condition did not hold.
    pub async fn put(&self, pk: &str, sk: &str, value: &str, expect: Expect, expires_at: Option<i64>) -> Result<bool> {
        match self {
            Store::File(s) => s.put(pk, sk, value, expect, expires_at).await,
            Store::Dynamo(s) => s.put(pk, sk, value, expect, expires_at).await,
            Store::Gcs(s) => s.put(pk, sk, value, expect, expires_at).await,
        }
    }

    pub async fn delete(&self, pk: &str, sk: &str) -> Result<()> {
        match self {
            Store::File(s) => s.delete(pk, sk).await,
            Store::Dynamo(s) => s.delete(pk, sk).await,
            Store::Gcs(s) => s.delete(pk, sk).await,
        }
    }

    /// All live items of a partition, by sort key.
    pub async fn query(&self, pk: &str) -> Result<Vec<(String, Item)>> {
        match self {
            Store::File(s) => s.query(pk).await,
            Store::Dynamo(s) => s.query(pk).await,
            Store::Gcs(s) => s.query(pk).await,
        }
    }

    /// Delete the expired items of a partition where that does not happen by itself: DynamoDB
    /// has a TTL, and the file is rewritten without them.
    pub async fn purge(&self, pk: &str) -> Result<()> {
        match self {
            Store::File(_) | Store::Dynamo(_) => Ok(()),
            Store::Gcs(s) => s.purge(pk).await,
        }
    }

    /// Atomically add one to a counter and return the new count.
    pub async fn incr(&self, pk: &str, sk: &str, expires_at: i64) -> Result<u64> {
        match self {
            Store::File(s) => s.incr(pk, sk, expires_at).await,
            Store::Dynamo(s) => s.incr(pk, sk, expires_at).await,
            Store::Gcs(s) => s.incr(pk, sk, expires_at).await,
        }
    }
}

// ---------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
struct FileItem {
    v: String,
    ver: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exp: Option<i64>,
}

impl FileItem {
    fn live(&self, now: i64) -> bool {
        self.exp.is_none_or(|e| e > now)
    }
}

/// All state in one JSON file, rewritten atomically on every change. Fine for the scale of one
/// supervisor (a handful of grants and jobs).
pub struct FileStore {
    path: PathBuf,
    data: Mutex<BTreeMap<String, BTreeMap<String, FileItem>>>,
}

impl FileStore {
    pub fn open(path: PathBuf) -> Result<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        }
        let data = match std::fs::read_to_string(&path) {
            Ok(t) => serde_json::from_str(&t).with_context(|| format!("parsing {}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(e.into()),
        };
        Ok(Self { path, data: Mutex::new(data) })
    }

    fn persist(&self, data: &BTreeMap<String, BTreeMap<String, FileItem>>) -> Result<()> {
        use std::io::Write;
        #[cfg(unix)]
        use std::os::unix::fs::OpenOptionsExt;
        let now = now_unix();
        let live: BTreeMap<&String, BTreeMap<&String, &FileItem>> = data
            .iter()
            .map(|(pk, items)| (pk, items.iter().filter(|(_, i)| i.live(now)).collect::<BTreeMap<_, _>>()))
            .filter(|(_, items)| !items.is_empty())
            .collect();
        let tmp = self.path.with_extension("tmp");
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        opts.mode(0o600);
        let mut f = opts.open(&tmp)?;
        f.write_all(&serde_json::to_vec(&live)?)?;
        f.sync_all()?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    async fn get(&self, pk: &str, sk: &str) -> Result<Option<Item>> {
        let data = self.data.lock().await;
        Ok(data.get(pk).and_then(|p| p.get(sk)).filter(|i| i.live(now_unix())).map(|i| Item { value: i.v.clone(), version: i.ver }))
    }

    async fn put(&self, pk: &str, sk: &str, value: &str, expect: Expect, exp: Option<i64>) -> Result<bool> {
        let mut data = self.data.lock().await;
        let now = now_unix();
        let current = data.get(pk).and_then(|p| p.get(sk)).filter(|i| i.live(now)).map(|i| i.ver);
        let ok = match (expect, current) {
            (Expect::Absent, None) => true,
            (Expect::Version(v), Some(c)) => v == c,
            _ => false,
        };
        if !ok {
            return Ok(false);
        }
        let ver = current.unwrap_or(0) + 1;
        data.entry(pk.to_string()).or_default().insert(sk.to_string(), FileItem { v: value.to_string(), ver, exp });
        self.persist(&data)?;
        Ok(true)
    }

    async fn delete(&self, pk: &str, sk: &str) -> Result<()> {
        let mut data = self.data.lock().await;
        if let Some(p) = data.get_mut(pk) {
            p.remove(sk);
        }
        self.persist(&data)
    }

    async fn query(&self, pk: &str) -> Result<Vec<(String, Item)>> {
        let data = self.data.lock().await;
        let now = now_unix();
        Ok(data
            .get(pk)
            .map(|p| {
                p.iter().filter(|(_, i)| i.live(now)).map(|(k, i)| (k.clone(), Item { value: i.v.clone(), version: i.ver })).collect()
            })
            .unwrap_or_default())
    }

    async fn incr(&self, pk: &str, sk: &str, exp: i64) -> Result<u64> {
        let mut data = self.data.lock().await;
        let now = now_unix();
        let p = data.entry(pk.to_string()).or_default();
        let n = match p.get(sk).filter(|i| i.live(now)) {
            Some(i) => i.v.parse::<u64>().unwrap_or(0) + 1,
            None => 1,
        };
        p.insert(sk.to_string(), FileItem { v: n.to_string(), ver: n, exp: Some(exp) });
        self.persist(&data)?;
        Ok(n)
    }
}

// ---------------------------------------------------------------------------------------------

/// Table layout: `pk` (S, partition key), `sk` (S, sort key), `v` (S, value), `ver` (N),
/// `exp` (N, DynamoDB TTL attribute). TTL deletion is lazy, so readers also filter on `exp`.
pub struct DynamoStore {
    aws: Aws,
    table: String,
}

fn is_condition_failure(e: &anyhow::Error) -> bool {
    e.downcast_ref::<AwsError>().is_some_and(|a| a.kind == "ConditionalCheckFailedException")
}

fn item_from(v: &Value, now: i64) -> Option<(String, Item)> {
    let exp = v["exp"]["N"].as_str().and_then(|n| n.parse::<i64>().ok());
    if exp.is_some_and(|e| e <= now) {
        return None;
    }
    Some((
        v["sk"]["S"].as_str()?.to_string(),
        Item { value: v["v"]["S"].as_str().unwrap_or_default().to_string(), version: v["ver"]["N"].as_str()?.parse().ok()? },
    ))
}

impl DynamoStore {
    pub fn new(aws: Aws, table: String) -> Self {
        Self { aws, table }
    }

    fn key(pk: &str, sk: &str) -> Value {
        json!({"pk": {"S": pk}, "sk": {"S": sk}})
    }

    async fn get(&self, pk: &str, sk: &str) -> Result<Option<Item>> {
        let r = self.aws.dynamodb("GetItem", &json!({"TableName": self.table, "Key": Self::key(pk, sk), "ConsistentRead": true})).await?;
        Ok(r.get("Item").and_then(|i| item_from(i, now_unix())).map(|(_, i)| i))
    }

    async fn put(&self, pk: &str, sk: &str, value: &str, expect: Expect, exp: Option<i64>) -> Result<bool> {
        let now = now_unix();
        let new_ver = match expect {
            Expect::Version(v) => v + 1,
            Expect::Absent => 1,
        };
        let mut item = json!({"pk": {"S": pk}, "sk": {"S": sk}, "v": {"S": value}, "ver": {"N": new_ver.to_string()}});
        if let Some(e) = exp {
            item["exp"] = json!({"N": e.to_string()});
        }
        let mut req = json!({"TableName": self.table, "Item": item});
        match expect {
            Expect::Absent => {
                req["ConditionExpression"] = json!("attribute_not_exists(pk) OR (attribute_exists(exp) AND exp <= :now)");
                req["ExpressionAttributeValues"] = json!({":now": {"N": now.to_string()}});
            }
            Expect::Version(v) => {
                req["ConditionExpression"] = json!("ver = :v AND (attribute_not_exists(exp) OR exp > :now)");
                req["ExpressionAttributeValues"] = json!({":v": {"N": v.to_string()}, ":now": {"N": now.to_string()}});
            }
        }
        match self.aws.dynamodb("PutItem", &req).await {
            Ok(_) => Ok(true),
            Err(e) if is_condition_failure(&e) => Ok(false),
            Err(e) => Err(e),
        }
    }

    async fn delete(&self, pk: &str, sk: &str) -> Result<()> {
        self.aws.dynamodb("DeleteItem", &json!({"TableName": self.table, "Key": Self::key(pk, sk)})).await?;
        Ok(())
    }

    async fn query(&self, pk: &str) -> Result<Vec<(String, Item)>> {
        let now = now_unix();
        let mut out = Vec::new();
        let mut start: Option<Value> = None;
        loop {
            let mut req = json!({
                "TableName": self.table,
                "KeyConditionExpression": "pk = :p",
                "ExpressionAttributeValues": {":p": {"S": pk}},
                "ConsistentRead": true,
            });
            if let Some(k) = start.take() {
                req["ExclusiveStartKey"] = k;
            }
            let r = self.aws.dynamodb("Query", &req).await?;
            out.extend(r["Items"].as_array().into_iter().flatten().filter_map(|i| item_from(i, now)));
            match r.get("LastEvaluatedKey") {
                Some(k) if !k.is_null() => start = Some(k.clone()),
                _ => break,
            }
        }
        Ok(out)
    }

    async fn incr(&self, pk: &str, sk: &str, exp: i64) -> Result<u64> {
        // `v` holds the count as a string for the other readers; `n` is the atomic counter.
        let r = self
            .aws
            .dynamodb(
                "UpdateItem",
                &json!({
                    "TableName": self.table,
                    "Key": Self::key(pk, sk),
                    "UpdateExpression": "ADD n :one SET exp = if_not_exists(exp, :exp), ver = :zero",
                    "ExpressionAttributeValues": {":one": {"N": "1"}, ":exp": {"N": exp.to_string()}, ":zero": {"N": "0"}},
                    "ReturnValues": "UPDATED_NEW",
                }),
            )
            .await?;
        r["Attributes"]["n"]["N"].as_str().and_then(|n| n.parse().ok()).context("counter missing in response")
    }
}

// ---------------------------------------------------------------------------------------------

/// Cloud Storage: one object per item, named `<pk>/<hex(sk)>`, holding `{"v": value, "exp": …}`.
/// The object generation is the version; conditional writes use `ifGenerationMatch` (0: must not
/// exist). Expired objects count as absent and are overwritten conditionally. `purge` deletes
/// them, and a bucket lifecycle rule what it is not used for.
pub struct GcsStore {
    google: std::sync::Arc<Google>,
    bucket: String,
    /// `GCS`, except in tests.
    api: String,
}

#[derive(Serialize, Deserialize)]
struct GcsItem {
    v: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exp: Option<i64>,
}

const GCS: &str = "https://storage.googleapis.com";

fn gcs_name(pk: &str, sk: &str) -> String {
    format!("{pk}/{}", hex::encode(sk))
}

/// Percent-encode everything but unreserved characters (object names in URLs).
fn pct(s: &str) -> String {
    s.bytes()
        .map(|b| if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { (b as char).to_string() } else { format!("%{b:02X}") })
        .collect()
}

impl GcsStore {
    pub fn new(google: std::sync::Arc<Google>, bucket: String) -> Result<Self> {
        anyhow::ensure!(
            bucket.len() >= 3 && bucket.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "-_.".contains(c)),
            "bad bucket name"
        );
        Ok(Self { google, bucket, api: GCS.into() })
    }

    /// The raw object, expired or not: (item, generation).
    async fn read(&self, name: &str) -> Result<Option<(GcsItem, u64)>> {
        let url = format!("{}/storage/v1/b/{}/o/{}?alt=media", self.api, self.bucket, pct(name));
        let resp = self.google.http.get(url).bearer_auth(self.google.token().await?).send().await?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let resp = resp.error_for_status()?;
        let generation = resp
            .headers()
            .get("x-goog-generation")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok())
            .context("no object generation")?;
        Ok(Some((resp.json().await?, generation)))
    }

    /// Upload if the object is at `generation` (0: absent); `Ok(false)` if it was not.
    async fn write(&self, name: &str, item: &GcsItem, generation: u64) -> Result<bool> {
        let url = format!(
            "{}/upload/storage/v1/b/{}/o?uploadType=media&name={}&ifGenerationMatch={generation}",
            self.api,
            self.bucket,
            pct(name)
        );
        let resp = self
            .google
            .http
            .post(url)
            .bearer_auth(self.google.token().await?)
            .header("content-type", "application/json")
            .body(serde_json::to_vec(item)?)
            .send()
            .await?;
        match resp.status().as_u16() {
            200 => Ok(true),
            412 => Ok(false),
            s => Err(anyhow!("GCS upload {s}: {}", resp.text().await.unwrap_or_default())),
        }
    }

    async fn get(&self, pk: &str, sk: &str) -> Result<Option<Item>> {
        let now = now_unix();
        Ok(self.read(&gcs_name(pk, sk)).await?.filter(|(i, _)| i.exp.is_none_or(|e| e > now)).map(|(i, g)| Item { value: i.v, version: g }))
    }

    async fn put(&self, pk: &str, sk: &str, value: &str, expect: Expect, exp: Option<i64>) -> Result<bool> {
        let name = gcs_name(pk, sk);
        let generation = match expect {
            Expect::Version(v) => v,
            Expect::Absent => match self.read(&name).await? {
                None => 0,
                Some((i, g)) if i.exp.is_some_and(|e| e <= now_unix()) => g,
                Some(_) => return Ok(false),
            },
        };
        self.write(&name, &GcsItem { v: value.to_string(), exp }, generation).await
    }

    async fn delete(&self, pk: &str, sk: &str) -> Result<()> {
        self.delete_object(&gcs_name(pk, sk), None).await
    }

    /// Delete an object, if it is still at `generation`.
    async fn delete_object(&self, name: &str, generation: Option<u64>) -> Result<()> {
        let mut url = format!("{}/storage/v1/b/{}/o/{}", self.api, self.bucket, pct(name));
        if let Some(g) = generation {
            url.push_str(&format!("?ifGenerationMatch={g}"));
        }
        let resp = self.google.http.delete(url).bearer_auth(self.google.token().await?).send().await?;
        // 412: it was replaced in the meantime, so it is not the one to delete.
        if !resp.status().is_success() && !matches!(resp.status().as_u16(), 404 | 412) {
            return Err(anyhow!("GCS delete {}", resp.status()));
        }
        Ok(())
    }

    async fn purge(&self, pk: &str) -> Result<()> {
        for name in self.names(pk).await? {
            if let Some((item, generation)) = self.read(&name).await? {
                if item.exp.is_some_and(|e| e <= now_unix()) {
                    self.delete_object(&name, Some(generation)).await?;
                }
            }
        }
        Ok(())
    }

    /// The names of all objects of a partition, expired or not.
    async fn names(&self, pk: &str) -> Result<Vec<String>> {
        let mut names = Vec::new();
        let mut page: Option<String> = None;
        loop {
            let mut url = format!("{}/storage/v1/b/{}/o?prefix={}&fields=items(name),nextPageToken", self.api, self.bucket, pct(&format!("{pk}/")));
            if let Some(p) = &page {
                url.push_str(&format!("&pageToken={}", pct(p)));
            }
            let v: Value = self.google.http.get(url).bearer_auth(self.google.token().await?).send().await?.error_for_status()?.json().await?;
            for it in v["items"].as_array().into_iter().flatten() {
                if let Some(n) = it["name"].as_str() {
                    names.push(n.to_string());
                }
            }
            match v["nextPageToken"].as_str() {
                Some(t) => page = Some(t.to_string()),
                None => break,
            }
        }
        Ok(names)
    }

    async fn query(&self, pk: &str) -> Result<Vec<(String, Item)>> {
        let mut out = Vec::new();
        for name in self.names(pk).await? {
            let Some(sk) = name.strip_prefix(&format!("{pk}/")).and_then(|h| hex::decode(h).ok()).and_then(|b| String::from_utf8(b).ok()) else {
                continue;
            };
            if let Some(item) = self.get(pk, &sk).await? {
                out.push((sk, item));
            }
        }
        Ok(out)
    }

    async fn incr(&self, pk: &str, sk: &str, exp: i64) -> Result<u64> {
        let name = gcs_name(pk, sk);
        for _ in 0..10 {
            let (n, generation) = match self.read(&name).await? {
                Some((i, g)) if i.exp.is_none_or(|e| e > now_unix()) => (i.v.parse::<u64>().unwrap_or(0) + 1, g),
                Some((_, g)) => (1, g),
                None => (1, 0),
            };
            if self.write(&name, &GcsItem { v: n.to_string(), exp: Some(exp) }, generation).await? {
                return Ok(n);
            }
        }
        Err(anyhow!("counter {pk}/{sk} is too contended"))
    }
}

// ---------------------------------------------------------------------------------------------

/// Encrypts values that hold secrets before they go into the store (AES-256-GCM, with the
/// partition and sort key as associated data so values cannot be swapped between keys).
pub struct StateCipher {
    key: [u8; 32],
}

impl StateCipher {
    pub fn new(key: [u8; 32]) -> Self {
        Self { key }
    }

    pub fn seal(&self, pk: &str, sk: &str, plaintext: &[u8]) -> Result<String> {
        let cipher = Aes256Gcm::new_from_slice(&self.key).expect("32-byte key");
        let mut nonce = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce);
        let aad = format!("{pk}\u{0}{sk}");
        let ct = cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad: aad.as_bytes() })
            .map_err(|_| anyhow!("encryption failed"))?;
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        Ok(format!("s1.{}.{}", b64.encode(nonce), b64.encode(ct)))
    }

    pub fn open(&self, pk: &str, sk: &str, sealed: &str) -> Result<Vec<u8>> {
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let mut parts = sealed.split('.');
        anyhow::ensure!(parts.next() == Some("s1"), "unknown state encryption format");
        let nonce = b64.decode(parts.next().context("nonce")?)?;
        let ct = b64.decode(parts.next().context("ciphertext")?)?;
        anyhow::ensure!(nonce.len() == 12, "bad nonce");
        let cipher = Aes256Gcm::new_from_slice(&self.key).expect("32-byte key");
        let aad = format!("{pk}\u{0}{sk}");
        cipher
            .decrypt(Nonce::from_slice(&nonce), Payload { msg: &ct, aad: aad.as_bytes() })
            .map_err(|_| anyhow!("state value cannot be decrypted (wrong envelope key?)"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn purge_deletes_only_expired_objects() {
        use axum::extract::{Path, Query, State};
        use axum::routing::get;
        use std::collections::HashMap;
        type Objects = std::sync::Arc<std::sync::Mutex<BTreeMap<String, String>>>;
        let now = now_unix();
        let object = |exp: Option<i64>| serde_json::to_string(&GcsItem { v: "x".into(), exp }).unwrap();
        let objects: Objects = Default::default();
        for (pk, sk, exp) in [("grant", "old", Some(now - 1)), ("grant", "new", Some(now + 60)), ("grant", "always", None), ("job", "old", Some(now - 1))] {
            objects.lock().unwrap().insert(gcs_name(pk, sk), object(exp));
        }
        let gcs = axum::Router::new()
            .route("/storage/v1/b/bucket/o", get(|State(o): State<Objects>, Query(q): Query<HashMap<String, String>>| async move {
                let items: Vec<_> = o.lock().unwrap().keys().filter(|n| n.starts_with(&q["prefix"])).map(|n| json!({"name": n})).collect();
                axum::Json(json!({"items": items}))
            }))
            .route("/storage/v1/b/bucket/o/:name", get(|State(o): State<Objects>, Path(name): Path<String>| async move {
                ([("x-goog-generation", "5")], o.lock().unwrap()[&name].clone())
            }).delete(|State(o): State<Objects>, Path(name): Path<String>, Query(q): Query<HashMap<String, String>>| async move {
                assert_eq!(q["ifGenerationMatch"], "5");
                o.lock().unwrap().remove(&name);
            }))
            .with_state(objects.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, gcs).await.unwrap() });
        let google = std::sync::Arc::new(Google::with_token(reqwest::Client::new(), "t"));
        let store = Store::Gcs(GcsStore { google, bucket: "bucket".into(), api });
        store.purge("grant").await.unwrap();
        let mut left = vec![gcs_name("grant", "new"), gcs_name("grant", "always"), gcs_name("job", "old")];
        left.sort();
        assert_eq!(objects.lock().unwrap().keys().cloned().collect::<Vec<_>>(), left);
    }

    #[tokio::test]
    async fn file_store_semantics() {
        let path = std::env::temp_dir().join(format!("ellmender-store-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let s = Store::File(FileStore::open(path.clone()).unwrap());
        assert!(s.put("job", "a", "1", Expect::Absent, None).await.unwrap());
        assert!(!s.put("job", "a", "2", Expect::Absent, None).await.unwrap(), "exists");
        assert!(!s.put("job", "a", "2", Expect::Version(7), None).await.unwrap(), "wrong version");
        assert!(s.put("job", "a", "2", Expect::Version(1), None).await.unwrap());
        assert_eq!(s.get("job", "a").await.unwrap(), Some(Item { value: "2".into(), version: 2 }));
        assert!(s.put("job", "old", "x", Expect::Absent, Some(now_unix() - 1)).await.unwrap());
        assert!(s.get("job", "old").await.unwrap().is_none(), "expired items are invisible");
        assert!(s.put("job", "old", "y", Expect::Absent, None).await.unwrap(), "expired counts as absent");
        assert_eq!(s.incr("rate", "ip", now_unix() + 60).await.unwrap(), 1);
        assert_eq!(s.incr("rate", "ip", now_unix() + 60).await.unwrap(), 2);

        // Survives a restart.
        let s = Store::File(FileStore::open(path.clone()).unwrap());
        assert_eq!(s.query("job").await.unwrap().len(), 2);
        s.delete("job", "a").await.unwrap();
        assert_eq!(s.query("job").await.unwrap().len(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);
        }
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn gcs_names_round_trip() {
        let name = gcs_name("rate", "grant#491234#203.0.113.7");
        assert_eq!(name, format!("rate/{}", hex::encode("grant#491234#203.0.113.7")));
        assert_eq!(pct("job/ab-c_d.e~f g"), "job%2Fab-c_d.e~f%20g");
    }

    #[test]
    fn state_cipher_binds_keys() {
        let c = StateCipher::new([7; 32]);
        let sealed = c.seal("job", "a", b"secret").unwrap();
        assert_eq!(c.open("job", "a", &sealed).unwrap(), b"secret");
        assert!(c.open("job", "b", &sealed).is_err());
        assert!(StateCipher::new([8; 32]).open("job", "a", &sealed).is_err());
    }

    #[test]
    fn dynamo_items_parse_and_expire() {
        let now = 1000;
        let live = json!({"pk": {"S": "job"}, "sk": {"S": "a"}, "v": {"S": "x"}, "ver": {"N": "3"}, "exp": {"N": "2000"}});
        assert_eq!(item_from(&live, now), Some(("a".into(), Item { value: "x".into(), version: 3 })));
        let dead = json!({"pk": {"S": "job"}, "sk": {"S": "a"}, "v": {"S": "x"}, "ver": {"N": "3"}, "exp": {"N": "999"}});
        assert_eq!(item_from(&dead, now), None);
    }
}
