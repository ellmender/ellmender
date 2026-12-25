//! The live transcript: what a job's proxy VM records, uploaded within seconds to a bucket in the
//! funder's own Google Cloud project, for the funder to watch.
//!
//! Unlike the published transcript (`transcript`) it is unredacted and has everything up to a
//! crash. It is a convenience, not a record: the funder can change the bucket, and a job never
//! waits for it or fails because of it. The operator pays for neither storage nor traffic.
//!
//! The objects have the names and the format of the published parts, except for the usage.

use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

const STORAGE: &str = "https://storage.googleapis.com";
const STS: &str = "https://sts.googleapis.com/v1/token";
const BUCKET_PREFIX: &str = "ellmender-live-";
const KEEP_DAYS: u32 = 7;

/// Lets the holder write to (worker) or read (funder's browser) one bucket, for at most an hour.
#[derive(Clone, Serialize, Deserialize)]
pub struct LiveAccess {
    pub bucket: String,
    pub token: String,
}

impl std::fmt::Debug for LiveAccess {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "LiveAccess({})", self.bucket)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Read,
    /// Includes overwriting, so that an upload whose answer was lost can be repeated.
    Write,
}

/// The project's bucket for live transcripts; creates it if there is none.
///
/// Bucket names are global, and anybody could have taken a predictable one to receive the
/// transcripts. So the name is random, and an existing bucket is found by listing the project's own.
pub async fn ensure_bucket(http: &reqwest::Client, token: &str, project: &str, zone: &str) -> Result<String> {
    if let Some(bucket) = find_bucket(http, token, project).await? {
        return Ok(bucket);
    }
    let body = bucket_config(&format!("{BUCKET_PREFIX}{}", hex::encode(rand::random::<[u8; 8]>())), zone);
    let resp = http.post(format!("{STORAGE}/storage/v1/b")).query(&[("project", project)]).bearer_auth(token).json(&body).send().await?;
    if !resp.status().is_success() {
        bail!("creating a bucket failed: {} {}", resp.status(), resp.text().await.unwrap_or_default());
    }
    // If two grants did this at the same time, both use the same one.
    find_bucket(http, token, project).await?.context("the new bucket is not listed")
}

async fn find_bucket(http: &reqwest::Client, token: &str, project: &str) -> Result<Option<String>> {
    let resp = http
        .get(format!("{STORAGE}/storage/v1/b"))
        .query(&[("project", project), ("prefix", BUCKET_PREFIX), ("fields", "items(name)")])
        .bearer_auth(token)
        .send()
        .await?;
    if !resp.status().is_success() {
        bail!("listing buckets failed: {} {}", resp.status(), resp.text().await.unwrap_or_default());
    }
    Ok(first_bucket(&resp.json().await?))
}

fn first_bucket(listing: &Value) -> Option<String> {
    listing["items"].as_array()?.iter().filter_map(|b| b["name"].as_str()).filter(|n| n.starts_with(BUCKET_PREFIX)).min().map(str::to_owned)
}

fn bucket_config(name: &str, zone: &str) -> Value {
    json!({
        "name": name,
        // A single region (that of the VMs): half the price per upload of a multi-region.
        "location": zone.rsplit_once('-').map_or(zone, |(region, _)| region),
        "storageClass": "STANDARD",
        // Tokens for a single bucket need uniform access.
        "iamConfiguration": {"uniformBucketLevelAccess": {"enabled": true}, "publicAccessPrevention": "enforced"},
        "lifecycle": {"rule": [{"action": {"type": "Delete"}, "condition": {"age": KEEP_DAYS}}]},
        // Otherwise deleted objects are kept, and paid for, for another week.
        "softDeletePolicy": {"retentionDurationSeconds": "0"},
    })
}

fn access_boundary(bucket: &str, access: Access) -> Value {
    let role = match access {
        Access::Read => "roles/storage.objectViewer",
        Access::Write => "roles/storage.objectUser",
    };
    json!({"accessBoundary": {"accessBoundaryRules": [{
        "availableResource": format!("//storage.googleapis.com/projects/_/buckets/{bucket}"),
        "availablePermissions": [format!("inRole:{role}")],
    }]}})
}

/// Exchange an access token (scope `cloud-platform`) for one that can only be used on `bucket`.
/// It expires together with the original.
pub async fn restrict(http: &reqwest::Client, token: &str, bucket: &str, access: Access) -> Result<LiveAccess> {
    const TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
    let resp = http
        .post(STS)
        .form(&[
            ("grant_type", "urn:ietf:params:oauth:grant-type:token-exchange"),
            ("subject_token_type", TOKEN_TYPE),
            ("requested_token_type", TOKEN_TYPE),
            ("subject_token", token),
            ("options", &access_boundary(bucket, access).to_string()),
        ])
        .send()
        .await?;
    // The answer to a failed exchange does not repeat the token.
    if !resp.status().is_success() {
        bail!("restricting the token failed: {} {}", resp.status(), resp.text().await.unwrap_or_default());
    }
    let v: Value = resp.json().await?;
    Ok(LiveAccess { bucket: bucket.into(), token: v["access_token"].as_str().context("restricted token")?.into() })
}

/// The content of an object: some transcript entries.
pub fn render(entries: &[Value]) -> String {
    json!({"transcript": entries}).to_string()
}

pub async fn upload(http: &reqwest::Client, access: &LiveAccess, name: &str, content: String) -> Result<()> {
    let resp = http
        .post(format!("{STORAGE}/upload/storage/v1/b/{}/o", access.bucket))
        .query(&[("uploadType", "media"), ("name", name)])
        .bearer_auth(&access.token)
        .header("content-type", "application/json")
        .timeout(std::time::Duration::from_secs(30))
        .body(content)
        .send()
        .await?;
    ensure!(resp.status().is_success(), "upload failed: {}", resp.status());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_our_buckets_are_used() {
        assert_eq!(first_bucket(&json!({})), None);
        let listing = json!({"items": [{"name": "ellmender-live-b"}, {"name": "ellmender-live-a"}, {"name": "a"}]});
        assert_eq!(first_bucket(&listing).as_deref(), Some("ellmender-live-a"), "the same one for everybody");
    }

    #[test]
    fn requests() {
        let b = bucket_config("n", "europe-west4-a");
        assert_eq!(b["location"], "europe-west4");
        assert_eq!(b["iamConfiguration"]["publicAccessPrevention"], "enforced");
        let rule = |a| access_boundary("n", a)["accessBoundary"]["accessBoundaryRules"][0].clone();
        assert_eq!(rule(Access::Read)["availableResource"], "//storage.googleapis.com/projects/_/buckets/n");
        assert_eq!(rule(Access::Read)["availablePermissions"], json!(["inRole:roles/storage.objectViewer"]));
        assert_eq!(rule(Access::Write)["availablePermissions"], json!(["inRole:roles/storage.objectUser"]));
    }
}
