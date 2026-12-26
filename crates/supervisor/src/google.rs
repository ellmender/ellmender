//! The supervisor's own Google Cloud calls when it runs on Cloud Run: Cloud Storage (state) and
//! Cloud Tasks (background tasks). They use the service's own identity (an access token from the
//! metadata server), never funders' credentials. Secrets and configuration are mounted into the
//! container by Cloud Run as files, so they need no calls here.

use anyhow::{bail, Context, Result};
use base64::Engine;
use ellmender_core::now_unix;
use serde_json::{json, Value};
use tokio::sync::Mutex;

const METADATA_TOKEN: &str = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token";

pub struct Google {
    pub http: reqwest::Client,
    token: Mutex<Option<(String, i64)>>,
}

impl Google {
    pub fn new(http: reqwest::Client) -> Self {
        Self { http, token: Mutex::new(None) }
    }

    #[cfg(test)]
    pub fn with_token(http: reqwest::Client, token: &str) -> Self {
        Self { http, token: Mutex::new(Some((token.into(), i64::MAX))) }
    }

    /// An access token of the service account the service runs as, cached until shortly before
    /// it expires.
    pub async fn token(&self) -> Result<String> {
        let mut cached = self.token.lock().await;
        if let Some((t, exp)) = cached.as_ref() {
            if *exp > now_unix() + 60 {
                return Ok(t.clone());
            }
        }
        let v: Value = self
            .http
            .get(METADATA_TOKEN)
            .header("Metadata-Flavor", "Google")
            .send()
            .await
            .context("metadata server")?
            .error_for_status()?
            .json()
            .await?;
        let t = v["access_token"].as_str().context("metadata token")?.to_string();
        let exp = now_unix() + v["expires_in"].as_i64().unwrap_or(300);
        *cached = Some((t.clone(), exp));
        Ok(t)
    }

    /// Create a Cloud Tasks HTTP task that POSTs `body` to `url`, authenticated with an OIDC
    /// token of `service_account` for `audience` (the private Cloud Run service checks it).
    pub async fn create_task(&self, queue: &str, url: &str, audience: &str, service_account: &str, body: &Value) -> Result<()> {
        anyhow::ensure!(
            queue.starts_with("projects/") && queue.split('/').count() == 6 && queue.chars().all(|c| c.is_ascii_alphanumeric() || "/-_".contains(c)),
            "bad queue name"
        );
        // As long as the tasks service may take (900 s): otherwise the next attempt would overlap.
        let task = json!({"task": {"dispatchDeadline": "930s", "httpRequest": {
            "httpMethod": "POST",
            "url": url,
            "headers": {"Content-Type": "application/json"},
            "body": base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(body)?),
            "oidcToken": {"serviceAccountEmail": service_account, "audience": audience},
        }}});
        let resp = self
            .http
            .post(format!("https://cloudtasks.googleapis.com/v2/{queue}/tasks"))
            .bearer_auth(self.token().await?)
            .json(&task)
            .send()
            .await?;
        if !resp.status().is_success() {
            bail!("Cloud Tasks: {} {}", resp.status(), resp.text().await.unwrap_or_default());
        }
        Ok(())
    }
}
