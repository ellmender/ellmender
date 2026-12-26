//! Google Cloud service-account authentication (OAuth 2.0 JWT bearer grant).
//!
//! The token endpoint is pinned to [`GCP_TOKEN_URI`]; `token_uri` values inside funder-supplied
//! key files are validated in [`crate::policy`] and otherwise ignored.

use anyhow::{bail, Context, Result};
use serde::Deserialize;

use crate::policy::{GcpCredentials, GCP_TOKEN_URI};

pub const SCOPE_CLOUD_PLATFORM: &str = "https://www.googleapis.com/auth/cloud-platform";
pub const SCOPE_COMPUTE: &str = "https://www.googleapis.com/auth/compute";

#[derive(Clone)]
pub struct GcpToken {
    pub access_token: String,
    pub project_id: String,
    pub client_email: String,
    pub expires_at: i64,
}

impl std::fmt::Debug for GcpToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GcpToken").field("project_id", &self.project_id).finish_non_exhaustive()
    }
}

pub async fn access_token(http: &reqwest::Client, creds: &GcpCredentials) -> Result<GcpToken> {
    let sa = &creds.service_account;
    let email = sa["client_email"].as_str().context("client_email")?.to_string();
    let project_id = sa["project_id"].as_str().context("project_id")?.to_string();
    let pem = sa["private_key"].as_str().context("private_key")?;
    let now = crate::now_unix();
    let claims = serde_json::json!({
        "iss": email,
        "scope": SCOPE_CLOUD_PLATFORM,
        "aud": GCP_TOKEN_URI,
        "iat": now,
        "exp": now + 3600,
    });
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    if let Some(kid) = sa["private_key_id"].as_str() {
        header.kid = Some(kid.to_string());
    }
    let key = jsonwebtoken::EncodingKey::from_rsa_pem(pem.as_bytes())
        .context("service account private key is not a valid RSA PEM key")?;
    let assertion = jsonwebtoken::encode(&header, &claims, &key)?;

    #[derive(Deserialize)]
    struct TokenResponse {
        access_token: String,
        expires_in: i64,
    }
    let resp = http
        .post(GCP_TOKEN_URI)
        .form(&[("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"), ("assertion", &assertion)])
        .send()
        .await?;
    if !resp.status().is_success() {
        bail!("GCP token exchange failed: {} {}", resp.status(), resp.text().await.unwrap_or_default());
    }
    let token: TokenResponse = resp.json().await?;
    Ok(GcpToken { access_token: token.access_token, project_id, client_email: email, expires_at: now + token.expires_in })
}
