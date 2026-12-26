//! Access to funders' clouds without long-lived keys: the supervisor proves its identity with a
//! signed token (or, from AWS to AWS, with `AssumeRole`), and the funder's cloud account decides
//! in a trust policy what that identity may do.
//!
//! **Confused deputy.** Role ARNs, service accounts and trust policies are not secret, so anybody
//! can name somebody else's in a grant. What a trust policy must therefore check is not only that
//! the ellmender asks, but on whose behalf. That is the [`binding`]: it is derived from a secret
//! that only the funder has and from the beneficiary, and the supervisor always computes it itself.
//! It is the token's audience, or the external ID of `AssumeRole`.

use anyhow::{bail, Context, Result};
use serde::Deserialize;
use serde_json::{json, Value};

use crate::gcp::GcpToken;
use crate::now_unix;
use crate::policy::{endpoints, AwsCredentials, AwsRole, GcpFederation};
use crate::sigv4::{self, sha256_hex, xml_text};

const GCP_STS: &str = "https://sts.googleapis.com/v1/token";
/// The longest that role chaining and service account impersonation allow by default.
const SESSION_SECS: i64 = 3600;
const SESSION_NAME: &str = "ellmender";

/// What a funder's trust policy requires: work for this beneficiary (the numeric GitHub id, which
/// unlike a login never passes to somebody else), requested by whoever knows `funder_secret`.
///
/// Must match `binding` in `site/federation.js`.
pub fn binding(beneficiary_id: u64, funder_secret: &str) -> String {
    format!("ellmender:v1:{beneficiary_id}:{}", sha256_hex(funder_secret.as_bytes()))
}

/// Limits a session to Amazon Bedrock, whatever else the role may do: for the worker, which needs
/// nothing else.
pub fn bedrock_only() -> Value {
    json!({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["bedrock:*", "bedrock-mantle:*"], "Resource": "*"},
    ]})
}

fn session_params(action: &str, role_arn: &str, policy: Option<&Value>) -> Vec<(&'static str, String)> {
    let mut p = vec![
        ("Action", action.to_string()),
        ("Version", "2011-06-15".into()),
        ("RoleArn", role_arn.to_string()),
        ("RoleSessionName", SESSION_NAME.into()),
        ("DurationSeconds", SESSION_SECS.to_string()),
    ];
    if let Some(policy) = policy {
        p.push(("Policy", policy.to_string()));
    }
    p
}

/// The credentials in the answer to an `AssumeRole*` call, and when they expire.
fn parse_session(xml: &str, region: &str, asked_at: i64) -> Result<(AwsCredentials, i64)> {
    let field = |tag: &str| xml_text(xml, tag).map(str::to_string).with_context(|| format!("STS response lacks {tag}"));
    let creds = AwsCredentials {
        access_key_id: field("AccessKeyId")?,
        secret_access_key: field("SecretAccessKey")?,
        session_token: Some(field("SessionToken")?),
        region: region.to_string(),
    };
    Ok((creds, asked_at + SESSION_SECS))
}

/// Exchange an OIDC token for a session of a funder's role.
pub async fn assume_role_with_web_identity(
    http: &reqwest::Client,
    role: &AwsRole,
    token: &str,
    policy: Option<&Value>,
) -> Result<(AwsCredentials, i64)> {
    let now = now_unix();
    let mut params = session_params("AssumeRoleWithWebIdentity", &role.role_arn, policy);
    params.push(("WebIdentityToken", token.to_string()));
    let resp = http.post(endpoints::aws_sts(&role.region)?).form(&params).send().await?;
    let status = resp.status();
    let text = resp.text().await?;
    if !status.is_success() {
        bail!("AWS refused AssumeRoleWithWebIdentity for {}: {status} {}", role.role_arn, aws_error(&text));
    }
    parse_session(&text, &role.region, now)
}

/// Assume a role with `creds`. The session is for use in `region`.
pub async fn assume_role(
    http: &reqwest::Client,
    creds: &AwsCredentials,
    role_arn: &str,
    region: &str,
    external_id: Option<&str>,
    policy: Option<&Value>,
) -> Result<(AwsCredentials, i64)> {
    let now = now_unix();
    let mut params = session_params("AssumeRole", role_arn, policy);
    if let Some(id) = external_id {
        params.push(("ExternalId", id.to_string()));
    }
    let xml = sigv4::query_action(http, &endpoints::aws_sts(&creds.region)?, &params, creds, &creds.region, "sts")
        .await
        .with_context(|| format!("assuming {role_arn}"))?;
    parse_session(&xml, region, now)
}

/// A token about the AWS principal behind `creds`, signed by its account's issuer (outbound
/// identity federation, which the account must have enabled). AWS does not accept these tokens
/// for roles in the same partition: use [`assume_role`] there.
pub async fn aws_web_identity_token(http: &reqwest::Client, creds: &AwsCredentials, audience: &str) -> Result<String> {
    let params = [
        ("Action", "GetWebIdentityToken".to_string()),
        ("Version", "2011-06-15".into()),
        ("Audience.member.1", audience.to_string()),
        // Google Cloud accepts RS256 and ES256, AWS offers RS256 and ES384.
        ("SigningAlgorithm", "RS256".into()),
        ("DurationSeconds", "300".into()),
    ];
    let xml = sigv4::query_action(http, &endpoints::aws_sts(&creds.region)?, &params, creds, &creds.region, "sts").await?;
    xml_text(&xml, "WebIdentityToken").map(str::to_string).context("STS response lacks WebIdentityToken")
}

fn aws_error(xml: &str) -> String {
    match (xml_text(xml, "Code"), xml_text(xml, "Message")) {
        (Some(code), Some(message)) => format!("{code}: {}", sigv4::truncate(message, 300)),
        _ => sigv4::truncate(xml, 300).to_string(),
    }
}

/// Exchange an OIDC token at a funder's workload identity pool, and use the result to impersonate
/// the funder's service account.
pub async fn gcp_access_token(http: &reqwest::Client, to: &GcpFederation, token: &str, scope: &str) -> Result<GcpToken> {
    #[derive(Deserialize)]
    struct Exchanged {
        access_token: String,
    }
    let project_id = to.project()?.to_string();
    let body = json!({
        "grantType": "urn:ietf:params:oauth:grant-type:token-exchange",
        "audience": format!("//iam.googleapis.com/{}", to.provider),
        "scope": crate::gcp::SCOPE_CLOUD_PLATFORM,
        "requestedTokenType": "urn:ietf:params:oauth:token-type:access_token",
        "subjectTokenType": "urn:ietf:params:oauth:token-type:jwt",
        "subjectToken": token,
    });
    let resp = http.post(GCP_STS).json(&body).send().await?;
    if !resp.status().is_success() {
        bail!("the workload identity pool refused the token: {} {}", resp.status(), resp.text().await.unwrap_or_default());
    }
    let federated: Exchanged = resp.json().await?;
    impersonate(http, &federated.access_token, &to.service_account, project_id, scope).await
}

async fn impersonate(http: &reqwest::Client, token: &str, email: &str, project_id: String, scope: &str) -> Result<GcpToken> {
    let expires_at = now_unix() + SESSION_SECS;
    let resp = http
        .post(format!("https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{email}:generateAccessToken"))
        .bearer_auth(token)
        .json(&json!({"scope": [scope], "lifetime": format!("{SESSION_SECS}s")}))
        .send()
        .await?;
    if !resp.status().is_success() {
        bail!("impersonating {email} failed: {} {}", resp.status(), resp.text().await.unwrap_or_default());
    }
    let v: Value = resp.json().await?;
    let access_token = v["accessToken"].as_str().context("no access token for the service account")?.to_string();
    Ok(GcpToken { access_token, project_id, client_email: email.to_string(), expires_at })
}

/// A Google-signed ID token of `service_account` for `audience`, minted with an access token that
/// may do so (`iam.serviceAccounts.getOpenIdToken`).
pub async fn google_id_token(http: &reqwest::Client, access_token: &str, service_account: &str, audience: &str) -> Result<String> {
    let resp = http
        .post(format!("https://iamcredentials.googleapis.com/v1/projects/-/serviceAccounts/{service_account}:generateIdToken"))
        .bearer_auth(access_token)
        .json(&json!({"audience": audience, "includeEmail": false}))
        .send()
        .await?;
    if !resp.status().is_success() {
        bail!("minting an ID token failed: {} {}", resp.status(), resp.text().await.unwrap_or_default());
    }
    let v: Value = resp.json().await?;
    v["token"].as_str().map(str::to_string).context("no ID token in the response")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The same vector is in tests/js/federation.test.mjs: the page tells funders what to trust.
    #[test]
    fn binding_vector() {
        assert_eq!(
            binding(583231, &"ab".repeat(32)),
            format!("ellmender:v1:583231:{}", sha256_hex("ab".repeat(32).as_bytes()))
        );
        // Neither another funder nor another beneficiary gets the same one.
        assert_ne!(binding(1, "a"), binding(1, "b"));
        assert_ne!(binding(1, "a"), binding(2, "a"));
        // Google allows 256 characters for an audience.
        assert!(binding(u64::MAX, "a").len() <= 256);
    }

    #[test]
    fn sessions() {
        let xml = "<AssumeRoleWithWebIdentityResponse><Credentials><SessionToken>tok/+=</SessionToken>\
                   <SecretAccessKey>sec</SecretAccessKey><Expiration>2026-12-26T13:00:00Z</Expiration>\
                   <AccessKeyId>ASIAEXAMPLE</AccessKeyId></Credentials></AssumeRoleWithWebIdentityResponse>";
        let (c, exp) = parse_session(xml, "eu-west-1", 100).unwrap();
        assert_eq!((c.access_key_id.as_str(), c.session_token.as_deref(), c.region.as_str()), ("ASIAEXAMPLE", Some("tok/+="), "eu-west-1"));
        assert_eq!(exp, 100 + SESSION_SECS);
        assert!(parse_session("<Error/>", "eu-west-1", 0).is_err());
    }

    /// Against a real pool: needs a token whose audience the pool accepts, and one it does not.
    #[tokio::test]
    #[ignore]
    async fn live_gcp() {
        let env = |k: &str| std::env::var(k).unwrap();
        let to = GcpFederation { provider: env("TEST_PROVIDER"), service_account: env("TEST_SERVICE_ACCOUNT") };
        let http = reqwest::Client::new();
        let t = gcp_access_token(&http, &to, &env("TEST_TOKEN"), crate::gcp::SCOPE_CLOUD_PLATFORM).await.unwrap();
        assert_eq!(t.project_id, to.project().unwrap());
        assert!(gcp_access_token(&http, &to, &env("TEST_WRONG_TOKEN"), crate::gcp::SCOPE_CLOUD_PLATFORM).await.is_err());
    }
}
