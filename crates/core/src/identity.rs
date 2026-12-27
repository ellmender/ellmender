//! Introspection of who is paying.
//!
//! Before an envelope's credentials are used for anything else, the supervisor determines the
//! cloud account / organization behind them and publishes those ids in the public audit log.
//! That makes malicious proposals traceable by the respective vendor (AWS, Google, OpenAI,
//! Anthropic, OpenAI for ChatGPT plans) without the ellmender having to know who the funder is.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::gcp::GcpToken;
use crate::policy::{endpoints, AwsCredentials, Provider, SecretPayload};
use crate::sigv4;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ProviderIdentity {
    pub provider: String,
    /// AWS account id, GCP project id, OpenAI / Anthropic organization id.
    pub account_id: String,
    /// AWS Organizations id, GCP organization id (when the credentials can see it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization_id: Option<String>,
    /// The principal behind the credentials (ARN, service account email, OpenAI project).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FundingIdentity {
    pub llm: ProviderIdentity,
    pub compute: ProviderIdentity,
}

pub async fn introspect(
    http: &reqwest::Client,
    secret: &SecretPayload,
    aws: Option<&AwsCredentials>,
    gcp_token: Option<&GcpToken>,
    model: &str,
) -> Result<FundingIdentity> {
    let aws = match aws {
        Some(c) => Some(aws_identity(http, c).await.context("AWS identity introspection")?),
        None => None,
    };
    let gcp = match gcp_token {
        Some(t) => Some(gcp_identity(http, t).await.context("GCP identity introspection")?),
        None => None,
    };
    let llm = match secret.llm {
        Provider::AnthropicApi => {
            anthropic_identity(http, secret.anthropic_api_key.as_deref().unwrap_or_default(), model).await?
        }
        Provider::OpenaiApi => {
            openai_identity(http, secret.openai_api_key.as_deref().unwrap_or_default(), model).await?
        }
        Provider::AnthropicBedrock | Provider::OpenaiBedrock => {
            let mut id = aws.clone().context("bedrock needs aws")?;
            id.provider = "aws-bedrock".into();
            id
        }
        Provider::OpenaiChatgpt => {
            crate::chatgpt::identity(http, secret.codex_auth.as_ref().context("chatgpt needs codex_auth")?).await?
        }
        Provider::AnthropicVertex => {
            let mut id = gcp.clone().context("vertex needs gcp")?;
            id.provider = "gcp-vertex-ai".into();
            id
        }
    };
    let compute = match secret.compute {
        crate::policy::ComputeChoice::Aws => aws.context("compute=aws needs aws")?,
        crate::policy::ComputeChoice::Gcp => gcp.context("compute=gcp needs gcp")?,
    };
    Ok(FundingIdentity { llm, compute })
}

pub async fn aws_identity(http: &reqwest::Client, creds: &AwsCredentials) -> Result<ProviderIdentity> {
    let xml = sigv4::query_action(
        http,
        &endpoints::aws_sts(&creds.region)?,
        &[("Action", "GetCallerIdentity".into()), ("Version", "2011-06-15".into())],
        creds,
        &creds.region,
        "sts",
    )
    .await?;
    let account = sigv4::xml_text(&xml, "Account").context("STS response lacks Account")?.to_string();
    let arn = sigv4::xml_text(&xml, "Arn").map(str::to_string);
    if let Some(arn) = &arn {
        // Defense in depth: the regional STS endpoint we called is in the aws partition, but
        // refuse explicitly if the principal claims another partition.
        if !arn.starts_with("arn:aws:") {
            bail!("credentials belong to a non-standard AWS partition ({arn})");
        }
    }
    // Optional: the AWS Organization. Most scoped credentials won't be allowed to see it.
    let organization_id = match sigv4::send(
        http,
        reqwest::Method::POST,
        endpoints::AWS_ORGANIZATIONS,
        "application/x-amz-json-1.1",
        &[("x-amz-target", "AWSOrganizationsV20161128.DescribeOrganization")],
        b"{}".to_vec(),
        creds,
        "us-east-1",
        "organizations",
    )
    .await
    {
        Ok(resp) if resp.status().is_success() => resp
            .json::<serde_json::Value>()
            .await
            .ok()
            .and_then(|v| v["Organization"]["Id"].as_str().map(str::to_string)),
        _ => None,
    };
    Ok(ProviderIdentity { provider: "aws".into(), account_id: account, organization_id, principal: arn })
}

pub async fn gcp_identity(http: &reqwest::Client, token: &GcpToken) -> Result<ProviderIdentity> {
    let url = format!(
        "https://cloudresourcemanager.googleapis.com/v1/projects/{}:getAncestry",
        token.project_id
    );
    let organization_id = match http.post(&url).bearer_auth(&token.access_token).json(&serde_json::json!({})).send().await {
        Ok(resp) if resp.status().is_success() => resp.json::<serde_json::Value>().await.ok().and_then(|v| {
            v["ancestor"].as_array()?.iter().find_map(|a| {
                (a["resourceId"]["type"] == "organization").then(|| a["resourceId"]["id"].as_str().map(str::to_string))?
            })
        }),
        _ => None,
    };
    Ok(ProviderIdentity {
        provider: "gcp".into(),
        account_id: token.project_id.clone(),
        organization_id,
        principal: Some(token.client_email.clone()),
    })
}

/// Anthropic returns the organization id as a response header on every API call. Token
/// counting is free, so this costs the funder nothing.
pub async fn anthropic_identity(http: &reqwest::Client, key: &str, model: &str) -> Result<ProviderIdentity> {
    let resp = http
        .post(endpoints::ANTHROPIC_COUNT_TOKENS)
        .header("x-api-key", key)
        .header("anthropic-version", "2023-06-01")
        .json(&serde_json::json!({
            "model": model,
            "messages": [{"role": "user", "content": "identity check"}],
        }))
        .send()
        .await?;
    let org = resp
        .headers()
        .get("anthropic-organization-id")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    if !resp.status().is_success() {
        bail!("Anthropic API rejected the key: {}", resp.status());
    }
    let org = org.context("Anthropic response did not carry an organization id")?;
    Ok(ProviderIdentity { provider: "anthropic".into(), account_id: org, organization_id: None, principal: None })
}

/// OpenAI has no introspection endpoint for inference keys; a 1-token request returns the
/// organization in the `openai-organization` response header. This is the very first use of
/// the key.
pub async fn openai_identity(http: &reqwest::Client, key: &str, model: &str) -> Result<ProviderIdentity> {
    let resp = http
        .post(endpoints::OPENAI_RESPONSES)
        .bearer_auth(key)
        .json(&serde_json::json!({
            "model": model,
            "max_output_tokens": 16,
            "store": false,
            "input": ".",
        }))
        .send()
        .await?;
    let header = |name: &str| resp.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_string);
    let org = header("openai-organization");
    let project = header("openai-project");
    // A 400 (e.g. a reasoning model refusing a 1-token budget) is still an authenticated
    // response that carries the organization header; only auth failures are fatal here.
    if matches!(resp.status().as_u16(), 401 | 403) || resp.status().is_server_error() {
        bail!("OpenAI API rejected the key: {}", resp.status());
    }
    let org = org.context("OpenAI response did not carry an organization header")?;
    Ok(ProviderIdentity { provider: "openai".into(), account_id: org, organization_id: None, principal: project })
}
