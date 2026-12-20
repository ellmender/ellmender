//! The supervisor's own AWS calls when it runs on Lambda: DynamoDB (state), Secrets Manager
//! (keys), SSM Parameter Store (configuration) and Lambda (asynchronous tasks). These use the
//! function's execution role, never funders' credentials. Every URL is built from the region with
//! the same hand-written SigV4 as the rest of the code base.

use anyhow::{bail, Context, Result};
use ellmender_core::policy::{validate_aws_region, AwsCredentials};
use ellmender_core::sigv4;
use serde_json::Value;

/// Credentials of the Lambda execution role (from the environment Lambda provides).
pub fn env_credentials() -> Result<AwsCredentials> {
    let var = |k: &str| std::env::var(k).with_context(|| format!("{k} is not set"));
    let region = var("AWS_REGION")?;
    validate_aws_region(&region)?;
    Ok(AwsCredentials {
        access_key_id: var("AWS_ACCESS_KEY_ID")?,
        secret_access_key: var("AWS_SECRET_ACCESS_KEY")?,
        session_token: std::env::var("AWS_SESSION_TOKEN").ok(),
        region,
    })
}

/// Lambda's credentials can rotate; read them per call (cheap: they are environment variables).
#[derive(Clone)]
pub struct Aws {
    http: reqwest::Client,
}

/// An AWS JSON-protocol error, e.g. `ConditionalCheckFailedException`.
#[derive(Debug)]
pub struct AwsError {
    pub kind: String,
    pub message: String,
}

impl std::fmt::Display for AwsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.kind, self.message)
    }
}

impl std::error::Error for AwsError {}

impl Aws {
    pub fn new(http: reqwest::Client) -> Self {
        Self { http }
    }

    /// An AWS JSON 1.0 / 1.1 call (`X-Amz-Target`).
    pub async fn json(&self, service: &str, host_prefix: &str, json_version: &str, target: &str, body: &Value) -> Result<Value> {
        let creds = env_credentials()?;
        let url = format!("https://{host_prefix}.{}.amazonaws.com/", creds.region);
        let resp = sigv4::send(
            &self.http,
            reqwest::Method::POST,
            &url,
            &format!("application/x-amz-json-{json_version}"),
            &[("x-amz-target", target)],
            serde_json::to_vec(body)?,
            &creds,
            &creds.region,
            service,
        )
        .await?;
        let status = resp.status();
        let text = resp.text().await?;
        let v: Value = if text.is_empty() { Value::Null } else { serde_json::from_str(&text)? };
        if !status.is_success() {
            let kind = v["__type"].as_str().unwrap_or("Unknown").rsplit('#').next().unwrap_or_default().to_string();
            let message = v["message"].as_str().or(v["Message"].as_str()).unwrap_or_default().to_string();
            return Err(AwsError { kind, message }.into());
        }
        Ok(v)
    }

    pub async fn dynamodb(&self, op: &str, body: &Value) -> Result<Value> {
        self.json("dynamodb", "dynamodb", "1.0", &format!("DynamoDB_20120810.{op}"), body).await
    }

    pub async fn secret_string(&self, arn: &str) -> Result<String> {
        let v = self.json("secretsmanager", "secretsmanager", "1.1", "secretsmanager.GetSecretValue", &serde_json::json!({"SecretId": arn})).await?;
        v["SecretString"].as_str().map(str::to_string).context("secret has no SecretString")
    }

    pub async fn parameter(&self, name: &str) -> Result<String> {
        let v = self.json("ssm", "ssm", "1.1", "AmazonSSM.GetParameter", &serde_json::json!({"Name": name, "WithDecryption": true})).await?;
        v["Parameter"]["Value"].as_str().map(str::to_string).context("parameter has no value")
    }

    /// Invoke a function asynchronously (`InvocationType: Event`).
    pub async fn invoke_async(&self, function: &str, payload: &Value) -> Result<()> {
        let creds = env_credentials()?;
        anyhow::ensure!(
            function.chars().all(|c| c.is_ascii_alphanumeric() || "-_:".contains(c)),
            "bad function name"
        );
        let url = format!("https://lambda.{}.amazonaws.com/2015-03-31/functions/{function}/invocations", creds.region);
        let resp = sigv4::send(
            &self.http,
            reqwest::Method::POST,
            &url,
            "application/json",
            &[("x-amz-invocation-type", "Event")],
            serde_json::to_vec(payload)?,
            &creds,
            &creds.region,
            "lambda",
        )
        .await?;
        if resp.status().as_u16() != 202 {
            bail!("async invoke of {function} failed: {} {}", resp.status(), resp.text().await.unwrap_or_default());
        }
        Ok(())
    }
}
