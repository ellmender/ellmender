//! The LLM client used by the worker's agent loop.
//!
//! The canonical conversation format is the Anthropic Messages API format: content blocks are
//! kept as raw JSON so that thinking blocks are passed back byte-for-byte unchanged. Models
//! served with the Anthropic Messages API (Anthropic, Bedrock Mantle, Vertex AI) take it as is;
//! for models served with the OpenAI Responses API (OpenAI, Bedrock) `openai.rs` translates, and
//! keeps their encrypted reasoning items in the canonical history as opaque blocks.
//!
//! Deliberate choices:
//! * No sampling parameters, effort `high` (adaptive thinking / reasoning effort).
//! * No server-side model fallbacks: falling back to a weaker model on a refusal would undermine
//!   the guarantee that every decision is taken by the pinned model. A refusal ends the job.

mod openai;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::gcp::GcpToken;
use crate::policy::{endpoints, AwsCredentials, LlmChoice, Model, ModelApi};

pub const ANTHROPIC_VERSION: &str = "2023-06-01";
/// SigV4 signing name of the Bedrock Mantle (Messages API) endpoint.
/// NOTE: verify against current AWS documentation before production use.
pub const BEDROCK_MANTLE_SIGNING_NAME: &str = "bedrock-mantle";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    pub role: String,
    pub content: Value,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Usage {
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_input_tokens: u64,
}

impl Usage {
    pub fn add(&mut self, other: &Usage) {
        self.input_tokens += other.input_tokens;
        self.output_tokens += other.output_tokens;
        self.cache_read_input_tokens += other.cache_read_input_tokens;
    }

    pub fn usd(&self, model: &Model) -> f64 {
        model.usd(self.input_tokens, self.output_tokens, self.cache_read_input_tokens)
    }
}

#[derive(Debug, Clone)]
pub struct Response {
    /// Raw content blocks, to be appended unchanged as the assistant turn.
    pub content: Value,
    pub stop_reason: String,
    pub usage: Usage,
}

impl Response {
    pub fn tool_uses(&self) -> Vec<(String, String, Value)> {
        self.content
            .as_array()
            .map(|blocks| {
                blocks
                    .iter()
                    .filter(|b| b["type"] == "tool_use")
                    .map(|b| {
                        (
                            b["id"].as_str().unwrap_or_default().to_string(),
                            b["name"].as_str().unwrap_or_default().to_string(),
                            b["input"].clone(),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn text(&self) -> String {
        self.content
            .as_array()
            .map(|blocks| {
                blocks.iter().filter_map(|b| (b["type"] == "text").then(|| b["text"].as_str()).flatten()).collect::<Vec<_>>().join("\n")
            })
            .unwrap_or_default()
    }
}

/// Credentials for the chosen provider, as handed to the worker.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub enum LlmCredentials {
    Anthropic { api_key: String },
    Openai { api_key: String },
    Bedrock { aws: AwsCredentials },
    /// A short-lived OAuth access token minted by the supervisor; the worker never sees the key.
    Vertex { project_id: String, access_token: String },
    /// Codex CLI's `auth.json` of a ChatGPT login. Used only by Codex CLI on the worker.
    Chatgpt { codex_auth: Value },
}

impl std::fmt::Debug for LlmCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            Self::Anthropic { .. } => "anthropic",
            Self::Openai { .. } => "openai",
            Self::Bedrock { .. } => "bedrock",
            Self::Vertex { .. } => "vertex",
            Self::Chatgpt { .. } => "chatgpt",
        };
        write!(f, "LlmCredentials({name})")
    }
}

impl LlmCredentials {
    pub fn choice(&self) -> LlmChoice {
        match self {
            Self::Anthropic { .. } => LlmChoice::Anthropic,
            Self::Openai { .. } => LlmChoice::Openai,
            Self::Bedrock { .. } => LlmChoice::Bedrock,
            Self::Vertex { .. } => LlmChoice::Vertex,
            Self::Chatgpt { .. } => LlmChoice::Chatgpt,
        }
    }

    pub fn vertex_from(token: &GcpToken) -> Self {
        Self::Vertex { project_id: token.project_id.clone(), access_token: token.access_token.clone() }
    }
}

/// The pinned model (a catalog id) and the credentials to run it with, as handed to the worker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LlmAccess {
    pub model: String,
    #[serde(flatten)]
    pub creds: LlmCredentials,
}

pub struct LlmClient {
    http: reqwest::Client,
    creds: LlmCredentials,
    pub model: &'static Model,
    pub max_tokens: u32,
    pub effort: String,
}

impl LlmClient {
    /// Fails for a model this release does not know, or one not served through the provider.
    pub fn new(http: reqwest::Client, access: LlmAccess) -> Result<Self> {
        let model = crate::policy::model(&access.model)?;
        anyhow::ensure!(
            model.providers.contains(&access.creds.choice()),
            "{} is not served through {:?}",
            model.id,
            access.creds.choice()
        );
        anyhow::ensure!(!matches!(access.creds, LlmCredentials::Chatgpt { .. }), "ChatGPT logins are used through Codex CLI");
        Ok(Self { http, creds: access.creds, model, max_tokens: 32_000, effort: "high".into() })
    }

    /// One turn. `tools` use the Anthropic tool schema; `messages` the canonical format.
    pub async fn create(&self, system: &str, tools: &Value, messages: &[Message]) -> Result<Response> {
        match self.model.api {
            ModelApi::AnthropicMessages => self.create_messages(system, tools, messages).await,
            ModelApi::OpenaiResponses => {
                let id = self.model.id_for(self.creds.choice());
                let body = openai::request(id, system, tools, messages, self.max_tokens, &self.effort);
                let resp = match &self.creds {
                    LlmCredentials::Openai { api_key } => {
                        self.http.post(endpoints::OPENAI_RESPONSES).bearer_auth(api_key).json(&body).send().await?
                    }
                    LlmCredentials::Bedrock { aws } => {
                        crate::sigv4::send(
                            &self.http,
                            reqwest::Method::POST,
                            &endpoints::bedrock_runtime_openai_responses(&aws.region)?,
                            "application/json",
                            &[],
                            serde_json::to_vec(&body)?,
                            aws,
                            &aws.region,
                            "bedrock",
                        )
                        .await?
                    }
                    other => bail!("{} is not served through {:?}", self.model.id, other.choice()),
                };
                let status = resp.status();
                let text = resp.text().await?;
                if !status.is_success() {
                    bail!("LLM request failed with {status}: {}", crate::sigv4::truncate(&text, 1000));
                }
                openai::response(&serde_json::from_str(&text).context("LLM response is not JSON")?)
            }
        }
    }

    async fn create_messages(&self, system: &str, tools: &Value, messages: &[Message]) -> Result<Response> {
        let mut body = json!({
            "max_tokens": self.max_tokens,
            "system": [{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}],
            "tools": tools,
            "messages": messages,
            "thinking": {"type": "adaptive"},
            "output_config": {"effort": self.effort},
        });
        let resp = match &self.creds {
            LlmCredentials::Anthropic { api_key } => {
                body["model"] = json!(self.model.id);
                self.http
                    .post(endpoints::ANTHROPIC_MESSAGES)
                    .header("x-api-key", api_key)
                    .header("anthropic-version", ANTHROPIC_VERSION)
                    .json(&body)
                    .send()
                    .await?
            }
            LlmCredentials::Bedrock { aws } => {
                body["model"] = json!(self.model.bedrock_id);
                let url = endpoints::bedrock_mantle_messages(&aws.region)?;
                let bytes = serde_json::to_vec(&body)?;
                crate::sigv4::send(
                    &self.http,
                    reqwest::Method::POST,
                    &url,
                    "application/json",
                    &[("anthropic-version", ANTHROPIC_VERSION)],
                    bytes,
                    aws,
                    &aws.region,
                    BEDROCK_MANTLE_SIGNING_NAME,
                )
                .await?
            }
            LlmCredentials::Vertex { project_id, access_token } => {
                // Vertex takes the model in the URL and the version in the body.
                body["anthropic_version"] = json!("vertex-2023-10-16");
                let url = endpoints::vertex_raw_predict(project_id, self.model.id)?;
                self.http.post(url).bearer_auth(access_token).json(&body).send().await?
            }
            LlmCredentials::Openai { .. } | LlmCredentials::Chatgpt { .. } => {
                bail!("{} is not served through {:?}", self.model.id, self.creds.choice())
            }
        };
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            bail!("LLM request failed with {status}: {}", crate::sigv4::truncate(&text, 1000));
        }
        let v: Value = serde_json::from_str(&text).context("LLM response is not JSON")?;
        Ok(Response {
            content: v["content"].clone(),
            stop_reason: v["stop_reason"].as_str().unwrap_or_default().to_string(),
            usage: Usage {
                input_tokens: v["usage"]["input_tokens"].as_u64().unwrap_or(0)
                    + v["usage"]["cache_creation_input_tokens"].as_u64().unwrap_or(0),
                output_tokens: v["usage"]["output_tokens"].as_u64().unwrap_or(0),
                cache_read_input_tokens: v["usage"]["cache_read_input_tokens"].as_u64().unwrap_or(0),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_carries_the_model_and_the_worker_checks_it() {
        let access = LlmAccess { model: "gpt-6.2-sol".into(), creds: LlmCredentials::Openai { api_key: "sk-x".into() } };
        let v = serde_json::to_value(&access).unwrap();
        assert_eq!(v, json!({"model": "gpt-6.2-sol", "provider": "openai", "api_key": "sk-x"}));
        let back: LlmAccess = serde_json::from_value(v).unwrap();
        let http = reqwest::Client::new();
        assert_eq!(LlmClient::new(http.clone(), back).unwrap().model.id, "gpt-6.2-sol");
        // Unknown model, or a provider that does not serve it.
        let unknown = LlmAccess { model: "weaker-model".into(), creds: LlmCredentials::Openai { api_key: "k".into() } };
        assert!(LlmClient::new(http.clone(), unknown).is_err());
        let mismatch = LlmAccess { model: "claude-opus-5-5".into(), creds: LlmCredentials::Openai { api_key: "k".into() } };
        assert!(LlmClient::new(http, mismatch).is_err());
    }
}
