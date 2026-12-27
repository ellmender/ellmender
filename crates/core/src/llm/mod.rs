//! The LLM client used by the worker's agent loop.
//!
//! The canonical conversation format is the Anthropic Messages API format: content blocks are
//! kept as raw JSON so that thinking blocks are passed back byte-for-byte unchanged. Models
//! served with the Anthropic Messages API (Anthropic, Bedrock, Vertex AI) take it as is;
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
use crate::policy::{endpoints, AwsCredentials, Model, ModelApi, Provider};

pub const ANTHROPIC_VERSION: &str = "2023-06-01";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Message {
    pub role: String,
    pub content: Value,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Usage {
    /// Without those read from the cache.
    pub input_tokens: u64,
    pub output_tokens: u64,
    pub cache_read_input_tokens: u64,
    /// How many of `input_tokens` were written to the cache, which costs more.
    #[serde(default)]
    pub cache_write_input_tokens: u64,
}

impl Usage {
    pub fn add(&mut self, other: &Usage) {
        self.input_tokens += other.input_tokens;
        self.output_tokens += other.output_tokens;
        self.cache_read_input_tokens += other.cache_read_input_tokens;
        self.cache_write_input_tokens += other.cache_write_input_tokens;
    }

    pub fn usd(&self, model: &Model) -> f64 {
        model.usd(self)
    }
}

/// The provider answered with an error.
#[derive(Debug, thiserror::Error)]
#[error("LLM request failed with {status}: {body}")]
pub struct ApiError {
    pub status: reqwest::StatusCode,
    pub body: String,
}

/// Whether an account can use a model (`LlmClient::check_access`).
#[derive(Debug)]
pub enum ModelAccess {
    Yes,
    No(ApiError),
    /// The provider did not say, for example because of a rate limit or an outage.
    Unknown(anyhow::Error),
}

impl ModelAccess {
    /// Providers refuse a model with different codes, for example 400 for missing data retention.
    fn after(e: anyhow::Error) -> Self {
        match e.downcast::<ApiError>() {
            Ok(e) if matches!(e.status.as_u16(), 400..=404) => Self::No(e),
            Ok(e) => Self::Unknown(e.into()),
            Err(e) => Self::Unknown(e),
        }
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
    /// Which provider this is, for a model with this API.
    pub fn provider(&self, api: ModelApi) -> Option<Provider> {
        Some(match (self, api) {
            (Self::Anthropic { .. }, ModelApi::AnthropicMessages) => Provider::AnthropicApi,
            (Self::Bedrock { .. }, ModelApi::AnthropicMessages) => Provider::AnthropicBedrock,
            (Self::Vertex { .. }, ModelApi::AnthropicMessages) => Provider::AnthropicVertex,
            (Self::Openai { .. }, ModelApi::OpenaiResponses) => Provider::OpenaiApi,
            (Self::Bedrock { .. }, ModelApi::OpenaiResponses) => Provider::OpenaiBedrock,
            (Self::Chatgpt { .. }, ModelApi::OpenaiResponses) => Provider::OpenaiChatgpt,
            _ => return None,
        })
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
            access.creds.provider(model.api).is_some_and(|p| model.providers.contains(&p)),
            "{} is not served through {:?}",
            model.id,
            access.creds
        );
        anyhow::ensure!(!matches!(access.creds, LlmCredentials::Chatgpt { .. }), "ChatGPT logins are used through Codex CLI");
        Ok(Self { http, creds: access.creds, model, max_tokens: 32_000, effort: "high".into() })
    }

    /// Ask for a few tokens to find out whether the account can use the model. Providers have no
    /// common way to tell otherwise: it can depend on a subscription, on accepted terms or on data
    /// retention.
    pub async fn check_access(mut self) -> ModelAccess {
        (self.max_tokens, self.effort) = (16, "low".into());
        let hello = Message { role: "user".into(), content: json!([{"type": "text", "text": "Say OK."}]) };
        match self.create("This is a test.", &json!([]), &[hello]).await {
            Ok(_) => ModelAccess::Yes,
            Err(e) => ModelAccess::after(e),
        }
    }

    /// One turn. `tools` use the Anthropic tool schema; `messages` the canonical format.
    pub async fn create(&self, system: &str, tools: &Value, messages: &[Message]) -> Result<Response> {
        match self.model.api {
            ModelApi::AnthropicMessages => self.create_messages(system, tools, messages).await,
            ModelApi::OpenaiResponses => {
                let bedrock = matches!(self.creds, LlmCredentials::Bedrock { .. });
                let id = if bedrock { self.model.bedrock_id } else { self.model.id };
                let body = openai::request(id, system, tools, messages, self.max_tokens, &self.effort);
                let resp = match &self.creds {
                    LlmCredentials::Openai { api_key } => {
                        self.http.post(endpoints::OPENAI_RESPONSES).bearer_auth(api_key).json(&body).send().await?
                    }
                    LlmCredentials::Bedrock { aws } => {
                        crate::sigv4::send(
                            &self.http,
                            reqwest::Method::POST,
                            endpoints::BEDROCK_RESPONSES,
                            "application/json",
                            &[],
                            serde_json::to_vec(&body)?,
                            aws,
                            endpoints::BEDROCK_REGION,
                            "bedrock",
                        )
                        .await?
                    }
                    other => bail!("{} is not served through {other:?}", self.model.id),
                };
                let status = resp.status();
                let text = resp.text().await?;
                if !status.is_success() {
                    return Err(ApiError { status, body: crate::sigv4::truncate(&text, 1000).to_string() }.into());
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
            "messages": with_cache_markers(messages),
            "thinking": {"type": "adaptive"},
            "output_config": {"effort": self.effort},
        });
        if tools.as_array().is_some_and(Vec::is_empty) {
            body.as_object_mut().expect("an object").remove("tools");
        }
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
                let bytes = serde_json::to_vec(&body)?;
                crate::sigv4::send(
                    &self.http,
                    reqwest::Method::POST,
                    endpoints::BEDROCK_MESSAGES,
                    "application/json",
                    &[("anthropic-version", ANTHROPIC_VERSION)],
                    bytes,
                    aws,
                    endpoints::BEDROCK_REGION,
                    "bedrock",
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
                bail!("{} is not served through {:?}", self.model.id, self.creds)
            }
        };
        let status = resp.status();
        let text = resp.text().await?;
        if !status.is_success() {
            return Err(ApiError { status, body: crate::sigv4::truncate(&text, 1000).to_string() }.into());
        }
        let v: Value = serde_json::from_str(&text).context("LLM response is not JSON")?;
        let cache_write = v["usage"]["cache_creation_input_tokens"].as_u64().unwrap_or(0);
        Ok(Response {
            content: v["content"].clone(),
            stop_reason: v["stop_reason"].as_str().unwrap_or_default().to_string(),
            usage: Usage {
                input_tokens: v["usage"]["input_tokens"].as_u64().unwrap_or(0) + cache_write,
                output_tokens: v["usage"]["output_tokens"].as_u64().unwrap_or(0),
                cache_read_input_tokens: v["usage"]["cache_read_input_tokens"].as_u64().unwrap_or(0),
                cache_write_input_tokens: cache_write,
            },
        })
    }
}

/// The messages with cache markers on the last two user messages. The provider stores the
/// conversation up to the last one, and finds what the previous turn stored at the one before. The
/// markers are not part of the conversation: moving them does not invalidate thinking blocks.
fn with_cache_markers(messages: &[Message]) -> Value {
    let mut messages = json!(messages);
    let users = messages.as_array_mut().into_iter().flatten().rev().filter(|m| m["role"] == "user");
    for message in users.take(2) {
        if let Some(block) = message["content"].as_array_mut().and_then(|blocks| blocks.last_mut()) {
            block["cache_control"] = json!({"type": "ephemeral"});
        }
    }
    messages
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_refusals_mean_no_access() {
        let answer = |code: u16| {
            let e = ApiError { status: reqwest::StatusCode::from_u16(code).unwrap(), body: String::new() };
            matches!(ModelAccess::after(e.into()), ModelAccess::No(_))
        };
        assert!([400, 401, 403, 404].into_iter().all(answer));
        assert!(![408, 429, 500, 503, 529].into_iter().any(answer));
        assert!(matches!(ModelAccess::after(anyhow::anyhow!("connection reset")), ModelAccess::Unknown(_)));
    }

    #[test]
    fn the_last_two_user_messages_are_cached() {
        let message = |role: &str, content| Message { role: role.into(), content };
        let text = |t: &str| json!({"type": "text", "text": t});
        let results = json!([{"type": "tool_result", "tool_use_id": "1", "content": "x"}, {"type": "tool_result", "tool_use_id": "2", "content": "y"}]);
        let messages = [
            message("user", json!([text("task")])),
            message("assistant", json!([{"type": "thinking", "thinking": "", "signature": "s"}, text("a")])),
            message("user", results),
            message("assistant", json!([text("b")])),
            message("user", json!([text("continue")])),
        ];
        let mut marked = with_cache_markers(&messages);
        let has_marker = |m: usize, b: usize| marked[m]["content"][b]["cache_control"]["type"] == "ephemeral";
        assert!(has_marker(4, 0) && has_marker(2, 1));
        assert_eq!(marked.to_string().matches("cache_control").count(), 2);
        // Nothing else changes.
        for (m, b) in [(4, 0), (2, 1)] {
            marked[m]["content"][b].as_object_mut().unwrap().remove("cache_control");
        }
        assert_eq!(marked, json!(messages));
        assert_eq!(with_cache_markers(&messages[..1]).to_string().matches("cache_control").count(), 1);
    }

    #[test]
    fn cache_reads_and_writes_have_their_own_price() {
        let m = 1_000_000;
        let usage = Usage { input_tokens: 2 * m, output_tokens: m, cache_read_input_tokens: m, cache_write_input_tokens: m };
        let opus = crate::policy::model("claude-opus-5-6").unwrap();
        assert!((usage.usd(opus) - (4.0 + 5.0 + 20.0 + 0.2)).abs() < 1e-9);
        let old: Usage = serde_json::from_value(json!({"input_tokens": 1, "output_tokens": 2, "cache_read_input_tokens": 3})).unwrap();
        assert_eq!(old.cache_write_input_tokens, 0, "transcripts and jobs from before this was counted");
    }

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
        let mismatch = LlmAccess { model: "claude-opus-5-6".into(), creds: LlmCredentials::Openai { api_key: "k".into() } };
        assert!(LlmClient::new(http, mismatch).is_err());
    }
}
