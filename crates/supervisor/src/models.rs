//! Which model a job uses: the best of the operator's models that the funder's account can use.
//!
//! A grant names only a provider, so that the operator can move to better models without breaking
//! grants. But some accounts need a step of their funder for each new model (a subscription, accepted
//! terms, data retention). So each job first tries the best model with a tiny request, and falls back
//! to the next one if the provider refuses it.

use std::future::Future;
use std::time::Duration;

use anyhow::{Context, Result};
use ellmender_core::gcp::SCOPE_CLOUD_PLATFORM;
use ellmender_core::llm::{LlmAccess, LlmClient, LlmCredentials, ModelAccess};
use ellmender_core::policy::{Model, Provider, SecretPayload};

use crate::federation::{self, OnBehalf};
use crate::state::AppState;

const GUIDE: &str = "https://github.com/ellmender/ellmender/blob/master/docs/FUNDER_GUIDE.md#enable-each-new-model";
const CHECK_TIMEOUT: Duration = Duration::from_secs(45);

pub struct Choice {
    pub model: &'static Model,
    /// Better models that the account cannot use.
    pub unavailable: Vec<&'static Model>,
}

/// The account can use none of the operator's models.
#[derive(Debug, thiserror::Error)]
#[error("its {provider} account cannot use {models}: the provider answered {status} ([what to do]({GUIDE}))")]
pub struct NoModel {
    provider: Provider,
    models: String,
    /// To the last request.
    status: reqwest::StatusCode,
}

/// The credentials for the grant's provider, and when they expire if that can happen during a job.
pub async fn credentials(state: &AppState, who: OnBehalf<'_>, s: &SecretPayload) -> Result<(LlmCredentials, Option<i64>)> {
    Ok(match s.llm {
        Provider::AnthropicApi => (LlmCredentials::Anthropic { api_key: s.anthropic_api_key.clone().context("key")? }, None),
        Provider::OpenaiApi => (LlmCredentials::Openai { api_key: s.openai_api_key.clone().context("key")? }, None),
        Provider::AnthropicBedrock | Provider::OpenaiBedrock => {
            // A session can be limited to what the worker needs; a key is handed over as it is.
            let limit = ellmender_core::federation::bedrock_only();
            let (aws, expires_at) = federation::aws_credentials(state, who, s, Some(&limit)).await?.context("aws")?;
            (LlmCredentials::Bedrock { aws }, expires_at)
        }
        Provider::AnthropicVertex => {
            let token = federation::gcp_token(state, who, s, SCOPE_CLOUD_PLATFORM).await?.context("gcp token")?;
            (LlmCredentials::vertex_from(&token), Some(token.expires_at))
        }
        Provider::OpenaiChatgpt => {
            let auth = s.codex_auth.as_ref().context("codex_auth")?;
            (LlmCredentials::Chatgpt { codex_auth: ellmender_core::chatgpt::for_worker(auth, time::OffsetDateTime::now_utc())? }, None)
        }
    })
}

/// Choose the model for a job of this grant. [`NoModel`] if there is none; other errors may pass.
pub async fn choose(state: &AppState, who: OnBehalf<'_>, secret: &SecretPayload) -> Result<Choice> {
    let models = state.cfg.llm.models_of(secret.llm);
    // Only Codex CLI uses ChatGPT logins, and only on the worker.
    if secret.llm == Provider::OpenaiChatgpt || state.cfg.insecure_dev_mode {
        let model = models.into_iter().next().context("no model")?;
        return Ok(Choice { model, unavailable: vec![] });
    }
    let (creds, _) = credentials(state, who, secret).await?;
    first_usable(secret.llm, &models, |model| {
        let access = LlmAccess { model: model.id.into(), creds: creds.clone() };
        async move {
            let client = LlmClient::new(state.http.clone(), access)?;
            Ok(match tokio::time::timeout(CHECK_TIMEOUT, client.check_access()).await {
                Ok(access) => access,
                Err(e) => ModelAccess::Unknown(e.into()),
            })
        }
    })
    .await
}

async fn first_usable<F: Future<Output = Result<ModelAccess>>>(
    provider: Provider,
    models: &[&'static Model],
    check: impl Fn(&'static Model) -> F,
) -> Result<Choice> {
    let mut unavailable = Vec::new();
    let mut status = None;
    for &model in models {
        match check(model).await? {
            ModelAccess::Yes => return Ok(Choice { model, unavailable }),
            // Trouble that will pass is no reason to use another model.
            ModelAccess::Unknown(e) => {
                tracing::warn!("could not check access to {} through {provider}: {e:#}", model.id);
                return Ok(Choice { model, unavailable });
            }
            // The body can contain names from the funder's account, so it is only logged.
            ModelAccess::No(e) => {
                tracing::info!("no access to {} through {provider}: {e}", model.id);
                status = Some(e.status);
                unavailable.push(model);
            }
        }
    }
    let status = status.context("no model")?;
    Err(NoModel { provider, models: ids(&unavailable), status }.into())
}

fn ids(models: &[&Model]) -> String {
    models.iter().map(|m| m.id).collect::<Vec<_>>().join(" or ")
}

impl Choice {
    /// What to tell people if the job does not use the best model.
    pub fn note(&self, provider: Provider) -> Option<String> {
        (!self.unavailable.is_empty()).then(|| {
            format!(
                "The {provider} account of this grant cannot use {} yet, so I use {} ([how its funder can change that]({GUIDE})).",
                ids(&self.unavailable),
                self.model.id
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ellmender_core::llm::ApiError;
    use ellmender_core::policy::model;

    #[tokio::test]
    async fn jobs_fall_back_only_without_access() {
        let models = [model("claude-opus-5-6").unwrap(), model("claude-opus-5-5").unwrap()];
        let choose = |answers: [fn() -> ModelAccess; 2]| async move {
            first_usable(Provider::AnthropicBedrock, &models, |m| async move { Ok(answers[usize::from(m.id != "claude-opus-5-6")]()) }).await
        };
        fn denied() -> ModelAccess {
            ModelAccess::No(ApiError { status: reqwest::StatusCode::FORBIDDEN, body: "arn:aws:iam::1:role/private".into() })
        }
        fn yes() -> ModelAccess {
            ModelAccess::Yes
        }
        fn unknown() -> ModelAccess {
            ModelAccess::Unknown(anyhow::anyhow!("429"))
        }
        let best = choose([yes, yes]).await.unwrap();
        assert_eq!((best.model.id, best.note(Provider::AnthropicBedrock)), ("claude-opus-5-6", None));
        let busy = choose([unknown, yes]).await.unwrap();
        assert_eq!(busy.model.id, "claude-opus-5-6", "a rate limit is no reason to use another model");
        let older = choose([denied, yes]).await.unwrap();
        assert_eq!(older.model.id, "claude-opus-5-5");
        let note = older.note(Provider::AnthropicBedrock).unwrap();
        assert!(note.starts_with("The anthropic-bedrock account of this grant cannot use claude-opus-5-6 yet, so I use claude-opus-5-5"), "{note}");
        let e = choose([denied, denied]).await.err().unwrap();
        assert!(e.is::<NoModel>());
        let e = e.to_string();
        assert!(e.starts_with("its anthropic-bedrock account cannot use claude-opus-5-6 or claude-opus-5-5: the provider answered 403 Forbidden ("), "{e}");
        assert!(!e.contains("arn:"), "it is posted publicly");
    }
}
