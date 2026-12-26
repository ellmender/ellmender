//! The supervisor's identity towards funders' clouds, and the one place where a grant's access,
//! whether keys or a trust relationship (`ellmender_core::federation`), becomes credentials.
//!
//! The identity is one that nothing else uses, so that funders trust a single, stable name:
//! * on Google Cloud, a service account; its Google-signed ID tokens are accepted by AWS and by
//!   workload identity pools;
//! * on AWS, a role. AWS funders trust the role itself, because AWS does not exchange its own
//!   tokens within a partition; Google Cloud funders trust the tokens AWS signs for it.

use std::sync::Arc;

use anyhow::{ensure, Context, Result};
use axum::extract::{Path as UrlPath, State};
use axum::http::StatusCode;
use axum::Json;
use ellmender_core::envelope::valid_login;
use ellmender_core::federation as core;
use ellmender_core::gcp::{self, GcpToken};
use ellmender_core::policy::{AwsCredentials, SecretPayload};
use serde_json::{json, Value};

use crate::google::Google;
use crate::state::AppState;

pub enum Federation {
    /// Not configured: funders can only use keys.
    None,
    Google {
        google: Arc<Google>,
        /// Email of the service account.
        service_account: String,
        /// Its unique numeric id, the `sub` of its tokens.
        subject: String,
    },
    Aws {
        role_arn: String,
        /// The AWS account's token issuer, if outbound identity federation is enabled.
        issuer: Option<String>,
    },
}

/// `Some` if the variable is set and not empty.
fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

impl Federation {
    pub fn google_from_env(google: Arc<Google>) -> Result<Self> {
        let Some(service_account) = env("ELLMENDER_FEDERATION_SERVICE_ACCOUNT") else { return Ok(Self::None) };
        let subject = env("ELLMENDER_FEDERATION_SUBJECT").context("ELLMENDER_FEDERATION_SUBJECT is not set")?;
        Ok(Self::Google { google, service_account, subject })
    }

    pub fn aws_from_env() -> Self {
        match env("ELLMENDER_FEDERATION_ROLE") {
            Some(role_arn) => Self::Aws { role_arn, issuer: env("ELLMENDER_FEDERATION_ISSUER") },
            None => Self::None,
        }
    }

    /// What funders have to trust, for the funding page. `null` for a cloud: keys only.
    pub fn describe(&self) -> Value {
        match self {
            Self::None => json!({"aws": null, "gcp": null}),
            Self::Google { subject, .. } => {
                let issuer = "https://accounts.google.com";
                json!({"aws": {"google_subject": subject}, "gcp": {"issuer": issuer, "subject": subject}})
            }
            Self::Aws { role_arn, issuer } => json!({
                "aws": {"role_arn": role_arn},
                "gcp": issuer.as_ref().map(|issuer| json!({"issuer": issuer, "subject": role_arn})),
            }),
        }
    }
}

/// The binding that the funder's trust policy must require. Always computed here: from the
/// beneficiary the grant names and the secret in it, never taken from the grant.
async fn binding(state: &AppState, beneficiary: &str, secret: &SecretPayload) -> Result<String> {
    let id = state.gh().await?.user_id(beneficiary).await?;
    Ok(core::binding(id, secret.funder_secret.as_deref().context("the grant has no funder secret")?))
}

/// The grant's AWS credentials, and when they expire if they were made for this call. `policy`
/// limits those further.
pub async fn aws_credentials(
    state: &AppState,
    beneficiary: &str,
    secret: &SecretPayload,
    policy: Option<&Value>,
) -> Result<Option<(AwsCredentials, Option<i64>)>> {
    let Some(role) = &secret.aws_role else { return Ok(secret.aws.clone().map(|c| (c, None))) };
    let binding = binding(state, beneficiary, secret).await?;
    let (creds, expires_at) = match &state.federation {
        Federation::None => anyhow::bail!("this supervisor cannot assume roles; use an access key"),
        Federation::Google { google, service_account, .. } => {
            let token = core::google_id_token(&state.http, &google.token().await?, service_account, &binding).await?;
            core::assume_role_with_web_identity(&state.http, role, &token, policy).await?
        }
        Federation::Aws { role_arn, .. } => {
            let own = own_role(state, role_arn).await?;
            core::assume_role(&state.http, &own, &role.role_arn, &role.region, Some(&binding), policy).await?
        }
    };
    Ok(Some((creds, Some(expires_at))))
}

/// An access token for the grant's Google Cloud project. `scope` is ignored for uploaded keys:
/// their tokens always have `cloud-platform`.
pub async fn gcp_token(state: &AppState, beneficiary: &str, secret: &SecretPayload, scope: &str) -> Result<Option<GcpToken>> {
    let Some(credentials) = &secret.gcp else { return Ok(None) };
    let Some(to) = &credentials.federation else { return gcp::access_token(&state.http, credentials).await.map(Some) };
    let binding = binding(state, beneficiary, secret).await?;
    let token = match &state.federation {
        Federation::Google { google, service_account, .. } => {
            core::google_id_token(&state.http, &google.token().await?, service_account, &binding).await?
        }
        Federation::Aws { role_arn, issuer: Some(_) } => {
            let own = own_role(state, role_arn).await?;
            core::aws_web_identity_token(&state.http, &own, &binding).await?
        }
        _ => anyhow::bail!("this supervisor cannot use workload identity pools; use a service account key"),
    };
    core::gcp_access_token(&state.http, to, &token, scope).await.map(Some)
}

/// A session of the supervisor's own federation role.
async fn own_role(state: &AppState, role_arn: &str) -> Result<AwsCredentials> {
    let function = crate::aws::env_credentials()?;
    let (creds, _) = core::assume_role(&state.http, &function, role_arn, &function.region, None, None).await?;
    Ok(creds)
}

/// `GET /v1/users/{login}`: the numeric id of a GitHub user, which the funding page needs to show
/// the funder what to trust. The page itself may only talk to the supervisor.
pub async fn user(
    State(state): State<Arc<AppState>>,
    axum::Extension(crate::grants::ClientIp(ip)): axum::Extension<crate::grants::ClientIp>,
    UrlPath(login): UrlPath<String>,
) -> Result<Json<Value>, (StatusCode, String)> {
    let failed = |e: anyhow::Error| {
        tracing::info!("user lookup: {e:#}");
        (StatusCode::BAD_GATEWAY, "could not look up that GitHub user".to_string())
    };
    if !valid_login(&login) {
        return Err((StatusCode::BAD_REQUEST, "not a GitHub login".into()));
    }
    if crate::grants::rate_limited(&state, "user", &ip).await.map_err(failed)? {
        return Err((StatusCode::TOO_MANY_REQUESTS, "too many lookups; try again later".into()));
    }
    let lookup = async {
        ensure!(!matches!(state.federation, Federation::None), "federation is not configured");
        state.gh().await?.user_id(&login).await
    };
    Ok(Json(json!({"id": lookup.await.map_err(failed)?})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_funders_trust() {
        assert_eq!(Federation::None.describe(), json!({"aws": null, "gcp": null}));
        let aws = |issuer: Option<&str>| Federation::Aws { role_arn: "arn:aws:iam::1:role/f".into(), issuer: issuer.map(Into::into) }.describe();
        assert_eq!(aws(None)["gcp"], Value::Null, "without an issuer there are no tokens for Google Cloud");
        assert_eq!(aws(Some("https://x.example"))["gcp"], json!({"issuer": "https://x.example", "subject": "arn:aws:iam::1:role/f"}));
    }
}
