//! The supervisor's identity towards funders' clouds, and the one place where a grant's access,
//! whether keys or a trust relationship (`ellmender_core::federation`), becomes credentials.
//!
//! The identity is one that nothing else uses, so that funders trust a single, stable name:
//! * on Google Cloud, a service account; its Google-signed ID tokens are accepted by AWS and by
//!   workload identity pools;
//! * on AWS, a role. AWS funders trust the role itself, because AWS does not exchange its own
//!   tokens within a partition; Google Cloud funders trust the tokens AWS signs for it.

use std::sync::Arc;

use anyhow::{Context, Result};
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
            // AWS can check only the numeric id of a Google identity, Google Cloud also its name.
            Self::Google { service_account, subject, .. } => json!({
                "aws": {"google_subject": subject, "google_email": service_account},
                "gcp": {"issuer": "https://accounts.google.com", "claim": "email", "identity": service_account},
            }),
            Self::Aws { role_arn, issuer } => json!({
                "aws": {"role_arn": role_arn},
                "gcp": issuer.as_ref().map(|issuer| json!({"issuer": issuer, "claim": "sub", "identity": role_arn})),
            }),
        }
    }
}

/// On whose behalf a grant's access is used.
#[derive(Clone, Copy)]
pub struct OnBehalf<'a> {
    /// GitHub id of the user who submitted the grant, from their sign-in.
    pub funder_id: Option<u64>,
    /// The grant's first beneficiary. Older grants, for which it matters, have only one.
    pub beneficiary: &'a str,
}

/// The binding that the funder's trust policy must require. Always computed here, never taken from
/// the grant.
async fn binding(state: &AppState, who: OnBehalf<'_>, secret: &SecretPayload) -> Result<String> {
    if let Some(funder_secret) = &secret.funder_secret {
        return Ok(core::binding_v1(state.gh().await?.user_id(who.beneficiary).await?, funder_secret));
    }
    Ok(core::binding(who.funder_id.context("it is not known who submitted the grant")?))
}

/// The grant's AWS credentials, and when they expire if they were made for this call. `policy`
/// limits those further.
pub async fn aws_credentials(
    state: &AppState,
    who: OnBehalf<'_>,
    secret: &SecretPayload,
    policy: Option<&Value>,
) -> Result<Option<(AwsCredentials, Option<i64>)>> {
    let Some(role) = &secret.aws_role else { return Ok(secret.aws.clone().map(|c| (c, None))) };
    let binding = binding(state, who, secret).await?;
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
pub async fn gcp_token(state: &AppState, who: OnBehalf<'_>, secret: &SecretPayload, scope: &str) -> Result<Option<GcpToken>> {
    let Some(credentials) = &secret.gcp else { return Ok(None) };
    let Some(to) = &credentials.federation else { return gcp::access_token(&state.http, credentials).await.map(Some) };
    let binding = binding(state, who, secret).await?;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_funders_trust() {
        assert_eq!(Federation::None.describe(), json!({"aws": null, "gcp": null}));
        let aws = |issuer: Option<&str>| Federation::Aws { role_arn: "arn:aws:iam::1:role/f".into(), issuer: issuer.map(Into::into) }.describe();
        assert_eq!(aws(None)["gcp"], Value::Null, "without an issuer there are no tokens for Google Cloud");
        assert_eq!(aws(Some("https://x.example"))["gcp"], json!({"issuer": "https://x.example", "claim": "sub", "identity": "arn:aws:iam::1:role/f"}));
    }
}
