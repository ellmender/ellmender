//! ChatGPT subscription logins, as stored by Codex CLI in `~/.codex/auth.json`.
//!
//! A funder can pay for inference with their ChatGPT plan by uploading that file. The
//! supervisor never runs Codex: it only checks the login's shape, verifies the access token's
//! signature to learn the ChatGPT account it belongs to (published like every other funding
//! identity), and hands the file to the attested worker, where Codex CLI uses it.
//!
//! The worker never refreshes the login. OpenAI rotates refresh tokens, so a refresh inside the
//! worker would sign the funder's own Codex out. A grant therefore cannot outlive the access
//! token it was submitted with (about ten days); the funder submits a new grant after that.

use anyhow::{bail, ensure, Context, Result};
use serde::Deserialize;
use serde_json::Value;

use crate::identity::ProviderIdentity;

pub const ISSUER: &str = "https://auth.openai.com";
pub const JWKS_URL: &str = "https://auth.openai.com/.well-known/jwks.json";
/// Audience of the access tokens Codex uses for model requests.
pub const ACCESS_TOKEN_AUDIENCE: &str = "https://api.openai.com/v1";
const AUTH_CLAIM: &str = "https://api.openai.com/auth";
/// Upper bound for an uploaded `auth.json` (a real one is about 4 KB).
pub const MAX_AUTH_JSON: usize = 32 * 1024;

/// The fields of `auth.json` the supervisor relies on. The worker passes the file on unchanged.
#[derive(Debug, Clone)]
pub struct CodexLogin {
    pub access_token: String,
    pub account_id: String,
    pub plan: Option<String>,
    /// Expiry of the access token (UNIX seconds), read without verifying the signature.
    pub expires_at: i64,
}

/// Check that `auth` is a ChatGPT login written by Codex CLI (not an API key login).
pub fn parse(auth: &Value) -> Result<CodexLogin> {
    ensure!(serde_json::to_vec(auth)?.len() <= MAX_AUTH_JSON, "auth.json is too large");
    ensure!(auth["auth_mode"] == "chatgpt", "auth.json is not a ChatGPT login (auth_mode must be \"chatgpt\")");
    ensure!(
        auth.get("OPENAI_API_KEY").is_none_or(Value::is_null),
        "auth.json contains an API key; use the OpenAI API key option for that"
    );
    let tokens = &auth["tokens"];
    let s = |k: &str| tokens[k].as_str().filter(|v| !v.is_empty()).with_context(|| format!("auth.json lacks tokens.{k}"));
    for k in ["id_token", "refresh_token"] {
        s(k)?;
    }
    let access_token = s("access_token")?.to_owned();
    let claims = unverified_claims(&access_token)?;
    let account_id = claims[AUTH_CLAIM]["chatgpt_account_id"].as_str().context("access token lacks a ChatGPT account id")?;
    ensure!(s("account_id")? == account_id, "auth.json names another account than its access token");
    validate_account_id(account_id)?;
    Ok(CodexLogin {
        access_token,
        account_id: account_id.to_owned(),
        plan: claims[AUTH_CLAIM]["chatgpt_plan_type"].as_str().map(str::to_owned),
        expires_at: claims["exp"].as_i64().context("access token lacks exp")?,
    })
}

fn validate_account_id(id: &str) -> Result<()> {
    ensure!(
        !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'),
        "malformed ChatGPT account id"
    );
    Ok(())
}

fn unverified_claims(jwt: &str) -> Result<Value> {
    let payload = jwt.split('.').nth(1).context("access token is not a JWT")?;
    serde_json::from_slice(&crate::b64::dec(payload)?).context("access token claims are not JSON")
}

#[derive(Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct Jwk {
    kid: Option<String>,
    kty: String,
    n: Option<String>,
    e: Option<String>,
}

/// Verify the access token against OpenAI's published keys and return the ChatGPT account
/// behind it. Fails for an expired login.
pub async fn identity(http: &reqwest::Client, auth: &Value) -> Result<ProviderIdentity> {
    let login = parse(auth)?;
    let jwks: Jwks = http.get(JWKS_URL).send().await?.error_for_status().context("OpenAI signing keys")?.json().await?;
    verify(&login, &jwks)
}

fn verify(login: &CodexLogin, jwks: &Jwks) -> Result<ProviderIdentity> {
    use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
    let header = decode_header(&login.access_token)?;
    ensure!(header.alg == Algorithm::RS256, "unexpected access token algorithm");
    let jwk = jwks
        .keys
        .iter()
        .find(|k| k.kty == "RSA" && k.kid.is_some() && k.kid == header.kid)
        .context("access token is not signed with a current OpenAI key")?;
    let key = DecodingKey::from_rsa_components(jwk.n.as_deref().context("n")?, jwk.e.as_deref().context("e")?)?;
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_issuer(&[ISSUER]);
    validation.set_audience(&[ACCESS_TOKEN_AUDIENCE]);
    let claims = match decode::<Value>(&login.access_token, &key, &validation) {
        Ok(data) => data.claims,
        Err(e) if matches!(e.kind(), jsonwebtoken::errors::ErrorKind::ExpiredSignature) => {
            bail!("the ChatGPT login has expired; run any Codex command to refresh it, then upload auth.json again")
        }
        Err(e) => bail!("invalid ChatGPT access token: {e}"),
    };
    ensure!(claims[AUTH_CLAIM]["chatgpt_account_id"] == login.account_id.as_str(), "access token account mismatch");
    Ok(ProviderIdentity {
        provider: "chatgpt".into(),
        account_id: login.account_id.clone(),
        organization_id: None,
        principal: login.plan.as_ref().map(|p| format!("plan:{p}")),
    })
}

/// Prepare a copy of the login for a worker: Codex refreshes a login whose `last_refresh` is
/// old, and a refresh would rotate the funder's refresh token. Marking it fresh keeps Codex on
/// the access token, which the supervisor checked is valid for the whole job.
pub fn for_worker(auth: &Value, now: time::OffsetDateTime) -> Result<Value> {
    let mut auth = auth.clone();
    auth["last_refresh"] = Value::String(now.format(&time::format_description::well_known::Rfc3339)?);
    Ok(auth)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::pkcs1::EncodeRsaPrivateKey;
    use rsa::traits::PublicKeyParts;
    use serde_json::json;

    fn signed(key: &rsa::RsaPrivateKey, claims: &Value) -> String {
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
        header.kid = Some("k1".into());
        let pem = key.to_pkcs1_pem(rsa::pkcs8::LineEnding::LF).unwrap();
        jsonwebtoken::encode(&header, claims, &jsonwebtoken::EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap()).unwrap()
    }

    fn auth(access: &str) -> Value {
        json!({"auth_mode": "chatgpt", "OPENAI_API_KEY": null, "last_refresh": "2026-01-01T00:00:00Z",
               "tokens": {"id_token": "x.y.z", "access_token": access, "refresh_token": "rt", "account_id": "acc-1"}})
    }

    #[test]
    fn verifies_logins_and_rejects_forgeries() {
        let mut rng = rand::thread_rng();
        let key = rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap();
        let jwk = |k: &rsa::RsaPrivateKey| Jwk {
            kid: Some("k1".into()),
            kty: "RSA".into(),
            n: Some(crate::b64::enc(k.n().to_bytes_be())),
            e: Some(crate::b64::enc(k.e().to_bytes_be())),
        };
        let jwks = Jwks { keys: vec![jwk(&key)] };
        let exp = crate::now_unix() + 3600;
        let claims = json!({"iss": ISSUER, "aud": [ACCESS_TOKEN_AUDIENCE], "exp": exp,
                            AUTH_CLAIM: {"chatgpt_account_id": "acc-1", "chatgpt_plan_type": "plus"}});
        let good = auth(&signed(&key, &claims));
        let login = parse(&good).unwrap();
        assert_eq!(login.expires_at, exp);
        let id = verify(&login, &jwks).unwrap();
        assert_eq!((id.provider.as_str(), id.account_id.as_str()), ("chatgpt", "acc-1"));

        // Signed by someone else.
        let other = rsa::RsaPrivateKey::new(&mut rng, 2048).unwrap();
        assert!(verify(&parse(&auth(&signed(&other, &claims))).unwrap(), &jwks).is_err());
        // Expired.
        let old = json!({"iss": ISSUER, "aud": [ACCESS_TOKEN_AUDIENCE], "exp": 1000, AUTH_CLAIM: {"chatgpt_account_id": "acc-1"}});
        assert!(verify(&parse(&auth(&signed(&key, &old))).unwrap(), &jwks).is_err());
        // API key logins and mismatched accounts.
        let mut api = good.clone();
        api["OPENAI_API_KEY"] = json!("sk-x");
        assert!(parse(&api).is_err());
        let mut mismatch = good.clone();
        mismatch["tokens"]["account_id"] = json!("acc-2");
        assert!(parse(&mismatch).is_err());

        let fresh = for_worker(&good, time::OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()).unwrap();
        assert_eq!(fresh["last_refresh"], "2027-01-15T08:00:00Z");
        assert_eq!(fresh["tokens"], good["tokens"]);
    }
}
