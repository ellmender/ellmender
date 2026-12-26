//! "Sign in with GitHub" for funders: `POST /v1/session`.
//!
//! A grant belongs to the GitHub user who submitted it, so that they can end it without having kept
//! anything. There are no accounts: a grant holds its funder's numeric id, and nothing else about
//! people who sign in is stored. The session is a token that only the supervisor can make, kept by
//! the browser tab.
//!
//! The funding page sends the user to GitHub and gets back a code. GitHub exchanges it only for
//! the OAuth app's secret, and not for browsers (no CORS), so the supervisor does that, learns who
//! the user is and has GitHub delete the token. The OAuth app is not the organization's GitHub App and asks
//! for no permissions.

use std::sync::Arc;

use anyhow::{bail, ensure, Context, Result};
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use ellmender_core::now_unix;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::grants::{bearer, rate_limited_by_ip, ApiResult, ClientIp};
use crate::state::AppState;
use crate::store::StateCipher;

/// Long enough to set up a cloud account while the form is open.
const SESSION_SECS: i64 = 8 * 3600;

/// The OAuth app.
pub struct SignIn {
    client_id: String,
    client_secret: String,
    /// `https://github.com` and `https://api.github.com`, except in tests.
    web: String,
    api: String,
}

/// Who a request comes from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Session {
    /// Unlike the login, it never passes to somebody else.
    pub id: u64,
    pub login: String,
    pub expires_at: i64,
}

impl Session {
    fn seal(&self, cipher: &StateCipher) -> Result<String> {
        cipher.seal("session", "", &serde_json::to_vec(self)?)
    }

    fn open(cipher: &StateCipher, token: &str) -> Option<Self> {
        let session: Self = serde_json::from_slice(&cipher.open("session", "", token).ok()?).ok()?;
        (session.expires_at > now_unix()).then_some(session)
    }

    /// The session of a request, if it has a valid one.
    pub fn of(state: &AppState, headers: &HeaderMap) -> Option<Self> {
        Self::open(&state.cipher, bearer(headers))
    }

    pub fn require(state: &AppState, headers: &HeaderMap) -> Result<Self, (StatusCode, String)> {
        Self::of(state, headers).ok_or_else(|| (StatusCode::UNAUTHORIZED, "sign in with GitHub first".into()))
    }
}

impl SignIn {
    /// `None` if neither is configured.
    pub fn new(client_id: Option<&str>, client_secret: Option<String>) -> Result<Option<Self>> {
        match (client_id, client_secret) {
            (Some(id), Some(secret)) => Ok(Some(Self {
                client_id: id.into(),
                client_secret: secret,
                web: "https://github.com".into(),
                api: "https://api.github.com".into(),
            })),
            (None, None) => Ok(None),
            _ => bail!("sign-in needs both github_oauth_client_id and the OAuth client secret"),
        }
    }

    /// What the funding page needs to send the user to GitHub.
    pub fn describe(&self, redirect_uri: &str) -> Value {
        json!({"client_id": self.client_id, "redirect_uri": redirect_uri})
    }

    /// Who authorized `code`.
    async fn user(&self, http: &reqwest::Client, code: &str, verifier: &str, redirect_uri: &str) -> Result<(u64, String)> {
        let answer: Value = http
            .post(format!("{}/login/oauth/access_token", self.web))
            .header("accept", "application/json")
            .form(&[
                ("client_id", self.client_id.as_str()),
                ("client_secret", &self.client_secret),
                ("code", code),
                ("redirect_uri", redirect_uri),
                ("code_verifier", verifier),
            ])
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        // GitHub reports a bad code with status 200.
        let Some(token) = answer["access_token"].as_str() else {
            bail!("GitHub refused the code: {}", answer["error"].as_str().unwrap_or("no access token"));
        };
        let user = self.identify(http, token).await;
        if let Err(e) = self.forget(http, token).await {
            tracing::warn!("deleting a sign-in token: {e:#}");
        }
        user
    }

    async fn identify(&self, http: &reqwest::Client, token: &str) -> Result<(u64, String)> {
        let user: Value = http.get(format!("{}/user", self.api)).bearer_auth(token).send().await?.error_for_status()?.json().await?;
        Ok((user["id"].as_u64().context("GitHub user has no id")?, user["login"].as_str().context("GitHub user has no login")?.into()))
    }

    /// Delete the token. The user's authorization of the OAuth app stays, so that GitHub does not
    /// ask again at the next sign-in.
    async fn forget(&self, http: &reqwest::Client, token: &str) -> Result<()> {
        let url = format!("{}/applications/{}/token", self.api, self.client_id);
        let body = json!({"access_token": token});
        http.delete(url).basic_auth(&self.client_id, Some(&self.client_secret)).json(&body).send().await?.error_for_status()?;
        Ok(())
    }
}

#[derive(Deserialize)]
pub struct SessionRequest {
    code: String,
    /// PKCE: shows that the code was requested by the same browser tab.
    code_verifier: String,
}

#[derive(Debug, Serialize)]
pub struct SessionResponse {
    token: String,
    /// For the setup that the page shows: funders' clouds trust this id (`federation::binding`).
    id: u64,
    login: String,
    expires_at: i64,
}

pub async fn create(
    State(state): State<Arc<AppState>>,
    axum::Extension(ClientIp(ip)): axum::Extension<ClientIp>,
    Json(req): Json<SessionRequest>,
) -> ApiResult<SessionResponse> {
    let unavailable = |e: anyhow::Error| {
        tracing::warn!("sign-in: {e:#}");
        (StatusCode::SERVICE_UNAVAILABLE, "temporarily unavailable".to_string())
    };
    let Some(sign_in) = &state.sign_in else {
        return Err((StatusCode::NOT_FOUND, "this supervisor has no sign-in".into()));
    };
    // No global limit: it would let anyone keep funders from revoking their grants.
    if rate_limited_by_ip(&state, "session", &ip).await.map_err(unavailable)? {
        return Err((StatusCode::TOO_MANY_REQUESTS, "too many sign-ins; try again later".into()));
    }
    let signed_in = async {
        ensure!(!req.code.is_empty() && !req.code_verifier.is_empty(), "code and code_verifier are required");
        let (id, login) = sign_in.user(&state.http, &req.code, &req.code_verifier, &state.cfg.funding_page).await?;
        let session = Session { id, login, expires_at: now_unix() + SESSION_SECS };
        Ok(SessionResponse { token: session.seal(&state.cipher)?, id, login: session.login, expires_at: session.expires_at })
    };
    signed_in.await.map(Json).map_err(|e: anyhow::Error| {
        tracing::info!("sign-in failed: {e:#}");
        (StatusCode::BAD_GATEWAY, "signing in with GitHub failed; try again".into())
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Request headers of somebody who is signed in.
    pub(crate) fn signed_in(state: &AppState, id: u64) -> HeaderMap {
        let session = Session { id, login: "someone".into(), expires_at: now_unix() + 60 };
        let mut headers = HeaderMap::new();
        headers.insert("authorization", format!("Bearer {}", session.seal(&state.cipher).unwrap()).parse().unwrap());
        headers
    }

    #[test]
    fn sessions_expire_and_cannot_be_forged() {
        let cipher = StateCipher::new([1; 32]);
        let session = Session { id: 7, login: "alice".into(), expires_at: now_unix() + 60 };
        let token = session.seal(&cipher).unwrap();
        assert_eq!(Session::open(&cipher, &token), Some(session.clone()));
        assert_eq!(Session::open(&StateCipher::new([2; 32]), &token), None);
        assert_eq!(Session::open(&cipher, ""), None);
        let old = Session { expires_at: now_unix() - 1, ..session };
        assert_eq!(Session::open(&cipher, &old.seal(&cipher).unwrap()), None);
        // Nothing else that the supervisor encrypts is a session.
        let other = cipher.seal("job", "", &serde_json::to_vec(&json!({"id": 7, "login": "alice", "expires_at": i64::MAX})).unwrap()).unwrap();
        assert_eq!(Session::open(&cipher, &other), None);
    }

    #[test]
    fn half_a_configuration_is_refused() {
        assert!(SignIn::new(None, None).unwrap().is_none());
        assert!(SignIn::new(Some("id"), Some("secret".into())).unwrap().is_some());
        assert!(SignIn::new(Some("id"), None).is_err());
        assert!(SignIn::new(None, Some("secret".into())).is_err());
    }

    #[tokio::test]
    async fn a_code_becomes_a_session_and_the_token_is_deleted() {
        use axum::routing::{delete, get, post};
        let deleted = Arc::new(Mutex::new(Vec::<Value>::new()));
        let seen = deleted.clone();
        let github = axum::Router::new()
            .route("/login/oauth/access_token", post(|body: String| async move {
                let form: std::collections::HashMap<_, _> = url::form_urlencoded::parse(body.as_bytes()).into_owned().collect();
                assert_eq!((form["client_id"].as_str(), form["client_secret"].as_str()), ("id", "secret"));
                assert_eq!(form["redirect_uri"], "https://ellmender-supervisor.github.io/");
                Json(if form["code"] == "good" && form["code_verifier"] == "v" { json!({"access_token": "gho_x", "scope": ""}) } else { json!({"error": "bad_verification_code"}) })
            }))
            .route("/user", get(|headers: HeaderMap| async move {
                assert_eq!(headers["authorization"], "Bearer gho_x");
                Json(json!({"id": 583231, "login": "octocat"}))
            }))
            .route("/applications/id/token", delete(move |headers: HeaderMap, Json(body): Json<Value>| async move {
                assert!(headers["authorization"].to_str().unwrap().starts_with("Basic "));
                seen.lock().unwrap().push(body);
                StatusCode::NO_CONTENT
            }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, github).await.unwrap() });

        let path = std::env::temp_dir().join(format!("ellmender-signin-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut state = crate::jobs::store_tests::test_state(path.clone());
        Arc::get_mut(&mut state).unwrap().sign_in = Some(SignIn { client_id: "id".into(), client_secret: "secret".into(), web: base.clone(), api: base });
        let ask = |code: &str, verifier: &str, ip: &str| {
            create(State(state.clone()), axum::Extension(ClientIp(ip.into())), Json(SessionRequest { code: code.into(), code_verifier: verifier.into() }))
        };
        assert_eq!(ask("bad", "v", "a").await.unwrap_err().0, StatusCode::BAD_GATEWAY);
        assert_eq!(ask("good", "other", "a").await.unwrap_err().0, StatusCode::BAD_GATEWAY);
        assert!(deleted.lock().unwrap().is_empty());
        let Json(r) = ask("good", "v", "a").await.unwrap();
        assert_eq!(r.login, "octocat");
        assert_eq!(Session::open(&state.cipher, &r.token).unwrap().id, 583231);
        assert_eq!(*deleted.lock().unwrap(), [json!({"access_token": "gho_x"})]);
        // One client cannot use up the sign-ins of another.
        for _ in 0..10 {
            let _ = ask("bad", "v", "a").await;
        }
        assert_eq!(ask("good", "v", "a").await.unwrap_err().0, StatusCode::TOO_MANY_REQUESTS);
        assert!(ask("good", "v", "b").await.is_ok());
        let _ = std::fs::remove_file(&path);
    }
}
