//! Funding grants: `POST /v1/grants`, `GET /v1/grants`, `DELETE /v1/grants/{id}` and their storage.
//!
//! A grant pays for the ellmender's work on every @mention by its beneficiary, until it expires,
//! its budget is used up, or the funder revokes it. Grants are kept in the state store as the
//! envelope the browser produced, i.e. still encrypted to the supervisor key, and deleted when they
//! expire or are revoked. Their non-secret facts (beneficiary, budget, funding identities) are published in
//! the audit repository before they are used. Who submitted a grant (`signin.rs`) is only stored with it.

use std::sync::Arc;

use anyhow::{bail, ensure, Context, Result};
use axum::extract::{Path as UrlPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use ellmender_core::envelope::{self, Budget, Header, SupervisorKey};
use ellmender_core::github::{parse_starting_point, Gh, StartingPoint};
use ellmender_core::identity::FundingIdentity;
use ellmender_core::policy::SecretPayload;
use ellmender_core::live::{self, LiveAccess};
use ellmender_core::{gcp, identity, now_unix};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::federation::{self, OnBehalf};
use crate::signin::Session;
use crate::state::AppState;
use crate::store::{Expect, Store};

const PK: &str = "grant";

pub struct Grant {
    pub header: Header,
    pub secret: SecretPayload,
    pub identity: FundingIdentity,
    pub audit_url: String,
    /// GitHub id of the user who submitted it and may revoke it.
    pub funder_id: Option<u64>,
    pub live: Option<LiveView>,
}

impl Grant {
    pub fn on_behalf(&self) -> OnBehalf<'_> {
        OnBehalf { funder_id: self.funder_id, beneficiary: &self.header.beneficiaries[0] }
    }
}

/// Where a grant's jobs upload their live transcripts, and who may read them.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LiveView {
    /// In the funder's Google Cloud project.
    pub bucket: String,
    /// SHA-256 of the token that the funder's browser keeps. It only allows reading.
    token_hash: String,
}

#[derive(Serialize, Deserialize)]
struct StoredGrant {
    /// Still encrypted to the supervisor key.
    envelope: String,
    #[serde(default)]
    funder_id: Option<u64>,
    identity: FundingIdentity,
    audit_url: String,
    /// Lower-case, for lookups without decrypting every envelope.
    #[serde(alias = "beneficiary", deserialize_with = "envelope::one_or_many")]
    beneficiaries: Vec<String>,
    created_at: i64,
    #[serde(default)]
    live: Option<LiveView>,
}

/// Grants in the state store. Items expire with the grant.
pub struct Grants<'a> {
    pub store: &'a Store,
    pub key: &'a SupervisorKey,
}

impl Grants<'_> {
    fn open(&self, stored: StoredGrant) -> Result<Grant> {
        let o = self.key.open(&stored.envelope)?;
        o.check(now_unix())?;
        Ok(Grant {
            header: o.header,
            secret: o.secret,
            identity: stored.identity,
            audit_url: stored.audit_url,
            funder_id: stored.funder_id,
            live: stored.live,
        })
    }

    /// Store a new grant; fails if the id is already taken.
    pub(crate) async fn insert(&self, envelope: &str, grant: Grant) -> Result<Arc<Grant>> {
        let stored = StoredGrant {
            envelope: envelope.to_string(),
            funder_id: grant.funder_id,
            identity: grant.identity.clone(),
            audit_url: grant.audit_url.clone(),
            beneficiaries: grant.header.beneficiaries.iter().map(|b| b.to_ascii_lowercase()).collect(),
            created_at: grant.header.created_at,
            live: grant.live.clone(),
        };
        let id = &grant.header.grant_id;
        ensure!(
            self.store.put(PK, id, &serde_json::to_string(&stored)?, Expect::Absent, Some(grant.header.expires_at)).await?,
            "this grant was already submitted"
        );
        Ok(Arc::new(grant))
    }

    pub async fn get(&self, id: &str) -> Result<Option<Arc<Grant>>> {
        match self.store.get(PK, id).await? {
            Some(item) => Ok(Some(Arc::new(self.open(serde_json::from_str(&item.value)?)?))),
            None => Ok(None),
        }
    }

    pub async fn remove(&self, id: &str) -> Result<()> {
        self.store.delete(PK, id).await
    }

    /// Unexpired grants for a beneficiary, newest first.
    pub async fn for_beneficiary(&self, login: &str) -> Result<Vec<Arc<Grant>>> {
        let login = login.to_ascii_lowercase();
        self.select(|g| g.beneficiaries.contains(&login)).await
    }

    /// Unexpired grants that this GitHub user submitted, newest first.
    async fn by_funder(&self, id: u64) -> Result<Vec<Arc<Grant>>> {
        self.select(|g| g.funder_id == Some(id)).await
    }

    /// Unreadable grants (e.g. after a key change) are skipped and kept.
    async fn select(&self, wanted: impl Fn(&StoredGrant) -> bool) -> Result<Vec<Arc<Grant>>> {
        let mut out = Vec::new();
        for (id, item) in self.store.query(PK).await? {
            let stored: StoredGrant = match serde_json::from_str(&item.value) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(grant = %id, "unparseable stored grant: {e}");
                    continue;
                }
            };
            if !wanted(&stored) {
                continue;
            }
            match self.open(stored) {
                Ok(g) => out.push(Arc::new(g)),
                Err(e) => tracing::warn!(grant = %id, "skipping stored grant: {e:#}"),
            }
        }
        out.sort_by_key(|g| std::cmp::Reverse(g.header.created_at));
        Ok(out)
    }
}

fn sha256_hex(s: &str) -> String {
    hex::encode(Sha256::digest(s.as_bytes()))
}

fn random_token() -> String {
    let mut token = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut token);
    hex::encode(token)
}

/// The request's bearer token, or "".
pub(crate) fn bearer(headers: &HeaderMap) -> &str {
    headers.get("authorization").and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).unwrap_or_default()
}

/// Whether the request carries the bearer token with this SHA-256 (compared in constant time).
fn has_token(headers: &HeaderMap, hash: &str) -> bool {
    let given = Sha256::digest(bearer(headers).as_bytes());
    let stored = hex::decode(hash).unwrap_or_default();
    given.len() == stored.len() && given.iter().zip(&stored).fold(0u8, |acc, (a, b)| acc | (a ^ b)) == 0
}

#[derive(Deserialize)]
pub struct GrantRequest {
    /// The envelope produced by the funding page (`ellmender1.…`).
    pub envelope: String,
}

#[derive(Serialize)]
pub struct GrantResponse {
    pub grant_id: String,
    pub beneficiaries: Vec<String>,
    /// For the browser to keep: lets it watch the grant's jobs (`live_access`). None if there is
    /// no bucket for their live transcripts.
    pub live_token: Option<String>,
    pub expires_at: i64,
    pub funding_identity: FundingIdentity,
    pub audit_url: String,
    pub started_on: Option<String>,
    /// What a job of this grant would use now, and why if it is not the best model.
    pub model: String,
    pub model_note: Option<String>,
}

pub(crate) type ApiResult<T> = Result<Json<T>, (StatusCode, String)>;

/// The address the request came from, as seen by the platform: the source IP Lambda reports
/// for a function URL request; behind a proxy that appends the address it saw to
/// `X-Forwarded-For` (Cloud Run's front end), the entry `ELLMENDER_TRUSTED_PROXY_HOPS` from the
/// right; otherwise the TCP peer. Never an entry the client could have written itself.
#[derive(Debug, Clone)]
pub struct ClientIp(pub String);

pub async fn client_ip_layer(mut req: axum::extract::Request, next: axum::middleware::Next) -> axum::response::Response {
    let ip = client_ip(req.extensions());
    let ip = trusted_forwarded_for(req.headers(), trusted_proxy_hops()).unwrap_or(ip);
    req.extensions_mut().insert(ClientIp(ip));
    next.run(req).await
}

fn trusted_proxy_hops() -> usize {
    static HOPS: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
    *HOPS.get_or_init(|| std::env::var("ELLMENDER_TRUSTED_PROXY_HOPS").ok().and_then(|v| v.parse().ok()).unwrap_or(0))
}

/// The `hops`-th entry from the right of `X-Forwarded-For` (1: the rightmost); `None` if `hops`
/// is 0 or the header is shorter.
fn trusted_forwarded_for(headers: &axum::http::HeaderMap, hops: usize) -> Option<String> {
    if hops == 0 {
        return None;
    }
    let all: Vec<String> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
        .collect();
    all.len().checked_sub(hops).map(|i| all[i].clone())
}

fn client_ip(ext: &axum::http::Extensions) -> String {
    if let Some(lambda_http::request::RequestContext::ApiGatewayV2(ctx)) = ext.get::<lambda_http::request::RequestContext>() {
        if let Some(ip) = &ctx.http.source_ip {
            return ip.clone();
        }
    }
    if let Some(axum::extract::ConnectInfo(addr)) = ext.get::<axum::extract::ConnectInfo<std::net::SocketAddr>>() {
        return addr.ip().to_string();
    }
    "unknown".into()
}

/// At most `PER_IP` requests of this `kind` per client and `GLOBAL` in total per hour.
pub(crate) async fn rate_limited(state: &AppState, kind: &str, ip: &str) -> Result<bool> {
    const GLOBAL: u64 = 200;
    let mine = rate_limited_by_ip(state, kind, ip).await?;
    Ok(count(state, kind, "all").await? > GLOBAL || mine)
}

/// At most `PER_IP` requests of this `kind` per client and hour.
pub(crate) async fn rate_limited_by_ip(state: &AppState, kind: &str, ip: &str) -> Result<bool> {
    const PER_IP: u64 = 10;
    Ok(count(state, kind, ip).await? > PER_IP)
}

/// Count a request; returns how many there were this hour.
async fn count(state: &AppState, kind: &str, who: &str) -> Result<u64> {
    let hour = now_unix() / 3600;
    state.store.incr("rate", &format!("{kind}#{hour}#{who}"), (hour + 2) * 3600).await
}

pub async fn create(
    State(state): State<Arc<AppState>>,
    axum::Extension(ClientIp(ip)): axum::Extension<ClientIp>,
    headers: HeaderMap,
    Json(req): Json<GrantRequest>,
) -> ApiResult<GrantResponse> {
    let funder = Session::require(&state, &headers)?;
    let limited = rate_limited(&state, "grant", &ip).await.map_err(|e| {
        tracing::warn!("rate limiter: {e:#}");
        (StatusCode::SERVICE_UNAVAILABLE, "temporarily unavailable".to_string())
    })?;
    if limited {
        return Err((StatusCode::TOO_MANY_REQUESTS, "too many grant submissions; try again later".into()));
    }
    accept(&state, &req.envelope, funder.id).await.map(Json).map_err(|e| {
        tracing::info!("grant rejected: {e:#}");
        (StatusCode::BAD_REQUEST, format!("{e:#}"))
    })
}

async fn validate_starting_point(state: &AppState, gh: &Gh, url: &str) -> Result<StartingPoint> {
    let sp = parse_starting_point(url, &state.cfg.org)?;
    let name = sp.repo.split('/').nth(1).unwrap_or_default();
    ensure!(state.cfg.may_start_in(name), "that repository cannot be a starting point");
    let repo = gh.repo(&sp.repo).await.context("starting point repository not found")?;
    ensure!(repo["private"] == false, "the starting point must be in a public repository");
    gh.thread(&sp.repo, &sp.thread).await.context("starting point thread not found")?;
    Ok(sp)
}

/// Waiting longer than this for a convenience is not worth it.
const LIVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// The bucket for live transcripts in the funder's project. Without one (no Google Cloud
/// credentials, or not the permission) the grant works all the same.
async fn live_bucket(state: &AppState, who: OnBehalf<'_>, secret: &SecretPayload) -> Option<String> {
    let credentials = secret.gcp.as_ref()?;
    let bucket = async {
        let token = federation::gcp_token(state, who, secret, gcp::SCOPE_CLOUD_PLATFORM).await?.context("no token")?;
        live::ensure_bucket(&state.http, &token.access_token, &token.project_id, &credentials.zone).await
    };
    match tokio::time::timeout(LIVE_TIMEOUT, bucket).await.context("timeout").and_then(|r| r) {
        Ok(bucket) => Some(bucket),
        Err(e) => {
            tracing::info!("no live transcripts for this grant: {e:#}");
            None
        }
    }
}

/// Access to the live transcripts in `bucket` and nothing else, and when it expires.
pub(crate) async fn live_access(state: &AppState, who: OnBehalf<'_>, secret: &SecretPayload, bucket: &str, access: live::Access) -> Result<(LiveAccess, i64)> {
    let restricted = async {
        let token = federation::gcp_token(state, who, secret, gcp::SCOPE_CLOUD_PLATFORM).await?.context("no Google Cloud credentials")?;
        Ok((live::restrict(&state.http, &token.access_token, bucket, access).await?, token.expires_at))
    };
    tokio::time::timeout(LIVE_TIMEOUT, restricted).await.context("timeout")?
}

async fn accept(state: &Arc<AppState>, envelope: &str, funder_id: u64) -> Result<GrantResponse> {
    let cfg = &state.cfg;
    let opened = state.key.open(envelope.trim())?;
    opened.check(now_unix())?;
    opened.secret.validate(&cfg.llm)?;
    let header = opened.header;
    let secret = opened.secret;
    ensure!(header.budget.max_compute_usd.is_some(), "the budget needs a maximum compute spend in USD: reload the funding page");
    secret.compute_usd_per_hour(&cfg.worker)?; // known for the region
    let who = OnBehalf { funder_id: Some(funder_id), beneficiary: &header.beneficiaries[0] };
    if let (ellmender_core::policy::Provider::OpenaiChatgpt, Some(auth)) = (secret.llm, &secret.codex_auth) {
        // Workers never refresh the login, so every job must end before the access token expires.
        let usable_until = ellmender_core::chatgpt::parse(auth)?.expires_at - cfg.max_job_minutes as i64 * 60;
        ensure!(
            header.expires_at <= usable_until,
            "the uploaded ChatGPT login is usable for jobs until {}: let the grant expire by then",
            time::OffsetDateTime::from_unix_timestamp(usable_until)?.format(&time::format_description::well_known::Rfc3339)?
        );
    }
    if state.grants().get(&header.grant_id).await?.is_some() {
        bail!("this grant was already submitted");
    }
    let gh = state.gh().await?;
    // The public record is permanent, so a revoked or expired grant cannot be submitted again.
    if gh.read_file(&cfg.audit_full(), &format!("grants/{}.md", header.grant_id)).await?.is_some() {
        bail!("this grant was already submitted");
    }
    let start = match &header.starting_point {
        Some(url) => Some(validate_starting_point(state, &gh, url).await?),
        None => None,
    };

    // Who pays: determined before the credentials are used for anything but the check which model the
    // account can use, then published.
    let aws = federation::aws_credentials(state, who, &secret, None).await.context("AWS credentials")?.map(|(c, _)| c);
    let gcp_token = federation::gcp_token(state, who, &secret, gcp::SCOPE_COMPUTE).await.context("GCP credentials")?;
    let choice = crate::models::choose(state, who, &secret).await.context("this grant cannot be used")?;
    let funding = identity::introspect(&state.http, &secret, aws.as_ref(), gcp_token.as_ref(), choice.model.id).await?;

    let record = serde_json::json!({
        "grant_id": header.grant_id,
        "beneficiaries": header.beneficiaries,
        "starting_point": header.starting_point,
        "created_at": header.created_at,
        "expires_at": header.expires_at,
        "budget": header.budget,
        "spot": header.spot,
        "llm_provider": secret.llm,
        "compute_provider": secret.compute,
        "funding_identity": funding,
        "accepted_at": now_unix(),
    });
    let audit_url = crate::audit::write(
        &gh,
        cfg,
        &format!("grants/{}.md", header.grant_id),
        &record_md(cfg, &header, &funding, &serde_json::to_string_pretty(&record)?),
        &format!("grant {}", header.grant_id),
    )
    .await?;

    let provider = secret.llm;
    let live_token = random_token();
    let live = live_bucket(state, who, &secret).await.map(|bucket| LiveView { bucket, token_hash: sha256_hex(&live_token) });
    let live_token = live.is_some().then_some(live_token);
    state
        .grants()
        .insert(
            envelope.trim(),
            Grant {
                header: header.clone(),
                secret,
                identity: funding.clone(),
                audit_url: audit_url.clone(),
                funder_id: Some(funder_id),
                live,
            },
        )
        .await?;
    tracing::info!(grant = %header.grant_id, beneficiaries = ?header.beneficiaries, "grant accepted");

    let started_on = header.starting_point.clone();
    if start.is_some() {
        crate::tasks::dispatch(state, crate::tasks::Task::StartAt { grant_id: header.grant_id.clone() }).await?;
    }
    let model_note = choice.note(provider);
    Ok(GrantResponse {
        model: choice.model.id.into(),
        model_note,
        grant_id: header.grant_id,
        beneficiaries: header.beneficiaries,
        live_token,
        expires_at: header.expires_at,
        funding_identity: funding,
        audit_url,
        started_on,
    })
}

/// How the paragraph of a grant's record starts that is only of use while the grant is active.
const REVOKE_NOTE: &str = "**If you are the funder**, ";

/// The public record of a grant. `json` has all of its facts.
fn record_md(cfg: &crate::config::Config, header: &Header, funding: &FundingIdentity, json: &str) -> String {
    let id = &header.grant_id;
    let compute = match (header.budget.max_compute_usd, header.budget.max_compute_hours) {
        (Some(usd), _) => format!("${usd:.2}"),
        (None, hours) => format!("{} hours", hours.unwrap_or(0.0)),
    };
    let ledger = format!("[ledger]({})", crate::audit::Ledger::url(cfg, id));
    let spending = match cfg.viewer_grant_url(id) {
        Some(url) => format!("[in the viewer]({url}), from the {ledger} (which exists once the grant has paid for a job)"),
        None => format!("in the {ledger}, once the grant has paid for a job"),
    };
    format!(
        "# Grant `{id}`\n\nPays for the ellmender's work on @mentions by {} until it expires, its budget is \
         used up or it is revoked. Those who have several grants can choose this one with `{} grant={}`.\n\n\
         {REVOKE_NOTE}you can [revoke this grant]({}) on the funding page.\n\n\
         - Expires: {}\n- Budget: ${:.2} for the AI model, {compute} for compute\n\
         - Paid from: {} account `{}` (compute), {} account `{}` (AI model)\n\
         - Starting point: {}\n- Jobs and spending: {spending}\n\n```json\n{json}\n```\n",
        header.beneficiaries.iter().map(|b| crate::audit::person(b)).collect::<Vec<_>>().join(", "),
        cfg.mention,
        &id[..12],
        cfg.revoke_url(id),
        crate::audit::utc(header.expires_at),
        header.budget.max_llm_usd,
        funding.compute.provider,
        funding.compute.account_id,
        funding.llm.provider,
        funding.llm.account_id,
        header.starting_point.as_deref().map_or("none".into(), |url| format!("<{}>", url.trim())),
    )
}

/// A grant's record after it was revoked: says so at the top, and no longer how to revoke it.
fn revoked_md(record: &str, at: i64) -> String {
    let (title, rest) = record.split_once("\n\n").unwrap_or((record, ""));
    let rest: Vec<_> = rest.split("\n\n").filter(|p| !p.starts_with(REVOKE_NOTE)).collect();
    format!("{title}\n\n**Revoked** by the funder on {}.\n\n{}", crate::audit::utc(at), rest.join("\n\n"))
}

/// One of the funder's own grants.
#[derive(Debug, Serialize)]
pub struct GrantSummary {
    pub grant_id: String,
    pub beneficiaries: Vec<String>,
    pub created_at: i64,
    pub expires_at: i64,
    pub budget: Budget,
    pub audit_url: String,
}

/// `GET /v1/grants`: the active grants of whoever is signed in.
pub async fn list(State(state): State<Arc<AppState>>, headers: HeaderMap) -> ApiResult<Vec<GrantSummary>> {
    let funder = Session::require(&state, &headers)?;
    let grants = state.grants().by_funder(funder.id).await.map_err(|e| {
        tracing::warn!("listing grants: {e:#}");
        (StatusCode::SERVICE_UNAVAILABLE, "temporarily unavailable".to_string())
    })?;
    Ok(Json(
        grants
            .iter()
            .map(|g| GrantSummary {
                grant_id: g.header.grant_id.clone(),
                beneficiaries: g.header.beneficiaries.clone(),
                created_at: g.header.created_at,
                expires_at: g.header.expires_at,
                budget: g.header.budget.clone(),
                audit_url: g.audit_url.clone(),
            })
            .collect(),
    ))
}

/// Whether the request comes from the grant's funder.
fn may_revoke(state: &AppState, grant: &Grant, headers: &HeaderMap) -> bool {
    grant.funder_id.is_some_and(|id| Session::of(state, headers).is_some_and(|s| s.id == id))
}

#[derive(Serialize)]
pub struct RevokeResponse {
    pub revoked: String,
}

pub async fn revoke(State(state): State<Arc<AppState>>, UrlPath(id): UrlPath<String>, headers: HeaderMap) -> ApiResult<RevokeResponse> {
    let internal = |e: anyhow::Error| (StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}"));
    let grant = state.grants().get(&id).await.map_err(internal)?;
    let Some(grant) = grant else { return Err((StatusCode::NOT_FOUND, "unknown grant".into())) };
    if !may_revoke(&state, &grant, &headers) {
        return Err((StatusCode::FORBIDDEN, "only the funder can revoke this grant: sign in as the GitHub user who submitted it".into()));
    }
    state.grants().remove(&id).await.map_err(internal)?;
    crate::jobs::stop_grant_jobs(&state, &id, "The grant funding this job was revoked.").await;
    if let Ok(gh) = state.gh().await {
        let path = format!("grants/{id}.md");
        if let Ok(Some((text, _))) = gh.read_file(&state.cfg.audit_full(), &path).await {
            let _ = crate::audit::write(&gh, &state.cfg, &path, &revoked_md(&text, now_unix()), &format!("grant {id}: revoked")).await;
        }
    }
    tracing::info!(grant = %id, "grant revoked");
    Ok(Json(RevokeResponse { revoked: id }))
}

#[derive(Serialize)]
pub struct LiveResponse {
    #[serde(flatten)]
    access: LiveAccess,
    expires_at: i64,
}

/// `POST /v1/grants/{id}/live`: lets the browser that submitted a grant read the live transcripts
/// of its jobs, directly from the funder's bucket.
pub async fn live(State(state): State<Arc<AppState>>, UrlPath(id): UrlPath<String>, headers: HeaderMap) -> ApiResult<LiveResponse> {
    let unavailable = |e: anyhow::Error| {
        tracing::warn!(grant = %id, "live transcripts: {e:#}");
        (StatusCode::BAD_GATEWAY, "the live transcripts are not available right now".to_string())
    };
    let grant = state.grants().get(&id).await.map_err(unavailable)?;
    let Some(grant) = grant else { return Err((StatusCode::NOT_FOUND, "this grant has ended".into())) };
    let Some(view) = grant.live.as_ref().filter(|l| has_token(&headers, &l.token_hash)) else {
        return Err((StatusCode::FORBIDDEN, "no access to this grant's live transcripts".into()));
    };
    let (access, expires_at) = live_access(&state, grant.on_behalf(), &grant.secret, &view.bucket, live::Access::Read).await.map_err(unavailable)?;
    Ok(Json(LiveResponse { access, expires_at }))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use ellmender_core::identity::ProviderIdentity;
    use ellmender_core::policy::{AwsCredentials, ComputeChoice, Provider};

    #[test]
    fn client_ip_comes_from_the_platform_not_headers() {
        let mut ext = axum::http::Extensions::new();
        assert_eq!(client_ip(&ext), "unknown");
        ext.insert(axum::extract::ConnectInfo(std::net::SocketAddr::from(([198, 51, 100, 1], 4711))));
        assert_eq!(client_ip(&ext), "198.51.100.1");
        let mut ctx = lambda_http::aws_lambda_events::apigw::ApiGatewayV2httpRequestContext::default();
        ctx.http.source_ip = Some("203.0.113.7".into());
        ext.insert(lambda_http::request::RequestContext::ApiGatewayV2(ctx));
        assert_eq!(client_ip(&ext), "203.0.113.7");
    }

    #[test]
    fn forwarded_for_is_read_from_the_right() {
        let mut h = axum::http::HeaderMap::new();
        h.insert("x-forwarded-for", "6.6.6.6, 198.51.100.9".parse().unwrap());
        assert_eq!(trusted_forwarded_for(&h, 0), None);
        assert_eq!(trusted_forwarded_for(&h, 1).as_deref(), Some("198.51.100.9"), "the spoofed entry is ignored");
        assert_eq!(trusted_forwarded_for(&h, 2).as_deref(), Some("6.6.6.6"));
        assert_eq!(trusted_forwarded_for(&h, 3), None);
    }

    pub(crate) fn envelope_for(key: &SupervisorKey, beneficiary: &str, grant_id: &str, created_at: i64, expires_at: i64) -> String {
        let header = Header {
            v: 1,
            kid: String::new(),
            epk: String::new(),
            beneficiaries: vec![beneficiary.into(), "Carol".into()],
            starting_point: None,
            grant_id: grant_id.into(),
            created_at,
            expires_at,
            budget: Budget { max_llm_usd: 5.0, max_compute_usd: Some(1.0), max_compute_hours: None },
            spot: true,
        };
        let secret = SecretPayload {
            llm: Provider::AnthropicBedrock,
            model: None,
            compute: ComputeChoice::Aws,
            aws: Some(AwsCredentials {
                access_key_id: "AKIDEXAMPLE".into(),
                secret_access_key: "secret".into(),
                session_token: None,
                region: "us-east-1".into(),
            }),
            aws_role: None,
            gcp: None,
            funder_secret: None,
            anthropic_api_key: None,
            openai_api_key: None,
            codex_auth: None,
            consent_publish_identity: true,
        };
        envelope::seal(&key.public(), header, &secret).unwrap()
    }

    pub(crate) fn grant(key: &SupervisorKey, env: &str) -> Grant {
        let o = key.open(env).unwrap();
        let id = ProviderIdentity { provider: "aws".into(), account_id: "123456789012".into(), organization_id: None, principal: None };
        Grant {
            header: o.header,
            secret: o.secret,
            identity: FundingIdentity { llm: id.clone(), compute: id },
            audit_url: "https://example.invalid".into(),
            funder_id: None,
            live: None,
        }
    }

    #[tokio::test]
    async fn only_the_live_token_opens_the_live_transcripts() {
        let path = std::env::temp_dir().join(format!("ellmender-live-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let state = crate::jobs::store_tests::test_state(path.clone());
        let now = now_unix();
        let (with, without) = ("a".repeat(32), "b".repeat(32));
        for id in [&with, &without] {
            let env = envelope_for(&state.key, "alice", id, now - 10, now + 3600);
            let mut g = grant(&state.key, &env);
            g.live = (id == &with).then(|| LiveView { bucket: "b".into(), token_hash: sha256_hex("watch") });
            state.grants().insert(&env, g).await.unwrap();
        }
        let ask = |id: &str, token: &str| {
            let mut headers = HeaderMap::new();
            headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
            live(State(state.clone()), UrlPath(id.to_string()), headers)
        };
        assert_eq!(ask(&with, "other").await.err().unwrap().0, StatusCode::FORBIDDEN);
        assert_eq!(ask(&without, "watch").await.err().unwrap().0, StatusCode::FORBIDDEN);
        assert_eq!(ask(&"c".repeat(32), "watch").await.err().unwrap().0, StatusCode::NOT_FOUND);
        // The right token gets as far as the credentials, which this grant (AWS) does not have.
        assert_eq!(ask(&with, "watch").await.err().unwrap().0, StatusCode::BAD_GATEWAY);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn funders_see_and_revoke_only_their_own_grants() {
        use crate::signin::tests::signed_in;
        let path = std::env::temp_dir().join(format!("ellmender-funders-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let state = crate::jobs::store_tests::test_state(path.clone());
        let now = now_unix();
        let (mine, theirs, old) = ("a".repeat(32), "b".repeat(32), "c".repeat(32));
        for (id, funder) in [(&mine, Some(1)), (&theirs, Some(2)), (&old, None)] {
            let env = envelope_for(&state.key, "alice", id, now - 10, now + 3600);
            let g = Grant { funder_id: funder, ..grant(&state.key, &env) };
            state.grants().insert(&env, g).await.unwrap();
        }
        let me = signed_in(&state, 1);
        let mut token = HeaderMap::new();
        token.insert("authorization", "Bearer tok".parse().unwrap());

        assert_eq!(list(State(state.clone()), HeaderMap::new()).await.unwrap_err().0, StatusCode::UNAUTHORIZED);
        assert_eq!(list(State(state.clone()), token.clone()).await.unwrap_err().0, StatusCode::UNAUTHORIZED);
        let Json(listed) = list(State(state.clone()), me.clone()).await.unwrap();
        assert_eq!(listed.iter().map(|g| &g.grant_id).collect::<Vec<_>>(), [&mine]);

        let may = |id: String, headers: HeaderMap| {
            let state = state.clone();
            async move { may_revoke(&state, &state.grants().get(&id).await.unwrap().unwrap(), &headers) }
        };
        assert!(may(mine.clone(), me.clone()).await);
        assert!(!may(theirs, me.clone()).await);
        assert!(!may(mine.clone(), HeaderMap::new()).await);
        assert!(!may(mine, token).await);
        // Nobody is known to have submitted it.
        assert!(!may(old, me).await);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn records_link_to_what_belongs_to_the_grant() {
        let mut cfg = crate::config::Config::parse(include_str!("../../../supervisor.example.toml")).unwrap();
        cfg.funding_page = "https://fund.example/fund/".into();
        cfg.viewer_url = Some("https://viewer.example/".into());
        let key = SupervisorKey::generate();
        let id = "a".repeat(32);
        let g = grant(&key, &envelope_for(&key, "alice", &id, 1798403877, 1798663077));
        let md = record_md(&cfg, &g.header, &g.identity, "{}");
        for part in [
            format!("[revoke this grant](https://fund.example/fund/?grant={id})"),
            format!("[in the viewer](https://viewer.example/?grant={id})"),
            format!("/ledger/{id}.json)"),
            "[@alice](https://github.com/alice)".into(),
            "- Expires: 2026-12-30 20:37 UTC\n".into(),
            "- Budget: $5.00 for the AI model, $1.00 for compute\n".into(),
        ] {
            assert!(md.contains(&part), "{part} is not in {md}");
        }
        cfg.viewer_url = None;
        assert!(record_md(&cfg, &g.header, &g.identity, "{}").contains("- Jobs and spending: in the [ledger]("));

        let revoked = revoked_md(&md, 1798404707);
        assert!(revoked.starts_with(&format!("# Grant `{id}`\n\n**Revoked** by the funder on 2026-12-27 20:51 UTC.\n\nPays for")), "{revoked}");
        assert!(!revoked.contains("revoke this grant") && revoked.ends_with("\n\n```json\n{}\n```\n"), "{revoked}");
    }

    #[test]
    fn grants_stored_before_sign_in_can_be_read() {
        let stored = r#"{"envelope":"e","revocation_hash":"ab","identity":{"llm":{"provider":"aws","account_id":"1"},"compute":{"provider":"aws","account_id":"1"}},"audit_url":"u","beneficiary":"alice","created_at":1}"#;
        let g: StoredGrant = serde_json::from_str(stored).unwrap();
        assert_eq!(g.funder_id, None);
        assert_eq!(g.beneficiaries, ["alice"]);
    }

    #[tokio::test]
    async fn grants_in_store() {
        let path = std::env::temp_dir().join(format!("ellmender-grants-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Store::File(crate::store::FileStore::open(path.clone()).unwrap());
        let key = SupervisorKey::generate();
        let grants = Grants { store: &store, key: &key };
        let now = now_unix();
        let older = envelope_for(&key, "Alice", &"a".repeat(32), now - 100, now + 3600);
        let newer = envelope_for(&key, "alice", &"b".repeat(32), now - 10, now + 3600);
        let short = envelope_for(&key, "bob", &"c".repeat(32), now - 10, now + 2);
        for env in [&older, &newer, &short] {
            grants.insert(env, grant(&key, env)).await.unwrap();
        }
        assert!(grants.insert(&older, grant(&key, &older)).await.is_err(), "ids are unique");
        let a = grants.for_beneficiary("ALICE").await.unwrap();
        assert_eq!(a.iter().map(|g| g.header.grant_id.chars().next().unwrap()).collect::<String>(), "ba", "newest first");
        assert_eq!(grants.for_beneficiary("carol").await.unwrap().len(), 3, "every beneficiary is found");

        grants.remove(&"a".repeat(32)).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        assert!(grants.get(&"c".repeat(32)).await.unwrap().is_none(), "expired");
        assert_eq!(grants.for_beneficiary("alice").await.unwrap().len(), 1);

        // A different key cannot read the stored grants; they are skipped.
        let other = SupervisorKey::generate();
        assert!(Grants { store: &store, key: &other }.for_beneficiary("alice").await.unwrap().is_empty());
        let _ = std::fs::remove_file(&path);
    }
}
