//! `/v1/worker/*`: the attested channel to workers.

use std::sync::Arc;

use anyhow::{anyhow, bail, ensure, Context, Result};
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use ellmender_core::attest;
use ellmender_core::compute::{instance_name, Role};
use ellmender_core::gcp::SCOPE_CLOUD_PLATFORM;
use ellmender_core::github::App;
use ellmender_core::llm::{LlmAccess, LlmCredentials};
use ellmender_core::policy::{ComputeChoice, LlmChoice};
use ellmender_core::protocol::{Evidence, Hello, Credentials, HelloResponse, JobSpec, Report, ReportAck, ReportKind, SandboxRequest, SandboxSpec, SandboxStatus, SealedRequest};
use ellmender_core::seal::{binding_nonce, Direction, Session};
use ellmender_core::{now_unix, prompt, transcript};

use crate::audit::Takedowns;
use crate::federation;
use crate::jobs;
use crate::state::{AppState, Endpoint, Job};

type ApiResult<T> = Result<Json<T>, (StatusCode, String)>;

fn reject(e: anyhow::Error) -> (StatusCode, String) {
    tracing::warn!("worker request rejected: {e:#}");
    (StatusCode::FORBIDDEN, format!("{e:#}"))
}

pub async fn hello(State(state): State<Arc<AppState>>, Json(req): Json<Hello>) -> ApiResult<HelloResponse> {
    hello_inner(&state, req).await.map(Json).map_err(reject)
}

async fn hello_inner(state: &Arc<AppState>, req: Hello) -> Result<HelloResponse> {
    let (job, _) = jobs::load(state, &req.job_id).await?.context("unknown job")?;
    ensure!(job.finishing.is_none(), "job already finished");
    let (taken, number) = match req.role {
        Role::Proxy => (job.session.is_some(), job.attempts),
        Role::Sandbox => (job.sandbox.endpoint.is_some(), job.sandbox.number),
    };
    ensure!(!taken, "a {} VM has already attested for this job", req.role.name());

    let worker_pk: [u8; 32] = base64_url(&req.worker_pk)?.try_into().map_err(|_| anyhow!("bad worker key"))?;
    let nonce = binding_nonce(&job.id, req.role, &worker_pk);
    let attested = match &req.evidence {
        Evidence::GcpShieldedVm(ev) => {
            ensure!(job.secret.compute == ComputeChoice::Gcp, "job runs on AWS");
            let policy = state.cfg.gcp_attestation.as_ref().context("GCP attestation is not configured")?;
            // The VM must be this job's current instance of that role in the funder's project.
            let token = jobs::gcp_token(state, &job).await?.context("GCP credentials")?;
            let name = instance_name(&job.id, req.role, number);
            if ev.cert_chain.is_empty() {
                let zone = &job.secret.gcp.as_ref().context("GCP credentials")?.zone;
                let signing_key = ellmender_core::compute::gcp_signing_key(&state.http, &token, zone, &name).await?;
                ellmender_core::vtpm::verify_gce_identity(ev, policy, &nonce, &token.project_id, &signing_key)?
            } else {
                ellmender_core::vtpm::verify_gce(ev, policy, &nonce, &token.project_id, &name, now_unix())?
            }
        }
        Evidence::AwsNitroTpm { document } => {
            ensure!(job.secret.compute == ComputeChoice::Aws, "job runs on GCP");
            let policy = state.cfg.aws_attestation.as_ref().context("AWS attestation is not configured")?;
            attest::verify_nitrotpm_document(&base64_url(document)?, policy, &nonce, &worker_pk, now_unix())?
        }
        Evidence::InsecureDev => {
            ensure!(state.cfg.insecure_dev_mode, "unattested workers are not accepted");
            attest::AttestedWorker {
                platform: "UNATTESTED".into(),
                measurement: "none".into(),
                hardware: "none".into(),
                cloud_account: None,
            }
        }
    };
    tracing::info!(job = %job.id, platform = %attested.platform, measurement = %attested.measurement, role = req.role.name(), number, "worker attested");

    let (session, supervisor_epk) = Session::initiate(&worker_pk)?;

    if req.role == Role::Sandbox {
        let address: std::net::SocketAddr = req.address.as_deref().context("a sandbox must tell its address")?.parse()?;
        let mut channel_key = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut channel_key);
        let endpoint = Endpoint { address: address.to_string(), channel_key };
        let mut claimed = false;
        jobs::update(state, &job.id, |j| {
            claimed = j.finishing.is_none() && j.sandbox.number == number && j.sandbox.endpoint.is_none();
            if claimed {
                j.sandbox.endpoint = Some(endpoint.clone());
                j.sandbox.attested = Some(attested.clone());
            }
            claimed
        })
        .await?;
        ensure!(claimed, "this sandbox VM is no longer needed");
        let sealed = session.seal_json(Direction::SupervisorToWorker, &job.id, &SandboxSpec { channel_key })?;
        return Ok(HelloResponse { supervisor_epk, job: sealed });
    }

    let gh = state.gh().await?;
    let credentials = credentials_for(state, &gh, &job).await?;
    let llm = match &credentials.llm {
        Some(llm) => llm.clone(),
        None => llm_credentials(state, &job).await?.0,
    };

    let repos = credentials.github_repos.clone();
    let transcripts_repo = state.cfg.transcripts_full();
    let resume_context = if job.attempts > 1 {
        let tail = transcript::tail(&gh, &transcripts_repo, &job.audit_dir, 150_000).await.context("reading the transcript so far")?;
        Some(transcript::condense(&tail, 60_000, 1))
    } else {
        None
    };
    let spec = JobSpec {
        job_id: job.id.clone(),
        org: state.cfg.org.clone(),
        repo: job.thread.repo.clone(),
        thread: job.thread.thread.clone(),
        beneficiary: job.header.beneficiary.clone(),
        prompt: job.prompt.clone(),
        audit_url: job.audit_url.clone(),
        transcripts_repo,
        transcripts_dir: job.audit_dir.clone(),
        system_prompt_sha256: prompt::constitution_sha256(),
        llm,
        credentials,
        max_llm_usd: (job.max_llm_usd - job.usage_base.usd(job.model())).max(0.0),
        deadline: job.deadline - 120,
        attempt: job.attempts,
        resume_context,
    };
    let sealed = session.seal_json(Direction::SupervisorToWorker, &job.id, &spec)?;
    // Exactly one proxy per attempt. The sandbox VM may attest at the same time.
    let mut claimed = false;
    jobs::update(state, &job.id, |j| {
        claimed = j.finishing.is_none() && j.attempts == number && j.session.is_none();
        if claimed {
            j.session = Some(session.clone());
            j.attested = Some(attested.clone());
            j.github_repos = repos.clone();
        }
        claimed
    })
    .await?;
    ensure!(claimed, "another proxy VM has attested for this job");
    Ok(HelloResponse { supervisor_epk, job: sealed })
}

/// Repositories the worker may write to: the org's repositories minus reserved ones and those
/// under legal hold. GitHub enforces the restriction on the token itself.
async fn worker_repos(state: &AppState, gh: &ellmender_core::github::Gh, _job: &Job) -> Result<Vec<String>> {
    let (takedowns, _) = Takedowns::load(gh, &state.cfg).await?;
    let reserved = state.cfg.reserved_repos();
    let mut repos = Vec::new();
    for page in 1..=10 {
        let batch = gh.get(&format!("/orgs/{}/repos?per_page=100&page={page}&type=public", state.cfg.org)).await?;
        let arr = batch.as_array().cloned().unwrap_or_default();
        for r in &arr {
            let name = r["name"].as_str().unwrap_or_default();
            let full = format!("{}/{name}", state.cfg.org);
            if !reserved.iter().any(|x| x.eq_ignore_ascii_case(name)) && !takedowns.contains(&full) && r["archived"] != true {
                repos.push(name.to_string());
            }
        }
        if arr.len() < 100 {
            break;
        }
    }
    Ok(repos)
}

/// Fresh short-lived credentials for a job's worker.
async fn credentials_for(state: &AppState, gh: &ellmender_core::github::Gh, job: &Job) -> Result<Credentials> {
    let github_repos = worker_repos(state, gh, job).await?;
    let (github_token, github_expiry) = state.app.token(Some(&github_repos), Some(App::worker_permissions())).await?;
    let transcripts = [state.cfg.transcripts_repo.clone()];
    let (transcripts_token, expiry) = state.app.token(Some(&transcripts), Some(App::transcript_permissions())).await?;
    let github_expiry = github_expiry.min(expiry);
    let (llm, mut expires_at) = match llm_credentials(state, job).await? {
        (llm, Some(expiry)) => (Some(llm), expiry.min(github_expiry)),
        (_, None) => (None, github_expiry),
    };
    let mut live = None;
    if let Some(bucket) = &job.live_bucket {
        match crate::grants::live_access(state, &job.header.beneficiary, &job.secret, bucket, ellmender_core::live::Access::Write).await {
            Ok((access, expiry)) => {
                live = Some(access);
                expires_at = expires_at.min(expiry);
            }
            Err(e) => tracing::warn!(job = %job.id, "no access for the live transcript: {e:#}"),
        }
    }
    Ok(Credentials { github_token, github_repos, transcripts_token, llm, live, expires_at })
}

pub async fn credentials(State(state): State<Arc<AppState>>, Json(req): Json<SealedRequest>) -> ApiResult<SealedRequest> {
    credentials_inner(&state, req).await.map(Json).map_err(reject)
}

async fn credentials_inner(state: &Arc<AppState>, req: SealedRequest) -> Result<SealedRequest> {
    let (job, session) = attested_job(state, &req.job_id).await?;
    let () = session.open_json(Direction::WorkerToSupervisor, &job.id, &req.body)?;
    let gh = state.gh().await?;
    let credentials = credentials_for(state, &gh, &job).await?;
    // Organization actions check repositories against the same list.
    jobs::update(state, &job.id, |j| {
        let changed = j.github_repos != credentials.github_repos;
        j.github_repos = credentials.github_repos.clone();
        changed
    })
    .await?;
    let body = session.seal_json(Direction::SupervisorToWorker, &job.id, &credentials)?;
    Ok(SealedRequest { job_id: job.id, body })
}

/// Where the job's sandbox VM is; replaces it if the proxy has lost it.
pub async fn sandbox(State(state): State<Arc<AppState>>, Json(req): Json<SealedRequest>) -> ApiResult<SealedRequest> {
    sandbox_inner(&state, req).await.map(Json).map_err(reject)
}

async fn sandbox_inner(state: &Arc<AppState>, req: SealedRequest) -> Result<SealedRequest> {
    let (mut job, session) = attested_job(state, &req.job_id).await?;
    let request: SandboxRequest = session.open_json(Direction::WorkerToSupervisor, &job.id, &req.body)?;
    if let Some(lost) = request.lost {
        jobs::replace_sandbox(state, &job.id, lost).await?;
        (job, _) = attested_job(state, &req.job_id).await?;
    }
    let status = match (job.sandbox.unavailable, job.sandbox.endpoint) {
        (Some(reason), _) => SandboxStatus::Unavailable { reason },
        (None, Some(e)) => SandboxStatus::Ready { number: job.sandbox.number, address: e.address, channel_key: e.channel_key },
        (None, None) => SandboxStatus::Starting,
    };
    let body = session.seal_json(Direction::SupervisorToWorker, &job.id, &status)?;
    Ok(SealedRequest { job_id: job.id, body })
}

/// The running job behind a sealed request, and its channel.
async fn attested_job(state: &AppState, id: &str) -> Result<(Job, Session)> {
    let (job, _) = jobs::load(state, id).await?.context("unknown job")?;
    ensure!(job.finishing.is_none(), "job already finished");
    let session = job.session.clone().context("worker has not attested")?;
    Ok((job, session))
}

/// The job's LLM access, and when it expires if that can happen during a job.
async fn llm_credentials(state: &AppState, job: &Job) -> Result<(LlmAccess, Option<i64>)> {
    let s = &job.secret;
    let mut expires_at = None;
    let creds = match s.llm {
        LlmChoice::Anthropic => LlmCredentials::Anthropic { api_key: s.anthropic_api_key.clone().context("key")? },
        LlmChoice::Openai => LlmCredentials::Openai { api_key: s.openai_api_key.clone().context("key")? },
        LlmChoice::Bedrock => {
            // A session can be limited to what the worker needs; a key is handed over as it is.
            let limit = ellmender_core::federation::bedrock_only();
            let (aws, expiry) = federation::aws_credentials(state, &job.header.beneficiary, s, Some(&limit)).await?.context("aws")?;
            expires_at = expiry;
            LlmCredentials::Bedrock { aws }
        }
        LlmChoice::Vertex => {
            let token = federation::gcp_token(state, &job.header.beneficiary, s, SCOPE_CLOUD_PLATFORM).await?.context("gcp token")?;
            expires_at = Some(token.expires_at);
            LlmCredentials::vertex_from(&token)
        }
        LlmChoice::Chatgpt => LlmCredentials::Chatgpt {
            codex_auth: ellmender_core::chatgpt::for_worker(s.codex_auth.as_ref().context("codex_auth")?, time::OffsetDateTime::now_utc())?,
        },
    };
    Ok((LlmAccess { model: job.model().id.to_string(), creds }, expires_at))
}

pub async fn report(State(state): State<Arc<AppState>>, Json(req): Json<SealedRequest>) -> ApiResult<SealedRequest> {
    report_inner(&state, req).await.map(Json).map_err(reject)
}

async fn report_inner(state: &Arc<AppState>, req: SealedRequest) -> Result<SealedRequest> {
    let (job, session) = attested_job(state, &req.job_id).await?;
    let report: Report = session.open_json(Direction::WorkerToSupervisor, &job.id, &req.body)?;
    let gh = state.gh().await?;

    // Book the report and reserve org action slots in one conditional update.
    let max_actions = state.cfg.max_org_actions_per_job;
    let mut allowed = 0usize;
    let job = jobs::update(state, &job.id, |j| {
        if j.session.is_none() || j.finishing.is_some() {
            return false;
        }
        j.usage = report.usage.clone();
        allowed = report.org_actions.len().min(max_actions.saturating_sub(j.org_actions_done));
        j.org_actions_done += allowed;
        true
    })
    .await?
    .context("job is gone")?;
    ensure!(job.finishing.is_none(), "job already finished");
    let over_budget = job.total_usage().usd(job.model()) > job.max_llm_usd * 1.05;

    let mut results = Vec::new();
    for (i, action) in report.org_actions.iter().cloned().enumerate() {
        let res = if i >= allowed {
            Err(anyhow!("organization action limit for this job reached"))
        } else {
            crate::org_actions::execute(state, &gh, &job, &action).await
        };
        results.push(ellmender_core::protocol::OrgActionResult {
            action,
            ok: res.is_ok(),
            detail: match res { Ok(d) => d, Err(e) => format!("{e:#}") },
        });
    }

    let ack = ReportAck {
        org_action_results: results,
        remaining_llm_usd: (job.max_llm_usd - job.total_usage().usd(job.model())).max(0.0),
    };
    let sealed = session.seal_json(Direction::SupervisorToWorker, &job.id, &ack)?;

    if report.kind == ReportKind::Final || over_budget {
        let summary = if over_budget {
            "The job exceeded its LLM budget and was stopped.".to_string()
        } else {
            report.summary.clone()
        };
        jobs::finish(state, &job.id, &summary, !over_budget).await?;
    }
    if over_budget {
        bail!("budget exhausted");
    }
    Ok(SealedRequest { job_id: job.id, body: sealed })
}

fn base64_url(s: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s.trim().trim_end_matches('='))?)
}
