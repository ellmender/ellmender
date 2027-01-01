//! `/v1/worker/*`: the attested channel to workers.

use std::sync::Arc;

use anyhow::{anyhow, ensure, Context, Result};
use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use ellmender_core::attest;
use ellmender_core::compute::{instance_name, InstanceHandle, Role};
use ellmender_core::github::App;
use ellmender_core::llm::LlmAccess;
use ellmender_core::policy::ComputeChoice;
use ellmender_core::protocol::{Credentials, Evidence, Hello, HelloResponse, JobSpec, OrgAction, OrgActionResult, Report, ReportAck, ReportKind, ReviewSpec, RunnerReply, RunnerRequest, REPORT_BEFORE_SECS, SandboxRequest, SandboxSpec, SandboxStatus, SealedRequest, SourceAccess};
use ellmender_core::seal::{binding_nonce, Direction, Session};
use ellmender_core::{now_unix, transcript};

use crate::audit::Takedowns;
use crate::jobs;
use crate::state::{AppState, BookedReport, Endpoint, Handshake, Job, Prompts, Sandbox};

type ApiResult<T> = Result<Json<T>, (StatusCode, String)>;

/// Marks an error after which the worker must not try again. After others it does.
#[derive(Debug)]
struct Refused;

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("refused")
    }
}

fn reject(e: anyhow::Error) -> (StatusCode, String) {
    let status = if e.is::<Refused>() { StatusCode::FORBIDDEN } else { StatusCode::SERVICE_UNAVAILABLE };
    tracing::warn!(%status, "worker request failed: {e:#}");
    (status, format!("{e:#}"))
}

/// Longer than any request may take (120 s): a report that has no answer by then was interrupted.
const REPORT_SECS: i64 = 130;

pub async fn hello(State(state): State<Arc<AppState>>, Json(req): Json<Hello>) -> ApiResult<HelloResponse> {
    hello_inner(&state, req).await.map(Json).map_err(reject)
}

/// The id of the job's current EC2 instance of that role. It is recorded only after the launch, so
/// the VM may ask before that: this error is not [`Refused`], and the worker tries again.
fn aws_instance(job: &Job, role: Role) -> Result<&str> {
    let instance = match role {
        Role::Proxy => &job.instance,
        Role::Sandbox => &job.sandbox.instance,
        Role::Runner => &job.runner.instance,
    };
    match instance {
        Some(InstanceHandle::Aws { instance_id, .. }) => Ok(instance_id),
        Some(InstanceHandle::Gcp { .. }) => Err(anyhow!("the job's {} VM is not on AWS", role.name()).context(Refused)),
        None => Err(anyhow!("the launch of the job's {} VM is not recorded yet", role.name())),
    }
}

async fn hello_inner(state: &Arc<AppState>, req: Hello) -> Result<HelloResponse> {
    let (job, _) = jobs::load(state, &req.job_id).await?.context("unknown job").context(Refused)?;
    ensure!(job.finishing.is_none(), anyhow!("job already finished").context(Refused));
    // The key of the VM that has attested, if any. That VM may ask again, if it did not get the answer.
    let (taken_by, number) = match req.role {
        Role::Proxy => (job.session.as_ref().map(|_| job.handshake.as_ref().map_or("", |h| &h.worker_pk)), job.attempts),
        Role::Sandbox => (job.sandbox.endpoint.as_ref().map(|e| e.worker_pk.as_str()), job.sandbox.number),
        Role::Runner => {
            ensure!(job.runner_since.is_some(), anyhow!("this job has no use for a runner VM").context(Refused));
            (job.runner.endpoint.as_ref().map(|e| e.worker_pk.as_str()), job.runner.number)
        }
    };
    let taken = || anyhow!("another {} VM has attested for this job", req.role.name()).context(Refused);
    ensure!(taken_by.is_none_or(|pk| pk == req.worker_pk), taken());

    let worker_pk: [u8; 32] = base64_url(&req.worker_pk)?.try_into().map_err(|_| anyhow!("bad worker key").context(Refused))?;
    let nonce = binding_nonce(&state.cfg.public_url, &job.id, req.role, &worker_pk);
    let script = job.boot_script().unwrap_or_default();
    // What the VM may have measured before it started the worker.
    let accepted = || -> Result<[&str; 2]> {
        let program = job.worker.as_ref().context("the job has no worker program").context(Refused)?;
        ensure!(state.cfg.worker.allows(program, now_unix()), anyhow!("worker {} is no longer accepted", program.version).context(Refused));
        // A VM from before the image measured scripts shows the program's hash. Remove that once no job has one.
        Ok([&script, &program.sha256])
    };
    let attested = match &req.evidence {
        Evidence::GcpShieldedVm(ev) => {
            ensure!(job.secret.compute == ComputeChoice::Gcp, anyhow!("job runs on AWS").context(Refused));
            let policy = state.cfg.gcp_attestation.as_ref().context("GCP attestation is not configured")?;
            // The VM must be this job's current instance of that role in the funder's project.
            let token = jobs::gcp_token(state, &job).await?.context("GCP credentials")?;
            let name = instance_name(&job.id, req.role, number);
            if ev.cert_chain.is_empty() {
                let zone = &job.secret.gcp.as_ref().context("GCP credentials")?.zone;
                let signing_key = ellmender_core::compute::gcp_signing_key(&state.http, &token, zone, &name).await?;
                ellmender_core::vtpm::verify_gce_identity(ev, policy, &nonce, &token.project_id, &signing_key, &accepted()?).context(Refused)?
            } else {
                ellmender_core::vtpm::verify_gce(ev, policy, &nonce, &token.project_id, &name, &accepted()?, now_unix()).context(Refused)?
            }
        }
        Evidence::AwsNitroTpm { document } => {
            ensure!(job.secret.compute == ComputeChoice::Aws, anyhow!("job runs on GCP").context(Refused));
            let policy = state.cfg.aws_attestation.as_ref().context("AWS attestation is not configured")?;
            // The VM must be the instance that was launched for this job and role.
            let instance = aws_instance(&job, req.role)?;
            attest::verify_nitrotpm_document(&base64_url(document)?, policy, &nonce, &worker_pk, instance, &accepted()?, now_unix()).context(Refused)?
        }
        Evidence::InsecureDev => {
            ensure!(state.cfg.insecure_dev_mode, anyhow!("unattested workers are not accepted").context(Refused));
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

    if req.role != Role::Proxy {
        let address: std::net::SocketAddr = req.address.as_deref().context("a sandbox must tell its address")?.parse()?;
        let mut channel_key = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut channel_key);
        let endpoint = Endpoint { address: address.to_string(), channel_key, worker_pk: req.worker_pk.clone() };
        let mut known = None;
        jobs::update(state, &job.id, |j| {
            known = None;
            let retired = req.role == Role::Runner && j.runner_since.is_none();
            let vm = if req.role == Role::Runner { &mut j.runner } else { &mut j.sandbox };
            if j.finishing.is_some() || vm.number != number || retired {
                return false;
            }
            let new = vm.endpoint.is_none();
            if new {
                vm.endpoint = Some(endpoint.clone());
                vm.attested = Some(attested.clone());
            }
            known = vm.endpoint.clone().filter(|e| e.worker_pk == req.worker_pk);
            new
        })
        .await?;
        let channel_key = known.context("this sandbox VM is no longer needed").context(Refused)?.channel_key;
        let sealed = session.seal_json(Direction::SupervisorToWorker, &job.id, &SandboxSpec { channel_key })?;
        return Ok(HelloResponse { supervisor_epk, job: sealed });
    }

    // Exactly one proxy per attempt. The sandbox VM may attest at the same time.
    let mut channel = None;
    let handshake = Handshake { worker_pk: req.worker_pk.clone(), supervisor_epk };
    jobs::update(state, &job.id, |j| {
        channel = None;
        if j.finishing.is_some() || j.attempts != number {
            return false;
        }
        let new = j.session.is_none();
        if new {
            j.session = Some(session.clone());
            j.handshake = Some(handshake.clone());
            j.attested = Some(attested.clone());
            j.prompts = Prompts { constitution: req.constitution_sha256.clone(), reviewer: req.reviewer_prompt_sha256.clone() };
        }
        channel = j.session.clone().zip(j.handshake.clone()).filter(|(_, h)| h.worker_pk == req.worker_pk);
        new
    })
    .await?;
    let (session, Handshake { supervisor_epk, .. }) = channel.ok_or_else(taken)?;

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
        beneficiary: job.requester().to_string(),
        prompt: job.prompt.clone(),
        audit_url: job.audit_url.clone(),
        transcripts_repo,
        transcripts_dir: job.audit_dir.clone(),
        llm,
        credentials,
        max_llm_usd: (job.max_llm_usd - job.usage_base.usd(job.model())).max(0.0),
        deadline: job.deadline - REPORT_BEFORE_SECS,
        attempt: job.attempts,
        resume_context,
        review: job.review.then(|| ReviewSpec { last_runner: job.runner.number, time: job.time }),
    };
    let sealed = session.seal_json(Direction::SupervisorToWorker, &job.id, &spec)?;
    jobs::update(state, &job.id, |j| {
        j.github_repos = repos.clone();
        true
    })
    .await?;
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
    let mut github_expiry = github_expiry.min(expiry);
    let mut source = None;
    // Not while the fork is missing, archived or under legal hold.
    if let Some(fork) = state.cfg.source_fork.as_ref().and_then(|f| github_repos.iter().find(|r| r.eq_ignore_ascii_case(f))) {
        let repo = state.cfg.source_repo.clone();
        let (token, expiry) = state.app.token(Some(std::slice::from_ref(&repo)), Some(App::source_permissions())).await?;
        github_expiry = github_expiry.min(expiry);
        source = Some(SourceAccess { token, repo, fork: fork.clone() });
    }
    let (llm, mut expires_at) = match llm_credentials(state, job).await? {
        (llm, Some(expiry)) => (Some(llm), expiry.min(github_expiry)),
        (_, None) => (None, github_expiry),
    };
    let mut live = None;
    if let Some(bucket) = &job.live_bucket {
        match crate::grants::live_access(state, job.on_behalf(), &job.secret, bucket, ellmender_core::live::Access::Write).await {
            Ok((access, expiry)) => {
                live = Some(access);
                expires_at = expires_at.min(expiry);
            }
            Err(e) => tracing::warn!(job = %job.id, "no access for the live transcript: {e:#}"),
        }
    }
    Ok(Credentials { github_token, github_repos, transcripts_token, source, llm, live, expires_at })
}

pub async fn credentials(State(state): State<Arc<AppState>>, Json(req): Json<SealedRequest>) -> ApiResult<SealedRequest> {
    credentials_inner(&state, req).await.map(Json).map_err(reject)
}

async fn credentials_inner(state: &Arc<AppState>, req: SealedRequest) -> Result<SealedRequest> {
    let (job, session) = attested_job(state, &req.job_id).await?;
    let () = session.open_json(Direction::WorkerToSupervisor, &job.id, &req.body).context(Refused)?;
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
    let request: SandboxRequest = session.open_json(Direction::WorkerToSupervisor, &job.id, &req.body).context(Refused)?;
    if let Some(lost) = request.lost {
        jobs::replace_sandbox(state, &job.id, lost).await?;
        (job, _) = attested_job(state, &req.job_id).await?;
    }
    let body = session.seal_json(Direction::SupervisorToWorker, &job.id, &status(job.sandbox))?;
    Ok(SealedRequest { job_id: job.id, body })
}

fn status(vm: Sandbox) -> SandboxStatus {
    match (vm.unavailable, vm.endpoint) {
        (Some(reason), _) => SandboxStatus::Unavailable { reason },
        (None, Some(e)) => SandboxStatus::Ready { number: vm.number, address: e.address, channel_key: e.channel_key },
        (None, None) => SandboxStatus::Starting,
    }
}

/// Start, find or stop the VM for an approved script.
pub async fn runner(State(state): State<Arc<AppState>>, Json(req): Json<SealedRequest>) -> ApiResult<SealedRequest> {
    runner_inner(&state, req).await.map(Json).map_err(reject)
}

async fn runner_inner(state: &Arc<AppState>, req: SealedRequest) -> Result<SealedRequest> {
    let (job, session) = attested_job(state, &req.job_id).await?;
    let request: RunnerRequest = session.open_json(Direction::WorkerToSupervisor, &job.id, &req.body).context(Refused)?;
    ensure!(job.review, anyhow!("changes of this job are not reviewed").context(Refused));
    jobs::runner(state, &job.id, request.number, request.stop, request.max_secs).await?;
    let (job, _) = attested_job(state, &req.job_id).await?;
    ensure!(job.runner.number == request.number, anyhow!("the current runner VM has number {}", job.runner.number).context(Refused));
    let body = session.seal_json(Direction::SupervisorToWorker, &job.id, &RunnerReply { vm: status(job.runner), time: job.time })?;
    Ok(SealedRequest { job_id: job.id, body })
}

/// The running job behind a sealed request, and its channel.
async fn attested_job(state: &AppState, id: &str) -> Result<(Job, Session)> {
    let (job, _) = jobs::load(state, id).await?.context("unknown job").context(Refused)?;
    ensure!(job.finishing.is_none(), anyhow!("job already finished").context(Refused));
    let session = job.session.clone().context("worker has not attested").context(Refused)?;
    Ok((job, session))
}

/// The job's LLM access, and when it expires if that can happen during a job.
async fn llm_credentials(state: &AppState, job: &Job) -> Result<(LlmAccess, Option<i64>)> {
    let (creds, expires_at) = crate::models::credentials(state, job.on_behalf(), &job.secret).await?;
    Ok((LlmAccess { model: job.model().id.to_string(), creds }, expires_at))
}

pub async fn report(State(state): State<Arc<AppState>>, Json(req): Json<SealedRequest>) -> ApiResult<SealedRequest> {
    report_inner(&state, req).await.map(Json).map_err(reject)
}

/// The answer about an action of a report that was interrupted. The agent finds out what is left to do.
fn interrupted(action: &OrgAction) -> OrgActionResult {
    OrgActionResult {
        action: action.clone(),
        ok: false,
        detail: "I was interrupted, so this may or may not have happened. Check on GitHub, and request it again if it is missing.".into(),
    }
}

async fn report_inner(state: &Arc<AppState>, req: SealedRequest) -> Result<SealedRequest> {
    let (job, session) = attested_job(state, &req.job_id).await?;
    let report: Report = session.open_json(Direction::WorkerToSupervisor, &job.id, &req.body).context(Refused)?;

    // Book the report and reserve org action slots in one conditional update.
    let max_actions = state.cfg.max_org_actions_per_job;
    let mut allowed = 0usize;
    let mut before = None;
    let job = jobs::update(state, &job.id, |j| {
        before = j.last_report.clone().filter(|r| r.number >= report.number && report.number > 0);
        if j.session.is_none() || j.finishing.is_some() || before.is_some() {
            return false;
        }
        j.last_report = Some(BookedReport { number: report.number, at: now_unix(), ack: None });
        j.usage = report.usage.clone();
        allowed = report.org_actions.len().min(max_actions.saturating_sub(j.org_actions_done));
        j.org_actions_done += allowed;
        true
    })
    .await?
    .context("job is gone")
    .context(Refused)?;
    ensure!(job.finishing.is_none(), anyhow!("job already finished").context(Refused));
    let remaining_llm_usd = (job.max_llm_usd - job.total_usage().usd(job.model())).max(0.0);
    let over_budget = job.total_usage().usd(job.model()) > job.max_llm_usd * 1.05;

    let ack = match before {
        Some(b) => {
            ensure!(b.number == report.number, anyhow!("a later report has arrived").context(Refused));
            match b.ack {
                Some(ack) => ack,
                None if report.org_actions.is_empty() => ReportAck { org_action_results: vec![], remaining_llm_usd },
                None => {
                    ensure!(now_unix() - b.at > REPORT_SECS, "still working on this report");
                    ReportAck { org_action_results: report.org_actions.iter().map(interrupted).collect(), remaining_llm_usd }
                }
            }
        }
        None => {
            let ack = ReportAck { org_action_results: execute(state, &job, &report.org_actions, allowed).await, remaining_llm_usd };
            if !ack.org_action_results.is_empty() {
                let booked = jobs::update(state, &job.id, |j| match &mut j.last_report {
                    Some(r) if r.number == report.number => {
                        r.ack = Some(ack.clone());
                        true
                    }
                    _ => false,
                });
                if let Err(e) = booked.await {
                    tracing::warn!(job = %job.id, "remembering the answer to a report: {e:#}");
                }
            }
            ack
        }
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
    ensure!(!over_budget, anyhow!("budget exhausted").context(Refused));
    Ok(SealedRequest { job_id: job.id, body: sealed })
}

/// Execute the first `allowed` of a report's organization actions.
async fn execute(state: &Arc<AppState>, job: &Job, actions: &[OrgAction], allowed: usize) -> Vec<OrgActionResult> {
    let mut results = Vec::new();
    for (i, action) in actions.iter().enumerate() {
        let res = async {
            ensure!(i < allowed, "organization action limit for this job reached");
            crate::org_actions::execute(state, &state.gh().await?, job, action).await
        };
        let (ok, detail) = match res.await {
            Ok(detail) => (true, detail),
            Err(e) => (false, format!("{e:#}")),
        };
        results.push(OrgActionResult { action: action.clone(), ok, detail });
    }
    results
}

fn base64_url(s: &str) -> Result<Vec<u8>> {
    use base64::Engine;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s.trim().trim_end_matches('='))?)
}
