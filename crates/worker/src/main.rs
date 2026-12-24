//! The ellmender worker. Runs inside an attested VM in the funder's cloud account:
//! attests, receives the job over the attested channel, runs the maintainer agent loop with the
//! pinned model, and reports everything back to the supervisor for publication.

mod attestation;
mod codex;
mod journal;
mod storage;
mod tools;

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use base64::Engine;
use clap::Parser;
use ellmender_core::github::Gh;
use ellmender_core::llm::{LlmClient, LlmCredentials, Message};
use ellmender_core::protocol::{Hello, HelloResponse, JobSpec, Report, ReportAck, ReportKind, SealedRequest};
use ellmender_core::seal::{binding_nonce, Direction, Session, WorkerKey};
use ellmender_core::{now_unix, prompt};
use serde_json::{json, Value};

use journal::Journal;

#[derive(Parser)]
#[command(version, about = "ellmender worker (runs inside the attested worker VM)")]
struct Cli {
    /// Job id. Read from instance metadata (GCP) or user data (AWS) when not given.
    #[arg(long, env = "ELLMENDER_JOB_ID")]
    job_id: Option<String>,
    /// Supervisor URL. Read from instance metadata (GCP) or user data (AWS) when not given.
    #[arg(long, env = "ELLMENDER_SUPERVISOR_URL")]
    supervisor_url: Option<String>,
    #[arg(long, value_enum, env = "ELLMENDER_PLATFORM", default_value = "gcp-shielded-vm")]
    platform: attestation::Platform,
    #[arg(long, env = "ELLMENDER_WORKDIR", default_value = "/work")]
    workdir: PathBuf,
    /// Run tool commands without the bubblewrap sandbox (development only).
    #[arg(long)]
    no_sandbox: bool,
    #[arg(long, default_value_t = 400)]
    max_turns: usize,
}

struct Supervisor {
    http: reqwest::Client,
    url: String,
    job_id: String,
    session: Session,
}

impl Supervisor {
    async fn report(&self, report: &Report) -> Result<ReportAck> {
        let mut report = report.clone();
        fit_report(&mut report, MAX_REPORT_JSON);
        let body = self.session.seal_json(Direction::WorkerToSupervisor, &self.job_id, &report)?;
        let resp = self
            .http
            .post(format!("{}/v1/worker/report", self.url))
            .json(&SealedRequest { job_id: self.job_id.clone(), body })
            .send()
            .await?;
        if !resp.status().is_success() {
            bail!("supervisor rejected report: {} {}", resp.status(), resp.text().await.unwrap_or_default());
        }
        let sealed: SealedRequest = resp.json().await?;
        self.session.open_json(Direction::SupervisorToWorker, &self.job_id, &sealed.body)
    }
}

/// Reports travel encrypted and base64-encoded (about x1.4) and must stay below the 6 MB request
/// limit of Lambda function URLs.
const MAX_REPORT_JSON: usize = 3_500_000;

/// Vertex access tokens expire. The supervisor hands them out with at least 20 minutes left, so
/// they are renewed when the last contact is this long ago.
const RENEW_AFTER: std::time::Duration = std::time::Duration::from_secs(15 * 60);

/// Shorten the longest strings in the transcript until the report fits. The full text of tool
/// output is rarely needed in the audit log; the beginning is kept.
fn fit_report(report: &mut Report, max: usize) {
    fn clip(v: &mut serde_json::Value, cap: usize) {
        match v {
            serde_json::Value::String(s) if s.len() > cap => {
                let mut cut = cap;
                while !s.is_char_boundary(cut) {
                    cut -= 1;
                }
                let dropped = s.len() - cut;
                s.truncate(cut);
                s.push_str(&format!("\n[… {dropped} bytes omitted from the report …]"));
            }
            serde_json::Value::Array(a) => a.iter_mut().for_each(|x| clip(x, cap)),
            serde_json::Value::Object(o) => o.values_mut().for_each(|x| clip(x, cap)),
            _ => {}
        }
    }
    let mut cap = 200_000;
    while serde_json::to_vec(&*report).map(|v| v.len()).unwrap_or(0) > max && cap >= 1_000 {
        report.transcript.iter_mut().for_each(|e| clip(e, cap));
        cap /= 2;
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    // Started by Codex CLI as its MCP server (see codex.rs).
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if args.get(1).is_some_and(|a| a == "mcp-bridge") {
        return codex::bridge(Path::new(args.get(2).context("mcp-bridge needs the socket path")?)).await;
    }
    let mut cli = Cli::parse();
    let http = reqwest::Client::builder().user_agent("ellmender-worker").timeout(std::time::Duration::from_secs(900)).build()?;
    if cli.job_id.is_none() || cli.supervisor_url.is_none() {
        let boot = match cli.platform {
            attestation::Platform::AwsNitroTpm => attestation::boot_info_from_imds(&http).await?,
            attestation::Platform::GcpShieldedVm => attestation::boot_info_from_gce_metadata(&http).await?,
            attestation::Platform::InsecureDev => bail!("--job-id and --supervisor-url are required"),
        };
        cli.job_id.get_or_insert(boot.job_id);
        cli.supervisor_url.get_or_insert(boot.supervisor_url);
    }
    let job_id = cli.job_id.clone().expect("set above");
    let url = cli.supervisor_url.as_deref().expect("set above").trim_end_matches('/').to_string();
    // A release may pin its supervisor at build time, so that a funder cannot point the worker
    // at another server through VM metadata / user data.
    if let Some(pinned) = option_env!("ELLMENDER_PINNED_SUPERVISOR_URL") {
        anyhow::ensure!(url == pinned.trim_end_matches('/'), "this worker release only talks to {pinned}");
    }

    // Nothing written in this VM may reach storage the funder can read: every mount must be in
    // memory, read-only dm-verity, or encrypted with a key generated at boot (storage.rs).
    tokio::fs::create_dir_all(&cli.workdir).await?;
    if !matches!(cli.platform, attestation::Platform::InsecureDev) {
        let workdir = std::fs::canonicalize(&cli.workdir)?;
        storage::check(&storage::Live, &workdir)?;
    }

    // 1. Attest with a fresh key, bound to this job.
    let key = WorkerKey::generate();
    let pk = key.public();
    let nonce = binding_nonce(&job_id, &pk);
    let evidence = attestation::evidence(cli.platform, &nonce, &pk).await?;
    if let ellmender_core::protocol::Evidence::GcpShieldedVm(ev) = &evidence {
        // Boot measurements are public; operators pin them from this line (worker-image README).
        let pcr = |i: u32| ev.pcrs.get(&i).map(String::as_str).unwrap_or("-");
        tracing::info!("attesting with SHA-256 PCR4={} PCR7={} PCR11={}", pcr(4), pcr(7), pcr(11));
    }
    let hello = Hello {
        job_id: job_id.clone(),
        worker_pk: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pk),
        evidence,
    };
    let resp = http.post(format!("{url}/v1/worker/hello")).json(&hello).send().await?;
    if !resp.status().is_success() {
        bail!("supervisor rejected attestation: {} {}", resp.status(), resp.text().await.unwrap_or_default());
    }
    let hello_resp: HelloResponse = resp.json().await?;
    let session = key.accept(&hello_resp.supervisor_epk)?;
    let spec: JobSpec = session.open_json(Direction::SupervisorToWorker, &job_id, &hello_resp.job)?;
    anyhow::ensure!(
        spec.system_prompt_sha256 == prompt::constitution_sha256(),
        "supervisor and worker disagree on the constitution"
    );
    tracing::info!(job = %spec.job_id, repo = %spec.repo, "job received");

    let sup = Supervisor { http: http.clone(), url, job_id, session };
    tokio::fs::create_dir_all(&cli.workdir).await?;
    let (preempt_tx, preempt_rx) = tokio::sync::watch::channel(false);
    attestation::watch_preemption(cli.platform, http.clone(), preempt_tx);
    let mut journal = Journal::default();
    let outcome = run(&cli, &http, &sup, spec, preempt_rx, &mut journal).await;
    if let Err(e) = &outcome {
        tracing::error!("job failed: {e:#}");
        journal.push(json!({"role": "system", "content": format!("worker error: {e:#}")}));
        let _ = journal.flush(&sup, ReportKind::Final, vec![], format!("The worker failed: {e:#}")).await;
    }
    outcome
}

/// Run `fut` unless the VM is being reclaimed first.
async fn unless_preempted<T>(rx: &mut tokio::sync::watch::Receiver<bool>, fut: impl std::future::Future<Output = T>) -> Option<T> {
    if *rx.borrow() {
        return None;
    }
    tokio::select! {
        v = fut => Some(v),
        _ = rx.wait_for(|p| *p) => None,
    }
}

async fn run(
    cli: &Cli,
    http: &reqwest::Client,
    sup: &Supervisor,
    spec: JobSpec,
    mut preempted: tokio::sync::watch::Receiver<bool>,
    journal: &mut Journal,
) -> Result<()> {
    let system = prompt::system_prompt(&spec.org, &spec.repo, &spec.beneficiary, &spec.audit_url);
    let mut tb = tools::Toolbox {
        work: cli.workdir.clone(),
        org: spec.org.clone(),
        repos: spec.github_repos.clone(),
        gh: Gh::new(http.clone(), spec.github_token.clone()),
        token: spec.github_token.clone(),
        sandbox: !cli.no_sandbox,
        pending_org_actions: vec![],
        finished: None,
    };
    let tool_defs = tools::definitions();

    let resume = match &spec.resume_context {
        Some(ctx) => format!(
            "\n\n---\nThis is attempt {} of this job: earlier workers were interrupted (spot capacity was reclaimed). \
             Their local checkouts are gone; anything they pushed or posted on GitHub remains. Before continuing, check the \
             current state on GitHub (branches, pull requests, comments). Condensed record of the earlier attempts:\n\n{ctx}",
            spec.attempt
        ),
        None => String::new(),
    };
    let kickoff = format!(
        "{}\n\n---\nYou have been funded to work on the proposal above. Repositories of `{}` you may write to in this job: {}.\n\
         Budget: about ${:.2} of LLM usage; hard deadline in {} minutes. Investigate, decide, act, then post a summary \
         comment in the thread (issue/discussion {:?} #{} in {}) and call `finish`.",
        spec.prompt,
        spec.org,
        spec.github_repos.join(", "),
        spec.max_llm_usd,
        (spec.deadline - now_unix()) / 60,
        spec.thread.kind,
        spec.thread.number,
        spec.repo,
    ) + &resume;
    if matches!(spec.llm.creds, LlmCredentials::Chatgpt { .. }) {
        let exe = std::env::current_exe()?;
        let out = codex::run(&exe, sup, &spec, &system, &kickoff, &mut tb, &mut preempted, journal).await?;
        if out.interrupted {
            return report_interrupted(sup, journal).await;
        }
        return wrap_up(sup, &spec, &mut tb, journal, out.stop_reason).await;
    }
    let mut llm = LlmClient::new(http.clone(), spec.llm.clone())?;
    let mut messages = Vec::new();
    say(&mut messages, journal, "user", json!([{"type": "text", "text": kickoff}]));
    let renews = matches!(spec.llm.creds, LlmCredentials::Vertex { .. });
    let mut last_contact = std::time::Instant::now();
    let mut remaining = spec.max_llm_usd;
    let mut nudges = 0;
    let mut stop_reason = String::new();

    for _ in 0..cli.max_turns {
        if now_unix() > spec.deadline - 300 {
            stop_reason = "deadline reached".into();
            break;
        }
        if journal.usage.usd(llm.model) > remaining * 0.9 {
            stop_reason = "LLM budget nearly exhausted".into();
            break;
        }
        if renews && last_contact.elapsed() > RENEW_AFTER {
            let ack = journal.renew_credentials(sup).await?;
            apply_ack(&ack, http, &mut tb, &mut llm, &mut remaining, journal)?;
            last_contact = std::time::Instant::now();
        }
        let Some(resp) = unless_preempted(&mut preempted, llm.create(&system, &tool_defs, &messages)).await else {
            return report_interrupted(sup, journal).await;
        };
        let resp = resp?;
        journal.usage.add(&resp.usage);
        let decision = say(&mut messages, journal, "assistant", resp.content.clone());

        if resp.stop_reason == "refusal" {
            stop_reason = "the model declined to continue".into();
            break;
        }
        let uses = resp.tool_uses();
        if uses.is_empty() {
            if nudges >= 2 {
                stop_reason = "the model stopped without calling finish".into();
                break;
            }
            nudges += 1;
            let text = "If you are done, post your summary comment in the thread and call `finish`. Otherwise continue.";
            say(&mut messages, journal, "user", json!([{"type": "text", "text": text}]));
            continue;
        }

        let mut results: Vec<Value> = Vec::new();
        for (id, name, input) in uses {
            // The model's decision is public before it takes effect. The flush itself is not cut
            // short by a preemption notice, which would publish the same entries twice.
            if tb.has_external_effect(&name, &input) && !journal.is_sent(decision) {
                let ack = journal.flush(sup, ReportKind::Progress, vec![], String::new()).await?;
                apply_ack(&ack, http, &mut tb, &mut llm, &mut remaining, journal)?;
                last_contact = std::time::Instant::now();
            }
            let Some(outcome) = unless_preempted(&mut preempted, tb.call(&name, &input)).await else {
                return report_interrupted(sup, journal).await;
            };
            let (content, is_error) = match outcome {
                Ok(out) => (out, false),
                Err(e) => (format!("error: {e:#}"), true),
            };
            let result = json!({"type": "tool_result", "tool_use_id": id, "content": content, "is_error": is_error});
            journal.push(json!({"role": "user", "content": [result.clone()]}));
            results.push(result);
        }

        // Org actions go to the supervisor, which publishes the transcript before executing them.
        if !tb.pending_org_actions.is_empty() || journal.is_large() {
            let org_actions = std::mem::take(&mut tb.pending_org_actions);
            let ack = journal.flush(sup, ReportKind::Progress, org_actions, String::new()).await?;
            apply_ack(&ack, http, &mut tb, &mut llm, &mut remaining, journal)?;
            last_contact = std::time::Instant::now();
            if !ack.org_action_results.is_empty() {
                let text = ack
                    .org_action_results
                    .iter()
                    .map(|r| format!("- {:?}: {} — {}", r.action, if r.ok { "done" } else { "refused" }, r.detail))
                    .collect::<Vec<_>>()
                    .join("\n");
                let decisions = json!({"type": "text", "text": format!("Supervisor decisions on your organization actions:\n{text}")});
                journal.push(json!({"role": "user", "content": [decisions.clone()]}));
                results.push(decisions);
            }
        }
        messages.push(Message { role: "user".into(), content: Value::Array(results) });
        if tb.finished.is_some() {
            break;
        }
    }

    wrap_up(sup, &spec, &mut tb, journal, stop_reason).await
}

/// Add a message to the conversation and to the journal; returns its journal index.
fn say(messages: &mut Vec<Message>, journal: &mut Journal, role: &str, content: Value) -> usize {
    let index = journal.push(json!({"role": role, "content": content.clone()}));
    messages.push(Message { role: role.into(), content });
    index
}

/// Take over the remaining budget and renewed credentials from the supervisor's reply.
fn apply_ack(
    ack: &ReportAck,
    http: &reqwest::Client,
    tb: &mut tools::Toolbox,
    llm: &mut LlmClient,
    remaining: &mut f64,
    journal: &Journal,
) -> Result<()> {
    *remaining = ack.remaining_llm_usd + journal.usage.usd(llm.model);
    if let Some(r) = &ack.refresh {
        if let Some(creds) = &r.llm {
            *llm = LlmClient::new(http.clone(), creds.clone())?;
        }
        tb.refresh(http, r);
    }
    Ok(())
}

/// Report the rest of the transcript. Without a `finish` call, tell the thread why the work stopped.
async fn wrap_up(
    sup: &Supervisor,
    spec: &JobSpec,
    tb: &mut tools::Toolbox,
    journal: &mut Journal,
    stop_reason: String,
) -> Result<()> {
    let summary = match tb.finished.take() {
        Some(s) => s,
        None => {
            let reason = if stop_reason.is_empty() { "turn limit reached".to_string() } else { stop_reason };
            let text = format!("I had to stop working on this proposal: {reason}. Work done so far is recorded in the audit log ({}).", spec.audit_url);
            // The comment is an external effect too, and the final report ends the VM.
            match journal.flush(sup, ReportKind::Progress, vec![], String::new()).await {
                Ok(ack) => {
                    if let Some(r) = &ack.refresh {
                        tb.refresh(&sup.http, r);
                    }
                    if let Ok(thread) = tb.gh.thread(&spec.repo, &spec.thread).await {
                        let _ = tb.gh.comment(&thread, &text).await;
                    }
                }
                Err(e) => tracing::warn!("not commenting, the transcript could not be published: {e:#}"),
            }
            text
        }
    };
    journal.flush(sup, ReportKind::Final, vec![], summary).await.context("final report")?;
    Ok(())
}

/// The VM is being reclaimed: hand the transcript so far to the supervisor, which resumes the
/// job on a new VM.
async fn report_interrupted(sup: &Supervisor, journal: &mut Journal) -> Result<()> {
    tracing::warn!("preemption notice received; reporting and stopping");
    journal.flush(sup, ReportKind::Interrupted, vec![], String::new()).await.context("interruption report")?;
    Ok(())
}

#[cfg(test)]
mod report_tests {
    use super::*;

    #[test]
    fn reports_are_shrunk_to_fit() {
        let mut r = Report {
            kind: ellmender_core::protocol::ReportKind::Progress,
            transcript: vec![json!({"role": "user", "content": [{"type": "tool_result", "content": "é".repeat(3_000_000)}]})],
            usage: Default::default(),
            org_actions: vec![],
            summary: String::new(),
        };
        fit_report(&mut r, 1_000_000);
        let len = serde_json::to_vec(&r).unwrap().len();
        assert!(len <= 1_000_000, "{len}");
        assert!(r.transcript[0].to_string().contains("bytes omitted"));
    }
}
