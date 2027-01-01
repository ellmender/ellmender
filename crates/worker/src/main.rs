//! The ellmender worker. Runs inside the attested VMs of a job in the funder's cloud account. Both
//! attest to the supervisor with a fresh key, then:
//!
//! * the **proxy** receives the job over the attested channel, runs the maintainer agent loop with
//!   the pinned model, and reports everything back to the supervisor for publication;
//! * the **sandbox** executes the proxy's tool calls (`sandbox::server`). A **runner** does the same for a
//!   single script that the reviewer approved (`review`).

mod attestation;
mod codex;
mod journal;
mod live;
mod push;
mod review;
mod sandbox;
mod storage;
mod supervisor;
mod tools;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{bail, Context, Result};
use base64::Engine;
use clap::Parser;
use ellmender_core::compute::Role;
use ellmender_core::llm::{LlmClient, LlmCredentials, Message};
use ellmender_core::protocol::{Hello, HelloResponse, JobSpec, OrgAction, Report, ReportAck, ReportKind, SandboxSpec, SourceAccess};
use ellmender_core::seal::{binding_nonce, Direction, Session, WorkerKey};
use ellmender_core::{now_unix, prompt, transcript};
use serde_json::{json, Value};

use journal::Journal;
use supervisor::Supervisor;
use tools::Gate;

#[derive(Parser)]
#[command(version, about = "ellmender worker (runs inside the attested worker VM)")]
struct Cli {
    /// Job id. Read from instance metadata (GCP) or user data (AWS) when not given.
    #[arg(long, env = "ELLMENDER_JOB_ID")]
    job_id: Option<String>,
    /// Supervisor URL. Read from instance metadata (GCP) or user data (AWS) when not given.
    #[arg(long, env = "ELLMENDER_SUPERVISOR_URL")]
    supervisor_url: Option<String>,
    /// proxy, sandbox or runner. Read from instance metadata (GCP) or user data (AWS) when not given.
    #[arg(long, env = "ELLMENDER_ROLE")]
    role: Option<Role>,
    #[arg(long, value_enum, env = "ELLMENDER_PLATFORM", default_value = "gcp-shielded-vm")]
    platform: attestation::Platform,
    #[arg(long, env = "ELLMENDER_WORKDIR", default_value = "/work")]
    workdir: PathBuf,
    /// Sandbox role: run commands without namespaces of their own, which need root (development only).
    #[arg(long)]
    no_isolation: bool,
    #[arg(long, default_value_t = 400)]
    max_turns: usize,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
    // Started by Codex CLI as its MCP server (see codex.rs).
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if args.get(1).is_some_and(|a| a == "mcp-bridge") {
        let set = args.get(3).and_then(|s| s.to_str()).context("mcp-bridge needs the tool set")?;
        let set = <codex::ToolSet as clap::ValueEnum>::from_str(set, false).map_err(anyhow::Error::msg)?;
        return codex::bridge(Path::new(args.get(2).context("mcp-bridge needs the socket path")?), set).await;
    }
    let mut cli = Cli::parse();
    let http = reqwest::Client::builder().user_agent("ellmender-worker").timeout(std::time::Duration::from_secs(900)).build()?;
    if cli.job_id.is_none() || cli.supervisor_url.is_none() || cli.role.is_none() {
        let boot = match cli.platform {
            attestation::Platform::AwsNitroTpm => attestation::boot_info_from_imds(&http).await?,
            attestation::Platform::GcpShieldedVm => attestation::boot_info_from_gce_metadata(&http).await?,
            attestation::Platform::InsecureDev => bail!("--job-id, --supervisor-url and --role are required"),
        };
        cli.job_id.get_or_insert(boot.job_id);
        cli.supervisor_url.get_or_insert(boot.supervisor_url);
        cli.role.get_or_insert(boot.role);
    }
    let job_id = cli.job_id.clone().expect("set above");
    let role = cli.role.expect("set above");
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

    // Listen before attesting: the proxy may call as soon as the supervisor knows the address.
    let listener = match role {
        Role::Proxy => None,
        Role::Sandbox | Role::Runner => Some(tokio::net::TcpListener::bind(("0.0.0.0", sandbox::PORT)).await?),
    };

    // Attest with a fresh key, bound to this job and role.
    let key = WorkerKey::generate();
    let pk = key.public();
    let nonce = binding_nonce(&job_id, role, &pk);
    let evidence = attestation::evidence(cli.platform, &nonce, &pk).await?;
    if let ellmender_core::protocol::Evidence::GcpShieldedVm(ev) = &evidence {
        // Boot measurements are public; operators pin them from this line (worker-image README).
        let pcr = |i: u32| ev.pcrs.get(&i).map(String::as_str).unwrap_or("-");
        tracing::info!("attesting as {} with SHA-256 PCR4={} PCR7={} PCR8={} PCR11={}", role.name(), pcr(4), pcr(7), pcr(8), pcr(11));
    }
    let hello = Hello {
        job_id: job_id.clone(),
        role,
        address: listener.is_some().then(sandbox::server::internal_address).transpose()?,
        worker_pk: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pk),
        evidence,
        can_review: true,
    };
    let hello_resp: HelloResponse =
        supervisor::post(&http, &format!("{url}/v1/worker/hello"), &hello, supervisor::MAX_TRIES).await.context("attesting")?;
    let session = key.accept(&hello_resp.supervisor_epk)?;
    if let Some(listener) = listener {
        let spec: SandboxSpec = session.open_json(Direction::SupervisorToWorker, &job_id, &hello_resp.job)?;
        // From here on this VM runs untrusted code, and must never attest again.
        attestation::taint(cli.platform).await?;
        tracing::info!("{} ready", role.name());
        let server = sandbox::server::Server {
            job_id,
            session: Session::from_secret(&spec.channel_key),
            work: std::fs::canonicalize(&cli.workdir)?,
            isolate: !cli.no_isolation,
            git_base: "https://github.com".into(),
            last: Default::default(),
        };
        return sandbox::server::serve(server, listener).await;
    }
    let spec: JobSpec = session.open_json(Direction::SupervisorToWorker, &job_id, &hello_resp.job)?;
    anyhow::ensure!(
        spec.system_prompt_sha256 == prompt::constitution_sha256(),
        "supervisor and worker disagree on the constitution"
    );
    tracing::info!(job = %spec.job_id, repo = %spec.repo, "job received");

    let sup = Arc::new(Supervisor::new(http.clone(), url, job_id.clone(), session, spec.credentials.clone()));
    let mut journal = Journal::new(&spec);
    if spec.credentials.live.is_some() {
        journal.live = Some(live::Live::start(sup.clone(), spec.transcripts_dir.clone(), spec.attempt));
    }
    let outcome = run(&cli, &http, &sup, spec, &mut journal).await;
    if let Err(e) = &outcome {
        tracing::error!("job failed: {e:#}");
        if let Err(e) = journal.close(&sup, Some(&format!("{e:#}"))).await {
            tracing::error!("{e:#}");
        }
        let _ = report(&sup, ReportKind::Final, &journal, vec![], format!("The worker failed: {e:#}")).await;
    }
    outcome
}

async fn run(
    cli: &Cli,
    http: &reqwest::Client,
    sup: &Arc<Supervisor>,
    spec: JobSpec,
    journal: &mut Journal,
) -> Result<()> {
    let system = prompt::system_prompt(&spec.org, &spec.repo, &spec.beneficiary, &spec.audit_url, &spec.transcripts_repo);
    let (system, review) = match &spec.review {
        None => (system, None),
        Some(r) => {
            anyhow::ensure!(r.reviewer_prompt_sha256 == prompt::reviewer_sha256(), "supervisor and worker disagree on the reviewer's prompt");
            let reviewer = review::Reviewer::new(http.clone(), sup.clone(), spec.llm.clone(), prompt::reviewer_prompt(&spec.org), cli.workdir.clone());
            let review = tools::Review { reviewer, job_id: spec.job_id.clone(), runners: r.last_runner, time: r.time, commits: Default::default() };
            (format!("{system}\n{}", prompt::REVIEWED_WORK), Some(review))
        }
    };
    let mut tb = tools::Toolbox {
        org: spec.org.clone(),
        commit_trailer: transcript::commit_trailer(&spec.transcripts_repo, &spec.transcripts_dir),
        sup: sup.clone(),
        sandbox: sandbox::client::Client::new(sup.clone(), spec.job_id.clone()),
        clones: Default::default(),
        pending_org_actions: vec![],
        finished: None,
        deadline: spec.deadline,
        review,
    };
    let tool_defs = tools::definitions(tb.review.is_some());

    let resume = match &spec.resume_context {
        Some(ctx) => format!(
            "\n\n---\nThis is attempt {} of this job: the VMs of earlier attempts were lost or never started working. \
             Their workspaces are gone; anything they pushed or posted on GitHub remains. Before continuing, check the \
             current state on GitHub (branches, pull requests, comments). Condensed record of the earlier attempts:\n\n{}",
            spec.attempt,
            if ctx.is_empty() { "(none: they published no transcript)" } else { ctx },
        ),
        None => String::new(),
    };
    let kickoff = format!(
        "{}\n\n---\nYou have been funded to work on the proposal above. Repositories of `{}` you may write to in this job: {}.\n\
         Budget: about ${:.2} of LLM usage; hard deadline in {} minutes. Investigate, decide, act, then post a summary \
         comment in the thread (issue/discussion {:?} #{} in {}) and call `finish`.",
        spec.prompt,
        spec.org,
        spec.credentials.github_repos.join(", "),
        spec.max_llm_usd,
        (spec.deadline - now_unix()) / 60,
        spec.thread.kind,
        spec.thread.number,
        spec.repo,
    ) + &spec.credentials.source.as_ref().map(|s| own_source(&spec.org, s)).unwrap_or_default()
        + &resume;
    if matches!(spec.llm.creds, LlmCredentials::Chatgpt { .. }) {
        let exe = std::env::current_exe()?;
        let out = codex::run(&exe, sup, &spec, &system, &kickoff, &cli.workdir, &mut tb, journal).await?;
        return wrap_up(sup, &spec, &mut tb, journal, out).await;
    }
    let mut llm = LlmClient::new(http.clone(), spec.llm.clone())?;
    let mut messages = Vec::new();
    say(&mut messages, journal, "user", json!([{"type": "text", "text": kickoff}]));
    let mut llm_expiry = spec.credentials.expires_at;
    let mut remaining = spec.max_llm_usd;
    let mut nudges = 0;
    let mut stop_reason = String::new();

    for _ in 0..cli.max_turns {
        if now_unix() > tb.deadline - 300 {
            stop_reason = "deadline reached".into();
            break;
        }
        if journal.usage.usd(llm.model) > remaining * 0.9 {
            stop_reason = "LLM budget nearly exhausted".into();
            break;
        }
        let creds = sup.credentials().await?;
        if let (Some(access), true) = (creds.llm, creds.expires_at != llm_expiry) {
            llm = LlmClient::new(http.clone(), access)?;
            llm_expiry = creds.expires_at;
        }
        let resp = llm.create(&system, &tool_defs, &messages).await?;
        journal.usage.add(&resp.usage);
        say(&mut messages, journal, "assistant", resp.content.clone());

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

        // A redaction takes back the whole turn, so no other call of the turn runs.
        let mut refused = None;
        if let Some((_, _, input)) = uses.iter().find(|(_, name, _)| name == journal::REDACT) {
            match journal.redact(input) {
                Ok(()) => {
                    messages = journal.messages();
                    continue;
                }
                Err(e) => refused = Some(format!("error: {e:#}")),
            }
        } else if let Err(e) = journal.check_not_held() {
            refused = Some(format!("error: {e:#}"));
        }
        let only_call = uses.len() == 1;

        // Before any call of the turn runs, so that the approvals can be published with the decisions.
        let mut gates = Vec::new();
        for (_, name, input) in &uses {
            let gate = match &refused {
                Some(_) => Ok(Gate::Open), // not run anyway
                None => tb.gate(name, input, &mut journal.usage).await,
            };
            if let Ok(Gate::Approved(reason)) = &gate {
                journal.push(approval(name, reason));
            }
            gates.push(match gate {
                Ok(Gate::Refused(reason)) => Some(format!("error: {:#}", self::refused(&reason))),
                Ok(_) => None,
                Err(e) => Some(format!("error: {e:#}")),
            });
        }
        let decided = journal.len();

        let mut results: Vec<Value> = Vec::new();
        for ((id, name, input), closed) in uses.into_iter().zip(gates) {
            let (content, is_error) = match refused.as_ref().or(closed.as_ref()) {
                Some(e) => (e.clone(), true),
                None => {
                    // The model's decision is public before it takes effect. Results of other calls
                    // in this turn are not: the model has not seen them, and may have to redact them.
                    if tb.has_external_effect(&name, &input) {
                        journal.flush_before(sup, decided).await?;
                    }
                    match tb.call(&name, &input).await {
                        Ok(out) => (out, false),
                        Err(e) => (format!("error: {e:#}"), true),
                    }
                }
            };
            let result = json!({"type": "tool_result", "tool_use_id": id, "content": content, "is_error": is_error});
            journal.push(json!({"role": "user", "content": [result.clone()]}));
            results.push(result);
        }

        if !tb.pending_org_actions.is_empty() {
            journal.flush_before(sup, decided).await?;
            let org_actions = std::mem::take(&mut tb.pending_org_actions);
            let ack = report(sup, ReportKind::Progress, journal, org_actions, String::new()).await?;
            remaining = ack.remaining_llm_usd + journal.usage.usd(llm.model);
            if ack.org_action_results.iter().any(|r| r.ok) {
                sup.invalidate_credentials().await; // the job's repositories may have changed
            }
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
        messages.push(Message { role: "user".into(), content: Value::Array(results) });
        if tb.finished.is_some() {
            // The model has not seen the results of other calls in this turn.
            journal.acknowledge(if only_call { journal.len() } else { decided });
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

/// For readers of the transcript: published with the call, before it takes effect.
fn approval(tool: &str, reason: &str) -> Value {
    json!({"role": "system", "content": format!("The reviewer approved this call of {tool}: {reason}")})
}

/// What the model is told. It may propose again.
fn refused(reason: &str) -> anyhow::Error {
    anyhow::anyhow!("the reviewer refused this, so nothing was done. Its reason: {reason}")
}

/// How a job changes the ellmender itself. The token for the source repository enforces it.
fn own_source(org: &str, s: &SourceAccess) -> String {
    let SourceAccess { repo, fork, .. } = s;
    format!(
        "\n\n`{org}/{repo}` is your own source code. There you can only open and update pull requests, review, and \
         comment on issues; you cannot push, merge or release. If this job is to change it, work in its fork `{org}/{fork}`: \
         first bring the fork up to date (POST /repos/{org}/{fork}/merge-upstream with body {{\"branch\": \"<default branch>\"}}), \
         then clone the fork, push a new branch to it, and open the pull request with POST /repos/{org}/{repo}/pulls and \
         \"head\": \"{org}:<branch>\", \"head_repo\": \"{org}/{fork}\", \"maintainer_can_modify\": false (GitHub refuses it \
         otherwise). Never merge anything into the fork's default branch; it only \
         follows `{org}/{repo}`. A human reviews and merges these pull requests, so finish when yours is ready and its \
         checks pass; do not wait for the merge. Point out changes to permissions, attestation, deployment or workflows \
         in its description."
    )
}

/// Publish the rest of the transcript, as far as the model acknowledged it, and report. Without a
/// `finish` call, tell the thread why the work stopped.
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
            // The comment is an external effect too, and the final report ends the job.
            match journal.close(sup, None).await {
                Ok(_) => {
                    if let Ok(gh) = sup.gh().await {
                        if let Ok(thread) = gh.thread(&spec.repo, &spec.thread).await {
                            let _ = gh.comment(&thread, &text).await;
                        }
                    }
                }
                Err(e) => tracing::warn!("not commenting, the transcript could not be published: {e:#}"),
            }
            text
        }
    };
    journal.close(sup, None).await?;
    report(sup, ReportKind::Final, journal, vec![], summary).await.context("final report")?;
    Ok(())
}

/// Tell the supervisor about usage and organization actions, after the transcript was published.
async fn report(sup: &Supervisor, kind: ReportKind, journal: &Journal, org_actions: Vec<OrgAction>, summary: String) -> Result<ReportAck> {
    sup.report(Report { number: 0, kind, usage: journal.usage.clone(), org_actions, summary }).await
}
