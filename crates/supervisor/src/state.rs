use std::collections::HashMap;

use anyhow::Result;
use ellmender_core::attest::AttestedWorker;
use ellmender_core::compute::{InstanceHandle, WorkerProgram};
use ellmender_core::envelope::{Header, SupervisorKey};
use ellmender_core::gcp::GcpToken;
use ellmender_core::github::{App, Gh, Thread};
use ellmender_core::llm::Usage;
use ellmender_core::policy::{AwsCredentials, SecretPayload};
use ellmender_core::protocol::{ComputeTime, PypiIndex, ReportAck};
use ellmender_core::seal::Session;
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;

use crate::aws::Aws;
use crate::config::Config;
use crate::federation::{Federation, OnBehalf};
use crate::grants::Grants;
use crate::signin::SignIn;
use crate::store::{StateCipher, Store};
use crate::tasks::Dispatcher;

pub struct AppState {
    pub cfg: Config,
    pub key: SupervisorKey,
    pub webhook_secret: Vec<u8>,
    /// pypi.org API token (`pypi_token_file`), if publishing there is configured.
    pub pypi_token: Option<String>,
    /// test.pypi.org API token (`testpypi_token_file`), likewise.
    pub testpypi_token: Option<String>,
    /// npm access token (`npm_token_file`), if npm publishing is configured.
    pub npm_token: Option<String>,
    /// Without it, nobody can submit grants.
    pub sign_in: Option<SignIn>,
    pub app: App,
    pub http: reqwest::Client,
    /// Grants, jobs, locks, delivery ids, counters. A file in server mode, DynamoDB on Lambda.
    pub store: Store,
    /// Encrypts job records (worker session keys, funders' credentials) at rest.
    pub cipher: StateCipher,
    pub dispatcher: Dispatcher,
    /// The supervisor's own AWS access (Lambda mode only).
    pub aws: Option<Aws>,
    /// How the supervisor identifies itself to funders' clouds.
    pub federation: Federation,
    /// Per-process cache of funders' GCP access tokens, by job id.
    pub gcp_tokens: Mutex<HashMap<String, (GcpToken, i64)>>,
    /// The same for sessions of funders' AWS roles.
    pub aws_sessions: Mutex<HashMap<String, (AwsCredentials, i64)>>,
}

impl AppState {
    pub async fn gh(&self) -> Result<Gh> {
        self.app.client().await
    }

    /// The API token for a Python package index, if publishing there is configured.
    pub fn pypi_token(&self, index: PypiIndex) -> Option<&str> {
        match index {
            PypiIndex::Pypi => self.pypi_token.as_deref(),
            PypiIndex::Testpypi => self.testpypi_token.as_deref(),
        }
    }

    pub fn grants(&self) -> Grants<'_> {
        Grants { store: &self.store, key: &self.key }
    }
}

/// Set once a job is being finished; each step is claimed before it is done, so concurrent
/// finishers (a worker's final report, the tick) never settle or publish twice.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finishing {
    pub summary: String,
    pub by_worker: bool,
    pub at: i64,
    #[serde(default)]
    pub settled: bool,
    #[serde(default)]
    pub published: bool,
}

/// The job's sandbox VM: runs the tools, holds no credentials, and may be replaced at any time.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Sandbox {
    /// 1-based number of the current VM.
    pub number: u32,
    pub instance: Option<InstanceHandle>,
    pub attested: Option<AttestedWorker>,
    /// What the proxy needs to reach it, known once it has attested.
    pub endpoint: Option<Endpoint>,
    /// Why there will be no further VM.
    pub unavailable: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Endpoint {
    pub address: String,
    pub channel_key: [u8; 32],
    /// The key the VM attested with.
    #[serde(default)]
    pub worker_pk: String,
}

/// What a proxy needs to be answered again, if it did not get the first answer.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Handshake {
    /// The key it attested with.
    pub worker_pk: String,
    pub supervisor_epk: String,
}

/// The latest report of a job's current proxy, so that a repetition is not acted on again.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BookedReport {
    pub number: u32,
    pub at: i64,
    /// Missing while its organization actions run, or if they were interrupted.
    pub ack: Option<ReportAck>,
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Endpoint({})", self.address)
    }
}

/// SHA-256 of the constitution and of the reviewer's prompt in a job's worker.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Prompts {
    pub constitution: String,
    pub reviewer: String,
}

/// An in-flight job, kept (encrypted) in the state store between requests.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Job {
    pub id: String,
    pub header: Header,
    pub secret: SecretPayload,
    pub thread: Thread,
    pub thread_key: String,
    pub prompt: String,
    pub audit_dir: String,
    pub audit_url: String,
    pub started_at: i64,
    /// When the launch of the current proxy VM began (0 in older records).
    #[serde(default)]
    pub launched_at: i64,
    pub deadline: i64,
    pub max_llm_usd: f64,
    /// The proxy VM.
    pub instance: Option<InstanceHandle>,
    pub sandbox: Sandbox,
    /// Every change has to be approved by a reviewer (`Config::review_changes` when the job started).
    #[serde(default)]
    pub review: bool,
    /// The VM for the approved script that runs now or ran last. Number 0: there was none yet.
    #[serde(default)]
    pub runner: Sandbox,
    /// When the current runner VM was requested.
    #[serde(default)]
    pub runner_since: Option<i64>,
    /// The longest that the current one may exist.
    #[serde(default)]
    pub runner_max_secs: i64,
    /// How long earlier runner VMs existed.
    #[serde(default)]
    pub runner_seconds: i64,
    /// Where `deadline` comes from, if `review`.
    #[serde(default)]
    pub time: ComputeTime,
    /// At on-demand list prices.
    #[serde(default)]
    pub runner_usd_per_hour: f64,
    /// Set once the proxy has attested. A job accepts exactly one attested proxy per attempt.
    pub session: Option<Session>,
    #[serde(default)]
    pub handshake: Option<Handshake>,
    pub attested: Option<AttestedWorker>,
    /// The program of all its VMs, chosen when the job started. None only in insecure dev mode.
    #[serde(default)]
    pub worker: Option<WorkerProgram>,
    /// What its VMs run ([`WorkerProgram::boot_script`]), from when the job started: another version of the supervisor
    /// may have another one. None in older records.
    #[serde(default)]
    pub boot_script: Option<String>,
    /// What the proxy said about its prompts.
    #[serde(default)]
    pub prompts: Prompts,
    pub github_repos: Vec<String>,
    /// Usage reported by the current proxy (proxies report cumulative usage for their attempt).
    pub usage: Usage,
    /// Usage of earlier, interrupted attempts.
    pub usage_base: Usage,
    /// 1-based number of the current proxy VM.
    pub attempts: u32,
    /// Sandbox VMs lost so far (mostly spot reclamations).
    pub interruptions: u32,
    pub org_actions_done: usize,
    #[serde(default)]
    pub last_report: Option<BookedReport>,
    pub finishing: Option<Finishing>,
    /// Whose request this is, of the grant's beneficiaries. Empty in older records.
    #[serde(default)]
    pub requester: String,
    #[serde(default)]
    pub funder_id: Option<u64>,
    /// At on-demand list prices.
    #[serde(default)]
    pub compute_usd_per_hour: f64,
    /// The bucket for the live transcript (`grants::LiveView`).
    #[serde(default)]
    pub live_bucket: Option<String>,
    /// Chosen when the job starts (`models`); it keeps it. Empty in older records.
    #[serde(default)]
    pub model: String,
    /// Why it is not the operator's best one.
    #[serde(default)]
    pub model_note: Option<String>,
}

impl Job {
    pub fn boot_script(&self) -> Result<String> {
        match (&self.boot_script, &self.worker) {
            (Some(script), _) => Ok(script.clone()),
            (None, Some(worker)) => Ok(worker.boot_script()),
            (None, None) => anyhow::bail!("the job has no worker program"),
        }
    }

    pub fn requester(&self) -> &str {
        if self.requester.is_empty() { &self.header.beneficiaries[0] } else { &self.requester }
    }

    pub fn on_behalf(&self) -> OnBehalf<'_> {
        OnBehalf { funder_id: self.funder_id, beneficiary: &self.header.beneficiaries[0] }
    }

    pub fn model(&self) -> &'static ellmender_core::policy::Model {
        let id = if self.model.is_empty() { self.secret.model.as_deref().unwrap_or_default() } else { &self.model };
        ellmender_core::policy::model(id).unwrap_or(&ellmender_core::policy::MODELS[0])
    }

    pub fn total_usage(&self) -> Usage {
        let mut u = self.usage_base.clone();
        u.add(&self.usage);
        u
    }

    /// Retire the current runner VM, if there is one. Returns what has to be terminated.
    pub fn stop_runner(&mut self, now: i64) -> Option<InstanceHandle> {
        let total = self.runner_seconds_until(now);
        if self.review {
            self.time.charge(total - self.runner_seconds);
            self.deadline = self.time.deadline();
        }
        self.runner_seconds = total;
        self.runner_since = None;
        self.runner.endpoint = None;
        self.runner.unavailable.get_or_insert_with(|| "it was stopped".into());
        self.runner.instance.take()
    }

    pub fn runner_seconds_until(&self, now: i64) -> i64 {
        self.runner_seconds + self.runner_since.map_or(0, |since| (now - since).clamp(0, self.runner_max_secs))
    }

    /// Whether the next sandbox VM is a spot VM: as the grant says, until two were lost. The proxy
    /// never is: it is cheap, and losing it loses the agent's conversation.
    pub fn use_spot(&self) -> bool {
        self.header.spot && self.interruptions < 2
    }
}
