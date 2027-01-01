//! Messages between supervisor and worker (`/v1/worker/*`).

use serde::{Deserialize, Serialize};

use crate::compute::Role;
use crate::envelope::ThreadRef;
use crate::llm::{LlmAccess, Usage};
use crate::seal::Sealed;

/// Attestation evidence presented by a worker.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Evidence {
    /// vTPM quote of a GCP Shielded VM booted from a published worker image.
    GcpShieldedVm(crate::vtpm::GceEvidence),
    /// NitroTPM attestation document (COSE_Sign1, b64url) of an instance booted from a
    /// published attestable worker AMI.
    AwsNitroTpm { document: String },
    /// No attestation. Only accepted when the supervisor runs with `insecure_dev_mode = true`.
    InsecureDev,
}

/// `POST /v1/worker/hello`
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hello {
    pub job_id: String,
    pub role: Role,
    /// Sandbox VMs: the internal address (`ip:port`) where this VM's proxy reaches it.
    #[serde(default)]
    pub address: Option<String>,
    /// b64url X25519 public key; bound into the evidence via [`crate::seal::binding_nonce`].
    pub worker_pk: String,
    pub evidence: Evidence,
    /// This worker release knows [`ReviewSpec`]. An older one would ignore it and act without review.
    #[serde(default)]
    pub can_review: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HelloResponse {
    pub supervisor_epk: String,
    /// A sealed [`JobSpec`] for a proxy, [`SandboxSpec`] for a sandbox.
    pub job: Sealed,
}

/// All that a sandbox VM learns: the key by which it recognizes calls from its job's proxy.
#[derive(Clone, Serialize, Deserialize)]
pub struct SandboxSpec {
    #[serde(with = "crate::seal::key_b64")]
    pub channel_key: [u8; 32],
}

/// `POST /v1/worker/sandbox`, sealed proxy→supervisor.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SandboxRequest {
    /// The proxy can no longer reach the sandbox VM with this number: replace it.
    #[serde(default)]
    pub lost: Option<u32>,
}

/// `POST /v1/worker/runner`, sealed proxy→supervisor. Answered with a [`RunnerReply`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RunnerRequest {
    /// Runner VMs are numbered from 1 within a job. The first request with the next number starts that VM
    /// and ends the one before; further ones ask how it is.
    pub number: u32,
    /// The VM is no longer needed.
    #[serde(default)]
    pub stop: bool,
    /// The longest that the VM may exist; it is deleted then. Only for the first request.
    pub max_secs: i64,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct RunnerReply {
    pub vm: SandboxStatus,
    /// Changes when a VM has ended.
    pub time: ComputeTime,
}

/// How long a job with runner VMs may take. Both ends are UNIX times.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct ComputeTime {
    /// When the two permanent VMs will have used up the grant's compute budget. Each runner VM brings this forward.
    pub budget_end: i64,
    /// The latest end, whatever the budget.
    pub cap: i64,
    /// Price of a runner VM relative to the two permanent ones.
    pub runner_price: f64,
}

/// A worker must have made its final report this long before the job's deadline.
pub const REPORT_BEFORE_SECS: i64 = 120;
/// Left after a script at its longest, to merge its result and report.
const AFTER_RUNNER_SECS: i64 = 10 * 60;

impl ComputeTime {
    pub fn deadline(&self) -> i64 {
        self.budget_end.min(self.cap)
    }

    /// A runner VM existed for this long.
    pub fn charge(&mut self, secs: i64) {
        self.budget_end -= (secs as f64 * self.runner_price).ceil() as i64;
    }

    /// The longest that a runner VM started now may exist. The other VMs cost money at the same time.
    pub fn longest_runner(&self, now: i64) -> i64 {
        let affordable = (self.budget_end - AFTER_RUNNER_SECS - now) as f64 / (1.0 + self.runner_price);
        (affordable as i64).min(self.cap - AFTER_RUNNER_SECS - now).max(0)
    }
}

/// For jobs whose changes are reviewed.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReviewSpec {
    pub reviewer_prompt_sha256: String,
    /// Number of the job's last runner VM, 0 if it had none.
    pub last_runner: u32,
    pub time: ComputeTime,
}

/// Reply to a [`SandboxRequest`], and part of a [`RunnerReply`].
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum SandboxStatus {
    Starting,
    Ready {
        number: u32,
        address: String,
        #[serde(with = "crate::seal::key_b64")]
        channel_key: [u8; 32],
    },
    /// There will be no other sandbox VM for this job.
    Unavailable { reason: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobSpec {
    pub job_id: String,
    pub org: String,
    pub repo: String,
    pub thread: ThreadRef,
    pub beneficiary: String,
    /// The exact user prompt (thread rendered as markdown) that was published to the audit log.
    pub prompt: String,
    pub audit_url: String,
    /// Where the proxy publishes the transcript (`transcript`).
    pub transcripts_repo: String,
    pub transcripts_dir: String,
    pub system_prompt_sha256: String,
    pub llm: LlmAccess,
    pub credentials: Credentials,
    pub max_llm_usd: f64,
    /// UNIX time at which the worker must have reported its final result.
    pub deadline: i64,
    /// 1 for the first proxy VM of a job; higher if one was lost.
    #[serde(default = "one")]
    pub attempt: u32,
    /// For resumed jobs: a condensed account of what earlier workers did.
    #[serde(default)]
    pub resume_context: Option<String>,
    /// If set, a second model conversation has to approve every change outside the job's VMs.
    #[serde(default)]
    pub review: Option<ReviewSpec>,
}

fn one() -> u32 {
    1
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Credentials(..)")
    }
}

/// The package index of a Python release. Only these two are possible: no configurable URLs.
/// The default is for requests that do not name one (older workers): a version on
/// pypi.org can never be replaced, so publishing there must be asked for explicitly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum PypiIndex {
    /// pypi.org, for releases.
    Pypi,
    /// test.pypi.org, for trying out a release.
    #[default]
    Testpypi,
}

impl PypiIndex {
    /// The name in requests, configuration keys and audit records.
    pub fn id(self) -> &'static str {
        match self {
            PypiIndex::Pypi => "pypi",
            PypiIndex::Testpypi => "testpypi",
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            PypiIndex::Pypi => "PyPI",
            PypiIndex::Testpypi => "TestPyPI",
        }
    }

    pub fn upload_url(self) -> &'static str {
        match self {
            PypiIndex::Pypi => "https://upload.pypi.org/legacy/",
            PypiIndex::Testpypi => "https://test.pypi.org/legacy/",
        }
    }

    pub fn project_url(self, project: &str) -> String {
        match self {
            PypiIndex::Pypi => format!("https://pypi.org/project/{project}/"),
            PypiIndex::Testpypi => format!("https://test.pypi.org/project/{project}/"),
        }
    }
}

/// Organization-level actions the worker cannot perform itself. They are executed by the
/// supervisor after hard policy checks (e.g. license allow-list for forks).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum OrgAction {
    Fork {
        upstream: String,
        /// Name of the fork inside the organization (defaults to the upstream name).
        #[serde(default)]
        name: Option<String>,
        rationale: String,
    },
    CreateRepo { name: String, description: String, license_spdx: String, rationale: String },
    Archive { repo: String, rationale: String },
    /// Build the sdist and wheels of an organization repository at `git_ref` (branch, tag or
    /// commit) in the reserved dists repository.
    BuildPythonDists { repo: String, git_ref: String, rationale: String },
    /// Publish the distributions of a successful `build_python_dists` run of `repo` at commit
    /// `sha` to `index`, as the project `<prefix><repo>`.
    PublishPypi {
        repo: String,
        sha: String,
        #[serde(default)]
        index: PypiIndex,
        rationale: String,
    },
    /// Build and pack the npm package of an organization repository at `git_ref` (branch, tag or
    /// commit) in the reserved dists repository.
    BuildNpmPackage { repo: String, git_ref: String, rationale: String },
    /// Publish the package of a successful `build_npm_package` run of `repo` at commit `sha` to
    /// npm, as `@<scope>/<repo>`.
    PublishNpm { repo: String, sha: String, rationale: String },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgActionResult {
    pub action: OrgAction,
    pub ok: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportKind {
    /// Org actions to execute now.
    Progress,
    /// The job is done; the supervisor settles it and tears the VMs down.
    Final,
}

/// `POST /v1/worker/report`, sealed worker→supervisor. The transcript up to here has been published.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    /// Counts this proxy's reports from 1: a repeated one is only answered again. 0 from older workers.
    #[serde(default)]
    pub number: u32,
    pub kind: ReportKind,
    /// Of this proxy VM so far.
    pub usage: Usage,
    #[serde(default)]
    pub org_actions: Vec<OrgAction>,
    #[serde(default)]
    pub summary: String,
}

/// Reply to a report, sealed supervisor→worker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportAck {
    pub org_action_results: Vec<OrgActionResult>,
    /// Remaining LLM budget according to the public ledger.
    pub remaining_llm_usd: f64,
}

/// The short-lived credentials of a job. The worker gets a first set with its [`JobSpec`] and
/// fetches a new one from `POST /v1/worker/credentials` whenever they are about to expire.
#[derive(Clone, Serialize, Deserialize)]
pub struct Credentials {
    /// GitHub App installation token restricted to `github_repos` and repository-level permissions.
    pub github_token: String,
    pub github_repos: Vec<String>,
    /// Installation token that can only write to the transcripts repository.
    pub transcripts_token: String,
    /// For proposing changes to the ellmender itself, if this instance allows that.
    #[serde(default)]
    pub source: Option<SourceAccess>,
    /// Only for LLM access that expires within a job (Vertex); replaces [`JobSpec::llm`].
    #[serde(default)]
    pub llm: Option<LlmAccess>,
    /// For the live transcript, if the funder's project has a bucket for it.
    #[serde(default)]
    pub live: Option<crate::live::LiveAccess>,
    /// UNIX time at which the first of them expires.
    pub expires_at: i64,
}

/// The ellmender's own source: jobs push to a fork of it, and open pull requests that a human merges.
#[derive(Clone, Serialize, Deserialize)]
pub struct SourceAccess {
    /// Installation token for `repo` only, with `App::source_permissions`.
    pub token: String,
    /// Names within the organization. `fork` is one of the job's `github_repos`.
    pub repo: String,
    pub fork: String,
}

/// Envelope used on the wire for sealed worker requests.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedRequest {
    pub job_id: String,
    pub body: Sealed,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runner_vms_bring_the_deadline_forward_by_what_they_cost() {
        let time = ComputeTime { budget_end: 10_000, cap: 50_000, runner_price: 0.5 };
        assert_eq!((time.deadline(), time.longest_runner(0)), (10_000, 6_266));
        // Even at its longest, the budget holds and there is time left.
        for now in [0, 1, 777, 5_000, 9_000, 9_400, 20_000] {
            let (mut t, longest) = (time, time.longest_runner(now));
            t.charge(longest);
            assert!(longest == 0 || t.deadline() - (now + longest) >= AFTER_RUNNER_SECS - 1, "{now}");
        }
        // With budget to spare, runner VMs cost no time.
        let mut rich = ComputeTime { cap: 5_000, ..time };
        rich.charge(1_000);
        assert_eq!((rich.deadline(), rich.longest_runner(0)), (5_000, 4_400));
    }

    #[test]
    fn gce_evidence_survives_the_tagged_enum() {
        let ev = Evidence::GcpShieldedVm(crate::vtpm::GceEvidence {
            cert_chain: vec![],
            quote: vec![1, 2],
            signature: vec![3],
            pcrs: [(0, "aa".to_owned()), (4, "bb".to_owned())].into(),
        });
        let json = serde_json::to_string(&ev).unwrap();
        let Evidence::GcpShieldedVm(back) = serde_json::from_str(&json).unwrap() else { panic!() };
        assert_eq!(back.pcrs[&4], "bb");
    }
}
