use std::path::PathBuf;

use anyhow::{Context, Result};
use ellmender_core::attest::AwsTpmPolicy;
use ellmender_core::compute::WorkerRelease;
use ellmender_core::vtpm::GcpTpmPolicy;
use ellmender_core::policy::{ComputeChoice, LlmConfig};
use serde::Deserialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TakedownAction {
    /// Make the repository private immediately (default: minimizes the operator's exposure).
    #[default]
    MakePrivate,
    /// Archive (read-only) but keep public.
    Archive,
    /// Only acknowledge and notify the operator.
    NotifyOperator,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    /// Address the HTTP server binds to in server mode.
    #[serde(default = "default_listen")]
    pub listen: String,
    /// Public HTTPS base URL of this supervisor; workers call back to it and it is the
    /// audience of attestation tokens.
    pub public_url: String,
    /// The GitHub organization the ellmender owns.
    pub org: String,
    /// Login of the GitHub App's bot user, e.g. `ellmender[bot]`.
    pub bot_login: String,
    /// Mention handle that people use, e.g. `@ellmender`.
    #[serde(default = "default_mention")]
    pub mention: String,
    /// Public repository (inside `org`) holding the audit log and the budget ledger.
    #[serde(default = "default_audit_repo")]
    pub audit_repo: String,
    /// Public repository (inside `org`) to which the jobs' proxy VMs write their transcripts.
    #[serde(default = "default_transcripts_repo")]
    pub transcripts_repo: String,
    /// Public repository (inside `org`) where legal / takedown requests are filed.
    #[serde(default = "default_legal_repo")]
    pub legal_repo: String,
    /// Repository (inside `org`) holding ellmender's own source and the worker releases that
    /// worker VMs download. Jobs can never push to it, merge or release.
    #[serde(default = "default_source_repo")]
    pub source_repo: String,
    /// Fork of `source_repo` (inside `org`) that jobs may push to. If set, jobs can open pull requests
    /// from it to `source_repo` and comment there, and grants can start there.
    #[serde(default)]
    pub source_fork: Option<String>,
    /// GitHub login of the human operator, notified on legal requests.
    pub operator_login: String,
    /// Where funders create grants.
    #[serde(default = "default_funding_page")]
    pub funding_page: String,
    /// Origin of the funding page, allowed to call `/v1/grants` from the browser (CORS).
    /// Defaults to the origin of `funding_page`.
    #[serde(default)]
    pub funding_origin: Option<String>,
    /// Where `viewer/` is published, if it is. Records and comments then link to the job there.
    #[serde(default)]
    pub viewer_url: Option<String>,
    /// Server mode: where the state file lives (grants still encrypted to the envelope key, job
    /// records encrypted with a key derived from it). On Lambda the state is in DynamoDB.
    #[serde(default = "default_state_dir")]
    pub state_dir: PathBuf,

    pub github_app_id: u64,
    /// Secret files (server mode). On Lambda the secrets come from Secrets Manager instead.
    #[serde(default)]
    pub github_app_key_file: Option<PathBuf>,
    #[serde(default)]
    pub github_webhook_secret_file: Option<PathBuf>,
    #[serde(default)]
    pub envelope_key_file: Option<PathBuf>,
    /// pypi.org API token (scoped to the whole account, so that it can create projects). Optional:
    /// without it, `publish_pypi` refuses the index `pypi`.
    #[serde(default)]
    pub pypi_token_file: Option<PathBuf>,
    /// The same for test.pypi.org (a separate account) and the index `testpypi`.
    #[serde(default)]
    pub testpypi_token_file: Option<PathBuf>,
    /// Publishing to PyPI (`pypi.rs`). Without this section the PyPI actions are refused.
    #[serde(default)]
    pub pypi: Option<crate::pypi::PypiConfig>,
    /// npm granular access token with write access to the whole scope (so that it can create
    /// packages) that bypasses 2FA. Optional: without it, `publish_npm` is refused.
    #[serde(default)]
    pub npm_token_file: Option<PathBuf>,
    /// Publishing to npm (`npm.rs`). Without this section the npm actions are refused.
    #[serde(default)]
    pub npm: Option<crate::npm::NpmConfig>,

    /// The OAuth app with which funders sign in (`signin.rs`): not the GitHub App. Without it, no
    /// grants can be submitted.
    #[serde(default)]
    pub github_oauth_client_id: Option<String>,
    #[serde(default)]
    pub github_oauth_client_secret_file: Option<PathBuf>,

    #[serde(default)]
    pub takedown_action: TakedownAction,
    /// Hard cap on a single job's VM lifetime.
    #[serde(default = "default_max_job_minutes")]
    pub max_job_minutes: u64,
    /// Max organization-level actions (fork / create / archive) per job.
    #[serde(default = "default_max_org_actions")]
    pub max_org_actions_per_job: usize,
    /// Have a second model conversation approve every change that a job makes outside its VMs. It sees
    /// nothing but the constitution and what the maintainer agent itself wrote. Costs more, and needs a worker
    /// release that supports it: older ones are refused.
    #[serde(default)]
    pub review_changes: bool,

    pub worker: WorkerRelease,
    /// Trust anchors of Google's vTPM PKI and reference measurements of published GCE worker
    /// images (Shielded VM vTPM attestation).
    #[serde(default)]
    pub gcp_attestation: Option<GcpTpmPolicy>,
    /// Reference measurements of published AWS worker AMIs (NitroTPM attestation).
    #[serde(default)]
    pub aws_attestation: Option<AwsTpmPolicy>,
    /// The models that jobs use, and the providers that funders may choose.
    #[serde(default)]
    pub llm: LlmConfig,

    /// DANGEROUS. Accept unattested workers and do not launch VMs (you run the worker by hand).
    /// Every audit record of such a job is marked UNATTESTED. Never enable in production.
    #[serde(default)]
    pub insecure_dev_mode: bool,
}

fn default_listen() -> String { "127.0.0.1:8080".into() }
fn default_mention() -> String { "@ellmender".into() }
fn default_audit_repo() -> String { "audit".into() }
fn default_transcripts_repo() -> String { "transcripts".into() }
fn default_legal_repo() -> String { "legal".into() }
fn default_source_repo() -> String { "ellmender".into() }
fn default_funding_page() -> String { "https://ellmender-supervisor.github.io/".into() }
fn default_state_dir() -> PathBuf { "/var/lib/ellmender".into() }
fn default_max_job_minutes() -> u64 { 180 }
fn default_max_org_actions() -> usize { 3 }

impl Config {
    pub fn load(path: &std::path::Path) -> Result<Self> {
        let text = std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self> {
        let cfg: Config = toml::from_str(text)?;
        anyhow::ensure!(cfg.public_url.starts_with("https://") || cfg.insecure_dev_mode, "public_url must be https");
        cfg.worker.check_programs().context("[[worker.programs]]")?;
        cfg.llm.check().context("[llm]")?;
        anyhow::ensure!(
            !ellmender_core::prices::by_region(&cfg.worker, ComputeChoice::Gcp).is_empty(),
            "[worker]: a Google Cloud machine type has no list price; add it to scripts/update-prices.py"
        );
        for region in cfg.worker.aws_amis.keys() {
            ellmender_core::prices::job_usd_per_hour(&cfg.worker, ComputeChoice::Aws, region).context("[worker.aws_amis]")?;
        }
        if let Some(npm) = &cfg.npm {
            npm.check().context("[npm]")?;
        }
        Ok(cfg)
    }

    /// Read the three secrets from their files (server mode).
    pub fn secrets_from_files(&self) -> Result<Secrets> {
        let read = |p: &Option<PathBuf>, what: &str| -> Result<Vec<u8>> {
            let p = p.as_ref().with_context(|| format!("{what} file is not configured"))?;
            std::fs::read(p).with_context(|| format!("reading {}", p.display()))
        };
        let optional = |p: &Option<PathBuf>, what: &str| -> Result<Option<String>> {
            if p.is_none() {
                return Ok(None);
            }
            Ok(Some(String::from_utf8(read(p, what)?)?.trim().to_string()))
        };
        Ok(Secrets {
            github_app_key: read(&self.github_app_key_file, "github_app_key")?,
            webhook_secret: String::from_utf8(read(&self.github_webhook_secret_file, "github_webhook_secret")?)?.trim().as_bytes().to_vec(),
            envelope_key: String::from_utf8(read(&self.envelope_key_file, "envelope_key")?)?.trim().to_string(),
            pypi_token: optional(&self.pypi_token_file, "pypi_token")?,
            testpypi_token: optional(&self.testpypi_token_file, "testpypi_token")?,
            npm_token: optional(&self.npm_token_file, "npm_token")?,
            oauth_client_secret: optional(&self.github_oauth_client_secret_file, "github_oauth_client_secret")?,
        })
    }

    pub fn funding_origin(&self) -> String {
        if let Some(o) = &self.funding_origin {
            return o.trim_end_matches('/').to_string();
        }
        match url::Url::parse(&self.funding_page) {
            Ok(u) => u.origin().ascii_serialization(),
            Err(_) => self.funding_page.trim_end_matches('/').to_string(),
        }
    }

    pub fn audit_full(&self) -> String { format!("{}/{}", self.org, self.audit_repo) }
    pub fn transcripts_full(&self) -> String { format!("{}/{}", self.org, self.transcripts_repo) }

    /// The viewer's origin, for CORS.
    pub fn viewer_origin(&self) -> Option<String> {
        Some(url::Url::parse(self.viewer_url.as_ref()?).ok()?.origin().ascii_serialization())
    }

    /// The page that shows a grant and its jobs in the viewer.
    pub fn viewer_grant_url(&self, grant_id: &str) -> Option<String> {
        self.viewer_url.as_ref().map(|u| format!("{}/?grant={grant_id}", u.trim_end_matches('/')))
    }

    /// The funding page, where the funder of this grant can revoke it.
    pub fn revoke_url(&self, grant_id: &str) -> String {
        format!("{}?grant={grant_id}", self.funding_page)
    }

    /// The page that shows a job (`audit::job_dir`) in the viewer.
    pub fn viewer_job_url(&self, dir: &str) -> Option<String> {
        self.viewer_url.as_ref().map(|u| format!("{}/?job={dir}", u.trim_end_matches('/')))
    }

    /// Whether a grant's starting point may be in this repository of the organization.
    pub fn may_start_in(&self, name: &str) -> bool {
        (self.source_fork.is_some() && name.eq_ignore_ascii_case(&self.source_repo))
            || !self.reserved_repos().iter().any(|r| r.eq_ignore_ascii_case(name))
    }

    /// Repositories whose contents the agent must never be able to write.
    pub fn reserved_repos(&self) -> Vec<String> {
        let mut repos = vec![self.audit_repo.clone(), self.transcripts_repo.clone(), self.legal_repo.clone(), self.source_repo.clone(), ".github".into()];
        // It builds whatever it is asked to; only the supervisor may change its workflows.
        repos.push(self.pypi.as_ref().map_or_else(crate::dists::default_repo, |p| p.dists_repo.clone()));
        repos.extend(self.npm.as_ref().map(|n| n.dists_repo.clone()));
        repos
    }
}

/// The supervisor's three secrets, the secret of the OAuth app, and the optional PyPI, TestPyPI and
/// npm tokens.
pub struct Secrets {
    pub github_app_key: Vec<u8>,
    pub webhook_secret: Vec<u8>,
    pub envelope_key: String,
    pub pypi_token: Option<String>,
    pub testpypi_token: Option<String>,
    pub npm_token: Option<String>,
    pub oauth_client_secret: Option<String>,
}

impl Secrets {
    /// From the Secrets Manager JSON document `{"github_app_key", "webhook_secret", "envelope_key"}`
    /// (plus `"oauth_client_secret"`, `"pypi_token"`, `"testpypi_token"` and `"npm_token"`, optional).
    pub fn from_json(text: &str) -> Result<Self> {
        #[derive(Deserialize)]
        struct Doc {
            github_app_key: String,
            webhook_secret: String,
            envelope_key: String,
            #[serde(default)]
            pypi_token: Option<String>,
            #[serde(default)]
            testpypi_token: Option<String>,
            #[serde(default)]
            npm_token: Option<String>,
            #[serde(default)]
            oauth_client_secret: Option<String>,
        }
        let optional = |t: Option<String>| t.map(|t| t.trim().to_string()).filter(|t| !t.is_empty());
        let d: Doc = serde_json::from_str(text).context("secret must be JSON with github_app_key, webhook_secret, envelope_key")?;
        Ok(Self {
            github_app_key: d.github_app_key.into_bytes(),
            webhook_secret: d.webhook_secret.trim().as_bytes().to_vec(),
            envelope_key: d.envelope_key.trim().to_string(),
            pypi_token: optional(d.pypi_token),
            testpypi_token: optional(d.testpypi_token),
            npm_token: optional(d.npm_token),
            oauth_client_secret: optional(d.oauth_client_secret),
        })
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn example_config_parses() {
        let text = include_str!("../../../supervisor.example.toml");
        let cfg: super::Config = toml::from_str(text).unwrap();
        assert_eq!(cfg.worker.gcp_machine_type, "e2-standard-2");
        assert_eq!(cfg.funding_origin(), "https://ellmender-supervisor.github.io");
        // The commented-out attestation sections parse too.
        let uncommented = text.replace("# [gcp_attestation]", "[gcp_attestation]")
            .replace("# root_cert_sha256", "root_cert_sha256")
            .replace("# reference_measurements = [ { \"4\" = \"<sha256 hex>\" } ]", "reference_measurements = [ { \"4\" = \"<sha256 hex>\" } ]");
        let cfg: super::Config = toml::from_str(&uncommented).unwrap();
        assert_eq!(cfg.gcp_attestation.unwrap().reference_measurements.len(), 1);
    }

    /// What modules/supervisor-gcp mounts for the ellmender instance: the service URL, the
    /// mounted secret paths, then deploy/terraform/ellmender/config.toml.
    #[test]
    fn gcp_instance_config_parses() {
        let text = include_str!("../../../deploy/terraform/ellmender/config.toml");
        let rendered = format!(
            "public_url = \"https://ellmender-http-1.us-east4.run.app\"\n\
             github_app_key_file = \"/secrets/github-app/key.pem\"\n\
             github_webhook_secret_file = \"/secrets/webhook/secret\"\n\
             envelope_key_file = \"/secrets/envelope/key\"\n\
             testpypi_token_file = \"/secrets/testpypi/token\"\n{text}"
        );
        let cfg = super::Config::parse(&rendered).unwrap();
        assert_eq!(cfg.llm.models, ["claude-opus-5-6", "claude-opus-5-5", "gpt-6.2-sol"]);
        assert!(cfg.envelope_key_file.is_some());
        assert_eq!(cfg.viewer_origin().unwrap(), "https://ellmender.github.io");
        assert_eq!(cfg.viewer_job_url("jobs/d").unwrap(), "https://ellmender.github.io/ellmender/?job=jobs/d");
        assert_eq!(cfg.viewer_grant_url("ab").unwrap(), "https://ellmender.github.io/ellmender/?grant=ab");
        assert!(cfg.revoke_url("ab").ends_with(".run.app/fund/?grant=ab"));
        // Jobs must never be able to publish the worker that later jobs download.
        assert!(cfg.reserved_repos().contains(&"ellmender".to_string()));
        // They change it only through pull requests from a fork.
        assert!(!cfg.reserved_repos().contains(cfg.source_fork.as_ref().unwrap()));
        assert!(cfg.may_start_in("Ellmender") && cfg.may_start_in("proposals") && !cfg.may_start_in("audit"));
        let without = super::Config::parse(&rendered.replace("source_fork", "# source_fork")).unwrap();
        assert!(!without.may_start_in("ellmender"));
        // Nor rewrite transcripts with the agent's tools.
        assert!(cfg.reserved_repos().contains(&"transcripts".to_string()));
        // Nor change what the dists workflow builds.
        assert!(cfg.reserved_repos().contains(&"dists".to_string()));
        let pypi = cfg.pypi.as_ref().unwrap();
        assert_eq!(pypi.project_for_repo("numexpr"), "ellmender-numexpr");
        assert!(cfg.testpypi_token_file.is_some() && cfg.pypi_token_file.is_none());
        // The former `index` setting is refused, not ignored.
        assert!(super::Config::parse(&rendered.replace("[pypi]\n", "[pypi]\nindex = \"testpypi\"\n")).is_err());
        assert!(cfg.gcp_attestation.is_some_and(|p| !p.reference_measurements.is_empty()));
    }

    #[test]
    fn index_tokens_are_separate() {
        let base = r#""github_app_key": "k", "webhook_secret": "w", "envelope_key": "e""#;
        let s = super::Secrets::from_json(&format!(r#"{{{base}, "testpypi_token": "t\n"}}"#)).unwrap();
        assert_eq!((s.pypi_token.as_deref(), s.testpypi_token.as_deref()), (None, Some("t")));
        let s = super::Secrets::from_json(&format!(r#"{{{base}, "pypi_token": "p", "testpypi_token": "t"}}"#)).unwrap();
        assert_eq!((s.pypi_token.as_deref(), s.testpypi_token.as_deref()), (Some("p"), Some("t")));
    }

    /// What deploy/terraform stores in SSM: the function URL, then the operator's file.
    #[test]
    fn lambda_example_config_parses() {
        let text = include_str!("../../../deploy/terraform/modules/supervisor-aws/supervisor.lambda.example.toml");
        let rendered = format!("public_url = \"https://abc.lambda-url.us-east-1.on.aws\"\n{text}");
        let cfg = super::Config::parse(&rendered).unwrap();
        assert_eq!(cfg.public_url, "https://abc.lambda-url.us-east-1.on.aws");
        assert!(cfg.github_app_key_file.is_none() && cfg.envelope_key_file.is_none());
        let with_ami = |region: &str| super::Config::parse(&rendered.replace("[worker.aws_amis]", &format!("[worker.aws_amis]\n\"{region}\" = \"ami-1\"")));
        with_ami("us-east-1").unwrap();
        assert!(with_ami("us-esat-1").is_err(), "no such region");
    }
}
