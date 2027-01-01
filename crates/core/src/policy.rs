//! Hard rules that are enforced in code, independent of what the LLM decides.
//!
//! The LLM is the maintainer and takes the judgment calls. These rules exist so that a
//! funder cannot route the maintainer's "brain" through an endpoint they control, cannot pick
//! a weaker model, and cannot make the ellmender fork software that is not free software.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

/// The wire protocol a model is served with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelApi {
    /// Anthropic Messages API (Anthropic, Bedrock `bedrock-runtime` /anthropic/v1, Vertex AI rawPredict).
    AnthropicMessages,
    /// OpenAI Responses API (OpenAI, Bedrock `bedrock-runtime` /openai/v1).
    OpenaiResponses,
}

/// A model the operator may pin. The catalog is compiled into supervisor and worker: a worker
/// refuses a model its release does not know.
///
/// To upgrade, add the new model and keep the old one: running jobs refer to it, and grants fall back
/// to it as long as the operator lists it.
#[derive(Debug)]
pub struct Model {
    pub id: &'static str,
    pub api: ModelApi,
    pub providers: &'static [Provider],
    /// The global inference profile on Amazon Bedrock (`bedrock-runtime`): requests go to whichever
    /// region has capacity.
    pub bedrock_id: &'static str,
    /// USD per million tokens, for budget enforcement only. Use the highest list price of the
    /// supported providers, so that budgets are enforced conservatively.
    pub price_input: f64,
    pub price_output: f64,
    pub price_cache_read: f64,
    /// For five minutes.
    pub price_cache_write: f64,
}

pub const MODELS: &[Model] = &[
    Model {
        id: "claude-opus-5-6",
        api: ModelApi::AnthropicMessages,
        providers: &[Provider::AnthropicApi, Provider::AnthropicBedrock, Provider::AnthropicVertex],
        bedrock_id: "global.anthropic.claude-opus-5-6",
        price_input: 4.0,
        price_output: 20.0,
        price_cache_read: 0.2,
        price_cache_write: 5.0,
    },
    Model {
        id: "claude-opus-5-5",
        api: ModelApi::AnthropicMessages,
        providers: &[Provider::AnthropicApi, Provider::AnthropicBedrock, Provider::AnthropicVertex],
        bedrock_id: "global.anthropic.claude-opus-5-5",
        price_input: 4.0,
        price_output: 20.0,
        price_cache_read: 0.2,
        price_cache_write: 5.0,
    },
    Model {
        id: "gpt-6.2-sol",
        api: ModelApi::OpenaiResponses,
        // Vertex AI lists it as a private preview without a documented endpoint (2026-12).
        providers: &[Provider::OpenaiApi, Provider::OpenaiBedrock, Provider::OpenaiChatgpt],
        bedrock_id: "global.openai.gpt-6.2-sol",
        price_input: 2.2,
        price_output: 11.0,
        price_cache_read: 0.22,
        price_cache_write: 2.2, // not reported separately
    },
];

pub fn model(id: &str) -> Result<&'static Model> {
    MODELS.iter().find(|m| m.id == id).with_context(|| {
        let known: Vec<&str> = MODELS.iter().map(|m| m.id).collect();
        format!("unknown model {id:?}; this release knows {}", known.join(", "))
    })
}

impl Model {
    /// The id to send to the provider.
    pub fn id_for(&self, provider: Provider) -> &'static str {
        match provider {
            Provider::AnthropicBedrock | Provider::OpenaiBedrock => self.bedrock_id,
            _ => self.id,
        }
    }

    pub fn usd(&self, usage: &crate::llm::Usage) -> f64 {
        let written = usage.cache_write_input_tokens.min(usage.input_tokens);
        ((usage.input_tokens - written) as f64 * self.price_input
            + written as f64 * self.price_cache_write
            + usage.output_tokens as f64 * self.price_output
            + usage.cache_read_input_tokens as f64 * self.price_cache_read)
            / 1_000_000.0
    }
}

/// Whose models the funder pays for, and how they are reached. The operator decides which of the
/// maker's models are used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Provider {
    /// api.anthropic.com
    AnthropicApi,
    /// Amazon Bedrock in the standard `aws` partition, using the `aws` credentials.
    AnthropicBedrock,
    /// Google Vertex AI (global endpoint), using the `gcp` credentials.
    AnthropicVertex,
    /// api.openai.com
    OpenaiApi,
    /// Like `AnthropicBedrock`.
    OpenaiBedrock,
    /// A ChatGPT plan, through a Codex CLI login (`codex_auth`). The worker runs Codex CLI
    /// instead of its own agent loop.
    OpenaiChatgpt,
}

impl Provider {
    pub const ALL: [Self; 6] =
        [Self::AnthropicApi, Self::AnthropicBedrock, Self::AnthropicVertex, Self::OpenaiApi, Self::OpenaiBedrock, Self::OpenaiChatgpt];

    /// As in grants and in the configuration.
    pub fn id(self) -> &'static str {
        match self {
            Self::AnthropicApi => "anthropic-api",
            Self::AnthropicBedrock => "anthropic-bedrock",
            Self::AnthropicVertex => "anthropic-vertex",
            Self::OpenaiApi => "openai-api",
            Self::OpenaiBedrock => "openai-bedrock",
            Self::OpenaiChatgpt => "openai-chatgpt",
        }
    }
}

impl std::fmt::Display for Provider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.id())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ComputeChoice {
    Aws,
    Gcp,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct AwsCredentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_token: Option<String>,
    pub region: String,
}

impl std::fmt::Debug for AwsCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwsCredentials")
            .field("access_key_id", &self.access_key_id)
            .field("region", &self.region)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct GcpCredentials {
    /// The service account key JSON exactly as downloaded from the console.
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub service_account: serde_json::Value,
    /// Instead of a key: a workload identity pool that trusts the ellmender.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub federation: Option<GcpFederation>,
    /// Zone for the worker VM, e.g. `europe-west4-a`.
    pub zone: String,
}

impl std::fmt::Debug for GcpCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GcpCredentials").field("zone", &self.zone).finish_non_exhaustive()
    }
}

/// An IAM role in the funder's account that trusts the ellmender (`federation`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AwsRole {
    pub role_arn: String,
    pub region: String,
}

/// A service account of the funder that the ellmender may impersonate through a workload identity
/// pool (`federation`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GcpFederation {
    /// `projects/<number>/locations/global/workloadIdentityPools/<pool>/providers/<provider>`
    pub provider: String,
    /// `<name>@<project>.iam.gserviceaccount.com`
    pub service_account: String,
}

impl GcpFederation {
    /// The service account's project, which is where the VMs run.
    pub fn project(&self) -> Result<&str> {
        let re = regex::Regex::new(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]@([a-z][a-z0-9-]{4,28}[a-z0-9])\.iam\.gserviceaccount\.com$").expect("static regex");
        let m = re.captures(&self.service_account).with_context(|| format!("{:?} is not a user-managed service account", self.service_account))?;
        Ok(m.get(1).expect("group 1").as_str())
    }
}

/// The encrypted part of an envelope.
#[derive(Clone, Serialize, Deserialize)]
#[serde(remote = "Self")] // the implementations below convert older payloads
pub struct SecretPayload {
    pub llm: Provider,
    /// Only in grants and jobs from before 2026-12-28, which named a model. Jobs then kept theirs here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    pub compute: ComputeChoice,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws: Option<AwsCredentials>,
    /// Instead of `aws`: a role to assume.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws_role: Option<AwsRole>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gcp: Option<GcpCredentials>,
    /// Only in grants from before 2026-12-27 with `aws_role` or `gcp.federation`
    /// (`federation::binding_v1`). The last of them expire by the end of March 2027.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub funder_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anthropic_api_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub openai_api_key: Option<String>,
    /// Codex CLI's `auth.json` of a ChatGPT login, for `openai-chatgpt`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codex_auth: Option<serde_json::Value>,
    /// The funder acknowledged that the account / organization ids behind their credentials
    /// are published in the public audit log.
    pub consent_publish_identity: bool,
}

impl Serialize for SecretPayload {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        Self::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for SecretPayload {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let mut v = serde_json::Value::deserialize(deserializer)?;
        // Before 2026-12-28 this was only the way of access, and the model told whose models.
        let openai = v["model"].as_str().is_some_and(|m| m.starts_with("gpt-"));
        let provider = match v["llm"].as_str() {
            Some("anthropic") => Some(Provider::AnthropicApi),
            Some("vertex") => Some(Provider::AnthropicVertex),
            Some("bedrock") if openai => Some(Provider::OpenaiBedrock),
            Some("bedrock") => Some(Provider::AnthropicBedrock),
            Some("openai") => Some(Provider::OpenaiApi),
            Some("chatgpt") => Some(Provider::OpenaiChatgpt),
            _ => None,
        };
        if let Some(p) = provider {
            v["llm"] = p.id().into();
        }
        Self::deserialize(v).map_err(serde::de::Error::custom)
    }
}

impl std::fmt::Debug for SecretPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretPayload")
            .field("llm", &self.llm)
            .field("model", &self.model)
            .field("compute", &self.compute)
            .field("aws", &self.aws)
            .field("aws_role", &self.aws_role)
            .field("gcp", &self.gcp)
            .finish_non_exhaustive()
    }
}

/// The operator's choice: the models that jobs use, and the providers that funders may pay. A funder
/// picks only the provider.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LlmConfig {
    /// Catalog ids, best first. A job uses the first one that its provider serves and that the
    /// funder's account has access to.
    #[serde(default = "default_models")]
    pub models: Vec<String>,
    /// Default: every provider of these models.
    #[serde(default)]
    pub providers: Option<Vec<Provider>>,
}

fn default_models() -> Vec<String> {
    vec![MODELS[0].id.to_string()]
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self { models: default_models(), providers: None }
    }
}

impl LlmConfig {
    pub fn check(&self) -> Result<()> {
        if self.models.is_empty() {
            bail!("llm.models is empty");
        }
        for (i, id) in self.models.iter().enumerate() {
            model(id)?;
            if self.models[..i].contains(id) {
                bail!("{id} is listed twice");
            }
            let served = model(id)?.providers;
            if !served.iter().any(|p| self.allows(*p)) {
                bail!("{id} has no allowed provider: it is served through {}", join(served));
            }
        }
        Ok(())
    }

    fn allows(&self, provider: Provider) -> bool {
        self.providers.as_ref().is_none_or(|ps| ps.contains(&provider))
    }

    /// The models to use through this provider, best first. None if funders may not choose it.
    pub fn models_of(&self, provider: Provider) -> Vec<&'static Model> {
        let models = self.models.iter().filter_map(|id| model(id).ok());
        models.filter(|m| self.allows(provider) && m.providers.contains(&provider)).collect()
    }

    /// The providers that funders may choose.
    pub fn accepted(&self) -> Vec<Provider> {
        Provider::ALL.into_iter().filter(|p| !self.models_of(*p).is_empty()).collect()
    }
}

fn join(providers: &[Provider]) -> String {
    providers.iter().map(|p| p.id()).collect::<Vec<_>>().join(", ")
}

impl SecretPayload {
    /// Validate shape and every value that ends up in a URL. Nothing is contacted yet.
    pub fn validate(&self, llm: &LlmConfig) -> Result<()> {
        if !self.consent_publish_identity {
            bail!("the funder must consent to publication of the funding account identities");
        }
        if let Some(aws) = &self.aws {
            validate_aws(aws)?;
        }
        if let Some(role) = &self.aws_role {
            if self.aws.is_some() {
                bail!("choose either an AWS role or an access key");
            }
            validate_aws_role(role)?;
        }
        if self.funder_secret.is_some() {
            bail!("funder secrets are no longer used: reload the funding page and run its new setup commands");
        }
        if let Some(gcp) = &self.gcp {
            validate_gcp(gcp)?;
        }
        if llm.models_of(self.llm).is_empty() {
            bail!("this supervisor does not accept {}; it accepts {}", self.llm, join(&llm.accepted()));
        }
        match self.llm {
            Provider::AnthropicApi => {
                let key = self.anthropic_api_key.as_deref().context("anthropic-api needs anthropic_api_key")?;
                validate_token(key, "anthropic_api_key")?;
            }
            Provider::OpenaiApi => {
                let key = self.openai_api_key.as_deref().context("openai-api needs openai_api_key")?;
                validate_token(key, "openai_api_key")?;
            }
            Provider::AnthropicBedrock | Provider::OpenaiBedrock => {
                self.aws_region().with_context(|| format!("{} needs aws credentials", self.llm))?;
            }
            Provider::AnthropicVertex => {
                self.gcp.as_ref().context("anthropic-vertex needs gcp credentials")?;
            }
            Provider::OpenaiChatgpt => {
                crate::chatgpt::parse(self.codex_auth.as_ref().context("openai-chatgpt needs codex_auth")?)?;
            }
        }
        match self.compute {
            ComputeChoice::Aws => {
                self.aws_region().context("compute=aws needs aws credentials")?;
            }
            ComputeChoice::Gcp => {
                self.gcp.as_ref().context("compute=gcp needs gcp credentials")?;
            }
        }
        Ok(())
    }

    /// The AWS region of the grant, if it gives access to an AWS account.
    pub fn aws_region(&self) -> Option<&str> {
        self.aws.as_ref().map(|c| c.region.as_str()).or(self.aws_role.as_ref().map(|r| r.region.as_str()))
    }

    /// What the VMs of a job cost per hour at on-demand list prices.
    pub fn compute_usd_per_hour(&self, release: &crate::compute::WorkerRelease) -> Result<f64> {
        crate::prices::job_usd_per_hour(release, self.compute, self.place()?)
    }

    /// What a runner VM costs per hour, in addition, while there is one.
    pub fn runner_usd_per_hour(&self, release: &crate::compute::WorkerRelease) -> Result<f64> {
        crate::prices::vm_usd_per_hour(release, self.compute, self.place()?, crate::compute::Role::Runner)
    }

    /// The region or zone of the VMs.
    fn place(&self) -> Result<&str> {
        let place = match self.compute {
            ComputeChoice::Aws => self.aws_region(),
            ComputeChoice::Gcp => self.gcp.as_ref().map(|g| g.zone.as_str()),
        };
        place.context("no region")
    }

    /// Whether any access is through a trust relationship instead of a key.
    pub fn is_federated(&self) -> bool {
        self.aws_role.is_some() || self.gcp.as_ref().is_some_and(|g| g.federation.is_some())
    }
}

fn validate_token(token: &str, what: &str) -> Result<()> {
    if token.len() < 20 || token.len() > 512 || !token.bytes().all(|b| b.is_ascii_graphic()) {
        bail!("{what} does not look like an API key");
    }
    Ok(())
}

/// Regions of the standard `aws` partition. Everything else — `aws-cn`, `aws-us-gov`,
/// `aws-iso*`, the European Sovereign Cloud, local zones, FIPS / dual-stack / VPC endpoints —
/// is refused. We never accept an endpoint URL from a funder; URLs are built from this list.
pub const AWS_STANDARD_REGIONS: &[&str] = &[
    "us-east-1", "us-east-2", "us-west-1", "us-west-2",
    "ca-central-1", "ca-west-1", "mx-central-1", "sa-east-1",
    "eu-central-1", "eu-central-2", "eu-west-1", "eu-west-2", "eu-west-3",
    "eu-south-1", "eu-south-2", "eu-north-1",
    "il-central-1", "me-south-1", "me-central-1", "af-south-1",
    "ap-east-1", "ap-east-2", "ap-south-1", "ap-south-2",
    "ap-northeast-1", "ap-northeast-2", "ap-northeast-3",
    "ap-southeast-1", "ap-southeast-2", "ap-southeast-3", "ap-southeast-4",
    "ap-southeast-5", "ap-southeast-6", "ap-southeast-7",
];

pub fn validate_aws_region(region: &str) -> Result<()> {
    if !AWS_STANDARD_REGIONS.contains(&region) {
        bail!("AWS region {region:?} is not a region of the standard aws partition");
    }
    Ok(())
}

fn validate_aws(aws: &AwsCredentials) -> Result<()> {
    validate_aws_region(&aws.region)?;
    let id = &aws.access_key_id;
    let long_term = id.starts_with("AKIA");
    let temporary = id.starts_with("ASIA");
    if !(long_term || temporary) || id.len() != 20 || !id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        bail!("AWS access key id has an unexpected format");
    }
    if temporary && aws.session_token.is_none() {
        bail!("temporary AWS credentials (ASIA…) need a session token");
    }
    if aws.secret_access_key.len() < 20 {
        bail!("AWS secret access key is too short");
    }
    Ok(())
}

fn validate_aws_role(role: &AwsRole) -> Result<()> {
    validate_aws_region(&role.region)?;
    // Only the standard partition, like the regions.
    let re = regex::Regex::new(r"^arn:aws:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}$").expect("static regex");
    if !re.is_match(&role.role_arn) {
        bail!("{:?} is not the ARN of an IAM role in the standard aws partition", role.role_arn);
    }
    Ok(())
}

pub const GCP_TOKEN_URI: &str = "https://oauth2.googleapis.com/token";

pub fn validate_gcp_zone(zone: &str) -> Result<()> {
    let re = regex::Regex::new(r"^[a-z]+-[a-z]+[0-9]+-[a-z]$").expect("static regex");
    if !re.is_match(zone) {
        bail!("GCP zone {zone:?} is malformed");
    }
    Ok(())
}

pub fn validate_gcp_project(project: &str) -> Result<()> {
    let re = regex::Regex::new(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$").expect("static regex");
    if !re.is_match(project) {
        bail!("GCP project id {project:?} is malformed");
    }
    Ok(())
}

fn validate_gcp(gcp: &GcpCredentials) -> Result<()> {
    validate_gcp_zone(&gcp.zone)?;
    if let Some(federation) = &gcp.federation {
        if !gcp.service_account.is_null() {
            bail!("choose either a workload identity pool or a service account key");
        }
        let re = regex::Regex::new(r"^projects/[0-9]{1,20}/locations/global/workloadIdentityPools/[a-z0-9-]{4,32}/providers/[a-z0-9-]{4,32}$").expect("static regex");
        if !re.is_match(&federation.provider) {
            bail!("{:?} is not the name of a workload identity pool provider (projects/<number>/locations/global/workloadIdentityPools/<pool>/providers/<provider>)", federation.provider);
        }
        federation.project()?;
        return Ok(());
    }
    let sa = &gcp.service_account;
    if sa.get("type").and_then(|v| v.as_str()) != Some("service_account") {
        bail!("GCP credentials must be a service account key");
    }
    // A malicious key file could point token_uri at an attacker's server, which would then be
    // able to impersonate Google to us. Only the official endpoint is accepted.
    if let Some(uri) = sa.get("token_uri").and_then(|v| v.as_str()) {
        if uri != GCP_TOKEN_URI {
            bail!("service account token_uri must be {GCP_TOKEN_URI}");
        }
    }
    if let Some(domain) = sa.get("universe_domain").and_then(|v| v.as_str()) {
        if domain != "googleapis.com" {
            bail!("only the googleapis.com universe is accepted");
        }
    }
    let project = sa.get("project_id").and_then(|v| v.as_str()).context("service account lacks project_id")?;
    validate_gcp_project(project)?;
    sa.get("client_email").and_then(|v| v.as_str()).context("service account lacks client_email")?;
    sa.get("private_key").and_then(|v| v.as_str()).context("service account lacks private_key")?;
    Ok(())
}

/// Endpoints. These functions are the *only* place where LLM / cloud URLs are formed.
pub mod endpoints {
    use super::*;

    pub const ANTHROPIC_MESSAGES: &str = "https://api.anthropic.com/v1/messages";
    pub const ANTHROPIC_COUNT_TOKENS: &str = "https://api.anthropic.com/v1/messages/count_tokens";
    pub const OPENAI_RESPONSES: &str = "https://api.openai.com/v1/responses";
    pub const GITHUB_API: &str = "https://api.github.com";

    /// Where requests to Bedrock enter, whatever region the VMs run in. The global inference profiles
    /// route them from there.
    pub const BEDROCK_REGION: &str = "us-east-1";
    /// Claude on Bedrock (Messages API, SigV4 service `bedrock`).
    pub const BEDROCK_MESSAGES: &str = "https://bedrock-runtime.us-east-1.amazonaws.com/anthropic/v1/messages";
    /// OpenAI models on Bedrock (Responses API, SigV4 service `bedrock`).
    pub const BEDROCK_RESPONSES: &str = "https://bedrock-runtime.us-east-1.amazonaws.com/openai/v1/responses";

    pub fn vertex_raw_predict(project: &str, model: &str) -> Result<String> {
        validate_gcp_project(project)?;
        Ok(format!(
            "https://aiplatform.googleapis.com/v1/projects/{project}/locations/global/publishers/anthropic/models/{model}:rawPredict"
        ))
    }

    pub fn aws_sts(region: &str) -> Result<String> {
        validate_aws_region(region)?;
        Ok(format!("https://sts.{region}.amazonaws.com/"))
    }

    pub fn aws_ec2(region: &str) -> Result<String> {
        validate_aws_region(region)?;
        Ok(format!("https://ec2.{region}.amazonaws.com/"))
    }

    /// AWS Organizations is a global service homed in us-east-1 in the standard partition.
    pub const AWS_ORGANIZATIONS: &str = "https://organizations.us-east-1.amazonaws.com/";
}

/// Licenses under which the ellmender may fork / maintain a project (SPDX ids, plus the
/// short forms GitHub's license API reports). Everything else is refused before the LLM is
/// even asked. The constitution also tells the model to fork only free software.
pub const FREE_LICENSES: &[&str] = &[
    "0BSD", "AFL-3.0", "AGPL-3.0", "AGPL-3.0-only", "AGPL-3.0-or-later", "Apache-2.0",
    "Artistic-2.0", "BSD-2-Clause", "BSD-3-Clause", "BSD-3-Clause-Clear", "BSL-1.0", "CC0-1.0",
    "ECL-2.0", "EPL-1.0", "EPL-2.0", "EUPL-1.1", "EUPL-1.2", "GPL-2.0", "GPL-2.0-only",
    "GPL-2.0-or-later", "GPL-3.0", "GPL-3.0-only", "GPL-3.0-or-later", "ISC", "LGPL-2.1",
    "LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0", "LGPL-3.0-only", "LGPL-3.0-or-later",
    "MIT", "MIT-0", "MPL-2.0", "MS-PL", "MulanPSL-2.0", "NCSA", "OSL-3.0", "PostgreSQL",
    "Python-2.0", "Unlicense", "UPL-1.0", "Vim", "WTFPL", "Zlib",
];

pub fn is_free_license(spdx: &str) -> bool {
    FREE_LICENSES.iter().any(|l| l.eq_ignore_ascii_case(spdx))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn aws() -> AwsCredentials {
        AwsCredentials {
            access_key_id: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
            session_token: None,
            region: "us-east-1".into(),
        }
    }

    fn payload() -> SecretPayload {
        SecretPayload {
            llm: Provider::AnthropicBedrock,
            model: None,
            compute: ComputeChoice::Aws,
            aws: Some(aws()),
            aws_role: None,
            gcp: None,
            funder_secret: None,
            anthropic_api_key: None,
            openai_api_key: None,
            codex_auth: None,
            consent_publish_identity: true,
        }
    }

    #[test]
    fn aws_only_is_enough() {
        payload().validate(&LlmConfig::default()).unwrap();
    }

    #[test]
    fn non_standard_partitions_are_refused() {
        for region in ["cn-north-1", "us-gov-west-1", "us-iso-east-1", "eusc-de-east-1", "us-east-1.example.com"] {
            let mut p = payload();
            p.aws.as_mut().unwrap().region = region.into();
            assert!(p.validate(&LlmConfig::default()).is_err(), "{region}");
        }
    }

    #[test]
    fn models_and_providers_follow_the_operator() {
        let runs = |models: &[&str], providers: Option<Vec<Provider>>| LlmConfig { models: models.iter().map(|m| m.to_string()).collect(), providers };
        let all = runs(&["claude-opus-5-6", "claude-opus-5-5", "gpt-6.2-sol"], None);
        all.check().unwrap();
        let ids = |llm: &LlmConfig, p| llm.models_of(p).iter().map(|m| m.id).collect::<Vec<_>>();
        assert_eq!(ids(&all, Provider::AnthropicBedrock), ["claude-opus-5-6", "claude-opus-5-5"], "best first");
        assert_eq!(ids(&all, Provider::OpenaiBedrock), ["gpt-6.2-sol"]);
        assert_eq!(all.accepted(), Provider::ALL);
        let mut p = payload();
        p.validate(&all).unwrap();
        p.llm = Provider::OpenaiApi;
        p.openai_api_key = Some("sk-proj-0123456789abcdefghijklmnop".into());
        p.validate(&all).unwrap();
        let e = p.validate(&LlmConfig::default()).unwrap_err().to_string();
        assert_eq!(e, "this supervisor does not accept openai-api; it accepts anthropic-api, anthropic-bedrock, anthropic-vertex");
        // The operator narrows the providers.
        let bedrock_only = LlmConfig { providers: Some(vec![Provider::AnthropicBedrock, Provider::OpenaiBedrock]), ..all };
        bedrock_only.check().unwrap();
        assert!(p.validate(&bedrock_only).is_err());
        p.llm = Provider::OpenaiBedrock;
        p.validate(&bedrock_only).unwrap();
        // Config errors.
        assert!(runs(&["gpt-6.2-sol"], Some(vec![Provider::AnthropicApi])).check().is_err());
        assert!(runs(&[], None).check().is_err());
        assert!(runs(&["gpt-6.2-sol", "gpt-6.2-sol"], None).check().is_err());
        assert!(runs(&["weaker-model"], None).check().is_err());
        assert_eq!(model("gpt-6.2-sol").unwrap().id_for(Provider::OpenaiBedrock), "global.openai.gpt-6.2-sol");
        assert!(MODELS.iter().all(|m| m.bedrock_id.starts_with("global.")));
        for url in [endpoints::BEDROCK_MESSAGES, endpoints::BEDROCK_RESPONSES] {
            assert!(url.starts_with(&format!("https://bedrock-runtime.{}.amazonaws.com/", endpoints::BEDROCK_REGION)));
        }
    }

    #[test]
    fn older_grants_named_a_model() {
        let provider = |llm: &str, model: Option<&str>| {
            let mut v = serde_json::to_value(payload()).unwrap();
            v["llm"] = llm.into();
            if let Some(m) = model {
                v["model"] = m.into();
            }
            serde_json::from_value::<SecretPayload>(v).map(|p| p.llm)
        };
        for (llm, model, expected) in [
            ("bedrock", None, Provider::AnthropicBedrock),
            ("bedrock", Some("claude-opus-5-5"), Provider::AnthropicBedrock),
            ("bedrock", Some("gpt-6.2-sol"), Provider::OpenaiBedrock),
            ("anthropic", None, Provider::AnthropicApi),
            ("vertex", Some("claude-opus-5-5"), Provider::AnthropicVertex),
            ("openai", Some("gpt-6.2-sol"), Provider::OpenaiApi),
            ("chatgpt", Some("gpt-6.2-sol"), Provider::OpenaiChatgpt),
        ] {
            assert_eq!(provider(llm, model).unwrap(), expected, "{llm} {model:?}");
        }
        for p in Provider::ALL {
            assert_eq!(provider(p.id(), None).unwrap(), p);
        }
        assert!(provider("elsewhere", None).is_err());
    }

    #[test]
    fn gcp_token_uri_is_pinned() {
        let mut p = payload();
        p.compute = ComputeChoice::Gcp;
        p.gcp = Some(GcpCredentials {
            federation: None,
            service_account: serde_json::json!({
                "type": "service_account",
                "project_id": "my-project-123",
                "client_email": "x@my-project-123.iam.gserviceaccount.com",
                "private_key": "-----BEGIN PRIVATE KEY-----\n...",
                "token_uri": "https://evil.example/token"
            }),
            zone: "europe-west4-a".into(),
        });
        assert!(p.validate(&LlmConfig::default()).is_err());
        p.gcp.as_mut().unwrap().service_account["token_uri"] = GCP_TOKEN_URI.into();
        p.validate(&LlmConfig::default()).unwrap();
    }

    #[test]
    fn trust_relationships() {
        let ok = |p: &SecretPayload| p.validate(&LlmConfig::default());
        let mut p = payload();
        p.aws_role = Some(AwsRole { role_arn: "arn:aws:iam::123456789012:role/path/ellmender".into(), region: "us-east-1".into() });
        assert!(ok(&p).is_err(), "both a key and a role");
        p.aws = None;
        ok(&p).unwrap();
        assert!(ok(&SecretPayload { funder_secret: Some("0a".repeat(32)), ..p.clone() }).is_err());
        for arn in ["arn:aws-cn:iam::123456789012:role/x", "arn:aws:iam::123456789012:user/x", "arn:aws:iam::123456789012:role/x y", ""] {
            let role = AwsRole { role_arn: arn.into(), region: "us-east-1".into() };
            assert!(ok(&SecretPayload { aws_role: Some(role), ..p.clone() }).is_err(), "{arn}");
        }

        let provider = "projects/123456/locations/global/workloadIdentityPools/ellmender/providers/ellmender";
        let gcp = |provider: &str, email: &str| {
            let mut p = payload();
            (p.aws, p.llm, p.compute) = (None, Provider::AnthropicVertex, ComputeChoice::Gcp);
            p.gcp = Some(GcpCredentials {
                service_account: serde_json::Value::Null,
                federation: Some(GcpFederation { provider: provider.into(), service_account: email.into() }),
                zone: "europe-west4-a".into(),
            });
            p
        };
        let good = gcp(provider, "ellmender-worker@my-project-123.iam.gserviceaccount.com");
        ok(&good).unwrap();
        assert_eq!(good.gcp.as_ref().unwrap().federation.as_ref().unwrap().project().unwrap(), "my-project-123");
        assert!(ok(&gcp("projects/123456/locations/global/workloadIdentityPools/../x", "ellmender-worker@my-project-123.iam.gserviceaccount.com")).is_err());
        assert!(ok(&gcp(provider, "123-compute@developer.gserviceaccount.com")).is_err());
        assert!(ok(&gcp(provider, "x/../y@my-project-123.iam.gserviceaccount.com")).is_err());
    }

    #[test]
    fn consent_required() {
        let mut p = payload();
        p.consent_publish_identity = false;
        assert!(p.validate(&LlmConfig::default()).is_err());
    }

    #[test]
    fn licenses() {
        assert!(is_free_license("mit"));
        assert!(is_free_license("GPL-3.0"));
        assert!(!is_free_license("BUSL-1.1"));
        assert!(!is_free_license("NOASSERTION"));
    }
}
