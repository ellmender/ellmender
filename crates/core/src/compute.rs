//! Launch and tear down attested worker VMs in the funder's cloud account.
//!
//! A job runs on two VMs, booted from the same image: the small **proxy** VM holds the job's
//! credentials and runs the agent loop; the **sandbox** VM runs the tools, and with them code that
//! anyone may have written, and holds no credentials. If the operator has changes reviewed, each approved
//! script also gets a **runner** VM of its own: a sandbox that has run nothing else.

use anyhow::{bail, ensure, Context, Result};
use base64::Engine;
use serde::{Deserialize, Serialize};

use crate::gcp::GcpToken;
use crate::policy::{endpoints, validate_gcp_zone, AwsCredentials, ComputeChoice};
use crate::sigv4;

/// Static, operator-published facts about the worker release.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerRelease {
    /// The published, attestable GCE image (`deploy/measured-boot-runner`), e.g.
    /// `projects/ellmender-releases/global/images/measured-boot-runner-1` (UEFI, Shielded VM
    /// compatible, no guest agent). Its reference PCRs are in the supervisor config.
    pub gcp_image: String,
    /// Machine type of the sandbox VM, which builds and tests. The defaults are small (2 vCPUs, 8 GB) so
    /// that the cost does not surprise funders. Any machine type that supports
    /// Shielded VM works (nearly all of them, e2 included).
    #[serde(default = "default_gcp_machine")]
    pub gcp_machine_type: String,
    /// Machine type of the proxy VM. It mostly waits for the model.
    #[serde(default = "default_gcp_proxy_machine")]
    pub gcp_proxy_machine_type: String,
    /// Public *attestable* AMI per AWS region (UEFI boot, NitroTPM v2.0, no interactive access)
    /// with the same image. Its reference PCRs are in the supervisor config.
    #[serde(default)]
    pub aws_amis: std::collections::BTreeMap<String, String>,
    #[serde(default = "default_aws_instance")]
    pub aws_instance_type: String,
    #[serde(default = "default_aws_proxy_instance")]
    pub aws_proxy_instance_type: String,
    /// Size of the blank scratch disk attached to the sandbox VM (the proxy VM gets a small one).
    /// The boot script encrypts it with a key generated at boot, so snapshots of it are unreadable.
    #[serde(default = "default_scratch_disk_gb")]
    pub scratch_disk_gb: u32,
    /// The worker programs that may run, the one for new jobs first.
    #[serde(default, skip_serializing)]
    pub programs: Vec<WorkerProgram>,
}

/// A worker program. The image does not contain it: it measures and runs the boot script in the VM's metadata
/// ([`Self::boot_script`]), which downloads the program and checks its hash. The supervisor accepts a VM only with the
/// script of the program that it chose for the job.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerProgram {
    pub version: String,
    /// Anyone may serve it: only `sha256` counts.
    pub url: String,
    pub sha256: String,
    /// No VM is accepted with it from then on.
    #[serde(default, with = "time::serde::rfc3339::option", skip_serializing_if = "Option::is_none")]
    pub until: Option<time::OffsetDateTime>,
}

impl WorkerProgram {
    /// What the image measures and runs. The same for all VMs of all jobs with this program: what differs is in the
    /// rest of the metadata ([`BootInfo`]).
    pub fn boot_script(&self) -> String {
        include_str!("worker-boot.sh").replace("@WORKER_URL@", &self.url).replace("@WORKER_SHA256@", &self.sha256)
    }
}

impl WorkerRelease {
    /// Whether the list makes sense. An empty one does, but no job can run.
    pub fn check_programs(&self) -> Result<()> {
        for p in &self.programs {
            // It becomes part of a shell script.
            let path = p.url.strip_prefix("https://").with_context(|| format!("the URL of worker {} must be https", p.version))?;
            ensure!(path.bytes().all(|c| c.is_ascii_alphanumeric() || b"-._~/:".contains(&c)), "the URL of worker {} has special characters", p.version);
            ensure!(
                p.sha256.len() == 64 && p.sha256.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')),
                "the sha256 of worker {} must be 64 lowercase hex digits", p.version
            );
        }
        ensure!(self.programs.first().is_none_or(|p| p.until.is_none()), "the first worker is for new jobs, so it cannot have an end (until)");
        Ok(())
    }

    /// Whether VMs with the program of a job are still accepted.
    pub fn allows(&self, program: &WorkerProgram, now: i64) -> bool {
        self.programs.iter().any(|p| p.sha256 == program.sha256 && p.until.is_none_or(|t| now < t.unix_timestamp()))
    }
}

/// Names of the scratch disk. The boot script takes the disk that has no partitions, whatever it is called.
pub const GCP_SCRATCH_DEVICE_NAME: &str = "ellmender-scratch";
pub const AWS_SCRATCH_DEVICE_NAME: &str = "/dev/sdb";

fn default_scratch_disk_gb() -> u32 {
    100
}

fn default_gcp_machine() -> String {
    "e2-standard-2".into()
}

fn default_gcp_proxy_machine() -> String {
    "e2-small".into()
}

fn default_aws_proxy_instance() -> String {
    "t8i.small".into()
}

fn default_aws_instance() -> String {
    // Not every type with NitroTPM can attest (T3 can't): test one with scripts/test-aws-worker-image.sh.
    "m8i.large".into()
}

/// What a VM of a job is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Runs the agent loop and holds the credentials. Never runs untrusted code.
    Proxy = 1,
    /// Runs untrusted code. Holds no credentials.
    Sandbox = 2,
    /// Runs one script that the reviewer approved, and nothing else. Otherwise like a sandbox.
    Runner = 3,
}

impl Role {
    pub fn name(self) -> &'static str {
        match self {
            Role::Proxy => "proxy",
            Role::Sandbox => "sandbox",
            Role::Runner => "runner",
        }
    }
}

impl std::str::FromStr for Role {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        match s {
            "proxy" => Ok(Role::Proxy),
            "sandbox" => Ok(Role::Sandbox),
            "runner" => Ok(Role::Runner),
            other => bail!("unknown role {other:?}"),
        }
    }
}

/// The parameters of the boot script (`worker-boot.sh`): metadata attributes on GCP, instance tags on AWS.
/// Non-secret, and not measured: the funder can see and change them.
#[derive(Debug, Clone)]
pub struct BootInfo {
    pub job_id: String,
    pub supervisor_url: String,
    pub role: Role,
    /// Whether this VM needs Codex CLI.
    pub codex: bool,
}

impl BootInfo {
    fn parameters(&self) -> [(&'static str, String); 4] {
        [
            ("ellmender-job-id", self.job_id.clone()),
            ("ellmender-supervisor-url", self.supervisor_url.clone()),
            ("ellmender-role", self.role.name().into()),
            ("ellmender-codex", if self.codex { "yes" } else { "no" }.into()),
        ]
    }
}

/// One VM to launch.
#[derive(Debug, Clone)]
pub struct Launch {
    pub boot: BootInfo,
    /// [`WorkerProgram::boot_script`]
    pub script: String,
    /// 1 for the job's first VM of this role, then counting up.
    pub number: u32,
    pub spot: bool,
    pub max_runtime_secs: u64,
}

/// The proxy needs little space, but the boot script requires a scratch disk.
const PROXY_SCRATCH_DISK_GB: u32 = 10;

impl WorkerRelease {
    pub fn vm_type(&self, cloud: ComputeChoice, role: Role) -> &str {
        match (cloud, role) {
            (ComputeChoice::Gcp, Role::Proxy) => &self.gcp_proxy_machine_type,
            (ComputeChoice::Gcp, Role::Sandbox | Role::Runner) => &self.gcp_machine_type,
            (ComputeChoice::Aws, Role::Proxy) => &self.aws_proxy_instance_type,
            (ComputeChoice::Aws, Role::Sandbox | Role::Runner) => &self.aws_instance_type,
        }
    }

    pub(crate) fn disk_gb(&self, role: Role) -> u32 {
        match role {
            Role::Proxy => PROXY_SCRATCH_DISK_GB,
            Role::Sandbox | Role::Runner => self.scratch_disk_gb,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub enum InstanceHandle {
    Gcp { project: String, zone: String, name: String },
    Aws { region: String, instance_id: String },
}

/// Unique per VM: a replacement never waits for, or is mistaken for, its predecessor.
pub fn instance_name(job_id: &str, role: Role, number: u32) -> String {
    format!("ellmender-{}-{}-{number}", role.name(), &job_id[..job_id.len().min(40)]).to_ascii_lowercase()
}

/// Create a Shielded VM from the published worker image. The VM proves what it booted with a
/// vTPM quote, so nothing about this request has to be trusted. It gets no service account: the
/// worker needs no Google credentials, and code it runs finds none on the metadata server. The
/// metadata carries only the boot script and the [`BootInfo`] (funder-visible and funder-modifiable).
/// If the VM exists, because an earlier request got through, that is a success too.
pub async fn launch_gcp(
    http: &reqwest::Client,
    token: &GcpToken,
    zone: &str,
    release: &WorkerRelease,
    launch: &Launch,
) -> Result<InstanceHandle> {
    validate_gcp_zone(zone)?;
    let boot = &launch.boot;
    let name = instance_name(&boot.job_id, boot.role, launch.number);
    let machine_type = release.vm_type(ComputeChoice::Gcp, boot.role);
    let project = &token.project_id;
    let mut metadata = vec![
        serde_json::json!({"key": "measured-boot-script", "value": launch.script}),
        // Defense in depth; the image has no guest agent or serial getty anyway.
        serde_json::json!({"key": "serial-port-enable", "value": "false"}),
        serde_json::json!({"key": "block-project-ssh-keys", "value": "true"}),
    ];
    metadata.extend(boot.parameters().into_iter().map(|(key, value)| serde_json::json!({"key": key, "value": value})));
    let body = serde_json::json!({
        "name": name,
        "machineType": format!("zones/{zone}/machineTypes/{machine_type}"),
        "shieldedInstanceConfig": {"enableSecureBoot": true, "enableVtpm": true, "enableIntegrityMonitoring": true},
        "scheduling": {
            "provisioningModel": if launch.spot { "SPOT" } else { "STANDARD" },
            "automaticRestart": false,
            "maxRunDuration": {"seconds": launch.max_runtime_secs.to_string()},
            "instanceTerminationAction": "DELETE",
        },
        "disks": [
            {
                "boot": true,
                "autoDelete": true,
                "initializeParams": {"sourceImage": release.gcp_image, "diskSizeGb": "20"},
            },
            {
                "autoDelete": true,
                "deviceName": GCP_SCRATCH_DEVICE_NAME,
                "initializeParams": {
                    "diskSizeGb": release.disk_gb(boot.role).to_string(),
                    "diskType": format!("zones/{zone}/diskTypes/pd-balanced"),
                },
            },
        ],
        "networkInterfaces": [{"network": "global/networks/default", "accessConfigs": [{"type": "ONE_TO_ONE_NAT"}]}],
        "serviceAccounts": [],
        "labels": {"ellmender-job": boot.job_id.to_ascii_lowercase().chars().take(63).collect::<String>()},
        "metadata": {"items": metadata},
    });
    let url = format!("https://compute.googleapis.com/compute/v1/projects/{project}/zones/{zone}/instances");
    let resp = http.post(url).bearer_auth(&token.access_token).json(&body).send().await?;
    if !resp.status().is_success() && resp.status() != reqwest::StatusCode::CONFLICT {
        bail!("GCP instances.insert failed: {} {}", resp.status(), resp.text().await.unwrap_or_default());
    }
    Ok(InstanceHandle::Gcp { project: project.clone(), zone: zone.into(), name })
}

/// Launch an EC2 instance from the published attestable worker AMI. NitroTPM is enabled by the
/// AMI itself (`TpmSupport = v2.0`, UEFI); the instance proves what it booted via attestation, so
/// nothing about this request has to be trusted. The user data is the boot script, and the
/// [`BootInfo`] is in instance tags (funder-visible and funder-modifiable). A repeated request returns the
/// instance that the first one launched (`ClientToken`).
pub async fn launch_aws(
    http: &reqwest::Client,
    creds: &AwsCredentials,
    release: &WorkerRelease,
    launch: &Launch,
) -> Result<InstanceHandle> {
    let boot = &launch.boot;
    let instance_type = release.vm_type(ComputeChoice::Aws, boot.role);
    let region = &creds.region;
    let ami = release
        .aws_amis
        .get(region)
        .with_context(|| format!("no published ellmender worker AMI for {region}"))?;
    let user_data = base64::engine::general_purpose::STANDARD.encode(&launch.script);
    let mut params: Vec<(&str, String)> = vec![
        ("Action", "RunInstances".into()),
        ("Version", "2016-11-15".into()),
        ("ImageId", ami.clone()),
        ("InstanceType", instance_type.to_string()),
        ("MinCount", "1".into()),
        ("MaxCount", "1".into()),
        ("ClientToken", instance_name(&boot.job_id, boot.role, launch.number)),
        ("InstanceInitiatedShutdownBehavior", "terminate".into()),
        ("MetadataOptions.HttpTokens", "required".into()),
        ("MetadataOptions.InstanceMetadataTags", "enabled".into()),
        ("UserData", user_data),
        ("TagSpecification.1.ResourceType", "instance".into()),
        ("TagSpecification.1.Tag.1.Key", "ellmender-job".into()),
        ("TagSpecification.1.Tag.1.Value", boot.job_id.clone()),
        ("TagSpecification.1.Tag.2.Key", "Name".into()),
        ("TagSpecification.1.Tag.2.Value", instance_name(&boot.job_id, boot.role, launch.number)),
        // Blank scratch disk, encrypted by the boot script with a key generated at boot.
        ("BlockDeviceMapping.1.DeviceName", AWS_SCRATCH_DEVICE_NAME.into()),
        ("BlockDeviceMapping.1.Ebs.VolumeSize", release.disk_gb(boot.role).to_string()),
        ("BlockDeviceMapping.1.Ebs.VolumeType", "gp3".into()),
        ("BlockDeviceMapping.1.Ebs.DeleteOnTermination", "true".into()),
    ];
    const TAGS: [(&str, &str); 4] = [
        ("TagSpecification.1.Tag.3.Key", "TagSpecification.1.Tag.3.Value"),
        ("TagSpecification.1.Tag.4.Key", "TagSpecification.1.Tag.4.Value"),
        ("TagSpecification.1.Tag.5.Key", "TagSpecification.1.Tag.5.Value"),
        ("TagSpecification.1.Tag.6.Key", "TagSpecification.1.Tag.6.Value"),
    ];
    for ((key, value), (name, content)) in TAGS.into_iter().zip(boot.parameters()) {
        params.extend([(key, name.to_owned()), (value, content)]);
    }
    if launch.spot {
        params.push(("InstanceMarketOptions.MarketType", "spot".into()));
        params.push(("InstanceMarketOptions.SpotOptions.SpotInstanceType", "one-time".into()));
        params.push(("InstanceMarketOptions.SpotOptions.InstanceInterruptionBehavior", "terminate".into()));
    }
    let xml = sigv4::query_action(http, &endpoints::aws_ec2(region)?, &params, creds, region, "ec2").await?;
    let instance_id = sigv4::xml_text(&xml, "instanceId").context("RunInstances response lacks instanceId")?;
    Ok(InstanceHandle::Aws { region: region.clone(), instance_id: instance_id.into() })
}

/// Fetch the vTPM key for the VM already selected by the supervisor.
pub async fn gcp_signing_key(http: &reqwest::Client, token: &GcpToken, zone: &str, name: &str) -> Result<String> {
    validate_gcp_zone(zone)?;
    let project = &token.project_id;
    crate::policy::validate_gcp_project(project)?;
    anyhow::ensure!(!name.is_empty() && name.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-'), "invalid instance name");
    let url = format!("https://compute.googleapis.com/compute/v1/projects/{project}/zones/{zone}/instances/{name}/getShieldedInstanceIdentity");
    let identity: serde_json::Value = http.get(url).bearer_auth(&token.access_token).send().await?
        .error_for_status().context("Compute Engine Shielded VM identity lookup")?.json().await?;
    Ok(identity["signingKey"]["ekPub"].as_str().context("Compute Engine returned no RSA signing key")?.to_owned())
}

/// Whether the worker instance still exists and is (about to be) running. Spot reclamation,
/// `maxRunDuration` and self-termination all end in `false`.
pub async fn is_alive(
    http: &reqwest::Client,
    handle: &InstanceHandle,
    gcp: Option<&GcpToken>,
    aws: Option<&AwsCredentials>,
) -> Result<bool> {
    match handle {
        InstanceHandle::Gcp { project, zone, name } => {
            let token = gcp.context("need GCP token")?;
            let url = format!("https://compute.googleapis.com/compute/v1/projects/{project}/zones/{zone}/instances/{name}");
            let resp = http.get(url).bearer_auth(&token.access_token).send().await?;
            if resp.status() == reqwest::StatusCode::NOT_FOUND {
                return Ok(false);
            }
            let v: serde_json::Value = resp.error_for_status()?.json().await?;
            Ok(matches!(v["status"].as_str(), Some("PROVISIONING" | "STAGING" | "RUNNING")))
        }
        InstanceHandle::Aws { region, instance_id } => {
            let creds = aws.context("need AWS credentials")?;
            let xml = sigv4::query_action(
                http,
                &endpoints::aws_ec2(region)?,
                &[
                    ("Action", "DescribeInstances".into()),
                    ("Version", "2016-11-15".into()),
                    ("InstanceId.1", instance_id.clone()),
                ],
                creds,
                region,
                "ec2",
            )
            .await?;
            let state = xml.find("<instanceState>").and_then(|i| sigv4::xml_text(&xml[i..], "name")).unwrap_or("terminated");
            Ok(matches!(state, "pending" | "running"))
        }
    }
}

pub async fn terminate(
    http: &reqwest::Client,
    handle: &InstanceHandle,
    gcp: Option<&GcpToken>,
    aws: Option<&AwsCredentials>,
) -> Result<()> {
    match handle {
        InstanceHandle::Gcp { project, zone, name } => {
            let token = gcp.context("need GCP token to terminate")?;
            let url = format!("https://compute.googleapis.com/compute/v1/projects/{project}/zones/{zone}/instances/{name}");
            let resp = http.delete(url).bearer_auth(&token.access_token).send().await?;
            if !resp.status().is_success() && resp.status() != reqwest::StatusCode::NOT_FOUND {
                bail!("GCP instances.delete failed: {}", resp.status());
            }
        }
        InstanceHandle::Aws { region, instance_id } => {
            let creds = aws.context("need AWS credentials to terminate")?;
            sigv4::query_action(
                http,
                &endpoints::aws_ec2(region)?,
                &[
                    ("Action", "TerminateInstances".into()),
                    ("Version", "2016-11-15".into()),
                    ("InstanceId.1", instance_id.clone()),
                ],
                creds,
                region,
                "ec2",
            )
            .await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(programs: &str) -> WorkerRelease {
        toml::from_str(&format!("gcp_image = \"i\"\n{programs}")).unwrap()
    }

    #[test]
    fn the_boot_script_pins_the_program() {
        let p = WorkerProgram { version: "1".into(), url: "https://x/1".into(), sha256: "a".repeat(64), until: None };
        let script = p.boot_script();
        assert!(script.starts_with("#!/bin/sh\n"));
        assert!(script.contains("\nworker_url='https://x/1'\n") && script.contains(&format!("\nworker_sha256='{}'\n", p.sha256)));
        assert!(!script.contains("@WORKER"));
        // The limit of AWS user data.
        assert!(script.len() < 16 * 1024);
    }

    #[test]
    fn worker_programs_are_listed_with_an_optional_end() {
        let (a, b) = ("a".repeat(64), "b".repeat(64));
        let entry = |version: &str, url: &str, sha256: &str, more: &str| format!("[[programs]]\nversion = \"{version}\"\nurl = \"{url}\"\nsha256 = \"{sha256}\"\n{more}\n");
        let r = release(&(entry("2", "https://x/2", &a, "") + &entry("1", "https://x/1", &b, "until = \"2027-01-02T00:00:00Z\"")));
        r.check_programs().unwrap();
        let end = 1_798_848_000;
        assert!(r.allows(&r.programs[0], end) && r.allows(&r.programs[1], end - 1) && !r.allows(&r.programs[1], end));
        // A job keeps its program; what counts is what the list says now.
        let old = WorkerProgram { until: None, ..r.programs[1].clone() };
        assert!(!r.allows(&old, end));
        assert!(!r.allows(&WorkerProgram { sha256: "c".repeat(64), ..old }, 0));
        assert!(!serde_json::to_string(&r).unwrap().contains("programs"));
        for bad in [
            entry("2", "http://x/2", &a, ""),
            entry("2", "https://x/2?y", &a, ""),
            entry("2", "https://x/2", &a.to_uppercase(), ""),
            entry("2", "https://x/2", "latest", ""),
            entry("2", "https://x/2", &a, "until = \"2027-01-02T00:00:00Z\""),
        ] {
            assert!(release(&bad).check_programs().is_err(), "{bad}");
        }
    }
}
