//! Launch and tear down attested worker VMs in the funder's cloud account.

use anyhow::{bail, Context, Result};
use base64::Engine;
use serde::{Deserialize, Serialize};

use crate::gcp::GcpToken;
use crate::policy::{endpoints, validate_gcp_zone, AwsCredentials};
use crate::sigv4;

/// Static, operator-published facts about the worker release.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WorkerRelease {
    /// The published, attestable GCE worker image, e.g.
    /// `projects/ellmender-releases/global/images/ellmender-worker-1-0-0` (UEFI, Shielded VM
    /// compatible, no guest agent). Its reference PCRs are in the supervisor config.
    pub gcp_image: String,
    /// Any machine type that supports Shielded VM works (nearly all of them, e2 included).
    #[serde(default = "default_gcp_machine")]
    pub gcp_machine_type: String,
    /// Public *attestable* AMI per AWS region (UEFI boot, NitroTPM v2.0, no interactive access)
    /// that boots straight into the worker. Its reference PCRs are in the supervisor config.
    #[serde(default)]
    pub aws_amis: std::collections::BTreeMap<String, String>,
    #[serde(default = "default_aws_instance")]
    pub aws_instance_type: String,
    /// Size of the blank scratch disk attached to every worker. The image encrypts it with a key
    /// generated at boot (`deploy/worker-image`), so snapshots of it are unreadable.
    #[serde(default = "default_scratch_disk_gb")]
    pub scratch_disk_gb: u32,
}

/// Device names under which the image finds the scratch disk:
/// GCP `/dev/disk/by-id/google-ellmender-scratch`, AWS `/dev/sdb` (NVMe, symlinked by udev).
pub const GCP_SCRATCH_DEVICE_NAME: &str = "ellmender-scratch";
pub const AWS_SCRATCH_DEVICE_NAME: &str = "/dev/sdb";

fn default_scratch_disk_gb() -> u32 {
    100
}

fn default_gcp_machine() -> String {
    "e2-standard-4".into()
}

fn default_aws_instance() -> String {
    // Any Nitro instance type with NitroTPM support works; Graviton1/2, Xen, Mac and bare metal don't.
    "m7i.xlarge".into()
}

/// Information the worker needs on boot. Non-secret: it is visible to the funder.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootInfo {
    pub job_id: String,
    pub supervisor_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub enum InstanceHandle {
    Gcp { project: String, zone: String, name: String },
    Aws { region: String, instance_id: String },
}

pub fn instance_name(job_id: &str) -> String {
    format!("ellmender-worker-{}", &job_id[..job_id.len().min(40)]).to_ascii_lowercase()
}

/// Create a Shielded VM from the published worker image. The VM proves what it booted with a
/// vTPM quote, so nothing about this request has to be trusted. It gets no service account: the
/// worker needs no Google credentials, and code it runs finds none on the metadata server. The
/// metadata carries only the job id and supervisor URL (funder-visible and funder-modifiable).
pub async fn launch_gcp(
    http: &reqwest::Client,
    token: &GcpToken,
    zone: &str,
    release: &WorkerRelease,
    boot: &BootInfo,
    max_runtime_secs: u64,
    spot: bool,
) -> Result<InstanceHandle> {
    validate_gcp_zone(zone)?;
    let name = instance_name(&boot.job_id);
    let project = &token.project_id;
    let body = serde_json::json!({
        "name": name,
        "machineType": format!("zones/{zone}/machineTypes/{}", release.gcp_machine_type),
        "shieldedInstanceConfig": {"enableSecureBoot": true, "enableVtpm": true, "enableIntegrityMonitoring": true},
        "scheduling": {
            "provisioningModel": if spot { "SPOT" } else { "STANDARD" },
            "automaticRestart": false,
            "maxRunDuration": {"seconds": max_runtime_secs.to_string()},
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
                    "diskSizeGb": release.scratch_disk_gb.to_string(),
                    "diskType": format!("zones/{zone}/diskTypes/pd-balanced"),
                },
            },
        ],
        "networkInterfaces": [{"network": "global/networks/default", "accessConfigs": [{"type": "ONE_TO_ONE_NAT"}]}],
        "serviceAccounts": [],
        "labels": {"ellmender-job": boot.job_id.to_ascii_lowercase().chars().take(63).collect::<String>()},
        "metadata": {"items": [
            {"key": "ellmender-job-id", "value": boot.job_id},
            {"key": "ellmender-supervisor-url", "value": boot.supervisor_url},
            // Defence in depth; the image has no guest agent or serial getty anyway.
            {"key": "serial-port-enable", "value": "false"},
            {"key": "block-project-ssh-keys", "value": "true"},
        ]},
    });
    let url = format!("https://compute.googleapis.com/compute/v1/projects/{project}/zones/{zone}/instances");
    let resp = http.post(url).bearer_auth(&token.access_token).json(&body).send().await?;
    if !resp.status().is_success() {
        bail!("GCP instances.insert failed: {} {}", resp.status(), resp.text().await.unwrap_or_default());
    }
    Ok(InstanceHandle::Gcp { project: project.clone(), zone: zone.into(), name })
}

/// Launch an EC2 instance from the published attestable worker AMI. NitroTPM is enabled by the
/// AMI itself (`TpmSupport = v2.0`, UEFI); the instance proves what it booted via attestation, so
/// nothing about this request has to be trusted.  The user data is funder-visible and
/// funder-modifiable: it carries only the job id and supervisor URL.
pub async fn launch_aws(
    http: &reqwest::Client,
    creds: &AwsCredentials,
    release: &WorkerRelease,
    boot: &BootInfo,
    spot: bool,
) -> Result<InstanceHandle> {
    let region = &creds.region;
    let ami = release
        .aws_amis
        .get(region)
        .with_context(|| format!("no published ellmender worker AMI for {region}"))?;
    let user_data = base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(boot)?);
    let mut params: Vec<(&str, String)> = vec![
        ("Action", "RunInstances".into()),
        ("Version", "2016-11-15".into()),
        ("ImageId", ami.clone()),
        ("InstanceType", release.aws_instance_type.clone()),
        ("MinCount", "1".into()),
        ("MaxCount", "1".into()),
        ("InstanceInitiatedShutdownBehavior", "terminate".into()),
        ("MetadataOptions.HttpTokens", "required".into()),
        ("UserData", user_data),
        ("TagSpecification.1.ResourceType", "instance".into()),
        ("TagSpecification.1.Tag.1.Key", "ellmender-job".into()),
        ("TagSpecification.1.Tag.1.Value", boot.job_id.clone()),
        ("TagSpecification.1.Tag.2.Key", "Name".into()),
        ("TagSpecification.1.Tag.2.Value", instance_name(&boot.job_id)),
        // Blank scratch disk, encrypted by the image with a key generated at boot.
        ("BlockDeviceMapping.1.DeviceName", AWS_SCRATCH_DEVICE_NAME.into()),
        ("BlockDeviceMapping.1.Ebs.VolumeSize", release.scratch_disk_gb.to_string()),
        ("BlockDeviceMapping.1.Ebs.VolumeType", "gp3".into()),
        ("BlockDeviceMapping.1.Ebs.DeleteOnTermination", "true".into()),
    ];
    if spot {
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
