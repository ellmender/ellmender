//! Obtaining attestation evidence from inside the worker VM.

use anyhow::{bail, ensure, Context, Result};
use base64::Engine;
use ellmender_core::compute::BootInfo;
use ellmender_core::protocol::Evidence;
use ellmender_core::vtpm::GceEvidence;

const GCE_METADATA: &str = "http://metadata.google.internal/computeMetadata/v1";
/// AWS's NitroTPM attestation utility (package `aws-nitro-tpm-tools`), baked into the worker AMI.
const NITRO_TPM_ATTEST: &str = "/usr/bin/nitro-tpm-attest";
const IMDS: &str = "http://169.254.169.254";

#[derive(Debug, Clone, Copy, clap::ValueEnum)]
pub enum Platform {
    /// GCP Shielded VM booted from the published worker image (vTPM quote).
    GcpShieldedVm,
    /// AWS EC2 instance booted from the attestable worker AMI (NitroTPM).
    AwsNitroTpm,
    InsecureDev,
}

pub async fn evidence(platform: Platform, nonce: &[u8; 32], worker_pk: &[u8; 32]) -> Result<Evidence> {
    match platform {
        Platform::GcpShieldedVm => Ok(Evidence::GcpShieldedVm(gce_quote(nonce).await?)),
        Platform::AwsNitroTpm => {
            let doc = nitro_tpm_attest(nonce, worker_pk).await?;
            Ok(Evidence::AwsNitroTpm { document: base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(doc) })
        }
        Platform::InsecureDev => Ok(Evidence::InsecureDev),
    }
}

/// Run `nitro-tpm-attest --nonce <file> --user-data <file>`; the files are used byte for byte and
/// the signed document is written to stdout. Exit code 75 means the TPM is busy: retry.
async fn nitro_tpm_attest(nonce: &[u8; 32], worker_pk: &[u8; 32]) -> Result<Vec<u8>> {
    let dir = std::env::temp_dir().join(format!("ellmender-attest-{}", std::process::id()));
    tokio::fs::create_dir_all(&dir).await?;
    let nonce_file = dir.join("nonce");
    let user_data_file = dir.join("user-data");
    tokio::fs::write(&nonce_file, nonce).await?;
    tokio::fs::write(&user_data_file, worker_pk).await?;
    let mut last = String::new();
    for attempt in 0..10 {
        let out = tokio::process::Command::new(NITRO_TPM_ATTEST)
            .arg("--nonce")
            .arg(&nonce_file)
            .arg("--user-data")
            .arg(&user_data_file)
            .output()
            .await
            .context("running nitro-tpm-attest")?;
        if out.status.success() && !out.stdout.is_empty() {
            let _ = tokio::fs::remove_dir_all(&dir).await;
            return Ok(out.stdout);
        }
        last = String::from_utf8_lossy(&out.stderr).into_owned();
        if out.status.code() != Some(75) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200 * (attempt + 1))).await;
    }
    let _ = tokio::fs::remove_dir_all(&dir).await;
    bail!("nitro-tpm-attest failed: {last}")
}

/// On AWS the job id and supervisor URL arrive as instance user data (IMDSv2). The funder can
/// change it, so it is treated as untrusted: a wrong value can only make attestation fail.
pub async fn boot_info_from_imds(http: &reqwest::Client) -> Result<BootInfo> {
    let token = http
        .put(format!("{IMDS}/latest/api/token"))
        .header("x-aws-ec2-metadata-token-ttl-seconds", "300")
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    let user_data = http
        .get(format!("{IMDS}/latest/user-data"))
        .header("x-aws-ec2-metadata-token", token)
        .send()
        .await?
        .error_for_status()?
        .bytes()
        .await?;
    serde_json::from_slice(&user_data).context("user data is not ellmender boot info")
}

async fn run(cmd: &str, args: &[&str]) -> Result<Vec<u8>> {
    let out = tokio::process::Command::new(cmd).args(args).output().await.with_context(|| format!("running {cmd}"))?;
    ensure!(out.status.success(), "{cmd} failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    Ok(out.stdout)
}

/// Quote the PCRs with the signing key provisioned for this VM by Compute Engine.
async fn gce_quote(nonce: &[u8; 32]) -> Result<GceEvidence> {
    let output = run("/usr/bin/ellmender-gcp-quote", &[&hex::encode(nonce)]).await?;
    serde_json::from_slice(&output).context("invalid vTPM quote from ellmender-gcp-quote")
}

/// On GCP the job id and supervisor URL are instance metadata attributes. The funder can change
/// them, so they are untrusted: a wrong value can only make attestation fail.
pub async fn boot_info_from_gce_metadata(http: &reqwest::Client) -> Result<BootInfo> {
    let get = |attr: &'static str| async move {
        http.get(format!("{GCE_METADATA}/instance/attributes/{attr}"))
            .header("Metadata-Flavor", "Google")
            .send()
            .await?
            .error_for_status()?
            .text()
            .await
            .map_err(anyhow::Error::from)
    };
    Ok(BootInfo { job_id: get("ellmender-job-id").await?, supervisor_url: get("ellmender-supervisor-url").await? })
}

/// Watch for the cloud's reclamation notice (GCP: ~30 s, AWS spot: ~2 min) and flip `tx` to true.
pub fn watch_preemption(platform: Platform, http: reqwest::Client, tx: tokio::sync::watch::Sender<bool>) {
    tokio::spawn(async move {
        loop {
            let notice = match platform {
                Platform::GcpShieldedVm => http
                    .get(format!("{GCE_METADATA}/instance/preempted?wait_for_change=true"))
                    .header("Metadata-Flavor", "Google")
                    .timeout(std::time::Duration::from_secs(3600))
                    .send()
                    .await
                    .ok()
                    .filter(|r| r.status().is_success()),
                Platform::AwsNitroTpm => {
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    match imds_get(&http, "/latest/meta-data/spot/instance-action").await {
                        Ok(Some(_)) => {
                            let _ = tx.send(true);
                            return;
                        }
                        _ => continue,
                    }
                }
                Platform::InsecureDev => return,
            };
            match notice {
                Some(r) => {
                    if r.text().await.unwrap_or_default().trim().eq_ignore_ascii_case("TRUE") {
                        let _ = tx.send(true);
                        return;
                    }
                }
                None => tokio::time::sleep(std::time::Duration::from_secs(5)).await,
            }
        }
    });
}

/// IMDSv2 GET; `Ok(None)` on 404.
async fn imds_get(http: &reqwest::Client, path: &str) -> Result<Option<String>> {
    let token = http
        .put(format!("{IMDS}/latest/api/token"))
        .header("x-aws-ec2-metadata-token-ttl-seconds", "60")
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    let resp = http.get(format!("{IMDS}{path}")).header("x-aws-ec2-metadata-token", token).send().await?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    Ok(Some(resp.error_for_status()?.text().await?))
}
