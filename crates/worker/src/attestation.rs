//! Obtaining attestation evidence from inside the worker VM.

use anyhow::{bail, ensure, Context, Result};
use base64::Engine;
use ellmender_core::protocol::Evidence;
use ellmender_core::vtpm::GceEvidence;

/// The image's tool for NitroTPM (deploy/measured-boot-runner), called like AWS's tool of that name.
const NITRO_TPM_ATTEST: &str = "/usr/bin/nitro-tpm-attest";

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

async fn run(cmd: &str, args: &[&str]) -> Result<Vec<u8>> {
    let out = tokio::process::Command::new(cmd).args(args).output().await.with_context(|| format!("running {cmd}"))?;
    ensure!(out.status.success(), "{cmd} failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    Ok(out.stdout)
}

/// Quote the PCRs with the signing key provisioned for this VM by Compute Engine.
async fn gce_quote(nonce: &[u8; 32]) -> Result<GceEvidence> {
    let output = run("/usr/bin/gcp-tpm-quote", &[&hex::encode(nonce)]).await?;
    serde_json::from_slice(&output).context("invalid vTPM quote from gcp-tpm-quote")
}

/// Give up attesting, irrevocably until the VM reboots: the supervisor accepts no further evidence
/// from it (`ellmender_core::attest::WORKER_PCR`).
pub async fn retire(platform: Platform) -> Result<()> {
    // The bank that the platform's evidence reports.
    let digest = match platform {
        Platform::GcpShieldedVm => format!("sha256={}", "1".repeat(64)),
        Platform::AwsNitroTpm => format!("sha384={}", "1".repeat(96)),
        Platform::InsecureDev => return Ok(()),
    };
    run("/usr/bin/tpm2_pcrextend", &[&format!("{}:{digest}", ellmender_core::attest::WORKER_PCR)]).await?;
    Ok(())
}
