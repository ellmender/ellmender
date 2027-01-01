//! Verification of worker attestation evidence.
//!
//! The worker runs in the *funder's* cloud account. Without attestation the funder could
//! run a modified worker that e.g. leaks the GitHub token, fakes test results or injects
//! code. Attestation proves that the worker is the published, reproducibly built image, running
//! in a VM the funder cannot log into or inspect.
//!
//! * **GCP**: a Shielded VM booted from the published worker image. Its vTPM signs a quote over
//!   the PCRs with an attestation key certified by Google, see [`crate::vtpm`].
//! * **AWS**: an EC2 instance booted from an *attestable AMI* with NitroTPM. The Nitro hypervisor
//!   signs a COSE_Sign1 document with the instance's TPM PCRs, chained to the AWS Nitro
//!   attestation root. PCR4 + PCR12 (standard boot) or PCR7 (Secure Boot) pin the exact AMI.

use anyhow::{anyhow, bail, ensure, Context, Result};
use der::{Decode, Encode};
use p384::ecdsa::signature::Verifier;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// What the supervisor learned from successfully verified evidence.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AttestedWorker {
    pub platform: String,
    /// The matched reference PCRs, as published in the audit log.
    pub measurement: String,
    pub hardware: String,
    /// GCP project id, if reported by the evidence.
    pub cloud_account: Option<String>,
}

/// The first reference entry (a map of PCR index to hex value) that `pcrs` matches completely,
/// rendered as `pcr4=…,pcr12=…`.
pub fn match_reference(references: &[std::collections::BTreeMap<String, String>], pcrs: &std::collections::BTreeMap<u64, String>) -> Option<String> {
    references
        .iter()
        .find(|reference| {
            !reference.is_empty()
                && reference.iter().all(|(idx, want)| {
                    idx.parse::<u64>().ok().and_then(|i| pcrs.get(&i)).is_some_and(|got| got.eq_ignore_ascii_case(want))
                })
        })
        .map(|r| r.iter().map(|(i, v)| format!("pcr{i}={v}")).collect::<Vec<_>>().join(","))
}

/// The PCR that says which program a VM has started. PCRs cannot be set, only extended, until a reboot.
///
/// 1. The image (`run-measured-script`) extends it with the boot script from the metadata before it runs it. The
///    script (`WorkerProgram::boot_script`) contains the hash of the worker program, and runs no other.
/// 2. The worker extends it again as soon as it has its evidence, before it talks to the supervisor or runs
///    anything. A VM can attest only once: neither untrusted code in a sandbox VM, which is root and can use the TPM, nor someone
///    who takes over a proxy can get evidence for another job.
///
/// Boot leaves PCR 8 alone (only GRUB uses it; the images boot a unified kernel image).
pub const WORKER_PCR: u32 = 8;

/// Refuse evidence of a VM that has not started exactly one of these, or has attested before.
///
/// `accepted` is what the image may have measured: the job's boot script, or for the images `ellmender-worker-*`, the hex
/// digits of the worker program's SHA-256.
pub fn ensure_worker(pcrs: &std::collections::BTreeMap<u64, String>, accepted: &[&str]) -> Result<()> {
    let value = pcrs.get(&(WORKER_PCR as u64)).with_context(|| format!("evidence lacks PCR{WORKER_PCR}"))?;
    let pcr = match value.len() {
        64 => worker_pcr::<Sha256>,
        96 => worker_pcr::<sha2::Sha384>,
        _ => bail!("PCR{WORKER_PCR} has an unexpected size"),
    };
    let want: Vec<String> = accepted.iter().map(|measured| pcr(measured)).collect();
    ensure!(
        want.iter().any(|w| value.eq_ignore_ascii_case(w)),
        "this VM runs another worker program, or has attested before (PCR{WORKER_PCR}={value}, expected {})", want.join(" or ")
    );
    Ok(())
}

/// PCR 8 after it was extended with the hash of this text, in the bank with this hash.
pub(crate) fn worker_pcr<H: Digest>(measured: &str) -> String {
    let event = H::digest(measured);
    hex::encode(H::new().chain_update(vec![0u8; event.len()]).chain_update(&event).finalize())
}

/// SHA-256 fingerprint of the AWS Nitro attestation root certificate (Root-G1, commercial
/// partitions), as published in the EC2 user guide ("Validate a NitroTPM Attestation Document").
pub const AWS_NITRO_ROOT_G1_SHA256: &str = "641a0321a3e244efe456463195d606317ed7cdcc3c1756e09893f3c68f79bb5b";

fn default_root() -> String {
    AWS_NITRO_ROOT_G1_SHA256.into()
}

/// What an AWS worker must prove.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AwsTpmPolicy {
    /// Override only for tests; defaults to [`AWS_NITRO_ROOT_G1_SHA256`].
    #[serde(default = "default_root")]
    pub root_cert_sha256: String,
    /// Reference measurements of published worker AMIs. A document is accepted if it matches
    /// *every* PCR of at least one entry. Typical entry: `{ "4" = "…", "12" = "…" }` (standard
    /// boot) or `{ "7" = "…" }` (Secure Boot with the release signing certificate).
    pub reference_measurements: Vec<std::collections::BTreeMap<String, String>>,
}

impl AwsTpmPolicy {
    pub fn new(reference_measurements: Vec<std::collections::BTreeMap<String, String>>) -> Self {
        Self { root_cert_sha256: default_root(), reference_measurements }
    }
}

/// Verify a NitroTPM attestation document (COSE_Sign1 / CBOR, signed by the AWS Nitro PKI).
///
/// Binding: the worker requests the document with `nonce = binding_nonce(…)` and
/// `user_data = worker_pk`. (`public_key` is not used: the AWS tooling accepts only RSA keys there.)
/// The hypervisor names the instance in `module_id`, as `<instance id>-tpm<number>`. It must be
/// `expected_instance`: anyone can boot the public AMI, with any job's id in its user data.
pub fn verify_nitrotpm_document(
    doc: &[u8],
    policy: &AwsTpmPolicy,
    expected_nonce: &[u8; 32],
    expected_worker_pk: &[u8; 32],
    expected_instance: &str,
    accepted: &[&str],
    now_unix: i64,
) -> Result<AttestedWorker> {
    use ciborium::value::Value;

    let mut v: Value = ciborium::from_reader(doc).context("attestation document is not CBOR")?;
    if let Value::Tag(18, inner) = v {
        v = *inner;
    }
    let Value::Array(parts) = v else { bail!("not a COSE_Sign1 structure") };
    let [Value::Bytes(protected), _unprotected, Value::Bytes(payload), Value::Bytes(signature)] = &parts[..] else {
        bail!("malformed COSE_Sign1 structure");
    };

    // Protected header must say ES384 (alg = -35).
    let prot: Value = ciborium::from_reader(&protected[..])?;
    let alg_ok = prot.as_map().is_some_and(|m| {
        m.iter().any(|(k, v)| k.as_integer() == Some(1.into()) && v.as_integer() == Some((-35).into()))
    });
    ensure!(alg_ok, "attestation document is not signed with ES384");

    let payload_v: Value = ciborium::from_reader(&payload[..])?;
    let map = payload_v.as_map().context("payload is not a map")?;
    let get = |name: &str| map.iter().find(|(k, _)| k.as_text() == Some(name)).map(|(_, v)| v);
    let bytes = |name: &str| -> Result<Vec<u8>> {
        get(name).and_then(|v| v.as_bytes()).cloned().with_context(|| format!("payload lacks {name}"))
    };

    ensure!(get("digest").and_then(|v| v.as_text()) == Some("SHA384"), "unexpected digest");
    let ts_ms: i128 = get("timestamp").and_then(|v| v.as_integer()).map(i128::from).context("no timestamp")?;
    ensure!((ts_ms / 1000 - now_unix as i128).abs() < 600, "attestation document is stale");

    // Certificate chain: cabundle = [ROOT, INTERM_1, …, INTERM_N], then the signing certificate.
    let leaf_der = bytes("certificate")?;
    let bundle: Vec<Vec<u8>> = get("cabundle")
        .and_then(|v| v.as_array())
        .context("payload lacks cabundle")?
        .iter()
        .map(|c| c.as_bytes().cloned().context("cabundle entry is not bytes"))
        .collect::<Result<_>>()?;
    ensure!(!bundle.is_empty(), "empty cabundle");
    let root_fp = hex::encode(Sha256::digest(&bundle[0]));
    ensure!(root_fp.eq_ignore_ascii_case(&policy.root_cert_sha256), "attestation is not rooted in the AWS Nitro root");
    let mut chain = bundle;
    chain.push(leaf_der);
    let certs: Vec<x509_cert::Certificate> =
        chain.iter().map(|d| x509_cert::Certificate::from_der(d).map_err(|e| anyhow!("bad certificate: {e}"))).collect::<Result<_>>()?;
    for c in &certs {
        let validity = &c.tbs_certificate.validity;
        let nb = validity.not_before.to_unix_duration().as_secs() as i64;
        let na = validity.not_after.to_unix_duration().as_secs() as i64;
        ensure!(nb <= now_unix && now_unix <= na, "certificate outside its validity period");
    }
    for pair in certs.windows(2) {
        let (issuer, subject) = (&pair[0], &pair[1]);
        ensure!(subject.tbs_certificate.issuer == issuer.tbs_certificate.subject, "certificate chain is out of order");
        let key = verifying_key(issuer)?;
        let tbs = subject.tbs_certificate.to_der().map_err(|e| anyhow!("{e}"))?;
        let sig_bytes = subject.signature.as_bytes().context("bad signature bits")?;
        let sig = p384::ecdsa::Signature::from_der(sig_bytes).map_err(|e| anyhow!("bad certificate signature: {e}"))?;
        key.verify(&tbs, &sig).map_err(|_| anyhow!("certificate chain signature invalid"))?;
    }

    // COSE signature over Sig_structure = ["Signature1", protected, external_aad = h'', payload].
    let sig_structure = Value::Array(vec![
        Value::Text("Signature1".into()),
        Value::Bytes(protected.clone()),
        Value::Bytes(vec![]),
        Value::Bytes(payload.clone()),
    ]);
    let mut to_verify = Vec::new();
    ciborium::into_writer(&sig_structure, &mut to_verify)?;
    let leaf_key = verifying_key(certs.last().expect("leaf"))?;
    let sig = p384::ecdsa::Signature::from_slice(signature).map_err(|_| anyhow!("bad COSE signature length"))?;
    leaf_key.verify(&to_verify, &sig).map_err(|_| anyhow!("attestation document signature invalid"))?;

    // Bindings.
    ensure!(bytes("nonce")? == expected_nonce, "attestation nonce does not bind this job");
    ensure!(bytes("user_data")? == expected_worker_pk, "attestation does not carry the worker key");
    let module = get("module_id").and_then(|v| v.as_text()).context("payload lacks module_id")?;
    ensure!(
        module.split_once("-tpm").is_some_and(|(instance, _)| instance == expected_instance),
        "attestation is from {module}, not from the instance launched for this job ({expected_instance})"
    );

    // Measurements.
    let pcrs: std::collections::BTreeMap<u64, String> = get("nitrotpm_pcrs")
        .and_then(|v| v.as_map())
        .context("payload lacks nitrotpm_pcrs")?
        .iter()
        .filter_map(|(k, v)| Some((u64::try_from(k.as_integer()?).ok()?, hex::encode(v.as_bytes()?))))
        .collect();
    ensure_worker(&pcrs, accepted)?;
    let Some(measurement) = match_reference(&policy.reference_measurements, &pcrs) else {
        bail!(
            "instance is not running a published ellmender worker AMI (PCR4={}, PCR7={}, PCR12={})",
            pcrs.get(&4).map(String::as_str).unwrap_or("-"),
            pcrs.get(&7).map(String::as_str).unwrap_or("-"),
            pcrs.get(&12).map(String::as_str).unwrap_or("-"),
        );
    };

    Ok(AttestedWorker {
        platform: "aws-nitrotpm".into(),
        measurement,
        hardware: "AWS_NITRO".into(),
        cloud_account: None,
    })
}

fn verifying_key(cert: &x509_cert::Certificate) -> Result<p384::ecdsa::VerifyingKey> {
    let spki = &cert.tbs_certificate.subject_public_key_info;
    let raw = spki.subject_public_key.as_bytes().context("bad public key bits")?;
    p384::ecdsa::VerifyingKey::from_sec1_bytes(raw).map_err(|_| anyhow!("certificate key is not P-384"))
}

/// For tests: the SHA-256 of a worker program.
#[cfg(test)]
pub(crate) const WORKER: &str = "1f6b0c3e8a4d5f7290b1c2d3e4f5061728394a5b6c7d8e9fa0b1c2d3e4f50617";

#[cfg(test)]
mod tests {
    use super::*;

    /// The expected values are those of `tpm2_pcrevent` and `tpm2_pcrread` with a software TPM: scripts/measured-boot-test.sh.
    #[test]
    fn the_worker_pcr_is_what_a_tpm_computes() {
        assert_eq!(worker_pcr::<Sha256>(WORKER), "2b36208595ee435527ece75da7b7cf15cc0683b962061209754ed74f414299a2");
        assert_eq!(worker_pcr::<sha2::Sha384>(WORKER), "aedba9a5958d4f50302eac6e675bb7edbde6361d1c5f5238b0a3ce01399210a1107f4ffa20d259b6bc138998b05d4f81");
    }

    #[test]
    fn a_vm_may_have_measured_any_of_the_accepted_texts() {
        let pcrs = |v: String| [(WORKER_PCR as u64, v)].into();
        for bank in [worker_pcr::<Sha256>, worker_pcr::<sha2::Sha384>] {
            assert!(ensure_worker(&pcrs(bank("script")), &["script", WORKER]).is_ok());
            assert!(ensure_worker(&pcrs(bank(WORKER)), &["script", WORKER]).is_ok());
            assert!(ensure_worker(&pcrs(bank("script\n")), &["script", WORKER]).is_err());
            assert!(ensure_worker(&pcrs(bank("script")), &[]).is_err());
        }
    }

    #[test]
    fn nitrotpm_rejects_garbage() {
        let p = AwsTpmPolicy::new(vec![]);
        assert!(verify_nitrotpm_document(b"\x01\x02", &p, &[0; 32], &[0; 32], "i-0", &[WORKER], 0).is_err());
    }
}

#[cfg(test)]
mod nitrotpm_tests {
    use std::collections::BTreeMap;
    use std::str::FromStr;
    use std::time::Duration;

    use ciborium::value::Value;
    use der::Encode;
    use p384::ecdsa::signature::Signer;
    use p384::ecdsa::{DerSignature, SigningKey};
    use rand::rngs::OsRng;
    use sha2::{Digest, Sha256};
    use x509_cert::builder::{Builder, CertificateBuilder, Profile};
    use x509_cert::name::Name;
    use x509_cert::serial_number::SerialNumber;
    use x509_cert::spki::SubjectPublicKeyInfoOwned;
    use x509_cert::time::Validity;

    use super::*;

    struct Pki {
        root: Vec<u8>,
        inter: Vec<u8>,
        leaf: Vec<u8>,
        leaf_key: SigningKey,
    }

    fn cert(profile: Profile, serial: u32, subject: &str, key: &SigningKey, issuer_key: &SigningKey) -> Vec<u8> {
        let spki = SubjectPublicKeyInfoOwned::from_key(*key.verifying_key()).unwrap();
        let builder = CertificateBuilder::new(
            profile,
            SerialNumber::from(serial),
            Validity::from_now(Duration::from_secs(3600)).unwrap(),
            Name::from_str(subject).unwrap(),
            spki,
            issuer_key,
        )
        .unwrap();
        builder.build::<DerSignature>().unwrap().to_der().unwrap()
    }

    fn pki() -> Pki {
        let root_key = SigningKey::random(&mut OsRng);
        let inter_key = SigningKey::random(&mut OsRng);
        let leaf_key = SigningKey::random(&mut OsRng);
        let root_name = Name::from_str("CN=test-root").unwrap();
        let inter_name = Name::from_str("CN=test-inter").unwrap();
        let root = cert(Profile::Root, 1, "CN=test-root", &root_key, &root_key);
        let inter = cert(Profile::SubCA { issuer: root_name, path_len_constraint: None }, 2, "CN=test-inter", &inter_key, &root_key);
        let leaf = cert(
            Profile::Leaf { issuer: inter_name, enable_key_agreement: false, enable_key_encipherment: false },
            3,
            "CN=test-leaf",
            &leaf_key,
            &inter_key,
        );
        Pki { root, inter, leaf, leaf_key }
    }

    const INSTANCE: &str = "i-0c321c50290dea378";

    fn document(pki: &Pki, nonce: &[u8], user_data: &[u8], pcr4: u8, now: i64) -> Vec<u8> {
        document_with(pki, nonce, user_data, pcr4, &worker_pcr::<sha2::Sha384>(WORKER), now)
    }

    fn document_with(pki: &Pki, nonce: &[u8], user_data: &[u8], pcr4: u8, pcr8: &str, now: i64) -> Vec<u8> {
        let mut pcrs: Vec<(Value, Value)> =
            [(4u8, pcr4), (7, 7), (12, 12)].iter().map(|(i, b)| (Value::from(*i as u64), Value::Bytes(vec![*b; 48]))).collect();
        pcrs.push((Value::from(8u64), Value::Bytes(hex::decode(pcr8).unwrap())));
        let payload = Value::Map(vec![
            (Value::Text("module_id".into()), Value::Text(format!("{INSTANCE}-tpm0000000000000000"))),
            (Value::Text("timestamp".into()), Value::from((now * 1000) as u64)),
            (Value::Text("digest".into()), Value::Text("SHA384".into())),
            (Value::Text("nitrotpm_pcrs".into()), Value::Map(pcrs)),
            (Value::Text("certificate".into()), Value::Bytes(pki.leaf.clone())),
            (Value::Text("cabundle".into()), Value::Array(vec![Value::Bytes(pki.root.clone()), Value::Bytes(pki.inter.clone())])),
            (Value::Text("user_data".into()), Value::Bytes(user_data.to_vec())),
            (Value::Text("nonce".into()), Value::Bytes(nonce.to_vec())),
        ]);
        let mut payload_bytes = Vec::new();
        ciborium::into_writer(&payload, &mut payload_bytes).unwrap();
        let mut protected = Vec::new();
        ciborium::into_writer(&Value::Map(vec![(Value::from(1u64), Value::from(-35i64))]), &mut protected).unwrap();
        let sig_structure = Value::Array(vec![
            Value::Text("Signature1".into()),
            Value::Bytes(protected.clone()),
            Value::Bytes(vec![]),
            Value::Bytes(payload_bytes.clone()),
        ]);
        let mut tbs = Vec::new();
        ciborium::into_writer(&sig_structure, &mut tbs).unwrap();
        let sig: p384::ecdsa::Signature = pki.leaf_key.sign(&tbs);
        let cose = Value::Tag(
            18,
            Box::new(Value::Array(vec![
                Value::Bytes(protected),
                Value::Map(vec![]),
                Value::Bytes(payload_bytes),
                Value::Bytes(sig.to_bytes().to_vec()),
            ])),
        );
        let mut out = Vec::new();
        ciborium::into_writer(&cose, &mut out).unwrap();
        out
    }

    fn policy(pki: &Pki) -> AwsTpmPolicy {
        let mut m = BTreeMap::new();
        m.insert("4".to_string(), hex::encode([4u8; 48]));
        m.insert("12".to_string(), hex::encode([12u8; 48]));
        AwsTpmPolicy { root_cert_sha256: hex::encode(Sha256::digest(&pki.root)), reference_measurements: vec![m] }
    }

    #[test]
    fn accepts_valid_document() {
        let pki = pki();
        let now = crate::now_unix();
        let (nonce, pk) = ([1u8; 32], [2u8; 32]);
        let doc = document(&pki, &nonce, &pk, 4, now);
        let w = verify_nitrotpm_document(&doc, &policy(&pki), &nonce, &pk, INSTANCE, &[WORKER], now).unwrap();
        assert_eq!(w.platform, "aws-nitrotpm");
        assert!(w.measurement.contains("pcr4="));
    }

    #[test]
    fn rejects_wrong_bindings_and_measurements() {
        let pki = pki();
        let now = crate::now_unix();
        let (nonce, pk) = ([1u8; 32], [2u8; 32]);
        let p = policy(&pki);
        let doc = document(&pki, &nonce, &pk, 4, now);
        assert!(verify_nitrotpm_document(&doc, &p, &[9; 32], &pk, INSTANCE, &[WORKER], now).is_err(), "nonce");
        assert!(verify_nitrotpm_document(&doc, &p, &nonce, &[9; 32], INSTANCE, &[WORKER], now).is_err(), "worker key");
        assert!(verify_nitrotpm_document(&doc, &p, &nonce, &pk, INSTANCE, &[WORKER], now + 3600).is_err(), "stale");
        for other in ["i-0c321c50290dea379", "i-0c321c50290dea37", ""] {
            let e = verify_nitrotpm_document(&doc, &p, &nonce, &pk, other, &[WORKER], now).unwrap_err();
            assert!(e.to_string().contains("not from the instance"), "{e}");
        }
        let other_ami = document(&pki, &nonce, &pk, 5, now);
        assert!(verify_nitrotpm_document(&other_ami, &p, &nonce, &pk, INSTANCE, &[WORKER], now).is_err(), "unpublished AMI");
        for pcr8 in ["0".repeat(96), "1".repeat(96), worker_pcr::<sha2::Sha384>(&"b".repeat(64))] {
            let other = document_with(&pki, &nonce, &pk, 4, &pcr8, now);
            let e = verify_nitrotpm_document(&other, &p, &nonce, &pk, INSTANCE, &[WORKER], now).unwrap_err();
            assert!(e.to_string().contains("another worker program"), "{e}");
        }
        let mut wrong_root = p.clone();
        wrong_root.root_cert_sha256 = AWS_NITRO_ROOT_G1_SHA256.into();
        assert!(verify_nitrotpm_document(&doc, &wrong_root, &nonce, &pk, INSTANCE, &[WORKER], now).is_err(), "root pin");
        let mut tampered = doc.clone();
        let n = tampered.len();
        tampered[n - 1] ^= 1;
        assert!(verify_nitrotpm_document(&tampered, &p, &nonce, &pk, INSTANCE, &[WORKER], now).is_err(), "signature");
        // A chain signed by a different PKI with the pinned root swapped in must fail.
        let evil = pki_with_foreign_leaf(&pki);
        let forged = document(&evil, &nonce, &pk, 4, now);
        assert!(verify_nitrotpm_document(&forged, &p, &nonce, &pk, INSTANCE, &[WORKER], now).is_err(), "foreign leaf");
    }

    fn pki_with_foreign_leaf(real: &Pki) -> Pki {
        let other = pki();
        Pki { root: real.root.clone(), inter: other.inter, leaf: other.leaf, leaf_key: other.leaf_key }
    }
}
