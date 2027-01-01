//! Attestation of GCP Shielded VMs through their vTPM.
//!
//! The worker signs a quote with the RSA attestation key provisioned by Google. The
//! supervisor obtains that key from the authenticated Compute Engine identity API for
//! the expected instance, then verifies the signature, job nonce and measured boot.
//! Older workers can present a Google-certified attestation key chain instead.

use std::collections::BTreeMap;

use anyhow::{anyhow, bail, ensure, Context, Result};
use der::{Decode, Encode};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x509_cert::Certificate;

use crate::attest::{match_reference, AttestedWorker};

/// NV index of the RSA attestation key template on GCE vTPMs.
pub const GCE_AK_TEMPLATE_NV_INDEX_RSA: u32 = 0x01c1_0001;
/// Google's "cloud compute instance identifier" certificate extension.
pub const GCE_INSTANCE_INFO_OID: der::asn1::ObjectIdentifier = der::asn1::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.11129.2.1.21");
/// PCRs the worker quotes (SHA-256 bank). PCR 16 (debug) and above are not used.
pub const QUOTED_PCRS: std::ops::RangeInclusive<u32> = 0..=15;

const TPM_GENERATED_VALUE: u32 = 0xff54_4347;
const TPM_ST_ATTEST_QUOTE: u16 = 0x8018;
const TPM_ALG_SHA256: u16 = 0x000b;

/// What a GCP worker must prove.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GcpTpmPolicy {
    /// SHA-256 fingerprints (hex) of the accepted trust anchors of Google's vTPM AK PKI. The
    /// first certificate of the chain the worker sends must match one of them.
    #[serde(default)]
    pub root_cert_sha256: Vec<String>,
    /// Reference measurements of the published worker images, e.g. `{ "4" = "…", "12" = "0…", "13" = "0…" }` for a
    /// unified kernel image whose command line pins the dm-verity root hash, and nothing added to it on the EFI partition. PCR7 alone is not
    /// enough on GCE: the default Secure Boot database trusts every Microsoft-signed shim.
    pub reference_measurements: Vec<BTreeMap<String, String>>,
}

/// The parts of a `TPMS_ATTEST` quote that matter here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quote {
    pub extra_data: Vec<u8>,
    /// Selected PCR indices of the SHA-256 bank, ascending.
    pub pcrs: Vec<u32>,
    pub pcr_digest: Vec<u8>,
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        ensure!(self.0.len() >= n, "quote is truncated");
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into()?))
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into()?))
    }
    fn sized(&mut self) -> Result<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
    }
}

/// Parse a `TPMS_ATTEST` structure of type quote.
pub fn parse_quote(bytes: &[u8]) -> Result<Quote> {
    let mut r = Reader(bytes);
    ensure!(r.u32()? == TPM_GENERATED_VALUE, "not a TPM-generated structure");
    ensure!(r.u16()? == TPM_ST_ATTEST_QUOTE, "not a TPM quote");
    r.sized()?; // qualifiedSigner
    let extra_data = r.sized()?.to_vec();
    r.take(8 + 4 + 4 + 1)?; // clockInfo
    r.take(8)?; // firmwareVersion
    let count = r.u32()?;
    let mut pcrs = Vec::new();
    for _ in 0..count {
        let alg = r.u16()?;
        let size = r.u8()? as usize;
        let bitmap = r.take(size)?;
        ensure!(alg == TPM_ALG_SHA256, "quote selects a PCR bank other than SHA-256");
        for (byte, bits) in bitmap.iter().enumerate() {
            for bit in 0..8 {
                if bits & (1 << bit) != 0 {
                    pcrs.push((byte * 8 + bit) as u32);
                }
            }
        }
    }
    let pcr_digest = r.sized()?.to_vec();
    ensure!(r.0.is_empty(), "trailing bytes after quote");
    pcrs.sort_unstable();
    pcrs.dedup();
    Ok(Quote { extra_data, pcrs, pcr_digest })
}

/// The digest a TPM puts in a quote: SHA-256 over the selected PCR values in ascending order.
pub fn pcr_digest(pcrs: &BTreeMap<u32, String>, selection: &[u32]) -> Result<Vec<u8>> {
    let mut h = Sha256::new();
    for i in selection {
        let v = pcrs.get(i).with_context(|| format!("PCR {i} value missing"))?;
        let v = hex::decode(v).context("PCR value is not hex")?;
        ensure!(v.len() == 32, "PCR {i} is not a SHA-256 value");
        h.update(v);
    }
    Ok(h.finalize().to_vec())
}

/// Identity of a GCE instance, from its AK certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GceInstance {
    pub zone: String,
    pub project_number: u64,
    pub project_id: String,
    pub instance_id: u64,
    pub instance_name: String,
}

pub fn gce_instance(cert: &Certificate) -> Result<GceInstance> {
    let ext = cert
        .tbs_certificate
        .extensions
        .iter()
        .flatten()
        .find(|e| e.extn_id == GCE_INSTANCE_INFO_OID)
        .context("attestation key certificate has no GCE instance identity")?;
    let fields = Vec::<der::Any>::from_der(ext.extn_value.as_bytes()).map_err(|e| anyhow!("bad instance identity: {e}"))?;
    ensure!(fields.len() >= 5, "incomplete instance identity");
    let s = |i: usize| fields[i].decode_as::<String>().map_err(|e| anyhow!("bad instance identity field {i}: {e}"));
    let n = |i: usize| fields[i].decode_as::<u64>().map_err(|e| anyhow!("bad instance identity field {i}: {e}"));
    Ok(GceInstance { zone: s(0)?, project_number: n(1)?, project_id: s(2)?, instance_id: n(3)?, instance_name: s(4)? })
}

/// URL of the issuing CA's certificate (Authority Information Access, `caIssuers`).
pub fn ca_issuers_url(cert: &Certificate) -> Option<String> {
    use x509_cert::ext::pkix::name::GeneralName;
    use x509_cert::ext::pkix::AuthorityInfoAccessSyntax;
    const AIA: der::asn1::ObjectIdentifier = der::asn1::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.1.1");
    const CA_ISSUERS: der::asn1::ObjectIdentifier = der::asn1::ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.48.2");
    let ext = cert.tbs_certificate.extensions.iter().flatten().find(|e| e.extn_id == AIA)?;
    let aia = AuthorityInfoAccessSyntax::from_der(ext.extn_value.as_bytes()).ok()?;
    aia.0.iter().filter(|d| d.access_method == CA_ISSUERS).find_map(|d| match &d.access_location {
        GeneralName::UniformResourceIdentifier(u) => Some(u.to_string()),
        _ => None,
    })
}

/// The DER object at the start of `bytes` (TPM NV areas are larger than the certificate).
pub fn der_prefix(bytes: &[u8]) -> Result<&[u8]> {
    ensure!(bytes.len() >= 2, "too short for DER");
    let (len, header) = match bytes[1] {
        l if l < 0x80 => (l as usize, 2),
        l => {
            let n = (l & 0x7f) as usize;
            ensure!((1..=4).contains(&n) && bytes.len() >= 2 + n, "bad DER length");
            (bytes[2..2 + n].iter().fold(0usize, |a, b| (a << 8) | *b as usize), 2 + n)
        }
    };
    bytes.get(..header + len).context("DER object is truncated")
}

pub fn self_issued(cert: &Certificate) -> bool {
    cert.tbs_certificate.issuer == cert.tbs_certificate.subject
}

/// Verify that `issuer` signed `subject` (RSA PKCS#1 v1.5 or ECDSA P-256 / P-384).
pub fn verify_issued(issuer: &Certificate, subject: &Certificate) -> Result<()> {
    use p256::ecdsa::signature::Verifier as _;
    ensure!(subject.tbs_certificate.issuer == issuer.tbs_certificate.subject, "certificate chain is out of order");
    let tbs = subject.tbs_certificate.to_der().map_err(|e| anyhow!("{e}"))?;
    let sig = subject.signature.as_bytes().context("bad signature bits")?;
    let spki = &issuer.tbs_certificate.subject_public_key_info;
    let key_bits = spki.subject_public_key.as_bytes().context("bad public key bits")?;
    let bad = || anyhow!("certificate chain signature invalid");
    match subject.signature_algorithm.oid.to_string().as_str() {
        "1.2.840.113549.1.1.11" => rsa_verify::<Sha256>(issuer, &tbs, sig),
        "1.2.840.113549.1.1.12" => rsa_verify::<sha2::Sha384>(issuer, &tbs, sig),
        "1.2.840.113549.1.1.13" => rsa_verify::<sha2::Sha512>(issuer, &tbs, sig),
        "1.2.840.10045.4.3.2" => {
            let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(key_bits).map_err(|_| anyhow!("issuer key is not P-256"))?;
            let sig = p256::ecdsa::Signature::from_der(sig).map_err(|_| bad())?;
            key.verify(&tbs, &sig).map_err(|_| bad())
        }
        "1.2.840.10045.4.3.3" => {
            let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(key_bits).map_err(|_| anyhow!("issuer key is not P-384"))?;
            let sig = p384::ecdsa::Signature::from_der(sig).map_err(|_| bad())?;
            key.verify(&tbs, &sig).map_err(|_| bad())
        }
        other => bail!("unsupported certificate signature algorithm {other}"),
    }
}

fn rsa_key(cert: &Certificate) -> Result<rsa::RsaPublicKey> {
    use rsa::pkcs8::DecodePublicKey;
    let spki = cert.tbs_certificate.subject_public_key_info.to_der().map_err(|e| anyhow!("{e}"))?;
    rsa::RsaPublicKey::from_public_key_der(&spki).map_err(|_| anyhow!("certificate key is not RSA"))
}

fn rsa_verify<D>(key_cert: &Certificate, msg: &[u8], sig: &[u8]) -> Result<()>
where
    D: Digest + der::oid::AssociatedOid,
{
    use rsa::signature::Verifier as _;
    let key = rsa::pkcs1v15::VerifyingKey::<D>::new(rsa_key(key_cert)?);
    let sig = rsa::pkcs1v15::Signature::try_from(sig).map_err(|_| anyhow!("bad RSA signature"))?;
    key.verify(msg, &sig).map_err(|_| anyhow!("RSA signature invalid"))
}

/// Evidence of a GCP Shielded VM, as sent by the worker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GceEvidence {
    /// DER certificates, trust anchor first. Empty when using the Compute Engine identity API.
    #[serde(with = "crate::b64::bytes_list")]
    pub cert_chain: Vec<Vec<u8>>,
    /// `TPMS_ATTEST` bytes of the quote.
    #[serde(with = "crate::b64::bytes")]
    pub quote: Vec<u8>,
    /// RSASSA-PKCS1-v1_5 / SHA-256 signature over `quote` by the attestation key.
    #[serde(with = "crate::b64::bytes")]
    pub signature: Vec<u8>,
    /// SHA-256 PCR values (hex) of the quoted PCRs. JSON object keys are strings; they are parsed
    /// explicitly because serde cannot coerce them to integers inside the internally tagged
    /// `Evidence` enum.
    #[serde(deserialize_with = "pcr_map")]
    pub pcrs: BTreeMap<u32, String>,
}

fn pcr_map<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<BTreeMap<u32, String>, D::Error> {
    BTreeMap::<String, String>::deserialize(d)?
        .into_iter()
        .map(|(k, v)| k.parse::<u32>().map(|k| (k, v)).map_err(serde::de::Error::custom))
        .collect()
}

pub fn verify_gce(
    ev: &GceEvidence,
    policy: &GcpTpmPolicy,
    expected_nonce: &[u8; 32],
    expected_project: &str,
    expected_instance: &str,
    accepted: &[&str],
    now_unix: i64,
) -> Result<AttestedWorker> {
    ensure!(ev.cert_chain.len() >= 2, "certificate chain too short");
    let anchor = hex::encode(Sha256::digest(&ev.cert_chain[0]));
    ensure!(
        policy.root_cert_sha256.iter().any(|r| r.eq_ignore_ascii_case(&anchor)),
        "attestation key is not certified by Google's vTPM CA (anchor {anchor})"
    );
    let certs: Vec<Certificate> =
        ev.cert_chain.iter().map(|d| Certificate::from_der(d).map_err(|e| anyhow!("bad certificate: {e}"))).collect::<Result<_>>()?;
    for c in &certs {
        let v = &c.tbs_certificate.validity;
        let (nb, na) = (v.not_before.to_unix_duration().as_secs() as i64, v.not_after.to_unix_duration().as_secs() as i64);
        ensure!(nb <= now_unix + 300 && now_unix <= na, "certificate outside its validity period");
    }
    for pair in certs.windows(2) {
        verify_issued(&pair[0], &pair[1])?;
    }
    let leaf = certs.last().expect("non-empty");

    let instance = gce_instance(leaf)?;
    ensure!(instance.project_id == expected_project, "worker runs in project {:?}, not the funder's", instance.project_id);
    ensure!(instance.instance_name == expected_instance, "attestation is from another instance ({:?})", instance.instance_name);

    verify_quote(ev, policy, expected_nonce, &instance.project_id, rsa_key(leaf)?, accepted)
}

/// Verify a quote with the key fetched by the supervisor from Compute Engine for this job's VM.
pub fn verify_gce_identity(
    ev: &GceEvidence,
    policy: &GcpTpmPolicy,
    expected_nonce: &[u8; 32],
    project: &str,
    signing_key_pem: &str,
    accepted: &[&str],
) -> Result<AttestedWorker> {
    use rsa::pkcs8::DecodePublicKey;
    ensure!(ev.cert_chain.is_empty(), "unexpected certificate chain for Compute Engine identity");
    let key = rsa::RsaPublicKey::from_public_key_pem(signing_key_pem.trim()).context("invalid Compute Engine signing key")?;
    verify_quote(ev, policy, expected_nonce, project, key, accepted)
}

fn verify_quote(
    ev: &GceEvidence,
    policy: &GcpTpmPolicy,
    expected_nonce: &[u8; 32],
    project: &str,
    signing_key: rsa::RsaPublicKey,
    accepted: &[&str],
) -> Result<AttestedWorker> {
    use rsa::signature::Verifier as _;
    let signature = rsa::pkcs1v15::Signature::try_from(ev.signature.as_slice()).context("bad quote signature size")?;
    rsa::pkcs1v15::VerifyingKey::<Sha256>::new(signing_key)
        .verify(&ev.quote, &signature).context("quote signature invalid")?;
    let quote = parse_quote(&ev.quote)?;
    ensure!(quote.extra_data == expected_nonce, "attestation nonce does not bind this job");
    ensure!(pcr_digest(&ev.pcrs, &quote.pcrs)? == quote.pcr_digest, "reported PCR values do not match the quote");
    let quoted: BTreeMap<u64, String> =
        quote.pcrs.iter().map(|i| (*i as u64, ev.pcrs[i].to_ascii_lowercase())).collect();
    crate::attest::ensure_worker(&quoted, accepted)?;
    let measurement = policy.reference_measurements.iter()
        .filter(|reference| reference.contains_key("4") || reference.contains_key("11"))
        .find_map(|reference| match_reference(std::slice::from_ref(reference), &quoted));
    let Some(measurement) = measurement else {
        bail!(
            "instance is not running a published ellmender worker image (PCR4={}, PCR7={}, PCR11={})",
            quoted.get(&4).map(String::as_str).unwrap_or("-"),
            quoted.get(&7).map(String::as_str).unwrap_or("-"),
            quoted.get(&11).map(String::as_str).unwrap_or("-"),
        );
    };
    Ok(AttestedWorker {
        platform: "gcp-shielded-vtpm".into(),
        measurement,
        hardware: "GCE_VTPM".into(),
        cloud_account: Some(project.to_owned()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attest::WORKER;
    use std::str::FromStr;
    use std::time::Duration;
    use x509_cert::builder::{Builder, CertificateBuilder, Profile};
    use x509_cert::ext::{AsExtension, Extension};
    use x509_cert::name::Name;
    use x509_cert::serial_number::SerialNumber;
    use x509_cert::spki::SubjectPublicKeyInfoOwned;
    use x509_cert::time::Validity;

    struct InstanceExt(der::Any);
    impl der::oid::AssociatedOid for InstanceExt {
        const OID: der::asn1::ObjectIdentifier = GCE_INSTANCE_INFO_OID;
    }
    impl der::Encode for InstanceExt {
        fn encoded_len(&self) -> der::Result<der::Length> {
            self.0.encoded_len()
        }
        fn encode(&self, w: &mut impl der::Writer) -> der::Result<()> {
            self.0.encode(w)
        }
    }
    impl AsExtension for InstanceExt {
        fn critical(&self, _: &Name, _: &[Extension]) -> bool {
            false
        }
    }

    fn instance_ext(project: &str, name: &str) -> InstanceExt {
        let fields = vec![
            der::Any::encode_from(&der::asn1::Utf8StringRef::new("europe-west4-a").unwrap()).unwrap(),
            der::Any::encode_from(&123456789u64).unwrap(),
            der::Any::encode_from(&der::asn1::Utf8StringRef::new(project).unwrap()).unwrap(),
            der::Any::encode_from(&9_000_000_000_000_000_001u64).unwrap(),
            der::Any::encode_from(&der::asn1::Utf8StringRef::new(name).unwrap()).unwrap(),
        ];
        InstanceExt(der::Any::from_der(&fields.to_der().unwrap()).unwrap())
    }

    struct Pki {
        root_der: Vec<u8>,
        leaf_der: Vec<u8>,
        ak: rsa::RsaPrivateKey,
    }

    fn pki(project: &str, name: &str) -> Pki {
        use p256::pkcs8::EncodePublicKey as _;
        let mut rng = rand::thread_rng();
        let root_key = p256::ecdsa::SigningKey::random(&mut rng);
        let validity = Validity::from_now(Duration::from_secs(3600)).unwrap();
        let root_spki = SubjectPublicKeyInfoOwned::from_der(
            root_key.verifying_key().to_public_key_der().unwrap().as_bytes(),
        )
        .unwrap();
        let root_name = Name::from_str("CN=Test vTPM Root").unwrap();
        let root = CertificateBuilder::new(Profile::Root, SerialNumber::from(1u32), validity, root_name.clone(), root_spki, &root_key)
            .unwrap()
            .build::<p256::ecdsa::DerSignature>()
            .unwrap();
        let ak = rsa::RsaPrivateKey::new(&mut rng, 1024).unwrap();
        let ak_spki = SubjectPublicKeyInfoOwned::from_der(ak.to_public_key().to_public_key_der().unwrap().as_bytes()).unwrap();
        let mut leaf = CertificateBuilder::new(
            Profile::Leaf { issuer: root_name, enable_key_agreement: false, enable_key_encipherment: false },
            SerialNumber::from(2u32),
            validity,
            Name::from_str("CN=ak").unwrap(),
            ak_spki,
            &root_key,
        )
        .unwrap();
        leaf.add_extension(&instance_ext(project, name)).unwrap();
        let leaf = leaf.build::<p256::ecdsa::DerSignature>().unwrap();
        Pki { root_der: root.to_der().unwrap(), leaf_der: leaf.to_der().unwrap(), ak }
    }

    fn quote_bytes(nonce: &[u8], digest: &[u8]) -> Vec<u8> {
        let mut q = Vec::new();
        q.extend(TPM_GENERATED_VALUE.to_be_bytes());
        q.extend(TPM_ST_ATTEST_QUOTE.to_be_bytes());
        q.extend(4u16.to_be_bytes());
        q.extend([0, 11, 1, 2]); // qualifiedSigner
        q.extend((nonce.len() as u16).to_be_bytes());
        q.extend(nonce);
        q.extend([0u8; 17]); // clockInfo
        q.extend([0u8; 8]); // firmwareVersion
        q.extend(1u32.to_be_bytes());
        q.extend(TPM_ALG_SHA256.to_be_bytes());
        q.extend([3u8, 0xff, 0xff, 0x00]); // PCRs 0..=15
        q.extend((digest.len() as u16).to_be_bytes());
        q.extend(digest);
        q
    }

    fn all_pcrs(pcr4: u8) -> BTreeMap<u32, String> {
        QUOTED_PCRS.map(|i| (i, hex::encode([if i == 4 { pcr4 } else { i as u8 }; 32]))).collect()
    }

    fn pcrs(pcr4: u8) -> BTreeMap<u32, String> {
        let mut m = all_pcrs(pcr4);
        m.insert(crate::attest::WORKER_PCR, crate::attest::worker_pcr::<Sha256>(WORKER));
        m
    }

    fn evidence(p: &Pki, nonce: &[u8], pcr_values: &BTreeMap<u32, String>) -> GceEvidence {
        use rsa::signature::{SignatureEncoding, Signer};
        let selection: Vec<u32> = QUOTED_PCRS.collect();
        let quote = quote_bytes(nonce, &pcr_digest(pcr_values, &selection).unwrap());
        let signer = rsa::pkcs1v15::SigningKey::<Sha256>::new(p.ak.clone());
        let signature = signer.sign(&quote).to_vec();
        GceEvidence { cert_chain: vec![p.root_der.clone(), p.leaf_der.clone()], quote, signature, pcrs: pcr_values.clone() }
    }

    fn policy(p: &Pki) -> GcpTpmPolicy {
        GcpTpmPolicy {
            root_cert_sha256: vec![hex::encode(Sha256::digest(&p.root_der))],
            reference_measurements: vec![BTreeMap::from([("4".to_string(), hex::encode([0xaa; 32]))])],
        }
    }

    #[test]
    fn parses_quote_and_trims_der() {
        let q = parse_quote(&quote_bytes(&[7; 32], &[1; 32])).unwrap();
        assert_eq!(q.extra_data, vec![7; 32]);
        assert_eq!(q.pcrs, QUOTED_PCRS.collect::<Vec<_>>());
        assert!(parse_quote(&quote_bytes(&[7; 32], &[1; 32])[1..]).is_err());
        let mut padded = vec![0x30, 0x82, 0x01, 0x00];
        padded.extend([0u8; 0x100]);
        padded.extend([0xff; 40]);
        assert_eq!(der_prefix(&padded).unwrap().len(), 0x104);
    }

    #[test]
    fn accepts_valid_evidence() {
        let p = pki("funder-proj", "ellmender-worker-1");
        let nonce = [9u8; 32];
        let w = verify_gce(&evidence(&p, &nonce, &pcrs(0xaa)), &policy(&p), &nonce, "funder-proj", "ellmender-worker-1", &[WORKER], crate::now_unix())
            .unwrap();
        assert_eq!(w.cloud_account.as_deref(), Some("funder-proj"));
        assert_eq!(w.measurement, format!("pcr4={}", hex::encode([0xaa; 32])));
        let leaf = Certificate::from_der(&p.leaf_der).unwrap();
        assert_eq!(gce_instance(&leaf).unwrap().instance_id, 9_000_000_000_000_000_001);
    }

    #[test]
    fn verifies_compute_identity_key_and_boot_measurements() {
        use rsa::pkcs8::{EncodePublicKey, LineEnding};

        let p = pki("funder-proj", "ellmender-worker-1");
        let nonce = [9u8; 32];
        let mut ev = evidence(&p, &nonce, &pcrs(0xaa));
        ev.cert_chain.clear();
        let pem = p.ak.to_public_key().to_public_key_pem(LineEnding::LF).unwrap();
        let policy = policy(&p);
        assert!(verify_gce_identity(&ev, &policy, &nonce, "funder-proj", &pem, &[WORKER]).is_ok());
        assert!(verify_gce_identity(&ev, &policy, &[8; 32], "funder-proj", &pem, &[WORKER]).is_err());
        let wrong_key = pki("funder-proj", "other-vm").ak.to_public_key().to_public_key_pem(LineEnding::LF).unwrap();
        assert!(verify_gce_identity(&ev, &policy, &nonce, "funder-proj", &wrong_key, &[WORKER]).is_err());
        let secure_boot_only = GcpTpmPolicy {
            reference_measurements: vec![BTreeMap::from([("7".to_owned(), ev.pcrs[&7].clone())])],
            ..policy
        };
        assert!(verify_gce_identity(&ev, &secure_boot_only, &nonce, "funder-proj", &pem, &[WORKER]).is_err());
    }

    #[test]
    fn rejects_bad_evidence() {
        let p = pki("funder-proj", "ellmender-worker-1");
        let nonce = [9u8; 32];
        let now = crate::now_unix();
        let pol = policy(&p);
        let check = |ev: &GceEvidence, project: &str, name: &str| {
            verify_gce(ev, &pol, &nonce, project, name, &[WORKER], now).map_err(|e| format!("{e:#}"))
        };
        let fails = |r: Result<AttestedWorker, String>, why: &str| {
            let e = r.expect_err(why);
            assert!(e.contains(why), "expected {why:?}, got {e:?}");
        };
        let good = evidence(&p, &nonce, &pcrs(0xaa));

        fails(check(&evidence(&p, &[8; 32], &pcrs(0xaa)), "funder-proj", "ellmender-worker-1"), "nonce does not bind");
        fails(check(&evidence(&p, &nonce, &pcrs(0xbb)), "funder-proj", "ellmender-worker-1"), "not running a published");
        fails(check(&evidence(&p, &nonce, &all_pcrs(0xaa)), "funder-proj", "ellmender-worker-1"), "another worker program");
        fails(check(&good, "other-proj", "ellmender-worker-1"), "not the funder");
        fails(check(&good, "funder-proj", "ellmender-worker-2"), "another instance");

        let mut lied = good.clone();
        lied.pcrs.insert(4, hex::encode([0xcc; 32]));
        fails(check(&lied, "funder-proj", "ellmender-worker-1"), "do not match the quote");

        let mut forged = good.clone();
        forged.quote = quote_bytes(&nonce, &[0; 32]);
        fails(check(&forged, "funder-proj", "ellmender-worker-1"), "quote signature");

        let other = pki("funder-proj", "ellmender-worker-1");
        let mut foreign = good.clone();
        foreign.cert_chain[0] = other.root_der.clone();
        fails(check(&foreign, "funder-proj", "ellmender-worker-1"), "not certified by Google");
        let mut self_made = evidence(&other, &nonce, &pcrs(0xaa));
        self_made.cert_chain[0] = p.root_der.clone();
        fails(check(&self_made, "funder-proj", "ellmender-worker-1"), "chain signature invalid");
    }
}
