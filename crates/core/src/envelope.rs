//! Funding grants.
//!
//! A funder encrypts cloud / LLM credentials *in their browser* (see `site/envelope.js`) to the
//! supervisor's X25519 public key and submits the result to the supervisor's `/v1/grants`
//! endpoint. The envelope has an authenticated header saying who the **beneficiary** is (the
//! GitHub user whose @mentions of the ellmender the grant pays for), an optional starting point,
//! the validity period, the budget and whether spot capacity may be used. The header is the AEAD
//! associated data, so it cannot be altered without detection. Client-side encryption means the
//! credentials never appear in plaintext in the TLS-terminating proxy or its logs, and the
//! supervisor can store the envelope as-is (encrypted at rest).
//!
//! Wire format: `ellmender1.<header b64url>.<nonce b64url>.<ciphertext b64url>`
//!
//! Crypto (all primitives available in browser WebCrypto, so the page needs no JS libraries):
//!
//! * `shared = X25519(ephemeral_secret, supervisor_public)`
//! * `key    = HKDF-SHA256(salt = SHA256("ellmender-envelope-v1"), ikm = shared,
//!                         info = "ellmender-envelope-v1" || epk || supervisor_public)`
//! * `ct     = AES-256-GCM(key, nonce(12), plaintext = secret JSON, aad = ascii(header b64url))`

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use anyhow::{anyhow, bail, Context, Result};
use hkdf::Hkdf;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
pub use x25519_dalek::PublicKey;
use x25519_dalek::StaticSecret;

use crate::b64;
use crate::policy::SecretPayload;

pub const PREFIX: &str = "ellmender1";
const CONTEXT: &[u8] = b"ellmender-envelope-v1";

/// Upper bound on how long a grant may fund work, regardless of what the funder asks for.
pub const MAX_VALIDITY_SECS: i64 = 90 * 24 * 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreadKind {
    Issue,
    Discussion,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadRef {
    pub kind: ThreadKind,
    pub number: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Budget {
    /// Hard cap on estimated LLM spend in USD for everything this envelope funds.
    pub max_llm_usd: f64,
    /// Hard cap on worker-VM wall-clock hours for everything this grant funds.
    pub max_compute_hours: f64,
}

/// The authenticated, non-secret part of an envelope.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Header {
    pub v: u32,
    /// Identifies the supervisor key the envelope was encrypted to (key rotation).
    pub kid: String,
    /// Ephemeral X25519 public key, b64url.
    pub epk: String,
    /// GitHub login whose @mentions of the ellmender (in public repositories of the
    /// organization) this grant pays for.
    pub beneficiary: String,
    /// Optional URL of an issue, pull request, discussion or comment in the organization to
    /// start working on as soon as the grant is accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub starting_point: Option<String>,
    /// Random, unique id (hex). Used for budget accounting in the public ledger.
    pub grant_id: String,
    pub created_at: i64,
    pub expires_at: i64,
    pub budget: Budget,
    /// Run sandbox VMs on spot / preemptible capacity (default). A reclaimed one is replaced;
    /// after repeated interruptions the supervisor falls back to on-demand capacity.
    #[serde(default = "default_spot")]
    pub spot: bool,
}

fn default_spot() -> bool {
    true
}

/// The supervisor's long-term envelope key.
pub struct SupervisorKey {
    secret: StaticSecret,
}

impl SupervisorKey {
    pub fn generate() -> Self {
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        Self { secret: StaticSecret::from(bytes) }
    }

    pub fn from_b64(s: &str) -> Result<Self> {
        let bytes: [u8; 32] = b64::dec(s)?
            .try_into()
            .map_err(|_| anyhow!("envelope key must be 32 bytes"))?;
        Ok(Self { secret: StaticSecret::from(bytes) })
    }

    pub fn to_b64(&self) -> String {
        b64::enc(self.secret.to_bytes())
    }

    pub fn public(&self) -> PublicKey {
        PublicKey::from(&self.secret)
    }

    pub fn kid(&self) -> String {
        kid_for(&self.public())
    }

    /// A symmetric key for encrypting the supervisor's own state at rest (job records hold
    /// worker session keys and funders' credentials), derived so that the envelope key remains
    /// the only secret to manage.
    pub fn state_key(&self) -> [u8; 32] {
        let hk = Hkdf::<Sha256>::new(Some(b"ellmender-state-v1"), &self.secret.to_bytes());
        let mut k = [0u8; 32];
        hk.expand(b"state-encryption", &mut k).expect("valid length");
        k
    }

    /// JSON document published on the funding page (`site/supervisor-key.json`).
    pub fn public_json(&self) -> serde_json::Value {
        serde_json::json!({
            "kid": self.kid(),
            "alg": "X25519-HKDF-SHA256-A256GCM",
            "x25519_public": b64::enc(self.public().as_bytes()),
        })
    }

    /// Decrypt and authenticate an envelope. Binding/expiry checks are the caller's job
    /// (see [`Opened::check_binding`]) because they need the GitHub context.
    pub fn open(&self, envelope: &str) -> Result<Opened> {
        let (header_b64, nonce_b64, ct_b64) = split(envelope)?;
        let header: Header = serde_json::from_slice(&b64::dec(header_b64)?)
            .context("envelope header is not valid JSON")?;
        if header.v != 1 {
            bail!("unsupported envelope version {}", header.v);
        }
        if header.kid != self.kid() {
            bail!("envelope was encrypted to key {} but this supervisor holds {}", header.kid, self.kid());
        }
        let epk: [u8; 32] = b64::dec(&header.epk)?
            .try_into()
            .map_err(|_| anyhow!("bad ephemeral key length"))?;
        let epk = PublicKey::from(epk);
        let shared = self.secret.diffie_hellman(&epk);
        if !shared.was_contributory() {
            bail!("non-contributory ephemeral key");
        }
        let key = derive_key(shared.as_bytes(), epk.as_bytes(), self.public().as_bytes());
        let nonce = b64::dec(nonce_b64)?;
        if nonce.len() != 12 {
            bail!("bad nonce length");
        }
        let cipher = Aes256Gcm::new_from_slice(&key).expect("32 byte key");
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload { msg: &b64::dec(ct_b64)?, aad: header_b64.as_bytes() },
            )
            .map_err(|_| anyhow!("envelope authentication failed"))?;
        let secret: SecretPayload =
            serde_json::from_slice(&plaintext).context("envelope payload is not valid JSON")?;
        Ok(Opened { header, secret })
    }
}

pub fn kid_for(pk: &PublicKey) -> String {
    hex::encode(&Sha256::digest(pk.as_bytes())[..8])
}

fn derive_key(shared: &[u8], epk: &[u8], spk: &[u8]) -> [u8; 32] {
    let salt = Sha256::digest(CONTEXT);
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared);
    let mut info = CONTEXT.to_vec();
    info.extend_from_slice(epk);
    info.extend_from_slice(spk);
    let mut key = [0u8; 32];
    hk.expand(&info, &mut key).expect("valid length");
    key
}

fn split(envelope: &str) -> Result<(&str, &str, &str)> {
    let mut parts = envelope.trim().split('.');
    let (Some(p), Some(h), Some(n), Some(c), None) =
        (parts.next(), parts.next(), parts.next(), parts.next(), parts.next())
    else {
        bail!("malformed envelope");
    };
    if p != PREFIX {
        bail!("unknown envelope prefix {p:?}");
    }
    Ok((h, n, c))
}

/// Encrypt an envelope. Used by tests and the `ellmender-supervisor seal` CLI; the normal path is
/// the browser page, which implements exactly the same construction.
pub fn seal(supervisor: &PublicKey, mut header: Header, secret: &SecretPayload) -> Result<String> {
    let mut eph = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut eph);
    let eph = StaticSecret::from(eph);
    let epk = PublicKey::from(&eph);
    header.v = 1;
    header.kid = kid_for(supervisor);
    header.epk = b64::enc(epk.as_bytes());
    let header_b64 = b64::enc(serde_json::to_vec(&header)?);
    let key = derive_key(eph.diffie_hellman(supervisor).as_bytes(), epk.as_bytes(), supervisor.as_bytes());
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    let ct = Aes256Gcm::new_from_slice(&key)
        .expect("32 byte key")
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload { msg: &serde_json::to_vec(secret)?, aad: header_b64.as_bytes() },
        )
        .map_err(|_| anyhow!("encryption failed"))?;
    Ok(format!("{PREFIX}.{header_b64}.{}.{}", b64::enc(nonce), b64::enc(ct)))
}

/// A successfully decrypted envelope.
pub struct Opened {
    pub header: Header,
    pub secret: SecretPayload,
}

pub fn valid_login(login: &str) -> bool {
    let re = regex::Regex::new(r"^[A-Za-z0-9](?:[A-Za-z0-9]|-[A-Za-z0-9]){0,38}$").expect("static regex");
    re.is_match(login)
}

impl Opened {
    /// Validity checks that need no GitHub context.
    pub fn check(&self, now: i64) -> Result<()> {
        let h = &self.header;
        if !valid_login(&h.beneficiary) {
            bail!("beneficiary {:?} is not a valid GitHub login", h.beneficiary);
        }
        if h.created_at > now + 300 {
            bail!("grant creation time lies in the future");
        }
        if h.expires_at <= now {
            bail!("grant expired");
        }
        if h.expires_at - h.created_at > MAX_VALIDITY_SECS {
            bail!("grant validity exceeds the maximum of {} days", MAX_VALIDITY_SECS / 86400);
        }
        if !(h.budget.max_llm_usd > 0.0 && h.budget.max_llm_usd.is_finite())
            || !(h.budget.max_compute_hours > 0.0 && h.budget.max_compute_hours.is_finite())
        {
            bail!("grant budget must be positive");
        }
        if h.grant_id.len() < 16 || h.grant_id.len() > 64 || !h.grant_id.chars().all(|c| c.is_ascii_hexdigit()) {
            bail!("grant id must be 16 to 64 hex characters");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{AwsCredentials, ComputeChoice, LlmChoice};

    pub(crate) fn sample_header() -> Header {
        Header {
            v: 1,
            kid: String::new(),
            epk: String::new(),
            beneficiary: "alice".into(),
            starting_point: Some("https://github.com/ellmender/proposals/issues/7".into()),
            grant_id: "00112233445566778899aabbccddeeff".into(),
            created_at: 1_000,
            expires_at: 2_000,
            budget: Budget { max_llm_usd: 10.0, max_compute_hours: 2.0 },
            spot: true,
        }
    }

    pub(crate) fn sample_secret() -> SecretPayload {
        SecretPayload {
            llm: LlmChoice::Bedrock,
            model: None,
            compute: ComputeChoice::Aws,
            aws: Some(AwsCredentials {
                access_key_id: "AKIDEXAMPLE".into(),
                secret_access_key: "secret".into(),
                session_token: None,
                region: "us-east-1".into(),
            }),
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
    fn roundtrip_and_checks() {
        let key = SupervisorKey::generate();
        let env = seal(&key.public(), sample_header(), &sample_secret()).unwrap();
        let opened = key.open(&env).unwrap();
        assert_eq!(opened.header.beneficiary, "alice");
        assert_eq!(opened.secret.aws.as_ref().unwrap().access_key_id, "AKIDEXAMPLE");
        opened.check(1_500).unwrap();
        assert!(opened.check(2_500).is_err(), "expired");
        let mut bad = sample_header();
        bad.beneficiary = "-evil".into();
        let opened = key.open(&seal(&key.public(), bad, &sample_secret()).unwrap()).unwrap();
        assert!(opened.check(1_500).is_err(), "login");
    }

    #[test]
    fn logins() {
        assert!(valid_login("octo-cat"));
        assert!(!valid_login("octo--cat"));
        assert!(!valid_login("a/b"));
    }

    #[test]
    fn tampered_header_is_rejected() {
        let key = SupervisorKey::generate();
        let env = seal(&key.public(), sample_header(), &sample_secret()).unwrap();
        let (h, n, c) = split(&env).unwrap();
        let mut header: Header = serde_json::from_slice(&b64::dec(h).unwrap()).unwrap();
        header.beneficiary = "mallory".into();
        let forged = format!("{PREFIX}.{}.{n}.{c}", b64::enc(serde_json::to_vec(&header).unwrap()));
        assert!(key.open(&forged).is_err());
    }

    #[test]
    fn wrong_key_is_rejected() {
        let key = SupervisorKey::generate();
        let other = SupervisorKey::generate();
        let env = seal(&key.public(), sample_header(), &sample_secret()).unwrap();
        assert!(other.open(&env).is_err());
    }
}
