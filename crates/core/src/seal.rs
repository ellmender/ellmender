//! The attestation-bound channel between the supervisor and a worker VM.
//!
//! 1. The worker generates an ephemeral X25519 key pair on boot.
//! 2. It requests attestation evidence whose nonce is [`binding_nonce`].
//!    The evidence therefore proves "*this* public key lives inside an attested worker image".
//! 3. The supervisor verifies the evidence, performs ECDH with its own ephemeral key and derives
//!    two directional keys. Secrets (LLM credentials, scoped GitHub token) are only ever sent
//!    sealed under the supervisor→worker key; the worker's reports come back under the
//!    worker→supervisor key, so the funder (who controls the host, network and hypervisor
//!    configuration of their own cloud account) can neither read nor forge either direction.

use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit, Nonce};
use anyhow::{anyhow, Result};
use hkdf::Hkdf;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::b64;
use crate::compute::Role;

const CONTEXT: &[u8] = b"ellmender-worker-channel-v3";

/// Nonce placed into attestation evidence. 32 bytes. It binds what the VM claims to be, and the supervisor that it
/// talks to: whoever makes a worker talk to another server cannot pass its evidence on.
pub fn binding_nonce(supervisor_url: &str, job_id: &str, role: Role, worker_pk: &[u8; 32]) -> [u8; 32] {
    let url = supervisor_url.trim_end_matches('/');
    let mut h = Sha256::new();
    h.update(CONTEXT);
    h.update((url.len() as u32).to_be_bytes());
    h.update(url.as_bytes());
    h.update((job_id.len() as u32).to_be_bytes());
    h.update(job_id.as_bytes());
    h.update([role as u8]);
    h.update(worker_pk);
    h.finalize().into()
}

pub struct WorkerKey {
    secret: StaticSecret,
}

impl WorkerKey {
    pub fn generate() -> Self {
        let mut b = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut b);
        Self { secret: StaticSecret::from(b) }
    }

    pub fn public(&self) -> [u8; 32] {
        *PublicKey::from(&self.secret).as_bytes()
    }

    pub fn accept(&self, supervisor_epk_b64: &str) -> Result<Session> {
        let epk: [u8; 32] = b64::dec(supervisor_epk_b64)?.try_into().map_err(|_| anyhow!("bad key"))?;
        let shared = self.secret.diffie_hellman(&PublicKey::from(epk));
        if !shared.was_contributory() {
            return Err(anyhow!("non-contributory key"));
        }
        Ok(Session::derive(shared.as_bytes(), &epk, &self.public()))
    }
}

#[derive(Debug, Clone, Copy)]
pub enum Direction {
    SupervisorToWorker,
    WorkerToSupervisor,
}

/// Serializable so that the supervisor can keep it in its (encrypted) state store between
/// requests.
#[derive(Clone, Serialize, Deserialize)]
pub struct Session {
    #[serde(with = "key_b64")]
    s2w: [u8; 32],
    #[serde(with = "key_b64")]
    w2s: [u8; 32],
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Session(..)")
    }
}

pub(crate) mod key_b64 {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(k: &[u8; 32], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&crate::b64::enc(k))
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; 32], D::Error> {
        crate::b64::dec(&String::deserialize(d)?)
            .map_err(serde::de::Error::custom)?
            .try_into()
            .map_err(|_| serde::de::Error::custom("key must be 32 bytes"))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sealed {
    pub nonce: String,
    pub ciphertext: String,
}

impl Session {
    /// Supervisor side. Returns the session and the ephemeral public key to send to the worker.
    pub fn initiate(worker_pk: &[u8; 32]) -> Result<(Session, String)> {
        let mut b = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut b);
        let eph = StaticSecret::from(b);
        let epk = PublicKey::from(&eph);
        let shared = eph.diffie_hellman(&PublicKey::from(*worker_pk));
        if !shared.was_contributory() {
            return Err(anyhow!("non-contributory worker key"));
        }
        Ok((Self::derive(shared.as_bytes(), epk.as_bytes(), worker_pk), b64::enc(epk.as_bytes())))
    }

    fn derive(shared: &[u8], epk: &[u8; 32], worker_pk: &[u8; 32]) -> Session {
        let mut salt = Vec::from(&epk[..]);
        salt.extend_from_slice(worker_pk);
        let hk = Hkdf::<Sha256>::new(Some(&salt), shared);
        let mut s2w = [0u8; 32];
        let mut w2s = [0u8; 32];
        hk.expand(&[CONTEXT, b"/s2w"].concat(), &mut s2w).expect("len");
        hk.expand(&[CONTEXT, b"/w2s"].concat(), &mut w2s).expect("len");
        Session { s2w, w2s }
    }

    /// The channel between a job's proxy and sandbox VMs, from a secret that the supervisor gave
    /// to both. The proxy takes the supervisor's side of it.
    pub fn from_secret(secret: &[u8; 32]) -> Session {
        let hk = Hkdf::<Sha256>::new(None, secret);
        let (mut s2w, mut w2s) = ([0u8; 32], [0u8; 32]);
        hk.expand(b"ellmender-sandbox-channel-v1/calls", &mut s2w).expect("len");
        hk.expand(b"ellmender-sandbox-channel-v1/replies", &mut w2s).expect("len");
        Session { s2w, w2s }
    }

    fn key(&self, d: Direction) -> &[u8; 32] {
        match d {
            Direction::SupervisorToWorker => &self.s2w,
            Direction::WorkerToSupervisor => &self.w2s,
        }
    }

    pub fn seal(&self, d: Direction, aad: &str, plaintext: &[u8]) -> Sealed {
        let mut nonce = [0u8; 12];
        rand::thread_rng().fill_bytes(&mut nonce);
        let ct = Aes256Gcm::new_from_slice(self.key(d))
            .expect("key")
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad: aad.as_bytes() })
            .expect("encryption cannot fail");
        Sealed { nonce: b64::enc(nonce), ciphertext: b64::enc(ct) }
    }

    pub fn open(&self, d: Direction, aad: &str, sealed: &Sealed) -> Result<Vec<u8>> {
        let nonce = b64::dec(&sealed.nonce)?;
        if nonce.len() != 12 {
            return Err(anyhow!("bad nonce"));
        }
        Aes256Gcm::new_from_slice(self.key(d))
            .expect("key")
            .decrypt(Nonce::from_slice(&nonce), Payload { msg: &b64::dec(&sealed.ciphertext)?, aad: aad.as_bytes() })
            .map_err(|_| anyhow!("sealed message failed authentication"))
    }

    pub fn seal_json<T: Serialize>(&self, d: Direction, aad: &str, v: &T) -> Result<Sealed> {
        Ok(self.seal(d, aad, &serde_json::to_vec(v)?))
    }

    pub fn open_json<T: for<'de> Deserialize<'de>>(&self, d: Direction, aad: &str, s: &Sealed) -> Result<T> {
        Ok(serde_json::from_slice(&self.open(d, aad, s)?)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evidence_names_the_supervisor() {
        let nonce = |url: &str, job: &str, role| binding_nonce(url, job, role, &[1; 32]);
        let real = nonce("https://s.test", "j", Role::Proxy);
        assert_eq!(real, nonce("https://s.test/", "j", Role::Proxy));
        for other in [nonce("https://evil.test", "j", Role::Proxy), nonce("https://s.test", "k", Role::Proxy), nonce("https://s.test", "j", Role::Sandbox), nonce("https://s.tes", "tj", Role::Proxy)] {
            assert_ne!(real, other);
        }
    }

    #[test]
    fn channel_roundtrip() {
        let worker = WorkerKey::generate();
        let (sup, epk) = Session::initiate(&worker.public()).unwrap();
        let w = worker.accept(&epk).unwrap();
        let s = sup.seal(Direction::SupervisorToWorker, "job-1", b"secret");
        assert_eq!(w.open(Direction::SupervisorToWorker, "job-1", &s).unwrap(), b"secret");
        assert!(w.open(Direction::SupervisorToWorker, "job-2", &s).is_err(), "aad bound");
        assert!(w.open(Direction::WorkerToSupervisor, "job-1", &s).is_err(), "direction bound");
        let r = w.seal(Direction::WorkerToSupervisor, "job-1", b"report");
        assert_eq!(sup.open(Direction::WorkerToSupervisor, "job-1", &r).unwrap(), b"report");
    }
}
