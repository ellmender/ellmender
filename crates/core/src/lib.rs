//! Shared building blocks of the ellmender supervisor and worker.
//!
//! * [`envelope`]  – client-side encrypted funding grants.
//! * [`policy`]    – hard, non-LLM rules: allowed endpoints, regions, pinned model, licenses.
//! * [`sigv4`]     – minimal AWS Signature V4 (we build every AWS URL ourselves).
//! * [`gcp`]       – Google service-account OAuth (with a pinned token endpoint).
//! * [`chatgpt`]   – ChatGPT subscription logins (Codex CLI `auth.json`) used by Codex workers.
//! * [`identity`]  – introspection of the funding organizations, published for traceability.
//! * [`llm`]       – the pinned-model LLM clients (Anthropic, Bedrock, Vertex AI, OpenAI).
//! * [`attest`]    – verification of worker attestation evidence (AWS NitroTPM).
//! * [`vtpm`]      – verification of GCP Shielded VM vTPM quotes.
//! * [`compute`]   – launching / terminating attested worker VMs in the funder's cloud.
//! * [`github`]    – GitHub App auth, webhook verification and the REST calls we need.
//! * [`seal`]      – the attestation-bound channel between supervisor and worker.
//! * [`protocol`]  – the messages exchanged on that channel.
//! * [`transcript`] – the published transcripts of jobs.
//! * [`prompt`]    – the constitution (system prompt) and its published hash.

// aes-gcm 0.10 exposes generic-array 0.14, whose `from_slice` is flagged deprecated upstream.
#![allow(deprecated)]

pub mod attest;
pub mod chatgpt;
pub mod vtpm;
pub mod compute;
pub mod envelope;
pub mod federation;
pub mod gcp;
pub mod github;
pub mod identity;
pub mod live;
pub mod llm;
pub mod policy;
pub mod prices;
pub mod prompt;
pub mod protocol;
pub mod seal;
pub mod sigv4;
pub mod transcript;

pub(crate) mod b64 {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;

    pub fn enc(data: impl AsRef<[u8]>) -> String {
        URL_SAFE_NO_PAD.encode(data)
    }

    pub fn dec(data: &str) -> anyhow::Result<Vec<u8>> {
        Ok(URL_SAFE_NO_PAD.decode(data.trim())?)
    }

    /// `#[serde(with = "crate::b64::bytes")]`: bytes as unpadded base64url.
    pub mod bytes {
        use serde::{Deserialize, Deserializer, Serializer};
        pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
            s.serialize_str(&super::enc(v))
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
            super::dec(&String::deserialize(d)?).map_err(serde::de::Error::custom)
        }
    }

    /// `#[serde(with = "crate::b64::bytes_list")]`.
    pub mod bytes_list {
        use serde::{Deserialize, Deserializer, Serializer};
        pub fn serialize<S: Serializer>(v: &[Vec<u8>], s: S) -> Result<S::Ok, S::Error> {
            s.collect_seq(v.iter().map(super::enc))
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<Vec<u8>>, D::Error> {
            Vec::<String>::deserialize(d)?.iter().map(|x| super::dec(x).map_err(serde::de::Error::custom)).collect()
        }
    }
}

/// Seconds since the UNIX epoch.
pub fn now_unix() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}
