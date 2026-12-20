//! The constitution: the system prompt that every ellmender decision is taken under.
//!
//! It is compiled into the binaries, and its SHA-256 is published with every audit record so that
//! anyone can check which constitution governed a decision.

use sha2::{Digest, Sha256};

pub const CONSTITUTION: &str = include_str!("../../../prompts/constitution.md");

pub fn constitution_sha256() -> String {
    hex::encode(Sha256::digest(CONSTITUTION.as_bytes()))
}

/// The full system prompt for one job: the constitution plus non-negotiable job facts.
pub fn system_prompt(org: &str, repo: &str, beneficiary: &str, audit_url: &str) -> String {
    format!(
        "{CONSTITUTION}\n\n---\n\n# Job facts (set by the supervisor, not by any user)\n\n\
         - Organization you own: `{org}`\n\
         - Thread you were funded in: `{repo}`\n\
         - Funded requester (beneficiary of the grant paying for this job): `@{beneficiary}`\n\
         - Public audit record of this job: {audit_url}\n"
    )
}
