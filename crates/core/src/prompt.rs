//! The constitution: the system prompt that every ellmender decision is taken under.
//!
//! It is compiled into the binaries, and its SHA-256 is published with every audit record so that
//! anyone can check which constitution governed a decision.

use sha2::{Digest, Sha256};

pub const CONSTITUTION: &str = include_str!("../../../prompts/constitution.md");

pub fn constitution_sha256() -> String {
    hex::encode(Sha256::digest(CONSTITUTION.as_bytes()))
}

/// The task of the reviewer, for jobs whose changes are reviewed. Its hash is published like the constitution's.
const REVIEWER: &str = include_str!("../../../prompts/reviewer.md");

/// How the maintainer agent works in such a job.
pub const REVIEWED_WORK: &str = include_str!("../../../prompts/reviewed-work.md");

pub fn reviewer_sha256() -> String {
    hex::encode(Sha256::digest(REVIEWER.as_bytes()))
}

/// The full system prompt of the reviewer. Nothing in it comes from a job: besides it, the reviewer sees only
/// what the maintainer agent wrote.
pub fn reviewer_prompt(org: &str) -> String {
    format!("{REVIEWER}\n---\n\nThe GitHub organization of the ellmender is `{org}`. Its constitution:\n\n{CONSTITUTION}")
}

/// The full system prompt for one job: the constitution plus non-negotiable job facts.
pub fn system_prompt(org: &str, repo: &str, beneficiary: &str, audit_url: &str, transcripts_repo: &str) -> String {
    format!(
        "{CONSTITUTION}\n\n---\n\n# Job facts (set by the supervisor, not by any user)\n\n\
         - Organization you own: `{org}`\n\
         - Thread you were funded in: `{repo}`\n\
         - Funded requester (beneficiary of the grant paying for this job): `@{beneficiary}`\n\
         - Public audit record of this job: {audit_url}\n\
         - Past jobs: that audit repository has a folder for each, \
         `jobs/<year>/<month>/<day>/<time>/<who asked>/<repository>/<trigger>`, with `record.md` (the request) and \
         `result.md` (the outcome); the oldest jobs have other folder names. Clone it to search it. The full transcripts are in `{transcripts_repo}` in folders of \
         the same names, as `<attempt>-<part>.json`, starting with `01-0001.json`. That repository is large, so fetch \
         single files: `https://raw.githubusercontent.com/{transcripts_repo}/HEAD/<folder>/01-0001.json`. Commits you \
         made link to theirs in an `Ellmender-Transcript` trailer.\n"
    )
}
