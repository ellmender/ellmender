//! `git push` without git: the proxy sends a pack that the sandbox VM made to GitHub.
//!
//! The proxy never runs git on anything the sandbox produced, whose configuration and hooks could
//! run code next to the credentials. It speaks the push protocol itself (gitprotocol-http,
//! gitprotocol-pack): one request with the reference to update, followed by the pack, which only
//! GitHub parses. So repository, branch and commit are exactly what the proxy checked.

use anyhow::{bail, ensure, Context, Result};

const CAPABILITIES: &str = "report-status side-band-64k agent=ellmender";
const ZERO: &str = "0000000000000000000000000000000000000000";

pub struct Update<'a> {
    pub branch: &'a str,
    /// The branch's current commit; the server refuses the push if it has moved.
    pub old: Option<&'a str>,
    pub new: &'a str,
}

/// Whether `name` is safe as a branch name, also as part of a URL path (cf. git-check-ref-format).
pub fn valid_branch(name: &str) -> bool {
    name.len() <= 200
        && name.split('/').all(|part| {
            !part.is_empty()
                && !part.starts_with(['.', '-'])
                && !part.ends_with('.')
                && !part.ends_with(".lock")
                && !part.contains("..")
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        })
}

pub fn valid_commit(id: &str) -> bool {
    id.len() == 40 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn request(update: &Update, pack: &[u8]) -> Result<Vec<u8>> {
    let old = update.old.unwrap_or(ZERO);
    ensure!(valid_branch(update.branch), "bad branch name");
    ensure!(valid_commit(old) && valid_commit(update.new), "bad commit id");
    let command = format!("{old} {} refs/heads/{}\0 {CAPABILITIES}", update.new, update.branch);
    let mut body = format!("{:04x}{command}0000", command.len() + 4).into_bytes();
    body.extend_from_slice(pack);
    Ok(body)
}

/// Push to `<base>/<repo>.git`.
pub async fn push(http: &reqwest::Client, base: &str, repo: &str, token: &str, update: &Update<'_>, pack: &[u8]) -> Result<()> {
    let resp = http
        .post(format!("{base}/{repo}.git/git-receive-pack"))
        .basic_auth("x-access-token", Some(token))
        .header("content-type", "application/x-git-receive-pack-request")
        .header("accept", "application/x-git-receive-pack-result")
        .body(request(update, pack)?)
        .send()
        .await?;
    let status = resp.status();
    let body = resp.bytes().await?;
    if !status.is_success() {
        bail!("push failed: {status} {}", super::sandbox::truncate(String::from_utf8_lossy(&body).into_owned()));
    }
    check_report(&body, update.branch)
}

/// Split off one pkt-line; `None` is a flush packet.
fn pkt<'a>(data: &mut &'a [u8]) -> Result<Option<&'a [u8]>> {
    let len = data.get(..4).and_then(|h| std::str::from_utf8(h).ok()).and_then(|h| usize::from_str_radix(h, 16).ok());
    let len = len.context("malformed reply to the push")?;
    if len == 0 {
        *data = &data[4..];
        return Ok(None);
    }
    ensure!(len >= 4 && len <= data.len(), "malformed reply to the push");
    let line = &data[4..len];
    *data = &data[len..];
    Ok(Some(line))
}

/// The server's report: success only if it says that the pack and the branch are ok.
fn check_report(mut body: &[u8], branch: &str) -> Result<()> {
    let (mut report, mut messages) = (Vec::new(), String::new());
    while !body.is_empty() {
        match pkt(&mut body)? {
            Some([1, data @ ..]) => report.extend_from_slice(data),
            Some([2 | 3, data @ ..]) => messages.push_str(&String::from_utf8_lossy(data)),
            _ => {}
        }
    }
    let mut lines = Vec::new();
    let mut rest = &report[..];
    while !rest.is_empty() {
        if let Some(line) = pkt(&mut rest)? {
            lines.push(String::from_utf8_lossy(line).trim_end().to_owned());
        }
    }
    let ok = format!("ok refs/heads/{branch}");
    if lines.iter().any(|l| l == "unpack ok") && lines.contains(&ok) {
        return Ok(());
    }
    bail!("push refused: {}\n{}", lines.join("; "), super::sandbox::truncate(messages))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn branch_names() {
        for ok in ["fix", "ellmender/fix-1.2", "a_b"] {
            assert!(valid_branch(ok), "{ok}");
        }
        for bad in ["", "/a", "a/", "a//b", "../main", "a/../main", "./main", "-f", "a..b", "a.lock", "a b", "a?x=1", "a#b", "a\nb"] {
            assert!(!valid_branch(bad), "{bad:?}");
        }
    }

    #[test]
    fn reports() {
        let line = |s: &str| format!("{:04x}{s}", s.len() + 4);
        let band = |b: u8, s: &str| format!("{:04x}{}{s}", s.len() + 5, b as char);
        let good = band(1, &(line("unpack ok\n") + &line("ok refs/heads/b\n") + "0000")) + "0000";
        assert!(check_report(good.as_bytes(), "b").is_ok());
        assert!(check_report(good.as_bytes(), "other").is_err());
        let refused = band(2, "remote: protected\n") + &band(1, &(line("unpack ok\n") + &line("ng refs/heads/b hook declined\n") + "0000")) + "0000";
        let e = check_report(refused.as_bytes(), "b").unwrap_err().to_string();
        assert!(e.contains("hook declined") && e.contains("protected"), "{e}");
        assert!(check_report(b"", "b").is_err());
        assert!(check_report(b"zzzz", "b").is_err());
    }
}
