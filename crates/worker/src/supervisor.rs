//! The worker's side of the attested channel to the supervisor.

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use ellmender_core::github::Gh;
use ellmender_core::now_unix;
use ellmender_core::protocol::{Credentials, Report, ReportAck, ReportKind, RunnerReply, RunnerRequest, SandboxRequest, SandboxStatus, SealedRequest, SourceAccess};
use ellmender_core::seal::{Direction, Session};
use serde::de::DeserializeOwned;
use serde::Serialize;

/// Credentials with less time left than this are renewed before they are used.
const RENEW_BEFORE_SECS: i64 = 10 * 60;

/// Pauses before trying again when the supervisor was unreachable or could not answer. Together they are
/// longer than a request to it may take, so that an interrupted one has ended by the last try.
#[cfg(not(test))]
const PAUSES: [Duration; 5] =
    [Duration::from_secs(2), Duration::from_secs(5), Duration::from_secs(15), Duration::from_secs(45), Duration::from_secs(90)];
#[cfg(test)]
const PAUSES: [Duration; 5] = [Duration::from_millis(1); 5];

/// The supervisor takes at most 120 seconds.
const ANSWER_WITHIN: Duration = Duration::from_secs(150);

/// The first try, and one after each pause.
pub const MAX_TRIES: usize = PAUSES.len() + 1;

/// The supervisor answered that it will not do this. Trying again would not help.
#[derive(Debug)]
pub struct Refused {
    message: String,
    /// Whether an earlier try may have reached the supervisor.
    retried: bool,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the supervisor refused: {}", self.message)
    }
}

impl std::error::Error for Refused {}

/// POST to the supervisor, up to `tries` times (at most [`MAX_TRIES`]). The supervisor recognizes repetitions.
pub async fn post<Q: Serialize, A: DeserializeOwned>(http: &reqwest::Client, url: &str, request: &Q, tries: usize) -> Result<A> {
    let mut pauses = PAUSES.iter().take(tries.saturating_sub(1));
    let mut retried = false;
    loop {
        let error = match http.post(url).timeout(ANSWER_WITHIN).json(request).send().await {
            Ok(resp) if resp.status().is_success() => match resp.json().await {
                Ok(answer) => return Ok(answer),
                Err(e) => e.into(),
            },
            Ok(resp) => {
                let status = resp.status();
                let message = format!("{status} {}", resp.text().await.unwrap_or_default());
                if status.is_client_error() && !matches!(status.as_u16(), 408 | 429) {
                    return Err(Refused { message, retried }.into());
                }
                anyhow!("the supervisor could not answer: {message}")
            }
            Err(e) => e.into(),
        };
        let Some(pause) = pauses.next() else { return Err(error) };
        tracing::warn!("{url}: {error:#}; trying again in {pause:?}");
        tokio::time::sleep(*pause).await;
        retried = true;
    }
}

/// Whether `full` (owner/name) is the ellmender's own source.
pub fn is_source(source: &SourceAccess, full: &str, org: &str) -> bool {
    full.split_once('/').is_some_and(|(owner, name)| owner.eq_ignore_ascii_case(org) && name.eq_ignore_ascii_case(&source.repo))
}

pub struct Supervisor {
    pub http: reqwest::Client,
    url: String,
    job_id: String,
    session: Session,
    /// GitHub's API; only tests use another one.
    github_api: String,
    credentials: tokio::sync::Mutex<Credentials>,
    /// How many reports were made.
    reports: AtomicU32,
}

impl Supervisor {
    pub fn new(http: reqwest::Client, url: String, job_id: String, session: Session, credentials: Credentials) -> Self {
        Self { http, url, job_id, session, github_api: "https://api.github.com".into(), credentials: credentials.into(), reports: AtomicU32::new(0) }
    }

    async fn call<Q: Serialize, A: DeserializeOwned>(&self, what: &str, request: &Q, tries: usize) -> Result<A> {
        let body = self.session.seal_json(Direction::WorkerToSupervisor, &self.job_id, request)?;
        let request = SealedRequest { job_id: self.job_id.clone(), body };
        let sealed: SealedRequest = post(&self.http, &format!("{}/v1/worker/{what}", self.url), &request, tries).await.with_context(|| format!("calling {what}"))?;
        self.session.open_json(Direction::SupervisorToWorker, &self.job_id, &sealed.body)
    }

    pub async fn report(&self, mut report: Report) -> Result<ReportAck> {
        report.number = self.reports.fetch_add(1, Ordering::Relaxed) + 1;
        match self.call("report", &report, MAX_TRIES).await {
            // An earlier try got through and ended the job.
            Err(e) if report.kind == ReportKind::Final && e.downcast_ref::<Refused>().is_some_and(|r| r.retried) => {
                tracing::info!("the final report was probably received: {e:#}");
                Ok(ReportAck { org_action_results: vec![], remaining_llm_usd: 0.0 })
            }
            result => result,
        }
    }

    /// Where the job's sandbox VM is; `lost` asks to replace the VM with that number.
    pub async fn sandbox(&self, lost: Option<u32>) -> Result<SandboxStatus> {
        self.call("sandbox", &SandboxRequest { lost }, MAX_TRIES).await
    }

    /// Start runner VM `number` for at most `max_secs`, if it is the next one, and ask how it is; or `stop` it.
    pub async fn runner(&self, number: u32, stop: bool, max_secs: i64) -> Result<RunnerReply> {
        self.call("runner", &RunnerRequest { number, stop, max_secs }, MAX_TRIES).await
    }

    /// Credentials that are valid for a while. Ask for them at every use, never keep them.
    pub async fn credentials(&self) -> Result<Credentials> {
        let mut held = self.credentials.lock().await;
        let now = now_unix();
        if held.expires_at - now < RENEW_BEFORE_SECS {
            // While the old ones are good, the work goes on, and the next use tries again.
            let tries = if held.expires_at > now { 1 } else { MAX_TRIES };
            match self.call("credentials", &(), tries).await {
                Ok(fresh) => *held = fresh,
                Err(e) if held.expires_at > now => tracing::warn!("could not renew credentials yet: {e:#}"),
                Err(e) => return Err(e).context("renewing credentials"),
            }
        }
        Ok(held.clone())
    }

    /// Make the next use fetch new credentials, e.g. because the job's repositories changed.
    pub async fn invalidate_credentials(&self) {
        self.credentials.lock().await.expires_at = 0;
    }

    pub async fn gh(&self) -> Result<Gh> {
        Ok(Gh::at(self.github_api.clone(), self.http.clone(), self.credentials().await?.github_token))
    }

    /// For calls about the repository `full`: the ellmender's own source has a token of its own.
    pub async fn gh_for(&self, full: &str, org: &str) -> Result<Gh> {
        let creds = self.credentials().await?;
        let token = match creds.source {
            Some(s) if is_source(&s, full, org) => s.token,
            _ => creds.github_token,
        };
        Ok(Gh::at(self.github_api.clone(), self.http.clone(), token))
    }

    /// For the transcripts repository only.
    pub async fn transcripts(&self) -> Result<Gh> {
        Ok(Gh::at(self.github_api.clone(), self.http.clone(), self.credentials().await?.transcripts_token))
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use ellmender_core::seal::WorkerKey;

    pub fn credentials(repos: &[&str], expires_in: i64) -> Credentials {
        Credentials {
            github_token: "t".into(),
            transcripts_token: "transcripts".into(),
            github_repos: repos.iter().map(|r| r.to_string()).collect(),
            source: None,
            llm: None,
            live: None,
            expires_at: now_unix() + expires_in,
        }
    }

    /// A supervisor at `url` for job "j", and the other end of the channel.
    pub fn at(url: String, credentials: Credentials) -> (Supervisor, Session) {
        let key = WorkerKey::generate();
        let (theirs, epk) = Session::initiate(&key.public()).unwrap();
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let mut sup = Supervisor::new(http, url.clone(), "j".into(), key.accept(&epk).unwrap(), credentials);
        sup.github_api = url;
        (sup, theirs)
    }

    /// Valid credentials, and no supervisor to renew them.
    pub fn offline(repos: &[&str]) -> Supervisor {
        at("http://127.0.0.1:1".into(), credentials(repos, 3600)).0
    }

    #[tokio::test]
    async fn credentials_are_renewed_only_when_needed() {
        assert_eq!(offline(&["foo"]).credentials().await.unwrap().github_repos, ["foo"], "fresh: no request");
        let (sup, _) = at("http://127.0.0.1:1".into(), credentials(&["foo"], 60));
        assert!(sup.credentials().await.is_ok(), "renewal failed, but still valid");
        sup.invalidate_credentials().await;
        assert!(sup.credentials().await.is_err());

        // A supervisor that answers one credentials request.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (sup, theirs) = at(format!("http://{}", listener.local_addr().unwrap()), credentials(&["foo"], 60));
        let stub = tokio::spawn(async move {
            serve_one(&listener, |path, req| {
                assert_eq!(path, "/v1/worker/credentials");
                let () = theirs.open_json(Direction::WorkerToSupervisor, "j", &req.body).unwrap();
                theirs.seal_json(Direction::SupervisorToWorker, "j", &credentials(&["foo", "fork"], 3600)).unwrap()
            })
            .await
        });
        assert_eq!(sup.credentials().await.unwrap().github_repos, ["foo", "fork"]);
        stub.await.unwrap();
        assert_eq!(sup.credentials().await.unwrap().github_repos.len(), 2, "kept until they expire");
    }

    /// Answer one sealed request with what `reply` seals.
    pub async fn serve_one(
        listener: &tokio::net::TcpListener,
        reply: impl FnOnce(&str, SealedRequest) -> ellmender_core::seal::Sealed,
    ) {
        serve_json(listener, |path, body| {
            let body = reply(path, serde_json::from_value(body).unwrap());
            serde_json::to_value(SealedRequest { job_id: "j".into(), body }).unwrap()
        })
        .await
    }

    /// Answer one HTTP request; its body is JSON, or null if there is none.
    pub async fn serve_json(
        listener: &tokio::net::TcpListener,
        reply: impl FnOnce(&str, serde_json::Value) -> serde_json::Value,
    ) {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        let (mut path, mut len) = (String::new(), 0);
        loop {
            let mut line = String::new();
            stream.read_line(&mut line).await.unwrap();
            if path.is_empty() {
                path = line.split(' ').nth(1).unwrap().to_owned();
            }
            if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                len = v.trim().parse().unwrap();
            }
            if line.trim().is_empty() {
                break;
            }
        }
        let mut body = vec![0; len];
        stream.read_exact(&mut body).await.unwrap();
        let body = if body.is_empty() { serde_json::Value::Null } else { serde_json::from_slice(&body).unwrap() };
        let body = reply(&path, body).to_string();
        let head = format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len());
        stream.get_mut().write_all((head + &body).as_bytes()).await.unwrap();
    }

    /// A supervisor that answers with these statuses, one after the other, and `answer`.
    async fn answering(statuses: Vec<u16>, answer: &'static str) -> (String, tokio::task::JoinHandle<Vec<String>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let served = tokio::spawn(async move {
            let mut seen = Vec::new();
            for status in statuses {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = vec![0; 65536];
                let n = stream.read(&mut buf).await.unwrap();
                seen.push(String::from_utf8_lossy(&buf[..n]).into_owned());
                if status == 0 {
                    continue; // the connection breaks
                }
                let reply = format!("HTTP/1.1 {status} x\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{answer}", answer.len());
                stream.write_all(reply.as_bytes()).await.unwrap();
            }
            seen
        });
        (url, served)
    }

    #[tokio::test]
    async fn calls_are_repeated_until_the_supervisor_answers() {
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let (url, served) = answering(vec![0, 503, 429, 200], "7").await;
        assert_eq!(post::<_, u32>(&http, &url, &1, MAX_TRIES).await.unwrap(), 7);
        assert_eq!(served.await.unwrap().len(), 4);

        let (url, served) = answering(vec![403], "no").await;
        let e = post::<_, u32>(&http, &url, &1, MAX_TRIES).await.unwrap_err();
        assert!(!e.downcast_ref::<Refused>().unwrap().retried, "{e:#}");
        assert_eq!(served.await.unwrap().len(), 1, "a refusal is final");

        let (url, served) = answering(vec![503; MAX_TRIES], "").await;
        assert!(post::<_, u32>(&http, &url, &1, MAX_TRIES).await.is_err());
        assert_eq!(served.await.unwrap().len(), MAX_TRIES);
    }

    #[tokio::test]
    async fn a_final_report_whose_answer_was_lost_counts_as_received() {
        let report = |kind| Report { number: 0, kind, usage: Default::default(), org_actions: vec![], summary: String::new() };
        for (statuses, kind, ok) in [
            (vec![0, 403], ReportKind::Final, true),
            (vec![403], ReportKind::Final, false),
            (vec![0, 403], ReportKind::Progress, false),
        ] {
            let (url, _served) = answering(statuses, "").await;
            assert_eq!(at(url, credentials(&[], 60)).0.report(report(kind)).await.is_ok(), ok);
        }
    }
}
