//! The worker's side of the attested channel to the supervisor.

use anyhow::{bail, Context, Result};
use ellmender_core::github::Gh;
use ellmender_core::now_unix;
use ellmender_core::protocol::{Credentials, Report, ReportAck, SandboxRequest, SandboxStatus, SealedRequest};
use ellmender_core::seal::{Direction, Session};
use serde::{Deserialize, Serialize};

/// Credentials with less time left than this are renewed before they are used.
const RENEW_BEFORE_SECS: i64 = 10 * 60;

pub struct Supervisor {
    pub http: reqwest::Client,
    url: String,
    job_id: String,
    session: Session,
    /// GitHub's API; only tests use another one.
    github_api: String,
    credentials: tokio::sync::Mutex<Credentials>,
}

impl Supervisor {
    pub fn new(http: reqwest::Client, url: String, job_id: String, session: Session, credentials: Credentials) -> Self {
        Self { http, url, job_id, session, github_api: "https://api.github.com".into(), credentials: credentials.into() }
    }

    async fn call<Q: Serialize, A: for<'de> Deserialize<'de>>(&self, what: &str, request: &Q) -> Result<A> {
        let body = self.session.seal_json(Direction::WorkerToSupervisor, &self.job_id, request)?;
        let resp = self
            .http
            .post(format!("{}/v1/worker/{what}", self.url))
            .json(&SealedRequest { job_id: self.job_id.clone(), body })
            .send()
            .await?;
        if !resp.status().is_success() {
            bail!("supervisor rejected {what}: {} {}", resp.status(), resp.text().await.unwrap_or_default());
        }
        let sealed: SealedRequest = resp.json().await?;
        self.session.open_json(Direction::SupervisorToWorker, &self.job_id, &sealed.body)
    }

    pub async fn report(&self, report: &Report) -> Result<ReportAck> {
        self.call("report", report).await
    }

    /// Where the job's sandbox VM is; `lost` asks to replace the VM with that number.
    pub async fn sandbox(&self, lost: Option<u32>) -> Result<SandboxStatus> {
        self.call("sandbox", &SandboxRequest { lost }).await
    }

    /// Credentials that are valid for a while. Ask for them at every use, never keep them.
    pub async fn credentials(&self) -> Result<Credentials> {
        let mut held = self.credentials.lock().await;
        let now = now_unix();
        if held.expires_at - now < RENEW_BEFORE_SECS {
            match self.call("credentials", &()).await {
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

    /// Answer one HTTP request that has a JSON body.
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
        let body = reply(&path, serde_json::from_slice(&body).unwrap()).to_string();
        let head = format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", body.len());
        stream.get_mut().write_all((head + &body).as_bytes()).await.unwrap();
    }
}
