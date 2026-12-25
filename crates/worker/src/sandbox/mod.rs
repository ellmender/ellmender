//! The two ends of the channel between a job's proxy VM (`client`) and its sandbox VM
//! (`server`), and what travels on it.
//!
//! Everything that touches repository code happens on the sandbox VM: commands, files and local
//! git operations. That VM holds no credentials, and after the first command nothing on it can be
//! trusted, including this worker's own process there. The proxy therefore treats replies like
//! any tool output, bounds their size, and decides by itself what is pushed where (`push.rs`).
//!
//! In the other direction the sandbox obeys only its proxy: the funder controls the network
//! between the two VMs and must not be able to run commands or alter results. Calls and replies
//! are sealed with a key the supervisor gave to both attested VMs, and numbered, so that they can
//! be neither forged nor replayed.
//!
//! One TCP connection per call. The proxy sends the call number (8 bytes) and a frame with the
//! sealed [`Call`]; the sandbox answers with a frame with the sealed [`Reply`]. A frame is a
//! 4-byte big-endian length and that many bytes. While a call runs, the sandbox sends empty frames,
//! which keep firewalls from dropping the connection and show the proxy that the VM is alive.

pub mod client;
pub mod server;

use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const PORT: u16 = 7411;
const HEARTBEAT: std::time::Duration = std::time::Duration::from_secs(15);
/// Largest pack of a push. Packs contain only what GitHub does not have yet.
const MAX_PACK: usize = 64 * 1024 * 1024;
/// A pack, base64-encoded twice, fits.
const MAX_FRAME: usize = 128 * 1024 * 1024;
const MAX_OUTPUT: usize = 30_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "call", rename_all = "snake_case")]
pub enum Call {
    Ping,
    Bash { command: String, cwd: String, timeout_secs: u64, network: bool },
    ReadFile { path: String, offset: usize, limit: usize },
    WriteFile { path: String, content: String },
    /// Clone a public repository into a directory of that name. Commits made in the clone get
    /// `commit_trailer`.
    GitClone {
        repo: String,
        /// Absent if the proxy runs an older release.
        #[serde(default)]
        commit_trailer: Option<String>,
    },
    /// Pack the commits of a clone's HEAD that GitHub lacks. `old` is the pushed branch's
    /// current commit; without `force`, HEAD must descend from it.
    Pack { dir: String, old: Option<String>, force: bool },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Pack {
    pub commit: String,
    /// base64
    pub data: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Output {
    pub text: String,
    #[serde(default)]
    pub pack: Option<Pack>,
}

impl From<String> for Output {
    fn from(text: String) -> Self {
        Output { text, pack: None }
    }
}

type Reply = Result<Output, String>;

fn aad(job_id: &str, number: u64) -> String {
    format!("{job_id}/{number}")
}

async fn write_frame(w: &mut (impl AsyncWrite + Unpin), data: &[u8]) -> Result<()> {
    ensure!(data.len() <= MAX_FRAME, "message too large");
    w.write_all(&(data.len() as u32).to_be_bytes()).await?;
    w.write_all(data).await?;
    Ok(w.flush().await?)
}

async fn read_frame(r: &mut (impl AsyncRead + Unpin)) -> Result<Vec<u8>> {
    let len = r.read_u32().await? as usize;
    ensure!(len <= MAX_FRAME, "message too large");
    // Not allocated up front: the length is not authenticated.
    let mut data = Vec::new();
    r.take(len as u64).read_to_end(&mut data).await?;
    ensure!(data.len() == len, "connection closed within a message");
    Ok(data)
}

pub fn truncate(mut s: String) -> String {
    if s.len() > MAX_OUTPUT {
        let mut cut = MAX_OUTPUT;
        while !s.is_char_boundary(cut) {
            cut -= 1;
        }
        s.truncate(cut);
        s.push_str("\n…[output truncated]");
    }
    s
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::push;
    use crate::supervisor::{tests::offline, Supervisor};
    use base64::Engine;
    use ellmender_core::seal::Session;
    use std::path::Path;
    use std::process::Command;
    use std::sync::Arc;
    use tokio::net::{TcpListener, TcpStream};

    /// A client whose sandbox VM is this process.
    pub async fn local(sup: Arc<Supervisor>, work: &Path, git_base: String) -> client::Client {
        let key = [7; 32];
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let server = server::Server {
            job_id: "j".into(),
            session: Session::from_secret(&key),
            work: work.into(),
            isolate: false,
            git_base,
            last: Default::default(),
        };
        tokio::spawn(server::serve(server, listener));
        client::Client::connected(sup, address, &key)
    }

    fn dir(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("ellmender-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn bash(command: &str) -> Call {
        Call::Bash { command: command.into(), cwd: ".".into(), timeout_secs: 30, network: false }
    }

    fn sh(dir: &Path, script: &str) -> String {
        let git_env = [("GIT_AUTHOR_NAME", "t"), ("GIT_AUTHOR_EMAIL", "t@t"), ("GIT_COMMITTER_NAME", "t"), ("GIT_COMMITTER_EMAIL", "t@t")];
        let out = Command::new("sh").args(["-ec", script]).current_dir(dir).envs(git_env).output().unwrap();
        assert!(out.status.success(), "{script}: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    }

    #[tokio::test]
    async fn runs_calls_in_the_workspace() {
        let work = dir("calls");
        let mut c = local(Arc::new(offline(&[])), &work, String::new()).await;
        c.call(&Call::WriteFile { path: "a/b.txt".into(), content: "one\ntwo\n".into() }).await.unwrap();
        let out = c.call(&Call::ReadFile { path: "~/a/b.txt".into(), offset: 1, limit: 5 }).await.unwrap();
        assert_eq!(out.text.trim(), "2\ttwo");
        assert!(c.call(&bash("cat ~/a/b.txt")).await.unwrap().text.contains("exit status: 0\n--- stdout ---\none"));
        for path in ["../x", "/etc/passwd", "a/../../x"] {
            let e = c.call(&Call::ReadFile { path: path.into(), offset: 0, limit: 1 }).await;
            assert!(matches!(e, Err(client::CallError::Failed(_))), "{path}");
        }
        std::fs::remove_dir_all(&work).unwrap();
    }

    #[tokio::test]
    async fn commits_are_by_the_bot() {
        let work = dir("identity");
        let mut c = local(Arc::new(offline(&[])), &work, String::new()).await;
        let commit = "git init -q r && cd r && git commit -q --allow-empty -m x && git log -1 --format='%an <%ae> %cn'";
        let out = c.call(&bash(commit)).await.unwrap().text;
        assert!(out.contains("\nellmender[bot] <365784170+ellmender[bot]@users.noreply.github.com> ellmender[bot]\n"), "{out}");
        let out = c.call(&bash("cd r && git config user.name other && git commit -q --allow-empty -m y && git log -1 --format=%an")).await.unwrap().text;
        assert!(out.contains("\nother\n"), "{out}");
        std::fs::remove_dir_all(&work).unwrap();
    }

    #[tokio::test]
    async fn only_the_proxy_is_obeyed_and_only_once() {
        let work = dir("auth");
        let server = server::Server {
            job_id: "j".into(),
            session: Session::from_secret(&[7; 32]),
            work: work.clone(),
            isolate: false,
            git_base: String::new(),
            last: Default::default(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(server::serve(server, listener));
        let send = |key: [u8; 32], sealed_as: u64, sent_as: u64| async move {
            let call = bash("echo x >> ran");
            let d = ellmender_core::seal::Direction::SupervisorToWorker;
            let sealed = Session::from_secret(&key).seal_json(d, &aad("j", sealed_as), &call).unwrap();
            let mut s = TcpStream::connect(address).await.unwrap();
            s.write_u64(sent_as).await.unwrap();
            write_frame(&mut s, &serde_json::to_vec(&sealed).unwrap()).await.unwrap();
            loop {
                match read_frame(&mut s).await {
                    Ok(f) if f.is_empty() => {}
                    other => return other.is_ok(),
                }
            }
        };
        assert!(!send([8; 32], 1, 1).await, "wrong key");
        assert!(send([7; 32], 1, 1).await);
        assert!(!send([7; 32], 1, 1).await, "replay");
        assert!(!send([7; 32], 1, 2).await, "replay under another number");
        assert_eq!(std::fs::read_to_string(work.join("ran")).unwrap(), "x\n");
        std::fs::remove_dir_all(&work).unwrap();
    }

    /// The pack of a hostile clone goes to the repository and branch the proxy chose, and nothing
    /// of the clone's configuration takes effect outside the sandbox. `git receive-pack` plays GitHub.
    #[tokio::test]
    async fn pushes_through_the_proxy() {
        let root = dir("push");
        sh(&root, "git init -q -b main --bare up/foo.git && git clone -q up/foo.git seed 2>/dev/null && cd seed \
                   && git checkout -q -b main && echo 1 > f && git add f && git commit -qm 1 && git push -q origin main");
        let work = root.join("work");
        std::fs::create_dir(&work).unwrap();
        let mut c = local(Arc::new(offline(&[])), &work, format!("file://{}", root.join("up").display())).await;
        let clone = Call::GitClone { repo: "x/foo".into(), commit_trailer: None };
        c.call(&clone).await.unwrap_err(); // up/x/foo.git does not exist
        sh(&root, "mkdir up/x && mv up/foo.git up/x/foo.git");
        c.call(&clone).await.unwrap();
        sh(&work.join("foo"), "echo 2 >> f && git commit -qam 2 && git config remote.origin.pushurl http://127.0.0.1:1/evil");
        let pack = |old: Option<String>, force| Call::Pack { dir: "foo".into(), old, force };

        // GitHub's end: hands one push to git receive-pack.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let up = root.join("up");
        tokio::spawn(async move {
            loop {
                let (mut s, _) = listener.accept().await.unwrap();
                let (mut data, mut buf) = (Vec::new(), [0; 65536]);
                let (head, len) = loop {
                    let n = s.read(&mut buf).await.unwrap();
                    data.extend_from_slice(&buf[..n]);
                    if let Some(i) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8(data[..i].to_vec()).unwrap().to_lowercase();
                        let len: usize = head.lines().find_map(|l| l.strip_prefix("content-length: ")).unwrap().parse().unwrap();
                        break (i + 4, len);
                    }
                };
                while data.len() < head + len {
                    let n = s.read(&mut buf).await.unwrap();
                    data.extend_from_slice(&buf[..n]);
                }
                assert!(data.starts_with(b"POST /x/foo.git/git-receive-pack "));
                let input = up.join("body");
                std::fs::write(&input, &data[head..]).unwrap();
                let out = Command::new("git")
                    .args(["receive-pack", "--stateless-rpc", up.join("x/foo.git").to_str().unwrap()])
                    .stdin(std::fs::File::open(&input).unwrap())
                    .output()
                    .unwrap();
                let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\nconnection: close\r\n\r\n", out.stdout.len());
                s.write_all(&[head.as_bytes(), &out.stdout].concat()).await.unwrap();
            }
        });
        let http = reqwest::Client::builder().no_proxy().build().unwrap();
        let send = |old: Option<String>, p: Pack| {
            let (http, base) = (http.clone(), base.clone());
            async move {
                let data = base64::engine::general_purpose::STANDARD.decode(&p.data).unwrap();
                let update = push::Update { branch: "fix", old: old.as_deref(), new: &p.commit };
                push::push(&http, &base, "x/foo", "t", &update, &data).await.map(|_| p.commit.clone())
            }
        };
        let on_github = |r: &str| sh(&root.join("up/x/foo.git"), &format!("git rev-parse {r}"));

        let first = send(None, c.call(&pack(None, false)).await.unwrap().pack.unwrap()).await.unwrap();
        assert_eq!(on_github("fix"), first);
        // A second commit on top, as an update of the branch.
        sh(&work.join("foo"), "echo 3 >> f && git commit -qam 3");
        let p = c.call(&pack(Some(first.clone()), false)).await.unwrap().pack.unwrap();
        let second = send(Some(first.clone()), p.clone()).await.unwrap();
        assert_eq!(on_github("fix"), second);
        assert!(send(Some(first.clone()), p).await.is_err(), "the branch has moved");
        // Rewritten history needs force.
        sh(&work.join("foo"), "git reset -q --hard HEAD~2 && echo 4 >> f && git commit -qam 4");
        let e = c.call(&pack(Some(second.clone()), false)).await.unwrap_err();
        assert!(format!("{e:?}").contains("fast-forward"), "{e:?}");
        let third = send(Some(second.clone()), c.call(&pack(Some(second), true)).await.unwrap().pack.unwrap()).await.unwrap();
        assert_eq!(on_github("fix"), third);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[tokio::test]
    async fn commits_in_a_clone_link_to_the_transcript() {
        let root = dir("trailer");
        sh(&root, "git init -q -b main --bare up.git && git clone -q up.git seed 2>/dev/null && cd seed && git checkout -q -b main \
                   && echo 1 > f && git add f && git commit -qm 1 && git push -q origin main && mkdir ../x && mv ../up.git ../x/foo.git");
        let work = root.join("work");
        std::fs::create_dir(&work).unwrap();
        let mut c = local(Arc::new(offline(&[])), &work, format!("file://{}", root.display())).await;
        let trailer = "Ellmender-Transcript: https://github.com/o/transcripts/tree/HEAD/jobs/2026/12/j";
        c.call(&Call::GitClone { repo: "x/foo".into(), commit_trailer: Some(trailer.into()) }).await.unwrap();
        let foo = work.join("foo");
        let check = |script: &str, message: &str| {
            sh(&foo, script);
            assert_eq!(sh(&foo, "git log -1 --format=%B"), message, "{script}");
        };
        check("echo a > a && git add a && git commit -qm 'Add a'", &format!("Add a\n\n{trailer}"));
        check("git commit -q --amend --no-edit", &format!("Add a\n\n{trailer}"));
        check(
            "echo b > a && git commit -qan -m 'Change a' -m 'Fixes: #1'",
            &format!("Change a\n\nFixes: #1\n{trailer}"),
        );
        // Commits of others, once this job applies them.
        let other = "Ellmender-Transcript: https://github.com/o/transcripts/tree/HEAD/jobs/2026/11/i";
        sh(&foo, &format!("git checkout -q -b topic origin/main && echo c > c && git add c && git -c core.hooksPath=/dev/null commit -qm 'Add c' -m '{other}'"));
        check("git rebase -q main", &format!("Add c\n\n{other}\n{trailer}"));
        check("git checkout -q -b pick origin/main && git cherry-pick topic >/dev/null", &format!("Add c\n\n{other}\n{trailer}"));
        check("git merge -q --no-edit main", &format!("Merge branch 'main' into pick\n\n{trailer}"));
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[tokio::test]
    async fn a_lost_vm_is_reported_and_replaced() {
        use crate::supervisor::tests::{at, credentials, serve_one};
        use ellmender_core::protocol::{SandboxRequest, SandboxStatus};
        use ellmender_core::seal::Direction;

        let work = dir("lost");
        let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (sup, theirs) = at(format!("http://{}", http.local_addr().unwrap()), credentials(&[], 3600));
        let sup = Arc::new(sup);
        // A VM that is gone: nothing listens there any more.
        let gone = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().to_string();
        let mut c = client::Client::connected(sup.clone(), gone, &[1; 32]);
        assert!(matches!(c.call(&bash("true")).await, Err(client::CallError::Lost)));

        // The next call asks for a replacement and uses it.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        let server = server::Server {
            job_id: "j".into(),
            session: Session::from_secret(&[2; 32]),
            work: work.clone(),
            isolate: false,
            git_base: String::new(),
            last: Default::default(),
        };
        tokio::spawn(server::serve(server, listener));
        let stub = tokio::spawn(async move {
            serve_one(&http, |path, req| {
                assert_eq!(path, "/v1/worker/sandbox");
                let r: SandboxRequest = theirs.open_json(Direction::WorkerToSupervisor, "j", &req.body).unwrap();
                assert_eq!(r.lost, Some(1));
                let status = SandboxStatus::Ready { number: 2, address, channel_key: [2; 32] };
                theirs.seal_json(Direction::SupervisorToWorker, "j", &status).unwrap()
            })
            .await
        });
        assert!(c.call(&bash("echo back")).await.unwrap().text.contains("back"));
        stub.await.unwrap();
        std::fs::remove_dir_all(&work).unwrap();
    }

    /// Needs root and Debian's userland. In a container: `docker run --rm --cap-add SYS_ADMIN
    /// --cap-add NET_ADMIN --security-opt apparmor=unconfined --security-opt seccomp=unconfined
    /// --security-opt systempaths=unconfined -v <test binary>:/t:ro debian:trixie /t --ignored isolated`.
    #[tokio::test]
    #[ignore = "needs root"]
    async fn isolated_commands() {
        let work = dir("isolated");
        let server = server::Server {
            job_id: "j".into(),
            session: Session::from_secret(&[7; 32]),
            work: work.clone(),
            isolate: true,
            git_base: String::new(),
            last: Default::default(),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap().to_string();
        tokio::spawn(server::serve(server, listener));
        let mut c = client::Client::connected(Arc::new(offline(&[])), address, &[7; 32]);
        let out = c.call(&bash("cat /proc/net/dev; echo pids: $(ls /proc | grep -c '^[0-9]'); sleep 100 & echo started")).await.unwrap().text;
        assert!(out.contains("lo:") && out.contains("started"), "{out}");
        let interfaces = out.lines().skip_while(|l| !l.contains("face |")).skip(1).take_while(|l| l.contains(": ")).count();
        assert_eq!(interfaces, 2, "loopback and the pids line: {out}");
        assert!(out.contains("pids: ") && !out.contains("eth0"), "{out}");
        let listen = "perl -MIO::Socket::INET -e '$s=IO::Socket::INET->new(Listen=>1,LocalAddr=>\"127.0.0.1\") or die; \
                      IO::Socket::INET->new(PeerAddr=>\"127.0.0.1\",PeerPort=>$s->sockport) or die; print \"loopback works\"'";
        let out = c.call(&bash(listen)).await.unwrap().text;
        assert!(out.contains("loopback works"), "{out}");
        assert!(!sh(&work, "cat /proc/[0-9]*/cmdline | tr '\\0' ' '").contains("sleep 100 "), "background processes end with the call");
        std::fs::remove_dir_all(&work).unwrap();
    }
}
