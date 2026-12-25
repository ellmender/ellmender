//! The sandbox VM: executes calls from the job's proxy.
//!
//! The VM is the security boundary, so commands run as root and without further confinement. They
//! get their own process namespace, so that nothing they start outlives the call, and unless
//! asked for, no network: that keeps honest builds and tests from downloading things unnoticed. It
//! does not stop hostile code, which has nothing to steal here.

use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, ensure, Context, Result};
use base64::Engine;
use ellmender_core::seal::{Direction, Sealed, Session};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio::sync::Mutex;

use super::{aad, read_frame, truncate, write_frame, Call, Output, Pack, Reply, HEARTBEAT, MAX_PACK};

pub struct Server {
    pub job_id: String,
    pub session: Session,
    pub work: PathBuf,
    /// Own namespaces for commands. Needs root; off only in development.
    pub isolate: bool,
    /// Where `git_clone` finds repositories.
    pub git_base: String,
    /// The highest call number seen.
    pub last: Mutex<u64>,
}

/// Commits are by the GitHub App's bot user, unless a repository or command says otherwise.
const GIT_CONFIG: &str = "[user]\n\tname = ellmender[bot]\n\temail = 365784170+ellmender[bot]@users.noreply.github.com\n";

pub async fn serve(server: Server, listener: TcpListener) -> Result<()> {
    tokio::fs::write(server.work.join(".gitconfig"), GIT_CONFIG).await.context("writing the git configuration")?;
    let server = Arc::new(server);
    loop {
        let (stream, _) = listener.accept().await?;
        let server = server.clone();
        tokio::spawn(async move {
            if let Err(e) = server.handle(stream).await {
                tracing::warn!("call failed: {e:#}");
            }
        });
    }
}

impl Server {
    async fn handle(&self, stream: TcpStream) -> Result<()> {
        let (mut read, mut write) = stream.into_split();
        let (number, call) = tokio::time::timeout(Duration::from_secs(120), self.receive(&mut read)).await.context("timeout")??;
        let run = self.run(call);
        tokio::pin!(run);
        let mut heartbeat = tokio::time::interval(HEARTBEAT);
        let reply: Reply = loop {
            tokio::select! {
                r = &mut run => break r.map_err(|e| format!("{e:#}")),
                _ = heartbeat.tick() => write_frame(&mut write, &[]).await?,
                // The proxy sends nothing more; if it hangs up, the call is cancelled.
                _ = read.read_u8() => bail!("the proxy closed the connection"),
            }
        };
        let sealed = self.session.seal_json(Direction::WorkerToSupervisor, &aad(&self.job_id, number), &reply)?;
        write_frame(&mut write, &serde_json::to_vec(&sealed)?).await
    }

    /// Read a call and check that it comes from the proxy and is new.
    async fn receive(&self, read: &mut (impl tokio::io::AsyncRead + Unpin)) -> Result<(u64, Call)> {
        let number = read.read_u64().await?;
        let sealed: Sealed = serde_json::from_slice(&read_frame(read).await?)?;
        let call = self.session.open_json(Direction::SupervisorToWorker, &aad(&self.job_id, number), &sealed)?;
        let mut last = self.last.lock().await;
        ensure!(number > *last, "replayed call");
        *last = number;
        Ok((number, call))
    }

    fn resolve(&self, path: &str) -> Result<PathBuf> {
        let path = path.strip_prefix("~/").unwrap_or(path);
        let path = Path::new(path);
        let path = path.strip_prefix(&self.work).unwrap_or(path);
        ensure!(path.components().all(|c| matches!(c, Component::Normal(_) | Component::CurDir)), "path must stay inside the workspace");
        Ok(self.work.join(path))
    }

    async fn run(&self, call: Call) -> Result<Output> {
        match call {
            Call::Ping => Ok(Output::default()),
            Call::Bash { command, cwd, timeout_secs, network } => self.bash(&command, &cwd, timeout_secs, network).await.map(Into::into),
            Call::ReadFile { path, offset, limit } => {
                let text = tokio::fs::read_to_string(self.resolve(&path)?).await?;
                let lines: Vec<String> =
                    text.lines().enumerate().skip(offset).take(limit).map(|(i, l)| format!("{:>6}\t{l}", i + 1)).collect();
                Ok(truncate(lines.join("\n")).into())
            }
            Call::WriteFile { path, content } => {
                let path = self.resolve(&path)?;
                if let Some(parent) = path.parent() {
                    tokio::fs::create_dir_all(parent).await?;
                }
                tokio::fs::write(&path, &content).await?;
                Ok(format!("wrote {} bytes", content.len()).into())
            }
            Call::GitClone { repo, commit_trailer } => {
                let name = repo.split_once('/').context("repo must be owner/name")?.1;
                self.git(&self.work, &["clone", "--no-recurse-submodules", &format!("{}/{repo}.git", self.git_base), name]).await?;
                if let Some(trailer) = commit_trailer {
                    add_to_commits(&self.work.join(name), &trailer).await?;
                }
                Ok(Output::default())
            }
            Call::Pack { dir, old, force } => self.pack(&self.resolve(&dir)?, old.as_deref(), force).await,
        }
    }

    fn command(&self, program: &str) -> Command {
        let mut c = Command::new(program);
        c.env_clear()
            .env("HOME", &self.work)
            .env("PATH", "/opt/toolchains/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin")
            .env("CI", "true")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        c
    }

    async fn bash(&self, command: &str, cwd: &str, timeout_secs: u64, network: bool) -> Result<String> {
        let mut cmd = if self.isolate {
            let mut c = self.command("/usr/bin/unshare");
            c.args(["--pid", "--fork", "--kill-child", "--mount-proc", "/bin/sh"]);
            if !network {
                // SAFETY: only makes system calls, as required between fork and exec.
                unsafe { c.pre_exec(enter_empty_network) };
            }
            c
        } else {
            self.command("/bin/sh")
        };
        let child = cmd.args(["-c", command]).current_dir(self.resolve(cwd)?).spawn().context("starting the command")?;
        match tokio::time::timeout(Duration::from_secs(timeout_secs), child.wait_with_output()).await {
            Ok(out) => {
                let out = out?;
                Ok(truncate(format!(
                    "exit status: {}\n--- stdout ---\n{}\n--- stderr ---\n{}",
                    out.status.code().map(|c| c.to_string()).unwrap_or_else(|| "killed".into()),
                    String::from_utf8_lossy(&out.stdout),
                    String::from_utf8_lossy(&out.stderr)
                )))
            }
            Err(_) => Ok(format!("timed out after {timeout_secs}s")),
        }
    }

    async fn git(&self, dir: &Path, args: &[&str]) -> Result<String> {
        Ok(String::from_utf8_lossy(&self.git_bytes(dir, args, "").await?).trim().to_owned())
    }

    async fn git_bytes(&self, dir: &Path, args: &[&str], input: &str) -> Result<Vec<u8>> {
        use tokio::io::AsyncWriteExt;
        let mut child =
            self.command("git").env("GIT_TERMINAL_PROMPT", "0").current_dir(dir).args(args).stdin(Stdio::piped()).spawn().context("starting git")?;
        let mut stdin = child.stdin.take().context("stdin")?;
        let feed = async move {
            let _ = stdin.write_all(input.as_bytes()).await; // git may exit without reading
            drop(stdin);
        };
        let (_, out) = tokio::join!(feed, child.wait_with_output());
        let out = out?;
        if !out.status.success() {
            bail!("git {} failed: {}", args[0], truncate(String::from_utf8_lossy(&out.stderr).into_owned()));
        }
        Ok(out.stdout)
    }

    async fn pack(&self, dir: &Path, old: Option<&str>, force: bool) -> Result<Output> {
        // What GitHub has now, so that the pack neither lacks nor repeats anything.
        self.git(dir, &["fetch", "--prune", "origin"]).await?;
        let commit = self.git(dir, &["rev-parse", "--verify", "HEAD^{commit}"]).await?;
        if let Some(old) = old {
            if !force && self.git(dir, &["merge-base", "--is-ancestor", old, &commit]).await.is_err() {
                bail!("not a fast-forward: the branch on GitHub has commits ({old}) that HEAD does not contain");
            }
        }
        let known = self.git(dir, &["for-each-ref", "--format=^%(objectname)", "refs/remotes/origin"]).await?;
        let data = self.git_bytes(dir, &["pack-objects", "--revs", "--stdout", "--thin", "-q"], &format!("{commit}\n{known}\n")).await?;
        ensure!(data.len() <= MAX_PACK, "the push is too large ({} MiB)", data.len() >> 20);
        let data = base64::engine::general_purpose::STANDARD.encode(data);
        Ok(Output { text: String::new(), pack: Some(Pack { commit, data }) })
    }
}

/// Have git add a trailer to the message of every commit made in a clone. Unlike `commit-msg`,
/// this hook also runs for `--no-verify`, and for rebases and cherry-picks.
async fn add_to_commits(clone: &Path, trailer: &str) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    ensure!(!trailer.contains(['\'', '\n']), "bad commit trailer");
    let hook = clone.join(".git/hooks/prepare-commit-msg");
    let script = format!("#!/bin/sh\nexec git interpret-trailers --in-place --no-divider --if-exists addIfDifferent --trailer '{trailer}' \"$1\"\n");
    tokio::fs::create_dir_all(clone.join(".git/hooks")).await?;
    tokio::fs::write(&hook, script).await?;
    Ok(tokio::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).await?)
}

/// Move the calling process into a new network namespace in which only loopback works.
fn enter_empty_network() -> std::io::Result<()> {
    let check = |r: libc::c_int| if r < 0 { Err(std::io::Error::last_os_error()) } else { Ok(r) };
    // SAFETY: plain system calls; `req` is a valid, zero-initialised ifreq naming "lo".
    unsafe {
        check(libc::unshare(libc::CLONE_NEWNET))?;
        let socket = check(libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0))?;
        let mut req: libc::ifreq = std::mem::zeroed();
        req.ifr_name[0] = b'l' as libc::c_char;
        req.ifr_name[1] = b'o' as libc::c_char;
        req.ifr_ifru.ifru_flags = (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
        check(libc::ioctl(socket, libc::SIOCSIFFLAGS as _, &req))?;
        check(libc::close(socket))?;
    }
    Ok(())
}

/// The address of this VM inside the cloud network.
pub fn internal_address() -> Result<String> {
    // Connecting a UDP socket sends nothing; it only picks the source address.
    let socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
    socket.connect("169.254.169.254:80")?;
    Ok(format!("{}:{}", socket.local_addr()?.ip(), super::PORT))
}
