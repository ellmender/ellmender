//! The proxy's access to the job's sandbox VM, and to the runner VMs of approved scripts.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use ellmender_core::protocol::SandboxStatus;
use ellmender_core::seal::{Direction, Sealed, Session};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use super::{aad, read_frame, write_frame, Call, Output, Reply, HEARTBEAT};
use crate::supervisor::Supervisor;

/// A sandbox VM that is silent for this long is gone.
const SILENCE: Duration = Duration::from_secs(4 * HEARTBEAT.as_secs());
const CONNECT_ATTEMPTS: u32 = 3;
const CONNECT_PAUSE: Duration = Duration::from_millis(if cfg!(test) { 50 } else { 2000 });
const POLL: Duration = Duration::from_secs(10);
/// Booting a VM takes about a minute.
const START_TIMEOUT: Duration = Duration::from_secs(10 * 60);

struct Vm {
    number: u32,
    address: String,
    session: Session,
    calls: u64,
}

pub struct Client {
    sup: Arc<Supervisor>,
    job_id: String,
    vm: Option<Vm>,
    /// The last VM was lost, so the next one starts empty.
    lost: Option<u32>,
    /// This is for the runner VM with that number, which is never replaced and exists for at most so many seconds.
    runner: Option<(u32, i64)>,
}

/// Why a call has no reply.
#[derive(Debug)]
pub enum CallError {
    /// The call was refused or failed; the sandbox is as it was.
    Failed(anyhow::Error),
    /// The VM is gone, with everything in the workspace.
    Lost,
}

impl Client {
    pub fn new(sup: Arc<Supervisor>, job_id: String) -> Self {
        Self { sup, job_id, vm: None, lost: None, runner: None }
    }

    /// For a runner VM, which starts with the first call.
    pub fn runner(sup: Arc<Supervisor>, job_id: String, number: u32, max_secs: i64) -> Self {
        Self { runner: Some((number, max_secs)), ..Self::new(sup, job_id) }
    }

    pub async fn call(&mut self, call: &Call) -> std::result::Result<Output, CallError> {
        self.connect_vm().await.map_err(CallError::Failed)?;
        let error = match self.exchange(call).await {
            Ok(reply) => return reply.map_err(|e| CallError::Failed(anyhow::anyhow!("{}", super::truncate(e)))),
            Err(e) => e,
        };
        tracing::warn!("sandbox call failed: {error:#}");
        if self.exchange(&Call::Ping).await.is_ok() {
            let error = error.context("the connection to the sandbox broke; the call may or may not have taken effect");
            return Err(CallError::Failed(error));
        }
        self.lost = self.vm.take().map(|vm| vm.number);
        Err(CallError::Lost)
    }

    /// Wait until the supervisor knows an attested sandbox VM, replacing a lost one.
    async fn connect_vm(&mut self) -> Result<()> {
        let started = tokio::time::Instant::now();
        while self.vm.is_none() {
            let status = match self.runner {
                Some(_) if self.lost.is_some() => bail!("the runner VM was lost"),
                Some((number, max_secs)) => self.sup.runner(number, false, max_secs).await?.vm,
                None => self.sup.sandbox(self.lost).await?,
            };
            self.lost = None;
            match status {
                SandboxStatus::Ready { number, address, channel_key } => {
                    self.vm = Some(Vm { number, address, session: Session::from_secret(&channel_key), calls: 0 });
                }
                SandboxStatus::Unavailable { reason } => bail!("there is no VM for this: {reason}"),
                SandboxStatus::Starting if started.elapsed() > START_TIMEOUT => bail!("the VM does not start"),
                SandboxStatus::Starting => tokio::time::sleep(POLL).await,
            }
        }
        Ok(())
    }

    async fn exchange(&mut self, call: &Call) -> Result<Reply> {
        let vm = self.vm.as_mut().context("no sandbox VM")?;
        let mut stream = connect(&vm.address).await?;
        vm.calls += 1;
        let aad = aad(&self.job_id, vm.calls);
        let sealed = vm.session.seal_json(Direction::SupervisorToWorker, &aad, call)?;
        stream.write_u64(vm.calls).await?;
        write_frame(&mut stream, &serde_json::to_vec(&sealed)?).await?;
        loop {
            let frame = tokio::time::timeout(SILENCE, read_frame(&mut stream)).await.context("the sandbox VM is silent")??;
            if !frame.is_empty() {
                let sealed: Sealed = serde_json::from_slice(&frame)?;
                return vm.session.open_json(Direction::WorkerToSupervisor, &aad, &sealed);
            }
        }
    }
}

async fn connect(address: &str) -> Result<TcpStream> {
    let mut last = None;
    for attempt in 0..CONNECT_ATTEMPTS {
        if attempt > 0 {
            tokio::time::sleep(CONNECT_PAUSE).await;
        }
        match tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(address)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) => last = Some(anyhow::Error::from(e)),
            Err(_) => last = Some(anyhow::anyhow!("timeout")),
        }
    }
    Err(last.expect("at least one attempt")).context("connecting to the sandbox VM")
}

#[cfg(test)]
impl Client {
    /// A client that already knows its VM.
    pub fn connected(sup: Arc<Supervisor>, address: String, channel_key: &[u8; 32]) -> Self {
        let vm = Vm { number: 1, address, session: Session::from_secret(channel_key), calls: 0 };
        Self { sup, job_id: "j".into(), vm: Some(vm), lost: None, runner: None }
    }
}
