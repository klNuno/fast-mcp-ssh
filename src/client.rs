//! How a caller reaches an engine: the shared service when one listens on
//! this machine, else an engine inside this process, started when first
//! needed.

use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use tokio::time::timeout;
use tokio_util::task::TaskTracker;

use crate::config::ConfigFile;
use crate::engine::Engine;
use crate::engine::proto::{Answer, Io, JobInfo, Ready, Request, receive_json, send_json};
use crate::error::{Error, Result};
use crate::hub;

pub type Stream = Box<dyn Io>;

/// Size of the pipe to an engine in this process.
const PIPE: usize = 256 * 1024;

pub struct Client {
    pub config: Arc<ConfigFile>,
    /// Where the service listens, if it serves this config.
    socket: Option<PathBuf>,
    local: OnceLock<Arc<Engine>>,
    /// What this process still has to finish or to tidy up before it ends.
    pub work: TaskTracker,
}

impl Client {
    pub fn new(config: Arc<ConfigFile>) -> Self {
        Self {
            socket: hub::socket(&config),
            config,
            local: OnceLock::new(),
            work: TaskTracker::new(),
        }
    }

    /// The service, when it runs. It may come and go.
    pub async fn service(&self) -> Option<Stream> {
        hub::connect(self.socket.as_deref()?).await
    }

    /// Sends a request. The stream carries what follows the answer.
    pub async fn ask(&self, request: &Request) -> Result<(Ready, Stream)> {
        match self.service().await {
            Some(stream) => talk(stream, request).await,
            None => self.ask_local(request).await,
        }
    }

    async fn ask_local(&self, request: &Request) -> Result<(Ready, Stream)> {
        let engine = self
            .local
            .get_or_init(|| Engine::new(Arc::clone(&self.config)));
        let (near, far) = tokio::io::duplex(PIPE);
        tokio::spawn(Arc::clone(engine).serve(far));
        talk(Box::new(near), request).await
    }

    /// Finds a job again, wherever it runs: the service may have started or
    /// stopped since.
    pub async fn attach(&self, job: &str, from: u64) -> Result<(Ready, Stream)> {
        let request = Request::Attach {
            job: job.to_string(),
            from,
        };
        let mut found = self.ask(&request).await;
        if found.is_err() && self.local.get().is_some() {
            found = self.ask_local(&request).await;
        }
        found
    }

    pub async fn jobs(&self, owner: Option<String>) -> Result<Vec<JobInfo>> {
        let request = Request::Jobs { owner };
        let mut jobs = Vec::new();
        if let Some(stream) = self.service().await {
            jobs = talk(stream, &request).await?.0.jobs;
        }
        if self.local.get().is_some() {
            jobs.extend(self.ask_local(&request).await?.0.jobs);
        }
        Ok(jobs)
    }

    /// Lets the work end, then stops what runs in this process. The service
    /// keeps its jobs.
    pub async fn shut_down(&self, limit: Duration) {
        self.work.close();
        let _ = timeout(limit, self.work.wait()).await;
        if let Some(engine) = self.local.get() {
            engine.shut_down(limit).await;
        }
    }
}

async fn talk(mut stream: Stream, request: &Request) -> Result<(Ready, Stream)> {
    let answer: std::io::Result<Answer> = async {
        send_json(&mut stream, request).await?;
        receive_json(&mut stream).await
    }
    .await;
    match answer {
        Ok(answer) => answer.map(|ready| (ready, stream)),
        Err(e) if e.kind() == ErrorKind::InvalidInput => Err(Error::usage(
            "a command of more than 64 MB: send it as a file, with `put`",
        )),
        Err(e) => Err(Error::lost(format!("the SSH service stopped: {e}"))),
    }
}
