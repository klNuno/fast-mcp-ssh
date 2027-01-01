//! What holds the connections and the running commands.
//!
//! It serves [`proto`] streams, and does not care where they come from: a
//! pipe in memory when it lives in the MCP process, a socket when it is the
//! shared service (`fast-mcp-ssh hub`).

mod connect;
mod job;
mod pool;
pub mod proto;

use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use russh::client::Msg;
use russh::{Channel, ChannelMsg};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use self::job::{Job, Left, Sink};
use self::pool::{Lease, Open, Pool};
use self::proto::{Answer, Exec, Io, JobInfo, Ready, Request, send_json};
use crate::config::ConfigFile;
use crate::error::{Error, Result};
use crate::known_hosts::KnownHosts;
use crate::remote::{self, Command, Os};

/// Jobs remembered, running or not, and the output they may hold in all.
const MAX_JOBS: usize = 200;
const MAX_HELD: usize = 32 * 1024 * 1024;
/// A job nobody asked about for this long is forgotten, and stopped if it
/// still runs.
const FORGET_AFTER: Duration = Duration::from_secs(24 * 3600);
/// How long a job can be asked for again once its end was given.
const TOLD_FOR: Duration = Duration::from_secs(600);
/// Size of the reads between a client and a channel.
const BUFFER: usize = 256 * 1024;
/// How long an SFTP server has to end once its client has left.
const SFTP_GRACE: Duration = Duration::from_secs(2);
/// A client of an SFTP server always reads, unless it is suspended. It would
/// keep its place on the connection, and the server on the host, for ever.
const SFTP_STALL: Duration = Duration::from_secs(20);

pub struct Engine {
    config: Arc<ConfigFile>,
    pool: Arc<Pool>,
    /// The jobs a client wants to find again, oldest first.
    jobs: Mutex<Vec<Arc<Job>>>,
    /// Every command that runs or is being stopped.
    running: TaskTracker,
    stop: CancellationToken,
    started: Instant,
}

impl Engine {
    /// Has to be called inside a runtime.
    pub fn new(config: Arc<ConfigFile>) -> Arc<Self> {
        Arc::new(Self {
            pool: Pool::new(Arc::clone(&config), Arc::new(KnownHosts::default())),
            config,
            jobs: Mutex::default(),
            running: TaskTracker::new(),
            stop: CancellationToken::new(),
            started: Instant::now(),
        })
    }

    /// Serves one stream until its end.
    pub async fn serve(self: Arc<Self>, mut stream: impl Io) -> io::Result<()> {
        match proto::receive_json(&mut stream).await? {
            Request::Exec(exec) => self.exec(exec, stream).await,
            Request::Attach { job, from } => self.attach(&job, from, stream).await,
            Request::Jobs { owner } => {
                let ready = Ready {
                    jobs: self.list(owner.as_deref()),
                    ..Default::default()
                };
                send_json(&mut stream, &Answer::Ok(ready)).await
            }
            Request::Sftp { host, user } => {
                let opening = self.sftp(&host, user.as_deref());
                match announce(opening, &mut stream).await? {
                    Some((channel, lease)) => join_sftp(stream, channel, lease).await,
                    None => Ok(()),
                }
            }
            Request::Tcp { host, addr, port } => {
                let opening = self.pool.open(&host, Open::Tcp(&addr, port));
                if let Some((channel, _lease)) = announce(opening, &mut stream).await? {
                    let mut there = channel.into_stream();
                    let (a, b) = (&mut stream, &mut there);
                    tokio::io::copy_bidirectional_with_sizes(a, b, BUFFER, BUFFER).await?;
                }
                Ok(())
            }
            Request::Status => {
                let ready = Ready {
                    jobs: self.list(None),
                    hosts: self.pool.status(),
                    uptime_s: self.started.elapsed().as_secs(),
                    logins: self.pool.logins(),
                    ..Default::default()
                };
                send_json(&mut stream, &Answer::Ok(ready)).await
            }
        }
    }

    /// Stops every command and waits a little for them to end.
    pub async fn shut_down(&self, limit: Duration) {
        self.stop.cancel();
        self.running.close();
        let _ = tokio::time::timeout(limit, self.running.wait()).await;
    }

    fn jobs(&self) -> MutexGuard<'_, Vec<Arc<Job>>> {
        self.jobs.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The jobs started from a folder, or all of them, without those whose end
    /// was given.
    fn list(&self, owner: Option<&str>) -> Vec<JobInfo> {
        self.jobs()
            .iter()
            .filter(|job| owner.is_none_or(|o| o == job.request.owner) && !job.is_told())
            .map(|job| job.info())
            .collect()
    }

    fn new_id(&self) -> String {
        loop {
            let id = random_id();
            if !self.jobs().iter().any(|job| job.id == id) {
                return id;
            }
        }
    }

    async fn exec(&self, request: Exec, mut stream: impl Io) -> io::Result<()> {
        let what = if request.raw {
            Open::Flow
        } else {
            Open::Session
        };
        let opened = tokio::select! {
            biased;
            opened = self.pool.open(&request.host, what) => opened,
            // The caller left while the host was being reached: run nothing.
            _ = stream.read_u8() => return Ok(()),
        };
        let started = match opened {
            Ok((channel, lease)) => self.start(request, channel, lease).await,
            Err(e) => Err(e),
        };
        let started = match started {
            Ok(started) => started,
            Err(e) => return send_json(&mut stream, &Answer::Err(e)).await,
        };
        let Started {
            job,
            os,
            stdin,
            raw,
        } = started;
        let ready = Ready {
            os,
            job: job.id.clone(),
            ..Default::default()
        };
        let left = match (send_json(&mut stream, &Answer::Ok(ready)).await, raw) {
            (Err(_), _) => Left::Gone,
            (Ok(()), Some(output)) => job.follow_raw(output, stream, stdin).await,
            (Ok(()), None) => job.follow(0, stream, Some(stdin)).await,
        };
        match left {
            Left::Detached => self.keep(job),
            // Left alone when only a process it started is still there: that
            // one was meant to stay.
            Left::Gone if !job.has_exited() => job.stop(),
            Left::Gone | Left::Done => {}
        }
        Ok(())
    }

    async fn start(&self, request: Exec, channel: Channel<Msg>, lease: Lease) -> Result<Started> {
        let os = lease.os();
        let command = Command {
            cmd: &request.cmd,
            cwd: request.cwd.as_deref(),
            user: request.user.as_deref(),
            shell: request.shell.as_deref(),
        };
        let sent = match command.build(os, lease.login(), lease.passes_signals()) {
            Ok(sent) => sent,
            Err(e) => {
                pool::close(channel).await;
                return Err(e);
            }
        };
        channel
            .exec(true, sent.line)
            .await
            .map_err(|e| Error::connect(format!("{}: {e}", request.host)))?;
        let (read, write) = channel.split();
        let write = Arc::new(write);
        let (more, raw) = (request.stdin, request.raw);
        let keep = self
            .config
            .current()
            .map_or(0, |l| l.config.defaults.max_capture_bytes);
        let job = Job::new(self.new_id(), request, os, keep, &self.stop);
        let stdin = job::feed(&job, &write, sent.script, more);
        let (sink, raw) = if raw {
            let (sink, output) = mpsc::channel(16);
            (Sink::Client(sink), Some(output))
        } else {
            (Sink::Log, None)
        };
        let of = Arc::clone(&job);
        self.running
            .spawn(job::run(of, read, write, sink, lease, sent.tells_group));
        Ok(Started {
            job,
            os,
            stdin,
            raw,
        })
    }

    async fn attach(self: Arc<Self>, id: &str, from: u64, mut stream: impl Io) -> io::Result<()> {
        let found = self.jobs().iter().find(|j| j.id == id).cloned();
        let Some(job) = found else {
            let e = Error::usage(format!(
                "no job '{id}': its end was given a while ago, or what ran it has stopped"
            ));
            return send_json(&mut stream, &Answer::Err(e)).await;
        };
        let ready = Ready {
            job: job.id.clone(),
            jobs: vec![job.info()],
            ..Default::default()
        };
        send_json(&mut stream, &Answer::Ok(ready)).await?;
        if job.follow(from, stream, None).await == Left::Done && job.is_over() && job.tell() {
            // Whoever asked may have left before it could use the answer.
            let engine = Arc::downgrade(&self);
            tokio::spawn(async move {
                tokio::time::sleep(TOLD_FOR).await;
                if let Some(engine) = engine.upgrade() {
                    engine.jobs().retain(|j| !Arc::ptr_eq(j, &job));
                }
            });
        }
        Ok(())
    }

    fn keep(&self, job: Arc<Job>) {
        let mut jobs = self.jobs();
        if jobs.iter().any(|j| Arc::ptr_eq(j, &job)) {
            return;
        }
        jobs.push(job);
        let mut held = 0;
        let mut count = 0;
        // From the newest: what no longer fits is the oldest.
        for i in (0..jobs.len()).rev() {
            let (bytes, unseen) = jobs[i].weight();
            held += bytes;
            count += 1;
            let old = unseen > FORGET_AFTER;
            let surplus = (count > MAX_JOBS || held > MAX_HELD) && jobs[i].is_over();
            if old || surplus {
                jobs[i].stop();
                jobs.remove(i);
                held -= bytes;
                count -= 1;
            }
        }
    }

    /// Does not wait for the host to say that it has an SFTP server: that
    /// would cost a round trip, and [`join_sftp`] sees when it has none.
    async fn sftp(&self, host: &str, user: Option<&str>) -> Result<(Channel<Msg>, Lease)> {
        let (channel, lease) = self.pool.open(host, Open::Session).await?;
        let asked = match user.filter(|u| *u != lease.login()) {
            None => channel.request_subsystem(true, "sftp").await,
            Some(user) if lease.os() == Os::Windows => {
                pool::close(channel).await;
                return Err(Error::usage(format!(
                    "{host} runs Windows, where files cannot be copied as '{user}': \
                     leave `{user}@` out"
                )));
            }
            Some(user) => {
                channel
                    .exec(true, remote::sftp_as(user, lease.login()))
                    .await
            }
        };
        asked.map_err(|e| Error::connect(format!("{host}: {e}")))?;
        Ok((channel, lease))
    }
}

/// Waits for a channel as long as the client does, and tells it the outcome.
async fn announce(
    opening: impl Future<Output = Result<(Channel<Msg>, Lease)>>,
    stream: &mut impl Io,
) -> io::Result<Option<(Channel<Msg>, Lease)>> {
    let opened = tokio::select! {
        biased;
        opened = opening => opened,
        _ = stream.read_u8() => return Ok(None),
    };
    let (answer, opened) = match opened {
        Ok((channel, lease)) => {
            let ready = Ready {
                os: lease.os(),
                ..Default::default()
            };
            (Answer::Ok(ready), Some((channel, lease)))
        }
        Err(e) => (Answer::Err(e), None),
    };
    send_json(stream, &answer).await?;
    Ok(opened)
}

/// Joins a client and the SFTP server of a host, until one of them leaves. On
/// a host without such a server the stream ends at once.
async fn join_sftp(stream: impl Io, channel: Channel<Msg>, mut lease: Lease) -> io::Result<()> {
    let (mut from_host, to_host) = channel.split();
    let (from_client, mut to_client) = tokio::io::split(stream);
    let up = async {
        let mut from_client = BufReader::with_capacity(BUFFER, from_client);
        let mut to_host = to_host.make_writer();
        tokio::io::copy_buf(&mut from_client, &mut to_host).await?;
        to_host.shutdown().await
    };
    let down = async {
        while let Some(message) = from_host.wait().await {
            match message {
                ChannelMsg::Data { data } => {
                    // russh gives all that waited as one piece.
                    for piece in data.chunks(job::PIECE) {
                        let sending = to_client.write_all(piece);
                        tokio::time::timeout(SFTP_STALL, sending).await??;
                    }
                }
                ChannelMsg::Failure | ChannelMsg::Eof | ChannelMsg::Close => break,
                _ => {}
            }
        }
        to_client.shutdown().await
    };
    let done = {
        tokio::pin!(down);
        tokio::select! {
            done = &mut down => done,
            sent = up => {
                lease.ends();
                let _ = tokio::time::timeout(SFTP_GRACE, down).await;
                sent
            }
        }
    };
    // The place is free once the host has closed its side too.
    let _ = to_host.close().await;
    let closed = async { while from_host.wait().await.is_some() {} };
    let _ = tokio::time::timeout(SFTP_GRACE, closed).await;
    done
}

struct Started {
    job: Arc<Job>,
    os: Os,
    stdin: job::Stdin,
    /// Set when the client wants the output untouched.
    raw: Option<mpsc::Receiver<proto::Event>>,
}

/// Four letters or digits, none that looks like another.
fn random_id() -> String {
    const LETTERS: &[u8; 32] = b"abcdefghijkmnpqrstuvwxyz23456789";
    let mut random = [0u8; 4];
    if getrandom::fill(&mut random).is_err() {
        let clock = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        random = clock.map_or(0, |d| d.subsec_nanos()).to_le_bytes();
    }
    random
        .iter()
        .map(|b| char::from(LETTERS[usize::from(b % 32)]))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_short_and_differ() {
        let ids: std::collections::HashSet<_> = (0..50).map(|_| random_id()).collect();
        assert!(ids.len() > 45);
        assert!(ids.iter().all(|id| id.len() == 4));
    }
}
