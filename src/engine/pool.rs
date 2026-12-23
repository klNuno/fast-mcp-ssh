//! The SSH connections, shared by everything that goes to the same host.
//!
//! A login costs a hundred milliseconds and a process on the host. So one
//! connection carries all it can, and others open only when a burst has filled
//! it. A channel on an open connection costs a round trip: each call opens the
//! one of the next call, which then starts at once.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use futures_util::FutureExt;
use futures_util::future::BoxFuture;
use russh::client::Msg;
use russh::{Channel, Disconnect};
use tokio::sync::Notify;
use tokio::time::Instant;

use super::connect::{self, SshHandle};
use super::proto::HostStatus;
use crate::config::{ConfigFile, Host};
use crate::error::{Error, Result};
use crate::known_hosts::{KnownHosts, is_windows};
use crate::remote::{self, Os};

/// A connection that does not open a channel within this is dead: the machine
/// slept, or the network changed.
const OPEN_TIMEOUT: Duration = Duration::from_secs(5);
/// A command goes out on a channel opened ahead only if the host answered this
/// recently. Otherwise a new channel is asked for: that can fail without harm,
/// where a command lost on a dead connection may have run.
const TRUSTED: Duration = Duration::from_secs(30);
/// How long a call waits for a place when every connection is full.
const PLACE_TIMEOUT: Duration = Duration::from_secs(30);
/// Connections opened for a burst close after this long without work.
const EXTRA_IDLE: Duration = Duration::from_secs(120);
/// No new try for this long once a host refused one more connection.
const FULL_PAUSE: Duration = Duration::from_secs(60);
const REAP_EVERY: Duration = Duration::from_secs(20);

pub struct Pool {
    config: Arc<ConfigFile>,
    pins: Arc<KnownHosts>,
    hosts: Mutex<HashMap<String, Links>>,
    /// A place was freed, or a login ended.
    changed: Notify,
    logins: AtomicU64,
}

/// All the connections of one host.
struct Links {
    /// How they logged in. Once `hosts.toml` says otherwise they are of no
    /// use for new calls.
    host: Host,
    slots: Vec<Slot>,
    opening: usize,
    waiting: usize,
    /// Logins that ended, well or not.
    attempts: u64,
    failure: Option<(u64, Error)>,
    full_until: Option<Instant>,
    last_key: Option<PathBuf>,
}

struct Slot {
    link: Arc<Link>,
    used: usize,
    room: usize,
    idle_since: Instant,
    /// The channel of the next command.
    ahead: Option<Channel<Msg>>,
    /// It is being opened.
    asked_ahead: bool,
    /// When the host last answered, by the clock that goes on while this
    /// machine sleeps.
    heard: SystemTime,
}

/// One logged in connection. It closes when the pool and the last channel
/// have let go of it.
struct Link {
    handle: Option<SshHandle>,
    os: Os,
    login: String,
    signals: bool,
    via: Option<Lease>,
}

/// A place for one channel on a connection.
pub struct Lease {
    pool: Arc<Pool>,
    host: String,
    link: Arc<Link>,
}

pub enum Open<'a> {
    Session,
    Tcp(&'a str, u16),
}

impl Pool {
    /// Has to be called inside a runtime: it starts the task that closes idle
    /// connections.
    pub fn new(config: Arc<ConfigFile>, pins: Arc<KnownHosts>) -> Arc<Self> {
        let pool = Arc::new(Self {
            config,
            pins,
            hosts: Mutex::default(),
            changed: Notify::new(),
            logins: AtomicU64::new(0),
        });
        let weak = Arc::downgrade(&pool);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(REAP_EVERY).await;
                let Some(pool) = weak.upgrade() else { return };
                pool.reap();
            }
        });
        pool
    }

    pub fn logins(&self) -> u64 {
        self.logins.load(Ordering::Relaxed)
    }

    pub fn status(&self) -> Vec<HostStatus> {
        let mut all: Vec<_> = self
            .lock()
            .iter()
            .filter(|(_, links)| !links.slots.is_empty())
            .map(|(host, links)| HostStatus {
                host: host.clone(),
                connections: links.slots.len(),
                channels: links.slots.iter().map(|s| s.used).sum(),
            })
            .collect();
        all.sort_by(|a, b| a.host.cmp(&b.host));
        all
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<String, Links>> {
        self.hosts.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Opens a channel, logging in first when needed. Nothing has run on the
    /// host yet when this fails, so it tries again by itself.
    pub async fn open(
        self: &Arc<Self>,
        host: &str,
        what: Open<'_>,
    ) -> Result<(Channel<Msg>, Lease)> {
        let mut last = None;
        for _ in 0..4 {
            let lease = self.lease(host).await?;
            if matches!(what, Open::Session)
                && let Some(channel) = lease.take_ahead(false).await
            {
                lease.open_ahead();
                return Ok((channel, lease));
            }
            let handle = lease.handle();
            let opened = tokio::time::timeout(OPEN_TIMEOUT, async {
                match what {
                    Open::Session => handle.channel_open_session().await,
                    Open::Tcp(addr, port) => {
                        handle
                            .channel_open_direct_tcpip(addr, u32::from(port), "127.0.0.1", 0)
                            .await
                    }
                }
            })
            .await;
            match (opened, &what) {
                (Ok(Ok(channel)), _) => {
                    lease.heard();
                    if matches!(what, Open::Session) {
                        lease.open_ahead();
                    }
                    return Ok((channel, lease));
                }
                (Ok(Err(russh::Error::ChannelOpenFailure(why))), Open::Tcp(addr, port)) => {
                    return Err(Error::failed(format!(
                        "{host} cannot reach {addr}:{port} ({why:?})"
                    )));
                }
                (Ok(Err(russh::Error::ChannelOpenFailure(_))), Open::Session) => {
                    if let Some(channel) = lease.take_ahead(true).await {
                        return Ok((channel, lease));
                    }
                    if !lease.is_full() {
                        return Err(Error::connect(format!("{host} refuses to open a session")));
                    }
                }
                (Ok(Err(e)), _) => {
                    lease.retire(false);
                    last = Some(e.to_string());
                }
                (Err(_), _) => {
                    lease.retire(true);
                    last = Some("no answer".into());
                }
            }
        }
        Err(Error::connect(format!(
            "no channel to {host}: {}",
            last.unwrap_or_else(|| "it has too many sessions open".into())
        )))
    }

    async fn lease(self: &Arc<Self>, name: &str) -> Result<Lease> {
        let loaded = self.config.current()?;
        let defaults = &loaded.config.defaults;
        let room = defaults.max_channels_per_host.max(1);
        let most = defaults.max_connections_per_host.max(1);
        let Some(host) = loaded.config.hosts.get(name) else {
            return Err(Error::usage(format!("unknown host '{name}'")));
        };
        let deadline = Instant::now() + PLACE_TIMEOUT;
        let mut waiting: Option<Waiting> = None;
        loop {
            // Registered before looking, or a place freed in between would go
            // unnoticed.
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let alive;
            // Dropped once the lock is released: a connection that goes
            // through a jump host gives its place back there.
            let mut gone = Vec::new();
            {
                let mut hosts = self.lock();
                let links = hosts
                    .entry(name.to_string())
                    .or_insert_with(|| Links::new(host));
                if links.host != *host {
                    gone.append(&mut links.slots);
                    links.host = host.clone();
                    links.last_key = None;
                    links.full_until = None;
                }
                gone.extend(links.slots.extract_if(.., |s| s.link.handle().is_closed()));
                // The first that has room, so that the others can empty.
                if let Some(slot) = links.slots.iter_mut().find(|s| s.has_room()) {
                    slot.used += 1;
                    return Ok(Lease {
                        pool: Arc::clone(self),
                        host: name.to_string(),
                        link: Arc::clone(&slot.link),
                    });
                }
                alive = links.slots.len();
                let since = match &waiting {
                    Some(w) => w.since,
                    None => {
                        links.waiting += 1;
                        let since = links.attempts;
                        waiting = Some(Waiting {
                            pool: self,
                            host: name,
                            since,
                        });
                        since
                    }
                };
                // A host that is down fails everyone who was waiting for it,
                // once. A later call tries again.
                if alive == 0
                    && let Some((at, e)) = &links.failure
                    && *at > since
                {
                    return Err(e.clone());
                }
                let paused = links.full_until.is_some_and(|t| t > Instant::now());
                if links.opening * room < links.waiting
                    && alive + links.opening < most
                    && !(paused && alive > 0)
                {
                    links.opening += 1;
                    let pool = Arc::clone(self);
                    let name = name.to_string();
                    tokio::spawn(async move { pool.add(name, room).await });
                }
            }
            if alive == 0 {
                // A login always ends by itself.
                changed.await;
            } else if tokio::time::timeout_at(deadline, changed).await.is_err() {
                return Err(Error::connect(format!(
                    "the {alive} connections to {name} are full ({} commands or copies). \
                     Wait for some to end, or stop jobs",
                    alive * room
                )));
            }
        }
    }

    async fn add(self: Arc<Self>, name: String, room: usize) {
        let result = self.log_in(&name).await;
        {
            let mut hosts = self.lock();
            let Some(links) = hosts.get_mut(&name) else {
                return;
            };
            links.opening -= 1;
            links.attempts += 1;
            match result {
                Ok((link, key)) => {
                    links.failure = None;
                    links.last_key = key;
                    links.slots.push(Slot {
                        link: Arc::new(link),
                        used: 0,
                        room,
                        idle_since: Instant::now(),
                        ahead: None,
                        asked_ahead: false,
                        heard: SystemTime::now(),
                    });
                }
                Err(e) if links.slots.is_empty() => links.failure = Some((links.attempts, e)),
                Err(e) => {
                    tracing::warn!(host = %name, error = %e, "no further connection");
                    links.full_until = Some(Instant::now() + FULL_PAUSE);
                }
            }
        }
        self.changed.notify_waiters();
    }

    async fn log_in(self: &Arc<Self>, name: &str) -> Result<(Link, Option<PathBuf>)> {
        let loaded = self.config.current()?;
        let Some(host) = loaded.config.hosts.get(name) else {
            return Err(Error::usage(format!("unknown host '{name}'")));
        };
        let via = match &host.proxy_jump {
            Some(jump) => Some(self.lease_jump(jump).await?),
            None => None,
        };
        let last_key = self.lock().get(name).and_then(|l| l.last_key.clone());
        let started = Instant::now();
        let login = connect::login(
            &loaded.config.defaults,
            name,
            host,
            Arc::clone(&self.pins),
            via.as_ref().map(Lease::handle),
            last_key,
        )
        .await?;
        self.logins.fetch_add(1, Ordering::Relaxed);
        tracing::info!(host = %name, server = %login.server, ms = started.elapsed().as_millis() as u64, "connected");
        let link = Link {
            handle: Some(login.handle),
            os: if is_windows(&login.server) {
                Os::Windows
            } else {
                Os::Posix
            },
            signals: passes_signals(&login.server, &host.user),
            login: host.user.clone(),
            via,
        };
        Ok((link, login.key))
    }

    /// A login that needs a login: the box is what lets it refer to itself.
    fn lease_jump<'a>(self: &'a Arc<Self>, name: &'a str) -> BoxFuture<'a, Result<Lease>> {
        Box::pin(self.lease(name))
    }

    fn reap(&self) {
        let first_idle = self
            .config
            .current()
            .map_or(EXTRA_IDLE, |l| l.config.defaults.session_idle_timeout.0);
        let mut gone = Vec::new();
        for links in self.lock().values_mut() {
            let mut first = true;
            gone.extend(links.slots.extract_if(.., |slot| {
                let limit = if std::mem::take(&mut first) {
                    first_idle
                } else {
                    EXTRA_IDLE.min(first_idle)
                };
                slot.link.handle().is_closed()
                    || (slot.used == 0 && slot.idle_since.elapsed() >= limit)
            }));
        }
    }
}

impl Links {
    fn new(host: &Host) -> Self {
        Self {
            host: host.clone(),
            slots: Vec::new(),
            opening: 0,
            waiting: 0,
            attempts: 0,
            failure: None,
            full_until: None,
            last_key: None,
        }
    }

    fn slot(&mut self, link: &Arc<Link>) -> Option<&mut Slot> {
        self.slots.iter_mut().find(|s| Arc::ptr_eq(&s.link, link))
    }
}

impl Slot {
    /// The channel opened ahead is always one more that the host accepts.
    fn has_room(&self) -> bool {
        self.ahead.is_some() || self.used < self.room
    }
}

/// A call in the queue, for as long as it waits, cancelled or not.
struct Waiting<'a> {
    pool: &'a Pool,
    host: &'a str,
    /// Logins ended when it joined.
    since: u64,
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        if let Some(links) = self.pool.lock().get_mut(self.host) {
            links.waiting -= 1;
        }
    }
}

impl Link {
    fn handle(&self) -> &SshHandle {
        self.handle.as_ref().expect("taken by drop only")
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        let (handle, via) = (self.handle.take(), self.via.take());
        if let (Some(handle), Ok(runtime)) = (handle, tokio::runtime::Handle::try_current()) {
            runtime.spawn(async move {
                let bye = handle.disconnect(Disconnect::ByApplication, "", "");
                let _ = tokio::time::timeout(OPEN_TIMEOUT, bye).await;
                drop(via);
            });
        }
    }
}

/// Whether a host passes the signals of a client on to its commands. OpenSSH
/// does since 7.9, and since 9.8 when root logs in.
fn passes_signals(server: &str, login: &str) -> bool {
    let version = server.strip_prefix("OpenSSH_").unwrap_or_default();
    let mut numbers = version.split(|c: char| !c.is_ascii_digit());
    let mut number = || numbers.next().and_then(|n| n.parse::<u32>().ok());
    match (number(), number()) {
        (Some(major), minor) => {
            let since = if login == "root" { (9, 8) } else { (7, 9) };
            (major, minor.unwrap_or(0)) >= since
        }
        (None, _) => true,
    }
}

impl Lease {
    pub fn os(&self) -> Os {
        self.link.os
    }

    pub fn passes_signals(&self) -> bool {
        self.link.signals
    }

    /// Ends a process group with a command of its own, for want of signals.
    pub fn end_group(&self, group: u32, user: Option<&str>) -> impl Future<Output = ()> + use<> {
        let line = remote::end_group(group, user, self.login());
        let (pool, host) = (Arc::clone(&self.pool), self.host.clone());
        async move {
            if let Ok((mut channel, _lease)) = pool.open(&host, Open::Session).await
                && channel.exec(false, line).await.is_ok()
            {
                while channel.wait().await.is_some() {}
            }
        }
    }

    /// The user the connection logged in as.
    pub fn login(&self) -> &str {
        &self.link.login
    }

    fn handle(&self) -> &SshHandle {
        self.link.handle()
    }

    /// The host answered on this connection.
    fn heard(&self) {
        if let Some(links) = self.pool.lock().get_mut(&self.host)
            && let Some(slot) = links.slot(&self.link)
        {
            slot.heard = SystemTime::now();
        }
    }

    /// The channel opened ahead, if there is one. `alive` when the host has
    /// just answered.
    async fn take_ahead(&self, alive: bool) -> Option<Channel<Msg>> {
        let mut channel = {
            let mut hosts = self.pool.lock();
            let slot = hosts.get_mut(&self.host)?.slot(&self.link)?;
            let recent = slot.heard.elapsed().is_ok_and(|t| t < TRUSTED);
            if !(alive || recent) {
                return None;
            }
            slot.ahead.take()?
        };
        // Nothing comes on a channel that runs nothing, except its end.
        if channel.wait().now_or_never().is_some() {
            let _ = channel.close().await;
            return None;
        }
        Some(channel)
    }

    /// Opens the channel of the next command while this one runs.
    fn open_ahead(&self) {
        {
            let mut hosts = self.pool.lock();
            let slot = hosts.get_mut(&self.host).and_then(|l| l.slot(&self.link));
            let Some(slot) = slot else { return };
            if slot.ahead.is_some() || slot.asked_ahead || slot.used >= slot.room {
                return;
            }
            slot.asked_ahead = true;
        }
        let (pool, host, link) = (
            Arc::clone(&self.pool),
            self.host.clone(),
            Arc::clone(&self.link),
        );
        tokio::spawn(async move {
            let asked = link.handle().channel_open_session();
            let opened = tokio::time::timeout(OPEN_TIMEOUT, asked).await;
            if let Some(links) = pool.lock().get_mut(&host)
                && let Some(slot) = links.slot(&link)
            {
                slot.asked_ahead = false;
                match opened {
                    Ok(Ok(channel)) => {
                        slot.heard = SystemTime::now();
                        slot.ahead = Some(channel);
                    }
                    // Those in use are all it accepts.
                    Ok(Err(russh::Error::ChannelOpenFailure(_))) => {
                        slot.room = slot.used.max(1);
                    }
                    _ => {}
                }
            }
            pool.changed.notify_waiters();
        });
    }

    /// The host refused one more session here: takes note of how many it
    /// accepts. False when this was the only one, and so not a matter of
    /// number.
    fn is_full(&self) -> bool {
        let mut hosts = self.pool.lock();
        match hosts.get_mut(&self.host).and_then(|l| l.slot(&self.link)) {
            Some(slot) if slot.used > 1 || slot.asked_ahead => {
                slot.room = (slot.used - 1).max(1);
                true
            }
            Some(_) => false,
            None => true,
        }
    }

    /// Nothing new goes to this connection, or to any one of the host: they
    /// share the network that let this one down. What they carry goes on.
    fn retire(&self, all: bool) {
        let mut gone = Vec::new();
        if let Some(links) = self.pool.lock().get_mut(&self.host) {
            let slots = &mut links.slots;
            gone.extend(slots.extract_if(.., |s| all || Arc::ptr_eq(&s.link, &self.link)));
        }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        {
            let mut hosts = self.pool.lock();
            if let Some(slot) = hosts.get_mut(&self.host).and_then(|l| l.slot(&self.link)) {
                slot.used -= 1;
                slot.idle_since = Instant::now();
            }
        }
        self.pool.changed.notify_waiters();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_servers_do_not_pass_signals_on() {
        for (server, root, others) in [
            ("OpenSSH_10.0p2", true, true),
            ("OpenSSH_9.8", true, true),
            ("OpenSSH_9.6p1", false, true),
            ("OpenSSH_7.9p1", false, true),
            ("OpenSSH_7.4", false, false),
            ("OpenSSH_for_Windows_9.5", true, true),
            ("dropbear_2024.86", true, true),
            ("", true, true),
        ] {
            assert_eq!(passes_signals(server, "root"), root, "{server}");
            assert_eq!(passes_signals(server, "bob"), others, "{server}");
        }
    }
}
