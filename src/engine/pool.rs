//! The SSH connections, shared by everything that goes to the same host.
//!
//! A login costs a hundred milliseconds and a process on the host. So one
//! connection carries all it can, and others open only when a burst has filled
//! it. A channel on an open connection costs a round trip: each call opens the
//! one of the next call, which then starts at once.

use std::collections::HashMap;
use std::path::PathBuf;
use std::pin::pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use futures_util::FutureExt;
use futures_util::future::BoxFuture;
use russh::client::Msg;
use russh::{Channel, Disconnect};
use tokio::sync::{Notify, oneshot};
use tokio::time::Instant;
use tokio::time::error::Elapsed;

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
    /// Calls that wait for a place, by [`Load`].
    waiting: [usize; 3],
    /// Logins that ended, well or not.
    attempts: u64,
    failure: Option<(u64, Error)>,
    full_until: Option<Instant>,
    last_key: Option<PathBuf>,
}

struct Slot {
    link: Arc<Link>,
    used: usize,
    /// Those among them that are ports. A host counts its sessions only, and
    /// so does `room`.
    ports: usize,
    room: usize,
    idle_since: Instant,
    /// The channel of the next command.
    ahead: Option<Channel<Msg>>,
    /// It is being opened.
    asked_ahead: bool,
    /// What it carries, and how many of them have not ended.
    load: Load,
    busy: usize,
    /// When the host last answered, by the clock that goes on while this
    /// machine sleeps.
    heard: SystemTime,
    /// Sessions that ended here.
    ended: u64,
    /// Those the host has let go of for sure: it answered since.
    settled: u64,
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
    /// It holds a session.
    open: bool,
    /// Counted in [`Slot::busy`].
    busy: bool,
    /// Counted in [`Slot::ports`].
    port: bool,
}

pub enum Open<'a> {
    /// A session that is read as fast as it comes.
    Session,
    /// One whose client reads at its own pace.
    Flow,
    /// A port that the host can reach.
    Tcp(&'a str, u16),
}

/// What a channel does to its connection: one that is not read while its input
/// goes on can hold up all the others. Window messages fill its queue, and russh
/// then stops reading for them too.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Load {
    /// Never does: these share.
    Calls,
    /// Can do it to its like, at worst.
    Tcp,
    /// Can do it for long: alone, unless the host takes no more connections.
    Flow,
}

type Opened = std::result::Result<std::result::Result<Channel<Msg>, russh::Error>, Elapsed>;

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
        let mut refused = false;
        let load = match what {
            Open::Session => Load::Calls,
            Open::Flow => Load::Flow,
            Open::Tcp(..) => Load::Tcp,
        };
        let tcp = load == Load::Tcp;
        for _ in 0..4 {
            let mut lease = self.lease(host, load).await?;
            if !tcp && let Some(channel) = lease.take_ahead(false).await {
                lease.open_ahead();
                return Ok((channel, lease));
            }
            let (mut lease, ended, opened) = lease.ask(&what).await?;
            match (opened, &what) {
                (Ok(Ok(channel)), _) => {
                    lease.heard();
                    if !tcp {
                        lease.open_ahead();
                    }
                    return Ok((channel, lease));
                }
                (Ok(Err(russh::Error::ChannelOpenFailure(why))), Open::Tcp(addr, port)) => {
                    return Err(Error::failed(format!(
                        "{host} cannot reach {addr}:{port} ({why:?})"
                    )));
                }
                (Ok(Err(russh::Error::ChannelOpenFailure(_))), _) => {
                    if let Some(channel) = lease.take_ahead(true).await {
                        return Ok((channel, lease));
                    }
                    if !lease.is_full(ended) {
                        if refused {
                            let e = format!("{host} refuses to open a session");
                            return Err(Error::connect(e));
                        }
                        // Some accept one per connection, ever.
                        refused = true;
                        lease.retire(false);
                    }
                }
                (Ok(Err(e)), _) => {
                    lease.retire(false);
                    last = Some(e.to_string());
                }
                // The port may be the one that does not answer.
                (Err(_), Open::Tcp(addr, port)) if lease.answers().await => {
                    return Err(Error::failed(format!(
                        "{host} cannot reach {addr}:{port} (no answer)"
                    )));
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

    async fn lease(self: &Arc<Self>, name: &str, load: Load) -> Result<Lease> {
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
                alive = links.slots.len();
                let paused = alive > 0 && links.full_until.is_some_and(|t| t > Instant::now());
                let no_more = paused || alive + links.opening >= most;
                // The first that has room, so that the others can empty.
                let slots = &links.slots;
                let open = slots.iter().enumerate().filter(|(_, s)| s.has_room(load));
                let found = match open.clone().find(|(_, s)| s.suits(load, room)) {
                    // Those that are being opened may suit.
                    None if no_more && links.opening == 0 => {
                        open.min_by_key(|(_, s)| (s.load != load, s.busy))
                    }
                    found => found,
                };
                if let Some(slot) = found.map(|(i, _)| i).map(|i| &mut links.slots[i]) {
                    if slot.busy == 0 {
                        slot.load = load;
                    }
                    let port = load == Load::Tcp;
                    slot.used += 1;
                    slot.ports += usize::from(port);
                    slot.busy += 1;
                    return Ok(Lease {
                        pool: Arc::clone(self),
                        host: name.to_string(),
                        link: Arc::clone(&slot.link),
                        open: false,
                        busy: true,
                        port,
                    });
                }
                let since = match &waiting {
                    Some(w) => w.since,
                    None => {
                        links.waiting[load as usize] += 1;
                        let since = links.attempts;
                        waiting = Some(Waiting {
                            pool: self,
                            host: name,
                            load,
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
                if links.opening < links.wanted(room) && !no_more {
                    links.opening += 1;
                    let pool = Arc::clone(self);
                    let name = name.to_string();
                    tokio::spawn(async move { pool.add(name, room, load).await });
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

    async fn add(self: Arc<Self>, name: String, room: usize, load: Load) {
        let host = self.config.current().ok();
        let host = host.and_then(|l| l.config.hosts.get(&name).cloned());
        let result = match &host {
            Some(host) => self.log_in(&name, host).await,
            None => Err(Error::usage(format!("unknown host '{name}'"))),
        };
        {
            let mut hosts = self.lock();
            let Some(links) = hosts.get_mut(&name) else {
                return;
            };
            links.opening -= 1;
            links.attempts += 1;
            match result {
                // Its settings have changed meanwhile.
                Ok(_) if host.is_none_or(|h| h != links.host) => {}
                Ok((link, key)) => {
                    links.failure = None;
                    links.last_key = key;
                    links.slots.push(Slot {
                        link: Arc::new(link),
                        used: 0,
                        ports: 0,
                        room,
                        idle_since: Instant::now(),
                        ahead: None,
                        asked_ahead: false,
                        load,
                        busy: 0,
                        heard: SystemTime::now(),
                        ended: 0,
                        settled: 0,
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

    fn slot<T>(&self, host: &str, link: &Arc<Link>, f: impl FnOnce(&mut Slot) -> T) -> Option<T> {
        self.lock().get_mut(host)?.slot(link).map(f)
    }

    /// Asks for one more session on a connection. One that has just ended
    /// still counts until the host's next turn: refused right behind it, this
    /// asks again. Tells how many had ended by then too.
    async fn session(
        &self,
        host: &str,
        link: &Arc<Link>,
    ) -> (u64, std::result::Result<Channel<Msg>, russh::Error>) {
        loop {
            let before = self.slot(host, link, |s| (s.ended, s.settled));
            let (ended, settled) = before.unwrap_or_default();
            let opened = link.handle().channel_open_session().await;
            self.slot(host, link, |s| s.settled = s.settled.max(ended));
            let refused = matches!(opened, Err(russh::Error::ChannelOpenFailure(_)));
            if !refused || settled == ended {
                return (ended, opened);
            }
        }
    }

    async fn log_in(self: &Arc<Self>, name: &str, host: &Host) -> Result<(Link, Option<PathBuf>)> {
        let loaded = self.config.current()?;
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
    /// One connection for each, since what goes further may be a flow.
    fn lease_jump<'a>(self: &'a Arc<Self>, name: &'a str) -> BoxFuture<'a, Result<Lease>> {
        Box::pin(self.lease(name, Load::Flow))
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
            waiting: [0; 3],
            attempts: 0,
            failure: None,
            full_until: None,
            last_key: None,
        }
    }

    fn slot(&mut self, link: &Arc<Link>) -> Option<&mut Slot> {
        self.slots.iter_mut().find(|s| Arc::ptr_eq(&s.link, link))
    }

    /// Connections that the calls in the queue would fill.
    fn wanted(&self, room: usize) -> usize {
        let [calls, tcp, flows] = self.waiting;
        calls.div_ceil(room) + tcp.div_ceil(room) + flows
    }
}

impl Slot {
    fn sessions(&self) -> usize {
        self.used - self.ports
    }

    /// The channel opened ahead is always one more that the host accepts.
    fn has_room(&self, load: Load) -> bool {
        load == Load::Tcp || self.ahead.is_some() || self.sessions() < self.room
    }

    /// Whether it is free, or carries the like. Only `together` ports share
    /// one: whoever does not read holds up no more than those.
    fn suits(&self, load: Load, together: usize) -> bool {
        let shares = match load {
            Load::Calls => true,
            Load::Tcp => self.busy < together,
            Load::Flow => false,
        };
        self.busy == 0 || (self.load == load && shares)
    }

    /// The sessions of now, and those that ended after the first `ended` ones.
    fn sessions_since(&self, ended: u64) -> usize {
        self.sessions() + (self.ended - ended) as usize
    }
}

/// A call in the queue, for as long as it waits, cancelled or not.
struct Waiting<'a> {
    pool: &'a Pool,
    host: &'a str,
    load: Load,
    /// Logins ended when it joined.
    since: u64,
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        if let Some(links) = self.pool.lock().get_mut(self.host) {
            links.waiting[self.load as usize] -= 1;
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

    /// Asks the host for a channel. It opens one even for a caller that has
    /// left meanwhile, and then somebody has to close it.
    async fn ask(mut self, what: &Open<'_>) -> Result<(Self, u64, Opened)> {
        let to = match *what {
            Open::Session | Open::Flow => None,
            Open::Tcp(addr, port) => Some((addr.to_string(), u32::from(port))),
        };
        let (tell, told) = oneshot::channel();
        tokio::spawn(async move {
            let session = to.is_none();
            let (pool, link) = (Arc::clone(&self.pool), Arc::clone(&self.link));
            let host = self.host.clone();
            let mut opening = pin!(async {
                match to {
                    None => pool.session(&host, &link).await,
                    Some((addr, port)) => {
                        let from = "127.0.0.1";
                        let handle = link.handle();
                        let opened = handle.channel_open_direct_tcpip(addr, port, from, 0);
                        (0, opened.await)
                    }
                }
            });
            let (ended, opened) = match tokio::time::timeout(OPEN_TIMEOUT, &mut opening).await {
                Ok((ended, opened)) => (ended, Ok(opened)),
                Err(e) => (0, Err(e)),
            };
            let late = opened.is_err();
            self.open = session && matches!(opened, Ok(Ok(_)));
            if let Err((_lease, _, Ok(Ok(channel)))) = tell.send((self, ended, opened)) {
                close(channel).await;
            }
            // A port may answer after all.
            if late
                && !session
                && let (_, Ok(channel)) = opening.await
            {
                close(channel).await;
            }
        });
        told.await
            .map_err(|_| Error::connect("the connections are being closed"))
    }

    /// All was read, and only the host still has to close: this holds nobody
    /// up any more.
    pub fn ends(&mut self) {
        if std::mem::take(&mut self.busy) {
            self.pool.slot(&self.host, &self.link, |s| s.busy -= 1);
            self.pool.changed.notify_waiters();
        }
    }

    /// Asks the host whether it is there.
    async fn answers(&self) -> bool {
        let ping = self.handle().send_ping();
        let answered = tokio::time::timeout(OPEN_TIMEOUT, ping).await.is_ok();
        answered && !self.handle().is_closed()
    }

    /// The host answered on this connection.
    fn heard(&self) {
        let now = SystemTime::now();
        self.pool.slot(&self.host, &self.link, |s| s.heard = now);
    }

    /// The channel opened ahead, if there is one. `alive` when the host has
    /// just answered.
    async fn take_ahead(&mut self, alive: bool) -> Option<Channel<Msg>> {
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
        self.open = true;
        Some(channel)
    }

    /// Opens the channel of the next command while this one runs.
    fn open_ahead(&self) {
        {
            let mut hosts = self.pool.lock();
            let slot = hosts.get_mut(&self.host).and_then(|l| l.slot(&self.link));
            let Some(slot) = slot else { return };
            if slot.ahead.is_some() || slot.asked_ahead || slot.sessions() >= slot.room {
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
            // It ends with the connection, if nothing else.
            let (ended, opened) = pool.session(&host, &link).await;
            pool.slot(&host, &link, |slot| {
                slot.asked_ahead = false;
                match opened {
                    Ok(channel) => {
                        slot.heard = SystemTime::now();
                        slot.ahead = Some(channel);
                    }
                    Err(russh::Error::ChannelOpenFailure(_)) => {
                        slot.room = slot.sessions_since(ended).max(1);
                    }
                    Err(_) => {}
                }
            });
            pool.changed.notify_waiters();
        });
    }

    /// The host refused one more session here, asked for when `ended` had
    /// ended: takes note of how many it accepts. False when this was the only
    /// one, and so not a matter of number.
    fn is_full(&self, ended: u64) -> bool {
        let full = self.pool.slot(&self.host, &self.link, |slot| {
            let others = slot.sessions_since(ended) - 1;
            if others > 0 || slot.asked_ahead {
                slot.room = others.max(1);
                return true;
            }
            false
        });
        full.unwrap_or(true)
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
        self.pool.slot(&self.host, &self.link, |slot| {
            slot.used -= 1;
            slot.ports -= usize::from(self.port);
            slot.busy -= usize::from(self.busy);
            slot.ended += u64::from(self.open);
            slot.idle_since = Instant::now();
        });
        self.pool.changed.notify_waiters();
    }
}

/// Closes a channel on which nothing runs. Its place is free once the host
/// has closed its side too.
pub async fn close(mut channel: Channel<Msg>) {
    let _ = channel.close().await;
    let closed = async { while channel.wait().await.is_some() {} };
    let _ = tokio::time::timeout(OPEN_TIMEOUT, closed).await;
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
