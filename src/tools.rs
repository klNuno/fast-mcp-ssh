//! What an agent can call, and what it gets back.

use std::collections::{BTreeMap, HashMap};
use std::pin::pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use rmcp::model::{JsonObject, MetaObject, Tool, ToolAnnotations};
use serde::de::Error as _;
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};
use tokio_util::task::AbortOnDropHandle;

use crate::audit::{Entry, Record};
use crate::client::Client;
use crate::config::{ConfigFile, Loaded, Target};
use crate::engine::proto::{self, Exit};
use crate::error::{Error, Result};
use crate::exec::{self, Part, Seen, Status, Wait};
use crate::files::{self, Remote, Shown, Side};
use crate::gate::{Gate, Question};
use crate::known_hosts::KnownHosts;
use crate::output::duration;
use crate::{forward, remote};

/// How long a call waits for a command when it does not say.
const WAIT: Duration = Duration::from_secs(120);
/// The same for a client that does not follow progress: most of them give up
/// on a call after a minute.
const SHORT_WAIT: Duration = Duration::from_secs(50);
const MAX_WAIT: f64 = 86_400.0;
/// What a command started in the background has to fail at once and be told.
const BACKGROUND_WAIT: Duration = Duration::from_secs(1);
/// The files that `put` has sent and those that `get` brings back go through
/// one SFTP session if the command ends within this. It takes a process on the
/// host, which is not worth keeping for longer.
const KEEP_SFTP: Duration = Duration::from_secs(10);
/// Hosts named in the description of the tools.
const MAX_NAMED: usize = 80;

/// Arguments of `exec`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ExecCall {
    host: Option<String>,
    #[serde(alias = "command")]
    cmd: Option<String>,
    cwd: Option<String>,
    #[serde(deserialize_with = "pairs")]
    put: Vec<(String, String)>,
    #[serde(deserialize_with = "pairs")]
    get: Vec<(String, String)>,
    stdin: Option<String>,
    shell: Option<String>,
    #[serde(deserialize_with = "seconds")]
    timeout: Option<Duration>,
    background: bool,
}

/// Arguments of `job`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct JobCall {
    id: Option<String>,
    #[serde(deserialize_with = "seconds")]
    timeout: Option<Duration>,
    from: Option<u64>,
    kill: bool,
}

/// Arguments of `forward`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ForwardCall {
    host: Option<String>,
    #[serde(deserialize_with = "text")]
    to: String,
    local_port: u16,
}

/// A path and where it goes. Also takes what models write when they mean it:
/// a list of paths, one path, or the object as a string.
fn pairs<'de, D: Deserializer<'de>>(from: D) -> Result<Vec<(String, String)>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Given {
        Pairs(BTreeMap<String, String>),
        List(Vec<String>),
        One(String),
    }
    let given = Given::deserialize(from).map_err(|_| {
        D::Error::custom("`put` and `get` are objects, {\"path from\": \"path to\"}")
    })?;
    Ok(match given {
        Given::Pairs(pairs) => pairs.into_iter().collect(),
        Given::List(paths) => paths.into_iter().map(|p| (p, String::new())).collect(),
        Given::One(path) => match serde_json::from_str::<BTreeMap<String, String>>(&path) {
            Ok(pairs) => pairs.into_iter().collect(),
            Err(_) => vec![(path, String::new())],
        },
    })
}

fn seconds<'de, D: Deserializer<'de>>(from: D) -> Result<Option<Duration>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Given {
        Number(f64),
        Text(String),
    }
    let number = match Given::deserialize(from) {
        Ok(Given::Number(n)) => Some(n),
        Ok(Given::Text(t)) => t.trim().trim_end_matches('s').parse().ok(),
        Err(_) => None,
    };
    match number {
        Some(n) if n >= 0.0 => Ok(Some(Duration::from_secs_f64(n.min(MAX_WAIT)))),
        _ => Err(D::Error::custom("`timeout` is a number of seconds")),
    }
}

fn text<'de, D: Deserializer<'de>>(from: D) -> Result<String, D::Error> {
    match Value::deserialize(from)? {
        Value::String(text) => Ok(text),
        other => Ok(other.to_string()),
    }
}

/// Reads the arguments of a call. The message names what is accepted.
pub fn read<T: for<'de> Deserialize<'de>>(tool: &str, mut args: JsonObject) -> Result<T> {
    args.retain(|_, value| !value.is_null());
    serde_json::from_value(Value::Object(args)).map_err(|e| Error::usage(format!("{tool}: {e}")))
}

/// An answer: text, then images.
#[derive(Debug, Default)]
pub struct Reply {
    pub text: String,
    pub images: Vec<(Vec<u8>, &'static str)>,
}

impl Reply {
    fn add(&mut self, text: &str) {
        if !self.text.is_empty() && !text.is_empty() {
            self.text.push('\n');
        }
        self.text.push_str(text);
    }

    /// An error, with what was done before it.
    fn cut_by(&self, mut e: Error) -> Error {
        if !self.text.is_empty() {
            e.text = format!("{}\n{}", self.text, e.text);
        }
        e
    }
}

/// Files to bring back.
struct Back<'a> {
    loaded: &'a Loaded,
    target: &'a Target,
    cwd: Option<&'a str>,
    get: &'a [(String, String)],
}

/// What this session knows of a job it has started or followed.
#[derive(Clone)]
struct Followed {
    /// Where what it has not seen begins.
    next: u64,
    target: Target,
    cmd: String,
    cwd: Option<String>,
    /// Files to bring back at the end.
    get: Vec<(String, String)>,
    /// The command has ended, and only a process it started goes on.
    ended: bool,
}

pub struct Tools {
    pub client: Arc<Client>,
    gate: Gate,
    /// Folder this process works in: jobs are found again from there.
    owner: String,
    followed: Mutex<HashMap<String, Followed>>,
    forwards: Mutex<Vec<AbortOnDropHandle<()>>>,
}

impl Tools {
    pub fn new(config: Arc<ConfigFile>) -> Self {
        let owner = std::env::current_dir().unwrap_or_default();
        Self {
            client: Arc::new(Client::new(config)),
            gate: Gate::default(),
            owner: owner.to_string_lossy().into_owned(),
            followed: Mutex::default(),
            forwards: Mutex::default(),
        }
    }

    fn followed(&self) -> MutexGuard<'_, HashMap<String, Followed>> {
        self.followed.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Judges a call before anything happens. `Some` when the user has to be
    /// asked first.
    pub fn check(&self, call: &ExecCall) -> Result<Option<Question>> {
        if call.cmd.is_none() && call.put.is_empty() && call.get.is_empty() {
            return Err(Error::usage(
                "exec: nothing to do without `cmd`, `put` or `get`",
            ));
        }
        let (loaded, target) = self.client.config.find(call.host.as_deref())?;
        let command = call.command();
        let mut text = command.guarded();
        if let Some(stdin) = call.stdin.as_ref().filter(|_| command.feeds_a_shell()) {
            text = format!("{text}\n{stdin}");
        }
        self.gate.check(&loaded, &target, &text)
    }

    pub fn approve(&self, question: &Question) {
        self.gate.approve(question);
    }

    /// Sends files, runs the command, brings files back. `patient` is for a
    /// client that keeps a call open as long as it hears of it.
    pub async fn exec(&self, call: &ExecCall, patient: bool, status: &Status) -> Result<Reply> {
        let (loaded, target) = self.client.config.find(call.host.as_deref())?;
        let mut reply = Reply::default();
        let mut there = None;
        if !call.put.is_empty() {
            let sent = self.put(&loaded, &target, call, status, &mut reply).await;
            let sent = sent.map_err(|mut e| {
                if call.cmd.is_some() {
                    e.text.push_str("\n[the command did not run]");
                }
                reply.cut_by(e)
            });
            let sent = sent?;
            there = (!call.get.is_empty()).then_some(sent);
        }
        let back = Back {
            loaded: &loaded,
            target: &target,
            cwd: call.cwd.as_deref(),
            get: &call.get,
        };
        let Some(cmd) = &call.cmd else {
            let got = self.get(back, there, status, &mut reply).await;
            return got.map_err(|e| reply.cut_by(e)).map(|()| reply);
        };
        let limit = match call.timeout {
            _ if call.background => BACKGROUND_WAIT,
            Some(limit) => limit,
            None if patient => WAIT,
            None => SHORT_WAIT,
        };
        let request = proto::Exec {
            host: target.host.clone(),
            user: target.user.clone(),
            cwd: call.cwd.clone(),
            shell: call.shell.clone(),
            cmd: cmd.clone(),
            owner: self.owner.clone(),
            ..proto::Exec::default()
        };
        let defaults = &loaded.config.defaults;
        let wait = Wait {
            limit,
            show: defaults.truncate_bytes,
            part: Part::Ends,
            status,
        };
        status.set(format!("running on {}", target.name()));
        let entry = Entry::exec(defaults, &target, call.command(), call.stdin.as_deref());
        let mut run = pin!(exec::run(&self.client, request, call.stdin.clone(), wait));
        let seen = tokio::select! {
            seen = &mut run => seen,
            () = tokio::time::sleep(KEEP_SFTP), if there.is_some() => {
                there = None;
                run.await
            }
        };
        entry.end(match &seen {
            Ok(seen) => ending(seen),
            Err(e) => Record {
                error: Some(e),
                ..Record::default()
            },
        });
        let seen = seen.map_err(|e| reply.cut_by(e))?;
        reply.add(&seen.text());
        let ended = seen.end.exit.is_some();
        if !ended || seen.end.running {
            let followed = Followed {
                next: seen.next(),
                target: target.clone(),
                cmd: cmd.clone(),
                cwd: call.cwd.clone(),
                get: call.get.clone(),
                ended,
            };
            self.followed().insert(seen.job.clone(), followed);
        }
        if ended {
            self.bring(back, there, status, &mut reply).await;
        } else if !call.get.is_empty() {
            reply.add("[`get` will be done by the `job` call that sees its end]");
        }
        Ok(reply)
    }

    async fn put(
        &self,
        loaded: &Loaded,
        target: &Target,
        call: &ExecCall,
        status: &Status,
        reply: &mut Reply,
    ) -> Result<Arc<Remote>> {
        let there = self.files_of(loaded, target, call.cwd.as_deref(), "put", &call.put);
        let there = there.await?;
        let side = Side::Remote(Arc::clone(&there));
        for (from, to) in &call.put {
            let what = copy_named(from, to);
            let entry = Entry::new(&loaded.config.defaults, target, "put", &what);
            let done = async {
                let (other, from) = self.other_side(loaded, target, from).await?;
                files::copy(&other, &from, &side, to, status).await
            }
            .await;
            entry.end(Record {
                bytes_in: done.as_ref().ok().map(|d| d.bytes),
                error: done.as_ref().err(),
                ..Record::default()
            });
            reply.add(&done?.line("sent"));
        }
        Ok(there)
    }

    /// The files of the host of a call. The copies to do are in the log even
    /// if it has none to give.
    async fn files_of(
        &self,
        loaded: &Loaded,
        target: &Target,
        cwd: Option<&str>,
        tool: &str,
        copies: &[(String, String)],
    ) -> Result<Arc<Remote>> {
        let all: Vec<_> = copies.iter().map(|(a, b)| copy_named(a, b)).collect();
        let all = all.join(", ");
        let entry = Entry::new(&loaded.config.defaults, target, tool, &all);
        let opened = Remote::open(&self.client, loaded, target, cwd).await;
        entry.step(&opened);
        opened
    }

    /// The side of a copy that is not the host of the call: this machine, or
    /// a second host written `host:/path`.
    async fn other_side(
        &self,
        loaded: &Loaded,
        target: &Target,
        path: &str,
    ) -> Result<(Side, String)> {
        let Some((host, rest)) = files::split_host(path) else {
            let guards = loaded.guards.for_host(&target.host);
            return Ok((Side::Local(guards), path.to_string()));
        };
        let (loaded, other) = self.client.config.find(Some(host))?;
        let other = Remote::open(&self.client, &loaded, &other, None).await?;
        Ok((Side::Remote(other), rest.to_string()))
    }

    /// Brings files back after a command: what it printed counts more than a
    /// file that is not there, so a failure is only told.
    async fn bring(
        &self,
        back: Back<'_>,
        there: Option<Arc<Remote>>,
        status: &Status,
        reply: &mut Reply,
    ) {
        if let Err(e) = self.get(back, there, status, reply).await {
            reply.add(&format!("[get: {}]", e.text));
        }
    }

    async fn get(
        &self,
        back: Back<'_>,
        there: Option<Arc<Remote>>,
        status: &Status,
        reply: &mut Reply,
    ) -> Result<()> {
        let Back {
            loaded,
            target,
            cwd,
            get,
        } = back;
        if get.is_empty() {
            return Ok(());
        }
        let there = match there {
            Some(there) => there,
            None => self.files_of(loaded, target, cwd, "get", get).await?,
        };
        let side = Side::Remote(Arc::clone(&there));
        let mut errors = Vec::new();
        let mut wanted = Vec::new();
        for (from, to) in get {
            if !to.is_empty() {
                wanted.push((from.clone(), to.as_str()));
                continue;
            }
            let entry = Entry::new(&loaded.config.defaults, target, "get", from);
            let named = files::to_show(&there, from).await;
            entry.step(&named);
            match named {
                Ok((files, more)) => {
                    wanted.extend(files.into_iter().map(|file| (file, "")));
                    if more > 0 {
                        reply.add(&format!("[{more} more files match {from}]"));
                    }
                }
                Err(e) => errors.push(e),
            }
        }
        let several = get.len() > 1 || wanted.len() > 1;
        for (from, to) in &wanted {
            let what = copy_named(from, to);
            let entry = Entry::new(&loaded.config.defaults, target, "get", &what);
            let mut bytes = 0;
            let done = if to.is_empty() {
                let limit = loaded.config.defaults.truncate_bytes;
                let images = reply.images.iter().map(|(data, _)| data.len() as u64).sum();
                match files::show(&there, from, limit, images).await {
                    Ok(shown) => {
                        // A title, unless this file is the whole answer.
                        if several || !reply.text.is_empty() {
                            reply.add(&format!("[{from}]"));
                        }
                        match shown {
                            Shown::Text(text) => {
                                bytes = text.len() as u64;
                                reply.add(text.trim_end());
                            }
                            Shown::Image { data, mime } => {
                                bytes = data.len() as u64;
                                reply.images.push((data, mime));
                            }
                        }
                        Ok(())
                    }
                    Err(e) => Err(e),
                }
            } else {
                async {
                    let (other, to) = self.other_side(loaded, target, to).await?;
                    let done = files::copy(&side, from, &other, &to, status).await?;
                    bytes = done.bytes;
                    reply.add(&done.line("got"));
                    Ok(())
                }
                .await
            };
            entry.end(Record {
                bytes_out: Some(bytes),
                error: done.as_ref().err(),
                ..Record::default()
            });
            errors.extend(done.err());
        }
        match errors.into_iter().reduce(|mut all, e| {
            all.text = format!("{}\n{}", all.text, e.text);
            all
        }) {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }

    pub async fn job(&self, call: &JobCall, patient: bool, status: &Status) -> Result<Reply> {
        let Some(id) = &call.id else {
            return self.jobs().await;
        };
        let id = id.trim();
        let known = self.followed().get(id).cloned();
        let (from, part) = match call.from {
            Some(from) => (from, Part::First),
            None => (known.as_ref().map_or(0, |k| k.next), Part::Ends),
        };
        let loaded = self.client.config.current()?;
        let defaults = &loaded.config.defaults;
        let wait = Wait {
            limit: call
                .timeout
                .unwrap_or(if patient { WAIT } else { SHORT_WAIT }),
            show: defaults.truncate_bytes,
            part,
            status,
        };
        status.set(format!("waiting for {id}"));
        let (info, seen) = exec::attach(&self.client, id, from, call.kill, wait).await?;
        let mut reply = Reply::default();
        reply.add(&seen.text());
        // One of another session, or whose end was given before.
        let mut known = known.unwrap_or_else(|| Followed {
            next: 0,
            ended: info.told || (call.from.is_some() && info.end.exit.is_some()),
            target: info.target(),
            cmd: info.cmd,
            cwd: None,
            get: Vec::new(),
        });
        known.next = known.next.max(seen.next());
        let running = seen.end.running;
        let ends = seen.end.exit.is_some() && !known.ended;
        if ends || call.kill {
            let tool = if call.kill { "kill" } else { "job" };
            Entry::new(defaults, &known.target, tool, &known.cmd).end(ending(&seen));
        }
        if ends {
            known.ended = true;
            let back = Back {
                loaded: &loaded,
                target: &known.target,
                cwd: known.cwd.as_deref(),
                get: &known.get,
            };
            self.bring(back, None, status, &mut reply).await;
        }
        if running {
            self.followed().insert(id.to_string(), known);
        } else {
            self.followed().remove(id);
        }
        Ok(reply)
    }

    async fn jobs(&self) -> Result<Reply> {
        let jobs = self.client.jobs(Some(self.owner.clone())).await?;
        let mut reply = Reply::default();
        for job in &jobs {
            reply.add(&describe(job));
        }
        if jobs.is_empty() {
            reply.add("[no job]");
        }
        Ok(reply)
    }

    pub async fn forward(&self, call: &ForwardCall) -> Result<Reply> {
        let (loaded, target) = self.client.config.find(call.host.as_deref())?;
        let entry = Entry::new(&loaded.config.defaults, &target, "forward", &call.to);
        let client = Arc::clone(&self.client);
        let opened = forward::open(client, &target.host, &call.to, call.local_port).await;
        entry.end(Record {
            error: opened.as_ref().err(),
            ..Record::default()
        });
        let opened = opened?;
        let mut reply = Reply::default();
        reply.add(&format!(
            "[{} of this machine leads to {} from {}, until this session ends]",
            opened.local, call.to, target.host
        ));
        let task = AbortOnDropHandle::new(tokio::spawn(opened.run()));
        let mut forwards = self.forwards.lock().unwrap_or_else(PoisonError::into_inner);
        forwards.push(task);
        Ok(reply)
    }

    /// The tools, with the hosts of the config as it is now.
    pub fn list(&self) -> Vec<Tool> {
        let hosts = match self.client.config.current() {
            Ok(loaded) => Hosts::new(&loaded, &KnownHosts::default()),
            Err(e) => Hosts {
                text: format!("None can be reached: {e}"),
                ..Hosts::default()
            },
        };
        definitions(&hosts)
    }
}

impl ExecCall {
    fn command(&self) -> remote::Command<'_> {
        remote::Command {
            cmd: self.cmd.as_deref().unwrap_or_default(),
            cwd: self.cwd.as_deref(),
            user: None,
            shell: self.shell.as_deref(),
        }
    }
}

/// How a command stands, for the log.
pub fn ending(seen: &Seen) -> Record<'static> {
    Record {
        exit_code: match seen.end.exit {
            Some(Exit::Code(code)) => Some(code),
            _ => None,
        },
        took: Some(Duration::from_millis(seen.end.ms)),
        bytes_out: Some(seen.end.total),
        ..Record::default()
    }
}

/// A copy, for the log. What is only shown goes nowhere.
fn copy_named(from: &str, to: &str) -> String {
    match to {
        "" => from.to_string(),
        to => format!("{from} -> {to}"),
    }
}

/// `k3f9 on web, running for 2 min 3 s: make all`
pub fn describe(job: &proto::JobInfo) -> String {
    const SHOWN: usize = 120;
    let took = duration(Duration::from_millis(job.end.ms));
    let state = match &job.end.exit {
        None => format!("running for {took}"),
        Some(Exit::Code(_)) if job.end.stopped => format!("stopped after {took}"),
        Some(Exit::Code(code)) => format!("exit {code} after {took}"),
        Some(Exit::Signal(name)) => format!("killed by SIG{name} after {took}"),
        Some(_) => format!("lost after {took}"),
    };
    let mut line = job.cmd.trim().lines().next().unwrap_or("").to_string();
    if line.len() < job.cmd.trim().len() || line.chars().count() > SHOWN {
        line = line.chars().take(SHOWN).collect::<String>() + " ...";
    }
    let user = job.user.as_ref().map_or(String::new(), |u| format!("{u}@"));
    format!("{} on {user}{}, {state}: {line}", job.id, job.host)
}

/// What the description of the tools says of the hosts.
#[derive(Default)]
struct Hosts {
    text: String,
    windows: bool,
    /// `host` can be left out.
    optional: bool,
}

impl Hosts {
    fn new(loaded: &Loaded, pins: &KnownHosts) -> Self {
        let config = &loaded.config;
        let windows = pins.windows();
        let mut names = config.host_names();
        let more = names.len().saturating_sub(MAX_NAMED);
        names.truncate(MAX_NAMED);
        let mut any = false;
        for name in &mut names {
            let host = &config.hosts[name.as_str()];
            if windows.contains(&format!("{}:{}", host.addr, host.port)) {
                name.push_str(" (Windows)");
                any = true;
            }
        }
        let mut text = names.join(", ");
        if more > 0 {
            text.push_str(&format!(" and {more} more"));
        }
        if let Some(default) = &config.defaults.default_host {
            text.push_str(&format!(". Default: {default}"));
        }
        text.push_str(". `user@host` runs as another user");
        Self {
            text,
            windows: any,
            optional: config.defaults.default_host.is_some(),
        }
    }
}

fn definitions(hosts: &Hosts) -> Vec<Tool> {
    let string = |text: &str| json!({ "type": "string", "description": text });
    let number = |text: &str| json!({ "type": "number", "description": text });
    let flag = |text: &str| json!({ "type": "boolean", "description": text });
    let files = |text: &str| {
        json!({
            "type": "object",
            "additionalProperties": { "type": "string" },
            "description": text,
        })
    };
    let host: &[&str] = if hosts.optional { &[] } else { &["host"] };
    let cmd = if hosts.windows {
        "On Windows, one line goes to cmd.exe and several lines to PowerShell"
    } else {
        "Several lines are fine"
    };
    let exec = json!({
        "type": "object",
        "properties": {
            "host": string(&hosts.text),
            "cmd": string(cmd),
            "cwd": string("Folder to run in. Relative remote paths start there too"),
            "put": files(
                "Copied before `cmd` runs: {\"local path\": \"remote path\"}. Takes files, folders \
                 (only what changed is sent) and `dir/*.log`. A local path can be `otherhost:/path`"
            ),
            "get": files(
                "Copied once `cmd` has ended, even badly: {\"remote path\": \"local path\"}. \
                 With \"\" as local path, you are shown the text or the image"
            ),
            "stdin": string("Input of `cmd`. To write a file: its content here, and `cat > file` as `cmd`"),
            "shell": string(
                "Program that runs `cmd`, instead of the login shell: `bash`, `python3`, \
                 `powershell`, `psql app`, `docker exec -i web sh`"
            ),
            "timeout": number("Seconds to wait before `cmd` becomes a job. Default 50 to 120"),
            "background": flag("Do not wait: make it a job at once"),
        },
        "required": host,
        "additionalProperties": false,
    });
    let job = json!({
        "type": "object",
        "properties": {
            "id": string("Given by `exec`. Without it, lists the jobs of this folder"),
            "timeout": number("Seconds to wait for the end. Default 50 to 120, and 0 only looks"),
            "from": json!({
                "type": "integer",
                "description": "Read the output again from this position",
            }),
            "kill": flag("Stop the command"),
        },
        "additionalProperties": false,
    });
    let both = [host, &["to"]].concat();
    let forward = json!({
        "type": "object",
        "properties": {
            "host": string(&hosts.text),
            "to": string("`5432`, or `db.lan:5432`, as seen from the host"),
            "local_port": json!({ "type": "integer", "description": "Default: a free one" }),
        },
        "required": both,
        "additionalProperties": false,
    });
    let tool = |name: &'static str, text: &'static str, schema: Value, always: bool| {
        let schema = match schema {
            Value::Object(schema) => schema,
            _ => JsonObject::new(),
        };
        let mut tool = Tool::new(name, text, schema);
        if always {
            // Claude Code keeps the tools of a server out of sight until the
            // model searches for them, unless they say so.
            let mut meta = MetaObject::default();
            meta.insert("anthropic/alwaysLoad".into(), Value::Bool(true));
            tool.meta = Some(meta);
        }
        tool
    };
    let hints = ToolAnnotations::from_raw(None, Some(false), Some(true), Some(false), Some(true));
    vec![
        tool(
            "exec",
            "Runs a command on a host over SSH, and copies files before and after it in the same \
             call. Write `cmd` as you would type it there: quotes, pipes, heredocs and several \
             lines need no escaping. Returns what it prints, then `[exit N]` when it fails. A \
             command that outlasts `timeout` is not stopped: it becomes a job. Calls can run in \
             parallel.",
            exec,
            true,
        ),
        tool(
            "job",
            "Waits for a command that is still running, and returns what it printed since your \
             last look, as soon as it ends. Never poll with `sleep`: a longer `timeout` costs \
             nothing.",
            job,
            true,
        ),
        tool(
            "forward",
            "Opens a port on this machine that leads to one a host can reach, such as a database \
             or a web page, until the session ends.",
            forward,
            false,
        ),
    ]
    .into_iter()
    .map(|tool| tool.with_annotations(hints.clone()))
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exec(args: Value) -> Result<ExecCall> {
        let Value::Object(args) = args else {
            panic!("an object")
        };
        read("exec", args)
    }

    #[test]
    fn arguments_are_read_as_models_write_them() {
        let call = exec(json!({
            "host": "web", "command": "ls", "cwd": null, "timeout": "90",
            "put": "{\"a\": \"/b\"}", "get": ["/x.png"],
        }))
        .unwrap();
        assert_eq!(call.cmd.as_deref(), Some("ls"));
        assert_eq!(call.timeout, Some(Duration::from_secs(90)));
        assert_eq!(call.put, [("a".to_string(), "/b".to_string())]);
        assert_eq!(call.get, [("/x.png".to_string(), String::new())]);
        let huge = exec(json!({ "timeout": 1e30 })).unwrap();
        assert_eq!(huge.timeout, Some(Duration::from_secs(86_400)));
    }

    #[test]
    fn a_wrong_argument_says_what_is_accepted() {
        let e = exec(json!({ "host": "web", "password": "x" })).unwrap_err();
        assert!(
            e.text.contains("password") && e.text.contains("`put`"),
            "{e}"
        );
        let e = exec(json!({ "timeout": -1 })).unwrap_err();
        assert!(e.text.contains("number of seconds"), "{e}");
        let e = exec(json!({ "put": 3 })).unwrap_err();
        assert!(e.text.contains("path from"), "{e}");
    }

    fn hosts(toml: &str) -> Hosts {
        let config = toml::from_str(toml).unwrap();
        let guards = crate::guards::GuardCache::build(&config).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let pins = KnownHosts::at(dir.path().join("pins.toml"));
        for (addr, server) in [("pc", "OpenSSH_for_Windows_9.5"), ("web", "OpenSSH_9.9")] {
            pins.pin(addr, addr, 22, "SHA256:x").unwrap();
            pins.note_server(addr, 22, server).unwrap();
        }
        Hosts::new(&Loaded { config, guards }, &pins)
    }

    const TWO: &str = "[host.pc]\naddr = \"pc\"\nuser = \"me\"\nauth = \"agent\"\n\
                       [host.web]\naddr = \"web\"\nuser = \"root\"\nauth = \"agent\"\n";

    #[test]
    fn the_tools_name_the_hosts() {
        let tools = definitions(&hosts(TWO));
        let schema = &tools[0].input_schema;
        let host = &schema["properties"]["host"]["description"];
        assert_eq!(host, "pc (Windows), web. `user@host` runs as another user");
        assert_eq!(schema["required"], json!(["host"]));

        let with_default = format!("[defaults]\ndefault_host = \"web\"\n{TWO}");
        let tools = definitions(&hosts(&with_default));
        assert_eq!(tools[0].input_schema["required"], json!([]));
        assert_eq!(tools[2].input_schema["required"], json!(["to"]));
    }

    /// Every session pays for these words, used or not.
    #[test]
    fn the_tools_stay_short() {
        let tools = definitions(&hosts(TWO));
        let upfront: usize = tools[..2]
            .iter()
            .map(|t| {
                let text = t.description.as_deref().unwrap_or("");
                text.len() + serde_json::to_string(&*t.input_schema).unwrap().len()
            })
            .sum();
        assert!(upfront < 3000, "{upfront} characters");
    }

    #[test]
    fn a_job_is_one_line() {
        let mut job = proto::JobInfo {
            id: "k3f9".into(),
            host: "web".into(),
            user: Some("bob".into()),
            cmd: "make all\nmake test".into(),
            end: proto::End {
                exit: None,
                running: true,
                stopped: false,
                pending: String::new(),
                binary: false,
                total: 0,
                ms: 123_000,
            },
            told: false,
        };
        assert_eq!(
            describe(&job),
            "k3f9 on bob@web, running for 2 min 3 s: make all ..."
        );
        job.cmd = "make".into();
        job.end.exit = Some(Exit::Code(2));
        assert_eq!(
            describe(&job),
            "k3f9 on bob@web, exit 2 after 2 min 3 s: make"
        );
        job.end.stopped = true;
        assert_eq!(
            describe(&job),
            "k3f9 on bob@web, stopped after 2 min 3 s: make"
        );
    }
}
