use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, SystemTime},
};

use serde::Deserialize;

use crate::error::{Error, Result};
use crate::guards::GuardCache;

const DEFAULT_DENY: &[(&str, &str)] = &[
    // Matches: rm -rf /, rm -rf '/', rm -rf "/", rm -rf //, rm -rf /*,
    // rm -rf -- /, rm --recursive --force /, rm -rf /etc, rm -rf /etc/, RM -rf /.
    // Won't match relative paths (./tmp, ../foo) or deeper absolute paths
    // (rm -f /tmp/x.log): only root itself and first-level root dirs are
    // denied.
    (
        "rm-rf-root",
        r#"(?im)\brm\b(?:\s+(?:-{1,2}[a-zA-Z\-]+|--))*\s+['"]?/+\*?[a-zA-Z]*/?['"]?(\s|$)"#,
    ),
    (
        "dd-disk",
        r#"(?im)\bdd\b.*\bof\s*=\s*['"]?/dev/(sd|nvme|hd|vd)"#,
    ),
    ("mkfs", r#"(?im)\bmkfs(\.[a-z0-9]+)?\s+['"]?/dev/"#),
    ("forkbomb", r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"),
    ("redirect-disk", r#">\s*['"]?/dev/(sd|nvme|hd|vd)"#),
    // chmod root: only literal `/` (filesystem root) is denied. `/etc` is allowed
    // by design: escalate via per-host guards if you want broader coverage.
    (
        "chmod-root",
        r#"(?im)\bchmod\b(?:\s+(?:-{1,2}[a-zA-Z\-]+|--))*\s+[0-7]{3,4}\s+['"]?/+['"]?(\s|$)"#,
    ),
];

const DEFAULT_CONFIRM: &[(&str, &str)] = &[
    ("shutdown", r"(?im)\b(shutdown|halt|poweroff)\b"),
    ("reboot", r"(?im)\breboot\b"),
    ("sql-drop", r"(?i)\bDROP\s+(TABLE|DATABASE|SCHEMA)\b"),
    ("sql-truncate", r"(?i)\bTRUNCATE\s+TABLE\b"),
    (
        "systemctl-stop",
        r"(?im)\bsystemctl\s+(stop|disable|mask)\b",
    ),
    (
        "docker-rm",
        r"(?im)\bdocker\s+(rm|rmi|volume\s+rm|system\s+prune)\b",
    ),
];

#[derive(Debug, Clone, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub defaults: Defaults,
    #[serde(default, rename = "host")]
    pub hosts: HashMap<String, Host>,
    /// The file this config was loaded from, set by `load`. The guards keep
    /// it out of reach of `put` and `get`: a `get` over it would rewrite the
    /// guards themselves.
    #[serde(skip)]
    pub source: Option<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Defaults {
    /// Off by default: every non-wildcard alias in `~/.ssh/config` would
    /// otherwise become a host the model can reach without it ever appearing
    /// in `hosts.toml`. Opt in when you want that inventory.
    #[serde(default)]
    pub import_ssh_config: bool,
    #[serde(default = "default_idle")]
    pub session_idle_timeout: HumanDuration,
    #[serde(default = "default_true")]
    pub audit_log: bool,
    #[serde(default = "default_audit_path")]
    pub audit_log_path: PathBuf,
    /// Rotate the audit log once it crosses this size. `0` disables rotation
    /// and lets the file grow until the disk does.
    #[serde(default = "default_audit_max_bytes")]
    pub audit_max_bytes: u64,
    /// How many rotated `audit.log.1` to `.N` generations to keep. `0` throws the
    /// old content away instead of archiving it.
    #[serde(default = "default_audit_keep_files")]
    pub audit_keep_files: usize,
    #[serde(default)]
    pub guards: Guards,
    #[serde(default = "default_keepalive")]
    pub keepalive: HumanDuration,
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout: HumanDuration,
    #[serde(default = "default_truncate")]
    pub truncate_bytes: usize,
    #[serde(default = "default_max_capture")]
    pub max_capture_bytes: usize,
    /// Channels one connection carries at once. sshd counts them per
    /// connection (`MaxSessions`), so this is not a limit on the host.
    #[serde(default = "default_max_channels")]
    pub max_channels_per_host: usize,
    /// SSH connections one host may get at once. The first carries everything;
    /// the others open only when a burst has taken every one of its
    /// `max_channels_per_host` slots, and close after two idle minutes. `1`
    /// keeps a single connection and makes the burst queue instead.
    #[serde(default = "default_max_connections")]
    pub max_connections_per_host: usize,
    #[serde(default)]
    pub strict_host_key_checking: StrictHostKey,
    /// How long an approved `confirm_patterns` command stays approved, keyed
    /// on the exact command string and host. A repeat of the identical
    /// command inside the window runs without a second prompt; anything else
    /// prompts again. Set `0s` to prompt every single time.
    #[serde(default = "default_confirm_ttl")]
    pub confirm_ttl: HumanDuration,
    /// Optional default host alias used when a tool call omits `host`.
    #[serde(default)]
    pub default_host: Option<String>,
}

impl Default for Defaults {
    fn default() -> Self {
        Self {
            import_ssh_config: false,
            session_idle_timeout: default_idle(),
            audit_log: true,
            audit_log_path: default_audit_path(),
            audit_max_bytes: default_audit_max_bytes(),
            audit_keep_files: default_audit_keep_files(),
            guards: Guards::default(),
            keepalive: default_keepalive(),
            connect_timeout: default_connect_timeout(),
            truncate_bytes: default_truncate(),
            max_capture_bytes: default_max_capture(),
            max_channels_per_host: default_max_channels(),
            max_connections_per_host: default_max_connections(),
            strict_host_key_checking: StrictHostKey::default(),
            confirm_ttl: default_confirm_ttl(),
            default_host: None,
        }
    }
}

#[derive(Debug, Clone, Copy, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum StrictHostKey {
    /// Pin on first connect, reject on mismatch.
    #[default]
    Tofu,
    /// Reject any host not already pinned.
    Strict,
    /// Accept anything (legacy 0.1.0 behavior).
    Off,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Host {
    pub addr: String,
    pub user: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub auth: AuthMethod,
    /// Primary private key path (back-compat with single-key configs).
    #[serde(default)]
    pub key: Option<PathBuf>,
    /// Optional list of additional candidate keys, tried in order after `key`.
    /// Useful when migrating between ed25519/rsa or when a host accepts
    /// multiple identities.
    #[serde(default)]
    pub keys: Option<Vec<PathBuf>>,
    /// For `auth = "password"`: the password itself, or a local command that
    /// prints it. The command wins when both are set.
    #[serde(default)]
    pub password: Option<Secret>,
    #[serde(default)]
    pub password_command: Option<String>,
    #[serde(default)]
    pub guards: Option<Guards>,
    #[serde(default)]
    pub known_host_fingerprint: Option<String>,
    /// Alias of a host to use as a bastion / jump host. The connection to
    /// this host is opened first; a direct-tcpip channel to `addr:port` is
    /// then opened over the bastion and used as the transport for the SSH
    /// handshake with this host. Chains are followed recursively. Matches
    /// the semantics of OpenSSH `ProxyJump`.
    #[serde(default)]
    pub proxy_jump: Option<String>,
}

impl Host {
    /// Iterates over every configured key path in priority order.
    pub fn all_keys(&self) -> Vec<PathBuf> {
        let mut out = Vec::new();
        if let Some(k) = &self.key {
            out.push(k.clone());
        }
        if let Some(extra) = &self.keys {
            for k in extra {
                if !out.iter().any(|p| p == k) {
                    out.push(k.clone());
                }
            }
        }
        out
    }
}

/// A password read from the config. Never printed, wiped when dropped.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(zeroize::Zeroizing<String>);

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: serde::Deserializer<'de>>(given: D) -> std::result::Result<Self, D::Error> {
        // serde's own words would quote what it found.
        let text = zeroize::Zeroizing::deserialize(given);
        text.map(Self)
            .map_err(|_| serde::de::Error::custom("a password goes between quotes"))
    }
}

impl Secret {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[hidden]")
    }
}

#[derive(Debug, Clone, Copy, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AuthMethod {
    #[default]
    Key,
    Agent,
    Password,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Guards {
    #[serde(default = "default_true")]
    pub use_default_deny: bool,
    #[serde(default = "default_true")]
    pub use_default_confirm: bool,
    #[serde(default)]
    pub deny: Vec<NamedPattern>,
    #[serde(default)]
    pub confirm: Vec<NamedPattern>,
    #[serde(default)]
    pub read_only: bool,
    /// Local paths `put` may read even though they match the sensitive-path
    /// bank (`.key`, `.pem`, `.env`, cookie stores). An entry is an exact file
    /// or a directory whose subtree is allowed; no globs. Only the operator
    /// can write this, which is the whole point: the tool caller cannot grant
    /// itself the exception at call time.
    #[serde(default)]
    pub local_read_allow: Vec<String>,
    /// Same, for the local paths `get` may write.
    #[serde(default)]
    pub local_write_allow: Vec<String>,
}

impl Default for Guards {
    fn default() -> Self {
        Self {
            use_default_deny: true,
            use_default_confirm: true,
            deny: Vec::new(),
            confirm: Vec::new(),
            read_only: false,
            local_read_allow: Vec::new(),
            local_write_allow: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct NamedPattern {
    pub name: String,
    pub pattern: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HumanDuration(pub Duration);

impl<'de> Deserialize<'de> for HumanDuration {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        parse_duration(&s)
            .map(HumanDuration)
            .map_err(serde::de::Error::custom)
    }
}

fn parse_duration(s: &str) -> std::result::Result<Duration, String> {
    let s = s.trim();
    if s.is_empty() {
        return Err("empty duration".into());
    }
    let (num, unit) = s.split_at(s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len()));
    let n: u64 = num
        .parse()
        .map_err(|e| format!("bad number in duration '{s}': {e}"))?;
    let mult = match unit.trim() {
        "" | "s" | "sec" | "secs" => 1,
        "ms" => 0,
        "m" | "min" | "mins" => 60,
        "h" | "hr" | "hrs" => 3600,
        "d" | "day" | "days" => 86400,
        other => return Err(format!("unknown unit '{other}' in duration '{s}'")),
    };
    if mult == 0 {
        Ok(Duration::from_millis(n))
    } else {
        // `overflow-checks` is off in release, so an unchecked multiply would
        // wrap a nonsense value into a plausible-looking short timeout.
        let secs = n
            .checked_mul(mult)
            .ok_or_else(|| format!("duration '{s}' overflows"))?;
        Ok(Duration::from_secs(secs))
    }
}

fn default_true() -> bool {
    true
}
fn default_port() -> u16 {
    22
}
fn default_idle() -> HumanDuration {
    HumanDuration(Duration::from_secs(900))
}
fn default_keepalive() -> HumanDuration {
    HumanDuration(Duration::from_secs(30))
}
fn default_connect_timeout() -> HumanDuration {
    HumanDuration(Duration::from_secs(15))
}
fn default_truncate() -> usize {
    16 * 1024
}
fn default_max_capture() -> usize {
    256 * 1024
}
fn default_max_channels() -> usize {
    8
}
fn default_max_connections() -> usize {
    8
}
fn default_confirm_ttl() -> HumanDuration {
    HumanDuration(Duration::from_secs(900))
}
fn default_audit_max_bytes() -> u64 {
    16 * 1024 * 1024
}
fn default_audit_keep_files() -> usize {
    5
}
fn default_audit_path() -> PathBuf {
    config_dir().join("audit.log")
}

pub fn config_dir() -> PathBuf {
    if let Ok(env) = std::env::var("FAST_MCP_SSH_HOME") {
        return PathBuf::from(env);
    }
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".fast-mcp-ssh")
}

pub fn default_config_path() -> PathBuf {
    config_dir().join("hosts.toml")
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Err(Error::usage(format!(
                "no config at {}: copy hosts.example.toml there and list your hosts",
                path.display()
            )));
        }
        warn_if_world_readable(path, "hosts.toml");
        let raw = std::fs::read_to_string(path)
            .map_err(|e| Error::usage(format!("{}: {e}", path.display())))?;
        let mut cfg: Config = toml::from_str(&raw).map_err(|e| {
            // Without the line itself, as toml shows it: it can be a password.
            let start = e.span().map_or(0, |at| at.start);
            let line = 1 + raw.bytes().take(start).filter(|b| *b == b'\n').count();
            Error::usage(format!("{}, line {line}: {}", path.display(), e.message()))
        })?;
        if cfg.defaults.import_ssh_config {
            cfg.merge_ssh_config();
        }
        // Expand `~` after the ssh_config import so identity files imported
        // from `~/.ssh/config` (where `IdentityFile ~/.ssh/id_rsa` keeps the
        // literal `~`) get normalized too.
        cfg.expand_paths();
        cfg.validate()?;
        cfg.source = Some(path.to_path_buf());
        Ok(cfg)
    }

    /// Catches the common misconfigurations when the file loads, so that no
    /// call has to discover them. Refuses:
    /// * `default_host` pointing at an undeclared alias
    /// * `auth = "key"` with no `key` and no `keys[]`
    /// * a configured key path that is missing or is not a regular file
    /// * a `known_host_fingerprint` that is not `SHA256:<base64>`
    ///
    /// A key readable by group or other only warns, matching OpenSSH, which
    /// refuses but has a `chmod` to offer; we do not own the file.
    pub fn validate(&self) -> Result<()> {
        if let Some(dh) = &self.defaults.default_host
            && !self.hosts.contains_key(dh)
        {
            return Err(Error::usage(format!(
                "default_host '{dh}' is not declared in [host.*]"
            )));
        }
        for (name, h) in &self.hosts {
            if matches!(h.auth, AuthMethod::Key) && h.all_keys().is_empty() {
                return Err(Error::usage(format!(
                    "host '{name}': auth = \"key\" but no `key` or `keys[]` set"
                )));
            }
            if h.addr.trim().is_empty() {
                return Err(Error::usage(format!("host '{name}': addr is empty")));
            }
            if h.user.trim().is_empty() {
                return Err(Error::usage(format!("host '{name}': user is empty")));
            }
            if matches!(h.auth, AuthMethod::Key) {
                for k in h.all_keys() {
                    check_key_file(name, &k)?;
                }
            }
            if let Some(fp) = &h.known_host_fingerprint {
                check_fingerprint(name, fp)?;
            }
            if let Some(pj) = &h.proxy_jump {
                if !self.hosts.contains_key(pj) {
                    return Err(Error::usage(format!(
                        "host '{name}': proxy_jump = '{pj}' is not declared in [host.*]"
                    )));
                }
                if pj == name {
                    return Err(Error::usage(format!(
                        "host '{name}': proxy_jump cannot reference self"
                    )));
                }
            }
        }
        // Detect proxy_jump cycles (A -> B -> A) by following the chain from
        // each host. A repeat means a cycle.
        for name in self.hosts.keys() {
            let mut seen = std::collections::HashSet::new();
            let mut cur = name.as_str();
            seen.insert(cur);
            while let Some(next) = self.hosts.get(cur).and_then(|h| h.proxy_jump.as_deref()) {
                if !seen.insert(next) {
                    return Err(Error::usage(format!(
                        "host '{name}': proxy_jump cycle detected through '{next}'"
                    )));
                }
                cur = next;
            }
        }
        Ok(())
    }

    /// Turns what the caller wrote into a configured host. Accepts the alias
    /// in any case, the address, and `user@` in front of either.
    pub fn find(&self, given: Option<&str>) -> Result<Target> {
        let given = given.map(str::trim).filter(|g| !g.is_empty());
        let Some(given) = given.or(self.defaults.default_host.as_deref()) else {
            return Err(Error::usage(format!(
                "`host` is missing. Hosts: {}",
                self.host_names().join(", ")
            )));
        };
        if let Some(host) = self.alias(given) {
            return Ok(Target { host, user: None });
        }
        if let Some((user, rest)) = given.split_once('@')
            && let Some(host) = self.alias(rest)
        {
            if !is_user_name(user) {
                return Err(Error::usage(format!("'{user}' is not a user name")));
            }
            let login = &self.hosts[&host].user;
            let user = (user != login).then(|| user.to_string());
            return Ok(Target { host, user });
        }
        Err(Error::usage(format!(
            "unknown host '{given}'. Hosts: {}",
            self.host_names().join(", ")
        )))
    }

    fn alias(&self, name: &str) -> Option<String> {
        if self.hosts.contains_key(name) {
            return Some(name.to_string());
        }
        // Only an answer that leaves no doubt: two hosts can share an address
        // under two users.
        let only = |matches: &dyn Fn(&str, &Host) -> bool| {
            let mut found = self.hosts.iter().filter(|(n, h)| matches(n, h));
            let first = found.next()?.0.clone();
            found.next().is_none().then_some(first)
        };
        only(&|n, _| n.eq_ignore_ascii_case(name))
            .or_else(|| only(&|_, h| h.addr.eq_ignore_ascii_case(name)))
    }

    pub fn host_names(&self) -> Vec<String> {
        let mut v: Vec<_> = self.hosts.keys().cloned().collect();
        v.sort();
        v
    }

    fn expand_paths(&mut self) {
        for h in self.hosts.values_mut() {
            if let Some(k) = &h.key
                && let Some(s) = k.to_str()
                && let Ok(expanded) = shellexpand::full(s)
            {
                h.key = Some(PathBuf::from(expanded.into_owned()));
            }
            if let Some(extra) = h.keys.as_mut() {
                for k in extra.iter_mut() {
                    if let Some(s) = k.to_str()
                        && let Ok(expanded) = shellexpand::full(s)
                    {
                        *k = PathBuf::from(expanded.into_owned());
                    }
                }
            }
        }
        if let Some(s) = self.defaults.audit_log_path.to_str()
            && let Ok(expanded) = shellexpand::full(s)
        {
            self.defaults.audit_log_path = PathBuf::from(expanded.into_owned());
        }
    }

    fn merge_ssh_config(&mut self) {
        // Best-effort import of ~/.ssh/config aliases. Reads via our own
        // ssh_config parser and adds any non-wildcard host that is not already
        // declared in hosts.toml.
        let p = match dirs::home_dir() {
            Some(h) => h.join(".ssh").join("config"),
            None => return,
        };
        if !p.exists() {
            return;
        }
        let parsed = match crate::ssh_config::SshConfig::parse_file(&p) {
            Ok(c) => c,
            Err(e) => {
                tracing::warn!(?e, "parse ~/.ssh/config failed");
                return;
            }
        };
        // First pass inserts the hosts; ProxyJump can only be honored once we
        // know which aliases actually made it into the map.
        let mut jumps: Vec<(String, String)> = Vec::new();
        for alias in parsed.list_aliases() {
            if self.hosts.contains_key(&alias) {
                continue;
            }
            let resolved = parsed.query(&alias);
            let Some(addr) = resolved.host_name.clone() else {
                continue;
            };
            let user = resolved.user.clone().unwrap_or_else(|| "root".into());
            let port = resolved.port.unwrap_or(22);
            // OpenSSH tolerates an `IdentityFile` that does not exist; it just
            // skips it. Keep only a key we can actually read so `validate`'s
            // stat check never fails the whole config over a side file we
            // imported on the user's behalf.
            let key = resolved
                .identity_files
                .iter()
                .filter_map(|f| {
                    shellexpand::full(f)
                        .ok()
                        .map(|e| PathBuf::from(e.into_owned()))
                })
                .find(|p| p.is_file());
            if let Some(pj) = resolved.proxy_jump.as_deref().and_then(jump_alias) {
                jumps.push((alias.clone(), pj));
            }
            self.hosts.insert(
                alias,
                Host {
                    addr,
                    user,
                    port,
                    auth: if key.is_some() {
                        AuthMethod::Key
                    } else {
                        AuthMethod::Agent
                    },
                    key,
                    keys: None,
                    password: None,
                    password_command: None,
                    guards: None,
                    known_host_fingerprint: None,
                    proxy_jump: None,
                },
            );
        }
        for (alias, target) in jumps {
            // Only wire a jump we can actually reach: the bastion has to be a
            // host in the map, and the chain must stay acyclic or validate()
            // would reject the whole config over an imported side file.
            if alias == target || !self.hosts.contains_key(&target) {
                continue;
            }
            if self.jump_would_cycle(&alias, &target) {
                continue;
            }
            if let Some(h) = self.hosts.get_mut(&alias) {
                h.proxy_jump = Some(target);
            }
        }
    }

    /// True if pointing `from`'s proxy_jump at `to` would close a loop.
    fn jump_would_cycle(&self, from: &str, to: &str) -> bool {
        let mut cur = to;
        for _ in 0..self.hosts.len() + 1 {
            if cur == from {
                return true;
            }
            match self.hosts.get(cur).and_then(|h| h.proxy_jump.as_deref()) {
                Some(next) => cur = next,
                None => return false,
            }
        }
        true
    }
}

/// Where a call goes: a configured host, and the user to become there when it
/// is not the one the config logs in with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub user: Option<String>,
}

impl Target {
    /// `host` or `user@host`, as a caller writes it.
    pub fn name(&self) -> String {
        match &self.user {
            Some(user) => format!("{user}@{}", self.host),
            None => self.host.clone(),
        }
    }
}

fn is_user_name(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'$'))
}

/// A config and the guards compiled from it: they change together.
#[derive(Debug)]
pub struct Loaded {
    pub config: Config,
    pub guards: GuardCache,
}

impl Loaded {
    pub fn read(path: &Path) -> Result<Self> {
        let config = Config::load(path)?;
        let guards = GuardCache::build(&config)?;
        Ok(Self { config, guards })
    }
}

/// `hosts.toml`, read again when it changes on disk. A session lasts for days,
/// and a host added meanwhile has to be there on the next call.
pub struct ConfigFile {
    path: PathBuf,
    state: Mutex<FileState>,
}

#[derive(Default)]
struct FileState {
    seen: Option<Stamps>,
    loaded: Option<Arc<Loaded>>,
    /// Why the file on disk is not the config in use.
    error: Option<Error>,
}

/// Time and size of `hosts.toml` and of `~/.ssh/config`.
type Stamps = [Option<(SystemTime, u64)>; 2];

impl ConfigFile {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            state: Mutex::default(),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The config as it is on disk now. A file that no longer loads leaves
    /// the last good version in use, and `error` tells why.
    pub fn current(&self) -> Result<Arc<Loaded>> {
        let now = self.stamps();
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if state.seen.as_ref() != Some(&now) {
            match Loaded::read(&self.path) {
                Ok(loaded) => {
                    state.seen = Some(now);
                    state.loaded = Some(Arc::new(loaded));
                    state.error = None;
                }
                Err(e) => {
                    // Read again next time: it may only wait for a key file.
                    state.seen = None;
                    if state.error.as_ref().is_none_or(|old| old.text != e.text) {
                        tracing::warn!(error = %e, "hosts.toml does not load");
                    }
                    state.error = Some(e);
                }
            }
        }
        match (&state.loaded, &state.error) {
            (Some(loaded), _) => Ok(Arc::clone(loaded)),
            (None, Some(e)) => Err(e.clone()),
            (None, None) => Err(Error::usage("hosts.toml was not read")),
        }
    }

    /// `find` on the current config. When the file on disk is broken, the
    /// host the caller wants may be in the part that did not load: say so.
    pub fn find(&self, given: Option<&str>) -> Result<(Arc<Loaded>, Target)> {
        let loaded = self.current()?;
        match loaded.config.find(given) {
            Ok(target) => Ok((loaded, target)),
            Err(mut e) => {
                let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
                if let Some(broken) = &state.error {
                    e.text = format!(
                        "{}\nhosts.toml changed and no longer loads: {broken}",
                        e.text
                    );
                }
                Err(e)
            }
        }
    }

    fn stamps(&self) -> Stamps {
        let stamp = |p: &Path| {
            let meta = std::fs::metadata(p).ok()?;
            Some((meta.modified().ok()?, meta.len()))
        };
        let imported = dirs::home_dir().map(|h| h.join(".ssh").join("config"));
        [stamp(&self.path), imported.as_deref().and_then(stamp)]
    }
}

/// Stat a configured private key so a typo surfaces as a config error instead
/// of a refused login on the first call.
fn check_key_file(host: &str, path: &Path) -> Result<()> {
    let meta = std::fs::metadata(path).map_err(|e| {
        Error::usage(format!(
            "host '{host}': key '{}' is unreadable: {e}",
            path.display()
        ))
    })?;
    if !meta.is_file() {
        return Err(Error::usage(format!(
            "host '{host}': key '{}' is not a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o077;
        if mode != 0 {
            tracing::warn!(
                host = %host,
                path = %path.display(),
                mode = format!("{:04o}", meta.permissions().mode() & 0o7777),
                "private key is group- or world-accessible; chmod 600 it"
            );
        }
    }
    Ok(())
}

/// A pasted `ssh-keygen -l` line ("256 SHA256:abc user@host (ED25519)") or an
/// MD5 fingerprint would never match and reads like a MITM at connect time.
/// Reject the shape here, where the message can say what was expected.
fn check_fingerprint(host: &str, fp: &str) -> Result<()> {
    const SHAPE: &str = "expected 'SHA256:<43 base64 chars>', \
                         the bare second field of `ssh-keygen -lf <key>`, no bits, no comment";
    let Some(body) = fp.strip_prefix("SHA256:") else {
        return Err(Error::usage(format!(
            "host '{host}': known_host_fingerprint '{fp}' has no SHA256: prefix: {SHAPE}"
        )));
    };
    let body = body.trim_end_matches('=');
    let ok = body.len() == 43
        && body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/');
    if !ok {
        return Err(Error::usage(format!(
            "host '{host}': known_host_fingerprint '{fp}' is not a base64 SHA-256 digest: {SHAPE}"
        )));
    }
    Ok(())
}

/// `hosts.toml` carries the host inventory and private key paths. The `0700`
/// on the config dir only happens when the audit log is enabled, so check the
/// file itself. Warn rather than refuse: the user may have deliberate ACLs.
fn warn_if_world_readable(path: &Path, label: &str) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            let mode = meta.permissions().mode();
            if mode & 0o077 != 0 {
                tracing::warn!(
                    path = %path.display(),
                    mode = format!("{:04o}", mode & 0o7777),
                    "{label} is group- or world-readable; chmod 600 it"
                );
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, label);
    }
}

/// Reduces an OpenSSH `ProxyJump` value to a bare alias we can look up:
/// takes the first hop of a comma-separated chain and drops any `user@` and
/// `:port` decoration. `none` disables the jump.
fn jump_alias(value: &str) -> Option<String> {
    let first = value.split(',').next()?.trim();
    if first.is_empty() || first.eq_ignore_ascii_case("none") {
        return None;
    }
    let host = first.rsplit('@').next()?;
    let host = match host.rsplit_once(':') {
        // Only strip a numeric port; keeps IPv6-ish values intact.
        Some((h, port)) if !h.is_empty() && port.chars().all(|c| c.is_ascii_digit()) => h,
        _ => host,
    };
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

pub fn default_deny_patterns() -> Vec<NamedPattern> {
    DEFAULT_DENY
        .iter()
        .map(|(n, p)| NamedPattern {
            name: (*n).into(),
            pattern: (*p).into(),
        })
        .collect()
}

pub fn default_confirm_patterns() -> Vec<NamedPattern> {
    DEFAULT_CONFIRM
        .iter()
        .map(|(n, p)| NamedPattern {
            name: (*n).into(),
            pattern: (*p).into(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_duration_units() {
        assert_eq!(parse_duration("30s").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_duration("15m").unwrap(), Duration::from_secs(900));
        assert_eq!(parse_duration("2h").unwrap(), Duration::from_secs(7200));
        assert_eq!(parse_duration("500ms").unwrap(), Duration::from_millis(500));
        assert!(parse_duration("xyz").is_err());
    }

    #[test]
    fn parse_minimal_toml() {
        let raw = r#"
            [host.test]
            addr = "1.2.3.4"
            user = "root"
        "#;
        let c: Config = toml::from_str(raw).unwrap();
        assert_eq!(c.hosts.len(), 1);
        let h = &c.hosts["test"];
        assert_eq!(h.port, 22);
        assert_eq!(h.user, "root");
        assert!(matches!(h.auth, AuthMethod::Key));
    }

    #[test]
    fn validate_rejects_unknown_default_host() {
        let raw = r#"
            [defaults]
            default_host = "nope"

            [host.real]
            addr = "1.2.3.4"
            user = "root"
        "#;
        let c: Config = toml::from_str(raw).unwrap();
        let err = c.validate().unwrap_err();
        assert!(err.to_string().contains("default_host"), "got: {err}");
    }

    #[test]
    fn validate_rejects_auth_key_without_key() {
        let raw = r#"
            [host.k]
            addr = "1.2.3.4"
            user = "root"
            auth = "key"
        "#;
        let c: Config = toml::from_str(raw).unwrap();
        let err = c.validate().unwrap_err();
        assert!(err.to_string().contains("auth"), "got: {err}");
    }

    /// Writes two throwaway key files and returns a config referencing them.
    fn cfg_with_keys(dir: &tempfile::TempDir) -> Config {
        let a = dir.path().join("a");
        let b = dir.path().join("b");
        std::fs::write(&a, "k").unwrap();
        std::fs::write(&b, "k").unwrap();
        let raw = format!(
            r#"
            [host.k]
            addr = "1.2.3.4"
            user = "root"
            auth = "key"
            keys = [{:?}, {:?}]
        "#,
            a.to_string_lossy(),
            b.to_string_lossy()
        );
        toml::from_str(&raw).unwrap()
    }

    #[test]
    fn validate_accepts_multi_keys() {
        let dir = tempfile::tempdir().unwrap();
        let c = cfg_with_keys(&dir);
        c.validate().expect("ok");
        let h = &c.hosts["k"];
        assert_eq!(h.all_keys().len(), 2);
    }

    #[test]
    fn validate_rejects_missing_key_file() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("nope");
        let raw = format!(
            r#"
            [host.k]
            addr = "1.2.3.4"
            user = "root"
            auth = "key"
            key = {:?}
        "#,
            missing.to_string_lossy()
        );
        let c: Config = toml::from_str(&raw).unwrap();
        let err = c.validate().unwrap_err();
        assert!(err.to_string().contains("unreadable"), "got: {err}");
    }

    #[test]
    fn validate_rejects_key_that_is_a_directory() {
        let dir = tempfile::tempdir().unwrap();
        let raw = format!(
            r#"
            [host.k]
            addr = "1.2.3.4"
            user = "root"
            auth = "key"
            key = {:?}
        "#,
            dir.path().to_string_lossy()
        );
        let c: Config = toml::from_str(&raw).unwrap();
        let err = c.validate().unwrap_err();
        assert!(err.to_string().contains("regular file"), "got: {err}");
    }

    #[test]
    fn validate_ignores_key_path_for_agent_auth() {
        let raw = r#"
            [host.k]
            addr = "1.2.3.4"
            user = "root"
            auth = "agent"
            key = "/definitely/not/here"
        "#;
        let c: Config = toml::from_str(raw).unwrap();
        c.validate().expect("agent auth never reads the key path");
    }

    fn cfg_with_fingerprint(fp: &str) -> Config {
        let raw = format!(
            r#"
            [host.k]
            addr = "1.2.3.4"
            user = "root"
            auth = "agent"
            known_host_fingerprint = "{fp}"
        "#
        );
        toml::from_str(&raw).unwrap()
    }

    #[test]
    fn validate_accepts_well_formed_fingerprint() {
        let fp = format!("SHA256:{}", "A".repeat(43));
        cfg_with_fingerprint(&fp).validate().expect("ok");
    }

    #[test]
    fn validate_rejects_md5_fingerprint() {
        let c = cfg_with_fingerprint("MD5:aa:bb:cc:dd");
        let err = c.validate().unwrap_err();
        assert!(err.to_string().contains("SHA256:"), "got: {err}");
    }

    #[test]
    fn validate_rejects_fingerprint_with_comment() {
        let fp = format!("SHA256:{} user@host (ED25519)", "A".repeat(43));
        let c = cfg_with_fingerprint(&fp);
        let err = c.validate().unwrap_err();
        assert!(err.to_string().contains("base64"), "got: {err}");
    }

    #[test]
    fn parse_duration_rejects_overflow() {
        assert!(parse_duration("999999999999999999d").is_err());
        assert!(parse_duration("18446744073709551615h").is_err());
        assert_eq!(parse_duration("1d").unwrap(), Duration::from_secs(86400));
    }

    #[test]
    fn import_ssh_config_is_opt_in() {
        let c: Config = toml::from_str("").unwrap();
        assert!(!c.defaults.import_ssh_config);
        assert!(!Defaults::default().import_ssh_config);
    }

    #[test]
    fn audit_rotation_defaults() {
        let c: Config = toml::from_str("").unwrap();
        assert_eq!(c.defaults.audit_max_bytes, 16 * 1024 * 1024);
        assert_eq!(c.defaults.audit_keep_files, 5);
    }

    #[test]
    fn the_sample_says_the_defaults() {
        let sample: Config = toml::from_str(include_str!("../hosts.example.toml")).unwrap();
        assert_eq!(
            format!("{:?}", sample.defaults),
            format!("{:?}", Defaults::default())
        );
        let nas = &sample.hosts["legacy-nas"];
        assert_eq!(nas.password_command.as_deref(), Some("pass show nas"));
    }

    fn two_hosts() -> Config {
        let raw = r#"
            [host.Web]
            addr = "web.lan"
            user = "root"
            [host.db]
            addr = "10.0.0.2"
            user = "ops"
            [host.db-admin]
            addr = "10.0.0.2"
            user = "root"
        "#;
        toml::from_str(raw).unwrap()
    }

    #[test]
    fn a_host_is_found_as_people_write_it() {
        let config = two_hosts();
        let find = |given| config.find(Some(given)).map(|t| t.name());
        for (given, found) in [
            ("Web", "Web"),
            (" web ", "Web"),
            ("WEB.lan", "Web"),
            ("bob@web", "bob@Web"),
            // Already who the config logs in as.
            ("root@web", "Web"),
        ] {
            assert_eq!(find(given).as_deref().ok(), Some(found), "{given}");
        }
        // Two hosts have this address: neither is a safe guess.
        let e = find("10.0.0.2").unwrap_err();
        assert_eq!(e.text, "unknown host '10.0.0.2'. Hosts: Web, db, db-admin");
        assert!(find("-oProxyCommand=x@web").is_err());
        assert!(find("a b@web").is_err());
    }

    #[test]
    fn a_call_without_a_host_needs_a_default() {
        let mut config = two_hosts();
        for none in [None, Some(""), Some("  ")] {
            let e = config.find(none).unwrap_err();
            assert_eq!(e.text, "`host` is missing. Hosts: Web, db, db-admin");
        }
        config.defaults.default_host = Some("db".into());
        assert_eq!(config.find(None).unwrap().host, "db");
    }

    #[test]
    fn a_change_of_the_file_is_seen_by_the_next_call() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosts.toml");
        let host = |name: &str| {
            format!("[host.{name}]\naddr = \"{name}\"\nuser = \"me\"\nauth = \"agent\"\n")
        };
        let file = ConfigFile::new(path.clone());
        assert!(file.find(Some("a")).unwrap_err().text.contains("no config"));

        std::fs::write(&path, host("a")).unwrap();
        assert_eq!(file.find(Some("a")).unwrap().1.host, "a");
        let before = file.current().unwrap();
        assert!(Arc::ptr_eq(&before, &file.current().unwrap()));

        std::fs::write(&path, host("a") + &host("b2")).unwrap();
        assert_eq!(file.find(Some("b2")).unwrap().1.host, "b2");

        // A file that no longer loads takes nothing away, and is named when
        // it may be the reason.
        std::fs::write(&path, host("a") + "[host.c\n").unwrap();
        assert_eq!(file.find(Some("b2")).unwrap().1.host, "b2");
        let e = file.find(Some("c")).unwrap_err();
        assert!(
            e.text.starts_with("unknown host 'c'") && e.text.contains("no longer loads"),
            "{e}"
        );
    }

    #[test]
    fn a_broken_file_does_not_show_its_passwords() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("hosts.toml");
        for (line, at) in [
            ("password = \"hunter2", 4),
            ("password = hunter2", 4),
            ("password = 'hunter2'\npassword = 'hunter2'", 5),
            ("password = 'hunter2' port = 22", 4),
            ("password = 7355608", 4),
        ] {
            let host = "[host.a]\naddr = \"10.0.0.1\"\nuser = \"me\"";
            std::fs::write(&path, format!("{host}\n{line}\n")).unwrap();
            let e = Config::load(&path).unwrap_err().text;
            assert!(!e.contains("hunter2") && !e.contains("7355608"), "{e}");
            assert!(e.contains(&format!("line {at}: ")), "{e}");
        }
    }

    #[test]
    fn a_file_that_waits_for_a_key_loads_once_it_is_there() {
        let dir = tempfile::tempdir().unwrap();
        let (path, key) = (dir.path().join("hosts.toml"), dir.path().join("key"));
        let shown = key.display();
        let host =
            format!("[host.a]\naddr = \"a\"\nuser = \"me\"\nauth = \"key\"\nkey = '{shown}'\n");
        std::fs::write(&path, host).unwrap();
        let file = ConfigFile::new(path);
        assert!(file.find(Some("a")).is_err());
        std::fs::write(&key, "").unwrap();
        assert_eq!(file.find(Some("a")).unwrap().1.host, "a");
    }

    /// `output` is from before 0.6.
    #[test]
    fn parse_full_toml() {
        let raw = r#"
            [defaults]
            output = "json"
            session_idle_timeout = "5m"

            [host.box1]
            addr = "10.0.0.1"
            user = "ops"
            port = 2222
            auth = "agent"
        "#;
        let c: Config = toml::from_str(raw).unwrap();
        assert_eq!(c.defaults.session_idle_timeout.0, Duration::from_secs(300));
        assert_eq!(c.hosts["box1"].port, 2222);
        assert!(matches!(c.hosts["box1"].auth, AuthMethod::Agent));
    }
}
