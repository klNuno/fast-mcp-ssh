//! One SSH login: transport, host key, authentication.

use std::borrow::Cow;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use russh::client::{self, Handle};
use russh::keys::ssh_key::{Algorithm, EcdsaCurve, HashAlg};
use russh::keys::{PrivateKeyWithHashAlg, load_secret_key};
use russh::{Names, kex};
use zeroize::Zeroizing;

use crate::config::{AuthMethod, Defaults, Host, StrictHostKey};
use crate::error::{Error, Result};
use crate::known_hosts::{KnownHosts, Pin};

pub type SshHandle = Handle<Handler>;

/// russh refuses more than this.
const MAX_PACKET: u32 = 65_535;
const WINDOW: u32 = 8 * 1024 * 1024;
/// For `password_command`: a vault may have to start first.
const PASSWORD_LIMIT: Duration = Duration::from_secs(60);

/// russh's default without `ssh-rsa`, whose signatures are SHA-1. RSA host keys
/// still work through rsa-sha2.
const KEY_ALGORITHMS: &[Algorithm] = &[
    Algorithm::Ed25519,
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP256,
    },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP384,
    },
    Algorithm::Ecdsa {
        curve: EcdsaCurve::NistP521,
    },
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha512),
    },
    Algorithm::Rsa {
        hash: Some(HashAlg::Sha256),
    },
];

/// russh's default with groups 15 to 18, where russh 0.66 had them. 0.67 left
/// them out for what they cost a server, and some hosts take nothing else.
const KEY_EXCHANGES: &[kex::Name] = &[
    kex::MLKEM768X25519_SHA256,
    kex::CURVE25519,
    kex::CURVE25519_PRE_RFC_8731,
    kex::DH_GEX_SHA256,
    kex::DH_G18_SHA512,
    kex::DH_G17_SHA512,
    kex::DH_G16_SHA512,
    kex::DH_G15_SHA512,
    kex::DH_G14_SHA256,
    kex::EXTENSION_SUPPORT_AS_CLIENT,
    kex::EXTENSION_SUPPORT_AS_SERVER,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
];

/// What the handler learns during the handshake and russh does not hand back.
#[derive(Default)]
struct Learned {
    /// Why the host key was refused. russh only says that it was.
    refusal: Option<Error>,
    /// The version line of the server.
    server: String,
}

pub struct Handler {
    name: String,
    host: Host,
    strict: StrictHostKey,
    pins: Arc<KnownHosts>,
    learned: Arc<Mutex<Learned>>,
}

impl Handler {
    /// `Err` is a refusal, with the words for it.
    fn judge(&self, actual: &str) -> Result<()> {
        let Host { addr, port, .. } = &self.host;
        let found = match &self.host.known_host_fingerprint {
            Some(expected) if expected == actual => Pin::Match,
            Some(expected) => Pin::Changed {
                expected: expected.clone(),
            },
            None if self.strict == StrictHostKey::Off => Pin::Match,
            None => self.pins.check(&self.name, addr, *port, actual)?,
        };
        let found = if found == Pin::Unknown && self.strict == StrictHostKey::Tofu {
            // The one moment an attacker could take the host's place: leave a
            // trace of it.
            tracing::warn!(host = %self.name, fingerprint = %actual, "first connection, host key pinned");
            self.pins.pin(&self.name, addr, *port, actual)?
        } else {
            found
        };
        match found {
            Pin::Match => Ok(()),
            Pin::Changed { expected } => {
                let fix = if self.host.known_host_fingerprint.is_some() {
                    "corrects its known_host_fingerprint in hosts.toml".to_string()
                } else {
                    format!(
                        "removes [host.\"{addr}:{port}\"] from ~/.fast-mcp-ssh/known_hosts.toml"
                    )
                };
                Err(Error::connect(format!(
                    "the host key of '{}' changed: expected {expected}, got {actual}. \
                     This is what an attack looks like. If the host was reinstalled, the user \
                     checks the new key, then {fix}",
                    self.name
                )))
            }
            Pin::Unknown => Err(Error::connect(format!(
                "'{}' has no pinned host key and strict_host_key_checking is \"strict\". The user \
                 checks {actual} on the host, then sets it as known_host_fingerprint in hosts.toml",
                self.name
            ))),
        }
    }

    fn learned(&self) -> std::sync::MutexGuard<'_, Learned> {
        self.learned.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl client::Handler for Handler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        key: &russh::keys::PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        // A host certificate is pinned by the key it certifies.
        let actual = key.public_key().fingerprint(HashAlg::Sha256).to_string();
        let verdict = self.judge(&actual);
        let accepted = verdict.is_ok();
        self.learned().refusal = verdict.err();
        Ok(accepted)
    }

    async fn kex_done(
        &mut self,
        _shared_secret: Option<&[u8]>,
        _names: &Names,
        session: &mut client::Session,
    ) -> std::result::Result<(), Self::Error> {
        let line = String::from_utf8_lossy(session.remote_sshid());
        // `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3` is `OpenSSH_9.6p1`.
        let software = line.trim().splitn(3, '-').nth(2).unwrap_or("");
        self.learned().server = software.split_whitespace().next().unwrap_or("").to_string();
        Ok(())
    }
}

pub struct Login {
    pub handle: SshHandle,
    /// Software of the server, `OpenSSH_9.6p1`.
    pub server: String,
    /// The key that opened the door: the first one to try next time.
    pub key: Option<PathBuf>,
}

pub fn client_config(cfg: &Defaults) -> Arc<client::Config> {
    let mut config = client::Config::default();
    config.inactivity_timeout = Some(Duration::from_secs(300));
    config.keepalive_interval = Some(cfg.keepalive.0);
    config.keepalive_max = 3;
    config.maximum_packet_size = MAX_PACKET;
    config.window_size = WINDOW;
    config.nodelay = true;
    config.preferred.kex = Cow::Borrowed(KEY_EXCHANGES);
    config.preferred.key = Cow::Borrowed(KEY_ALGORITHMS);
    Arc::new(config)
}

/// Logs in. `via` is the connection to the jump host, when there is one.
pub async fn login(
    cfg: &Defaults,
    name: &str,
    host: &Host,
    pins: Arc<KnownHosts>,
    via: Option<&SshHandle>,
    last_key: Option<PathBuf>,
) -> Result<Login> {
    let limit = cfg.connect_timeout.0;
    let place = format!("{name} ({}:{})", host.addr, host.port);
    let learned = Arc::new(Mutex::new(Learned::default()));
    let handler = Handler {
        name: name.to_string(),
        host: host.clone(),
        strict: cfg.strict_host_key_checking,
        pins: Arc::clone(&pins),
        learned: Arc::clone(&learned),
    };
    let config = client_config(cfg);
    let connected = tokio::time::timeout(limit, async {
        match via {
            None => client::connect(config, (host.addr.as_str(), host.port), handler).await,
            Some(jump) => {
                let channel = jump
                    .channel_open_direct_tcpip(
                        host.addr.clone(),
                        u32::from(host.port),
                        "127.0.0.1",
                        0,
                    )
                    .await?;
                client::connect_stream(config, channel.into_stream(), handler).await
            }
        }
    })
    .await;
    let taken = std::mem::take(&mut *learned.lock().unwrap_or_else(PoisonError::into_inner));
    let mut handle = match connected {
        Ok(Ok(handle)) => handle,
        Ok(Err(e)) => {
            return Err(taken.refusal.unwrap_or_else(|| {
                Error::connect(format!("cannot connect to {place}: {}", plain(&e)))
            }));
        }
        Err(_) => {
            return Err(Error::connect(format!(
                "cannot connect to {place}: no answer in {} s. Is it on and reachable?",
                limit.as_secs()
            )));
        }
    };
    // Has its own limit: a vault can take longer to open than a host to answer.
    let password = match host.auth {
        AuthMethod::Password => password(name, host).await?,
        _ => Zeroizing::default(),
    };
    let login = authenticate(&mut handle, name, host, last_key, &password);
    let key = tokio::time::timeout(limit, login)
        .await
        .map_err(|_| Error::connect(format!("{place} did not answer the login")))??;
    if let Err(e) = pins.note_server(&host.addr, host.port, &taken.server) {
        tracing::warn!(error = %e, "server software not remembered");
    }
    Ok(Login {
        handle,
        server: taken.server,
        key,
    })
}

fn plain(e: &russh::Error) -> String {
    match e {
        russh::Error::IO(e) => e.to_string(),
        russh::Error::Disconnect => "the server closed the connection".into(),
        e => e.to_string(),
    }
}

async fn authenticate(
    handle: &mut SshHandle,
    name: &str,
    host: &Host,
    last_key: Option<PathBuf>,
    password: &str,
) -> Result<Option<PathBuf>> {
    let accepted = match host.auth {
        AuthMethod::Key => return with_keys(handle, name, host, last_key).await.map(Some),
        AuthMethod::Agent => with_agent(handle, &host.user).await?,
        AuthMethod::Password => handle
            .authenticate_password(&host.user, password)
            .await
            .map_err(|e| Error::connect(format!("login to {name}: {}", plain(&e))))?
            .success(),
    };
    if accepted {
        Ok(None)
    } else {
        Err(refused(name, host))
    }
}

fn refused(name: &str, host: &Host) -> Error {
    let what = match host.auth {
        AuthMethod::Key => "key",
        AuthMethod::Agent => "ssh-agent keys",
        AuthMethod::Password => "password",
    };
    Error::connect(format!(
        "{name} refused the {what} of user '{}'. The user has to fix it in hosts.toml or on the host",
        host.user
    ))
}

/// Tries each configured key, the one that worked last time first: a server
/// counts the wrong ones and closes after a few.
async fn with_keys(
    handle: &mut SshHandle,
    name: &str,
    host: &Host,
    last_key: Option<PathBuf>,
) -> Result<PathBuf> {
    let mut paths = host.all_keys();
    if let Some(at) = paths.iter().position(|p| Some(p) == last_key.as_ref()) {
        paths.swap(0, at);
    }
    let failed = |e: russh::Error| Error::connect(format!("login to {name}: {}", plain(&e)));
    let hash = handle
        .best_supported_rsa_hash()
        .await
        .map_err(failed)?
        .flatten();
    let mut last = refused(name, host);
    for path in paths {
        let key = match load_key(&path).await {
            Ok(key) => PrivateKeyWithHashAlg::new(Arc::new(key), hash),
            Err(e) => {
                last = e;
                continue;
            }
        };
        let result = handle
            .authenticate_publickey(&host.user, key)
            .await
            .map_err(failed)?;
        if result.success() {
            return Ok(path);
        }
        last = refused(name, host);
    }
    Err(last)
}

async fn load_key(path: &Path) -> Result<russh::keys::PrivateKey> {
    let owned = path.to_path_buf();
    tokio::task::spawn_blocking(move || load_secret_key(owned, None))
        .await
        .map_err(|e| Error::failed(e.to_string()))?
        .map_err(|e| Error::connect(format!("key {}: {e}", path.display())))
}

async fn password(name: &str, host: &Host) -> Result<Zeroizing<String>> {
    let Some(command) = &host.password_command else {
        return match &host.password {
            Some(p) => Ok(Zeroizing::new(p.expose().to_string())),
            None => Err(Error::connect(format!(
                "{name} logs in with a password and hosts.toml has none: the user adds `password` \
                 or `password_command` to [host.{name}], or switches it to a key"
            ))),
        };
    };
    #[cfg(windows)]
    let mut shell = {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let mut cmd = tokio::process::Command::new("cmd");
        // With /s it takes off the outer quotes, and leaves those in between.
        cmd.args(["/d", "/s", "/c"]);
        cmd.raw_arg(format!("\"{command}\""));
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd
    };
    #[cfg(not(windows))]
    let mut shell = {
        let mut sh = tokio::process::Command::new("sh");
        sh.arg("-c").arg(command);
        sh
    };
    shell.stdin(Stdio::null()).kill_on_drop(true);
    // Never its output, which may be the password.
    let failed = |why: String| {
        Error::connect(format!(
            "password_command of {name} gave no password ({why}). The user can run it in a \
             terminal to see more"
        ))
    };
    let out = match tokio::time::timeout(PASSWORD_LIMIT, shell.output()).await {
        Ok(out) => out.map_err(|e| failed(e.to_string()))?,
        Err(_) => return Err(failed(format!("no end in {} s", PASSWORD_LIMIT.as_secs()))),
    };
    let printed = Zeroizing::new(out.stdout);
    let first = printed.split(|b| matches!(b, b'\n' | b'\r')).next();
    match first.map(String::from_utf8_lossy) {
        Some(p) if out.status.success() && !p.is_empty() => Ok(Zeroizing::new(p.into_owned())),
        _ => Err(failed(out.status.to_string())),
    }
}

async fn with_agent(handle: &mut SshHandle, user: &str) -> Result<bool> {
    use russh::keys::agent::client::AgentClient;

    let trouble = |e: &dyn std::fmt::Display| Error::connect(format!("ssh-agent: {e}"));

    #[cfg(windows)]
    let mut agent = AgentClient::connect(
        tokio::net::windows::named_pipe::ClientOptions::new()
            .open(r"\\.\pipe\openssh-ssh-agent")
            .map_err(|e| trouble(&format!("{e}. Start the ssh-agent service")))?,
    );
    #[cfg(unix)]
    let mut agent = {
        let path =
            std::env::var("SSH_AUTH_SOCK").map_err(|_| trouble(&"SSH_AUTH_SOCK is not set"))?;
        let socket = tokio::net::UnixStream::connect(&path).await;
        AgentClient::connect(socket.map_err(|e| trouble(&format!("{path}: {e}")))?)
    };

    let identities = agent.request_identities().await.map_err(|e| trouble(&e))?;
    if identities.is_empty() {
        return Err(trouble(&"it holds no key"));
    }
    for identity in identities {
        let key = identity.public_key().into_owned();
        // Since OpenSSH 8.8, no host takes what an RSA key signs by default.
        let hash = match key.algorithm().is_rsa() {
            true => handle
                .best_supported_rsa_hash()
                .await
                .map_err(|e| trouble(&e))?
                .flatten(),
            false => None,
        };
        let result = handle
            .authenticate_publickey_with(user, key, hash, &mut agent)
            .await
            .map_err(|e| trouble(&e))?;
        if result.success() {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use russh::Preferred;

    use super::*;

    fn host(password: Option<&str>, command: Option<&str>) -> Host {
        let mut text = String::from("addr = \"a\"\nuser = \"u\"\nauth = \"password\"\n");
        if let Some(p) = password {
            text.push_str(&format!("password = \"{p}\"\n"));
        }
        if let Some(c) = command {
            text.push_str(&format!("password_command = '{c}'\n"));
        }
        toml::from_str(&text).unwrap()
    }

    #[test]
    fn no_key_exchange_is_lost() {
        let ours = client_config(&Defaults::default());
        let ours: Vec<_> = ours.preferred.kex.iter().map(AsRef::as_ref).collect();
        for theirs in Preferred::DEFAULT.kex.iter() {
            assert!(ours.contains(&theirs.as_ref()), "{theirs:?}");
        }
        for group in 14..=18 {
            let name = format!("diffie-hellman-group{group}-sha");
            assert!(ours.iter().any(|n| n.starts_with(&name)), "{name}");
        }
    }

    #[tokio::test]
    async fn a_password_comes_from_the_config_or_from_a_command() {
        let get = async |h: Host| password("box", &h).await.map(|p| p.to_string());
        assert_eq!(get(host(Some("pw"), None)).await.unwrap(), "pw");
        assert_eq!(
            get(host(Some("pw"), Some("echo fresh"))).await.unwrap(),
            "fresh"
        );
        // Its quotes reach the shell as they are written.
        let quoted = get(host(None, Some(r#"echo "a  b""#))).await.unwrap();
        assert_eq!(quoted.trim_matches('"'), "a  b");
        assert!(get(host(None, None)).await.is_err());
        let failed = get(host(None, Some("echo leaked&& exit 3")))
            .await
            .unwrap_err();
        assert!(!failed.text.contains("leaked"), "{failed}");
        assert!(!format!("{:?}", host(Some("pw"), None)).contains("pw\""));
    }
}
