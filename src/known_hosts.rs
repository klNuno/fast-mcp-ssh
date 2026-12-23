//! Host key pins, kept in `~/.fast-mcp-ssh/known_hosts.toml` so that the ssh
//! client's own `~/.ssh/known_hosts` stays untouched.
//!
//! Many processes share the file: it is read at every new connection and
//! changed under a lock, or two of them would write over each other's pins.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::config_dir;
use crate::error::{Error, Result};

#[derive(Default, Debug, Serialize, Deserialize)]
struct Stored {
    #[serde(default)]
    host: BTreeMap<String, Entry>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Entry {
    fingerprint: String,
    /// Software the server announced, for instance `OpenSSH_for_Windows_9.5`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    server: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Pin {
    Match,
    Changed { expected: String },
    Unknown,
}

pub struct KnownHosts {
    path: PathBuf,
}

impl Default for KnownHosts {
    fn default() -> Self {
        Self::at(config_dir().join("known_hosts.toml"))
    }
}

impl KnownHosts {
    pub fn at(path: PathBuf) -> Self {
        Self { path }
    }

    /// Compares a key with its pin. An unreadable file is an error and never
    /// `Unknown`: under `tofu` that would pin whatever the server just sent.
    pub fn check(&self, host: &str, addr: &str, port: u16, fingerprint: &str) -> Result<Pin> {
        Ok(compare(&self.read()?, host, addr, port, fingerprint))
    }

    /// Pins a key seen for the first time. Another process may have pinned the
    /// host since `check`, so the answer is the one that holds in the end.
    pub fn pin(&self, host: &str, addr: &str, port: u16, fingerprint: &str) -> Result<Pin> {
        self.update(|stored| {
            let found = compare(stored, host, addr, port, fingerprint);
            if found == Pin::Unknown {
                stored.host.insert(
                    endpoint(addr, port),
                    Entry {
                        fingerprint: fingerprint.to_string(),
                        server: None,
                    },
                );
                return (Pin::Match, true);
            }
            (found, false)
        })
    }

    /// Remembers what software a pinned host runs.
    pub fn note_server(&self, addr: &str, port: u16, server: &str) -> Result<()> {
        if self.server(addr, port).as_deref() == Some(server) {
            return Ok(());
        }
        self.update(|stored| {
            let Some(entry) = stored.host.get_mut(&endpoint(addr, port)) else {
                return ((), false);
            };
            entry.server = Some(server.to_string());
            ((), true)
        })
    }

    pub fn server(&self, addr: &str, port: u16) -> Option<String> {
        self.read().ok()?.host.remove(&endpoint(addr, port))?.server
    }

    /// Addresses known to run Windows, as `addr:port`.
    pub fn windows(&self) -> Vec<String> {
        let Ok(stored) = self.read() else {
            return Vec::new();
        };
        stored
            .host
            .into_iter()
            .filter(|(_, e)| e.server.as_deref().is_some_and(is_windows))
            .map(|(name, _)| name)
            .collect()
    }

    fn read(&self) -> Result<Stored> {
        let raw = match std::fs::read_to_string(&self.path) {
            Ok(raw) => raw,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Stored::default()),
            Err(e) => return Err(self.trouble(e)),
        };
        toml::from_str(&raw).map_err(|e| {
            self.trouble(format!(
                "{e}. Move the file aside if you mean to start over"
            ))
        })
    }

    fn update<T>(&self, change: impl FnOnce(&mut Stored) -> (T, bool)) -> Result<T> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| self.trouble(e))?;
        }
        let lock = std::fs::File::create(self.path.with_extension("toml.lock"))
            .map_err(|e| self.trouble(e))?;
        lock.lock().map_err(|e| self.trouble(e))?;
        let mut stored = self.read()?;
        let (answer, changed) = change(&mut stored);
        if changed {
            write(&self.path, &stored).map_err(|e| self.trouble(e))?;
        }
        Ok(answer)
    }

    fn trouble(&self, why: impl std::fmt::Display) -> Error {
        Error::connect(format!("host key pins {}: {why}", self.path.display()))
    }
}

pub fn is_windows(server: &str) -> bool {
    server.to_ascii_lowercase().contains("windows")
}

/// Pins are kept by address. Files older than 0.2.0 kept them by alias.
fn compare(stored: &Stored, host: &str, addr: &str, port: u16, fingerprint: &str) -> Pin {
    let entry = stored
        .host
        .get(&endpoint(addr, port))
        .or_else(|| stored.host.get(host));
    match entry {
        Some(e) if e.fingerprint == fingerprint => Pin::Match,
        Some(e) => Pin::Changed {
            expected: e.fingerprint.clone(),
        },
        None => Pin::Unknown,
    }
}

fn endpoint(addr: &str, port: u16) -> String {
    format!("{addr}:{port}")
}

/// Written aside then renamed: a crash leaves the old file, never half of one.
fn write(path: &Path, stored: &Stored) -> std::io::Result<()> {
    let text = toml::to_string_pretty(stored).map_err(std::io::Error::other)?;
    let aside = path.with_extension("toml.tmp");
    std::fs::write(&aside, text)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&aside, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&aside, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store(dir: &tempfile::TempDir) -> KnownHosts {
        KnownHosts::at(dir.path().join("known_hosts.toml"))
    }

    #[test]
    fn a_pinned_key_matches_and_another_one_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let pins = store(&dir);
        assert_eq!(pins.check("a", "10.0.0.1", 22, "k1").unwrap(), Pin::Unknown);
        assert_eq!(pins.pin("a", "10.0.0.1", 22, "k1").unwrap(), Pin::Match);
        assert_eq!(pins.check("a", "10.0.0.1", 22, "k1").unwrap(), Pin::Match);
        let changed = Pin::Changed {
            expected: "k1".into(),
        };
        assert_eq!(pins.check("a", "10.0.0.1", 22, "k2").unwrap(), changed);
        // Pinning is not a way around the check.
        assert_eq!(pins.pin("a", "10.0.0.1", 22, "k2").unwrap(), changed);
    }

    #[test]
    fn two_processes_keep_each_others_pins() {
        let dir = tempfile::tempdir().unwrap();
        // Each process has its own store, opened before the other one writes.
        let threads: Vec<_> = (0..8)
            .map(|i| {
                let pins = store(&dir);
                std::thread::spawn(move || {
                    let addr = format!("10.0.0.{i}");
                    pins.pin("x", &addr, 22, "k").unwrap();
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let pins = store(&dir);
        for i in 0..8 {
            let addr = format!("10.0.0.{i}");
            assert_eq!(pins.check("x", &addr, 22, "k").unwrap(), Pin::Match);
        }
    }

    #[test]
    fn an_old_file_keyed_by_alias_still_counts() {
        let dir = tempfile::tempdir().unwrap();
        let pins = store(&dir);
        std::fs::write(&pins.path, "[host.box1]\nfingerprint = \"old\"\n").unwrap();
        assert_eq!(pins.check("box1", "a", 22, "old").unwrap(), Pin::Match);
        assert!(matches!(
            pins.check("box1", "a", 22, "new").unwrap(),
            Pin::Changed { .. }
        ));
    }

    #[test]
    fn a_broken_file_is_an_error_not_an_unknown_host() {
        let dir = tempfile::tempdir().unwrap();
        let pins = store(&dir);
        std::fs::write(&pins.path, "[host").unwrap();
        assert!(pins.check("a", "a", 22, "k").is_err());
        assert!(pins.pin("a", "a", 22, "k").is_err());
    }

    #[test]
    fn the_server_software_is_kept_with_the_pin() {
        let dir = tempfile::tempdir().unwrap();
        let pins = store(&dir);
        pins.note_server("a", 22, "OpenSSH_9").unwrap();
        assert_eq!(pins.server("a", 22), None, "nothing pinned, nothing noted");
        pins.pin("a", "a", 22, "k").unwrap();
        pins.note_server("a", 22, "OpenSSH_for_Windows_9.5")
            .unwrap();
        assert_eq!(pins.windows(), ["a:22"]);
        assert_eq!(pins.check("a", "a", 22, "k").unwrap(), Pin::Match);
    }
}
