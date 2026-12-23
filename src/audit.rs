//! One NDJSON line per call, in a file every process appends to.
//!
//! Each line is one `write` on a file opened for it: appends of one buffer do
//! not mix, and a file another process has just rotated is never held open.

use std::borrow::Cow;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use regex::{Captures, Regex};
use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::config::{Defaults, Target};
use crate::error::{Error, Kind};

/// A script passed as a command can be long; its start is enough to know it.
const MAX_CMD: usize = 16 * 1024;

/// What a call did. Fill what is known, close with `..Default::default()`.
#[derive(Default)]
pub struct Record<'a> {
    pub user: Option<&'a str>,
    /// The command, or `source -> destination` for a copy.
    pub cmd: &'a str,
    pub exit_code: Option<i32>,
    pub took: Option<Duration>,
    /// Bytes sent to the host.
    pub bytes_in: Option<u64>,
    /// Bytes received from the host.
    pub bytes_out: Option<u64>,
    pub error: Option<&'a Error>,
}

#[derive(Serialize)]
struct Line<'a> {
    ts: String,
    host: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<&'a str>,
    tool: &'a str,
    cmd: Cow<'a, str>,
    exit_code: Option<i32>,
    duration_ms: Option<u128>,
    bytes_in: Option<u64>,
    bytes_out: Option<u64>,
    blocked: Option<&'a str>,
    error: Option<Cow<'a, str>>,
}

/// The line of a call under way. One is written whatever happens: a caller
/// that leaves in the middle drops this.
pub struct Entry<'a> {
    cfg: &'a Defaults,
    target: &'a Target,
    tool: &'a str,
    cmd: &'a str,
    started: Instant,
    open: bool,
}

impl<'a> Entry<'a> {
    pub fn new(cfg: &'a Defaults, target: &'a Target, tool: &'a str, cmd: &'a str) -> Self {
        Self {
            cfg,
            target,
            tool,
            cmd,
            started: Instant::now(),
            open: true,
        }
    }

    /// Writes the line. `rec` holds what is new: how it ended.
    pub fn end(mut self, rec: Record<'_>) {
        self.close(rec);
    }

    fn close(&mut self, rec: Record<'_>) {
        self.open = false;
        let rec = Record {
            user: self.target.user.as_deref(),
            cmd: self.cmd,
            took: rec.took.or_else(|| Some(self.started.elapsed())),
            ..rec
        };
        write(self.cfg, &self.target.host, self.tool, rec);
    }
}

impl Drop for Entry<'_> {
    fn drop(&mut self) {
        if self.open {
            let left = Error::failed("the caller left before the end");
            self.close(Record {
                error: Some(&left),
                ..Record::default()
            });
        }
    }
}

/// Never fails a call: a log that cannot be written is reported on stderr.
pub fn write(cfg: &Defaults, host: &str, tool: &str, rec: Record<'_>) {
    if !cfg.audit_log {
        return;
    }
    let error = rec.error.map(|e| e.text.as_str());
    let line = Line {
        ts: OffsetDateTime::now_utc()
            .format(&Rfc3339)
            .unwrap_or_default(),
        host,
        user: rec.user,
        tool,
        cmd: scrub(shorten(rec.cmd)),
        exit_code: rec.exit_code,
        duration_ms: rec.took.map(|d| d.as_millis()),
        bytes_in: rec.bytes_in,
        bytes_out: rec.bytes_out,
        blocked: error.filter(|_| rec.error.is_some_and(|e| e.kind == Kind::Blocked)),
        error: error.map(|e| scrub(Cow::Borrowed(e))),
    };
    let done = serde_json::to_vec(&line)
        .map_err(std::io::Error::from)
        .and_then(|mut bytes| {
            bytes.push(b'\n');
            append(&cfg.audit_log_path, &bytes)
        })
        .and_then(|size| {
            if cfg.audit_max_bytes > 0 && size >= cfg.audit_max_bytes {
                rotate(
                    &cfg.audit_log_path,
                    cfg.audit_max_bytes,
                    cfg.audit_keep_files,
                )?;
            }
            Ok(())
        });
    if let Err(e) = done {
        tracing::error!(error = %e, path = %cfg.audit_log_path.display(), "audit log not written");
    }
}

/// Appends and returns the size of the file.
fn append(path: &Path, bytes: &[u8]) -> std::io::Result<u64> {
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = match opts.open(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            opts.open(path)?
        }
        opened => opened?,
    };
    file.write_all(bytes)?;
    Ok(file.metadata()?.len())
}

/// Moves `audit.log` to `.1`, `.1` to `.2` and so on; `keep == 0` throws the
/// old content away. The size is read again under the lock, because another
/// process may just have done it.
fn rotate(path: &Path, max: u64, keep: usize) -> std::io::Result<()> {
    let generation = |n: usize| {
        let mut p = path.to_path_buf().into_os_string();
        p.push(format!(".{n}"));
        PathBuf::from(p)
    };
    let lock = std::fs::File::create(path.with_extension("log.lock"))?;
    lock.lock()?;
    if std::fs::metadata(path)?.len() < max {
        return Ok(());
    }
    if keep == 0 {
        return std::fs::remove_file(path);
    }
    for n in (1..keep).rev() {
        let from = generation(n);
        if from.exists() {
            std::fs::rename(from, generation(n + 1))?;
        }
    }
    std::fs::rename(path, generation(1))
}

fn shorten(cmd: &str) -> Cow<'_, str> {
    if cmd.len() <= MAX_CMD {
        return Cow::Borrowed(cmd);
    }
    let mut end = MAX_CMD;
    while !cmd.is_char_boundary(end) {
        end -= 1;
    }
    Cow::Owned(format!("{} [+{} bytes]", &cmd[..end], cmd.len() - end))
}

/// Hides the credentials a command line usually carries: `mysql -pSECRET`,
/// `sshpass -p SECRET`, `--password=`, `Bearer`, `AWS_*=`. Best effort.
fn scrub(text: Cow<'_, str>) -> Cow<'_, str> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(
            r#"(?ix)
            # `-p` means a password for these programs only: `git rev-parse`,
            # `mkdir -p` and `ssh -p 22` are not theirs.
            (?P<keep> \b(?:mysql|mariadb)[a-z-]*\b [^|;&\n]*? \s | \bsshpass\s+ )
                (?: -p[^\s'"]+ | -p\s+\S+ )
            | --(?:password|token|secret|api[-_]?key)[=\s]\S+
            | (?:password|token|secret|api[-_]?key)=\S+
            | Bearer\s+\S+
            | Authorization:[^'"\n]*
            | (?:AWS|GCP|AZURE|GITHUB|GITLAB|VAULT|STRIPE|TWILIO|SLACK|HF)_[A-Z0-9_]*(?:TOKEN|KEY|SECRET|PASSWORD|PASS)\s*=\s*\S+
            "#,
        )
        .expect("scrub pattern compiles")
    });
    if !re.is_match(&text) {
        return text;
    }
    let hidden = re.replace_all(&text, |c: &Captures<'_>| {
        format!("{}[REDACTED]", c.name("keep").map_or("", |m| m.as_str()))
    });
    Cow::Owned(hidden.into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scrubbed(s: &str) -> String {
        scrub(Cow::Borrowed(s)).into_owned()
    }

    fn log_in(dir: &tempfile::TempDir) -> Defaults {
        Defaults {
            audit_log_path: dir.path().join("audit.log"),
            ..Defaults::default()
        }
    }

    #[test]
    fn hides_credentials() {
        for (cmd, secret) in [
            ("mysql -uroot -phunter2 -e 'select 1'", "hunter2"),
            ("mysqldump --all -phunter2 > x", "hunter2"),
            ("sshpass -p hunter2 ssh box", "hunter2"),
            ("sshpass -phunter2 ssh box", "hunter2"),
            ("foo --password=hunter2", "hunter2"),
            ("foo --token hunter2", "hunter2"),
            (
                "curl -H 'Authorization: Bearer eyJ.x.y' https://api/",
                "eyJ",
            ),
            ("AWS_SECRET_ACCESS_KEY=abcd1234 aws s3 ls", "abcd1234"),
        ] {
            let out = scrubbed(cmd);
            assert!(!out.contains(secret), "{cmd} -> {out}");
            assert!(out.contains("[REDACTED]"), "{cmd} -> {out}");
        }
    }

    #[test]
    fn leaves_ordinary_commands_alone() {
        for cmd in [
            "ls -la /etc",
            "git rev-parse --show-toplevel",
            "mkdir -p /srv/app",
            "ssh -p 2222 box",
            "powershell Get-Process",
            "tar -pxf a.tar && rsync -avz --partial a b",
            "grep mysql-server /var/log/dpkg.log",
        ] {
            assert_eq!(scrubbed(cmd), cmd);
        }
    }

    #[test]
    fn a_line_says_what_happened() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = log_in(&dir);
        write(
            &cfg,
            "box",
            "exec",
            Record {
                cmd: "uptime",
                exit_code: Some(0),
                took: Some(Duration::from_millis(12)),
                bytes_out: Some(42),
                ..Default::default()
            },
        );
        let refused = Error::blocked("rm-rf-root", "no");
        write(
            &cfg,
            "box",
            "exec",
            Record {
                cmd: "rm -rf /",
                error: Some(&refused),
                ..Default::default()
            },
        );
        let text = std::fs::read_to_string(&cfg.audit_log_path).unwrap();
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(lines[0]["cmd"], "uptime");
        assert_eq!(lines[0]["duration_ms"], 12);
        assert_eq!(lines[0]["blocked"], serde_json::Value::Null);
        assert_eq!(lines[1]["blocked"], "blocked by guard 'rm-rf-root': no");
        assert_eq!(lines[1]["error"], lines[1]["blocked"]);
    }

    #[test]
    fn a_call_cut_short_leaves_its_line() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = log_in(&dir);
        let target = Target {
            host: "box".into(),
            user: Some("bob".into()),
        };
        drop(Entry::new(&cfg, &target, "exec", "sleep 100"));
        Entry::new(&cfg, &target, "exec", "true").end(Record {
            exit_code: Some(0),
            ..Record::default()
        });
        let text = std::fs::read_to_string(&cfg.audit_log_path).unwrap();
        let lines: Vec<_> = text.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("the caller left") && lines[0].contains("\"user\":\"bob\""));
        assert!(lines[1].contains("\"exit_code\":0") && lines[1].contains("\"error\":null"));
    }

    #[test]
    fn processes_rotating_together_lose_no_line() {
        let dir = tempfile::tempdir().unwrap();
        let threads: Vec<_> = (0..4)
            .map(|t| {
                let cfg = Defaults {
                    audit_max_bytes: 4096,
                    audit_keep_files: 100,
                    ..log_in(&dir)
                };
                std::thread::spawn(move || {
                    for i in 0..100 {
                        let cmd = format!("t{t}-{i}");
                        let rec = Record {
                            cmd: &cmd,
                            ..Default::default()
                        };
                        write(&cfg, "box", "exec", rec);
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let mut seen = 0;
        for entry in std::fs::read_dir(dir.path()).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_some_and(|e| e == "lock") {
                continue;
            }
            for line in std::fs::read_to_string(path).unwrap().lines() {
                serde_json::from_str::<serde_json::Value>(line).unwrap();
                seen += 1;
            }
        }
        assert_eq!(seen, 400);
    }

    #[test]
    fn a_long_script_is_cut() {
        let long = "é".repeat(MAX_CMD);
        let short = shorten(&long);
        assert!(short.len() < MAX_CMD + 40);
        assert!(short.ends_with(&format!("[+{} bytes]", long.len() - MAX_CMD)));
    }
}
