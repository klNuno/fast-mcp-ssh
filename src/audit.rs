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
use crate::remote::Command;

/// A script passed as a command can be long; its start is enough to know it.
const MAX_CMD: usize = 16 * 1024;

/// What a call did. Fill what is known, close with `..Default::default()`.
#[derive(Default)]
pub struct Record<'a> {
    pub user: Option<&'a str>,
    /// The command, or `source -> destination` for a copy.
    pub cmd: &'a str,
    pub cwd: Option<&'a str>,
    pub shell: Option<&'a str>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    cwd: Option<Cow<'a, str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    shell: Option<Cow<'a, str>>,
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
    command: Command<'a>,
    /// Size of what the command is given to read.
    stdin: Option<u64>,
    started: Instant,
    open: bool,
}

impl<'a> Entry<'a> {
    pub fn new(cfg: &'a Defaults, target: &'a Target, tool: &'a str, cmd: &'a str) -> Self {
        Self {
            cfg,
            target,
            tool,
            command: Command {
                cmd,
                ..Command::default()
            },
            stdin: None,
            started: Instant::now(),
            open: true,
        }
    }

    pub fn exec(
        cfg: &'a Defaults,
        target: &'a Target,
        command: Command<'a>,
        stdin: Option<&str>,
    ) -> Self {
        let mut entry = Self::new(cfg, target, "exec", command.cmd);
        entry.command = command;
        entry.stdin = stdin.map(|text| text.len() as u64);
        entry
    }

    /// Writes the line. `rec` holds what is new: how it ended.
    pub fn end(mut self, rec: Record<'_>) {
        self.close(rec);
    }

    /// The same for a first step: what follows has its own line, unless
    /// nothing does.
    pub fn step<T>(mut self, done: &Result<T, Error>) {
        self.open = false;
        if let Err(e) = done {
            self.close(Record {
                error: Some(e),
                ..Record::default()
            });
        }
    }

    fn close(&mut self, rec: Record<'_>) {
        self.open = false;
        let rec = Record {
            user: self.target.user.as_deref(),
            cmd: self.command.cmd,
            cwd: self.command.cwd,
            shell: self.command.shell,
            bytes_in: rec.bytes_in.or(self.stdin),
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
        cmd: scrub(shorten(rec.cmd, MAX_CMD)),
        cwd: rec.cwd.map(|cwd| scrub(Cow::Borrowed(cwd))),
        shell: rec.shell.map(|shell| scrub(Cow::Borrowed(shell))),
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
    let size = match std::fs::metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => 0,
        meta => meta?.len(),
    };
    if size < max {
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

pub fn shorten(cmd: &str, max: usize) -> Cow<'_, str> {
    if cmd.len() <= max {
        return Cow::Borrowed(cmd);
    }
    let mut end = max;
    while !cmd.is_char_boundary(end) {
        end -= 1;
    }
    Cow::Owned(format!("{} [+{} bytes]", &cmd[..end], cmd.len() - end))
}

/// Hides the credentials a command line usually carries: `mysql -pSECRET`,
/// `curl -u me:SECRET`, `--password=`, `TOKEN=`, `https://me:SECRET@box`. Best
/// effort.
fn scrub(text: Cow<'_, str>) -> Cow<'_, str> {
    static RE: OnceLock<([[Regex; 2]; 2], Regex)> = OnceLock::new();
    let (options, anywhere) = RE.get_or_init(|| {
        let regex = |pattern: String| Regex::new(&pattern).expect("scrub pattern compiles");
        // A value: quoted, or up to the next blank.
        let value = r#"('[^']*' | "[^"]*" | [^\s'"|;&]+)"#;
        let name = "(?:password|passwd|_pwd|passphrase|token|secret \
                    |(?:api|access|private|secret)[-_]?key)";
        // Around a name or a value in JSON, itself in quotes or not.
        let quotes = r#"[\\"']*"#;
        // The arguments of one command, on several lines or not.
        let args = r#"(?: [\\`]\n | '[^']*' | "[^"]*" | [^|;&\n] )*"#;
        // `-p` means a password for these programs only: `git rev-parse`,
        // `mkdir -p` and `ssh -p 22` are not theirs.
        let options = [
            [
                format!(r"(?ix) \b(?:mysql|mariadb)[a-z-]*\b {args}"),
                format!(r"(?ix) \s -p {value}"),
            ],
            [
                format!(r"(?ix) \bcurl\b {args}"),
                format!(r"(?ix) \s (?: -[a-z]*u | --(?:proxy-)?user[=\s] ) \s* {value}"),
            ],
        ];
        // One group in each case: what to hide.
        let anywhere = format!(
            r#"(?ix)
              \bsshpass\s+ -p\s* {value}
            | --[a-z-]*{name} [=\s]\s* {value}
            | {name} {quotes} \s*[=:]\s* \\* {value}
            | Authorization {quotes} \s*[=:]\s* {quotes} ([^\s'"][^'"\n]*)
            | Bearer\s+ ([^\s'"]+)
            | (?-i: \b (?:[A-Z][A-Z0-9_]*_KEY(?:_BASE)? | (?:[A-Z][A-Z0-9_]*_)?PASS) ) = {value}
            | ://[^\s/@:'"]*: ([^\s/@'"]+) @
            | \b((?:gh[pousr]_|github_pat_|glpat-)[a-z0-9_-]{{10,}})
            "#
        );
        (options.map(|pair| pair.map(regex)), regex(anywhere))
    });
    let mut text = text;
    for [command, option] in options {
        if command.is_match(&text) {
            let hidden = command.replace_all(&text, |found: &Captures<'_>| {
                hide(option, &found[0]).into_owned()
            });
            text = Cow::Owned(hidden.into_owned());
        }
    }
    if anywhere.is_match(&text) {
        text = Cow::Owned(hide(anywhere, &text).into_owned());
    }
    text
}

/// Replaces what the group of each match holds.
fn hide<'t>(secrets: &Regex, text: &'t str) -> Cow<'t, str> {
    secrets.replace_all(text, |found: &Captures<'_>| {
        let mut groups = found.iter().flatten();
        match (groups.next(), groups.next()) {
            (Some(all), Some(secret)) => {
                let before = &all.as_str()[..secret.start() - all.start()];
                let after = &all.as_str()[secret.end() - all.start()..];
                format!("{before}[REDACTED]{after}")
            }
            _ => "[REDACTED]".to_string(),
        }
    })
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
            ("mysql -u root -p'two words' -e x", "words"),
            ("foo --password='two words' x", "words"),
            ("foo --db-password \"two words\" x", "words"),
            ("PGPASSWORD=hunter2 psql -h db", "hunter2"),
            ("curl -u bob:hunter2 https://api/", "hunter2"),
            ("curl -fsSu 'bob:hunter2' https://api/", "hunter2"),
            ("curl --user=bob:hunter2 https://api/", "hunter2"),
            (
                "curl -H 'Authorization: Bearer hunter2' -u a:b x",
                "hunter2",
            ),
            ("curl -H 'X-Api-Key: hunter2' https://api/", "hunter2"),
            ("curl -d '{\"password\": \"hunter2\"}' x", "hunter2"),
            ("git clone https://bob:hunter2@git.example/x", "hunter2"),
            ("git clone https://ghp_abcdefghijkl@git.example/x", "ghp_"),
            ("SECRET_KEY=hunter2 ./run", "hunter2"),
            ("export JWT_SECRET_KEY='hunter2'", "hunter2"),
            ("DB_PASS=hunter2 ./run", "hunter2"),
            ("PASS=hunter2; login", "hunter2"),
            ("SIGNING_KEY=hunter2 ./run", "hunter2"),
            ("SECRET_KEY_BASE=hunter2 ./run", "hunter2"),
            ("cryptsetup --passphrase hunter2", "hunter2"),
            (r#"curl -d "{\"password\": \"hunter2\"}" x"#, "hunter2"),
            (r#"curl -d '{"Authorization": "hunter2"}' x"#, "hunter2"),
            ("iwr x -Headers @{Authorization='Basic hunter2'}", "hunter2"),
            ("curl -u bob:hunter1 -u al:hunter2 https://api/", "hunter"),
            ("mysql -phunter1 -phunter2 -e x", "hunter"),
            ("curl 'https://api/?a=1&b=2' -u bob:hunter2", "hunter2"),
            ("curl -s \\\n  -u bob:hunter2 https://api/", "hunter2"),
            ("docker exec mysql curl -u bob:hunter2 http://x", "hunter2"),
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
            "curl -fsSL https://example.com/x -o out",
            "docker run --user 1000:1000 -p 80:80 web",
            "rsync a user@web:/x && ssh git@github.com",
            "PWD=/srv make COMPASS=north bypass=1",
            "pass show web && ssh-keygen -y -f key",
        ] {
            assert_eq!(scrubbed(cmd), cmd);
        }
        // The rest of the line stays readable.
        assert_eq!(
            scrubbed("curl -sS -u bob:x https://api/v1 | jq ."),
            "curl -sS -u [REDACTED] https://api/v1 | jq ."
        );
        assert_eq!(
            scrubbed("git clone https://bob:x@git.example/a b"),
            "git clone https://bob:[REDACTED]@git.example/a b"
        );
        assert_eq!(
            scrubbed("curl -H 'Authorization: Basic x' https://api/"),
            "curl -H 'Authorization: [REDACTED]' https://api/"
        );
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
    fn a_log_that_another_process_has_just_moved_is_fine() {
        let dir = tempfile::tempdir().unwrap();
        rotate(&dir.path().join("audit.log"), 1, 3).unwrap();
    }

    #[test]
    fn a_long_script_is_cut() {
        let long = "é".repeat(MAX_CMD);
        let short = shorten(&long, MAX_CMD);
        assert!(short.len() < MAX_CMD + 40);
        assert!(short.ends_with(&format!("[+{} bytes]", long.len() - MAX_CMD)));
    }
}
