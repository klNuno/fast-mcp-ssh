//! The line really sent to a host: the caller's command, wrapped for its
//! directory, its user and its shell.
//!
//! This is what spares the agents three layers of quotes. They write the
//! command once, as they would type it on the host.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bytes::{Buf, Bytes};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::output::size;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Os {
    #[default]
    Posix,
    Windows,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Command<'a> {
    pub cmd: &'a str,
    pub cwd: Option<&'a str>,
    /// Who runs it, when it is not the user the connection logs in with.
    pub user: Option<&'a str>,
    pub shell: Option<&'a str>,
}

/// What goes over the wire.
#[derive(Debug, PartialEq, Eq)]
pub struct Sent {
    pub line: String,
    /// Written to the command's stdin before anything of the caller's: a
    /// script for the shells that read it there.
    pub script: Vec<u8>,
    /// Its stderr starts with its process group, see [`take_group`]: a signal
    /// sent the usual way would not reach it.
    pub tells_group: bool,
}

/// `cmd.exe` refuses longer command lines.
const CMD_EXE_MAX: usize = 8191;
/// So does Linux for one argument, and the login shell gets the line as one.
/// Twice that would cost the connection.
const LINE_MAX: usize = 128 * 1024;

/// Shells that take a script as `-c 'text'`, which leaves stdin free.
const SH_FAMILY: &[&str] = &["sh", "bash", "zsh", "dash", "ksh", "ash", "fish"];
const WINDOWS_SHELLS: &[&str] = &["powershell", "pwsh", "cmd"];

/// Runs `$2` in the login shell of user `$1`, from its home. `setpriv` keeps
/// the process in sshd's group, so a kill reaches it; `su` is for hosts that
/// do not have a recent one.
const AS_USER: &str = r#"g=$(id -g "$1") || exit 1
case "$(setpriv --help 2>&1)" in *reset-env*) exec setpriv --reuid "$1" --regid "$g" --init-groups --reset-env sh -c "$3" sh "$2";; esac
exec su - "$1" -c "$2""#;

const AS_USER_SUDO: &str = r#"exec sudo -n -H -u "$1" sh -c "$3" sh "$2""#;

const IN_LOGIN_SHELL: &str =
    r#"cd; case "$SHELL" in ""|*/nologin|*/false) SHELL=/bin/sh;; esac; exec "$SHELL" -lc "$1""#;

/// A login shell may print a greeting, which would break the SFTP protocol.
const IN_PLAIN_SHELL: &str = r#"cd; exec sh -c "$1""#;

const SFTP_SERVER: &str = "for d in /usr/lib/openssh /usr/libexec/openssh /usr/lib/ssh /usr/libexec /usr/lib/misc; do \
     [ -x $d/sftp-server ] && exec $d/sftp-server; done; exit 127";

/// Becomes `$1`, as the host would have run it, once its process group is
/// told between two bytes that programs do not print.
const TELL_GROUP: &str = r#"printf '\036%s\036\n' "$$" >&2; exec "${SHELL:-/bin/sh}" -c "$1""#;
const MARK: u8 = 0x1e;

/// Asks for nothing but text on stdout and stderr: `-InputFormat None` leaves
/// stdin to the script, `-Command` (and not `-EncodedCommand`) keeps errors
/// out of CLIXML, and no `$` survives a default shell that is PowerShell too.
const POWERSHELL_ARGS: &str = "-NoProfile -NonInteractive -InputFormat None \
     -Command \"iex ([Console]::In.ReadLine())\"";

impl<'a> Command<'a> {
    /// The text the guards judge: all that the caller chose.
    pub fn guarded(&self) -> String {
        let mut text = String::new();
        if let Some(cwd) = self.cwd {
            text = format!("cd {cwd}\n");
        }
        if let Some(shell) = self.shell {
            text = format!("{text}{shell}\n");
        }
        text + self.cmd
    }

    /// The shell without the `-c` that people write out of habit: where the
    /// command goes is decided here.
    fn shell(&self) -> Option<&'a str> {
        let shell = self.shell?.trim();
        let last = shell.rsplit(char::is_whitespace).next()?;
        let is_word = ["-c", "/c", "-command"]
            .iter()
            .any(|habit| last.eq_ignore_ascii_case(habit));
        // As in `bash -lc`.
        let is_letter = last.starts_with('-')
            && last.ends_with('c')
            && last[1..].bytes().all(|b| b.is_ascii_alphabetic())
            && shell
                .split_whitespace()
                .any(|word| SH_FAMILY.contains(&program(word)));
        let habit = match (is_word, is_letter) {
            (true, _) => last.len(),
            (_, true) => 1,
            _ => 0,
        };
        let shell = shell[..shell.len() - habit].trim_end();
        (!shell.is_empty()).then_some(shell)
    }

    /// Whether a shell reads what comes on stdin, as with `bash -s`: it is
    /// then a command like any other.
    pub fn feeds_a_shell(&self) -> bool {
        let is_shell = |word: &str| {
            let name = program(word);
            SH_FAMILY.contains(&name) || WINDOWS_SHELLS.contains(&name)
        };
        // Those that run `cmd` themselves leave stdin to it.
        let shell = self.shell.filter(|shell| !is_shell(shell)).unwrap_or("");
        let apart = |c: char| c.is_whitespace() || "|;&()<>`'\"".contains(c);
        let words = shell.split(apart).chain(self.cmd.split(apart));
        // `sudo -i` and `sudo -u bob -s` open one too.
        let (mut to_sudo, mut before) = (false, "");
        words.filter(|word| !word.is_empty()).any(|word| {
            let before = std::mem::replace(&mut before, word);
            to_sudo &= word.starts_with('-') || wants_a_value(before);
            if to_sudo && opens_a_shell(word) {
                return true;
            }
            let name = program(word);
            to_sudo |= matches!(name, "sudo" | "doas");
            is_shell(word) || matches!(name, "csh" | "tcsh" | "ssh" | "su")
        })
    }

    /// `signals` is false for a host that does not pass them on.
    pub fn build(&self, os: Os, login: &str, signals: bool) -> Result<Sent> {
        if self.cmd.contains('\0') || self.cwd.is_some_and(|d| d.contains(['\0', '\n'])) {
            return Err(Error::usage("a command or a folder cannot hold a NUL byte"));
        }
        match os {
            Os::Posix => self.posix(login, signals),
            Os::Windows => self.windows(login),
        }
    }

    fn posix(&self, login: &str, signals: bool) -> Result<Sent> {
        let mut script = Vec::new();
        let mut line = match self.shell() {
            None => self.cmd.to_string(),
            Some(shell) if SH_FAMILY.contains(&program(shell)) => {
                format!("{shell} -c {}", quote(self.cmd))
            }
            Some(other) => {
                script = lines_of(self.cmd);
                other.to_string()
            }
        };
        if let Some(cwd) = self.cwd {
            line = format!("cd {} || exit 1\n{line}", quote_path(cwd));
        }
        let user = self.user.filter(|u| *u != login);
        if let Some(user) = user {
            line = as_user(user, login, &line, IN_LOGIN_SHELL);
        }
        // The host sends them with the rights of the login.
        let tells_group = !signals || (user.is_some() && login != "root");
        if tells_group {
            line = format!("exec sh -c {} sh {}", quote(TELL_GROUP), quote(&line));
        }
        if line.len() >= LINE_MAX {
            return Err(Error::usage(format!(
                "a host takes a command of {} at most, and this one is sent as {}: run `bash -s` \
                 with it as `stdin`, or `put` it there as a file and run that",
                size(LINE_MAX as u64),
                size(line.len() as u64)
            )));
        }
        Ok(Sent {
            line,
            script,
            tells_group,
        })
    }

    fn windows(&self, login: &str) -> Result<Sent> {
        if let Some(user) = self.user.filter(|u| *u != login) {
            return Err(Error::usage(format!(
                "this host runs Windows, where a command cannot switch to '{user}': \
                 leave `{user}@` out, or add a host that logs in as that user"
            )));
        }
        // cmd.exe stops at the first line, so several lines can only be meant
        // for PowerShell.
        let cmd = self.cmd.trim();
        let several = cmd.contains('\n');
        let shell = self
            .shell()
            .unwrap_or(if several { "powershell" } else { "" });
        let cd = |rest: &str| match self.cwd {
            // After `&&`, only the first command of the line would wait for it.
            Some(cwd) => format!("cd /d \"{}\" || exit 1 & {rest}", windows_path(cwd)),
            None => rest.to_string(),
        };
        let sent = match program(shell) {
            "cmd" if several => {
                return Err(Error::usage(
                    "cmd.exe reads one line: join them with `&`, or leave `shell` out to run \
                     them in PowerShell",
                ));
            }
            "cmd" if shell.contains(char::is_whitespace) => {
                let line = format!("{shell} /s /c ^\"{}^\"", through_cmd(cmd));
                (cd(&line), Vec::new())
            }
            "" | "cmd" => (cd(cmd), Vec::new()),
            "powershell" | "pwsh" => (format!("{shell} {POWERSHELL_ARGS}"), self.powershell()),
            _ => (cd(shell), lines_of(self.cmd)),
        };
        let sent = Sent {
            line: sent.0,
            script: sent.1,
            tells_group: false,
        };
        if sent.line.len() > CMD_EXE_MAX {
            return Err(Error::usage(format!(
                "cmd.exe takes {CMD_EXE_MAX} characters at most and this command has {}: \
                 pass `shell`: \"powershell\", which has no such limit",
                sent.line.len()
            )));
        }
        Ok(sent)
    }

    /// One ASCII line whatever the script holds, so no code page can alter
    /// it. The exit code is the one of the last command, as in a shell.
    fn powershell(&self) -> Vec<u8> {
        let mut script = String::new();
        if let Some(cwd) = self.cwd {
            let cwd = match cwd.strip_prefix('~') {
                Some("") => "$HOME".to_string(),
                Some(rest) => format!("(Join-Path $HOME {})", ps_quote(rest)),
                None => ps_quote(cwd),
            };
            script = format!("Set-Location -ErrorAction Stop -LiteralPath {cwd}\n");
        }
        script.push_str(self.cmd);
        script.push_str("\nif(-not $?){if($LASTEXITCODE){exit $LASTEXITCODE};exit 1}\n");
        format!(
            "$ProgressPreference='SilentlyContinue';$u=New-Object Text.UTF8Encoding $false;\
             [Console]::OutputEncoding=$u;$OutputEncoding=$u;\
             Set-Item function:script ([scriptblock]::Create([Text.Encoding]::UTF8.GetString(\
             [Convert]::FromBase64String('{}'))));iex 'script'\n",
            BASE64.encode(script)
        )
        .into_bytes()
    }
}

/// The command that serves SFTP as another user.
pub fn sftp_as(user: &str, login: &str) -> String {
    as_user(user, login, SFTP_SERVER, IN_PLAIN_SHELL)
}

/// Takes the process group a command tells out of the start of its stderr.
pub fn take_group(text: &mut Bytes) -> Option<u32> {
    let start = text.iter().position(|b| *b == MARK)?;
    let length = text[start + 1..].iter().position(|b| *b == MARK)?;
    let group = std::str::from_utf8(&text[start + 1..][..length]).ok()?;
    // 0 and 1 are not groups for `kill`, but everyone.
    let group = group.parse().ok().filter(|g| *g > 1)?;
    let mut after = text.split_off(start);
    after.advance(length + 2);
    if after.starts_with(b"\n") {
        after.advance(1);
    }
    if text.is_empty() {
        *text = after;
    } else {
        *text = [&text[..], &after].concat().into();
    }
    Some(group)
}

/// Asks the processes of a group to end, then forces them.
pub fn end_group(group: u32, user: Option<&str>, login: &str) -> String {
    let line = format!("kill -s TERM -- -{group}; sleep 2; kill -s KILL -- -{group}");
    match user {
        Some(user) if user != login && login != "root" => {
            as_user(user, login, &line, IN_PLAIN_SHELL)
        }
        _ => line,
    }
}

fn as_user(user: &str, login: &str, line: &str, inner: &str) -> String {
    let switch = if login == "root" {
        AS_USER
    } else {
        AS_USER_SUDO
    };
    format!(
        "exec sh -c {} sh {} {} {}",
        quote(switch),
        quote(user),
        quote(line),
        quote(inner)
    )
}

/// `/usr/bin/bash -l` is `bash`, `PowerShell.exe` is `powershell`.
fn program(shell: &str) -> &str {
    let first = shell.split_whitespace().next().unwrap_or("");
    let name = first.rsplit(['/', '\\']).next().unwrap_or(first);
    let name = match name.len().checked_sub(4) {
        Some(at) if name.is_char_boundary(at) && name[at..].eq_ignore_ascii_case(".exe") => {
            &name[..at]
        }
        _ => name,
    };
    // Names compare in lower case; only the Windows ones are ever written
    // otherwise.
    WINDOWS_SHELLS
        .iter()
        .copied()
        .find(|known| known.eq_ignore_ascii_case(name))
        .unwrap_or(name)
}

/// Options of `sudo` and `doas` that come with a value.
const WITH_VALUE: [char; 13] = [
    'C', 'D', 'R', 'T', 'U', 'a', 'c', 'g', 'h', 'p', 'r', 't', 'u',
];

/// Whether an option of theirs asks for a shell, as in `-iu bob`.
fn opens_a_shell(option: &str) -> bool {
    match option.strip_prefix("--") {
        Some(name) => matches!(name, "login" | "shell"),
        None => {
            let flags = option.split(WITH_VALUE).next().unwrap_or_default();
            flags.starts_with('-') && flags.contains(['i', 's'])
        }
    }
}

/// Whether the next word belongs to it, as in `-Eu bob`.
fn wants_a_value(option: &str) -> bool {
    match option.strip_prefix("--") {
        Some(name) => matches!(name, "user" | "group"),
        None => option.starts_with('-') && option.find(WITH_VALUE) == Some(option.len() - 1),
    }
}

/// A line for a `cmd.exe` started by another, which reads it first.
fn through_cmd(line: &str) -> String {
    let mut escaped = String::with_capacity(line.len());
    for c in line.chars() {
        if "^&|<>()\"".contains(c) {
            escaped.push('^');
        }
        escaped.push(c);
    }
    escaped
}

fn lines_of(cmd: &str) -> Vec<u8> {
    let mut script = cmd.as_bytes().to_vec();
    if !cmd.ends_with('\n') {
        script.push(b'\n');
    }
    script
}

/// One word for a POSIX shell, whatever it holds.
pub fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// Same, with a leading `~` or `~user` left for the shell to expand.
fn quote_path(path: &str) -> String {
    let (home, rest) = path.split_at(path.find('/').unwrap_or(path.len()));
    let is_home = home.starts_with('~')
        && home[1..]
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
    match (is_home, rest) {
        (false, _) => quote(path),
        (true, "" | "/") => home.to_string(),
        (true, rest) => format!("{home}/{}", quote(&rest[1..])),
    }
}

fn windows_path(path: &str) -> String {
    let path = path.replace('/', "\\");
    match path.strip_prefix('~') {
        Some(rest) => format!("%USERPROFILE%{rest}"),
        None => path,
    }
}

fn ps_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn posix(c: Command) -> String {
        c.build(Os::Posix, "root", true).unwrap().line
    }

    fn cmd(cmd: &str) -> Command<'_> {
        Command {
            cmd,
            ..Default::default()
        }
    }

    #[test]
    fn a_bare_command_is_sent_untouched() {
        let c = "for f in *; do\n  echo \"$f\" 'x'\ndone";
        assert_eq!(posix(cmd(c)), c);
    }

    #[test]
    fn a_folder_stops_the_command_when_it_is_missing() {
        let mut c = cmd("make");
        c.cwd = Some("/srv/it's here");
        assert_eq!(posix(c), "cd '/srv/it'\\''s here' || exit 1\nmake");
        for (path, quoted) in [
            ("~", "~"),
            ("~/", "~"),
            ("~/my app", "~/'my app'"),
            ("~bob/x", "~bob/'x'"),
            ("~$(id)/x", "'~$(id)/x'"),
            ("rel", "'rel'"),
        ] {
            assert_eq!(quote_path(path), quoted, "{path}");
        }
    }

    #[test]
    fn sh_family_keeps_stdin_free_and_others_read_the_script_there() {
        let mut c = cmd("echo 'a'");
        c.shell = Some("bash -l");
        let sent = c.build(Os::Posix, "root", true).unwrap();
        assert_eq!(sent.line, "bash -l -c 'echo '\\''a'\\'''");
        assert!(sent.script.is_empty());

        let mut c = cmd("print('a')");
        c.shell = Some("python3 -u");
        let sent = c.build(Os::Posix, "root", true).unwrap();
        assert_eq!(sent.line, "python3 -u");
        assert_eq!(sent.script, b"print('a')\n");
    }

    #[test]
    fn the_dash_c_of_habit_is_left_out() {
        let build = |os, shell: &str, text: &str| {
            let sent = Command {
                shell: Some(shell),
                ..cmd(text)
            }
            .build(os, "me", true);
            let sent = sent.unwrap_or_else(|e| panic!("{shell}: {e}"));
            (sent.line, String::from_utf8(sent.script).unwrap())
        };
        for (shell, line, script) in [
            ("bash -c", "bash -c 'id'", ""),
            ("bash -lc", "bash -l -c 'id'", ""),
            ("-c", "id", ""),
            ("docker exec -i web sh -c", "docker exec -i web sh", "id\n"),
            (
                "docker exec -i web bash -lc",
                "docker exec -i web bash -l",
                "id\n",
            ),
            ("psql app -c", "psql app", "id\n"),
            ("run -sync", "run -sync", "id\n"),
        ] {
            let sent = build(Os::Posix, shell, "id");
            assert_eq!(sent, (line.to_string(), script.to_string()), "{shell}");
        }
        assert_eq!(build(Os::Windows, "cmd /c", "dir").0, "dir");
        assert_eq!(
            build(Os::Windows, "powershell -Command", "dir").0,
            build(Os::Windows, "powershell", "dir").0
        );
    }

    #[test]
    fn a_line_too_long_for_a_host_is_not_sent() {
        let long = format!("echo {}", "x".repeat(200_000));
        let e = cmd(&long).build(Os::Posix, "me", true).unwrap_err();
        assert!(e.text.contains("`bash -s` with it as `stdin`"), "{e}");
        let mut c = cmd(&long);
        c.shell = Some("python3");
        assert!(c.build(Os::Posix, "me", true).is_ok());
    }

    #[test]
    fn the_login_user_needs_no_switch() {
        let mut c = cmd("id");
        c.user = Some("root");
        assert_eq!(posix(c), "id");
        c.user = Some("bob");
        assert!(posix(c).contains("setpriv"));
        assert!(!c.build(Os::Posix, "root", true).unwrap().tells_group);
        let other = c.build(Os::Posix, "ops", true).unwrap();
        assert!(other.line.contains("sudo -n -H -u"), "{}", other.line);
        assert!(other.tells_group);
        assert!(end_group(12, Some("bob"), "ops").contains("sudo -n -H -u"));
        assert!(end_group(12, Some("bob"), "root").starts_with("kill -s TERM -- -12;"));
    }

    #[test]
    fn program_names() {
        for (shell, name) in [
            ("bash", "bash"),
            ("/usr/bin/bash -l", "bash"),
            ("PowerShell.exe -NoLogo", "powershell"),
            (r"C:\Program", "Program"),
            ("CMD", "cmd"),
            ("", ""),
        ] {
            assert_eq!(program(shell), name, "{shell}");
        }
    }

    #[test]
    fn windows_runs_one_line_as_is_and_several_in_powershell() {
        let one = cmd("dir C:\\").build(Os::Windows, "me", true).unwrap();
        assert_eq!(one.line, "dir C:\\");
        let mut c = cmd("dir");
        c.cwd = Some("D:/my dev");
        let sent = c.build(Os::Windows, "me", true).unwrap();
        assert_eq!(sent.line, "cd /d \"D:\\my dev\" || exit 1 & dir");

        let several = cmd("$a = 1\necho \"été $a\"")
            .build(Os::Windows, "me", true)
            .unwrap();
        assert!(several.line.starts_with("powershell -NoProfile"));
        assert!(!several.line.contains('$'), "{}", several.line);
        assert!(several.script.is_ascii());
        assert_eq!(several.script.iter().filter(|b| **b == b'\n').count(), 1);
    }

    #[test]
    fn powershell_finds_the_home_folder() {
        for (cwd, place) in [
            ("~", "$HOME"),
            ("~/src", "(Join-Path $HOME '/src')"),
            ("D:\\my dev", "'D:\\my dev'"),
        ] {
            let mut c = cmd("dir");
            c.cwd = Some(cwd);
            let sent = String::from_utf8(c.powershell()).unwrap();
            let (_, script) = sent.split_once("FromBase64String('").unwrap();
            let script = BASE64.decode(script.split('\'').next().unwrap()).unwrap();
            let script = String::from_utf8(script).unwrap();
            let start = format!("Set-Location -ErrorAction Stop -LiteralPath {place}\n");
            assert!(script.starts_with(&start), "{script}");
        }
    }

    #[test]
    fn windows_refuses_what_it_cannot_do() {
        let mut c = cmd("dir");
        c.user = Some("bob");
        assert!(c.build(Os::Windows, "me", true).is_err());
        let long = "x".repeat(9000);
        assert!(cmd(&long).build(Os::Windows, "me", true).is_err());
        let mut c = cmd(&long);
        c.shell = Some("powershell");
        assert!(c.build(Os::Windows, "me", true).is_ok());
        let mut c = cmd("cd x\ndir");
        c.shell = Some("cmd");
        assert!(c.build(Os::Windows, "me", true).is_err());
    }

    #[test]
    fn cmd_exe_gets_its_options() {
        let mut c = cmd(r#"set X=5& echo "!X! & 1" & dir"#);
        c.shell = Some("cmd /v:on");
        let sent = c.build(Os::Windows, "me", true).unwrap();
        assert_eq!(
            sent.line,
            r#"cmd /v:on /s /c ^"set X=5^& echo ^"!X! ^& 1^" ^& dir^""#
        );
    }

    #[test]
    fn a_shell_on_the_way_reads_commands() {
        for (shell, text, feeds) in [
            (None, "bash -s", true),
            (None, "cd /x && sudo /bin/sh", true),
            (None, "ssh web", true),
            (None, "sudo -i", true),
            (None, "sudo -u bob -s", true),
            (None, "sudo -Eu bob -H --login", true),
            (None, "doas -s", true),
            (None, "sudo tee -i x", false),
            (None, "sudo -u sis tee x", false),
            (None, "tcsh", true),
            (None, "cat > run.sh", false),
            (None, "sort | uniq -c", false),
            (Some("bash"), "cat > x", false),
            (Some("bash -c"), "cat > x", false),
            (Some("bash"), "cat | sh", true),
            (Some("PowerShell"), "$input", false),
            (Some("docker exec -i web sh"), "id", true),
            (Some("python3"), "print(1)", false),
        ] {
            let command = Command { shell, ..cmd(text) };
            assert_eq!(command.feeds_a_shell(), feeds, "{shell:?} {text}");
        }
    }

    #[test]
    fn guards_see_the_folder_and_the_shell() {
        let mut c = cmd("rm -rf /");
        assert_eq!(c.guarded(), "rm -rf /");
        c.cwd = Some("/");
        c.shell = Some("docker exec -i web sh");
        assert_eq!(c.guarded(), "cd /\ndocker exec -i web sh\nrm -rf /");
    }

    #[test]
    fn the_group_is_taken_out_of_stderr() {
        let take = |text: &str| {
            let mut bytes = Bytes::copy_from_slice(text.as_bytes());
            let group = take_group(&mut bytes);
            (group, String::from_utf8(bytes.to_vec()).unwrap())
        };
        assert_eq!(take("\x1e412\x1e\n"), (Some(412), String::new()));
        let around = "from .bashrc\n\x1e412\x1e\noops\n";
        assert_eq!(take(around), (Some(412), "from .bashrc\noops\n".into()));
        // A signal to those would reach every process of the user.
        for text in [
            "\x1e1\x1e\n",
            "\x1e0\x1e\n",
            "\x1e-5\x1e\n",
            "\x1e412",
            "no",
        ] {
            assert_eq!(take(text), (None, text.into()));
        }
    }

    /// The wrapping is only worth something if a real shell agrees with it.
    #[cfg(unix)]
    #[test]
    fn a_real_shell_runs_what_is_built() {
        let run = |c: Command| {
            let sent = c.build(Os::Posix, "root", true).unwrap();
            let out = std::process::Command::new("sh")
                .arg("-c")
                .arg(&sent.line)
                .output()
                .unwrap();
            (
                String::from_utf8_lossy(&out.stdout).into_owned(),
                out.status.code(),
            )
        };
        let mut c = cmd("printf '%s|' \"$PWD\" 'it'\\''s' \"$(echo $((1+1)))\"");
        c.cwd = Some("/tmp");
        c.shell = Some("sh");
        let (out, code) = run(c);
        assert!(out.ends_with("tmp|it's|2|"), "{out}");
        assert_eq!(code, Some(0));
        c.cwd = Some("/does/not/exist");
        assert_eq!(run(c), (String::new(), Some(1)));
    }

    #[cfg(unix)]
    #[test]
    fn a_group_that_was_told_can_be_ended() {
        use std::io::Read;
        use std::os::unix::process::{CommandExt, ExitStatusExt};

        let c = cmd("printf 'it'\\''s on' >&2; sleep 60 & sleep 60");
        let sent = c.build(Os::Posix, "root", false).unwrap();
        assert!(sent.tells_group);
        let mut child = std::process::Command::new("sh")
            .arg("-c")
            .arg(&sent.line)
            .process_group(0)
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut stderr = child.stderr.take().unwrap();
        let (mut said, mut group) = (Bytes::new(), None);
        while group.is_none() || said.len() < 7 {
            let mut buf = [0; 100];
            let n = stderr.read(&mut buf).unwrap();
            assert!(n > 0, "{said:?}");
            said = [&said[..], &buf[..n]].concat().into();
            group = group.or(take_group(&mut said));
        }
        assert_eq!(&said[..], b"it's on");
        assert_eq!(group, Some(child.id()));
        let kill = end_group(child.id(), None, "root").replace("sleep 2", "sleep 0.1");
        let killed = std::process::Command::new("sh")
            .arg("-c")
            .arg(kill)
            .output();
        killed.unwrap();
        assert_eq!(child.wait().unwrap().signal(), Some(15));
        // The one in the background held stderr open.
        assert_eq!(stderr.read(&mut [0; 10]).unwrap(), 0);
    }
}
