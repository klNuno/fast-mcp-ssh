//! The real program against a real sshd, both started here. Skipped where
//! sshd is not installed.
#![cfg(unix)]

use std::collections::HashMap;
use std::ffi::OsStr;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Output, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use russh::keys::load_secret_key;
use russh::server::{self, Auth, ChannelOpenHandle, Msg, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, ChannelOpenFailure, Sig, SshId};
use serde_json::{Value, json};

const PROGRAM: &str = env!("CARGO_BIN_EXE_fast-mcp-ssh");
const SSHD: &str = "/usr/sbin/sshd";
const SFTP: &str = "Subsystem sftp internal-sftp";
/// Nothing here takes this long unless it hangs.
const PATIENCE: Duration = Duration::from_secs(40);

/// A host to log in to, and the home of the program under test.
struct Host {
    dir: tempfile::TempDir,
    sshd: Child,
    port: u16,
}

impl Host {
    /// `None` on a machine that has no sshd.
    fn start(settings: &str) -> Option<Self> {
        Self::with(settings, SFTP)
    }

    /// The same, with settings for the sshd too.
    fn with(settings: &str, sshd: &str) -> Option<Self> {
        if !Path::new(SSHD).exists() {
            assert!(std::env::var("CI").is_err(), "{SSHD} is missing");
            return None;
        }
        // On macOS a link leads there, and answers name the place itself.
        let temp = std::env::temp_dir().canonicalize().unwrap();
        let dir = tempfile::tempdir_in(temp).unwrap();
        for key in ["host_key", "id_test"] {
            let mut make = Command::new("ssh-keygen");
            make.args(["-q", "-t", "ed25519", "-N", "", "-f", key]);
            assert!(succeeds(make.current_dir(dir.path())));
        }
        std::fs::copy(dir.path().join("id_test.pub"), dir.path().join("allowed")).unwrap();
        let started = (0..5).find_map(|_| listen(dir.path(), sshd));
        let (sshd, port) = started.expect("an sshd that listens");
        let at = dir.path().display();
        let user = output(Command::new("id").arg("-un"));
        let hosts = format!(
            "[defaults]\n{settings}\n\
             [host.box]\naddr = \"127.0.0.1\"\nport = {port}\nuser = \"{user}\"\n\
             auth = \"key\"\nkey = \"{at}/id_test\"\n\
             [host.twin]\naddr = \"localhost\"\nport = {port}\nuser = \"{user}\"\n\
             auth = \"key\"\nkey = \"{at}/id_test\"\n"
        );
        let home = dir.path().join("home");
        std::fs::create_dir(&home).unwrap();
        let path = home.join("hosts.toml");
        std::fs::write(&path, hosts).unwrap();
        std::fs::set_permissions(&path, PermissionsExt::from_mode(0o600)).unwrap();
        std::fs::create_dir(dir.path().join("work")).unwrap();
        Some(Self { dir, sshd, port })
    }

    /// Another one, "old", whose connections open `sessions` in all.
    fn add_old(&self, sessions: usize) {
        let port = Old::start(&self.path("host_key"), sessions);
        let config = self.path("home/hosts.toml");
        let mut config = std::fs::File::options().append(true).open(config).unwrap();
        let key = self.text("id_test");
        writeln!(
            config,
            "[host.old]\naddr = \"127.0.0.1\"\nport = {port}\nuser = \"bob\"\n\
             auth = \"key\"\nkey = \"{key}\""
        )
        .unwrap();
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn text(&self, name: &str) -> String {
        self.path(name).display().to_string()
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.path("sshd.log")).unwrap_or_default()
    }

    /// What the audit log says of a tool.
    fn audit(&self, tool: &str) -> Vec<Value> {
        let text = std::fs::read_to_string(self.path("home/audit.log")).unwrap_or_default();
        let lines = text.lines().map(|line| serde_json::from_str(line).unwrap());
        lines.filter(|line: &Value| line["tool"] == tool).collect()
    }

    fn logins(&self) -> usize {
        self.log().matches("Accepted publickey").count()
    }

    /// The program, from the folder an agent would work in.
    fn program(&self) -> Command {
        let mut program = Command::new(PROGRAM);
        program
            .current_dir(self.path("work"))
            .env("FAST_MCP_SSH_HOME", self.path("home"))
            .env_remove("RUST_LOG");
        program
    }

    fn cli(&self, args: &[&str], stdin: &[u8]) -> Output {
        let mut program = self.program();
        program.args(args).stdin(Stdio::piped());
        program.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = start(&mut program);
        let mut pipe = child.stdin.take().unwrap();
        let stdin = stdin.to_vec();
        let feed = std::thread::spawn(move || drop(pipe.write_all(&stdin)));
        let output = child.wait_with_output().unwrap();
        feed.join().unwrap();
        output
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("sshd on port {}:\n{}", self.port, self.log());
        }
        let _ = self.sshd.kill();
        let _ = self.sshd.wait();
    }
}

/// Starts an sshd on a port that was free. `None` when somebody else has taken
/// it meanwhile.
fn listen(dir: &Path, settings: &str) -> Option<(Child, u16)> {
    let free = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);
    let at = dir.display();
    let config = format!(
        "Port {port}\nListenAddress 127.0.0.1\nHostKey {at}/host_key\n\
         AuthorizedKeysFile {at}/allowed\nStrictModes no\nUsePAM no\nPidFile none\n\
         PasswordAuthentication no\nMaxStartups 200\n{settings}\n"
    );
    let (config_file, log_file) = (dir.join("sshd_config"), dir.join("sshd.log"));
    std::fs::write(&config_file, config).unwrap();
    let mut sshd = Command::new(SSHD);
    sshd.args(["-D", "-E"]).arg(&log_file);
    let mut sshd = start(sshd.arg("-f").arg(&config_file));
    let start = Instant::now();
    loop {
        let log = std::fs::read_to_string(&log_file).unwrap_or_default();
        if log.contains("Server listening") {
            return Some((sshd, port));
        }
        if sshd.try_wait().unwrap().is_some() {
            return None;
        }
        assert!(start.elapsed() < PATIENCE, "{log}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A server that ignores signals and says it is old, like those that do.
struct Old {
    /// How many sessions a connection may still open.
    left: usize,
}

impl Old {
    /// Its port.
    fn start(key: &Path, left: usize) -> u16 {
        let mut config = server::Config::default();
        config.server_id = SshId::Standard("SSH-2.0-OpenSSH_7.4".into());
        config.keys = vec![load_secret_key(key, None).unwrap()];
        let config = Arc::new(config);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        std::thread::spawn(move || {
            runtime.block_on(async {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                while let Ok((stream, _)) = listener.accept().await {
                    let session = server::run_stream(Arc::clone(&config), stream, Old { left });
                    tokio::spawn(async { session.await?.await });
                }
            });
        });
        port
    }
}

impl server::Handler for Old {
    type Error = russh::Error;

    async fn auth_publickey(
        &mut self,
        _: &str,
        _: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        _: Channel<Msg>,
        reply: ChannelOpenHandle,
        _: &mut Session,
    ) -> Result<(), Self::Error> {
        if self.left == 0 {
            reply.reject(ChannelOpenFailure::ResourceShortage).await;
            return Ok(());
        }
        self.left -= 1;
        reply.accept().await;
        Ok(())
    }

    async fn exec_request(
        &mut self,
        id: ChannelId,
        line: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.channel_success(id)?;
        let mut sh = Command::new("sh");
        sh.arg("-c").arg(OsStr::from_bytes(line));
        sh.env("SHELL", "/bin/sh").process_group(0);
        sh.stdin(Stdio::null()).stdout(Stdio::piped());
        let mut child = start(sh.stderr(Stdio::piped()));
        let (client, runtime) = (session.handle(), tokio::runtime::Handle::current());
        let (mut stdout, mut stderr) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
        std::thread::spawn(move || {
            std::thread::scope(|s| {
                s.spawn(|| {
                    let mut buf = [0; 4096];
                    while let Ok(n @ 1..) = stdout.read(&mut buf) {
                        let _ = runtime.block_on(client.data(id, buf[..n].to_vec()));
                    }
                });
                let mut buf = [0; 4096];
                while let Ok(n @ 1..) = stderr.read(&mut buf) {
                    let _ = runtime.block_on(client.extended_data(id, 1, buf[..n].to_vec()));
                }
            });
            let status = child.wait().unwrap();
            runtime.block_on(async {
                let _ = match status.code() {
                    Some(code) => client.exit_status_request(id, code as u32).await,
                    None => {
                        let signal = match status.signal() {
                            Some(15) => Sig::TERM,
                            _ => Sig::KILL,
                        };
                        let none = String::new();
                        client
                            .exit_signal_request(id, signal, false, none.clone(), none)
                            .await
                    }
                };
                let _ = client.eof(id).await;
                let _ = client.close(id).await;
            });
        });
        Ok(())
    }
}

/// Starts a process, one at a time. On macOS a pipe is made in two steps, and
/// a process that another test starts in between keeps a copy of it: whoever
/// waits for the end of that pipe then waits for the end of that process.
fn start(command: &mut Command) -> Child {
    static ALONE: Mutex<()> = Mutex::new(());
    let _alone = ALONE.lock().unwrap_or_else(PoisonError::into_inner);
    command.spawn().unwrap()
}

fn succeeds(command: &mut Command) -> bool {
    start(command).wait().unwrap().success()
}

fn finished(command: &mut Command) -> Output {
    command.stdin(Stdio::null());
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    start(command).wait_with_output().unwrap()
}

fn output(command: &mut Command) -> String {
    let output = finished(command);
    String::from_utf8(output.stdout).unwrap().trim().to_string()
}

/// A process that runs for as long as this is there, even if the test fails.
struct Running(Child);

impl Running {
    fn hub(host: &Host) -> Self {
        Self::hub_from(host, &mut host.program())
    }

    fn hub_from(host: &Host, program: &mut Command) -> Self {
        let hub = Self(start(program.arg("hub").stderr(Stdio::null())));
        let socket = host.path("home/hub.v1.sock");
        wait_until("the service listens", || socket.exists());
        hub
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// A client on the other end of stdin and stdout.
struct Mcp {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Receiver<Value>,
    answers: HashMap<u64, Value>,
    news: Vec<Value>,
    last_id: u64,
}

impl Mcp {
    fn start(host: &Host) -> Self {
        let mut mcp = Self::silent(host);
        let id = mcp.send(
            "initialize",
            json!({
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "test", "version": "0" },
            }),
        );
        let answer = mcp.receive(id);
        assert_eq!(answer["result"]["protocolVersion"], "2025-06-18");
        mcp.notify("notifications/initialized", json!({}));
        mcp
    }

    /// Started, and nothing said yet.
    fn silent(host: &Host) -> Self {
        let mut program = host.program();
        let mut child = start(program.stdin(Stdio::piped()).stdout(Stdio::piped()));
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let (send, lines) = channel();
        std::thread::spawn(move || {
            for line in stdout.lines().map_while(Result::ok) {
                // Anything else on stdout would cut a real client off.
                if send.send(serde_json::from_str(&line).unwrap()).is_err() {
                    break;
                }
            }
        });
        Self {
            stdin: child.stdin.take(),
            child,
            lines,
            answers: HashMap::new(),
            news: Vec::new(),
            last_id: 0,
        }
    }

    fn write(&mut self, message: &Value) {
        writeln!(self.stdin.as_mut().unwrap(), "{message}").unwrap();
    }

    fn notify(&mut self, method: &str, params: Value) {
        self.write(&json!({ "jsonrpc": "2.0", "method": method, "params": params }));
    }

    fn send(&mut self, method: &str, params: Value) -> u64 {
        self.last_id += 1;
        let id = self.last_id;
        self.write(&json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params }));
        id
    }

    fn receive(&mut self, id: u64) -> Value {
        loop {
            if let Some(answer) = self.answers.remove(&id) {
                return answer;
            }
            let message = self.lines.recv_timeout(PATIENCE).expect("an answer");
            match message["id"].as_u64() {
                Some(id) => drop(self.answers.insert(id, message)),
                None => self.news.push(message),
            }
        }
    }

    fn begin(&mut self, tool: &str, args: Value) -> u64 {
        self.send("tools/call", json!({ "name": tool, "arguments": args }))
    }

    fn call(&mut self, tool: &str, args: Value) -> Value {
        let id = self.begin(tool, args);
        self.receive(id)["result"].take()
    }

    /// The text of a call that has to work.
    fn ok(&mut self, tool: &str, args: Value) -> String {
        let result = self.call(tool, args);
        assert_ne!(result["isError"], true, "{result}");
        text(&result)
    }

    fn error(&mut self, tool: &str, args: Value) -> String {
        let result = self.call(tool, args);
        assert_eq!(result["isError"], true, "{result}");
        text(&result)
    }

    fn sh(&mut self, cmd: &str) -> String {
        self.ok("exec", json!({ "host": "box", "cmd": cmd }))
    }

    /// Closes stdin, as a client does at the end of a session.
    fn leave(mut self) -> Duration {
        let start = Instant::now();
        drop(self.stdin.take());
        self.child.wait().unwrap();
        start.elapsed()
    }
}

impl Drop for Mcp {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn text(result: &Value) -> String {
    result["content"][0]["text"].as_str().unwrap().to_string()
}

fn job_id(text: &str) -> String {
    let at = text.find("{\"id\":\"").expect(text) + 7;
    text[at..at + 4].to_string()
}

/// Where the answer of `forward` says to connect.
fn local_address(text: &str) -> &str {
    text[1..].split(' ').next().unwrap()
}

/// A client of a forwarded port, once the first byte has reached it.
fn client_of(said: &str) -> TcpStream {
    let mut client = TcpStream::connect(local_address(said)).unwrap();
    let limit = Duration::from_secs(5);
    client.set_read_timeout(Some(limit)).unwrap();
    client.read_exact(&mut [0]).unwrap();
    client
}

/// A port that sends zeros without end to each of its clients.
struct Endless {
    port: u16,
    sent: Arc<AtomicUsize>,
}

impl Endless {
    fn start() -> Self {
        let source = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = source.local_addr().unwrap().port();
        let sent = Arc::new(AtomicUsize::new(0));
        let total = Arc::clone(&sent);
        std::thread::spawn(move || {
            for stream in source.incoming() {
                let (mut stream, total) = (stream.unwrap(), Arc::clone(&total));
                std::thread::spawn(move || {
                    while let Ok(n) = stream.write(&[0; 65536]) {
                        total.fetch_add(n, Ordering::Relaxed);
                    }
                });
            }
        });
        Self { port, sent }
    }

    /// Until its clients, who read nothing, have filled all there is on the way.
    fn settle(&self) {
        let mut before = 0;
        wait_until("nothing goes through any more", || {
            std::thread::sleep(Duration::from_millis(200));
            let now = self.sent.load(Ordering::Relaxed);
            std::mem::replace(&mut before, now) == now
        });
    }
}

/// What a copy under way has written so far.
fn partials(host: &Host) -> String {
    let mut find = Command::new("find");
    output(find.arg(host.dir.path()).args(["-name", "*.partial"]))
}

fn is_alive(pid: &str) -> bool {
    let mut kill = Command::new("kill");
    succeeds(kill.args(["-0", pid.trim()]).stderr(Stdio::null()))
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let start = Instant::now();
    while !done() {
        assert!(start.elapsed() < Duration::from_secs(10), "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn a_command_answers_as_on_the_host() {
    let Some(host) = Host::start("") else { return };
    let mut mcp = Mcp::start(&host);
    assert_eq!(mcp.sh("echo one; echo two >&2"), "one\ntwo");
    assert_eq!(mcp.sh("echo no; exit 3"), "no\n[exit 3]");
    assert_eq!(mcp.sh("true"), "[exit 0]");
    assert_eq!(mcp.sh("kill -9 $$"), "[killed by SIGKILL]");
    assert_eq!(
        mcp.sh("printf 'a\\rb\\n\\033[31mred\\033[0m é'"),
        "b\nred é"
    );
    // The text of a script goes through untouched, whatever is in it.
    let script =
        "cat <<'EOF'\n\"$HOME\" 'x' `id` \\n \\\\ %s\nEOF\nfor i in 1 2; do\n  echo \"$i\"\ndone";
    assert_eq!(mcp.sh(script), "\"$HOME\" 'x' `id` \\n \\\\ %s\n1\n2");
    assert_eq!(host.logins(), 1);
}

#[test]
fn folders_shells_and_stdin() {
    let Some(host) = Host::start("") else { return };
    let mut mcp = Mcp::start(&host);
    let there = host.text("work");
    let call = json!({ "host": "box", "cwd": there, "cmd": "cat > 'a b'; pwd", "stdin": "é\n$x" });
    assert_eq!(mcp.ok("exec", call), there);
    assert_eq!(
        std::fs::read(host.path("work/a b")).unwrap(),
        "é\n$x".as_bytes()
    );
    let call = json!({ "host": "box", "shell": "bash -e", "cmd": "a=(x y)\necho ${a[1]}\nfalse\necho no" });
    assert_eq!(mcp.ok("exec", call), "y\n[exit 1]");
    let call = json!({ "host": "box", "shell": "sed s/a/b/", "cmd": "banana" });
    assert_eq!(mcp.ok("exec", call), "bbnana");
    let missing = json!({ "host": "box", "cwd": "/nowhere", "cmd": "echo ran" });
    let text = mcp.ok("exec", missing);
    assert!(
        text.ends_with("[exit 1]") && !text.contains("ran"),
        "{text}"
    );
    // More than any buffer on the way, to a command that reads it late.
    let long = "0123456789abcde\n".repeat(200_000);
    let call = json!({ "host": "box", "cmd": "sleep 0.3; wc -c | tr -d ' '", "stdin": long });
    assert_eq!(mcp.ok("exec", call), "3200000");
    // And to one that never does.
    let call = json!({ "host": "box", "cmd": "echo bye", "stdin": long });
    assert_eq!(mcp.ok("exec", call), "bye");
}

#[test]
fn files_travel_with_the_command() {
    let Some(host) = Host::with("", &format!("LogLevel VERBOSE\n{SFTP}")) else {
        return;
    };
    let mut mcp = Mcp::start(&host);
    let work = host.path("work");
    std::fs::create_dir_all(work.join("app/sub")).unwrap();
    std::fs::write(work.join("app/run.sh"), "#!/bin/sh\necho ran > out.txt\n").unwrap();
    std::fs::set_permissions(work.join("app/run.sh"), PermissionsExt::from_mode(0o755)).unwrap();
    std::fs::write(work.join("app/sub/data"), vec![7u8; 3_000_000]).unwrap();
    std::fs::write(work.join("dot.png"), b"\x89PNG\r\n\x1a\nrest").unwrap();
    let there = host.text("srv/app");
    let result = mcp.call(
        "exec",
        json!({
            "host": "box",
            "cwd": host.text(""),
            "put": { "app": there, "dot.png": "srv/dot.png" },
            "cmd": "cd srv/app && ./run.sh && cmp sub/data ../../work/app/sub/data && echo same",
            "get": { "srv/app/out.txt": "back/out.txt", "srv/dot.png": "", "srv/app/run.sh": "" },
        }),
    );
    let said = text(&result);
    assert!(
        said.starts_with(&format!(
            "[sent 2 files, 3.0 MB, in {there}]\n[sent 12 B to "
        )),
        "{said}"
    );
    assert!(said.contains("\nsame\n[got 4 B to "), "{said}");
    assert!(said.contains("[srv/app/run.sh]\n#!/bin/sh"), "{said}");
    assert_eq!(result["content"][1]["mimeType"], "image/png");
    assert_eq!(result["content"][1]["data"], "iVBORw0KGgpyZXN0");
    assert_eq!(std::fs::read(work.join("back/out.txt")).unwrap(), b"ran\n");
    // Both ways through one session, which is a process on the host.
    let sessions = host.log().matches("subsystem 'sftp'").count();
    assert_eq!(sessions, 1, "{}", host.log());

    // The second time, only what changed.
    std::fs::write(work.join("app/run.sh"), "#!/bin/sh\necho again\n").unwrap();
    let call = json!({ "host": "box", "put": { "app": there }, "cmd": format!("{there}/run.sh") });
    let said = mcp.ok("exec", call);
    assert!(
        said.contains("1 file, 21 B") && said.contains("1 unchanged"),
        "{said}"
    );
    assert!(said.ends_with("\nagain"), "{said}");

    // From one host to another, through this machine.
    let call = json!({
        "host": "box",
        "put": { format!("twin:{there}/sub/data"): host.text("copy/") },
    });
    let said = mcp.ok("exec", call);
    assert_eq!(said, format!("[sent 3.0 MB to {}]", host.text("copy/data")));

    let said = mcp.error(
        "exec",
        json!({ "host": "box", "put": { "nothing": "/tmp/x" }, "cmd": "echo ran" }),
    );
    assert!(
        said.contains("nothing: no such file") && said.contains("app/, back/, dot.png"),
        "{said}"
    );
    assert!(said.ends_with("[the command did not run]"), "{said}");
    // Several files can be shown by one name.
    std::fs::write(host.path("srv/other.png"), b"\x89PNG\r\n\x1a\nmore").unwrap();
    let shown = mcp.call(
        "exec",
        json!({ "host": "box", "cwd": host.text(""), "get": { "srv/*.png": "" } }),
    );
    let titles = [host.text("srv/dot.png"), host.text("srv/other.png")];
    assert_eq!(text(&shown), format!("[{}]\n[{}]", titles[0], titles[1]));
    assert_eq!(shown["content"][1]["data"], "iVBORw0KGgpyZXN0");
    assert_eq!(shown["content"][2]["data"], "iVBORw0KGgptb3Jl");

    let said = mcp.ok(
        "exec",
        json!({ "host": "box", "cmd": "echo ran", "get": { "/nowhere": "" } }),
    );
    assert!(
        said.starts_with("ran\n[get: /nowhere: no such file"),
        "{said}"
    );
    // What was done before an error counts too.
    let call = json!({
        "host": "box", "cwd": host.text("many"),
        "put": { "dot.png": "a.png", "gone.png": "b.png" }, "cmd": "echo ran",
    });
    let said = mcp.error("exec", call);
    let sent = format!("[sent 12 B to {}]\n", host.text("many/a.png"));
    assert!(said.starts_with(&sent), "{said}");
    assert_eq!(partials(&host), "");
}

#[test]
fn files_that_did_not_come_can_be_asked_again() {
    let Some(host) = Host::start("") else { return };
    let mut mcp = Mcp::start(&host);
    let huge = std::fs::File::create(host.path("huge")).unwrap();
    huge.set_len(64 << 30).unwrap();
    let call = json!({
        "host": "box", "timeout": 0.1, "cmd": "sleep 0.5; echo done",
        "get": { host.text("huge"): "back" },
    });
    let id = job_id(&mcp.ok("exec", call));
    let asked = mcp.begin("job", json!({ "id": id }));
    wait_until("the file comes", || !partials(&host).is_empty());
    mcp.notify("notifications/cancelled", json!({ "requestId": asked }));
    wait_until("nothing is left of it", || partials(&host).is_empty());
    huge.set_len(3).unwrap();
    let said = mcp.ok("job", json!({ "id": id }));
    assert!(said.starts_with("done\n[got 3 B to "), "{said}");
}

#[test]
fn a_long_command_becomes_a_job() {
    let Some(host) = Host::start("") else { return };
    let mut mcp = Mcp::start(&host);
    let call = json!({
        "host": "box", "timeout": 0.5, "cwd": host.text("work"),
        "cmd": "echo start; printf 'wait...'; sleep 1; echo ok; echo done > r; exit 4",
        "get": { "r": "" },
    });
    let said = mcp.ok("exec", call);
    assert!(
        said.starts_with("start\nwait...\n[still running after"),
        "{said}"
    );
    let id = job_id(&said);
    let listed = mcp.ok("job", json!({}));
    assert!(
        listed.starts_with(&format!("{id} on box, running for")),
        "{listed}"
    );
    // The rest, once, with the file that was asked for.
    let said = mcp.ok("job", json!({ "id": id }));
    assert_eq!(said, "wait...ok\n[exit 4]\n[r]\ndone");
    assert_eq!(mcp.ok("job", json!({})), "[no job]");
    // An answer can be lost on the way: it is there again for a while.
    let said = mcp.ok("job", json!({ "id": id }));
    assert_eq!(said, "start\nwait...ok\n[exit 4]");
    let said = mcp.error("job", json!({ "id": "none" }));
    assert!(said.starts_with("no job 'none'"), "{said}");
    // The log has its end, once.
    let ends = host.audit("job");
    assert_eq!(ends.len(), 1, "{ends:?}");
    assert_eq!(ends[0]["exit_code"], 4);
}

#[test]
fn a_command_gets_all_its_stdin_even_after_the_wait() {
    let Some(host) = Host::start("") else { return };
    let mut mcp = Mcp::start(&host);
    let long = "0123456789abcde\n".repeat(200_000);
    let cmd = "sleep 1; wc -c | tr -d ' '";
    let call = json!({ "host": "box", "cmd": cmd, "stdin": long, "timeout": 0.1 });
    let said = mcp.ok("exec", call);
    assert!(said.starts_with("[still running after"), "{said}");
    assert_eq!(mcp.ok("job", json!({ "id": job_id(&said) })), "3200000");
}

#[test]
fn a_job_can_be_stopped_with_all_it_started() {
    let Some(host) = Host::start("") else { return };
    let mut mcp = Mcp::start(&host);
    let call =
        json!({ "host": "box", "background": true, "cmd": "sleep 100 & echo $!; echo $$; wait" });
    let said = mcp.ok("exec", call);
    let pids: Vec<_> = said.lines().take(2).map(str::to_string).collect();
    assert!(pids.iter().all(|p| is_alive(p)), "{said}");
    let said = mcp.ok("job", json!({ "id": job_id(&said), "kill": true }));
    assert!(said.starts_with("[killed by SIGTERM"), "{said}");
    wait_until("both are gone", || !pids.iter().any(|p| is_alive(p)));
    // One that does not listen is forced.
    let deaf = json!({ "host": "box", "background": true, "cmd": "trap '' TERM; echo on; while :; do sleep 0.1; done" });
    let said = mcp.ok("exec", deaf);
    let said = mcp.ok("job", json!({ "id": job_id(&said), "kill": true }));
    assert!(said.contains("[killed by SIGKILL"), "{said}");
    let kills = host.audit("kill");
    assert_eq!(kills.len(), 2, "{kills:?}");
    assert!(kills[0]["cmd"].as_str().unwrap().starts_with("sleep 100 &"));
}

#[test]
fn a_host_that_ignores_signals_is_told_otherwise() {
    let Some(host) = Host::start("") else { return };
    host.add_old(usize::MAX);
    let mut mcp = Mcp::start(&host);
    let call =
        json!({ "host": "old", "background": true, "cmd": "sleep 100 & echo $!; echo $$; wait" });
    let said = mcp.ok("exec", call);
    let pids: Vec<_> = said.lines().take(2).map(str::to_string).collect();
    assert!(pids.iter().all(|p| is_alive(p)), "{said}");
    let said = mcp.ok("job", json!({ "id": job_id(&said), "kill": true }));
    assert!(said.starts_with("[killed by SIGTERM"), "{said}");
    wait_until("both are gone", || !pids.iter().any(|p| is_alive(p)));
    // Nobody sees how it is done.
    let call = json!({ "host": "old", "cmd": "echo 'it'\\''s' >&2; exit 5" });
    assert_eq!(mcp.ok("exec", call), "it's\n[exit 5]");
    let done = host.cli(&["exec", "old", "echo out; echo err >&2"], b"");
    assert_eq!(done.stdout, b"out\n");
    assert_eq!(done.stderr, b"err\n");
}

#[test]
fn a_process_left_behind_does_not_hold_the_call() {
    let Some(host) = Host::start("") else { return };
    let mut mcp = Mcp::start(&host);
    let start = Instant::now();
    let said = mcp.sh("(sleep 3; echo late) & echo up");
    assert!(start.elapsed() < Duration::from_secs(2));
    assert!(
        said.starts_with("up\n[exit 0, but a process it started still runs"),
        "{said}"
    );
}

#[test]
fn a_long_output_can_be_read_in_parts() {
    let Some(host) = Host::start("truncate_bytes = 2000") else {
        return;
    };
    let mut mcp = Mcp::start(&host);
    let said = mcp.sh("seq 1 5000");
    assert!(
        said.starts_with("1\n2\n") && said.ends_with("4999\n5000"),
        "{said}"
    );
    assert!(said.len() < 2300, "{}", said.len());
    let from = said.split("\"from\":").nth(1).unwrap();
    let from: u64 = from[..from.find('}').unwrap()].parse().unwrap();
    let more = mcp.ok("job", json!({ "id": job_id(&said), "from": from }));
    let expected: String = (1..=5000).map(|i| format!("{i}\n")).collect();
    let first = more.lines().next().unwrap();
    assert!(
        expected[from as usize..].starts_with(&format!("{first}\n")),
        "{more}"
    );
    assert!(more.contains("[... "), "{more}");

    // One that still runs does not hold a part that is there.
    let call = json!({ "host": "box", "cmd": "seq 1 5000; sleep 5", "timeout": 0.5 });
    let id = job_id(&mcp.ok("exec", call));
    let start = Instant::now();
    let said = mcp.ok("job", json!({ "id": id, "from": 0 }));
    assert!(start.elapsed() < Duration::from_secs(3), "{said}");
    assert!(said.starts_with("1\n2\n"), "{said}");
}

#[test]
fn a_call_given_up_stops_its_command() {
    let Some(host) = Host::start("") else { return };
    let mut mcp = Mcp::start(&host);
    let pid = host.path("work/pid");
    let cmd = format!("echo $$ > {}; sleep 100", pid.display());
    let read = || std::fs::read_to_string(&pid).unwrap_or_default();
    let id = mcp.begin("exec", json!({ "host": "box", "cmd": cmd }));
    wait_until("it starts", || !read().trim().is_empty());
    mcp.notify("notifications/cancelled", json!({ "requestId": id }));
    wait_until("it stops", || !is_alive(&read()));

    // Same thing when the client goes away, and it does not take long.
    std::fs::remove_file(&pid).unwrap();
    mcp.begin("exec", json!({ "host": "box", "cmd": cmd }));
    wait_until("it starts", || !read().trim().is_empty());
    let took = mcp.leave();
    assert!(took < Duration::from_secs(3), "{took:?}");
    wait_until("it stops", || !is_alive(&read()));
}

#[test]
fn an_idle_session_ends_at_once() {
    let Some(host) = Host::start("") else { return };
    let mut mcp = Mcp::start(&host);
    mcp.sh("true");
    let took = mcp.leave();
    assert!(took < Duration::from_millis(300), "{took:?}");
}

#[test]
fn a_burst_runs_side_by_side() {
    let Some(host) = Host::start("max_channels_per_host = 4") else {
        return;
    };
    let mut mcp = Mcp::start(&host);
    let start = Instant::now();
    let ids: Vec<_> = (0..20)
        .map(|i| {
            mcp.begin(
                "exec",
                json!({ "host": "box", "cmd": format!("sleep 0.5; echo {i}") }),
            )
        })
        .collect();
    for (i, id) in ids.into_iter().enumerate() {
        assert_eq!(text(&mcp.receive(id)["result"]), i.to_string());
    }
    let took = start.elapsed();
    assert!(took < Duration::from_secs(5), "{took:?}");
    assert!((2..=8).contains(&host.logins()), "{} logins", host.logins());
}

#[test]
fn a_lost_connection_is_told_then_replaced() {
    let Some(host) = Host::start("") else { return };
    let mut mcp = Mcp::start(&host);
    // The parent of the shell is the sshd process of this connection.
    let said = mcp.sh("kill -9 $PPID; sleep 5");
    assert!(said.contains("the connection was lost"), "{said}");
    assert_eq!(mcp.sh("echo back"), "back");
    assert_eq!(host.logins(), 2);
    // Lost between two commands, it costs none.
    let sshd = mcp.sh("echo $PPID");
    assert!(succeeds(Command::new("kill").args(["-9", &sshd])));
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(mcp.sh("echo again"), "again");
    assert_eq!(host.logins(), 3);
}

#[test]
fn a_command_finds_its_channel_open() {
    let Some(host) = Host::with("", &format!("LogLevel DEBUG1\n{SFTP}")) else {
        return;
    };
    let mut mcp = Mcp::start(&host);
    for i in 0..5 {
        assert_eq!(mcp.sh(&format!("echo {i}")), i.to_string());
    }
    // One for each, and the one of the next command.
    wait_until("the last one opens", || {
        host.log().matches("ctype session").count() >= 6
    });
    assert_eq!(host.log().matches("ctype session").count(), 6);
}

#[test]
fn a_host_that_accepts_one_session_is_enough() {
    let Some(host) = Host::with("", &format!("MaxSessions 1\n{SFTP}")) else {
        return;
    };
    let mut mcp = Mcp::start(&host);
    for i in 0..3 {
        assert_eq!(mcp.sh(&format!("echo {i}")), i.to_string());
    }
    assert_eq!(host.logins(), 1);
    std::fs::write(host.path("work/a"), "one").unwrap();
    let there = host.text("b");
    let call = json!({
        "host": "box",
        "put": { "a": there },
        "cmd": format!("cat {there}"),
        "get": { (there.as_str()): "" },
    });
    let said = mcp.ok("exec", call);
    assert_eq!(said, format!("[sent 3 B to {there}]\none\n[{there}]\none"));
    let ids: Vec<_> = (0..6)
        .map(|i| mcp.begin("exec", json!({ "host": "box", "cmd": format!("echo {i}") })))
        .collect();
    for (i, id) in ids.into_iter().enumerate() {
        assert_eq!(text(&mcp.receive(id)["result"]), i.to_string());
    }
}

#[test]
fn a_place_is_free_once_the_host_has_ended_too() {
    let servers = [
        "/usr/lib/openssh/sftp-server",
        "/usr/lib/ssh/sftp-server",
        "/usr/libexec/openssh/sftp-server",
        "/usr/libexec/sftp-server",
    ];
    let Some(server) = servers.iter().find(|s| Path::new(s).exists()) else {
        return;
    };
    // Says that it has nothing more to say, and stays.
    let slow = format!("{server}; exec <&- >&- 2>&-; sleep 0.5");
    let Some(host) = Host::with("", &format!("MaxSessions 1\nSubsystem sftp {slow}")) else {
        return;
    };
    let mut mcp = Mcp::start(&host);
    std::fs::write(host.path("work/a"), "one").unwrap();
    let there = host.text("b");
    let said = mcp.ok("exec", json!({ "host": "box", "put": { "a": there } }));
    assert_eq!(said, format!("[sent 3 B to {there}]"));
    assert_eq!(mcp.sh("echo on"), "on");
    // Each connection finds it out by asking ahead of time, and only so.
    let refused = host.log().matches("no more sessions").count();
    assert_eq!(refused, host.logins());
}

#[test]
fn a_connection_that_is_good_for_one_session_is_replaced() {
    let Some(host) = Host::start("") else { return };
    host.add_old(1);
    let mut mcp = Mcp::start(&host);
    for i in 0..3 {
        let call = json!({ "host": "old", "cmd": format!("echo {i}") });
        assert_eq!(mcp.ok("exec", call), i.to_string());
    }
}

#[test]
fn a_host_that_accepts_no_session_says_so() {
    let Some(host) = Host::with("", "MaxSessions 0") else {
        return;
    };
    let mut mcp = Mcp::start(&host);
    let said = mcp.error("exec", json!({ "host": "box", "cmd": "true" }));
    assert_eq!(said, "box refuses to open a session");
}

#[test]
fn an_rsa_key_in_an_agent_logs_in() {
    let Some(host) = Host::start("") else {
        return;
    };
    let mut make = Command::new("ssh-keygen");
    make.args(["-q", "-t", "rsa", "-b", "2048", "-N", "", "-f", "id_rsa"]);
    assert!(succeeds(make.current_dir(host.dir.path())));
    std::fs::copy(host.path("id_rsa.pub"), host.path("allowed")).unwrap();
    let hosts = host.path("home/hosts.toml");
    let with_agent = std::fs::read_to_string(&hosts)
        .unwrap()
        .replace("auth = \"key\"", "auth = \"agent\"");
    std::fs::write(&hosts, with_agent).unwrap();
    let socket = host.path("agent");
    let mut agent = Command::new("ssh-agent");
    agent.args(["-D", "-a"]).arg(&socket).stdout(Stdio::null());
    let _agent = Running(start(&mut agent));
    wait_until("the agent", || socket.exists());
    let mut add = Command::new("ssh-add");
    add.args(["-q", "id_rsa"]).current_dir(host.dir.path());
    assert!(succeeds(add.env("SSH_AUTH_SOCK", &socket)));
    let mut run = host.program();
    run.args(["exec", "box", "echo in"]);
    let ran = finished(run.env("SSH_AUTH_SOCK", &socket));
    assert_eq!(ran.stdout, b"in\n", "{}", host.log());
}

#[test]
fn a_host_without_sftp_says_so() {
    let Some(host) = Host::with("", "") else {
        return;
    };
    let mut mcp = Mcp::start(&host);
    std::fs::write(host.path("work/a"), "one").unwrap();
    let start = Instant::now();
    let said = mcp.error(
        "exec",
        json!({ "host": "box", "put": { "a": host.text("b") }, "cmd": "echo ran" }),
    );
    assert!(
        said.starts_with("box: no SFTP server starts there"),
        "{said}"
    );
    assert!(said.ends_with("[the command did not run]"), "{said}");
    assert!(start.elapsed() < Duration::from_secs(5));
    let puts = host.audit("put");
    assert_eq!(puts.len(), 1, "{puts:?}");
    assert_eq!(puts[0]["cmd"], format!("a -> {}", host.text("b")));
    let why = puts[0]["error"].as_str().unwrap();
    assert!(why.contains("no SFTP server"), "{why}");
    assert_eq!(mcp.sh("echo on"), "on");
}

#[test]
fn guards_speak_before_the_host() {
    let Some(host) = Host::start("") else { return };
    let mut mcp = Mcp::start(&host);
    // It would do nothing, should a guard let it go.
    let harm = "false && rm -rf /";
    let said = mcp.error("exec", json!({ "host": "box", "cmd": harm }));
    assert!(said.starts_with("blocked by guard '"), "{said}");
    // On its stdin, a shell reads commands and the others read text.
    let mut give = |cmd: &str| {
        let call = json!({ "host": "box", "cmd": cmd, "stdin": harm, "cwd": "/" });
        text(&mcp.call("exec", call))
    };
    assert!(give("bash -s").starts_with("blocked by guard '"));
    assert_eq!(give("cat"), harm);
    let said = mcp.error(
        "exec",
        json!({ "host": "box", "get": { host.text("id_ed25519"): "" } }),
    );
    assert!(said.contains("no such file"), "{said}");
    std::fs::write(host.path("id_ed25519"), "secret").unwrap();
    std::os::unix::fs::symlink("id_ed25519", host.path("innocent")).unwrap();
    for name in ["id_ed25519", "innocent"] {
        let said = mcp.error(
            "exec",
            json!({ "host": "box", "get": { host.text(name): "" } }),
        );
        assert!(said.contains("blocked by guard"), "{said}");
    }
    // This client cannot ask its user.
    let said = mcp.error(
        "exec",
        json!({ "host": "box", "cmd": "systemctl stop nothing" }),
    );
    assert!(said.contains("needs a yes from the user"), "{said}");
    let said = mcp.error("exec", json!({ "host": "bx", "cmd": "true" }));
    assert_eq!(said, "unknown host 'bx'. Hosts: box, twin");
    // All of it is in the log, also what did not run.
    let audit = host.audit("exec");
    let line = |cmd: &str| audit.iter().find(|line| line["cmd"] == cmd).unwrap();
    assert!(line(harm)["blocked"].is_string());
    assert!(line("systemctl stop nothing")["blocked"].is_string());
    assert_eq!(
        (&line("cat")["cwd"], &line("cat")["bytes_in"]),
        (&json!("/"), &json!(harm.len()))
    );
}

#[test]
fn a_host_that_only_takes_large_groups_and_renews_its_keys() {
    let settings = format!(
        "KexAlgorithms diffie-hellman-group16-sha512\nRekeyLimit 1M\nLogLevel DEBUG1\n{SFTP}"
    );
    let Some(host) = Host::with("", &settings) else {
        return;
    };
    let done = host.cli(&["exec", "box", "head -c 3000000 /dev/zero"], b"");
    assert!(done.status.success(), "{done:?}");
    assert_eq!(done.stdout.len(), 3_000_000);
    let log = host.log();
    assert!(
        log.matches("SSH2_MSG_NEWKEYS received").count() > 1,
        "{log}"
    );
}

#[test]
fn a_changed_host_key_is_refused() {
    let Some(host) = Host::start("") else { return };
    let mut mcp = Mcp::start(&host);
    mcp.sh("true");
    let pins = host.path("home/known_hosts.toml");
    let text = std::fs::read_to_string(&pins).unwrap();
    let at = text.find("SHA256:").unwrap() + 7;
    let mut forged = text.clone();
    forged.replace_range(at..at + 4, "AAAA");
    std::fs::write(&pins, forged).unwrap();
    let said = Mcp::start(&host).error("exec", json!({ "host": "box", "cmd": "echo ran" }));
    assert!(said.contains("host key") && !said.contains("ran"), "{said}");
}

#[test]
fn a_client_that_follows_progress_hears_of_a_long_call() {
    let Some(host) = Host::start("") else { return };
    let mut mcp = Mcp::start(&host);
    let id = mcp.send(
        "tools/call",
        json!({
            "name": "exec",
            "arguments": { "host": "box", "cmd": "echo step 1; sleep 3.5; echo end" },
            "_meta": { "progressToken": "p" },
        }),
    );
    assert_eq!(text(&mcp.receive(id)["result"]), "step 1\nend");
    let news: Vec<_> = mcp
        .news
        .iter()
        .filter(|n| n["method"] == "notifications/progress")
        .collect();
    assert_eq!(news.len(), 1, "{news:?}");
    assert_eq!(news[0]["params"]["message"], "step 1");
}

/// From 2026-07-28 there is no handshake, and a question comes as an answer.
#[test]
fn the_stateless_protocol_asks_by_answering() {
    let Some(host) = Host::start("") else { return };
    let mut mcp = Mcp::silent(&host);
    let meta = json!({
        "io.modelcontextprotocol/protocolVersion": "2026-07-28",
        "io.modelcontextprotocol/clientInfo": { "name": "test", "version": "0" },
        "io.modelcontextprotocol/clientCapabilities": { "elicitation": { "form": {} } },
    });
    let id = mcp.send("tools/list", json!({ "_meta": meta }));
    let tools = mcp.receive(id)["result"].take();
    assert_eq!(tools["tools"][0]["name"], "exec");
    assert_eq!(tools["tools"][0]["_meta"]["anthropic/alwaysLoad"], true);
    let mut call = json!({
        "name": "exec",
        "arguments": { "host": "box", "cmd": "echo ran # systemctl stop x" },
        "_meta": meta,
    });
    let id = mcp.send("tools/call", call.clone());
    let asked = mcp.receive(id)["result"].take();
    assert_eq!(asked["resultType"], "input_required", "{asked}");
    let key = asked["inputRequests"]
        .as_object()
        .unwrap()
        .keys()
        .next()
        .unwrap()
        .clone();
    call["inputResponses"] = json!({ key: { "action": "accept", "content": { "answer": "yes" } } });
    let id = mcp.send("tools/call", call.clone());
    assert_eq!(text(&mcp.receive(id)["result"]), "ran");
}

#[test]
fn a_port_leads_through_the_host() {
    let Some(host) = Host::start("") else { return };
    let mut mcp = Mcp::start(&host);
    let port = host.port.to_string();
    let said = mcp.ok("forward", json!({ "host": "box", "to": port }));
    let mut banner = String::new();
    let stream = TcpStream::connect(local_address(&said)).unwrap();
    BufReader::new(stream).read_line(&mut banner).unwrap();
    assert!(banner.starts_with("SSH-2.0-"), "{banner}");
    let said = mcp.error("forward", json!({ "host": "box", "to": "127.0.0.1:1" }));
    assert!(said.contains("127.0.0.1:1"), "{said}");
    let done = host.cli(&["forward", "box", "127.0.0.1:1"], b"");
    assert!(!done.status.success());
    let forwards = host.audit("forward");
    assert_eq!(forwards.len(), 3, "{forwards:?}");
    assert!(forwards[2]["error"].is_string(), "{forwards:?}");
}

#[test]
fn open_ports_leave_the_commands_their_places() {
    let limits = "max_channels_per_host = 2\nmax_connections_per_host = 1";
    let Some(host) = Host::start(limits) else {
        return;
    };
    let mut mcp = Mcp::start(&host);
    let said = mcp.ok("forward", json!({ "host": "box", "to": host.port }));
    let clients: Vec<_> = (0..10).map(|_| client_of(&said)).collect();
    let start = Instant::now();
    assert_eq!(mcp.sh("echo on"), "on");
    let took = start.elapsed();
    assert!(took < Duration::from_secs(5), "{took:?}");
    assert_eq!(host.logins(), 1);
    drop(clients);
}

#[test]
fn a_burst_of_slow_clients_holds_no_command_up() {
    let limits = "max_channels_per_host = 2\nmax_connections_per_host = 3";
    let Some(host) = Host::start(limits) else {
        return;
    };
    let mut mcp = Mcp::start(&host);
    let job = json!({ "host": "box", "cmd": "sleep 100", "background": true });
    mcp.ok("exec", job);
    let source = Endless::start();
    let said = mcp.ok("forward", json!({ "host": "box", "to": source.port }));
    let clients: Vec<_> = (0..6)
        .map(|_| TcpStream::connect(local_address(&said)).unwrap())
        .collect();
    source.settle();
    let start = Instant::now();
    assert_eq!(mcp.sh("echo on"), "on");
    let took = start.elapsed();
    assert!(took < Duration::from_secs(5), "{took:?}");
    drop(clients);
}

#[test]
fn a_port_that_never_answers_costs_no_connection() {
    let Some(host) = Host::start("") else { return };
    let mut mcp = Mcp::start(&host);
    assert_eq!(mcp.sh("echo on"), "on");
    // Once its queue is full, a port gives new clients no answer at all.
    let full = TcpListener::bind("127.0.0.1:0").unwrap();
    let to = full.local_addr().unwrap();
    let wait = Duration::from_millis(300);
    let queue: Vec<_> = std::iter::from_fn(|| TcpStream::connect_timeout(&to, wait).ok()).collect();
    let said = mcp.error("forward", json!({ "host": "box", "to": to.to_string() }));
    assert_eq!(said, format!("box cannot reach {to} (no answer)"));
    assert_eq!(mcp.sh("echo on"), "on");
    assert_eq!(host.logins(), 1);
    drop(queue);
}

#[test]
fn scripts_get_what_ssh_would_give() {
    let Some(host) = Host::start("") else { return };
    let done = host.cli(
        &["exec", "box", "cat; echo err >&2; exit 5"],
        b"\x00\xff\r\n",
    );
    assert_eq!(
        (done.stdout.as_slice(), done.stderr.as_slice()),
        (&b"\x00\xff\r\n"[..], &b"err\n"[..])
    );
    assert_eq!(done.status.code(), Some(5));
    let line = &host.audit("exec")[0];
    let sizes = (line["bytes_in"].as_u64(), line["bytes_out"].as_u64());
    assert_eq!(sizes, (Some(4), Some(8)));
    let big = vec![42u8; 5_000_000];
    assert_eq!(host.cli(&["exec", "box", "cat"], &big).stdout, big);
    // To the last byte, even when the exit code comes first.
    let done = host.cli(&["exec", "box", "(sleep 1; echo late) & echo now"], b"");
    assert_eq!(done.stdout, b"now\nlate\n");
    // A command that leaves its input does not turn into an error.
    let done = host.cli(&["exec", "box", "exit 7"], &big);
    assert_eq!(done.status.code(), Some(7));
    let done = host.cli(&["exec", "-t", "0.3", "box", "sleep 100"], b"");
    assert_eq!(done.status.code(), Some(124));
    let done = host.cli(&["exec", "nobody", "true"], b"");
    assert_eq!(done.status.code(), Some(2));
    let done = host.cli(&["exec", "box", "systemctl stop x"], b"");
    assert_eq!(done.status.code(), Some(126));

    std::fs::write(host.path("work/a"), "one").unwrap();
    let to = format!("box:{}", host.text("there/"));
    let done = host.cli(&["copy", "a", &to], b"");
    let said = String::from_utf8(done.stdout).unwrap();
    assert_eq!(said, format!("[sent 3 B to {}]\n", host.text("there/a")));
    std::fs::write(host.path("work/b"), "two").unwrap();
    let to = format!("box:{}", host.text("several"));
    assert!(host.cli(&["copy", "a", "b", &to], b"").status.success());
    assert_eq!(std::fs::read(host.path("several/b")).unwrap(), b"two");
    // Into itself, by a name that hides it.
    let from = format!("box:{}", host.text("several"));
    let to = host.text("several/in");
    let done = host.cli(&["copy", &from, &format!("twin:{to}")], b"");
    assert!(done.status.success());
    assert!(host.path("several/in/b").exists() && !host.path("several/in/in").exists());
    let done = host.cli(&["copy", &from, &format!("box:{to}")], b"");
    assert_eq!(done.status.code(), Some(2));

    // git and rsync take the program for ssh.
    let git = |args: &[&str]| {
        let ssh = format!("{PROGRAM} exec");
        let mut git = Command::new("git");
        git.args(args)
            .current_dir(host.dir.path())
            .env("FAST_MCP_SSH_HOME", host.path("home"))
            .envs([
                ("GIT_SSH_COMMAND", ssh.as_str()),
                ("GIT_SSH_VARIANT", "simple"),
            ])
            .envs([
                ("GIT_CONFIG_GLOBAL", "/dev/null"),
                ("GIT_CONFIG_SYSTEM", "/dev/null"),
            ]);
        let done = finished(&mut git);
        assert!(
            done.status.success(),
            "{}",
            String::from_utf8_lossy(&done.stderr)
        );
    };
    if Path::new("/usr/bin/git").exists() {
        git(&["init", "-q", "one"]);
        std::fs::write(host.path("one/f"), "x").unwrap();
        git(&["-C", "one", "add", "f"]);
        git(&[
            "-C",
            "one",
            "-c",
            "user.name=t",
            "-c",
            "user.email=t@t",
            "commit",
            "-qm",
            "f",
        ]);
        git(&["clone", "-q", &format!("box:{}", host.text("one")), "two"]);
        assert_eq!(std::fs::read(host.path("two/f")).unwrap(), b"x");
    }
}

#[test]
fn a_script_that_is_stopped_stops_its_command() {
    let Some(host) = Host::start("") else { return };
    let mut program = host.program();
    program.args(["exec", "box", "echo $$; sleep 100"]);
    let mut child = start(program.stdin(Stdio::null()).stdout(Stdio::piped()));
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut pid = String::new();
    stdout.read_line(&mut pid).unwrap();
    assert!(is_alive(&pid), "{pid}");
    assert!(succeeds(Command::new("kill").arg(child.id().to_string())));
    assert_eq!(child.wait().unwrap().code(), Some(143));
    wait_until("it stops", || !is_alive(&pid));

    // A copy takes away what it had begun.
    let huge = std::fs::File::create(host.path("work/huge")).unwrap();
    huge.set_len(64 << 30).unwrap();
    let to = format!("box:{}", host.text("there/"));
    // Left alone it would fill the disk.
    let mut copy = Running(start(host.program().args(["copy", "huge", &to])));
    wait_until("it starts", || !partials(&host).is_empty());
    assert!(succeeds(Command::new("kill").arg(copy.0.id().to_string())));
    assert_eq!(copy.0.wait().unwrap().code(), Some(143));
    assert_eq!(partials(&host), "");

    // Its limit holds even when nobody reads what it prints.
    let begun = Instant::now();
    let mut program = host.program();
    program.args(["exec", "-t", "0.5", "box", "cat /dev/zero"]);
    let mut child = start(program.stdin(Stdio::null()).stdout(Stdio::piped()));
    assert_eq!(child.wait().unwrap().code(), Some(124));
    let took = begun.elapsed();
    assert!(took < Duration::from_secs(10), "{took:?}");
}

#[test]
fn one_that_does_not_read_holds_nobody_up() {
    let Some(host) = Host::start("") else { return };
    let _hub = Running::hub(&host);
    let mut program = host.program();
    program.args(["exec", "box", "cat /dev/zero"]);
    let mut slow = Running(start(program.stdin(Stdio::null()).stdout(Stdio::piped())));
    let stdout = slow.0.stdout.as_mut().unwrap();
    stdout.read_exact(&mut [0]).unwrap();
    // Long enough to fill all there is on the way.
    std::thread::sleep(Duration::from_millis(700));
    let mut mcp = Mcp::start(&host);
    let start = Instant::now();
    assert_eq!(mcp.sh("echo on"), "on");
    let done = host.cli(&["exec", "box", "echo on"], b"");
    assert_eq!(done.stdout, b"on\n");
    // From the host to the host: each of the two waits for the other.
    let pipe = format!(
        "{PROGRAM} exec box 'head -c 50000000 /dev/zero' | {PROGRAM} exec box 'sleep 0.5; wc -c'"
    );
    let mut sh = Command::new("sh");
    sh.arg("-c").arg(pipe);
    sh.env("FAST_MCP_SSH_HOME", host.path("home"));
    assert_eq!(output(&mut sh), "50000000");

    // The same for a client of a port.
    let source = Endless::start();
    let said = mcp.ok("forward", json!({ "host": "box", "to": source.port }));
    let _client = client_of(&said);
    source.settle();
    assert_eq!(mcp.sh("echo on"), "on");
    let took = start.elapsed();
    assert!(took < Duration::from_secs(5), "{took:?}");
}

#[test]
fn a_script_that_dies_gives_its_place_back() {
    let Some(host) = Host::start("") else { return };
    let _hub = Running::hub(&host);
    let mut program = host.program();
    program.args(["exec", "box", "sleep 100 & echo $!"]);
    let mut child = start(program.stdin(Stdio::null()).stdout(Stdio::piped()));
    let mut pid = String::new();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    stdout.read_line(&mut pid).unwrap();
    let hosts = || String::from_utf8(host.cli(&["hosts"], b"").stdout).unwrap();
    assert!(hosts().contains("1 in use"), "{}", hosts());
    child.kill().unwrap();
    child.wait().unwrap();
    wait_until("its place is free", || hosts().contains(" 0 in use"));
    // As with ssh, what the command left in the background goes on.
    assert!(is_alive(&pid));
    succeeds(Command::new("kill").arg(pid.trim()));
}

#[test]
fn sessions_share_the_service() {
    let Some(host) = Host::start("") else { return };
    // It is stopped below, so it has a group of its own. When a process that has
    // lost its parent leaves a group, macOS may send SIGHUP to all of it if one
    // is stopped there, and on GitHub the runner itself is in the group of the tests.
    let mut hub = Running::hub_from(&host, host.program().process_group(0));
    let socket = host.path("home/hub.v1.sock");
    let mode = std::fs::metadata(&socket).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    for i in 0..3 {
        assert_eq!(Mcp::start(&host).sh(&format!("echo {i}")), i.to_string());
    }
    assert_eq!(host.logins(), 1);

    // A job outlives the session that started it.
    let mut first = Mcp::start(&host);
    let call = json!({ "host": "box", "background": true, "cmd": "echo a; sleep 1.5; echo b" });
    let said = first.ok("exec", call);
    let id = job_id(&said);
    first.leave();
    let mut second = Mcp::start(&host);
    let listed = second.ok("job", json!({}));
    assert!(listed.starts_with(&id), "{listed}");
    assert_eq!(second.ok("job", json!({ "id": id })), "a\nb");
    assert_eq!(second.ok("job", json!({ "id": id })), "a\nb");
    let ends = host.audit("job");
    assert_eq!(ends.len(), 1, "{ends:?}");

    let done = host.cli(&["exec", "box", "cat"], b"through");
    assert_eq!(done.stdout, b"through");
    let shown = String::from_utf8(host.cli(&["hosts"], b"").stdout).unwrap();
    assert!(shown.contains("1 open"), "{shown}");
    assert_eq!(host.logins(), 1);

    // Another config has its own hosts and keys: it stays out of the service.
    let other = host.text("other.toml");
    std::fs::copy(host.path("home/hosts.toml"), &other).unwrap();
    let done = host.cli(&["--config", &other, "exec", "box", "echo apart"], b"");
    assert_eq!(done.stdout, b"apart\n");
    assert_eq!(host.logins(), 2);
    let done = host.cli(&["--config", &other, "hub"], b"");
    assert!(!done.status.success());

    // One that is stuck is left aside.
    let signal = |name: &str| {
        let pid = hub.0.id().to_string();
        assert!(succeeds(Command::new("kill").args([name, &pid])));
    };
    signal("-STOP");
    let start = Instant::now();
    let done = host.cli(&["exec", "box", "echo alone"], b"");
    assert_eq!(done.stdout, b"alone\n");
    assert!(start.elapsed() < Duration::from_secs(4));
    signal("-CONT");

    // Its end is clean, and sessions go on without it.
    signal("-TERM");
    assert!(hub.0.wait().unwrap().success());
    assert!(!socket.exists());
    assert_eq!(second.sh("echo alone"), "alone");
}
