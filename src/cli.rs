//! The command line. Without a subcommand it is the MCP server; the others
//! are for scripts, which get the same hosts, guards and connections.

use std::future::pending;
use std::io::{IsTerminal, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use clap::{Parser, Subcommand};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::{Instant, sleep_until};
use tracing_subscriber::EnvFilter;

use crate::audit::{Entry, Record};
use crate::client::Client;
use crate::config::{ConfigFile, Loaded, Target, default_config_path};
use crate::engine::proto::{
    End, Event, Exec, Exit, FrameReader, Frames, Order, Request, STDIN_WINDOW,
};
use crate::error::{Error, Kind, Result};
use crate::exec::{self, Part, Status, Wait};
use crate::files::{self, Remote, Side};
use crate::gate::Gate;
use crate::known_hosts::KnownHosts;
use crate::tools::describe;
use crate::{forward, hub, mcp, remote};

/// What a job may still have to stop once this process is done.
const LAST_JOBS: Duration = Duration::from_millis(500);
/// As `timeout(1)` answers when the time is up.
const TIMED_OUT: i32 = 124;

#[derive(Parser)]
#[command(
    version,
    about = "SSH for AI agents: an MCP server, and the same for scripts",
    after_help = "Without a command, serves MCP on stdin and stdout."
)]
struct Cli {
    /// Config to use instead of ~/.fast-mcp-ssh/hosts.toml
    #[arg(short, long, global = true, value_name = "FILE")]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Run a command as ssh would: same stdin, stdout, stderr and exit code
    ///
    /// Also works where a program expects ssh:
    /// GIT_SSH_COMMAND="fast-mcp-ssh exec" GIT_SSH_VARIANT=simple git fetch,
    /// rsync -e "fast-mcp-ssh exec" ...
    #[command(verbatim_doc_comment)]
    Exec(ExecArgs),
    /// Copy files or folders; a remote one is written HOST:PATH. When there
    /// are several, TO is the folder they go to
    Copy {
        #[arg(value_name = "FROM", required = true)]
        from: Vec<String>,
        #[arg(value_name = "TO")]
        to: String,
    },
    /// List the jobs of the shared service, or wait for one and print the rest
    /// of its output
    Job {
        id: Option<String>,
        /// Give up waiting after this many seconds; the job goes on
        #[arg(short, long, value_name = "SECONDS")]
        timeout: Option<f64>,
        /// Stop it
        #[arg(long)]
        kill: bool,
    },
    /// List the hosts and their open connections
    Hosts,
    /// Lead a port of this machine to one the host can reach
    Forward {
        host: String,
        /// PORT, or ADDRESS:PORT as the host sees it
        to: String,
        /// Port on this machine [default: a free one]
        #[arg(short, long, default_value_t = 0, hide_default_value = true)]
        port: u16,
    },
    /// Check the config
    Check,
    /// Share connections and jobs between all the sessions of this user (Unix)
    Hub,
}

#[derive(clap::Args)]
struct ExecArgs {
    /// Run as this user
    #[arg(short = 'l', long, value_name = "USER")]
    user: Option<String>,
    /// Give the command an empty stdin. Needed inside a `while read` loop,
    /// whose input it would take
    #[arg(short = 'n', long)]
    no_stdin: bool,
    /// Folder to run in
    #[arg(short = 'C', long, value_name = "FOLDER")]
    cwd: Option<String>,
    /// Program that runs the command instead of the login shell
    #[arg(long)]
    shell: Option<String>,
    /// Stop the command after this many seconds, with exit code 124
    #[arg(short, long, value_name = "SECONDS")]
    timeout: Option<f64>,
    /// HOST or USER@HOST
    host: String,
    /// Several words are joined with spaces, as ssh does
    #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
    command: Vec<String>,
}

/// Runs the program and never returns.
pub fn main() -> ! {
    let cli = Cli::parse();
    let is_hub = matches!(cli.command, Some(Command::Hub));
    let logs = start_logs(match cli.command {
        Some(Command::Hub) => "info,russh=warn",
        None | Some(Command::Check) => "warn",
        // What a script finds on stderr is what its command wrote there.
        Some(_) => "error",
    });
    let mut runtime = if is_hub {
        tokio::runtime::Builder::new_multi_thread()
    } else {
        tokio::runtime::Builder::new_current_thread()
    };
    let code = match runtime.worker_threads(2).enable_all().build() {
        Ok(runtime) => {
            let code = runtime.block_on(run(cli)).unwrap_or_else(|e| {
                complain(&e);
                exit_code(&e)
            });
            // A blocked read of stdin would hold a normal end.
            std::mem::forget(runtime);
            code
        }
        Err(e) => {
            complain(&e.into());
            1
        }
    };
    drop(logs);
    std::process::exit(code)
}

/// Logs go to stderr without ever waiting for it: a client that does not read
/// the pipe would end up blocking every call.
fn start_logs(default: &str) -> tracing_appender::non_blocking::WorkerGuard {
    let (writer, guard) = tracing_appender::non_blocking(std::io::stderr());
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(writer)
        .with_ansi(std::io::stderr().is_terminal())
        .init();
    guard
}

fn say(text: &str) {
    let _ = writeln!(std::io::stdout(), "{text}");
}

fn complain(e: &Error) {
    let _ = writeln!(std::io::stderr(), "fast-mcp-ssh: {e}");
}

/// 255 is what ssh answers when the connection is at fault.
fn exit_code(e: &Error) -> i32 {
    match e.kind {
        Kind::Connect | Kind::Lost => 255,
        Kind::Blocked => 126,
        Kind::Usage => 2,
        Kind::Failed => 1,
    }
}

async fn run(cli: Cli) -> Result<i32> {
    let path = cli.config.unwrap_or_else(default_config_path);
    let config = Arc::new(ConfigFile::new(path));
    let Some(command) = cli.command else {
        mcp::serve(config).await?;
        return Ok(0);
    };
    let client = Arc::new(Client::new(Arc::clone(&config)));
    let done = match command {
        Command::Exec(args) => run_exec(&client, args).await,
        Command::Copy { from, mut to } => {
            if from.len() > 1 && !to.ends_with(['/', '\\']) {
                to.push('/');
            }
            for from in &from {
                copy(&client, from, &to).await?;
            }
            Ok(0)
        }
        Command::Job { id, timeout, kill } => job(&client, id, timeout, kill).await,
        Command::Hosts => hosts(&client).await,
        Command::Forward { host, to, port } => {
            let (_, target) = config.find(Some(&host))?;
            let opened = forward::open(Arc::clone(&client), &target.host, &to, port).await?;
            say(&opened.local.to_string());
            opened.run().await;
            Ok(0)
        }
        Command::Check => {
            let loaded = config.current()?;
            say(&format!(
                "{}: OK, {} hosts, {} with guards of their own",
                config.path().display(),
                loaded.config.hosts.len(),
                loaded.guards.host_override_count()
            ));
            Ok(0)
        }
        Command::Hub => hub::serve(config).await.map(|()| 0),
    };
    client.shut_down(LAST_JOBS).await;
    done
}

async fn run_exec(client: &Client, args: ExecArgs) -> Result<i32> {
    let (loaded, mut target) = client.config.find(Some(&args.host))?;
    if let Some(user) = args.user {
        (_, target) = client
            .config
            .find(Some(&format!("{user}@{}", target.host)))?;
    }
    let cmd = args.command.join(" ");
    let command = remote::Command {
        cmd: &cmd,
        cwd: args.cwd.as_deref(),
        user: None,
        shell: args.shell.as_deref(),
    };
    confirm(&loaded, &target, &command.guarded())?;
    let request = Exec {
        host: target.host.clone(),
        user: target.user.clone(),
        cwd: args.cwd.clone(),
        shell: args.shell.clone(),
        cmd: cmd.clone(),
        owner: String::new(),
        stdin: !args.no_stdin,
        raw: true,
    };
    let entry = Entry::new(&loaded.config.defaults, &target, "exec", &cmd);
    let done = pipe(client, request, args.timeout).await;
    entry.end(Record {
        exit_code: done.as_ref().ok().copied(),
        error: done.as_ref().err(),
        ..Record::default()
    });
    done
}

/// Asks on the terminal what an MCP client would ask in a window.
fn confirm(loaded: &Loaded, target: &Target, command: &str) -> Result<()> {
    let Some(question) = Gate::default().check(loaded, target, command)? else {
        return Ok(());
    };
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Err(question.unanswered());
    }
    let _ = write!(std::io::stderr(), "{} ", question.text);
    let mut answer = String::new();
    std::io::stdin().read_line(&mut answer)?;
    match answer.trim() {
        "yes" => Ok(()),
        _ => Err(question.refused()),
    }
}

/// Joins a command to the stdin, stdout and stderr of this process.
async fn pipe(client: &Client, request: Exec, limit: Option<f64>) -> Result<i32> {
    let mut reading = request.stdin;
    let (_, stream) = client.ask(&Request::Exec(request)).await?;
    let (r, w) = tokio::io::split(stream);
    let (mut events, mut orders) = (FrameReader::new(r), Frames::new(w));
    let (mut stdin, mut stdout) = (tokio::io::stdin(), tokio::io::stdout());
    let mut stderr = tokio::io::stderr();
    let deadline = limit.map(|s| Instant::now() + Duration::from_secs_f64(s.clamp(0.0, 1e8)));
    let mut credit = STDIN_WINDOW;
    let mut buf = BytesMut::new();
    // Why the command is being stopped: the code to answer.
    let mut stopped = None;
    let end = loop {
        buf.reserve(STDIN_WINDOW);
        let time_is_up = async {
            match deadline {
                Some(at) if stopped.is_none() => sleep_until(at).await,
                _ => pending().await,
            }
        };
        let event = tokio::select! {
            event = events.event() => event?,
            read = stdin.read_buf(&mut buf), if reading && credit > 0 => {
                match read {
                    Ok(n) if n > 0 => {
                        // More than the credit can only be the size of one
                        // read, which the host will take in time.
                        credit = credit.saturating_sub(n);
                        orders.order(&Order::Stdin(buf.split().freeze())).await?;
                    }
                    _ => {
                        reading = false;
                        orders.order(&Order::StdinEnd).await?;
                    }
                }
                continue;
            }
            () = time_is_up => {
                stopped = Some(TIMED_OUT);
                orders.order(&Order::Kill).await?;
                continue;
            }
            _ = tokio::signal::ctrl_c() => {
                stopped = Some(130);
                orders.order(&Order::Kill).await?;
                continue;
            }
        };
        let written = match event {
            Some(Event::Stdout(bytes)) => print(&mut stdout, bytes).await,
            Some(Event::Stderr(bytes)) => print(&mut stderr, bytes).await,
            Some(Event::Taken(n)) => {
                credit += n as usize;
                Ok(())
            }
            Some(Event::End(end)) => break end,
            Some(Event::Text(_) | Event::Skipped(_)) => Ok(()),
            None => {
                return Err(Error::lost(
                    "the SSH service stopped, and the command with it",
                ));
            }
        };
        // Nobody reads any more, as in `| head`.
        if written.is_err() && stopped.is_none() {
            stopped = Some(141);
            orders.order(&Order::Kill).await?;
        }
    };
    match stopped {
        Some(code) => Ok(code),
        None => code_of(&end),
    }
}

async fn print(out: &mut (impl AsyncWriteExt + Unpin), bytes: Bytes) -> std::io::Result<()> {
    out.write_all(&bytes).await?;
    out.flush().await
}

/// What a shell would say of the same end.
fn code_of(end: &End) -> Result<i32> {
    const SIGNALS: [(&str, i32); 8] = [
        ("HUP", 1),
        ("INT", 2),
        ("QUIT", 3),
        ("ABRT", 6),
        ("KILL", 9),
        ("SEGV", 11),
        ("PIPE", 13),
        ("TERM", 15),
    ];
    match &end.exit {
        Some(Exit::Code(code)) => Ok(*code),
        Some(Exit::Signal(name)) => {
            let known = SIGNALS.iter().find(|(n, _)| n == name);
            Ok(128 + known.map_or(0, |(_, number)| *number))
        }
        Some(Exit::Lost(why)) => Err(Error::lost(why.clone())),
        Some(Exit::Killed) => Err(Error::lost("it did not stop when asked")),
        Some(Exit::Unknown) => Err(Error::lost("the host gave no exit code")),
        None => Err(Error::lost("it still runs")),
    }
}

async fn copy(client: &Client, from: &str, to: &str) -> Result<()> {
    let find = |path: &str| match files::split_host(path) {
        Some((host, _)) => client.config.find(Some(host)).map(Some),
        None => Ok(None),
    };
    let (a, b) = (find(from)?, find(to)?);
    let (tool, (loaded, target)) = match (&a, &b) {
        (_, Some(b)) => ("put", b),
        (Some(a), None) => ("get", a),
        (None, None) => return Err(Error::usage("one of the two has to be HOST:PATH")),
    };
    let what = format!("{from} -> {to}");
    let entry = Entry::new(&loaded.config.defaults, target, tool, &what);
    let status = Status::default();
    let done = async {
        let side = async |found: &Option<(Arc<Loaded>, Target)>, path: &str| match found {
            Some((loaded, target)) => {
                let remote = Remote::open(client, loaded, target, None).await?;
                let path = files::split_host(path).map_or(path, |(_, path)| path);
                Ok::<_, Error>((Side::Remote(remote), path.to_string()))
            }
            None => {
                let guards = loaded.guards.for_host(&target.host);
                Ok((Side::Local(guards), path.to_string()))
            }
        };
        let ((a, from), (b, to)) = tokio::try_join!(side(&a, from), side(&b, to))?;
        files::copy(&a, &from, &b, &to, &status).await
    }
    .await;
    let bytes = done.as_ref().ok().map(|d| d.bytes);
    entry.end(Record {
        bytes_in: bytes.filter(|_| tool == "put"),
        bytes_out: bytes.filter(|_| tool == "get"),
        error: done.as_ref().err(),
        ..Record::default()
    });
    say(&done?.line(if tool == "put" { "sent" } else { "got" }));
    Ok(())
}

async fn job(client: &Client, id: Option<String>, limit: Option<f64>, kill: bool) -> Result<i32> {
    let Some(id) = id else {
        for job in client.jobs(None).await? {
            say(&describe(&job));
        }
        return Ok(0);
    };
    let loaded = client.config.current()?;
    let status = Status::default();
    let wait = Wait {
        limit: Duration::from_secs_f64(limit.unwrap_or(1e8).clamp(0.0, 1e8)),
        show: loaded.config.defaults.max_capture_bytes,
        part: Part::Ends,
        status: &status,
    };
    let seen = exec::attach(client, &id, 0, kill, wait).await?;
    say(&seen.text());
    match seen.end.exit {
        None => Ok(TIMED_OUT),
        Some(_) => code_of(&seen.end),
    }
}

async fn hosts(client: &Client) -> Result<i32> {
    let loaded = client.config.current()?;
    let windows = KnownHosts::default().windows();
    let live = match client.service().await {
        Some(_) => client.ask(&Request::Status).await?.0,
        None => Default::default(),
    };
    for name in loaded.config.host_names() {
        let host = &loaded.config.hosts[&name];
        let mut line = format!("{name}  {}@{}:{}", host.user, host.addr, host.port);
        if windows.contains(&format!("{}:{}", host.addr, host.port)) {
            line.push_str("  Windows");
        }
        if let Some(live) = live.hosts.iter().find(|h| h.host == name) {
            line.push_str(&format!(
                "  {} open, {} in use",
                live.connections, live.channels
            ));
        }
        say(&line);
    }
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exec(args: &[&str]) -> ExecArgs {
        let args = ["fast-mcp-ssh", "exec"].iter().chain(args);
        match Cli::try_parse_from(args).unwrap().command {
            Some(Command::Exec(args)) => args,
            _ => panic!("not exec"),
        }
    }

    #[test]
    fn what_follows_the_host_belongs_to_the_command() {
        let args = exec(&["-n", "bob@web", "ls", "-la", "--color", "-n"]);
        assert!(args.no_stdin && args.host == "bob@web");
        assert_eq!(args.command.join(" "), "ls -la --color -n");
        // How rsync calls its remote shell.
        let args = exec(&[
            "-l", "bob", "web", "rsync", "--server", "-e.LsfxC", ".", "/x",
        ]);
        assert_eq!(args.user.as_deref(), Some("bob"));
        assert_eq!(args.command[1], "--server");
    }

    #[test]
    fn copy_takes_several_sources() {
        let parse = |args: &[&str]| {
            let args = ["fast-mcp-ssh", "copy"].iter().chain(args);
            match Cli::try_parse_from(args).ok()?.command {
                Some(Command::Copy { from, to }) => Some((from.join(" "), to)),
                _ => None,
            }
        };
        assert_eq!(parse(&["a", "web:b"]), Some(("a".into(), "web:b".into())));
        let several = parse(&["a", "b", "web:c"]);
        assert_eq!(several, Some(("a b".into(), "web:c".into())));
        assert_eq!(parse(&["a"]), None);
    }

    #[test]
    fn exit_codes_are_those_of_a_shell() {
        let code = |exit| {
            code_of(&End {
                exit: Some(exit),
                running: false,
                stopped: false,
                pending: String::new(),
                binary: false,
                total: 0,
                ms: 0,
            })
        };
        assert_eq!(code(Exit::Code(3)).unwrap(), 3);
        assert_eq!(code(Exit::Signal("TERM".into())).unwrap(), 143);
        let lost = code(Exit::Lost("cut".into())).unwrap_err();
        assert_eq!(exit_code(&lost), 255);
    }
}
