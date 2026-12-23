//! A command as its caller lives it: start it, wait for as long as agreed,
//! and say in a few words how it stands.

use std::pin::pin;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{ReadHalf, WriteHalf};
use tokio::time::{Instant, sleep_until};

use crate::client::{Client, Stream};
use crate::engine::proto::{
    End, Event, Exec, Exit, FrameReader, Frames, JobInfo, Order, Request, STDIN_WINDOW,
};
use crate::error::{Error, Result};
use crate::output::{Kept, duration, size};

/// Under this, how long a command took is not worth a line.
const WORTH_TELLING: Duration = Duration::from_secs(10);
/// What is shown of a line that is not finished.
const PENDING: usize = 1000;

/// What an operation is doing, for whoever waits for it.
#[derive(Default)]
pub struct Status(Mutex<String>);

impl Status {
    pub fn set(&self, text: impl Into<String>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = text.into();
    }

    pub fn get(&self) -> String {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Keeps the last line of a piece of output.
    fn line(&self, bytes: &[u8]) {
        let last = bytes
            .rsplit(|b| *b == b'\n')
            .find(|l| !l.trim_ascii().is_empty());
        if let Some(line) = last {
            let line = String::from_utf8_lossy(line);
            self.set(line.chars().take(200).collect::<String>());
        }
    }
}

/// Which part of a long output to show.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    /// Its start and its end.
    Ends,
    /// What comes first after the starting position.
    First,
}

pub struct Wait<'a> {
    pub limit: Duration,
    /// Bytes of output to show at most.
    pub show: usize,
    pub part: Part,
    pub status: &'a Status,
}

/// A command as far as its caller has followed it.
pub struct Seen {
    pub job: String,
    pub end: End,
    /// Position of the first byte in `kept`.
    from: u64,
    /// Bytes asked for that nobody has any more.
    gone: u64,
    kept: Kept,
}

/// Runs a command until it ends or the wait is over. In that case it goes on
/// as a job. A caller that drops this future stops the command.
pub async fn run(
    client: &Client,
    mut request: Exec,
    stdin: Option<String>,
    wait: Wait<'_>,
) -> Result<Seen> {
    let stdin = Bytes::from(stdin.unwrap_or_default());
    request.stdin = !stdin.is_empty();
    let (ready, stream) = client.ask(&Request::Exec(request)).await?;
    Talk::new(stream).follow(ready.job, 0, stdin, wait).await
}

/// Goes back to a job, from a position in its output, and stops it if asked.
/// Also says what it was before that.
pub async fn attach(
    client: &Client,
    job: &str,
    from: u64,
    stop: bool,
    wait: Wait<'_>,
) -> Result<(JobInfo, Seen)> {
    let (mut ready, stream) = client.attach(job, from).await?;
    let Some(info) = ready.jobs.pop() else {
        return Err(Error::lost("the SSH service does not say which job it is"));
    };
    let mut talk = Talk::new(stream);
    if stop {
        talk.orders.order(&Order::Kill).await.map_err(gone)?;
    }
    let seen = talk.follow(ready.job, from, Bytes::new(), wait).await?;
    Ok((info, seen))
}

struct Talk {
    events: FrameReader<ReadHalf<Stream>>,
    orders: Frames<WriteHalf<Stream>>,
}

impl Talk {
    fn new(stream: Stream) -> Self {
        let (r, w) = tokio::io::split(stream);
        Self {
            events: FrameReader::new(r),
            orders: Frames::new(w),
        }
    }

    /// `stdin` is empty when the command was started without one.
    async fn follow(
        self,
        job: String,
        mut from: u64,
        mut stdin: Bytes,
        wait: Wait<'_>,
    ) -> Result<Seen> {
        let mut deadline = Instant::now() + wait.limit;
        let Self {
            mut events,
            mut orders,
        } = self;
        // While the events are read, or each end could wait for the other.
        let mut feeding = pin!(async move {
            if !stdin.is_empty() {
                while !stdin.is_empty() {
                    let piece = stdin.split_to(STDIN_WINDOW.min(stdin.len()));
                    orders.order(&Order::Stdin(piece)).await?;
                }
                orders.order(&Order::StdinEnd).await?;
            }
            Ok::<_, std::io::Error>(orders)
        });
        // Free once stdin has gone out: a command left alone before that would
        // take the part it got for the whole.
        let mut orders = None;
        let mut kept = match wait.part {
            Part::Ends => Kept::new(wait.show),
            Part::First => Kept::first(wait.show),
        };
        let mut lost = 0;
        let mut detached = false;
        let end = loop {
            let event = tokio::select! {
                event = events.event() => event.map_err(gone)?,
                fed = &mut feeding, if orders.is_none() => {
                    orders = Some(fed.map_err(gone)?);
                    continue;
                }
                () = sleep_until(deadline), if !detached && orders.is_some() => {
                    detached = true;
                    if let Some(orders) = &mut orders {
                        orders.order(&Order::Detach).await.map_err(gone)?;
                    }
                    continue;
                }
            };
            match event {
                Some(Event::Text(text)) => {
                    wait.status.line(&text);
                    kept.push(&text);
                    if wait.part == Part::First && kept.is_cut() {
                        // All that was asked for is there.
                        deadline = Instant::now();
                    }
                }
                Some(Event::Skipped(n)) if kept.total() == 0 => {
                    lost += n;
                    from += n;
                }
                Some(Event::Skipped(n)) => kept.skip(n),
                Some(Event::End(end)) => break end,
                Some(Event::Stdout(_) | Event::Stderr(_) | Event::Taken(_)) => {}
                None => return Err(gone(std::io::ErrorKind::UnexpectedEof.into())),
            }
        };
        // What is not over, or was not shown whole, can be asked for again.
        if !detached && (end.running || kept.is_cut()) {
            let orders = match orders {
                Some(orders) => Ok(orders),
                None => feeding.await,
            };
            if let Ok(mut orders) = orders {
                let _ = orders.order(&Order::Detach).await;
            }
        }
        Ok(Seen {
            job,
            end,
            from,
            gone: lost,
            kept,
        })
    }
}

fn gone(e: std::io::Error) -> Error {
    Error::lost(format!(
        "the SSH service stopped while the command was running, which stopped it too: {e}"
    ))
}

impl Seen {
    /// Where to go on from, to see only what is new.
    pub fn next(&self) -> u64 {
        // It can have been asked for from beyond its end.
        (self.from + self.kept.total()).min(self.end.total)
    }

    /// The output, and a last line in brackets when there is something to say
    /// about the end.
    pub fn text(&self) -> String {
        let End { pending, .. } = &self.end;
        let mut text = String::new();
        if self.gone > 0 {
            text = format!(
                "[{} before this are lost: too much output]\n",
                size(self.gone)
            );
        }
        if self.end.binary {
            text.push_str(&format!(
                "[binary output, {}: `get` copies files]\n",
                size(self.end.total)
            ));
        } else {
            text.push_str(&self.kept.text(|position, length| {
                format!(
                    "[... {} cut, read them with job {{\"id\":\"{}\",\"from\":{}}} ...]",
                    size(length),
                    self.job,
                    self.from + position
                )
            }));
            // A line without end, such as a row of dots, has its end shown.
            let start = pending.len().saturating_sub(PENDING);
            let start = (start..).find(|at| pending.is_char_boundary(*at));
            let end = &pending[start.unwrap_or(0)..];
            if end.len() < pending.len() {
                text.push_str("[...] ");
            }
            text.push_str(end);
        }
        text.truncate(text.trim_end().len());
        if let Some(line) = self.verdict(text.is_empty()) {
            if !text.is_empty() {
                text.push('\n');
            }
            text.push_str(&line);
        }
        text
    }

    fn verdict(&self, silent: bool) -> Option<String> {
        let took = Duration::from_millis(self.end.ms);
        let after = if took >= WORTH_TELLING {
            format!(" after {}", duration(took))
        } else {
            String::new()
        };
        let id = &self.job;
        let said = match &self.end.exit {
            None => {
                return Some(format!(
                    "[still running after {}: job {{\"id\":\"{id}\"}} waits for the rest]",
                    duration(took)
                ));
            }
            Some(Exit::Code(code)) if self.end.stopped => {
                format!("stopped{after}, exit {}", exit_code(*code))
            }
            Some(Exit::Code(0)) if self.end.running => "exit 0".to_string(),
            Some(Exit::Code(0)) if silent => format!("exit 0{after}"),
            Some(Exit::Code(0)) if after.is_empty() => return None,
            Some(Exit::Code(0)) => format!("done in {}", duration(took)),
            Some(Exit::Code(code)) => format!("exit {}{after}", exit_code(*code)),
            Some(Exit::Signal(name)) => format!("killed by SIG{name}{after}"),
            Some(Exit::Unknown) => format!("ended{after}, the host gave no exit code"),
            Some(Exit::Killed) => {
                format!("given up{after}: it did not stop when asked, and may still run there")
            }
            Some(Exit::Lost(why)) => format!("{why}{after}: the command may still run there"),
            Some(Exit::Refused) => "the host refused to run it".to_string(),
        };
        Some(if self.end.running {
            format!("[{said}, but a process it started still runs: job \"{id}\"]")
        } else {
            format!("[{said}]")
        })
    }
}

/// Windows programs that crash return their status as a big number, which
/// people know in hexadecimal.
fn exit_code(code: i32) -> String {
    if (0..0x1_0000).contains(&code) {
        code.to_string()
    } else {
        format!("{code} (0x{:08X})", code as u32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(text: &str, exit: Option<Exit>, ms: u64) -> Seen {
        let mut kept = Kept::new(100);
        kept.push(text.as_bytes());
        Seen {
            job: "k3f9".into(),
            end: End {
                running: exit.is_none(),
                stopped: false,
                exit,
                pending: String::new(),
                binary: false,
                total: text.len() as u64,
                ms,
            },
            from: 0,
            gone: 0,
            kept,
        }
    }

    #[test]
    fn a_plain_success_is_its_output_and_nothing_else() {
        assert_eq!(seen("a\nb\n", Some(Exit::Code(0)), 50).text(), "a\nb");
        assert_eq!(seen("", Some(Exit::Code(0)), 50).text(), "[exit 0]");
        assert_eq!(
            seen("ok\n", Some(Exit::Code(0)), 42_000).text(),
            "ok\n[done in 42 s]"
        );
    }

    #[test]
    fn a_failure_says_how() {
        let text = |exit, ms| seen("no\n", Some(exit), ms).text();
        assert_eq!(text(Exit::Code(2), 50), "no\n[exit 2]");
        assert_eq!(text(Exit::Code(2), 42_000), "no\n[exit 2 after 42 s]");
        assert_eq!(
            text(Exit::Signal("TERM".into()), 50),
            "no\n[killed by SIGTERM]"
        );
        assert_eq!(
            text(Exit::Code(-1073741819), 50),
            "no\n[exit -1073741819 (0xC0000005)]"
        );
    }

    #[test]
    fn a_running_command_says_how_to_go_on() {
        let mut s = seen("compiling\n", None, 120_000);
        s.end.pending = "[12%] ma".into();
        assert_eq!(
            s.text(),
            "compiling\n[12%] ma\n\
             [still running after 2 min 0 s: job {\"id\":\"k3f9\"} waits for the rest]"
        );
        s.end.pending = "é".repeat(PENDING);
        let shown = format!("compiling\n[...] {}\n[still", "é".repeat(PENDING / 2));
        assert!(s.text().starts_with(&shown), "{}", s.text());
        let mut s = seen("", Some(Exit::Code(0)), 50);
        s.end.stopped = true;
        assert_eq!(s.text(), "[stopped, exit 0]");
        let mut s = seen("up\n", Some(Exit::Code(0)), 50);
        s.end.running = true;
        s.end.pending = "ready".into();
        assert_eq!(
            s.text(),
            "up\nready\n[exit 0, but a process it started still runs: job \"k3f9\"]"
        );
    }

    #[test]
    fn a_long_output_says_how_to_read_what_was_cut() {
        let long: String = (0..100).map(|i| format!("{i}\n")).collect();
        let text = seen(&long, Some(Exit::Code(0)), 50).text();
        assert!(
            text.contains("read them with job {\"id\":\"k3f9\",\"from\":"),
            "{text}"
        );
        assert!(
            text.starts_with("0\n1\n") && text.ends_with("98\n99"),
            "{text}"
        );
    }

    #[test]
    fn what_was_asked_from_beyond_the_end_goes_on_from_the_end() {
        let mut s = seen("", Some(Exit::Code(0)), 50);
        s.end.total = 40;
        s.from = 900;
        assert_eq!(s.next(), 40);
    }

    #[test]
    fn the_status_is_the_last_line_with_something_on_it() {
        let status = Status::default();
        status.line(b"one\ntwo\n\n");
        assert_eq!(status.get(), "two");
        status.line(b"\n");
        assert_eq!(status.get(), "two");
    }
}
