//! One command on a host: what it printed, how it ended, and the client that
//! follows it.

use std::future::pending;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use russh::client::Msg;
use russh::{ChannelMsg, ChannelReadHalf, ChannelWriteHalf, Sig};
use tokio::sync::{Notify, mpsc};
use tokio::time::{Instant, sleep_until};
use tokio_util::sync::CancellationToken;

use super::pool::Lease;
use super::proto::{End, Event, Exec, Exit, FrameReader, Frames, Io, JobInfo, Order};
use crate::output::{Cleaner, Kept, Source};
use crate::remote::{self, Os};

/// How long a command has to end after SIGTERM, then after SIGKILL.
const TERM_GRACE: Duration = Duration::from_secs(2);
const KILL_GRACE: Duration = Duration::from_secs(1);
/// The first of them when this process is leaving too.
const LAST_GRACE: Duration = Duration::from_millis(300);
/// A command that has exited while a process it left behind keeps its output
/// open is over for its caller after this much silence.
const QUIET: Duration = Duration::from_millis(400);
/// Most of what a client is sent at once, from the log or as it comes.
pub const PIECE: usize = 64 * 1024;

pub struct Job {
    pub id: String,
    pub request: Exec,
    started: Instant,
    state: Mutex<State>,
    changed: Notify,
    stop: CancellationToken,
    /// Ends every command.
    closing: CancellationToken,
}

struct State {
    log: Kept,
    cleaner: Cleaner,
    exit: Option<Exit>,
    exited_at: Instant,
    stopped: bool,
    /// Nothing more will come: no output, no exit code.
    over: bool,
    last_output: Instant,
    last_seen: Instant,
    /// A client has got its end.
    told: bool,
}

/// What a follower that stands at some position gets next.
struct Step {
    skipped: u64,
    text: Vec<u8>,
    /// Set once the caller has all there is to wait for.
    end: Option<End>,
    /// When to look again even if nothing changes.
    again_at: Option<Instant>,
}

/// How a client left.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Left {
    /// It wants to find the job again.
    Detached,
    /// It has seen the end.
    Done,
    /// It closed the stream before the end.
    Gone,
}

/// Where the client's stdin goes, and what comes back when the host took it.
pub struct Stdin {
    to_host: Option<ToHost>,
    taken: mpsc::UnboundedReceiver<u32>,
}

type ToHost = mpsc::UnboundedSender<Bytes>;

impl Stdin {
    /// For a client that has nothing to send any more.
    fn none() -> Self {
        Self {
            to_host: None,
            taken: mpsc::unbounded_channel().1,
        }
    }
}

impl Job {
    /// Cancelling `closing` ends the command, as it does all others.
    pub fn new(
        id: String,
        request: Exec,
        os: Os,
        keep: usize,
        closing: &CancellationToken,
    ) -> Arc<Self> {
        let now = Instant::now();
        Arc::new(Self {
            id,
            request,
            started: now,
            state: Mutex::new(State {
                log: Kept::new(keep),
                cleaner: Cleaner::new(os),
                exit: None,
                exited_at: now,
                stopped: false,
                over: false,
                last_output: now,
                last_seen: now,
                told: false,
            }),
            changed: Notify::new(),
            stop: closing.child_token(),
            closing: closing.clone(),
        })
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn stop(&self) {
        self.stop.cancel();
    }

    pub fn info(&self) -> JobInfo {
        let state = self.state();
        JobInfo {
            id: self.id.clone(),
            host: self.request.host.clone(),
            user: self.request.user.clone(),
            cmd: self.request.cmd.clone(),
            end: self.end(&state),
            told: state.told,
        }
    }

    pub fn is_over(&self) -> bool {
        self.state().over
    }

    /// The command itself has ended.
    pub fn has_exited(&self) -> bool {
        self.state().exit.is_some()
    }

    pub fn is_told(&self) -> bool {
        self.state().told
    }

    /// Takes note that a client has got the end. False when one had before.
    pub fn tell(&self) -> bool {
        !std::mem::replace(&mut self.state().told, true)
    }

    /// Bytes of output held, and time since someone last looked.
    pub fn weight(&self) -> (usize, Duration) {
        let state = self.state();
        (state.log.held(), state.last_seen.elapsed())
    }

    fn end(&self, state: &State) -> End {
        let until = if state.exit.is_some() {
            state.exited_at
        } else {
            Instant::now()
        };
        End {
            exit: state.exit.clone(),
            running: !state.over,
            stopped: state.stopped,
            pending: state.cleaner.pending().to_string(),
            binary: state.cleaner.is_binary(),
            total: state.log.total(),
            ms: (until - self.started).as_millis() as u64,
        }
    }

    fn print(&self, source: Source, bytes: &[u8]) {
        {
            let mut state = self.state();
            let State { log, cleaner, .. } = &mut *state;
            let mut text = String::new();
            cleaner.push(source, bytes, &mut text);
            log.push(text.as_bytes());
            state.last_output = Instant::now();
        }
        self.changed.notify_waiters();
    }

    fn exited(&self, exit: Exit) {
        {
            let mut state = self.state();
            if state.exit.is_none() {
                state.exit = Some(exit);
                state.exited_at = Instant::now();
                state.stopped = self.stop.is_cancelled();
            }
        }
        self.changed.notify_waiters();
    }

    fn finish(&self, otherwise: Exit) {
        self.exited(otherwise);
        {
            let mut state = self.state();
            let State { log, cleaner, .. } = &mut *state;
            let mut text = String::new();
            cleaner.finish(&mut text);
            log.push(text.as_bytes());
            state.over = true;
        }
        self.changed.notify_waiters();
    }

    fn step(&self, from: u64) -> Step {
        let mut state = self.state();
        state.last_seen = Instant::now();
        let piece = state.log.read(from, PIECE);
        let mut step = Step {
            skipped: piece.skipped,
            text: piece.bytes,
            end: None,
            again_at: None,
        };
        if step.text.is_empty() {
            if state.over {
                step.end = Some(self.end(&state));
            } else if state.exit.is_some() {
                let quiet = state.last_output.max(state.exited_at) + QUIET;
                if quiet <= Instant::now() {
                    step.end = Some(self.end(&state));
                } else {
                    step.again_at = Some(quiet);
                }
            }
        }
        step
    }
}

/// Asks a command to end, then forces it, then gives up on it.
struct Stopper {
    step: u8,
    next: Option<Instant>,
    /// What to end by other means, where signals do not get through.
    group: Option<u32>,
}

impl Stopper {
    async fn due(&self, stop: &CancellationToken) {
        match (self.step, self.next) {
            (0, _) => stop.cancelled().await,
            (_, Some(at)) => sleep_until(at).await,
            (_, None) => pending().await,
        }
    }

    /// False when there is nothing left to try.
    async fn act(&mut self, job: &Job, write: &ChannelWriteHalf<Msg>, lease: &Lease) -> bool {
        self.step += 1;
        let (signal, grace) = match self.step {
            1 if job.closing.is_cancelled() => (Sig::TERM, LAST_GRACE),
            1 => (Sig::TERM, TERM_GRACE),
            2 => (Sig::KILL, KILL_GRACE),
            _ => return false,
        };
        self.next = Some(Instant::now() + grace);
        if let Some(group) = self.group.take() {
            tokio::spawn(lease.end_group(group, job.request.user.as_deref()));
        }
        write.signal(signal).await.is_ok()
    }
}

/// Where the output of a command goes.
pub enum Sink {
    /// Clean text, into the job's log.
    Log,
    /// Untouched, to the client, no faster than it reads.
    Client(mpsc::Sender<Event>),
}

impl Sink {
    /// Ends once nobody takes what goes there.
    async fn deserted(&self) {
        match self {
            Sink::Log => pending().await,
            Sink::Client(client) => client.closed().await,
        }
    }
}

/// Reads the channel until the command is over, whoever listens.
/// `tells_group` is the one of [`remote::Sent`].
pub async fn run(
    job: Arc<Job>,
    mut read: ChannelReadHalf,
    write: Arc<ChannelWriteHalf<Msg>>,
    sink: Sink,
    mut lease: Lease,
    mut tells_group: bool,
) {
    let mut stopper = Stopper {
        step: 0,
        next: None,
        group: None,
    };
    let mut eof = false;
    let otherwise = loop {
        let message = tokio::select! {
            biased;
            () = stopper.due(&job.stop) => {
                if stopper.act(&job, &write, &lease).await {
                    continue;
                }
                break Exit::Killed;
            }
            // What holds the output open is a process it left behind.
            () = sink.deserted(), if job.has_exited() => break Exit::Unknown,
            message = read.wait() => message,
        };
        match message {
            Some(ChannelMsg::Data { data }) => {
                output(&job, &sink, Source::Stdout, data).await;
            }
            Some(ChannelMsg::ExtendedData { mut data, .. }) => {
                if tells_group {
                    stopper.group = remote::take_group(&mut data);
                    tells_group = stopper.group.is_none();
                }
                output(&job, &sink, Source::Stderr, data).await;
            }
            Some(ChannelMsg::ExitStatus { exit_status }) => {
                job.exited(Exit::Code(exit_status as i32));
            }
            Some(ChannelMsg::ExitSignal { signal_name, .. }) => {
                job.exited(Exit::Signal(signal(&signal_name)));
            }
            Some(ChannelMsg::Failure) => break Exit::Refused,
            Some(ChannelMsg::Eof) => eof = true,
            Some(ChannelMsg::Close) => break Exit::Unknown,
            Some(_) => {}
            None => break Exit::Lost("the connection was lost".into()),
        }
        if eof && job.has_exited() {
            break Exit::Unknown;
        }
    };
    drop(sink);
    lease.ends();
    job.finish(otherwise);
    // The place is free once the host has closed its side too.
    let _ = write.close().await;
    let closed = async { while read.wait().await.is_some() {} };
    let _ = tokio::time::timeout(KILL_GRACE, closed).await;
    drop(lease);
}

async fn output(job: &Job, sink: &Sink, source: Source, mut data: Bytes) {
    let client = match sink {
        Sink::Log => return job.print(source, &data),
        Sink::Client(client) => client,
    };
    let event = match source {
        Source::Stdout => Event::Stdout,
        Source::Stderr => Event::Stderr,
    };
    // russh gives all that waited as one piece, up to the whole window, and
    // the queue of a slow client would hold many of those.
    while !data.is_empty() {
        let piece = data.split_to(data.len().min(PIECE));
        // The host is told to wait by leaving what it sends unread.
        tokio::select! {
            biased;
            sent = client.send(event(piece)) => if sent.is_err() { return },
            () = job.stop.cancelled() => return,
        }
    }
}

fn signal(name: &Sig) -> String {
    match name {
        Sig::Custom(name) => name.clone(),
        known => format!("{known:?}"),
    }
}

/// Starts writing the command's stdin: `script`, then what the client sends
/// if it has anything to send.
pub fn feed(
    job: &Arc<Job>,
    write: &Arc<ChannelWriteHalf<Msg>>,
    script: Vec<u8>,
    more: bool,
) -> Stdin {
    let (to_host, mut from_client) = mpsc::unbounded_channel::<Bytes>();
    let (tell, taken) = mpsc::unbounded_channel();
    let (job, write) = (Arc::clone(job), Arc::clone(write));
    tokio::spawn(async move {
        let writing = async {
            if !script.is_empty() {
                write.data_bytes(script).await?;
            }
            while let Some(bytes) = from_client.recv().await {
                let len = bytes.len() as u32;
                write.data_bytes(bytes).await?;
                let _ = tell.send(len);
            }
            write.eof().await
        };
        // A command that never reads its input blocks the writing for good.
        tokio::select! {
            _ = writing => {}
            () = job.over() => {}
        }
    });
    Stdin {
        to_host: more.then_some(to_host),
        taken,
    }
}

impl Job {
    async fn over(&self) {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if self.is_over() {
                return;
            }
            changed.await;
        }
    }

    /// Does what a client asks. `Some` when it leaves.
    fn obey(&self, order: io::Result<Option<Order>>, to_host: &mut Option<ToHost>) -> Option<Left> {
        match order {
            Ok(Some(Order::Stdin(bytes))) => {
                if let Some(to_host) = to_host {
                    let _ = to_host.send(bytes);
                }
            }
            Ok(Some(Order::StdinEnd)) => *to_host = None,
            Ok(Some(Order::Kill)) => self.stop(),
            Ok(Some(Order::Detach)) => return Some(Left::Detached),
            Ok(None) | Err(_) => return Some(Left::Gone),
        }
        None
    }

    /// Sends a client the output from position `from`, then the end.
    pub async fn follow(&self, mut from: u64, stream: impl Io, stdin: Option<Stdin>) -> Left {
        let (r, w) = tokio::io::split(stream);
        let mut reader = FrameReader::new(r);
        let mut frames = Frames::new(w);
        let Stdin {
            mut to_host,
            mut taken,
        } = stdin.unwrap_or_else(Stdin::none);
        let mut ended = false;
        loop {
            // Registered before looking, or a change in between would go
            // unnoticed.
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            let mut again_at = None;
            if !ended {
                match self.send_step(&mut from, &mut frames).await {
                    Ok(Sent::More) => continue,
                    Ok(Sent::End) => ended = true,
                    Ok(Sent::All(at)) => again_at = at,
                    Err(_) => return Left::Gone,
                }
            }
            let order = tokio::select! {
                () = changed, if !ended => continue,
                () = sleep_until(again_at.unwrap_or(self.started)), if again_at.is_some() => continue,
                Some(taken) = taken.recv(), if !ended => {
                    let told = frames.event(&Event::Taken(taken)).await;
                    if told.is_err() || frames.flush().await.is_err() {
                        return Left::Gone;
                    }
                    continue;
                }
                order = reader.order() => order,
            };
            match self.obey(order, &mut to_host) {
                None => {}
                Some(Left::Detached) if !ended => {
                    let _ = self.send_rest(from, &mut frames).await;
                    return Left::Detached;
                }
                Some(Left::Gone) if ended => return Left::Done,
                Some(left) => return left,
            }
        }
    }

    async fn send_step(
        &self,
        from: &mut u64,
        frames: &mut Frames<impl tokio::io::AsyncWrite + Unpin>,
    ) -> io::Result<Sent> {
        let step = self.step(*from);
        if step.skipped > 0 {
            *from += step.skipped;
            frames.event(&Event::Skipped(step.skipped)).await?;
        }
        if !step.text.is_empty() {
            *from += step.text.len() as u64;
            frames.event(&Event::Text(step.text.into())).await?;
            return Ok(Sent::More);
        }
        let end = step.end.is_some();
        if let Some(end) = step.end {
            frames.event(&Event::End(end)).await?;
        }
        frames.flush().await?;
        Ok(if end {
            Sent::End
        } else {
            Sent::All(step.again_at)
        })
    }

    /// All there is so far, for a client that stops here.
    async fn send_rest(
        &self,
        mut from: u64,
        frames: &mut Frames<impl tokio::io::AsyncWrite + Unpin>,
    ) -> io::Result<()> {
        let limit = self.state().log.total();
        while from < limit {
            match self.send_step(&mut from, frames).await? {
                Sent::More => {}
                Sent::End => return Ok(()),
                Sent::All(_) => break,
            }
        }
        let end = self.end(&self.state());
        frames.event(&Event::End(end)).await?;
        frames.flush().await
    }

    /// Sends a client the untouched output as it comes, then the end. As
    /// with `ssh`, that is once nothing holds the output open any more: the
    /// exit code may come before the last of it.
    pub async fn follow_raw(
        &self,
        mut output: mpsc::Receiver<Event>,
        stream: impl Io,
        stdin: Stdin,
    ) -> Left {
        let (r, w) = tokio::io::split(stream);
        let (mut reader, mut frames) = (FrameReader::new(r), Frames::new(w));
        let Stdin {
            mut to_host,
            mut taken,
        } = stdin;
        // Apart from the output: a client is heard even while it leaves what
        // it is sent unread.
        let listening = async {
            loop {
                let order = reader.order().await;
                if let Some(left) = self.obey(order, &mut to_host) {
                    return left;
                }
            }
        };
        let sending = async {
            loop {
                let event = tokio::select! {
                    event = output.recv() => match event {
                        Some(event) => event,
                        None => break,
                    },
                    Some(taken) = taken.recv() => Event::Taken(taken),
                };
                frames.event(&event).await?;
                if output.is_empty() {
                    frames.flush().await?;
                }
            }
            self.over().await;
            let end = self.end(&self.state());
            frames.event(&Event::End(end)).await?;
            frames.flush().await
        };
        tokio::select! {
            left = listening => left,
            sent = sending => match sent {
                Ok(()) => Left::Done,
                Err(_) => Left::Gone,
            },
        }
    }
}

enum Sent {
    /// There may be more to send right now.
    More,
    /// All there is, until something changes or this moment.
    All(Option<Instant>),
    End,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(keep: usize) -> Arc<Job> {
        let closing = CancellationToken::new();
        Job::new("test".into(), Exec::default(), Os::Posix, keep, &closing)
    }

    /// All a client receives, and the end.
    async fn receive(stream: impl Io) -> (String, u64, End) {
        let mut reader = FrameReader::new(stream);
        let (mut text, mut skipped) = (Vec::new(), 0);
        loop {
            match reader.event().await.unwrap() {
                Some(Event::Text(t)) => text.extend_from_slice(&t),
                Some(Event::Skipped(n)) => skipped += n,
                Some(Event::End(end)) => return (String::from_utf8(text).unwrap(), skipped, end),
                other => panic!("{other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn a_follower_gets_what_was_printed_and_what_comes() {
        let job = job(1 << 20);
        job.print(Source::Stdout, b"one\n");
        let (a, b) = tokio::io::duplex(1024);
        let follower = {
            let job = Arc::clone(&job);
            tokio::spawn(async move { job.follow(0, b, None).await })
        };
        tokio::task::yield_now().await;
        job.print(Source::Stderr, b"two\nthr");
        job.print(Source::Stdout, b"ee");
        job.exited(Exit::Code(4));
        job.finish(Exit::Unknown);
        let (text, skipped, end) = receive(a).await;
        assert_eq!((text.as_str(), skipped), ("one\ntwo\nthree", 0));
        assert_eq!(end.exit, Some(Exit::Code(4)));
        assert!(!end.running);
        assert_eq!(follower.await.unwrap(), Left::Done);
    }

    #[tokio::test]
    async fn nothing_follows_the_end() {
        let job = job(1 << 20);
        job.finish(Exit::Code(0));
        let (tell, taken) = mpsc::unbounded_channel();
        let (a, b) = tokio::io::duplex(1024);
        let follower = {
            let job = Arc::clone(&job);
            let stdin = Stdin {
                to_host: None,
                taken,
            };
            tokio::spawn(async move { job.follow(0, b, Some(stdin)).await })
        };
        let mut reader = FrameReader::new(a);
        let first = reader.event().await.unwrap();
        assert!(matches!(first, Some(Event::End(_))));
        tell.send(3).unwrap();
        let more = tokio::time::timeout(Duration::from_millis(100), reader.event());
        assert!(more.await.is_err());
        drop(reader);
        assert_eq!(follower.await.unwrap(), Left::Done);
    }

    #[tokio::test]
    async fn detaching_gives_the_state_of_the_moment() {
        let job = job(1 << 20);
        job.print(Source::Stdout, b"building\n[12%] ma");
        let (a, b) = tokio::io::duplex(1024);
        let follower = {
            let job = Arc::clone(&job);
            tokio::spawn(async move { job.follow(0, b, None).await })
        };
        let (r, w) = tokio::io::split(a);
        Frames::new(w).order(&Order::Detach).await.unwrap();
        let (text, _, end) = receive(tokio::io::join(r, tokio::io::sink())).await;
        assert_eq!(text, "building\n");
        assert_eq!((end.pending.as_str(), end.exit), ("[12%] ma", None));
        assert!(end.running);
        assert_eq!(follower.await.unwrap(), Left::Detached);
    }

    #[tokio::test]
    async fn a_client_that_closes_is_gone() {
        let job = job(1 << 20);
        let (a, b) = tokio::io::duplex(1024);
        drop(a);
        assert_eq!(job.follow(0, b, None).await, Left::Gone);
    }

    #[tokio::test]
    async fn a_client_is_heard_while_it_leaves_all_unread() {
        let job = job(1 << 20);
        let (output, events) = mpsc::channel(4);
        let (a, b) = tokio::io::duplex(64);
        let follower = {
            let job = Arc::clone(&job);
            tokio::spawn(async move { job.follow_raw(events, b, Stdin::none()).await })
        };
        let long = Event::Stdout(vec![0; 10_000].into());
        output.send(long).await.unwrap();
        let (r, w) = tokio::io::split(a);
        let mut orders = Frames::new(w);
        orders.order(&Order::Kill).await.unwrap();
        let stopped = tokio::time::timeout(Duration::from_secs(5), job.stop.cancelled());
        stopped.await.unwrap();
        drop((r, orders));
        assert_eq!(follower.await.unwrap(), Left::Gone);
    }

    #[tokio::test]
    async fn a_slow_client_is_given_small_pieces() {
        let job = job(1 << 20);
        let (client, mut events) = mpsc::channel(1);
        let sink = Sink::Client(client);
        let sent: Vec<u8> = (0..1_000_000u32).map(|i| i as u8).collect();
        let data = Bytes::from(sent.clone());
        let sending = tokio::spawn(async move {
            output(&job, &sink, Source::Stdout, data).await;
        });
        let mut got = Vec::new();
        while let Some(event) = events.recv().await {
            let Event::Stdout(piece) = event else {
                panic!("not stdout");
            };
            assert!(piece.len() <= PIECE, "{}", piece.len());
            got.extend_from_slice(&piece);
        }
        sending.await.unwrap();
        assert!(got == sent);
    }

    #[tokio::test]
    async fn a_background_process_does_not_hold_the_caller() {
        let job = job(1 << 20);
        job.print(Source::Stdout, b"started\n");
        job.exited(Exit::Code(0));
        let (a, b) = tokio::io::duplex(1024);
        let follower = {
            let job = Arc::clone(&job);
            tokio::spawn(async move { job.follow(0, b, None).await })
        };
        let (text, _, end) = receive(a).await;
        assert_eq!(text, "started\n");
        assert_eq!(end.exit, Some(Exit::Code(0)));
        assert!(end.running);
        follower.await.unwrap();
    }

    #[tokio::test]
    async fn a_late_follower_is_told_what_it_missed() {
        let job = job(400);
        let whole: String = (0..1000).map(|i| format!("line {i}\n")).collect();
        job.print(Source::Stdout, whole.as_bytes());
        job.finish(Exit::Code(0));
        let (a, b) = tokio::io::duplex(1024);
        let follower = {
            let job = Arc::clone(&job);
            tokio::spawn(async move { job.follow(0, b, None).await })
        };
        let (text, skipped, end) = receive(a).await;
        assert_eq!(text.len() as u64 + skipped, end.total);
        assert_eq!(end.total, whole.len() as u64);
        assert!(text.ends_with("line 999\n"));
        follower.await.unwrap();
    }
}
