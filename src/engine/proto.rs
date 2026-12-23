//! What a client and the engine say to each other, over the socket of the
//! shared service or over a pipe in memory: the same bytes in both cases.
//!
//! One stream per operation. A request, its answer, then either raw bytes
//! (SFTP, TCP) or frames: `[kind: u8][length: u32][bytes]`.

use std::io;

use bytes::{Buf, Bytes, BytesMut};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufWriter};

use crate::config::Target;
use crate::error::Error;
use crate::remote::Os;

/// Part of the socket's name: a client and a service that do not speak the
/// same version never meet.
pub const VERSION: u32 = 1;

/// How much stdin a client may send ahead of what the host has taken. It
/// keeps the stream free for a kill while a command ignores its input, and is
/// small enough for the buffer of any socket.
pub const STDIN_WINDOW: usize = 64 * 1024;

/// A command can carry a whole script, but not a disk image.
const MAX_FRAME: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    /// Runs a command. Frames follow.
    Exec(Exec),
    /// Follows a job from a position in its output. Frames follow.
    Attach { job: String, from: u64 },
    /// Lists the jobs of a folder, or all of them.
    Jobs { owner: Option<String> },
    /// Raw bytes of the SFTP protocol follow.
    Sftp { host: String, user: Option<String> },
    /// Raw bytes of a TCP connection made from the host follow.
    Tcp {
        host: String,
        addr: String,
        port: u16,
    },
    /// What the engine holds.
    Status,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Exec {
    pub host: String,
    pub user: Option<String>,
    pub cwd: Option<String>,
    pub shell: Option<String>,
    pub cmd: String,
    /// Folder of the caller: it finds its own jobs again there.
    pub owner: String,
    /// stdin follows. Otherwise the command gets an empty one.
    pub stdin: bool,
    /// stdout and stderr apart and untouched, instead of one clean text. Such
    /// a command keeps no output and cannot become a job.
    pub raw: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Ready {
    pub os: Os,
    /// The job of an `Exec`.
    #[serde(default)]
    pub job: String,
    #[serde(default)]
    pub jobs: Vec<JobInfo>,
    #[serde(default)]
    pub hosts: Vec<HostStatus>,
    #[serde(default)]
    pub uptime_s: u64,
    #[serde(default)]
    pub logins: u64,
}

pub type Answer = Result<Ready, Error>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostStatus {
    pub host: String,
    pub connections: usize,
    pub channels: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JobInfo {
    pub id: String,
    pub host: String,
    pub user: Option<String>,
    pub cmd: String,
    pub end: End,
    /// Someone has got its end.
    pub told: bool,
}

impl JobInfo {
    pub fn target(&self) -> Target {
        Target {
            host: self.host.clone(),
            user: self.user.clone(),
        }
    }
}

/// How a command ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Exit {
    Code(i32),
    Signal(String),
    /// Closed by the host without a word about the exit.
    Unknown,
    /// Given up: asked to stop, then forced, it never ended. It may still run.
    Killed,
    /// The connection died first: the command may still be running.
    Lost(String),
    /// The host did not start it.
    Refused,
}

/// Where a command stands when the client stops following it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct End {
    /// `None` while the command runs.
    pub exit: Option<Exit>,
    /// Something still runs: the command, or a process it left behind.
    pub running: bool,
    /// It ended because it was asked to. Its exit code may not show it: a
    /// program that is stopped on Windows ends with 0.
    pub stopped: bool,
    /// The last line, when it is not finished.
    pub pending: String,
    pub binary: bool,
    /// Length of the clean text so far.
    pub total: u64,
    /// Time since the start, up to the exit.
    pub ms: u64,
}

/// From the engine to the client.
#[derive(Debug)]
pub enum Event {
    Stdout(Bytes),
    Stderr(Bytes),
    /// Clean text of both streams, in the order it came.
    Text(Bytes),
    /// Text that is gone: the client came too late for it.
    Skipped(u64),
    /// The host took this much stdin.
    Taken(u32),
    /// Always the last one.
    End(End),
}

/// From the client to the engine. Closing the stream without `Detach` means
/// that nobody wants the command any more: it is killed.
#[derive(Debug)]
pub enum Order {
    Stdin(Bytes),
    StdinEnd,
    Kill,
    Detach,
}

pub trait Io: AsyncRead + AsyncWrite + Send + Unpin + 'static {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin + 'static> Io for T {}

pub async fn send_json(
    w: &mut (impl AsyncWrite + Unpin),
    value: &impl Serialize,
) -> io::Result<()> {
    let json = serde_json::to_vec(value)?;
    let mut message = Vec::with_capacity(4 + json.len());
    message.extend_from_slice(&length(json.len())?);
    message.extend_from_slice(&json);
    w.write_all(&message).await?;
    w.flush().await
}

pub async fn receive_json<T: DeserializeOwned>(r: &mut (impl AsyncRead + Unpin)) -> io::Result<T> {
    let len = r.read_u32().await? as usize;
    let json = read_exactly(r, len).await?;
    Ok(serde_json::from_slice(&json)?)
}

async fn read_exactly(r: &mut (impl AsyncRead + Unpin), len: usize) -> io::Result<Bytes> {
    if len > MAX_FRAME {
        return Err(io::Error::other("message too long"));
    }
    let mut buf = BytesMut::zeroed(len);
    r.read_exact(&mut buf).await?;
    Ok(buf.freeze())
}

fn length(len: usize) -> io::Result<[u8; 4]> {
    if len > MAX_FRAME {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok((len as u32).to_be_bytes())
}

/// Frames are gathered until [`Frames::flush`]: a chatty command costs one
/// system call per burst and not one per line.
pub struct Frames<W>(BufWriter<W>);

impl<W: AsyncWrite + Unpin> Frames<W> {
    pub fn new(w: W) -> Self {
        Self(BufWriter::with_capacity(64 * 1024, w))
    }

    async fn frame(&mut self, kind: u8, bytes: &[u8]) -> io::Result<()> {
        let [a, b, c, d] = length(bytes.len())?;
        self.0.write_all(&[kind, a, b, c, d]).await?;
        self.0.write_all(bytes).await
    }

    pub async fn event(&mut self, event: &Event) -> io::Result<()> {
        match event {
            Event::Stdout(b) => self.frame(1, b).await,
            Event::Stderr(b) => self.frame(2, b).await,
            Event::Text(b) => self.frame(3, b).await,
            Event::Skipped(n) => self.frame(4, &n.to_be_bytes()).await,
            Event::Taken(n) => self.frame(5, &n.to_be_bytes()).await,
            Event::End(end) => self.frame(6, &serde_json::to_vec(end)?).await,
        }
    }

    pub async fn order(&mut self, order: &Order) -> io::Result<()> {
        match order {
            Order::Stdin(b) => self.frame(1, b).await?,
            Order::StdinEnd => self.frame(2, &[]).await?,
            Order::Kill => self.frame(3, &[]).await?,
            Order::Detach => self.frame(4, &[]).await?,
        }
        self.flush().await
    }

    pub async fn flush(&mut self) -> io::Result<()> {
        self.0.flush().await
    }
}

/// Reads frames. Every method can be dropped halfway and called again: what
/// was received stays in the buffer.
pub struct FrameReader<R> {
    inner: R,
    buf: BytesMut,
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            buf: BytesMut::with_capacity(64 * 1024),
        }
    }

    /// `None` once the other side has closed.
    async fn frame(&mut self) -> io::Result<Option<(u8, Bytes)>> {
        const HEADER: usize = 5;
        loop {
            if let Some((&[kind, a, b, c, d], _)) = self.buf.split_first_chunk::<HEADER>() {
                let len = u32::from_be_bytes([a, b, c, d]) as usize;
                length(len)?;
                if self.buf.len() >= HEADER + len {
                    self.buf.advance(HEADER);
                    return Ok(Some((kind, self.buf.split_to(len).freeze())));
                }
                self.buf.reserve(HEADER + len - self.buf.len());
            } else {
                self.buf.reserve(64 * 1024);
            }
            if self.inner.read_buf(&mut self.buf).await? == 0 {
                return if self.buf.is_empty() {
                    Ok(None)
                } else {
                    Err(io::ErrorKind::UnexpectedEof.into())
                };
            }
        }
    }

    pub async fn event(&mut self) -> io::Result<Option<Event>> {
        let Some((kind, bytes)) = self.frame().await? else {
            return Ok(None);
        };
        let bad = |_| io::Error::other("malformed frame");
        Ok(Some(match kind {
            1 => Event::Stdout(bytes),
            2 => Event::Stderr(bytes),
            3 => Event::Text(bytes),
            4 => Event::Skipped(u64::from_be_bytes(bytes[..].try_into().map_err(bad)?)),
            5 => Event::Taken(u32::from_be_bytes(bytes[..].try_into().map_err(bad)?)),
            6 => Event::End(serde_json::from_slice(&bytes)?),
            _ => return Err(io::Error::other("unknown frame")),
        }))
    }

    pub async fn order(&mut self) -> io::Result<Option<Order>> {
        let Some((kind, bytes)) = self.frame().await? else {
            return Ok(None);
        };
        Ok(Some(match kind {
            1 => Order::Stdin(bytes),
            2 => Order::StdinEnd,
            3 => Order::Kill,
            4 => Order::Detach,
            _ => return Err(io::Error::other("unknown frame")),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn frames_come_out_as_they_went_in() {
        // A pipe shorter than a frame: they arrive in pieces.
        let (a, b) = tokio::io::duplex(8);
        let mut reader = FrameReader::new(b);
        let mut frames = Frames::new(a);
        let end = End {
            exit: Some(Exit::Code(3)),
            running: false,
            stopped: false,
            pending: "é".into(),
            binary: false,
            total: 7,
            ms: 12,
        };
        tokio::spawn(async move {
            let hello = Event::Text(Bytes::from_static(b"hello"));
            for event in [hello, Event::Skipped(1 << 40), Event::End(end)] {
                frames.event(&event).await.unwrap();
            }
            frames.flush().await.unwrap();
        });
        assert!(matches!(reader.event().await, Ok(Some(Event::Text(t))) if &t[..] == b"hello"));
        assert!(matches!(reader.event().await, Ok(Some(Event::Skipped(n))) if n == 1 << 40));
        let Ok(Some(Event::End(end))) = reader.event().await else {
            panic!("no end");
        };
        assert_eq!(end.exit, Some(Exit::Code(3)));
        assert_eq!(end.pending, "é");
        assert!(matches!(reader.event().await, Ok(None)));
    }

    #[tokio::test]
    async fn requests_and_errors_cross() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        let request = Request::Attach {
            job: "k3f9".into(),
            from: 42,
        };
        send_json(&mut a, &request).await.unwrap();
        let got: Request = receive_json(&mut b).await.unwrap();
        assert!(matches!(got, Request::Attach { job, from: 42 } if job == "k3f9"));
        let no: Answer = Err(Error::connect("nobody there"));
        send_json(&mut b, &no).await.unwrap();
        let got: Answer = receive_json(&mut a).await.unwrap();
        assert_eq!(got.unwrap_err(), Error::connect("nobody there"));
    }

    #[tokio::test]
    async fn an_absurd_length_is_refused() {
        let (mut a, mut b) = tokio::io::duplex(64);
        a.write_all(&u32::MAX.to_be_bytes()).await.unwrap();
        assert!(receive_json::<Request>(&mut b).await.is_err());
    }
}
