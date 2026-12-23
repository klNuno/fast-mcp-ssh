//! Copies between this machine and a host, or between two hosts.
//!
//! One rule for the names, whatever the direction: the destination is the
//! exact name of the copy, unless it ends with `/` or is an existing folder
//! that receives a file. A source folder that ends with `/` gives its content.

use std::collections::HashMap;
use std::io::SeekFrom;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use bytes::BytesMut;
use futures_util::future::join_all;
use futures_util::{StreamExt, TryStreamExt, stream};
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::client::{Config as SftpConfig, SftpSession, fs as sftp_fs};
use russh_sftp::protocol::{FileAttributes, OpenFlags, StatusCode};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt};
use tokio::sync::OnceCell;
use tokio_util::task::TaskTracker;

use crate::client::Client;
use crate::config::{Loaded, Target};
use crate::engine::proto::Request;
use crate::error::{Error, Kind as ErrorKind, Result};
use crate::exec::Status;
use crate::guards::{CompiledGuards, resolve_local_path};
use crate::output::{Kept, size};
use crate::remote::{Os, quote};
use crate::ssh_config::glob_match;

const CHUNK: usize = 256 * 1024;
/// Files copied at the same time inside a folder.
const AT_ONCE: usize = 12;
/// Past this, an archive is the right tool.
const MAX_FILES: usize = 50_000;
/// An image larger than this does not fit in an answer once encoded.
const MAX_IMAGE: u64 = 3_750_000;
/// Neither do several that are larger than this together.
const MAX_IMAGES: u64 = 4 * MAX_IMAGE;
/// SFTP has one code, "Failure", for most of what goes wrong.
const NO_NAME: &str = "a name it cannot have there";
const REFUSED: &str =
    "the host refused, without saying why (disk full, file in use, or not a folder?)";

/// Where one side of a copy lives.
#[derive(Clone)]
pub enum Side {
    Local(Arc<CompiledGuards>),
    Remote(Arc<Remote>),
}

pub struct Remote {
    /// The host as the caller names it.
    name: String,
    /// Its name in the config.
    host: String,
    sftp: SftpSession,
    os: Os,
    /// Asked for by the first path that depends on it.
    home: OnceCell<String>,
    /// Relative paths start here, or else from the home.
    cwd: Option<String>,
    guards: Arc<CompiledGuards>,
    /// Where what a copy cut short has left gets removed.
    work: TaskTracker,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Access {
    Read,
    Write,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    File,
    Folder,
    Link,
    Other,
}

#[derive(Debug, Clone, Copy)]
struct Meta {
    kind: Kind,
    size: u64,
    /// Seconds since 1970, as SFTP counts them.
    mtime: Option<u32>,
    mode: Option<u32>,
    owner: Option<(u32, u32)>,
}

/// What a copy did.
#[derive(Debug, Default)]
pub struct Copied {
    pub bytes: u64,
    pub files: u64,
    /// Already there, same size and same date.
    pub same: u64,
    /// What stayed behind, and why.
    pub left: Vec<String>,
    /// Where the result is.
    pub place: String,
    pub is_folder: bool,
}

impl Copied {
    /// `verb` is "sent" or "got".
    pub fn line(&self, verb: &str) -> String {
        let mut line = if self.is_folder {
            let files = if self.files == 1 { "file" } else { "files" };
            format!(
                "[{verb} {} {files}, {}, in {}",
                self.files,
                size(self.bytes),
                self.place
            )
        } else {
            format!("[{verb} {} to {}", size(self.bytes), self.place)
        };
        if self.same > 0 {
            line.push_str(&format!(", {} unchanged", self.same));
        }
        if !self.left.is_empty() {
            const SHOWN: usize = 10;
            line.push_str(&format!(
                "; left out {}",
                self.left[..self.left.len().min(SHOWN)].join(", ")
            ));
            if self.left.len() > SHOWN {
                line.push_str(&format!(" and {} more", self.left.len() - SHOWN));
            }
        }
        line.push(']');
        line
    }
}

/// A file brought into the answer itself.
pub enum Shown {
    Text(String),
    Image { data: Vec<u8>, mime: &'static str },
}

impl Remote {
    pub async fn open(
        client: &Client,
        loaded: &Loaded,
        target: &Target,
        cwd: Option<&str>,
    ) -> Result<Arc<Self>> {
        let name = target.name();
        let request = Request::Sftp {
            host: target.host.clone(),
            user: target.user.clone(),
        };
        let (ready, stream) = client.ask(&request).await?;
        let config = SftpConfig {
            max_write_packet_len: 256 * 1024,
            request_timeout_secs: 120,
            ..SftpConfig::default()
        };
        let sftp = SftpSession::new_with_config(stream, config).await;
        let sftp = sftp.map_err(|e| {
            let why = match (&e, &target.user) {
                (SftpError::Timeout, _) => "its SFTP server does not answer".to_string(),
                // The stream ended instead of starting.
                (_, Some(user)) => format!("no SFTP server starts there as '{user}'"),
                (_, None) => "no SFTP server starts there".to_string(),
            };
            Error::failed(format!(
                "{name}: {why}, so `put` and `get` cannot work. `cat > file` with `stdin` still \
                 writes a file, and `cat` reads one"
            ))
        })?;
        Ok(Arc::new(Self {
            name,
            host: target.host.clone(),
            sftp,
            os: ready.os,
            home: OnceCell::new(),
            cwd: cwd.map(str::to_string),
            guards: loaded.guards.for_host(&target.host),
            work: client.work.clone(),
        }))
    }

    /// The path as SFTP wants it: absolute, with slashes, `/C:/x` for a drive.
    async fn absolute(&self, path: &str) -> Result<String> {
        let path = self.slashed(path);
        match &self.cwd {
            Some(cwd) if !path.starts_with(['/', '~']) => {
                let cwd = self.in_home(&self.slashed(cwd)).await?;
                Ok(join(&cwd, &path))
            }
            _ => self.in_home(&path).await,
        }
    }

    fn slashed(&self, path: &str) -> String {
        let mut path = path.to_string();
        if self.os == Os::Windows {
            path = path.replace('\\', "/");
            if is_drive(&path) {
                path.insert(0, '/');
            }
        }
        path
    }

    async fn in_home(&self, path: &str) -> Result<String> {
        if path.starts_with('/') {
            return Ok(path.to_string());
        }
        let rest = match path.strip_prefix('~') {
            Some(rest) if rest.is_empty() || rest.starts_with('/') => rest.trim_start_matches('/'),
            Some(_) => {
                return Err(Error::usage(format!(
                    "{path}: only `~/` works in a path to copy, write the folder in full"
                )));
            }
            None => path,
        };
        let ask = || self.sftp.canonicalize(".");
        let home = self.home.get_or_try_init(ask).await;
        Ok(join(home.map_err(|e| self.trouble("~", &e))?, rest))
    }

    /// The path once every link on the way is followed, even when its end does
    /// not exist yet.
    async fn resolve(&self, path: &str) -> Result<String> {
        let mut missing: Vec<&str> = Vec::new();
        let mut at = trimmed(path);
        loop {
            match self.sftp.canonicalize(at).await {
                Ok(real) => {
                    return Ok(missing.iter().rev().fold(real, |at, name| join(&at, name)));
                }
                Err(SftpError::Status(_)) if !is_top(at) => {
                    let (parent, name) = split(at);
                    missing.push(name);
                    at = parent;
                }
                Err(e) => return Err(self.trouble(path, &e)),
            }
        }
    }

    fn trouble(&self, path: &str, e: &SftpError) -> Error {
        Error::failed(format!("{}:{}: {}", self.name, self.shown(path), plain(e)))
    }

    /// The path as people of that system write it.
    fn shown<'a>(&self, path: &'a str) -> &'a str {
        match path.strip_prefix('/') {
            Some(rest) if self.os == Os::Windows && is_drive(rest) => rest,
            _ => path,
        }
    }
}

fn plain(e: &SftpError) -> String {
    match e {
        SftpError::Status(s) => match s.status_code {
            StatusCode::NoSuchFile => "no such file or folder".into(),
            StatusCode::PermissionDenied => "permission denied".into(),
            StatusCode::Failure => REFUSED.into(),
            _ => s.error_message.to_string(),
        },
        SftpError::Timeout => "no answer".into(),
        e => e.to_string(),
    }
}

/// `C:` or `C:/x`.
fn is_drive(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b.len() == 2 || b[2] == b'/')
}

fn join(folder: &str, name: &str) -> String {
    let name = name.trim_start_matches("./");
    match name {
        "" | "." => folder.to_string(),
        _ if folder.ends_with('/') => format!("{folder}{name}"),
        _ => format!("{folder}/{name}"),
    }
}

/// Without the slashes at its end, except for a root: `/`, or `D:/`, since `D:`
/// alone is the folder where a program is on that drive.
fn trimmed(path: &str) -> &str {
    let short = path.trim_end_matches('/');
    let name = short.trim_start_matches('/');
    let is_root = name.is_empty() || name.len() == 2 && is_drive(name);
    if is_root && short.len() < path.len() {
        &path[..=short.len()]
    } else {
        short
    }
}

/// `/a/b` is `/a` and `b`.
fn split(path: &str) -> (&str, &str) {
    let path = path.trim_end_matches('/');
    match path.rfind('/') {
        Some(at) => (trimmed(&path[..=at]), &path[at + 1..]),
        None => ("", path),
    }
}

/// Nothing is above it.
fn is_top(path: &str) -> bool {
    matches!(path, "" | "/")
}

/// A real path of this machine as the rest of this file writes it. Windows
/// gives `\\?\C:\x`, where a slash is a letter like any other.
fn plain_path(real: &Path) -> String {
    let text = real.to_string_lossy();
    if !cfg!(windows) {
        return text.into_owned();
    }
    let text = match text.strip_prefix(r"\\?\UNC\") {
        Some(rest) => format!(r"\\{rest}"),
        None => text.strip_prefix(r"\\?\").unwrap_or(&text).to_string(),
    };
    text.replace('\\', "/")
}

/// Whether a real path is a folder or something in it.
fn is_within(path: &str, folder: &str) -> bool {
    let rest = path.strip_prefix(folder.trim_end_matches('/'));
    rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

impl Side {
    async fn absolute(&self, path: &str) -> Result<String> {
        match self {
            Side::Remote(remote) => remote.absolute(path).await,
            Side::Local(_) => {
                let mut full = PathBuf::from(shellexpand::tilde(path).into_owned());
                if full.is_relative() {
                    full = std::env::current_dir()?.join(full);
                }
                let mut full = full.to_string_lossy().into_owned();
                if cfg!(windows) {
                    full = full.replace('\\', "/");
                }
                Ok(full)
            }
        }
    }

    fn shown(&self, path: &str) -> String {
        match self {
            Side::Local(_) => path.to_string(),
            Side::Remote(remote) => remote.shown(path).to_string(),
        }
    }

    fn is_windows(&self) -> bool {
        match self {
            Side::Local(_) => cfg!(windows),
            Side::Remote(remote) => remote.os == Os::Windows,
        }
    }

    /// Whether both are one machine, as far as names tell.
    fn is_same_machine(&self, other: &Side) -> bool {
        match (self, other) {
            (Side::Local(_), Side::Local(_)) => true,
            (Side::Remote(a), Side::Remote(b)) => a.host == b.host,
            _ => false,
        }
    }

    /// Whether a name that the other side lists can be one here. A host that
    /// lies could otherwise have files written elsewhere.
    fn accepts(&self, name: &str) -> bool {
        const NOT_ON_WINDOWS: [char; 8] = ['\\', ':', '*', '?', '"', '<', '>', '|'];
        if matches!(name, "" | "." | "..") || name.contains('/') {
            return false;
        }
        // It also takes a dot or a space off the end of a name.
        !self.is_windows() || !(name.contains(NOT_ON_WINDOWS) || name.ends_with(['.', ' ']))
    }

    /// Follows links. `None` when there is nothing there.
    async fn stat(&self, path: &str) -> Result<Option<Meta>> {
        match self {
            Side::Local(_) => match tokio::fs::metadata(path).await {
                Ok(meta) => Ok(Some(local_meta(&meta))),
                Err(e) if absent(&e) => Ok(None),
                Err(e) => Err(local_trouble(path, &e)),
            },
            Side::Remote(remote) => match remote.sftp.metadata(path).await {
                Ok(attrs) => Ok(Some(remote_meta(&attrs))),
                Err(SftpError::Status(s)) if s.status_code == StatusCode::NoSuchFile => Ok(None),
                Err(e) => Err(remote.trouble(path, &e)),
            },
        }
    }

    /// What a folder holds, links not followed.
    async fn list(&self, path: &str) -> Result<Vec<(String, Meta)>> {
        match self {
            Side::Local(_) => {
                let owned = path.to_string();
                let read = tokio::task::spawn_blocking(move || {
                    let mut all = Vec::new();
                    for entry in std::fs::read_dir(owned)? {
                        let entry = entry?;
                        let name = entry.file_name().to_string_lossy().into_owned();
                        match entry.metadata() {
                            Ok(meta) => all.push((name, local_meta(&meta))),
                            // Gone since.
                            Err(e) if absent(&e) => {}
                            Err(e) => return Err(e),
                        }
                    }
                    Ok(all)
                });
                match read.await {
                    Ok(all) => all.map_err(|e| local_trouble(path, &e)),
                    Err(e) => Err(Error::failed(e.to_string())),
                }
            }
            Side::Remote(remote) => {
                let entries = remote.sftp.read_dir(path).await;
                let entries = entries.map_err(|e| remote.trouble(path, &e))?;
                Ok(entries
                    .map(|e| (e.file_name(), remote_meta(&e.metadata())))
                    .collect())
            }
        }
    }

    /// Creates a folder and those above it.
    async fn make_folder(&self, path: &str) -> Result<()> {
        match self {
            Side::Local(_) => tokio::fs::create_dir_all(path)
                .await
                .map_err(|e| local_trouble(path, &e)),
            Side::Remote(remote) => {
                // Most of the time the one above is there.
                if remote.sftp.create_dir(path).await.is_ok() {
                    return Ok(());
                }
                let mut missing = Vec::new();
                let mut at = trimmed(path);
                while !is_top(at) && self.stat(at).await?.is_none() {
                    missing.push(at);
                    at = split(at).0;
                }
                for folder in missing.into_iter().rev() {
                    if let Err(e) = remote.sftp.create_dir(folder).await
                        && self.stat(folder).await?.is_none()
                    {
                        return Err(remote.trouble(folder, &e));
                    }
                }
                Ok(())
            }
        }
    }

    /// What the guards say of a place, for `path` as it is: they do not see
    /// where a link leads.
    fn judge(&self, path: &str, access: Access) -> Result<()> {
        match (self, access) {
            (Side::Local(guards), Access::Read) => guards.check_local_read(Path::new(path)),
            (Side::Local(guards), Access::Write) => guards.check_local_write(Path::new(path)),
            (Side::Remote(remote), Access::Read) => remote.guards.check_sftp_read(path),
            (Side::Remote(remote), Access::Write) => remote.guards.check_sftp_write(path),
        }
    }

    /// The place that `path` really is, links followed, if the guards let it
    /// be read or written. All that is opened is opened by that name.
    async fn reach(&self, path: &str, access: Access) -> Result<String> {
        let named = |e: Error| Error::new(e.kind, format!("{}: {}", self.shown(path), e.text));
        let real = match self {
            Side::Local(_) => plain_path(&resolve_local_path(path)),
            Side::Remote(remote) => {
                self.judge(path, access).map_err(named)?;
                remote.resolve(path).await?
            }
        };
        self.judge(&real, access).map_err(named)?;
        Ok(real)
    }

    async fn reader(&self, path: &str, size: u64) -> Result<Reader> {
        let source = match self {
            Side::Local(_) => {
                let file = tokio::fs::File::open(path).await;
                let mut file = file.map_err(|e| local_trouble(path, &e))?;
                file.set_max_buf_size(CHUNK);
                Source::Local(file)
            }
            Side::Remote(remote) => {
                let file = remote.sftp.open(path).await;
                Source::Remote(Box::new(file.map_err(|e| remote.trouble(path, &e))?))
            }
        };
        Ok(Reader {
            source,
            size: (size > 0).then_some(size),
            done: 0,
            grown: false,
            whole: false,
        })
    }

    /// Creates a file, and the folder it goes to when there is none. It is
    /// never more open than `mode`, even while it is being written.
    async fn writer(&self, path: &str, mode: Option<u32>) -> Result<Writer> {
        let folder = split(path).0;
        match self.create(path, mode).await {
            Err(_) if matches!(self.stat(folder).await, Ok(None)) => {
                self.make_folder(folder).await?;
                self.create(path, mode).await
            }
            created => created,
        }
    }

    async fn create(&self, path: &str, mode: Option<u32>) -> Result<Writer> {
        let mode = mode.map(|mode| mode & 0o777);
        match self {
            Side::Local(_) => {
                let mut options = tokio::fs::OpenOptions::new();
                options.write(true).create_new(true);
                #[cfg(unix)]
                options.mode(mode.unwrap_or(0o666));
                let file = options.open(path).await;
                let mut file = file.map_err(|e| local_trouble(path, &e))?;
                file.set_max_buf_size(CHUNK);
                Ok(Writer::Local(file))
            }
            Side::Remote(remote) => {
                let flags = OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE;
                let attrs = FileAttributes {
                    permissions: mode,
                    ..FileAttributes::empty()
                };
                let sftp = &remote.sftp;
                let file = sftp.open_with_flags_and_attributes(path, flags, attrs);
                let file = file.await.map_err(|e| remote.trouble(path, &e))?;
                Ok(Writer::Remote(Box::new(file)))
            }
        }
    }

    /// Puts a finished file in its place, over the one that is there.
    async fn rename(&self, from: &str, to: &str) -> Result<()> {
        match self {
            Side::Local(_) => tokio::fs::rename(from, to)
                .await
                .map_err(|e| local_trouble(to, &e)),
            Side::Remote(remote) => {
                let sftp = &remote.sftp;
                let trouble = |e: SftpError| remote.trouble(to, &e);
                if sftp.posix_rename(from, to).await.map_err(trouble)? {
                    return Ok(());
                }
                let Err(refused) = sftp.rename(from, to).await else {
                    return Ok(());
                };
                // The plain rename of SFTP does not replace a file. That one
                // steps aside, and comes back if this fails too.
                let aside = partial_name(to);
                if sftp.rename(to, &aside).await.is_err() {
                    return Err(trouble(refused));
                }
                if let Err(e) = sftp.rename(from, to).await {
                    let _ = sftp.rename(&aside, to).await;
                    return Err(trouble(e));
                }
                let _ = sftp.remove_file(&aside).await;
                Ok(())
            }
        }
    }

    /// Not every disk keeps modes: that is no error.
    async fn set_mode(&self, path: &str, mode: u32) {
        match self {
            #[cfg(unix)]
            Side::Local(_) => {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::Permissions::from_mode(mode);
                let _ = tokio::fs::set_permissions(path, mode).await;
            }
            #[cfg(not(unix))]
            Side::Local(_) => {}
            Side::Remote(remote) => {
                let attrs = FileAttributes {
                    permissions: Some(mode),
                    ..FileAttributes::empty()
                };
                let _ = remote.sftp.set_metadata(path, attrs).await;
            }
        }
    }

    fn has_modes(&self) -> bool {
        match self {
            Side::Local(_) => cfg!(unix),
            Side::Remote(remote) => remote.os == Os::Posix,
        }
    }
}

struct Reader {
    source: Source,
    /// Where it ends, as far as is known. Files of /proc do not say.
    size: Option<u64>,
    done: u64,
    /// It was longer than announced, and `size` was asked again.
    grown: bool,
    whole: bool,
}

enum Source {
    Local(tokio::fs::File),
    Remote(Box<sftp_fs::File>),
}

impl Source {
    async fn size(&self) -> std::io::Result<Option<u64>> {
        Ok(match self {
            Source::Local(file) => Some(file.metadata().await?.len()),
            Source::Remote(file) => file.metadata().await?.size,
        })
    }
}

impl Reader {
    /// Adds the next piece to `buf`, or nothing at the end. A host is not
    /// asked for the end when it is known without: that costs a round trip.
    async fn read(&mut self, buf: &mut BytesMut) -> std::io::Result<usize> {
        if self.whole {
            return Ok(0);
        }
        buf.reserve(CHUNK);
        let read = match &mut self.source {
            Source::Local(file) => file.read_buf(buf).await?,
            Source::Remote(file) => file.read_buf(buf).await?,
        };
        self.done += read as u64;
        if !self.grown && self.size.is_some_and(|size| size < self.done) {
            // Up to where it is now, or a log that is written faster than it
            // is read would never end.
            let size = self.source.size().await?;
            self.size = size.filter(|size| *size >= self.done);
            self.grown = true;
        }
        let is_there = self.size.is_some_and(|size| size <= self.done);
        self.whole = is_there && (self.grown || is_last(read));
        Ok(read)
    }

    /// It ended before the size that was announced.
    fn is_short(&self) -> bool {
        self.size.is_some_and(|size| self.done < size)
    }

    /// Goes on with the last `count` bytes. Gives how many it left out.
    async fn jump(&mut self, count: u64) -> std::io::Result<u64> {
        let to = self.size.unwrap_or(0).saturating_sub(count);
        if to <= self.done {
            return Ok(0);
        }
        match &mut self.source {
            Source::Local(file) => file.seek(SeekFrom::Start(to)).await?,
            Source::Remote(file) => file.seek(SeekFrom::Start(to)).await?,
        };
        Ok(to - std::mem::replace(&mut self.done, to))
    }
}

/// Whether nothing can follow a piece of this length. A host gives 32 KB or
/// more of a longer file, and at most a round number or what fits a packet.
fn is_last(piece: usize) -> bool {
    piece < 32 * 1024 || !piece.is_multiple_of(1024) && piece < 255 * 1024
}

enum Writer {
    Local(tokio::fs::File),
    Remote(Box<sftp_fs::File>),
}

impl Writer {
    async fn write(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        match self {
            Writer::Local(file) => file.write_all(bytes).await,
            Writer::Remote(file) => file.write_all(bytes).await,
        }
    }

    /// The other side has all of it once this returns. Not every disk keeps
    /// modes and dates, and only root gives a file away: that is no error.
    async fn finish(
        self,
        mode: Option<u32>,
        mtime: Option<u32>,
        owner: Option<(u32, u32)>,
    ) -> std::io::Result<()> {
        match self {
            Writer::Local(mut file) => {
                file.flush().await?;
                let file = file.into_std().await;
                let set = move || {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::{PermissionsExt, fchown};
                        if let Some((uid, gid)) = owner {
                            let _ = fchown(&file, Some(uid), Some(gid));
                        }
                        if let Some(mode) = mode {
                            let _ = file.set_permissions(PermissionsExt::from_mode(mode));
                        }
                    }
                    let _ = (mode, owner);
                    if let Some(t) = mtime {
                        let date = SystemTime::UNIX_EPOCH + Duration::from_secs(u64::from(t));
                        let _ = file.set_modified(date);
                    }
                };
                tokio::task::spawn_blocking(set)
                    .await
                    .map_err(std::io::Error::other)
            }
            Writer::Remote(file) => {
                let owned = owner.map(|(uid, gid)| FileAttributes {
                    uid: Some(uid),
                    gid: Some(gid),
                    ..FileAttributes::empty()
                });
                // After the owner: a change of owner takes bits off the mode.
                let rest = (mode.is_some() || mtime.is_some()).then(|| FileAttributes {
                    permissions: mode,
                    atime: mtime,
                    mtime,
                    ..FileAttributes::empty()
                });
                // They leave in this order, right behind the content.
                let all = [owned, rest].into_iter().flatten();
                join_all(all.map(|attrs| file.set_metadata(attrs))).await;
                // Fails if a piece of the content did.
                file.close().await
            }
        }
    }
}

fn absent(e: &std::io::Error) -> bool {
    matches!(
        e.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
    )
}

fn local_trouble(path: &str, e: &std::io::Error) -> Error {
    if absent(e) {
        return Error::failed(format!("{path}: no such file or folder"));
    }
    Error::failed(format!("{path}: {e}"))
}

fn local_meta(meta: &std::fs::Metadata) -> Meta {
    let kind = meta.file_type();
    #[cfg(unix)]
    let (mode, owner) = {
        use std::os::unix::fs::MetadataExt;
        (Some(meta.mode() & 0o7777), Some((meta.uid(), meta.gid())))
    };
    #[cfg(not(unix))]
    let (mode, owner) = (None, None);
    Meta {
        kind: if kind.is_file() {
            Kind::File
        } else if kind.is_dir() {
            Kind::Folder
        } else if kind.is_symlink() {
            Kind::Link
        } else {
            Kind::Other
        },
        size: meta.len(),
        mtime: meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
            .and_then(|d| u32::try_from(d.as_secs()).ok()),
        mode,
        owner,
    }
}

fn remote_meta(attrs: &FileAttributes) -> Meta {
    let kind = attrs.file_type();
    Meta {
        kind: if kind.is_file() {
            Kind::File
        } else if kind.is_dir() {
            Kind::Folder
        } else if kind.is_symlink() {
            Kind::Link
        } else {
            Kind::Other
        },
        size: attrs.size.unwrap_or(0),
        mtime: attrs.mtime,
        mode: attrs.permissions.map(|p| p & 0o7777),
        owner: attrs.uid.zip(attrs.gid),
    }
}

/// A file under its temporary name. Removed if the copy does not finish,
/// whatever the reason, a caller who left included.
struct Partial<'a> {
    side: &'a Side,
    path: String,
    done: bool,
}

impl Drop for Partial<'_> {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        match self.side {
            Side::Local(_) => drop(std::fs::remove_file(&self.path)),
            Side::Remote(remote) => {
                let (there, path) = (Arc::clone(remote), std::mem::take(&mut self.path));
                if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                    let removal = async move { drop(there.sftp.remove_file(path).await) };
                    remote.work.spawn_on(removal, &runtime);
                }
            }
        }
    }
}

/// A file or a folder to copy, and what stands in its place now. Both paths
/// are the real ones: a link keeps pointing where it did, and the file behind
/// it changes.
struct Item {
    from: String,
    to: String,
    meta: Meta,
    old: Option<Meta>,
    /// Set to the date of the source, so that it is known as the same next
    /// time. A file sent alone keeps the present date: what builds from it
    /// has to see that it changed.
    dated: bool,
}

impl Item {
    fn is_folder(&self) -> bool {
        self.meta.kind == Kind::Folder
    }

    /// Already there, as far as its size and its date tell.
    fn is_same(&self) -> bool {
        self.old.is_some_and(|old| {
            old.kind == Kind::File
                && old.size == self.meta.size
                && old.mtime.is_some()
                && old.mtime == self.meta.mtime
        })
    }

    /// What keeps it from taking the place of what is there.
    fn in_the_way(&self) -> Option<&'static str> {
        match (self.is_folder(), self.old?.kind == Kind::Folder) {
            (false, true) => Some("a folder is there"),
            (true, false) => Some("a file is there"),
            _ => None,
        }
    }

    /// Follows the links of both sides. Gives the reason if it has to stay
    /// behind.
    async fn settle(&mut self, from: &Side, to: &Side) -> Result<Option<&'static str>> {
        const PROTECTED: Option<&str> = Some("protected");
        if self.meta.kind == Kind::Link {
            let (meta, real) =
                tokio::join!(from.stat(&self.from), from.reach(&self.from, Access::Read));
            self.meta = match meta? {
                None => return Ok(Some("broken link")),
                Some(meta) if meta.kind == Kind::Folder => return Ok(Some("link to a folder")),
                Some(meta) => meta,
            };
            self.from = match real {
                Err(e) if e.kind == ErrorKind::Blocked => return Ok(PROTECTED),
                real => real?,
            };
        }
        if self.old.is_some_and(|old| old.kind == Kind::Link) {
            self.to = match to.reach(&self.to, Access::Write).await {
                Err(e) if e.kind == ErrorKind::Blocked => return Ok(PROTECTED),
                real => real?,
            };
            self.old = to.stat(&self.to).await?;
        }
        Ok(match self.meta.kind {
            Kind::Folder => self.in_the_way(),
            Kind::File => {
                let judged = from.judge(&self.from, Access::Read);
                match judged.and_then(|()| to.judge(&self.to, Access::Write)) {
                    Ok(()) => self.in_the_way(),
                    Err(_) => PROTECTED,
                }
            }
            Kind::Link | Kind::Other => Some("not a file"),
        })
    }
}

struct Copy<'a> {
    from: &'a Side,
    to: &'a Side,
    status: &'a Status,
    bytes: AtomicU64,
    total: u64,
}

/// Copies a file, a folder, or all that a pattern like `/var/log/*.gz` names.
pub async fn copy(
    from: &Side,
    source: &str,
    to: &Side,
    dest: &str,
    status: &Status,
) -> Result<Copied> {
    let content_only = source.ends_with(['/', '\\']);
    let into = dest.is_empty() || dest == "." || dest.ends_with(['/', '\\']);
    let (source, dest) = (from.absolute(source).await?, to.absolute(dest).await?);
    let (source, dest) = (trimmed(&source), trimmed(&dest));
    status.set("looking at the files");
    let (parent, name) = split(source);
    // Where the copy goes, unless it is a file for a folder that exists. All
    // the questions about it travel together.
    let likely = if into && !content_only {
        join(dest, name)
    } else {
        dest.to_string()
    };
    let (meta, real, mut old, mut place) = tokio::join!(
        from.stat(source),
        from.reach(source, Access::Read),
        to.stat(&likely),
        to.reach(&likely, Access::Write)
    );
    let is_pattern = name.contains(['*', '?']);
    let meta = match meta {
        // Windows calls such a name wrong, not missing.
        Err(_) if is_pattern => None,
        found => found?,
    };
    let Some(meta) = meta else {
        if is_pattern {
            return copy_matching(from, parent, name, to, dest, status).await;
        }
        return Err(not_found(from, source).await);
    };
    let real = real?;
    let folder_there = matches!(&old, Ok(Some(m)) if m.kind == Kind::Folder);
    let target = match meta.kind {
        Kind::File if into || folder_there => join(dest, name),
        Kind::File => dest.to_string(),
        Kind::Folder if into && !content_only => join(dest, name),
        Kind::Folder => dest.to_string(),
        _ => {
            return Err(Error::usage(format!(
                "{}: neither a file nor a folder",
                from.shown(source)
            )));
        }
    };
    if target != dest && !to.accepts(name) {
        return Err(Error::usage(format!(
            "{}: '{name}' is {NO_NAME}, write the one to give it",
            from.shown(source)
        )));
    }
    if target != likely {
        (old, place) = tokio::join!(to.stat(&target), to.reach(&target, Access::Write));
    }
    let item = Item {
        from: real,
        to: place?,
        meta,
        old: old?,
        dated: false,
    };
    if let Some(there) = item.in_the_way() {
        return Err(Error::usage(format!("{}: {there}", to.shown(&target))));
    }
    let mut done = if item.is_folder() {
        copy_folder(from, to, item, None, status).await?
    } else {
        let copy = Copy {
            from,
            to,
            status,
            bytes: AtomicU64::new(0),
            total: meta.size,
        };
        copy.file(&item).await?;
        Copied {
            bytes: copy.bytes.into_inner(),
            files: 1,
            ..Copied::default()
        }
    };
    done.place = to.shown(&target);
    Ok(done)
}

/// Copies what a pattern names in a folder, as if it held nothing else.
async fn copy_matching(
    from: &Side,
    folder: &str,
    pattern: &str,
    to: &Side,
    dest: &str,
    status: &Status,
) -> Result<Copied> {
    let (meta, real, old, place) = tokio::join!(
        from.stat(folder),
        from.reach(folder, Access::Read),
        to.stat(dest),
        to.reach(dest, Access::Write)
    );
    let Some(meta) = meta? else {
        return Err(not_found(from, &join(folder, pattern)).await);
    };
    let top = Item {
        from: real?,
        to: place?,
        // It is not copied itself, and neither is its mode.
        meta: Meta { mode: None, ..meta },
        old: old?,
        dated: false,
    };
    if let Some(there) = top.in_the_way() {
        return Err(Error::usage(format!("{}: {there}", to.shown(dest))));
    }
    let mut done = copy_folder(from, to, top, Some(pattern), status).await?;
    done.place = to.shown(dest);
    Ok(done)
}

/// What a pattern names in a folder, at least one entry.
async fn matching(side: &Side, folder: &str, pattern: &str) -> Result<Vec<(String, Meta)>> {
    let mut found = side.list(folder).await?;
    found.retain(|(name, _)| matches(pattern, name));
    if found.is_empty() {
        return Err(not_found(side, &join(folder, pattern)).await);
    }
    found.sort_by(|(a, _), (b, _)| a.cmp(b));
    Ok(found)
}

/// `*` and `?`, as in a shell: a name that starts with a dot has to be asked
/// for.
fn matches(pattern: &str, name: &str) -> bool {
    (pattern.starts_with('.') || !name.starts_with('.')) && glob_match(pattern, name)
}

/// Says what is there instead: it spares the caller a look around.
async fn not_found(side: &Side, path: &str) -> Error {
    const SHOWN: usize = 20;
    let mut folder = split(path).0;
    let entries = loop {
        match side.list(folder).await {
            Ok(entries) => break entries,
            Err(_) if is_top(folder) => break Vec::new(),
            Err(_) => folder = split(folder).0,
        }
    };
    let mut names: Vec<_> = entries
        .into_iter()
        .map(|(name, meta)| match meta.kind {
            Kind::Folder => name + "/",
            _ => name,
        })
        .collect();
    let wanted = path[folder.len()..].trim_start_matches('/');
    let wanted = wanted.split('/').next().unwrap_or("");
    closest_first(&mut names, wanted);
    let more = names.len().saturating_sub(SHOWN);
    names.truncate(SHOWN);
    let mut text = format!("{}: no such file or folder", side.shown(path));
    if !names.is_empty() {
        text.push_str(&format!(
            ". {} has: {}",
            side.shown(folder),
            names.join(", ")
        ));
        if more > 0 {
            text.push_str(&format!(" and {more} more"));
        }
    }
    Error::failed(text)
}

/// Names that start like the one that was meant, then the others.
fn closest_first(names: &mut [String], wanted: &str) {
    let shared = |name: &str| {
        let pairs = name.chars().zip(wanted.chars());
        pairs.take_while(|(a, b)| a.eq_ignore_ascii_case(b)).count()
    };
    names.sort_by(|a, b| shared(b).cmp(&shared(a)).then_with(|| a.cmp(b)));
}

/// Copies a folder, or what `pattern` names in it.
async fn copy_folder(
    from: &Side,
    to: &Side,
    top: Item,
    pattern: Option<&str>,
    status: &Status,
) -> Result<Copied> {
    let place = top.to.clone();
    let holds_it = |folder: &Item| from.is_same_machine(to) && is_within(&place, &folder.from);
    if pattern.is_none() && holds_it(&top) {
        return Err(Error::usage(format!(
            "{}: inside the folder to copy",
            to.shown(&top.to)
        )));
    }
    let source = from.shown(&top.from);
    let mut done = Copied {
        is_folder: true,
        ..Copied::default()
    };
    let mut files = Vec::new();
    // The folders to create, level by level, once all is read. Under another
    // name of the same machine the copy can still go inside its source: it
    // would never see the end of it.
    let mut missing = Vec::new();
    let (mut folders, mut walked) = (vec![(String::new(), top)], 0);
    // One level at a time, so that the listings of a level travel together.
    while !folders.is_empty() {
        let level = std::mem::take(&mut folders).into_iter();
        let mut level = stream::iter(level.map(|(path, folder)| async move {
            let pattern = pattern.filter(|_| path.is_empty());
            let found = content(from, to, &path, &folder, pattern).await?;
            Ok::<_, Error>((folder, found))
        }))
        .buffered(AT_ONCE);
        let mut new = Vec::new();
        while let Some((folder, found)) = level.try_next().await? {
            for (path, item) in found {
                match item {
                    Err(why) => done.left.push(format!("{path} ({why})")),
                    // Only a pattern can name such a folder.
                    Ok(item) if item.is_folder() && holds_it(&item) => {
                        done.left.push(format!("{path} (the copy goes there)"));
                    }
                    Ok(item) if item.is_folder() => folders.push((path, item)),
                    Ok(item) if item.is_same() => done.same += 1,
                    Ok(item) => files.push(item),
                }
            }
            if folder.old.is_none() {
                new.push(folder);
            }
            walked += 1;
            if files.len() + folders.len() + walked > MAX_FILES {
                return Err(Error::usage(format!(
                    "more than {MAX_FILES} files in {source}: pack them with tar first"
                )));
            }
        }
        missing.push(new);
    }
    let copy = Copy {
        from,
        to,
        status,
        bytes: AtomicU64::new(0),
        total: files.iter().map(|file| file.meta.size).sum(),
    };
    for level in &missing {
        stream::iter(0..level.len())
            .map(|i| copy.folder(&level[i]))
            .buffer_unordered(AT_ONCE)
            .try_collect::<()>()
            .await?;
    }
    stream::iter(0..files.len())
        .map(|i| copy.file(&files[i]))
        .buffer_unordered(AT_ONCE)
        .try_collect::<()>()
        .await?;
    done.files = files.len() as u64;
    done.bytes = copy.bytes.into_inner();
    Ok(done)
}

/// What a folder holds: the names from the top of the copy, with what to copy
/// or the reason why it stays behind.
async fn content(
    from: &Side,
    to: &Side,
    path: &str,
    folder: &Item,
    pattern: Option<&str>,
) -> Result<Vec<(String, Result<Item, &'static str>)>> {
    let here = async {
        match pattern {
            Some(pattern) => matching(from, &folder.from, pattern).await,
            None => from.list(&folder.from).await,
        }
    };
    let there = async {
        match folder.old {
            Some(_) => to.list(&folder.to).await,
            None => Ok(Vec::new()),
        }
    };
    let (new, old) = tokio::try_join!(here, there)?;
    let old: HashMap<_, _> = old.into_iter().collect();
    let found = new.into_iter().map(|(name, meta)| {
        let mut item = Item {
            from: join(&folder.from, &name),
            to: join(&folder.to, &name),
            meta,
            old: old.get(&name).copied(),
            dated: true,
        };
        async move {
            let left = match to.accepts(&name) {
                true => item.settle(from, to).await?,
                false => Some(NO_NAME),
            };
            let path = match path {
                "" => name,
                path => format!("{path}/{name}"),
            };
            Ok((path, left.map_or(Ok(item), Err)))
        }
    });
    stream::iter(found).buffered(AT_ONCE).try_collect().await
}

impl Copy<'_> {
    async fn folder(&self, item: &Item) -> Result<()> {
        self.to.make_folder(&item.to).await?;
        if self.from.has_modes() && self.to.has_modes() {
            // There are files to write in it.
            let mode = item.meta.mode.map(|mode| mode & 0o777 | 0o700);
            if let Some(mode) = mode.filter(|mode| *mode != 0o755) {
                self.to.set_mode(&item.to, mode).await;
            }
        }
        Ok(())
    }

    async fn file(&self, item: &Item) -> Result<()> {
        let mut reader = self.from.reader(&item.from, item.meta.size).await?;
        let mut buf = BytesMut::new();
        let read = |e| self.failed(self.from, &item.from, &e);
        let mut len = reader.read(&mut buf).await.map_err(read)?;
        let mut partial = Partial {
            side: self.to,
            path: partial_name(&item.to),
            done: false,
        };
        let mode = self.mode(item, &buf);
        let mut writer = self.to.writer(&partial.path, mode).await?;
        let write = |e| self.failed(self.to, &item.to, &e);
        while len > 0 {
            writer.write(&buf).await.map_err(write)?;
            let sent = self.bytes.fetch_add(len as u64, Ordering::Relaxed) + len as u64;
            let total = self.total.max(sent);
            self.status
                .set(format!("copied {} of {}", size(sent), size(total)));
            buf.clear();
            len = reader.read(&mut buf).await.map_err(read)?;
        }
        // The files of /sys announce more than they hold, and that is all.
        if reader.is_short() {
            let now = self.from.stat(&item.from).await?;
            if now.is_none_or(|now| now.size != item.meta.size) {
                let e = std::io::Error::other("it changed while it was copied, try again");
                return Err(self.failed(self.from, &item.from, &e));
            }
        }
        let mtime = item.meta.mtime.filter(|_| item.dated);
        let owner = item.old.and_then(|old| old.owner);
        writer.finish(mode, mtime, owner).await.map_err(write)?;
        self.to.rename(&partial.path, &item.to).await?;
        partial.done = true;
        Ok(())
    }

    fn failed(&self, side: &Side, path: &str, e: &std::io::Error) -> Error {
        match side {
            Side::Local(_) => local_trouble(path, e),
            Side::Remote(remote) => {
                let why = match e.to_string() {
                    why if why == "Failure" => REFUSED.to_string(),
                    why => why,
                };
                Error::failed(format!("{}:{}: {why}", remote.name, remote.shown(path)))
            }
        }
    }

    /// A file keeps the mode it has. A new one takes the mode of its source,
    /// and when the source has none its first bytes tell if it is a program.
    fn mode(&self, item: &Item, start: &[u8]) -> Option<u32> {
        if !self.to.has_modes() {
            return None;
        }
        let runs = start.starts_with(b"#!") || start.starts_with(b"\x7fELF");
        let guess = if runs { 0o755 } else { 0o644 };
        let old = item.old.and_then(|old| old.mode);
        let new = item.meta.mode.map(|mode| mode & 0o777);
        let new = new.filter(|_| self.from.has_modes());
        Some(old.or(new).unwrap_or(guess))
    }
}

/// Beside the file, so that the final rename stays on one disk.
fn partial_name(path: &str) -> String {
    let mut random = [0u8; 4];
    let _ = getrandom::fill(&mut random);
    let at = path.rfind(['/', '\\']).map_or(0, |i| i + 1);
    let (folder, name) = path.split_at(at);
    // Room for the suffix within the 255 bytes of a name.
    let name: String = name.chars().take(60).collect();
    format!("{folder}.{name}.{:08x}.partial", u32::from_le_bytes(random))
}

/// The files to show for a path, which can be a pattern, and how many more it
/// names.
pub async fn to_show(remote: &Arc<Remote>, path: &str) -> Result<(Vec<String>, usize)> {
    const SHOWN: usize = 10;
    let side = Side::Remote(Arc::clone(remote));
    let whole = side.absolute(path).await?;
    let (folder, name) = split(&whole);
    if !name.contains(['*', '?']) || matches!(side.stat(&whole).await, Ok(Some(_))) {
        return Ok((vec![path.to_string()], 0));
    }
    let mut found = matching(&side, folder, name).await?;
    if found.iter().any(|(_, meta)| meta.kind != Kind::Folder) {
        found.retain(|(_, meta)| meta.kind != Kind::Folder);
    }
    let more = found.len().saturating_sub(SHOWN);
    found.truncate(SHOWN);
    let files = found.iter().map(|(name, _)| join(folder, name)).collect();
    Ok((files, more))
}

/// Brings a remote file into the answer: a text, cut in its middle when it is
/// long, or an image. `images` is the size of those that are there already.
pub async fn show(remote: &Arc<Remote>, path: &str, limit: usize, images: u64) -> Result<Shown> {
    let side = Side::Remote(Arc::clone(remote));
    let path = side.absolute(path).await?;
    let (meta, real) = tokio::join!(side.stat(&path), side.reach(&path, Access::Read));
    let Some(meta) = meta? else {
        return Err(not_found(&side, &path).await);
    };
    let real = real?;
    let shown = side.shown(&path);
    if meta.kind != Kind::File {
        return Err(Error::usage(format!(
            "{shown}: not a file, `ls` lists a folder"
        )));
    }
    let failed = |e: std::io::Error| Error::failed(format!("{shown}: {e}"));
    let mut reader = side.reader(&real, meta.size).await?;
    let mut buf = BytesMut::new();
    while buf.len() < 16 && reader.read(&mut buf).await.map_err(failed)? > 0 {}
    if let Some(mime) = image(&buf) {
        if meta.size > MAX_IMAGE.min(MAX_IMAGES.saturating_sub(images)) {
            return Err(Error::usage(format!(
                "{shown}: this image is too big to be shown ({}), copy it to a local path",
                size(meta.size)
            )));
        }
        while reader.read(&mut buf).await.map_err(failed)? > 0 {}
        return Ok(Shown::Image {
            data: buf.to_vec(),
            mime,
        });
    }
    if buf[..buf.len().min(8192)].contains(&0) {
        return Err(Error::usage(format!(
            "{shown}: a binary file ({}), copy it to a local path",
            size(meta.size)
        )));
    }
    let mut kept = Kept::new(limit);
    loop {
        kept.push(&buf);
        buf.clear();
        // What would be cut out of a long text is not read.
        if reader.done >= limit as u64 {
            match reader.jump(limit as u64).await.map_err(failed)? {
                0 => {}
                left_out => kept.skip(left_out),
            }
        }
        if reader.read(&mut buf).await.map_err(failed)? == 0 {
            break;
        }
    }
    let text = kept.text(|from, length| {
        let how = match remote.os {
            Os::Posix => format!(
                "`tail -c +{} {} | head -c {limit}` shows them",
                from + 1,
                quote(&shown)
            ),
            Os::Windows => "copy it to a local path to read them".to_string(),
        };
        format!("[... {} cut: {how} ...]", size(length))
    });
    Ok(Shown::Text(text))
}

fn image(start: &[u8]) -> Option<&'static str> {
    match start {
        [0x89, b'P', b'N', b'G', ..] => Some("image/png"),
        [0xff, 0xd8, 0xff, ..] => Some("image/jpeg"),
        [b'G', b'I', b'F', b'8', ..] => Some("image/gif"),
        [
            b'R',
            b'I',
            b'F',
            b'F',
            _,
            _,
            _,
            _,
            b'W',
            b'E',
            b'B',
            b'P',
            ..,
        ] => Some("image/webp"),
        _ => None,
    }
}

/// Cuts `host:/path` in two. `C:/x` and `./a:b` are paths of this machine.
pub fn split_host(path: &str) -> Option<(&str, &str)> {
    let (host, rest) = path.split_once(':')?;
    (host.len() > 1 && !host.contains(['/', '\\'])).then_some((host, rest))
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use russh_sftp::protocol::{Attrs, Data, File, Handle, Name, Packet, SftpHandle, Version};
    use russh_sftp::protocol::{Status as Outcome, StatusCode as Code};
    use russh_sftp::server;

    use super::*;
    use crate::config::Guards;

    fn guards() -> Arc<CompiledGuards> {
        Arc::new(CompiledGuards::compile(&Guards::default()).unwrap())
    }

    fn local() -> Side {
        Side::Local(guards())
    }

    /// Those of the host below.
    const FOLDERS: [&str; 2] = ["/box", "/D:/"];

    /// A host with its files in memory, which writes down what it is asked.
    #[derive(Clone, Default)]
    struct Fake(Arc<Mutex<Disk>>);

    #[derive(Default)]
    struct Disk {
        files: HashMap<String, Vec<u8>>,
        asked: Vec<&'static str>,
        /// The mode that the last new file started with.
        mode: Option<u32>,
        full: bool,
        /// Its rename does not replace a file.
        old: bool,
        /// No file with this content gets another name.
        stuck: Option<&'static str>,
        /// What a folder says it holds.
        names: Vec<&'static str>,
        /// The sizes it gives, the last one first, instead of the real ones.
        sizes: Vec<u64>,
        /// How much longer a file is each time it is read.
        grows: usize,
    }

    impl Fake {
        fn with(path: &str, content: &str) -> Self {
            let fake = Self::default();
            let mut disk = fake.0.lock().unwrap();
            disk.files.insert(path.into(), content.into());
            drop(disk);
            fake
        }

        async fn remote(&self, os: Os, cwd: Option<&str>) -> Arc<Remote> {
            let (near, far) = tokio::io::duplex(1 << 20);
            server::run(far, self.clone()).await;
            Arc::new(Remote {
                name: "web".into(),
                host: "web".into(),
                sftp: SftpSession::new(near).await.unwrap(),
                os,
                home: OnceCell::new(),
                cwd: cwd.map(str::to_string),
                guards: guards(),
                work: TaskTracker::new(),
            })
        }

        fn note<T>(&self, request: &'static str, act: impl FnOnce(&mut Disk) -> T) -> T {
            let mut disk = self.0.lock().unwrap();
            disk.asked.push(request);
            act(&mut disk)
        }

        fn set(&self, change: impl FnOnce(&mut Disk)) {
            change(&mut self.0.lock().unwrap());
        }

        /// The files once `count` are left: some go after the answer.
        async fn files(&self, count: usize) -> HashMap<String, Vec<u8>> {
            for _ in 0..100 {
                if self.0.lock().unwrap().files.len() == count {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            self.0.lock().unwrap().files.clone()
        }

        /// What was asked since the last look.
        fn asked(&self) -> Vec<&'static str> {
            std::mem::take(&mut self.0.lock().unwrap().asked)
        }
    }

    fn fine(id: u32) -> Result<Outcome, Code> {
        Ok(Outcome {
            id,
            status_code: Code::Ok,
            error_message: String::new(),
            language_tag: String::new(),
        })
    }

    fn path_of(handle: &SftpHandle) -> String {
        String::from_utf8_lossy(handle.as_bytes()).into_owned()
    }

    impl server::Handler for Fake {
        type Error = Code;

        fn unimplemented(&self) -> Code {
            Code::OpUnsupported
        }

        async fn init(&mut self, _: u32, _: HashMap<String, String>) -> Result<Version, Code> {
            let mut version = Version::new();
            if !self.0.lock().unwrap().old {
                let rename = "posix-rename@openssh.com".to_string();
                version.extensions.insert(rename, "1".into());
            }
            Ok(version)
        }

        async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Code> {
            self.note("realpath", |_| ());
            let real = if path == "." { "/home/bob" } else { &path };
            let files = vec![File::dummy(real)];
            Ok(Name { id, files })
        }

        async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Code> {
            let size = self.note("stat", |disk| {
                let size = disk.files.get(&path)?.len() as u64;
                Some(disk.sizes.pop().unwrap_or(size))
            });
            let (size, mode) = match size {
                None if FOLDERS.contains(&path.as_str()) => (0, 0o040_755),
                size => (size.ok_or(Code::NoSuchFile)?, 0o100_640),
            };
            let attrs = FileAttributes {
                size: Some(size),
                permissions: Some(mode),
                ..FileAttributes::empty()
            };
            Ok(Attrs { id, attrs })
        }

        async fn fstat(&mut self, id: u32, handle: SftpHandle) -> Result<Attrs, Code> {
            let size = self.note("fstat", |disk| disk.files[&path_of(&handle)].len());
            let attrs = FileAttributes {
                size: Some(size as u64),
                ..FileAttributes::empty()
            };
            Ok(Attrs { id, attrs })
        }

        async fn opendir(&mut self, id: u32, path: String) -> Result<Handle, Code> {
            assert!(FOLDERS.contains(&path.as_str()), "{path}");
            let handle = path.into();
            Ok(Handle { id, handle })
        }

        async fn readdir(&mut self, id: u32, _: SftpHandle) -> Result<Name, Code> {
            let names = std::mem::take(&mut self.0.lock().unwrap().names);
            if names.is_empty() {
                return Err(Code::Eof);
            }
            let attrs = FileAttributes {
                size: Some(4),
                permissions: Some(0o100_640),
                ..FileAttributes::empty()
            };
            let files = names.into_iter().map(|name| File::new(name, attrs.clone()));
            let files = files.collect();
            Ok(Name { id, files })
        }

        async fn rename(&mut self, id: u32, from: String, to: String) -> Result<Outcome, Code> {
            let mut disk = self.0.lock().unwrap();
            let stuck = disk.stuck.map(str::as_bytes);
            if disk.files.contains_key(&to) || disk.files.get(&from).map(Vec::as_slice) == stuck {
                return Err(Code::Failure);
            }
            let file = disk.files.remove(&from).ok_or(Code::NoSuchFile)?;
            disk.files.insert(to, file);
            fine(id)
        }

        async fn open(
            &mut self,
            id: u32,
            path: String,
            flags: OpenFlags,
            attrs: FileAttributes,
        ) -> Result<Handle, Code> {
            self.note("open", |disk| {
                if flags.contains(OpenFlags::CREATE) {
                    disk.files.insert(path.clone(), Vec::new());
                    disk.mode = attrs.permissions;
                }
            });
            let handle = path.into();
            Ok(Handle { id, handle })
        }

        async fn read(
            &mut self,
            id: u32,
            handle: SftpHandle,
            from: u64,
            length: u32,
        ) -> Result<Data, Code> {
            let data: Vec<u8> = self.note("read", |disk| {
                let file = disk.files.get_mut(&path_of(&handle)).unwrap();
                let start = file.len().min(from as usize);
                let end = file.len().min(start + length as usize);
                let data = file[start..end].to_vec();
                file.resize(file.len() + disk.grows, b'+');
                data
            });
            if data.is_empty() {
                return Err(Code::Eof);
            }
            Ok(Data { id, data })
        }

        async fn write(
            &mut self,
            id: u32,
            handle: SftpHandle,
            at: u64,
            data: Vec<u8>,
        ) -> Result<Outcome, Code> {
            self.note("write", |disk| {
                if disk.full {
                    return Err(Code::Failure);
                }
                let file = disk.files.get_mut(&path_of(&handle)).unwrap();
                assert_eq!(file.len() as u64, at);
                file.extend(data);
                fine(id)
            })
        }

        async fn fsetstat(
            &mut self,
            id: u32,
            _: SftpHandle,
            _: FileAttributes,
        ) -> Result<Outcome, Code> {
            self.note("fsetstat", |_| fine(id))
        }

        async fn close(&mut self, id: u32, _: SftpHandle) -> Result<Outcome, Code> {
            self.note("close", |_| fine(id))
        }

        async fn remove(&mut self, id: u32, path: String) -> Result<Outcome, Code> {
            self.note("remove", |disk| disk.files.remove(&path));
            fine(id)
        }

        /// Only one is announced: the rename, with two paths.
        async fn extended(&mut self, id: u32, _: String, data: Vec<u8>) -> Result<Packet, Code> {
            let (length, rest) = data.split_first_chunk().unwrap();
            let (from, to) = rest.split_at(u32::from_be_bytes(*length) as usize);
            let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
            self.note("rename", |disk| {
                let file = disk.files.remove(&text(from)).unwrap();
                disk.files.insert(text(&to[4..]), file);
            });
            fine(id).map(Packet::Status)
        }
    }

    #[tokio::test]
    async fn a_copy_asks_a_host_for_no_more_than_it_needs() {
        let dir = tempfile::tempdir().unwrap();
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        std::fs::write(&a, "new").unwrap();
        let fake = Fake::with("/srv/a", "old");
        let web = Side::Remote(fake.remote(Os::Posix, None).await);
        let status = Status::default();
        let sent = copy(&local(), &slashed(&a), &web, "/srv/a", &status).await;
        assert_eq!(sent.unwrap().bytes, 3);
        assert_eq!(fake.0.lock().unwrap().files["/srv/a"], b"new");
        // Nobody reads a private file while it is being written.
        assert_eq!(fake.0.lock().unwrap().mode, Some(0o640));
        assert_eq!(
            fake.asked(),
            [
                "stat", "realpath", "open", "write", "fsetstat", "close", "rename"
            ]
        );
        let got = copy(&web, "/srv/a", &local(), &slashed(&b), &status).await;
        assert_eq!(got.unwrap().bytes, 3);
        assert_eq!(std::fs::read(&b).unwrap(), b"new");
        // The last one leaves without waiting for its answer.
        let asked = fake.asked();
        assert_eq!(asked[..4], ["stat", "realpath", "open", "read"]);
        assert!(asked[4..].iter().all(|a| *a == "close"), "{asked:?}");
    }

    #[tokio::test]
    async fn a_failed_copy_leaves_the_file_as_it_was() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        std::fs::write(&a, vec![1u8; 1_000_000]).unwrap();
        let fake = Fake::with("/srv/a", "old");
        fake.0.lock().unwrap().full = true;
        let web = Side::Remote(fake.remote(Os::Posix, None).await);
        let sent = copy(&local(), &slashed(&a), &web, "/srv/a", &Status::default()).await;
        let e = sent.unwrap_err();
        assert!(
            e.text.starts_with("web:/srv/a: the host refused") && e.text.contains("disk full"),
            "{e}"
        );
        // What was sent of it goes away too.
        assert_eq!(fake.files(1).await, one("/srv/a", "old"));
    }

    fn one(path: &str, content: &str) -> HashMap<String, Vec<u8>> {
        HashMap::from([(path.to_string(), content.into())])
    }

    #[tokio::test]
    async fn a_file_is_replaced_even_by_a_host_that_only_renames() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a");
        std::fs::write(&a, "new").unwrap();
        let fake = Fake::with("/srv/a", "old");
        fake.set(|disk| {
            disk.old = true;
            disk.stuck = Some("new");
        });
        let web = Side::Remote(fake.remote(Os::Posix, None).await);
        let send = async || copy(&local(), &slashed(&a), &web, "/srv/a", &Status::default()).await;
        // The old one was out of the way, and is back.
        let e = send().await.unwrap_err();
        assert!(e.text.starts_with("web:/srv/a: the host refused"), "{e}");
        assert_eq!(fake.files(1).await, one("/srv/a", "old"));
        fake.set(|disk| disk.stuck = Some(""));
        send().await.unwrap();
        assert_eq!(fake.files(1).await, one("/srv/a", "new"));
    }

    #[tokio::test]
    async fn a_file_cut_while_it_is_read_is_not_taken_for_whole() {
        let dir = tempfile::tempdir().unwrap();
        let to = slashed(&dir.path().join("a"));
        let fake = Fake::with("/srv/a", "abc");
        let web = Side::Remote(fake.remote(Os::Posix, None).await);
        fake.set(|disk| disk.sizes = vec![3, 10]);
        let got = copy(&web, "/srv/a", &local(), &to, &Status::default()).await;
        let e = got.unwrap_err();
        assert!(e.text.contains("it changed while it was copied"), "{e}");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
        // A file of /sys always says that it has a page.
        fake.set(|disk| disk.sizes = vec![4096, 4096]);
        let got = copy(&web, "/srv/a", &local(), &to, &Status::default()).await;
        assert_eq!(got.unwrap().bytes, 3);
    }

    #[tokio::test]
    async fn a_file_that_grew_is_copied_as_it_is_now() {
        let dir = tempfile::tempdir().unwrap();
        let to = dir.path().join("a");
        let long = "0123456789".repeat(40_000);
        let fake = Fake::with("/srv/a", &long);
        let web = Side::Remote(fake.remote(Os::Posix, None).await);
        let status = Status::default();
        fake.set(|disk| disk.sizes = vec![1000]);
        let got = copy(&web, "/srv/a", &local(), &slashed(&to), &status).await;
        assert_eq!(got.unwrap().bytes, 400_000);
        assert_eq!(std::fs::read(&to).unwrap(), long.as_bytes());
        // One that is written faster than it is read has an end too.
        fake.set(|disk| disk.grows = 400_000);
        let (here, to) = (local(), slashed(&to));
        let got = copy(&web, "/srv/a", &here, &to, &status);
        let got = tokio::time::timeout(Duration::from_secs(20), got).await;
        assert!(got.unwrap().unwrap().bytes >= 400_000);
    }

    #[tokio::test]
    async fn the_middle_of_a_long_text_is_not_read() {
        let line = |i: usize| format!("line {i}\n");
        let text: String = (0..500_000).map(line).collect();
        let fake = Fake::with("/srv/log", &text);
        let web = fake.remote(Os::Posix, None).await;
        fake.asked();
        let shown = show(&web, "/srv/log", 4000, 0).await.unwrap();
        let Shown::Text(shown) = shown else {
            panic!("not a text")
        };
        assert!(shown.starts_with("line 0\nline 1\n"), "{shown}");
        assert!(shown.ends_with("line 499998\nline 499999\n"), "{shown}");
        // The way to the rest leads to the first byte that was left out.
        let (start, rest) = shown.split_once("[... ").unwrap();
        assert!(rest.contains(&format!("`tail -c +{} ", start.len() + 1)));
        let reads = fake.asked().iter().filter(|a| **a == "read").count();
        assert!(reads < 10, "{reads} reads of {} bytes", text.len());
    }

    #[tokio::test]
    async fn a_drive_can_be_copied_from_its_top() {
        let dir = tempfile::tempdir().unwrap();
        let fake = Fake::with("/D:/a.log", "four");
        let pc = Side::Remote(fake.remote(Os::Windows, None).await);
        for source in ["D:/*.log", r"D:\*.log", "D:/"] {
            fake.set(|disk| disk.names = vec!["a.log"]);
            let to = format!("{}/", slashed(dir.path()));
            let got = copy(&pc, source, &local(), &to, &Status::default()).await;
            let got = got.unwrap_or_else(|e| panic!("{source}: {e}"));
            assert_eq!(got.files, 1, "{source}");
            let copied = dir.path().join("a.log");
            assert_eq!(std::fs::read(&copied).unwrap(), b"four");
            std::fs::remove_file(copied).unwrap();
        }
    }

    #[tokio::test]
    async fn a_host_cannot_name_its_files_out_of_the_folder() {
        let dir = tempfile::tempdir().unwrap();
        let into = slashed(&dir.path().join("in"));
        let fake = Fake::with("/box/ok", "fine");
        let web = Side::Remote(fake.remote(Os::Posix, None).await);
        for source in ["/box", "/box/*"] {
            fake.set(|disk| disk.names = vec!["ok", "../evil", "sub/evil", "x/.."]);
            let got = copy(&web, source, &local(), &into, &Status::default()).await;
            let got = got.unwrap();
            assert_eq!(got.files, 1, "{source}");
            let left = got
                .left
                .iter()
                .filter(|left| left.ends_with("(a name it cannot have there)"));
            assert!(left.count() >= 2, "{:?}", got.left);
            assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
            assert_eq!(std::fs::read_dir(&into).unwrap().count(), 1);
            std::fs::remove_dir_all(&into).unwrap();
        }
        let pc = Side::Remote(fake.remote(Os::Windows, None).await);
        for (name, posix, windows) in [
            ("a b.txt", true, true),
            (".bashrc", true, true),
            ("..", false, false),
            ("a/b", false, false),
            (r"..\evil", true, false),
            ("a:b", true, false),
            (".bashrc.", true, false),
        ] {
            assert_eq!(
                (web.accepts(name), pc.accepts(name)),
                (posix, windows),
                "{name}"
            );
        }
    }

    #[tokio::test]
    async fn a_path_starts_from_the_folder_of_the_call_or_from_the_home() {
        let fake = Fake::default();
        for (os, cwd, path, whole) in [
            (Os::Posix, None, "/x", "/x"),
            (Os::Posix, None, "x", "/home/bob/x"),
            (Os::Posix, None, "~", "/home/bob"),
            (Os::Posix, Some("/srv"), "./x", "/srv/x"),
            (Os::Posix, Some("/srv"), "", "/srv"),
            (Os::Posix, Some("app"), "x", "/home/bob/app/x"),
            (Os::Posix, Some("~/app"), "~/x", "/home/bob/x"),
            (Os::Windows, None, r"C:\x", "/C:/x"),
            (Os::Windows, Some(r"D:\a b"), r"c\d", "/D:/a b/c/d"),
        ] {
            let remote = fake.remote(os, cwd).await;
            assert_eq!(remote.absolute(path).await.unwrap(), whole, "{path}");
            // The home is only asked for when it counts.
            let asked = usize::from(whole.starts_with("/home/bob"));
            assert_eq!(fake.asked().len(), asked, "{path}");
        }
        let remote = fake.remote(Os::Posix, None).await;
        assert!(remote.absolute("~bob/x").await.is_err());
    }

    fn slashed(p: &Path) -> String {
        p.to_string_lossy().replace('\\', "/")
    }

    async fn run(source: &str, dest: &str) -> Result<Copied> {
        copy(&local(), source, &local(), dest, &Status::default()).await
    }

    #[tokio::test]
    async fn a_file_goes_to_the_exact_name_or_inside_a_folder() {
        let dir = tempfile::tempdir().unwrap();
        let d = slashed(dir.path());
        std::fs::write(dir.path().join("a.txt"), "one").unwrap();
        std::fs::create_dir(dir.path().join("box")).unwrap();
        let a = format!("{d}/a.txt");
        for (dest, place) in [
            ("b.txt", "b.txt"),
            ("box", "box/a.txt"),
            ("new/deep/", "new/deep/a.txt"),
            ("new/other/c.txt", "new/other/c.txt"),
        ] {
            let done = run(&a, &format!("{d}/{dest}")).await.unwrap();
            assert_eq!(done.place, format!("{d}/{place}"));
            assert_eq!(std::fs::read(dir.path().join(place)).unwrap(), b"one");
        }
        // Nothing is left of the temporary names.
        let names = std::fs::read_dir(dir.path()).unwrap();
        assert!(
            names
                .flatten()
                .all(|e| !e.file_name().to_string_lossy().contains("partial"))
        );
    }

    #[tokio::test]
    async fn a_folder_is_copied_once_and_then_only_what_changed() {
        let dir = tempfile::tempdir().unwrap();
        let d = slashed(dir.path());
        std::fs::create_dir_all(dir.path().join("src/sub/empty")).unwrap();
        std::fs::write(dir.path().join("src/a"), "a").unwrap();
        std::fs::write(dir.path().join("src/sub/b"), "bb").unwrap();
        std::fs::write(dir.path().join("src/key.pem"), "secret").unwrap();
        let (src, out) = (format!("{d}/src"), format!("{d}/out"));

        let done = run(&src, &out).await.unwrap();
        assert_eq!((done.files, done.bytes, done.same), (2, 3, 0));
        assert_eq!(done.left, ["key.pem (protected)"]);
        assert!(dir.path().join("out/sub/empty").is_dir());

        std::fs::write(dir.path().join("src/a"), "changed").unwrap();
        let done = run(&src, &out).await.unwrap();
        assert_eq!((done.files, done.same), (1, 1));
        assert_eq!(std::fs::read(dir.path().join("out/a")).unwrap(), b"changed");

        run(&src, &format!("{d}/into/")).await.unwrap();
        assert!(dir.path().join("into/src/sub/b").is_file());
        run(&format!("{src}/"), &format!("{d}/content/"))
            .await
            .unwrap();
        assert!(dir.path().join("content/sub/b").is_file());
    }

    #[tokio::test]
    async fn a_folder_does_not_go_inside_itself() {
        let dir = tempfile::tempdir().unwrap();
        let d = slashed(dir.path());
        std::fs::create_dir(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("src/a"), "a").unwrap();
        let src = format!("{d}/src");
        #[cfg(unix)]
        std::os::unix::fs::symlink("src", dir.path().join("other")).unwrap();
        let inside = ["src", "src/in", "src/in/deep/", "src/../src/in"];
        for to in inside.into_iter().chain(cfg!(unix).then_some("other/in")) {
            let e = run(&src, &format!("{d}/{to}")).await.unwrap_err();
            assert!(e.text.ends_with("inside the folder to copy"), "{to}: {e}");
        }
        // Only its name starts like the other.
        assert_eq!(run(&src, &format!("{d}/src2")).await.unwrap().files, 1);
        assert_eq!(std::fs::read_dir(&src).unwrap().count(), 1);
    }

    #[tokio::test]
    async fn a_file_and_a_folder_do_not_replace_each_other() {
        let dir = tempfile::tempdir().unwrap();
        let d = slashed(dir.path());
        for folder in ["src/b", "out/a"] {
            std::fs::create_dir_all(dir.path().join(folder)).unwrap();
        }
        for file in ["src/a", "src/b/x", "src/c", "out/b"] {
            std::fs::write(dir.path().join(file), file).unwrap();
        }
        let mut done = run(&format!("{d}/src"), &format!("{d}/out")).await.unwrap();
        done.left.sort();
        assert_eq!(done.left, ["a (a folder is there)", "b (a file is there)"]);
        assert_eq!(done.files, 1);
        let e = run(&format!("{d}/src"), &format!("{d}/out/b")).await;
        assert!(e.unwrap_err().text.ends_with("out/b: a file is there"));
        let e = run(&format!("{d}/src/a"), &format!("{d}/out/")).await;
        assert!(e.unwrap_err().text.ends_with("out/a: a folder is there"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn links_are_judged_by_where_they_lead() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().unwrap();
        let (d, at) = (slashed(dir.path()), |name: &str| dir.path().join(name));
        for folder in [".ssh", "src/sub", "out", "real"] {
            std::fs::create_dir_all(at(folder)).unwrap();
        }
        std::fs::write(at(".ssh/id_rsa"), "secret").unwrap();
        std::fs::write(at(".ssh/config"), "mine").unwrap();
        for file in ["src/plain", "src/config", "src/sub/x", "real/file"] {
            std::fs::write(at(file), file).unwrap();
        }
        symlink("../.ssh/id_rsa", at("src/key")).unwrap();
        symlink("../real/file", at("src/linked")).unwrap();
        symlink("../real", at("src/folder")).unwrap();
        symlink("nowhere", at("src/gone")).unwrap();
        // There, one leads to a protected place and the other does not.
        symlink("../.ssh/config", at("out/config")).unwrap();
        symlink("../real/other", at("out/plain")).unwrap();
        let mut done = run(&format!("{d}/src"), &format!("{d}/out")).await.unwrap();
        done.left.sort();
        assert_eq!(
            done.left,
            [
                "config (protected)",
                "folder (link to a folder)",
                "gone (broken link)",
                "key (protected)"
            ]
        );
        assert_eq!(done.files, 3);
        let read = |name: &str| std::fs::read_to_string(at(name)).unwrap();
        assert_eq!(read(".ssh/config"), "mine");
        assert_eq!(
            (read("out/linked"), read("real/other")),
            ("real/file".into(), "src/plain".into())
        );
        assert!(at("out/plain").is_symlink());
        // A link on the way to the copy, or none of the folders yet.
        symlink(".ssh", at("way")).unwrap();
        for to in ["way/config", "way/new/deep/"] {
            let e = run(&format!("{d}/src/plain"), &format!("{d}/{to}")).await;
            assert_eq!(e.unwrap_err().kind, ErrorKind::Blocked, "{to}");
        }
        assert_eq!(read(".ssh/config"), "mine");
    }

    #[tokio::test]
    async fn a_pattern_copies_what_it_names() {
        let dir = tempfile::tempdir().unwrap();
        let d = slashed(dir.path());
        for name in ["a.log", "b.log", "c.txt", ".d.log"] {
            std::fs::write(dir.path().join(name), name).unwrap();
        }
        let done = run(&format!("{d}/*.log"), &format!("{d}/logs"))
            .await
            .unwrap();
        assert_eq!(done.files, 2);
        assert!(dir.path().join("logs/b.log").is_file());
        assert!(
            run(&format!("{d}/*.zip"), &format!("{d}/logs"))
                .await
                .is_err()
        );
        // As for a folder: what is there already stays, and so does what is
        // protected or would never end.
        std::fs::create_dir(dir.path().join("sub")).unwrap();
        std::fs::write(dir.path().join("sub/deep.log"), "x").unwrap();
        std::fs::write(dir.path().join("key.pem"), "x").unwrap();
        let mut done = run(&format!("{d}/*"), &format!("{d}/logs")).await.unwrap();
        done.left.sort();
        assert_eq!(
            done.left,
            ["key.pem (protected)", "logs (the copy goes there)"]
        );
        assert_eq!((done.files, done.same), (2, 2));
        assert!(dir.path().join("logs/sub/deep.log").is_file());
    }

    #[tokio::test]
    async fn a_missing_file_says_what_is_there() {
        let dir = tempfile::tempdir().unwrap();
        let d = slashed(dir.path());
        std::fs::write(dir.path().join("report.txt"), "").unwrap();
        std::fs::create_dir(dir.path().join("old")).unwrap();
        let e = run(&format!("{d}/raport.txt"), &format!("{d}/x"))
            .await
            .unwrap_err();
        assert!(e.text.ends_with("has: report.txt, old/"), "{e}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn modes_and_links_survive() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let d = slashed(dir.path());
        let mode = |name: &str| {
            let meta = std::fs::metadata(dir.path().join(name)).unwrap();
            meta.permissions().mode() & 0o777
        };
        let set = |name: &str, mode| {
            let path = dir.path().join(name);
            std::fs::set_permissions(path, PermissionsExt::from_mode(mode)).unwrap();
        };
        std::fs::write(dir.path().join("tool"), "#!/bin/sh\n").unwrap();
        set("tool", 0o750);
        run(&format!("{d}/tool"), &format!("{d}/copy"))
            .await
            .unwrap();
        assert_eq!(mode("copy"), 0o750);
        // The one that is there keeps its own.
        set("copy", 0o600);
        run(&format!("{d}/tool"), &format!("{d}/copy"))
            .await
            .unwrap();
        assert_eq!(mode("copy"), 0o600);
        std::os::unix::fs::symlink("copy", dir.path().join("link")).unwrap();
        std::fs::write(dir.path().join("tool"), "new").unwrap();
        run(&format!("{d}/tool"), &format!("{d}/link"))
            .await
            .unwrap();
        assert!(
            dir.path()
                .join("link")
                .symlink_metadata()
                .unwrap()
                .is_symlink()
        );
        assert_eq!(std::fs::read(dir.path().join("copy")).unwrap(), b"new");
        // A folder closed to others stays closed, and can be filled.
        std::fs::create_dir_all(dir.path().join("src/closed")).unwrap();
        std::fs::write(dir.path().join("src/closed/x"), "x").unwrap();
        set("src/closed", 0o500);
        run(&format!("{d}/src"), &format!("{d}/out")).await.unwrap();
        assert_eq!(mode("out/closed"), 0o700);
        set("src/closed", 0o700);
    }

    #[test]
    fn hosts_and_drives_are_told_apart() {
        assert_eq!(split_host("web:/etc/x"), Some(("web", "/etc/x")));
        assert_eq!(split_host("bob@web:x"), Some(("bob@web", "x")));
        assert_eq!(split_host("C:/x"), None);
        assert_eq!(split_host(r"C:\x"), None);
        assert_eq!(split_host("./a:b"), None);
        assert_eq!(split_host("/a:b"), None);
        assert_eq!(split_host("plain"), None);
        assert!(is_drive("C:") && is_drive("c:/x") && !is_drive("ab:/x") && !is_drive("C:x"));
    }

    #[test]
    fn a_root_keeps_its_slash() {
        for (path, folder, name) in [
            ("/a/b", "/a", "b"),
            ("/a/b/", "/a", "b"),
            ("/a", "/", "a"),
            ("/D:/x", "/D:/", "x"),
            ("D:/x", "D:/", "x"),
            ("D:/x/y", "D:/x", "y"),
            ("x", "", "x"),
        ] {
            assert_eq!(split(path), (folder, name), "{path}");
        }
        for (path, short) in [
            ("D:/", "D:/"),
            ("/D:/", "/D:/"),
            ("/", "/"),
            ("//", "/"),
            ("/a/", "/a"),
            ("D:/a//", "D:/a"),
            ("", ""),
        ] {
            assert_eq!(trimmed(path), short, "{path}");
        }
    }

    #[test]
    fn patterns_match_as_in_a_shell() {
        assert!(matches("*.gz", "a.gz") && matches("a?c", "abc") && matches("*", "x"));
        assert!(!matches("*.gz", "a.g") && !matches("*", ".hidden") && matches(".*", ".hidden"));
    }

    #[test]
    fn a_partial_name_stays_in_the_folder_and_short() {
        let name = partial_name(&format!("/srv/app/{}", "é".repeat(120)));
        assert!(name.starts_with("/srv/app/.") && name.ends_with(".partial"));
        assert!(split(&name).1.len() < 255);
    }

    #[test]
    fn the_summary_is_one_line() {
        let one = Copied {
            bytes: 4_200_000,
            files: 1,
            place: "/opt/app/app".into(),
            ..Copied::default()
        };
        assert_eq!(one.line("sent"), "[sent 4.2 MB to /opt/app/app]");
        let many = Copied {
            bytes: 1200,
            files: 3,
            same: 40,
            left: vec![".env (protected)".into()],
            place: "/srv".into(),
            is_folder: true,
        };
        assert_eq!(
            many.line("got"),
            "[got 3 files, 1.2 KB, in /srv, 40 unchanged; left out .env (protected)]"
        );
    }
}
