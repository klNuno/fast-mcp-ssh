//! Copies between this machine and a host, or between two hosts.
//!
//! One rule for the names, whatever the direction: the destination is the
//! exact name of the copy, unless it ends with `/` or is an existing folder
//! that receives a file. A source folder that ends with `/` gives its content.

use std::collections::HashMap;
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
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::OnceCell;

use crate::client::Client;
use crate::config::{Loaded, Target};
use crate::engine::proto::Request;
use crate::error::{Error, Kind as ErrorKind, Result};
use crate::exec::Status;
use crate::guards::{CompiledGuards, resolve_local_path};
use crate::output::{Kept, size};
use crate::remote::Os;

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
    sftp: SftpSession,
    os: Os,
    /// Asked for by the first path that depends on it.
    home: OnceCell<String>,
    /// Relative paths start here, or else from the home.
    cwd: Option<String>,
    guards: Arc<CompiledGuards>,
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
            sftp,
            os: ready.os,
            home: OnceCell::new(),
            cwd: cwd.map(str::to_string),
            guards: loaded.guards.for_host(&target.host),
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
        let mut at = path.trim_end_matches('/');
        loop {
            let known = if at.is_empty() { "/" } else { at };
            match self.sftp.canonicalize(known).await {
                Ok(real) => {
                    return Ok(missing.iter().rev().fold(real, |at, name| join(&at, name)));
                }
                Err(SftpError::Status(_)) if !at.is_empty() => {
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

/// `/a/b` is `/a` and `b`.
fn split(path: &str) -> (&str, &str) {
    let path = path.trim_end_matches('/');
    match path.rfind('/') {
        Some(at) => (&path[..at], &path[at + 1..]),
        None => ("", path),
    }
}

fn blocked(e: Error, path: &str) -> Error {
    Error::new(e.kind, format!("{path}: {}", e.text))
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
                        all.push((name, local_meta(&entry.metadata()?)));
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
                let mut missing = Vec::new();
                let mut at = path.trim_end_matches('/');
                while !at.is_empty() && self.stat(at).await?.is_none() {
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

    async fn check_read(&self, path: &str) -> Result<()> {
        let named = |e| blocked(e, &self.shown(path));
        match self {
            Side::Local(guards) => {
                let real = resolve_local_path(path);
                guards.check_local_read(&real).map_err(named)
            }
            Side::Remote(remote) => {
                let guards = &remote.guards;
                guards.check_sftp_read(path).map_err(named)?;
                let real = remote.resolve(path).await?;
                guards.check_sftp_read(&real).map_err(named)
            }
        }
    }

    /// Gives the place that a write there really reaches, links followed.
    async fn check_write(&self, path: &str) -> Result<String> {
        let named = |e| blocked(e, &self.shown(path));
        match self {
            Side::Local(guards) => {
                let real = resolve_local_path(path);
                guards.check_local_write(&real).map_err(named)?;
                Ok(real.to_string_lossy().into_owned())
            }
            Side::Remote(remote) => {
                let guards = &remote.guards;
                guards.check_sftp_write(path).map_err(named)?;
                let real = remote.resolve(path).await?;
                guards.check_sftp_write(&real).map_err(named)?;
                Ok(real)
            }
        }
    }

    /// Same as above for a file found in a folder that was checked: no link on
    /// the way, so its name is enough.
    fn allows(&self, path: &str, write: bool) -> bool {
        match (self, write) {
            (Side::Local(guards), false) => guards.check_local_read(Path::new(path)).is_ok(),
            (Side::Local(guards), true) => guards.check_local_write(Path::new(path)).is_ok(),
            (Side::Remote(remote), false) => remote.guards.check_sftp_read(path).is_ok(),
            (Side::Remote(remote), true) => remote.guards.check_sftp_write(path).is_ok(),
        }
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
            left: (size > 0).then_some(size),
        })
    }

    /// Creates a file, and the folder it goes to when there is none. It is
    /// never more open than `mode`, even while it is being written.
    async fn writer(&self, path: &str, mode: Option<u32>) -> Result<Writer> {
        let folder = match self {
            // The real paths of Windows have no slash.
            Side::Local(_) => Path::new(path).parent().and_then(Path::to_str),
            Side::Remote(_) => Some(split(path).0),
        };
        match (self.create(path, mode).await, folder) {
            (Err(_), Some(folder)) if matches!(self.stat(folder).await, Ok(None)) => {
                self.make_folder(folder).await?;
                self.create(path, mode).await
            }
            (created, _) => created,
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
                // The plain rename of SFTP refuses to replace a file.
                if sftp.rename(from, to).await.is_ok() {
                    return Ok(());
                }
                sftp.remove_file(to).await.map_err(trouble)?;
                sftp.rename(from, to).await.map_err(trouble)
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
    /// What is still to come of the announced size: asking a host for the end
    /// of a file costs a round trip. Files of /proc announce none.
    left: Option<u64>,
}

enum Source {
    Local(tokio::fs::File),
    Remote(Box<sftp_fs::File>),
}

impl Reader {
    async fn read(&mut self, buf: &mut BytesMut) -> std::io::Result<usize> {
        if self.left == Some(0) {
            return Ok(0);
        }
        let read = match &mut self.source {
            Source::Local(file) => file.read_buf(buf).await?,
            Source::Remote(file) => file.read_buf(buf).await?,
        };
        self.left = self.left.map(|left| left.saturating_sub(read as u64));
        Ok(read)
    }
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
                let (remote, path) = (Arc::clone(remote), std::mem::take(&mut self.path));
                if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                    runtime.spawn(async move { drop(remote.sftp.remove_file(path).await) });
                }
            }
        }
    }
}

/// One file to copy, and what stands in its place now.
struct Item {
    from: String,
    to: String,
    /// Where `to` really is. A link keeps pointing where it did: the file
    /// behind it changes.
    place: String,
    meta: Meta,
    old: Option<Meta>,
    /// Set to the date of the source, so that it is known as the same next
    /// time. A file sent alone keeps the present date: what builds from it
    /// has to see that it changed.
    dated: bool,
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
    let source = from.absolute(source).await?;
    let source = source.trim_end_matches('/');
    let dest = to.absolute(dest).await?;
    let dest = match dest.trim_end_matches('/') {
        "" => "/",
        dest => dest,
    };
    status.set("looking at the files");
    let (parent, name) = split(source);
    // Where the copy goes, unless it is a file for a folder that exists. All
    // the questions about it travel together.
    let likely = if into && !content_only {
        join(dest, name)
    } else {
        dest.to_string()
    };
    let (meta, may_read, mut old, mut place) = tokio::join!(
        from.stat(source),
        from.check_read(source),
        to.stat(&likely),
        to.check_write(&likely)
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
    may_read?;
    let is_folder = |m: &Meta| m.kind == Kind::Folder;
    let folder_there = matches!(&old, Ok(Some(m)) if is_folder(m));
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
    if target != likely {
        (old, place) = tokio::join!(to.stat(&target), to.check_write(&target));
    }
    let (old, place) = (old?, place?);
    let mut done = if is_folder(&meta) {
        copy_folder(from, source, to, &target, status).await?
    } else {
        if old.as_ref().is_some_and(is_folder) {
            return Err(Error::usage(format!(
                "{}: a folder is there, the file cannot take its place",
                to.shown(&target)
            )));
        }
        let item = Item {
            from: source.to_string(),
            to: target.clone(),
            place,
            meta,
            old,
            dated: false,
        };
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
    done.is_folder = is_folder(&meta);
    done.place = to.shown(&target);
    Ok(done)
}

async fn copy_matching(
    from: &Side,
    folder: &str,
    pattern: &str,
    to: &Side,
    dest: &str,
    status: &Status,
) -> Result<Copied> {
    let mut all = Copied {
        is_folder: true,
        place: to.shown(dest),
        ..Copied::default()
    };
    for (name, _) in matching(from, folder, pattern).await? {
        let source = join(folder, &name);
        let one = Box::pin(copy(from, &source, to, &format!("{dest}/"), status)).await;
        match one {
            Ok(one) => {
                all.bytes += one.bytes;
                all.files += one.files;
                all.same += one.same;
                all.left.extend(one.left);
            }
            Err(e) if e.kind == ErrorKind::Blocked => all.left.push(format!("{name} (protected)")),
            Err(e) => return Err(e),
        }
    }
    Ok(all)
}

/// What a pattern names in a folder, at least one entry.
async fn matching(side: &Side, folder: &str, pattern: &str) -> Result<Vec<(String, Meta)>> {
    let folder = if folder.is_empty() { "/" } else { folder };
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
    fn at(p: &[char], n: &[char]) -> bool {
        match (p.first(), n.first()) {
            (None, None) => true,
            (Some('*'), _) => at(&p[1..], n) || (!n.is_empty() && at(p, &n[1..])),
            (Some('?'), Some(_)) => at(&p[1..], &n[1..]),
            (Some(a), Some(b)) if a == b => at(&p[1..], &n[1..]),
            _ => false,
        }
    }
    if name.starts_with('.') && !pattern.starts_with('.') {
        return false;
    }
    let (p, n): (Vec<_>, Vec<_>) = (pattern.chars().collect(), name.chars().collect());
    at(&p, &n)
}

/// Says what is there instead: it spares the caller a look around.
async fn not_found(side: &Side, path: &str) -> Error {
    const SHOWN: usize = 20;
    let mut folder = split(path).0;
    let entries = loop {
        match side
            .list(if folder.is_empty() { "/" } else { folder })
            .await
        {
            Ok(entries) => break entries,
            Err(_) if folder.is_empty() => break Vec::new(),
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
        let folder = if folder.is_empty() { "/" } else { folder };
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

async fn copy_folder(
    from: &Side,
    source: &str,
    to: &Side,
    target: &str,
    status: &Status,
) -> Result<Copied> {
    let mut done = Copied::default();
    let mut items = Vec::new();
    let mut folders = vec![String::new()];
    to.make_folder(target).await?;
    // One level at a time, so that the listings of a level travel together.
    while !folders.is_empty() {
        let level: Vec<_> = stream::iter(folders.drain(..))
            .map(|at| async move {
                let (a, b) = (join(source, &at), join(target, &at));
                let (new, old) = tokio::try_join!(from.list(&a), to.list(&b))?;
                Ok::<_, Error>((at, new, old))
            })
            .buffer_unordered(AT_ONCE)
            .try_collect()
            .await?;
        for (at, new, old) in level {
            let old: HashMap<_, _> = old.into_iter().collect();
            for (name, mut meta) in new {
                let path = join(&at, &name).trim_start_matches('/').to_string();
                let (a, b) = (join(source, &path), join(target, &path));
                if meta.kind == Kind::Link {
                    match from.stat(&a).await? {
                        Some(real) if real.kind == Kind::File => {
                            if from.check_read(&a).await.is_err() {
                                done.left.push(format!("{path} (protected)"));
                                continue;
                            }
                            meta = real;
                        }
                        Some(_) => {
                            done.left.push(format!("{path} (link to a folder)"));
                            continue;
                        }
                        None => {
                            done.left.push(format!("{path} (broken link)"));
                            continue;
                        }
                    }
                }
                let mut old = old.get(&name).copied();
                let mut place = b.clone();
                if old.is_some_and(|m| m.kind == Kind::Link) {
                    // Writing there ends up somewhere else: judge that place.
                    place = to.check_write(&b).await?;
                    old = to.stat(&b).await?;
                }
                match meta.kind {
                    Kind::Folder => {
                        if old.is_none() {
                            to.make_folder(&b).await?;
                        }
                        folders.push(path);
                    }
                    Kind::File if !from.allows(&a, false) || !to.allows(&b, true) => {
                        done.left.push(format!("{path} (protected)"));
                    }
                    Kind::File if is_same(&meta, old.as_ref()) => done.same += 1,
                    Kind::File => items.push(Item {
                        from: a,
                        to: b,
                        place,
                        meta,
                        old,
                        dated: true,
                    }),
                    _ => done.left.push(format!("{path} (not a file)")),
                }
            }
            if items.len() > MAX_FILES {
                return Err(Error::usage(format!(
                    "more than {MAX_FILES} files in {}: pack them with tar first",
                    from.shown(source)
                )));
            }
        }
    }
    let copy = Copy {
        from,
        to,
        status,
        bytes: AtomicU64::new(0),
        total: items.iter().map(|i| i.meta.size).sum(),
    };
    done.files = items.len() as u64;
    stream::iter(0..items.len())
        .map(|i| copy.file(&items[i]))
        .buffer_unordered(AT_ONCE)
        .try_collect::<()>()
        .await?;
    done.bytes = copy.bytes.into_inner();
    Ok(done)
}

fn is_same(new: &Meta, old: Option<&Meta>) -> bool {
    old.is_some_and(|old| {
        old.kind == Kind::File
            && old.size == new.size
            && old.mtime.is_some()
            && old.mtime == new.mtime
    })
}

impl Copy<'_> {
    async fn file(&self, item: &Item) -> Result<()> {
        let mut reader = self.from.reader(&item.from, item.meta.size).await?;
        let mut buf = BytesMut::with_capacity(CHUNK);
        let read = |e| self.failed(self.from, &item.from, &e);
        let mut len = reader.read(&mut buf).await.map_err(read)?;
        let mut partial = Partial {
            side: self.to,
            path: partial_name(&item.place),
            done: false,
        };
        let mode = self.mode(item, &buf);
        let mut writer = self.to.writer(&partial.path, mode).await?;
        let write = |e| self.failed(self.to, &item.to, &e);
        while len > 0 {
            writer.write(&buf).await.map_err(write)?;
            let sent = self.bytes.fetch_add(len as u64, Ordering::Relaxed) + len as u64;
            self.status
                .set(format!("copied {} of {}", size(sent), size(self.total)));
            buf.clear();
            len = reader.read(&mut buf).await.map_err(read)?;
        }
        let mtime = item.meta.mtime.filter(|_| item.dated);
        let owner = item.old.and_then(|old| old.owner);
        writer.finish(mode, mtime, owner).await.map_err(write)?;
        self.to.rename(&partial.path, &item.place).await?;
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
    let (meta, may_read) = tokio::join!(side.stat(&path), side.check_read(&path));
    let Some(meta) = meta? else {
        return Err(not_found(&side, &path).await);
    };
    may_read?;
    let shown = side.shown(&path);
    if meta.kind != Kind::File {
        return Err(Error::usage(format!(
            "{shown}: not a file, `ls` lists a folder"
        )));
    }
    let failed = |e: std::io::Error| Error::failed(format!("{shown}: {e}"));
    let mut reader = side.reader(&path, meta.size).await?;
    let mut buf = BytesMut::with_capacity(CHUNK);
    while buf.len() < 16 && reader.read(&mut buf).await.map_err(failed)? > 0 {}
    if let Some(mime) = image(&buf) {
        if meta.size > MAX_IMAGE.min(MAX_IMAGES.saturating_sub(images)) {
            return Err(Error::usage(format!(
                "{shown}: this image is too big to be shown ({}), copy it to a local path",
                size(meta.size)
            )));
        }
        while reader.read(&mut buf).await.map_err(failed)? > 0 {
            buf.reserve(CHUNK);
        }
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
        if reader.read(&mut buf).await.map_err(failed)? == 0 {
            break;
        }
    }
    let text = kept.text(|from, length| {
        format!(
            "[... {} cut: `tail -c +{} {shown} | head -c {limit}` shows them ...]",
            size(length),
            from + 1
        )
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
                sftp: SftpSession::new(near).await.unwrap(),
                os,
                home: OnceCell::new(),
                cwd: cwd.map(str::to_string),
                guards: guards(),
            })
        }

        fn note<T>(&self, request: &'static str, act: impl FnOnce(&mut Disk) -> T) -> T {
            let mut disk = self.0.lock().unwrap();
            disk.asked.push(request);
            act(&mut disk)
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
            let rename = "posix-rename@openssh.com".to_string();
            version.extensions.insert(rename, "1".into());
            Ok(version)
        }

        async fn realpath(&mut self, id: u32, path: String) -> Result<Name, Code> {
            self.note("realpath", |_| ());
            let real = if path == "." { "/home/bob" } else { &path };
            let files = vec![File::dummy(real)];
            Ok(Name { id, files })
        }

        async fn stat(&mut self, id: u32, path: String) -> Result<Attrs, Code> {
            let size = self.note("stat", |disk| disk.files.get(&path).map(Vec::len));
            let attrs = FileAttributes {
                size: Some(size.ok_or(Code::NoSuchFile)? as u64),
                permissions: Some(0o100_640),
                ..FileAttributes::empty()
            };
            Ok(Attrs { id, attrs })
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
                let file = disk.files[&path_of(&handle)].iter().copied();
                file.skip(from as usize).take(length as usize).collect()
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
        for _ in 0..100 {
            if fake.0.lock().unwrap().files.len() == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(
            fake.0.lock().unwrap().files,
            HashMap::from([("/srv/a".to_string(), b"old".to_vec())])
        );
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
