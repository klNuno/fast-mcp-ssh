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
use futures_util::{StreamExt, TryStreamExt, stream};
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::client::{Config as SftpConfig, SftpSession, fs as sftp_fs};
use russh_sftp::protocol::{FileAttributes, OpenFlags, StatusCode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
    home: String,
    /// Relative paths start here.
    base: String,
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
        let trouble = |e| Error::failed(format!("SFTP does not start on {name}: {}", plain(&e)));
        let sftp = SftpSession::new_with_config(stream, config)
            .await
            .map_err(trouble)?;
        let home = sftp.canonicalize(".").await.map_err(trouble)?;
        let mut remote = Self {
            name,
            sftp,
            os: ready.os,
            base: home.clone(),
            home,
            guards: loaded.guards.for_host(&target.host),
        };
        if let Some(cwd) = cwd {
            remote.base = remote.absolute(cwd)?;
        }
        Ok(Arc::new(remote))
    }

    /// The path as SFTP wants it: absolute, with slashes, `/C:/x` for a drive.
    fn absolute(&self, path: &str) -> Result<String> {
        let mut path = path.to_string();
        if self.os == Os::Windows {
            path = path.replace('\\', "/");
            if is_drive(&path) {
                path.insert(0, '/');
            }
        }
        Ok(match path.strip_prefix('~') {
            Some("") => self.home.clone(),
            Some(rest) if rest.starts_with('/') => join(&self.home, &rest[1..]),
            Some(_) => {
                return Err(Error::usage(format!(
                    "{path}: only `~/` works in a path to copy, write the folder in full"
                )));
            }
            None if path.starts_with('/') => path,
            None => join(&self.base, &path),
        })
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
            StatusCode::Failure => "the host refused, without saying why (disk full, file in use, \
                 or not a folder?)"
                .into(),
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
    fn absolute(&self, path: &str) -> Result<String> {
        match self {
            Side::Remote(remote) => remote.absolute(path),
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
        match self {
            Side::Local(guards) => {
                let resolved = resolve_local_path(path);
                guards.check_local_read(&resolved)
            }
            Side::Remote(remote) => {
                let guards = &remote.guards;
                guards.check_sftp_read(path)?;
                guards.check_sftp_read(&remote.resolve(path).await?)
            }
        }
        .map_err(|e| blocked(e, &self.shown(path)))
    }

    async fn check_write(&self, path: &str) -> Result<()> {
        match self {
            Side::Local(guards) => {
                let resolved = resolve_local_path(path);
                guards.check_local_write(&resolved)
            }
            Side::Remote(remote) => {
                let guards = &remote.guards;
                guards.check_sftp_write(path)?;
                guards.check_sftp_write(&remote.resolve(path).await?)
            }
        }
        .map_err(|e| blocked(e, &self.shown(path)))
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

    async fn reader(&self, path: &str) -> Result<Reader> {
        match self {
            Side::Local(_) => {
                let file = tokio::fs::File::open(path).await;
                let mut file = file.map_err(|e| local_trouble(path, &e))?;
                file.set_max_buf_size(CHUNK);
                Ok(Reader::Local(file))
            }
            Side::Remote(remote) => {
                let file = remote.sftp.open(path).await;
                let file = file.map_err(|e| remote.trouble(path, &e))?;
                Ok(Reader::Remote(Box::new(file)))
            }
        }
    }

    async fn writer(&self, path: &str) -> Result<Writer> {
        match self {
            Side::Local(_) => {
                let file = tokio::fs::File::create(path).await;
                let mut file = file.map_err(|e| local_trouble(path, &e))?;
                file.set_max_buf_size(CHUNK);
                Ok(Writer::Local(file))
            }
            Side::Remote(remote) => {
                let flags = OpenFlags::CREATE | OpenFlags::TRUNCATE | OpenFlags::WRITE;
                let file = remote.sftp.open_with_flags(path, flags).await;
                let file = file.map_err(|e| remote.trouble(path, &e))?;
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

enum Reader {
    Local(tokio::fs::File),
    Remote(Box<sftp_fs::File>),
}

impl Reader {
    async fn read(&mut self, buf: &mut BytesMut) -> std::io::Result<usize> {
        match self {
            Reader::Local(file) => file.read_buf(buf).await,
            Reader::Remote(file) => file.read_buf(buf).await,
        }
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

    /// Everything is on the disk of the other side once this returns. The
    /// owner can only be set by root: not being able to is no error.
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
                            file.set_permissions(PermissionsExt::from_mode(mode))?;
                        }
                    }
                    let _ = (mode, owner);
                    match mtime {
                        Some(t) => file.set_modified(
                            SystemTime::UNIX_EPOCH + Duration::from_secs(u64::from(t)),
                        ),
                        None => Ok(()),
                    }
                };
                tokio::task::spawn_blocking(set)
                    .await
                    .map_err(std::io::Error::other)?
            }
            Writer::Remote(mut file) => {
                file.flush().await?;
                if let Some((uid, gid)) = owner {
                    let attrs = FileAttributes {
                        uid: Some(uid),
                        gid: Some(gid),
                        ..FileAttributes::empty()
                    };
                    let _ = file.set_metadata(attrs).await;
                }
                if mode.is_some() || mtime.is_some() {
                    let attrs = FileAttributes {
                        permissions: mode,
                        atime: mtime,
                        mtime,
                        ..FileAttributes::empty()
                    };
                    file.set_metadata(attrs)
                        .await
                        .map_err(|e| std::io::Error::other(plain(&e)))?;
                }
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
    let source = from.absolute(source)?;
    let source = source.trim_end_matches('/');
    let dest = to.absolute(dest)?;
    let dest = match dest.trim_end_matches('/') {
        "" => "/",
        dest => dest,
    };
    status.set("looking at the files");
    let (parent, name) = split(source);
    let there = to.stat(dest).await?;
    let is_pattern = name.contains(['*', '?']);
    let meta = match from.stat(source).await {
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
    let is_folder = |m: &Meta| m.kind == Kind::Folder;
    let target = match meta.kind {
        Kind::File if into || there.as_ref().is_some_and(is_folder) => join(dest, name),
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
    from.check_read(source).await?;
    to.check_write(&target).await?;
    let mut done = if is_folder(&meta) {
        copy_folder(from, source, to, &target, status).await?
    } else {
        let old = if target == dest {
            there
        } else {
            to.stat(&target).await?
        };
        if old.as_ref().is_some_and(is_folder) {
            return Err(Error::usage(format!(
                "{}: a folder is there, the file cannot take its place",
                to.shown(&target)
            )));
        }
        if old.is_none() {
            to.make_folder(split(&target).0).await?;
        }
        let item = Item {
            from: source.to_string(),
            to: target.clone(),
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
                if old.is_some_and(|m| m.kind == Kind::Link) {
                    // Writing there ends up somewhere else: judge that place.
                    to.check_write(&b).await?;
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
        let mut reader = self.from.reader(&item.from).await?;
        let mut buf = BytesMut::with_capacity(CHUNK);
        let read = |e| self.failed(self.from, &item.from, &e);
        let mut len = reader.read(&mut buf).await.map_err(read)?;
        // A link keeps pointing where it did: the file behind it changes.
        let target = match (&item.old, self.to) {
            (Some(_), Side::Remote(remote)) => remote.resolve(&item.to).await?,
            (Some(_), Side::Local(_)) => match tokio::fs::canonicalize(&item.to).await {
                Ok(real) => real.to_string_lossy().into_owned(),
                Err(_) => item.to.clone(),
            },
            (None, _) => item.to.clone(),
        };
        let mut partial = Partial {
            side: self.to,
            path: partial_name(&target),
            done: false,
        };
        let mode = self.mode(item, &buf);
        let mut writer = self.to.writer(&partial.path).await?;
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
        self.to.rename(&partial.path, &target).await?;
        partial.done = true;
        Ok(())
    }

    fn failed(&self, side: &Side, path: &str, e: &std::io::Error) -> Error {
        match side {
            Side::Local(_) => local_trouble(path, e),
            Side::Remote(remote) => {
                Error::failed(format!("{}:{}: {e}", remote.name, remote.shown(path)))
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
    let whole = side.absolute(path)?;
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
    let path = side.absolute(path)?;
    let Some(meta) = side.stat(&path).await? else {
        return Err(not_found(&side, &path).await);
    };
    side.check_read(&path).await?;
    let shown = side.shown(&path);
    if meta.kind != Kind::File {
        return Err(Error::usage(format!(
            "{shown}: not a file, `ls` lists a folder"
        )));
    }
    let failed = |e: std::io::Error| Error::failed(format!("{shown}: {e}"));
    let mut reader = side.reader(&path).await?;
    let mut buf = BytesMut::with_capacity(CHUNK);
    // Files of /proc and /sys announce no size: reading tells.
    while buf.len() < 16 && reader.read(&mut buf).await.map_err(failed)? > 0 {}
    if let Some(mime) = image(&buf) {
        if meta.size > MAX_IMAGE.min(MAX_IMAGES - images) {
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
    use super::*;
    use crate::config::Guards;

    fn local() -> Side {
        Side::Local(Arc::new(
            CompiledGuards::compile(&Guards::default()).unwrap(),
        ))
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
