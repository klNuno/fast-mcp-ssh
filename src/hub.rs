//! The shared service: one engine for every session and every script of this
//! user, so that none of them pays for a login and jobs outlive them.
//!
//! It is optional. Nothing changes for a caller when it is absent, except
//! that its connections are its own.
//!
//! It serves the `hosts.toml` of the user and no other. A session started with
//! `--config` may have been given fewer hosts or weaker keys on purpose, and
//! through the service it would get those of the user.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::client::Stream;
use crate::config::ConfigFile;
use crate::error::Result;

#[cfg(unix)]
pub use unix::{connect, serve, socket};

#[cfg(unix)]
mod unix {
    use std::os::unix::fs::PermissionsExt;
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{UnixListener, UnixStream};
    use tokio::signal::unix::{SignalKind, signal};
    use tokio::time::timeout;

    use super::{Arc, ConfigFile, Path, PathBuf, Result, Stream};
    use crate::config::{config_dir, default_config_path};
    use crate::engine::{Engine, proto};
    use crate::error::Error;

    /// The service speaks first. A caller leaves one that is stuck aside,
    /// before it has asked it for anything.
    const HELLO: u8 = b'+';
    const HELLO_LIMIT: Duration = Duration::from_secs(2);

    /// `None` for another `hosts.toml` than that of the user. The version of
    /// the protocol is in the name: during an update, old clients and the new
    /// service do not see each other.
    pub fn socket(config: &ConfigFile) -> Option<PathBuf> {
        let served = std::path::absolute(default_config_path()).ok()?;
        let given = std::path::absolute(config.path()).ok()?;
        (given == served).then(|| config_dir().join(format!("hub.v{}.sock", proto::VERSION)))
    }

    pub async fn connect(socket: &Path) -> Option<Stream> {
        let mut stream = UnixStream::connect(socket).await.ok()?;
        match timeout(HELLO_LIMIT, stream.read_u8()).await {
            Ok(Ok(HELLO)) => Some(Box::new(stream)),
            _ => None,
        }
    }

    /// Serves until SIGTERM or Ctrl-C.
    pub async fn serve(config: Arc<ConfigFile>) -> Result<()> {
        let Some(path) = socket(&config) else {
            config.current()?;
            return Err(Error::usage(format!(
                "the service only serves {}. For another hosts.toml, set FAST_MCP_SSH_HOME to its \
                 folder, for the service and for its sessions",
                default_config_path().display()
            )));
        };
        if connect(&path).await.is_some() {
            return Err(Error::usage(format!(
                "a service already listens on {}",
                path.display()
            )));
        }
        // Nobody answered: what is left there is from a service that died.
        let _ = std::fs::remove_file(&path);
        let trouble = |e| Error::failed(format!("{}: {e}", path.display()));
        let listener = UnixListener::bind(&path).map_err(trouble)?;
        std::fs::set_permissions(&path, PermissionsExt::from_mode(0o600)).map_err(trouble)?;
        let engine = Engine::new(config);
        let mut terminate = signal(SignalKind::terminate())?;
        tracing::info!(socket = %path.display(), "ready");
        loop {
            tokio::select! {
                accepted = listener.accept() => match accepted {
                    Ok((mut stream, _)) => {
                        let engine = Arc::clone(&engine);
                        tokio::spawn(async move {
                            if stream.write_u8(HELLO).await.is_ok() {
                                let _ = engine.serve(stream).await;
                            }
                        });
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "accept");
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                },
                _ = terminate.recv() => break,
                _ = tokio::signal::ctrl_c() => break,
            }
        }
        let _ = std::fs::remove_file(&path);
        engine.shut_down(Duration::from_secs(4)).await;
        Ok(())
    }
}

#[cfg(not(unix))]
pub fn socket(_config: &ConfigFile) -> Option<PathBuf> {
    None
}

#[cfg(not(unix))]
pub async fn connect(_socket: &Path) -> Option<Stream> {
    None
}

#[cfg(not(unix))]
pub async fn serve(_config: Arc<ConfigFile>) -> Result<()> {
    Err(crate::error::Error::usage(
        "the shared service needs Unix sockets: on Windows each process keeps its own connections",
    ))
}
