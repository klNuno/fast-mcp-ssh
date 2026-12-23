//! The shared service: one engine for every session and every script of this
//! user, so that none of them pays for a login and jobs outlive them.
//!
//! It is optional. Nothing changes for a caller when it is absent, except
//! that its connections are its own.

use std::sync::Arc;

use crate::client::Stream;
use crate::config::ConfigFile;
use crate::error::Result;

#[cfg(unix)]
pub use unix::{connect, serve};

#[cfg(unix)]
mod unix {
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::time::Duration;

    use tokio::net::{UnixListener, UnixStream};
    use tokio::signal::unix::{SignalKind, signal};

    use super::{Arc, ConfigFile, Result, Stream};
    use crate::config::config_dir;
    use crate::engine::{Engine, proto};
    use crate::error::Error;

    /// The version of the protocol is in the name: during an update, old
    /// clients and the new service do not see each other.
    fn socket() -> PathBuf {
        config_dir().join(format!("hub.v{}.sock", proto::VERSION))
    }

    pub async fn connect() -> Option<Stream> {
        let stream = UnixStream::connect(socket()).await.ok()?;
        Some(Box::new(stream))
    }

    /// Serves until SIGTERM or Ctrl-C.
    pub async fn serve(config: Arc<ConfigFile>) -> Result<()> {
        let path = socket();
        if connect().await.is_some() {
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
                    Ok((stream, _)) => {
                        tokio::spawn(Arc::clone(&engine).serve(stream));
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
pub async fn connect() -> Option<Stream> {
    None
}

#[cfg(not(unix))]
pub async fn serve(_config: Arc<ConfigFile>) -> Result<()> {
    Err(crate::error::Error::usage(
        "the shared service needs Unix sockets: on Windows each process keeps its own connections",
    ))
}
