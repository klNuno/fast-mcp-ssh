//! A port of this machine that leads to one a host can reach.

use std::net::SocketAddr;
use std::sync::Arc;

use tokio::net::TcpListener;

use crate::client::Client;
use crate::engine::proto::Request;
use crate::error::{Error, Result};

const BUFFER: usize = 64 * 1024;

pub struct Forward {
    pub local: SocketAddr,
    listener: TcpListener,
    client: Arc<Client>,
    request: Request,
}

/// `to` is `5432` or `db.lan:5432`, as the host sees them.
pub async fn open(client: Arc<Client>, host: &str, to: &str, local: u16) -> Result<Forward> {
    let (addr, port) = split(to)?;
    let request = Request::Tcp {
        host: host.to_string(),
        addr,
        port,
    };
    // A first connection, to say now what would not work later.
    client.ask(&request).await?;
    let trouble = |e| Error::failed(format!("port {local} of this machine: {e}"));
    let listener = TcpListener::bind(("127.0.0.1", local))
        .await
        .map_err(trouble)?;
    Ok(Forward {
        local: listener.local_addr().map_err(trouble)?,
        listener,
        client,
        request,
    })
}

impl Forward {
    /// Serves until it is dropped.
    pub async fn run(self) {
        loop {
            let (mut socket, _) = match self.listener.accept().await {
                Ok(accepted) => accepted,
                Err(e) => {
                    tracing::warn!(error = %e, "forward");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                }
            };
            let (client, request) = (Arc::clone(&self.client), self.request.clone());
            tokio::spawn(async move {
                let _ = socket.set_nodelay(true);
                match client.ask(&request).await {
                    Ok((_, mut stream)) => {
                        let _ = tokio::io::copy_bidirectional_with_sizes(
                            &mut socket,
                            &mut stream,
                            BUFFER,
                            BUFFER,
                        )
                        .await;
                    }
                    Err(e) => tracing::warn!(error = %e, "forward"),
                }
            });
        }
    }
}

fn split(to: &str) -> Result<(String, u16)> {
    let (addr, port) = to.trim().rsplit_once(':').unwrap_or(("localhost", to));
    let addr = addr.trim_start_matches('[').trim_end_matches(']');
    match port.trim().parse() {
        Ok(port) if port > 0 && !addr.is_empty() => Ok((addr.to_string(), port)),
        _ => Err(Error::usage(format!(
            "`to` is \"port\" or \"address:port\", not \"{to}\""
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bare_port_is_on_the_host_itself() {
        assert_eq!(split("5432").unwrap(), ("localhost".into(), 5432));
        assert_eq!(split("db.lan:80").unwrap(), ("db.lan".into(), 80));
        assert_eq!(split("[::1]:80").unwrap(), ("::1".into(), 80));
        for wrong in ["", "db", "db:", "db:0", "db:99999", ":80"] {
            assert!(split(wrong).is_err(), "{wrong}");
        }
    }
}
