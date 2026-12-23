//! One error type, worded for the agent that has to act on it.

use serde::{Deserialize, Serialize};

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// What stopped a call. It says whether anything ran on the host, which is
/// what decides if the same call can be sent again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    /// A guard, or the user, said no. Nothing ran.
    Blocked,
    /// The arguments or the config are wrong. Nothing ran.
    Usage,
    /// No usable connection to the host. Nothing ran.
    Connect,
    /// The connection died while something was running there.
    Lost,
    /// The host or this machine refused the operation.
    Failed,
}

/// Crosses the socket of the shared service as is, hence the plain fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{text}")]
pub struct Error {
    pub kind: Kind,
    pub text: String,
}

impl Error {
    pub fn new(kind: Kind, text: impl Into<String>) -> Self {
        Self {
            kind,
            text: text.into(),
        }
    }

    /// `why` is the rule that fired, by the name it has in the config.
    pub fn blocked(rule: &str, why: impl std::fmt::Display) -> Self {
        Self::new(Kind::Blocked, format!("blocked by guard '{rule}': {why}"))
    }

    pub fn usage(text: impl Into<String>) -> Self {
        Self::new(Kind::Usage, text)
    }

    pub fn connect(text: impl Into<String>) -> Self {
        Self::new(Kind::Connect, text)
    }

    pub fn lost(text: impl Into<String>) -> Self {
        Self::new(Kind::Lost, text)
    }

    pub fn failed(text: impl Into<String>) -> Self {
        Self::new(Kind::Failed, text)
    }
}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Self::failed(e.to_string())
    }
}
