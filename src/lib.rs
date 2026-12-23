// Anything written to stdout outside of the rmcp transport corrupts the MCP
// JSON-RPC framing: the client silently disconnects. These deny lints make
// the build fail before that happens.
#![deny(clippy::print_stdout, clippy::print_stderr)]
#![doc = include_str!("../README.md")]
//!
//! # Library API
//!
//! The shipped artifact is the `fast-mcp-ssh` binary. These modules are public
//! so the internals are documented and reusable, not because they are a stable
//! surface: they can change in any release without a major version bump.

pub mod audit;
pub mod cli;
pub mod client;
pub mod config;
pub mod confirm;
pub mod engine;
pub mod error;
pub mod exec;
pub mod files;
pub mod forward;
pub mod gate;
pub mod guards;
pub mod hub;
pub mod known_hosts;
pub mod mcp;
pub mod output;
pub mod remote;
pub mod ssh_config;
pub mod tools;
