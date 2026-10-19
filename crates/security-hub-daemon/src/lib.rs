//! Privileged local helper for Linux Security Hub.
//!
//! The daemon is intentionally independent of Tauri/WebKit and refuses
//! production startup unless it runs as root.

pub mod auth;
pub mod operations;
pub mod runner;
pub mod server;

pub use operations::{DaemonContext, Tools};
pub use server::{run, ServerConfig};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
