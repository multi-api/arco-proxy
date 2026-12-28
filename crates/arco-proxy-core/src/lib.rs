//! Core library of arco-proxy, a PostgreSQL connection pooler.
#![forbid(unsafe_code)]

pub mod admin;
pub mod auth;
pub mod cancel;
pub mod config;
pub mod connector;
#[doc(hidden)]
pub mod fuzzing;
pub mod log;
pub mod memory;
pub mod pool;
pub mod protocol;
pub mod secret;
pub mod server;
pub mod session;
mod sockopt;
pub mod stats;

pub use auth::{AuthError, ScramClient, ScramServer, ScramVerifier, md5_response};
pub use secret::Secret;
