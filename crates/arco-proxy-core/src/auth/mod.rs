//! Authentication primitives: SCRAM-SHA-256 for both roles and the MD5 response toward the server. Sans-I/O.

mod md5;
mod scram;

pub use md5::md5_response;
pub use scram::{ScramClient, ScramServer, ScramVerifier};

/// Why an authentication exchange failed. Carries no secret material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    /// The message is not a valid SCRAM message, or arrived out of order.
    Malformed,
    /// The client proof does not match the verifier.
    BadProof,
    /// The server signature does not match the expected one.
    ServerSignatureMismatch,
    /// Channel binding was requested; only SCRAM-SHA-256 without -PLUS is supported.
    UnsupportedMechanism,
}

impl std::fmt::Display for AuthError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "malformed SCRAM message",
            Self::BadProof => "password authentication failed",
            Self::ServerSignatureMismatch => "server signature mismatch",
            Self::UnsupportedMechanism => "unsupported SASL mechanism or channel binding",
        })
    }
}

impl std::error::Error for AuthError {}
