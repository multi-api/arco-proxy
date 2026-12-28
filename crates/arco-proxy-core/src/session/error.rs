use std::fmt;

use crate::protocol::CodecError;

/// Why a session ended abnormally. Messages are fixed text: never a password, query or server-provided string.
#[derive(Debug)]
pub enum SessionError {
    /// The client connection failed or closed in the middle of a message.
    Client(std::io::ErrorKind),
    /// The client broke the protocol.
    Protocol(&'static str),
    /// Startup and authentication took longer than `startup_timeout`.
    StartupTimeout,
    /// The client did not accept a whole chunk of output (at most 64 KiB), or sent nothing, within the time the named
    /// setting allows, or a long message did not arrive in time.
    ClientTimeout(&'static str),
    /// The TLS handshake with the client failed.
    Tls,
    /// The client failed SCRAM authentication (wrong password or unknown database/user).
    AuthFailed,
    /// Refused at login: too many clients, too many failures, TLS required, an unsupported startup parameter.
    Refused(&'static str),
    /// A server connection could not be opened, or was lost while in use.
    Server(&'static str),
    /// The client could not be answered because a message to it was partly sent.
    CutShort,
    /// The client's pool was removed from the configuration.
    PoolRemoved,
    /// The proxy is shutting down.
    ShuttingDown,
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Client(kind) => write!(f, "client connection error: {kind}"),
            Self::Protocol(m) => write!(f, "client protocol violation: {m}"),
            Self::StartupTimeout => {
                f.write_str("client did not finish startup within startup_timeout")
            }
            Self::ClientTimeout(setting) => write!(f, "client closed after {setting}"),
            Self::Tls => f.write_str("TLS handshake with the client failed"),
            Self::AuthFailed => f.write_str("client authentication failed"),
            Self::Refused(m) => write!(f, "client refused: {m}"),
            Self::Server(m) => write!(f, "server connection: {m}"),
            Self::CutShort => f.write_str("a message to the client was cut short"),
            Self::PoolRemoved => f.write_str("the pool of the client was removed"),
            Self::ShuttingDown => f.write_str("the proxy is shutting down"),
        }
    }
}

impl std::error::Error for SessionError {}

impl From<std::io::Error> for SessionError {
    fn from(e: std::io::Error) -> Self {
        Self::Client(e.kind())
    }
}

impl From<CodecError> for SessionError {
    fn from(e: CodecError) -> Self {
        match e {
            CodecError::Io(e) => Self::Client(e.kind()),
            CodecError::TooLarge { .. } => Self::Protocol("message too large"),
            CodecError::Malformed(m) => Self::Protocol(m),
        }
    }
}
