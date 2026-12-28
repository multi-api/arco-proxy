//! The parsers of untrusted bytes that are private, for `tests/random_input.rs` and `fuzz/`. Not part of the API.

use crate::protocol::{CodecError, Message};
use crate::session::fuzzing as session;
use crate::{admin, server};

/// Every message in `bytes` as the session splits them, and the error that ends them.
pub fn frontend_messages(bytes: &[u8], max: usize) -> (Vec<Message>, Option<CodecError>) {
    session::frontend_messages(bytes, max)
}

/// What the session reads of a message of a client.
pub fn client_message(msg: &Message) {
    session::client_message(msg);
}

/// What the proxy reads of a message of a server.
pub fn server_message(msg: &Message) {
    server::parse_any(msg);
}

/// What the session reads of the parameters of a startup packet.
pub fn startup_parameters(params: &[(String, String)]) {
    session::startup_parameters(params);
}

/// Everything that looks into the text of a statement.
pub fn statement(sql: &[u8]) {
    session::statement(sql);
}

/// The parts of [`statement`], by name.
pub fn classifiers() -> [(&'static str, impl Fn(&[u8]) + Copy); 4] {
    session::CLASSIFIERS
}

/// A command of the admin console.
pub fn console_command(sql: &str) {
    admin::parse_any(sql);
}
