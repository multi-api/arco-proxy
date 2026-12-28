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

/// The messages of a batch as a session holds them, each read from a segment of its own.
pub fn received(segments: &[bytes::Bytes]) -> Vec<Message> {
    session::received(segments)
}

/// What a session keeps of a batch until the server answers it.
pub struct Unanswered(crate::session::fuzzing::Replies);

/// What a session keeps of the statements of a transaction that stays open, to measure it.
pub struct Transaction(session::Transaction);

impl Transaction {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self(session::Transaction::new())
    }

    /// Of a client that has set a `search_path` of that many bytes.
    pub fn with_search_path(len: usize) -> Self {
        Self(session::Transaction::with_search_path(len))
    }

    /// What a batch would count against `memory_limit`.
    pub fn counted(&self, messages: Vec<Message>) -> usize {
        self.0.counted(messages)
    }

    /// The part of [`Self::counted`] that stays until the batch is answered.
    pub fn counted_unanswered(&self, messages: Vec<Message>) -> usize {
        self.0.counted_unanswered(messages)
    }

    /// Plans a batch and returns what is kept of it once it is written.
    pub fn unanswered(&mut self, messages: Vec<Message>) -> Unanswered {
        Unanswered(self.0.unanswered(messages))
    }

    /// The server refuses the first message of such a batch, so that all of it is taken back.
    pub fn refuse(&mut self, unanswered: Unanswered) {
        self.0.refuse(unanswered.0);
    }

    /// Plans a batch up to where it would be sent. Returns the number of replies awaited.
    pub fn batch(&mut self, messages: Vec<Message>) -> usize {
        self.0.batch(messages)
    }

    /// A simple Query that the server answers with the tag `SET`.
    pub fn set(&mut self, sql: &[u8]) {
        self.0.set(sql);
    }

    /// A simple Query `COMMIT` that leaves the connection in `status`: `T` with `AND CHAIN`.
    pub fn commit(&mut self, status: u8) {
        self.0.commit(status);
    }

    /// Whether the connection has to be reset.
    pub fn is_dirty(&self) -> bool {
        self.0.is_dirty()
    }
}
