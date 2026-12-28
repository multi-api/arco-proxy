//! The session's part of [`crate::fuzzing`].

use std::hint::black_box;

use super::extended::{self, Request};
use super::params::{self, SessionParams};
use super::statements::{self, StatementKey};
use super::stream::FrontendReader;
use crate::protocol::{CodecError, Message};

pub(crate) fn frontend_messages(bytes: &[u8], max: usize) -> (Vec<Message>, Option<CodecError>) {
    let mut reader = FrontendReader::holding(bytes);
    let mut messages = Vec::new();
    loop {
        match reader.try_next(max) {
            Ok(Some(m)) => messages.push(m),
            Ok(None) => return (messages, None),
            Err(e) => return (messages, Some(e)),
        }
    }
}

pub(crate) fn client_message(msg: &Message) {
    statement(extended::query_text(msg));
    extended::parse_any(msg);
    let key = StatementKey::from_bytes([7; 32]);
    if let Ok(Request::Parse { body, .. }) = extended::decode(msg.clone(), &key, None) {
        statement(body.query());
        body.message("name");
    }
}

pub(crate) fn startup_parameters(params: &[(String, String)]) {
    if let Ok(state) = params::startup_state(params) {
        SessionParams::new(state).search_path();
    }
}

pub(crate) fn statement(sql: &[u8]) {
    CLASSIFIERS.iter().for_each(|(_, run)| run(sql));
}

/// A classifier and its name.
pub(crate) type Classifier = (&'static str, fn(&[u8]));

/// Everything that looks into the text of a statement, one by one.
pub(crate) const CLASSIFIERS: [Classifier; 4] = [
    ("set", |sql| drop(black_box(params::classify_bytes(sql)))),
    ("deallocate", |sql| {
        drop(black_box(statements::parse_deallocate(sql)))
    }),
    ("server names", |sql| {
        black_box(statements::touches_server_names(sql));
    }),
    ("transaction exit", |sql| {
        black_box(statements::is_transaction_exit(sql));
    }),
];
