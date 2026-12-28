//! The session's part of [`crate::fuzzing`].

use std::collections::{BTreeSet, HashMap};
use std::hint::black_box;
use std::io;
use std::pin::{Pin, pin};
use std::task::{Context, Poll, Waker};

use bytes::{Bytes, BytesMut};
use tokio::io::{AsyncRead, ReadBuf};

pub(crate) use super::extended::Replies;
use super::extended::{self, Plan, Request, Start};
use super::params::{self, ServerSession, SessionParams};
use super::statements::{
    self, BatchPath, ClientStatements, PathInForce, ServerStatements, StatementKey,
};
use super::stream::FrontendReader;
use crate::protocol::{CodecError, MAX_MESSAGE_LEN, Message, error_response};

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

/// A stream on which no read gives bytes of more than one segment.
struct Segments<'a>(std::slice::Iter<'a, Bytes>, &'a [u8]);

impl AsyncRead for Segments<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.1.is_empty() {
            self.1 = self.0.next().map_or(&[], |segment| &segment[..]);
        }
        let (now, later) = self.1.split_at(self.1.len().min(buf.remaining()));
        buf.put_slice(now);
        self.1 = later;
        Poll::Ready(Ok(()))
    }
}

/// See [`crate::fuzzing::received`].
pub(crate) fn received(segments: &[Bytes]) -> Vec<Message> {
    let mut stream = Segments(segments.iter(), &[]);
    let mut reader = FrontendReader::new();
    let mut messages = Vec::with_capacity(segments.len());
    let mut cx = Context::from_waker(Waker::noop());
    while let Poll::Ready(Ok(Some(m))) =
        pin!(reader.read(&mut stream, MAX_MESSAGE_LEN)).poll(&mut cx)
    {
        messages.push(extended::detached(m));
    }
    messages
}

pub(crate) fn client_message(msg: &Message) {
    statement(extended::query_text(msg));
    extended::parse_any(msg);
    let key = StatementKey::from_bytes([7; 32]);
    if let Ok(Request::Parse { body, .. }) =
        extended::decode(msg.clone(), &key, PathInForce::Default)
    {
        statement(body.query());
        body.message("name");
    }
}

pub(crate) fn startup_parameters(params: &[(String, String)]) {
    if let Ok(state) = params::startup_state(params) {
        SessionParams::new(state).search_path(None);
    }
}

pub(crate) fn statement(sql: &[u8]) {
    CLASSIFIERS.iter().for_each(|(_, run)| run(sql));
}

/// A classifier and its name.
pub(crate) type Classifier = (&'static str, fn(&[u8]));

/// Everything that looks into the text of a statement, one by one.
pub(crate) const CLASSIFIERS: [Classifier; 5] = [
    ("set", |sql| drop(black_box(params::classify_bytes(sql)))),
    ("deallocate", |sql| {
        drop(black_box(statements::parse_deallocate(sql)))
    }),
    ("server names", |sql| {
        black_box(statements::touches_server_names(sql));
    }),
    ("shifts", |sql| {
        black_box(statements::shifts_names(sql));
    }),
    ("transaction exit", |sql| {
        black_box(statements::is_transaction_exit(sql));
    }),
];

/// See [`crate::fuzzing::SETTINGS_ANSWER_BYTES`].
pub(crate) const SETTINGS_ANSWER_BYTES: usize = params::MAX_ANSWER_BYTES;

pub(crate) fn settings_question(names: &BTreeSet<String>) -> Option<String> {
    params::question(names, crate::protocol::MAX_MESSAGE_LEN)
}

pub(crate) fn settings_answer(
    names: &BTreeSet<String>,
    rows: Vec<Vec<Option<Bytes>>>,
    startup: &params::ParamState,
) -> Option<params::ParamState> {
    params::answer_of_the_server(names, rows, startup)
}

/// What a session keeps of the statements of a transaction that stays open.
pub(crate) struct Transaction {
    params: SessionParams,
    server: ServerSession,
    client: ClientStatements,
    prepared: ServerStatements,
    /// The client's `search_path`.
    path: Option<String>,
}

impl Transaction {
    pub(crate) fn new() -> Self {
        Self {
            params: SessionParams::new(params::ParamState::default()),
            server: ServerSession::default(),
            client: ClientStatements::new(),
            prepared: ServerStatements::new(200),
            path: None,
        }
    }

    /// The client has set a `search_path` of that many bytes.
    pub(crate) fn with_search_path(len: usize) -> Self {
        Self {
            path: Some("p".repeat(len)),
            ..Self::new()
        }
    }

    fn batch_path(&self, key: &StatementKey) -> BatchPath {
        BatchPath::new(key, self.path.as_deref().into(), false)
    }

    fn decode(&self, messages: Vec<Message>) -> Vec<Request> {
        let key = StatementKey::from_bytes([7; 32]);
        let path = self.batch_path(&key);
        let decode = |m| extended::decode(m, &key, path.now()).expect("a valid message");
        messages.into_iter().map(decode).collect()
    }

    /// What a batch would count against `memory_limit`.
    pub(crate) fn counted(&self, messages: Vec<Message>) -> usize {
        let held: usize = messages.iter().map(extended::memory_cost).sum();
        let reqs = self.decode(messages);
        held + reqs.iter().map(Request::effect_cost).sum::<usize>() + self.repreparing(&reqs).all
    }

    fn repreparing(&self, reqs: &[Request]) -> extended::PlanCost {
        let unsettled = self.params.may_unsettle();
        extended::repreparing_cost(reqs, &self.client, 200, unsettled)
    }

    /// The part of [`Self::counted`] that stays until the batch is answered.
    pub(crate) fn counted_unanswered(&self, messages: Vec<Message>) -> usize {
        let reqs = self.decode(messages);
        // Those that are stored have their own reservation.
        let mut stored = 0;
        let mut names = HashMap::new();
        for r in &reqs {
            match r {
                Request::Parse { name, body, .. } if !name.is_empty() => {
                    let used = names.entry(name).or_insert(self.client.contains(name));
                    if !std::mem::replace(used, true) {
                        stored += statements::kept_cost(name, body);
                    }
                }
                Request::Close { name, .. } => drop(names.insert(name, false)),
                _ => {}
            }
        }
        extended::unanswered_cost(&reqs) + self.repreparing(&reqs).unanswered + stored
    }

    /// Plans a batch as the session does and keeps what it keeps once the batch is written.
    pub(crate) fn unanswered(&mut self, messages: Vec<Message>) -> Replies {
        let mut replies = Replies::default();
        replies.push(self.plan(messages).slots);
        replies
    }

    /// The server refuses the first message of a batch that waits, so that all of it is taken back.
    pub(crate) fn refuse(&mut self, mut replies: Replies) {
        let error = error_response("ERROR", "22012", "division by zero");
        let error = Message {
            tag: b'E',
            payload: error.slice(5..),
        };
        let (out, client) = (&mut BytesMut::new(), &mut self.client);
        let event = replies.on_server(&error, false, out, client, &mut self.prepared);
        assert!(event.is_ok() && !replies.awaiting());
    }

    /// Plans a batch as the session does, up to where it would be sent. Returns the number of replies awaited.
    pub(crate) fn batch(&mut self, messages: Vec<Message>) -> usize {
        black_box(self.plan(messages)).slots.len()
    }

    fn plan(&mut self, messages: Vec<Message>) -> Plan {
        let reqs = self.decode(messages);
        let key = StatementKey::from_bytes([7; 32]);
        let start = Start {
            failed_tx: false,
            key: &key,
            path: self.batch_path(&key),
            closes: true,
        };
        let tags = self.params.tag_batch(&reqs, &self.client, &mut self.server);
        let (client, prepared) = (&mut self.client, &mut self.prepared);
        let mut plan = extended::plan(&reqs, client, prepared, start, &tags, false);
        plan.tag_executes(tags.sets);
        plan
    }

    /// A simple Query that the server answers with the tag `SET`.
    pub(crate) fn set(&mut self, sql: &[u8]) {
        self.params.start_query(sql);
        for (tag, payload) in [(b'C', &b"SET\0"[..]), (b'Z', b"T")] {
            let payload = bytes::Bytes::from_static(payload);
            let reply = Message { tag, payload };
            self.params.on_query_reply(&reply, &mut self.server);
        }
    }

    /// A simple Query `COMMIT` that leaves the connection in `status`: `T` with `AND CHAIN`.
    pub(crate) fn commit(&mut self, status: u8) {
        self.params.start_query(b"commit");
        for (tag, payload) in [(b'C', &b"COMMIT\0"[..]), (b'Z', &[status])] {
            let payload = bytes::Bytes::copy_from_slice(payload);
            let reply = Message { tag, payload };
            self.params.on_query_reply(&reply, &mut self.server);
        }
    }

    /// Whether the connection has to be reset.
    pub(crate) fn is_dirty(&self) -> bool {
        self.server.is_dirty()
    }
}
