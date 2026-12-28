//! Prepared statements in transaction pooling.
//!
//! A client's named statements live in its [`ClientStatements`] (client name -> statement). On the server the proxy
//! prepares each distinct statement once per server connection under a name derived from its content and a
//! per-process secret, [`StatementId::server_name`], so clients of the same pool share them; [`ServerStatements`]
//! records which ones a server connection has, bounded by `prepared_cache_size` with least-recently-used eviction.
//! A server connection never leaves its pool, so statements are only ever shared between clients of one pool.
//!
//! Nothing here logs or formats query text: `Debug` shows neither SQL nor statement names.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::ops::Deref;
use std::sync::Arc;

use bytes::{BufMut, Bytes, BytesMut};
use hmac::{Hmac, Mac};
use rand::TryRngCore;
use rand::rngs::OsRng;
use sha2::Sha256;
use zeroize::Zeroizing;

use super::params::Effect;
use crate::memory::Reservation;
use crate::protocol::{Message, write_message};
use crate::server::BY_REFERENCE;

/// Named statements one client may hold at once. A `Parse` beyond it fails with `53400`.
pub const MAX_CLIENT_STATEMENTS: usize = 10_000;
/// Bytes of named statements (name, query text and parameter types) one client may hold. A `Parse` beyond it
/// fails with `53400`.
pub const MAX_CLIENT_STATEMENT_BYTES: usize = 64 * 1024 * 1024;

/// The per-process secret that makes server-side statement names unpredictable. Not shown by `Debug`; zeroed on
/// drop.
pub struct StatementKey(Zeroizing<[u8; 32]>);

impl StatementKey {
    /// A fresh key from the operating system's random number generator.
    pub fn random() -> Option<Self> {
        let mut key = Zeroizing::new([0u8; 32]);
        OsRng.try_fill_bytes(&mut key[..]).ok()?;
        Some(Self(key))
    }

    pub fn from_bytes(key: [u8; 32]) -> Self {
        Self(Zeroizing::new(key))
    }

    /// What stands for the `search_path` of a client in the ids of its statements: a long one is read once for a batch, not
    /// for each `Parse`. The digest is longer than any path that stands for itself.
    pub(crate) fn path<'a>(&self, search_path: &'a str) -> Cow<'a, str> {
        if search_path.len() <= 64 {
            return Cow::Borrowed(search_path);
        }
        let mut h = Hmac::<Sha256>::new_from_slice(&self.0[..]).expect("HMAC takes any key length");
        h.update(search_path.as_bytes());
        let mut out = String::from("digest");
        for b in h.finalize().into_bytes() {
            out.push_str(&format!("{b:02x}"));
        }
        Cow::Owned(out)
    }
}

impl fmt::Debug for StatementKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StatementKey(..)")
    }
}

/// Identifies a statement by its content: HMAC-SHA-256 under the process's [`StatementKey`] over the query text, the
/// parameter type OIDs and the client's `search_path` when it prepared the statement, truncated to 64 bits. The same
/// text under the same search path gives the same id for every client of the process; clients with different search
/// paths, whose names may resolve to differently shaped tables, never share a server-side statement. Without the key
/// nobody can predict the id, or the server-side name, of a statement.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StatementId(u64);

impl StatementId {
    fn of(
        key: &StatementKey,
        query: &[u8],
        param_types: &[u32],
        search_path: Option<&str>,
    ) -> Self {
        let mut h =
            <Hmac<Sha256> as Mac>::new_from_slice(&key.0[..]).expect("HMAC takes any key length");
        // Length prefixes keep (text, types, path) triples from colliding by concatenation.
        h.update(&(query.len() as u64).to_be_bytes());
        h.update(query);
        h.update(&(param_types.len() as u64).to_be_bytes());
        for t in param_types {
            h.update(&t.to_be_bytes());
        }
        // No tracked value (the server's default) is told apart from every value, the empty one included.
        match search_path {
            None => h.update(&[0]),
            Some(path) => {
                h.update(&[1]);
                h.update(&(path.len() as u64).to_be_bytes());
                h.update(path.as_bytes());
            }
        }
        let d = h.finalize().into_bytes();
        Self(u64::from_be_bytes([
            d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7],
        ]))
    }

    /// The statement's name on the server: `ARCO_` and 16 lowercase hex digits.
    pub fn server_name(&self) -> String {
        format!("ARCO_{:016x}", self.0)
    }
}

impl fmt::Debug for StatementId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "StatementId({:016x})", self.0)
    }
}

/// A `Parse` message without its statement name: query text and parameter types. `Debug` omits the text.
#[derive(Clone, PartialEq, Eq)]
pub struct ParseBody {
    id: StatementId,
    /// The payload after the name: query, NUL, parameter count, OIDs.
    tail: Bytes,
    /// Of a named statement, which is bound again and again.
    effect: Option<Effect>,
}

impl ParseBody {
    /// Splits a `Parse` payload into the statement name (raw bytes, as on the wire) and the body; `None` if it is
    /// malformed. `search_path`: the client's value in force (as SQL text), `None` if it never set one.
    ///
    /// The parts are slices of `payload`, so what is stored keeps its whole buffer: it must hold nothing else.
    pub fn decode(
        payload: &Bytes,
        key: &StatementKey,
        search_path: Option<&str>,
    ) -> Option<(Bytes, ParseBody)> {
        let (name, rest) = split_cstr(payload)?;
        let (query, after) = split_cstr(rest)?;
        let count = i16::from_be_bytes([*after.first()?, *after.get(1)?]);
        let types = &after[2..];
        if count < 0 || types.len() != count as usize * 4 {
            return None;
        }
        let oids: Vec<u32> = types
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_be_bytes(*c))
            .collect();
        let body = ParseBody {
            id: StatementId::of(key, query, &oids, search_path),
            tail: payload.slice_ref(rest),
            effect: (!name.is_empty()).then(|| Effect::of(query)),
        };
        Some((payload.slice_ref(name), body))
    }

    pub fn id(&self) -> StatementId {
        self.id
    }

    /// What a named statement does to session parameters.
    pub(crate) fn effect(&self) -> Option<&Effect> {
        self.effect.as_ref()
    }

    /// The query text, which is looked through for its end. Never to be logged or formatted.
    pub fn query(&self) -> &[u8] {
        split_cstr(&self.tail).map_or(&[][..], |(q, _)| q)
    }

    /// A framed `Parse` that prepares this statement under `name`.
    pub fn message(&self, name: &str) -> Bytes {
        let [head, tail] = self.message_parts(name);
        let mut out = BytesMut::with_capacity(head.len() + tail.len());
        out.put_slice(&head);
        out.put_slice(&tail);
        out.freeze()
    }

    /// [`ParseBody::message`] in two parts, the second sharing the stored text instead of copying it.
    pub(crate) fn message_parts(&self, name: &str) -> [Bytes; 2] {
        let len = 4 + name.len() + 1 + self.tail.len();
        let mut head = BytesMut::with_capacity(5 + name.len() + 1);
        head.put_u8(b'P');
        head.put_u32(len as u32);
        put_cstr(&mut head, name.as_bytes());
        [head.freeze(), self.tail.clone()]
    }

    /// Bytes this body costs a client's budget: text and parameter types.
    fn cost(&self) -> usize {
        self.tail.len()
    }
}

impl fmt::Debug for ParseBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParseBody")
            .field("id", &self.id)
            .field("len", &self.tail.len())
            .finish()
    }
}

/// A stored statement body and the bytes of the node's memory budget it holds, given back when the last reference
/// (the client's entry, the undo record of a `Close` not yet answered, or the batch that brought it) goes.
pub struct Stored {
    body: ParseBody,
    _memory: Option<Arc<Reservation>>,
}

impl Deref for Stored {
    type Target = ParseBody;

    fn deref(&self) -> &ParseBody {
        &self.body
    }
}

type Entry = (StatementId, Arc<Stored>);

/// One client's named statements: client name (raw bytes) -> (id, body). Bounded by the session through
/// [`ClientStatements::fits`]: at most [`MAX_CLIENT_STATEMENTS`] names and [`MAX_CLIENT_STATEMENT_BYTES`] bytes.
#[derive(Default)]
pub struct ClientStatements {
    map: HashMap<Bytes, Entry>,
    /// Sum of name and body bytes of the entries.
    bytes: usize,
    /// Bumped by `clear`, so that undo records taken before it are ignored.
    generation: u64,
}

impl fmt::Debug for ClientStatements {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientStatements")
            .field("len", &self.map.len())
            .field("bytes", &self.bytes)
            .finish()
    }
}

impl ClientStatements {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records `parse` under `client_name`, replacing any entry of that name.
    pub fn insert(&mut self, client_name: &[u8], parse: ParseBody) -> StatementId {
        self.insert_reserved(Bytes::copy_from_slice(client_name), parse, None)
    }

    /// [`ClientStatements::insert`] with the budget reservation of its [`stored_cost`].
    pub(crate) fn insert_reserved(
        &mut self,
        client_name: Bytes,
        parse: ParseBody,
        memory: Option<Arc<Reservation>>,
    ) -> StatementId {
        let id = parse.id;
        let stored = Stored {
            body: parse,
            _memory: memory,
        };
        self.restore(client_name, (id, Arc::new(stored)));
        id
    }

    pub fn get(&self, client_name: &[u8]) -> Option<Entry> {
        self.map.get(client_name).cloned()
    }

    /// The statement `client_name` stands for.
    pub(crate) fn id(&self, client_name: &[u8]) -> Option<StatementId> {
        self.map.get(client_name).map(|(id, _)| *id)
    }

    /// [`ParseBody::effect`] of the statement `client_name` stands for.
    pub(crate) fn effect(&self, client_name: &[u8]) -> Option<&Effect> {
        self.map.get(client_name)?.1.effect()
    }

    pub fn contains(&self, client_name: &[u8]) -> bool {
        self.map.contains_key(client_name)
    }

    /// Forgets `client_name`; whether it existed.
    pub fn remove(&mut self, client_name: &[u8]) -> bool {
        self.take(client_name).is_some()
    }

    pub fn clear(&mut self) {
        self.map.clear();
        self.bytes = 0;
        self.generation += 1;
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Bytes held: names, query texts and parameter types.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    /// Whether `parse` under the new name `client_name` stays within both limits.
    pub fn fits(&self, client_name: &[u8], parse: &ParseBody) -> bool {
        self.map.len() < MAX_CLIENT_STATEMENTS
            && self.bytes + stored_cost(client_name, parse) <= MAX_CLIENT_STATEMENT_BYTES
    }

    /// Removes `client_name`. Its entry comes with the name it was stored under, for [`Self::restore`]: that one shares the
    /// buffer of the text, while `client_name` may keep another.
    pub(crate) fn take(&mut self, client_name: &[u8]) -> Option<(Bytes, Entry)> {
        let (name, entry) = self.map.remove_entry(client_name)?;
        self.bytes -= name.len() + entry.1.cost();
        Some((name, entry))
    }

    pub(crate) fn restore(&mut self, client_name: Bytes, entry: Entry) {
        let name_len = client_name.len();
        self.bytes += name_len + entry.1.cost();
        if let Some(old) = self.map.insert(client_name, entry) {
            self.bytes -= name_len + old.1.cost();
        }
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }
}

/// What a stored statement takes beyond its [`stored_cost`]: its place in the map, with what a table keeps free, and its
/// two shared records. `tests/classifier_cost.rs` measures it.
pub(crate) const STATEMENT_OVERHEAD: usize = 400;

/// Bytes a named statement costs: its client name, query text and parameter types.
pub(crate) fn stored_cost(client_name: &[u8], parse: &ParseBody) -> usize {
    client_name.len() + parse.cost()
}

/// What a stored statement takes of the node's budget.
pub(crate) fn kept_cost(client_name: &[u8], parse: &ParseBody) -> usize {
    stored_cost(client_name, parse) + STATEMENT_OVERHEAD + parse.effect().map_or(0, Effect::cost)
}

/// The statements one server connection has prepared, least recently used first out. It lives on the server
/// connection and goes away with it.
pub struct ServerStatements {
    capacity: usize,
    clock: u64,
    last_use: HashMap<StatementId, u64>,
    by_age: BTreeMap<u64, StatementId>,
    /// Bumped by `clear`, so that undo records taken before it are ignored.
    generation: u64,
}

impl fmt::Debug for ServerStatements {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServerStatements")
            .field("len", &self.last_use.len())
            .field("capacity", &self.capacity)
            .finish()
    }
}

impl ServerStatements {
    /// A cache of at most `capacity` statements (at least one).
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            clock: 0,
            last_use: HashMap::new(),
            by_age: BTreeMap::new(),
            generation: 0,
        }
    }

    /// Whether the server has `id`; a hit counts as a use.
    pub fn contains(&mut self, id: StatementId) -> bool {
        if !self.last_use.contains_key(&id) {
            return false;
        }
        self.touch(id);
        true
    }

    /// Records `id` as prepared; returns the statement evicted to make room, which the caller must close on the
    /// server.
    pub fn insert(&mut self, id: StatementId) -> Option<StatementId> {
        if self.last_use.contains_key(&id) {
            self.touch(id);
            return None;
        }
        let evicted = if self.last_use.len() >= self.capacity {
            let (_, oldest) = self.by_age.pop_first()?;
            self.last_use.remove(&oldest);
            Some(oldest)
        } else {
            None
        };
        self.clock += 1;
        self.last_use.insert(id, self.clock);
        self.by_age.insert(self.clock, id);
        evicted
    }

    pub fn clear(&mut self) {
        self.last_use.clear();
        self.by_age.clear();
        self.generation += 1;
    }

    pub fn len(&self) -> usize {
        self.last_use.len()
    }

    pub fn is_empty(&self) -> bool {
        self.last_use.is_empty()
    }

    pub(crate) fn remove(&mut self, id: StatementId) -> bool {
        match self.last_use.remove(&id) {
            Some(t) => {
                self.by_age.remove(&t);
                true
            }
            None => false,
        }
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    fn touch(&mut self, id: StatementId) {
        self.clock += 1;
        if let Some(t) = self.last_use.insert(id, self.clock) {
            self.by_age.remove(&t);
        }
        self.by_age.insert(self.clock, id);
    }
}

/// `msg` (a `Parse`) with its statement name replaced by `name`, framed. A malformed message comes back unchanged.
pub fn rewrite_parse(msg: &Message, name: &str) -> Bytes {
    match split_cstr(&msg.payload) {
        Some((_, rest)) => with_name(msg.tag, &[], name, rest),
        None => frame(msg.tag, &msg.payload),
    }
}

/// `msg` (a `Bind`) with its statement name replaced by `name`, framed; the portal and everything after the
/// statement name are kept. A malformed message comes back unchanged.
pub fn rewrite_bind(msg: &Message, name: &str) -> Bytes {
    rewrite_bind_parts(msg, name).concat().into()
}

/// [`rewrite_bind`] in parts: the header, the portal's name, the new name and the rest. What can be long of the client's
/// message, the portal's name of a large one included, is there by reference.
pub fn rewrite_bind_parts(msg: &Message, name: &str) -> [Bytes; 4] {
    let parts = split_cstr(&msg.payload)
        .and_then(|(portal, rest)| Some((portal.len(), split_cstr(rest)?.0.len())));
    let Some((portal, stmt)) = parts else {
        let none = Bytes::new;
        return [frame(msg.tag, &msg.payload), none(), none(), none()];
    };
    let rest = msg.payload.slice(portal + 1 + stmt + 1..);
    let len = 4 + portal + 1 + name.len() + 1 + rest.len();
    let mut head = BytesMut::with_capacity(5 + portal.min(64) + name.len() + 2);
    head.put_u8(msg.tag);
    head.put_u32(len as u32);
    if portal < BY_REFERENCE {
        put_cstr(&mut head, &msg.payload[..portal]);
        put_cstr(&mut head, name.as_bytes());
        return [head.freeze(), Bytes::new(), Bytes::new(), rest];
    }
    let mut new = BytesMut::with_capacity(name.len() + 1);
    put_cstr(&mut new, name.as_bytes());
    [
        head.freeze(),
        msg.payload.slice(..=portal),
        new.freeze(),
        rest,
    ]
}

/// `msg` (a `Describe`) with its target name replaced by `name`, framed. A malformed message comes back unchanged.
pub fn rewrite_describe(msg: &Message, name: &str) -> Bytes {
    match msg.payload.first() {
        Some(&kind) => with_name(msg.tag, &[kind], name, &[]),
        None => frame(msg.tag, &msg.payload),
    }
}

/// What a simple query consisting of exactly one `DEALLOCATE` frees.
#[derive(Debug, PartialEq, Eq)]
pub enum Deallocate {
    All,
    /// The statement name as bytes: folded to lower case (ASCII only, as PostgreSQL does) unless quoted.
    Name(Vec<u8>),
}

/// What a token of SQL text is, as far as the proxy needs to tell statements apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Tok {
    /// An unquoted identifier or key word.
    Word,
    /// A double-quoted identifier.
    Quoted,
    /// A `U&"..."` identifier.
    Unicode,
    Semi,
    Comment,
    /// Anything else: literals, numbers, operators, punctuation, parameters.
    Other,
}

/// A token and the piece of the statement it covers. No `Debug`: it is statement text.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Token<'a> {
    pub(crate) kind: Tok,
    pub(crate) text: &'a [u8],
}

impl Token<'_> {
    /// Whether it is the unquoted word `word` (given in lower case), in any case.
    pub(crate) fn is(&self, word: &str) -> bool {
        self.kind == Tok::Word && self.text.eq_ignore_ascii_case(word.as_bytes())
    }
}

/// A literal, identifier or comment is not terminated: the server rejects such text.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Unterminated;

fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
}

fn is_ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_' || c >= 0x80
}

fn is_ident_char(c: u8) -> bool {
    is_ident_start(c) || c.is_ascii_digit() || c == b'$'
}

/// Splits SQL text into tokens the way PostgreSQL's scanner delimits them: comments (nested `/* */` and `--`), string
/// literals (`'...'`, `E'...'`, `U&'...'`, dollar-quoted), quoted identifiers. As in its rule `quotecontinue`, a `'...'`
/// that follows such a literal with nothing between them but white space and `--` comments, a newline among them, belongs
/// to it and is read as it is. `B'...'` and `X'...'` have no escapes and end at the first quote. A number ends where
/// PostgreSQL 14 ends it, before a letter that is no exponent: `1e'...'` is a number and an `E'...'` there, and an error in
/// later versions. `N'...'` is a word and an ordinary literal.
///
/// It yields one token at a time and allocates nothing: a client may send 64 MiB of them, and one process serves the
/// clients of many pools. After an error it ends. `tests/classifier_cost.rs` holds its users to that.
#[derive(Clone)]
pub(crate) struct Lexer<'a> {
    sql: &'a [u8],
    at: usize,
    /// A backslash escapes the next byte in every `'...'` literal (`standard_conforming_strings = off`); in `E'...'` it
    /// always does.
    backslash_quotes: bool,
    /// Where a word `e` ended: a literal that begins right there is an `E'...'`.
    e_end: Option<usize>,
}

impl<'a> Lexer<'a> {
    pub(crate) fn new(sql: &'a [u8], backslash_quotes: bool) -> Self {
        Self {
            sql,
            at: 0,
            backslash_quotes,
            e_end: None,
        }
    }

    /// The kind of the token at `start`, which is no whitespace, and the index after it. `None`: it does not end.
    fn token(&self, start: usize) -> Option<(Tok, usize)> {
        let sql = self.sql;
        let after = |from: usize, part: fn(u8) -> bool| {
            sql[from..]
                .iter()
                .position(|&b| !part(b))
                .map_or(sql.len(), |p| from + p)
        };
        let c = sql[start];
        let next = sql.get(start + 1).copied();
        Some(match c {
            b';' => (Tok::Semi, start + 1),
            b'-' if next == Some(b'-') => {
                (Tok::Comment, after(start, |b| b != b'\n' && b != b'\r'))
            }
            b'/' if next == Some(b'*') => (Tok::Comment, skip_comment(sql, start)?),
            b'\'' => {
                let how = if self.backslash_quotes || self.e_end == Some(start) {
                    Quotes::Escaped
                } else {
                    Quotes::Plain
                };
                (Tok::Other, skip_literal(sql, start, how)?)
            }
            b'b' | b'B' | b'x' | b'X' if next == Some(b'\'') => {
                (Tok::Other, skip_literal(sql, start + 1, Quotes::Bits)?)
            }
            b'"' => (Tok::Quoted, skip_quoted(sql, start, b'"', Quotes::Plain)?),
            b'u' | b'U' if next == Some(b'&') && sql.get(start + 2) == Some(&b'"') => (
                Tok::Unicode,
                skip_quoted(sql, start + 2, b'"', Quotes::Plain)?,
            ),
            b'u' | b'U' if next == Some(b'&') && sql.get(start + 2) == Some(&b'\'') => {
                (Tok::Other, skip_literal(sql, start + 2, Quotes::Plain)?)
            }
            b'$' => {
                // `$tag$...$tag$` or `$$...$$`; otherwise a parameter such as `$1`.
                let tag_end = after(start + 1, |b| is_ident_char(b) && b != b'$');
                let is_tag = sql.get(tag_end) == Some(&b'$')
                    && (tag_end == start + 1 || is_ident_start(sql[start + 1]));
                let end = if is_tag {
                    skip_dollar_quoted(sql, tag_end + 1, &sql[start..=tag_end])?
                } else {
                    after(start + 1, |b| b.is_ascii_digit())
                };
                (Tok::Other, end)
            }
            _ if is_ident_start(c) => (Tok::Word, after(start, is_ident_char)),
            b'0'..=b'9' => {
                let digits = |from| after(from, |b| b.is_ascii_digit() || b == b'.');
                let end = digits(start);
                let exponent = match sql.get(end..) {
                    Some([b'e' | b'E', b'+' | b'-', b'0'..=b'9', ..]) => Some(end + 2),
                    Some([b'e' | b'E', b'0'..=b'9', ..]) => Some(end + 1),
                    _ => None,
                };
                (Tok::Other, exponent.map_or(end, digits))
            }
            _ => (Tok::Other, start + 1),
        })
    }
}

impl<'a> Iterator for Lexer<'a> {
    type Item = Result<Token<'a>, Unterminated>;

    fn next(&mut self) -> Option<Self::Item> {
        let rest = &self.sql[self.at..];
        let Some(skipped) = rest.iter().position(|b| !is_space(*b)) else {
            self.at = self.sql.len();
            return None;
        };
        let start = self.at + skipped;
        let Some((kind, end)) = self.token(start) else {
            self.at = self.sql.len();
            return Some(Err(Unterminated));
        };
        self.at = end;
        let token = Token {
            kind,
            text: &self.sql[start..end],
        };
        self.e_end = token.is("e").then_some(end);
        Some(Ok(token))
    }
}

/// The index after the comment `/* ... */` at `start`; comments nest.
fn skip_comment(sql: &[u8], start: usize) -> Option<usize> {
    let mut depth = 1;
    let mut i = start + 2;
    while depth > 0 {
        match (sql.get(i)?, sql.get(i + 1)) {
            (b'/', Some(b'*')) => {
                depth += 1;
                i += 2;
            }
            (b'*', Some(b'/')) => {
                depth -= 1;
                i += 2;
            }
            _ => i += 1,
        }
    }
    Some(i)
}

/// The index after the next `tag` (`$...$`, with no other `$` in it) from `from` on.
fn skip_dollar_quoted(sql: &[u8], from: usize, tag: &[u8]) -> Option<usize> {
    let mut i = from;
    loop {
        // Only a `$` can begin it, and a comparison ends at the next one: time in proportion to the text.
        i += sql[i..].iter().position(|&b| b == b'$')?;
        if sql[i..].starts_with(tag) {
            return Some(i + tag.len());
        }
        i += 1;
    }
}

/// How a quoted piece of text ends.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Quotes {
    /// At a quote that is not doubled.
    Plain,
    /// The same, and a backslash takes the next byte along: `E'...'`.
    Escaped,
    /// At the first quote: `B'...'` and `X'...'` know neither, whatever the server's settings are.
    Bits,
}

/// The index after the string literal whose first quote is at `start`, with all that continues it.
fn skip_literal(sql: &[u8], start: usize, how: Quotes) -> Option<usize> {
    let mut end = skip_quoted(sql, start, b'\'', how)?;
    while let Some(next) = continuation(sql, end) {
        end = skip_quoted(sql, next, b'\'', how)?;
    }
    Some(end)
}

/// Whether `text` is an ordinary string literal that is not continued.
pub(crate) fn is_one_piece(text: &[u8]) -> bool {
    text.first() == Some(&b'\'') && skip_quoted(text, 0, b'\'', Quotes::Plain) == Some(text.len())
}

/// Where the string literal that ended before `at` goes on, if it does.
fn continuation(sql: &[u8], at: usize) -> Option<usize> {
    let (mut i, mut newline) = (at, false);
    loop {
        match *sql.get(i)? {
            b'\'' => return newline.then_some(i),
            b'-' if sql.get(i + 1) == Some(&b'-') => {
                i += sql[i..].iter().position(|b| matches!(b, b'\n' | b'\r'))?;
            }
            b if is_space(b) => {
                newline |= matches!(b, b'\n' | b'\r');
                i += 1;
            }
            _ => return None,
        }
    }
}

/// The index after the literal quoted by `q` that starts at `start`.
fn skip_quoted(sql: &[u8], start: usize, q: u8, how: Quotes) -> Option<usize> {
    let mut i = start + 1;
    loop {
        let c = *sql.get(i)?;
        if how == Quotes::Escaped && c == b'\\' {
            i += 2;
        } else if c == q {
            if how != Quotes::Bits && sql.get(i + 1) == Some(&q) {
                i += 2;
            } else {
                return Some(i + 1);
            }
        } else {
            i += 1;
        }
    }
}

/// The bytes a `"..."` identifier stands for: without its quotes, `""` as one.
fn unquoted(text: &[u8]) -> impl Iterator<Item = u8> {
    let body = &text[1..text.len() - 1];
    let mut second = false;
    body.iter().copied().filter(move |&b| {
        second = b == b'"' && !second;
        b != b'"' || second
    })
}

/// Whether the token names a statement of the proxy. For a `U&"..."` identifier, whose `\XXXX`, `\+XXXXXX` and `\\` stand
/// for characters, `true` also when the proxy cannot tell what it names (an invalid escape); that a `UESCAPE` clause
/// may change the escape character is for the caller.
fn may_be_server_name(token: Token<'_>) -> bool {
    match token.kind {
        // One with a doubled quote is none.
        Tok::Quoted => is_server_name(&token.text[1..token.text.len() - 1]),
        Tok::Unicode => unicode_name(&token.text[2..]).is_none_or(|n| is_server_name(n.bytes())),
        _ => false,
    }
}

/// The start of a name, as long as it can be one of the proxy's and one byte more.
#[derive(Default)]
struct Start {
    bytes: [u8; SERVER_NAME_LEN + 1],
    len: usize,
}

impl Start {
    fn push(&mut self, bytes: &[u8]) {
        for &b in bytes {
            if let Some(to) = self.bytes.get_mut(self.len) {
                *to = b;
                self.len += 1;
            }
        }
    }

    fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// The name a `U&"..."` identifier (given from its quote on) stands for, in UTF-8. `None`: an escape is invalid.
fn unicode_name(quoted: &[u8]) -> Option<Start> {
    let mut name = Start::default();
    let mut body = unquoted(quoted);
    while let Some(b) = body.next() {
        if b != b'\\' {
            name.push(&[b]);
            continue;
        }
        let mut digits = [0; 6];
        let len = match body.next()? {
            b'\\' => {
                name.push(b"\\");
                continue;
            }
            b'+' => {
                for d in &mut digits {
                    *d = body.next()?;
                }
                6
            }
            first => {
                digits[0] = first;
                for d in &mut digits[1..4] {
                    *d = body.next()?;
                }
                4
            }
        };
        let code = u32::from_str_radix(std::str::from_utf8(&digits[..len]).ok()?, 16).ok()?;
        name.push(char::from_u32(code)?.encode_utf8(&mut [0; 4]).as_bytes());
    }
    Some(name)
}

/// The longest name the proxy takes from SQL text. PostgreSQL cuts identifiers to 63 bytes, so a longer one never names
/// what the client prepared by protocol under it.
pub(crate) const MAX_NAME_BYTES: usize = 1024;

/// Recognises `DEALLOCATE [PREPARE] { name | ALL }` with optional trailing semicolons and whitespace, and nothing
/// else (no comments, no second statement, no name beyond [`MAX_NAME_BYTES`]: those are the server's to answer).
/// Unquoted names fold to lower case as PostgreSQL does; quoted names keep their case, with `""` for a quote.
pub fn parse_deallocate(sql: &[u8]) -> Option<Deallocate> {
    let mut toks = Lexer::new(sql, false);
    let mut next = || toks.next()?.ok();
    if !next()?.is("deallocate") {
        return None;
    }
    let mut target = next()?;
    if target.is("prepare") {
        target = next()?;
    }
    if target.text.len() > MAX_NAME_BYTES {
        return None;
    }
    let what = match target.kind {
        Tok::Word if target.is("all") => Deallocate::All,
        Tok::Word if !target.is("prepare") => Deallocate::Name(target.text.to_ascii_lowercase()),
        Tok::Quoted if target.text.len() > 2 => Deallocate::Name(unquoted(target.text).collect()),
        _ => return None,
    };
    toks.all(|t| t.is_ok_and(|t| t.kind == Tok::Semi))
        .then_some(what)
}

/// The length of [`StatementId::server_name`].
const SERVER_NAME_LEN: usize = 21;

/// Whether `name` has the shape of a statement name the proxy uses on the server, [`StatementId::server_name`].
pub fn is_server_name(name: &[u8]) -> bool {
    name.len() == SERVER_NAME_LEN
        && name.starts_with(b"ARCO_")
        && name[5..]
            .iter()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
}

/// Whether SQL text `PREPARE`s or `DEALLOCATE`s a statement under a name of the proxy's server-side shape
/// ([`is_server_name`]), anywhere outside literals and comments: such text could replace or drop a statement other
/// clients share. Unquoted names fold to lower case, so only a quoted (or `U&"..."`) name can match.
///
/// The text is checked both with and without backslash escapes in ordinary literals, since the server's
/// `standard_conforming_strings` is not known here, and a `U&"..."` name whose escapes the proxy cannot decode
/// counts as a match. The server rejects text with a literal or comment that does not end; should it be the proxy that
/// misread it, a name may be hidden in what it took for a literal, so such text counts as a match if it contains `arco_`
/// in any case. If it ends in the reading without backslash escapes, which is the usual one, only a name of the full shape
/// counts: `'C:\'` is a common literal, and a table may well be called `arco_users`. In either reading such text counts if
/// it has a `U&"` and a `PREPARE` or `DEALLOCATE`: the name may be spelled with escapes.
///
/// Residual gap: SQL the server builds and runs itself — `EXECUTE` in PL/pgSQL (`DO` blocks, functions), and
/// statements a function runs through SPI — is not visible here. A statement dropped that way makes the proxy's
/// cache disagree with the server; the connection is then discarded at the end of its transaction (see
/// `Replies::poisoned`), and the shared names are unpredictable (keyed by a per-process secret).
pub fn touches_server_names(sql: &[u8]) -> bool {
    // Cheap filter: a matching name contains `ARCO_` literally, unless spelled with U& escapes.
    let plausible = sql.contains(&b'&') || names_server(sql, false);
    if !plausible {
        return false;
    }
    let hidden = |whole| names_server(sql, whole) || may_name_by_escapes(sql);
    scan_server_names(sql, false).unwrap_or_else(|_| hidden(false))
        || scan_server_names(sql, true).unwrap_or_else(|_| hidden(true))
}

/// Whether the text has a `U&"` and one of the words without which the name after it does no harm, wherever they stand.
fn may_name_by_escapes(sql: &[u8]) -> bool {
    let has = |word: &[u8]| {
        let first = [word[0], word[0].to_ascii_uppercase()];
        let starts = sql.iter().enumerate().filter(|(_, b)| first.contains(b));
        starts.into_iter().any(|(at, _)| {
            sql.get(at..at + word.len())
                .is_some_and(|w| w.eq_ignore_ascii_case(word))
        })
    };
    has(b"u&\"") && (has(b"prepare") || has(b"deallocate"))
}

/// Whether `arco_` stands anywhere in the text: `whole`, as the start of a name of the proxy.
fn names_server(sql: &[u8], whole: bool) -> bool {
    sql.iter().enumerate().any(|(at, b)| {
        let start = at.wrapping_sub(4);
        *b == b'_'
            && if whole {
                let name = sql.get(start..start.wrapping_add(SERVER_NAME_LEN));
                name.is_some_and(is_server_name)
            } else {
                sql.get(start..at)
                    .is_some_and(|w| w.eq_ignore_ascii_case(b"arco"))
            }
    })
}

fn scan_server_names(sql: &[u8], backslash_quotes: bool) -> Result<bool, Unterminated> {
    // A `UESCAPE` anywhere puts every `U&"..."` name in doubt.
    let (mut found, mut unicode, mut uescape) = (false, false, false);
    // The last token but comments was PREPARE or DEALLOCATE (or both: `DEALLOCATE PREPARE`).
    let mut named_next = false;
    for token in Lexer::new(sql, backslash_quotes) {
        let token = token?;
        if token.kind == Tok::Comment {
            continue;
        }
        if named_next {
            found |= may_be_server_name(token);
            unicode |= token.kind == Tok::Unicode;
        }
        uescape |= token.is("uescape");
        named_next = token.is("prepare") || token.is("deallocate");
    }
    Ok(found || (unicode && uescape))
}

/// Whether statement text is one PostgreSQL accepts in an aborted transaction (its `IsTransactionExitStmt`):
/// `COMMIT`/`END`, `ROLLBACK`/`ABORT` (also `ROLLBACK TO [SAVEPOINT]`), and `PREPARE TRANSACTION`. Not `COMMIT
/// PREPARED` or `ROLLBACK PREPARED`. Decided by the leading key words, comments skipped. `None` if it begins like one
/// but does not lex, so the caller cannot tell.
pub fn is_transaction_exit(sql: &[u8]) -> Option<bool> {
    let mut toks = Lexer::new(sql, false).filter(|t| !matches!(t, Ok(t) if t.kind == Tok::Comment));
    let mut next = || toks.next().transpose().ok();
    let is = |t: &Option<Token<'_>>, words: &[&str]| {
        t.as_ref().is_some_and(|t| words.iter().any(|w| t.is(w)))
    };
    let first = next()?;
    let exit = if is(&first, &["commit", "end", "rollback", "abort"]) {
        !is(&next()?, &["prepared"])
    } else {
        is(&first, &["prepare"]) && is(&next()?, &["transaction"])
    };
    if exit && toks.any(|t| t.is_err()) {
        return None;
    }
    Some(exit)
}

/// The C string at the start of `b` and what follows its NUL.
pub(crate) fn split_cstr(b: &[u8]) -> Option<(&[u8], &[u8])> {
    let end = b.iter().position(|&c| c == 0)?;
    Some((&b[..end], &b[end + 1..]))
}

fn put_cstr(out: &mut BytesMut, s: &[u8]) {
    out.put_slice(s);
    out.put_u8(0);
}

fn frame(tag: u8, payload: &[u8]) -> Bytes {
    let mut out = BytesMut::with_capacity(5 + payload.len());
    write_message(&mut out, tag, payload);
    out.freeze()
}

fn with_name(tag: u8, head: &[u8], name: &str, rest: &[u8]) -> Bytes {
    let mut payload = BytesMut::with_capacity(head.len() + name.len() + 1 + rest.len());
    payload.put_slice(head);
    put_cstr(&mut payload, name.as_bytes());
    payload.put_slice(rest);
    frame(tag, &payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_bytes(
        payload: impl AsRef<[u8]>,
        key: &StatementKey,
        search_path: Option<&str>,
    ) -> Option<(Bytes, ParseBody)> {
        ParseBody::decode(&Bytes::copy_from_slice(payload.as_ref()), key, search_path)
    }

    fn msg(tag: u8, payload: &[u8]) -> Message {
        Message {
            tag,
            payload: Bytes::copy_from_slice(payload),
        }
    }

    fn parse_payload(name: &str, sql: &str, types: &[u32]) -> Vec<u8> {
        let mut p = Vec::new();
        p.extend_from_slice(name.as_bytes());
        p.push(0);
        p.extend_from_slice(sql.as_bytes());
        p.push(0);
        p.extend_from_slice(&(types.len() as i16).to_be_bytes());
        for t in types {
            p.extend_from_slice(&t.to_be_bytes());
        }
        p
    }

    fn key() -> StatementKey {
        StatementKey::from_bytes([7; 32])
    }

    fn body(sql: &str, types: &[u32]) -> ParseBody {
        decode_bytes(parse_payload("any", sql, types), &key(), None)
            .expect("well-formed")
            .1
    }

    fn framed(tag: u8, payload: &[u8]) -> Bytes {
        let mut out = BytesMut::new();
        write_message(&mut out, tag, payload);
        out.freeze()
    }

    #[test]
    fn same_text_same_id_across_clients() {
        let mut a = ClientStatements::new();
        let mut b = ClientStatements::new();
        let ia = a.insert(b"s1", body("select $1", &[23]));
        let ib = b.insert(b"pdo_stmt_00000001", body("select $1", &[23]));
        assert_eq!(ia, ib);
        let name = ia.server_name();
        assert_eq!(name, ib.server_name());
        assert!(name.starts_with("ARCO_") && name.len() == 21, "{name}");
        assert!(name[5..].bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(ia, a.insert(b"s2", body("select $2", &[23])));
        assert_eq!(a.get(b"s1").map(|(id, _)| id), Some(ia));
        assert_eq!(a.get(b"s1").unwrap().1.id(), ia);
        assert_eq!(a.len(), 2);
        assert!(a.remove(b"s1"));
        assert!(!a.remove(b"s1"));
        assert!(a.get(b"s1").is_none());
        a.clear();
        assert!(a.get(b"s2").is_none());
        assert!(a.is_empty());
        assert!(
            b.get(b"pdo_stmt_00000001").is_some(),
            "clients are separate"
        );
    }

    #[test]
    fn different_param_types_different_id() {
        let ids = [
            body("select $1", &[]).id(),
            body("select $1", &[23]).id(),
            body("select $1", &[20]).id(),
            body("select $1", &[0]).id(),
            body("select $1 ", &[]).id(),
        ];
        for (i, a) in ids.iter().enumerate() {
            for b in &ids[i + 1..] {
                assert_ne!(a, b);
            }
        }
        assert_eq!(body("select $1", &[23]).id(), ids[1]);
    }

    #[test]
    fn lru_evicts_oldest_and_reports_it() {
        let [a, b, c] = ["select 1", "select 2", "select 3"].map(|q| body(q, &[]).id());
        let mut s = ServerStatements::new(2);
        assert!(!s.contains(a));
        assert_eq!(s.insert(a), None);
        assert_eq!(s.insert(b), None);
        assert_eq!(s.insert(a), None, "already present");
        // `contains` counts as a use: b is now the oldest.
        assert!(s.contains(a));
        assert_eq!(s.insert(c), Some(b));
        assert!(!s.contains(b));
        assert!(s.contains(a) && s.contains(c));
        assert_eq!(s.len(), 2);
        assert_eq!(s.insert(b), Some(a));
        s.clear();
        assert!(!s.contains(b) && !s.contains(c));
        assert_eq!(s.len(), 0);
    }

    #[test]
    fn parse_deallocate_forms() {
        use Deallocate::{All, Name};
        let name = |s: &[u8]| Some(Name(s.to_vec()));
        let p = |s: &str| parse_deallocate(s.as_bytes());
        assert_eq!(p("DEALLOCATE x"), name(b"x"));
        assert_eq!(p("deallocate prepare \"x\""), name(b"x"));
        assert_eq!(p("DEALLOCATE ALL;"), Some(All));
        assert_eq!(p("DEALLOCATE PREPARE all"), Some(All));
        assert_eq!(p("  deallocate  x ;  \n\t"), name(b"x"));
        assert_eq!(
            p("DEALLOCATE pdo_stmt_0000000a"),
            name(b"pdo_stmt_0000000a")
        );
        // Unquoted names fold to lower case, quoted ones keep case and doubled quotes.
        assert_eq!(p("DEALLOCATE Pdo_Stmt"), name(b"pdo_stmt"));
        assert_eq!(p("DEALLOCATE \"My \"\"S\"\"\""), name(b"My \"S\""));
        assert_eq!(p("DEALLOCATE \"ALL\""), name(b"ALL"));
        // Names are bytes: text in another client encoding is not UTF-8.
        assert_eq!(
            parse_deallocate(b"DEALLOCATE \"caf\xe9\""),
            name(b"caf\xe9")
        );
        for not in [
            "select 'deallocate x'",
            "DEALLOCATE",
            "DEALLOCATE PREPARE",
            "DEALLOCATE x y",
            "DEALLOCATE x; select 1",
            "DEALLOCATE \"\"",
            "DEALLOCATE \"x",
            "DEALLOCATEx",
            "DEALLOCATE 1x",
            "DEALLOCATE x -- comment",
            "DISCARD ALL",
        ] {
            assert_eq!(p(not), None, "{not}");
        }
    }

    #[test]
    fn statement_ids_depend_on_the_process_key() {
        let payload = parse_payload("s", "select $1", &[23]);
        let id = |k: [u8; 32]| {
            decode_bytes(&payload, &StatementKey::from_bytes(k), None)
                .unwrap()
                .1
                .id()
        };
        assert_eq!(id([1; 32]), id([1; 32]), "same key, same name");
        assert_ne!(id([1; 32]), id([2; 32]), "another key, another name");
        assert_ne!(id([1; 32]).server_name(), id([2; 32]).server_name());
        let random = StatementKey::random().expect("OS RNG");
        assert!(!format!("{random:?}").contains(|c: char| c.is_ascii_digit()));
        assert!(is_server_name(id([1; 32]).server_name().as_bytes()));
    }

    #[test]
    fn search_path_is_part_of_the_identity() {
        let payload = parse_payload("s", "select * from t where id = $1", &[]);
        let id =
            |search_path: Option<&str>| decode_bytes(&payload, &key(), search_path).unwrap().1.id();
        assert_eq!(
            id(Some("app, public")),
            id(Some("app, public")),
            "equal paths share"
        );
        assert_eq!(id(None), id(None));
        assert_ne!(id(Some("a")), id(Some("b")), "different paths do not");
        assert_ne!(id(None), id(Some("a")));
        assert_ne!(
            id(None),
            id(Some("")),
            "the server default is not an empty path"
        );
        // The path cannot run into the text: (text, path) pairs do not collide by concatenation.
        let other = parse_payload("s", "select * from t where id = $1a", &[]);
        let shifted = decode_bytes(&other, &key(), Some("")).unwrap().1.id();
        assert_ne!(id(Some("a")), shifted);
    }

    #[test]
    fn client_statement_bytes_are_bounded() {
        let mut c = ClientStatements::new();
        let big = "x".repeat(20 * 1024 * 1024);
        for i in 0..3 {
            let b = body(&format!("select '{big}' -- {i}"), &[]);
            assert!(c.fits(b"n", &b));
            c.insert(format!("n{i}").as_bytes(), b);
        }
        let fourth = body(&format!("select '{big}' -- 3"), &[]);
        assert!(!c.fits(b"n3", &fourth), "beyond 64 MiB");
        let used = c.bytes();
        assert!(used > 60 * 1024 * 1024 && used <= MAX_CLIENT_STATEMENT_BYTES);
        // Replacing an entry returns the old one's bytes; removing returns its own.
        c.insert(b"n0", body("select 1", &[]));
        assert!(c.bytes() < 41 * 1024 * 1024);
        assert!(c.fits(b"n3", &fourth));
        assert!(c.remove(b"n1"));
        assert!(c.remove(b"n2"));
        assert_eq!(c.bytes(), 2 + body("select 1", &[]).tail.len());
        let (name, taken) = c.take(b"n0").unwrap();
        assert_eq!(c.bytes(), 0);
        c.restore(name, taken);
        assert_eq!(c.bytes(), 2 + body("select 1", &[]).tail.len());
        c.clear();
        assert_eq!(c.bytes(), 0);
        // The count limit holds as well.
        for i in 0..MAX_CLIENT_STATEMENTS {
            c.insert(format!("s{i}").as_bytes(), body("select 1", &[]));
        }
        assert!(!c.fits(b"one_more", &body("select 1", &[])));
    }

    #[test]
    fn transaction_exit_statements_are_recognised() {
        for sql in [
            "rollback",
            "  /* c */ ROLLBACK TO sp",
            "ROLLBACK TO SAVEPOINT sp",
            "rollback work",
            "end",
            "END TRANSACTION",
            "abort",
            "commit",
            "COMMIT AND CHAIN",
            "-- c\ncommit;",
            "PREPARE TRANSACTION 'x'",
        ] {
            assert_eq!(is_transaction_exit(sql.as_bytes()), Some(true), "{sql}");
        }
        for sql in [
            "select 1",
            "rollbackx",
            "ROLLBACK PREPARED 'x'",
            "COMMIT PREPARED 'x'",
            "PREPARE p AS select 1",
            "begin",
            "",
            "/* only a comment */",
        ] {
            assert_eq!(is_transaction_exit(sql.as_bytes()), Some(false), "{sql}");
        }
        assert_eq!(is_transaction_exit(b"rollback /* unterminated"), None);
    }

    #[test]
    fn sql_touching_server_names_is_recognised() {
        let name = "\"ARCO_0123456789abcdef\"";
        for sql in [
            format!("PREPARE {name} AS select 1"),
            format!("prepare {name}(int) as select $1"),
            format!("DEALLOCATE {name}"),
            format!("deallocate prepare {name};"),
            format!("select 1; DEALLOCATE {name}"),
            format!("/* x */ DEALLOCATE /* y */ {name}"),
            format!("select 'a''b'; DEALLOCATE {name}"),
            format!("select $q$x$q$; DEALLOCATE {name}"),
            "DEALLOCATE U&\"\\0041RCO_0123456789abcdef\"".to_string(),
            "DEALLOCATE U&\"!0041RCO_0123456789abcdef\" UESCAPE '!'".to_string(),
            // Visible with standard_conforming_strings on (off, the literal never ends).
            format!("select 'a\\'; DEALLOCATE {name}; select 1"),
            // Hidden in a literal with it on, visible with it off.
            format!("select 'a\\''; DEALLOCATE {name}; select 1 --'"),
        ] {
            assert!(touches_server_names(sql.as_bytes()), "{sql}");
        }
        for sql in [
            format!("select 'DEALLOCATE {name}'"),
            format!("select E'\\' DEALLOCATE {name}'"),
            format!("select $$PREPARE {name} AS select 1$$"),
            format!("select $tag$ DEALLOCATE {name} $tag$"),
            format!("select 1 -- DEALLOCATE {name}"),
            format!("select 1 /* PREPARE {name} /* nested */ AS select 1 */"),
            "PREPARE arco_users AS select 1".to_string(),
            "PREPARE ARCO_0123456789abcdef AS select 1".to_string(),
            "DEALLOCATE \"ARCO_0123456789ABCDEF\"".to_string(),
            "DEALLOCATE \"ARCO_users\"".to_string(),
            format!("select {name} from t"),
            "PREPARE TRANSACTION 'ARCO_0123456789abcdef'".to_string(),
            "select * from arco_0123456789abcdef".to_string(),
        ] {
            assert!(!touches_server_names(sql.as_bytes()), "{sql}");
        }
    }

    /// The check for the proxy's names sees all of a long text: a name behind it is found, one inside a comment or a
    /// literal that ends behind it is not.
    #[test]
    fn server_names_are_found_behind_a_long_text() {
        const LONG: usize = 1 << 20;
        let name = "\"ARCO_0123456789abcdef\"";
        let escaped = "U&\"\\0041RCO_0123456789abcdef\"";
        let other = "U&\"!0041RCO_0123456789abcdef\"";
        let hidden = [
            format!("deallocate {name}"),
            format!("deallocate prepare {name}"),
            format!("PREPARE /* c */ {name} as select 1"),
            format!("deallocate {escaped}"),
            format!("prepare {escaped} as select 1"),
            // Not decodable, so it may name anything.
            "deallocate U&\"\\00\"".to_string(),
        ];
        // Text that ends where it stands: what follows is outside.
        let ended = [
            ("", ";", ""),
            ("", "ARCO_ ", ";"),
            ("select '", "a", "';"),
            ("select '", "''", "';"),
            ("select e'", "\\'", "';"),
            ("select $a$", "$b$", "$a$;"),
            ("/*", "/* */", "*/"),
            ("--", "x", "\n"),
            ("select \"", "\"\"", "\";"),
            ("select U&'", "\\0041", "';"),
            ("select ", "a,", "1;"),
        ];
        for (open, fill, close) in ended {
            let long = format!("{open}{}{close}", fill.repeat(LONG / fill.len()));
            for sql in &hidden {
                let text = format!("{long}{sql}");
                assert!(touches_server_names(text.as_bytes()), "{open} {fill} {sql}");
            }
            // The clause that changes the escape character comes last, or first.
            for text in [
                format!("{long}deallocate {other} uescape '!'"),
                format!("deallocate {other};{long}select U&'a' uescape '!'"),
                format!("select U&'a' uescape '!';{long}deallocate {other}"),
            ] {
                assert!(touches_server_names(text.as_bytes()), "{open} {fill}");
            }
            let text = format!("{long}deallocate {other}");
            assert!(!touches_server_names(text.as_bytes()), "{open} {fill}");
        }
        let within = [
            ("select '", "a", "'"),
            ("select e'\\'", "a", "'"),
            ("select $a$", "$b$", "$a$"),
            ("/*", "/* */", "*/"),
            ("--", "x", ""),
        ];
        for (open, fill, close) in within {
            let long = format!("{open}{}", fill.repeat(LONG / fill.len()));
            for sql in &hidden {
                // Its comment ends no line comment, and nests in the other.
                let text = format!("{long} {sql} {close}");
                assert!(
                    !touches_server_names(text.as_bytes()),
                    "{open} {fill} {sql}"
                );
            }
        }
    }

    #[test]
    fn long_names_are_the_servers_to_deallocate() {
        let of = |n: usize| "x".repeat(n);
        assert_eq!(
            parse_deallocate(format!("deallocate {}", of(MAX_NAME_BYTES)).as_bytes()),
            Some(Deallocate::Name(of(MAX_NAME_BYTES).into_bytes()))
        );
        let long = of(MAX_NAME_BYTES + 1);
        assert_eq!(
            parse_deallocate(format!("deallocate {long}").as_bytes()),
            None
        );
        assert_eq!(
            parse_deallocate(format!("deallocate \"{long}\"").as_bytes()),
            None
        );
    }

    #[test]
    fn rewrites_keep_everything_but_the_name() {
        let p = msg(b'P', &parse_payload("s1", "select $1", &[23]));
        assert_eq!(
            rewrite_parse(&p, "ARCO_x"),
            framed(b'P', &parse_payload("ARCO_x", "select $1", &[23]))
        );
        let rest = [0u8, 1, 0, 0, 0, 1, 0, 0, 0, 1, b'7', 0, 0];
        let mut bind = b"portal\0s1\0".to_vec();
        bind.extend_from_slice(&rest);
        let mut want = b"portal\0ARCO_x\0".to_vec();
        want.extend_from_slice(&rest);
        assert_eq!(
            rewrite_bind(&msg(b'B', &bind), "ARCO_x"),
            framed(b'B', &want)
        );
        assert_eq!(
            rewrite_describe(&msg(b'D', b"Ss1\0"), "ARCO_x"),
            framed(b'D', b"SARCO_x\0")
        );
        // A body re-encodes to the Parse the client sent, under another name.
        assert_eq!(
            body("select $1", &[23]).message("ARCO_y"),
            framed(b'P', &parse_payload("ARCO_y", "select $1", &[23]))
        );
    }

    #[test]
    fn decode_rejects_malformed_parse() {
        let good = parse_payload("s", "select 1", &[23, 25]);
        assert!(decode_bytes(&good, &key(), None).is_some());
        for bad in [
            &good[..good.len() - 1],         // truncated type list
            &good[..3],                      // no query terminator
            &[b's', 0, b'q', 0, 0xff, 0xff], // negative count
            &[b's', 0, b'q', 0, 0],          // short count
        ] {
            assert!(decode_bytes(bad, &key(), None).is_none(), "{bad:?}");
        }
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(decode_bytes(&trailing, &key(), None).is_none());
    }

    #[test]
    fn debug_shows_no_text_or_names() {
        let b = body("select secret_column", &[]);
        assert!(!format!("{b:?}").contains("secret"));
        let mut c = ClientStatements::new();
        c.insert(b"hidden_name", b);
        assert!(!format!("{c:?}").contains("hidden"));
        assert!(!format!("{c:?}").contains("secret"));
    }

    fn tokens(sql: &str) -> Vec<&str> {
        let texts = Lexer::new(sql.as_bytes(), false).map(|t| t.map_or("?", text_of));
        texts.collect()
    }

    fn text_of(token: Token<'_>) -> &str {
        std::str::from_utf8(token.text).unwrap()
    }

    /// PostgreSQL's `quotecontinue`: white space and `--` comments with a newline among them.
    #[test]
    fn a_literal_goes_on_after_a_newline() {
        for one in [
            "'a'\n'b'",
            "'a' \t\r 'b'",
            "'a' -- c'\n 'b'",
            "'a'\n--c\n--d\n'b'",
            "'a'\n'b'\n'c'",
            "'a'\n''",
            r"U&'\0061'
              'b'",
        ] {
            assert_eq!(tokens(one), [one]);
            assert_eq!(tokens(&format!("{one}, 1")), [one, ",", "1"]);
        }
        for (two, first) in [
            ("'a' 'b'", "'a'"),
            ("'a'\n/* c */ 'b'", "'a'"),
            ("'a'\n$$b$$", "'a'"),
            ("'a'\nE'b'", "'a'"),
            ("\"a\"\n\"b\"", "\"a\""),
            ("$$a$$\n'b'", "$$a$$"),
        ] {
            assert_eq!(tokens(two)[0], first, "{two}");
        }
        // The pieces are read as the first is.
        assert_eq!(tokens("E'a'\n'\\'' x"), ["E", "'a'\n'\\''", "x"]);
        assert_eq!(tokens("'a'\n'\\' x"), ["'a'\n'\\'", "x"]);
        assert_eq!(tokens("'a'\n'b"), ["?"]);
    }

    #[test]
    fn a_name_after_a_continued_literal_is_seen() {
        let name = "\"ARCO_0123456789abcdef\"";
        for open in [
            r"select E'a'
'\'' , 'x\', 1;",
            r"select E'a' -- c
 '\'' , 'x\', 1;",
        ] {
            let sql = format!("{open} deallocate {name}");
            assert!(touches_server_names(sql.as_bytes()), "{sql}");
        }
        // Read with backslash escapes, the pieces of a `U&'...'` have none.
        let sql = format!("select U&'a'\n'\\', 1; deallocate {name}; select '\\'");
        assert!(touches_server_names(sql.as_bytes()), "{sql}");
    }

    /// Text the proxy cannot read to its end is not known to leave the names alone.
    #[test]
    fn a_name_in_text_that_does_not_end_is_suspect() {
        for sql in [
            "select 'open; deallocate \"ARCO_0123456789abcdef\"",
            "select 1 /* open deallocate \"arco_x\"",
            "select $a$ Arco_",
            "deallocate \"ARCO_0123456789abcdef",
        ] {
            assert!(touches_server_names(sql.as_bytes()), "{sql}");
        }
        for sql in [
            "select 'open",
            "select $a$ marco",
            // It ends when backslashes are ordinary characters, which they may not be: only a name of the proxy counts.
            r"select * from arco_users where path = 'C:\'",
        ] {
            assert!(!touches_server_names(sql.as_bytes()), "{sql}");
        }
        let sql = r#"select 'C:\', "ARCO_0123456789abcdef""#;
        assert!(touches_server_names(sql.as_bytes()));
    }

    /// Bit and hex strings have no escapes, not even a doubled quote, whatever `standard_conforming_strings` says.
    #[test]
    fn bit_strings_have_no_escapes() {
        const NAME: &str = "deallocate \"ARCO_0123456789abcdef\"";
        for b in ["b", "B", "x", "X"] {
            for sql in [
                // The one ends where the server sees it end only if `\` is an ordinary byte in it.
                format!(r"select '\''; alter table a set default {b}'\'; {NAME}; select '--'"),
                // Two literals: the second is an ordinary one.
                format!(r"select '\'', {b}'0''\''; {NAME}; select '--'"),
                // Goes on after a newline, as a bit string.
                format!("select '\\'', {b}'0'\n'\\'; {NAME}; select '--'"),
                // After a number, which PostgreSQL 14 ends where the letter begins.
                format!(r"select '\'', 1{b}'\'; {NAME}; select '--'"),
            ] {
                assert!(touches_server_names(sql.as_bytes()), "{sql}");
            }
        }
        // `n'...'` is an ordinary literal after a key word, and so is one after a longer word.
        for word in ["n", "N", "ab", "_x"] {
            let sql = format!(r"select {word}'\''; {NAME}; select '--'");
            assert!(touches_server_names(sql.as_bytes()), "{sql}");
            let hidden = format!("select {word}' {NAME} '");
            assert!(!touches_server_names(hidden.as_bytes()), "{hidden}");
        }
        assert!(!touches_server_names(
            format!("select x' {NAME} '").as_bytes()
        ));
    }

    /// PostgreSQL 14 reads `1e'...'` as a number and an escape string.
    #[test]
    fn a_number_ends_before_a_letter() {
        let tokens = |sql: &'static str| -> Vec<&'static str> {
            let text =
                |t: Result<Token<'static>, Unterminated>| std::str::from_utf8(t.unwrap().text);
            Lexer::new(sql.as_bytes(), false)
                .map(|t| text(t).unwrap())
                .collect()
        };
        for number in ["1", "1.", "1.5", "1e5", "1E+5", "1.5e-10"] {
            for (literal, pieces) in [
                (r"e'\''", vec!["e", r"'\''"]),
                (r"b'\'", vec![r"b'\'"]),
                (r"X'\'", vec![r"X'\'"]),
                (r"ee'\'", vec!["ee", r"'\'"]),
            ] {
                let sql: &'static str = format!("{number}{literal} x").leak();
                let expected = [&[number][..], &pieces, &["x"]].concat();
                assert_eq!(tokens(sql), expected, "{sql}");
            }
        }
        assert_eq!(tokens("1e 2e+ 0x1F"), ["1", "e", "2", "e", "+", "0", "x1F"]);
    }

    /// Text the proxy cannot read to its end is suspect also if a name in it may be spelled with escapes.
    #[test]
    fn an_escaped_name_in_text_that_does_not_end_is_suspect() {
        for (sql, suspect) in [
            (
                r#"deallocate U&"\0041RCO_0123456789abcdef"; select '"#,
                true,
            ),
            (
                r#"select 'C:\'; deallocate u&"!0041RCO_0123456789abcdef" uescape '!'"#,
                true,
            ),
            (
                r#"select '; PREPARE U&"\+000041RCO_0123456789abcdef" as select 1"#,
                true,
            ),
            (r#"select 'C:\', U&"\0041" from t"#, false),
            (r#"select 'C:\'; deallocate a & b"#, false),
        ] {
            assert_eq!(touches_server_names(sql.as_bytes()), suspect, "{sql}");
        }
    }
}
