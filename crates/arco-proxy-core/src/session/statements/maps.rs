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

use super::path::PathInForce;
use super::rewrite::{put_cstr, split_cstr};
use crate::memory::Reservation;
use crate::session::params::Effect;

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

    fn hmac(&self) -> Hmac<Sha256> {
        <Hmac<Sha256> as Mac>::new_from_slice(&self.0[..]).expect("HMAC takes any key length")
    }

    /// What stands for the `search_path` of a client in the ids of its statements: a long one is read once for a batch, not
    /// for each `Parse`. The digest is longer than any path that stands for itself.
    pub(crate) fn path<'a>(&self, search_path: &'a str) -> Cow<'a, str> {
        if search_path.len() <= 64 {
            return Cow::Borrowed(search_path);
        }
        let mut h = self.hmac();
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

/// The digest of a statement's query text and parameter type OIDs.
fn content(key: &StatementKey, query: &[u8], param_types: &[u32]) -> [u8; 32] {
    let mut h = key.hmac();
    // The length keeps (text, types) pairs from colliding by concatenation.
    h.update(&(query.len() as u64).to_be_bytes());
    h.update(query);
    for t in param_types {
        h.update(&t.to_be_bytes());
    }
    h.finalize().into_bytes().into()
}

/// Identifies a statement by its content: HMAC-SHA-256 under the process's [`StatementKey`] over the query text, the
/// parameter type OIDs and the `search_path` in force where it is prepared, truncated to 64 bits. The same
/// text under the same search path gives the same id for every client of the process; clients with different search
/// paths, whose names may resolve to differently shaped tables, never share a server-side statement. Without the key
/// nobody can predict the id, or the server-side name, of a statement.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StatementId {
    hash: u64,
    /// The path was not known: nobody else gets this id.
    unshared: bool,
}

impl StatementId {
    /// `content`: [`content`] of the statement. So its text is not read again when only the path is another.
    fn of(key: &StatementKey, content: &[u8; 32], search_path: PathInForce<'_>) -> Self {
        let mut h = key.hmac();
        h.update(content);
        // The server's default is told apart from every value, the empty one included.
        match search_path {
            PathInForce::Default => h.update(&[0]),
            PathInForce::Is(path) => {
                h.update(&[1]);
                h.update(path.as_bytes());
            }
            PathInForce::Unknown(n) => {
                h.update(&[2]);
                h.update(&n.to_be_bytes());
            }
        }
        let d = h.finalize().into_bytes();
        Self {
            hash: u64::from_be_bytes([d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]]),
            unshared: matches!(search_path, PathInForce::Unknown(_)),
        }
    }

    /// The statement's name on the server: `ARCO_` and 16 lowercase hex digits.
    pub fn server_name(&self) -> String {
        format!("ARCO_{:016x}", self.hash)
    }
}

impl fmt::Debug for StatementId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "StatementId({:016x})", self.hash)
    }
}

/// A `Parse` message without its statement name: query text and parameter types. `Debug` omits the text.
#[derive(Clone, PartialEq, Eq)]
pub struct ParseBody {
    id: StatementId,
    content: [u8; 32],
    /// The payload after the name: query, NUL, parameter count, OIDs.
    tail: Bytes,
    /// Of a named statement, which is bound again and again.
    effect: Option<Effect>,
}

impl ParseBody {
    /// Splits a `Parse` payload into the statement name (raw bytes, as on the wire) and the body; `None` if it is
    /// malformed. `search_path`: the one in force where the statement is prepared.
    ///
    /// The parts are slices of `payload`, so what is stored keeps its whole buffer: it must hold nothing else.
    pub fn decode(
        payload: &Bytes,
        key: &StatementKey,
        search_path: PathInForce<'_>,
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
        let content = content(key, query, &oids);
        let body = ParseBody {
            id: StatementId::of(key, &content, search_path),
            content,
            tail: payload.slice_ref(rest),
            effect: (!name.is_empty()).then(|| Effect::of(query)),
        };
        Some((payload.slice_ref(name), body))
    }

    /// The same statement, prepared under `search_path`.
    pub(crate) fn under(&self, key: &StatementKey, search_path: PathInForce<'_>) -> Self {
        Self {
            id: StatementId::of(key, &self.content, search_path),
            ..self.clone()
        }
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

    /// [`Self::clear`] that can be taken back: returns what there was, for [`Self::put_back`].
    pub(crate) fn set_aside(&mut self) -> Self {
        let next = Self {
            generation: self.generation + 1,
            ..Self::default()
        };
        std::mem::replace(self, next)
    }

    /// Takes back the [`Self::set_aside`] that returned `was`, unless there was a [`Self::clear`] since.
    pub(crate) fn put_back(&mut self, was: Self) {
        if self.generation == was.generation + 1 {
            *self = was;
        }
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

    /// `client_name` stands for `parse` from now on, the same statement under another path. Returns what it stood for, for
    /// [`Self::restore`].
    pub(crate) fn replace(
        &mut self,
        client_name: &[u8],
        parse: ParseBody,
    ) -> Option<(Bytes, Entry)> {
        let (name, was) = self.take(client_name)?;
        self.insert_reserved(name.clone(), parse, was.1._memory.clone());
        Some((name, was))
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
    distrusted: bool,
    /// There may be some that are nobody else's.
    unshared: bool,
    /// Those of transactions that are over: no longer among the others, but the server has them still.
    closing: Vec<StatementId>,
}

/// Statements that may wait on a connection to be closed with its next batch, which is about 7 KiB of messages. If there
/// are more they are closed at once.
const MAX_CLOSING: usize = 256;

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
            distrusted: false,
            unshared: false,
            closing: Vec::new(),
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
        self.unshared |= id.unshared;
        evicted
    }

    /// The transaction is over: those that were prepared under a path that was not known are of no use any more. They are
    /// forgotten here and now, so that not even their client finds one again, and wait to be closed
    /// ([`Self::take_closing`]). Returns whether there is room for them to wait; if not, that must not be put off.
    pub(crate) fn retire_unshared(&mut self) -> bool {
        if std::mem::take(&mut self.unshared) {
            let all = self.last_use.keys().copied();
            let ids: Vec<StatementId> = all.filter(|id| id.unshared).collect();
            for id in &ids {
                self.remove(*id);
            }
            self.closing.extend(ids);
        }
        self.closing.len() <= MAX_CLOSING
    }

    /// How many wait to be closed.
    pub(crate) fn closing(&self) -> usize {
        self.closing.len()
    }

    /// Hands those out; the caller must close them on the server.
    pub(crate) fn take_closing(&mut self) -> Vec<StatementId> {
        std::mem::take(&mut self.closing)
    }

    /// One of them was not closed after all.
    pub(crate) fn close_later(&mut self, id: StatementId) {
        self.closing.push(id);
    }

    pub fn clear(&mut self) {
        self.last_use.clear();
        self.by_age.clear();
        self.generation += 1;
        self.distrusted = false;
        self.unshared = false;
        self.closing = Vec::new();
    }

    /// The connection may have others besides, until the next [`Self::clear`]. It is not for another transaction.
    pub(crate) fn distrust(&mut self) {
        self.distrusted = true;
    }

    pub(crate) fn distrusted(&self) -> bool {
        self.distrusted
    }

    /// As [`ClientStatements::set_aside`].
    pub(crate) fn set_aside(&mut self) -> Self {
        let next = Self {
            generation: self.generation + 1,
            ..Self::new(self.capacity)
        };
        std::mem::replace(self, next)
    }

    /// As [`ClientStatements::put_back`].
    pub(crate) fn put_back(&mut self, was: Self) {
        if self.generation == was.generation + 1 {
            *self = was;
        }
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

#[cfg(test)]
mod tests {
    use super::super::tests::*;
    use super::*;
    use crate::session::statements::is_server_name;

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

    /// Two clients, or two transactions of one, whose path is not known: neither has the statement of the other, nor of anyone
    /// who has a path.
    #[test]
    fn an_unknown_path_is_nobody_elses() {
        let payload = parse_payload("s", "select * from t", &[]);
        let id = |path: PathInForce<'_>| {
            let body = ParseBody::decode(&payload.clone().into(), &key(), path);
            body.unwrap().1.id()
        };
        let (one, two) = (PathInForce::unknown(), PathInForce::unknown());
        assert_ne!(one, two);
        let ids = [one, two, PathInForce::Default, PathInForce::Is("a")].map(id);
        let names: std::collections::HashSet<_> = ids.iter().map(|i| i.server_name()).collect();
        assert_eq!(names.len(), 4);
        assert_eq!(id(one), ids[0]);
    }

    #[test]
    fn unshared_statements_are_forgotten_and_handed_out_once() {
        let of = |path| {
            let payload = parse_payload("s", "select 1", &[]);
            let body = ParseBody::decode(&payload.into(), &key(), path);
            body.unwrap().1.id()
        };
        let shared = of(PathInForce::Default);
        let own = [(); 3].map(|()| of(PathInForce::unknown()));
        let mut s = ServerStatements::new(4);
        s.insert(shared);
        assert!(s.retire_unshared() && s.closing() == 0);
        for id in own {
            assert_eq!(s.insert(id), None);
        }
        assert_eq!(s.closing(), 0);
        s.remove(own[2]);
        assert!(s.retire_unshared());
        assert!(!own.iter().any(|id| s.contains(*id)));
        let mut taken = s.take_closing();
        taken.sort_unstable();
        let mut want = own[..2].to_vec();
        want.sort_unstable();
        assert_eq!(taken, want);
        assert!(s.retire_unshared() && s.take_closing().is_empty());
        assert_eq!(s.len(), 1);
        assert!(s.contains(shared));
        // One that comes back waits again, and a clear leaves nothing to close.
        s.close_later(own[0]);
        assert_eq!(s.closing(), 1);
        assert!(!s.contains(own[0]));
        s.clear();
        assert_eq!(s.closing(), 0);
    }

    #[test]
    fn those_that_wait_to_be_closed_are_bounded() {
        let mut s = ServerStatements::new(1000);
        let mut add = |many: usize| {
            for _ in 0..many {
                s.insert(
                    body("select 1", &[])
                        .under(&key(), PathInForce::unknown())
                        .id(),
                );
            }
            s.retire_unshared()
        };
        assert!(add(MAX_CLOSING));
        assert!(!add(1));
        assert_eq!(s.take_closing().len(), MAX_CLOSING + 1, "none is lost");
        assert!(s.retire_unshared());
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
}
