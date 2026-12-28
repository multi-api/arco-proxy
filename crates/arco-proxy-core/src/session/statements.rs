//! Prepared statements in transaction pooling.
//!
//! A client's named statements live in its [`ClientStatements`] (client name -> statement). On the server the proxy
//! prepares each distinct statement once per server connection under a name derived from its content,
//! [`StatementId::server_name`], so clients of the same pool share them; [`ServerStatements`] records which ones a
//! server connection has, bounded by `prepared_cache_size` with least-recently-used eviction. A server connection
//! never leaves its pool, so statements are only ever shared between clients of one pool.
//!
//! Nothing here logs or formats query text: `Debug` shows neither SQL nor statement names.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::Arc;

use bytes::{BufMut, Bytes, BytesMut};
use sha2::{Digest, Sha256};

use crate::protocol::{Message, write_message};

/// Named statements one client may hold at once. A `Parse` beyond it fails with `53400`.
pub const MAX_CLIENT_STATEMENTS: usize = 10_000;

/// Identifies a statement by its content: SHA-256 over the query text and the parameter type OIDs, truncated to
/// 64 bits. A client cannot choose an id other than by sending that exact statement.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StatementId(u64);

impl StatementId {
    fn of(query: &[u8], param_types: &[u32]) -> Self {
        let mut h = Sha256::new();
        // Length prefixes keep (text, types) pairs from colliding by concatenation.
        h.update((query.len() as u64).to_be_bytes());
        h.update(query);
        h.update((param_types.len() as u64).to_be_bytes());
        for t in param_types {
            h.update(t.to_be_bytes());
        }
        let d = h.finalize();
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
    /// The payload after the name: query, NUL, parameter count, OIDs. Copied, so it pins no read buffer.
    tail: Bytes,
}

impl ParseBody {
    /// Splits a `Parse` payload into the statement name and the body; `None` if it is malformed. A name that is
    /// not UTF-8 is taken lossily.
    pub fn decode(payload: &[u8]) -> Option<(String, ParseBody)> {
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
            id: StatementId::of(query, &oids),
            tail: Bytes::copy_from_slice(rest),
        };
        Some((String::from_utf8_lossy(name).into_owned(), body))
    }

    pub fn id(&self) -> StatementId {
        self.id
    }

    /// A framed `Parse` that prepares this statement under `name`.
    pub fn message(&self, name: &str) -> Bytes {
        let mut payload = BytesMut::with_capacity(name.len() + 1 + self.tail.len());
        put_cstr(&mut payload, name);
        payload.put_slice(&self.tail);
        frame(b'P', &payload)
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

/// One client's named statements: client name -> (id, body). Unbounded by itself; the session refuses a `Parse`
/// once [`MAX_CLIENT_STATEMENTS`] names are in use.
#[derive(Default)]
pub struct ClientStatements {
    map: HashMap<String, (StatementId, Arc<ParseBody>)>,
    /// Bumped by `clear`, so that undo records taken before it are ignored.
    generation: u64,
}

impl fmt::Debug for ClientStatements {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientStatements")
            .field("len", &self.map.len())
            .finish()
    }
}

impl ClientStatements {
    pub fn new() -> Self {
        Self::default()
    }

    /// Records `parse` under `client_name`, replacing any entry of that name.
    pub fn insert(&mut self, client_name: &str, parse: ParseBody) -> StatementId {
        let id = parse.id;
        self.map
            .insert(client_name.to_string(), (id, Arc::new(parse)));
        id
    }

    pub fn get(&self, client_name: &str) -> Option<(StatementId, Arc<ParseBody>)> {
        self.map.get(client_name).cloned()
    }

    /// Forgets `client_name`; whether it existed.
    pub fn remove(&mut self, client_name: &str) -> bool {
        self.map.remove(client_name).is_some()
    }

    pub fn clear(&mut self) {
        self.map.clear();
        self.generation += 1;
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    pub(crate) fn take(&mut self, client_name: &str) -> Option<(StatementId, Arc<ParseBody>)> {
        self.map.remove(client_name)
    }

    pub(crate) fn restore(&mut self, client_name: String, entry: (StatementId, Arc<ParseBody>)) {
        self.map.insert(client_name, entry);
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }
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
    let parts =
        split_cstr(&msg.payload).and_then(|(portal, rest)| Some((portal, split_cstr(rest)?.1)));
    match parts {
        Some((portal, rest)) => {
            let mut head = portal.to_vec();
            head.push(0);
            with_name(msg.tag, &head, name, rest)
        }
        None => frame(msg.tag, &msg.payload),
    }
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
    Name(String),
}

/// Recognises `DEALLOCATE [PREPARE] { name | ALL }` with optional trailing semicolons and whitespace, and nothing
/// else (no comments, no second statement). Unquoted names fold to lower case as PostgreSQL does; quoted names keep
/// their case, with `""` for a quote.
pub fn parse_deallocate(sql: &str) -> Option<Deallocate> {
    #[derive(PartialEq)]
    enum Tok {
        Word(String),
        Quoted(String),
        Semi,
    }
    let b = sql.as_bytes();
    let mut toks = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c) {
            i += 1;
        } else if c == b';' {
            toks.push(Tok::Semi);
            i += 1;
        } else if c == b'"' {
            let mut name = String::new();
            let mut j = i + 1;
            loop {
                let end = j + sql[j..].find('"')?;
                name.push_str(&sql[j..end]);
                if b.get(end + 1) == Some(&b'"') {
                    name.push('"');
                    j = end + 2;
                } else {
                    i = end + 1;
                    break;
                }
            }
            if name.is_empty() {
                return None;
            }
            toks.push(Tok::Quoted(name));
        } else if c.is_ascii_alphabetic() || c == b'_' || c >= 0x80 {
            let start = i;
            while i < b.len()
                && (b[i].is_ascii_alphanumeric() || b[i] == b'_' || b[i] == b'$' || b[i] >= 0x80)
            {
                i += 1;
            }
            toks.push(Tok::Word(sql[start..i].to_ascii_lowercase()));
        } else {
            return None;
        }
    }
    while toks.last() == Some(&Tok::Semi) {
        toks.pop();
    }
    let rest = match toks.split_first()? {
        (Tok::Word(w), rest) if w == "deallocate" => rest,
        _ => return None,
    };
    let target = match rest {
        [Tok::Word(p), t] if p == "prepare" => t,
        [t] => t,
        _ => return None,
    };
    match target {
        Tok::Word(w) if w == "all" => Some(Deallocate::All),
        Tok::Word(w) if w != "prepare" => Some(Deallocate::Name(w.clone())),
        Tok::Quoted(q) => Some(Deallocate::Name(q.clone())),
        _ => None,
    }
}

/// The C string at the start of `b` and what follows its NUL.
pub(crate) fn split_cstr(b: &[u8]) -> Option<(&[u8], &[u8])> {
    let end = b.iter().position(|&c| c == 0)?;
    Some((&b[..end], &b[end + 1..]))
}

fn put_cstr(out: &mut BytesMut, s: &str) {
    out.put_slice(s.as_bytes());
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
    put_cstr(&mut payload, name);
    payload.put_slice(rest);
    frame(tag, &payload)
}

#[cfg(test)]
mod tests {
    use super::*;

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

    fn body(sql: &str, types: &[u32]) -> ParseBody {
        ParseBody::decode(&parse_payload("any", sql, types))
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
        let ia = a.insert("s1", body("select $1", &[23]));
        let ib = b.insert("pdo_stmt_00000001", body("select $1", &[23]));
        assert_eq!(ia, ib);
        let name = ia.server_name();
        assert_eq!(name, ib.server_name());
        assert!(name.starts_with("ARCO_") && name.len() == 21, "{name}");
        assert!(name[5..].bytes().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(ia, a.insert("s2", body("select $2", &[23])));
        assert_eq!(a.get("s1").map(|(id, _)| id), Some(ia));
        assert_eq!(a.get("s1").unwrap().1.id(), ia);
        assert_eq!(a.len(), 2);
        assert!(a.remove("s1"));
        assert!(!a.remove("s1"));
        assert!(a.get("s1").is_none());
        a.clear();
        assert!(a.get("s2").is_none());
        assert!(a.is_empty());
        assert!(b.get("pdo_stmt_00000001").is_some(), "clients are separate");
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
        let name = |s: &str| Some(Name(s.to_string()));
        assert_eq!(parse_deallocate("DEALLOCATE x"), name("x"));
        assert_eq!(parse_deallocate("deallocate prepare \"x\""), name("x"));
        assert_eq!(parse_deallocate("DEALLOCATE ALL;"), Some(All));
        assert_eq!(parse_deallocate("DEALLOCATE PREPARE all"), Some(All));
        assert_eq!(parse_deallocate("  deallocate  x ;  \n\t"), name("x"));
        assert_eq!(
            parse_deallocate("DEALLOCATE pdo_stmt_0000000a"),
            name("pdo_stmt_0000000a")
        );
        // Unquoted names fold to lower case, quoted ones keep case and doubled quotes.
        assert_eq!(parse_deallocate("DEALLOCATE Pdo_Stmt"), name("pdo_stmt"));
        assert_eq!(
            parse_deallocate("DEALLOCATE \"My \"\"S\"\"\""),
            name("My \"S\"")
        );
        assert_eq!(parse_deallocate("DEALLOCATE \"ALL\""), name("ALL"));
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
            assert_eq!(parse_deallocate(not), None, "{not}");
        }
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
        assert!(ParseBody::decode(&good).is_some());
        for bad in [
            &good[..good.len() - 1],         // truncated type list
            &good[..3],                      // no query terminator
            &[b's', 0, b'q', 0, 0xff, 0xff], // negative count
            &[b's', 0, b'q', 0, 0],          // short count
        ] {
            assert!(ParseBody::decode(bad).is_none(), "{bad:?}");
        }
        let mut trailing = good.clone();
        trailing.push(0);
        assert!(ParseBody::decode(&trailing).is_none());
    }

    #[test]
    fn debug_shows_no_text_or_names() {
        let b = body("select secret_column", &[]);
        assert!(!format!("{b:?}").contains("secret"));
        let mut c = ClientStatements::new();
        c.insert("hidden_name", b);
        assert!(!format!("{c:?}").contains("hidden"));
        assert!(!format!("{c:?}").contains("secret"));
    }
}
