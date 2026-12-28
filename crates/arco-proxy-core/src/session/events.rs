//! The events of client sessions and their rate limits. Every field is a configured name, a client's database or user
//! name cut to 63 bytes, a peer address, a SQLSTATE, a count or a word fixed here; the only server text is the message
//! of a class-28 error at connect.
//!
//! Each event also counts, on its pool or on the node, whether or not its line is written. (The pool itself counts the
//! attempts to connect that end with the wait of the client: they have no line of their own.)

use std::io::{self, ErrorKind};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use super::limiter;
use super::startup::{MAX_SHOWN_NAME, truncate};
use super::{
    CLIENT_IDLE_TIMEOUT, CLIENT_WRITE_TIMEOUT, IDLE_IN_TRANSACTION_TIMEOUT, MESSAGE_ARRIVAL,
    SessionError,
};
use crate::config::{Config, ConfigDiff, ConfigError, PoolKey};
use crate::log::{self, Level, Throttle, Value};
use crate::memory::Full;
use crate::server::ServerError;
use crate::stats::{self, Refusal, TimeoutKind};

/// What tells I/O errors apart: the kind, and the operating system's number for those that have no kind of their own.
type Cause = (ErrorKind, Option<i32>);

/// One line per window for what a client can repeat at will or an outage repeats for every query.
const EVERY: Duration = Duration::from_secs(1);
/// And for failed logins, per (database, user, source).
const LOGIN_EVERY: Duration = Duration::from_secs(10);
/// Login keys told apart at once. Their names are the client's to choose: the others share one line.
const LOGIN_KEYS: usize = 256;
/// Longest server message logged.
const MAX_SERVER_TEXT: usize = 512;

/// Failed connects counted together: the pool, the reason and the operating system's error number, if any. Bounded:
/// pools and reasons are fixed, and the numbers are the system's few.
type ConnectKey = (PoolKey, &'static str, Option<i32>);

#[derive(Clone, PartialEq, Eq, Hash)]
struct LoginKey {
    database: String,
    user: String,
    source: IpAddr,
    reason: &'static str,
}

pub(super) struct Events {
    node: Arc<stats::Node>,
    login_failed: Throttle<LoginKey>,
    login_limited: Throttle<LoginKey>,
    refused: Throttle<Refusal>,
    pool_full: Throttle<PoolKey>,
    startup_timeout: Throttle<()>,
    memory: Throttle<(PoolKey, Option<Full>)>,
    connect_failed: Throttle<ConnectKey>,
    wait_timeout: Throttle<PoolKey>,
    server_lost: Throttle<(PoolKey, &'static str)>,
    accept_failed: Throttle<Cause>,
}

impl Events {
    pub(super) fn new(node: Arc<stats::Node>) -> Self {
        // Keys that are reasons or configured pools are few: no cap.
        const ALL: usize = usize::MAX;
        Self {
            node,
            login_failed: Throttle::new(LOGIN_EVERY, LOGIN_KEYS),
            login_limited: Throttle::new(LOGIN_EVERY, LOGIN_KEYS),
            refused: Throttle::new(EVERY, ALL),
            pool_full: Throttle::new(EVERY, ALL),
            startup_timeout: Throttle::new(EVERY, ALL),
            memory: Throttle::new(EVERY, ALL),
            connect_failed: Throttle::new(EVERY, ALL),
            wait_timeout: Throttle::new(EVERY, ALL),
            server_lost: Throttle::new(EVERY, ALL),
            accept_failed: Throttle::new(EVERY, ALL),
        }
    }
}

fn login_key(peer: SocketAddr, database: &str, user: &str, reason: &'static str) -> LoginKey {
    LoginKey {
        database: truncate(database, MAX_SHOWN_NAME).to_string(),
        user: truncate(user, MAX_SHOWN_NAME).to_string(),
        source: limiter::source(peer.ip()),
        reason,
    }
}

/// The fields of a login line: who, unless it stands for the keys beyond the cap, and how many.
fn login_fields<'a>(
    key: Option<&'a LoginKey>,
    source: &'a str,
    count: u64,
) -> Vec<(&'static str, Value<'a>)> {
    let mut fields = Vec::with_capacity(5);
    if let Some(key) = key {
        fields.extend([
            ("database", Value::Str(&key.database)),
            ("user", Value::Str(&key.user)),
            ("source", Value::Str(source)),
            ("reason", Value::Str(key.reason)),
        ]);
    }
    fields.push(("count", Value::U64(count)));
    fields
}

fn source_text(key: Option<&LoginKey>) -> String {
    key.map(|k| k.source.to_string()).unwrap_or_default()
}

fn write_login_failed((key, count): (Option<LoginKey>, u64)) {
    let source = source_text(key.as_ref());
    let fields = login_fields(key.as_ref(), &source, count);
    log::event(Level::Warn, "login_failed", &fields);
}

fn write_login_limited((key, count): (Option<LoginKey>, u64)) {
    let source = source_text(key.as_ref());
    let fields = login_fields(key.as_ref(), &source, count);
    log::event(Level::Warn, "login_limited", &fields);
}

fn write_refused(reason: &str, peer: Option<SocketAddr>, count: u64) {
    let mut fields = vec![("reason", Value::Str(reason)), ("count", Value::U64(count))];
    fields.extend(peer.map(|p| ("peer", Value::Addr(p))));
    log::event(Level::Warn, "client_refused", &fields);
}

/// A refusal for the limit of `pool`, which the line names.
fn write_pool_full(pool: &PoolKey, peer: Option<SocketAddr>, count: u64) {
    let mut fields = pool_fields(pool).to_vec();
    fields.push(("reason", Value::Str("pool_max_clients")));
    fields.push(("count", Value::U64(count)));
    fields.extend(peer.map(|p| ("peer", Value::Addr(p))));
    log::event(Level::Warn, "client_refused", &fields);
}

fn write_startup_timeout(peer: Option<SocketAddr>, count: u64) {
    let mut fields = vec![
        ("kind", Value::Str("startup")),
        ("count", Value::U64(count)),
    ];
    fields.extend(peer.map(|p| ("peer", Value::Addr(p))));
    log::event(Level::Warn, "client_timeout", &fields);
}

fn write_memory_limit(pool: &PoolKey, full: Option<Full>, count: u64) {
    let mut fields = pool_fields(pool).to_vec();
    fields.extend(full.map(|full| ("full", Value::Str(full.name()))));
    fields.push(("count", Value::U64(count)));
    log::event(Level::Warn, "memory_limit", &fields);
}

/// `kind`, the name of a variant of `io::ErrorKind` (written into `buf`), and `errno` if there is one.
fn cause_fields<'a>(
    (kind, errno): Cause,
    buf: &'a mut String,
    fields: &mut Vec<(&'static str, Value<'a>)>,
) {
    *buf = format!("{kind:?}");
    fields.push(("kind", Value::Str(buf)));
    fields.extend(errno.map(|n| ("errno", Value::I64(n.into()))));
}

fn accept_fields(cause: Cause, count: u64, buf: &mut String) -> Vec<(&'static str, Value<'_>)> {
    let mut fields = vec![("count", Value::U64(count))];
    cause_fields(cause, buf, &mut fields);
    fields
}

fn write_accept_failed(cause: Cause, count: u64) {
    let mut kind = String::new();
    let fields = accept_fields(cause, count, &mut kind);
    log::event(Level::Error, "accept_failed", &fields);
}

fn pool_fields(pool: &PoolKey) -> [(&'static str, Value<'_>); 2] {
    [
        ("database", Value::Str(&pool.database)),
        ("user", Value::Str(&pool.user)),
    ]
}

fn write_wait_timeout(pool: &PoolKey, count: u64) {
    let [database, user] = pool_fields(pool);
    let count = ("count", Value::U64(count));
    log::event(Level::Warn, "query_wait_timeout", &[database, user, count]);
}

fn write_server_lost(pool: &PoolKey, reason: &str, count: u64) {
    let [database, user] = pool_fields(pool);
    let reason = ("reason", Value::Str(reason));
    let count = ("count", Value::U64(count));
    log::event(Level::Warn, "server_lost", &[database, user, reason, count]);
}

/// Why a server connection could not be opened, as words fixed here.
fn connect_reason(e: &ServerError) -> &'static str {
    match e {
        ServerError::Resolve(_) => "resolve",
        ServerError::Connect(_) => "io",
        // The TLS error is text of the library, which may quote the server's certificate: only its kind is kept.
        ServerError::Tls(m) => {
            let m = m.to_ascii_lowercase().replace(' ', "");
            if m.contains("unknownissuer") {
                "tls_unknown_issuer"
            } else if m.contains("notvalidforname") {
                "tls_name_mismatch"
            } else if m.contains("expired") {
                "tls_expired"
            } else if m.contains("doesnotsupporttls") {
                "tls_not_supported"
            } else {
                "tls"
            }
        }
        ServerError::Auth(m) if class_28(m).is_some() => "auth_rejected",
        ServerError::Auth(_) => "auth",
        // The last two cannot be: only a connection that is open has those limits.
        ServerError::Protocol(_)
        | ServerError::ReplyTooLarge
        | ServerError::QueryReplyTooLarge { .. } => "protocol",
        ServerError::Fatal { .. } => "server_error",
        ServerError::Timeout => "timeout",
    }
}

/// The SQLSTATE and the server's message of an [`ServerError::Auth`] that carries the server's refusal.
fn class_28(text: &str) -> Option<(&str, &str)> {
    let (sqlstate, message) = text.split_once(": ")?;
    (sqlstate.len() == 5
        && sqlstate.starts_with("28")
        && sqlstate.bytes().all(|b| b.is_ascii_alphanumeric()))
    .then_some((sqlstate, message))
}

/// The fields of a failed connect. `buf` holds the text one of them borrows.
fn connect_fields<'a>(
    pool: &'a PoolKey,
    upstream: &'a str,
    e: &'a ServerError,
    count: u64,
    buf: &'a mut String,
) -> Vec<(&'static str, Value<'a>)> {
    let [database, user] = pool_fields(pool);
    let mut fields = vec![
        database,
        user,
        ("upstream", Value::Str(upstream)),
        ("reason", Value::Str(connect_reason(e))),
        ("count", Value::U64(count)),
    ];
    match e {
        ServerError::Connect(e) => cause_fields((e.kind(), e.raw_os_error()), buf, &mut fields),
        ServerError::Auth(text) => {
            if let Some((sqlstate, message)) = class_28(text) {
                let message = truncate(message, MAX_SERVER_TEXT);
                fields.push(("sqlstate", Value::Str(sqlstate)));
                fields.push(("message", Value::Str(message)));
            }
        }
        // Fixed text of the proxy.
        ServerError::Protocol(detail) => fields.push(("detail", Value::Str(detail))),
        ServerError::Fatal { sqlstate } if is_sqlstate(sqlstate) => {
            fields.push(("sqlstate", Value::Str(sqlstate)));
        }
        // The text of a failed lookup is the system's. Its number, if it has one (`EAI_SYSTEM`), says that the lookup
        // failed for a local cause, such as no descriptor left, rather than at DNS.
        ServerError::Resolve(_) => {
            fields.extend(errno(e).map(|n| ("errno", Value::I64(n.into()))));
        }
        ServerError::Fatal { .. }
        | ServerError::Tls(_)
        | ServerError::Timeout
        | ServerError::ReplyTooLarge
        | ServerError::QueryReplyTooLarge { .. } => {}
    }
    fields
}

/// The operating system's number of a failed lookup or connect.
fn errno(e: &ServerError) -> Option<i32> {
    match e {
        ServerError::Resolve(e) | ServerError::Connect(e) => e.raw_os_error(),
        _ => None,
    }
}

fn connect_key(pool: &PoolKey, e: &ServerError) -> ConnectKey {
    (pool.clone(), connect_reason(e), errno(e))
}

/// The fields of the line that sums up failed connects held back by the rate limit.
fn held_connect_fields<'a>(
    pool: &'a PoolKey,
    reason: &'a str,
    errno: Option<i32>,
    count: u64,
) -> Vec<(&'static str, Value<'a>)> {
    let [database, user] = pool_fields(pool);
    let mut fields = vec![
        database,
        user,
        ("reason", Value::Str(reason)),
        ("count", Value::U64(count)),
    ];
    fields.extend(errno.map(|n| ("errno", Value::I64(n.into()))));
    fields
}

/// Whether a SQLSTATE a server sent has the shape of one.
fn is_sqlstate(s: &str) -> bool {
    s.len() == 5 && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// The configuration read at the start is in force.
pub(super) fn config_loaded(config: &Config) {
    let fields = [
        ("generation", Value::U64(1)),
        ("pools", Value::U64(config.pools.len() as u64)),
        ("upstreams", Value::U64(config.upstreams.len() as u64)),
    ];
    log::event(Level::Info, "config_loaded", &fields);
}

/// Another one is, which differs by `diff`.
pub(super) fn config_reloaded(generation: u64, config: &Config, diff: &ConfigDiff) {
    let restart = diff.restart_required.join(",");
    let new_connections = diff.node.new_connections.join(",");
    let mut fields = vec![
        ("generation", Value::U64(generation)),
        ("pools", Value::U64(config.pools.len() as u64)),
        ("upstreams", Value::U64(config.upstreams.len() as u64)),
        ("added", Value::U64(diff.added.len() as u64)),
        ("removed", Value::U64(diff.removed.len() as u64)),
        ("changed", Value::U64(diff.changed.len() as u64)),
    ];
    for (name, settings) in [
        ("restart_required", &restart),
        ("new_connections", &new_connections),
    ] {
        if !settings.is_empty() {
            fields.push((name, Value::Str(settings)));
        }
    }
    log::event(Level::Info, "config_loaded", &fields);
}

/// Logs that a configuration was refused and why: words fixed in the code and names, never a value.
pub fn config_rejected(e: &ConfigError) {
    let mut fields = vec![("reason", Value::Str(e.reason()))];
    fields.extend(e.field().map(|field| ("field", Value::Str(field))));
    fields.extend(e.pool().map(pool_fields).into_iter().flatten());
    let mut buf = String::new();
    match e {
        ConfigError::Unreadable { kind, errno, .. } => {
            cause_fields((*kind, *errno), &mut buf, &mut fields);
        }
        ConfigError::Syntax { line: Some(n), .. } => {
            fields.push(("line", Value::U64(*n as u64)));
        }
        _ => {}
    }
    log::event(Level::Error, "config_rejected", &fields);
}

impl Events {
    /// `pool`: the counters of the pool the login was for, `None` if there is no such pool.
    pub(super) fn login_failed(
        &self,
        peer: SocketAddr,
        database: &str,
        user: &str,
        reason: &'static str,
        pool: Option<&stats::Pool>,
    ) {
        pool.map_or(&self.node.login_failures_unknown, |p| &p.login_failures)
            .inc();
        let key = login_key(peer, database, user, reason);
        if let Some(line) = self.login_failed.hit(key) {
            write_login_failed(line);
        }
    }

    /// `pool`: as for [`Self::login_failed`].
    pub(super) fn login_limited(
        &self,
        peer: SocketAddr,
        database: &str,
        user: &str,
        pool: Option<&stats::Pool>,
    ) {
        pool.map_or(&self.node.login_limited_unknown, |p| &p.login_limited)
            .inc();
        let key = login_key(peer, database, user, "too_many_failures");
        if let Some(line) = self.login_limited.hit(key) {
            write_login_limited(line);
        }
    }

    pub(super) fn refused(&self, reason: Refusal, peer: SocketAddr) {
        self.node.refused(reason);
        if let Some((_, count)) = self.refused.hit(reason) {
            write_refused(reason.name(), Some(peer), count);
        }
    }

    /// A client with the right password was refused because `pool` has as many as its `max_clients`.
    pub(super) fn pool_full(&self, pool: &stats::Pool, peer: SocketAddr) {
        pool.clients_refused.inc();
        if let Some((_, count)) = self.pool_full.hit(pool.key.clone()) {
            write_pool_full(&pool.key, Some(peer), count);
        }
    }

    pub(super) fn accept_failed(&self, e: &io::Error) {
        self.node.accept_errors.inc();
        let cause = (e.kind(), e.raw_os_error());
        if let Some((_, count)) = self.accept_failed.hit(cause) {
            write_accept_failed(cause, count);
        }
    }

    /// A message or batch of a client of `pool` was refused; `full`: what had no room for it.
    pub(super) fn memory_limit(&self, pool: &stats::Pool, full: Option<Full>) {
        self.node.memory_refusals.inc();
        if let Some((_, count)) = self.memory.hit((pool.key.clone(), full)) {
            write_memory_limit(&pool.key, full, count);
        }
    }

    pub(super) fn wait_timeout(&self, pool: &stats::Pool) {
        pool.wait_timeouts.inc();
        if let Some((_, count)) = self.wait_timeout.hit(pool.key.clone()) {
            write_wait_timeout(&pool.key, count);
        }
    }

    /// A server connection was closed for `reason` while a client was using it.
    pub(super) fn server_lost(&self, pool: &stats::Pool, reason: &'static str) {
        pool.server_lost.inc();
        if let Some((_, count)) = self.server_lost.hit((pool.key.clone(), reason)) {
            write_server_lost(&pool.key, reason, count);
        }
    }

    pub(super) fn connect_failed(&self, pool: &stats::Pool, upstream: &str, e: &ServerError) {
        pool.server_connect_errors.inc();
        let pool = &pool.key;
        let Some((_, count)) = self.connect_failed.hit(connect_key(pool, e)) else {
            return;
        };
        let mut kind = String::new();
        let fields = connect_fields(pool, upstream, e, count, &mut kind);
        log::event(Level::Error, "server_connect_failed", &fields);
    }

    pub(super) fn client_connected(&self, peer: SocketAddr, pool: &PoolKey) {
        let [database, user] = pool_fields(pool);
        let peer = ("peer", Value::Addr(peer));
        log::event(Level::Debug, "client_connected", &[peer, database, user]);
    }

    /// The end of a connection, `pool` being known once the client has logged in. `cut_short`: the client did not get to the
    /// end of what it was being sent, and was not told why.
    pub(super) fn client_ended(
        &self,
        peer: SocketAddr,
        pool: Option<&stats::Pool>,
        cut_short: bool,
        result: &Result<(), SessionError>,
    ) {
        let timeout = |level, kind: TimeoutKind| {
            if let Some(pool) = pool {
                pool.client_timeout(kind);
            }
            let kind = kind.name();
            let source = limiter::source(peer.ip()).to_string();
            let mut fields = vec![("kind", Value::Str(kind)), ("source", Value::Str(&source))];
            if let Some(pool) = pool {
                fields.extend(pool_fields(&pool.key));
            }
            log::event(level, "client_timeout", &fields);
        };
        let reason = match result {
            Ok(()) => "closed",
            Err(SessionError::Client(_)) => "connection_error",
            Err(SessionError::Protocol(_)) => {
                self.refused(Refusal::Protocol, peer);
                "protocol"
            }
            Err(SessionError::StartupTimeout) => {
                self.node.startup_timeouts.inc();
                if let Some((_, count)) = self.startup_timeout.hit(()) {
                    write_startup_timeout(Some(peer), count);
                }
                "timeout"
            }
            Err(SessionError::ClientTimeout(setting)) => {
                match *setting {
                    CLIENT_WRITE_TIMEOUT => timeout(Level::Warn, TimeoutKind::Write),
                    IDLE_IN_TRANSACTION_TIMEOUT => {
                        timeout(Level::Warn, TimeoutKind::IdleInTransaction)
                    }
                    // Routine for persistent connections: nothing per connection at the default level.
                    CLIENT_IDLE_TIMEOUT => timeout(Level::Debug, TimeoutKind::IdleSession),
                    MESSAGE_ARRIVAL => timeout(Level::Warn, TimeoutKind::Message),
                    // The settings above are all there are.
                    _ => {}
                }
                "timeout"
            }
            Err(SessionError::Tls) => "tls_handshake",
            Err(SessionError::AuthFailed) => "auth_failed",
            Err(SessionError::Refused(_)) => "refused",
            Err(SessionError::Server(_)) => "server",
            Err(SessionError::CutShort) => "cut_short",
            Err(SessionError::PoolRemoved) => "pool_removed",
            Err(SessionError::ShuttingDown) => "shutdown",
        };
        let mut fields = vec![
            ("peer", Value::Addr(peer)),
            ("reason", Value::Str(reason)),
            ("cut_short", Value::Bool(cut_short)),
        ];
        if let Some(pool) = pool {
            fields.extend(pool_fields(&pool.key));
        }
        log::event(Level::Debug, "client_disconnected", &fields);
    }

    /// Writes the counts the rate limits are holding back: those whose window ended, or `all` of them.
    pub(super) fn report_held(&self, all: bool) {
        self.login_failed
            .drain(all)
            .into_iter()
            .for_each(write_login_failed);
        self.login_limited
            .drain(all)
            .into_iter()
            .for_each(write_login_limited);
        for (reason, count) in self.refused.drain(all) {
            write_refused(reason.map_or("other", Refusal::name), None, count);
        }
        for (key, count) in self.pool_full.drain(all) {
            if let Some(pool) = key {
                write_pool_full(&pool, None, count);
            }
        }
        for (_, count) in self.startup_timeout.drain(all) {
            write_startup_timeout(None, count);
        }
        for (key, count) in self.accept_failed.drain(all) {
            if let Some(cause) = key {
                write_accept_failed(cause, count);
            }
        }
        for (key, count) in self.memory.drain(all) {
            if let Some((pool, full)) = key {
                write_memory_limit(&pool, full, count);
            }
        }
        for (key, count) in self.wait_timeout.drain(all) {
            if let Some(pool) = key {
                write_wait_timeout(&pool, count);
            }
        }
        for (key, count) in self.server_lost.drain(all) {
            if let Some((pool, reason)) = key {
                write_server_lost(&pool, reason, count);
            }
        }
        for (key, count) in self.connect_failed.drain(all) {
            if let Some((pool, reason, errno)) = key {
                // The line that opened the window had this reason and errno. Its other fields (`kind`, `sqlstate`,
                // `message`, `detail`) need not be those of every failure counted here, so none is repeated.
                let fields = held_connect_fields(&pool, reason, errno, count);
                log::event(Level::Error, "server_connect_failed", &fields);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The line of a failed connect, as it would be logged.
    fn connect_line(e: &ServerError) -> String {
        let pool = PoolKey {
            database: "d".into(),
            user: "u".into(),
        };
        let mut kind = String::new();
        let fields = connect_fields(&pool, "main", e, 1, &mut kind);
        log::encode(Level::Error, "server_connect_failed", &fields)
    }

    #[test]
    fn io_failures_keep_their_cause() {
        let os = |n| ServerError::Connect(io::Error::from_raw_os_error(n));
        let exhausted = connect_line(&os(24));
        assert!(exhausted.contains("\"reason\":\"io\""), "{exhausted}");
        assert!(exhausted.contains("\"errno\":24"), "{exhausted}");
        let refused = connect_line(&os(111));
        assert!(refused.contains("\"errno\":111"), "{refused}");
        assert!(refused.contains("\"kind\":\"ConnectionRefused\""));
        // This failed lookup has no errno, and its kind says nothing: the reason tells it apart.
        let lookup = connect_line(&ServerError::Resolve(io::Error::other(
            "failed to lookup address information: hostmarker",
        )));
        assert!(lookup.contains("\"reason\":\"resolve\""), "{lookup}");
        assert!(!lookup.contains("errno") && !lookup.contains("hostmarker"));
        let buffers = io::Error::from_raw_os_error(105);
        let mut kind = String::new();
        let line = log::encode(
            Level::Error,
            "accept_failed",
            &accept_fields((buffers.kind(), buffers.raw_os_error()), 1, &mut kind),
        );
        assert!(line.contains("\"errno\":105"), "{line}");
    }

    /// A lookup that fails for want of a descriptor is not a failure of DNS, and the log must show it.
    #[test]
    fn a_failed_lookup_keeps_its_errno() {
        let line = connect_line(&ServerError::Resolve(io::Error::from_raw_os_error(24)));
        assert!(line.contains("\"reason\":\"resolve\""), "{line}");
        assert!(line.contains("\"errno\":24"), "{line}");
    }

    /// Failures with different numbers are not counted under one another, and each summary says which it counts.
    #[test]
    fn held_connect_failures_are_told_apart_by_errno() {
        let pool = PoolKey {
            database: "d".into(),
            user: "u".into(),
        };
        let key = |e: &ServerError| connect_key(&pool, e);
        let os = |n| ServerError::Connect(io::Error::from_raw_os_error(n));
        assert!(key(&os(24)) != key(&os(105)));
        assert!(key(&os(24)) != key(&ServerError::Connect(io::Error::other("x"))));
        assert!(key(&os(24)) == key(&os(24)));
        let (pool, reason, errno) = key(&os(105));
        let line = log::encode(
            Level::Error,
            "server_connect_failed",
            &held_connect_fields(&pool, reason, errno, 3),
        );
        assert!(
            line.contains("\"errno\":105,") || line.contains("\"errno\":105}"),
            "{line}"
        );
        assert!(line.contains("\"count\":3"), "{line}");
    }

    #[test]
    fn connect_failures_are_reduced_to_fixed_words() {
        let tls = |m: &str| connect_reason(&ServerError::Tls(m.to_string()));
        assert_eq!(
            tls("invalid peer certificate: UnknownIssuer"),
            "tls_unknown_issuer"
        );
        assert_eq!(
            tls("invalid peer certificate: certificate not valid for name \"a\""),
            "tls_name_mismatch"
        );
        assert_eq!(
            tls("invalid peer certificate: certificate expired"),
            "tls_expired"
        );
        assert_eq!(tls("server does not support TLS"), "tls_not_supported");
        assert_eq!(tls("something else"), "tls");
        let refused = "28P01: password authentication failed";
        assert_eq!(
            class_28(refused),
            Some(("28P01", "password authentication failed"))
        );
        assert_eq!(class_28("server offers no supported SASL mechanism"), None);
        assert_eq!(class_28("53300: too many connections"), None);
    }
}
