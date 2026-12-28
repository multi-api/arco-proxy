//! Prepared statements in transaction pooling.
//!
//! A client's named statements live in its [`ClientStatements`] (client name -> statement). On the server the proxy
//! prepares each distinct statement once per server connection under a name derived from its content and a
//! per-process secret, [`StatementId::server_name`], so clients of the same pool share them; [`ServerStatements`]
//! records which ones a server connection has, bounded by `prepared_cache_size` with least-recently-used eviction.
//! A server connection never leaves its pool, so statements are only ever shared between clients of one pool.
//!
//! The `search_path` in force where a statement is prepared is part of its content ([`PathInForce`]), also when it is
//! prepared once more because the connection lacks it. A `SET LOCAL` gives the path up to the end of its transaction, so
//! clients that use the same one share. If the proxy does not know the path the statement is nobody else's: it is forgotten
//! when its transaction ends, and closed on the server with the next batch on the connection ([`ServerStatements`] keeps
//! which); the client's next use of it prepares it as any other.
//!
//! The path is also taken for not known, up to the end of the transaction, where a text may mean something else under the
//! same one: behind a local role, `CALL` or `DO`, a text with `set_config` or one that makes a temporary table
//! ([`Shift`]). What a function does that such a text does not show is not noticed.
//!
//! Nothing here logs or formats query text: `Debug` shows neither SQL nor statement names.

mod lexer;
mod maps;
mod names;
mod path;
mod rewrite;

pub(crate) use lexer::{Lexer, Tok, Token, is_one_piece};
pub use maps::{
    ClientStatements, MAX_CLIENT_STATEMENT_BYTES, MAX_CLIENT_STATEMENTS, ParseBody,
    ServerStatements, StatementId, StatementKey, Stored,
};
pub(crate) use maps::{STATEMENT_OVERHEAD, kept_cost};
pub use names::{
    Deallocate, is_server_name, is_transaction_exit, parse_deallocate, touches_server_names,
};
pub(crate) use names::{
    MAX_NAME_BYTES, Shift, clears_all, first_word_is, rolls_back_to, shifts_names,
};
pub(crate) use path::BatchPath;
pub use path::PathInForce;
pub(crate) use rewrite::split_cstr;
pub use rewrite::{rewrite_bind, rewrite_bind_parts, rewrite_describe, rewrite_parse};

#[cfg(test)]
mod tests {
    use bytes::Bytes;

    use super::*;

    pub(super) fn decode_bytes(
        payload: impl AsRef<[u8]>,
        key: &StatementKey,
        search_path: Option<&str>,
    ) -> Option<(Bytes, ParseBody)> {
        let payload = Bytes::copy_from_slice(payload.as_ref());
        ParseBody::decode(&payload, key, search_path.into())
    }

    pub(super) fn parse_payload(name: &str, sql: &str, types: &[u32]) -> Vec<u8> {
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

    pub(super) fn key() -> StatementKey {
        StatementKey::from_bytes([7; 32])
    }

    pub(super) fn body(sql: &str, types: &[u32]) -> ParseBody {
        decode_bytes(parse_payload("any", sql, types), &key(), None)
            .expect("well-formed")
            .1
    }
}
