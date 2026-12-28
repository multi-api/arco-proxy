//! Builders for the backend messages the proxy itself originates. Each returns bytes ready to write.

use bytes::{BufMut, Bytes, BytesMut};

use super::codec::write_message;

/// Appends a NUL-terminated string. Interior NULs are dropped so they cannot corrupt the framing.
fn put_cstr(out: &mut Vec<u8>, s: &str) {
    out.extend(s.bytes().filter(|b| *b != 0));
    out.push(0);
}

fn build(tag: u8, payload: &[u8]) -> Bytes {
    let mut out = BytesMut::with_capacity(5 + payload.len());
    write_message(&mut out, tag, payload);
    out.freeze()
}

/// `ErrorResponse` with severity (`S` and `V`), SQLSTATE (`C`) and message (`M`) fields.
pub fn error_response(severity: &str, sqlstate: &str, message: &str) -> Bytes {
    let mut p = Vec::with_capacity(16 + severity.len() * 2 + sqlstate.len() + message.len());
    p.push(b'S');
    put_cstr(&mut p, severity);
    p.push(b'V');
    put_cstr(&mut p, severity);
    p.push(b'C');
    put_cstr(&mut p, sqlstate);
    p.push(b'M');
    put_cstr(&mut p, message);
    p.push(0);
    build(b'E', &p)
}

/// `ReadyForQuery`; `status` is `b'I'`, `b'T'` or `b'E'`.
pub fn ready_for_query(status: u8) -> Bytes {
    build(b'Z', &[status])
}

pub fn parse_complete() -> Bytes {
    build(b'1', &[])
}

pub fn close_complete() -> Bytes {
    build(b'3', &[])
}

pub fn command_complete(tag: &str) -> Bytes {
    let mut p = Vec::with_capacity(tag.len() + 1);
    put_cstr(&mut p, tag);
    build(b'C', &p)
}

pub fn parameter_status(name: &str, value: &str) -> Bytes {
    let mut p = Vec::with_capacity(name.len() + value.len() + 2);
    put_cstr(&mut p, name);
    put_cstr(&mut p, value);
    build(b'S', &p)
}

/// `BackendKeyData`; `key` is 4 bytes for protocol 3.0 and up to 256 bytes for 3.2.
pub fn backend_key_data(pid: i32, key: &[u8]) -> Bytes {
    let mut p = BytesMut::with_capacity(4 + key.len());
    p.put_i32(pid);
    p.put_slice(key);
    build(b'K', &p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ready_for_query_bytes() {
        assert_eq!(&ready_for_query(b'I')[..], b"Z\0\0\0\x05I");
    }

    #[test]
    fn empty_messages() {
        assert_eq!(&parse_complete()[..], b"1\0\0\0\x04");
        assert_eq!(&close_complete()[..], b"3\0\0\0\x04");
    }

    #[test]
    fn error_response_layout() {
        let b = error_response("FATAL", "28000", "no");
        assert_eq!(&b[..], b"E\0\0\0\x1eSFATAL\0VFATAL\0C28000\0Mno\0\0");
    }

    #[test]
    fn command_and_parameter_status() {
        assert_eq!(&command_complete("SET")[..], b"C\0\0\0\x08SET\0");
        assert_eq!(&parameter_status("a", "b")[..], b"S\0\0\0\x08a\0b\0");
    }

    #[test]
    fn backend_key_data_keeps_long_keys() {
        let key = [7u8; 32];
        let b = backend_key_data(9, &key);
        assert_eq!(b.len(), 5 + 4 + 32);
        assert_eq!(&b[5..9], &9i32.to_be_bytes());
        assert_eq!(&b[9..], &key[..]);
    }

    #[test]
    fn interior_nul_is_dropped() {
        assert_eq!(&command_complete("A\0B")[..], b"C\0\0\0\x07AB\0");
    }
}
