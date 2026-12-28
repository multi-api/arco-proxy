use bytes::{BufMut, Bytes, BytesMut};

use crate::protocol::{Message, write_message};
use crate::server::BY_REFERENCE;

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

/// The C string at the start of `b` and what follows its NUL.
pub(crate) fn split_cstr(b: &[u8]) -> Option<(&[u8], &[u8])> {
    let end = b.iter().position(|&c| c == 0)?;
    Some((&b[..end], &b[end + 1..]))
}

pub(super) fn put_cstr(out: &mut BytesMut, s: &[u8]) {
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
    use super::super::tests::*;
    use super::*;

    fn msg(tag: u8, payload: &[u8]) -> Message {
        Message {
            tag,
            payload: Bytes::copy_from_slice(payload),
        }
    }

    fn framed(tag: u8, payload: &[u8]) -> Bytes {
        let mut out = BytesMut::new();
        write_message(&mut out, tag, payload);
        out.freeze()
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
}
