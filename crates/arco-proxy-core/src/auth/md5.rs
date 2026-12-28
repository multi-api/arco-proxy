//! PostgreSQL MD5 password response, used only toward servers that ask for it.

use crate::Secret;
use md5::{Digest, Md5};
use std::fmt::Write;
use zeroize::Zeroizing;

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// `"md5" + hex(md5(hex(md5(password + user)) + salt))`.
pub fn md5_response(user: &str, password: &Secret, salt: [u8; 4]) -> String {
    let mut inner = Md5::new();
    inner.update(password.expose().as_bytes());
    inner.update(user.as_bytes());
    let inner_hex = Zeroizing::new(hex(&inner.finalize()));
    let mut outer = Md5::new();
    outer.update(inner_hex.as_bytes());
    outer.update(salt);
    format!("md5{}", hex(&outer.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Secret;

    // Obtained from a real PostgreSQL: select 'md5'||md5(md5('secret'||'postgres')||'abcd')
    #[test]
    fn md5_known_value() {
        let got = md5_response("postgres", &Secret::new("secret".into()), *b"abcd");
        assert_eq!(got, "md568a34aeb823f3662497ea0b9fb65e46a");
    }
}
