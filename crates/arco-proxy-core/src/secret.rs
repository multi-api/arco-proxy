//! A string that never shows up in logs and is wiped on drop.

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// A password or key. `Debug` prints `Secret(***)`; the memory is zeroed when dropped.
#[derive(Clone)]
pub struct Secret(Zeroizing<String>);

impl Secret {
    pub fn new(s: String) -> Self {
        Self(Zeroizing::new(s))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    /// Whether `given`, from someone who may be guessing, is the secret. Digests are compared, in constant time, so the
    /// answer takes as long whether little or much of it is right, its length included.
    pub fn matches(&self, given: &[u8]) -> bool {
        let digest = Sha256::digest(self.0.as_bytes());
        Sha256::digest(given).ct_eq(&digest).into()
    }

    /// Whether both hold the same text.
    pub fn same(&self, other: &Self) -> bool {
        self.0.as_bytes().ct_eq(other.0.as_bytes()).into()
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(***)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_debug_hides_value() {
        let s = Secret::new("hunter2".to_string());
        assert_eq!(format!("{s:?}"), "Secret(***)");
        assert_eq!(format!("{s:#?}"), "Secret(***)");
        assert_eq!(s.expose(), "hunter2");
    }

    #[test]
    fn only_the_whole_secret_matches() {
        let s = Secret::new("hunter2".to_string());
        assert!(s.matches(b"hunter2"));
        for wrong in ["", "hunter", "hunter22", "Hunter2", "\0hunter2"] {
            assert!(!s.matches(wrong.as_bytes()), "{wrong:?}");
        }
    }
}
