//! Proxy-issued cancel keys. Each client gets its own (process id, secret key) pair in BackendKeyData; the server's
//! own pair is never shown to a client. Forwarding a CancelRequest to the right server is Task 9: here the registry
//! only issues unique pairs and forgets each one when its client goes away.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use bytes::Bytes;
use rand::TryRngCore;
use rand::rngs::OsRng;

/// Key length for protocol 3.0 clients.
pub const KEY_LEN_3_0: usize = 4;
/// Key length for protocol 3.2 clients.
pub const KEY_LEN_3_2: usize = 32;

#[derive(Default)]
pub struct CancelRegistry {
    entries: Arc<Mutex<HashMap<i32, Bytes>>>,
}

/// A registered (pid, key) pair. Dropping it removes the entry. `Debug` omits the key.
pub struct CancelKey {
    pid: i32,
    key: Bytes,
    entries: Arc<Mutex<HashMap<i32, Bytes>>>,
}

impl CancelKey {
    pub fn pid(&self) -> i32 {
        self.pid
    }

    /// The secret key. Never log it.
    pub fn key(&self) -> &[u8] {
        &self.key
    }
}

impl fmt::Debug for CancelKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CancelKey")
            .field("pid", &self.pid)
            .finish_non_exhaustive()
    }
}

impl Drop for CancelKey {
    fn drop(&mut self) {
        lock(&self.entries).remove(&self.pid);
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Random bytes from the operating system. A failing OS RNG leaves nothing safe to do, so it panics.
fn os_random(buf: &mut [u8]) {
    OsRng
        .try_fill_bytes(buf)
        .expect("the operating system's random number generator failed");
}

impl CancelRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Issues a pair with a positive pid unique among live entries and a random key of `key_len` bytes
    /// ([`KEY_LEN_3_0`] or [`KEY_LEN_3_2`]).
    pub fn register(&self, key_len: usize) -> CancelKey {
        let mut key = vec![0u8; key_len];
        os_random(&mut key);
        let key = Bytes::from(key);
        let mut entries = lock(&self.entries);
        let pid = loop {
            let mut raw = [0u8; 4];
            os_random(&mut raw);
            let pid = (u32::from_be_bytes(raw) & 0x7FFF_FFFF) as i32;
            if pid != 0 && !entries.contains_key(&pid) {
                break pid;
            }
        };
        entries.insert(pid, key.clone());
        CancelKey {
            pid,
            key,
            entries: self.entries.clone(),
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        lock(&self.entries).len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pairs_are_unique_and_keys_have_the_asked_length() {
        let reg = CancelRegistry::new();
        let keys: Vec<_> = (0..1000).map(|_| reg.register(KEY_LEN_3_0)).collect();
        let pids: std::collections::HashSet<_> = keys.iter().map(|k| k.pid()).collect();
        assert_eq!(pids.len(), 1000);
        assert!(keys.iter().all(|k| k.pid() > 0 && k.key().len() == 4));
        assert_eq!(reg.register(KEY_LEN_3_2).key().len(), 32);
        assert_ne!(keys[0].key(), keys[1].key());
    }

    #[test]
    fn dropping_the_key_removes_the_entry() {
        let reg = CancelRegistry::new();
        let a = reg.register(KEY_LEN_3_0);
        let b = reg.register(KEY_LEN_3_0);
        assert_eq!(reg.len(), 2);
        drop(a);
        assert_eq!(reg.len(), 1);
        drop(b);
        assert_eq!(reg.len(), 0);
    }

    #[test]
    fn debug_hides_the_key() {
        let reg = CancelRegistry::new();
        let k = reg.register(KEY_LEN_3_2);
        let shown = format!("{k:?}");
        assert!(shown.contains(&k.pid().to_string()));
        assert!(!shown.contains("key"), "{shown}");
    }
}
