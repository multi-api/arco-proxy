//! SCRAM-SHA-256 (RFC 5802 / RFC 7677), both roles, sans-I/O. Channel binding is not offered (`n,,` only).

use super::AuthError;
use crate::Secret;
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use hmac::{Hmac, Mac};
use rand::Rng;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const ITERATIONS: u32 = 4096;
/// Upper bound accepted from a server, so a hostile one cannot make us spin on PBKDF2.
const MAX_ITERATIONS: u32 = 10_000_000;
const SALT_LEN: usize = 16;
const NONCE_BYTES: usize = 18;
/// Base64 of the GS2 header `n,,`.
const GS2_B64: &str = "biws";

type Key = [u8; 32];

fn hmac(key: &[u8], data: &[&[u8]]) -> Key {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    for d in data {
        mac.update(d);
    }
    mac.finalize().into_bytes().into()
}

fn sha256(data: &[u8]) -> Key {
    Sha256::digest(data).into()
}

fn random_nonce() -> String {
    let mut b = [0u8; NONCE_BYTES];
    rand::rng().fill(&mut b[..]);
    B64.encode(b)
}

/// PBKDF2 over the SASLprep'd password; a password SASLprep rejects is used as raw bytes, as PostgreSQL does.
fn salted_password(password: &Secret, salt: &[u8], iterations: u32) -> Zeroizing<Key> {
    let mut out = Zeroizing::new([0u8; 32]);
    let pw = password.expose();
    match stringprep::saslprep(pw) {
        Ok(p) => pbkdf2::pbkdf2_hmac::<Sha256>(p.as_bytes(), salt, iterations, &mut *out),
        Err(_) => pbkdf2::pbkdf2_hmac::<Sha256>(pw.as_bytes(), salt, iterations, &mut *out),
    }
    out
}

fn xor(a: &Key, b: &Key) -> Key {
    std::array::from_fn(|i| a[i] ^ b[i])
}

/// What the server stores for a password: salt, iteration count, StoredKey and ServerKey.
#[derive(Clone)]
pub struct ScramVerifier {
    salt: Vec<u8>,
    iterations: u32,
    stored_key: Key,
    server_key: Key,
}

impl ScramVerifier {
    /// Builds a verifier with a random 16-byte salt and 4096 iterations.
    pub fn from_password(password: &Secret) -> Self {
        let mut salt = vec![0u8; SALT_LEN];
        rand::rng().fill(&mut salt[..]);
        Self::derive(password, salt, ITERATIONS)
    }

    #[cfg(test)]
    pub(crate) fn from_password_with_salt(
        password: &Secret,
        salt: Vec<u8>,
        iterations: u32,
    ) -> Self {
        Self::derive(password, salt, iterations)
    }

    fn derive(password: &Secret, salt: Vec<u8>, iterations: u32) -> Self {
        let salted = salted_password(password, &salt, iterations);
        let client_key = Zeroizing::new(hmac(&*salted, &[b"Client Key"]));
        Self {
            stored_key: sha256(&*client_key),
            server_key: hmac(&*salted, &[b"Server Key"]),
            salt,
            iterations,
        }
    }
}

impl std::fmt::Debug for ScramVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ScramVerifier(***)")
    }
}

/// Splits `k=v,k=v,...` into pairs; every attribute must be `<letter>=<value>`.
fn attrs(msg: &str) -> Result<Vec<(u8, &str)>, AuthError> {
    msg.split(',')
        .map(|a| match a.as_bytes() {
            [k, b'=', ..] if k.is_ascii_alphabetic() => Ok((*k, &a[2..])),
            _ => Err(AuthError::Malformed),
        })
        .collect()
}

fn utf8(msg: &[u8]) -> Result<&str, AuthError> {
    std::str::from_utf8(msg).map_err(|_| AuthError::Malformed)
}

fn auth_message(
    client_first_bare: &str,
    server_first: &str,
    client_final_no_proof: &str,
) -> String {
    format!("{client_first_bare},{server_first},{client_final_no_proof}")
}

enum ServerState {
    Start,
    AwaitFinal {
        nonce: String,
        client_first_bare: String,
        server_first: String,
    },
    Done,
}

/// The proxy acting as the SCRAM server toward a client.
pub struct ScramServer {
    salt_b64: String,
    iterations: u32,
    stored_key: Key,
    server_key: Key,
    server_nonce: String,
    state: ServerState,
}

impl ScramServer {
    pub fn new(verifier: &ScramVerifier) -> Self {
        Self::build(verifier, random_nonce())
    }

    #[cfg(test)]
    pub(crate) fn with_nonce(verifier: &ScramVerifier, server_nonce: &str) -> Self {
        Self::build(verifier, server_nonce.to_string())
    }

    fn build(v: &ScramVerifier, server_nonce: String) -> Self {
        Self {
            salt_b64: B64.encode(&v.salt),
            iterations: v.iterations,
            stored_key: v.stored_key,
            server_key: v.server_key,
            server_nonce,
            state: ServerState::Start,
        }
    }

    /// Takes the client-first message and returns server-first. The username is ignored: PostgreSQL sends
    /// `n=` or `n=*` and uses the startup user instead.
    pub fn handle_client_first(&mut self, msg: &[u8]) -> Result<Vec<u8>, AuthError> {
        if !matches!(self.state, ServerState::Start) {
            return Err(AuthError::Malformed);
        }
        let msg = utf8(msg)?;
        let bare = match msg.strip_prefix("n,,") {
            Some(b) => b,
            None if msg.starts_with("y,") || msg.starts_with("p=") => {
                return Err(AuthError::UnsupportedMechanism);
            }
            None => return Err(AuthError::Malformed),
        };
        let at = attrs(bare)?;
        let (Some((b'n', _)), Some((b'r', client_nonce))) = (at.first(), at.get(1)) else {
            return Err(AuthError::Malformed);
        };
        if client_nonce.is_empty() {
            return Err(AuthError::Malformed);
        }
        let nonce = format!("{client_nonce}{}", self.server_nonce);
        let server_first = format!("r={nonce},s={},i={}", self.salt_b64, self.iterations);
        self.state = ServerState::AwaitFinal {
            nonce,
            client_first_bare: bare.to_string(),
            server_first: server_first.clone(),
        };
        Ok(server_first.into_bytes())
    }

    /// Takes the client-final message, checks the proof and returns server-final.
    pub fn handle_client_final(&mut self, msg: &[u8]) -> Result<Vec<u8>, AuthError> {
        let ServerState::AwaitFinal {
            nonce,
            client_first_bare,
            server_first,
        } = std::mem::replace(&mut self.state, ServerState::Done)
        else {
            return Err(AuthError::Malformed);
        };
        let msg = utf8(msg)?;
        let (no_proof, proof_b64) = msg.rsplit_once(",p=").ok_or(AuthError::Malformed)?;
        let at = attrs(no_proof)?;
        let (Some((b'c', cbind)), Some((b'r', r))) = (at.first(), at.get(1)) else {
            return Err(AuthError::Malformed);
        };
        if *cbind != GS2_B64 || *r != nonce {
            return Err(AuthError::Malformed);
        }
        let proof: Key = B64
            .decode(proof_b64)
            .ok()
            .and_then(|p| p.try_into().ok())
            .ok_or(AuthError::Malformed)?;

        let auth = auth_message(&client_first_bare, &server_first, no_proof);
        let client_signature = hmac(&self.stored_key, &[auth.as_bytes()]);
        let client_key = Zeroizing::new(xor(&proof, &client_signature));
        if !bool::from(sha256(&*client_key).ct_eq(&self.stored_key)) {
            return Err(AuthError::BadProof);
        }
        let server_signature = hmac(&self.server_key, &[auth.as_bytes()]);
        Ok(format!("v={}", B64.encode(server_signature)).into_bytes())
    }
}

enum ClientState {
    Start,
    AwaitServerFirst { client_first_bare: String },
    AwaitServerFinal { server_signature: Key },
}

/// The proxy acting as the SCRAM client toward a server.
pub struct ScramClient {
    password: Secret,
    user: String,
    nonce: String,
    state: ClientState,
}

impl ScramClient {
    pub fn new(password: &Secret) -> Self {
        Self::build(password, "", random_nonce())
    }

    #[cfg(test)]
    pub(crate) fn with_nonce_and_user(password: &Secret, user: &str, nonce: &str) -> Self {
        Self::build(password, user, nonce.to_string())
    }

    fn build(password: &Secret, user: &str, nonce: String) -> Self {
        Self {
            password: Secret::new(password.expose().to_string()),
            user: user.to_string(),
            nonce,
            state: ClientState::Start,
        }
    }

    /// The client-first message. The username is empty: PostgreSQL uses the startup user.
    pub fn client_first(&mut self) -> Vec<u8> {
        let bare = format!("n={},r={}", self.user, self.nonce);
        let msg = format!("n,,{bare}");
        self.state = ClientState::AwaitServerFirst {
            client_first_bare: bare,
        };
        msg.into_bytes()
    }

    /// Takes server-first and returns client-final.
    pub fn handle_server_first(&mut self, msg: &[u8]) -> Result<Vec<u8>, AuthError> {
        let ClientState::AwaitServerFirst { client_first_bare } =
            std::mem::replace(&mut self.state, ClientState::Start)
        else {
            return Err(AuthError::Malformed);
        };
        let server_first = utf8(msg)?;
        let at = attrs(server_first)?;
        let (Some((b'r', nonce)), Some((b's', salt_b64)), Some((b'i', iters))) =
            (at.first(), at.get(1), at.get(2))
        else {
            return Err(AuthError::Malformed);
        };
        if !nonce.starts_with(self.nonce.as_str()) || nonce.len() == self.nonce.len() {
            return Err(AuthError::Malformed);
        }
        let salt = B64.decode(salt_b64).map_err(|_| AuthError::Malformed)?;
        let iterations: u32 = iters.parse().map_err(|_| AuthError::Malformed)?;
        if iterations == 0 || iterations > MAX_ITERATIONS {
            return Err(AuthError::Malformed);
        }

        let salted = salted_password(&self.password, &salt, iterations);
        let client_key = Zeroizing::new(hmac(&*salted, &[b"Client Key"]));
        let stored_key = sha256(&*client_key);
        let server_key = hmac(&*salted, &[b"Server Key"]);

        let no_proof = format!("c={GS2_B64},r={nonce}");
        let auth = auth_message(&client_first_bare, server_first, &no_proof);
        let client_signature = hmac(&stored_key, &[auth.as_bytes()]);
        let proof = xor(&client_key, &client_signature);
        let server_signature = hmac(&server_key, &[auth.as_bytes()]);

        self.state = ClientState::AwaitServerFinal { server_signature };
        Ok(format!("{no_proof},p={}", B64.encode(proof)).into_bytes())
    }

    /// Checks the server-final message against the signature we expect.
    pub fn verify_server_final(&self, msg: &[u8]) -> Result<(), AuthError> {
        let ClientState::AwaitServerFinal { server_signature } = &self.state else {
            return Err(AuthError::Malformed);
        };
        let v = utf8(msg)?.strip_prefix("v=").ok_or(AuthError::Malformed)?;
        let got = B64.decode(v).map_err(|_| AuthError::Malformed)?;
        if bool::from(got.as_slice().ct_eq(server_signature.as_slice())) {
            Ok(())
        } else {
            Err(AuthError::ServerSignatureMismatch)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD as B64};

    const C_NONCE: &str = "rOprNGfwEbeRWgbNEkqO";
    const S_SUFFIX: &str = "%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0";
    const SALT_B64: &str = "W22ZaJ0SNY7soEsUEjb6gQ==";
    const CLIENT_FIRST: &str = "n,,n=user,r=rOprNGfwEbeRWgbNEkqO";
    const SERVER_FIRST: &str =
        "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
    const CLIENT_FINAL: &str = "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,p=dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=";
    const SERVER_FINAL: &str = "v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=";

    fn secret(s: &str) -> Secret {
        Secret::new(s.to_string())
    }

    #[test]
    fn rfc7677_vector() {
        let salt = B64.decode(SALT_B64).unwrap();
        let verifier = ScramVerifier::from_password_with_salt(&secret("pencil"), salt, 4096);

        // Proxy as server.
        let mut server = ScramServer::with_nonce(&verifier, S_SUFFIX);
        let sf = server.handle_client_first(CLIENT_FIRST.as_bytes()).unwrap();
        assert_eq!(sf, SERVER_FIRST.as_bytes());
        let fin = server.handle_client_final(CLIENT_FINAL.as_bytes()).unwrap();
        assert_eq!(fin, SERVER_FINAL.as_bytes());

        // Proxy as client.
        let mut client = ScramClient::with_nonce_and_user(&secret("pencil"), "user", C_NONCE);
        assert_eq!(client.client_first(), CLIENT_FIRST.as_bytes());
        let cf = client.handle_server_first(SERVER_FIRST.as_bytes()).unwrap();
        assert_eq!(cf, CLIENT_FINAL.as_bytes());
        client.verify_server_final(SERVER_FINAL.as_bytes()).unwrap();
        assert_eq!(
            client.verify_server_final(b"v=7rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="),
            Err(AuthError::ServerSignatureMismatch)
        );
    }

    /// Runs the whole exchange; returns the client-final and the server after client-first.
    fn exchange_start(pw_client: &str, pw_server: &str) -> (Vec<u8>, ScramServer) {
        let verifier = ScramVerifier::from_password(&secret(pw_server));
        let mut server = ScramServer::new(&verifier);
        let mut client = ScramClient::new(&secret(pw_client));
        let cfirst = client.client_first();
        let sfirst = server.handle_client_first(&cfirst).unwrap();
        let cfinal = client.handle_server_first(&sfirst).unwrap();
        (cfinal, server)
    }

    #[test]
    fn client_and_server_agree() {
        let verifier = ScramVerifier::from_password(&secret("s3cret"));
        let mut server = ScramServer::new(&verifier);
        let mut client = ScramClient::new(&secret("s3cret"));
        let sfirst = server.handle_client_first(&client.client_first()).unwrap();
        let cfinal = client.handle_server_first(&sfirst).unwrap();
        let sfinal = server.handle_client_final(&cfinal).unwrap();
        client.verify_server_final(&sfinal).unwrap();

        let (cfinal, mut server) = exchange_start("wrong", "s3cret");
        assert_eq!(
            server.handle_client_final(&cfinal),
            Err(AuthError::BadProof)
        );
    }

    #[test]
    fn server_accepts_any_username_and_client_sends_empty() {
        let mut client = ScramClient::new(&secret("x"));
        assert!(client.client_first().starts_with(b"n,,n=,r="));
        let verifier = ScramVerifier::from_password(&secret("x"));
        for first in ["n,,n=,r=abc", "n,,n=*,r=abc", "n,,n=someone,r=abc"] {
            let mut s = ScramServer::new(&verifier);
            assert!(s.handle_client_first(first.as_bytes()).is_ok(), "{first}");
        }
    }

    #[test]
    fn bad_proof_first_and_last_byte() {
        for idx in [0usize, 31] {
            let (cfinal, mut server) = exchange_start("pw", "pw");
            let text = std::str::from_utf8(&cfinal).unwrap();
            let (head, proof_b64) = text.rsplit_once(",p=").unwrap();
            let mut proof = B64.decode(proof_b64).unwrap();
            assert_eq!(proof.len(), 32);
            proof[idx] ^= 0x01;
            let tampered = format!("{head},p={}", B64.encode(&proof));
            assert_eq!(
                server.handle_client_final(tampered.as_bytes()),
                Err(AuthError::BadProof),
                "byte {idx}"
            );
        }
    }

    #[test]
    fn saslprep_password_matches_postgres() {
        // The soft hyphen is mapped to nothing by SASLprep, so both spellings are the same password.
        let (cfinal, mut server) =
            exchange_start("p\u{e4}ssw\u{f6}rd\u{00AD}x", "p\u{e4}ssw\u{f6}rdx");
        assert!(server.handle_client_final(&cfinal).is_ok());
    }

    #[test]
    fn channel_binding_requests_are_unsupported() {
        let verifier = ScramVerifier::from_password(&secret("x"));
        for first in ["y,,n=,r=abc", "p=tls-server-end-point,,n=,r=abc"] {
            let mut s = ScramServer::new(&verifier);
            assert_eq!(
                s.handle_client_first(first.as_bytes()),
                Err(AuthError::UnsupportedMechanism)
            );
        }
    }

    #[test]
    fn malformed_and_out_of_order_messages() {
        let verifier = ScramVerifier::from_password(&secret("x"));
        let mut s = ScramServer::new(&verifier);
        assert_eq!(
            s.handle_client_final(b"c=biws,r=a,p=AAAA"),
            Err(AuthError::Malformed)
        );
        assert_eq!(s.handle_client_first(b"garbage"), Err(AuthError::Malformed));

        let (cfinal, mut server) = exchange_start("x", "x");
        let text = String::from_utf8(cfinal).unwrap();
        // Wrong nonce.
        let bad = text.replacen("r=", "r=zz", 1);
        assert_eq!(
            server.handle_client_final(bad.as_bytes()),
            Err(AuthError::Malformed)
        );

        let mut c = ScramClient::new(&secret("x"));
        let _ = c.client_first();
        // Server nonce does not extend the client nonce; zero iterations.
        assert_eq!(
            c.handle_server_first(b"r=other,s=AAAA,i=4096"),
            Err(AuthError::Malformed)
        );
    }
}
