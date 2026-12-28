//! One function for each parser of untrusted bytes, that takes any bytes. `tests/random_input.rs` and the targets of
//! `fuzz/` run the same ones. Each checks what must hold for every input; all else they need do is return.
#![allow(dead_code)]

use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use arco_proxy_core::protocol::{
    CodecError, MAX_MESSAGE_LEN, Message, Startup, read_message, read_startup,
};
use arco_proxy_core::{ScramClient, ScramServer, ScramVerifier, Secret, fuzzing};
use bytes::BytesMut;

/// The parser of HTTP requests is part of the program, not of the library.
#[path = "../../../arco-proxy/src/http/request.rs"]
mod request;

/// `read_message` grows its buffer by at most this at a time.
const READ_CHUNK: usize = 64 * 1024;

/// Runs a future that reads from memory and so never waits.
fn now<F: Future>(f: F) -> F::Output {
    match pin!(f).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("a read from memory waits"),
    }
}

/// The messages in `data` as the reader for servers splits them.
fn messages(mut data: &[u8]) -> (Vec<Message>, CodecError) {
    let mut out = Vec::new();
    loop {
        let mut buf = BytesMut::new();
        let had = data.len();
        let read = now(read_message(&mut data, &mut buf));
        // What is reserved follows from the bytes that arrived, whatever length was announced: at most one chunk more, in
        // a buffer that grows by doubling.
        let most = 2 * (had + READ_CHUNK);
        assert!(
            buf.capacity() <= most,
            "{} bytes reserved for {had}",
            buf.capacity()
        );
        match read {
            Ok(m) => out.push(m),
            Err(e) => return (out, e),
        }
    }
}

/// Messages of a server: login, reports and errors.
pub fn server_messages(data: &[u8]) {
    messages(data).0.iter().for_each(fuzzing::server_message);
}

/// Messages of a client: the framing, `Parse`, `Bind`, `Describe`, `Close`, and the text of queries.
pub fn client_messages(data: &[u8]) {
    let (read, end) = messages(data);
    // The two readers there are must split the same bytes the same way.
    let (split, error) = fuzzing::frontend_messages(data, MAX_MESSAGE_LEN);
    let parts =
        |all: &[Message]| -> Vec<_> { all.iter().map(|m| (m.tag, m.payload.clone())).collect() };
    assert!(parts(&read) == parts(&split), "the two readers differ");
    match error {
        None => assert!(matches!(end, CodecError::Io(_)), "only one refuses: {end}"),
        Some(e) => assert_eq!(e.to_string(), end.to_string()),
    }
    split.iter().for_each(fuzzing::client_message);
}

/// The packet a client begins with, and the parameters in it.
pub fn startup(mut data: &[u8]) {
    if let Ok(Startup::Params { params, .. }) = now(read_startup(&mut data)) {
        fuzzing::startup_parameters(&params);
    }
}

/// `client-first \0 client-final`; a `@` in the second stands for the nonce of the server.
pub fn scram_server(data: &[u8]) {
    let (first, last) = two(data);
    let mut server = ScramServer::new(verifier());
    let challenge = server.handle_client_first(first);
    let nonce = challenge
        .as_deref()
        .map(nonce_of)
        .unwrap_or_default()
        .to_vec();
    let answer = server.handle_client_final(&fill(last, &nonce));
    assert!(answer.is_err(), "accepted without the password");
}

fn verifier() -> &'static ScramVerifier {
    static VERIFIER: std::sync::OnceLock<ScramVerifier> = std::sync::OnceLock::new();
    VERIFIER.get_or_init(|| ScramVerifier::from_password(&Secret::new("right".into())))
}

/// The most iterations a server may ask for here. The proxy takes up to 10,000,000, by design: the count is in the
/// role's password on the server, and the work, seconds of it, is done away from the threads that serve sessions.
const MOST_ITERATIONS: u32 = 4096;

/// `server-first \0 server-final`; a `@` in the first stands for the nonce of the client.
pub fn scram_client(data: &[u8]) {
    let (first, last) = two(data);
    let mut client = ScramClient::new(&Secret::new("right".into()));
    let nonce = nonce_of(&client.client_first()).to_vec();
    let first = fill(first, &nonce);
    let asked = String::from_utf8_lossy(&first)
        .split(',')
        .filter_map(|a| a.strip_prefix("i=")?.parse::<u32>().ok())
        .max();
    if asked.is_some_and(|i| (MOST_ITERATIONS + 1..=10_000_000).contains(&i)) {
        return;
    }
    let _ = client.handle_server_first(&first);
    assert!(
        client.verify_server_final(last).is_err(),
        "accepted an unproven server"
    );
}

/// The answer to a server that asks for `iterations`, and whether there is one.
pub fn answers_scram(iterations: u32) -> bool {
    let mut client = ScramClient::new(&Secret::new("right".into()));
    let nonce = nonce_of(&client.client_first()).to_vec();
    let first = format!("r=@more,s=W22ZaJ0SNY7soEsUEjb6gQ==,i={iterations}");
    client
        .handle_server_first(&fill(first.as_bytes(), &nonce))
        .is_ok()
}

/// Splits at the first NUL, which no SCRAM message has.
fn two(data: &[u8]) -> (&[u8], &[u8]) {
    let at = data.iter().position(|b| *b == 0).unwrap_or(data.len());
    (&data[..at], data.get(at + 1..).unwrap_or_default())
}

/// What follows `r=`, up to a comma.
fn nonce_of(msg: &[u8]) -> &[u8] {
    let at = msg
        .windows(2)
        .position(|w| w == b"r=")
        .map_or(msg.len(), |at| at + 2);
    msg[at..].split(|b| *b == b',').next().unwrap_or_default()
}

fn fill(msg: &[u8], nonce: &[u8]) -> Vec<u8> {
    msg.split(|b| *b == b'@').collect::<Vec<_>>().join(nonce)
}

/// The text of a statement: `SET`, `DEALLOCATE`, names of the proxy, the end of a transaction.
pub fn statement(data: &[u8]) {
    fuzzing::statement(data);
}

/// A command of the admin console.
pub fn console(data: &[u8]) {
    fuzzing::console_command(&String::from_utf8_lossy(data));
}

/// The head of an HTTP request with the headers that are looked into.
pub fn http(data: &[u8]) {
    // Also as a header of its own, which most changes to a whole head do not leave in place.
    request::credentials(data);
    request::is_address(data);
    let Some(request) = request::Request::parse(data) else {
        return;
    };
    request.reads();
    request.authorization.map(request::credentials);
    for host in &request.hosts {
        request::is_address(host);
    }
    let local = "127.0.0.1:80".parse().expect("an address");
    for origin in &request.origins {
        request::is_own_origin(origin, local);
    }
}
