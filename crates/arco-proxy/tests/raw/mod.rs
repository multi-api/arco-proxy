//! A small raw-protocol client for the tests that need exact control over the messages (COPY, the extended
//! protocol). It speaks protocol 3.0 and authenticates with SCRAM-SHA-256 only.
// Each test binary uses a different part of this module.
#![allow(dead_code)]

use arco_proxy_core::Secret;
use arco_proxy_core::protocol::{Message, read_message, write_message};
use arco_proxy_core::{ScramClient, protocol::MAX_STARTUP_LEN};
use bytes::BytesMut;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

pub struct RawClient {
    stream: TcpStream,
    buf: BytesMut,
    /// ParameterStatus values received at startup.
    pub params: Vec<(String, String)>,
    /// BackendKeyData received at startup: (pid, key).
    pub backend_key: (i32, Vec<u8>),
    /// NegotiateProtocolVersion payload, if the proxy sent one.
    pub negotiate: Option<Vec<u8>>,
}

/// SQLSTATE (`C`) and message (`M`) of an ErrorResponse.
pub fn error_fields(msg: &Message) -> (String, String) {
    assert_eq!(msg.tag, b'E', "not an ErrorResponse");
    let (mut code, mut text) = (String::new(), String::new());
    for field in msg.payload.split(|b| *b == 0) {
        match field.first() {
            Some(b'C') => code = String::from_utf8_lossy(&field[1..]).into_owned(),
            Some(b'M') => text = String::from_utf8_lossy(&field[1..]).into_owned(),
            _ => {}
        }
    }
    (code, text)
}

fn auth_code(msg: &Message) -> i32 {
    assert_eq!(
        msg.tag, b'R',
        "expected an authentication message, got {msg:?}"
    );
    i32::from_be_bytes(msg.payload[..4].try_into().unwrap())
}

impl RawClient {
    /// Connects with protocol 3.0 and authenticates. `Err` carries the ErrorResponse's (SQLSTATE, message).
    pub async fn connect(
        port: u16,
        user: &str,
        database: &str,
        password: &str,
    ) -> Result<Self, (String, String)> {
        Self::connect_with(
            port,
            196_608,
            &[("user", user), ("database", database)],
            password,
        )
        .await
    }

    /// Connects asking for protocol `version` with the startup parameters `params`.
    pub async fn connect_with(
        port: u16,
        version: u32,
        params: &[(&str, &str)],
        password: &str,
    ) -> Result<Self, (String, String)> {
        Self::connect_at("127.0.0.1", port, version, params, password).await
    }

    /// Connects to `host:port` (the proxy or a PostgreSQL server) with protocol 3.0.
    pub async fn connect_host(
        host: &str,
        port: u16,
        user: &str,
        database: &str,
        password: &str,
    ) -> Result<Self, (String, String)> {
        let params = [("user", user), ("database", database)];
        Self::connect_at(host, port, 196_608, &params, password).await
    }

    async fn connect_at(
        host: &str,
        port: u16,
        version: u32,
        params: &[(&str, &str)],
        password: &str,
    ) -> Result<Self, (String, String)> {
        let stream = TcpStream::connect((host, port)).await.expect("tcp connect");
        let mut c = Self {
            stream,
            buf: BytesMut::new(),
            params: Vec::new(),
            backend_key: (0, Vec::new()),
            negotiate: None,
        };
        let mut body = version.to_be_bytes().to_vec();
        for &(k, v) in params {
            body.extend_from_slice(k.as_bytes());
            body.push(0);
            body.extend_from_slice(v.as_bytes());
            body.push(0);
        }
        body.push(0);
        assert!(body.len() + 4 < MAX_STARTUP_LEN);
        let mut packet = ((body.len() + 4) as u32).to_be_bytes().to_vec();
        packet.extend_from_slice(&body);
        c.stream.write_all(&packet).await.unwrap();

        let mut m = c.recv().await;
        if m.tag == b'v' {
            c.negotiate = Some(m.payload.to_vec());
            m = c.recv().await;
        }
        if m.tag == b'E' {
            return Err(error_fields(&m));
        }
        assert_eq!(auth_code(&m), 10, "expected AuthenticationSASL");
        let mechanisms = &m.payload[4..];
        assert_eq!(
            mechanisms, b"SCRAM-SHA-256\0\0",
            "only SCRAM-SHA-256 is offered"
        );

        let mut scram = ScramClient::new(&Secret::new(password.to_string()));
        let first = scram.client_first();
        let mut p = b"SCRAM-SHA-256\0".to_vec();
        p.extend_from_slice(&(first.len() as i32).to_be_bytes());
        p.extend_from_slice(&first);
        c.send(b'p', &p).await;

        let m = c.recv().await;
        if m.tag == b'E' {
            return Err(error_fields(&m));
        }
        assert_eq!(auth_code(&m), 11, "expected AuthenticationSASLContinue");
        let fin = scram
            .handle_server_first(&m.payload[4..])
            .expect("server-first");
        c.send(b'p', &fin).await;

        let m = c.recv().await;
        if m.tag == b'E' {
            return Err(error_fields(&m));
        }
        assert_eq!(auth_code(&m), 12, "expected AuthenticationSASLFinal");
        scram
            .verify_server_final(&m.payload[4..])
            .expect("server signature");
        let m = c.recv().await;
        assert_eq!(auth_code(&m), 0, "expected AuthenticationOk");
        loop {
            let m = c.recv().await;
            match m.tag {
                b'S' => {
                    let mut parts = m.payload.split(|b| *b == 0);
                    let name = String::from_utf8_lossy(parts.next().unwrap()).into_owned();
                    let value = String::from_utf8_lossy(parts.next().unwrap()).into_owned();
                    c.params.push((name, value));
                }
                b'K' => {
                    let pid = i32::from_be_bytes(m.payload[..4].try_into().unwrap());
                    c.backend_key = (pid, m.payload[4..].to_vec());
                }
                b'Z' => return Ok(c),
                b'E' => return Err(error_fields(&m)),
                other => panic!("unexpected message {:?} during startup", other as char),
            }
        }
    }

    /// Starts a SCRAM login and stops after server-first; returns its salt (base64) and iteration count.
    pub async fn scram_salt(port: u16, user: &str, database: &str) -> (String, u32) {
        let stream = TcpStream::connect(("127.0.0.1", port))
            .await
            .expect("tcp connect");
        let mut c = Self {
            stream,
            buf: BytesMut::new(),
            params: Vec::new(),
            backend_key: (0, Vec::new()),
            negotiate: None,
        };
        let mut body = 196_608u32.to_be_bytes().to_vec();
        for (k, v) in [("user", user), ("database", database)] {
            body.extend_from_slice(k.as_bytes());
            body.push(0);
            body.extend_from_slice(v.as_bytes());
            body.push(0);
        }
        body.push(0);
        let mut packet = ((body.len() + 4) as u32).to_be_bytes().to_vec();
        packet.extend_from_slice(&body);
        c.stream.write_all(&packet).await.unwrap();
        let m = c.recv().await;
        assert_eq!(auth_code(&m), 10, "expected AuthenticationSASL");
        let first = b"n,,n=,r=probenonce";
        let mut p = b"SCRAM-SHA-256\0".to_vec();
        p.extend_from_slice(&(first.len() as i32).to_be_bytes());
        p.extend_from_slice(first);
        c.send(b'p', &p).await;
        let m = c.recv().await;
        assert_eq!(auth_code(&m), 11, "expected AuthenticationSASLContinue");
        let server_first = std::str::from_utf8(&m.payload[4..]).unwrap().to_string();
        let (mut salt, mut iterations) = (String::new(), 0);
        for attr in server_first.split(',') {
            if let Some(v) = attr.strip_prefix("s=") {
                salt = v.to_string();
            } else if let Some(v) = attr.strip_prefix("i=") {
                iterations = v.parse().unwrap();
            }
        }
        (salt, iterations)
    }

    pub async fn send(&mut self, tag: u8, payload: &[u8]) {
        let mut out = BytesMut::new();
        write_message(&mut out, tag, payload);
        self.stream.write_all(&out).await.expect("send");
    }

    pub async fn recv(&mut self) -> Message {
        read_message(&mut self.stream, &mut self.buf)
            .await
            .expect("recv")
    }

    /// Writes all `frames` with one write, so the receiver sees them pipelined.
    pub async fn send_all(&mut self, frames: &[Frame]) {
        let mut out = BytesMut::new();
        for (tag, payload) in frames {
            write_message(&mut out, *tag, payload);
        }
        self.stream.write_all(&out).await.expect("send");
    }

    /// Sends `frames` and reads up to and including ReadyForQuery.
    pub async fn exchange(&mut self, frames: &[Frame]) -> Vec<Message> {
        self.send_all(frames).await;
        self.until_ready().await
    }

    /// The next message, or `None` once the peer has closed the connection.
    pub async fn try_recv(&mut self) -> Option<Message> {
        read_message(&mut self.stream, &mut self.buf).await.ok()
    }

    /// Sends a simple Query.
    pub async fn send_query(&mut self, sql: &str) {
        let mut p = sql.as_bytes().to_vec();
        p.push(0);
        self.send(b'Q', &p).await;
    }

    /// Reads up to and including ReadyForQuery.
    pub async fn until_ready(&mut self) -> Vec<Message> {
        let mut out = Vec::new();
        loop {
            let m = self.recv().await;
            let done = m.tag == b'Z';
            out.push(m);
            if done {
                return out;
            }
        }
    }

    /// A simple query, read up to and including ReadyForQuery.
    pub async fn query(&mut self, sql: &str) -> Vec<Message> {
        self.send_query(sql).await;
        self.until_ready().await
    }
}

/// A frontend message: tag and payload.
pub type Frame = (u8, Vec<u8>);

fn cstr(v: &mut Vec<u8>, s: &str) {
    v.extend_from_slice(s.as_bytes());
    v.push(0);
}

pub fn query(sql: &str) -> Frame {
    let mut p = Vec::new();
    cstr(&mut p, sql);
    (b'Q', p)
}

/// Parse with explicit parameter type OIDs (none: the server infers them).
pub fn parse(name: &str, sql: &str, types: &[u32]) -> Frame {
    let mut p = Vec::new();
    cstr(&mut p, name);
    cstr(&mut p, sql);
    p.extend_from_slice(&(types.len() as i16).to_be_bytes());
    for t in types {
        p.extend_from_slice(&t.to_be_bytes());
    }
    (b'P', p)
}

/// Bind with text parameters and text results.
pub fn bind(portal: &str, stmt: &str, params: &[&str]) -> Frame {
    let mut p = Vec::new();
    cstr(&mut p, portal);
    cstr(&mut p, stmt);
    p.extend_from_slice(&0i16.to_be_bytes());
    p.extend_from_slice(&(params.len() as i16).to_be_bytes());
    for v in params {
        p.extend_from_slice(&(v.len() as i32).to_be_bytes());
        p.extend_from_slice(v.as_bytes());
    }
    p.extend_from_slice(&0i16.to_be_bytes());
    (b'B', p)
}

/// Describe or Close target: `b'S'` statement, `b'P'` portal.
fn target(tag: u8, kind: u8, name: &str) -> Frame {
    let mut p = vec![kind];
    cstr(&mut p, name);
    (tag, p)
}

pub fn describe(kind: u8, name: &str) -> Frame {
    target(b'D', kind, name)
}

pub fn close(kind: u8, name: &str) -> Frame {
    target(b'C', kind, name)
}

pub fn execute(portal: &str, max_rows: i32) -> Frame {
    let mut p = Vec::new();
    cstr(&mut p, portal);
    p.extend_from_slice(&max_rows.to_be_bytes());
    (b'E', p)
}

pub fn sync() -> Frame {
    (b'S', Vec::new())
}

pub fn flush() -> Frame {
    (b'H', Vec::new())
}

/// The tags of `msgs` as a string, e.g. `"12DCZ"`.
pub fn tags(msgs: &[Message]) -> String {
    msgs.iter().map(|m| m.tag as char).collect()
}

/// The first column of every DataRow in `msgs`, as text (`NULL` for null).
pub fn values(msgs: &[Message]) -> Vec<String> {
    msgs.iter()
        .filter(|m| m.tag == b'D')
        .map(|m| {
            let len = i32::from_be_bytes(m.payload[2..6].try_into().unwrap());
            if len < 0 {
                "NULL".to_string()
            } else {
                String::from_utf8_lossy(&m.payload[6..6 + len as usize]).into_owned()
            }
        })
        .collect()
}
