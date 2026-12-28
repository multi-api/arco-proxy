//! One HTTP request over a plain socket, as it is on the wire.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// A response read to the end of the connection.
#[derive(Debug)]
pub struct Response {
    pub status: u16,
    /// The status line and the headers.
    pub head: String,
    pub body: String,
}

impl Response {
    /// The value of the header `name`; panics if it is there twice.
    pub fn header(&self, name: &str) -> Option<&str> {
        let mut found = self.head.lines().skip(1).filter_map(|line| {
            let (key, value) = line.split_once(':')?;
            key.eq_ignore_ascii_case(name).then(|| value.trim())
        });
        let value = found.next();
        assert!(found.next().is_none(), "{name} twice in {}", self.head);
        value
    }
}

/// Sends `request` to `port` of 127.0.0.1 and reads until the server closes the connection. `None`: it was closed
/// without an answer. Panics if that takes more than 30 s.
pub async fn exchange(port: u16, request: &[u8]) -> Option<Response> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .await
        .expect("connect to the HTTP listener");
    // The server may answer and close before it has read everything.
    let _ = stream.write_all(request).await;
    read_response(&mut stream).await
}

/// See [`exchange`].
pub async fn read_response(stream: &mut TcpStream) -> Option<Response> {
    let mut bytes = Vec::new();
    let end = stream.read_to_end(&mut bytes);
    let end = tokio::time::timeout(Duration::from_secs(30), end).await;
    // A reset after the response is an end as well.
    let _ = end.expect("the server closes the connection");
    let text = String::from_utf8(bytes).expect("a response in UTF-8");
    let (head, body) = text.split_once("\r\n\r\n")?;
    let status = head.strip_prefix("HTTP/1.1 ").expect("an HTTP/1.1 status");
    Some(Response {
        status: status[..3].parse().expect("a status code"),
        head: head.to_string(),
        body: body.to_string(),
    })
}

/// `GET path` with the header lines `headers` (each ending in `\r\n`).
pub async fn get(port: u16, path: &str, headers: &str) -> Response {
    get_as(port, &format!("127.0.0.1:{port}"), path, headers).await
}

/// [`get`] with `host` in the `Host` header.
pub async fn get_as(port: u16, host: &str, path: &str, headers: &str) -> Response {
    let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n{headers}\r\n");
    let response = exchange(port, request.as_bytes()).await;
    response.expect("an answer")
}
