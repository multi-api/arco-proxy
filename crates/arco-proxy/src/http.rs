//! The HTTP endpoint: a health check, metrics, a status document and a page that shows it.
//!
//! It only reads. A request is a `GET` or `HEAD` of a fixed path; no part of it is stored, logged or sent back, and its
//! body is never read. What is served is made from one [`Shared::snapshot`], a copy, so a reader that is slow holds
//! nothing a session needs. One request per connection.
//!
//! Everything a connection can take is bounded: their number, the size of the request, the time to send it and to read
//! the response. One snapshot is taken at a time, away from the threads that serve sessions.

mod render;

use std::borrow::Cow;
use std::io::{self, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use arco_proxy_core::connector::UpstreamConnector;
use arco_proxy_core::log::{self, Level, Throttle, Value};
use arco_proxy_core::session::{AuthLimiter, Shared, Verdict};
use arco_proxy_core::stats::Snapshot;
use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, Semaphore, oneshot};
use tokio::task::{JoinHandle, JoinSet};
use zeroize::Zeroizing;

/// The one user there is.
const USER: &[u8] = b"arco";
/// Connections served at once.
const MAX_CONNECTIONS: usize = 32;
/// Beyond those, so many at once are still read, and answered only if they ask for the health check: a load balancer has
/// to get through when others hold every place.
const SPARE_CONNECTIONS: usize = 4;
/// Longest time for each of these to send the request, and then to read the answer.
const SPARE_TIMEOUT: Duration = Duration::from_secs(1);
/// Largest request line and headers together.
const MAX_HEAD: usize = 8 * 1024;
/// Longest time to send them.
const READ_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest time to read the whole response.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// After the response, what still comes is read and dropped for this long, up to so many bytes. A socket closed with
/// unread bytes is reset, and the client may lose the response.
const LINGER: Duration = Duration::from_secs(1);
const MAX_LINGER_BYTES: u64 = 4 * 1024 * 1024;
/// One line per window for each reason of `http_refused`.
const REFUSED_EVERY: Duration = Duration::from_secs(1);

const HEALTH: &[u8] = b"/healthz";

const TEXT: &str = "text/plain; charset=utf-8";
const HTML: &str = "text/html; charset=utf-8";
const SCRIPT: &str = "text/javascript; charset=utf-8";
const STYLE: &str = "text/css; charset=utf-8";
const JSON: &str = "application/json";
const METRICS: &str = "text/plain; version=0.0.4; charset=utf-8";

/// Of every response. There is no header that would let a page of another site read one.
const HEADERS: &str = "Connection: close\r\n\
    Cache-Control: no-store\r\n\
    Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; \
    frame-ancestors 'none'\r\n\
    Cross-Origin-Resource-Policy: same-origin\r\n\
    Referrer-Policy: no-referrer\r\n\
    X-Content-Type-Options: nosniff\r\n";

type Node = Arc<Shared<UpstreamConnector>>;

/// The endpoint at work.
pub struct Endpoint {
    state: Arc<State>,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

impl Endpoint {
    pub fn start(listener: TcpListener, shared: Node) -> Self {
        let state = Arc::new(State::default());
        let (stop, stopped) = oneshot::channel();
        let task = tokio::spawn(run(listener, shared, state.clone(), stopped));
        Self { state, stop, task }
    }

    /// Logs the counts that the rate limit is holding back and whose window has ended. To be called about once a second.
    pub fn report_held_events(&self) {
        self.state.report_held(false);
    }

    /// Closes the listener and every connection, and logs what is left to log.
    pub async fn stop(self) {
        let _ = self.stop.send(());
        let _ = self.task.await;
        self.state.report_held(true);
    }
}

/// What is kept between connections.
struct State {
    places: Arc<Semaphore>,
    spare: Arc<Semaphore>,
    /// Failed passwords. Its own, so that nothing that happens here can touch the logins of clients.
    limiter: AuthLimiter,
    /// Held by the one snapshot in the making.
    rendering: Arc<Mutex<()>>,
    refused: Throttle<&'static str>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            places: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            spare: Arc::new(Semaphore::new(SPARE_CONNECTIONS)),
            limiter: AuthLimiter::new(),
            rendering: Arc::default(),
            refused: Throttle::new(REFUSED_EVERY, usize::MAX),
        }
    }
}

impl State {
    fn refuse(&self, reason: &'static str, peer: SocketAddr) {
        if let Some((_, count)) = self.refused.hit(reason) {
            write_refused(reason, Some(peer), count);
        }
    }

    fn report_held(&self, all: bool) {
        for (reason, count) in self.refused.drain(all) {
            write_refused(reason.unwrap_or("other"), None, count);
        }
    }
}

fn write_refused(reason: &str, peer: Option<SocketAddr>, count: u64) {
    let mut fields = vec![("reason", Value::Str(reason)), ("count", Value::U64(count))];
    fields.extend(peer.map(|p| ("peer", Value::Addr(p))));
    log::event(Level::Warn, "http_refused", &fields);
}

async fn run(
    listener: TcpListener,
    shared: Node,
    state: Arc<State>,
    mut stopped: oneshot::Receiver<()>,
) {
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = &mut stopped => break,
            Some(_) = connections.join_next() => {}
            accepted = listener.accept() => match accepted {
                Ok((stream, peer)) => {
                    let (shared, state) = (shared.clone(), state.clone());
                    if let Ok(place) = state.places.clone().try_acquire_owned() {
                        connections.spawn(async move {
                            let _place = place;
                            serve(stream, peer, &shared, &state).await;
                        });
                    } else if let Ok(place) = state.spare.clone().try_acquire_owned() {
                        connections.spawn(async move {
                            let _place = place;
                            serve_health(stream, peer, &shared, &state).await;
                        });
                    } else {
                        state.refuse("busy", peer);
                        turn_away(stream);
                    }
                }
                // Out of file descriptors and the like: back off instead of spinning.
                Err(e) => {
                    shared.accept_failed(&e);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }
    }
    drop(listener);
    // Waits until none of them can log any more.
    connections.shutdown().await;
}

/// Says that there is no place, if that can be done without waiting, and closes the connection.
fn turn_away(stream: TcpStream) {
    if let Ok(mut stream) = stream.into_std() {
        let response = Response::busy();
        let _ = stream.write(response.head().as_bytes());
        let _ = stream.write(&response.body);
    }
}

struct Response {
    /// Code and phrase.
    status: &'static str,
    content_type: &'static str,
    /// Header lines beyond those of every response.
    extra: &'static str,
    body: Cow<'static, [u8]>,
}

impl Response {
    fn new(content_type: &'static str, body: impl Into<Cow<'static, [u8]>>) -> Self {
        Self {
            status: "200 OK",
            content_type,
            extra: "",
            body: body.into(),
        }
    }

    fn text(status: &'static str, body: &'static str) -> Self {
        Self {
            status,
            ..Self::new(TEXT, body.as_bytes())
        }
    }

    fn busy() -> Self {
        Self::text("503 Service Unavailable", "too many connections\n")
    }

    fn with(self, extra: &'static str) -> Self {
        Self { extra, ..self }
    }

    fn head(&self) -> String {
        format!(
            "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\n{HEADERS}{}\r\n",
            self.status,
            self.content_type,
            self.body.len(),
            self.extra
        )
    }
}

async fn serve(mut stream: TcpStream, peer: SocketAddr, shared: &Node, state: &State) {
    let Ok(local) = stream.local_addr() else {
        return;
    };
    // It may have the password in it.
    let mut head = Zeroizing::new(vec![0; MAX_HEAD]);
    let read = tokio::time::timeout(READ_TIMEOUT, read_head(&mut stream, &mut head)).await;
    let mut with_body = true;
    let response = match read {
        Err(_) => return state.refuse("timeout", peer),
        Ok(Head::Gone) => return,
        Ok(Head::TooLarge) => {
            state.refuse("too_large", peer);
            Response::text(
                "431 Request Header Fields Too Large",
                "the request is too large\n",
            )
        }
        Ok(Head::Complete(len)) => match Request::parse(&head[..len]) {
            None => Response::text("400 Bad Request", "not a valid request\n"),
            Some(request) => {
                with_body = request.method != b"HEAD";
                answer(&request, local, peer, shared, state).await
            }
        },
    };
    drop(head);
    let written = send(&mut stream, &response, with_body);
    match tokio::time::timeout(WRITE_TIMEOUT, written).await {
        Err(_) => state.refuse("timeout", peer),
        Ok(Err(_)) => {}
        Ok(Ok(())) => {
            drop(response);
            linger(stream).await;
        }
    }
}

/// Serves a connection in one of the spare places: the health check, or a refusal.
async fn serve_health(mut stream: TcpStream, peer: SocketAddr, shared: &Node, state: &State) {
    let mut head = Zeroizing::new(vec![0; MAX_HEAD]);
    let read = tokio::time::timeout(SPARE_TIMEOUT, read_head(&mut stream, &mut head)).await;
    let request = match &read {
        Ok(Head::Gone) => return,
        Ok(Head::Complete(len)) => Request::parse(&head[..*len]),
        Ok(Head::TooLarge) | Err(_) => None,
    };
    let (response, with_body) = match request {
        Some(request) if request.reads() && request.path == HEALTH => {
            (health(shared), request.method != b"HEAD")
        }
        _ => {
            state.refuse("busy", peer);
            (Response::busy(), true)
        }
    };
    let written = send(&mut stream, &response, with_body);
    let _ = tokio::time::timeout(SPARE_TIMEOUT, written).await;
}

async fn send(stream: &mut TcpStream, response: &Response, with_body: bool) -> io::Result<()> {
    stream.write_all(response.head().as_bytes()).await?;
    if with_body {
        stream.write_all(&response.body).await?;
    }
    stream.shutdown().await
}

fn health(shared: &Node) -> Response {
    if shared.shutting_down() {
        shutting_down()
    } else {
        Response::text("200 OK", "ok\n")
    }
}

fn shutting_down() -> Response {
    Response::text("503 Service Unavailable", "shutting down\n")
}

async fn linger(stream: TcpStream) {
    let mut rest = stream.take(MAX_LINGER_BYTES);
    let gone = async {
        let mut sink = [0; 4096];
        while matches!(rest.read(&mut sink).await, Ok(n) if n > 0) {}
    };
    let _ = tokio::time::timeout(LINGER, gone).await;
}

enum Head {
    /// Its length, with the empty line that ends it.
    Complete(usize),
    TooLarge,
    /// The client left.
    Gone,
}

async fn read_head(stream: &mut TcpStream, head: &mut [u8]) -> Head {
    const END: &[u8] = b"\r\n\r\n";
    let mut len = 0;
    while len < head.len() {
        let n = match stream.read(&mut head[len..]).await {
            Ok(n) if n > 0 => n,
            _ => return Head::Gone,
        };
        // The end may have come in pieces.
        let from = len.saturating_sub(END.len() - 1);
        len += n;
        let end = head[from..len].windows(END.len()).position(|w| w == END);
        if let Some(at) = end {
            return Head::Complete(from + at + END.len());
        }
    }
    Head::TooLarge
}

struct Request<'a> {
    method: &'a [u8],
    /// Without the query.
    path: &'a [u8],
    hosts: Vec<&'a [u8]>,
    origins: Vec<&'a [u8]>,
    authorization: Option<&'a [u8]>,
}

impl<'a> Request<'a> {
    /// `None` if it is not HTTP/1.
    fn parse(head: &'a [u8]) -> Option<Self> {
        let mut lines = head.strip_suffix(b"\r\n\r\n")?.split(|b| *b == b'\n');
        let mut line = || {
            let line = lines.next()?;
            Some(line.strip_suffix(b"\r").unwrap_or(line))
        };
        let mut words = line()?.split(|b| *b == b' ');
        let (method, target, version) = (words.next()?, words.next()?, words.next()?);
        let known = version == b"HTTP/1.1" || version == b"HTTP/1.0";
        if !known || words.next().is_some() || method.is_empty() || target.is_empty() {
            return None;
        }
        let mut request = Self {
            method,
            path: target.split(|b| *b == b'?').next()?,
            hosts: Vec::new(),
            origins: Vec::new(),
            authorization: None,
        };
        while let Some(line) = line() {
            let colon = line.iter().position(|b| *b == b':')?;
            let (name, value) = (&line[..colon], line[colon + 1..].trim_ascii());
            if name.is_empty() || !name.iter().all(u8::is_ascii_graphic) {
                return None;
            }
            if name.eq_ignore_ascii_case(b"host") {
                request.hosts.push(value);
            } else if name.eq_ignore_ascii_case(b"origin") {
                request.origins.push(value);
            } else if name.eq_ignore_ascii_case(b"authorization") {
                request.authorization = Some(value);
            }
        }
        Some(request)
    }

    fn reads(&self) -> bool {
        matches!(self.method, b"GET" | b"HEAD")
    }
}

async fn answer(
    request: &Request<'_>,
    local: SocketAddr,
    peer: SocketAddr,
    shared: &Node,
    state: &State,
) -> Response {
    if !request.reads() {
        return Response::text("405 Method Not Allowed", "only GET and HEAD\n")
            .with("Allow: GET, HEAD\r\n");
    }
    if request.path == HEALTH {
        return health(shared);
    }
    if shared.shutting_down() {
        return shutting_down();
    }
    if !request.origins.iter().all(|o| is_own_origin(o, local)) {
        return other_site(peer, state);
    }
    let config = shared.config();
    let Some(http) = &config.http else {
        // The section stays until a restart. Without it nobody could say who may read this.
        return Response::text("503 Service Unavailable", "not configured\n");
    };
    if let Some(password) = &http.password {
        let verdict = match request.authorization {
            // How a browser begins.
            None => Verdict::Rejected,
            Some(given) => match state.limiter.begin(peer.ip(), "", "") {
                Some(attempt) => attempt.judge(credentials(given).is_some_and(|given| {
                    let mut parts = given.splitn(2, |b| *b == b':');
                    let user = parts.next() == Some(USER);
                    password.matches(parts.next().unwrap_or_default()) && user
                })),
                None => Verdict::Limited,
            },
        };
        match verdict {
            Verdict::Accepted => {}
            Verdict::Rejected => {
                state.refuse("auth", peer);
                return Response::text("401 Unauthorized", "unauthorized\n")
                    .with("WWW-Authenticate: Basic realm=\"arco-proxy\"\r\n");
            }
            Verdict::Limited => {
                state.refuse("auth", peer);
                return Response::text("429 Too Many Requests", "too many failed attempts\n")
                    .with("Retry-After: 60\r\n");
            }
        }
    } else if request.hosts.is_empty() || !request.hosts.iter().all(|h| is_address(h)) {
        // Anyone can make a name lead here, and for the browser a page under that name is of this very site. With a
        // password that is of no use: the browser does not send it there.
        return other_site(peer, state);
    }
    let status_page = http.status_page;
    // Not kept while waiting: it has passwords in it.
    drop(config);
    match request.path {
        b"/metrics" => state.render(shared, METRICS, render::metrics).await,
        b"/status" => state.render(shared, JSON, render::status).await,
        b"/" if status_page => Response::new(HTML, include_bytes!("status.html").as_slice()),
        b"/status.js" if status_page => {
            Response::new(SCRIPT, include_bytes!("status.js").as_slice())
        }
        b"/status.css" if status_page => {
            Response::new(STYLE, include_bytes!("status.css").as_slice())
        }
        _ => Response::text("404 Not Found", "not found\n"),
    }
}

fn other_site(peer: SocketAddr, state: &State) -> Response {
    state.refuse("origin", peer);
    Response::text("403 Forbidden", "not for other sites\n")
}

impl State {
    /// The body `make` writes from a snapshot taken now.
    async fn render(
        &self,
        shared: &Node,
        content_type: &'static str,
        make: fn(&Snapshot) -> String,
    ) -> Response {
        // Goes with the work, which ends by itself even if nobody waits for it any more.
        let turn = self.rendering.clone().lock_owned().await;
        let shared = shared.clone();
        let made = tokio::task::spawn_blocking(move || {
            let _turn = turn;
            make(&shared.snapshot())
        });
        match made.await {
            Ok(body) => Response::new(content_type, body.into_bytes()),
            Err(_) => Response::text("500 Internal Server Error", "internal error\n"),
        }
    }
}

/// `user:password` of an `Authorization` header with the scheme `Basic`.
fn credentials(header: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let (scheme, encoded) = header.split_at_checked(6)?;
    if !scheme.eq_ignore_ascii_case(b"basic ") {
        return None;
    }
    BASE64_STANDARD
        .decode(encoded.trim_ascii())
        .ok()
        .map(Zeroizing::new)
}

/// Whether the value of a `Host` header is an IP address or `localhost`, with or without a port.
fn is_address(host: &[u8]) -> bool {
    let Ok(host) = std::str::from_utf8(host) else {
        return false;
    };
    // An IPv6 address is in brackets, with colons of its own.
    let (name, port) = match host.rsplit_once(':') {
        Some((name, port)) if !port.ends_with(']') => (name, Some(port)),
        _ => (host, None),
    };
    let bracketed = name.strip_prefix('[').and_then(|n| n.strip_suffix(']'));
    port.is_none_or(|p| p.parse::<u16>().is_ok())
        && match bracketed {
            Some(ip) => ip.parse::<Ipv6Addr>().is_ok(),
            None => name.eq_ignore_ascii_case("localhost") || name.parse::<Ipv4Addr>().is_ok(),
        }
}

/// Whether `origin` is this listener, as the socket has it: what the client calls it does not count. Browsers send none
/// with the requests of a page to its own site, so a name that leads here works for the status page.
fn is_own_origin(origin: &[u8], local: SocketAddr) -> bool {
    let local = SocketAddr::new(local.ip().to_canonical(), local.port());
    let mut own = vec![format!("http://{local}")];
    if local.ip().is_loopback() {
        own.push(format!("http://localhost:{}", local.port()));
    }
    if local.port() == 80 {
        own.push(match local.ip() {
            IpAddr::V4(ip) => format!("http://{ip}"),
            IpAddr::V6(ip) => format!("http://[{ip}]"),
        });
    }
    own.iter()
        .any(|own| own.as_bytes().eq_ignore_ascii_case(origin))
}
