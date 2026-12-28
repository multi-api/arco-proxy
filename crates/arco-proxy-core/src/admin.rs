//! The admin console: a listener of its own that speaks enough of the PostgreSQL protocol for `psql`.
//!
//! It shares the login code with client sessions and nothing else: there is no way from here to a server connection.
//! What is typed is compared with a fixed list of commands and the names of the configured databases, and then dropped:
//! it is not sent, logged or shown again. The rows show what [`Shared::snapshot`] and the configuration have, without
//! passwords and keys.
//!
//! Everything a connection can take is bounded: their number, the size of a message, the time of the login, of a write,
//! of a `PAUSE` and between commands. Rows are made from a copy, so a client that reads them slowly holds nothing a session needs.

use std::borrow::Cow;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Weak};
use std::time::Duration;

use bytes::BytesMut;
use socket2::{Domain, SockAddr, Socket, Type};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};
use tokio::task::JoinSet;

use crate::auth::ScramVerifier;
use crate::config::{
    AdminConfig, AdminListen, ClientTls, Config, ConfigDiff, ConfigError, HttpConfig, NodeConfig,
    PoolConfig, PoolKey, Upstream, UpstreamTls,
};
use crate::log::{self, Level, Throttle, Value};
use crate::pool::{Connector, Pool};
use crate::protocol::{
    CodecError, ColumnType, Message, Startup, command_complete, data_row, empty_query_response,
    error_response, notice_response, parameter_status, read_startup, ready_for_query,
    row_description,
};
use crate::session::{
    CUT_TIMEOUT, FLUSH_AT, FrontendReader, Place, SHUTTING_DOWN, SessionError, Shared, Verdict,
    auth_request, linger, negotiate, prove, write_flush,
};
use crate::stats::{ClientRow, ClientState, NodeSnapshot, PoolSnapshot, ServerRow};

/// The one user there is.
const USER: &str = "arco";
/// Stands for the console in the limiter of failed logins. No client can name such a database: names end at a NUL.
const LIMITER_DATABASE: &str = "\0admin";
/// Logged-in sessions at once.
const MAX_SESSIONS: usize = 8;
/// Connections at once that have not finished logging in. Apart from the sessions, so that they cannot take their places.
const MAX_LOGGING_IN: usize = 8;
/// Connections beyond those that are told so at once; the others are closed without a word.
const MAX_REFUSING: usize = 8;
/// Longest time for telling them.
const REFUSING_TIMEOUT: Duration = Duration::from_secs(1);
/// Largest message after the login, counted as the protocol does: without its type byte.
const MAX_MESSAGE: usize = 4096;
/// One line per window for each reason of `admin_refused`.
const REFUSED_EVERY: Duration = Duration::from_secs(1);

/// A session that sends nothing for this long, while nothing is done for it, is closed. [`IDLE`] says it too.
const IDLE_LIMIT: Duration = Duration::from_secs(600);

const IDLE: &str = "terminating connection because the console was idle for 10 minutes";
const WRONG_USER: &str = "the only user of the admin console is \"arco\"";
const WRONG_PASSWORD: &str = "password authentication failed for user \"arco\"";
const TOO_MANY_FAILURES: &str = "too many failed login attempts";
const TOO_MANY_CONNECTIONS: &str = "too many connections to the admin console";
const TOO_LARGE: &str = "message to the admin console exceeds 4 KiB";
const BAD_MESSAGE: &str = "invalid message from the client";
const NOT_A_COMMAND: &str = "not a command of the admin console; SHOW HELP lists them";
const NO_DATABASE: &str = "no pool has this database";
const NO_EXTENDED: &str = "the admin console supports only the simple query protocol";
const PAUSE_UNFINISHED: &str = "transactions are still open after query_wait_timeout; the pools stay paused: \
                                PAUSE again to go on waiting, or RESUME";
const NOT_PAUSED: &str =
    "not all of the pools are paused: one was resumed, or added by a reload, meanwhile";

/// What the console keeps between connections.
pub(crate) struct State {
    sessions: Arc<AtomicUsize>,
    logging_in: Arc<AtomicUsize>,
    refusing: Arc<AtomicUsize>,
    /// Of the password in the configuration it was last looked up for.
    verifier: tokio::sync::Mutex<Option<(Weak<Config>, Arc<ScramVerifier>)>>,
    refused: Throttle<&'static str>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            sessions: Arc::default(),
            logging_in: Arc::default(),
            refusing: Arc::default(),
            verifier: tokio::sync::Mutex::default(),
            refused: Throttle::new(REFUSED_EVERY, usize::MAX),
        }
    }
}

impl State {
    /// The verifier of the password `config` has; `None` if it has none. It stays the same as long as the password does.
    async fn verifier(&self, config: Arc<Config>) -> Option<Arc<ScramVerifier>> {
        password(&config)?;
        // One at a time: deriving is work for the processor.
        let mut known = self.verifier.lock().await;
        let old = known.take();
        let (of, verifier) = match old {
            Some((of, verifier)) if of.as_ptr() == Arc::as_ptr(&config) => (of, verifier),
            old => {
                let of = Arc::downgrade(&config);
                let derived = tokio::task::spawn_blocking(move || {
                    let password = password(&config)?;
                    Some(match old {
                        Some((_, verifier)) if verifier.matches(password) => verifier,
                        _ => Arc::new(ScramVerifier::from_password(password)),
                    })
                });
                (of, derived.await.ok().flatten()?)
            }
        };
        *known = Some((of, verifier.clone()));
        Some(verifier)
    }

    fn refuse(&self, reason: &'static str, peer: Option<SocketAddr>) {
        if let Some((_, count)) = self.refused.hit(reason) {
            write_refused(reason, peer, count);
        }
    }

    /// See [`Shared::report_held_events`].
    pub(crate) fn report_held(&self, all: bool) {
        for (reason, count) in self.refused.drain(all) {
            write_refused(reason.unwrap_or("other"), None, count);
        }
    }
}

fn password(config: &Config) -> Option<&crate::secret::Secret> {
    config.admin.as_ref()?.password.as_ref()
}

fn write_refused(reason: &str, peer: Option<SocketAddr>, count: u64) {
    let mut fields = vec![("reason", Value::Str(reason)), ("count", Value::U64(count))];
    fields.extend(peer.map(|p| ("peer", Value::Addr(p))));
    log::event(Level::Warn, "admin_refused", &fields);
}

/// Where the console accepts connections.
pub struct Listener(Kind);

enum Kind {
    Unix {
        listener: UnixListener,
        _file: SocketFile,
    },
    Tcp(TcpListener),
}

enum Accepted {
    Unix(UnixStream),
    Tcp(TcpStream, SocketAddr),
}

impl Listener {
    /// Opens the listener. The file of a Unix socket is only for the user the process runs as. One that a killed process
    /// left there is replaced; one that something listens on, or that is not a socket, is `AddrInUse`.
    pub async fn bind(listen: &AdminListen) -> io::Result<Self> {
        Ok(Self(match listen {
            AdminListen::Unix(path) => bind_unix(path)?,
            AdminListen::Tcp(addr) => Kind::Tcp(TcpListener::bind(addr).await?),
        }))
    }

    async fn accept(&self) -> io::Result<Accepted> {
        match &self.0 {
            Kind::Unix { listener, .. } => {
                let (stream, _) = listener.accept().await?;
                Ok(Accepted::Unix(stream))
            }
            Kind::Tcp(listener) => {
                let (stream, peer) = listener.accept().await?;
                let _ = stream.set_nodelay(true);
                Ok(Accepted::Tcp(stream, peer))
            }
        }
    }
}

fn bind_unix(path: &Path) -> io::Result<Kind> {
    let address = SockAddr::unix(path)?;
    let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    if let Err(e) = socket.bind(&address) {
        if e.kind() != io::ErrorKind::AddrInUse || !is_stale(path, &address) {
            return Err(e);
        }
        std::fs::remove_file(path)?;
        socket.bind(&address)?;
    }
    let file = SocketFile::new(path)?;
    // Before `listen`: until then nobody can connect, whatever the permissions it was created with.
    std::fs::set_permissions(path, PermissionsExt::from_mode(0o600))?;
    socket.listen(128)?;
    socket.set_nonblocking(true)?;
    Ok(Kind::Unix {
        listener: UnixListener::from_std(socket.into())?,
        _file: file,
    })
}

/// Whether there is a socket at `path` that nothing listens on.
fn is_stale(path: &Path, address: &SockAddr) -> bool {
    let refuses = || {
        let probe = Socket::new(Domain::UNIX, Type::STREAM, None)?;
        // With a full queue of connections it would wait.
        probe.set_nonblocking(true)?;
        probe.connect(address)
    };
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_socket())
        && refuses().is_err_and(|e| e.kind() == io::ErrorKind::ConnectionRefused)
}

/// The file of the socket, removed on drop if it is still the same one.
struct SocketFile {
    path: PathBuf,
    id: (u64, u64),
}

impl SocketFile {
    fn new(path: &Path) -> io::Result<Self> {
        Ok(Self {
            path: path.into(),
            id: Self::id(path)?,
        })
    }

    fn id(path: &Path) -> io::Result<(u64, u64)> {
        let meta = std::fs::symlink_metadata(path)?;
        Ok((meta.dev(), meta.ino()))
    }
}

impl Drop for SocketFile {
    fn drop(&mut self) {
        if Self::id(&self.path).is_ok_and(|id| id == self.id) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Serves the console until a shutdown begins, then closes the listener and returns once every connection is closed,
/// which takes no longer than telling them. `reload` is as for [`serve`].
pub async fn run<C, R, F>(listener: Listener, shared: Arc<Shared<C>>, reload: R)
where
    C: Connector,
    R: Fn() -> F + Clone + Send + 'static,
    F: Future<Output = Result<ConfigDiff, ConfigError>> + Send + 'static,
{
    let mut connections = JoinSet::new();
    let mut shutdown = std::pin::pin!(shared.shutdown_begun());
    loop {
        tokio::select! {
            biased;
            () = &mut shutdown => break,
            Some(_) = connections.join_next() => {}
            accepted = listener.accept() => {
                let (shared, reload) = (shared.clone(), reload.clone());
                match accepted {
                    Ok(Accepted::Unix(stream)) => {
                        connections.spawn(serve(stream, None, shared, reload));
                    }
                    Ok(Accepted::Tcp(stream, peer)) => {
                        connections.spawn(serve(stream, Some(peer), shared, reload));
                    }
                    Err(e) => {
                        shared.accept_failed(&e);
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
            }
        }
    }
    drop(listener);
    while connections.join_next().await.is_some() {}
}

/// Serves one connection to the console, from the startup packet to the end. `peer` is `None` for a Unix socket.
/// `reload` reads the configuration again and puts it in force, in turn with whatever else does so.
pub async fn serve<S, C, R, F>(
    mut stream: S,
    peer: Option<SocketAddr>,
    shared: Arc<Shared<C>>,
    reload: R,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    C: Connector,
    R: Fn() -> F + Send,
    F: Future<Output = Result<ConfigDiff, ConfigError>> + Send,
{
    let state = &shared.admin;
    let shutdown = shared.shutdown_begun();
    let Some(place) = Place::take(&state.logging_in, MAX_LOGGING_IN) else {
        state.refuse("too_many_connections", peer);
        if let Some(_place) = Place::take(&state.refusing, MAX_REFUSING) {
            tokio::select! {
                () = turn_away(&mut stream) => {}
                () = shutdown => {}
            }
        }
        return;
    };
    let mut console = Console {
        stream,
        reader: FrontendReader::new(),
        out: BytesMut::new(),
        writing: false,
        skipping: false,
        peer,
        _place: place,
        shared: shared.clone(),
        reload,
    };
    tokio::select! {
        biased;
        // Whatever it is doing stops here. A reload goes on or not as the one who does it decides.
        () = shutdown => console.shut_down().await,
        ended = console.run() => if let Err(Closed(Some(reason))) = ended {
            state.refuse(reason, peer);
        }
    }
}

/// Answers the startup packet, as a client does not read an answer that comes before it, with `53300`.
async fn turn_away<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S) {
    let told = async {
        if let Ok(Some(_)) = read_params(stream).await {
            let error = error_response("FATAL", "53300", TOO_MANY_CONNECTIONS);
            let _ = write_flush(stream, &error).await;
        }
    };
    let _ = tokio::time::timeout(REFUSING_TIMEOUT, told).await;
}

type StartupParams = (u32, Vec<(String, String)>);

/// The startup packet, after the refusal of encryption. `None`: a cancel request, which has nothing to cancel here.
async fn read_params<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
) -> Result<Option<StartupParams>, SessionError> {
    let (mut ssl_answered, mut gss_answered) = (false, false);
    loop {
        let answered = match read_startup(stream).await? {
            Startup::Ssl => &mut ssl_answered,
            Startup::GssEnc => &mut gss_answered,
            Startup::Cancel { .. } => return Ok(None),
            Startup::Params { version, params } => return Ok(Some((version, params))),
        };
        if std::mem::replace(answered, true) {
            return Err(SessionError::Protocol("repeated encryption request"));
        }
        write_flush(stream, b"N").await?;
    }
}

/// The connection is over. The reason is for the log; `None` if the client left.
struct Closed(Option<&'static str>);

impl From<SessionError> for Closed {
    fn from(e: SessionError) -> Self {
        Self(matches!(e, SessionError::Protocol(_)).then_some("protocol"))
    }
}

struct Console<S, C: Connector, R> {
    stream: S,
    reader: FrontendReader,
    /// Bytes waiting to be written.
    out: BytesMut,
    /// Some of `out` may have been written.
    writing: bool,
    /// After an error in the extended protocol: everything up to `Sync` is ignored.
    skipping: bool,
    peer: Option<SocketAddr>,
    /// Among those that log in, then among the sessions.
    _place: Place,
    shared: Arc<Shared<C>>,
    reload: R,
}

impl<S, C, R, F> Console<S, C, R>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
    C: Connector,
    R: Fn() -> F + Send,
    F: Future<Output = Result<ConfigDiff, ConfigError>> + Send,
{
    async fn run(&mut self) -> Result<(), Closed> {
        let limit = self.shared.config().node.startup_timeout;
        match tokio::time::timeout(limit, self.login()).await {
            Ok(done) => done?,
            Err(_) => return Err(Closed(Some("startup_timeout"))),
        }
        let peer = self.peer.map(|p| ("peer", Value::Addr(p)));
        let peer: Vec<_> = peer.into_iter().collect();
        log::event(Level::Info, "admin_connected", &peer);
        loop {
            self.flush().await?;
            let read = self.reader.read(&mut self.stream, MAX_MESSAGE);
            let Ok(read) = tokio::time::timeout(IDLE_LIMIT, read).await else {
                return self.fatal("57P05", IDLE, "idle_timeout").await;
            };
            let message = match read {
                Ok(Some(message)) => message,
                Ok(None) | Err(CodecError::Io(_)) => return Err(Closed(None)),
                Err(CodecError::TooLarge { .. }) => {
                    return self.fatal("54000", TOO_LARGE, "message_too_large").await;
                }
                Err(CodecError::Malformed(_)) => return self.bad_message().await,
            };
            match message.tag {
                b'X' => return Ok(()),
                b'S' => {
                    self.skipping = false;
                    self.ready();
                }
                _ if self.skipping => {}
                b'Q' => self.query(&message).await?,
                b'P' | b'B' | b'D' | b'E' | b'C' => {
                    self.skipping = true;
                    self.error("0A000", NO_EXTENDED);
                }
                b'F' => {
                    self.error("0A000", NO_EXTENDED);
                    self.ready();
                }
                // Flush, and what is left of a COPY, which PostgreSQL ignores as well.
                b'H' | b'd' | b'c' | b'f' => {}
                _ => return self.bad_message().await,
            }
        }
    }

    async fn login(&mut self) -> Result<(), Closed> {
        let Some((version, params)) = read_params(&mut self.stream).await? else {
            return Err(Closed(None));
        };
        let user = params.iter().find(|(name, _)| name == "user");
        if user.is_none_or(|(_, user)| user != USER) {
            return self.fatal("28000", WRONG_USER, "unknown_user").await;
        }
        negotiate(&mut self.out, version, &params);
        let verifier = self.shared.admin.verifier(self.shared.config()).await;
        match verifier {
            Some(verifier) => self.authenticate(verifier).await?,
            // Without a password only a Unix socket is served. A configuration that says otherwise is refused, and a
            // verifier that could not be had is no reason to let anyone in.
            None if self.peer.is_some() || password(&self.shared.config()).is_some() => {
                return self.fatal("28000", WRONG_PASSWORD, "no_password").await;
            }
            None => {}
        }
        let Some(place) = Place::take(&self.shared.admin.sessions, MAX_SESSIONS) else {
            return self
                .fatal("53300", TOO_MANY_CONNECTIONS, "too_many_connections")
                .await;
        };
        self._place = place;
        auth_request(&mut self.out, 0, &[]);
        for (name, value) in [
            ("server_version", env!("CARGO_PKG_VERSION")),
            ("server_encoding", "UTF8"),
            ("client_encoding", "UTF8"),
            ("standard_conforming_strings", "on"),
        ] {
            self.out.extend_from_slice(&parameter_status(name, value));
        }
        self.ready();
        Ok(())
    }

    /// As for the clients of pools. Leaves the server's proof in `out`.
    async fn authenticate(&mut self, verifier: Arc<ScramVerifier>) -> Result<(), Closed> {
        let shared = self.shared.clone();
        let source = self
            .peer
            .map_or(IpAddr::V4(Ipv4Addr::LOCALHOST), |p| p.ip());
        let limiter = &shared.auth_limiter;
        let Some(mut attempt) = limiter.begin(source, LIMITER_DATABASE, USER) else {
            return self.too_many_failures().await;
        };
        let server_final = prove(
            &mut self.stream,
            &mut self.reader,
            &mut self.out,
            &verifier,
            &mut attempt,
        )
        .await?;
        // A password that was replaced meanwhile is wrong.
        let current = shared.admin.verifier(shared.config()).await;
        let current = current.is_some_and(|v| Arc::ptr_eq(&v, &verifier));
        match (
            attempt.judge(current && server_final.is_some()),
            server_final,
        ) {
            (Verdict::Accepted, Some(server_final)) => {
                auth_request(&mut self.out, 12, &server_final);
                Ok(())
            }
            (Verdict::Limited, _) => self.too_many_failures().await,
            _ => self.fatal("28P01", WRONG_PASSWORD, "wrong_password").await,
        }
    }

    async fn too_many_failures(&mut self) -> Result<(), Closed> {
        self.fatal("53300", TOO_MANY_FAILURES, "too_many_failures")
            .await
    }

    /// Answers one Query message.
    async fn query(&mut self, message: &Message) -> Result<(), Closed> {
        let text = match message.payload.split_last() {
            Some((0, text)) if !text.contains(&0) => text,
            _ => return self.bad_message().await,
        };
        let command = std::str::from_utf8(text).map_or(Parsed::Unknown, parse);
        match command {
            Parsed::Empty => self.out.extend_from_slice(&empty_query_response()),
            Parsed::Unknown => self.error("42601", NOT_A_COMMAND),
            Parsed::Command(command) => self.execute(command).await?,
        }
        self.ready();
        Ok(())
    }

    async fn execute(&mut self, command: Command<'_>) -> Result<(), Closed> {
        let word = command.word();
        match command {
            Command::Show(what) => {
                write_command(Level::Debug, word, None);
                self.show(what).await?;
            }
            Command::Reload => {
                write_command(Level::Info, word, None);
                match (self.reload)().await {
                    Ok(diff) => {
                        for setting in &diff.restart_required {
                            self.notice(&format!("{setting} keeps its old value until a restart"));
                        }
                        for setting in &diff.node.new_connections {
                            self.notice(&format!(
                                "{setting} applies to server connections opened from now on"
                            ));
                        }
                    }
                    // Names settings and pools, never a value.
                    Err(e) => {
                        self.error("F0000", &e.to_string());
                        return Ok(());
                    }
                }
            }
            Command::Pause(database) | Command::Resume(database) => {
                let database = database.as_deref();
                let pools = self.pools(database);
                if database.is_some() && pools.is_empty() {
                    write_command(Level::Info, word, None);
                    self.error("3D000", NO_DATABASE);
                    return Ok(());
                }
                write_command(Level::Info, word, database);
                if word == "RESUME" {
                    pools.iter().for_each(|pool| pool.resume());
                } else if let Err(why) = self.pause(pools, database).await? {
                    self.error("57014", why);
                    return Ok(());
                }
            }
        }
        self.out.extend_from_slice(&command_complete(match word {
            "PAUSE" | "RESUME" | "RELOAD" => word,
            _ => "SHOW",
        }));
        Ok(())
    }

    /// The pools of `database`, or all, as they are now.
    fn pools(&self, database: Option<&str>) -> Vec<Arc<Pool<C>>> {
        let mut pools = self.shared.registry.pools();
        pools
            .retain(|pool| database.is_none_or(|d| d == pool.key().database) && !pool.is_retired());
        pools
    }

    /// Pauses all `pools`, those of `database`, at once and waits until none has a server connection open, for at most
    /// `query_wait_timeout` and as long as the client is there. They stay paused in any case. `Ok(Err(why))`: not, or no
    /// longer, all of them.
    async fn pause(
        &mut self,
        mut pools: Vec<Arc<Pool<C>>>,
        database: Option<&str>,
    ) -> Result<Result<(), &'static str>, Closed> {
        let limit = self.shared.config().node.query_wait_timeout;
        let deadline = tokio::time::Instant::now() + limit;
        pools.iter().for_each(|pool| pool.begin_pause());
        loop {
            let all = async {
                for pool in &pools {
                    pool.until_drained().await;
                }
            };
            tokio::select! {
                biased;
                done = tokio::time::timeout_at(deadline, all) => if done.is_err() {
                    return Ok(Err(PAUSE_UNFINISHED));
                },
                () = self.reader.until_closed(&mut self.stream, MAX_MESSAGE) => return Err(Closed(None)),
            }
            // While it waited for one, another may have been resumed, or removed and added again. One that was removed
            // counts as long as it has connections.
            for pool in self.pools(database) {
                if !pools.iter().any(|known| Arc::ptr_eq(known, &pool)) {
                    pools.push(pool);
                }
            }
            if pools.iter().any(|p| !p.is_paused() && !p.is_retired()) {
                return Ok(Err(NOT_PAUSED));
            }
            if pools.iter().all(|pool| pool.is_drained()) {
                return Ok(Ok(()));
            }
        }
    }

    async fn show(&mut self, what: Show) -> Result<(), Closed> {
        match what {
            Show::Pools => {
                let snapshot = self.shared.snapshot();
                let clients = snapshot.clients;
                let mut waits: std::collections::HashMap<(&str, &str), f64> = Default::default();
                for c in clients.iter().filter(|c| c.state == ClientState::Waiting) {
                    let longest = waits.entry((&c.database, &c.user)).or_default();
                    *longest = longest.max(c.state_seconds);
                }
                let rows = snapshot.pools.iter().map(|p| {
                    let wait = waits.get(&(p.database.as_str(), p.user.as_str()));
                    pool_row(p, wait.copied().unwrap_or_default())
                });
                self.table(POOLS, rows).await
            }
            Show::Clients => {
                let snapshot = self.shared.snapshot();
                self.table(CLIENTS, snapshot.clients.into_iter().map(client_row))
                    .await
            }
            Show::Servers => {
                let snapshot = self.shared.snapshot();
                self.table(SERVERS, snapshot.servers.into_iter().map(server_row))
                    .await
            }
            Show::Stats => {
                let snapshot = self.shared.snapshot();
                let node = node_stats(&snapshot.node);
                let rows = snapshot.pools.iter().map(pool_stats);
                self.table(STATS, rows.chain([node])).await
            }
            Show::Config => {
                let mut settings = settings(&self.shared.config());
                let state = self.shared.config_state();
                settings.push(("config_generation".into(), state.generation.to_string()));
                settings.push(("config_error".into(), state.error.unwrap_or_default()));
                let rows = settings.into_iter().map(|(k, v)| vec![text(k), text(v)]);
                self.table(CONFIG, rows).await
            }
            Show::Version => {
                let version = concat!("arco-proxy ", env!("CARGO_PKG_VERSION"));
                self.table(VERSION, [vec![text(version)]].into_iter()).await
            }
            Show::Help => {
                let rows = HELP.iter().map(|(c, what)| vec![text(*c), text(*what)]);
                self.table(HELP_COLUMNS, rows).await
            }
        }
    }

    /// Sends a result, in pieces: what is not written yet is only in `rows`.
    async fn table(
        &mut self,
        columns: &[(&str, ColumnType)],
        rows: impl Iterator<Item = Vec<Cell>> + Send,
    ) -> Result<(), Closed> {
        self.out.extend_from_slice(&row_description(columns));
        for row in rows {
            debug_assert_eq!(row.len(), columns.len());
            let values: Vec<_> = row.iter().map(Option::as_deref).collect();
            self.out.extend_from_slice(&data_row(&values));
            if self.out.len() >= FLUSH_AT {
                self.flush().await?;
            }
        }
        Ok(())
    }

    fn ready(&mut self) {
        self.out.extend_from_slice(&ready_for_query(b'I'));
    }

    fn error(&mut self, sqlstate: &str, message: &str) {
        let error = error_response("ERROR", sqlstate, message);
        self.out.extend_from_slice(&error);
    }

    fn notice(&mut self, message: &str) {
        self.out.extend_from_slice(&notice_response(message));
    }

    /// Writes what is waiting, within `client_write_timeout`.
    async fn flush(&mut self) -> Result<(), Closed> {
        if self.out.is_empty() {
            return Ok(());
        }
        let limit = self.shared.config().node.client_write_timeout;
        self.writing = true;
        let written = tokio::time::timeout(limit, write_flush(&mut self.stream, &self.out)).await;
        self.writing = false;
        self.out.clear();
        if self.out.capacity() > 2 * FLUSH_AT {
            self.out = BytesMut::new();
        }
        match written {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(Closed(None)),
            Err(_) => Err(Closed(Some("write_timeout"))),
        }
    }

    async fn bad_message<T>(&mut self) -> Result<T, Closed> {
        self.fatal("08P01", BAD_MESSAGE, "protocol").await
    }

    /// Tells the client why the connection is closed. `reason` is for the log.
    async fn fatal<T>(
        &mut self,
        sqlstate: &str,
        message: &str,
        reason: &'static str,
    ) -> Result<T, Closed> {
        let error = error_response("FATAL", sqlstate, message);
        self.out.extend_from_slice(&error);
        if self.flush().await.is_ok() && self.stream.shutdown().await.is_ok() {
            // Closed with unread bytes, the connection would be reset and the message could be lost.
            linger(&mut self.stream).await;
        }
        Err(Closed(Some(reason)))
    }

    async fn shut_down(&mut self) {
        // In the middle of a message there is nothing it could be told.
        if !self.writing {
            let error = error_response("FATAL", "57P01", SHUTTING_DOWN);
            let told = write_flush(&mut self.stream, &error);
            let _ = tokio::time::timeout(CUT_TIMEOUT, told).await;
        }
    }
}

/// `command` is a word of [`Command::word`]; `database` one that is configured.
fn write_command(level: Level, command: &'static str, database: Option<&str>) {
    let mut fields = vec![("command", Value::Str(command))];
    fields.extend(database.map(|d| ("database", Value::Str(d))));
    log::event(level, "admin_command", &fields);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Show {
    Pools,
    Clients,
    Servers,
    Stats,
    Config,
    Version,
    Help,
}

#[derive(Debug, PartialEq, Eq)]
enum Command<'a> {
    Show(Show),
    /// The database, or all of them.
    Pause(Option<Cow<'a, str>>),
    Resume(Option<Cow<'a, str>>),
    Reload,
}

impl Command<'_> {
    fn word(&self) -> &'static str {
        match self {
            Self::Show(Show::Pools) => "SHOW POOLS",
            Self::Show(Show::Clients) => "SHOW CLIENTS",
            Self::Show(Show::Servers) => "SHOW SERVERS",
            Self::Show(Show::Stats) => "SHOW STATS",
            Self::Show(Show::Config) => "SHOW CONFIG",
            Self::Show(Show::Version) => "SHOW VERSION",
            Self::Show(Show::Help) => "SHOW HELP",
            Self::Pause(_) => "PAUSE",
            Self::Resume(_) => "RESUME",
            Self::Reload => "RELOAD",
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Parsed<'a> {
    Empty,
    Unknown,
    Command(Command<'a>),
}

/// Reads one command, with or without a `;` at its end. Anything else, two commands included, is [`Parsed::Unknown`].
fn parse(sql: &str) -> Parsed<'_> {
    let sql = sql.trim_ascii();
    let sql = sql.strip_suffix(';').unwrap_or(sql).trim_ascii_end();
    if sql.is_empty() {
        return Parsed::Empty;
    }
    let end = sql.find(|c: char| !c.is_ascii_alphabetic());
    let (word, rest) = sql.split_at(end.unwrap_or(sql.len()));
    let argument = rest.trim_ascii_start();
    let is = |word: &str, command: &str| word.eq_ignore_ascii_case(command);
    let command = if is(word, "SHOW") {
        let shown = [
            ("POOLS", Show::Pools),
            ("CLIENTS", Show::Clients),
            ("SERVERS", Show::Servers),
            ("STATS", Show::Stats),
            ("CONFIG", Show::Config),
            ("VERSION", Show::Version),
            ("HELP", Show::Help),
        ];
        let what = shown.into_iter().find(|(name, _)| is(argument, name));
        what.map(|(_, what)| Command::Show(what))
    } else if is(word, "PAUSE") {
        database(argument).map(Command::Pause)
    } else if is(word, "RESUME") {
        database(argument).map(Command::Resume)
    } else if is(word, "RELOAD") && argument.is_empty() {
        Some(Command::Reload)
    } else {
        None
    };
    command.map_or(Parsed::Unknown, Parsed::Command)
}

/// An identifier or nothing (`Some(None)`). `None`: something else. Upper and lower case are kept without quotes too: a
/// command must never act on a database other than the one that was written.
fn database(s: &str) -> Option<Option<Cow<'_, str>>> {
    if s.is_empty() {
        return Some(None);
    }
    if let Some(quoted) = s.strip_prefix('"') {
        let name = quoted.strip_suffix('"')?;
        // Inside, each quote is written twice.
        let quotes_paired = !name.replace("\"\"", "").contains('"');
        return (quotes_paired && !name.is_empty())
            .then(|| Some(Cow::Owned(name.replace("\"\"", "\""))));
    }
    let start = |c: char| c.is_ascii_alphabetic() || c == '_' || !c.is_ascii();
    let part = |c: char| start(c) || c.is_ascii_digit() || c == '$';
    (s.starts_with(start) && s.chars().all(part)).then_some(Some(Cow::Borrowed(s)))
}

/// A value as text, `None` for null. A column of type `bool` has `t` or `f`.
type Cell = Option<Cow<'static, str>>;

fn text(s: impl Into<Cow<'static, str>>) -> Cell {
    Some(s.into())
}

fn number(n: impl std::fmt::Display) -> Cell {
    text(n.to_string())
}

fn boolean(b: bool) -> Cell {
    text(if b { "t" } else { "f" })
}

/// Whole seconds.
fn age(seconds: f64) -> Cell {
    number(seconds as u64)
}

fn micros(seconds: f64) -> Cell {
    number((seconds * 1e6) as u64)
}

type Columns = &'static [(&'static str, ColumnType)];

const POOLS: Columns = {
    use ColumnType::*;
    &[
        ("database", Text),
        ("user", Text),
        ("upstream", Text),
        ("pool_size", Int8),
        ("paused", Bool),
        ("cl_active", Int8),
        ("cl_waiting", Int8),
        ("cl_idle", Int8),
        ("sv_active", Int8),
        ("sv_idle", Int8),
        ("maxwait_us", Int8),
    ]
};

/// `longest_wait`: of a client that waits now, in seconds.
fn pool_row(p: &PoolSnapshot, longest_wait: f64) -> Vec<Cell> {
    vec![
        text(p.database.clone()),
        text(p.user.clone()),
        text(p.upstream.clone()),
        number(p.pool_size),
        boolean(p.paused),
        number(p.clients_active),
        number(p.clients_waiting),
        number(p.clients_idle),
        number(p.servers_active),
        number(p.servers_idle),
        micros(longest_wait),
    ]
}

const CLIENTS: Columns = {
    use ColumnType::*;
    &[
        ("pid", Int8),
        ("database", Text),
        ("user", Text),
        ("source", Text),
        ("state", Text),
        ("connected_seconds", Int8),
        ("state_seconds", Int8),
        ("tls", Bool),
    ]
};

fn client_row(row: ClientRow) -> Vec<Cell> {
    let ClientRow {
        pid,
        database,
        user,
        source,
        state,
        connected_seconds,
        state_seconds,
        tls,
    } = row;
    vec![
        number(pid),
        text(database),
        text(user),
        number(source),
        text(state.name()),
        age(connected_seconds),
        age(state_seconds),
        boolean(tls),
    ]
}

const SERVERS: Columns = {
    use ColumnType::*;
    &[
        ("database", Text),
        ("user", Text),
        ("backend_pid", Int8),
        ("state", Text),
        ("age_seconds", Int8),
        ("idle_seconds", Int8),
        ("statements", Int8),
    ]
};

fn server_row(row: ServerRow) -> Vec<Cell> {
    let ServerRow {
        pool: PoolKey { database, user },
        backend_pid,
        state,
        age_seconds,
        idle_seconds,
        statements,
    } = row;
    vec![
        text(database),
        text(user),
        number(backend_pid),
        text(state.name()),
        age(age_seconds),
        age(idle_seconds),
        number(statements),
    ]
}

/// First what both kinds of row have, then what only pools have, then what only the node has.
const STATS: Columns = {
    use ColumnType::*;
    &[
        ("database", Text),
        ("user", Text),
        ("login_failures_total", Int8),
        ("login_limited_total", Int8),
        ("transactions_total", Int8),
        ("queries_total", Int8),
        ("bytes_received_total", Int8),
        ("bytes_sent_total", Int8),
        ("waits_total", Int8),
        ("wait_us_total", Int8),
        ("wait_timeouts_total", Int8),
        ("server_connects_total", Int8),
        ("server_connect_errors_total", Int8),
        ("server_lost_total", Int8),
        ("client_timeouts_write_total", Int8),
        ("client_timeouts_idle_in_transaction_total", Int8),
        ("client_timeouts_idle_session_total", Int8),
        ("stale_statements_total", Int8),
        ("reprepared_total", Int8),
        ("cancels_total", Int8),
        ("refused_max_clients_total", Int8),
        ("refused_max_unauthenticated_total", Int8),
        ("refused_tls_required_total", Int8),
        ("refused_protocol_total", Int8),
        ("startup_timeouts_total", Int8),
        ("memory_refusals_total", Int8),
        ("accept_errors_total", Int8),
        ("log_dropped_total", Int8),
    ]
};
const SHARED_STATS: usize = 4;
const POOL_STATS: usize = 16;
const NODE_STATS: usize = STATS.len() - SHARED_STATS - POOL_STATS;

fn pool_stats(p: &PoolSnapshot) -> Vec<Cell> {
    let [write, in_transaction, session] = p.client_timeouts_total.map(|(_, n)| number(n));
    let own: [Cell; POOL_STATS] = [
        number(p.transactions_total),
        number(p.queries_total),
        number(p.bytes_received_total),
        number(p.bytes_sent_total),
        number(p.wait_seconds.count),
        micros(p.wait_seconds.sum_seconds),
        number(p.wait_timeouts_total),
        number(p.server_connects_total),
        number(p.server_connect_errors_total),
        number(p.server_lost_total),
        write,
        in_transaction,
        session,
        number(p.stale_statements_total),
        number(p.reprepared_total),
        number(p.cancels_total),
    ];
    let mut row = vec![
        text(p.database.clone()),
        text(p.user.clone()),
        number(p.login_failures_total),
        number(p.login_limited_total),
    ];
    row.extend(own);
    row.extend([const { None }; NODE_STATS]);
    row
}

fn node_stats(n: &NodeSnapshot) -> Vec<Cell> {
    let [clients, unauthenticated, tls, protocol] = n.refused_total.map(|(_, n)| number(n));
    let own: [Cell; NODE_STATS] = [
        clients,
        unauthenticated,
        tls,
        protocol,
        number(n.startup_timeouts_total),
        number(n.memory_refusals_total),
        number(n.accept_errors_total),
        number(n.log_dropped_total),
    ];
    let mut row = vec![
        text(""),
        text(""),
        number(n.login_failures_unknown_total),
        number(n.login_limited_unknown_total),
    ];
    row.extend([const { None }; POOL_STATS]);
    row.extend(own);
    row
}

const CONFIG: Columns = &[("key", ColumnType::Text), ("value", ColumnType::Text)];
const VERSION: Columns = &[("version", ColumnType::Text)];
const HELP_COLUMNS: Columns = &[
    ("command", ColumnType::Text),
    ("description", ColumnType::Text),
];

const HELP: &[(&str, &str)] = &[
    ("SHOW POOLS", "clients and server connections of each pool"),
    ("SHOW CLIENTS", "logged-in clients"),
    ("SHOW SERVERS", "open server connections"),
    (
        "SHOW STATS",
        "counters of each pool, and in the last row of the node",
    ),
    (
        "SHOW CONFIG",
        "the settings in force, without passwords and keys",
    ),
    ("SHOW VERSION", "version of the proxy"),
    ("SHOW HELP", "this list"),
    (
        "PAUSE [database]",
        "stop serving the pools of the database, or all; done when their transactions have ended. \
         After query_wait_timeout it fails with 57014 and the pools stay paused",
    ),
    ("RESUME [database]", "end a PAUSE"),
    ("RELOAD", "read the configuration file again, as on SIGHUP"),
    (
        "(limits)",
        "at most 8 sessions, and 8 connections that are logging in; a session without a command for 10 minutes is \
         closed with 57P05, unless it waits for PAUSE or RELOAD",
    ),
];

/// Every setting by the name it has in the file, without passwords, certificates and keys. The patterns name every
/// field: a new setting does not compile until it is decided here whether it can be shown.
fn settings(config: &Config) -> Vec<(String, String)> {
    let Config {
        node,
        upstreams,
        pools,
        admin,
        http,
    } = config;
    let NodeConfig {
        listen,
        max_clients,
        client_tls,
        query_wait_timeout,
        server_idle_timeout,
        server_lifetime,
        connect_timeout,
        prepared_cache_size,
        client_write_timeout,
        idle_in_transaction_timeout,
        client_idle_timeout,
        startup_timeout,
        max_unauthenticated,
        shutdown_grace,
        memory_limit,
        cancel_permits_per_pool,
    } = node;
    let mut all = Vec::new();
    let mut add = |key: String, value: String| all.push((key, value));
    // Zero is how a timeout is turned off.
    let or_off = |d: &Option<Duration>| duration(d.unwrap_or_default());
    for (name, value) in [
        ("listen", listen.to_string()),
        ("max_clients", max_clients.to_string()),
        ("tls", client_tls.is_some().to_string()),
        ("query_wait_timeout", duration(*query_wait_timeout)),
        ("server_idle_timeout", duration(*server_idle_timeout)),
        ("server_lifetime", duration(*server_lifetime)),
        ("connect_timeout", duration(*connect_timeout)),
        ("prepared_cache_size", prepared_cache_size.to_string()),
        ("client_write_timeout", duration(*client_write_timeout)),
        (
            "idle_in_transaction_timeout",
            or_off(idle_in_transaction_timeout),
        ),
        ("client_idle_timeout", or_off(client_idle_timeout)),
        ("startup_timeout", duration(*startup_timeout)),
        ("max_unauthenticated", max_unauthenticated.to_string()),
        ("shutdown_grace", duration(*shutdown_grace)),
        ("memory_limit", size(*memory_limit)),
        (
            "cancel_permits_per_pool",
            cancel_permits_per_pool.to_string(),
        ),
    ] {
        add(format!("node.{name}"), value);
    }
    if let Some(ClientTls {
        cert_pem: _,
        key_pem: _,
        required,
    }) = client_tls
    {
        add("node.tls.required".into(), required.to_string());
    }
    for (name, upstream) in upstreams {
        let Upstream {
            host,
            port,
            upstream_max,
            tls,
        } = upstream;
        let mode = match tls {
            UpstreamTls::VerifyFull { .. } => "verify-full",
            UpstreamTls::Require => "require",
            UpstreamTls::Disable => "disable",
        };
        let extra_ca = matches!(
            tls,
            UpstreamTls::VerifyFull {
                extra_ca_pem: Some(_)
            }
        );
        for (key, value) in [
            ("host", host.clone()),
            ("port", port.to_string()),
            ("upstream_max", upstream_max.to_string()),
            ("tls", mode.into()),
            ("ca_file", extra_ca.to_string()),
        ] {
            add(format!("upstreams.{name}.{key}"), value);
        }
    }
    for (i, pool) in pools.iter().enumerate() {
        let PoolConfig {
            key: PoolKey { database, user },
            upstream,
            upstream_database,
            password: _,
            pool_size,
        } = pool;
        for (key, value) in [
            ("database", database.clone()),
            ("user", user.clone()),
            ("upstream", upstream.clone()),
            ("upstream_database", upstream_database.clone()),
            ("pool_size", pool_size.to_string()),
        ] {
            add(format!("pools[{i}].{key}"), value);
        }
    }
    if let Some(AdminConfig {
        listen,
        password: _,
    }) = admin
    {
        let listen = match listen {
            AdminListen::Unix(path) => format!("unix:{}", path.display()),
            AdminListen::Tcp(addr) => addr.to_string(),
        };
        add("admin.listen".into(), listen);
    }
    if let Some(HttpConfig {
        listen,
        password: _,
        status_page,
    }) = http
    {
        add("http.listen".into(), listen.to_string());
        add("http.status_page".into(), status_page.to_string());
    }
    all
}

fn duration(d: Duration) -> String {
    if d.subsec_nanos() == 0 {
        format!("{}s", d.as_secs())
    } else {
        format!("{}ms", d.as_millis())
    }
}

fn size(bytes: usize) -> String {
    const MIB: usize = 1 << 20;
    if bytes.is_multiple_of(MIB) {
        format!("{}MiB", bytes / MIB)
    } else {
        bytes.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use crate::connector::UpstreamConnector;
    use crate::protocol::{read_message, write_message};
    use crate::secret::Secret;
    use crate::stats;

    fn pause(name: &str) -> Parsed<'_> {
        Parsed::Command(Command::Pause(Some(name.into())))
    }

    #[test]
    fn commands_parse() {
        for sql in ["SHOW POOLS", "show pools;", " \n Show\t\n pools ; "] {
            assert_eq!(parse(sql), Parsed::Command(Command::Show(Show::Pools)));
        }
        assert_eq!(parse("reload;"), Parsed::Command(Command::Reload));
        assert_eq!(parse("PAUSE;"), Parsed::Command(Command::Pause(None)));
        assert_eq!(parse("RESUME"), Parsed::Command(Command::Resume(None)));
        for sql in ["", ";", "  ;\n"] {
            assert_eq!(parse(sql), Parsed::Empty, "{sql:?}");
        }
        for (sql, name) in [
            ("PAUSE Shop_1$;", "Shop_1$"),
            ("PAUSE bücher", "bücher"),
            ("PAUSE \"my-db\";", "my-db"),
            ("PAUSE \"a;b\"", "a;b"),
            ("PAUSE \"a\"\"b\"", "a\"b"),
            ("PAUSE\"x\"", "x"),
            ("PAUSE \"\"\"\"", "\""),
        ] {
            assert_eq!(parse(sql), pause(name), "{sql}");
        }
        for sql in [
            "PAUSE 1a",
            "PAUSE a;b",
            "PAUSE a.b",
            "PAUSE 'a'",
            "PAUSE \"",
            "PAUSE \"a\"b\"",
            "PAUSE \"a\" \"b\"",
            "PAUSED",
            "SHOW",
            "SHOW POOLS --",
            "/**/ SHOW POOLS",
            "ſHOW POOLS",
            "\u{a0}RELOAD",
            ";;",
            "; RELOAD",
        ] {
            assert_eq!(parse(sql), Parsed::Unknown, "{sql}");
        }
    }

    #[test]
    fn values_are_written_as_in_the_file() {
        assert_eq!(duration(Duration::from_millis(1500)), "1500ms");
        assert_eq!(duration(Duration::from_secs(90)), "90s");
        assert_eq!(size(64 << 20), "64MiB");
        assert_eq!(size(1000), "1000");
    }

    fn config() -> Config {
        let upstream = Upstream {
            host: "127.0.0.1".into(),
            port: 1,
            upstream_max: 2,
            tls: UpstreamTls::Disable,
        };
        Config {
            node: NodeConfig::default(),
            upstreams: BTreeMap::from([("main".to_string(), upstream)]),
            pools: vec![PoolConfig {
                key: PoolKey {
                    database: "d".into(),
                    user: "u".into(),
                },
                upstream: "main".into(),
                upstream_database: "d".into(),
                password: Secret::new("marker-pool".into()),
                pool_size: 1,
            }],
            admin: Some(AdminConfig {
                listen: AdminListen::Unix("/run/a.sock".into()),
                password: Some(Secret::new("marker-admin".into())),
            }),
            http: None,
        }
    }

    #[test]
    fn settings_have_no_secret() {
        let mut c = config();
        c.node.client_tls = Some(ClientTls {
            cert_pem: b"marker-cert".to_vec(),
            key_pem: Secret::new("marker-key".into()),
            required: true,
        });
        c.http = Some(HttpConfig {
            listen: "127.0.0.1:2".parse().unwrap(),
            password: Some(Secret::new("marker-http".into())),
            status_page: true,
        });
        let shown = settings(&c);
        let has = |k: &str, v: &str| shown.contains(&(k.into(), v.into()));
        assert!(has("node.tls.required", "true") && has("admin.listen", "unix:/run/a.sock"));
        assert!(has("http.status_page", "true"));
        assert!(!format!("{shown:?}").contains("marker"));
        assert!(!shown.iter().any(|(k, _)| k.contains("password")));
    }

    #[tokio::test]
    async fn stats_columns_match_their_values() {
        let shared = Shared::new(Arc::new(config()), UpstreamConnector)
            .await
            .unwrap();
        let snapshot = shared.snapshot();
        let (pool, node) = (pool_stats(&snapshot.pools[0]), node_stats(&snapshot.node));
        assert_eq!((pool.len(), node.len()), (STATS.len(), STATS.len()));
        let at = |name: String| STATS.iter().position(|(n, _)| *n == name).expect("column");
        let timeouts = snapshot.pools[0].client_timeouts_total.map(|(l, _)| l);
        let first = at(format!("client_timeouts_{}_total", timeouts[0]));
        for (i, label) in timeouts.iter().enumerate() {
            assert_eq!(at(format!("client_timeouts_{label}_total")), first + i);
        }
        for (i, (label, _)) in snapshot.node.refused_total.iter().enumerate() {
            let column = at(format!("refused_{label}_total"));
            assert_eq!(column, SHARED_STATS + POOL_STATS + i);
        }
    }

    #[tokio::test]
    async fn the_verifier_changes_only_with_the_password() {
        let state = State::default();
        let mut c = config();
        let first = state.verifier(Arc::new(c.clone())).await.unwrap();
        c.node.max_clients = 1;
        let same = state.verifier(Arc::new(c.clone())).await.unwrap();
        assert!(Arc::ptr_eq(&first, &same));
        c.admin.as_mut().unwrap().password = Some(Secret::new("other".into()));
        let other = state.verifier(Arc::new(c.clone())).await.unwrap();
        assert!(!Arc::ptr_eq(&first, &other));
        c.admin.as_mut().unwrap().password = None;
        assert!(state.verifier(Arc::new(c)).await.is_none());
    }

    /// Connections without a server behind them.
    struct Fake;

    impl Connector for Fake {
        type Conn = ();
        fn belongs_to(_: &(), _: &PoolKey) -> bool {
            true
        }
        async fn connect(
            &self,
            _: &Upstream,
            _: &PoolConfig,
            _: crate::pool::ServerSettings,
        ) -> Result<(), crate::server::ServerError> {
            Ok(())
        }
    }

    /// A console on a Unix socket, as far as it knows, with `password`.
    async fn shared(password: Option<&str>) -> Arc<Shared<Fake>> {
        let mut c = config();
        c.node.query_wait_timeout = 2 * IDLE_LIMIT;
        c.admin.as_mut().unwrap().password = password.map(|p| Secret::new(p.into()));
        Arc::new(Shared::new(Arc::new(c), Fake).await.unwrap())
    }

    /// The client's end of a console, with its buffer.
    struct Client(tokio::io::DuplexStream, BytesMut);

    impl Client {
        /// Connects and sends the startup packet. `RELOAD` takes longer than a session may be idle.
        async fn new(shared: &Arc<Shared<Fake>>) -> Self {
            let (mut near, far) = tokio::io::duplex(1024);
            let reload = || async {
                tokio::time::sleep(IDLE_LIMIT * 3 / 2).await;
                Err(ConfigError::NoPools)
            };
            tokio::spawn(serve(far, None, shared.clone(), reload));
            let body = b"\0\x03\0\0user\0arco\0\0";
            let len = (body.len() as u32 + 4).to_be_bytes();
            near.write_all(&[&len[..], body].concat()).await.unwrap();
            Self(near, BytesMut::new())
        }

        async fn send(&mut self, tag: u8, payload: &[u8]) {
            let mut out = BytesMut::new();
            write_message(&mut out, tag, payload);
            self.0.write_all(&out).await.unwrap();
        }

        async fn recv(&mut self) -> Message {
            read_message(&mut self.0, &mut self.1).await.unwrap()
        }

        /// The tags up to and including `last`, and the message that was the last.
        async fn until(&mut self, last: u8) -> (String, Message) {
            let mut tags = String::new();
            loop {
                let m = self.recv().await;
                tags.push(m.tag.into());
                if m.tag == last {
                    return (tags, m);
                }
            }
        }

        async fn is_closed(&mut self) -> bool {
            read_message(&mut self.0, &mut self.1).await.is_err()
        }
    }

    fn holds(m: &Message, text: &str) -> bool {
        String::from_utf8_lossy(&m.payload).contains(text)
    }

    #[tokio::test(start_paused = true)]
    async fn a_forgotten_session_is_closed() {
        let shared = shared(None).await;
        let mut c = Client::new(&shared).await;
        c.until(b'Z').await;
        // Each command starts the time again.
        for _ in 0..3 {
            tokio::time::sleep(IDLE_LIMIT - Duration::from_secs(1)).await;
            c.send(b'Q', b"SHOW VERSION\0").await;
            c.until(b'Z').await;
        }
        let since = tokio::time::Instant::now();
        let told = tokio::time::timeout(2 * IDLE_LIMIT, c.until(b'E')).await;
        let (_, m) = told.expect("closed");
        assert_eq!(since.elapsed().as_secs(), IDLE_LIMIT.as_secs());
        assert!(holds(&m, "FATAL") && holds(&m, "57P05") && holds(&m, IDLE));
        assert!(c.is_closed().await);
    }

    /// Whoever waits for `PAUSE` or `RELOAD` is not idle, however long it takes; the time starts when it is done.
    #[tokio::test(start_paused = true)]
    async fn a_session_that_waits_is_not_idle() {
        let shared = shared(None).await;
        let mut c = Client::new(&shared).await;
        c.until(b'Z').await;
        c.send(b'Q', b"RELOAD\0").await;
        assert_eq!(c.until(b'Z').await.0, "EZ");

        let pool = shared.registry.pools().remove(0);
        let held = pool.checkout(Duration::from_secs(1)).await.unwrap();
        c.send(b'Q', b"PAUSE\0").await;
        tokio::time::sleep(IDLE_LIMIT * 3 / 2).await;
        held.release();
        assert_eq!(c.until(b'Z').await.0, "CZ");
        tokio::time::sleep(IDLE_LIMIT - Duration::from_secs(1)).await;
        c.send(b'Q', b"RESUME\0").await;
        assert_eq!(c.until(b'Z').await.0, "CZ");
    }

    #[tokio::test]
    async fn text_that_is_not_text_is_no_command() {
        let shared = shared(None).await;
        let mut c = Client::new(&shared).await;
        c.until(b'Z').await;
        for sql in [&b"SHOW POOLS\xff\0"[..], b"PAUSE \xc3\0", b"\xf0\x9f\0"] {
            c.send(b'Q', sql).await;
            let (tags, m) = c.until(b'E').await;
            assert!(tags == "E" && holds(&m, "42601"), "{sql:?}: {m:?}");
            assert_eq!(c.until(b'Z').await.0, "Z");
        }
        // What follows a NUL would be hidden from whoever reads the first part.
        c.send(b'Q', b"SHOW POOLS\0PAUSE\0").await;
        let (tags, m) = c.until(b'E').await;
        assert!(tags == "E" && holds(&m, "FATAL") && holds(&m, "08P01"));
        assert!(c.is_closed().await);
        assert!(!shared.registry.pools()[0].is_paused());
    }

    /// The right proof of a password that a reload replaced since the exchange began.
    #[tokio::test]
    async fn a_password_replaced_during_the_login_is_refused() {
        for replaced in [false, true] {
            let shared = shared(Some("marker-old")).await;
            let mut c = Client::new(&shared).await;
            c.until(b'R').await;
            let mut scram = crate::auth::ScramClient::new(&Secret::new("marker-old".into()));
            let first = scram.client_first();
            let mut initial = b"SCRAM-SHA-256\0".to_vec();
            initial.extend_from_slice(&(first.len() as u32).to_be_bytes());
            initial.extend_from_slice(&first);
            c.send(b'p', &initial).await;
            let (_, server_first) = c.until(b'R').await;
            if replaced {
                let mut new = Config::clone(&shared.config());
                new.admin.as_mut().unwrap().password = Some(Secret::new("marker-new".into()));
                shared.reload(new).await.unwrap();
            }
            let proof = scram.handle_server_first(&server_first.payload[4..]);
            c.send(b'p', &proof.unwrap()).await;
            let m = c.recv().await;
            if replaced {
                assert!(m.tag == b'E' && holds(&m, "28P01"), "{m:?}");
                assert!(c.is_closed().await);
            } else {
                assert_eq!(m.tag, b'R');
                c.until(b'Z').await;
            }
        }
    }

    /// 5,000 clients are listed to someone who reads one row and stops. Meanwhile clients come, go and are counted: what
    /// a session needs is not held. On threads of their own, so that a lock that is held fails the test.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_slow_reader_holds_no_lock() {
        let shared = shared(None).await;
        let client = {
            let shared = shared.clone();
            move || {
                let counters = shared.registry.pools()[0].counters().clone();
                let peer = "127.0.0.1:9".parse().unwrap();
                let now = tokio::time::Instant::now();
                let client = stats::Client::new(counters, peer, false, now);
                shared.cancels.register(4, Arc::new(client))
            }
        };
        let clients: Vec<_> = (0..5000).map(|_| client()).collect();

        let mut c = Client::new(&shared).await;
        c.until(b'Z').await;
        c.send(b'Q', b"SHOW CLIENTS\0").await;
        c.until(b'D').await;

        let counted = shared.clone();
        let work = tokio::task::spawn_blocking(move || {
            drop(client());
            counted.snapshot().clients.len()
        });
        let seen = tokio::time::timeout(Duration::from_secs(5), work).await;
        assert_eq!(seen.expect("not blocked").unwrap(), 5000);
        // The rows are those of the moment of the command.
        drop(clients);
        let (rest, _) = c.until(b'Z').await;
        assert_eq!(rest.matches('D').count(), 4999);
    }
}
