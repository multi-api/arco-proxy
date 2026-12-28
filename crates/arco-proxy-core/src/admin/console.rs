use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::task::JoinSet;

use super::command::{Command, Parsed, Show, parse};
use super::listener::{Accepted, Listener, password};
use super::tables::{
    CLIENTS, CONFIG, Cell, HELP, HELP_COLUMNS, POOLS, SERVERS, STATS, VERSION, client_row,
    node_stats, pool_row, pool_stats, server_row, settings, text,
};
use crate::auth::ScramVerifier;
use crate::config::{ConfigDiff, ConfigError};
use crate::log::{self, Level, Value};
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
            let in_time = tokio::select! {
                biased;
                done = tokio::time::timeout_at(deadline, all) => done.is_ok(),
                () = self.reader.until_closed(&mut self.stream, MAX_MESSAGE) => return Err(Closed(None)),
            };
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
            if !in_time {
                return Ok(Err(PAUSE_UNFINISHED));
            }
        }
    }

    async fn show(&mut self, what: Show) -> Result<(), Closed> {
        match what {
            Show::Pools => {
                let snapshot = self.shared.snapshot();
                self.table(POOLS, snapshot.pools.iter().map(pool_row)).await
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin::tests::config;
    use crate::config::{Config, PoolConfig, PoolKey, Upstream};
    use crate::protocol::{read_message, write_message};
    use crate::secret::Secret;
    use crate::stats;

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
