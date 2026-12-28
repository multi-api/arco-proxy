use std::io;
use std::net::SocketAddr;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Weak};
use std::time::Duration;

use socket2::{Domain, SockAddr, Socket, Type};
use tokio::net::{TcpListener, TcpStream, UnixListener, UnixStream};

use crate::auth::ScramVerifier;
use crate::config::{AdminListen, Config};
use crate::log::{self, Level, Throttle, Value};
#[cfg(doc)]
use crate::session::Shared;

/// One line per window for each reason of `admin_refused`.
const REFUSED_EVERY: Duration = Duration::from_secs(1);

/// What the console keeps between connections.
pub(crate) struct State {
    pub(super) sessions: Arc<AtomicUsize>,
    pub(super) logging_in: Arc<AtomicUsize>,
    pub(super) refusing: Arc<AtomicUsize>,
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
    pub(super) async fn verifier(&self, config: Arc<Config>) -> Option<Arc<ScramVerifier>> {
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

    pub(super) fn refuse(&self, reason: &'static str, peer: Option<SocketAddr>) {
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

pub(super) fn password(config: &Config) -> Option<&crate::secret::Secret> {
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

pub(super) enum Accepted {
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

    pub(super) async fn accept(&self) -> io::Result<Accepted> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admin::tests::config;
    use crate::secret::Secret;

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
}
