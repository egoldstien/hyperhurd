//! The symkit HTTP symbol server: `GET` and `HEAD` of `/<file>/<id>/<file>`, with a single byte range, answered from
//! local indexes and the cache. There are no upstreams here, so the server never contacts another host, and a `.ptr`
//! file is neither served nor followed.
//!
//! HTTP parsing and framing are `httpkit`'s [`Connection`](httpkit::conn::Connection); the lookup order is
//! [`symkit::resolver::Resolver`]'s; the `Host` and `Origin` decision is [`symkit::net::LoopbackGuard`]'s.
//!
//! ```no_run
//! let config = symkit_net::Config::new("D:/symcache");
//! symkit_net::Server::bind(config)?.serve()?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod connection;

use std::fmt;
use std::io::{self, Write as _};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use symkit::net::{AddressClass, LoopbackGuard, classify};
use symkit::pdb::PdbKeyReader;
use symkit::store::{LocalIndex, Store, StoreError, SystemClock};

/// The port `docs/architecture.md` section 8 proposes.
pub const DEFAULT_PORT: u16 = 8053;

const BUSY: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const MAX_ACCEPT_ERRORS: u32 = 100;

/// A read-only directory of PDBs to serve.
#[derive(Debug, Clone)]
pub struct IndexConfig {
    /// The name recorded in provenance.
    pub name: String,
    /// The directory, scanned once by [`Server::bind`].
    pub root: PathBuf,
}

/// What a [`Server`] serves, and its limits.
#[derive(Debug, Clone)]
pub struct Config {
    /// The address to listen on; port 0 picks a free one.
    pub bind: SocketAddr,
    /// Permits a `bind` address that is not loopback. The server has no authentication.
    pub allow_non_loopback: bool,
    /// `host:port` values accepted in `Host` besides the loopback names. Used only with `allow_non_loopback`.
    pub allowed_hosts: Vec<String>,
    /// `Origin` values accepted besides the server's own.
    pub allowed_origins: Vec<String>,
    /// The cache root, created if missing.
    pub cache_root: PathBuf,
    /// The cache's limits; `max_file_bytes` also bounds indexed files.
    pub store: symkit::store::Config,
    /// Local indexes, consulted in this order before the cache.
    pub indexes: Vec<IndexConfig>,
    /// Connections served at once; one more is answered `503` and closed.
    pub max_connections: usize,
    /// Requests answered on one connection before it is closed.
    pub max_requests: u32,
    /// From the first byte of a request head to its end.
    pub head_timeout: Duration,
    /// Silence between requests.
    pub idle_timeout: Duration,
    /// The longest a write may block on a client that does not read.
    pub write_timeout: Duration,
}

impl Config {
    /// The defaults: `127.0.0.1:8053`, no indexes, 32 connections.
    #[must_use]
    pub fn new(cache_root: impl Into<PathBuf>) -> Self {
        Self {
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), DEFAULT_PORT),
            allow_non_loopback: false,
            allowed_hosts: Vec::new(),
            allowed_origins: Vec::new(),
            cache_root: cache_root.into(),
            store: symkit::store::Config::default(),
            indexes: Vec::new(),
            max_connections: 32,
            max_requests: 100,
            head_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(15),
            write_timeout: Duration::from_secs(30),
        }
    }
}

/// Why a server could not be set up.
#[derive(Debug)]
pub enum BindError {
    /// The address is not loopback and [`Config::allow_non_loopback`] is off.
    NotLoopback(IpAddr),
    /// The cache or an index could not be opened.
    Store(StoreError),
    /// The socket could not be opened.
    Io(io::Error),
}

impl fmt::Display for BindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotLoopback(ip) => write!(f, "refusing to listen on non-loopback address {ip}"),
            Self::Store(error) => write!(f, "cannot open the store: {error}"),
            Self::Io(error) => write!(f, "cannot listen: {error}"),
        }
    }
}

impl std::error::Error for BindError {}

/// What every connection shares.
struct Shared {
    config: Config,
    guard: LoopbackGuard,
    /// A name the guard accepts, standing in for an entry of `allowed_hosts`.
    own_authority: String,
    store: Arc<Store>,
    indexes: Vec<Arc<LocalIndex>>,
    open: AtomicUsize,
}

/// Counts one open connection until dropped.
struct Slot(Arc<Shared>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::SeqCst);
    }
}

/// A bound symbol server.
pub struct Server {
    listener: TcpListener,
    address: SocketAddr,
    shared: Arc<Shared>,
}

impl Server {
    /// Opens the cache, scans the indexes and listens.
    ///
    /// # Errors
    ///
    /// [`BindError`].
    pub fn bind(config: Config) -> Result<Self, BindError> {
        let ip = config.bind.ip();
        if !config.allow_non_loopback && classify(ip) != AddressClass::Loopback {
            return Err(BindError::NotLoopback(ip));
        }
        let reader = Arc::new(PdbKeyReader);
        let store = Store::open(
            &config.cache_root,
            config.store,
            Box::new(SystemClock),
            reader.clone(),
        )
        .map_err(BindError::Store)?;
        let indexes = config
            .indexes
            .iter()
            .map(|index| {
                LocalIndex::scan(
                    &index.name,
                    &index.root,
                    config.store.max_file_bytes,
                    reader.clone(),
                )
                .map(Arc::new)
            })
            .collect::<Result<_, _>>()
            .map_err(BindError::Store)?;
        let listener = TcpListener::bind(config.bind).map_err(BindError::Io)?;
        let address = listener.local_addr().map_err(BindError::Io)?;
        let shared = Arc::new(Shared {
            guard: LoopbackGuard::new(address.port(), config.allowed_origins.clone()),
            own_authority: format!("localhost:{}", address.port()),
            store: Arc::new(store),
            indexes,
            open: AtomicUsize::new(0),
            config,
        });
        Ok(Self {
            listener,
            address,
            shared,
        })
    }

    /// The address listened on.
    #[must_use]
    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }

    /// Serves connections, one thread each, until accepting fails for good.
    ///
    /// # Errors
    ///
    /// The last error after 100 consecutive failures to accept.
    pub fn serve(self) -> io::Result<()> {
        let mut failures = 0;
        loop {
            match self.listener.accept() {
                Ok((stream, _)) => {
                    failures = 0;
                    self.start(stream);
                }
                Err(error) => {
                    failures += 1;
                    if failures >= MAX_ACCEPT_ERRORS {
                        return Err(error);
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
        }
    }

    fn start(&self, mut stream: TcpStream) {
        let before = self.shared.open.fetch_add(1, Ordering::SeqCst);
        let slot = Slot(Arc::clone(&self.shared));
        if before >= self.shared.config.max_connections {
            // Best effort, and never long on the accepting thread.
            let _ = stream.set_write_timeout(Some(Duration::from_millis(100)));
            let _ = stream.write_all(BUSY);
            let _ = stream.shutdown(Shutdown::Write);
            return;
        }
        // Without a thread the stream and the slot are dropped, which closes the one and frees the other.
        let _ = std::thread::Builder::new()
            .name("symkit-http".to_owned())
            .spawn(move || {
                // A failed connection concerns only its client.
                let _ = connection::run(&slot.0, stream);
            });
    }
}
