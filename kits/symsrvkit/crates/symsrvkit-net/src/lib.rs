//! The symsrvkit HTTP symbol server, `GET` and `HEAD` of `/<file>/<id>/<file>` with a single byte range, and the `https`
//! upstream client behind it. This is the only crate that opens sockets. Answers come from local indexes, then the
//! cache, then, only when [`Config::upstream`] is set and only on loopback, that upstream. A `.ptr` file is neither
//! served nor followed.
//!
//! HTTP parsing and framing are `httpkit`'s [`Connection`](httpkit::conn::Connection); the lookup order is
//! [`symsrvkit::resolver::Resolver`]'s; the `Host` and `Origin` decision is [`symsrvkit::net::LoopbackGuard`]'s.
//!
//! ```no_run
//! let config = symsrvkit_net::Config::new("D:/symcache");
//! symsrvkit_net::Server::bind(config)?.serve()?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

pub mod client;
mod connection;
pub mod trust;
pub mod upstream;

use std::fmt;
use std::io::{self, Write as _};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use symsrvkit::binding::PdbKeyReader;
use symsrvkit::flight::Flights;
use symsrvkit::net::{AddressClass, LoopbackGuard, classify};
use symsrvkit::resolver::SharedUpstream;
use symsrvkit::store::{LocalIndex, Store, StoreError, SystemClock};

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
    pub store: symsrvkit::store::Config,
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
    /// How long a connection may last before it has to be earning more time by [`Config::min_rate`]. Time the server
    /// spends finding or fetching a file is not counted.
    pub connection_time: Duration,
    /// Bytes a client takes that earn one more second of [`Config::connection_time`].
    pub min_rate: u64,
    /// The upstream asked for what is held nowhere else. `None`, the default, contacts no host. Refused together
    /// with [`Config::allow_non_loopback`]: this server does not pass an upstream's files on to other machines.
    pub upstream: Option<upstream::Settings>,
    /// How long one request may wait for the upstream, the download included.
    pub fetch_timeout: Duration,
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
            store: symsrvkit::store::Config::default(),
            indexes: Vec::new(),
            max_connections: 32,
            max_requests: 100,
            head_timeout: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(15),
            write_timeout: Duration::from_secs(30),
            connection_time: Duration::from_secs(120),
            min_rate: 256 << 10,
            upstream: None,
            fetch_timeout: symsrvkit::resolver::DEFAULT_FETCH_TIMEOUT,
        }
    }
}

/// Why a server could not be set up.
#[derive(Debug)]
pub enum BindError {
    /// The address is not loopback and [`Config::allow_non_loopback`] is off.
    NotLoopback(IpAddr),
    /// An upstream was configured for a server that may be reached from another machine.
    UpstreamNotLoopback,
    /// The upstream settings were refused.
    Upstream(upstream::SettingsError),
    /// The cache or an index could not be opened.
    Store(StoreError),
    /// The socket could not be opened.
    Io(io::Error),
}

impl fmt::Display for BindError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotLoopback(ip) => write!(f, "refusing to listen on non-loopback address {ip}"),
            Self::UpstreamNotLoopback => {
                f.write_str("an upstream is allowed only on a loopback-only server")
            }
            Self::Upstream(error) => error.fmt(f),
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
    upstream: Option<Arc<dyn SharedUpstream>>,
    flights: Arc<Flights>,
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
        if config.upstream.is_some()
            && (config.allow_non_loopback || classify(ip) != AddressClass::Loopback)
        {
            return Err(BindError::UpstreamNotLoopback);
        }
        let upstream = config
            .upstream
            .clone()
            .map(|settings| {
                upstream::SymbolServer::new(settings)
                    .map(|server| Arc::new(server) as Arc<dyn SharedUpstream>)
            })
            .transpose()
            .map_err(BindError::Upstream)?;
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
            upstream,
            flights: Arc::default(),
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
            .name("symsrvkit-http".to_owned())
            .spawn(move || {
                // A failed connection concerns only its client.
                let _ = connection::run(&slot.0, stream);
            });
    }
}
