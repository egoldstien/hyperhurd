//! The ROADMAP rows of the `upstream` area against a loopback TLS server with made-up certificates (`data/gen.sh`).
//! Nothing here contacts another host.

use std::io::{Read as _, Write as _};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use pdbkit::key::{FileName, SymbolId, SymbolKey};
use pdbkit::pdb::{BIG_MAGIC, pdb_id};
use symsrvkit::net::{HttpsUrl, Reach};
use symsrvkit::resolver::{Budget, Fetch, FetchError, Upstream as _};
use symsrvkit_net::client::{Client, HttpError};
use symsrvkit_net::trust::{Anchors, Distrust};
use symsrvkit_net::upstream::{Settings, SymbolServer, USER_AGENT};
use symsrvkit_net::{BindError, Config, Server};
use tlskit::signer::EcdsaSigner;
use tlskit::tls13_server::{self, ServerConfig};
use tlskit_io::clock::MonotonicClock;
use tlskit_io::random::server_inputs;
use tlskit_io::tcp::TcpDriver;

#[path = "../../symsrvkit/tests/common/cab.rs"]
mod cab;

const GUID: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
const PAGE: usize = 512;

const ROOT: &str = include_str!("data/root.pem");
const GOOD: &str = include_str!("data/good.pem");
const EXPIRED: &str = include_str!("data/expired.pem");
const WRONG_HOST: &str = include_str!("data/wrong-host.pem");
const UNTRUSTED: &str = include_str!("data/untrusted.pem");
const LEAF_KEY: &str = include_str!("data/leaf.scalar");
const WRONG_KEY: &str = include_str!("data/wrong.scalar");

fn der(pem: &str) -> Vec<u8> {
    std::mem::take(&mut pemkit::pem::parse_all(pem).unwrap()[0].data)
}

fn anchors() -> Anchors {
    Anchors::from_pem(ROOT).unwrap()
}

fn signer(hex: &str) -> EcdsaSigner {
    let mut scalar = [0; 32];
    for (i, byte) in scalar.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex.trim()[2 * i..2 * i + 2], 16).unwrap();
    }
    EcdsaSigner::p256(tlskit::p256::SecretKey::from_bytes(&scalar).unwrap())
}

/// What the fake sends for one request.
struct Answer {
    bytes: Vec<u8>,
    close_notify: bool,
    delay: Duration,
}

impl Answer {
    fn raw(bytes: impl Into<Vec<u8>>) -> Self {
        Self {
            bytes: bytes.into(),
            close_notify: true,
            delay: Duration::ZERO,
        }
    }

    fn status(line: &str, fields: &str, body: &[u8]) -> Self {
        let mut bytes = format!(
            "HTTP/1.1 {line}\r\n{fields}Content-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        bytes.extend_from_slice(body);
        Self::raw(bytes)
    }

    fn ok(body: &[u8]) -> Self {
        Self::status("200 OK", "", body)
    }

    fn after(mut self, delay: Duration) -> Self {
        self.delay = delay;
        self
    }

    fn cut(mut self) -> Self {
        self.close_notify = false;
        self
    }
}

#[derive(Default)]
struct Seen {
    connections: AtomicUsize,
    requests: std::sync::Mutex<Vec<String>>,
    open: AtomicUsize,
    most_open: AtomicUsize,
}

struct Fake {
    port: u16,
    seen: Arc<Seen>,
}

impl Fake {
    fn requests(&self) -> Vec<String> {
        self.seen.requests.lock().unwrap().clone()
    }

    fn hits(&self) -> usize {
        self.requests().len()
    }

    fn base(&self) -> String {
        format!("https://localhost:{}/download/symbols", self.port)
    }

    fn with(
        cert: &[u8],
        key: &'static str,
        answer: impl Fn(&str) -> Answer + Send + Sync + 'static,
    ) -> Self {
        let v4 = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = v4.local_addr().unwrap().port();
        // `localhost` may resolve to either loopback address first.
        let listeners = [Some(v4), TcpListener::bind(("::1", port)).ok()];
        let seen = Arc::new(Seen::default());
        let answer = Arc::new(answer);
        for listener in listeners.into_iter().flatten() {
            let (seen, answer, cert) = (Arc::clone(&seen), Arc::clone(&answer), cert.to_vec());
            std::thread::spawn(move || {
                for stream in listener.incoming().flatten() {
                    let (seen, answer, cert) =
                        (Arc::clone(&seen), Arc::clone(&answer), cert.clone());
                    std::thread::spawn(move || {
                        seen.connections.fetch_add(1, Ordering::SeqCst);
                        serve(stream, cert, key, &seen, &*answer);
                    });
                }
            });
        }
        Self { port, seen }
    }

    fn start(answer: impl Fn(&str) -> Answer + Send + Sync + 'static) -> Self {
        Self::with(&der(GOOD), LEAF_KEY, answer)
    }
}

fn serve(
    stream: TcpStream,
    cert: Vec<u8>,
    key: &str,
    seen: &Seen,
    answer: &dyn Fn(&str) -> Answer,
) {
    let config = ServerConfig {
        certificate_chain: vec![cert],
        ..ServerConfig::default()
    };
    let inputs = server_inputs(&config.groups).unwrap();
    let engine = tls13_server::Server::new(config, inputs, signer(key)).unwrap();
    let raw = stream.try_clone().unwrap();
    let mut tls = TcpDriver::new(engine, stream, MonotonicClock::new()).unwrap();
    let wait = Duration::from_secs(10);
    if tls.handshake(wait).is_err() {
        return;
    }
    let mut request = Vec::new();
    while !request.windows(4).any(|w| w == b"\r\n\r\n") {
        match tls.recv(wait) {
            Ok(Some(data)) => request.extend(data),
            _ => return,
        }
    }
    let request = String::from_utf8(request).unwrap();
    seen.requests.lock().unwrap().push(request.clone());
    let now = seen.open.fetch_add(1, Ordering::SeqCst) + 1;
    seen.most_open.fetch_max(now, Ordering::SeqCst);
    let answer = answer(&request);
    std::thread::sleep(answer.delay);
    seen.open.fetch_sub(1, Ordering::SeqCst);
    let _ = tls.send(&answer.bytes);
    if answer.close_notify {
        let _ = tls.close();
        // Wait for the client to finish, so that closing does not reset what it has not read.
        let _ = tls.recv(wait);
    } else {
        let _ = raw.shutdown(Shutdown::Write);
        std::thread::sleep(Duration::from_millis(500));
    }
}

fn client() -> Client {
    Client {
        anchors: anchors(),
        reach: Reach::Local,
        user_agent: USER_AGENT.to_owned(),
    }
}

/// The status and the whole content of one `GET`.
fn get(client: &Client, fake: &Fake, cap: u64) -> Result<(u16, Vec<u8>), HttpError> {
    let url = HttpsUrl::parse(&format!("{}/x", fake.base())).unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut reply = client.request("GET", &url, cap, deadline)?;
    let mut body = Vec::new();
    reply.read_to_end(&mut body).map_err(|e| {
        e.into_inner()
            .and_then(|e| e.downcast::<HttpError>().ok())
            .map_or(HttpError::Transport, |e| *e)
    })?;
    Ok((reply.status, body))
}

#[test]
fn row_up_client() {
    let fake = Fake::start(|_| Answer::ok(b"content"));
    assert_eq!(get(&client(), &fake, 100), Ok((200, b"content".to_vec())));
    let request = fake.requests().remove(0);
    let expected = format!(
        "GET /download/symbols/x HTTP/1.1\r\nHost: localhost:{}\r\nUser-Agent: {USER_AGENT}\r\n\
         Accept-Encoding: identity\r\nConnection: close\r\n\r\n",
        fake.port
    );
    assert_eq!(request, expected);
    assert!(USER_AGENT.starts_with("symsrvkit/"));
}

#[test]
fn row_up_client_certificates_fail_closed() {
    let mut tampered = der(GOOD);
    *tampered.last_mut().unwrap() ^= 1;
    for (what, cert, key, why) in [
        ("expired", der(EXPIRED), LEAF_KEY, Distrust::Expired),
        ("wrong host", der(WRONG_HOST), LEAF_KEY, Distrust::WrongName),
        (
            "untrusted root",
            der(UNTRUSTED),
            LEAF_KEY,
            Distrust::UnknownIssuer,
        ),
        (
            "certificate signature",
            tampered,
            LEAF_KEY,
            Distrust::BadSignature,
        ),
        (
            "handshake signature",
            der(GOOD),
            WRONG_KEY,
            Distrust::BadSignature,
        ),
    ] {
        let fake = Fake::with(&cert, key, |_| Answer::ok(b"content"));
        assert_eq!(
            get(&client(), &fake, 100),
            Err(HttpError::Distrust(why)),
            "{what}"
        );
        assert_eq!(fake.hits(), 0, "{what}: no request is sent");
    }
    assert!(Anchors::from_pem("no certificate here").is_err());
}

#[test]
fn row_up_client_framing() {
    let body = |answer: fn() -> Answer, cap| {
        let fake = Fake::start(move |_| answer());
        get(&client(), &fake, cap).map(|r| r.1)
    };
    let chunked = || {
        Answer::raw(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n",
        )
    };
    let delimited = || Answer::raw("HTTP/1.1 200 OK\r\n\r\nabcde");
    assert_eq!(body(chunked, 100), Ok(b"abcde".to_vec()));
    assert_eq!(body(delimited, 100), Ok(b"abcde".to_vec()));
    // A cut is never taken for an end.
    assert_eq!(
        body(|| Answer::raw("HTTP/1.1 200 OK\r\n\r\nabcde").cut(), 100),
        Err(HttpError::Response)
    );
    assert_eq!(
        body(
            || Answer::raw("HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nabc"),
            100
        ),
        Err(HttpError::Response)
    );
    assert_eq!(
        body(
            || Answer::raw("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n"),
            100
        ),
        Err(HttpError::Response)
    );
    // The cap holds for a length announced, for chunks and for content with neither.
    assert_eq!(body(|| Answer::ok(b"abcde"), 4), Err(HttpError::TooLarge));
    assert_eq!(body(chunked, 4), Err(HttpError::TooLarge));
    assert_eq!(body(delimited, 4), Err(HttpError::TooLarge));
    for bad in [
        "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab",
        "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 1\r\n\r\na",
        "HTTP/1.1 200 OK\nContent-Length: 1\r\n\r\na",
    ] {
        let fake = Fake::start(move |_| Answer::raw(bad));
        assert_eq!(
            get(&client(), &fake, 100),
            Err(HttpError::Response),
            "{bad:?}"
        );
    }
}

/// A synthesised Big MSF PDB (`msdocs:pdb-msf`, `msdocs:pdb-pdbi_stream`) of age 1 with the given GUID.
fn pdb(guid: [u8; 16]) -> Vec<u8> {
    fn words(values: &[u32]) -> Vec<u8> {
        values.iter().flat_map(|v| v.to_le_bytes()).collect()
    }
    fn place(file: &mut Vec<u8>, data: &[u8]) -> Vec<u32> {
        data.chunks(PAGE)
            .map(|chunk| {
                let page = u32::try_from(file.len() / PAGE).unwrap();
                file.extend_from_slice(chunk);
                file.resize(file.len().next_multiple_of(PAGE), 0);
                page
            })
            .collect()
    }
    let mut pdbi = words(&[20_000_404, 0x5566_7788, 1]);
    pdbi.extend(guid);
    let mut file = vec![0; 3 * PAGE];
    let stream_pages = place(&mut file, &pdbi);
    let mut directory = words(&[2, 0, u32::try_from(pdbi.len()).unwrap()]);
    directory.extend(words(&stream_pages));
    let dir_pages = place(&mut file, &directory);
    let map_pages = place(&mut file, &words(&dir_pages));
    let mut head = BIG_MAGIC.to_vec();
    head.extend(words(&[
        u32::try_from(PAGE).unwrap(),
        1,
        u32::try_from(file.len() / PAGE).unwrap(),
        u32::try_from(directory.len()).unwrap(),
        0,
    ]));
    head.extend(words(&map_pages));
    file[..head.len()].copy_from_slice(&head);
    // Unused pages, so that the content arrives in many records.
    file.resize(file.len() + 100_000, 7);
    file
}

fn id() -> String {
    pdb_id(GUID, 1).unwrap().as_str().to_owned()
}

fn key(name: &str) -> SymbolKey {
    SymbolKey {
        file: FileName::new(name).unwrap(),
        id: SymbolId::new(&id()).unwrap(),
    }
}

fn settings(fake: &Fake) -> Settings {
    let mut settings = Settings::msdl(anchors());
    settings.base = fake.base();
    settings.redirect_hosts = Vec::new();
    settings.reach = Reach::Local;
    settings
}

/// The content an upstream delivers, or why not.
fn fetch(upstream: &SymbolServer, name: &str) -> Result<Option<Vec<u8>>, FetchError> {
    let budget = Budget::new(Duration::from_secs(20), u64::MAX);
    match upstream.fetch(&key(name), &budget) {
        Fetch::Body(mut body) => {
            let mut bytes = Vec::new();
            body.read_to_end(&mut bytes)
                .map_err(|_| FetchError::Failed)?;
            Ok(Some(bytes))
        }
        Fetch::NotFound => Ok(None),
        Fetch::Failed(why) => Err(why),
        Fetch::Skipped => panic!("skipped"),
    }
}

fn redirect(to: &str) -> Answer {
    Answer::status("302 Found", &format!("Location: {to}\r\n"), b"")
}

#[test]
fn row_up_redirect() {
    let storage = Fake::start(|_| Answer::ok(b"stored"));
    let to = format!("https://localhost:{}/blob?sig=a%3Ab&x=1", storage.port);
    let front = Fake::start(move |_| redirect(&to));
    let mut allowed = settings(&front);
    allowed.redirect_hosts = vec![format!("localhost:{}", storage.port)];
    let upstream = SymbolServer::new(allowed).unwrap();
    assert_eq!(fetch(&upstream, "a.pdb"), Ok(Some(b"stored".to_vec())));
    assert!(storage.requests()[0].starts_with("GET /blob?sig=a%3Ab&x=1 HTTP/1.1\r\n"));
    assert_eq!(upstream.requests(), 2);

    // Not on the list: nothing is sent there.
    let upstream = SymbolServer::new(settings(&front)).unwrap();
    assert_eq!(fetch(&upstream, "a.pdb"), Err(FetchError::Failed));
    assert_eq!(storage.hits(), 1);

    // Never without TLS, listed or not.
    let plain = format!("http://localhost:{}/blob", storage.port);
    let front = Fake::start(move |_| redirect(&plain));
    let mut allowed = settings(&front);
    allowed.redirect_hosts = vec![format!("localhost:{}", storage.port)];
    let upstream = SymbolServer::new(allowed).unwrap();
    assert_eq!(fetch(&upstream, "a.pdb"), Err(FetchError::Failed));
    assert_eq!(storage.hits(), 1);

    // Three hops at most: the fourth redirect is not followed.
    let looping = Fake::start(|_| redirect("/again"));
    let upstream = SymbolServer::new(settings(&looping)).unwrap();
    assert_eq!(fetch(&upstream, "a.pdb"), Err(FetchError::Failed));
    assert_eq!(looping.hits(), 4);
}

#[test]
fn row_sec_ssrf_addresses_are_checked_before_connecting() {
    let fake = Fake::start(|_| Answer::ok(b"x"));
    let public = Client {
        reach: Reach::Public,
        ..client()
    };
    assert_eq!(get(&public, &fake, 10), Err(HttpError::Address));
    let url = HttpsUrl::parse(&format!("https://127.0.0.1:{}/x", fake.port)).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    assert!(matches!(
        public.request("GET", &url, 10, deadline),
        Err(HttpError::Address)
    ));
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(fake.seen.connections.load(Ordering::SeqCst), 0);
}

struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "symsrvkit-up-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn entry(&self, name: &str) -> PathBuf {
        self.0.join(name).join(id()).join(name)
    }

    fn count(&self, dir: &str) -> usize {
        std::fs::read_dir(self.0.join(dir)).map_or(0, Iterator::count)
    }

    /// A symbol server over this cache with `settings` as its upstream.
    fn serve(&self, settings: Settings, timeout: Duration) -> SocketAddr {
        let mut config = Config::new(&self.0);
        config.bind.set_port(0);
        config.upstream = Some(settings);
        config.fetch_timeout = timeout;
        let server = Server::bind(config).unwrap();
        let address = server.local_addr();
        std::thread::spawn(move || server.serve());
        address
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The status, head and content of one request to the symbol server.
fn ask(server: SocketAddr, method: &str, name: &str) -> (u16, String, Vec<u8>) {
    ask_with(server, method, name, "")
}

/// As [`ask`], with further field lines.
fn ask_with(server: SocketAddr, method: &str, name: &str, fields: &str) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(server).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    write!(
        stream,
        "{method} /{name}/{id}/{name} HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n{fields}\r\n",
        id = id(),
        port = server.port()
    )
    .unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).unwrap();
    let end = response.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    let head = String::from_utf8(response[..end].to_vec()).unwrap();
    let status = head[9..12].parse().unwrap();
    (status, head, response[end..].to_vec())
}

const PATIENCE: Duration = Duration::from_secs(20);

#[test]
fn row_up_write_through() {
    let good = pdb(GUID);
    let content = good.clone();
    let fake = Fake::start(move |request| {
        let name = request.split('/').nth(3).unwrap().to_owned();
        match name.as_str() {
            "a.pdb" => Answer::ok(&content),
            "other.pdb" => Answer::ok(&pdb([9; 16])),
            "cut.pdb" => Answer::raw(format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\nMicrosoft",
                content.len()
            ))
            .cut(),
            "gone.pdb" => Answer::status("404 Not Found", "", b""),
            _ => Answer::status("500 Internal Server Error", "", b""),
        }
    });
    let temp = Temp::new();
    let server = temp.serve(settings(&fake), PATIENCE);

    let (status, _, body) = ask(server, "GET", "a.pdb");
    assert_eq!((status, body == good), (200, true));
    assert_eq!(std::fs::read(temp.entry("a.pdb")).unwrap(), good);
    assert!(fake.requests()[0].starts_with(&format!(
        "GET /download/symbols/a.pdb/{}/a.pdb HTTP/1.1\r\n",
        id()
    )));
    assert_eq!(ask(server, "HEAD", "a.pdb").0, 200);
    assert_eq!(fake.hits(), 1, "the second answer is from the cache");

    // Another file under this key: refused, quarantined, not remembered as absent.
    assert_eq!(ask(server, "GET", "other.pdb").0, 502);
    assert!(!temp.entry("other.pdb").exists());
    assert_eq!(temp.count(".rejected"), 1);
    assert_eq!(ask(server, "GET", "other.pdb").0, 502);
    assert_eq!(
        fake.hits(),
        2,
        "a refused file is not downloaded again at once"
    );

    // A cut download leaves nothing behind.
    assert_eq!(ask(server, "GET", "cut.pdb").0, 502);
    assert!(!temp.entry("cut.pdb").exists());
    assert_eq!(temp.count(".tmp"), 0);

    // Only a 404 is remembered.
    // (A 404 costs two requests: the name, then its `_` form.)
    assert_eq!(ask(server, "GET", "gone.pdb").0, 404);
    assert_eq!(ask(server, "GET", "gone.pdb").0, 404);
    assert_eq!(fake.hits(), 5);
    let fresh = Temp::new();
    let server = fresh.serve(settings(&fake), PATIENCE);
    assert_eq!(ask(server, "GET", "broken.pdb").0, 502);
    assert_eq!(ask(server, "GET", "broken.pdb").0, 502);
    assert_eq!(fake.hits(), 7);

    // What cannot be verified is not asked for.
    assert_eq!(ask(server, "GET", "image.dll").0, 404);
    assert_eq!(ask(server, "GET", "a.pd_").0, 404);
    assert_eq!(fake.hits(), 7);
}

#[test]
fn row_up_write_through_compressed() {
    let good = pdb(GUID);
    let fake = {
        let good = good.clone();
        Fake::start(move |request| {
            match request
                .split('/')
                .nth(5)
                .and_then(|last| last.split(' ').next())
                .unwrap()
            {
                "a.pd_" => Answer::ok(&cab::cabinet(cab::Kind::Mszip, &[("x.pdb", &good)], None)),
                "other.pd_" => Answer::ok(&cab::cabinet(
                    cab::Kind::Mszip,
                    &[("x.pdb", &pdb([9; 16]))],
                    None,
                )),
                "bomb.pd_" => Answer::ok(&cab::cabinet(
                    cab::Kind::Bomb,
                    &[("x.pdb", &vec![0; 40 << 20])],
                    None,
                )),
                _ => Answer::status("404 Not Found", "", b""),
            }
        })
    };
    let temp = Temp::new();
    let server = temp.serve(settings(&fake), PATIENCE);

    // The upstream has no `a.pdb`: the `_` form is fetched, expanded, verified and stored under the requested name.
    let (status, _, body) = ask(server, "GET", "a.pdb");
    assert_eq!((status, body == good), (200, true));
    assert_eq!(std::fs::read(temp.entry("a.pdb")).unwrap(), good);
    let seen = fake.requests();
    assert!(seen[0].starts_with(&format!(
        "GET /download/symbols/a.pdb/{}/a.pdb HTTP/1.1\r\n",
        id()
    )));
    assert!(seen[1].starts_with(&format!(
        "GET /download/symbols/a.pdb/{}/a.pd_ HTTP/1.1\r\n",
        id()
    )));
    assert_eq!(ask(server, "HEAD", "a.pdb").0, 200);
    assert_eq!(fake.hits(), 2, "the second answer is from the cache");

    // A cabinet of another file is refused, quarantined, and not downloaded again at once.
    assert_eq!(ask(server, "GET", "other.pdb").0, 502);
    assert!(!temp.entry("other.pdb").exists());
    assert_eq!(temp.count(".rejected"), 1);
    assert_eq!(ask(server, "GET", "other.pdb").0, 502);
    assert_eq!(fake.hits(), 4);

    // A bomb is refused at the expanded-size cap (a cabinet of a few hundred bytes claiming 40 MiB is below the 1 GiB
    // default, so it expands to zeros, which are not a PDB).
    assert_eq!(ask(server, "GET", "bomb.pdb").0, 502);
    assert!(!temp.entry("bomb.pdb").exists());
    assert_eq!(temp.count(".tmp"), 0);

    // Nothing on either name is a 404 that is remembered.
    assert_eq!(ask(server, "GET", "gone.pdb").0, 404);
    assert_eq!(ask(server, "GET", "gone.pdb").0, 404);
    assert_eq!(fake.hits(), 8);
}

/// Eight requests for one key at once.
fn stampede(server: SocketAddr, name: &'static str) -> Vec<u16> {
    let threads: Vec<_> = (0..8)
        .map(|_| std::thread::spawn(move || ask(server, "GET", name).0))
        .collect();
    threads.into_iter().map(|t| t.join().unwrap()).collect()
}

#[test]
fn row_up_single_flight() {
    let fake = Fake::start(|request| {
        let answer = if request.contains("/a.pdb/") {
            Answer::ok(&pdb(GUID))
        } else {
            Answer::status("500 Internal Server Error", "", b"")
        };
        answer.after(Duration::from_secs(1))
    });
    let temp = Temp::new();
    let server = temp.serve(settings(&fake), PATIENCE);
    assert_eq!(stampede(server, "a.pdb"), [200; 8]);
    assert_eq!(fake.hits(), 1);
    // A failure reaches every waiter.
    assert_eq!(stampede(server, "b.pdb"), [502; 8]);
    assert_eq!(fake.hits(), 2);
}

#[test]
fn row_up_limits() {
    // Token bucket: a 404 costs two fetches (the name and its `_` form), then none for an hour.
    let fake = Fake::start(|_| Answer::status("404 Not Found", "", b""));
    let temp = Temp::new();
    let mut one = settings(&fake);
    one.burst = 2;
    one.period = Duration::from_secs(3600);
    let server = temp.serve(one, PATIENCE);
    assert_eq!(ask(server, "GET", "a.pdb").0, 404);
    let (status, head, _) = ask(server, "GET", "b.pdb");
    assert_eq!(status, 503);
    assert!(head.contains("Retry-After: 3"), "{head}");
    assert_eq!(fake.hits(), 2);

    // Circuit breaker: three failures, then rest.
    let fake = Fake::start(|_| Answer::status("500 Internal Server Error", "", b""));
    let upstream = SymbolServer::new(settings(&fake)).unwrap();
    for _ in 0..3 {
        assert_eq!(fetch(&upstream, "a.pdb"), Err(FetchError::Failed));
    }
    assert!(matches!(
        fetch(&upstream, "a.pdb"),
        Err(FetchError::RateLimited(_))
    ));
    assert_eq!(fake.hits(), 3);

    // Size cap: a file over it is not cached.
    let fake = Fake::start(|_| Answer::ok(&pdb(GUID)));
    let temp = Temp::new();
    let mut small = settings(&fake);
    small.max_bytes = 4096;
    let server = temp.serve(small, PATIENCE);
    assert_eq!(ask(server, "GET", "a.pdb").0, 502);
    assert!(!temp.entry("a.pdb").exists());

    // One deadline for the whole fetch.
    let fake = Fake::start(|_| Answer::ok(b"late").after(Duration::from_secs(8)));
    let temp = Temp::new();
    let server = temp.serve(settings(&fake), Duration::from_secs(2));
    let start = Instant::now();
    assert_eq!(ask(server, "GET", "a.pdb").0, 502);
    assert!(start.elapsed() < Duration::from_secs(7));

    // Fetches in flight.
    let fake = Fake::start(|_| Answer::ok(&pdb(GUID)).after(Duration::from_millis(700)));
    let temp = Temp::new();
    let mut narrow = settings(&fake);
    narrow.max_in_flight = 1;
    let server = temp.serve(narrow, PATIENCE);
    let other = std::thread::spawn(move || ask(server, "GET", "b.pdb").0);
    assert_eq!(ask(server, "GET", "a.pdb").0, 200);
    assert_eq!(other.join().unwrap(), 200);
    assert_eq!(fake.seen.most_open.load(Ordering::SeqCst), 1);
}

#[test]
fn row_up_disabled_default() {
    let temp = Temp::new();
    let mut config = Config::new(&temp.0);
    assert!(config.upstream.is_none());
    config.bind.set_port(0);
    let server = Server::bind(config).unwrap();
    let address = server.local_addr();
    std::thread::spawn(move || server.serve());
    assert_eq!(ask(address, "GET", "a.pdb").0, 404);
}

#[test]
fn row_up_loopback_only() {
    let temp = Temp::new();
    for (bind, allow) in [
        ("0.0.0.0:0", true),
        ("127.0.0.1:0", true),
        ("0.0.0.0:0", false),
    ] {
        let mut config = Config::new(&temp.0);
        config.bind = bind.parse().unwrap();
        config.allow_non_loopback = allow;
        config.upstream = Some(Settings::msdl(anchors()));
        let refused = Server::bind(config);
        assert!(
            matches!(
                refused,
                Err(BindError::UpstreamNotLoopback | BindError::NotLoopback(_))
            ),
            "{bind} {allow}"
        );
    }
}

#[test]
fn row_sec_loopback_rebind_no_cors_requests_from_other_sites() {
    let fake = Fake::start(|_| Answer::ok(&pdb(GUID)));
    let temp = Temp::new();
    let server = temp.serve(settings(&fake), PATIENCE);
    let status = |site: &str| {
        let fields = format!("Sec-Fetch-Site: {site}\r\nSec-Fetch-Mode: no-cors\r\n");
        ask_with(server, "GET", "a.pdb", &fields).0
    };
    assert_eq!(status("cross-site"), 403);
    assert_eq!(status("same-site"), 403);
    assert_eq!(fake.hits(), 0, "nothing was fetched for them");
    assert_eq!(status("none"), 200);
    assert_eq!(status("same-origin"), 200);
    assert_eq!(ask(server, "GET", "a.pdb").0, 200);
    assert_eq!(status("cross-site"), 403, "a cached file is refused too");
}
