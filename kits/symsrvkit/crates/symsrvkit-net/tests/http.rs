//! The ROADMAP rows of the `http` area, and the HTTP half of `sec.loopback-rebind`, over a loopback socket. An ignored
//! test is a row not built: see ROADMAP.md.

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use pdbkit::key::{FileName, SymbolId, SymbolKey};
use pdbkit::pdb::{BIG_MAGIC, pdb_id};
use symsrvkit::store::{Store, SystemClock};
use symsrvkit_net::{BindError, Config, IndexConfig, Server};

const PAGE: usize = 512;
const GUID: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];

struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "symsrvkit-net-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(path.join("index")).unwrap();
        Self(path)
    }

    fn cache(&self) -> PathBuf {
        self.0.join("cache")
    }

    fn config(&self) -> Config {
        let mut config = Config::new(self.cache());
        config.bind.set_port(0);
        config.indexes = vec![IndexConfig {
            name: "test".to_owned(),
            root: self.0.join("index"),
        }];
        config
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn words(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_le_bytes()).collect()
}

/// Appends `data` as whole pages and returns their numbers.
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

/// A synthesised Big MSF PDB (`msdocs:pdb-msf`, `msdocs:pdb-pdbi_stream`) of age 1, followed by `tail` bytes that no
/// stream uses, to make it large.
fn pdb(tail: usize) -> Vec<u8> {
    let mut pdbi = words(&[20_000_404, 0x5566_7788, 1]);
    pdbi.extend(GUID);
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
    file.extend((0..tail).map(|i| u8::try_from(i % 251).unwrap()));
    file
}

fn id() -> String {
    pdb_id(GUID, 1).unwrap().as_str().to_owned()
}

fn url() -> String {
    format!("/app.pdb/{}/app.pdb", id())
}

fn start(config: Config) -> SocketAddr {
    let server = Server::bind(config).unwrap();
    let address = server.local_addr();
    std::thread::spawn(move || server.serve());
    address
}

/// A server whose index holds one PDB.
fn serving(temp: &Temp, bytes: &[u8]) -> SocketAddr {
    std::fs::write(temp.0.join("index/any-name.pdb"), bytes).unwrap();
    start(temp.config())
}

fn connect(address: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    stream
}

/// Sends `request` as it is and returns everything received until the server closes.
fn exchange(address: SocketAddr, request: &[u8]) -> Vec<u8> {
    let mut stream = connect(address);
    // The server may answer and close before it has taken all of a hostile request.
    let _ = stream.write_all(request);
    let mut answer = Vec::new();
    let _ = stream.read_to_end(&mut answer);
    answer
}

struct Reply {
    status: u16,
    head: String,
    body: Vec<u8>,
}

fn parse(answer: &[u8]) -> Reply {
    let end = answer
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("no head in {:?}", String::from_utf8_lossy(answer)));
    let head = String::from_utf8(answer[..end + 2].to_vec()).unwrap();
    Reply {
        status: head[9..12].parse().unwrap(),
        head,
        body: answer[end + 4..].to_vec(),
    }
}

fn request(address: SocketAddr, method: &str, path: &str, extra: &str) -> Reply {
    let port = address.port();
    let text = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n{extra}\r\n"
    );
    parse(&exchange(address, text.as_bytes()))
}

fn get(address: SocketAddr, path: &str) -> Reply {
    request(address, "GET", path, "")
}

#[test]
fn row_http_get_head() {
    let temp = Temp::new();
    // Far larger than every buffer on the way.
    let file = pdb(3 * 1024 * 1024 + 7);
    let address = serving(&temp, &file);

    let got = get(address, &url());
    assert_eq!(got.status, 200);
    assert!(
        got.head
            .contains(&format!("Content-Length: {}\r\n", file.len()))
    );
    assert!(got.body == file, "{} bytes", got.body.len());

    let head = request(address, "HEAD", &url(), "");
    assert_eq!(head.status, 200);
    assert!(
        head.head
            .contains(&format!("Content-Length: {}\r\n", file.len()))
    );
    assert_eq!(head.body, b"");

    // Any case of the id and the name.
    let lower = format!("/APP.pdb/{}/app.PDB", id().to_ascii_lowercase());
    assert_eq!(request(address, "HEAD", &lower, "").status, 200);

    // Absent, or not of the shape <file>/<id>/<file>.
    let id = id();
    for path in [
        format!("/app.pdb/{id}1/app.pdb"),
        format!("/app.pdb/{id}/other.pdb"),
        format!("/app.pdb/{id}"),
        format!("/x/app.pdb/{id}/app.pdb"),
        format!("/app.pdb/{id}/..%2Fapp.pdb"),
        format!("/../app.pdb/{id}/app.pdb"),
    ] {
        assert_eq!(get(address, &path).status, 404, "{path}");
    }

    // A cached file is served, and a live negative entry answers 404 before any index is asked.
    let store = Store::open(
        &temp.cache(),
        symsrvkit::store::Config::default(),
        Box::new(SystemClock),
        Arc::new(symsrvkit::binding::PdbKeyReader),
    )
    .unwrap();
    // The index answers for this id whatever the name, so the cache is asked through a server without one.
    let cached = SymbolKey {
        file: FileName::new("a b.pdb").unwrap(),
        id: SymbolId::new(&id).unwrap(),
    };
    store.put(&cached, &mut pdb(7).as_slice(), "test").unwrap();
    let mut without_index = temp.config();
    without_index.indexes.clear();
    let cache_only = start(without_index);
    let path = format!("/a%20b.pdb/{id}/a%20b.pdb");
    let got = get(cache_only, &path);
    assert_eq!((got.status, got.body == pdb(7)), (200, true));
    // What is merely lying in the cache is not served.
    let planted = temp.cache().join("a b.pdb").join(&id).join("a b.pdb");
    std::fs::write(&planted, b"plain text").unwrap();
    assert_eq!(get(cache_only, &path).status, 404);
    let negative = SymbolKey {
        file: FileName::new("app.pdb").unwrap(),
        id: SymbolId::new(&id).unwrap(),
    };
    store.record_miss(&negative).unwrap();
    assert_eq!(get(address, &url()).status, 404);
}

#[test]
fn row_http_range() {
    let temp = Temp::new();
    let file = pdb(100_000);
    let len = file.len();
    let address = serving(&temp, &file);
    let ranged = |range: &str| request(address, "GET", &url(), &format!("Range: {range}\r\n"));

    for (range, start, end) in [
        ("bytes=0-0", 0, 0),
        ("bytes=10-70009", 10, 70_009),
        ("bytes=100-", 100, len - 1),
        ("bytes=-5", len - 5, len - 1),
        ("bytes=50-99999999999999999999", 50, len - 1),
    ] {
        let got = ranged(range);
        assert_eq!(got.status, 206, "{range}");
        assert!(
            got.head
                .contains(&format!("Content-Range: bytes {start}-{end}/{len}\r\n")),
            "{range}: {}",
            got.head
        );
        assert!(got.body == file[start..=end], "{range}");
    }

    for range in [
        "bytes=0-1,3-4",
        "items=0-1",
        "bytes=5-1",
        "bytes=abc",
        &format!("bytes={len}-"),
        "bytes=0-1\r\nRange: bytes=2-3",
        "bytes=0-1\r\nIf-Range: \"x\"",
    ] {
        let got = ranged(range);
        assert_eq!(got.status, 200, "{range}");
        assert!(got.body == file, "{range}");
    }
    let head = request(address, "HEAD", &url(), "Range: bytes=0-1\r\n");
    assert_eq!(head.status, 200);
}

#[test]
fn row_http_framing() {
    let temp = Temp::new();
    let mut config = temp.config();
    config.head_timeout = Duration::from_millis(400);
    config.idle_timeout = Duration::from_millis(400);
    config.max_requests = 3;
    std::fs::write(temp.0.join("index/a.pdb"), pdb(0)).unwrap();
    let address = start(config);
    let host = format!("Host: localhost:{}\r\n", address.port());
    let status = |text: String| parse(&exchange(address, text.as_bytes())).status;

    let long = "a".repeat(9000);
    assert_eq!(status(format!("GET /{long} HTTP/1.1\r\n{host}\r\n")), 414);
    let big = format!("X-Pad: {}\r\n", "a".repeat(8000)).repeat(3);
    assert_eq!(status(format!("GET / HTTP/1.1\r\n{host}{big}\r\n")), 431);
    let many = "X-Pad: a\r\n".repeat(70);
    assert_eq!(status(format!("GET / HTTP/1.1\r\n{host}{many}\r\n")), 431);
    assert_eq!(status(format!("GET / HTTP/1.1\n{host}\n")), 400);
    assert_eq!(status(format!("GET / HTTP/2.0\r\n{host}\r\n")), 505);

    // No request content.
    for (framing, expected) in [
        ("Content-Length: 4\r\n\r\nabcd", 413),
        (
            "Transfer-Encoding: chunked\r\n\r\n4\r\nabcd\r\n0\r\n\r\n",
            400,
        ),
    ] {
        let text = format!("GET {} HTTP/1.1\r\n{host}{framing}", url());
        assert_eq!(status(text), expected, "{framing}");
    }

    let method = |m: &str| request(address, m, &url(), "");
    let post = method("POST");
    assert_eq!(post.status, 405);
    assert!(post.head.contains("Allow: GET, HEAD\r\n"));
    assert_eq!(method("BREW").status, 501);

    // A head that never ends is answered 408, an idle connection is closed.
    let started = Instant::now();
    assert_eq!(status("GET / HTTP/1.1\r\n".to_owned()), 408);
    assert_eq!(exchange(address, b""), b"");
    // Well under the five seconds after which httpkit's own rate rule would act.
    assert!(started.elapsed() < Duration::from_secs(4));

    // Pipelined requests are answered in order, up to the cap on one connection.
    let one = format!("HEAD {} HTTP/1.1\r\n{host}\r\n", url());
    let answer = String::from_utf8(exchange(address, one.repeat(5).as_bytes())).unwrap();
    assert_eq!(answer.matches("HTTP/1.1 200 OK").count(), 3, "{answer}");
    assert_eq!(answer.matches("Connection: close").count(), 1);
}

#[test]
fn connections_over_the_cap_are_refused() {
    let temp = Temp::new();
    let mut config = temp.config();
    config.max_connections = 1;
    let address = start(config);
    let held = connect(address);
    assert_eq!(parse(&exchange(address, b"")).status, 503);
    drop(held);
    // The slot comes back once the server has seen the close.
    let deadline = Instant::now() + Duration::from_secs(10);
    while get(address, "/missing").status != 404 {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The HTTP surface's half of `sec.loopback-rebind`; the MCP surface has its own.
#[test]
fn row_sec_loopback_rebind() {
    let temp = Temp::new();
    assert_eq!(
        Config::new("unused").bind,
        "127.0.0.1:8053".parse().unwrap()
    );
    for wide in ["0.0.0.0:0", "[::]:0", "192.0.2.1:0", "[::ffff:127.0.0.1]:0"] {
        let mut config = temp.config();
        config.bind = wide.parse().unwrap();
        assert!(
            matches!(Server::bind(config), Err(BindError::NotLoopback(_))),
            "{wide}"
        );
    }

    let mut config = temp.config();
    config.allowed_origins = vec!["https://ide.example".to_owned()];
    // Ignored without `allow_non_loopback`.
    config.allowed_hosts = vec!["evil.example".to_owned()];
    std::fs::write(temp.0.join("index/a.pdb"), pdb(0)).unwrap();
    let address = start(config);
    let port = address.port();
    let status = |target: &str, fields: &str| {
        let text = format!("GET {target} HTTP/1.1\r\n{fields}Connection: close\r\n\r\n");
        parse(&exchange(address, text.as_bytes())).status
    };
    let own = format!("Host: localhost:{port}\r\n");

    for host in ["127.0.0.1", "localhost", "[::1]"] {
        assert_eq!(status(&url(), &format!("Host: {host}:{port}\r\n")), 200);
    }
    for fields in [
        String::new(),
        format!("Host: evil.example:{port}\r\n"),
        "Host: evil.example\r\n".to_owned(),
        "Host: localhost:1\r\n".to_owned(),
        format!("{own}{own}"),
    ] {
        assert_eq!(status(&url(), &fields), 400, "{fields:?}");
    }
    // The absolute form's authority is the one checked.
    let evil = format!("http://evil.example:{port}{}", url());
    assert_eq!(status(&evil, &own), 400);

    for (origin, expected) in [
        (format!("http://localhost:{port}"), 200),
        ("https://ide.example".to_owned(), 200),
        ("http://evil.example".to_owned(), 403),
        ("null".to_owned(), 403),
    ] {
        let fields = format!("{own}Origin: {origin}\r\n");
        assert_eq!(status(&url(), &fields), expected, "{origin}");
    }
}

#[test]
fn configured_hosts_are_accepted_when_non_loopback_is_allowed() {
    let temp = Temp::new();
    let mut config = temp.config();
    config.allow_non_loopback = true;
    config.allowed_hosts = vec!["symbols.example".to_owned()];
    let address = start(config);
    let answer = exchange(
        address,
        b"GET / HTTP/1.1\r\nHost: symbols.example\r\nConnection: close\r\n\r\n",
    );
    // The configured name is let through: the answer is the liveness probe, not a 400.
    assert_eq!(parse(&answer).status, 200);
}

#[test]
#[ignore = "row `http.redirect-mode` not built: see ROADMAP.md"]
fn row_http_redirect_mode() {
    panic!("row not built: http.redirect-mode; implement it and remove #[ignore]");
}

#[test]
fn row_http_admin_files() {
    let temp = Temp::new();
    let address = serving(&temp, &pdb(16));
    // The probes Ghidra's loader makes before it uses a server: `HEAD /` and `HEAD /pingme.txt`, then a lookup.
    for path in ["/", "/pingme.txt"] {
        for method in ["HEAD", "GET"] {
            let got = request(address, method, path, "");
            assert_eq!(got.status, 200, "{method} {path}");
        }
    }
    // Nothing else of that kind is answered, and a probe is not exempt from the Host check.
    for path in ["/index2.txt", "/000admin", "/pingme.txt/x"] {
        assert_eq!(get(address, path).status, 404, "{path}");
    }
    let port = address.port();
    let bad = format!(
        "GET /pingme.txt HTTP/1.1\r\nHost: evil.example:{port}\r\nConnection: close\r\n\r\n"
    );
    assert_eq!(parse(&exchange(address, bad.as_bytes())).status, 400);
}

/// The "never followed" half of `http.no-ptr`. The row stays open: a pointer is not read or validated either.
#[test]
fn row_http_no_ptr() {
    let temp = Temp::new();
    let target = temp.0.join("target.pdb");
    std::fs::write(&target, pdb(0)).unwrap();
    let entry = temp.cache().join("app.pdb").join(id());
    std::fs::create_dir_all(&entry).unwrap();
    std::fs::write(entry.join("file.ptr"), target.to_string_lossy().as_bytes()).unwrap();
    let id = id();

    let address = start(temp.config());
    for path in [url(), format!("/app.pdb/{id}/file.ptr")] {
        assert_eq!(get(address, &path).status, 404, "{path}");
    }

    // An index finds a PDB by id under any name, but never under a pointer's.
    let indexed = serving(&temp, &pdb(0));
    assert_eq!(get(indexed, &url()).status, 200);
    let pointer = format!("/file.PTR/{id}/file.PTR");
    assert_eq!(get(indexed, &pointer).status, 404);
}

#[test]
fn row_sec_limits_a_slow_client_is_cut_off() {
    let temp = Temp::new();
    let file = pdb(32 << 20);
    std::fs::write(temp.0.join("index").join("app.pdb"), &file).unwrap();
    let mut config = temp.config();
    config.connection_time = Duration::from_secs(1);
    config.min_rate = 1 << 30;
    let server = Server::bind(config).unwrap();
    let address = server.local_addr();
    std::thread::spawn(move || server.serve());

    let mut stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    write!(
        stream,
        "GET {} HTTP/1.1\r\nHost: localhost:{}\r\n\r\n",
        url(),
        address.port()
    )
    .unwrap();
    // Takes a little all the time, so that no single write waits long, and far longer in all than the connection has.
    let mut got = Vec::new();
    let mut piece = vec![0; 256 << 10];
    // The end may arrive as a reset.
    while let Ok(n @ 1..) = stream.read(&mut piece) {
        got.extend_from_slice(&piece[..n]);
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(got.len() < file.len(), "{} of {}", got.len(), file.len());

    // A client that keeps up gets all of it.
    assert!(get(address, &url()).body == file);
}
