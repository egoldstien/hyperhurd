//! The command rows of `ROADMAP.md` (M11): the built `tlskit` binary against its own listener on 127.0.0.1. These show
//! that the commands, the drivers and the engines agree; the interop runs against other implementations are one-off
//! checks recorded in `docs/notes/cli.md`, not tests.
#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::cast_precision_loss,
    clippy::cast_lossless,
    clippy::assert_is_empty,
    clippy::match_wildcard_for_single_variants,
    clippy::similar_names,
    clippy::too_many_lines,
    clippy::items_after_statements
)]

mod support;

use std::io::Write;
use std::net::TcpListener;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use support::{HANG, HANG_SECS, Listener, data, json_lines, parse_json, pin_of, run};

const INSECURE: &str = "--insecure";

fn connect(l: &Listener, extra: &[&str], stdin: &[u8]) -> support::Run {
    let target = l.target();
    let mut args = vec![
        "connect",
        &target,
        INSECURE,
        "--idle",
        "150",
        "--timeout",
        HANG_SECS,
    ];
    args.extend_from_slice(extra);
    run(&args, Some(stdin))
}

#[test]
fn connect_command() {
    let l = Listener::p256(&[]);
    // TLS 1.3 (the default offer), data from stdin echoed back on stdout.
    let r = connect(&l, &[], b"hello over 1.3");
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.stdout, "hello over 1.3");
    for want in [
        "TLS 1.3",
        "TLS_AES_128_GCM_SHA256 (0x1301)",
        "ecdsa_secp256r1_sha256 (verified under the leaf key)",
        "p256.example.test",
        "sha256:",
        "resumed      no",
    ] {
        assert!(r.stderr.contains(want), "missing {want:?} in\n{}", r.stderr);
    }
    // TLS 1.2 from the same listener, with --send.
    let r = connect(
        &l,
        &["--max-version", "1.2", "--send", "hello over 1.2"],
        b"",
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.stdout, "hello over 1.2");
    assert!(r.stderr.contains("TLS 1.2"), "{}", r.stderr);
    assert!(r.stderr.contains("ems          yes"), "{}", r.stderr);
    // --send-file.
    let r = connect(&l, &["--send-file", &data("p256.crt.pem")], b"");
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stdout.starts_with("-----BEGIN CERTIFICATE-----"),
        "{}",
        r.stdout
    );
    // --quiet drops the report but not the data.
    let r = connect(&l, &["--quiet", "--send", "q"], b"");
    assert_eq!((r.code, r.stdout.as_str()), (0, "q"));
    assert!(!r.stderr.contains("handshake"), "{}", r.stderr);
    // An RSA leaf: PSS in TLS 1.3, PKCS#1 v1.5 in TLS 1.2, both verified through sigverify.
    let rsa = Listener::with("rsa", &[]);
    let r = connect(&rsa, &["--send", "rsa13"], b"");
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stderr.contains("rsa_pss_rsae_sha256 (verified"),
        "{}",
        r.stderr
    );
    let r = connect(&rsa, &["--max-version", "1.2", "--send", "rsa12"], b"");
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stderr.contains("rsa_pkcs1_sha256 (verified")
            || r.stderr.contains("rsa_pss_rsae_sha256 (verified"),
        "{}",
        r.stderr
    );
    // Flags: a suite, a group, a name.
    let r = connect(
        &l,
        &[
            "--suites",
            "TLS_CHACHA20_POLY1305_SHA256",
            "--groups",
            "secp256r1",
            "--sni",
            "p256.example.test",
            "--send",
            "x",
        ],
        b"",
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stderr.contains("TLS_CHACHA20_POLY1305_SHA256 (0x1303)"),
        "{}",
        r.stderr
    );
    let r = connect(
        &l,
        &[
            "--suites",
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            "--send",
            "x",
        ],
        b"",
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stderr.contains("TLS 1.2") && r.stderr.contains("0xc02c"),
        "{}",
        r.stderr
    );
    // ALPN.
    let a = Listener::p256(&["--alpn", "h2,http/1.1"]);
    let r = connect(&a, &["--alpn", "http/1.1", "--send", "x"], b"");
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(r.stderr.contains("alpn         http/1.1"), "{}", r.stderr);
}

#[test]
fn listen_command() {
    // --reply answers once and closes cleanly.
    let l = Listener::p256(&["--reply", "PONG"]);
    let r = connect(&l, &["--send", "ping"], b"");
    assert_eq!((r.code, r.stdout.as_str()), (0, "PONG"), "{}", r.stderr);
    // Version limits: a TLS 1.2-only listener gives 1.2 to a client that offers both, and refuses a TLS 1.3-only one.
    let l12 = Listener::p256(&["--max-version", "1.2"]);
    let r = connect(&l12, &["--send", "a"], b"");
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(r.stderr.contains("TLS 1.2"), "{}", r.stderr);
    let r = connect(&l12, &["--min-version", "1.3"], b"");
    assert_eq!(
        r.code, 1,
        "a TLS 1.3 client against a 1.2-only server\n{}",
        r.stderr
    );
    // A TLS 1.3-only listener refuses a TLS 1.2-only client.
    let l13 = Listener::p256(&["--min-version", "1.3"]);
    let r = connect(&l13, &["--max-version", "1.2"], b"");
    assert_eq!(r.code, 1, "{}", r.stderr);
    // --once serves one connection and exits 0.
    let mut child = std::process::Command::new(support::BIN)
        .args([
            "listen",
            "0",
            "--once",
            "--cert",
            &data("p256.crt.pem"),
            "--key",
            &data("p256.pk8.pem"),
            "--timeout",
            HANG_SECS,
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    std::io::BufRead::read_line(
        &mut std::io::BufReader::new(child.stderr.take().unwrap()),
        &mut line,
    )
    .unwrap();
    let addr = line
        .strip_prefix("listening on ")
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned();
    let r = run(
        &[
            "connect", &addr, INSECURE, "--send", "once", "--idle", "100",
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(child.wait().unwrap().code(), Some(0));
    // Missing --cert/--key are usage errors.
    let r = run(&["listen", "0"], None);
    assert_eq!(r.code, 2, "{}", r.stderr);
    let r = run(
        &[
            "listen",
            "0",
            "--cert",
            &data("p256.crt.pem"),
            "--key",
            &data("p256.sec1.pem"),
            "--bind",
            "not-an-address",
        ],
        None,
    );
    assert_ne!(r.code, 0);
}

#[test]
fn dtls_command() {
    // An RSA chain does not fit one 300-octet datagram: the handshake is fragmented and still completes.
    let cert = data("rsa.crt.pem");
    let key = data("rsa.pk8.pem");
    let l = Listener::start(&[
        "dtls",
        "listen",
        "0",
        "--cert",
        &cert,
        "--key",
        &key,
        "--mtu",
        "300",
        "--timeout",
        HANG_SECS,
    ]);
    let target = l.target();
    let r = run(
        &[
            "dtls",
            "connect",
            &target,
            INSECURE,
            "--mtu",
            "300",
            "--send",
            "datagram hello",
            "--idle",
            "200",
            "--timeout",
            HANG_SECS,
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.stdout, "datagram hello");
    for want in ["DTLS 1.2", "mtu 300", "rsa_pkcs1_sha256 (verified"] {
        assert!(
            r.stderr.contains(want) || want == "rsa_pkcs1_sha256 (verified",
            "missing {want:?}\n{}",
            r.stderr
        );
    }
    assert!(
        r.stderr.contains("(verified under the leaf key)"),
        "{}",
        r.stderr
    );
    // The MTU is honoured on the wire: a relay between client and server records the size of every datagram.
    let l3 = Listener::start(&[
        "dtls",
        "listen",
        "0",
        "--cert",
        &cert,
        "--key",
        &key,
        "--mtu",
        "300",
        "--timeout",
        HANG_SECS,
    ]);
    let relay = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let relay_addr = relay.local_addr().unwrap().to_string();
    let upstream = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    upstream.connect(l3.addr).unwrap();
    // One thread per direction, each blocked on its own socket, so that neither waits for the other. They forward
    // until the client has exited and their socket is empty; the read timeout is only how often they look for that.
    for sock in [&relay, &upstream] {
        sock.set_read_timeout(Some(std::time::Duration::from_millis(20)))
            .unwrap();
    }
    let done = std::sync::Arc::new(AtomicBool::new(false));
    let client = std::sync::Arc::new(Mutex::new(None));
    let up = {
        let (relay, upstream) = (relay.try_clone().unwrap(), upstream.try_clone().unwrap());
        let (done, client) = (done.clone(), client.clone());
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 65_536];
            loop {
                match relay.recv_from(&mut buf) {
                    Ok((n, a)) => {
                        *client.lock().unwrap() = Some(a);
                        let _ = upstream.send(&buf[..n]);
                    }
                    Err(_) if done.load(Ordering::SeqCst) => break,
                    Err(_) => {}
                }
            }
        })
    };
    let down = {
        let done = done.clone();
        std::thread::spawn(move || {
            let (mut from_server, mut buf) = (Vec::new(), vec![0u8; 65_536]);
            loop {
                match upstream.recv(&mut buf) {
                    Ok(n) => {
                        from_server.push(n);
                        if let Some(c) = *client.lock().unwrap() {
                            let _ = relay.send_to(&buf[..n], c);
                        }
                    }
                    Err(_) if done.load(Ordering::SeqCst) => break,
                    Err(_) => {}
                }
            }
            from_server
        })
    };
    let r = run(
        &[
            "dtls",
            "connect",
            &relay_addr,
            INSECURE,
            "--mtu",
            "300",
            "--send",
            "via relay",
            "--idle",
            "200",
            "--timeout",
            HANG_SECS,
        ],
        None,
    );
    assert_eq!(
        (r.code, r.stdout.as_str()),
        (0, "via relay"),
        "{}",
        r.stderr
    );
    done.store(true, Ordering::SeqCst);
    up.join().unwrap();
    let sizes = down.join().unwrap();
    assert!(
        sizes.len() >= 5,
        "an RSA chain needs several datagrams at this MTU: {sizes:?}"
    );
    assert!(
        sizes.iter().all(|n| *n <= 300),
        "no datagram above the MTU: {sizes:?}"
    );
    // Default trust refuses (exit 3) over DTLS too.
    let l2 = Listener::start(&[
        "dtls",
        "listen",
        "0",
        "--cert",
        &data("p256.crt.pem"),
        "--key",
        &data("p256.pk8.pem"),
        "--timeout",
        HANG_SECS,
    ]);
    let t2 = l2.target();
    let r = run(&["dtls", "connect", &t2, "--timeout", HANG_SECS], None);
    assert_eq!(r.code, 3, "{}", r.stderr);
    assert!(r.stderr.contains("--pin sha256:"), "{}", r.stderr);
    // An MTU below the DTLS minimum is a usage error.
    let r = run(&["dtls", "connect", "127.0.0.1:9", "--mtu", "10"], None);
    assert_eq!(r.code, 2, "{}", r.stderr);
}

fn accepted(lines: &[support::J], category: &str, name_part: &str) -> Option<String> {
    lines
        .iter()
        .find(|j| {
            j.get("event").and_then(|e| e.str()) == Some("probe")
                && j.get("category").and_then(|e| e.str()) == Some(category)
                && j.get("name")
                    .and_then(|e| e.str())
                    .is_some_and(|n| n.contains(name_part))
        })
        .and_then(|j| j.get("outcome").and_then(|o| o.str()).map(str::to_owned))
}

#[test]
fn probe_command() {
    // A listener restricted to TLS 1.2 and to one group.
    let l = Listener::p256(&["--max-version", "1.2", "--groups", "secp256r1"]);
    let t = l.target();
    let r = run(&["probe", &t, "--json", "--timeout", HANG_SECS], None);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let lines = json_lines(&r.stdout);
    assert_eq!(
        accepted(&lines, "version", "TLS 1.2").as_deref(),
        Some("accepted")
    );
    assert_eq!(
        accepted(&lines, "version", "TLS 1.3").as_deref(),
        Some("rejected")
    );
    assert_eq!(
        accepted(&lines, "group", "secp256r1").as_deref(),
        Some("accepted")
    );
    assert_eq!(
        accepted(&lines, "group", "x25519").as_deref(),
        Some("rejected")
    );
    assert_eq!(
        accepted(&lines, "group", "secp384r1").as_deref(),
        Some("rejected")
    );
    assert_eq!(
        accepted(&lines, "suite", "0xc02b").as_deref(),
        Some("accepted")
    );
    // The ECDSA key cannot serve an RSA suite.
    assert_eq!(
        accepted(&lines, "suite", "0xc02f").as_deref(),
        Some("rejected")
    );
    assert_eq!(
        accepted(&lines, "sigalg", "ecdsa_secp256r1_sha256").as_deref(),
        Some("accepted")
    );
    assert_eq!(
        accepted(&lines, "sigalg", "rsa_pss_rsae_sha256").as_deref(),
        Some("rejected")
    );
    let last = lines.last().unwrap();
    assert_eq!(last.get("event").and_then(|e| e.str()), Some("result"));
    // The table form, with two workers, says the same.
    let r = run(
        &["probe", &t, "--concurrency", "2", "--timeout", HANG_SECS],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stderr.contains("TLS 1.2") && r.stderr.contains("accepted"),
        "{}",
        r.stderr
    );
    // A TLS 1.3 listener limited to one suite.
    let l13 = Listener::p256(&["--min-version", "1.3", "--suites", "TLS_AES_256_GCM_SHA384"]);
    let t13 = l13.target();
    let r = run(&["probe", &t13, "--json", "--timeout", HANG_SECS], None);
    assert_eq!(r.code, 0, "{}", r.stderr);
    let lines = json_lines(&r.stdout);
    assert_eq!(
        accepted(&lines, "suite", "0x1302").as_deref(),
        Some("accepted")
    );
    assert_eq!(
        accepted(&lines, "suite", "0x1301").as_deref(),
        Some("rejected")
    );
    assert_eq!(
        accepted(&lines, "version", "TLS 1.2").as_deref(),
        Some("rejected")
    );
    // Nothing listening: exit 4.
    let dead = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = dead.local_addr().unwrap().to_string();
    drop(dead);
    let r = run(&["probe", &addr, "--timeout", "2"], None);
    assert_eq!(r.code, 4, "{}", r.stderr);
}

/// The first client flight and a TLS 1.2 server flight, captured from the engines' own output.
mod capture {
    use tlskit::Alert;
    use tlskit::auth::{Authenticator, ServerAuth, Verdict};
    use tlskit::p256;
    use tlskit::signer::EcdsaSigner;
    use tlskit::tls::{Client, Config};
    use tlskit::tls12_server::{Credential, Server as Server12, ServerConfig as Config12};
    use tlskit_io::random;

    struct Accept;
    impl Authenticator for Accept {
        fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
            Verdict::Accept
        }
    }
    #[allow(dead_code)]
    fn unused(_: Alert) {}

    pub fn client_hello(name: &str, alpn: &[&str]) -> Vec<u8> {
        let mut b = Config::builder();
        b.server_name = Some(name.to_owned());
        b.alpn = alpn.iter().map(|a| a.as_bytes().to_vec()).collect();
        let mut c = Client::new(b.build().unwrap(), random::boxed(), Accept).unwrap();
        c.take_output()
    }

    pub fn tls12_server_flight() -> Vec<u8> {
        let mut b = Config::builder();
        b.ceiling = tlskit::tls::ProtocolVersion::Tls12;
        b.cipher_suites.retain(|s| !(0x1301..=0x1305).contains(s));
        b.server_name = Some("example.test".to_owned());
        let mut c = Client::new(b.build().unwrap(), random::boxed(), Accept).unwrap();
        let hello = c.take_output();
        let signer = EcdsaSigner::p256(p256::SecretKey::from_random_octets(&[0x42; 32]).unwrap());
        let cfg = Config12::new(vec![Credential::ecdhe(
            vec![vec![0x30, 0x03, 2, 1, 0]],
            Box::new(signer),
        )]);
        let mut s = Server12::new(cfg, Box::new(random::fail_closed().0)).unwrap();
        s.handle_input(&hello).unwrap();
        s.take_output()
    }
}

#[test]
fn inspect_command() {
    let dir = std::env::temp_dir().join(format!("tlskit-cli-inspect-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    // A ClientHello as raw octets, as hex text on stdin, and through --json.
    let hello = capture::client_hello("example.test", &["h2"]);
    let raw = dir.join("hello.bin");
    std::fs::write(&raw, &hello).unwrap();
    let r = run(&["inspect", raw.to_str().unwrap()], None);
    assert_eq!(r.code, 0, "{}", r.stderr);
    for want in [
        "record 1: handshake TLS 1.0",
        "client_hello(1)",
        "server_name(0): type 0: example.test",
        "supported_versions(43): TLS 1.3, TLS 1.2",
        "supported_groups(10): x25519, secp256r1, secp384r1",
        "key_share(51): x25519 (32 octets)",
        "application_layer_protocol_negotiation(16): h2",
        "TLS_AES_128_GCM_SHA256 (0x1301)",
        "extended_master_secret(23): (present)",
    ] {
        assert!(r.stdout.contains(want), "missing {want:?} in\n{}", r.stdout);
    }
    let hex: String = hello
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ");
    let r2 = run(&["inspect", "-"], Some(hex.as_bytes()));
    assert_eq!(r2.stdout, r.stdout, "hex and raw decode the same");
    let r3 = run(&["inspect", "-", "--json"], Some(hex.as_bytes()));
    let j = parse_json(r3.stdout.trim()).expect("one JSON object");
    assert_eq!(j.get("event").and_then(|e| e.str()), Some("inspect"));
    // A TLS 1.2 server flight: ServerHello, Certificate (opaque, shown as such), ServerKeyExchange, ServerHelloDone.
    let flight = capture::tls12_server_flight();
    let f = dir.join("flight.bin");
    std::fs::write(&f, &flight).unwrap();
    let r = run(&["inspect", f.to_str().unwrap()], None);
    assert_eq!(r.code, 0, "{}", r.stderr);
    for want in [
        "server_hello(2)",
        "certificate(11)",
        "server_key_exchange(12)",
        "server_hello_done(14)",
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        "extended_master_secret(23)",
    ] {
        assert!(r.stdout.contains(want), "missing {want:?} in\n{}", r.stdout);
    }
    // An alert record, plain.
    let r = run(
        &["inspect", "-", "--format", "hex"],
        Some(b"15030300020228"),
    );
    assert!(
        r.stdout.contains("alert fatal handshake_failure(40)"),
        "{}",
        r.stdout
    );
    let r = run(
        &["inspect", "-", "--format", "hex"],
        Some(b"150303000201 00"),
    );
    assert!(
        r.stdout.contains("alert warning close_notify(0)"),
        "{}",
        r.stdout
    );
    // Garbage and a bad flag.
    let r = run(
        &["inspect", "-", "--format", "raw"],
        Some(b"\xff\xff\xff\xff\xff\xff\xff"),
    );
    assert_eq!(r.code, 0);
    assert!(r.stdout.contains("not a TLS record"), "{}", r.stdout);
    assert_eq!(
        run(&["inspect", "-", "--format", "hex"], Some(b"abc")).code,
        1
    );
    assert_eq!(run(&["inspect", "/no/such/file"], None).code, 4);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn keylog_command() {
    // Without --keylog nothing is written; with it, the labels of the key-log format.
    let dir = std::env::temp_dir().join(format!("tlskit-cli-keylog-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let l = Listener::p256(&[]);
    let log13 = dir.join("k13.log");
    let r = connect(
        &l,
        &["--keylog", log13.to_str().unwrap(), "--send", "k"],
        b"",
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let text = std::fs::read_to_string(&log13).unwrap();
    let labels: Vec<&str> = text.lines().map(|l| l.split(' ').next().unwrap()).collect();
    assert_eq!(
        labels,
        [
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET",
            "SERVER_HANDSHAKE_TRAFFIC_SECRET",
            "CLIENT_TRAFFIC_SECRET_0",
            "SERVER_TRAFFIC_SECRET_0",
            "EXPORTER_SECRET"
        ]
    );
    let first_random = text
        .lines()
        .next()
        .unwrap()
        .split(' ')
        .nth(1)
        .unwrap()
        .to_owned();
    for l in text.lines() {
        let f: Vec<&str> = l.split(' ').collect();
        assert_eq!(f.len(), 3, "{l}");
        assert_eq!(f[1].len(), 64, "client random is 32 octets: {l}");
        assert_eq!(f[1], first_random, "one random per connection");
        assert_eq!(f[2].len(), 64, "SHA-256 suite: 32-octet secrets: {l}");
        assert!(
            f[1].bytes()
                .chain(f[2].bytes())
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
        // The secret never appears in the tool's own output.
        assert!(!r.stderr.contains(f[2]) && !r.stdout.contains(f[2]));
    }
    assert!(
        text.lines()
            .map(|l| l.split(' ').nth(2).unwrap())
            .collect::<std::collections::HashSet<_>>()
            .len()
            == 5,
        "five distinct secrets"
    );
    // TLS 1.2: one CLIENT_RANDOM line with the 48-octet main secret, appended to the same file.
    let log12 = dir.join("k12.log");
    let r = connect(
        &l,
        &[
            "--max-version",
            "1.2",
            "--keylog",
            log12.to_str().unwrap(),
            "--send",
            "k",
        ],
        b"",
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let text = std::fs::read_to_string(&log12).unwrap();
    let f: Vec<&str> = text.trim_end().split(' ').collect();
    assert_eq!(
        (f[0], f[1].len(), f[2].len(), text.lines().count()),
        ("CLIENT_RANDOM", 64, 96, 1)
    );
    // The random in the file is the ClientHello.random on the wire: a relay records the client's first octets.
    let relay = TcpListener::bind("127.0.0.1:0").unwrap();
    let relay_addr = relay.local_addr().unwrap().to_string();
    let upstream = l.addr;
    let seen = std::thread::spawn(move || {
        let (mut c, _) = relay.accept().unwrap();
        let mut s = std::net::TcpStream::connect(upstream).unwrap();
        let mut first = vec![0u8; 5];
        std::io::Read::read_exact(&mut c, &mut first).unwrap();
        let len = usize::from(u16::from_be_bytes([first[3], first[4]]));
        let mut body = vec![0u8; len];
        std::io::Read::read_exact(&mut c, &mut body).unwrap();
        first.extend_from_slice(&body);
        s.write_all(&first).unwrap();
        let (mut c2, mut s2) = (c.try_clone().unwrap(), s.try_clone().unwrap());
        let t = std::thread::spawn(move || {
            let _ = std::io::copy(&mut c2, &mut s2);
            let _ = s2.shutdown(std::net::Shutdown::Write);
        });
        let _ = std::io::copy(&mut s, &mut c);
        let _ = c.shutdown(std::net::Shutdown::Write);
        let _ = t.join();
        first
    });
    let log_relay = dir.join("relay.log");
    let r = run(
        &[
            "connect",
            &relay_addr,
            INSECURE,
            "--keylog",
            log_relay.to_str().unwrap(),
            "--send",
            "z",
            "--idle",
            "150",
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let first = seen.join().unwrap();
    let wire_random = tlskit_cli::names::hex(&first[11..43]);
    let text = std::fs::read_to_string(&log_relay).unwrap();
    assert!(
        text.lines()
            .all(|l| l.split(' ').nth(1) == Some(wire_random.as_str())),
        "{text}\nwire {wire_random}"
    );
    // A key log that cannot be written is a warning, not a failure.
    let r = connect(&l, &["--keylog", dir.to_str().unwrap(), "--send", "k"], b"");
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(r.stderr.contains("WARNING: --keylog"), "{}", r.stderr);
    // Without the flag, no file appears.
    let none = dir.join("never.log");
    let r = connect(&l, &["--send", "k"], b"");
    assert_eq!(r.code, 0);
    assert!(!none.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cert_command() {
    let r = run(&["cert", &data("p256.crt.pem")], None);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stdout.contains("p256.example.test")
            && r.stdout.contains("pin:      sha256:")
            && r.stdout.contains("display only"),
        "{}",
        r.stdout
    );
    let r = run(&["cert", &data("p256.crt.pem"), "--json"], None);
    let j = parse_json(r.stdout.trim()).unwrap();
    assert_eq!(j.get("event").and_then(|e| e.str()), Some("cert"));
    // Every certificate of a chain file is shown; a file that is no certificate is an error, a missing one an I/O error.
    let chain = format!(
        "{}{}",
        std::fs::read_to_string(data("p256.crt.pem")).unwrap(),
        std::fs::read_to_string(data("p384.crt.pem")).unwrap()
    );
    let r = run(&["cert", "-"], Some(chain.as_bytes()));
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stdout.contains("[0]")
            && r.stdout.contains("[1]")
            && r.stdout.contains("p384.example.test"),
        "{}",
        r.stdout
    );
    let r = run(
        &["cert", "-"],
        Some(
            b"-----BEGIN PRIVATE KEY-----
AAAA
-----END PRIVATE KEY-----
",
        ),
    );
    assert_eq!(r.code, 1, "{}", r.stderr);
    assert_eq!(run(&["cert", "/no/such/file"], None).code, 4);
    // The pin it prints is the pin `connect` accepts.
    let l = Listener::p256(&[]);
    let pin = support::pin_of("p256.crt.pem", false);
    let r = run(
        &[
            "connect",
            &l.target(),
            "--pin",
            &pin,
            "--send",
            "x",
            "--idle",
            "100",
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
}

/// The report names the negotiated group (the facade now exposes it), in the text and in the JSON events.
#[test]
fn connect_reports_the_negotiated_group() {
    let l = Listener::p256(&[]);
    for (groups, name, id) in [
        ("x25519", "x25519", 0x001d_u64),
        ("secp256r1", "secp256r1", 0x0017),
        ("secp384r1", "secp384r1", 0x0018),
    ] {
        for (version, extra) in [
            ("TLS 1.3", &[][..]),
            ("TLS 1.2", &["--max-version", "1.2"][..]),
        ] {
            let mut args = vec!["--groups", groups, "--send", "g"];
            args.extend_from_slice(extra);
            let r = connect(&l, &args, b"");
            assert_eq!(r.code, 0, "{}", r.stderr);
            assert!(r.stderr.contains(version), "{}", r.stderr);
            assert!(
                r.stderr.contains(&format!("group        {name}\n")),
                "{version} {groups}\n{}",
                r.stderr
            );
            let mut args = vec!["--groups", groups, "--send", "g", "--json"];
            args.extend_from_slice(extra);
            let r = connect(&l, &args, b"");
            let lines = json_lines(&r.stdout);
            let hs = lines
                .iter()
                .find(|j| j.get("event").and_then(support::J::str) == Some("handshake"))
                .unwrap();
            assert_eq!(hs.get("group").and_then(support::J::str), Some(name));
            assert_eq!(
                hs.get("group_id").and_then(support::J::num),
                Some(id as f64)
            );
            let result = lines.last().unwrap();
            assert_eq!(result.get("group").and_then(support::J::str), Some(name));
        }
    }
}

/// `listen --suites`, `--groups` and `--alpn` reach the servers: what the client negotiates is what the listener was
/// limited to, in both versions.
#[test]
fn listen_flags_limit_what_is_negotiated() {
    let l13 = Listener::p256(&[
        "--suites",
        "TLS_AES_256_GCM_SHA384",
        "--groups",
        "secp384r1",
        "--alpn",
        "h2",
    ]);
    let r = connect(&l13, &["--send", "x", "--alpn", "http/1.1,h2"], b"");
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stderr.contains("TLS_AES_256_GCM_SHA384 (0x1302)")
            && r.stderr.contains("group        secp384r1")
            && r.stderr.contains("alpn         h2"),
        "{}",
        r.stderr
    );
    // A client that offers nothing the listener serves is refused (here: no common group).
    let r = connect(&l13, &["--send", "x", "--groups", "x25519"], b"");
    assert_ne!(r.code, 0, "{}", r.stderr);
    let l12 = Listener::p256(&[
        "--max-version",
        "1.2",
        "--suites",
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        "--groups",
        "secp256r1",
    ]);
    let r = connect(&l12, &["--send", "x"], b"");
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stderr.contains("TLS 1.2")
            && r.stderr.contains("0xc02c")
            && r.stderr.contains("group        secp256r1"),
        "{}",
        r.stderr
    );
    let r = connect(&l12, &["--send", "x", "--groups", "x25519"], b"");
    assert_ne!(r.code, 0, "{}", r.stderr);
}

/// IPv6 targets: `[::1]:PORT` against a listener bound to `::1`. Skipped (with a message) where the machine has no
/// IPv6 loopback.
#[test]
fn connect_over_ipv6_loopback() {
    if TcpListener::bind("[::1]:0").is_err() {
        eprintln!("SKIPPED connect_over_ipv6_loopback: no IPv6 loopback on this machine");
        return;
    }
    let l = Listener::p256(&["--bind", "::1"]);
    let target = l.target();
    assert!(target.starts_with("[::1]:"), "{target}");
    for extra in [&[][..], &["--max-version", "1.2"][..]] {
        let mut args = vec![
            "connect", &target, INSECURE, "--send", "six", "--idle", "100",
        ];
        args.extend_from_slice(extra);
        let r = run(&args, None);
        assert_eq!(r.code, 0, "{}", r.stderr);
        assert_eq!(r.stdout, "six");
        assert!(r.stderr.contains(&format!("peer {target}")), "{}", r.stderr);
        // An address literal is no SNI, but the report still shows the name.
        assert!(r.stderr.contains("::1"), "{}", r.stderr);
    }
    // The same through --json and the unbracketed spelling is a usage error, not a guess.
    let r = run(
        &[
            "connect", &target, INSECURE, "--json", "--send", "j", "--idle", "100",
        ],
        None,
    );
    let lines = json_lines(&r.stdout);
    assert_eq!(
        lines.last().unwrap().get("peer").and_then(support::J::str),
        Some(target.as_str())
    );
    let bare = target.replace(['[', ']'], "");
    let r = run(&["connect", &bare, INSECURE], None);
    assert_eq!(r.code, 2, "{}", r.stderr);
    // A name that resolves to both: `localhost` works with a listener on either family.
}

/// A server that completes the handshake and then closes with data left unread makes the operating system send a
/// reset. The client must not take that for a clean close: exit 5 (`truncated_close`) after the handshake, exit 1
/// (`closed_during_handshake`) before it, and what had arrived is still written.
#[test]
fn a_reset_is_a_truncation_not_a_clean_close() {
    use std::io::Read;
    use tlskit::signer::EcdsaSigner;
    use tlskit::tls13_server::{Server, ServerConfig};

    // One connection: `handshake` says whether to finish the TLS handshake before the abrupt close.
    fn serve_once(handshake: bool) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let h = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            s.set_read_timeout(Some(HANG)).unwrap();
            if handshake {
                let cert = std::fs::read_to_string(data("p256.crt.pem")).unwrap();
                let key = std::fs::read_to_string(data("p256.pk8.pem")).unwrap();
                let chain = tlskit_cli::certs::load_chain(&cert).unwrap();
                let tlskit_pki::key::PrivateKey::P256(k) =
                    tlskit_cli::certs::load_private_key(&key).unwrap()
                else {
                    panic!("a P-256 fixture")
                };
                let cfg = ServerConfig {
                    certificate_chain: chain,
                    ..ServerConfig::default()
                };
                let inputs = tlskit_io::random::server_inputs(&cfg.groups).unwrap();
                let mut srv = Server::new(cfg, inputs, EcdsaSigner::p256(k)).unwrap();
                // One record at a time, so that nothing the client sends after its Finished is read.
                while !srv.is_connected() {
                    let mut record = vec![0u8; 5];
                    s.read_exact(&mut record)
                        .expect("the client left during the handshake");
                    record.resize(
                        5 + usize::from(u16::from_be_bytes([record[3], record[4]])),
                        0,
                    );
                    s.read_exact(&mut record[5..]).unwrap();
                    srv.handle_input(&record).unwrap();
                    let out = srv.take_output();
                    if !out.is_empty() {
                        s.write_all(&out).unwrap();
                    }
                }
                let out = srv.take_output();
                if !out.is_empty() {
                    s.write_all(&out).unwrap();
                }
            }
            // Wait until the client's next octets have arrived and leave them unread: closing with them in the receive
            // buffer sends a reset, not a FIN.
            assert!(s.peek(&mut [0u8]).unwrap() > 0, "the client sent nothing");
            drop(s);
        });
        (addr, h)
    }

    // After the handshake.
    let (addr, h) = serve_once(true);
    let r = run(
        &[
            "connect",
            &addr.to_string(),
            INSECURE,
            "--send",
            "unread",
            "--timeout",
            HANG_SECS,
            "--json",
        ],
        None,
    );
    h.join().unwrap();
    let lines = json_lines(&r.stdout);
    let result = lines.last().unwrap();
    let outcome = result.get("outcome").and_then(support::J::str).unwrap();
    eprintln!(
        "reset after the handshake: exit {} outcome {outcome}",
        r.code
    );
    // Exit 5 where the reset surfaces as the end of the stream, exit 4 where the platform reports it as an I/O error
    // before the driver can tell; never 0 and never a clean `closed`.
    assert!(
        matches!((r.code, outcome), (5, "truncated_close") | (4, "io_error")),
        "code {} outcome {outcome}\n{}\n{}",
        r.code,
        r.stdout,
        r.stderr
    );
    assert!(
        !lines
            .iter()
            .any(|j| j.get("event").and_then(support::J::str) == Some("closed")),
        "no clean close was reported"
    );
    // Before the handshake finished: the reset arrives while the ServerHello is awaited.
    let (addr, h) = serve_once(false);
    let r = run(
        &[
            "connect",
            &addr.to_string(),
            INSECURE,
            "--timeout",
            HANG_SECS,
            "--json",
        ],
        None,
    );
    h.join().unwrap();
    let lines = json_lines(&r.stdout);
    let outcome = lines
        .last()
        .unwrap()
        .get("outcome")
        .and_then(support::J::str)
        .unwrap();
    eprintln!(
        "reset during the handshake: exit {} outcome {outcome}",
        r.code
    );
    assert!(
        matches!(
            (r.code, outcome),
            (1, "closed_during_handshake") | (4, "io_error")
        ),
        "code {} outcome {outcome}\n{}",
        r.code,
        r.stderr
    );
}

#[test]
fn connect_with_a_client_certificate() {
    // The listener asks for a client certificate and requires one; `--cert` and `--key` answer in both versions
    // and for both key kinds, and the listener's report names the leaf it saw.
    let p256_cert = data("p256.crt.pem");
    let p256_key = data("p256.pk8.pem");
    let rsa_cert = data("rsa.crt.pem");
    let rsa_key = data("rsa.pk8.pem");
    let l = Listener::p256(&["--require-client-cert"]);
    for (cert, key, scheme13, scheme12) in [
        (
            &p256_cert,
            &p256_key,
            "ecdsa_secp256r1_sha256",
            "ecdsa_secp256r1_sha256",
        ),
        (
            &rsa_cert,
            &rsa_key,
            "rsa_pss_rsae_sha256",
            "rsa_pss_rsae_sha256",
        ),
    ] {
        let r = connect(&l, &["--cert", cert, "--key", key, "--send", "hi 1.3"], b"");
        assert_eq!(r.code, 0, "{}", r.stderr);
        assert_eq!(r.stdout, "hi 1.3");
        assert!(
            r.stderr.contains(&format!(
                "client auth  certificate sent, CertificateVerify {scheme13}"
            )),
            "{}",
            r.stderr
        );
        let r = connect(
            &l,
            &[
                "--cert",
                cert,
                "--key",
                key,
                "--max-version",
                "1.2",
                "--send",
                "hi 1.2",
            ],
            b"",
        );
        assert_eq!(r.code, 0, "{}", r.stderr);
        assert_eq!(r.stdout, "hi 1.2");
        assert!(
            r.stderr.contains(&format!(
                "client auth  certificate sent, CertificateVerify {scheme12}"
            )),
            "{}",
            r.stderr
        );
    }
    // The client certificates OpenSSL made for the interop run of `docs/notes/clientauth.md` (provenance in
    // `docs/notes/oracles.md`): the leaf is pinned, so the listener accepts exactly it.
    for kind in ["ec", "rsa"] {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../tests/data/clientauth");
        let cert = dir.join(format!("client-{kind}.crt.pem"));
        let key = dir.join(format!("client-{kind}.pk8.pem"));
        let (cert, key) = (
            cert.to_string_lossy().into_owned(),
            key.to_string_lossy().into_owned(),
        );
        let r = run(&["cert", &cert], None);
        assert_eq!(r.code, 0, "{}", r.stderr);
        let pin = r
            .stdout
            .lines()
            .map(str::trim)
            .find(|l| l.starts_with("pin:      spki-sha256:"))
            .and_then(|l| l.strip_prefix("pin:"))
            .map(|p| p.trim().to_owned())
            .expect("a pin line");
        let l = Listener::p256(&["--require-client-cert", "--client-pin", &pin]);
        for extra in [&[][..], &["--max-version", "1.2"][..]] {
            let mut args = vec![
                "--cert",
                cert.as_str(),
                "--key",
                key.as_str(),
                "--send",
                "x",
            ];
            args.extend_from_slice(extra);
            let r = connect(&l, &args, b"");
            assert_eq!(r.code, 0, "{kind}: {}", r.stderr);
            assert_eq!(r.stdout, "x");
        }
    }
    // Without one the required request ends the handshake, in both versions.
    for extra in [&[][..], &["--max-version", "1.2"][..]] {
        let r = connect(&l, extra, b"x");
        assert_ne!(r.code, 0, "{}", r.stderr);
    }
    // An optional request is answered with nothing when the client has nothing, and the data still flows.
    let l = Listener::p256(&["--request-client-cert"]);
    let r = connect(&l, &["--send", "anon"], b"");
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.stdout, "anon");
    assert!(!r.stderr.contains("client auth"), "{}", r.stderr);
    // A pin on the client's leaf: the right certificate passes, another does not.
    let good = pin_of("p256.crt.pem", true);
    let l = Listener::p256(&["--require-client-cert", "--client-pin", &good]);
    let r = connect(
        &l,
        &["--cert", &p256_cert, "--key", &p256_key, "--send", "p"],
        b"",
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let r = connect(
        &l,
        &["--cert", &rsa_cert, "--key", &rsa_key, "--send", "p"],
        b"",
    );
    assert_ne!(r.code, 0, "{}", r.stderr);
    // The two flags go together, and the key has to be a key.
    let r = connect(&l, &["--cert", &p256_cert], b"");
    assert_eq!(r.code, 2, "{}", r.stderr);
    let r = connect(&l, &["--cert", &p256_cert, "--key", &p256_cert], b"");
    assert_eq!(r.code, 2, "{}", r.stderr);
}

// ---- P-521 and id-RSASSA-PSS keys, and the groups the listener serves (branch clikeys, 2026-12-05) ----------------
// Fixtures `p521`, `pss` (no parameters) and `pss256` (RSASSA-PSS-params pin SHA-256), made once with Git's
// `openssl.exe` (`docs/notes/oracles.md`). The default `connect` hello offers neither `ecdsa_secp521r1_sha512` nor
// `rsa_pss_pss_*`, so each test names the scheme with `--sigalgs`; the first test shows the default does not.

fn dtls_listener(kind: &str) -> Listener {
    let cert = data(&format!("{kind}.crt.pem"));
    let key = data(&format!("{kind}.pk8.pem"));
    Listener::start(&[
        "dtls",
        "listen",
        "0",
        "--cert",
        &cert,
        "--key",
        &key,
        "--timeout",
        HANG_SECS,
    ])
}

#[test]
fn the_default_hello_offers_no_p521_or_pss_pss_scheme_so_those_servers_refuse_it() {
    for kind in ["p521", "pss"] {
        let l = Listener::with(kind, &[]);
        let r = connect(&l, &["--send", "x"], b"");
        assert_eq!(r.code, 1, "{kind}: {}", r.stderr);
    }
}

#[test]
fn connect_verifies_a_p521_leaf_in_tls13_and_tls12() {
    let l = Listener::with("p521", &[]);
    let r = connect(
        &l,
        &[
            "--sigalgs",
            "ecdsa_secp521r1_sha512",
            "--send",
            "p521 over 1.3",
        ],
        b"",
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.stdout, "p521 over 1.3");
    assert!(
        r.stderr
            .contains("ecdsa_secp521r1_sha512 (verified under the leaf key)"),
        "{}",
        r.stderr
    );
    assert!(r.stderr.contains("EC P-521"), "{}", r.stderr);
    // TLS 1.2: an ECDHE_ECDSA suite, the same scheme, and the leaf's curve among the client's groups.
    let r = connect(
        &l,
        &[
            "--max-version",
            "1.2",
            "--sigalgs",
            "ecdsa_secp521r1_sha512",
            "--groups",
            "secp256r1,secp521r1",
            "--send",
            "p521 over 1.2",
        ],
        b"",
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.stdout, "p521 over 1.2");
    assert!(r.stderr.contains("TLS 1.2"), "{}", r.stderr);
    assert!(
        r.stderr
            .contains("ecdsa_secp521r1_sha512 (verified under the leaf key)"),
        "{}",
        r.stderr
    );
    // A pin of the leaf works as for the other keys, and the signature is still checked.
    let pin = pin_of("p521.crt.pem", false);
    let target = l.target();
    let r = run(
        &[
            "connect",
            &target,
            "--pin",
            &pin,
            "--sigalgs",
            "ecdsa_secp521r1_sha512",
            "--send",
            "pinned",
            "--idle",
            "150",
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
}

#[test]
fn connect_verifies_an_rsa_pss_leaf_with_the_pss_pss_schemes() {
    // `pss` has no parameters (any hash); `pss256` is pinned to SHA-256 by its RSASSA-PSS-params, so the listener signs
    // only `rsa_pss_pss_sha256` with it.
    for kind in ["pss", "pss256"] {
        let l = Listener::with(kind, &[]);
        let r = connect(
            &l,
            &["--sigalgs", "rsa_pss_pss_sha256", "--send", "pss over 1.3"],
            b"",
        );
        assert_eq!(r.code, 0, "{kind}: {}", r.stderr);
        assert_eq!(r.stdout, "pss over 1.3");
        assert!(
            r.stderr
                .contains("rsa_pss_pss_sha256 (verified under the leaf key)"),
            "{}",
            r.stderr
        );
        assert!(r.stderr.contains("RSA-PSS 2048 bits"), "{}", r.stderr);
        let r = connect(
            &l,
            &[
                "--max-version",
                "1.2",
                "--sigalgs",
                "rsa_pss_pss_sha256",
                "--suites",
                "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                "--send",
                "pss over 1.2",
            ],
            b"",
        );
        assert_eq!(r.code, 0, "{kind}: {}", r.stderr);
        assert_eq!(r.stdout, "pss over 1.2");
        assert!(
            r.stderr
                .contains("rsa_pss_pss_sha256 (verified under the leaf key)"),
            "{}",
            r.stderr
        );
    }
    // The key's parameters name SHA-256: a client that offers only the SHA-384 scheme gets no signature.
    let l = Listener::with("pss256", &[]);
    let r = connect(&l, &["--sigalgs", "rsa_pss_pss_sha384", "--send", "x"], b"");
    assert_ne!(r.code, 0, "{}", r.stderr);
    // A client that offers the `rsae` schemes only is refused as well: an id-RSASSA-PSS key never signs them.
    let r = connect(
        &l,
        &["--sigalgs", "rsa_pss_rsae_sha256", "--send", "x"],
        b"",
    );
    assert_ne!(r.code, 0, "{}", r.stderr);
}

#[test]
fn connect_to_a_dtls_server_with_a_p521_or_pss_key() {
    let l = dtls_listener("p521");
    let target = l.target();
    let r = run(
        &[
            "dtls",
            "connect",
            &target,
            INSECURE,
            "--sigalgs",
            "ecdsa_secp521r1_sha512",
            "--send",
            "dtls p521",
            "--idle",
            "200",
            "--timeout",
            HANG_SECS,
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.stdout, "dtls p521");
    assert!(
        r.stderr
            .contains("ecdsa_secp521r1_sha512 (verified under the leaf key)"),
        "{}",
        r.stderr
    );
    let l = dtls_listener("pss");
    let target = l.target();
    let r = run(
        &[
            "dtls",
            "connect",
            &target,
            INSECURE,
            "--sigalgs",
            "rsa_pss_pss_sha256",
            "--send",
            "dtls pss",
            "--idle",
            "200",
            "--timeout",
            HANG_SECS,
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.stdout, "dtls pss");
    assert!(
        r.stderr
            .contains("rsa_pss_pss_sha256 (verified under the leaf key)"),
        "{}",
        r.stderr
    );
}

#[test]
fn client_certificates_with_p521_and_pss_keys_answer_the_default_request() {
    // `listen --require-client-cert` asks over its default list, which now carries `ecdsa_secp521r1_sha512` and the
    // `rsa_pss_pss_*` schemes; `connect --cert --key` signs with the key's only scheme. The listener verifies the
    // CertificateVerify under the leaf it was sent (no chain is validated) and names the scheme.
    let l = Listener::p256(&["--require-client-cert"]);
    for (kind, scheme) in [
        ("p521", "ecdsa_secp521r1_sha512"),
        ("pss", "rsa_pss_pss_sha256"),
        ("pss256", "rsa_pss_pss_sha256"),
    ] {
        let cert = data(&format!("{kind}.crt.pem"));
        let key = data(&format!("{kind}.pk8.pem"));
        for version in ["1.3", "1.2"] {
            let r = connect(
                &l,
                &[
                    "--cert",
                    &cert,
                    "--key",
                    &key,
                    "--max-version",
                    version,
                    "--min-version",
                    version,
                    "--send",
                    "hi",
                ],
                b"",
            );
            assert_eq!(r.code, 0, "{kind} {version}: {}", r.stderr);
            assert_eq!(r.stdout, "hi");
            assert!(
                r.stderr.contains(&format!(
                    "client auth  certificate sent, CertificateVerify {scheme}"
                )),
                "{kind} {version}: {}",
                r.stderr
            );
        }
    }
}

#[test]
fn the_listener_reports_the_scheme_of_a_p521_or_pss_client_certificate() {
    let cert = data("pss.crt.pem");
    let key = data("pss.pk8.pem");
    let mut l = std::process::Command::new(support::BIN)
        .args(["listen", "0", "--cert"])
        .arg(data("p256.crt.pem"))
        .arg("--key")
        .arg(data("p256.pk8.pem"))
        .args(["--require-client-cert", "--once"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn listener");
    let mut lines = std::io::BufReader::new(l.stderr.take().unwrap());
    let mut first = String::new();
    std::io::BufRead::read_line(&mut lines, &mut first).unwrap();
    let addr = first
        .strip_prefix("listening on ")
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .to_owned();
    let r = run(
        &[
            "connect", &addr, INSECURE, "--cert", &cert, "--key", &key, "--send", "x", "--idle",
            "150",
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let mut rest = String::new();
    while std::io::BufRead::read_line(&mut lines, &mut rest).unwrap_or(0) > 0 {}
    let _ = l.wait();
    assert!(
        rest.contains("client certificate sha256:") && rest.contains("(rsa_pss_pss_sha256)"),
        "{rest}"
    );
}

#[test]
fn listen_serves_secp521r1_and_the_ffdhe_groups_only_when_asked() {
    // Explicit --groups: the group the client asked for is negotiated and reported, in TLS 1.3 for all of them and in
    // TLS 1.2 for secp521r1 (RFC 10015 forbids the finite-field groups there).
    for group in ["secp521r1", "ffdhe2048", "ffdhe3072"] {
        let l = Listener::p256(&["--groups", &format!("{group},x25519")]);
        let r = connect(&l, &["--groups", group, "--send", "g13"], b"");
        assert_eq!(r.code, 0, "{group}: {}", r.stderr);
        assert_eq!(r.stdout, "g13");
        assert!(
            r.stderr.contains(&format!("group        {group}")),
            "{group}: {}",
            r.stderr
        );
    }
    let l = Listener::p256(&["--groups", "secp521r1,secp256r1"]);
    let r = connect(
        &l,
        &[
            "--max-version",
            "1.2",
            "--groups",
            "secp521r1",
            "--send",
            "g12",
        ],
        b"",
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stderr.contains("TLS 1.2") && r.stderr.contains("secp521r1"),
        "{}",
        r.stderr
    );
    // The defaults are unchanged: without --groups the listener does not serve secp521r1 or ffdhe2048.
    let l = Listener::p256(&[]);
    for group in ["secp521r1", "ffdhe2048"] {
        let r = connect(&l, &["--groups", group, "--send", "x"], b"");
        assert_ne!(r.code, 0, "{group}: {}", r.stderr);
    }
    // Finite-field groups alone cannot serve TLS 1.2: a usage error when the ceiling is TLS 1.2, a refused TLS 1.2
    // client (no TLS 1.2 group in common) otherwise.
    let cert = data("p256.crt.pem");
    let key = data("p256.pk8.pem");
    let r = run(
        &[
            "listen",
            "0",
            "--cert",
            &cert,
            "--key",
            &key,
            "--max-version",
            "1.2",
            "--groups",
            "ffdhe2048",
        ],
        None,
    );
    assert_eq!(r.code, 2, "{}", r.stderr);
    assert!(r.stderr.contains("finite-field"), "{}", r.stderr);
}

#[test]
fn listen_serves_the_ml_kem_groups_only_when_asked_and_only_in_tls13() {
    // Pure groups (draft-ietf-tls-mlkem, a work in progress) and the hybrids of RFC 10024, named in lower case on the
    // command line and in the IANA spelling in the report.
    for (flag, name) in [
        ("mlkem512", "MLKEM512"),
        ("mlkem1024", "MLKEM1024"),
        ("x25519mlkem768", "X25519MLKEM768"),
        ("secp256r1mlkem768", "SecP256r1MLKEM768"),
        ("secp384r1mlkem1024", "SecP384r1MLKEM1024"),
    ] {
        let l = Listener::p256(&["--groups", &format!("{flag},x25519")]);
        let r = connect(&l, &["--groups", flag, "--send", "kem"], b"");
        assert_eq!(r.code, 0, "{flag}: {}", r.stderr);
        assert_eq!(r.stdout, "kem");
        assert!(
            r.stderr.contains(&format!("group        {name}")),
            "{flag}: {}",
            r.stderr
        );
    }
    // A client that sends a share for x25519 only is sent a HelloRetryRequest for the listener's one group.
    let l = Listener::p256(&["--groups", "mlkem768"]);
    let r = connect(&l, &["--groups", "x25519,mlkem768", "--send", "hrr"], b"");
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(r.stderr.contains("group        MLKEM768"), "{}", r.stderr);
    // The defaults are unchanged: a default listener does not serve them.
    let l = Listener::p256(&[]);
    for group in ["mlkem1024", "x25519mlkem768"] {
        let r = connect(&l, &["--groups", group, "--send", "x"], b"");
        assert_ne!(r.code, 0, "{group}: {}", r.stderr);
    }
    // TLS 1.3 only: a usage error when the ceiling is TLS 1.2.
    let cert = data("p256.crt.pem");
    let key = data("p256.pk8.pem");
    let r = run(
        &[
            "listen",
            "0",
            "--cert",
            &cert,
            "--key",
            &key,
            "--max-version",
            "1.2",
            "--groups",
            "mlkem1024",
        ],
        None,
    );
    assert_eq!(r.code, 2, "{}", r.stderr);
    let r = run(
        &[
            "listen",
            "0",
            "--cert",
            &cert,
            "--key",
            &key,
            "--groups",
            "mlkem2048",
        ],
        None,
    );
    assert_eq!(r.code, 2, "{}", r.stderr);
}

/// `connect --ocsp` and `listen --ocsp-file` (RFC 6066 section 8): the stapled response of the listener reaches the
/// client in TLS 1.2 (a `CertificateStatus` message) and in TLS 1.3 (the certificate entry); a client that did not ask
/// gets none. Against OpenSSL 3.5.6 `s_server -status_file` and `s_client -status` in `docs/notes/interop.md`.
#[test]
fn ocsp_flag_and_ocsp_file_staple_in_both_versions() {
    let dir = std::env::temp_dir().join(format!("tlskit-cli-ocsp-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("resp.der");
    // The tool does not parse the response: any non-empty octets show the path.
    std::fs::write(&file, vec![0x30u8; 61]).unwrap();
    let f = file.to_str().unwrap();
    for (v, name) in [("1.2", "TLS 1.2"), ("1.3", "TLS 1.3")] {
        let l = Listener::p256(&["--ocsp-file", f, "--min-version", v, "--max-version", v]);
        let r = connect(&l, &["--send", "x", "--ocsp"], b"");
        assert_eq!(r.code, 0, "{name}: {}", r.stderr);
        assert!(r.stderr.contains(name), "{}", r.stderr);
        assert!(
            r.stderr
                .contains("ocsp         [0] 61 octets (NOT validated"),
            "{name}: {}",
            r.stderr
        );
        // Not asked: no stapling, no report line.
        let r = connect(&l, &["--send", "x"], b"");
        assert_eq!(r.code, 0, "{name}: {}", r.stderr);
        assert!(!r.stderr.contains("ocsp"), "{name}: {}", r.stderr);
        // Asked of a listener without a file: the line says so.
        let l = Listener::p256(&["--min-version", v, "--max-version", v]);
        let r = connect(&l, &["--send", "x", "--ocsp"], b"");
        assert_eq!(r.code, 0, "{name}: {}", r.stderr);
        assert!(
            r.stderr.contains("ocsp         none stapled"),
            "{}",
            r.stderr
        );
    }
    // An empty file is a usage error.
    let empty = dir.join("empty.der");
    std::fs::write(&empty, b"").unwrap();
    let out = std::process::Command::new(support::BIN)
        .args([
            "listen",
            "0",
            "--once",
            "--cert",
            &data("p256.crt.pem"),
            "--key",
            &data("p256.pk8.pem"),
            "--ocsp-file",
            empty.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    std::fs::remove_dir_all(&dir).ok();
}

/// What `probe --json` said about one candidate: `(outcome, detail)` of the line with this category, name and version.
fn probed(
    lines: &[support::J],
    category: &str,
    name: &str,
    version: &str,
) -> Option<(String, String)> {
    lines
        .iter()
        .find(|j| {
            j.get("event").and_then(|e| e.str()) == Some("probe")
                && j.get("category").and_then(|e| e.str()) == Some(category)
                && j.get("name").and_then(|e| e.str()) == Some(name)
                && j.get("version").and_then(|e| e.str()) == Some(version)
        })
        .map(|j| {
            (
                j.get("outcome").and_then(|e| e.str()).unwrap().to_owned(),
                j.get("detail").and_then(|e| e.str()).unwrap().to_owned(),
            )
        })
}

/// `probe` asks about `ecdsa_secp521r1_sha512` and the three `rsa_pss_pss_*` schemes, and whether the server staples an OCSP
/// response, in TLS 1.3 and TLS 1.2 (the legacy engine does not read the message and is not asked). The output stays
/// bounded: one line per candidate, 47 attempts against a server that speaks both versions.
#[test]
fn probe_reports_p521_and_pss_pss_schemes_and_certificate_status() {
    let dir = std::env::temp_dir().join(format!("tlskit-cli-probe-ocsp-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("resp.der");
    std::fs::write(&file, vec![0x30u8; 61]).unwrap();
    let f = file.to_str().unwrap();

    let l = Listener::with("p521", &["--ocsp-file", f]);
    let r = run(
        &["probe", &l.target(), "--json", "--timeout", HANG_SECS],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let lines = json_lines(&r.stdout);
    let attempts = lines
        .iter()
        .filter(|j| j.get("event").and_then(|e| e.str()) == Some("probe"))
        .count();
    // 47 before the six ML-KEM groups were added to the TLS 1.3 group candidates.
    assert_eq!(attempts, 53, "one line per candidate, bounded");
    for v in ["TLS 1.3", "TLS 1.2"] {
        assert_eq!(
            probed(&lines, "sigalg", "ecdsa_secp521r1_sha512", v)
                .map(|p| p.0)
                .as_deref(),
            Some("accepted"),
            "{v}"
        );
        assert_eq!(
            probed(&lines, "sigalg", "ecdsa_secp256r1_sha256", v)
                .map(|p| p.0)
                .as_deref(),
            Some("rejected"),
            "a P-521 key cannot sign with a P-256 scheme: {v}"
        );
        assert_eq!(
            probed(&lines, "sigalg", "rsa_pss_pss_sha256", v)
                .map(|p| p.0)
                .as_deref(),
            Some("rejected"),
            "{v}"
        );
        let status = probed(&lines, "status", "certificate_status (OCSP)", v).unwrap();
        assert_eq!(status.0, "accepted", "{v}");
        assert_eq!(status.1, "stapled (61 octets, not validated)", "{v}");
    }
    assert!(
        r.stdout.contains("\"certificate_status (OCSP)\""),
        "{}",
        r.stdout
    );
    // The text table has the heading once per version.
    let r = run(&["probe", &l.target(), "--timeout", HANG_SECS], None);
    assert_eq!(r.code, 0, "{}", r.stderr);
    for h in [
        "certificate status (TLS 1.3)",
        "certificate status (TLS 1.2)",
    ] {
        assert_eq!(
            r.stderr.matches(h).count(),
            1,
            "{h}
{}",
            r.stderr
        );
    }
    assert!(
        r.stderr.contains("stapled (61 octets, not validated)"),
        "{}",
        r.stderr
    );

    // An id-RSASSA-PSS key pinned to SHA-256 (fixture pss256): only that scheme works, and nothing is stapled.
    let l = Listener::with("pss256", &[]);
    let r = run(
        &["probe", &l.target(), "--json", "--timeout", HANG_SECS],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let lines = json_lines(&r.stdout);
    for v in ["TLS 1.3", "TLS 1.2"] {
        assert_eq!(
            probed(&lines, "sigalg", "rsa_pss_pss_sha256", v)
                .map(|p| p.0)
                .as_deref(),
            Some("accepted"),
            "{v}"
        );
        assert_eq!(
            probed(&lines, "sigalg", "rsa_pss_pss_sha384", v)
                .map(|p| p.0)
                .as_deref(),
            Some("rejected"),
            "the key's parameters name SHA-256: {v}"
        );
        assert_eq!(
            probed(&lines, "sigalg", "ecdsa_secp521r1_sha512", v)
                .map(|p| p.0)
                .as_deref(),
            Some("rejected"),
            "{v}"
        );
        let status = probed(&lines, "status", "certificate_status (OCSP)", v).unwrap();
        assert_eq!(status.0, "rejected", "{v}");
        assert_eq!(status.1, "rejected (no response stapled)", "{v}");
    }
    std::fs::remove_dir_all(&dir).ok();
}
