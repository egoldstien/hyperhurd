//! The command-line opt-ins for the peer classes the defaults refuse: `connect --legacy-tls`, `--fallback-scsv`,
//! `--allow-missing-digest-null`, the new group names of `--groups`, and what `probe` and `inspect` print about
//! TLS 1.0, TLS 1.1 and the groups of the `groups` branch. The facade rules behind them are `tests/facade_options.rs`
//! and `tests/legacy_tls_facade.rs` of the core crate; the notes are `docs/notes/cli.md`.
#![allow(
    clippy::too_many_lines,
    clippy::items_after_statements,
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    clippy::explicit_counter_loop,
    clippy::format_collect,
    clippy::doc_markdown,
    clippy::manual_let_else
)]

mod support;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};

use support::{HANG, HANG_SECS, Listener, data, json_lines, run, serve_while};
use tlskit::tls10_server::{Credential, Server, ServerConfig, ServerKey};
use tlskit::tls12::Random as Random12;
use tlskit_cli::certs;

/// A TLS 1.0 / 1.1 server on a loopback port (the crate's own legacy server, the one the core tests use), serving
/// every connection on its own thread until the test ends. `max` is the highest version it speaks.
struct LegacyServer {
    addr: SocketAddr,
}

struct Rng(u64);

impl Random12 for Rng {
    fn fill(&mut self, out: &mut [u8]) {
        for b in out {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            *b = (self.0 >> 33) as u8;
        }
    }
}

fn credential() -> Credential {
    let pem = std::fs::read_to_string(data("p256.crt.pem")).unwrap();
    let key = std::fs::read_to_string(data("p256.pk8.pem")).unwrap();
    let chain = certs::load_chain(&pem).unwrap();
    let key = match certs::load_private_key(&key).unwrap() {
        tlskit_pki::key::PrivateKey::P256(k) => ServerKey::EcdsaP256(k),
        _ => panic!("the fixture is a P-256 key"),
    };
    Credential { chain, key }
}

impl LegacyServer {
    fn start(max: tlskit::tls10::LegacyVersion) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut n = 0u64;
            for stream in listener.incoming() {
                let Ok(stream) = stream else { return };
                n += 1;
                let seed = n;
                std::thread::spawn(move || {
                    let mut cfg = ServerConfig::new(credential());
                    cfg.max_version = max;
                    let Ok(mut s) = Server::new(cfg, Box::new(Rng(seed))) else {
                        return;
                    };
                    serve(&mut s, stream);
                });
            }
        });
        Self { addr }
    }
}

fn serve(s: &mut Server, mut stream: TcpStream) {
    stream.set_read_timeout(Some(HANG)).unwrap();
    let mut buf = [0u8; 4096];
    loop {
        let n = match stream.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        let failed = s.handle_input(&buf[..n]).is_err();
        let out = s.take_output();
        if !out.is_empty() && stream.write_all(&out).is_err() {
            return;
        }
        if failed || s.is_closed() {
            return;
        }
        // Echo what the client sends once established.
        while let Some(e) = s.poll_event() {
            if let tlskit::tls10::Event::ApplicationData(d) = e {
                let _ = s.send_application_data(&d);
                let out = s.take_output();
                let _ = stream.write_all(&out);
            }
        }
    }
}

fn connect(addr: SocketAddr, extra: &[&str]) -> support::Run {
    let target = addr.to_string();
    let mut args = vec![
        "connect",
        &target,
        "--insecure",
        "--idle",
        "150",
        "--timeout",
        HANG_SECS,
        "--send",
        "legacy hello",
    ];
    args.extend_from_slice(extra);
    run(&args, Some(b""))
}

#[test]
fn connect_legacy_tls_reaches_a_tls10_or_tls11_server_and_says_so() {
    use tlskit::tls10::LegacyVersion::{Tls10, Tls11};
    for (max, shown) in [(Tls11, "TLS 1.1"), (Tls10, "TLS 1.0")] {
        let s = LegacyServer::start(max);
        // The default offer refuses the old versions: the handshake fails, nothing is negotiated.
        let r = connect(s.addr, &[]);
        assert_ne!(r.code, 0, "{}", r.stderr);
        assert!(!r.stderr.contains(shown), "{}", r.stderr);
        // With the opt-in the connection is made, the version is shown and the deprecation is a warning.
        let r = connect(s.addr, &["--legacy-tls", "1.0"]);
        assert_eq!(r.code, 0, "{shown}: {}", r.stderr);
        assert_eq!(r.stdout, "legacy hello", "{}", r.stderr);
        assert!(
            r.stderr.contains(&format!("version      {shown}")),
            "{}",
            r.stderr
        );
        assert!(
            r.stderr.contains("RFC 8996") && r.stderr.contains("MUST NOT"),
            "{}",
            r.stderr
        );
        // The floor is a floor: a TLS 1.0 server is not reached with `--legacy-tls 1.1`.
        let r = connect(s.addr, &["--legacy-tls", "1.1"]);
        assert_eq!(r.code == 0, max == Tls11, "{shown}: {}", r.stderr);
        // --json carries the version too.
        let r = connect(s.addr, &["--legacy-tls", "1.0", "--json"]);
        assert_eq!(r.code, 0, "{}", r.stderr);
        let last = json_lines(&r.stdout)
            .into_iter()
            .find(|j| j.get("event").and_then(|e| e.str()) == Some("result"))
            .unwrap();
        assert_eq!(last.get("version").and_then(|v| v.str()), Some(shown));
    }
}

#[test]
fn legacy_tls_flag_rules() {
    let any: SocketAddr = "127.0.0.1:9".parse().unwrap();
    for (extra, why) in [
        (
            vec!["--max-version", "1.1"],
            "TLS 1.1 as a ceiling needs the opt-in",
        ),
        (vec!["--min-version", "1.0"], "TLS 1.0 as a floor needs it"),
        (
            vec!["--legacy-tls", "1.0", "--min-version", "1.2"],
            "the opt-in is the floor",
        ),
        (vec!["--legacy-tls", "1.2"], "only 1.0 or 1.1"),
        (
            vec![
                "--legacy-tls",
                "1.0",
                "--max-version",
                "1.0",
                "--min-version",
                "1.0",
            ],
            "both",
        ),
        (
            vec!["--legacy-tls", "1.1", "--max-version", "1.0"],
            "floor above ceiling",
        ),
    ] {
        let r = connect(any, &extra);
        assert_eq!(r.code, 2, "{why}: {}", r.stderr);
    }
    let r = connect(
        any,
        &[
            "--legacy-tls",
            "1.0",
            "--max-version",
            "1.0",
            "--min-version",
            "1.0",
        ],
    );
    assert!(r.stderr.contains("--legacy-tls"), "{}", r.stderr);
    let r = connect(any, &["--max-version", "1.1"]);
    assert!(r.stderr.contains("RFC 8996"), "{}", r.stderr);
}

#[test]
fn connect_legacy_only_ceiling_and_a_suite_list() {
    use tlskit::tls10::LegacyVersion::Tls11;
    let s = LegacyServer::start(Tls11);
    // A client that stops at TLS 1.1.
    let r = connect(s.addr, &["--legacy-tls", "1.0", "--max-version", "1.1"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(r.stderr.contains("version      TLS 1.1"), "{}", r.stderr);
    // An explicit legacy suite, by name.
    let r = connect(
        s.addr,
        &[
            "--legacy-tls",
            "1.0",
            "--max-version",
            "1.1",
            "--suites",
            "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stderr
            .contains("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA (0xc00a)"),
        "{}",
        r.stderr
    );
    // A suite list with no suite those versions can use is refused before the network.
    let r = connect(
        s.addr,
        &[
            "--legacy-tls",
            "1.0",
            "--max-version",
            "1.1",
            "--suites",
            "TLS_AES_128_GCM_SHA256",
        ],
    );
    assert_ne!(r.code, 0, "{}", r.stderr);
}

/// What the first flight of `connect` carries: the first TLS record the client sends, read by a bare listener.
fn first_flight(extra: &[&str]) -> (support::Run, Vec<u8>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = l.local_addr().unwrap().to_string();
    let mut args = vec!["connect", &target, "--insecure", "--timeout", HANG_SECS];
    args.extend_from_slice(extra);
    // The server drops the connection once it has the record, which ends the client.
    let (r, mut got) = serve_while(l, first_record, || run(&args, Some(b"")));
    (r, got.pop().unwrap_or_default())
}

/// The first record on `s`: the header, then the rest of it. Empty if not even the header came.
fn first_record(mut s: TcpStream) -> Vec<u8> {
    let mut buf = vec![0u8; 8192];
    let mut got = 0;
    while got < 5 {
        let n = s.read(&mut buf[got..]).unwrap_or(0);
        if n == 0 {
            return Vec::new();
        }
        got += n;
    }
    let want = 5 + usize::from(u16::from_be_bytes([buf[3], buf[4]]));
    while got < want {
        let n = s.read(&mut buf[got..]).unwrap_or(0);
        if n == 0 {
            break;
        }
        got += n;
    }
    buf.truncate(got);
    buf
}

fn hello_suites(record: &[u8]) -> Vec<u16> {
    assert!(record.len() > 40, "no ClientHello was captured");
    let body = &record[9..];
    let p = 34 + 1 + usize::from(body[34]);
    let n = usize::from(u16::from_be_bytes([body[p], body[p + 1]]));
    body[p + 2..p + 2 + n]
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect()
}

#[test]
fn fallback_scsv_is_added_last_only_when_asked_and_never_at_the_highest_version() {
    let (_, plain) = first_flight(&["--max-version", "1.2"]);
    assert!(!hello_suites(&plain).contains(&0x5600));
    let (_, with) = first_flight(&["--max-version", "1.2", "--fallback-scsv"]);
    let suites = hello_suites(&with);
    assert_eq!(suites.last(), Some(&0x5600), "{suites:04x?}");
    assert_eq!(&suites[..suites.len() - 1], &hello_suites(&plain)[..]);
    // The legacy hello carries it too (before the renegotiation signalling value).
    let (_, legacy) = first_flight(&[
        "--legacy-tls",
        "1.0",
        "--max-version",
        "1.1",
        "--fallback-scsv",
    ]);
    let ls = hello_suites(&legacy);
    assert!(
        ls.contains(&0x5600) && ls.last() == Some(&0x00ff),
        "{ls:04x?}"
    );
    // At the highest version (the default ceiling is TLS 1.3) it is a usage error and nothing is sent.
    let r = run(
        &["connect", "127.0.0.1:9", "--insecure", "--fallback-scsv"],
        Some(b""),
    );
    assert_eq!(r.code, 2, "{}", r.stderr);
    assert!(r.stderr.contains("RFC 7507"), "{}", r.stderr);
}

#[test]
fn fallback_scsv_against_a_tls12_listener_completes_and_the_flag_is_a_connect_flag() {
    let l = Listener::p256(&["--max-version", "1.2"]);
    let t = l.target();
    let r = run(
        &[
            "connect",
            &t,
            "--insecure",
            "--max-version",
            "1.2",
            "--fallback-scsv",
            "--send",
            "x",
            "--idle",
            "150",
        ],
        Some(b""),
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.stdout, "x");
    assert!(r.stderr.contains("TLS 1.2"), "{}", r.stderr);
    // `--help` lists the options.
    let h = run(&["connect", "--help"], None);
    for flag in [
        "--legacy-tls",
        "--fallback-scsv",
        "--allow-missing-digest-null",
    ] {
        assert!(h.stdout.contains(flag), "{flag} missing from\n{}", h.stdout);
    }
}

/// The extension `typ` of a captured `ClientHello` record, if present.
fn hello_extension(record: &[u8], typ: u16) -> Option<Vec<u8>> {
    assert!(record.len() > 40, "no ClientHello was captured");
    let body = &record[9..];
    let p = 34 + 1 + usize::from(body[34]);
    let sl = usize::from(u16::from_be_bytes([body[p], body[p + 1]]));
    let p = p + 2 + sl + 2; // suites, then the compression methods (1 + 1)
    let el = usize::from(u16::from_be_bytes([body[p], body[p + 1]]));
    let mut ext = &body[p + 2..p + 2 + el];
    while ext.len() >= 4 {
        let t = u16::from_be_bytes([ext[0], ext[1]]);
        let l = usize::from(u16::from_be_bytes([ext[2], ext[3]]));
        if t == typ {
            return Some(ext[4..4 + l].to_vec());
        }
        ext = &ext[4 + l..];
    }
    None
}

/// `--groups` takes `secp521r1` and the RFC 7919 names: the hello lists them in the order given, and the first one gets
/// the key share. (The CLI's own listener has no secrets for those groups, so the evidence is the first flight; the
/// handshakes are the core tests `groups::*`.)
#[test]
fn groups_accept_secp521r1_and_the_ffdhe_names() {
    let (_, h) = first_flight(&["--groups", "secp521r1,ffdhe2048,x25519,ffdhe8192"]);
    let groups = hello_extension(&h, 10).expect("supported_groups");
    let list: Vec<u16> = groups[2..]
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    assert_eq!(list, [0x0019, 0x0100, 0x001d, 0x0104]);
    let share = hello_extension(&h, 51).expect("key_share");
    assert_eq!(
        u16::from_be_bytes([share[2], share[3]]),
        0x0019,
        "the first group gets the key share"
    );
    // The same flight is named by `inspect`.
    let hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
    let r = run(&["inspect", "-", "--format", "hex"], Some(hex.as_bytes()));
    assert!(
        r.stdout
            .contains("supported_groups(10): secp521r1, ffdhe2048, x25519, ffdhe8192"),
        "{}",
        r.stdout
    );
    // TLS 1.2 can use secp521r1 but not a finite-field group (RFC 10015): that offer is refused before connecting.
    let (_, h12) = first_flight(&["--max-version", "1.2", "--groups", "secp521r1"]);
    assert_eq!(
        &hello_extension(&h12, 10).unwrap()[2..],
        &[0x00, 0x19],
        "secp521r1 alone in a TLS 1.2 offer"
    );
    let r = run(
        &[
            "connect",
            "127.0.0.1:9",
            "--insecure",
            "--max-version",
            "1.2",
            "--groups",
            "ffdhe2048",
        ],
        Some(b""),
    );
    assert_eq!(r.code, 2, "{}", r.stderr);
    // The error text lists the names.
    let r = run(
        &["connect", "127.0.0.1:9", "--insecure", "--groups", "nope"],
        Some(b""),
    );
    assert_eq!(r.code, 2);
    assert!(
        r.stderr.contains("secp521r1") && r.stderr.contains("ffdhe2048"),
        "{}",
        r.stderr
    );
}

#[test]
fn probe_legacy_tls_names_the_old_versions_and_the_new_groups() {
    use tlskit::tls10::LegacyVersion::Tls11;
    let s = LegacyServer::start(Tls11);
    let t = s.addr.to_string();
    let r = run(
        &[
            "probe",
            &t,
            "--json",
            "--timeout",
            HANG_SECS,
            "--legacy-tls",
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let lines = json_lines(&r.stdout);
    let outcome = |cat: &str, name: &str, version: Option<&str>| {
        lines
            .iter()
            .find(|j| {
                j.get("event").and_then(|e| e.str()) == Some("probe")
                    && j.get("category").and_then(|e| e.str()) == Some(cat)
                    && j.get("name")
                        .and_then(|e| e.str())
                        .is_some_and(|n| n.contains(name))
                    && version.is_none_or(|v| j.get("version").and_then(|e| e.str()) == Some(v))
            })
            .and_then(|j| j.get("outcome").and_then(|o| o.str()).map(str::to_owned))
    };
    assert_eq!(
        outcome("version", "TLS 1.1", None).as_deref(),
        Some("accepted")
    );
    assert_eq!(
        outcome("version", "TLS 1.0", None).as_deref(),
        Some("accepted")
    );
    assert_eq!(
        outcome("version", "TLS 1.2", None).as_deref(),
        Some("rejected")
    );
    assert_eq!(
        outcome("version", "TLS 1.3", None).as_deref(),
        Some("rejected")
    );
    // The legacy suites and groups are probed under the legacy versions' own headings.
    assert_eq!(
        outcome("suite", "0xc009", Some("TLS 1.0")).as_deref(),
        Some("accepted")
    );
    // The ECDSA key cannot serve an RSA suite.
    assert_eq!(
        outcome("suite", "0xc013", Some("TLS 1.0")).as_deref(),
        Some("rejected")
    );
    assert_eq!(
        outcome("group", "secp256r1", Some("TLS 1.1")).as_deref(),
        Some("accepted")
    );
    // Without the switch the old versions are not probed at all.
    let r = run(&["probe", &t, "--json", "--timeout", HANG_SECS], None);
    assert!(
        !json_lines(&r.stdout).iter().any(|j| {
            j.get("version")
                .and_then(|v| v.str())
                .is_some_and(|v| v == "TLS 1.0" || v == "TLS 1.1")
        }),
        "{}",
        r.stdout
    );
    // The new groups are probed by name against a TLS 1.3 listener that serves only secp256r1: it refuses them.
    let l = Listener::p256(&["--min-version", "1.3", "--groups", "secp256r1"]);
    let r = run(
        &["probe", &l.target(), "--json", "--timeout", HANG_SECS],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let lines = json_lines(&r.stdout);
    let g = |n: &str| {
        lines
            .iter()
            .find(|j| {
                j.get("category").and_then(|e| e.str()) == Some("group")
                    && j.get("name").and_then(|e| e.str()) == Some(n)
            })
            .and_then(|j| j.get("outcome").and_then(|o| o.str()).map(str::to_owned))
    };
    assert_eq!(g("secp256r1").as_deref(), Some("accepted"));
    assert_eq!(
        g("secp521r1").as_deref(),
        Some("rejected"),
        "probed by its name"
    );
    assert_eq!(g("x25519").as_deref(), Some("rejected"));
    assert_eq!(
        g("ffdhe2048").as_deref(),
        Some("rejected"),
        "the ffdhe groups are probed for TLS 1.3"
    );
}

/// `inspect` names the legacy versions and the new groups in a hello that offers them.
#[test]
fn inspect_names_the_legacy_versions_and_the_new_groups() {
    use tlskit::Alert;
    use tlskit::auth::{Authenticator, ServerAuth, Verdict};
    use tlskit::tls::{Client, Config, ProtocolVersion};
    struct Accept;
    impl Authenticator for Accept {
        fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
            let _ = Alert::CloseNotify;
            Verdict::Accept
        }
    }
    let mut b = Config::builder().with_legacy_tls(ProtocolVersion::Tls10);
    b.groups = vec![0x001d, 0x0019, 0x0100, 0x0104];
    b.server_name = Some("old.example.test".to_owned());
    let mut c = Client::new(b.build().unwrap(), tlskit_io::random::boxed(), Accept).unwrap();
    let hello = c.take_output();
    let hex: String = hello.iter().map(|b| format!("{b:02x}")).collect();
    let r = run(&["inspect", "-", "--format", "hex"], Some(hex.as_bytes()));
    assert_eq!(r.code, 0, "{}", r.stderr);
    for want in [
        "supported_versions(43): TLS 1.3, TLS 1.2, TLS 1.1, TLS 1.0",
        "supported_groups(10): x25519, secp521r1, ffdhe2048, ffdhe8192",
        "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA (0xc013)",
    ] {
        assert!(r.stdout.contains(want), "missing {want:?} in\n{}", r.stdout);
    }
}

/// `--allow-missing-digest-null` reaches the signature check of a TLS 1.2 RSA PKCS#1 v1.5 handshake signature: the
/// default refuses a DigestInfo without NULL parameters, the opt-in accepts it (RFC 5246 section 4.7).
#[test]
fn allow_missing_digest_null_is_the_rsa_verify_policy_of_the_leaf_check() {
    use tlskit::auth::{ProtocolVersion, SignatureScheme};
    use tlskit::rsa::RsaVerifyPolicy;
    use tlskit::sha2::Sha256;
    use tlskit_cli::certs::{LeafCheck, verify_leaf, verify_leaf_with};
    let leaf = certs::certificates_from_bytes(&std::fs::read(data("rsa.crt.pem")).unwrap())
        .unwrap()
        .remove(0);
    let key = match certs::load_private_key(&std::fs::read_to_string(data("rsa.pk8.pem")).unwrap())
        .unwrap()
    {
        tlskit_pki::key::PrivateKey::Rsa(k) => k,
        _ => panic!("the fixture is an RSA key"),
    };
    let content = b"the signed parameters of a ServerKeyExchange";
    let digest = <Sha256 as tlskit::hash::Hash>::digest(content);
    // DigestInfo for SHA-256 with absent parameters, written from the ASN.1 shape.
    let mut info = vec![0x30, 0x2f, 0x30, 0x0b, 0x06, 0x09];
    info.extend([
        0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x04, 0x20,
    ]);
    info.extend_from_slice(digest.as_bytes());
    let absent = key.sign_pkcs1_v15_raw(&info).unwrap();
    let with_null = key
        .sign_pkcs1_v15(tlskit::rsa::HashAlg::Sha256, digest.as_bytes())
        .unwrap();
    let scheme = SignatureScheme::RSA_PKCS1_SHA256;
    let v12 = ProtocolVersion::Tls12;
    assert_eq!(
        verify_leaf(&leaf, scheme, content, &with_null, v12),
        LeafCheck::Verified
    );
    assert!(matches!(
        verify_leaf(&leaf, scheme, content, &absent, v12),
        LeafCheck::Failed(_)
    ));
    assert_eq!(
        verify_leaf_with(
            &leaf,
            scheme,
            content,
            &absent,
            v12,
            RsaVerifyPolicy::AcceptMissingNullParameters
        ),
        LeafCheck::Verified
    );
}

/// A TLS 1.2 server whose RSA signer writes the `DigestInfo` without NULL parameters (a peer RFC 5246 section 4.7 says
/// must be accepted), one connection per thread. `connect` refuses it by default and with `--allow-missing-digest-null`
/// completes the handshake.
struct NoNullServer {
    addr: SocketAddr,
}

struct NoNullSigner {
    key: tlskit::rsa::RsaPrivateKey,
}

impl tlskit::tls12_server::Signer for NoNullSigner {
    fn kind(&self) -> tlskit::tls12_server::SignerKind {
        tlskit::tls12_server::SignerKind::Rsa
    }

    fn schemes(&self) -> &[tlskit::auth::SignatureScheme] {
        &[tlskit::auth::SignatureScheme::RSA_PKCS1_SHA256]
    }

    fn sign(
        &mut self,
        _scheme: tlskit::auth::SignatureScheme,
        content: &[u8],
    ) -> tlskit::Result<Vec<u8>> {
        let digest = <tlskit::sha2::Sha256 as tlskit::hash::Hash>::digest(content);
        let mut info = vec![0x30, 0x2f, 0x30, 0x0b, 0x06, 0x09];
        info.extend([
            0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x04, 0x20,
        ]);
        info.extend_from_slice(digest.as_bytes());
        Ok(self.key.sign_pkcs1_v15_raw(&info)?)
    }
}

impl NoNullServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut n = 0u64;
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                n += 1;
                let seed = n;
                std::thread::spawn(move || {
                    let pem = std::fs::read_to_string(data("rsa.crt.pem")).unwrap();
                    let key = std::fs::read_to_string(data("rsa.pk8.pem")).unwrap();
                    let chain = certs::load_chain(&pem).unwrap();
                    let tlskit_pki::key::PrivateKey::Rsa(key) =
                        certs::load_private_key(&key).unwrap()
                    else {
                        panic!("the fixture is an RSA key");
                    };
                    let cred = tlskit::tls12_server::Credential::ecdhe(
                        chain,
                        Box::new(NoNullSigner { key }),
                    );
                    let cfg = tlskit::tls12_server::ServerConfig::new(vec![cred]);
                    let mut s =
                        tlskit::tls12_server::Server::new(cfg, Box::new(Rng(seed))).unwrap();
                    stream.set_read_timeout(Some(HANG)).unwrap();
                    let mut buf = [0u8; 4096];
                    loop {
                        let k = match stream.read(&mut buf) {
                            Ok(0) | Err(_) => return,
                            Ok(k) => k,
                        };
                        let failed = s.handle_input(&buf[..k]).is_err();
                        let out = s.take_output();
                        if !out.is_empty() && stream.write_all(&out).is_err() {
                            return;
                        }
                        if failed {
                            return;
                        }
                        while let Some(e) = s.poll_event() {
                            if let tlskit::tls12::Event::ApplicationData(d) = e {
                                let _ = s.send_application_data(&d);
                                let _ = stream.write_all(&s.take_output());
                            }
                        }
                    }
                });
            }
        });
        Self { addr }
    }
}

#[test]
fn allow_missing_digest_null_changes_the_outcome_of_a_real_handshake() {
    let s = NoNullServer::start();
    let base = [
        "--max-version",
        "1.2",
        "--suites",
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        "--sigalgs",
        "rsa_pkcs1_sha256",
    ];
    let r = connect(s.addr, &base);
    assert_ne!(r.code, 0, "{}", r.stderr);
    let mut with: Vec<&str> = base.to_vec();
    with.push("--allow-missing-digest-null");
    let r = connect(s.addr, &with);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.stdout, "legacy hello", "{}", r.stderr);
    assert!(
        r.stderr
            .contains("rsa_pkcs1_sha256 (verified under the leaf key)"),
        "{}",
        r.stderr
    );
}
