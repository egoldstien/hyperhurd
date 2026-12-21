//! The MVP polish of the command line (`docs/cli.md`): the extra fields of `connect --json`, the `serve`
//! alias, `tlskit help <command>`, the bounds on what is sent and received, the rule that no key or password is on the
//! command line, and the binary against hostile scripted servers.
#![allow(
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    clippy::doc_markdown
)]

mod support;

use std::io::{Cursor, Read, Write};
use std::net::TcpListener;
use std::time::{Duration, Instant};

use support::{HANG, J, Listener, data, json_lines, run};

fn handshake_of(lines: &[J]) -> &J {
    lines
        .iter()
        .find(|j| j.get("event").and_then(J::str) == Some("handshake"))
        .expect("a handshake event")
}

// ---- connect --json ----

#[test]
fn connect_json_reports_the_handshake_the_names_and_that_no_early_data_was_offered() {
    let l = Listener::p256(&["--alpn", "h2"]);
    let r = run(
        &[
            "connect",
            &l.target(),
            "--insecure",
            "--json",
            "--sni",
            "p256.example.test",
            "--alpn",
            "h2",
            "--idle",
            "100",
            "--no-wait",
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let lines = json_lines(&r.stdout);
    let hs = handshake_of(&lines);
    assert_eq!(hs.get("version").and_then(J::str), Some("TLS 1.3"));
    assert_eq!(hs.get("sni").and_then(J::str), Some("p256.example.test"));
    assert_eq!(hs.get("alpn").and_then(J::str), Some("h2"));
    assert_eq!(
        hs.get("signature_scheme").and_then(J::str),
        Some("ecdsa_secp256r1_sha256")
    );
    assert!(hs.get("group").and_then(J::str).is_some());
    assert_eq!(hs.get("early_data").and_then(J::str), Some("not_offered"));
    assert_eq!(hs.get("resumed"), Some(&J::Bool(false)));
    let J::Arr(chain) = hs.get("chain").unwrap() else {
        panic!("chain is an array")
    };
    let leaf = &chain[0];
    for key in [
        "subject",
        "issuer",
        "not_before",
        "not_after",
        "serial",
        "public_key",
    ] {
        assert!(leaf.get(key).and_then(J::str).is_some(), "{key}");
    }
    assert_eq!(leaf.get("public_key").and_then(J::str), Some("EC P-256"));
    assert_eq!(
        leaf.get("sans"),
        Some(&J::Arr(vec![J::Str("p256.example.test".to_owned())]))
    );
    assert_eq!(leaf.get("display_only"), Some(&J::Bool(true)));
    // The last line, the result, repeats the facts a script wants.
    let result = lines.last().unwrap();
    assert_eq!(result.get("event").and_then(J::str), Some("result"));
    assert_eq!(result.get("outcome").and_then(J::str), Some("ok"));
    assert_eq!(
        result.get("sni").and_then(J::str),
        Some("p256.example.test")
    );
    assert_eq!(result.get("alpn").and_then(J::str), Some("h2"));
    assert_eq!(
        result.get("early_data").and_then(J::str),
        Some("not_offered")
    );
    assert_eq!(
        result.get("signature_scheme").and_then(J::str),
        Some("ecdsa_secp256r1_sha256")
    );
}

#[test]
fn an_ip_literal_sends_no_server_name_and_the_report_says_so() {
    let l = Listener::p256(&[]);
    let r = run(
        &["connect", &l.target(), "--insecure", "--json", "--no-wait"],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let lines = json_lines(&r.stdout);
    assert_eq!(handshake_of(&lines).get("sni"), Some(&J::Null));
    let r = run(&["connect", &l.target(), "--insecure", "--no-wait"], None);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stderr.contains("sni          none (not sent)"),
        "{}",
        r.stderr
    );
    assert!(
        r.stderr
            .contains("early data   not offered (0-RTT is off in this tool)"),
        "{}",
        r.stderr
    );
}

#[test]
fn no_flag_of_any_command_offers_early_data() {
    for spec in all_specs() {
        for f in &spec.flags {
            assert!(
                !f.name.contains("early")
                    && !f.name.contains("0rtt")
                    && !f.name.contains("zero-rtt"),
                "{} --{}: 0-RTT stays out of the command line until the owner decides",
                spec.name,
                f.name
            );
        }
    }
}

// ---- serve, help ----

#[test]
fn serve_is_the_same_command_as_listen() {
    let cert = data("p256.crt.pem");
    let key = data("p256.pk8.pem");
    let l = Listener::start(&[
        "serve", "0", "--cert", &cert, "--key", &key, "--reply", "hi",
    ]);
    let r = run(&["connect", &l.target(), "--insecure", "--send", "x"], None);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(r.stdout.contains("hi"), "{}", r.stdout);
    let a = run(&["serve", "--help"], None);
    let b = run(&["listen", "--help"], None);
    assert_eq!((a.code, &a.stdout), (0, &b.stdout));
    let h = run(&["help", "serve"], None);
    assert_eq!(h.stdout, b.stdout);
}

#[test]
fn help_of_a_command_is_its_dash_dash_help_with_exit_codes_and_examples() {
    for words in [
        vec!["connect"],
        vec!["listen"],
        vec!["probe"],
        vec!["inspect"],
        vec!["cert"],
        vec!["dtls", "connect"],
        vec!["dtls", "listen"],
    ] {
        let mut h = vec!["help"];
        h.extend(&words);
        let a = run(&h, None);
        let mut f = words.clone();
        f.push("--help");
        let b = run(&f, None);
        assert_eq!((a.code, b.code), (0, 0), "{words:?}");
        assert_eq!(a.stdout, b.stdout, "{words:?}");
        assert!(a.stdout.contains("\nExit codes: 0 "), "{words:?}");
        // The clients have the six codes, a server, a prober and a decoder the ones they can end with.
        let five = a
            .stdout
            .contains("3 trust failure, 4 I/O error or timeout, 5 ");
        assert_eq!(five, words.last() == Some(&"connect"), "{words:?}");
        assert!(a.stdout.contains("\nExamples:\n  tlskit "), "{words:?}");
        assert!(a.stderr.is_empty(), "{words:?}: {}", a.stderr);
    }
    assert!(
        run(&["help", "listen"], None)
            .stdout
            .contains("  tlskit serve 4433 ")
    );
    let r = run(&["help", "nonsense"], None);
    assert_eq!(r.code, 2);
    assert!(
        r.stderr.contains("`help nonsense` is not a command"),
        "{}",
        r.stderr
    );
    let r = run(&["help", "dtls", "bogus"], None);
    assert_eq!(r.code, 2);
    // `help` alone and `help dtls` are the top-level text.
    let top = run(&["--help"], None).stdout;
    assert_eq!(run(&["help"], None).stdout, top);
    assert_eq!(run(&["help", "dtls"], None).stdout, top);
    assert!(top.contains("`serve` is the same command"));
}

// ---- bounds ----

#[test]
fn what_is_read_to_be_sent_is_capped_to_the_octet() {
    let ok = tlskit_cli::connect::read_capped(Cursor::new(vec![7u8; 10]), 10, "x").unwrap();
    assert_eq!(ok.len(), 10, "exactly the limit is fine");
    let e = tlskit_cli::connect::read_capped(Cursor::new(vec![7u8; 11]), 10, "stdin").unwrap_err();
    assert!(e.contains("stdin holds more than 10 octets"), "{e}");
    let e = tlskit_cli::connect::read_capped(Cursor::new(Vec::<u8>::new()), 0, "x").unwrap();
    assert_eq!(e.len(), 0);
    assert_eq!(tlskit_cli::connect::MAX_SEND, 64 << 20);
    assert_eq!(tlskit_cli::connect::DEFAULT_MAX_RECEIVE, 256 << 20);
}

#[test]
fn a_peer_that_sends_more_than_max_receive_is_cut_off_at_the_limit() {
    let reply = "A".repeat(5000);
    let l = Listener::p256(&["--reply", &reply]);
    let r = run(
        &[
            "connect",
            &l.target(),
            "--insecure",
            "--max-receive",
            "100",
            "--send",
            "x",
        ],
        None,
    );
    assert_eq!(r.code, 4, "{}", r.stderr);
    assert_eq!(r.stdout.len(), 100, "exactly the limit is written");
    assert!(
        r.stderr.contains("more than --max-receive (100 octets)"),
        "{}",
        r.stderr
    );
    // Under the limit the whole reply arrives.
    let r = run(
        &[
            "connect",
            &l.target(),
            "--insecure",
            "--max-receive",
            "5000",
            "--send",
            "x",
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.stdout.len(), 5000);
    // A bad number is a usage error.
    let r = run(&["connect", &l.target(), "--max-receive", "lots"], None);
    assert_eq!(r.code, 2);
    // In JSON mode the data is not printed, but the limit still applies and is reported.
    let r = run(
        &[
            "connect",
            &l.target(),
            "--insecure",
            "--json",
            "--max-receive",
            "100",
            "--send",
            "x",
        ],
        None,
    );
    assert_eq!(r.code, 4);
    let lines = json_lines(&r.stdout);
    let result = lines.last().unwrap();
    assert_eq!(result.get("outcome").and_then(J::str), Some("io_error"));
    assert_eq!(result.get("bytes_received").and_then(J::num), Some(100.0));
}

// ---- keys and passwords are never on the command line ----

fn all_specs() -> Vec<tlskit_cli::args::Spec> {
    vec![
        tlskit_cli::connect::spec(),
        tlskit_cli::listen::spec(),
        tlskit_cli::probe::spec(),
        tlskit_cli::inspect::spec(),
        tlskit_cli::inspect::cert_spec(),
        tlskit_cli::dtls_cmd::connect_spec(),
        tlskit_cli::dtls_cmd::listen_spec(),
    ]
}

#[test]
fn no_command_takes_a_key_or_a_password_as_a_value() {
    let (mut keys, mut psk_files) = (0, 0);
    for spec in all_specs() {
        for f in &spec.flags {
            let n = f.name;
            // As `--key`: the value is a path, and the key is read from the file.
            if n == "external-psk-file" {
                assert_eq!(f.value, Some("PATH"), "{}: --{n} names a file", spec.name);
                assert!(
                    f.help.contains("never taken from the command line"),
                    "{}",
                    f.help
                );
                psk_files += 1;
                continue;
            }
            for bad in [
                "password",
                "passphrase",
                "passwd",
                "secret",
                "token",
                "psk",
                "pass",
            ] {
                assert!(!n.contains(bad), "{} --{n}: a secret on argv", spec.name);
            }
            if n == "key" {
                keys += 1;
                assert_eq!(f.value, Some("PEM"), "{}: --key names a file", spec.name);
                assert!(f.help.contains("unencrypted"), "{}: {}", spec.name, f.help);
            }
        }
    }
    assert_eq!(keys, 3, "connect, listen and dtls listen have --key");
    assert_eq!(psk_files, 2, "connect and listen");
}

#[test]
fn an_encrypted_key_is_refused_without_echoing_it_and_nothing_is_prompted() {
    let dir = std::env::temp_dir();
    let path = dir.join(format!("tlskit-mvp-enc-{}.pem", std::process::id()));
    let body = "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo";
    std::fs::write(
        &path,
        format!(
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\n{body}\n-----END ENCRYPTED PRIVATE KEY-----\n"
        ),
    )
    .unwrap();
    let key = path.to_string_lossy().into_owned();
    let cert = data("p256.crt.pem");
    // Nothing listens on port 1: the key is judged before any connection is tried.
    let r = run(
        &[
            "connect",
            "127.0.0.1:1",
            "--insecure",
            "--cert",
            &cert,
            "--key",
            &key,
        ],
        None,
    );
    let _ = std::fs::remove_file(&path);
    assert_eq!(r.code, 2, "{}", r.stderr);
    assert!(r.stderr.contains("--key"), "{}", r.stderr);
    assert!(!r.stderr.contains(body) && !r.stdout.contains(body));
}

// ---- hostile scripted servers ----

fn lcg(n: usize, mut x: u64) -> Vec<u8> {
    (0..n)
        .map(|_| {
            x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            (x >> 33) as u8
        })
        .collect()
}

/// Serves one connection with `script`: read what the client says first, send the bytes, then hold the socket
/// open for `hold` (a silent server) before closing it.
fn scripted(script: Vec<u8>, hold: Duration) -> (String, std::thread::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let h = std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        s.set_read_timeout(Some(HANG)).unwrap();
        let mut hello = [0u8; 4096];
        let _ = s.read(&mut hello);
        let _ = s.write_all(&script);
        let _ = s.flush();
        std::thread::sleep(hold);
    });
    (addr, h)
}

#[test]
fn the_binary_survives_hostile_servers_with_a_defined_exit_code() {
    let mut cases: Vec<(&str, Vec<u8>, Duration)> = vec![
        ("garbage", lcg(2000, 1), Duration::ZERO),
        (
            "ascii http answer",
            b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec(),
            Duration::ZERO,
        ),
        (
            "a plaintext fatal alert",
            vec![21, 3, 3, 0, 2, 2, 40],
            Duration::ZERO,
        ),
        (
            "a warning alert then silence",
            vec![21, 3, 3, 0, 2, 1, 0],
            Duration::from_secs(3),
        ),
        (
            "a record longer than any record may be",
            {
                let mut v = vec![22, 3, 3, 0xff, 0xff];
                v.extend(lcg(3000, 2));
                v
            },
            Duration::ZERO,
        ),
        (
            "a handshake length that lies",
            vec![22, 3, 3, 0, 8, 2, 0xff, 0xff, 0xff, 3, 3, 0, 0],
            Duration::ZERO,
        ),
        ("a one-octet record", vec![22], Duration::from_secs(3)),
        (
            "an unknown content type",
            vec![99, 3, 3, 0, 1, 0],
            Duration::ZERO,
        ),
        (
            "a ServerHello of zeros",
            {
                let mut v = vec![22, 3, 3, 0, 4 + 40, 2, 0, 0, 40];
                v.extend(vec![0u8; 40]);
                v
            },
            Duration::ZERO,
        ),
        ("an immediate close", Vec::new(), Duration::ZERO),
        ("silence", Vec::new(), Duration::from_secs(4)),
    ];
    // Every prefix of a 3000-octet noise stream, sent in one go, up to a few sizes.
    for n in [1usize, 5, 6, 100, 16_000] {
        cases.push((
            "noise of a given size",
            lcg(n, 7 + n as u64),
            Duration::ZERO,
        ));
    }
    for (name, script, hold) in cases {
        let (addr, h) = scripted(script, hold);
        let t = Instant::now();
        let r = run(
            &[
                "connect",
                &addr,
                "--insecure",
                "--timeout",
                "1",
                "--no-wait",
                "--json",
            ],
            None,
        );
        let _ = h.join();
        assert!(
            matches!(r.code, 1 | 4 | 5),
            "{name}: exit code {} (101 would be a panic); stderr {}",
            r.code,
            r.stderr
        );
        assert!(!r.stderr.contains("panicked"), "{name}: {}", r.stderr);
        assert!(t.elapsed() < HANG / 2, "{name}: took {:?}", t.elapsed());
        let lines = json_lines(&r.stdout);
        let last = lines
            .last()
            .unwrap_or_else(|| panic!("{name}: no result line"));
        assert_eq!(last.get("event").and_then(J::str), Some("result"), "{name}");
        assert_eq!(
            last.get("exit_code").and_then(J::num),
            Some(f64::from(r.code)),
            "{name}"
        );
        assert_ne!(last.get("outcome").and_then(J::str), Some("ok"), "{name}");
    }
}
