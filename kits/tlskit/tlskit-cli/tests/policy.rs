//! The trust, exit-code and output rows of `ROADMAP.md` (M11) for the `tlskit` binary.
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

use std::net::TcpListener;

use support::{HANG, HANG_SECS, J, Listener, data, json_lines, parse_json, pin_of, run};

fn target(l: &Listener) -> String {
    l.target()
}

fn json_of<'a>(lines: &'a [J], event: &str) -> Vec<&'a J> {
    lines
        .iter()
        .filter(|j| j.get("event").and_then(J::str) == Some(event))
        .collect()
}

#[test]
fn pin_trust() {
    let l = Listener::p256(&[]);
    let t = target(&l);
    // The certificate pin and the public-key pin both admit the leaf, in TLS 1.3 and TLS 1.2.
    for pin in [pin_of("p256.crt.pem", false), pin_of("p256.crt.pem", true)] {
        for extra in [&[][..], &["--max-version", "1.2"][..]] {
            let mut a = vec!["connect", &t, "--pin", &pin, "--send", "x", "--idle", "100"];
            a.extend_from_slice(extra);
            let r = run(&a, None);
            assert_eq!(r.code, 0, "{pin} {extra:?}\n{}", r.stderr);
            assert!(
                r.stderr.contains("pinned (the leaf matches a pin)"),
                "{}",
                r.stderr
            );
            assert!(
                r.stderr.contains("verified under the leaf key"),
                "{}",
                r.stderr
            );
            assert!(
                !r.stderr.contains("WARNING"),
                "a pin is not a warning case:\n{}",
                r.stderr
            );
        }
    }
    // Several pins: one is enough.
    let two = format!(
        "{},{}",
        pin_of("p384.crt.pem", false),
        pin_of("p256.crt.pem", false)
    );
    let r = run(
        &["connect", &t, "--pin", &two, "--send", "x", "--idle", "100"],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    // The pin of another certificate, and a one-digit change in the right one: trust failure.
    let wrong = pin_of("p384.crt.pem", false);
    let r = run(&["connect", &t, "--pin", &wrong, "--send", "x"], None);
    assert_eq!(r.code, 3, "{}", r.stderr);
    assert!(
        r.stderr.contains("matches none of the pins"),
        "{}",
        r.stderr
    );
    assert!(
        r.stdout.is_empty(),
        "no data is exchanged with an untrusted server"
    );
    let good = pin_of("p256.crt.pem", false);
    let mut flipped = good.clone().into_bytes();
    let last = flipped.len() - 1;
    flipped[last] = if flipped[last] == b'0' { b'1' } else { b'0' };
    let flipped = String::from_utf8(flipped).unwrap();
    assert_eq!(run(&["connect", &t, "--pin", &flipped], None).code, 3);
    assert_eq!(
        run(
            &["connect", &t, "--pin", &wrong, "--max-version", "1.2"],
            None
        )
        .code,
        3
    );
    // A spki pin of the wrong key is refused too, and the pin kinds are not interchangeable.
    let spki_other = pin_of("p384.crt.pem", true);
    assert_eq!(run(&["connect", &t, "--pin", &spki_other], None).code, 3);
    let swapped = good.replace("sha256:", "spki-sha256:");
    assert_eq!(run(&["connect", &t, "--pin", &swapped], None).code, 3);
    // Bad pins are usage errors; --pin and --insecure exclude each other.
    for bad in ["sha256:abcd", "md5:00", "nothex", "sha256:zz"] {
        assert_eq!(run(&["connect", &t, "--pin", bad], None).code, 2, "{bad}");
    }
    assert_eq!(
        run(&["connect", &t, "--pin", &good, "--insecure"], None).code,
        2
    );
    // The default (no trust flag) refuses and says how to pin.
    let r = run(&["connect", &t], None);
    assert_eq!(r.code, 3, "{}", r.stderr);
    assert!(
        r.stderr.contains("not implemented yet") && r.stderr.contains(&format!("--pin {good}")),
        "{}",
        r.stderr
    );
    // The handshake signature is checked even when the pin matches: p256 certificate, p384 key.
    let bad = Listener::start(&[
        "listen",
        "0",
        "--cert",
        &data("p256.crt.pem"),
        "--key",
        &data("p384.pk8.pem"),
    ]);
    let bt = bad.target();
    for extra in [&[][..], &["--max-version", "1.2"][..]] {
        let mut a = vec!["connect", &bt, "--pin", &good, "--send", "x"];
        a.extend_from_slice(extra);
        let r = run(&a, None);
        assert_eq!(
            r.code, 1,
            "a signature by another key must fail {extra:?}\n{}",
            r.stderr
        );
        assert!(r.stdout.is_empty());
        let mut a = vec!["connect", &bt, "--insecure", "--send", "x"];
        a.extend_from_slice(extra);
        assert_eq!(
            run(&a, None).code,
            1,
            "--insecure does not skip the signature check {extra:?}"
        );
    }
}

#[test]
fn insecure_flag() {
    let l = Listener::p256(&[]);
    let t = target(&l);
    let good = pin_of("p256.crt.pem", false);
    // --insecure warns on every run, also with --quiet, and shows the fingerprint of every certificate.
    for extra in [&[][..], &["--quiet"][..], &["--max-version", "1.2"][..]] {
        let mut a = vec!["connect", &t, "--insecure", "--send", "x", "--idle", "100"];
        a.extend_from_slice(extra);
        let r = run(&a, None);
        assert_eq!(r.code, 0, "{}", r.stderr);
        assert!(
            r.stderr
                .contains("WARNING: --insecure: the server's certificate chain is NOT validated"),
            "{}",
            r.stderr
        );
        assert!(
            r.stderr.contains(&format!("WARNING: [0] {good}")),
            "{}",
            r.stderr
        );
    }
    // Without the flag there is no such warning and the default is to refuse.
    let r = run(&["connect", &t, "--pin", &good, "--send", "x"], None);
    assert!(!r.stderr.contains("--insecure"), "{}", r.stderr);
    assert_eq!(run(&["connect", &t], None).code, 3);
    // In JSON the warning is an event and the result says how trust was decided.
    let r = run(
        &[
            "connect",
            &t,
            "--insecure",
            "--json",
            "--send",
            "x",
            "--idle",
            "100",
        ],
        None,
    );
    let lines = json_lines(&r.stdout);
    assert_eq!(json_of(&lines, "warning").len(), 1);
    assert_eq!(
        lines.last().unwrap().get("trust").and_then(J::str),
        Some("insecure")
    );
    assert_eq!(
        json_of(&lines, "handshake")[0]
            .get("trust")
            .and_then(J::str),
        Some("insecure")
    );
    // It never changes the exit code of a failed handshake: a TLS 1.3-only server and a TLS 1.2-only client.
    let l13 = Listener::p256(&["--min-version", "1.3"]);
    let t13 = target(&l13);
    let r = run(
        &["connect", &t13, "--insecure", "--max-version", "1.2"],
        None,
    );
    assert_eq!(r.code, 1, "{}", r.stderr);
    assert!(r.stderr.contains("WARNING: --insecure"));
}

fn closed_port() -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let a = l.local_addr().unwrap().to_string();
    drop(l);
    a
}

#[test]
fn exit_codes() {
    let l = Listener::p256(&[]);
    let t = target(&l);
    // 0: success. --help of the tool and of each command is success.
    assert_eq!(
        run(
            &["connect", &t, "--insecure", "--send", "x", "--idle", "100"],
            None
        )
        .code,
        0
    );
    for c in [
        &["--help"][..],
        &["connect", "--help"],
        &["listen", "--help"],
        &["dtls", "connect", "--help"],
        &["dtls", "listen", "--help"],
        &["probe", "--help"],
        &["inspect", "--help"],
        &["cert", "--help"],
    ] {
        let r = run(c, None);
        assert_eq!(r.code, 0, "{c:?}");
        assert!(r.stdout.contains("tlskit"), "{c:?}");
    }
    // 2: usage.
    for c in [
        &[][..],
        &["frobnicate"],
        &["connect"],
        &["connect", "localhost"],
        &["connect", "localhost:0"],
        &["connect", "localhost:99999"],
        &["connect", "localhost:1", "--bogus"],
        &["connect", "localhost:1", "-x"],
        &["connect", "localhost:1", "--sni"],
        &["connect", "localhost:1", "--insecure=yes"],
        &["connect", "localhost:1", "--insecure", "--insecure"],
        &["connect", "localhost:1", "--min-version", "1.0"],
        &[
            "connect",
            "localhost:1",
            "--min-version",
            "1.3",
            "--max-version",
            "1.2",
        ],
        &["connect", "localhost:1", "--ems", "maybe"],
        &["connect", "localhost:1", "--suites", "NOPE"],
        &["connect", "localhost:1", "--groups", "x448"],
        &["connect", "localhost:1", "--timeout", "0"],
        &["connect", "localhost:1", "--send", "a", "--send-file", "b"],
        &["dtls"],
        &["dtls", "bogus"],
        &["inspect"],
        &["inspect", "a", "b"],
        &["cert"],
        &["probe", "localhost:1", "--concurrency", "0"],
    ] {
        let r = run(c, None);
        assert_eq!(r.code, 2, "{c:?}\n{}", r.stderr);
        assert!(r.stdout.is_empty() || c.contains(&"--json"), "{c:?}");
    }
    // 1: the peer refuses (a fatal alert), or the handshake is not valid.
    let l13 = Listener::p256(&["--min-version", "1.3"]);
    let r = run(
        &[
            "connect",
            &l13.target(),
            "--insecure",
            "--max-version",
            "1.2",
        ],
        None,
    );
    assert_eq!(r.code, 1, "{}", r.stderr);
    assert!(
        r.stderr.contains("(70)") || r.stderr.contains("alert"),
        "{}",
        r.stderr
    );
    // 3: trust failure.
    assert_eq!(run(&["connect", &t], None).code, 3);
    // 4: nothing listens; and a server that never answers (timeout).
    let r = run(
        &["connect", &closed_port(), "--insecure", "--timeout", "2"],
        None,
    );
    assert_eq!(r.code, 4, "{}", r.stderr);
    let mute = TcpListener::bind("127.0.0.1:0").unwrap();
    let ma = mute.local_addr().unwrap().to_string();
    let hold = std::thread::spawn(move || {
        // Silent until the client gives up by itself.
        let (mut s, _) = mute.accept().unwrap();
        s.set_read_timeout(Some(HANG)).unwrap();
        let _ = std::io::copy(&mut s, &mut std::io::sink());
    });
    let r = run(&["connect", &ma, "--insecure", "--timeout", "1"], None);
    assert_eq!(r.code, 4, "{}", r.stderr);
    assert!(r.stderr.contains("timed out"), "{}", r.stderr);
    let _ = hold.join();
    // 5: the transport ends without close_notify after the handshake.
    let rude = TcpListener::bind("127.0.0.1:0").unwrap();
    let ra = rude.local_addr().unwrap().to_string();
    let srv = std::thread::spawn(move || {
        use tlskit::p256;
        use tlskit::signer::EcdsaSigner;
        use tlskit::tls13_server::{Server, ServerConfig};
        use tlskit_io::clock::MonotonicClock;
        use tlskit_io::tcp::TcpDriver;
        let (s, _) = rude.accept().unwrap();
        let cfg = ServerConfig {
            certificate_chain: vec![vec![0x30, 3, 2, 1, 0]],
            ..ServerConfig::default()
        };
        let inputs = tlskit_io::random::server_inputs(&cfg.groups).unwrap();
        let signer = EcdsaSigner::p256(p256::SecretKey::from_random_octets(&[0x42; 32]).unwrap());
        let mut d = TcpDriver::new(
            Server::new(cfg, inputs, signer).unwrap(),
            s,
            MonotonicClock::new(),
        )
        .unwrap();
        d.handshake(HANG).unwrap();
        let _ = d.recv(HANG);
        d.send(b"partial").unwrap();
        // Dropped here: the TCP connection ends with no close_notify.
    });
    let r = run(
        &[
            "connect",
            &ra,
            "--insecure",
            "--send",
            "q",
            "--timeout",
            HANG_SECS,
        ],
        None,
    );
    srv.join().unwrap();
    assert_eq!(r.code, 5, "{}", r.stderr);
    assert_eq!(r.stdout, "partial", "what arrived is still written");
    assert!(r.stderr.contains("without close_notify"), "{}", r.stderr);
    assert!(
        r.stderr.contains("NOT verified"),
        "an opaque leaf is accepted unverified only under --insecure:\n{}",
        r.stderr
    );
}

#[test]
fn json_output() {
    let l = Listener::p256(&[]);
    let t = target(&l);
    let secret_looking = "SECRET-PAYLOAD-0123456789";
    let r = run(
        &[
            "connect",
            &t,
            "--insecure",
            "--json",
            "--send",
            secret_looking,
            "--idle",
            "100",
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    let lines = json_lines(&r.stdout);
    let events: Vec<&str> = lines
        .iter()
        .map(|j| j.get("event").and_then(J::str).unwrap())
        .collect();
    assert_eq!(events.first(), Some(&"warning"));
    assert!(
        events.contains(&"connected")
            && events.contains(&"handshake")
            && events.contains(&"data_sent")
            && events.contains(&"data_received"),
        "{events:?}"
    );
    assert_eq!(
        events.last(),
        Some(&"result"),
        "the result is the last line"
    );
    let hs = json_of(&lines, "handshake")[0];
    assert_eq!(hs.get("version").and_then(J::str), Some("TLS 1.3"));
    assert_eq!(hs.get("suite_id").and_then(J::num), Some(4865.0));
    assert_eq!(hs.get("resumed"), Some(&J::Bool(false)));
    assert_eq!(hs.get("signature").and_then(J::str), Some("verified"));
    let J::Arr(chain) = hs.get("chain").unwrap() else {
        panic!("chain")
    };
    assert_eq!(chain.len(), 1);
    assert_eq!(
        chain[0].get("subject").and_then(J::str),
        Some("OU=Unit+CN=p256.example.test")
    );
    assert_eq!(chain[0].get("display_only"), Some(&J::Bool(true)));
    assert_eq!(
        chain[0].get("sha256").and_then(J::str).map(str::len),
        Some(64)
    );
    let res = lines.last().unwrap();
    assert_eq!(res.get("outcome").and_then(J::str), Some("ok"));
    assert_eq!(res.get("exit_code").and_then(J::num), Some(0.0));
    assert_eq!(res.get("error"), Some(&J::Null));
    assert_eq!(
        res.get("bytes_sent").and_then(J::num),
        Some(secret_looking.len() as f64)
    );
    assert_eq!(
        res.get("bytes_received").and_then(J::num),
        Some(secret_looking.len() as f64)
    );
    // No application data and no secret appears anywhere in the JSON.
    assert!(!r.stdout.contains(secret_looking));
    // A failure is a result line too, with the outcome word and the exit code.
    let r = run(&["connect", &t, "--json"], None);
    assert_eq!(r.code, 3);
    let lines = json_lines(&r.stdout);
    let res = lines.last().unwrap();
    assert_eq!(res.get("outcome").and_then(J::str), Some("trust_failure"));
    assert_eq!(res.get("exit_code").and_then(J::num), Some(3.0));
    assert!(
        res.get("error")
            .and_then(J::str)
            .unwrap()
            .contains("no trust store")
    );
    assert_eq!(
        json_of(&lines, "chain").len(),
        1,
        "the chain is reported so it can be pinned"
    );
    // A server alert.
    let l13 = Listener::p256(&["--min-version", "1.3"]);
    let r = run(
        &[
            "connect",
            &l13.target(),
            "--insecure",
            "--max-version",
            "1.2",
            "--json",
        ],
        None,
    );
    let res = json_lines(&r.stdout).pop().unwrap();
    assert_eq!(res.get("outcome").and_then(J::str), Some("alert_received"));
    assert!(
        res.get("alert")
            .and_then(J::str)
            .unwrap()
            .contains("protocol_version")
    );
    // A usage error under --json is still one JSON line.
    let r = run(&["connect", "nohost", "--json"], None);
    assert_eq!(r.code, 2);
    assert_eq!(
        parse_json(r.stdout.trim())
            .unwrap()
            .get("outcome")
            .and_then(J::str),
        Some("usage")
    );
    // Resumption and the key log do not put secrets in JSON either.
    let dir = std::env::temp_dir().join(format!("tlskit-cli-json-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let kl = dir.join("k.log");
    let r = run(
        &[
            "connect",
            &t,
            "--insecure",
            "--json",
            "--keylog",
            kl.to_str().unwrap(),
            "--send",
            "x",
            "--idle",
            "100",
        ],
        None,
    );
    let log = std::fs::read_to_string(&kl).unwrap();
    for line in log.lines() {
        let secret = line.split(' ').nth(2).unwrap();
        assert!(!r.stdout.contains(secret) && !r.stderr.contains(secret));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn no_secret_reaches_stdout_or_stderr() {
    // Every secret the tool can hold (key-log values, the PSK, the main secret, the ticket) is written only to the files the
    // user named; none appears in any output, human or JSON, on success or failure.
    let dir = std::env::temp_dir().join(format!("tlskit-cli-noleak-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let l = Listener::p256(&[]);
    let t = target(&l);
    let mut outputs = String::new();
    let mut secrets: Vec<String> = Vec::new();
    for (i, extra) in [&[][..], &["--max-version", "1.2"][..]]
        .into_iter()
        .enumerate()
    {
        let kl = dir.join(format!("k{i}.log"));
        let sf = dir.join(format!("s{i}.txt"));
        for round in 0..2 {
            for json in [false, true] {
                let mut a = vec![
                    "connect",
                    &t,
                    "--insecure",
                    "--send",
                    "x",
                    "--idle",
                    "100",
                    "--keylog",
                    kl.to_str().unwrap(),
                    "--session-file",
                    sf.to_str().unwrap(),
                ];
                if json {
                    a.push("--json");
                }
                a.extend_from_slice(extra);
                let r = run(&a, None);
                assert_eq!(r.code, 0, "round {round}: {}", r.stderr);
                outputs.push_str(&r.stdout);
                outputs.push_str(&r.stderr);
            }
        }
        for line in std::fs::read_to_string(&kl).unwrap().lines() {
            secrets.push(line.split(' ').nth(2).unwrap().to_owned());
        }
        for line in std::fs::read_to_string(&sf).unwrap().lines() {
            if let Some((k, v)) = line.split_once(' ') {
                if ["psk", "main_secret", "identity", "ticket", "session_id"].contains(&k)
                    && v.len() >= 8
                {
                    secrets.push(v.to_owned());
                }
            }
        }
    }
    // Failure paths too: refused trust, a bad pin, a rejected signature.
    for a in [
        &["connect", &t][..],
        &["connect", &t, "--pin", &pin_of("p384.crt.pem", false)],
        &["connect", &t, "--json"],
    ] {
        let r = run(a, None);
        outputs.push_str(&r.stdout);
        outputs.push_str(&r.stderr);
    }
    assert!(secrets.len() >= 10);
    for s in &secrets {
        assert!(
            s.len() >= 8 && !outputs.contains(s.as_str()),
            "a secret reached the output: len {} start {}",
            s.len(),
            &s[..s.len().min(6)]
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
