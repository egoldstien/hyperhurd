//! `connect --cnsa2` and `listen --cnsa2`, and ML-DSA keys on both, against each other over loopback. The fixtures
//! `data/mldsa*` are throw-away keys and certificates made with OpenSSL 3.5.6.

// Test code: narrowing casts on small test values.
#![allow(clippy::pedantic)]

mod support;

use support::*;

fn connect(target: &str, extra: &[&str]) -> Run {
    let mut args = vec![
        "connect",
        target,
        "--send",
        "ping",
        "--idle",
        "200",
        "--timeout",
        HANG_SECS,
    ];
    args.extend_from_slice(extra);
    run(&args, None)
}

fn leaf_pin() -> String {
    pin_of("mldsa87.crt.pem", false)
}

fn assert_cnsa2_report(r: &Run) {
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert_eq!(r.stdout, "ping", "{}", r.stderr);
    for wanted in [
        "TLS_AES_256_GCM_SHA384",
        "MLKEM1024",
        "mldsa87 (verified under the leaf key)",
        "CNSA 2.0 (draft)",
        "NOT checked",
    ] {
        assert!(r.stderr.contains(wanted), "{wanted}: {}", r.stderr);
    }
}

#[test]
fn connect_and_listen_run_the_preset_with_and_without_a_client_certificate() {
    let pin = leaf_pin();
    let l = Listener::with("mldsa87", &["--cnsa2"]);
    assert_cnsa2_report(&connect(&l.target(), &["--cnsa2", "--pin", &pin]));

    let l = Listener::with("mldsa87", &["--cnsa2", "--require-client-cert"]);
    let cert = data("mldsa87.crt.pem");
    let key = data("mldsa87.pk8.pem");
    assert_cnsa2_report(&connect(
        &l.target(),
        &["--cnsa2", "--pin", &pin, "--cert", &cert, "--key", &key],
    ));
    // Without a certificate the preset client does not send an empty one.
    let r = connect(&l.target(), &["--cnsa2", "--pin", &pin]);
    assert_eq!(r.code, 1, "{}", r.stderr);
    assert_eq!(r.stdout, "");
}

#[test]
fn the_preset_fails_against_a_listener_or_client_outside_it() {
    let l = Listener::p256(&[]);
    let r = connect(
        &l.target(),
        &["--cnsa2", "--pin", &pin_of("p256.crt.pem", false)],
    );
    assert_eq!(r.code, 1, "{}", r.stderr);
    assert_eq!(r.stdout, "");

    let l = Listener::with("mldsa87", &["--cnsa2"]);
    let r = connect(&l.target(), &["--pin", &leaf_pin()]);
    assert_eq!(r.code, 1, "{}", r.stderr);
    // The same client listing the profile's algorithms gets in.
    let r = connect(
        &l.target(),
        &[
            "--pin",
            &leaf_pin(),
            "--sigalgs",
            "mldsa87",
            "--groups",
            "mlkem1024",
            "--suites",
            "TLS_AES_256_GCM_SHA384",
        ],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
}

#[test]
fn flags_that_would_change_the_preset_are_usage_errors() {
    for extra in [
        &["--insecure"][..],
        &["--min-version", "1.2"],
        &["--max-version", "1.3"],
        &["--legacy-tls", "1.0"],
        &["--fallback-scsv"],
        &["--suites", "0x1302"],
        &["--groups", "mlkem1024"],
        &["--sigalgs", "mldsa87"],
        &["--ems", "off"],
        &["--allow-missing-digest-null"],
        &["--session-file", "unused"],
    ] {
        let mut args = vec!["--cnsa2"];
        args.extend_from_slice(extra);
        let r = connect("127.0.0.1:9", &args);
        assert_eq!(r.code, 2, "{extra:?}: {}", r.stderr);
        assert!(r.stderr.contains("exclude each other"), "{}", r.stderr);
    }
    let cert = data("mldsa87.crt.pem");
    let key = data("mldsa87.pk8.pem");
    for extra in [
        &["--min-version", "1.3"][..],
        &["--max-version", "1.3"],
        &["--suites", "0x1302"],
        &["--groups", "mlkem1024"],
        &["--request-client-cert"],
    ] {
        let mut args = vec!["listen", "0", "--cert", &cert, "--key", &key, "--cnsa2"];
        args.extend_from_slice(extra);
        let r = run(&args, None);
        assert_eq!(r.code, 2, "{extra:?}: {}", r.stderr);
        assert!(r.stderr.contains("exclude each other"), "{}", r.stderr);
    }
}

#[test]
fn the_preset_needs_ml_dsa_87_keys() {
    for kind in ["mldsa65", "p256"] {
        let cert = data(&format!("{kind}.crt.pem"));
        let key = data(&format!("{kind}.pk8.pem"));
        let r = run(
            &["listen", "0", "--cnsa2", "--cert", &cert, "--key", &key],
            None,
        );
        assert_eq!(r.code, 2, "{kind}: {}", r.stderr);
        assert!(r.stderr.contains("ML-DSA-87"), "{}", r.stderr);
        let r = connect("127.0.0.1:9", &["--cnsa2", "--cert", &cert, "--key", &key]);
        assert_eq!(r.code, 2, "{kind}: {}", r.stderr);
        assert!(r.stderr.contains("ML-DSA-87"), "{}", r.stderr);
    }
}

#[test]
fn ml_dsa_keys_serve_and_authenticate_without_the_preset() {
    // TLS 1.2 is dropped from the listener's range: ML-DSA is TLS 1.3 only.
    let l = Listener::with("mldsa65", &["--require-client-cert"]);
    let pin = pin_of("mldsa65.crt.pem", false);
    let cert = data("mldsa87.crt.pem");
    let key = data("mldsa87.pk8.pem");
    let r = connect(
        &l.target(),
        &[
            "--pin",
            &pin,
            "--sigalgs",
            "mldsa65,mldsa87",
            "--cert",
            &cert,
            "--key",
            &key,
        ],
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(r.stderr.contains("mldsa65 (verified"), "{}", r.stderr);
    // Not offered by default, and not under TLS 1.2.
    assert_eq!(connect(&l.target(), &["--pin", &pin]).code, 1);
    assert_eq!(
        connect(&l.target(), &["--pin", &pin, "--max-version", "1.2"]).code,
        1
    );
    let cert = data("mldsa65.crt.pem");
    let key = data("mldsa65.pk8.pem");
    for flag in ["--max-version", "--min-version"] {
        let r = run(
            &["listen", "0", "--cert", &cert, "--key", &key, flag, "1.2"],
            None,
        );
        assert_eq!(r.code, 2, "{flag}: {}", r.stderr);
        assert!(r.stderr.contains("TLS 1.3 only"), "{}", r.stderr);
    }
}

/// `--external-psk-file` on both (RFC 9973): the PSK goes beside the certificate, under the preset and outside it; a
/// client without it is refused; and the key file's rules.
#[test]
fn connect_and_listen_use_an_external_psk_beside_the_certificate() {
    let dir = std::env::temp_dir().join(format!("tlskit-psk-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = |name: &str, line: &str| {
        let p = dir.join(name);
        std::fs::write(&p, format!("# a test key\n{line}\n")).unwrap();
        p.to_str().unwrap().to_owned()
    };
    let key = "0b".repeat(32);
    let good = file("good", &format!("gateway-7 {key} sha384"));
    let pin = leaf_pin();
    // The profile, and outside it a client told to accept the ML-DSA-87 key.
    for (profile, offer) in [
        (&["--cnsa2"][..], &["--cnsa2"][..]),
        (&[], &["--sigalgs", "mldsa87"]),
    ] {
        let mut server = vec!["--external-psk-file", &good];
        server.extend_from_slice(profile);
        let l = Listener::with("mldsa87", &server);
        let mut client = vec!["--pin", &pin, "--external-psk-file", &good];
        client.extend_from_slice(offer);
        let r = connect(&l.target(), &client);
        assert_eq!(r.code, 0, "{profile:?}: {}", r.stderr);
        assert_eq!(r.stdout, "ping", "{}", r.stderr);
        assert!(r.stderr.contains("RFC 9973"), "{}", r.stderr);
        assert!(!r.stderr.contains(&key), "the key is not printed");

        let mut without = vec!["--pin", &pin];
        without.extend_from_slice(offer);
        let r = connect(&l.target(), &without);
        assert_eq!(r.code, 1, "{}", r.stderr);
        assert_eq!(r.stdout, "");
    }
    // The file's rules, refused before the network is touched.
    let short = file("short", &format!("a {}", "0b".repeat(15)));
    let short_for_cnsa2 = file("short31", &format!("a {}", "0b".repeat(31)));
    let sha256 = file("sha256", &format!("a {key} sha256"));
    let odd = file("odd", &format!("a {key}0"));
    let two = file("two", &format!("a {key}\nb {key}"));
    let target = "127.0.0.1:9";
    for (path, extra) in [
        (&short, &[][..]),
        (&short_for_cnsa2, &["--cnsa2"]),
        (&sha256, &["--cnsa2"]),
        (&odd, &[]),
        (&two, &[]),
        (&good, &["--session-file", "unused"]),
        (&good, &["--max-version", "1.2"]),
    ] {
        let mut args = vec!["--pin", &pin, "--external-psk-file", path];
        args.extend_from_slice(extra);
        let r = connect(target, &args);
        assert_eq!(r.code, 2, "{path} {extra:?}: {}", r.stderr);
        assert!(!r.stderr.contains(&"0b".repeat(15)), "{}", r.stderr);
    }
    // The listener holds the file to the profile's length too, before it binds: the port is taken, so one that accepted
    // the file would fail to bind (another exit code) rather than serve.
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port().to_string();
    let cert = data("mldsa87.crt.pem");
    let key_file = data("mldsa87.pk8.pem");
    let args = [
        "listen",
        &port,
        "--cnsa2",
        "--cert",
        &cert,
        "--key",
        &key_file,
        "--external-psk-file",
        &short_for_cnsa2,
    ];
    let r = run(&args, None);
    assert_eq!(r.code, 2, "{}", r.stderr);
    let _ = std::fs::remove_dir_all(&dir);
}
