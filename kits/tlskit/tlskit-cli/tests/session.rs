//! Session resumption through `--session-file`: the file written by one run is used by the next, for TLS 1.3 and TLS 1.2.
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

use support::{Listener, run};

fn temp(name: &str) -> std::path::PathBuf {
    let p = std::env::temp_dir().join(format!("tlskit-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_file(&p);
    p
}

fn go(l: &Listener, file: &std::path::Path, extra: &[&str]) -> support::Run {
    let t = l.target();
    let mut a = vec![
        "connect",
        &t,
        "--insecure",
        "--send",
        "resume me",
        "--idle",
        "100",
        "--session-file",
        file.to_str().unwrap(),
    ];
    a.extend_from_slice(extra);
    run(&a, None)
}

#[test]
fn session_resumption_tls13_and_tls12() {
    let l = Listener::p256(&[]);
    for (label, extra) in [("1.3", &[][..]), ("1.2", &["--max-version", "1.2"][..])] {
        let f = temp(&format!("session-{label}"));
        // First run: a full handshake that stores a session.
        let r = go(&l, &f, extra);
        assert_eq!(
            (r.code, r.stdout.as_str()),
            (0, "resume me"),
            "{label}\n{}",
            r.stderr
        );
        assert!(
            r.stderr.contains("resumed      no") && r.stderr.contains("new session stored"),
            "{label}\n{}",
            r.stderr
        );
        assert!(r.stderr.contains("certificate chain"), "{}", r.stderr);
        let text = std::fs::read_to_string(&f).unwrap();
        assert!(text.starts_with("tlskit-session 1\nversion "), "{text}");
        // The stored file has no application data and the secret does not reach the output.
        let secret = text
            .lines()
            .find(|l| l.starts_with("psk ") || l.starts_with("main_secret "))
            .unwrap()
            .split(' ')
            .nth(1)
            .unwrap()
            .to_owned();
        assert!(!r.stderr.contains(&secret) && !r.stdout.contains(&secret));
        // Second run: resumed, no certificate exchanged, and a successor session stored.
        let r = go(&l, &f, extra);
        assert_eq!(
            (r.code, r.stdout.as_str()),
            (0, "resume me"),
            "{label}\n{}",
            r.stderr
        );
        assert!(
            r.stderr.contains("resumed      yes"),
            "{label}\n{}",
            r.stderr
        );
        assert!(r.stderr.contains("certificates none"), "{}", r.stderr);
        // And again (TLS 1.3 tickets are single use: the successor must be a fresh one).
        let r = go(&l, &f, extra);
        assert!(
            r.stderr.contains("resumed      yes"),
            "{label} third run\n{}",
            r.stderr
        );
        // The JSON says so too.
        let t = l.target();
        let mut json_args = vec![
            "connect",
            &t,
            "--insecure",
            "--json",
            "--send",
            "x",
            "--idle",
            "100",
            "--session-file",
            f.to_str().unwrap(),
        ];
        json_args.extend_from_slice(extra);
        let r = run(&json_args, None);
        let lines = support::json_lines(&r.stdout);
        let hs = lines
            .iter()
            .find(|j| j.get("event").and_then(support::J::str) == Some("handshake"))
            .unwrap();
        assert_eq!(hs.get("resumed"), Some(&support::J::Bool(true)));
        assert_eq!(hs.get("trust").and_then(support::J::str), Some("resumed"));
        let _ = std::fs::remove_file(&f);
    }
    // A server that was restarted does not know the ticket: a full handshake, not a failure.
    let f = temp("session-restart");
    let t12 = ["--max-version", "1.2"];
    {
        let first = Listener::p256(&[]);
        assert_eq!(go(&first, &f, &t12).code, 0);
    }
    let second = Listener::p256(&[]);
    let r = go(&second, &f, &t12);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(r.stderr.contains("resumed      no"), "{}", r.stderr);
    // A listener without tickets: nothing is stored.
    let nores = Listener::p256(&["--no-resume"]);
    let f2 = temp("session-none");
    let r = go(&nores, &f2, &[]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(!f2.exists(), "no ticket, no file");
    // A damaged file is a usage error, a file for another server name is ignored.
    std::fs::write(&f2, "tlskit-session 1\nversion 1.3\n").unwrap();
    assert_eq!(go(&nores, &f2, &[]).code, 2);
    let f3 = temp("session-name");
    assert_eq!(go(&second, &f3, &[]).code, 0);
    let t = second.target();
    let r = run(
        &[
            "connect",
            &t,
            "--insecure",
            "--sni",
            "other.example",
            "--send",
            "x",
            "--idle",
            "100",
            "--session-file",
            f3.to_str().unwrap(),
        ],
        None,
    );
    assert!(r.stderr.contains("resumed      no"), "{}", r.stderr);
    for p in [f, f2, f3] {
        let _ = std::fs::remove_file(p);
    }
}

fn session_version(f: &std::path::Path) -> String {
    std::fs::read_to_string(f)
        .unwrap()
        .lines()
        .nth(1)
        .unwrap()
        .to_owned()
}

/// The facade does the resumption, so the version is the server's choice and a stored session of the other version
/// is not an obstacle: it is used when the server picks its version and replaced when the server picks the other.
#[test]
fn session_file_survives_a_version_change_of_the_server() {
    let f = temp("session-fallback");
    // A server that only speaks TLS 1.2: a full handshake, a TLS 1.2 session in the file, then a resumption, with the
    // client offering both versions throughout.
    {
        let old = Listener::p256(&["--max-version", "1.2"]);
        let r = go(&old, &f, &[]);
        assert_eq!(r.code, 0, "{}", r.stderr);
        assert!(r.stderr.contains("version      TLS 1.2"), "{}", r.stderr);
        assert_eq!(session_version(&f), "version 1.2");
        let r = go(&old, &f, &[]);
        assert!(r.stderr.contains("resumed      yes"), "{}", r.stderr);
        assert!(r.stderr.contains("version      TLS 1.2"), "{}", r.stderr);
        // The same with ALPN offered: TLS 1.2 resumption with ALPN (the listener's TLS 1.2 server has none to answer).
        let r = go(&old, &f, &["--alpn", "h2,http/1.1"]);
        assert_eq!(r.code, 0, "{}", r.stderr);
        assert!(r.stderr.contains("resumed      yes"), "{}", r.stderr);
        assert!(r.stderr.contains("alpn         none"), "{}", r.stderr);
    }
    // The server is upgraded to TLS 1.3 only: the TLS 1.2 session is not usable, the handshake is a full TLS 1.3 one,
    // and the file now holds a TLS 1.3 ticket.
    let new = Listener::p256(&["--min-version", "1.3", "--alpn", "h2"]);
    let r = go(&new, &f, &["--alpn", "h2"]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stderr.contains("version      TLS 1.3") && r.stderr.contains("resumed      no"),
        "{}",
        r.stderr
    );
    assert!(r.stderr.contains("alpn         h2"), "{}", r.stderr);
    assert_eq!(session_version(&f), "version 1.3");
    let r = go(&new, &f, &["--alpn", "h2"]);
    assert!(r.stderr.contains("resumed      yes"), "{}", r.stderr);
    assert!(r.stderr.contains("alpn         h2"), "{}", r.stderr);
    // The server is downgraded again (restarted as TLS 1.2 only): the TLS 1.3 ticket is spent in vain, a full TLS 1.2
    // handshake follows, and the file holds a TLS 1.2 session.
    let old = Listener::p256(&["--max-version", "1.2"]);
    let r = go(&old, &f, &[]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stderr.contains("version      TLS 1.2") && r.stderr.contains("resumed      no"),
        "{}",
        r.stderr
    );
    assert_eq!(session_version(&f), "version 1.2");
    let _ = std::fs::remove_file(&f);
}

/// A TLS 1.3 ticket is single use: when the connection that offered it fails, the file no longer holds it. A TLS 1.2
/// session is reusable, so the same failure against a server that never saw it leaves the file alone.
#[test]
fn a_failed_connection_keeps_or_drops_the_stored_session_by_version() {
    let wrong_pin = format!("sha256:{}", "00".repeat(32));
    let fail = |l: &Listener, f: &std::path::Path| {
        let t = l.target();
        run(
            &[
                "connect",
                &t,
                "--pin",
                &wrong_pin,
                "--send",
                "x",
                "--session-file",
                f.to_str().unwrap(),
            ],
            None,
        )
    };
    // TLS 1.3: the ticket goes out in the hello, the other server cannot use it, the pin refuses the full handshake.
    let f13 = temp("session-failed-13");
    assert_eq!(
        go(&Listener::p256(&["--min-version", "1.3"]), &f13, &[]).code,
        0
    );
    assert!(f13.exists());
    let r = fail(&Listener::p256(&["--min-version", "1.3"]), &f13);
    assert_eq!(
        r.code, 3,
        "trust failure
{}",
        r.stderr
    );
    assert!(!f13.exists(), "the spent ticket is gone");
    // TLS 1.2: the session was offered, not used up.
    let f12 = temp("session-failed-12");
    assert_eq!(
        go(&Listener::p256(&["--max-version", "1.2"]), &f12, &[]).code,
        0
    );
    let before = std::fs::read_to_string(&f12).unwrap();
    let r = fail(&Listener::p256(&["--max-version", "1.2"]), &f12);
    assert_eq!(r.code, 3, "{}", r.stderr);
    assert_eq!(std::fs::read_to_string(&f12).unwrap(), before, "untouched");
    for p in [f13, f12] {
        let _ = std::fs::remove_file(p);
    }
}

/// The age of a stored ticket is the age on the file, not the age of the process: a ticket the file says was received
/// 30 seconds before the server issued it is outside the server's age window and is refused (a full handshake follows),
/// while the same file untouched resumes.
#[test]
fn a_stored_tickets_age_is_the_age_on_the_file() {
    let l = Listener::p256(&["--min-version", "1.3"]);
    let f = temp("session-age");
    assert_eq!(go(&l, &f, &[]).code, 0);
    // Control: the file as written resumes.
    let r = go(&l, &f, &[]);
    assert!(r.stderr.contains("resumed      yes"), "{}", r.stderr);
    // The aged copy of the ticket the server has just issued is not resumed.
    let text = std::fs::read_to_string(&f).unwrap();
    let aged: String = text
        .lines()
        .map(|line| match line.strip_prefix("received_unix_ms ") {
            Some(n) => format!(
                "received_unix_ms {}
",
                n.parse::<u64>().unwrap() - 30_000
            ),
            None => format!(
                "{line}
"
            ),
        })
        .collect();
    std::fs::write(&f, aged).unwrap();
    let r = go(&l, &f, &[]);
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(r.stderr.contains("resumed      no"), "{}", r.stderr);
    let _ = std::fs::remove_file(&f);
}
