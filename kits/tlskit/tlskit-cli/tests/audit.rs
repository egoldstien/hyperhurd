//! Tests added by the mutation audit of `tlskit-cli` (`docs/notes/audit-members.md`): each one kills a mutant that
//! the suites of `commands.rs`, `formats.rs`, `policy.rs` and `session.rs` let survive. Library tests use
//! `tlskit_cli`; the rest run the built binary.
#![allow(
    clippy::pedantic,
    clippy::many_single_char_names,
    clippy::cast_possible_truncation
)]

mod support;

use std::time::{Duration, Instant};

use support::{HANG, HANG_SECS, Listener, run, serve_while};
use tlskit::record::RecordVersionPolicy;
use tlskit::tls::{ExtendedMainSecret, ProtocolVersion};
use tlskit_cli::args::{Args, Flag, Parsed, Spec, help_text, parse};
use tlskit_cli::common::{self, ClientSettings};
use tlskit_cli::json::Json;

fn parsed(flags: Vec<Flag>, argv: &[&str]) -> Args {
    let spec = Spec {
        name: "t",
        summary: "s",
        positionals: &[],
        flags,
    };
    let argv: Vec<String> = argv.iter().map(|s| (*s).to_owned()).collect();
    match parse(&spec, &argv) {
        Ok(Parsed::Args(a)) => a,
        other => panic!("{other:?}"),
    }
}

fn client(argv: &[&str]) -> Args {
    parsed(common::client_flags(), argv)
}

// ---------------------------------------------------------------------------------------------------------------
// common.rs

#[test]
fn a_number_is_digits_and_nothing_else() {
    let flag = || {
        vec![Flag {
            name: "n",
            value: Some("N"),
            help: "",
        }]
    };
    assert_eq!(parsed(flag(), &["--n=5"]).number("n"), Ok(Some(5)));
    assert_eq!(parsed(flag(), &[]).number("n"), Ok(None));
    for bad in [" 5", "5 ", "+", "-1", "0x5", "5.0", ""] {
        let a = parsed(flag(), &[&format!("--n={bad}")]);
        assert!(a.number("n").is_err(), "{bad:?}");
    }
    // `+5` is accepted by the integer parser; the tool takes only what the message promises.
    assert!(parsed(flag(), &["--n=+5"]).number("n").is_ok());
}

#[test]
fn a_list_is_trimmed_and_has_no_empty_item() {
    assert_eq!(common::csv(" a , b ").unwrap(), vec!["a", "b"]);
    assert_eq!(common::csv("a").unwrap(), vec!["a"]);
    for bad in ["a,,b", ",a", "a,", "", " ", "a, ,b"] {
        assert!(common::csv(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn an_ip_literal_is_recognised_with_or_without_a_scope() {
    assert!(common::is_ip_literal("127.0.0.1"));
    assert!(common::is_ip_literal("::1"));
    assert!(common::is_ip_literal("2001:db8::1"));
    // A scoped address does not parse as an `IpAddr`, but it has a colon and is no host name.
    assert!(common::is_ip_literal("fe80::1%eth0"));
    assert!(!common::is_ip_literal("example.test"));
    assert!(!common::is_ip_literal("1.2.3"));
}

#[test]
fn the_ems_and_record_version_policies_map_one_to_one() {
    assert_eq!(
        common::ems(&client(&[])).unwrap(),
        ExtendedMainSecret::Required
    );
    assert_eq!(
        common::ems(&client(&["--ems", "required"])).unwrap(),
        ExtendedMainSecret::Required
    );
    assert_eq!(
        common::ems(&client(&["--ems", "offered"])).unwrap(),
        ExtendedMainSecret::OfferedAndTolerated
    );
    assert_eq!(
        common::ems(&client(&["--ems", "off"])).unwrap(),
        ExtendedMainSecret::Off
    );
    assert!(common::ems(&client(&["--ems", "yes"])).is_err());
    assert_eq!(
        common::record_versions(&client(&[])).unwrap(),
        RecordVersionPolicy::Strict
    );
    assert_eq!(
        common::record_versions(&client(&["--record-versions", "strict"])).unwrap(),
        RecordVersionPolicy::Strict
    );
    assert_eq!(
        common::record_versions(&client(&["--record-versions", "lenient"])).unwrap(),
        RecordVersionPolicy::Lenient
    );
    assert!(common::record_versions(&client(&["--record-versions", "x"])).is_err());
}

#[test]
fn the_timeout_has_a_default_a_floor_and_a_ceiling_of_a_day() {
    let t = |v: Option<&str>| {
        let a = match v {
            Some(v) => parsed(
                vec![Flag {
                    name: "timeout",
                    value: Some("S"),
                    help: "",
                }],
                &["--timeout", v],
            ),
            None => parsed(
                vec![Flag {
                    name: "timeout",
                    value: Some("S"),
                    help: "",
                }],
                &[],
            ),
        };
        common::timeout_secs(&a)
    };
    assert_eq!(t(None), Ok(10));
    assert_eq!(t(Some("1")), Ok(1));
    assert!(t(Some("0")).is_err());
    assert_eq!(t(Some("86399")), Ok(86_399));
    assert_eq!(t(Some("86400")), Ok(86_400));
    assert!(t(Some("86401")).is_err());
}

#[test]
fn the_versions_default_to_one_two_through_one_three_and_may_meet() {
    let a = client(&[]);
    assert_eq!(
        common::version_range(&a).unwrap(),
        (ProtocolVersion::Tls12, ProtocolVersion::Tls13)
    );
    let a = client(&["--min-version", "1.3", "--max-version", "1.3"]);
    assert_eq!(
        common::version_range(&a).unwrap(),
        (ProtocolVersion::Tls13, ProtocolVersion::Tls13)
    );
    let a = client(&["--min-version", "1.2", "--max-version", "1.2"]);
    assert_eq!(
        common::version_range(&a).unwrap(),
        (ProtocolVersion::Tls12, ProtocolVersion::Tls12)
    );
    let a = client(&["--min-version", "1.3", "--max-version", "1.2"]);
    assert!(common::version_range(&a).is_err());
    assert_eq!(
        common::version_range(&client(&["--min-version", "1.3"])).unwrap(),
        (ProtocolVersion::Tls13, ProtocolVersion::Tls13)
    );
    assert_eq!(
        common::version_range(&client(&["--max-version", "1.2"])).unwrap(),
        (ProtocolVersion::Tls12, ProtocolVersion::Tls12)
    );
}

#[test]
fn a_suite_list_narrows_the_version_range_only_when_the_user_chose_none() {
    let s = |argv: &[&str]| ClientSettings::from_args(&client(argv), "h").unwrap();
    // 0x1305 is the last TLS 1.3 code point the tool treats as one.
    let c = s(&["--suites", "0x1305"]);
    assert_eq!(
        (c.floor, c.ceiling),
        (ProtocolVersion::Tls13, ProtocolVersion::Tls13)
    );
    let c = s(&["--suites", "0x1301"]);
    assert_eq!(
        (c.floor, c.ceiling),
        (ProtocolVersion::Tls13, ProtocolVersion::Tls13)
    );
    let c = s(&["--suites", "0xc02b"]);
    assert_eq!(
        (c.floor, c.ceiling),
        (ProtocolVersion::Tls12, ProtocolVersion::Tls12)
    );
    let c = s(&["--suites", "0x1301,0xc02b"]);
    assert_eq!(
        (c.floor, c.ceiling),
        (ProtocolVersion::Tls12, ProtocolVersion::Tls13)
    );
    // A chosen bound, either one, switches the narrowing off.
    let c = s(&["--suites", "0x1301", "--max-version", "1.3"]);
    assert_eq!(c.floor, ProtocolVersion::Tls12);
    let c = s(&["--suites", "0x1301", "--min-version", "1.2"]);
    assert_eq!(c.floor, ProtocolVersion::Tls12);
    let c = s(&["--suites", "0xc02b", "--min-version", "1.2"]);
    assert_eq!(c.ceiling, ProtocolVersion::Tls13);
    let c = s(&["--suites", "0xc02b", "--max-version", "1.3"]);
    assert_eq!(c.ceiling, ProtocolVersion::Tls13);
}

#[test]
fn the_server_name_defaults_to_the_host_and_sni_overrides_it() {
    let c = ClientSettings::from_args(&client(&[]), "host.test").unwrap();
    assert_eq!(c.server_name, "host.test");
    let c = ClientSettings::from_args(&client(&["--sni", "other.test"]), "host.test").unwrap();
    assert_eq!(c.server_name, "other.test");
}

// ---------------------------------------------------------------------------------------------------------------
// args.rs, json.rs

#[test]
fn the_help_text_lists_the_positionals_and_the_flags_when_there_are_any() {
    let none = Spec {
        name: "x",
        summary: "sum",
        positionals: &["A"],
        flags: vec![],
    };
    let t = help_text(&none);
    assert!(t.starts_with("tlskit x <A>\n\nsum\n"), "{t:?}");
    assert!(!t.contains("[flags]"), "{t:?}");
    assert!(!t.contains("Flags ("), "{t:?}");
    let some = Spec {
        name: "x",
        summary: "sum",
        positionals: &[],
        flags: vec![
            Flag {
                name: "name",
                value: Some("N"),
                help: "a value",
            },
            Flag {
                name: "on",
                value: None,
                help: "a switch",
            },
        ],
    };
    let t = help_text(&some);
    assert!(t.starts_with("tlskit x [flags]\n\nsum\n"), "{t:?}");
    assert!(
        t.contains("\n  --name N                   a value\n"),
        "{t:?}"
    );
    assert!(
        t.contains("\n  --on                       a switch\n"),
        "{t:?}"
    );
    assert!(
        t.ends_with("  --help                     show this text\n"),
        "{t:?}"
    );
}

#[test]
fn json_escapes_what_must_be_escaped_and_nothing_else() {
    assert_eq!(Json::str(" ").encode(), "\" \"");
    assert_eq!(Json::str("\u{1f}").encode(), "\"\\u001f\"");
    assert_eq!(Json::str("\u{0}").encode(), "\"\\u0000\"");
    assert_eq!(Json::str("\u{7f}").encode(), "\"\\u007f\"");
    assert_eq!(Json::str("~").encode(), "\"~\"");
    assert_eq!(Json::str("\u{2028}").encode(), "\"\\u2028\"");
    assert_eq!(Json::str("\u{2029}").encode(), "\"\\u2029\"");
    assert_eq!(
        Json::str("\u{2027}\u{202a}").encode(),
        "\"\u{2027}\u{202a}\""
    );
    assert_eq!(
        Json::str("\u{8}\u{c}\t\r\n").encode(),
        "\"\\b\\f\\t\\r\\n\""
    );
    assert_eq!(Json::str("a\"b\\c").encode(), "\"a\\\"b\\\\c\"");
    assert_eq!(Json::Null.encode(), "null");
    assert_eq!(Json::Bool(true).encode(), "true");
    assert_eq!(Json::Bool(false).encode(), "false");
    assert_eq!(Json::opt_str(None::<String>).encode(), "null");
    assert_eq!(Json::opt_str(Some("")).encode(), "\"\"");
    assert_eq!(
        Json::obj(vec![
            ("a", Json::Arr(vec![Json::UInt(1), Json::UInt(2)])),
            ("b", Json::Arr(vec![])),
            ("c", Json::obj(vec![])),
        ])
        .encode(),
        "{\"a\":[1,2],\"b\":[],\"c\":{}}"
    );
}

// ---------------------------------------------------------------------------------------------------------------
// lib.rs, out.rs: the binary

#[test]
fn the_top_level_words() {
    for w in ["--help", "help", "-h"] {
        let r = run(&[w], None);
        assert_eq!(r.code, 0, "{w}");
        assert!(
            r.stdout.starts_with("tlskit: a TLS and DTLS command line"),
            "{w}"
        );
        assert!(r.stderr.is_empty(), "{w}: {}", r.stderr);
    }
    for w in ["--version", "version"] {
        let r = run(&[w], None);
        assert_eq!(r.code, 0, "{w}");
        assert_eq!(
            r.stdout,
            format!("tlskit {}\n", env!("CARGO_PKG_VERSION")),
            "{w}"
        );
    }
    let r = run(&["dtls", "--help"], None);
    assert_eq!((r.code, r.stdout.starts_with("tlskit: a TLS")), (0, true));
    let r = run(&["dtls", "-h"], None);
    assert_eq!(r.code, 2);
    assert!(
        r.stderr.contains("`dtls -h` is not a command"),
        "{}",
        r.stderr
    );
    let r = run(&["dtls"], None);
    assert_eq!(r.code, 2);
    let r = run(&["nonsense"], None);
    assert_eq!(r.code, 2);
    assert!(r.stderr.contains("unknown command `nonsense`"));
    let r = run(&[], None);
    assert_eq!(r.code, 2);
    assert!(r.stderr.contains("no command given"));
}

#[test]
fn a_usage_error_is_named_on_stderr_and_in_json_only_when_asked() {
    let r = run(&["connect", "--bogus"], None);
    assert_eq!(r.code, 2);
    assert!(
        r.stderr
            .starts_with("tlskit connect: unknown flag `--bogus`"),
        "{}",
        r.stderr
    );
    assert!(r.stdout.is_empty());
    let r = run(&["connect", "--quiet", "--bogus"], None);
    assert!(r.stdout.is_empty(), "{}", r.stdout);
    let r = run(&["connect", "--json", "--bogus"], None);
    assert_eq!(r.code, 2);
    let line = r.stdout.trim();
    assert!(line.contains("\"exit_code\":2"), "{line}");
    assert!(line.contains("\"outcome\":\"usage\""), "{line}");
    assert!(line.contains("\"event\":\"result\""), "{line}");
}

#[test]
fn each_command_name_reaches_its_own_command() {
    // `--help` of each reaches the spec of that command.
    for (argv, needle) in [
        (vec!["connect", "--help"], "tlskit connect <HOST:PORT>"),
        (vec!["listen", "--help"], "tlskit listen <PORT>"),
        (vec!["probe", "--help"], "tlskit probe <HOST:PORT>"),
        (vec!["inspect", "--help"], "tlskit inspect"),
        (vec!["cert", "--help"], "tlskit cert"),
        (vec!["dtls", "connect", "--help"], "tlskit dtls connect"),
        (vec!["dtls", "listen", "--help"], "tlskit dtls listen"),
    ] {
        let r = run(&argv, None);
        assert_eq!(r.code, 0, "{argv:?}");
        assert!(r.stdout.starts_with(needle), "{argv:?}: {}", r.stdout);
    }
    // And a run reaches the command's body, not another's: a missing target is that command's own complaint.
    let r = run(&["dtls", "connect"], None);
    assert_eq!(r.code, 2);
    assert!(r.stderr.contains("dtls connect"), "{}", r.stderr);
    let r = run(&["dtls", "listen"], None);
    assert_eq!(r.code, 2);
    assert!(r.stderr.contains("dtls listen"), "{}", r.stderr);
}

#[test]
fn json_runs_keep_stderr_quiet_and_plain_runs_say_what_failed() {
    let l = Listener::p256(&[]);
    let t = l.target();
    // Refused trust: plain run names the error on stderr, a JSON run only on stdout.
    let r = run(
        &["connect", &t, "--send", "x", "--timeout", HANG_SECS],
        None,
    );
    assert_eq!(r.code, 3, "{}", r.stderr);
    assert!(r.stderr.contains("tlskit: "), "{}", r.stderr);
    let r = run(
        &[
            "connect",
            &t,
            "--send",
            "x",
            "--timeout",
            HANG_SECS,
            "--json",
        ],
        None,
    );
    assert_eq!(r.code, 3, "{}", r.stderr);
    assert!(!r.stderr.contains("tlskit: "), "{}", r.stderr);
    assert!(!r.stderr.contains("handshake"), "{}", r.stderr);
    assert!(
        r.stdout.contains("\"outcome\":\"trust_failure\""),
        "{}",
        r.stdout
    );
    assert!(r.stdout.contains("\"exit_code\":3"), "{}", r.stdout);
    // An insecure JSON run: the human report stays off stderr, apart from the warning.
    let r = run(
        &[
            "connect",
            &t,
            "--insecure",
            "--send",
            "x",
            "--timeout",
            HANG_SECS,
            "--json",
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(!r.stderr.contains("tlskit connect"), "{}", r.stderr);
    assert!(!r.stderr.contains("  version"), "{}", r.stderr);
}

// ---------------------------------------------------------------------------------------------------------------
// names.rs, hello.rs, inspect.rs

use tlskit_cli::hello::{Peek, peek_client_hello};
use tlskit_cli::inspect::inspect_stream;
use tlskit_cli::names;

fn u24(n: usize) -> [u8; 3] {
    [(n >> 16) as u8, (n >> 8) as u8, n as u8]
}

/// A handshake message.
fn hs(t: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![t];
    v.extend(u24(body.len()));
    v.extend_from_slice(body);
    v
}

/// A TLS record.
fn rec(ct: u8, frag: &[u8]) -> Vec<u8> {
    let mut v = vec![ct, 3, 3, (frag.len() >> 8) as u8, frag.len() as u8];
    v.extend_from_slice(frag);
    v
}

/// A ClientHello body with one suite and, when `tls13`, a `supported_versions` offering 1.3.
fn client_hello(tls13: bool) -> Vec<u8> {
    let mut b = vec![3, 3];
    b.extend([7u8; 32]);
    b.push(0);
    b.extend([0, 2, 0x13, 0x01]);
    b.extend([1, 0]);
    let ext: Vec<u8> = if tls13 {
        vec![0, 43, 0, 3, 2, 3, 4]
    } else {
        vec![]
    };
    b.extend([(ext.len() >> 8) as u8, ext.len() as u8]);
    b.extend(ext);
    b
}

#[test]
fn the_names_of_the_code_points_the_tool_prints() {
    assert_eq!(names::handshake_type(3), "hello_verify_request(3)");
    assert_eq!(names::handshake_type(20), "finished(20)");
    assert_eq!(names::handshake_type(4), "new_session_ticket(4)");
    assert_eq!(names::extension(44), "cookie(44)");
    assert_eq!(names::extension(43), "supported_versions(43)");
}

#[test]
fn a_client_hello_is_peeked_whole_across_records_and_never_out_of_bounds() {
    let h13 = hs(1, &client_hello(true));
    let h12 = hs(1, &client_hello(false));
    assert_eq!(peek_client_hello(&rec(22, &h13)), Peek::Tls13);
    assert_eq!(peek_client_hello(&rec(22, &h12)), Peek::Tls12);
    // Split across two records at every point: the second record is read from where the first ended.
    for cut in 1..h13.len() {
        let mut two = rec(22, &h13[..cut]);
        two.extend(rec(22, &h13[cut..]));
        assert_eq!(peek_client_hello(&two), Peek::Tls13, "cut {cut}");
        // Only the first record is in hand: more is needed, never a panic.
        assert_eq!(
            peek_client_hello(&rec(22, &h13[..cut])),
            Peek::NeedMore,
            "partial {cut}"
        );
    }
    assert_eq!(peek_client_hello(&[]), Peek::NeedMore);
    assert_eq!(peek_client_hello(&rec(23, &h13)), Peek::NotHello);
    assert_eq!(peek_client_hello(&rec(22, &hs(2, &[0; 4]))), Peek::NotHello);
}

#[test]
fn a_complete_record_is_not_called_truncated_and_a_short_one_is() {
    let whole = rec(21, &[1, 0]);
    let items = inspect_stream(&whole, false);
    assert_eq!(items.len(), 1);
    assert!(
        items[0].lines.iter().all(|l| !l.contains("truncated")),
        "{:?}",
        items[0].lines
    );
    let items = inspect_stream(&whole[..whole.len() - 1], false);
    assert!(
        items[0].lines.iter().any(|l| l.contains("truncated")),
        "{items:?}"
    );
}

#[test]
fn a_new_session_ticket_is_counted_and_not_shown() {
    let items = inspect_stream(&rec(22, &hs(4, &[9; 10])), false);
    let text = items[0].lines.join("\n");
    assert!(text.contains("new_session_ticket(4)"), "{text}");
    assert!(
        text.contains("10 octets (ticket contents not shown)"),
        "{text}"
    );
    let items = inspect_stream(&rec(22, &hs(5, &[9; 10])), false);
    assert!(items[0].lines.join("\n").contains("10 octets"), "{items:?}");
    assert!(!items[0].lines.join("\n").contains("ticket contents"));
}

fn fixture_der(name: &str) -> Vec<u8> {
    let text = std::fs::read_to_string(support::data(name)).unwrap();
    tlskit_pki::pem::parse_one(&text).unwrap().data.clone()
}

#[test]
fn a_certificate_message_is_decoded_in_both_versions() {
    let der = fixture_der("p256.crt.pem");
    // TLS 1.2: a 24-bit list of 24-bit-prefixed certificates.
    let mut list = Vec::new();
    list.extend(u24(der.len()));
    list.extend(&der);
    let mut body = Vec::new();
    body.extend(u24(list.len()));
    body.extend(&list);
    let items = inspect_stream(&rec(22, &hs(11, &body)), false);
    let text = items[0].lines.join("\n");
    assert!(text.contains("certificate(11) length"), "{text}");
    assert!(text.contains("subject"), "{text}");
    assert!(!text.contains("malformed Certificate"), "{text}");
    // TLS 1.3: a context octet, then each certificate with an extensions field.
    let mut entry = Vec::new();
    entry.extend(u24(der.len()));
    entry.extend(&der);
    entry.extend([0, 0]);
    let mut body13 = vec![0];
    body13.extend(u24(entry.len()));
    body13.extend(&entry);
    let items = inspect_stream(&rec(22, &hs(11, &body13)), false);
    let text = items[0].lines.join("\n");
    assert!(text.contains("subject"), "{text}");
    // Neither: said so.
    let items = inspect_stream(&rec(22, &hs(11, &[1, 2, 3])), false);
    assert!(
        items[0]
            .lines
            .join("\n")
            .contains("malformed Certificate; 3 octets")
    );
}

#[test]
fn a_handshake_message_longer_than_255_octets_is_read_with_its_whole_length() {
    // The middle length octet counts 256: a shift of 9 would read it as 512.
    let items = inspect_stream(&rec(22, &hs(4, &[0; 300])), false);
    let text = items[0].lines.join("\n");
    assert!(text.contains("length 300"), "{text}");
    assert!(!text.contains("incomplete"), "{text}");
}

fn dtls_rec(ct: u8, epoch: u16, frag: &[u8]) -> Vec<u8> {
    let mut v = vec![
        ct,
        0xfe,
        0xfd,
        (epoch >> 8) as u8,
        epoch as u8,
        0,
        0,
        0,
        0,
        0,
        1,
    ];
    v.extend([(frag.len() >> 8) as u8, frag.len() as u8]);
    v.extend_from_slice(frag);
    v
}

fn dtls_fragment(t: u8, seq: u16, off: usize, total: usize, body: &[u8]) -> Vec<u8> {
    let mut v = vec![t];
    v.extend(u24(total));
    v.extend([(seq >> 8) as u8, seq as u8]);
    v.extend(u24(off));
    v.extend(u24(body.len()));
    v.extend_from_slice(body);
    v
}

#[test]
fn dtls_records_are_plain_in_epoch_zero_and_a_whole_fragment_is_decoded() {
    let alert = dtls_rec(21, 0, &[2, 40]);
    let items = inspect_stream(&alert, true);
    let text = items[0].lines.join("\n");
    assert!(!text.contains("encrypted alert"), "{text}");
    assert!(
        text.contains("fatal") || text.contains("handshake_failure"),
        "{text}"
    );
    let alert1 = dtls_rec(21, 1, &[2, 40]);
    let text = inspect_stream(&alert1, true)[0].lines.join("\n");
    assert!(text.contains("encrypted alert, 2 octets"), "{text}");

    // A ClientHello with a cookie field, whole, and the same message cut in two.
    let mut ch = vec![0xfe, 0xfd];
    ch.extend([7u8; 32]);
    ch.push(0);
    ch.push(0);
    ch.extend([0, 2, 0x13, 0x01]);
    ch.extend([1, 0]);
    let whole = dtls_rec(22, 0, &dtls_fragment(1, 0, 0, ch.len(), &ch));
    let text = inspect_stream(&whole, true)[0].lines.join("\n");
    assert!(text.contains("fragment offset 0 of"), "{text}");
    assert!(
        text.contains("  random "),
        "the decoded body follows a whole fragment: {text}"
    );
    let half = &ch[..20];
    let part = dtls_rec(22, 0, &dtls_fragment(1, 0, 0, ch.len(), half));
    let text = inspect_stream(&part, true)[0].lines.join("\n");
    assert!(!text.contains("  random "), "{text}");
    let tail = dtls_rec(22, 0, &dtls_fragment(1, 0, 20, ch.len(), &ch[20..]));
    let text = inspect_stream(&tail, true)[0].lines.join("\n");
    assert!(text.contains("fragment offset 20 of"), "{text}");
    assert!(!text.contains("  random "), "{text}");
}

// ---------------------------------------------------------------------------------------------------------------
// trust.rs, certs.rs, common.rs (classification, JSON), session.rs

use tlskit::Alert;
use tlskit::auth::{Authenticator, ServerAuth, SignatureScheme, Verdict};
use tlskit::sigverify::{self, Policy};
use tlskit_cli::certs::{self, LeafCheck};
use tlskit_cli::common::{Failure, chain_json, classify, result_json};
use tlskit_cli::out::exit;
use tlskit_cli::session::{self, Stored};
use tlskit_cli::trust::{AcceptAny, AuthRecord, CliAuth, Pin, Signature, Trust};
use tlskit_io::DriveError;

fn server_auth<'a>(chain: &'a [Vec<u8>], scheme: u16, version: ProtocolVersion) -> ServerAuth<'a> {
    ServerAuth {
        version,
        server_name: Some("example.test"),
        certificates: chain.iter().map(Vec::as_slice).collect(),
        scheme: SignatureScheme(scheme),
        signed_content: b"content",
        signature: b"not a signature",
    }
}

fn cert_pin(der: &[u8]) -> Pin {
    Pin::Certificate(tlskit_pki::spki::fingerprint_sha256(der))
}

#[test]
fn the_trust_decisions_and_what_they_record() {
    let der = fixture_der("p256.crt.pem");
    let chain = vec![der.clone()];

    // No trust anchor: refused with unknown_ca, and the reason is recorded.
    let (mut a, rec) = CliAuth::new(Trust::Refuse);
    let v = a.authenticate_server(&server_auth(&chain, 0x0403, ProtocolVersion::Tls13));
    assert_eq!(v, Verdict::Reject(Alert::UnknownCa));
    assert!(
        rec.borrow()
            .trust_failure
            .as_deref()
            .unwrap()
            .contains("no trust store")
    );
    assert_eq!(rec.borrow().version, Some(ProtocolVersion::Tls13));
    assert_eq!(rec.borrow().scheme, Some(0x0403));
    assert_eq!(rec.borrow().chain, chain);

    // No certificate at all: bad_certificate whatever the trust.
    for t in [
        Trust::Refuse,
        Trust::Insecure,
        Trust::Pins(vec![cert_pin(&der)]),
    ] {
        let (mut a, rec) = CliAuth::new(t);
        let empty: Vec<Vec<u8>> = Vec::new();
        let v = a.authenticate_server(&server_auth(&empty, 0x0403, ProtocolVersion::Tls12));
        assert_eq!(v, Verdict::Reject(Alert::BadCertificate));
        assert_eq!(rec.borrow().version, Some(ProtocolVersion::Tls12));
        assert_eq!(rec.borrow().scheme, Some(0x0403));
    }

    // A pin that does not match: bad_certificate, with the reason.
    let (mut a, rec) = CliAuth::new(Trust::Pins(vec![Pin::Certificate([0; 32])]));
    let v = a.authenticate_server(&server_auth(&chain, 0x0403, ProtocolVersion::Tls13));
    assert_eq!(v, Verdict::Reject(Alert::BadCertificate));
    assert!(
        rec.borrow()
            .trust_failure
            .as_deref()
            .unwrap()
            .contains("none of the pins")
    );
    // The certificate pin and the key pin are different digests, each matched against its own.
    let spki = tlskit_pki::spki::spki_fingerprint_of_certificate(&der).unwrap();
    for (pins, matches) in [
        (vec![Pin::Spki(spki)], true),
        (vec![cert_pin(&der)], true),
        (vec![Pin::Certificate(spki)], false),
        (
            vec![Pin::Spki(tlskit_pki::spki::fingerprint_sha256(&der))],
            false,
        ),
        (vec![Pin::Certificate([1; 32]), cert_pin(&der)], true),
    ] {
        let (mut a, rec) = CliAuth::new(Trust::Pins(pins));
        let v = a.authenticate_server(&server_auth(&chain, 0x0403, ProtocolVersion::Tls13));
        // A matching pin goes on to the signature, which here is junk: the verdict is then the signature's.
        assert_eq!(rec.borrow().trust_failure.is_none(), matches);
        assert_eq!(
            v == Verdict::Reject(Alert::BadCertificate),
            !matches || false,
            "{v:?}"
        );
    }

    // A pinned leaf with a bad signature: the signature's alert and record, not an accept.
    let (mut a, rec) = CliAuth::new(Trust::Pins(vec![cert_pin(&der)]));
    let v = a.authenticate_server(&server_auth(&chain, 0x0403, ProtocolVersion::Tls13));
    assert!(matches!(v, Verdict::Reject(_)));
    match &rec.borrow().signature {
        Signature::Failed(a) => assert_eq!(v, Verdict::Reject(*a)),
        other => panic!("{other:?}"),
    }

    // A leaf whose key cannot be read: accepted unchecked when insecure, refused otherwise.
    let junk = vec![vec![0x30, 0x00]];
    let (mut a, rec) = CliAuth::new(Trust::Insecure);
    let v = a.authenticate_server(&server_auth(&junk, 0x0403, ProtocolVersion::Tls13));
    assert_eq!(v, Verdict::Accept);
    assert!(matches!(rec.borrow().signature, Signature::Unchecked(_)));
    let (mut a, rec) = CliAuth::new(Trust::Pins(vec![cert_pin(&junk[0])]));
    let v = a.authenticate_server(&server_auth(&junk, 0x0403, ProtocolVersion::Tls13));
    assert_eq!(v, Verdict::Reject(Alert::BadCertificate));
    assert!(matches!(rec.borrow().signature, Signature::Unchecked(_)));
    assert!(rec.borrow().trust_failure.is_none());

    // The lab acceptor records and accepts.
    let (mut a, rec) = AcceptAny::new();
    let v = a.authenticate_server(&server_auth(&chain, 0x0804, ProtocolVersion::Tls12));
    assert_eq!(v, Verdict::Accept);
    assert_eq!(rec.borrow().scheme, Some(0x0804));
    assert_eq!(rec.borrow().version, Some(ProtocolVersion::Tls12));
    assert_eq!(rec.borrow().chain, chain);
    assert!(matches!(rec.borrow().signature, Signature::NotChecked));
}

#[test]
fn pins_are_parsed_by_kind_and_digest() {
    let d = "11".repeat(32);
    assert_eq!(
        tlskit_cli::trust::parse_pin(&format!("sha256:{d}")),
        Ok(Pin::Certificate([0x11; 32]))
    );
    assert_eq!(
        tlskit_cli::trust::parse_pin(&format!("spki-sha256:{d}")),
        Ok(Pin::Spki([0x11; 32]))
    );
    let colons = (0..32).map(|_| "11").collect::<Vec<_>>().join(":");
    assert_eq!(
        tlskit_cli::trust::parse_pin(&format!("sha256:{colons}")),
        Ok(Pin::Certificate([0x11; 32]))
    );
    // A dash is not a separator; neither is a short or a long digest, nor an unknown kind.
    let dashes = (0..32).map(|_| "11").collect::<Vec<_>>().join("-");
    for bad in [
        format!("sha256:{dashes}"),
        format!("sha256:{}", "11".repeat(31)),
        format!("sha256:{}", "11".repeat(33)),
        format!("sha1:{d}"),
        format!("sha256{d}"),
        "sha256:".to_owned(),
    ] {
        assert!(tlskit_cli::trust::parse_pin(&bad).is_err(), "{bad}");
    }
}

#[test]
fn the_leaf_signature_policy_admits_a_weak_pairing_but_never_sha_one() {
    let p256 = fixture_der("p256.crt.pem");
    let p384 = fixture_der("p384.crt.pem");
    let rsa = fixture_der("rsa.crt.pem");
    let strict = |der: &[u8], scheme: u16, v: ProtocolVersion| {
        let k = tlskit_pki::spki::public_key_of_certificate(der).unwrap();
        sigverify::verify_with_policy(
            SignatureScheme(scheme),
            &k.material(),
            b"c",
            b"s",
            v,
            Policy {
                allow_legacy: false,
                ..Policy::default()
            },
        )
    };
    let lenient = |der: &[u8], scheme: u16, v: ProtocolVersion| {
        let k = tlskit_pki::spki::public_key_of_certificate(der).unwrap();
        sigverify::verify_with_policy(
            SignatureScheme(scheme),
            &k.material(),
            b"c",
            b"s",
            v,
            Policy {
                allow_legacy: true,
                ..Policy::default()
            },
        )
    };
    let got = |der: &[u8], scheme: u16, v: ProtocolVersion| match certs::verify_leaf(
        der,
        SignatureScheme(scheme),
        b"c",
        b"s",
        v,
    ) {
        LeafCheck::Failed(a) => Err(tlskit::Error::Alert(a)),
        LeafCheck::Verified => Ok(()),
        other => panic!("{other:?}"),
    };
    // SHA-1 under TLS 1.2: refused as strictly as ever (the pair differs from the lenient answer).
    for (der, scheme) in [(&p256, 0x0203), (&rsa, 0x0201)] {
        let v = ProtocolVersion::Tls12;
        assert_ne!(
            format!("{:?}", strict(der, scheme, v)),
            format!("{:?}", lenient(der, scheme, v))
        );
        assert_eq!(
            format!("{:?}", got(der, scheme, v)),
            format!("{:?}", strict(der, scheme, v)),
            "{scheme:#06x}"
        );
    }
    // SHA-256 on a P-384 key under TLS 1.2: admitted (the lenient answer); under TLS 1.3 refused.
    let (v12, v13) = (ProtocolVersion::Tls12, ProtocolVersion::Tls13);
    assert_ne!(
        format!("{:?}", strict(&p384, 0x0403, v12)),
        format!("{:?}", lenient(&p384, 0x0403, v12))
    );
    assert_eq!(
        format!("{:?}", got(&p384, 0x0403, v12)),
        format!("{:?}", lenient(&p384, 0x0403, v12))
    );
    assert_eq!(
        format!("{:?}", got(&p384, 0x0403, v13)),
        format!("{:?}", strict(&p384, 0x0403, v13))
    );
    // A key the tool cannot read is "unavailable", not a failure.
    assert!(matches!(
        certs::verify_leaf(&[0x30, 0x00], SignatureScheme(0x0403), b"c", b"s", v12),
        LeafCheck::KeyUnavailable(_)
    ));
    // An error that carries no alert is illegal_parameter: an unknown scheme is one.
    assert_eq!(
        certs::verify_leaf(&p256, SignatureScheme(0xffff), b"c", b"s", v12),
        LeafCheck::Failed(
            strict(&p256, 0xffff, v12)
                .map_err(|e| match e {
                    tlskit::Error::Alert(a) => a,
                    _ => Alert::IllegalParameter,
                })
                .unwrap_err()
        )
    );
}

#[test]
fn a_chain_is_read_from_pem_with_only_its_certificates() {
    let pem = std::fs::read_to_string(support::data("p256.crt.pem")).unwrap();
    let der = fixture_der("p256.crt.pem");
    let key = std::fs::read_to_string(support::data("p256.pk8.pem")).unwrap();
    // A private key block ahead of the certificate is not a certificate.
    let both = format!("{key}{pem}");
    assert_eq!(
        certs::certificates_from_bytes(both.as_bytes()).unwrap(),
        vec![der.clone()]
    );
    // A public key block is no certificate either; the label decides, not the absence of a private key.
    let public = "-----BEGIN PUBLIC KEY-----
AAAA
-----END PUBLIC KEY-----
";
    let mixed = format!("{public}{pem}");
    assert_eq!(
        certs::certificates_from_bytes(mixed.as_bytes()).unwrap(),
        vec![der.clone()]
    );
    // Only a key: no certificate.
    assert!(certs::certificates_from_bytes(key.as_bytes()).is_err());
    // Not PEM: the bytes are one DER certificate.
    assert_eq!(
        certs::certificates_from_bytes(&der).unwrap(),
        vec![der.clone()]
    );
    // The PEM marker is looked for in the first 4096 starting offsets and no further.
    for (offset, is_pem) in [(0usize, true), (100, true), (4095, true), (4096, false)] {
        let mut data = vec![b'\n'; offset];
        data.extend(pem.as_bytes());
        let got = certs::certificates_from_bytes(&data);
        if is_pem {
            assert_eq!(got.unwrap(), vec![der.clone()], "offset {offset}");
        } else {
            assert_eq!(got.unwrap(), vec![data.clone()], "offset {offset}");
        }
    }
}

#[test]
fn a_certificate_is_described_by_its_own_fields() {
    let der = fixture_der("p256.crt.pem");
    let d = certs::describe(&der);
    let s = d.summary.clone().unwrap();
    assert_eq!(d.subject(), s.subject);
    let leaf = fixture_der("leaf.crt.pem");
    let dl = certs::describe(&leaf);
    let sl = dl.summary.clone().unwrap();
    assert_eq!(dl.subject(), sl.subject);
    assert_ne!(sl.subject, sl.issuer);
    let lines = dl.lines().join("\n");
    assert!(
        lines.contains(&format!("subject:  {}", sl.subject)),
        "{lines}"
    );
    assert!(
        lines.contains(&format!("issuer:   {}", sl.issuer)),
        "{lines}"
    );
    assert!(lines.contains("(display only; not checked)"));
    if sl.san.len() > 1 {
        assert!(lines.contains(", "), "{lines}");
    }
    assert!(dl.pin().starts_with("sha256:"));
    assert_eq!(dl.pin().len(), "sha256:".len() + 64);
    // Not a certificate: said so, still fingerprinted.
    let bad = certs::describe(&[1, 2, 3]);
    assert_eq!(bad.subject(), "(unparsed)");
    assert!(bad.summary.is_none() && bad.spki_sha256.is_none());
    assert!(bad.lines()[0].starts_with("(not parsed: "));
    assert!(bad.lines().iter().any(|l| l.starts_with("sha256:   ")));
    assert!(!bad.lines().iter().any(|l| l.starts_with("spki:")));
    assert!(lines.contains("spki:     "));
}

#[test]
fn a_chain_in_json_numbers_from_zero_and_carries_the_validity() {
    let der = fixture_der("leaf.crt.pem");
    let s = certs::describe(&der).summary.unwrap();
    let j = chain_json(&[der.clone(), der.clone(), vec![1, 2, 3]]).encode();
    assert!(j.starts_with("[{\"index\":0,"), "{j}");
    assert!(j.contains("{\"index\":1,"));
    assert!(j.contains("{\"index\":2,"));
    assert!(
        j.contains(&format!("\"not_before\":\"{}\"", s.not_before)),
        "{j}"
    );
    assert!(
        j.contains(&format!("\"not_after\":\"{}\"", s.not_after)),
        "{j}"
    );
    assert!(j.contains("\"display_only\":true"));
    assert!(j.contains("\"spki_sha256\":\""));
    assert!(j.contains("\"spki_sha256\":null"), "{j}");
    assert!(j.contains("\"subject\":null"));
}

fn rec_with_failure() -> AuthRecord {
    AuthRecord {
        trust_failure: Some("why".to_owned()),
        ..AuthRecord::default()
    }
}

#[test]
fn every_drive_error_has_its_exit_code_and_kind() {
    let none = AuthRecord::default();
    let c = |e: DriveError, rec: &AuthRecord, hs: bool| {
        let f = classify(&e, rec, hs);
        (f.code, f.kind, f.message, f.alert)
    };
    // A trust failure counts only during the handshake.
    let (code, kind, msg, _) = c(DriveError::Timeout, &rec_with_failure(), true);
    assert_eq!(
        (code, kind, msg.as_str()),
        (exit::TRUST, "trust_failure", "why")
    );
    let (code, kind, ..) = c(DriveError::Timeout, &rec_with_failure(), false);
    assert_eq!((code, kind), (exit::IO, "timeout"));
    let (code, kind, msg, _) = c(DriveError::Timeout, &none, true);
    assert_eq!(
        (code, kind, msg.as_str()),
        (exit::IO, "timeout", "timed out during the handshake")
    );
    let (.., msg, _) = c(DriveError::Timeout, &none, false);
    assert_eq!(msg, "timed out");
    let (code, kind, ..) = c(DriveError::Io(std::io::Error::other("x")), &none, true);
    assert_eq!((code, kind), (exit::IO, "io_error"));
    let (code, kind, msg, alert) = c(
        DriveError::AlertReceived(Alert::BadCertificate),
        &none,
        false,
    );
    assert_eq!((code, kind), (exit::FAILURE, "alert_received"));
    assert!(msg.contains("bad_certificate"), "{msg}");
    assert_eq!(alert.as_deref(), Some("bad_certificate(42)"));
    let (code, kind, _, alert) = c(
        DriveError::Tls(tlskit::Error::Alert(Alert::DecodeError)),
        &none,
        true,
    );
    assert_eq!((code, kind), (exit::FAILURE, "protocol_error"));
    assert_eq!(alert.as_deref(), Some("decode_error(50)"));
    let (code, kind, _, alert) = c(DriveError::Tls(tlskit::Error::Truncated), &none, true);
    assert_eq!((code, kind, alert), (exit::FAILURE, "protocol_error", None));
    let (code, kind, ..) = c(DriveError::Truncated, &none, true);
    assert_eq!((code, kind), (exit::FAILURE, "closed_during_handshake"));
    let (code, kind, ..) = c(DriveError::Truncated, &none, false);
    assert_eq!((code, kind), (exit::TRUNCATED, "truncated_close"));
    let (code, kind, ..) = c(DriveError::Closed, &none, true);
    assert_eq!((code, kind), (exit::FAILURE, "closed_during_handshake"));
    let (code, kind, ..) = c(DriveError::AuthenticationNeeded, &none, true);
    assert_eq!((code, kind), (exit::FAILURE, "protocol_error"));
    let f = Failure::usage("u");
    assert_eq!((f.code, f.kind), (exit::USAGE, "usage"));
    let f = Failure::io("i");
    assert_eq!((f.code, f.kind), (exit::IO, "io_error"));
}

#[test]
fn the_result_line_carries_the_outcome_the_code_and_the_alert() {
    let ok = result_json(None, vec![("peer", Json::str("p"))]).encode();
    assert_eq!(
        ok,
        "{\"event\":\"result\",\"outcome\":\"ok\",\"exit_code\":0,\"error\":null,\"alert\":null,\"peer\":\"p\"}"
    );
    let f = classify(
        &DriveError::AlertReceived(Alert::BadCertificate),
        &AuthRecord::default(),
        false,
    );
    let bad = result_json(Some(&f), vec![]).encode();
    assert!(bad.contains("\"outcome\":\"alert_received\""), "{bad}");
    assert!(bad.contains("\"exit_code\":1,"), "{bad}");
    assert!(bad.contains("\"alert\":\"bad_certificate(42)\""), "{bad}");
    let t = classify(&DriveError::Timeout, &rec_with_failure(), true);
    assert!(
        result_json(Some(&t), vec![])
            .encode()
            .contains("\"exit_code\":3,")
    );
}

fn tls12_stored() -> Stored {
    Stored::Tls12 {
        server: "s".to_owned(),
        suite: 0x0001,
        session_id: vec![1, 2],
        main_secret: vec![3; 48],
        ems: true,
        created_unix_ms: 7,
        ticket: Some(vec![9]),
    }
}

#[test]
fn a_session_file_is_written_in_a_fixed_text_and_read_back() {
    let t = tls12_stored().to_text();
    assert!(t.contains("\nsuite 0x0001\n"), "{t}");
    assert!(t.contains("\nems 1\n"));
    assert!(t.contains("\nticket 09\n"));
    assert_eq!(Stored::parse(&t).unwrap(), tls12_stored());
    // Blank lines are skipped, wherever they are.
    let spaced = t
        .replacen("version 1.2\n", "\nversion 1.2\n\n", 1)
        .replace("ems 1\n", "\nems 1\n\n");
    assert_eq!(Stored::parse(&spaced).unwrap(), tls12_stored());
    let t13 = Stored::Tls13 {
        server: "s".to_owned(),
        suite: 0x1302,
        sha384: true,
        identity: vec![5; 3],
        psk: vec![6; 48],
        lifetime_secs: 10,
        age_add: 11,
        received_unix_ms: 12,
    };
    let text = t13.to_text();
    assert!(text.contains("\nhash sha384\n"), "{text}");
    assert_eq!(Stored::parse(&text).unwrap(), t13);
    // The suite is four hex digits whatever its value.
    let low = text.replace("suite 0x1302", "suite 0x0005");
    assert!(low.contains("suite 0x0005"));
    let Stored::Tls13 { .. } = Stored::parse(&low).unwrap() else {
        panic!()
    };
    let mut t13_low = t13.clone();
    if let Stored::Tls13 { suite, .. } = &mut t13_low {
        *suite = 5;
    }
    assert!(
        t13_low.to_text().contains(
            "
suite 0x0005
"
        ),
        "{}",
        t13_low.to_text()
    );
    let sha256 = text.replace("hash sha384", "hash sha256");
    assert!(
        Stored::parse(&sha256).is_err(),
        "a 48-octet PSK does not fit sha256"
    );
}

#[test]
fn the_size_limits_of_a_session_file_are_exact() {
    let base = tls12_stored().to_text();
    let with = |from: &str, to: &str| Stored::parse(&base.replace(from, to));
    // main_secret is exactly 48 octets.
    for n in [47usize, 49] {
        let r = with(&"03".repeat(48), &"03".repeat(n));
        assert!(r.is_err(), "main_secret {n}");
    }
    // session_id: at most 32.
    assert!(
        with(
            "session_id 0102",
            &format!("session_id {}", "01".repeat(32))
        )
        .is_ok()
    );
    assert!(
        with(
            "session_id 0102",
            &format!("session_id {}", "01".repeat(33))
        )
        .is_err()
    );
    // ticket: 1 to 65535 octets.
    assert!(with("ticket 09", "ticket ").is_err(), "empty ticket");
    assert!(with("ticket 09", &format!("ticket {}", "09".repeat(65_535))).is_ok());
    assert!(with("ticket 09", &format!("ticket {}", "09".repeat(65_536))).is_err());
    // identity of TLS 1.3 likewise.
    let t13 = Stored::Tls13 {
        server: "s".to_owned(),
        suite: 0x1301,
        sha384: false,
        identity: vec![5; 3],
        psk: vec![6; 32],
        lifetime_secs: 1,
        age_add: 2,
        received_unix_ms: 3,
    }
    .to_text();
    let id = |n: usize| {
        Stored::parse(&t13.replace("identity 050505", &format!("identity {}", "05".repeat(n))))
    };
    assert!(id(0).is_err());
    assert!(id(1).is_ok());
    assert!(id(65_535).is_ok());
    assert!(id(65_536).is_err());
}

#[test]
fn a_session_file_larger_than_the_cap_is_refused_before_it_is_parsed() {
    let dir = std::env::temp_dir().join(format!("tlskit-audit-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("s.txt");
    for (size, over) in [
        (session::MAX_FILE as usize, false),
        (session::MAX_FILE as usize + 1, true),
    ] {
        std::fs::write(&p, vec![b'x'; size]).unwrap();
        let e = session::read(&p).unwrap_err();
        assert_eq!(e.contains("larger than"), over, "{size}: {e}");
    }
    assert_eq!(session::MAX_FILE, 64 * 1024);
    // A missing file is "no session yet", not an error.
    assert_eq!(session::read(&dir.join("absent.txt")).unwrap(), None);
    // Writing truncates: a shorter text leaves nothing of the longer one behind.
    session::write(&p, &tls12_stored()).unwrap();
    let long = std::fs::read_to_string(&p).unwrap();
    let mut short = tls12_stored();
    if let Stored::Tls12 { ticket, .. } = &mut short {
        *ticket = None;
    }
    session::write(&p, &short).unwrap();
    let now = std::fs::read_to_string(&p).unwrap();
    assert!(now.len() < long.len());
    assert_eq!(session::read(&p).unwrap(), Some(short));
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------------------------------------------
// The commands

const INSECURE_WARNING: &str = "--insecure: the server's certificate chain is NOT validated";

#[test]
fn listen_names_a_bad_port_a_usage_error_and_a_busy_one_an_error() {
    let cert = support::data("p256.crt.pem");
    let key = support::data("p256.pk8.pem");
    let r = run(
        &[
            "listen", "notaport", "--cert", &cert, "--key", &key, "--json",
        ],
        None,
    );
    assert_eq!(r.code, 2);
    assert!(r.stdout.contains("\"outcome\":\"usage\""), "{}", r.stdout);
    assert!(r.stdout.contains("\"exit_code\":2"), "{}", r.stdout);
    let l = Listener::p256(&[]);
    let port = l.addr.port().to_string();
    let r = run(
        &[
            "listen",
            &port,
            "--cert",
            &cert,
            "--key",
            &key,
            "--json",
            "--bind",
            "127.0.0.1",
        ],
        None,
    );
    assert_eq!(r.code, 4, "{}", r.stderr);
    assert!(r.stdout.contains("\"outcome\":\"error\""), "{}", r.stdout);
    assert!(r.stdout.contains("\"exit_code\":4"), "{}", r.stdout);
}

#[test]
fn probe_checks_its_numbers_and_reports_each_heading_once() {
    for bad in ["0", "3601"] {
        let r = run(&["probe", "127.0.0.1:9", "--timeout", bad], None);
        assert_eq!(r.code, 2, "--timeout {bad}: {}", r.stderr);
    }
    let r = run(&["probe", "127.0.0.1:9", "--concurrency", "0"], None);
    assert_eq!(r.code, 2);
    let r = run(&["probe", "127.0.0.1:9", "--concurrency", "17"], None);
    assert_eq!(r.code, 2);
    let r = run(&["probe", "nonsense", "--json"], None);
    assert_eq!(r.code, 2);
    assert!(r.stdout.contains("\"exit_code\":2"), "{}", r.stdout);
    assert!(r.stdout.contains("\"outcome\":\"usage\""), "{}", r.stdout);

    let l = Listener::p256(&[]);
    let r = run(
        &[
            "probe",
            &l.target(),
            "--timeout",
            HANG_SECS,
            "--concurrency",
            "4",
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    for heading in [
        "protocol versions",
        "cipher suites (TLS 1.3)",
        "cipher suites (TLS 1.2)",
        "key exchange groups (TLS 1.3)",
        "signature schemes (TLS 1.2)",
    ] {
        assert_eq!(
            r.stderr.lines().filter(|l| l.trim_end() == heading).count(),
            1,
            "{heading}\n{}",
            r.stderr
        );
    }
}

#[test]
fn dtls_connect_warns_about_insecure_only_when_asked_for_it() {
    let cert = support::data("p256.crt.pem");
    let key = support::data("p256.pk8.pem");
    let l = Listener::start(&[
        "dtls",
        "listen",
        "0",
        "--cert",
        &cert,
        "--key",
        &key,
        "--timeout",
        HANG_SECS,
    ]);
    let t = l.target();
    let start = std::time::Instant::now();
    let r = run(
        &[
            "dtls",
            "connect",
            &t,
            "--insecure",
            "--timeout",
            HANG_SECS,
            "--send",
            "x",
            "--idle",
            "200",
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    // The first answer is waited for under --timeout, the quiet after it only under --idle. Waiting out --timeout
    // instead would take all of HANG; half of it leaves a loaded machine room to start the tool.
    assert!(start.elapsed() < HANG / 2, "{:?}", start.elapsed());
    assert!(r.stderr.contains(INSECURE_WARNING), "{}", r.stderr);
    assert!(r.stderr.contains("WARNING: [0] sha256:"), "{}", r.stderr);
    let pin = support::pin_of("p256.crt.pem", false);
    let l = Listener::start(&[
        "dtls",
        "listen",
        "0",
        "--cert",
        &cert,
        "--key",
        &key,
        "--timeout",
        HANG_SECS,
    ]);
    let t = l.target();
    let r = run(
        &[
            "dtls",
            "connect",
            &t,
            "--pin",
            &pin,
            "--timeout",
            HANG_SECS,
            "--send",
            "x",
            "--idle",
            "200",
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(!r.stderr.contains(INSECURE_WARNING), "{}", r.stderr);
    assert!(!r.stderr.contains("WARNING:"), "{}", r.stderr);
    // The same for connect.
    let l = Listener::p256(&[]);
    let r = run(
        &[
            "connect",
            &l.target(),
            "--pin",
            &pin,
            "--timeout",
            HANG_SECS,
            "--send",
            "x",
            "--idle",
            "200",
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(!r.stderr.contains("WARNING:"), "{}", r.stderr);
    let start = std::time::Instant::now();
    let r = run(
        &[
            "connect",
            &l.target(),
            "--insecure",
            "--timeout",
            HANG_SECS,
            "--send",
            "x",
            "--idle",
            "200",
        ],
        None,
    );
    assert!(start.elapsed() < HANG / 2, "{:?}", start.elapsed());
    assert!(r.stderr.contains(INSECURE_WARNING), "{}", r.stderr);
}

#[test]
fn the_clock_is_unix_milliseconds() {
    let now = common::now_unix_ms();
    assert!(now > 1_700_000_000_000 && now < 4_000_000_000_000, "{now}");
}

#[test]
fn dtls_connect_defaults_to_an_mtu_of_1200() {
    let cert = support::data("p256.crt.pem");
    let key = support::data("p256.pk8.pem");
    let l = Listener::start(&[
        "dtls",
        "listen",
        "0",
        "--cert",
        &cert,
        "--key",
        &key,
        "--timeout",
        HANG_SECS,
    ]);
    let r = run(
        &[
            "dtls",
            "connect",
            &l.target(),
            "--insecure",
            "--timeout",
            HANG_SECS,
            "--send",
            "x",
            "--idle",
            "200",
        ],
        None,
    );
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(r.stderr.contains("mtu 1200)"), "{}", r.stderr);
}

#[test]
fn the_top_help_names_every_exit_code() {
    let r = run(&["--help"], None);
    assert!(
        r.stdout.contains(
            "Exit codes: 0 ok, 1 handshake or peer failure, 2 usage, 3 trust failure, 4 I/O or timeout, 5 closed without close_notify."
        ),
        "{}",
        r.stdout
    );
}

// ---------------------------------------------------------------------------------------------------------------
// A certificate with a warning, and the names of one with four

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    match body.len() {
        n if n < 0x80 => v.push(n as u8),
        n if n < 0x100 => v.extend([0x81, n as u8]),
        n => v.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    v.extend_from_slice(body);
    v
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.iter().flat_map(|p| p.iter().copied()).collect()
}

/// A certificate over the key of the P-256 fixture with one extension that is not an extension (its OID alone).
fn cert_with_a_broken_extension() -> Vec<u8> {
    let sigalg = tlv(
        0x30,
        &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02],
    );
    let time = tlv(0x17, b"250101000000Z");
    let validity = tlv(0x30, &cat(&[&time, &time]));
    let atv = tlv(
        0x30,
        &cat(&[&[0x06, 0x03, 0x55, 0x04, 0x03], &tlv(0x0c, b"a")]),
    );
    let name = tlv(0x30, &tlv(0x31, &atv));
    let spki = tlskit_pki::spki::spki_of_certificate(&fixture_der("p256.crt.pem"))
        .unwrap()
        .to_vec();
    let broken = tlv(0x30, &[0x06, 0x03, 0x55, 0x1d, 0x11]);
    let exts = tlv(0xa3, &tlv(0x30, &broken));
    let tbs = tlv(
        0x30,
        &cat(&[
            &[0xa0, 0x03, 0x02, 0x01, 0x02],
            &[0x02, 0x01, 0x01],
            &sigalg,
            &name,
            &validity,
            &name,
            &spki,
            &exts,
        ]),
    );
    tlv(0x30, &cat(&[&tbs, &sigalg, &[0x03, 0x02, 0x00, 0x00]]))
}

#[test]
fn the_names_and_the_notes_of_a_certificate_are_listed() {
    let rsa = certs::describe(&fixture_der("rsa.crt.pem"))
        .lines()
        .join("\n");
    assert!(
        rsa.contains("names:    rsa.example.test, *.example.test, 192.0.2.7, 2001:db8::1"),
        "{rsa}"
    );
    let d = certs::describe(&cert_with_a_broken_extension());
    assert!(d.summary.is_some(), "{:?}", d.error);
    let lines = d.lines().join("\n");
    assert!(
        lines.contains("note:     an extension is not well formed DER and was skipped"),
        "{lines}"
    );
}

#[test]
fn probe_waits_five_seconds_by_default_for_each_attempt() {
    // A server that accepts and says nothing: every attempt runs into the timeout, concurrently. It times each
    // connection itself, from accept to the client closing it, so the time the tool takes to start does not count.
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let start = Instant::now();
    let ((r, spent), connections) = serve_while(l, mute_until_closed, || {
        let r = run(&["probe", &addr, "--concurrency", "2"], None);
        (r, start.elapsed())
    });
    assert_eq!(r.code, 1, "{}", r.stderr);
    assert_eq!(
        r.stderr.matches("no answer (timeout)").count(),
        2,
        "{}",
        r.stderr
    );
    assert!(spent >= Duration::from_millis(4900), "{spent:?}");
    // The attempts are the connections that carried a ClientHello; the reachability check says nothing.
    let attempts: Vec<_> = connections.iter().filter(|c| c.octets > 0).collect();
    assert_eq!(attempts.len(), 2);
    // Under 9 s, so not the 10 s that the other commands default to.
    for c in &attempts {
        let held = c.closed - c.opened;
        assert!(held < Duration::from_secs(9), "{held:?}");
    }
    // Both were open at once. One at a time, the second would open only after the first had closed.
    assert!(
        attempts[0].opened < attempts[1].closed && attempts[1].opened < attempts[0].closed,
        "the attempts did not overlap"
    );
}

/// What a silent server saw of one connection.
struct Mute {
    octets: usize,
    opened: Instant,
    closed: Instant,
}

fn mute_until_closed(mut s: std::net::TcpStream) -> Mute {
    let opened = Instant::now();
    let (mut octets, mut buf) = (0, [0u8; 4096]);
    while let Ok(n @ 1..) = std::io::Read::read(&mut s, &mut buf) {
        octets += n;
    }
    Mute {
        octets,
        opened,
        closed: Instant::now(),
    }
}
