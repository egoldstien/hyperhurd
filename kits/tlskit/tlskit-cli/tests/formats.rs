//! Unit tests of the parser, the JSON encoder, the key-log and session formats, the pin syntax and the `inspect`
//! decoder on hostile input. They use the library (`tlskit_cli`), not the binary.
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

use tlskit_cli::args::{Flag, Parsed, Spec, help_text, parse};
use tlskit_cli::inspect::{decode_input, extension_line, inspect_stream};
use tlskit_cli::json::Json;
use tlskit_cli::keylog::{self, Tls13Secrets};
use tlskit_cli::names::{alert_name, hex, scheme, suite, unhex};
use tlskit_cli::session::Stored;
use tlskit_cli::trust::{Pin, parse_pin};

fn spec() -> Spec {
    Spec {
        name: "demo",
        summary: "demo",
        positionals: &["TARGET"],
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
    }
}

fn args(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

#[test]
fn parser_accepts_both_value_forms_and_rejects_the_rest() {
    let Ok(Parsed::Args(a)) = parse(&spec(), &args(&["t", "--name", "x", "--on"])) else {
        panic!()
    };
    assert_eq!(
        (a.positionals.clone(), a.value("name"), a.flag("on")),
        (vec!["t".to_owned()], Some("x"), true)
    );
    let Ok(Parsed::Args(a)) = parse(&spec(), &args(&["--name=a=b", "t"])) else {
        panic!()
    };
    assert_eq!(a.value("name"), Some("a=b"), "only the first = splits");
    assert!(!a.flag("on"));
    let Ok(Parsed::Args(a)) = parse(&spec(), &args(&["--name=", "t"])) else {
        panic!()
    };
    assert_eq!(a.value("name"), Some(""));
    // `--` ends the flags, `-` is a positional.
    let Ok(Parsed::Args(a)) = parse(&spec(), &args(&["--", "--on"])) else {
        panic!()
    };
    assert_eq!(a.positionals, ["--on"]);
    let Ok(Parsed::Args(a)) = parse(&spec(), &args(&["-"])) else {
        panic!()
    };
    assert_eq!(a.positionals, ["-"]);
    assert_eq!(parse(&spec(), &args(&["--help"])), Ok(Parsed::Help));
    assert_eq!(parse(&spec(), &args(&["t", "--help"])), Ok(Parsed::Help));
    for (bad, why) in [
        (&["t", "--nope"][..], "unknown flag"),
        (&["t", "-n"], "short flags"),
        (&["t", "--name"], "needs a value"),
        (&["t", "--name", "--on"], "needs a value"),
        (&["t", "--on=1"], "takes no value"),
        (&["t", "--on", "--on"], "more than once"),
        (&["t", "--name=a", "--name=b"], "more than once"),
        (&[][..], "positional"),
        (&["a", "b"], "positional"),
        (&["--help=x", "t"], "unknown flag"),
    ] {
        let e = parse(&spec(), &args(bad)).expect_err(why);
        assert!(e.0.contains(why), "{bad:?}: {e}");
    }
    let h = help_text(&spec());
    assert!(h.contains("--name N") && h.contains("--on ") && h.contains("--help"));
    // Numbers.
    let Ok(Parsed::Args(a)) = parse(&spec(), &args(&["t", "--name", "12"])) else {
        panic!()
    };
    assert_eq!(a.number("name"), Ok(Some(12)));
    let Ok(Parsed::Args(a)) = parse(&spec(), &args(&["t", "--name", "-1"])) else {
        panic!()
    };
    assert!(a.number("name").is_err());
}

#[test]
fn json_encoder_escapes_strictly() {
    let j = Json::obj(vec![
        (
            "q\"k",
            Json::str("a\"b\\c\n\r\t\u{8}\u{c}\u{1}\u{1f}\u{7f}é\u{2028}\u{2029}😀"),
        ),
        ("n", Json::Null),
        ("t", Json::Bool(true)),
        ("u", Json::UInt(u64::MAX)),
        (
            "a",
            Json::Arr(vec![Json::UInt(1), Json::Arr(vec![]), Json::Obj(vec![])]),
        ),
    ]);
    assert_eq!(
        j.encode(),
        "{\"q\\\"k\":\"a\\\"b\\\\c\\n\\r\\t\\b\\f\\u0001\\u001f\\u007fé\\u2028\\u2029😀\",\"n\":null,\"t\":true,\"u\":18446744073709551615,\"a\":[1,[],{}]}"
    );
    assert!(!j.encode().contains('\n'), "one line");
    // Every control character below U+0020 is escaped.
    for c in 0u32..0x20 {
        let e = Json::str(char::from_u32(c).unwrap().to_string()).encode();
        assert!(e.starts_with("\"\\") && e.is_ascii(), "{c}: {e}");
    }
}

#[test]
fn keylog_lines_follow_the_nss_format() {
    let random = [0xabu8; 32];
    let s = [1u8; 32];
    let t = [2u8; 32];
    let lines = keylog::tls13_lines(
        &random,
        &Tls13Secrets {
            client_handshake: Some(&s),
            server_handshake: Some(&t),
            client_application: None,
            server_application: Some(&s),
            exporter: Some(&t),
        },
    );
    let r = hex(&random);
    assert_eq!(
        lines,
        [
            format!("CLIENT_HANDSHAKE_TRAFFIC_SECRET {r} {}", hex(&s)),
            format!("SERVER_HANDSHAKE_TRAFFIC_SECRET {r} {}", hex(&t)),
            format!("SERVER_TRAFFIC_SECRET_0 {r} {}", hex(&s)),
            format!("EXPORTER_SECRET {r} {}", hex(&t)),
        ],
        "unknown secrets are skipped, order is fixed"
    );
    assert_eq!(
        keylog::tls12_line(&random, &[7u8; 48]),
        format!("CLIENT_RANDOM {r} {}", "07".repeat(48))
    );
    // The client random is read from the first flight, or refused.
    let mut flight = vec![22, 3, 1, 0, 50, 1, 0, 0, 46, 3, 3];
    flight.extend_from_slice(&[9u8; 32]);
    assert_eq!(
        keylog::client_random_of_first_flight(&flight),
        Some([9u8; 32])
    );
    assert_eq!(keylog::client_random_of_first_flight(&flight[..42]), None);
    flight[5] = 2;
    assert_eq!(keylog::client_random_of_first_flight(&flight), None);
    // Appending creates the file and appends.
    let p = std::env::temp_dir().join(format!("tlskit-cli-keylog-unit-{}", std::process::id()));
    let _ = std::fs::remove_file(&p);
    keylog::append(&p, &lines[..1]).unwrap();
    keylog::append(&p, &lines[1..2]).unwrap();
    assert_eq!(
        std::fs::read_to_string(&p).unwrap(),
        format!("{}\n{}\n", lines[0], lines[1])
    );
    let _ = std::fs::remove_file(&p);
}

fn t13() -> Stored {
    Stored::Tls13 {
        server: "example.test".into(),
        suite: 0x1302,
        sha384: true,
        identity: vec![1, 2, 3],
        psk: vec![5; 48],
        lifetime_secs: 7200,
        age_add: 4_000_000_000,
        received_unix_ms: 1_700_000_000_000,
    }
}

fn t12() -> Stored {
    Stored::Tls12 {
        server: "example.test".into(),
        suite: 0xc02b,
        session_id: vec![9; 32],
        main_secret: vec![6; 48],
        ems: true,
        created_unix_ms: 5,
        ticket: Some(vec![0xaa, 0xbb]),
    }
}

#[test]
fn session_file_round_trips_and_is_strict() {
    for s in [
        t13(),
        t12(),
        match t12() {
            Stored::Tls12 {
                server,
                suite,
                session_id,
                main_secret,
                ems,
                created_unix_ms,
                ..
            } => Stored::Tls12 {
                server,
                suite,
                session_id,
                main_secret,
                ems,
                created_unix_ms,
                ticket: None,
            },
            o => o,
        },
    ] {
        let text = s.to_text();
        assert!(text.starts_with("tlskit-session 1\n"));
        assert_eq!(Stored::parse(&text).unwrap(), s);
    }
    let good = t13().to_text();
    let cases: Vec<(String, &str)> = vec![
        (String::new(), "not a tlskit session file"),
        ("tlskit-session 2\n".into(), "not a tlskit session file"),
        (good.replace("version 1.3", "version 1.4"), "`version`"),
        (format!("{good}psk 00\n"), "given twice"),
        (format!("{good}extra 1\n"), "unknown key"),
        (good.replace("psk ", "pskk "), "missing `psk`"),
        (good.replace("hash sha384", "hash md5"), "`hash`"),
        (good.replace("hash sha384", "hash sha256"), "does not match"),
        (good.replace("suite 0x1302", "suite 1302"), "`suite`"),
        (
            good.replace("lifetime 7200", "lifetime 99999999999"),
            "`lifetime`",
        ),
        (
            good.replace("identity 010203", "identity 0102zz"),
            "not hex",
        ),
        (good.replace("identity 010203", "identity "), "identity"),
        (
            good.replace("age_add 4000000000", "age_add -1"),
            "`age_add`",
        ),
        ("tlskit-session 1\nnonsense\n".into(), "malformed"),
        (t12().to_text().replace("ems 1", "ems 2"), "`ems`"),
        (
            t12().to_text().replace(&"06".repeat(48), "0606"),
            "48 octets",
        ),
        (
            t12().to_text().replace(&"09".repeat(32), &"09".repeat(33)),
            "32 octets",
        ),
    ];
    for (text, why) in cases {
        let e = Stored::parse(&text).expect_err(why);
        assert!(e.contains(why), "{why}: {e}");
    }
    // Debug redacts the secrets.
    let d = format!("{:?} {:?}", t13(), t12());
    assert!(
        d.contains("redacted") && !d.contains("0505") && !d.contains("0606"),
        "{d}"
    );
    // File helpers: missing is None; oversize and garbage are errors; write then read.
    let p = std::env::temp_dir().join(format!("tlskit-cli-session-unit-{}", std::process::id()));
    let _ = std::fs::remove_file(&p);
    assert_eq!(tlskit_cli::session::read(&p), Ok(None));
    tlskit_cli::session::write(&p, &t12()).unwrap();
    assert_eq!(tlskit_cli::session::read(&p), Ok(Some(t12())));
    std::fs::write(&p, vec![b'a'; 70_000]).unwrap();
    assert!(
        tlskit_cli::session::read(&p)
            .unwrap_err()
            .contains("larger")
    );
    std::fs::write(&p, "junk").unwrap();
    assert!(tlskit_cli::session::read(&p).is_err());
    let _ = std::fs::remove_file(&p);
}

#[test]
fn pins_and_names() {
    let h = "ab".repeat(32);
    assert_eq!(
        parse_pin(&format!("sha256:{h}")),
        Ok(Pin::Certificate([0xab; 32]))
    );
    assert_eq!(
        parse_pin(&format!("spki-sha256:{}", h.to_uppercase())),
        Ok(Pin::Spki([0xab; 32]))
    );
    let colons: Vec<String> = (0..32).map(|_| "ab".to_owned()).collect();
    assert_eq!(
        parse_pin(&format!("sha256:{}", colons.join(":"))),
        Ok(Pin::Certificate([0xab; 32]))
    );
    for bad in [
        "",
        "sha256",
        "sha256:",
        "sha256:ab",
        &format!("sha1:{h}"),
        &format!("sha256:{h}00"),
        &format!("sha256:{}g", &h[..63]),
    ] {
        assert!(parse_pin(bad).is_err(), "{bad}");
    }
    assert_eq!(unhex("00ff"), Some(vec![0, 255]));
    assert_eq!(unhex("0"), None);
    assert_eq!(unhex("0g"), None);
    assert_eq!(hex(&[0, 1, 0xfe]), "0001fe");
    assert_eq!(
        alert_name(tlskit::Alert::HandshakeFailure),
        "handshake_failure(40)"
    );
    assert_eq!(alert_name(tlskit::Alert::CloseNotify), "close_notify(0)");
    assert!(alert_name(tlskit::Alert::Unknown(222)).contains("222"));
    assert_eq!(extension_line(43, &[3, 4], true), "TLS 1.3");
    assert_eq!(
        extension_line(43, &[4, 3, 4, 3, 3], false),
        "TLS 1.3, TLS 1.2"
    );
    assert!(
        extension_line(10, &[0, 5], false).contains("octets"),
        "malformed is shown as raw octets"
    );
    assert_eq!(decode_input(b"00 ff\n0A", "auto").unwrap(), [0, 255, 10]);
    assert_eq!(decode_input(&[0x16, 3, 1], "auto").unwrap(), [0x16, 3, 1]);
    assert_eq!(decode_input(b"abcd", "raw").unwrap(), b"abcd");
    assert!(decode_input(b"abc", "hex").is_err());
}

/// A deterministic generator for the sweeps (no randomness source is needed for a hostile-input test).
struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }
}

fn real_hello() -> Vec<u8> {
    use tlskit::auth::{Authenticator, ServerAuth, Verdict};
    struct A;
    impl Authenticator for A {
        fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
            Verdict::Accept
        }
    }
    let mut b = tlskit::tls::Config::builder();
    b.server_name = Some("example.test".into());
    b.alpn = vec![b"h2".to_vec()];
    let mut c =
        tlskit::tls::Client::new(b.build().unwrap(), tlskit_io::random::boxed(), A).unwrap();
    c.take_output()
}

#[test]
fn inspect_survives_hostile_input() {
    let hello = real_hello();
    let mut checked = 0usize;
    // Every prefix, every single-byte change (three values), in both framings.
    for dtls in [false, true] {
        for end in 0..=hello.len() {
            let _ = inspect_stream(&hello[..end], dtls);
            checked += 1;
        }
        for i in 0..hello.len() {
            for v in [0x00u8, 0xff, hello[i] ^ 0x55] {
                let mut m = hello.clone();
                m[i] = v;
                let _ = inspect_stream(&m, dtls);
                checked += 1;
            }
        }
    }
    // Random buffers and spliced records.
    let mut g = Lcg(0x1234_5678);
    for n in 0..3000usize {
        let len = (g.next() % 300) as usize;
        let mut b: Vec<u8> = (0..len).map(|_| g.next() as u8).collect();
        if n % 3 == 0 && b.len() > 5 {
            b[0] = 22 + (n as u8 % 2);
            b[1] = 3;
            b[2] = (n % 4) as u8;
            let l = (b.len() - 5) as u16;
            b[3..5].copy_from_slice(&l.to_be_bytes());
        }
        let _ = inspect_stream(&b, n % 2 == 0);
        checked += 1;
    }
    // Handshake messages whose inner lengths lie, wrapped in a correct record.
    for ty in 0u8..=255 {
        for lie in [0u8, 1, 0x7f, 0xff] {
            let mut body = vec![ty, 0, 0, 20];
            body.extend(std::iter::repeat_n(lie, 20));
            let mut rec = vec![22, 3, 3, 0, body.len() as u8];
            rec.extend_from_slice(&body);
            let _ = inspect_stream(&rec, false);
            checked += 1;
        }
    }
    assert!(checked > 5000);
    // A long run of empty records neither loops nor grows.
    let many: Vec<u8> = [23u8, 3, 3, 0, 0].repeat(10_000);
    assert_eq!(inspect_stream(&many, false).len(), 10_000);
    // The honest hello decodes fully.
    let items = inspect_stream(&hello, false);
    assert_eq!(items.len(), 1);
    assert!(items[0].lines.iter().any(|l| l.contains("client_hello(1)")));
}

#[test]
fn leaf_signature_check_admits_sha256_on_a_p384_key_in_tls12_only() {
    use tlskit::auth::{ProtocolVersion, SignatureScheme};
    use tlskit::hash::Hash;
    use tlskit::sha2::Sha256;
    use tlskit_cli::certs::{LeafCheck, certificates_from_bytes, load_private_key, verify_leaf};
    use tlskit_pki::key::PrivateKey;
    let dir = format!("{}/tests/data", env!("CARGO_MANIFEST_DIR"));
    let cert = certificates_from_bytes(&std::fs::read(format!("{dir}/p384.crt.pem")).unwrap())
        .unwrap()
        .remove(0);
    let PrivateKey::P384(key) =
        load_private_key(&std::fs::read_to_string(format!("{dir}/p384.pk8.pem")).unwrap()).unwrap()
    else {
        panic!("a P-384 key")
    };
    let content = b"ServerKeyExchange content";
    let digest = Sha256::digest(content);
    let raw = tlskit::ecdsa::p384::sign_with_nonce(&key, digest.as_bytes(), &[0x11; 48]).unwrap();
    let der = tlskit::ecdsa::p384::encode_der(&raw).unwrap();
    // OpenSSL servers sign a P-384 key's ServerKeyExchange with SHA-256 when the client lists it first.
    let s256 = SignatureScheme(0x0403);
    assert_eq!(
        verify_leaf(&cert, s256, content, &der, ProtocolVersion::Tls12),
        LeafCheck::Verified
    );
    assert!(
        matches!(
            verify_leaf(&cert, s256, content, &der, ProtocolVersion::Tls13),
            LeafCheck::Failed(_)
        ),
        "TLS 1.3 binds the scheme to the curve"
    );
    assert!(matches!(
        verify_leaf(&cert, s256, b"other content", &der, ProtocolVersion::Tls12),
        LeafCheck::Failed(_)
    ));
    // A SHA-1 scheme is never admitted, whatever the pairing.
    assert!(matches!(
        verify_leaf(
            &cert,
            SignatureScheme(0x0203),
            content,
            &der,
            ProtocolVersion::Tls12
        ),
        LeafCheck::Failed(_)
    ));
    // An opaque leaf has no key to check against.
    assert!(matches!(
        verify_leaf(
            &[0x30, 3, 2, 1, 0],
            s256,
            content,
            &der,
            ProtocolVersion::Tls12
        ),
        LeafCheck::KeyUnavailable(_)
    ));
}

#[test]
fn host_and_port_split_with_brackets_for_ipv6() {
    use tlskit_cli::common::split_host_port as split;
    assert_eq!(
        split("example.org:443"),
        Ok(("example.org".to_owned(), 443))
    );
    assert_eq!(split("10.0.0.5:4433"), Ok(("10.0.0.5".to_owned(), 4433)));
    assert_eq!(split("[::1]:443"), Ok(("::1".to_owned(), 443)));
    assert_eq!(
        split("[2001:db8::7]:65535"),
        Ok(("2001:db8::7".to_owned(), 65535))
    );
    // Without brackets an IPv6 address cannot be told from a port: refused, not guessed.
    assert!(split("::1:443").unwrap_err().contains("brackets"));
    assert!(split("fe80::1").unwrap_err().contains("brackets"));
    // Brackets belong to IPv6 addresses only, and must close.
    assert!(split("[example.org]:443").is_err());
    assert!(split("[::1:443").is_err());
    assert!(split("[]:443").is_err());
    // Port and host rules as before.
    assert!(split("example.org").is_err());
    assert!(split("example.org:0").is_err());
    assert!(split("example.org:65536").is_err());
    assert!(split(":443").is_err());
}

/// Interop round two (docs/notes/interop.md): `inspect` and the connect report printed `unknown_suite(0xc024)` and
/// `unknown_extension(35)` for suites the TLS 1.2 engine negotiates and an extension it sends. The bytes are the
/// `ClientHello` record of `openssl s_client -tls1_2` (OpenSSL 3.5.6, loopback, no SNI), captured by a TCP relay;
/// provenance in docs/notes/oracles.md.
#[test]
fn inspect_names_the_cbc_suites_and_session_ticket_of_an_openssl_hello() {
    let hello = unhex(
        "16030100ba010000b60303f329f2f15893e389e6b43a29b402055368c5950eb3cc34c2379a4234524ee85b000036c02cc030\
         009fcca9cca8ccaac02bc02f009ec024c028006bc023c0270067c00ac0140039c009c0130033009d009c003d003c0035002f\
         01000057ff01000100000b000403000102000a000c000a001d0017001e00180019002300000016000000170000000d002a00\
         28040305030603080708080809080a080b080408050806040105010601030303010302040205020602",
    )
    .expect("hex");
    let items = inspect_stream(&hello, false);
    let text = items
        .iter()
        .flat_map(|i| i.lines.iter().cloned())
        .collect::<Vec<_>>()
        .join("\n");
    for want in [
        "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384 (0xc024)",
        "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384 (0xc028)",
        "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256 (0xc023)",
        "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 (0xc027)",
        "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA (0xc00a)",
        "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA (0xc013)",
        "session_ticket(35)",
        // Round three left these unnamed (`unknown_extension(22)`, `unknown_suite(0x009f)`): RFC 7366 section 5 and RFC
        // 5288 section 3 give them, and the DHE suites of RFC 5246 appendix A.5.
        "encrypt_then_mac(22)",
        "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384 (0x009f)",
        "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256 (0x009e)",
        "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256 (0x006b)",
        "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256 (0x0067)",
        "TLS_DHE_RSA_WITH_AES_256_CBC_SHA (0x0039)",
        "TLS_DHE_RSA_WITH_AES_128_CBC_SHA (0x0033)",
        "TLS_RSA_WITH_AES_256_GCM_SHA384 (0x009d)",
        "TLS_RSA_WITH_AES_128_CBC_SHA256 (0x003c)",
    ] {
        assert!(text.contains(want), "missing {want} in:\n{text}");
    }
    assert!(!text.contains("unknown_extension(35)") && !text.contains("unknown_extension(22)"));
    assert!(!text.contains("unknown_suite"), "{text}");
}

/// Found by the round-three interop run: `tlskit inspect` of the crate's own `--fallback-scsv` hello printed
/// `unknown_suite(0x5600)`, and the report of a TLS 1.0 or 1.1 RSA handshake `unknown_scheme(0xfe01)`.
/// Code points: RFC 7507 section 2 (`TLS_FALLBACK_SCSV`), RFC 5746 section 3.3 (`TLS_EMPTY_RENEGOTIATION_INFO_SCSV`);
/// 0xfe01 is the crate's `tlskit::sigverify::LEGACY_RSA_MD5_SHA1`.
#[test]
fn the_signalling_values_and_the_legacy_rsa_scheme_are_named() {
    assert_eq!(suite(0x5600), "TLS_FALLBACK_SCSV (0x5600)");
    assert_eq!(suite(0x00ff), "TLS_EMPTY_RENEGOTIATION_INFO_SCSV (0x00ff)");
    assert_eq!(scheme(0xfe01), "rsa_md5_sha1");
    assert_eq!(
        scheme(tlskit::sigverify::LEGACY_RSA_MD5_SHA1.0),
        "rsa_md5_sha1"
    );
    // A signalling value is not a suite a user can ask for.
    assert_eq!(
        tlskit_cli::names::suite_from_text("TLS_FALLBACK_SCSV"),
        None
    );
    assert_eq!(tlskit_cli::names::suite_from_text("0x5600"), Some(0x5600));
    // Unnamed code points still say so.
    assert_eq!(suite(0x1234), "unknown_suite(0x1234)");
}

/// Interop round three listed real-world code points `inspect` left as `unknown_*`. Each name below is read from the RFC
/// that defines the value (`docs/sources.md`, section "Code point names, branch clikeys"); a value no RFC in the corpus
/// defines stays `unknown_*`: X25519MLKEM768 (0x11ec) and the ML-DSA schemes have no RFC yet.
#[test]
fn real_world_code_points_are_named_from_their_rfcs_and_the_rest_stay_unknown() {
    use tlskit_cli::names::{extension, group, is_grease, scheme, suite, version_field};
    // RFC 6066 1.1, 6961 2.1, 6962 6, 7366 5.
    assert_eq!(extension(22), "encrypt_then_mac(22)");
    assert_eq!(extension(1), "max_fragment_length(1)");
    assert_eq!(extension(18), "signed_certificate_timestamp(18)");
    assert_eq!(extension(17), "status_request_v2(17)");
    // RFC 7027 2, RFC 8734 3, RFC 8998 2, RFC 4492 5.1.1.
    assert_eq!(group(26), "brainpoolP256r1");
    assert_eq!(group(33), "brainpoolP512r1tls13");
    assert_eq!(group(41), "curveSM2");
    assert_eq!(group(22), "secp256k1");
    assert_eq!(group(0x0001), "sect163k1");
    assert_eq!(group(0xff02), "arbitrary_explicit_char2_curves");
    // RFC 8734 4, RFC 9963 3, RFC 8998 2.
    assert_eq!(scheme(0x081a), "ecdsa_brainpoolP256r1tls13_sha256");
    assert_eq!(scheme(0x081c), "ecdsa_brainpoolP512r1tls13_sha512");
    assert_eq!(scheme(0x0420), "rsa_pkcs1_sha256_legacy");
    assert_eq!(scheme(0x0708), "sm2sig_sm3");
    assert_eq!(scheme(0x0807), "ed25519");
    assert_eq!(scheme(0x0808), "ed448");
    // RFC 5246 A.5, 5288, 5289, 4492, 7905, 9846 B.4, 8998.
    assert_eq!(suite(0x000a), "TLS_RSA_WITH_3DES_EDE_CBC_SHA (0x000a)");
    assert_eq!(
        suite(0xc012),
        "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA (0xc012)"
    );
    assert_eq!(
        suite(0xccaa),
        "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256 (0xccaa)"
    );
    assert_eq!(suite(0x1304), "TLS_AES_128_CCM_SHA256 (0x1304)");
    assert_eq!(suite(0x00c6), "TLS_SM4_GCM_SM3 (0x00c6)");
    // GREASE (RFC 8701 section 2): the sixteen values, in every field.
    for hi in 0..16u16 {
        let v = (hi << 12) | (0xa << 8) | (hi << 4) | 0xa;
        assert!(is_grease(v), "{v:#06x}");
        let want = format!("GREASE(0x{v:04x})");
        assert_eq!(suite(v), want);
        assert_eq!(group(v), want);
        assert_eq!(scheme(v), want);
        assert_eq!(extension(v), want);
        assert_eq!(version_field(v), want);
    }
    // Neighbours of the pattern are not GREASE.
    for v in [0x0a0b, 0x0b0a, 0x1a2a, 0x0a1a, 0x0000, 0xfafb, 0x1b1b] {
        assert!(!is_grease(v), "{v:#06x}");
    }
    // Not defined by any RFC read: stays unknown, and none of the new names can be asked for on a command line.
    // The ML-KEM groups are named (draft-ietf-tls-mlkem-11 and RFC 10024, IANA spelling), case-insensitively on input.
    assert_eq!(group(0x11ec), "X25519MLKEM768");
    assert_eq!(group(0x0202), "MLKEM1024");
    assert_eq!(
        tlskit_cli::names::group_from_name("mlkem1024"),
        Some(0x0202)
    );
    assert_eq!(
        tlskit_cli::names::group_from_name("SecP384r1MLKEM1024"),
        Some(0x11ed)
    );
    assert_eq!(group(0x11ee), "unknown_group(0x11ee)");
    // The ML-DSA schemes are named (draft-ietf-tls-mldsa-06, work in progress), and `--sigalgs` takes them.
    for (code, name) in [
        (0x0904, "mldsa44"),
        (0x0905, "mldsa65"),
        (0x0906, "mldsa87"),
    ] {
        assert_eq!(scheme(code), name);
        assert_eq!(tlskit_cli::names::scheme_from_name(name), Some(code));
    }
    assert_eq!(scheme(0x0907), "unknown_scheme(0x0907)");
    assert_eq!(tlskit_cli::names::group_from_name("brainpoolP256r1"), None);
    assert_eq!(tlskit_cli::names::group_from_name("curveSM2"), None);
    assert_eq!(
        tlskit_cli::names::suite_from_text("TLS_DHE_RSA_WITH_AES_128_GCM_SHA256"),
        None
    );
    assert_eq!(
        tlskit_cli::names::scheme_from_name("ecdsa_brainpoolP256r1tls13_sha256"),
        None
    );
    // `--sigalgs` takes the P-521 and the pss_pss names (the P-521 one was missing from the parser).
    for (name, code) in [
        ("ecdsa_secp521r1_sha512", 0x0603),
        ("rsa_pss_pss_sha256", 0x0809),
        ("rsa_pss_pss_sha384", 0x080a),
        ("rsa_pss_pss_sha512", 0x080b),
    ] {
        assert_eq!(tlskit_cli::names::scheme_from_name(name), Some(code));
    }
}

/// RFC 9846 section 4.3.3: "the keys found in certificates MUST also be of appropriate type for the signature algorithms
/// they are used with". `certs::verify_leaf` (the check `connect`, `dtls connect` and the listener's client check share)
/// refuses a scheme the leaf key cannot carry before any arithmetic, and verifies the P-521 and RSASSA-PSS keys it could not
/// read in round three.
#[test]
fn leaf_check_applies_the_key_type_rules_and_reads_p521_and_pss_keys() {
    use tlskit::Alert;
    use tlskit::auth::{ProtocolVersion, SignatureScheme};
    use tlskit::signer::{EcdsaSigner, RsaPkcs1Signer, RsaPssSigner};
    use tlskit_cli::certs::{LeafCheck, certificates_from_bytes, load_private_key, verify_leaf};
    use tlskit_pki::key::PrivateKey;
    let dir = format!("{}/tests/data", env!("CARGO_MANIFEST_DIR"));
    let cert = |n: &str| {
        certificates_from_bytes(&std::fs::read(format!("{dir}/{n}.crt.pem")).unwrap())
            .unwrap()
            .remove(0)
    };
    let key = |n: &str| {
        load_private_key(&std::fs::read_to_string(format!("{dir}/{n}.pk8.pem")).unwrap()).unwrap()
    };
    let content = b"the content of a CertificateVerify";
    let s = |c: u16| SignatureScheme(c);
    let illegal = LeafCheck::Failed(Alert::IllegalParameter);
    let bad_sig = LeafCheck::Failed(Alert::DecryptError);

    // P-521: both versions, and the pairing rules of `sigverify` still apply behind the key reading.
    let PrivateKey::P521(k) = key("p521") else {
        panic!("a P-521 key")
    };
    let mut ec = EcdsaSigner::p521(k);
    let sig = ec.sign_with(s(0x0603), content).unwrap();
    let p521 = cert("p521");
    for v in [ProtocolVersion::Tls13, ProtocolVersion::Tls12] {
        assert_eq!(
            verify_leaf(&p521, s(0x0603), content, &sig, v),
            LeafCheck::Verified
        );
        assert_eq!(verify_leaf(&p521, s(0x0603), b"other", &sig, v), bad_sig);
    }
    // TLS 1.3 binds the curve to the scheme; an RSA scheme cannot be checked under an EC key.
    assert_eq!(
        verify_leaf(&p521, s(0x0503), content, &sig, ProtocolVersion::Tls13),
        illegal
    );
    assert_eq!(
        verify_leaf(&p521, s(0x0804), content, &sig, ProtocolVersion::Tls13),
        illegal
    );

    // id-RSASSA-PSS without parameters: any pss_pss scheme, never rsae or PKCS#1 v1.5.
    let PrivateKey::RsaPss { key: k, hash } = key("pss") else {
        panic!("an RSASSA-PSS key")
    };
    assert_eq!(hash, None);
    let mut pss = RsaPssSigner::new_pss_pss(k.clone(), tlskit_io::random::boxed());
    let pss_cert = cert("pss");
    for (code, v) in [
        (0x0809, ProtocolVersion::Tls13),
        (0x080a, ProtocolVersion::Tls13),
        (0x080b, ProtocolVersion::Tls12),
    ] {
        let sig = pss.sign_with(s(code), content).unwrap();
        assert_eq!(
            verify_leaf(&pss_cert, s(code), content, &sig, v),
            LeafCheck::Verified
        );
        assert_eq!(verify_leaf(&pss_cert, s(code), b"other", &sig, v), bad_sig);
    }
    // The same RSASSA-PSS signature labelled rsae, and a PKCS#1 v1.5 one: the key may only sign PSS (RFC 4055 1.2).
    let sig = pss.sign_with(s(0x0809), content).unwrap();
    assert_eq!(
        verify_leaf(&pss_cert, s(0x0804), content, &sig, ProtocolVersion::Tls13),
        illegal
    );
    let mut pkcs1 = RsaPkcs1Signer::new(k.clone());
    let sig1 = pkcs1.sign_with(s(0x0401), content).unwrap();
    assert_eq!(
        verify_leaf(&pss_cert, s(0x0401), content, &sig1, ProtocolVersion::Tls12),
        illegal
    );

    // id-RSASSA-PSS pinned to SHA-256 by its parameters: only `rsa_pss_pss_sha256`.
    let PrivateKey::RsaPss { key: k256, hash } = key("pss256") else {
        panic!("an RSASSA-PSS key")
    };
    assert_eq!(hash, Some(tlskit_pki::key::PssHash::Sha256));
    let mut p256 = RsaPssSigner::new_pss_pss(k256, tlskit_io::random::boxed());
    let pss256_cert = cert("pss256");
    let sig = p256.sign_with(s(0x0809), content).unwrap();
    assert_eq!(
        verify_leaf(
            &pss256_cert,
            s(0x0809),
            content,
            &sig,
            ProtocolVersion::Tls13
        ),
        LeafCheck::Verified
    );
    let sig384 = p256.sign_with(s(0x080a), content).unwrap();
    assert_eq!(
        verify_leaf(
            &pss256_cert,
            s(0x080a),
            content,
            &sig384,
            ProtocolVersion::Tls13
        ),
        illegal
    );

    // rsaEncryption: rsae and PKCS#1 v1.5 as before, never pss_pss.
    let PrivateKey::Rsa(rk) = key("rsa") else {
        panic!("an RSA key")
    };
    let rsa_cert = cert("rsa");
    let mut rsae = RsaPssSigner::new(rk.clone(), tlskit_io::random::boxed());
    let sig = rsae.sign_with(s(0x0804), content).unwrap();
    assert_eq!(
        verify_leaf(&rsa_cert, s(0x0804), content, &sig, ProtocolVersion::Tls13),
        LeafCheck::Verified
    );
    let mut as_pss_oid = RsaPssSigner::new_pss_pss(rk, tlskit_io::random::boxed());
    let sig = as_pss_oid.sign_with(s(0x0809), content).unwrap();
    assert_eq!(
        verify_leaf(&rsa_cert, s(0x0809), content, &sig, ProtocolVersion::Tls13),
        illegal,
        "an rsaEncryption key does not go with rsa_pss_pss_*"
    );
}
