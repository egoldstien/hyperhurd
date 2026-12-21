//! The TLS 1.2 client handshake engine against a scripted server (see `tests/tls12_support`). Sources and
//! mutation checks are in `docs/notes/tls12.md`.

// Test code: pedantic style lints add noise without catching defects here; the library is held to the full table.
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::nonminimal_bool,
    clippy::format_collect
)]

mod common;
mod tls12_support;

use common::{hex, unhex};
use tls12_support::*;
use tlskit::tls12::{
    Config, DOWNGRADE_TLS11, DOWNGRADE_TLS12, Handshake, Output, alert_body, derive_key_block,
    derive_master_secret, finished_verify_data,
};
use tlskit::tls12_msg::{Bulk, CipherSuite, NamedGroup, PrfHash};
use tlskit::{Alert, Error};

// ---- helpers -------------------------------------------------------------------------------------------------

struct ParsedHello {
    version: u16,
    random: Vec<u8>,
    sid: Vec<u8>,
    suites: Vec<u16>,
    comps: Vec<u8>,
    exts: Vec<(u16, Vec<u8>)>,
}

fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}

/// A reader of the ClientHello written for this test only, so it does not share a bug with the encoder.
fn parse_client_hello(msg: &[u8]) -> ParsedHello {
    let (t, b) = split(msg);
    assert_eq!(t, CLIENT_HELLO);
    let version = u16_at(b, 0);
    let random = b[2..34].to_vec();
    let sl = usize::from(b[34]);
    let sid = b[35..35 + sl].to_vec();
    let mut i = 35 + sl;
    let cl = usize::from(u16_at(b, i));
    i += 2;
    let suites = (0..cl / 2).map(|k| u16_at(b, i + 2 * k)).collect();
    i += cl;
    let ml = usize::from(b[i]);
    let comps = b[i + 1..i + 1 + ml].to_vec();
    i += 1 + ml;
    let el = usize::from(u16_at(b, i));
    i += 2;
    assert_eq!(b.len(), i + el, "extensions run to the end");
    let mut exts = Vec::new();
    let end = i + el;
    while i < end {
        let t = u16_at(b, i);
        let l = usize::from(u16_at(b, i + 2));
        exts.push((t, b[i + 4..i + 4 + l].to_vec()));
        i += 4 + l;
    }
    ParsedHello {
        version,
        random,
        sid,
        suites,
        comps,
        exts,
    }
}

fn ext(h: &ParsedHello, t: u16) -> Option<&Vec<u8>> {
    h.exts.iter().find(|(x, _)| *x == t).map(|(_, d)| d)
}

fn cfg_named() -> Config {
    Config {
        server_name: Some("example.test".into()),
        ..Config::default()
    }
}

fn cfg_suites(s: &[u16]) -> Config {
    Config {
        cipher_suites: s.iter().map(|x| CipherSuite(*x)).collect(),
        ..Config::default()
    }
}

trait ConfigExt {
    fn with_flag(self) -> Self;
    fn with_name(self) -> Self;
}

impl ConfigExt for Config {
    fn with_flag(mut self) -> Self {
        self.allow_rsa_key_transport = true;
        self
    }
    fn with_name(mut self) -> Self {
        self.server_name = Some("example.test".into());
        self
    }
}

fn assert_failed(hs: &mut Handshake, alert: Alert) {
    assert_eq!(hs.take_alert(), Some(alert), "alert to send");
    assert_eq!(hs.take_alert(), None, "the alert is sent once");
    assert!(hs.is_closed());
    assert!(!hs.accepts_application_data());
    let mut auth = TestAuth::default();
    assert!(
        hs.handle_handshake(&hs_msg(SERVER_HELLO_DONE, &[]), &mut auth)
            .is_err()
    );
    assert!(hs.handle_change_cipher_spec(&[1]).is_err());
}

fn hs_msg(t: u8, body: &[u8]) -> Vec<u8> {
    hs(t, body)
}

fn client_handshake_messages(out: Vec<Output>) -> Vec<Vec<u8>> {
    out.into_iter()
        .filter_map(|o| {
            if let Output::Handshake(m) = o {
                Some(m)
            } else {
                None
            }
        })
        .collect()
}

/// Delivers `edit`ed server messages and expects the engine to fail with `alert`.
fn flight_fails(
    cfg: Config,
    server: &mut Server,
    edit: impl FnOnce(&mut Vec<Vec<u8>>),
    auth: &mut TestAuth,
    alert: Alert,
) -> Error {
    let (mut hs, ch) = start(cfg, 1);
    server.read_client_hello(&ch);
    let mut parts = server.hello_parts();
    edit(&mut parts);
    let err = deliver(&mut hs, &parts, auth).expect_err("the flight must be refused");
    assert_failed(&mut hs, alert);
    err
}

fn sh_case(cfg: Config, edit: impl FnOnce(&mut Sh), alert: Alert) {
    let mut server = Server::new(0xc02b, X25519);
    let (mut hs, ch) = start(cfg, 1);
    server.read_client_hello(&ch);
    let mut sh = server.default_sh();
    edit(&mut sh);
    let mut auth = TestAuth::default();
    hs.handle_handshake(&encode_sh(&sh), &mut auth)
        .expect_err("ServerHello must be refused");
    assert_failed(&mut hs, alert);
}

fn sh_accepted(cfg: Config, edit: impl FnOnce(&mut Sh)) {
    let mut server = Server::new(0xc02b, X25519);
    let (mut hs, ch) = start(cfg, 1);
    server.read_client_hello(&ch);
    let mut sh = server.default_sh();
    edit(&mut sh);
    let mut auth = TestAuth::default();
    hs.handle_handshake(&encode_sh(&sh), &mut auth)
        .expect("ServerHello must be accepted");
}

fn with_ext(sh: &mut Sh, t: u16, d: &[u8]) {
    sh.exts.as_mut().unwrap().push((t, d.to_vec()));
}

// ---- ClientHello and ServerHello -----------------------------------------------------------------------------------

#[test]
fn client_hello_and_extensions() {
    let (_, ch) = start(cfg_named(), 77);
    let h = parse_client_hello(&ch);
    assert_eq!(h.version, 0x0303, "client_version is TLS 1.2");
    assert_eq!(
        h.random,
        client_random_for(77),
        "random is the 32 octets the caller's source gave"
    );
    assert!(h.sid.is_empty());
    assert_eq!(h.comps, [0], "only the null compression method");
    // Suites: the default preference order, nothing else (no SCSV beside the extension, no RSA, no DHE, no CBC).
    assert_eq!(h.suites, [0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030]);
    // Extension order and the exact encodings the RFCs give.
    let order: Vec<u16> = h.exts.iter().map(|(t, _)| *t).collect();
    assert_eq!(order, [0x0000, 0x0017, 0xff01, 0x000a, 0x000b, 0x000d]);
    assert_eq!(
        hex(ext(&h, 0).unwrap()),
        format!("000f00000c{}", hex(b"example.test")),
        "server_name: one host_name entry"
    );
    assert_eq!(
        ext(&h, 0x0017).unwrap(),
        &Vec::<u8>::new(),
        "extended_master_secret is 00 17 00 00"
    );
    assert_eq!(
        ext(&h, 0xff01).unwrap(),
        &vec![0],
        "renegotiation_info is ff 01 00 01 00"
    );
    assert_eq!(
        hex(ext(&h, 0x000a).unwrap()),
        "0006001d00170018",
        "x25519, secp256r1, secp384r1"
    );
    assert_eq!(
        ext(&h, 0x000b).unwrap(),
        &vec![1, 0],
        "ec_point_formats is 00 0b 00 02 01 00"
    );
    assert_eq!(
        hex(ext(&h, 0x000d).unwrap()),
        "000c040305030804080504010501"
    );
    assert!(
        ext(&h, 0x002b).is_none(),
        "a TLS 1.2 only client sends no supported_versions"
    );
    assert!(
        !h.suites.contains(&0x00ff),
        "the extension is used, not the SCSV"
    );

    // Without a name there is no server_name; the session id is carried when given.
    let cfg = Config {
        session_id: vec![9; 32],
        ..Config::default()
    };
    let (_, ch) = start(cfg, 1);
    let h = parse_client_hello(&ch);
    assert!(ext(&h, 0).is_none());
    assert_eq!(h.sid, vec![9; 32]);

    // A TLS 1.3 capable client adds supported_versions with 1.3 first, and still says 1.2 in the hello.
    let cfg = Config {
        tls13_capable: true,
        ..Config::default()
    };
    let (_, ch) = start(cfg, 1);
    let h = parse_client_hello(&ch);
    assert_eq!(h.version, 0x0303);
    assert_eq!(hex(ext(&h, 0x002b).unwrap()), "0403040303");

    // The RSA key transport suites are listed only on request and last.
    let (_, ch) = start(Config::default().with_rsa_key_transport(), 1);
    let h = parse_client_hello(&ch);
    assert_eq!(h.suites[h.suites.len() - 2..], [0x009c, 0x009d]);
    // A configuration that offers no ECDHE suite sends neither EC extension.
    let (_, ch) = start(cfg_suites(&[0x009c]).with_flag(), 1);
    let h = parse_client_hello(&ch);
    assert!(ext(&h, 0x000a).is_none() && ext(&h, 0x000b).is_none());
}

#[test]
fn config_is_validated() {
    let bad = |c: Config| Handshake::new(c, random(1)).is_err();
    assert!(bad(Config {
        cipher_suites: vec![],
        ..Config::default()
    }));
    assert!(bad(cfg_suites(&[0xc02b, 0x1234])), "an unknown suite");
    assert!(
        bad(cfg_suites(&[0x009e])),
        "finite-field DHE is never offered"
    );
    assert!(
        bad(cfg_suites(&[0x0033])),
        "nor the CBC suites of RFC 5246 appendix A.5"
    );
    assert!(
        bad(cfg_suites(&[0xc02b, 0x009c])),
        "RSA key transport needs the flag"
    );
    for g in [0x0100u16, 0x0101, 0x0104] {
        assert!(
            bad(Config {
                groups: vec![NamedGroup(g)],
                ..Config::default()
            }),
            "RFC 10015: no finite-field group for TLS 1.2"
        );
    }
    assert!(
        !bad(Config {
            groups: vec![NamedGroup::SECP521R1],
            ..Config::default()
        }),
        "secp521r1 is implemented"
    );
    assert!(
        bad(Config {
            groups: vec![NamedGroup(0x001e)],
            ..Config::default()
        }),
        "x448 is not implemented"
    );
    assert!(
        bad(Config {
            groups: vec![],
            ..Config::default()
        }),
        "ECDHE needs a group"
    );
    assert!(bad(Config {
        signature_schemes: vec![],
        ..Config::default()
    }));
    assert!(bad(Config {
        session_id: vec![0; 33],
        ..Config::default()
    }));
    assert!(bad(Config {
        server_name: Some(String::new()),
        ..Config::default()
    }));
    assert!(
        bad(Config {
            server_name: Some("bücher.test".into()),
            ..Config::default()
        }),
        "A-labels only"
    );
    assert!(!bad(Config::default()));
}

#[test]
fn server_hello_extension_rules() {
    let named = cfg_named;
    // Baseline is accepted, including the server_name acknowledgement.
    sh_accepted(named(), |_| {});
    sh_accepted(named(), |sh| with_ext(sh, 0, &[]));
    sh_accepted(Config::default(), |sh| sh.sid = vec![1; 5]);
    // Version, suite, compression.
    for v in [0x0300, 0x0301, 0x0302, 0x0304, 0x0000] {
        sh_case(named(), |sh| sh.version = v, Alert::ProtocolVersion);
    }
    sh_case(
        cfg_suites(&[0xc02b]),
        |sh| sh.suite = 0xc030,
        Alert::IllegalParameter,
    );
    for s in [0x0000, 0x00ff, 0x009c, 0x009e, 0xc02d] {
        sh_case(named(), |sh| sh.suite = s, Alert::IllegalParameter);
    }
    sh_case(named(), |sh| sh.comp = 1, Alert::IllegalParameter);
    // Extensions the client did not ask for, or that servers must not send.
    for t in [
        0x0010u16, 0x000a, 0x000d, 0x0023, 0x0005, 0x002b, 0x0015, 0x1234,
    ] {
        sh_case(
            named(),
            |sh| with_ext(sh, t, &[]),
            Alert::UnsupportedExtension,
        );
    }
    sh_case(
        Config::default(),
        |sh| with_ext(sh, 0, &[]),
        Alert::UnsupportedExtension,
    ); // no name was sent
    // Duplicates and malformed contents.
    sh_case(
        named(),
        |sh| with_ext(sh, 0x0017, &[]),
        Alert::IllegalParameter,
    );
    sh_case(
        named(),
        |sh| with_ext(sh, 0xff01, &[0]),
        Alert::IllegalParameter,
    );
    sh_case(
        named(),
        |sh| sh.exts.as_mut().unwrap()[1] = (0x0017, vec![0]),
        Alert::IllegalParameter,
    );
    sh_case(named(), |sh| with_ext(sh, 0, &[1]), Alert::IllegalParameter);
    // renegotiation_info must be the empty value on an initial handshake (RFC 5746 section 3.4).
    sh_case(
        named(),
        |sh| sh.exts.as_mut().unwrap()[0] = (0xff01, vec![1, 0xaa]),
        Alert::HandshakeFailure,
    );
    sh_case(
        named(),
        |sh| sh.exts.as_mut().unwrap()[0] = (0xff01, vec![]),
        Alert::HandshakeFailure,
    );
    // ec_point_formats must allow the uncompressed format and be well formed.
    sh_case(
        named(),
        |sh| sh.exts.as_mut().unwrap()[2] = (0x000b, vec![1, 1]),
        Alert::IllegalParameter,
    );
    sh_case(
        named(),
        |sh| sh.exts.as_mut().unwrap()[2] = (0x000b, vec![2, 0]),
        Alert::DecodeError,
    );
    sh_case(
        named(),
        |sh| sh.exts.as_mut().unwrap()[2] = (0x000b, vec![1, 0, 7]),
        Alert::DecodeError,
    );
    // ... and is unsolicited when no ECDHE suite was offered.
    sh_case(
        cfg_suites(&[0x009c]).with_flag(),
        |sh| {
            sh.suite = 0x009c;
            sh.exts.as_mut().unwrap()[2] = (0x000b, vec![1, 0]);
        },
        Alert::UnsupportedExtension,
    );
    // A session id that is ours echoed back means resumption, which this engine does not do.
    let with_sid = Config {
        session_id: vec![7; 16],
        ..Config::default()
    };
    sh_case(
        with_sid.clone(),
        |sh| sh.sid = vec![7; 16],
        Alert::HandshakeFailure,
    );
    sh_accepted(with_sid, |sh| sh.sid = vec![8; 16]);
    // A session id over 32 octets is malformed.
    sh_case(named(), |sh| sh.sid = vec![1; 33], Alert::DecodeError);
    // No extensions at all: no extended master secret, refused by default.
    sh_case(named(), |sh| sh.exts = None, Alert::HandshakeFailure);
}

// ---- ServerKeyExchange ---------------------------------------------------------------------------------------------

#[test]
fn server_key_exchange_ecdhe() {
    for group in [X25519, P256, P384] {
        for (suite, scheme) in [
            (0xc02b, ECDSA_P256_SHA256),
            (0xc02f, RSA_PKCS1_SHA256),
            (0xc030, RSA_PKCS1_SHA384),
            (0xc02c, ECDSA_P384_SHA384),
        ] {
            let mut server = Server::new(suite, group);
            server.scheme = scheme;
            let mut auth = TestAuth::default();
            let c = complete(cfg_named(), &mut server, &mut auth, 5);
            // The Authenticator got the chain as sent, the scheme, the signed content and the signature.
            assert_eq!(auth.calls.len(), 1, "called once per handshake");
            let call = &auth.calls[0];
            assert_eq!(call.name.as_deref(), Some("example.test"));
            assert_eq!(call.chain, chain());
            assert_eq!(call.scheme, scheme);
            let (_, ske_body) = split(&c.server_msgs[2]);
            let params_len = 4 + ske_body[3] as usize;
            assert_eq!(
                call.content,
                [
                    &client_random_for(5)[..],
                    &server.random[..],
                    &ske_body[..params_len]
                ]
                .concat(),
                "client_random || server_random || ServerECDHParams"
            );
            assert_eq!(u16_at(ske_body, params_len), scheme);
            assert_eq!(call.signature.as_slice(), &ske_body[params_len + 4..]);
            // ClientKeyExchange: a one-octet length and a point of the right size for the group.
            let (t, cke) = split(&c.client_msgs[0]);
            assert_eq!(t, CLIENT_KEY_EXCHANGE);
            let want = match group {
                X25519 => 32,
                P256 => 65,
                _ => 97,
            };
            assert_eq!(usize::from(cke[0]), want);
            assert_eq!(cke.len(), 1 + want);
            if group != X25519 {
                assert_eq!(cke[1], 4, "uncompressed");
            }
        }
    }
}

fn ske_fails(group: u16, edit: impl FnOnce(&Server) -> Vec<u8>, alert: Alert) -> Error {
    let mut server = Server::new(0xc02b, group);
    let mut auth = TestAuth::default();
    let (mut hs, ch) = start(cfg_named(), 1);
    server.read_client_hello(&ch);
    let replacement = edit(&server);
    let mut parts = server.hello_parts();
    parts[2] = replacement;
    let err = deliver(&mut hs, &parts, &mut auth).expect_err("ServerKeyExchange must be refused");
    assert_failed(&mut hs, alert);
    err
}

#[test]
fn server_key_exchange_refusals() {
    // Explicit curves (curve_type 1 and 2) and unknown types.
    for ct in [1u8, 2, 0, 4] {
        ske_fails(
            X25519,
            |s| {
                s.ske_for(
                    &ecdh_params(ct, X25519, &s.ecdh_public()),
                    ECDSA_P256_SHA256,
                )
            },
            Alert::IllegalParameter,
        );
    }
    // Groups: not offered (secp521r1, x448, deprecated ones), or offered by default but not by this config.
    for g in [0x0019u16, 0x001e, 0x0001, 0xfe00, 0x0100] {
        ske_fails(
            X25519,
            |s| s.ske_for(&ecdh_params(3, g, &[4; 32]), ECDSA_P256_SHA256),
            Alert::IllegalParameter,
        );
    }
    {
        let cfg = Config {
            groups: vec![NamedGroup::X25519],
            ..cfg_named()
        };
        let mut server = Server::new(0xc02b, P256);
        let mut auth = TestAuth::default();
        flight_fails(cfg, &mut server, |_| {}, &mut auth, Alert::IllegalParameter);
        assert!(
            auth.calls.is_empty(),
            "refused before the Authenticator is asked"
        );
    }
    // Points: wrong length, compressed, off the curve.
    ske_fails(
        X25519,
        |s| s.ske_for(&ecdh_params(3, X25519, &[1; 31]), ECDSA_P256_SHA256),
        Alert::IllegalParameter,
    );
    ske_fails(
        X25519,
        |s| s.ske_for(&ecdh_params(3, X25519, &[1; 33]), ECDSA_P256_SHA256),
        Alert::IllegalParameter,
    );
    ske_fails(
        P256,
        |s| {
            let mut p = s.ecdh_public();
            p[0] = 2;
            s.ske_for(&ecdh_params(3, P256, &p[..33]), ECDSA_P256_SHA256)
        },
        Alert::IllegalParameter,
    );
    ske_fails(
        P256,
        |s| {
            let mut p = s.ecdh_public();
            p[64] ^= 1;
            s.ske_for(&ecdh_params(3, P256, &p), ECDSA_P256_SHA256)
        },
        Alert::IllegalParameter,
    );
    ske_fails(
        P384,
        |s| {
            let mut p = s.ecdh_public();
            p[96] ^= 1;
            s.ske_for(&ecdh_params(3, P384, &p), ECDSA_P256_SHA256)
        },
        Alert::IllegalParameter,
    );
    ske_fails(
        P384,
        |s| {
            s.ske_for(
                &ecdh_params(3, P384, &s.ecdh_public()[..65]),
                ECDSA_P256_SHA256,
            )
        },
        Alert::IllegalParameter,
    );
    // The all-zero X25519 point has small order: the shared secret would be zero (RFC 8422 section 5.11). The
    // key exchange only runs after the Authenticator accepts, so the refusal comes with the client's flight.
    ske_fails(
        X25519,
        |s| s.ske_for(&ecdh_params(3, X25519, &[0; 32]), ECDSA_P256_SHA256),
        Alert::IllegalParameter,
    );
    // Schemes: not offered, or of the wrong family for the suite.
    ske_fails(
        X25519,
        |s| s.ske_for(&ecdh_params(3, X25519, &s.ecdh_public()), 0x0201),
        Alert::IllegalParameter,
    );
    ske_fails(
        X25519,
        |s| s.ske_for(&ecdh_params(3, X25519, &s.ecdh_public()), RSA_PKCS1_SHA256),
        Alert::IllegalParameter,
    );
    {
        let mut server = Server::new(0xc02f, X25519);
        server.scheme = ECDSA_P256_SHA256;
        let mut auth = TestAuth::default();
        flight_fails(
            cfg_named(),
            &mut server,
            |_| {},
            &mut auth,
            Alert::IllegalParameter,
        );
    }
    // Trailing octets after the signature.
    {
        let mut server = Server::new(0xc02b, X25519);
        let mut auth = TestAuth::default();
        flight_fails(
            cfg_named(),
            &mut server,
            |p| {
                let b = split(&p[2]).1.to_vec();
                p[2] = hs(SERVER_KEY_EXCHANGE, &[b, vec![0]].concat());
            },
            &mut auth,
            Alert::DecodeError,
        );
    }
    // ServerKeyExchange for an RSA key transport suite is out of order, and a missing one is too.
    {
        let mut server = Server::new(0x009c, X25519);
        let mut auth = TestAuth::default();
        let cfg = Config::default().with_rsa_key_transport();
        flight_fails(
            cfg,
            &mut server,
            |p| {
                let ske = Server::new(0xc02b, X25519).default_ske();
                p.insert(2, ske);
            },
            &mut auth,
            Alert::UnexpectedMessage,
        );
    }
    {
        let mut server = Server::new(0xc02b, X25519);
        let mut auth = TestAuth::default();
        flight_fails(
            cfg_named(),
            &mut server,
            |p| {
                p.remove(2);
            },
            &mut auth,
            Alert::UnexpectedMessage,
        );
    }
}

#[test]
fn authenticator_decides_on_the_signature() {
    // A signature that does not verify is the Authenticator's call; here it says decrypt_error.
    for flip_at in [0usize, 10, 40] {
        let mut server = Server::new(0xc02b, X25519);
        let mut auth = TestAuth::default();
        let err = flight_fails(
            cfg_named(),
            &mut server,
            |p| {
                let n = p[2].len();
                p[2][n - 1 - flip_at] ^= 0x80;
            },
            &mut auth,
            Alert::DecryptError,
        );
        assert_eq!(err, Error::Alert(Alert::DecryptError));
        assert_eq!(auth.calls.len(), 1);
    }
    // A signature over other parameters (a replayed or swapped key share) fails the same way.
    let mut server = Server::new(0xc02b, X25519);
    let mut auth = TestAuth::default();
    flight_fails(
        cfg_named(),
        &mut server,
        |p| {
            let mut other = Server::new(0xc02b, X25519);
            other.client_random = [9; 32];
            p[2] = other.default_ske();
        },
        &mut auth,
        Alert::DecryptError,
    );
    // The Authenticator's chosen alert is the one sent, whatever it is.
    for alert in [
        Alert::BadCertificate,
        Alert::UnknownCa,
        Alert::CertificateExpired,
        Alert::AccessDenied,
        Alert::InternalError,
    ] {
        let mut server = Server::new(0xc02f, P256);
        let mut auth = TestAuth {
            reject: Some(alert),
            ..TestAuth::default()
        };
        let err = flight_fails(cfg_named(), &mut server, |_| {}, &mut auth, alert);
        assert_eq!(err, Error::Alert(alert));
    }
}

// ---- Finished and the key schedule ---------------------------------------------------------------------------------

fn seed64() -> Vec<u8> {
    (0..64u8)
        .map(|i| i.wrapping_mul(5).wrapping_add(1))
        .collect()
}

/// Entries of the PRF oracle table of `tests/prf.rs` (Python `P_hash`, `docs/notes/oracles.md`): secret is the
/// octets 0..48, seed is `(5i + 1) mod 256` for i in 0..64.
const ORACLE_SHA256_MASTER: &str = "84c208ca90160fae3f0f79ce080756e40ed817b728b36184e8a630ee3f6a491810772bab8a8df17e0acfdd822538314b";
const ORACLE_SHA256_KEYS: &str = "d2965991b7bdc7537ce97691f27ab50ae412b7ab922972bf951dc30c657de63843560de883be546977ebf92cad8725d554ee825ed6f5f000d22d0e77a63072565b6116f683cd15d1b875b4e8843fbbfb628a2245fc282ae98990f6515cd8bdde9e618527778abde8";
const ORACLE_SHA384_MASTER: &str = "6f96ab939b2258975c915a1388703015b4f5c757bc30cdef95804376c6781455d53f7f5b0c48e573a55016056da40dde";
const ORACLE_SHA384_KEYS: &str = "47c12e3cf2c729ff1571785800524a9be8acc1fcab66d0d3186a67eeaa947403aeef107bb9798dbe5d43b39770f1b01640e3bc2b07cf97a27e984ca22a82ebbdcd872e3cb9f800f103a4046fe6fa3aca63656af5a7acd8feb52218d9aa269cb27f124f1bf15f6418";

#[test]
fn finished_and_key_derivation() {
    // 1. The derivation functions against the independent oracle table: main secret, then the key block split.
    let secret: Vec<u8> = (0..48u8).collect();
    let seed = seed64();
    let (first, second): ([u8; 32], [u8; 32]) = (
        seed[..32].try_into().unwrap(),
        seed[32..].try_into().unwrap(),
    );
    // master secret seed: client_random then server_random.
    assert_eq!(
        hex(&derive_master_secret(
            PrfHash::Sha256,
            &secret,
            &first,
            &second,
            None
        )),
        ORACLE_SHA256_MASTER
    );
    assert_eq!(
        hex(&derive_master_secret(
            PrfHash::Sha384,
            &secret,
            &first,
            &second,
            None
        )),
        ORACLE_SHA384_MASTER
    );
    // The extended form is PRF(pms, "extended master secret", session_hash); the oracle has no such label, so
    // the independent P_hash of the test support stands in.
    let session_hash = [0x5a; 32];
    assert_eq!(
        derive_master_secret(
            PrfHash::Sha256,
            &secret,
            &first,
            &second,
            Some(&session_hash)
        )
        .to_vec(),
        tls_prf(false, &secret, b"extended master secret", &session_hash, 48)
    );
    let master: [u8; 48] = secret.clone().try_into().unwrap();
    // key expansion seed is server_random then client_random, so the oracle seed has server_random = first half.
    for (hash, oracle, suite, bulk) in [
        (
            PrfHash::Sha256,
            ORACLE_SHA256_KEYS,
            CipherSuite::ECDHE_ECDSA_AES_128_GCM_SHA256,
            Bulk::Aes128Gcm,
        ),
        (
            PrfHash::Sha256,
            ORACLE_SHA256_KEYS,
            CipherSuite::ECDHE_RSA_CHACHA20_POLY1305_SHA256,
            Bulk::ChaCha20Poly1305,
        ),
        (
            PrfHash::Sha384,
            ORACLE_SHA384_KEYS,
            CipherSuite::ECDHE_RSA_AES_256_GCM_SHA384,
            Bulk::Aes256Gcm,
        ),
    ] {
        let block = unhex(oracle);
        let (k, v) = (bulk.key_len(), bulk.fixed_iv_len());
        let (c, s) = derive_key_block(suite, bulk, hash, &master, &second, &first);
        assert_eq!(c.key(), &block[..k], "client_write_key {suite:?}");
        assert_eq!(s.key(), &block[k..2 * k], "server_write_key {suite:?}");
        assert_eq!(
            c.fixed_iv(),
            &block[2 * k..2 * k + v],
            "client_write_IV {suite:?}"
        );
        assert_eq!(
            s.fixed_iv(),
            &block[2 * k + v..2 * k + 2 * v],
            "server_write_IV {suite:?}"
        );
        assert_eq!(c.suite(), suite);
    }
    // verify_data is the first 12 octets of PRF(master, label, Hash(messages)) with the suite's hash.
    for (hash, sha384) in [(PrfHash::Sha256, false), (PrfHash::Sha384, true)] {
        for client in [true, false] {
            let label: &[u8] = if client {
                b"client finished"
            } else {
                b"server finished"
            };
            let msgs = b"the handshake messages so far";
            assert_eq!(
                finished_verify_data(hash, &master, client, msgs).to_vec(),
                tls_prf(sha384, &master, label, &hash_by(sha384, msgs), 12)
            );
        }
    }

    // 2. Whole handshakes: the keys the engine hands out are those the independent server derives, in the order
    // the record layer needs them, and both Finished messages verify (the server checks the client's inside
    // `complete`, the engine the server's).
    for (suite, name) in SUITES {
        let group = if suite % 3 == 0 { P256 } else { X25519 };
        let mut server = Server::new(suite, group);
        let mut auth = TestAuth::default();
        let c = complete(cfg_named(), &mut server, &mut auth, 3);
        assert_eq!(
            c.shape,
            ["handshake", "ccs", "write_keys", "handshake"],
            "{name}: order of effects"
        );
        assert_eq!(
            c.write_keys.key(),
            server.client_write.0.as_slice(),
            "{name}"
        );
        assert_eq!(
            c.write_keys.fixed_iv(),
            server.client_write.1.as_slice(),
            "{name}"
        );
        assert_eq!(
            c.read_keys.key(),
            server.server_write.0.as_slice(),
            "{name}"
        );
        assert_eq!(
            c.read_keys.fixed_iv(),
            server.server_write.1.as_slice(),
            "{name}"
        );
        assert_eq!(c.write_keys.suite(), CipherSuite(suite));
        assert_eq!(c.hs.cipher_suite(), Some(CipherSuite(suite)));
        // Finished is a 12-octet verify_data, last, and is the client's own computation over the transcript.
        let (t, fin) = split(c.client_msgs.last().unwrap());
        assert_eq!(t, FINISHED);
        assert_eq!(fin.len(), 12);
        assert_eq!(fin, server.client_finished.as_slice());
        // Keys differ per direction.
        assert_ne!(c.write_keys.key(), c.read_keys.key());
        // Redacted Debug.
        assert!(!format!("{:?}", c.write_keys).contains(&hex(c.write_keys.key())));
    }
}

#[test]
fn finished_is_checked_and_ordered() {
    let mut server = Server::new(0xc02b, X25519);
    let mut auth = TestAuth::default();
    // Bit flips in the server's verify_data, a short and a long Finished.
    for case in 0..14 {
        let (mut hs, ch) = start(cfg_named(), 1);
        let msgs = server.hello_flight(&ch);
        let client_msgs = client_handshake_messages(deliver(&mut hs, &msgs, &mut auth).unwrap());
        let fin = server.client_flight(&client_msgs).unwrap();
        hs.handle_change_cipher_spec(&[1]).unwrap();
        let (_, body) = split(&fin);
        let (bad, alert) = match case {
            0..=11 => {
                let mut b = body.to_vec();
                b[case] ^= 1;
                (hs_msg(FINISHED, &b), Alert::DecryptError)
            }
            12 => (hs_msg(FINISHED, &body[..11]), Alert::DecodeError),
            _ => (hs_msg(FINISHED, &[body, &[0]].concat()), Alert::DecodeError),
        };
        hs.handle_handshake(&bad, &mut auth)
            .expect_err("bad Finished");
        assert_failed(&mut hs, alert);
    }
    // Finished before the server's ChangeCipherSpec is out of order (RFC 5246 section 7.4.9).
    let (mut hs, ch) = start(cfg_named(), 1);
    let msgs = server.hello_flight(&ch);
    let client_msgs = client_handshake_messages(deliver(&mut hs, &msgs, &mut auth).unwrap());
    let fin = server.client_flight(&client_msgs).unwrap();
    hs.handle_handshake(&fin, &mut auth)
        .expect_err("Finished without ChangeCipherSpec");
    assert_failed(&mut hs, Alert::UnexpectedMessage);
    // A ChangeCipherSpec other than the single octet 1.
    for body in [&[2u8][..], &[][..], &[1, 1][..], &[0][..]] {
        let (mut hs, ch) = start(cfg_named(), 1);
        let msgs = server.hello_flight(&ch);
        deliver(&mut hs, &msgs, &mut auth).unwrap();
        hs.handle_change_cipher_spec(body)
            .expect_err("bad ChangeCipherSpec");
        assert_failed(&mut hs, Alert::IllegalParameter);
    }
    // A ChangeCipherSpec at any earlier point of the handshake.
    for upto in 0..4 {
        let (mut hs, ch) = start(cfg_named(), 1);
        let msgs = server.hello_flight(&ch);
        deliver(&mut hs, &msgs[..upto], &mut auth).unwrap();
        hs.handle_change_cipher_spec(&[1])
            .expect_err("early ChangeCipherSpec");
        assert_failed(&mut hs, Alert::UnexpectedMessage);
    }
    // After completion nothing but a HelloRequest is acceptable.
    let mut s2 = Server::new(0xc02b, X25519);
    let mut c = complete(cfg_named(), &mut s2, &mut auth, 2);
    c.hs.handle_handshake(&hs_msg(SERVER_HELLO_DONE, &[]), &mut auth)
        .expect_err("late message");
    assert_failed(&mut c.hs, Alert::UnexpectedMessage);
}

#[test]
fn transcript_covers_the_right_messages() {
    // A HelloRequest in the middle of the handshake is refused by the default policy and never hashed (RFC 5246
    // section 7.4.1.1); the outputs here are filtered to handshake messages:
    // the server's transcript has none, and the Finished messages still agree.
    let mut server = Server::new(0xc02b, X25519);
    let mut auth = TestAuth::default();
    let (mut hs, ch) = start(cfg_named(), 4);
    let msgs = server.hello_flight(&ch);
    let mut with_hr = Vec::new();
    for m in &msgs {
        with_hr.push(hs_msg(0, &[]));
        with_hr.push(m.clone());
    }
    with_hr.push(hs_msg(0, &[]));
    let client_msgs = client_handshake_messages(deliver(&mut hs, &with_hr, &mut auth).unwrap());
    let fin = server.client_flight(&client_msgs).unwrap();
    hs.handle_change_cipher_spec(&[1]).unwrap();
    hs.handle_handshake(&hs_msg(0, &[]), &mut auth).unwrap();
    assert!(hs.handle_handshake(&fin, &mut auth).is_ok());
    assert!(hs.accepts_application_data());
    // A HelloRequest with a body is malformed.
    let (mut hs, _) = start(cfg_named(), 1);
    hs.handle_handshake(&hs_msg(0, &[1]), &mut auth)
        .expect_err("body in HelloRequest");
    assert_failed(&mut hs, Alert::DecodeError);
}

#[test]
fn client_authentication_is_answered_with_an_empty_certificate() {
    let mut server = Server::new(0xc02b, P256);
    server.request_cert = true;
    let mut auth = TestAuth::default();
    let c = complete(cfg_named(), &mut server, &mut auth, 6);
    assert_eq!(
        c.shape,
        ["handshake", "handshake", "ccs", "write_keys", "handshake"]
    );
    assert_eq!(
        split(&c.client_msgs[0]),
        (CERTIFICATE, &[0u8, 0, 0][..]),
        "an empty certificate_list"
    );
    assert_eq!(split(&c.client_msgs[1]).0, CLIENT_KEY_EXCHANGE);
    // The CertificateRequest is part of both transcripts (the server's Finished covers it, or `complete` fails).
    // Malformed requests are refused.
    for bad in [
        vec![0u8, 0, 4, 4, 3, 8, 4, 0, 0],
        vec![1, 1, 0, 3, 4, 3, 8, 0, 0],
        vec![1, 1, 0, 2, 4, 3, 0, 1, 0],
        vec![1, 1, 0, 2, 4, 3, 0, 0, 1],
    ] {
        let mut server = Server::new(0xc02b, P256);
        server.request_cert = true;
        let mut auth = TestAuth::default();
        flight_fails(
            cfg_named(),
            &mut server,
            |p| {
                let at = p.len() - 2;
                p[at] = hs(CERTIFICATE_REQUEST, &bad);
            },
            &mut auth,
            Alert::DecodeError,
        );
    }
    // A second CertificateRequest is out of order.
    let mut server = Server::new(0xc02b, P256);
    server.request_cert = true;
    let mut auth = TestAuth::default();
    flight_fails(
        cfg_named(),
        &mut server,
        |p| {
            let at = p.len() - 1;
            p.insert(at, encode_certificate_request());
        },
        &mut auth,
        Alert::UnexpectedMessage,
    );
}

// ---- all suites, order of messages, malformed messages ------------------------------------------------------------------

#[test]
fn client_handshake_ecdhe_all_suites() {
    // Every ECDHE suite with every group, ECDSA and RSA server authentication, with and without a server name,
    // to completion at the message level (the protected application-data phase is the record layer's row).
    for (suite, name) in SUITES {
        for group in [X25519, P256, P384] {
            for cfg in [cfg_named(), Config::default()] {
                let mut server = Server::new(suite, group);
                server.echo_sni = cfg.server_name.is_some();
                let mut auth = TestAuth::default();
                let c = complete(
                    cfg,
                    &mut server,
                    &mut auth,
                    u64::from(suite) ^ u64::from(group),
                );
                assert!(c.hs.extended_master_secret(), "{name}");
                assert_eq!(auth.calls.len(), 1, "{name}");
            }
        }
    }
}

#[test]
fn message_order_is_enforced() {
    let mut auth = TestAuth::default();
    let n = {
        let mut s = Server::new(0xc02b, X25519);
        let (_, ch) = start(cfg_named(), 1);
        s.hello_flight(&ch).len()
    };
    // Every message of the server's flight except the first, delivered first, is unexpected.
    for first in 1..n {
        let mut s = Server::new(0xc02b, X25519);
        let (mut hs, ch) = start(cfg_named(), 1);
        let parts = s.hello_flight(&ch);
        hs.handle_handshake(&parts[first], &mut auth)
            .expect_err("out of order");
        assert_failed(&mut hs, Alert::UnexpectedMessage);
    }
    // So is every swap of two neighbours, and every repeated message.
    for i in 0..n - 1 {
        let mut s = Server::new(0xc02b, X25519);
        let (mut hs, ch) = start(cfg_named(), 1);
        let mut parts = s.hello_flight(&ch);
        parts.swap(i, i + 1);
        deliver(&mut hs, &parts, &mut auth).expect_err("swapped");
        assert_failed(&mut hs, Alert::UnexpectedMessage);
    }
    for i in 0..n {
        let mut s = Server::new(0xc02b, X25519);
        let (mut hs, ch) = start(cfg_named(), 1);
        let mut parts = s.hello_flight(&ch);
        let dup = parts[i].clone();
        parts.insert(i + 1, dup);
        deliver(&mut hs, &parts, &mut auth).expect_err("repeated");
        assert_failed(&mut hs, Alert::UnexpectedMessage);
    }
    // Messages a server never sends to a client, and unknown types, as the first message.
    for t in [CLIENT_HELLO, CLIENT_KEY_EXCHANGE, FINISHED, 15, 4, 99, 255] {
        let (mut hs, _) = start(cfg_named(), 1);
        hs.handle_handshake(&hs_msg(t, &[1, 2, 3]), &mut auth)
            .expect_err("unexpected type");
        assert_failed(&mut hs, Alert::UnexpectedMessage);
    }
}

#[test]
fn truncated_and_malformed_messages() {
    let mut auth = TestAuth::default();
    let mut s = Server::new(0xc02b, P256);
    s.request_cert = true;
    let (_, ch) = start(cfg_named(), 1);
    s.read_client_hello(&ch);
    let flight = s.hello_parts();
    for (idx, msg) in flight.iter().enumerate() {
        let (t, body) = split(msg);
        let prefix = |auth: &mut TestAuth| {
            let (mut hs, _) = start(cfg_named(), 1);
            deliver(&mut hs, &flight[..idx], auth).unwrap();
            hs
        };
        // Every shorter body, and a body with an octet too many: an error and an alert, never a panic.
        let mut variants: Vec<Vec<u8>> = (0..body.len()).map(|n| body[..n].to_vec()).collect();
        variants.push([body, &[0]].concat());
        for v in variants {
            let mut hs = prefix(&mut auth);
            let e = hs.handle_handshake(&hs_msg(t, &v), &mut auth);
            assert!(
                e.is_err(),
                "message {t} cut to {} of {}",
                v.len(),
                body.len()
            );
            assert!(hs.take_alert().is_some());
        }
        // A header whose length does not match the octets: cut at every length, and extended.
        for n in 0..msg.len() {
            let mut hs = prefix(&mut auth);
            assert!(hs.handle_handshake(&msg[..n], &mut auth).is_err());
            assert_eq!(hs.take_alert(), Some(Alert::DecodeError));
        }
        let mut hs = prefix(&mut auth);
        assert!(
            hs.handle_handshake(&[msg.as_slice(), &[0]].concat(), &mut auth)
                .is_err()
        );
        // Flip every octet: any outcome but a panic.
        for i in 0..msg.len() {
            let mut m = msg.clone();
            m[i] ^= 0xff;
            let mut hs = prefix(&mut auth);
            let _ = hs.handle_handshake(&m, &mut auth);
        }
    }
}

// ---- extended master secret, downgrade, RSA key transport ---------------------------------------------------------------

#[test]
fn extended_main_secret_required() {
    // The extension is offered (see client_hello_and_extensions). A server that omits it is refused by default.
    let mut server = Server::new(0xc02b, X25519);
    server.ems = false;
    let mut auth = TestAuth::default();
    let (mut hs, ch) = start(cfg_named(), 1);
    let msgs = server.hello_flight(&ch);
    hs.handle_handshake(&msgs[0], &mut auth)
        .expect_err("no extended master secret");
    assert_failed(&mut hs, Alert::HandshakeFailure);
    assert!(auth.calls.is_empty());
    // ... unless the caller allows it: then the classic derivation is used on both sides (the scripted server
    // derives it independently, so a mismatch would fail the Finished exchange).
    for suite in [0xc02b, 0xc030, 0xcca8] {
        let mut server = Server::new(suite, X25519);
        server.ems = false;
        let cfg = Config {
            require_extended_master_secret: false,
            ..cfg_named()
        };
        let mut auth = TestAuth::default();
        let c = complete(cfg, &mut server, &mut auth, 11);
        assert!(!c.hs.extended_master_secret());
        let seed_cr_sr = [&server.client_random[..], &server.random[..]].concat();
        assert_eq!(
            server.master,
            tls_prf(
                server.sha384(),
                &server.pms,
                b"master secret",
                &seed_cr_sr,
                48
            )
        );
    }
    // When both agree, the extended derivation binds the session hash, which covers the ClientHello up to and
    // including the ClientKeyExchange, and the master secret is not the classic one.
    let mut a = Server::new(0xc02b, X25519);
    let c = complete(cfg_named(), &mut a, &mut TestAuth::default(), 12);
    assert!(c.hs.extended_master_secret());
    let mut upto_cke = c.client_hello.clone();
    for m in &c.server_msgs {
        upto_cke.extend_from_slice(m);
    }
    upto_cke.extend_from_slice(&c.client_msgs[0]);
    assert_eq!(a.session_hash, hash_by(false, &upto_cke));
    let classic = tls_prf(
        false,
        &a.pms,
        b"master secret",
        &[&a.client_random[..], &a.random[..]].concat(),
        48,
    );
    assert_ne!(a.master, classic);
}

#[test]
fn downgrade_sentinel_and_version_checks() {
    let capable = || Config {
        tls13_capable: true,
        ..cfg_named()
    };
    // A TLS 1.3 capable client refuses either sentinel in the last eight octets of ServerHello.random.
    for sentinel in [DOWNGRADE_TLS12, DOWNGRADE_TLS11] {
        let mut server = Server::new(0xc02b, X25519);
        server.random[24..].copy_from_slice(&sentinel);
        let mut auth = TestAuth::default();
        flight_fails(
            capable(),
            &mut server,
            |_| {},
            &mut auth,
            Alert::IllegalParameter,
        );
        assert!(auth.calls.is_empty());
    }
    // The sentinel is only the last eight octets, and only the exact values.
    for (at, bytes) in [
        (0usize, DOWNGRADE_TLS12),
        (16, DOWNGRADE_TLS12),
        (23, DOWNGRADE_TLS11),
    ] {
        let mut server = Server::new(0xc02b, X25519);
        server.random[at..at + 8].copy_from_slice(&bytes);
        complete(capable(), &mut server, &mut TestAuth::default(), 2);
    }
    let mut server = Server::new(0xc02b, X25519);
    server.random[24..].copy_from_slice(&[0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x02]);
    complete(capable(), &mut server, &mut TestAuth::default(), 2);
    // A plain TLS 1.2 client does not check: a 1.3 server legitimately negotiating 1.2 sets it.
    let mut server = Server::new(0xc02b, X25519);
    server.random[24..].copy_from_slice(&DOWNGRADE_TLS12);
    complete(cfg_named(), &mut server, &mut TestAuth::default(), 2);
    // The sentinel is checked before the version: a 1.1 server with the 00 sentinel is refused for it.
    sh_case(
        capable(),
        |sh| {
            sh.version = 0x0302;
            sh.random[24..].copy_from_slice(&DOWNGRADE_TLS11);
        },
        Alert::IllegalParameter,
    );
    // Versions: anything but 1.2 in server_version is protocol_version.
    for v in [0x0301u16, 0x0302, 0x0304, 0x0305, 0x7f1c] {
        sh_case(capable(), |sh| sh.version = v, Alert::ProtocolVersion);
    }
    // supported_versions in the ServerHello: for a 1.3 capable client the server chose 1.3 (this engine cannot
    // continue and says so), for a 1.2-only client it is an extension it never offered.
    sh_case(
        capable(),
        |sh| with_ext(sh, 0x002b, &[3, 4]),
        Alert::ProtocolVersion,
    );
    sh_case(
        cfg_named(),
        |sh| with_ext(sh, 0x002b, &[3, 4]),
        Alert::UnsupportedExtension,
    );
    let mut server = Server::new(0xc02b, X25519);
    let (mut hs, ch) = start(capable(), 1);
    server.read_client_hello(&ch);
    let mut sh = server.default_sh();
    with_ext(&mut sh, 0x002b, &[3, 4]);
    let err = hs
        .handle_handshake(&encode_sh(&sh), &mut TestAuth::default())
        .unwrap_err();
    assert!(matches!(err, Error::Unsupported(_)));
    // The ClientHello of a capable client still says 1.2 and lists 1.3 then 1.2.
    let h = parse_client_hello(&ch);
    assert_eq!(h.version, 0x0303);
    assert_eq!(ext(&h, 0x002b).map(|d| hex(d)), Some("0403040303".into()));
}

#[test]
fn rsa_key_exchange_refused_unless_flag() {
    // Default: no RSA key transport suite is offered, and none is accepted if the server picks one.
    let (_, ch) = start(cfg_named(), 1);
    let h = parse_client_hello(&ch);
    assert!(
        h.suites
            .iter()
            .all(|s| !matches!(s, 0x009c | 0x009d | 0x002f | 0x0035 | 0x003c | 0x003d))
    );
    for suite in [0x009cu16, 0x009d] {
        sh_case(cfg_named(), |sh| sh.suite = suite, Alert::IllegalParameter);
    }
    // Listing one without the flag is a configuration error; finite-field DH is never accepted.
    assert!(Handshake::new(cfg_suites(&[0x009c]), random(1)).is_err());
    for dhe in [0x009eu16, 0x009f, 0x0033, 0x0039, 0x006b, 0xccaa] {
        assert!(
            Handshake::new(cfg_suites(&[dhe]).with_flag(), random(1)).is_err(),
            "{dhe:#x}"
        );
        sh_case(
            Config::default().with_rsa_key_transport(),
            |sh| sh.suite = dhe,
            Alert::IllegalParameter,
        );
    }
    // With the flag: offered last, and a handshake completes. The server decrypts the premaster itself.
    for (suite, name) in [
        (0x009cu16, "TLS_RSA_WITH_AES_128_GCM_SHA256"),
        (0x009d, "TLS_RSA_WITH_AES_256_GCM_SHA384"),
    ] {
        let mut server = Server::new(suite, X25519);
        let mut auth = TestAuth::default();
        let c = complete(
            Config::default().with_rsa_key_transport().with_name(),
            &mut server,
            &mut auth,
            21,
        );
        assert!(
            auth.calls.is_empty(),
            "no signature in this key exchange: {name}"
        );
        assert_eq!(auth.rsa_calls.len(), 1);
        assert_eq!(auth.rsa_calls[0].0.as_deref(), Some("example.test"));
        assert_eq!(auth.rsa_calls[0].1, chain());
        assert_eq!(server.pms.len(), 48);
        assert_eq!(
            &server.pms[..2],
            &[3, 3],
            "client_version of the ClientHello"
        );
        let (_, cke) = split(&c.client_msgs[0]);
        assert_eq!(u16_at(cke, 0) as usize, cke.len() - 2);
        assert_eq!(cke.len() - 2, rsa_public().modulus_bits().div_ceil(8));
        assert_eq!(c.write_keys.key(), server.client_write.0.as_slice());
        assert_eq!(c.shape, ["handshake", "ccs", "write_keys", "handshake"]);
    }
    // Two handshakes never reuse the premaster (fresh randomness each time).
    let mut s1 = Server::new(0x009c, X25519);
    let mut s2 = Server::new(0x009c, X25519);
    complete(
        Config::default().with_rsa_key_transport(),
        &mut s1,
        &mut TestAuth::default(),
        1,
    );
    complete(
        Config::default().with_rsa_key_transport(),
        &mut s2,
        &mut TestAuth::default(),
        2,
    );
    assert_ne!(s1.pms, s2.pms);
    // An Authenticator that does not implement the RSA path refuses it (the trait default), with its alert.
    let mut server = Server::new(0x009c, X25519);
    let mut auth = TestAuth {
        no_rsa: true,
        ..TestAuth::default()
    };
    flight_fails(
        Config::default().with_rsa_key_transport(),
        &mut server,
        |_| {},
        &mut auth,
        Alert::UnsupportedCertificate,
    );
    // ... and a chosen rejection is passed on.
    let mut server = Server::new(0x009c, X25519);
    let mut auth = TestAuth {
        reject: Some(Alert::CertificateRevoked),
        ..TestAuth::default()
    };
    flight_fails(
        Config::default().with_rsa_key_transport(),
        &mut server,
        |_| {},
        &mut auth,
        Alert::CertificateRevoked,
    );
}

// ---- alerts and closure ---------------------------------------------------------------------------------------------------

#[test]
fn alerts_and_fatal_closure() {
    let mut auth = TestAuth::default();
    // The wire form of an alert.
    assert_eq!(alert_body(true, Alert::HandshakeFailure), [2, 40]);
    assert_eq!(alert_body(false, Alert::CloseNotify), [1, 0]);
    // Every fatal alert from the peer ends the connection; nothing is sent back; unknown ones are errors too.
    for code in [10u8, 20, 40, 42, 47, 70, 80, 109, 0, 90, 100, 254, 255] {
        let mut server = Server::new(0xc02b, X25519);
        let c = complete(cfg_named(), &mut server, &mut auth, 1);
        let mut hs = c.hs;
        let err = hs.handle_alert(&[2, code]).unwrap_err();
        assert_eq!(err, Error::Alert(Alert::from_u8(code)));
        assert!(hs.is_closed() && !hs.accepts_application_data());
        assert_eq!(
            hs.take_alert(),
            None,
            "a received fatal alert is not answered"
        );
        assert!(hs.handle_alert(&[1, 0]).is_err());
        assert!(hs.handle_handshake(&hs_msg(0, &[]), &mut auth).is_err());
        assert!(hs.close().is_err());
    }
    // The same mid-handshake, before any key exists.
    let (mut hs, _) = start(cfg_named(), 1);
    assert_eq!(
        hs.handle_alert(&[2, 40]).unwrap_err(),
        Error::Alert(Alert::HandshakeFailure)
    );
    assert!(hs.is_closed());
    // Malformed alerts: a short or long body and an unknown level are fatal (decode_error / illegal_parameter).
    for (body, alert) in [
        (vec![], Alert::DecodeError),
        (vec![2], Alert::DecodeError),
        (vec![2, 40, 0], Alert::DecodeError),
        (vec![0, 40], Alert::IllegalParameter),
        (vec![3, 0], Alert::IllegalParameter),
    ] {
        let (mut hs, _) = start(cfg_named(), 1);
        assert!(hs.handle_alert(&body).is_err());
        assert_eq!(hs.take_alert(), Some(alert));
        assert!(hs.is_closed());
    }
    // Warnings: user_canceled, no_renegotiation and unrecognized_name are ignored; any other warning is an
    // error, an unknown description included.
    for code in [90u8, 100, 112] {
        let (mut hs, _) = start(cfg_named(), 1);
        assert!(hs.handle_alert(&[1, code]).unwrap().is_empty());
        assert!(!hs.is_closed());
    }
    for code in [10u8, 40, 42, 254] {
        let (mut hs, _) = start(cfg_named(), 1);
        assert_eq!(
            hs.handle_alert(&[1, code]).unwrap_err(),
            Error::Alert(Alert::from_u8(code))
        );
        assert!(hs.is_closed());
    }
    // close_notify from the peer: answered with ours, then closed; no more application data.
    let mut server = Server::new(0xc02b, X25519);
    let mut hs = complete(cfg_named(), &mut server, &mut auth, 1).hs;
    let out = hs.handle_alert(&[1, 0]).unwrap();
    assert!(matches!(
        out.as_slice(),
        [
            Output::Alert {
                fatal: false,
                alert: Alert::CloseNotify
            },
            Output::Closed
        ]
    ));
    assert!(hs.is_closed() && !hs.accepts_application_data());
    // Our close: close_notify out, keys forgotten, and the peer's reply completes the closure without a second one.
    let mut server = Server::new(0xc02b, X25519);
    let mut hs = complete(cfg_named(), &mut server, &mut auth, 1).hs;
    let out = hs.close().unwrap();
    assert!(matches!(
        out.as_slice(),
        [Output::Alert {
            fatal: false,
            alert: Alert::CloseNotify
        }]
    ));
    assert!(
        !hs.accepts_application_data(),
        "nothing is sent or accepted after our close_notify"
    );
    assert!(hs.close().is_err());
    let out = hs.handle_alert(&[1, 0]).unwrap();
    assert!(matches!(out.as_slice(), [Output::Closed]));
    assert!(hs.is_closed());
    // A HelloRequest after the handshake is answered with the no_renegotiation warning (never renegotiated);
    // a fatal error stays fatal and gives exactly one alert to send.
    let mut server = Server::new(0xc02b, X25519);
    let mut hs = complete(cfg_named(), &mut server, &mut auth, 1).hs;
    let out = hs.handle_handshake(&hs_msg(0, &[]), &mut auth).unwrap();
    assert!(matches!(
        out.as_slice(),
        [Output::Alert {
            fatal: false,
            alert: Alert::NoRenegotiation
        }]
    ));
    assert!(hs.accepts_application_data());
    hs.handle_handshake(&hs_msg(SERVER_HELLO, &[]), &mut auth)
        .unwrap_err();
    assert_eq!(hs.take_alert(), Some(Alert::UnexpectedMessage));
    assert!(!hs.accepts_application_data() && hs.is_closed());
    // Closing mid-handshake works too and takes the engine out.
    let (mut hs, _) = start(cfg_named(), 1);
    assert!(hs.close().is_ok());
    assert!(!hs.accepts_application_data());
}

#[test]
fn no_application_data_before_completion() {
    let mut server = Server::new(0xc02b, X25519);
    let mut auth = TestAuth::default();
    let (mut hs, ch) = start(cfg_named(), 1);
    assert!(!hs.accepts_application_data());
    let msgs = server.hello_flight(&ch);
    for m in &msgs {
        hs.handle_handshake(m, &mut auth).unwrap();
        assert!(!hs.accepts_application_data());
    }
}

#[test]
fn client_handshake_ecdhe_gcm() {
    // The TLS 1.2 client over records with AES-GCM, ECDSA and RSA authentication: handshake, data both ways,
    // close_notify. (Every suite and the failure cases are in `client_over_record_layer` and
    // `client_over_records_failures`.)
    use over_records::connect;
    use tlskit::record::ContentType;
    for suite in [0xc02bu16, 0xc02c, 0xc02f, 0xc030] {
        let (mut client, mut peer) = connect(suite, P256, 3);
        client.send_application_data(b"GET /").unwrap();
        let mut bytes = client.take_output();
        let recs = over_records::read_all(&mut peer.rx, &mut bytes);
        assert_eq!(recs[0].content_type, ContentType::ApplicationData);
        assert_eq!(recs[0].data, b"GET /");
        let mut wire = Vec::new();
        peer.tx
            .write(ContentType::ApplicationData, b"200", &mut wire)
            .unwrap();
        client.handle_input(&wire).unwrap();
        assert_eq!(
            client.poll_event(),
            Some(tlskit::tls12::Event::ApplicationData(b"200".to_vec()))
        );
    }
}

#[test]
fn server_handshake() {
    // The message-level client engine against the real server engine (a test peer): every suite and group, the keys
    // each side installs agree, and both Finished messages verify. The record-level and negative tests are in
    // `tests/tls12_server.rs`.
    use tlskit::tls12_server::{Credential, ServerConfig, ServerHandshake};
    for (suite, name) in SUITES {
        for group in [X25519, P256, P384] {
            let mut cfg = cfg_named();
            cfg.cipher_suites = vec![CipherSuite(suite)];
            cfg.groups = vec![NamedGroup(group)];
            let (mut client, ch) = Handshake::new(cfg, random(7)).unwrap();
            let signer = if matches!(suite, 0xc02b | 0xc02c | 0xcca9) {
                TestSigner::ecdsa_p256()
            } else {
                TestSigner::rsa()
            };
            let mut server = ServerHandshake::new(
                ServerConfig::new(vec![Credential::ecdhe(chain(), Box::new(signer))]),
                random(9),
            )
            .unwrap();
            let flight: Vec<Vec<u8>> = server
                .handle_handshake(&ch)
                .unwrap()
                .into_iter()
                .map(|o| match o {
                    Output::Handshake(m) => m,
                    other => panic!("unexpected output {other:?}"),
                })
                .collect();
            assert_eq!(flight.len(), 4, "{name}");
            let mut auth = TestAuth::default();
            let outs = deliver(&mut client, &flight, &mut auth).unwrap();
            let mut client_msgs = Vec::new();
            let mut client_write = None;
            for o in outs {
                match o {
                    Output::Handshake(m) => client_msgs.push(m),
                    Output::WriteKeys(k) => client_write = Some(k),
                    Output::ChangeCipherSpec => {}
                    other => panic!("unexpected output {other:?}"),
                }
            }
            let client_write = client_write.unwrap();
            assert_eq!(client_msgs.len(), 2, "ClientKeyExchange and Finished");
            assert!(
                server.handle_handshake(&client_msgs[0]).unwrap().is_empty(),
                "{name}"
            );
            let mut outs = server.handle_change_cipher_spec(&[1]).unwrap();
            let Output::ReadKeys(server_read) = outs.remove(0) else {
                panic!("expected ReadKeys")
            };
            assert_eq!(server_read.key(), client_write.key(), "{name}");
            assert_eq!(server_read.fixed_iv(), client_write.fixed_iv(), "{name}");
            let outs = server.handle_handshake(&client_msgs[1]).unwrap();
            let [
                Output::ChangeCipherSpec,
                Output::WriteKeys(server_write),
                Output::Handshake(fin),
                Output::Established,
            ] = <[Output; 4]>::try_from(outs).unwrap_or_else(|_| panic!("server finish shape"))
            else {
                panic!("server finish shape")
            };
            let mut read = client.handle_change_cipher_spec(&[1]).unwrap();
            let Output::ReadKeys(client_read) = read.remove(0) else {
                panic!("expected ReadKeys")
            };
            assert_eq!(client_read.key(), server_write.key(), "{name}");
            assert_eq!(client_read.fixed_iv(), server_write.fixed_iv(), "{name}");
            let done = client.handle_handshake(&fin, &mut auth).unwrap();
            assert!(matches!(done.as_slice(), [Output::Established]));
            assert!(client.accepts_application_data() && server.accepts_application_data());
            assert_eq!(auth.calls[0].chain, chain());
        }
    }
}

#[test]
fn certificate_message_rules() {
    // A chain of any length is handed over whole; an empty list or an empty entry is refused.
    for n in [1usize, 2, 5] {
        let mut server = Server::new(0xc02b, X25519);
        let long: Vec<Vec<u8>> = (0..n).map(|i| vec![0x30, 0x01, i as u8]).collect();
        let (mut hs, ch) = start(cfg_named(), 1);
        server.read_client_hello(&ch);
        let mut parts = server.hello_parts();
        parts[1] = encode_certificate(&long);
        let mut auth = TestAuth::default();
        // The signature does not depend on the certificates, so the whole flight is accepted.
        deliver(&mut hs, &parts, &mut auth).unwrap();
        assert_eq!(auth.calls[0].chain, long);
    }
    let mut server = Server::new(0xc02b, X25519);
    let mut auth = TestAuth::default();
    flight_fails(
        cfg_named(),
        &mut server,
        |p| p[1] = encode_certificate(&[]),
        &mut auth,
        Alert::HandshakeFailure,
    );
    flight_fails(
        cfg_named(),
        &mut server,
        |p| p[1] = hs(CERTIFICATE, &[0, 0, 3, 0, 0, 0]),
        &mut auth,
        Alert::DecodeError,
    );
    // An entry that claims more than the list holds.
    flight_fails(
        cfg_named(),
        &mut server,
        |p| p[1] = hs(CERTIFICATE, &[0, 0, 5, 0, 0, 9, 1, 2]),
        &mut auth,
        Alert::DecodeError,
    );
}

/// A source that fills a long request with zero octets (and every other octet with a fixed value) but gives a
/// non-zero octet for a one-octet request, to exercise the RSA padding string rule (no zero octet in `PS`).
struct ZeroHeavy;

impl tlskit::tls12::Random for ZeroHeavy {
    fn fill(&mut self, out: &mut [u8]) {
        if out.len() == 1 {
            out[0] = 0x5a;
        } else {
            for (i, b) in out.iter_mut().enumerate() {
                *b = if i % 2 == 0 { 0 } else { 0x77 };
            }
        }
    }
}

#[test]
fn rsa_padding_string_has_no_zero_octets() {
    // RSAES-PKCS1-v1_5 needs a padding string of non-zero octets (RFC 8017 section 7.2.1; RFC 5246 section 7.4.7.1
    // uses it). The server's decryption would find a short message if a zero octet slipped into PS.
    let mut server = Server::new(0x009c, X25519);
    let mut auth = TestAuth::default();
    complete_with(
        Config::default().with_rsa_key_transport(),
        &mut server,
        &mut auth,
        Box::new(ZeroHeavy),
    );
    assert_eq!(server.pms.len(), 48);
}

#[test]
fn signature_scheme_must_have_been_offered() {
    // Right family, but not offered: refused before the Authenticator is asked.
    ske_fails(
        X25519,
        |s| s.ske_for(&ecdh_params(3, X25519, &s.ecdh_public()), 0x0603),
        Alert::IllegalParameter,
    );
    let cfg = Config {
        signature_schemes: vec![tlskit::auth::SignatureScheme::ECDSA_SECP384R1_SHA384],
        ..cfg_named()
    };
    let mut server = Server::new(0xc02b, X25519); // signs with ecdsa_secp256r1_sha256
    let mut auth = TestAuth::default();
    flight_fails(cfg, &mut server, |_| {}, &mut auth, Alert::IllegalParameter);
    assert!(auth.calls.is_empty());
    // The same scheme is accepted once it is on the list.
    let cfg = Config {
        signature_schemes: vec![tlskit::auth::SignatureScheme::ECDSA_SECP256R1_SHA256],
        ..cfg_named()
    };
    let mut server = Server::new(0xc02b, X25519);
    complete(cfg, &mut server, &mut TestAuth::default(), 1);
}

#[test]
fn cbc_hmac_suites() {
    // The engine (handshake messages only) with each CBC-HMAC suite, enabled by the caller: the traffic keys carry
    // the MAC keys and no fixed IV, and agree with the scripted server's independent key block. The record-level
    // handshakes, data and tamper tests are in `tests/tls12_cbc.rs`.
    for suite in [
        0xc009u16, 0xc00a, 0xc013, 0xc014, 0xc023, 0xc024, 0xc027, 0xc028,
    ] {
        for (group, ems) in [(X25519, true), (P256, false), (P384, true)] {
            let mut cfg = cfg_named().with_cbc_suites();
            cfg.cipher_suites = vec![CipherSuite(suite)];
            cfg.require_extended_master_secret = ems;
            let mut server = Server::new(suite, group);
            server.ems = ems;
            let c = complete(cfg, &mut server, &mut TestAuth::default(), 4);
            assert_eq!(c.hs.cipher_suite(), Some(CipherSuite(suite)));
            assert_eq!(c.write_keys.mac_key(), server.client_mac, "{suite:#06x}");
            assert_eq!(c.read_keys.mac_key(), server.server_mac, "{suite:#06x}");
            assert_eq!(c.write_keys.key(), server.client_write.0);
            assert_eq!(c.read_keys.key(), server.server_write.0);
            assert!(c.write_keys.fixed_iv().is_empty() && c.read_keys.fixed_iv().is_empty());
            assert_eq!(c.write_keys.mac_key().len(), suite_mac_len(suite));
        }
    }
}

#[test]
fn ec_point_must_not_be_empty() {
    // ECPoint is point<1..2^8-1> (RFC 8422 section 5.4): a zero-length point is malformed, not merely invalid.
    for group in [X25519, P256, P384] {
        ske_fails(
            group,
            |s| s.ske_for(&ecdh_params(3, group, &[]), ECDSA_P256_SHA256),
            Alert::DecodeError,
        );
    }
}

// ---- the client over the record layer ---------------------------------------------------------------------------------

mod over_records {
    use super::*;
    use tlskit::record::{
        ContentType, HandshakeBuffer as Reassembly, Received, Tls12Protection, Tls12Receiver,
        Tls12Sender, Tls12WriteKeys,
    };
    use tlskit::tls12::{Client, Event};

    pub fn protection(suite: u16) -> Tls12Protection {
        match suite {
            0xc02b | 0xc02f => Tls12Protection::AesGcm128,
            0xc02c | 0xc030 => Tls12Protection::AesGcm256,
            _ => Tls12Protection::ChaCha20Poly1305,
        }
    }

    pub fn keys(suite: u16, k: &(Vec<u8>, Vec<u8>)) -> Tls12WriteKeys {
        Tls12WriteKeys::new(protection(suite), &[], &k.0, &k.1).unwrap()
    }

    /// Reads every complete record in `bytes` with `rx`; returns them.
    pub fn read_all(rx: &mut Tls12Receiver, bytes: &mut Vec<u8>) -> Vec<Received> {
        let mut out = Vec::new();
        while let Ok((r, n)) = rx.read(bytes) {
            bytes.drain(..n);
            out.push(r);
        }
        out
    }

    pub struct Peer {
        pub server: Server,
        pub tx: Tls12Sender,
        pub rx: Tls12Receiver,
    }

    /// Runs a whole handshake over records, feeding the client one octet at a time; returns both ends.
    pub fn connect(suite: u16, group: u16, chunk: usize) -> (Client<TestAuth>, Peer) {
        let mut cfg = cfg_named();
        cfg.cipher_suites = vec![CipherSuite(suite)];
        let mut client = Client::new(cfg, random(7), TestAuth::default()).unwrap();
        let mut peer = Peer {
            server: Server::new(suite, group),
            tx: Tls12Sender::new(),
            rx: Tls12Receiver::new(),
        };
        // ClientHello.
        let mut bytes = client.take_output();
        let recs = read_all(&mut peer.rx, &mut bytes);
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].content_type, ContentType::Handshake);
        let ch = recs[0].data.clone();
        // The server's flight, as records, delivered in small pieces.
        let flight = peer.server.hello_flight(&ch);
        let mut wire = Vec::new();
        for m in &flight {
            peer.tx.write(ContentType::Handshake, m, &mut wire).unwrap();
        }
        for piece in wire.chunks(chunk) {
            client.handle_input(piece).unwrap();
        }
        assert!(client.poll_event().is_none());
        // The client's flight: ClientKeyExchange, ChangeCipherSpec, then Finished under the new keys.
        let mut bytes = client.take_output();
        let mut re = Reassembly::new();
        let mut cke = Vec::new();
        let mut finished = None;
        let mut saw_ccs = false;
        while let Ok((r, n)) = peer.rx.read(&bytes) {
            bytes.drain(..n);
            match r.content_type {
                ContentType::Handshake => {
                    re.push(&r.data).unwrap();
                    while let Some(m) = re.next_message().unwrap() {
                        if saw_ccs {
                            finished = Some(m.encoded);
                        } else {
                            cke.push(m.encoded);
                        }
                    }
                }
                ContentType::ChangeCipherSpec => {
                    assert_eq!(r.data, [1]);
                    peer.server.client_keys(&cke).unwrap();
                    peer.rx
                        .install(&keys(suite, &peer.server.client_write))
                        .unwrap();
                    saw_ccs = true;
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        assert!(bytes.is_empty() && saw_ccs);
        let server_finished = peer.server.client_finished(&finished.unwrap()).unwrap();
        // The server's ChangeCipherSpec and Finished.
        let mut wire = Vec::new();
        peer.tx
            .write(ContentType::ChangeCipherSpec, &[1], &mut wire)
            .unwrap();
        peer.tx
            .install(&keys(suite, &peer.server.server_write))
            .unwrap();
        peer.tx
            .write(ContentType::Handshake, &server_finished, &mut wire)
            .unwrap();
        for piece in wire.chunks(chunk) {
            client.handle_input(piece).unwrap();
        }
        assert_eq!(client.poll_event(), Some(Event::HandshakeComplete));
        assert!(client.is_established());
        (client, peer)
    }
}

#[test]
fn client_over_record_layer() {
    use over_records::*;
    use tlskit::record::ContentType;
    use tlskit::tls12::Event;
    for (suite, _) in SUITES {
        for chunk in [1usize, 7, 100_000] {
            let (mut client, mut peer) =
                connect(suite, if suite % 2 == 0 { P256 } else { X25519 }, chunk);
            // Application data both ways, including a message over the record limit.
            client.send_application_data(b"ping").unwrap();
            let big = vec![0x42u8; 40_000];
            client.send_application_data(&big).unwrap();
            let mut bytes = client.take_output();
            let recs = read_all(&mut peer.rx, &mut bytes);
            let got: Vec<u8> = recs.iter().flat_map(|r| r.data.clone()).collect();
            assert!(
                recs.iter()
                    .all(|r| r.content_type == ContentType::ApplicationData)
            );
            assert_eq!(got, [b"ping".to_vec(), big.clone()].concat());
            assert!(recs.len() >= 4, "40000 octets need at least three records");
            let mut wire = Vec::new();
            peer.tx
                .write(ContentType::ApplicationData, b"pong", &mut wire)
                .unwrap();
            peer.tx
                .write(ContentType::ApplicationData, &big, &mut wire)
                .unwrap();
            client.handle_input(&wire).unwrap();
            let mut data = Vec::new();
            while let Some(Event::ApplicationData(d)) = client.poll_event() {
                data.extend(d);
            }
            assert_eq!(data, [b"pong".to_vec(), big].concat());
            // close_notify on the wire both ways.
            client.close().unwrap();
            assert!(client.send_application_data(b"x").is_err());
            let mut bytes = client.take_output();
            let recs = read_all(&mut peer.rx, &mut bytes);
            assert_eq!(recs.len(), 1);
            assert_eq!(
                (recs[0].content_type, recs[0].data.as_slice()),
                (ContentType::Alert, &[1u8, 0][..])
            );
            let mut wire = Vec::new();
            peer.tx
                .write(ContentType::Alert, &[1, 0], &mut wire)
                .unwrap();
            client.handle_input(&wire).unwrap();
            assert_eq!(client.poll_event(), Some(Event::Closed));
            assert!(client.is_closed());
        }
    }
}

#[test]
fn client_over_records_failures() {
    use over_records::*;
    use tlskit::record::ContentType;
    // A corrupted record after the handshake: bad_record_mac, a fatal alert out, nothing more accepted.
    let (mut client, mut peer) = connect(0xc02b, X25519, 100_000);
    let mut wire = Vec::new();
    peer.tx
        .write(ContentType::ApplicationData, b"hello", &mut wire)
        .unwrap();
    let last = wire.len() - 1;
    wire[last] ^= 1;
    assert_eq!(
        client.handle_input(&wire).unwrap_err(),
        Error::Alert(Alert::BadRecordMac)
    );
    assert!(client.is_closed() && !client.is_established());
    let mut bytes = client.take_output();
    let recs = read_all(&mut peer.rx, &mut bytes);
    assert_eq!(
        (recs[0].content_type, recs[0].data.as_slice()),
        (ContentType::Alert, &[2u8, 20][..])
    );
    assert!(client.send_application_data(b"x").is_err());
    assert!(client.handle_input(&[0]).is_err());
    // The fatal alert we sent is an event too (M9, caller-visible alerts).
    assert_eq!(
        client.poll_event(),
        Some(tlskit::tls12::Event::AlertSent(Alert::BadRecordMac))
    );
    assert!(client.poll_event().is_none());

    // A fatal alert from the server: an error, nothing sent back.
    let (mut client, mut peer) = connect(0xc02b, X25519, 100_000);
    let mut wire = Vec::new();
    peer.tx
        .write(ContentType::Alert, &[2, 40], &mut wire)
        .unwrap();
    assert_eq!(
        client.handle_input(&wire).unwrap_err(),
        Error::Alert(Alert::HandshakeFailure)
    );
    assert!(client.take_output().is_empty());
    assert!(client.is_closed());

    // Application data before the handshake is complete.
    let mut client =
        tlskit::tls12::Client::new(cfg_named(), random(3), TestAuth::default()).unwrap();
    client.take_output();
    assert!(client.send_application_data(b"x").is_err());
    let mut tx = tlskit::record::Tls12Sender::new();
    let mut wire = Vec::new();
    tx.write(ContentType::ApplicationData, b"early", &mut wire)
        .unwrap();
    assert!(client.handle_input(&wire).is_err());
    let mut rx = tlskit::record::Tls12Receiver::new();
    let mut out = client.take_output();
    let recs = read_all(&mut rx, &mut out);
    assert_eq!(recs[0].data, [2, 10], "unexpected_message");

    // A rejecting Authenticator ends the connection with its alert on the wire.
    let mut server = Server::new(0xc02b, X25519);
    let mut client = tlskit::tls12::Client::new(
        cfg_named(),
        random(1),
        TestAuth {
            reject: Some(Alert::UnknownCa),
            ..TestAuth::default()
        },
    )
    .unwrap();
    let mut rx = tlskit::record::Tls12Receiver::new();
    let mut out = client.take_output();
    let ch = read_all(&mut rx, &mut out)[0].data.clone();
    let mut tx = tlskit::record::Tls12Sender::new();
    let mut wire = Vec::new();
    for m in server.hello_flight(&ch) {
        tx.write(ContentType::Handshake, &m, &mut wire).unwrap();
    }
    assert_eq!(
        client.handle_input(&wire).unwrap_err(),
        Error::Alert(Alert::UnknownCa)
    );
    let mut out = client.take_output();
    let recs = read_all(&mut rx, &mut out);
    assert_eq!(recs[0].data, [2, 48]);

    // A handshake message split by a record of another type is refused.
    let mut server = Server::new(0xc02b, X25519);
    let mut client =
        tlskit::tls12::Client::new(cfg_named(), random(1), TestAuth::default()).unwrap();
    let mut rx = tlskit::record::Tls12Receiver::new();
    let mut out = client.take_output();
    let ch = read_all(&mut rx, &mut out)[0].data.clone();
    let flight = server.hello_flight(&ch);
    let mut tx = tlskit::record::Tls12Sender::new();
    let mut wire = Vec::new();
    tx.write(ContentType::Handshake, &flight[0][..10], &mut wire)
        .unwrap();
    tx.write(ContentType::Alert, &[1, 100], &mut wire).unwrap();
    assert_eq!(
        client.handle_input(&wire).unwrap_err(),
        Error::Alert(Alert::UnexpectedMessage)
    );
}
