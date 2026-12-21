//! Tests of the TLS 1.3 client handshake engine (`tlskit::tls13::Handshake`) against a scripted server written from
//! RFC 9846 sections 4 and 7 with the crate's public primitives (`tests/common/tls13_peer.rs`), plus the negative
//! cases: every check a client makes on a server message, order, truncation, post-handshake garbage and the
//! Authenticator's refusal. The RFC 8448 traces are in `tests/traces.rs`.
//!
//! The engine works on handshake messages; the record adapter is the `tls13::client_over_records` row and its stub
//! stays ignored until `record` lands.
#![allow(clippy::doc_markdown)]
#![allow(clippy::many_single_char_names, clippy::cast_possible_truncation)]
#![allow(clippy::type_complexity)]
#![allow(clippy::too_many_lines)]

mod common;

use common::sha256;
use common::tls13_peer::{
    Alg, ParsedClientHello, Server, ShParams, exts, fake_chain, frame, parse_client_hello, u16be,
    vec8, vec16,
};
use tlskit::auth::{Authenticator, ServerAuth, Verdict};
use tlskit::record::{ContentType, Tls13Receiver, Tls13Sender, Tls13Suite};
use tlskit::tls13::{
    Action, CertificateRequestPolicy, CipherSuite, Client, ClientExtension, ClientInputs, Config,
    Event, Handshake, Level, NamedGroup,
};
use tlskit::{Alert, Error, p256};

// ------------------------------------------------------------------ the caller's Authenticator

/// Verifies the ECDSA P-256 CertificateVerify the scripted server makes and records what it was handed.
struct EcAuth {
    key: p256::PublicKey,
    reject: Option<Alert>,
    calls: usize,
    chain: Vec<Vec<u8>>,
    scheme: u16,
    content: Vec<u8>,
    signature: Vec<u8>,
    name: Option<String>,
}

fn ec_auth(reject: Option<Alert>) -> EcAuth {
    EcAuth {
        key: common::tls13_peer::signing_key().public_key(),
        reject,
        calls: 0,
        chain: Vec::new(),
        scheme: 0,
        content: Vec::new(),
        signature: Vec::new(),
        name: None,
    }
}

impl Authenticator for EcAuth {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        self.calls += 1;
        self.chain = a.certificates.iter().map(|c| c.to_vec()).collect();
        self.scheme = a.scheme.0;
        self.content = a.signed_content.to_vec();
        self.signature = a.signature.to_vec();
        self.name = a.server_name.map(str::to_owned);
        if let Some(r) = self.reject {
            return Verdict::Reject(r);
        }
        let d = sha256(a.signed_content);
        match tlskit::ecdsa::p256::verify_der(&self.key, &d, a.signature) {
            Ok(()) => Verdict::Accept,
            Err(_) => Verdict::Reject(Alert::DecryptError),
        }
    }
}

// ------------------------------------------------------------------ harness

fn inputs() -> ClientInputs {
    ClientInputs {
        random: [0x11; 32],
        legacy_session_id: Vec::new(),
        x25519_secret: Some([0x22; 32]),
        p256_secret: Some([0x33; 32]),
        p384_secret: Some([0x44; 48]),
    }
}

fn base_config() -> Config {
    Config {
        server_name: Some("example.test".into()),
        ..Config::default()
    }
}

fn config_for(group: u16) -> Config {
    Config {
        key_share_groups: vec![NamedGroup(group)],
        ..base_config()
    }
}

struct Conn {
    h: Handshake<EcAuth>,
    s: Server,
    ch: ParsedClientHello,
    ch_bytes: Vec<u8>,
}

fn drain(h: &mut Handshake<EcAuth>) -> Vec<Action> {
    std::iter::from_fn(|| h.poll()).collect()
}

fn take_hello(h: &mut Handshake<EcAuth>) -> Vec<u8> {
    match h.poll() {
        Some(Action::SendHandshake {
            level: Level::Initial,
            message,
        }) => message,
        other => panic!("expected a ClientHello, got {other:?}"),
    }
}

fn conn_with(cfg: Config, inp: ClientInputs, suite: u16, group: u16, auth: EcAuth) -> Conn {
    let mut h = Handshake::new(cfg, inp, auth).expect("new");
    let ch_bytes = take_hello(&mut h);
    assert!(h.poll().is_none());
    let mut s = Server::new(suite, group);
    let ch = s.take_client_hello(&ch_bytes);
    Conn { h, s, ch, ch_bytes }
}

fn conn(suite: u16, group: u16) -> Conn {
    conn_with(config_for(group), inputs(), suite, group, ec_auth(None))
}

/// Feeds the honest ServerHello and drains the two key installs.
fn after_server_hello(c: &mut Conn) {
    let sh = c.s.server_hello(&c.ch);
    c.h.handle_message(&sh).expect("ServerHello");
    let a = drain(&mut c.h);
    assert_eq!(a.len(), 2, "{a:?}");
    assert!(matches!(
        &a[0],
        Action::SetReadKeys {
            level: Level::Handshake,
            ..
        }
    ));
    assert!(matches!(
        &a[1],
        Action::SetWriteKeys {
            level: Level::Handshake,
            ..
        }
    ));
}

/// Runs the whole honest handshake to completion; returns the actions of the final step.
fn complete(c: &mut Conn) -> Vec<Action> {
    after_server_hello(c);
    let flight = c.s.flight(&fake_chain());
    for m in &flight[..3] {
        c.h.handle_message(m).expect("flight");
        assert!(c.h.poll().is_none(), "nothing is sent before Finished");
    }
    c.h.handle_message(&flight[3]).expect("server Finished");
    let a = drain(&mut c.h);
    assert!(c.h.is_connected());
    a
}

fn connected(suite: u16, group: u16) -> Conn {
    let mut c = conn(suite, group);
    let _ = complete(&mut c);
    c
}

/// The engine must be dead after an error alert: the alert is queued, no secret is left, no input is accepted.
fn assert_failed(h: &mut Handshake<EcAuth>, alert: Alert) {
    assert!(h.is_failed());
    let a = drain(h);
    assert!(
        matches!(a.as_slice(), [Action::Alert(x)] if *x == alert),
        "queued actions: {a:?}"
    );
    assert!(h.secrets().handshake_secret().is_none());
    assert!(h.secrets().client_application_traffic_secret().is_none());
    assert_eq!(
        h.handle_message(&frame(2, &[])),
        Err(Error::Alert(Alert::UnexpectedMessage))
    );
    assert!(h.poll().is_none());
}

fn expect_alert(c: &mut Conn, msg: &[u8], alert: Alert) {
    assert_eq!(c.h.handle_message(msg), Err(Error::Alert(alert)));
    // The ServerHello's two key installs (when it was accepted) precede the alert; drop them.
    let a = drain(&mut c.h);
    assert!(
        matches!(a.last(), Some(Action::Alert(x)) if *x == alert),
        "queued actions: {a:?}"
    );
    assert!(c.h.is_failed());
    assert!(c.h.secrets().handshake_secret().is_none());
    assert_eq!(
        c.h.handle_message(&frame(8, &[0, 0])),
        Err(Error::Alert(Alert::UnexpectedMessage))
    );
}

const ALL_SUITES: [u16; 3] = [0x1301, 0x1302, 0x1303];
const ALL_GROUPS: [u16; 3] = [0x001d, 0x0017, 0x0018];

// ------------------------------------------------------------------ ClientHello

#[test]
fn client_hello_encode() {
    let mut h = Handshake::new(base_config(), inputs(), ec_auth(None)).unwrap();
    let bytes = take_hello(&mut h);
    let ch = parse_client_hello(&bytes);
    assert_eq!(ch.legacy_version, 0x0303);
    assert_eq!(ch.random, [0x11; 32]);
    assert_eq!(ch.session_id, Vec::<u8>::new());
    assert_eq!(ch.suites, [0x1301, 0x1302, 0x1303]);
    assert_eq!(ch.compression, [0]);
    let types: Vec<u16> = ch.extensions.iter().map(|(t, _)| *t).collect();
    // server_name, supported_groups, key_share, supported_versions, signature_algorithms; no PSK, no early data, no
    // cookie in a first ClientHello.
    assert_eq!(types, [0, 10, 51, 43, 13]);
    // server_name: list length, name_type 0, host_name length, "example.test".
    let name = b"example.test";
    let mut sn = vec![0, 15, 0, 0, 12];
    sn.extend_from_slice(name);
    assert_eq!(ch.ext(0).unwrap(), sn.as_slice());
    assert_eq!(ch.ext(43).unwrap(), [2, 3, 4]);
    assert_eq!(ch.groups(), [0x001d, 0x0017, 0x0018]);
    let sigs = ch.ext(13).unwrap();
    assert_eq!(
        usize::from(u16::from_be_bytes([sigs[0], sigs[1]])),
        sigs.len() - 2
    );
    let first: Vec<u16> = sigs[2..]
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    assert_eq!(first[..2], [0x0403, 0x0503]);
    // Legacy SHA-1 values are not offered by default; PKCS#1 v1.5 stays last for certificates only.
    assert!(!first.contains(&0x0201) && !first.contains(&0x0203));
    let shares = ch.shares();
    assert_eq!(shares.len(), 1);
    let x = tlskit::x25519::SecretKey::from_random_octets([0x22; 32]);
    assert_eq!(shares[0], (0x001d, x.public_key().to_vec()));
    // The same engine without a server name omits the extension.
    let mut h = Handshake::new(Config::default(), inputs(), ec_auth(None)).unwrap();
    let ch = parse_client_hello(&take_hello(&mut h));
    assert!(ch.ext(0).is_none());
    // Shares of the other groups: uncompressed points of the right length.
    for (g, len) in [(0x0017u16, 65usize), (0x0018, 97)] {
        let mut h = Handshake::new(config_for(g), inputs(), ec_auth(None)).unwrap();
        let ch = parse_client_hello(&take_hello(&mut h));
        let (sg, kx) = ch.shares().remove(0);
        assert_eq!(sg, g);
        assert_eq!(kx.len(), len);
        assert_eq!(kx[0], 4);
    }
    // Several shares, in the order of the configuration; PSK key exchange modes only when listed.
    let cfg = Config {
        key_share_groups: vec![NamedGroup::X25519, NamedGroup::SECP384R1],
        extensions: {
            let mut e = Config::default().extensions;
            e.push(ClientExtension::PskKeyExchangeModes(vec![1]));
            e
        },
        ..base_config()
    };
    let mut h = Handshake::new(cfg, inputs(), ec_auth(None)).unwrap();
    let ch = parse_client_hello(&take_hello(&mut h));
    let gs: Vec<u16> = ch.shares().iter().map(|(g, _)| *g).collect();
    assert_eq!(gs, [0x001d, 0x0018]);
    assert_eq!(ch.ext(45).unwrap(), [1, 1]);
    // Compatibility mode needs a 32-octet legacy_session_id and echoes it.
    let mut inp = inputs();
    inp.legacy_session_id = vec![0xab; 32];
    let cfg = Config {
        compatibility_mode: true,
        ..base_config()
    };
    let mut h = Handshake::new(cfg, inp, ec_auth(None)).unwrap();
    assert_eq!(
        parse_client_hello(&take_hello(&mut h)).session_id,
        [0xab; 32]
    );
}

#[test]
fn client_hello_configuration_is_validated() {
    let bad = |cfg: Config, inp: ClientInputs| Handshake::new(cfg, inp, ec_auth(None)).err();
    // A key share group without its secret.
    let mut inp = inputs();
    inp.p256_secret = None;
    assert!(bad(config_for(0x0017), inp).is_some());
    // A key share group the client does not list in supported_groups.
    let cfg = Config {
        supported_groups: vec![0x0017],
        key_share_groups: vec![NamedGroup::X25519],
        ..base_config()
    };
    assert!(bad(cfg, inputs()).is_some());
    // A group this crate cannot make a share for.
    let cfg = Config {
        supported_groups: vec![0x001e],
        key_share_groups: vec![NamedGroup(0x001e)],
        ..base_config()
    };
    assert!(matches!(bad(cfg, inputs()), Some(Error::Unsupported(_))));
    // secp521r1 and the finite-field groups are implemented, but the share needs its secret (`ExtraSecrets`).
    for g in [0x0019u16, 0x0100] {
        let cfg = Config {
            supported_groups: vec![g],
            key_share_groups: vec![NamedGroup(g)],
            ..base_config()
        };
        assert!(
            matches!(bad(cfg, inputs()), Some(Error::Invalid(_))),
            "{g:#06x}"
        );
    }
    // Session id and compatibility mode disagree, both ways.
    let mut inp = inputs();
    inp.legacy_session_id = vec![1; 32];
    assert!(bad(base_config(), inp).is_some());
    let cfg = Config {
        compatibility_mode: true,
        ..base_config()
    };
    assert!(bad(cfg, inputs()).is_some());
    // A cipher suite of TLS 1.2, none at all.
    let cfg = Config {
        cipher_suites: vec![CipherSuite(0xc02f)],
        ..base_config()
    };
    assert!(matches!(bad(cfg, inputs()), Some(Error::Unsupported(_))));
    let cfg = Config {
        cipher_suites: vec![],
        ..base_config()
    };
    assert!(bad(cfg, inputs()).is_some());
    // Duplicate extension entries; padding that is not last; a mandatory extension missing; pre_shared_key and
    // early_data are never offered; an empty signature_algorithms.
    let mut e = Config::default().extensions;
    e.push(ClientExtension::ServerName);
    let cfg = Config {
        extensions: e,
        ..base_config()
    };
    assert!(bad(cfg, inputs()).is_some());
    let mut e = Config::default().extensions;
    e.insert(0, ClientExtension::PaddingAfterRetry(300));
    let cfg = Config {
        extensions: e,
        ..base_config()
    };
    assert!(bad(cfg, inputs()).is_some());
    let cfg = Config {
        extensions: vec![ClientExtension::ServerName],
        ..base_config()
    };
    assert!(bad(cfg, inputs()).is_some());
    for typ in [41u16, 42, 49] {
        let mut e = Config::default().extensions;
        e.push(ClientExtension::Raw { typ, data: vec![0] });
        let cfg = Config {
            extensions: e,
            ..base_config()
        };
        assert!(
            matches!(bad(cfg, inputs()), Some(Error::Unsupported(_))),
            "{typ}"
        );
    }
    let cfg = Config {
        signature_algorithms: vec![],
        ..base_config()
    };
    assert!(bad(cfg, inputs()).is_some());
    // An out-of-range P-256 scalar is refused rather than reduced.
    let mut inp = inputs();
    inp.p256_secret = Some([0xff; 32]);
    assert!(bad(config_for(0x0017), inp).is_some());
}

// ------------------------------------------------------------------ ServerHello and the key schedule

#[test]
fn server_hello_and_key_schedule() {
    for suite in ALL_SUITES {
        for group in ALL_GROUPS {
            let mut c = conn(suite, group);
            let sh = c.s.server_hello(&c.ch);
            c.h.handle_message(&sh).unwrap();
            let a = drain(&mut c.h);
            let alg = Alg::of_suite(suite);
            let kl = common::tls13_peer::key_len(suite);
            assert_eq!(c.h.cipher_suite(), Some(CipherSuite(suite)));
            let s = c.h.secrets();
            assert_eq!(s.handshake_secret().unwrap(), c.s.handshake_secret);
            assert_eq!(s.master_secret().unwrap(), c.s.master_secret);
            assert_eq!(s.client_handshake_traffic_secret().unwrap(), c.s.c_hs);
            assert_eq!(s.server_handshake_traffic_secret().unwrap(), c.s.s_hs);
            assert_eq!(
                s.early_secret().unwrap(),
                alg.extract(&[], &vec![0u8; alg.len()])
            );
            let (Action::SetReadKeys { keys: r, .. }, Action::SetWriteKeys { keys: w, .. }) =
                (&a[0], &a[1])
            else {
                panic!("{a:?}")
            };
            assert_eq!(r.suite, CipherSuite(suite));
            assert_eq!(r.secret.as_bytes(), c.s.s_hs);
            assert_eq!(r.key.as_bytes(), alg.label(&c.s.s_hs, "key", b"", kl));
            assert_eq!(r.iv.as_slice(), alg.label(&c.s.s_hs, "iv", b"", 12));
            assert_eq!(w.secret.as_bytes(), c.s.c_hs);
            assert_eq!(w.key.as_bytes(), alg.label(&c.s.c_hs, "key", b"", kl));
            assert_eq!(w.iv.as_slice(), alg.label(&c.s.c_hs, "iv", b"", 12));
        }
    }
}

/// Builds a ServerHello from the honest parameters with one change and returns the engine's answer.
fn server_hello_with(change: impl FnOnce(&mut ShParams)) -> (Conn, Result<(), Error>) {
    let mut c = conn(0x1301, 0x001d);
    let mut p = c.s.sh_params(&c.ch);
    change(&mut p);
    let sh = c.s.server_hello_from(&p, &c.ch);
    let r = c.h.handle_message(&sh);
    (c, r)
}

fn sh_rejected(change: impl FnOnce(&mut ShParams), alert: Alert) {
    let (mut c, r) = server_hello_with(change);
    assert_eq!(r, Err(Error::Alert(alert)));
    assert_failed(&mut c.h, alert);
}

fn set_ext(p: &mut ShParams, typ: u16, data: Vec<u8>) {
    if let Some(e) = p.extensions.iter_mut().find(|(t, _)| *t == typ) {
        e.1 = data;
    } else {
        p.extensions.push((typ, data));
    }
}

fn drop_ext(p: &mut ShParams, typ: u16) {
    p.extensions.retain(|(t, _)| *t != typ);
}

#[test]
fn server_hello_checks() {
    // Legacy fields.
    sh_rejected(|p| p.legacy_version = 0x0302, Alert::ProtocolVersion);
    sh_rejected(|p| p.legacy_version = 0x0304, Alert::ProtocolVersion);
    sh_rejected(|p| p.session_id = vec![1, 2, 3], Alert::IllegalParameter);
    sh_rejected(|p| p.compression = 1, Alert::IllegalParameter);
    // A suite that was not offered: TLS 1.2's, an unlisted TLS 1.3 one, and CCM.
    for s in [0xc02f_u16, 0x1304, 0x1305, 0x0000] {
        sh_rejected(|p| p.suite = s, Alert::IllegalParameter);
    }
    // supported_versions: absent means a server that negotiates 1.2 or below; the downgrade sentinels of section
    // 4.2.3 are an illegal_parameter, anything else a protocol_version (this engine never offered 1.2).
    sh_rejected(|p| drop_ext(p, 43), Alert::ProtocolVersion);
    for tail in [
        [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01],
        [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x00],
    ] {
        sh_rejected(
            |p| {
                drop_ext(p, 43);
                p.random[24..].copy_from_slice(&tail);
            },
            Alert::IllegalParameter,
        );
    }
    sh_rejected(|p| set_ext(p, 43, vec![3, 3]), Alert::IllegalParameter);
    sh_rejected(|p| set_ext(p, 43, vec![3, 5]), Alert::IllegalParameter);
    sh_rejected(|p| set_ext(p, 43, vec![3, 4, 0]), Alert::DecodeError);
    sh_rejected(|p| set_ext(p, 43, vec![3]), Alert::DecodeError);
    // key_share: missing, group never shared, wrong length, invalid values, trailing data.
    sh_rejected(|p| drop_ext(p, 51), Alert::MissingExtension);
    let kx = |g: u16, k: &[u8]| {
        let mut v = u16be(g).to_vec();
        v.extend_from_slice(&vec16(k));
        v
    };
    sh_rejected(
        |p| set_ext(p, 51, kx(0x0017, &[4; 65])),
        Alert::IllegalParameter,
    );
    // A perfectly valid secp256r1 share for a group the client sent no share for (it holds the secret, but the
    // server may only answer a share that was offered).
    let valid_p256 = common::tls13_peer::KeyPair::new(0x0017, 9).public();
    sh_rejected(
        |p| set_ext(p, 51, kx(0x0017, &valid_p256)),
        Alert::IllegalParameter,
    );
    sh_rejected(
        |p| set_ext(p, 51, kx(0x001d, &[9; 31])),
        Alert::IllegalParameter,
    );
    sh_rejected(
        |p| set_ext(p, 51, kx(0x001d, &[9; 33])),
        Alert::IllegalParameter,
    );
    sh_rejected(
        |p| set_ext(p, 51, kx(0x001d, &[0; 32])),
        Alert::IllegalParameter,
    );
    sh_rejected(|p| set_ext(p, 51, kx(0x001d, &[])), Alert::IllegalParameter);
    sh_rejected(
        |p| {
            let mut v = kx(0x001d, &[9; 32]);
            v.push(0);
            set_ext(p, 51, v);
        },
        Alert::DecodeError,
    );
    // Extensions a ServerHello may not carry or that were never offered.
    sh_rejected(|p| set_ext(p, 41, vec![0, 0]), Alert::UnsupportedExtension);
    sh_rejected(|p| set_ext(p, 44, vec![0, 1, 1]), Alert::IllegalParameter);
    sh_rejected(|p| set_ext(p, 0, vec![]), Alert::IllegalParameter);
    sh_rejected(|p| set_ext(p, 0x7777, vec![1]), Alert::UnsupportedExtension);
    sh_rejected(
        |p| {
            let e = p.extensions[0].clone();
            p.extensions.push(e);
        },
        Alert::IllegalParameter,
    );
}

#[test]
fn p256_and_p384_key_exchange_values_are_validated() {
    for (group, len) in [(0x0017u16, 65usize), (0x0018, 97)] {
        let mk = |kx: Vec<u8>| {
            let mut c = conn(0x1301, group);
            let mut p = c.s.sh_params(&c.ch);
            let mut v = u16be(group).to_vec();
            v.extend_from_slice(&vec16(&kx));
            set_ext(&mut p, 51, v);
            let sh = c.s.server_hello_from(&p, &c.ch);
            (c.h.handle_message(&sh), c)
        };
        // Compressed form, infinity, off the curve, wrong length.
        let mut off = vec![4u8];
        off.extend_from_slice(&vec![1u8; len - 1]);
        let mut compressed = vec![2u8];
        compressed.extend_from_slice(&vec![1u8; (len - 1) / 2]);
        for bad in [
            off,
            compressed,
            vec![0u8],
            vec![4u8; len + 1],
            vec![4u8; len - 1],
        ] {
            let (r, mut c) = mk(bad);
            assert_eq!(r, Err(Error::Alert(Alert::IllegalParameter)));
            assert_failed(&mut c.h, Alert::IllegalParameter);
        }
    }
}

#[test]
fn every_truncation_and_extension_of_a_server_message_is_a_decode_error() {
    let mut c = conn(0x1301, 0x001d);
    let sh = c.s.server_hello(&c.ch);
    for n in 0..sh.len() {
        let mut c2 = conn(0x1301, 0x001d);
        let _ = c2.s.server_hello(&c2.ch);
        assert_eq!(
            c2.h.handle_message(&sh[..n]),
            Err(Error::Alert(Alert::DecodeError)),
            "prefix of {n}"
        );
        assert_failed(&mut c2.h, Alert::DecodeError);
    }
    // Header that promises more than is there, the same body shortened inside, and trailing octets.
    let mut long = sh.clone();
    long.push(0);
    assert_eq!(
        c.h.handle_message(&long),
        Err(Error::Alert(Alert::DecodeError))
    );
    // A body cut short but with a consistent header.
    let body = &sh[4..sh.len() - 1];
    let mut c3 = conn(0x1301, 0x001d);
    let _ = c3.s.server_hello(&c3.ch);
    assert_eq!(
        c3.h.handle_message(&frame(2, body)),
        Err(Error::Alert(Alert::DecodeError))
    );
}

// ------------------------------------------------------------------ the server's flight

#[test]
fn encrypted_extensions_and_certificate_flow() {
    let mut c = conn(0x1301, 0x001d);
    after_server_hello(&mut c);
    let chain = fake_chain();
    let ee = c.s.encrypted_extensions(&[]);
    let cert = c.s.certificate(&chain);
    let content_expected = {
        // The transcript the signature covers ends with the Certificate message.
        c.s.cv_content()
    };
    let cv = c.s.certificate_verify();
    c.h.handle_message(&ee).unwrap();
    assert_eq!(c.h.authenticator().calls, 0);
    c.h.handle_message(&cert).unwrap();
    assert_eq!(
        c.h.authenticator().calls,
        0,
        "the signature comes after the chain"
    );
    c.h.handle_message(&cv).unwrap();
    let a = c.h.authenticator();
    assert_eq!(a.calls, 1);
    assert_eq!(
        a.chain, chain,
        "the chain is handed over as opaque octets, leaf first"
    );
    assert_eq!(a.scheme, 0x0403);
    assert_eq!(a.content, content_expected);
    assert_eq!(a.name.as_deref(), Some("example.test"));
    // The content is 64 spaces, the context string, a zero octet and the transcript hash.
    assert_eq!(&a.content[..64], [0x20u8; 64]);
    assert_eq!(&a.content[64..97], b"TLS 1.3, server CertificateVerify");
    assert_eq!(a.content[97], 0);
    assert_eq!(a.content.len(), 98 + 32);
    assert!(c.h.poll().is_none());
    // Extensions the caller offered are surfaced, in order.
    let cfg = Config {
        extensions: {
            let mut e = Config::default().extensions;
            e.push(ClientExtension::Raw {
                typ: 16,
                data: vec![0, 3, 2, b'h', b'2'],
            });
            e
        },
        ..config_for(0x001d)
    };
    let mut c = conn_with(cfg, inputs(), 0x1301, 0x001d, ec_auth(None));
    after_server_hello(&mut c);
    let ee =
        c.s.encrypted_extensions(&[(16, vec![0, 3, 2, b'h', b'2']), (10, vec![0, 2, 0, 0x17])]);
    c.h.handle_message(&ee).unwrap();
    assert_eq!(c.h.server_extensions().len(), 2);
    assert_eq!(c.h.server_extensions()[0], (16, vec![0, 3, 2, b'h', b'2']));
}

#[test]
fn flight_messages_out_of_order_are_unexpected_message() {
    // Every message type at every stage of the server's flight: only the one the state machine waits for is
    // accepted. Stage 0 waits for the ServerHello, 1 for EncryptedExtensions, 2 for Certificate (or a request), 3
    // for CertificateVerify, 4 for Finished.
    let types: [u8; 9] = [1, 2, 4, 8, 11, 13, 15, 20, 24];
    for stage in 0..5 {
        let allowed: &[u8] = match stage {
            0 => &[2],
            1 => &[8],
            2 => &[11, 13],
            3 => &[15],
            _ => &[20],
        };
        for t in types {
            if allowed.contains(&t) {
                continue;
            }
            let mut c = conn(0x1301, 0x001d);
            if stage >= 1 {
                after_server_hello(&mut c);
            }
            if stage >= 2 {
                let ee = c.s.encrypted_extensions(&[]);
                c.h.handle_message(&ee).unwrap();
            }
            if stage >= 3 {
                let cert = c.s.certificate(&fake_chain());
                c.h.handle_message(&cert).unwrap();
            }
            if stage >= 4 {
                let cv = c.s.certificate_verify();
                c.h.handle_message(&cv).unwrap();
            }
            let _ = drain(&mut c.h);
            assert_eq!(
                c.h.handle_message(&frame(t, &[0, 0, 0, 0])),
                Err(Error::Alert(Alert::UnexpectedMessage)),
                "stage {stage} type {t}"
            );
            assert_failed(&mut c.h, Alert::UnexpectedMessage);
        }
    }
}

#[test]
fn encrypted_extensions_checks() {
    let cases: Vec<(Vec<(u16, Vec<u8>)>, Alert)> = vec![
        // never offered: early_data (decision D5), ALPN, server_name, record_size_limit
        (vec![(42, vec![0, 0, 0, 0])], Alert::UnsupportedExtension),
        (
            vec![(16, vec![0, 3, 2, b'h', b'2'])],
            Alert::UnsupportedExtension,
        ),
        (vec![(28, vec![0x40, 0])], Alert::UnsupportedExtension),
        (vec![(0x7777, vec![])], Alert::UnsupportedExtension),
        // valid in other messages only
        (vec![(44, vec![0, 1, 1])], Alert::IllegalParameter),
        (vec![(51, vec![0, 0])], Alert::IllegalParameter),
        (vec![(43, vec![3, 4])], Alert::IllegalParameter),
        (vec![(13, vec![0, 2, 4, 3])], Alert::IllegalParameter),
        (vec![(41, vec![0, 0])], Alert::IllegalParameter),
        // duplicates
        (
            vec![(10, vec![0, 2, 0, 0x17]), (10, vec![0, 2, 0, 0x17])],
            Alert::IllegalParameter,
        ),
    ];
    for (list, alert) in cases {
        let mut c = conn(0x1301, 0x001d);
        after_server_hello(&mut c);
        let ee = c.s.encrypted_extensions(&list);
        expect_alert(&mut c, &ee, alert);
    }
    // A server_name the client offered may be answered (empty data); one it did not offer may not.
    let mut c = conn(0x1301, 0x001d);
    after_server_hello(&mut c);
    let ee = c.s.encrypted_extensions(&[(0, vec![])]);
    c.h.handle_message(&ee).unwrap();
    // Block length that overruns, and trailing octets inside the message.
    let mut c = conn(0x1301, 0x001d);
    after_server_hello(&mut c);
    expect_alert(&mut c, &frame(8, &[0, 5, 0, 10, 0, 0]), Alert::DecodeError);
    let mut c = conn(0x1301, 0x001d);
    after_server_hello(&mut c);
    expect_alert(&mut c, &frame(8, &[0, 0, 7]), Alert::DecodeError);
}

fn server_to_certificate(c: &mut Conn) {
    after_server_hello(c);
    let ee = c.s.encrypted_extensions(&[]);
    c.h.handle_message(&ee).unwrap();
}

#[test]
fn certificate_message_checks() {
    let one = vec![vec![1u8, 2, 3]];
    let cases: Vec<(Vec<u8>, Alert)> = vec![
        // empty certificate_list from a server
        (Server::certificate_body(&[], &[]), Alert::DecodeError),
        // a non-empty certificate_request_context in the main handshake
        (
            Server::certificate_body(&one, &[7]),
            Alert::IllegalParameter,
        ),
        // an empty cert_data
        (Server::certificate_body(&[vec![]], &[]), Alert::DecodeError),
        // an entry extension that was never requested (status_request, SCT) or unknown
        (
            cert_with_entry_ext(5, vec![1, 0, 0, 0, 0]),
            Alert::UnsupportedExtension,
        ),
        (cert_with_entry_ext(52, vec![]), Alert::UnsupportedExtension),
        (
            cert_with_entry_ext(0x7777, vec![]),
            Alert::UnsupportedExtension,
        ),
        // an extension that belongs elsewhere
        (cert_with_entry_ext(51, vec![]), Alert::IllegalParameter),
        // truncated: the list length claims more than there is
        (vec![0, 0, 0, 9, 0, 0], Alert::DecodeError),
        // trailing octets after the list
        (
            {
                let mut b = Server::certificate_body(&one, &[]);
                b.push(0);
                b
            },
            Alert::DecodeError,
        ),
    ];
    for (body, alert) in cases {
        let mut c = conn(0x1301, 0x001d);
        server_to_certificate(&mut c);
        let cert = c.s.message(11, &body);
        expect_alert(&mut c, &cert, alert);
        assert_eq!(c.h.authenticator().calls, 0);
    }
}

fn cert_with_entry_ext(typ: u16, data: Vec<u8>) -> Vec<u8> {
    let mut entry = common::tls13_peer::vec24(&[1, 2, 3]);
    entry.extend_from_slice(&exts(&[(typ, data)]));
    let mut b = vec8(&[]);
    b.extend_from_slice(&common::tls13_peer::vec24(&entry));
    b
}

#[test]
fn certificate_verify_checks() {
    // Scheme not valid in a CertificateVerify, scheme not offered, DSA/legacy values.
    for scheme in [
        0x0401u16, 0x0501, 0x0201, 0x0203, 0x0804, 0x0807, 0x0000, 0xffff,
    ] {
        let mut c = conn_with(
            Config {
                signature_algorithms: vec![0x0403, 0x0401, 0x0201, 0x0203],
                ..config_for(0x001d)
            },
            inputs(),
            0x1301,
            0x001d,
            ec_auth(None),
        );
        server_to_certificate(&mut c);
        let cert = c.s.certificate(&fake_chain());
        c.h.handle_message(&cert).unwrap();
        let cv = c.s.certificate_verify_with(scheme, &[1, 2, 3]);
        expect_alert(&mut c, &cv, Alert::IllegalParameter);
        assert_eq!(c.h.authenticator().calls, 0, "scheme {scheme:#x}");
    }
    // Truncated and extended CertificateVerify bodies.
    for body in [
        vec![],
        vec![4],
        vec![4, 3],
        vec![4, 3, 0, 5, 1],
        vec![4, 3, 0, 1, 1, 9],
    ] {
        let mut c = conn(0x1301, 0x001d);
        server_to_certificate(&mut c);
        let cert = c.s.certificate(&fake_chain());
        c.h.handle_message(&cert).unwrap();
        let cv = c.s.message(15, &body);
        expect_alert(&mut c, &cv, Alert::DecodeError);
    }
}

#[test]
fn bad_certificate_verify_signature_is_decrypt_error_through_the_authenticator() {
    // The authenticator, not the engine, verifies: flip one bit of the signature.
    let mut c = conn(0x1301, 0x001d);
    server_to_certificate(&mut c);
    let cert = c.s.certificate(&fake_chain());
    c.h.handle_message(&cert).unwrap();
    let mut cv = c.s.certificate_verify();
    let last = cv.len() - 1;
    cv[last] ^= 1;
    expect_alert(&mut c, &cv, Alert::DecryptError);
    assert_eq!(c.h.authenticator().calls, 1);
}

#[test]
fn authenticator_rejection_ends_the_handshake() {
    for alert in [
        Alert::BadCertificate,
        Alert::UnknownCa,
        Alert::CertificateExpired,
        Alert::CertificateRevoked,
        Alert::UnsupportedCertificate,
        Alert::CertificateUnknown,
        Alert::DecryptError,
        Alert::AccessDenied,
        Alert::HandshakeFailure,
    ] {
        let mut c = conn_with(
            config_for(0x001d),
            inputs(),
            0x1301,
            0x001d,
            ec_auth(Some(alert)),
        );
        server_to_certificate(&mut c);
        let cert = c.s.certificate(&fake_chain());
        c.h.handle_message(&cert).unwrap();
        let cv = c.s.certificate_verify();
        let fin_before = c.s.verify_data(&c.s.s_hs.clone());
        assert_eq!(fin_before.len(), 32);
        expect_alert(&mut c, &cv, alert);
        assert_eq!(c.h.authenticator().calls, 1, "called once");
        // The engine never goes on to Finished and never installs application keys.
        let fin = c.s.finished();
        assert_eq!(
            c.h.handle_message(&fin),
            Err(Error::Alert(Alert::UnexpectedMessage))
        );
        assert!(c.h.poll().is_none());
        assert!(!c.h.is_connected());
    }
    // A chain the engine cannot decode never reaches the authenticator (checked in certificate_message_checks);
    // and after an accepting verdict nothing is called twice.
    let mut c = connected(0x1301, 0x001d);
    assert_eq!(c.h.authenticator().calls, 1);
    assert!(c.h.handle_message(&frame(15, &[4, 3, 0, 0])).is_err());
    assert_eq!(c.h.authenticator().calls, 1);
}

// ------------------------------------------------------------------ Finished and completion

#[test]
fn finished_and_completion_messages() {
    for suite in ALL_SUITES {
        let mut c = conn(suite, 0x001d);
        let a = complete(&mut c);
        let alg = Alg::of_suite(suite);
        let kl = common::tls13_peer::key_len(suite);
        // Order: application read keys, the client Finished, application write keys, completion.
        assert_eq!(a.len(), 4, "{a:?}");
        let Action::SetReadKeys {
            level: Level::Application,
            keys: r,
        } = &a[0]
        else {
            panic!("{a:?}")
        };
        let Action::SendHandshake {
            level: Level::Handshake,
            message: fin,
        } = &a[1]
        else {
            panic!("{a:?}")
        };
        let Action::SetWriteKeys {
            level: Level::Application,
            keys: w,
        } = &a[2]
        else {
            panic!("{a:?}")
        };
        assert!(matches!(a[3], Action::Complete));
        assert_eq!(fin, &c.s.expected_client_finished());
        assert_eq!(r.secret.as_bytes(), c.s.s_ap);
        assert_eq!(r.key.as_bytes(), alg.label(&c.s.s_ap, "key", b"", kl));
        assert_eq!(w.secret.as_bytes(), c.s.c_ap);
        assert_eq!(w.iv.as_slice(), alg.label(&c.s.c_ap, "iv", b"", 12));
        let s = c.h.secrets();
        assert_eq!(s.exporter_secret().unwrap(), c.s.exporter);
        // resumption_secret covers the transcript through the client Finished.
        c.s.add(fin);
        let res = alg.derive(&c.s.master_secret, "res master", &c.s.th());
        assert_eq!(s.resumption_secret().unwrap(), res);
        assert!(c.h.is_connected());
    }
}

#[test]
fn a_bad_server_finished_is_decrypt_error_and_installs_nothing() {
    let honest = {
        let mut c = conn(0x1301, 0x001d);
        after_server_hello(&mut c);
        c.s.flight(&fake_chain())
    };
    let n = honest[3].len();
    // Flipping any single bit position of each octet of verify_data is refused.
    for i in 4..n {
        let mut c = conn(0x1301, 0x001d);
        after_server_hello(&mut c);
        let flight = c.s.flight(&fake_chain());
        for m in &flight[..3] {
            c.h.handle_message(m).unwrap();
        }
        let mut fin = flight[3].clone();
        fin[i] ^= 0x80;
        assert_eq!(
            c.h.handle_message(&fin),
            Err(Error::Alert(Alert::DecryptError)),
            "octet {i}"
        );
        let a = drain(&mut c.h);
        assert!(
            matches!(a.as_slice(), [Action::Alert(Alert::DecryptError)]),
            "no key, no Finished, only the alert: {a:?}"
        );
        assert!(!c.h.is_connected());
    }
    // Wrong lengths are a decode_error; a Finished computed over the wrong transcript is a decrypt_error.
    for len in [0usize, 1, 31, 33, 48] {
        let mut c = conn(0x1301, 0x001d);
        after_server_hello(&mut c);
        let flight = c.s.flight(&fake_chain());
        for m in &flight[..3] {
            c.h.handle_message(m).unwrap();
        }
        assert_eq!(
            c.h.handle_message(&frame(20, &vec![7u8; len])),
            Err(Error::Alert(Alert::DecodeError))
        );
    }
    let mut c = conn(0x1301, 0x001d);
    after_server_hello(&mut c);
    let ee = c.s.encrypted_extensions(&[]);
    let cert = c.s.certificate(&fake_chain());
    let cv = c.s.certificate_verify();
    for m in [&ee, &cert, &cv] {
        c.h.handle_message(m).unwrap();
    }
    // Server transcript includes an extra message the client never saw.
    c.s.add(&[0, 0, 0, 0]);
    let fin = c.s.finished();
    assert_eq!(
        c.h.handle_message(&fin),
        Err(Error::Alert(Alert::DecryptError))
    );
}

#[test]
fn application_keys_are_not_installed_before_the_server_finished() {
    let mut c = conn(0x1301, 0x001d);
    after_server_hello(&mut c);
    let ee = c.s.encrypted_extensions(&[]);
    let cert = c.s.certificate(&fake_chain());
    let cv = c.s.certificate_verify();
    for m in [&ee, &cert, &cv] {
        c.h.handle_message(m).unwrap();
        assert!(c.h.poll().is_none());
        assert!(c.h.secrets().client_application_traffic_secret().is_none());
        assert!(c.h.secrets().exporter_secret().is_none());
    }
    assert!(!c.h.is_connected());
}

#[test]
fn secrets_are_redacted_in_debug_output() {
    let mut c = conn(0x1301, 0x001d);
    let a = complete(&mut c);
    let text = format!("{:?} {:?} {:?} {:?}", c.h, c.h.secrets(), a, inputs());
    for secret in [&c.s.c_hs, &c.s.s_hs, &c.s.c_ap, &c.s.s_ap, &c.s.exporter] {
        let hex = common::hex(secret);
        assert!(!text.contains(&hex[..16]));
        let dec = format!("{:?}", &secret[..8]);
        assert!(!text.contains(&dec[1..dec.len() - 1]));
    }
    assert!(
        !text.contains("34, 34, 34, 34"),
        "the 0x22 ECDHE secret: {text}"
    );
}

// ------------------------------------------------------------------ suites and groups

#[test]
fn suites_and_groups() {
    // The offered lists: AES-128-GCM first, then AES-256-GCM and ChaCha20-Poly1305; x25519, secp256r1, secp384r1.
    let d = Config::default();
    assert_eq!(
        d.cipher_suites,
        [
            CipherSuite::AES_128_GCM_SHA256,
            CipherSuite::AES_256_GCM_SHA384,
            CipherSuite::CHACHA20_POLY1305_SHA256
        ]
    );
    assert_eq!(d.supported_groups, [0x001d, 0x0017, 0x0018]);
    assert!(d.signature_algorithms.contains(&0x0403));
    assert!(d.signature_algorithms.contains(&0x0804));
    // Full handshakes at message level for every suite and every group, each answered by the scripted server and
    // authenticated by the caller's ECDSA authenticator.
    for suite in ALL_SUITES {
        for group in ALL_GROUPS {
            let mut c = conn(suite, group);
            let a = complete(&mut c);
            assert!(
                matches!(a.last(), Some(Action::Complete)),
                "{suite:#x} {group:#x}"
            );
            assert_eq!(c.h.cipher_suite(), Some(CipherSuite(suite)));
            assert_eq!(c.h.authenticator().calls, 1);
            assert_eq!(
                c.h.secrets().client_application_traffic_secret().unwrap(),
                c.s.c_ap
            );
        }
    }
    // The server picks the second suite the client lists, the third, and each is accepted; one the client did not
    // list is refused (server_hello_checks). Restricting the client's list changes what is accepted.
    let cfg = Config {
        cipher_suites: vec![CipherSuite::CHACHA20_POLY1305_SHA256],
        ..config_for(0x001d)
    };
    let mut c = conn_with(cfg, inputs(), 0x1301, 0x001d, ec_auth(None));
    let ch = parse_client_hello(&c.ch_bytes);
    assert_eq!(ch.suites, [0x1303]);
    let sh = c.s.server_hello(&c.ch);
    assert_eq!(
        c.h.handle_message(&sh),
        Err(Error::Alert(Alert::IllegalParameter))
    );
}

// ------------------------------------------------------------------ HelloRetryRequest

#[test]
fn hello_retry_request() {
    for suite in ALL_SUITES {
        for (cookie, select) in [
            (Some(vec![9u8, 8, 7]), Some(0x0017u16)),
            (None, Some(0x0018)),
            (Some(vec![1u8; 200]), None),
        ] {
            let mut c = conn_with(
                config_for(0x001d),
                inputs(),
                suite,
                select.unwrap_or(0x001d),
                ec_auth(None),
            );
            let ch1 = c.ch.clone();
            let hrr = c.s.hello_retry_request(&ch1, select, cookie.as_deref());
            c.h.handle_message(&hrr).unwrap();
            let ch2_bytes = take_hello(&mut c.h);
            assert!(c.h.poll().is_none());
            let ch2 = c.s.take_client_hello(&ch2_bytes);
            // The same ClientHello except the key_share and the cookie (section 4.2.2).
            assert_eq!(ch2.random, ch1.random);
            assert_eq!(ch2.session_id, ch1.session_id);
            assert_eq!(ch2.suites, ch1.suites);
            for (t, d) in &ch1.extensions {
                if *t != 51 {
                    assert_eq!(ch2.ext(*t), Some(d.as_slice()), "extension {t}");
                }
            }
            match select {
                Some(g) => {
                    let shares = ch2.shares();
                    assert_eq!(shares.len(), 1);
                    assert_eq!(shares[0].0, g);
                }
                None => assert_eq!(
                    ch2.ext(51),
                    ch1.ext(51),
                    "a cookie-only retry keeps the share"
                ),
            }
            match &cookie {
                Some(k) => assert_eq!(ch2.ext(44).unwrap(), vec16(k).as_slice()),
                None => assert!(ch2.ext(44).is_none()),
            }
            // The rest of the handshake runs over the message_hash transcript and agrees with the scripted server.
            let sh = c.s.server_hello(&ch2);
            c.h.handle_message(&sh).unwrap();
            assert_eq!(
                c.h.secrets().server_handshake_traffic_secret().unwrap(),
                c.s.s_hs
            );
            let _ = drain(&mut c.h);
            let flight = c.s.flight(&fake_chain());
            for m in &flight {
                c.h.handle_message(m).unwrap();
            }
            assert!(c.h.is_connected(), "{suite:#x} {select:?}");
            assert_eq!(
                c.h.secrets().client_application_traffic_secret().unwrap(),
                c.s.c_ap
            );
        }
    }
}

/// A client that sent an x25519 share to a server that wants secp256r1.
fn retry_conn() -> Conn {
    conn_with(config_for(0x001d), inputs(), 0x1301, 0x0017, ec_auth(None))
}

fn hrr_rejected(change: impl FnOnce(&mut ShParams), alert: Alert) {
    let mut c = retry_conn();
    let ch1 = c.ch.clone();
    let mut p = ShParams {
        legacy_version: 0x0303,
        random: common::tls13_peer::HRR_RANDOM,
        session_id: ch1.session_id.clone(),
        suite: 0x1301,
        compression: 0,
        extensions: vec![(43, vec![3, 4]), (51, vec![0, 0x17])],
    };
    change(&mut p);
    let hrr = c.s.hello_retry_request_from(&p);
    expect_alert(&mut c, &hrr, alert);
}

#[test]
fn hello_retry_request_checks() {
    hrr_rejected(|p| drop_ext(p, 43), Alert::MissingExtension);
    hrr_rejected(|p| set_ext(p, 43, vec![3, 3]), Alert::IllegalParameter);
    hrr_rejected(|p| p.legacy_version = 0x0302, Alert::ProtocolVersion);
    hrr_rejected(|p| p.session_id = vec![1], Alert::IllegalParameter);
    hrr_rejected(|p| p.compression = 2, Alert::IllegalParameter);
    hrr_rejected(|p| p.suite = 0x1304, Alert::IllegalParameter);
    // It must change the ClientHello: neither key_share nor cookie is a retry that changes nothing.
    hrr_rejected(|p| drop_ext(p, 51), Alert::IllegalParameter);
    // The selected group must be one the client lists and has not already sent a share for.
    hrr_rejected(|p| set_ext(p, 51, vec![0, 0x1d]), Alert::IllegalParameter);
    hrr_rejected(
        |p| set_ext(p, 51, vec![0x03, 0x01]),
        Alert::IllegalParameter,
    );
    hrr_rejected(|p| set_ext(p, 51, vec![0, 0x17, 0]), Alert::DecodeError);
    // An empty cookie is not a legal cookie (1..2^16-1); extensions never offered.
    hrr_rejected(|p| set_ext(p, 44, vec![0, 0]), Alert::DecodeError);
    hrr_rejected(|p| set_ext(p, 0x7777, vec![]), Alert::UnsupportedExtension);
    hrr_rejected(|p| set_ext(p, 41, vec![0, 0]), Alert::IllegalParameter);
    // Offered and listed but a group the crate has no key generator for (secp521r1 in the list, no secret).
    let mut c = conn_with(
        Config {
            supported_groups: vec![0x001d, 0x0019],
            ..config_for(0x001d)
        },
        inputs(),
        0x1301,
        0x001d,
        ec_auth(None),
    );
    let ch1 = c.ch.clone();
    let hrr = c.s.hello_retry_request(&ch1, Some(0x0019), None);
    expect_alert(&mut c, &hrr, Alert::HandshakeFailure);
}

#[test]
fn only_one_retry_and_the_second_hello_must_be_consistent() {
    // A second HelloRetryRequest is an unexpected_message (section 4.2.4).
    let mut c = retry_conn();
    let ch1 = c.ch.clone();
    let hrr = c.s.hello_retry_request(&ch1, Some(0x0017), Some(&[1]));
    c.h.handle_message(&hrr).unwrap();
    let ch2 = take_hello(&mut c.h);
    c.s.take_client_hello(&ch2);
    let hrr2 = c.s.hello_retry_request(&ch1, Some(0x0018), None);
    expect_alert(&mut c, &hrr2, Alert::UnexpectedMessage);
    // After a retry the ServerHello must keep the suite and the group of the HelloRetryRequest.
    for change in 0..3 {
        let mut c = retry_conn();
        let ch1 = c.ch.clone();
        let hrr = c.s.hello_retry_request(&ch1, Some(0x0017), None);
        c.h.handle_message(&hrr).unwrap();
        let ch2_bytes = take_hello(&mut c.h);
        let ch2 = c.s.take_client_hello(&ch2_bytes);
        let mut p = c.s.sh_params(&ch2);
        match change {
            0 => p.suite = 0x1303,
            1 => {
                // a share of a group the client never sent in the second hello
                let k = common::tls13_peer::KeyPair::new(0x001d, 5);
                let mut v = u16be(0x001d).to_vec();
                v.extend_from_slice(&vec16(&k.public()));
                set_ext(&mut p, 51, v);
            }
            _ => drop_ext(&mut p, 51),
        }
        let sh = p.encode();
        c.s.add(&sh);
        let expected = if change == 2 {
            Alert::MissingExtension
        } else {
            Alert::IllegalParameter
        };
        assert_eq!(
            c.h.handle_message(&sh),
            Err(Error::Alert(expected)),
            "change {change}"
        );
        assert!(c.h.is_failed());
    }
}

// ------------------------------------------------------------------ CertificateRequest and client authentication

#[test]
fn client_certificate_unsupported() {
    // Default policy: an empty Certificate echoing the request context, then Finished; no CertificateVerify.
    let mut c = conn(0x1301, 0x001d);
    after_server_hello(&mut c);
    let ee = c.s.encrypted_extensions(&[]);
    let cr = c.s.certificate_request(&[1, 2, 3], true);
    let cert = c.s.certificate(&fake_chain());
    let cv = c.s.certificate_verify();
    let fin = c.s.finished();
    for m in [&ee, &cr, &cert, &cv] {
        c.h.handle_message(m).unwrap();
        assert!(c.h.poll().is_none());
    }
    c.h.handle_message(&fin).unwrap();
    let a = drain(&mut c.h);
    assert_eq!(a.len(), 5, "{a:?}");
    assert!(matches!(
        a[0],
        Action::SetReadKeys {
            level: Level::Application,
            ..
        }
    ));
    let Action::SendHandshake {
        level: Level::Handshake,
        message: client_cert,
    } = &a[1]
    else {
        panic!("{a:?}")
    };
    // type 11, length 8, context 03 01 02 03... wait: ctx length 3, then an empty certificate_list.
    assert_eq!(client_cert, &frame(11, &[3, 1, 2, 3, 0, 0, 0]));
    let Action::SendHandshake {
        level: Level::Handshake,
        message: client_fin,
    } = &a[2]
    else {
        panic!("{a:?}")
    };
    // Finished covers the client Certificate too.
    c.s.add(client_cert);
    assert_eq!(client_fin, &c.s.expected_client_finished());
    assert!(matches!(
        a[3],
        Action::SetWriteKeys {
            level: Level::Application,
            ..
        }
    ));
    assert!(matches!(a[4], Action::Complete));
    // Application secrets come from the transcript through the server Finished, before the client Certificate.
    assert_eq!(
        c.h.secrets().client_application_traffic_secret().unwrap(),
        c.s.c_ap
    );

    // Policy: refuse with the alert the caller names.
    for alert in [
        Alert::HandshakeFailure,
        Alert::AccessDenied,
        Alert::CertificateRequired,
    ] {
        let cfg = Config {
            certificate_request: CertificateRequestPolicy::Abort(alert),
            ..config_for(0x001d)
        };
        let mut c = conn_with(cfg, inputs(), 0x1301, 0x001d, ec_auth(None));
        server_to_certificate(&mut c);
        let cr = c.s.certificate_request(&[], true);
        expect_alert(&mut c, &cr, alert);
    }
    // A CertificateRequest without signature_algorithms, with an extension that is not for it, after the
    // Certificate, and with a malformed body.
    let mut c = conn(0x1301, 0x001d);
    server_to_certificate(&mut c);
    let cr = c.s.certificate_request(&[], false);
    expect_alert(&mut c, &cr, Alert::MissingExtension);
    let mut c = conn(0x1301, 0x001d);
    server_to_certificate(&mut c);
    let mut b = vec8(&[]);
    b.extend_from_slice(&exts(&[(13, vec16(&[4, 3])), (51, vec![0, 0])]));
    let cr = c.s.message(13, &b);
    expect_alert(&mut c, &cr, Alert::IllegalParameter);
    let mut c = conn(0x1301, 0x001d);
    server_to_certificate(&mut c);
    let cert = c.s.certificate(&fake_chain());
    c.h.handle_message(&cert).unwrap();
    let cr = c.s.certificate_request(&[], true);
    expect_alert(&mut c, &cr, Alert::UnexpectedMessage);
    let mut c = conn(0x1301, 0x001d);
    server_to_certificate(&mut c);
    let cr = c.s.message(13, &[0, 0, 4, 0x00, 0x0d]);
    expect_alert(&mut c, &cr, Alert::DecodeError);
    // Two CertificateRequests are one too many.
    let mut c = conn(0x1301, 0x001d);
    server_to_certificate(&mut c);
    let cr = c.s.certificate_request(&[], true);
    c.h.handle_message(&cr).unwrap();
    let cr2 = c.s.certificate_request(&[1], true);
    expect_alert(&mut c, &cr2, Alert::UnexpectedMessage);
}

// ------------------------------------------------------------------ 0-RTT

#[test]
fn early_data_is_not_sent() {
    // No early_data and no pre_shared_key extension, whatever the configuration, and no EndOfEarlyData is ever
    // among the actions of a full handshake (decision D5).
    for cfg in [
        base_config(),
        Config {
            extensions: {
                let mut e = Config::default().extensions;
                e.push(ClientExtension::PskKeyExchangeModes(vec![0, 1]));
                e
            },
            ..base_config()
        },
    ] {
        let mut c = conn_with(cfg, inputs(), 0x1301, 0x001d, ec_auth(None));
        assert!(c.ch.ext(42).is_none());
        assert!(c.ch.ext(41).is_none());
        let mut seen = drain(&mut c.h);
        seen.extend(complete(&mut c));
        for a in &seen {
            if let Action::SendHandshake { message, .. } = a {
                assert_ne!(message[0], 5, "EndOfEarlyData");
            }
        }
    }
    // A server that accepts early data it was never offered is refused, in EncryptedExtensions, and a ticket
    // that merely allows early data is tolerated and ignored.
    let mut c = conn(0x1301, 0x001d);
    after_server_hello(&mut c);
    let ee = c.s.encrypted_extensions(&[(42, vec![])]);
    expect_alert(&mut c, &ee, Alert::UnsupportedExtension);
    let mut c = connected(0x1301, 0x001d);
    let mut nst = vec![0, 0, 0x1c, 0x20, 1, 2, 3, 4];
    nst.extend_from_slice(&vec8(&[0]));
    nst.extend_from_slice(&vec16(&[9; 16]));
    nst.extend_from_slice(&exts(&[(42, vec![0, 0, 0x40, 0])]));
    c.h.handle_message(&frame(4, &nst)).unwrap();
    assert!(c.h.poll().is_none());
    assert!(c.h.is_connected());
    // early_data in a ServerHello and in a HelloRetryRequest is illegal.
    sh_rejected(|p| set_ext(p, 42, vec![]), Alert::IllegalParameter);
    hrr_rejected(|p| set_ext(p, 42, vec![]), Alert::IllegalParameter);
}

// ------------------------------------------------------------------ alerts, closure, post-handshake messages

#[test]
fn alerts_close_and_post_handshake() {
    // close_notify: sent once, the write side is closed, further key updates refused.
    let mut c = connected(0x1301, 0x001d);
    c.h.close();
    c.h.close();
    let a = drain(&mut c.h);
    assert!(
        matches!(a.as_slice(), [Action::Alert(Alert::CloseNotify)]),
        "{a:?}"
    );
    assert!(!c.h.is_connected());
    assert!(c.h.key_update(false).is_err());
    // close_notify from the peer ends its side without an error; it may arrive before or after ours.
    let mut c = connected(0x1301, 0x001d);
    assert!(!c.h.peer_closed());
    c.h.receive_alert(Alert::CloseNotify).unwrap();
    assert!(c.h.peer_closed());
    assert!(
        c.h.is_connected(),
        "the write side stays open (section 6.1)"
    );
    c.h.close();
    assert!(matches!(
        drain(&mut c.h).as_slice(),
        [Action::Alert(Alert::CloseNotify)]
    ));
    // user_canceled is not fatal: keep reading until close_notify.
    let mut c = connected(0x1301, 0x001d);
    c.h.receive_alert(Alert::UserCanceled).unwrap();
    assert!(!c.h.is_failed());
    // Every other alert, defined or not, is fatal and sends nothing back; the engine forgets its secrets.
    for code in 0..=255u8 {
        let a = Alert::from_u8(code);
        if matches!(a, Alert::CloseNotify | Alert::UserCanceled) {
            continue;
        }
        let mut c = connected(0x1301, 0x001d);
        assert_eq!(c.h.receive_alert(a), Err(Error::Alert(a)), "alert {code}");
        assert!(c.h.is_failed());
        assert!(c.h.poll().is_none());
        assert!(c.h.secrets().exporter_secret().is_none());
        assert!(!c.h.is_connected());
        assert!(c.h.key_update(false).is_err());
    }
    // An alert during the handshake is fatal too, close_notify included (the handshake did not finish).
    for a in [
        Alert::HandshakeFailure,
        Alert::CloseNotify,
        Alert::UnexpectedMessage,
    ] {
        let mut c = conn(0x1301, 0x001d);
        after_server_hello(&mut c);
        assert_eq!(c.h.receive_alert(a), Err(Error::Alert(a)));
        assert!(c.h.is_failed());
        assert!(c.h.secrets().handshake_secret().is_none());
    }
}

#[test]
fn unexpected_post_handshake_messages_are_refused() {
    // Everything but NewSessionTicket and KeyUpdate: ClientHello, ServerHello, EndOfEarlyData, EncryptedExtensions,
    // Certificate, CertificateRequest (post-handshake authentication was not offered), CertificateVerify,
    // Finished, message_hash and an unknown type.
    for t in [1u8, 2, 5, 8, 11, 13, 15, 20, 254, 0, 3, 99, 255] {
        let mut c = connected(0x1301, 0x001d);
        assert_eq!(
            c.h.handle_message(&frame(t, &[0, 0, 0, 0])),
            Err(Error::Alert(Alert::UnexpectedMessage)),
            "type {t}"
        );
        assert_failed(&mut c.h, Alert::UnexpectedMessage);
    }
    // Truncated and trailing garbage at every length of a post-handshake message.
    let nst = {
        let mut b = vec![0, 0, 0x1c, 0x20, 1, 2, 3, 4];
        b.extend_from_slice(&vec8(&[7]));
        b.extend_from_slice(&vec16(&[9; 5]));
        b.extend_from_slice(&exts(&[]));
        frame(4, &b)
    };
    let mut ok = connected(0x1301, 0x001d);
    ok.h.handle_message(&nst).unwrap();
    for n in 0..nst.len() {
        let mut c = connected(0x1301, 0x001d);
        assert_eq!(
            c.h.handle_message(&nst[..n]),
            Err(Error::Alert(Alert::DecodeError)),
            "prefix {n}"
        );
        assert!(c.h.is_failed());
    }
    let mut longer = nst.clone();
    longer.push(0);
    let mut c = connected(0x1301, 0x001d);
    assert!(c.h.handle_message(&longer).is_err());
    // An empty ticket is not allowed (ticket<1..2^16-1>), nor trailing octets inside the message.
    for body in [
        {
            let mut b = vec![0u8; 8];
            b.extend_from_slice(&vec8(&[]));
            b.extend_from_slice(&vec16(&[]));
            b.extend_from_slice(&exts(&[]));
            b
        },
        {
            let mut b = vec![0u8; 8];
            b.extend_from_slice(&vec8(&[]));
            b.extend_from_slice(&vec16(&[1]));
            b.extend_from_slice(&exts(&[]));
            b.push(0);
            b
        },
    ] {
        let mut c = connected(0x1301, 0x001d);
        assert_eq!(
            c.h.handle_message(&frame(4, &body)),
            Err(Error::Alert(Alert::DecodeError))
        );
    }
    // A KeyUpdate or NewSessionTicket before the handshake is finished is unexpected (section 4.7.3).
    let mut c = conn(0x1301, 0x001d);
    after_server_hello(&mut c);
    assert_eq!(
        c.h.handle_message(&frame(24, &[0])),
        Err(Error::Alert(Alert::UnexpectedMessage))
    );
    let mut c = conn(0x1301, 0x001d);
    assert_eq!(
        c.h.handle_message(&nst),
        Err(Error::Alert(Alert::UnexpectedMessage))
    );
}

#[test]
fn key_update_is_answered_and_the_secrets_ratchet() {
    let suite = 0x1302;
    let alg = Alg::of_suite(suite);
    let next = |s: &[u8]| alg.label(s, "traffic upd", b"", alg.len());
    // update_not_requested: only the receive keys change.
    let mut c = connected(suite, 0x001d);
    c.h.handle_message(&frame(24, &[0])).unwrap();
    let a = drain(&mut c.h);
    assert_eq!(a.len(), 1, "{a:?}");
    let Action::SetReadKeys {
        level: Level::Application,
        keys,
    } = &a[0]
    else {
        panic!("{a:?}")
    };
    let s1 = next(&c.s.s_ap);
    assert_eq!(keys.secret.as_bytes(), s1);
    assert_eq!(keys.key.as_bytes(), alg.label(&s1, "key", b"", 32));
    assert_eq!(keys.iv.as_slice(), alg.label(&s1, "iv", b"", 12));
    assert_eq!(
        c.h.secrets().server_application_traffic_secret().unwrap(),
        s1
    );
    assert_eq!(
        c.h.secrets().client_application_traffic_secret().unwrap(),
        c.s.c_ap
    );
    // update_requested: the engine answers with its own KeyUpdate(update_not_requested) under the old keys, then
    // switches its sending keys.
    c.h.handle_message(&frame(24, &[1])).unwrap();
    let a = drain(&mut c.h);
    assert_eq!(a.len(), 3, "{a:?}");
    assert!(matches!(a[0], Action::SetReadKeys { .. }));
    let Action::SendHandshake {
        level: Level::Application,
        message,
    } = &a[1]
    else {
        panic!("{a:?}")
    };
    assert_eq!(message, &frame(24, &[0]));
    let Action::SetWriteKeys {
        level: Level::Application,
        keys,
    } = &a[2]
    else {
        panic!("{a:?}")
    };
    let c1 = next(&c.s.c_ap);
    assert_eq!(keys.secret.as_bytes(), c1);
    assert_eq!(keys.key.as_bytes(), alg.label(&c1, "key", b"", 32));
    // Several updates in a row keep ratcheting.
    c.h.handle_message(&frame(24, &[1])).unwrap();
    let a = drain(&mut c.h);
    let Action::SetWriteKeys { keys, .. } = &a[2] else {
        panic!("{a:?}")
    };
    assert_eq!(keys.secret.as_bytes(), next(&c1));
    // Values other than 0 and 1 are illegal_parameter; a body of the wrong size is a decode_error.
    let mut c = connected(suite, 0x001d);
    assert_eq!(
        c.h.handle_message(&frame(24, &[2])),
        Err(Error::Alert(Alert::IllegalParameter))
    );
    for body in [&[][..], &[0, 0][..]] {
        let mut c = connected(suite, 0x001d);
        assert_eq!(
            c.h.handle_message(&frame(24, body)),
            Err(Error::Alert(Alert::DecodeError))
        );
    }
    // Initiating: the request flag may not be repeated until the peer answered (section 4.7.3).
    let mut c = connected(suite, 0x001d);
    c.h.key_update(true).unwrap();
    let a = drain(&mut c.h);
    assert!(matches!(&a[0], Action::SendHandshake { message, .. } if *message == frame(24, &[1])));
    let Action::SetWriteKeys { keys, .. } = &a[1] else {
        panic!("{a:?}")
    };
    assert_eq!(keys.secret.as_bytes(), next(&c.s.c_ap));
    assert!(c.h.key_update(true).is_err());
    c.h.key_update(false).unwrap();
    let _ = drain(&mut c.h);
    c.h.handle_message(&frame(24, &[0])).unwrap();
    let _ = drain(&mut c.h);
    c.h.key_update(true).unwrap();
    // Not before the handshake is complete.
    let mut c = conn(0x1301, 0x001d);
    assert!(c.h.key_update(false).is_err());
}

// ------------------------------------------------------------------ not yet: finished and completion

#[test]
fn finished_and_completion() {
    // The whole engine over records: the server Finished is verified, the client Finished is sent, application keys
    // are installed only afterwards, and data flows both ways (for every suite, whole and one octet at a time).
    for suite in ALL_SUITES {
        for chunk in [usize::MAX, 1] {
            let (mut c, _s, mut w) = record_handshake(suite, 0x001d, chunk);
            assert!(c.is_connected() && !c.is_dead());
            c.send_application_data(b"ping").unwrap();
            let got: Vec<u8> = read_all(&mut w.rx, &c.take_output())
                .into_iter()
                .filter(|(t, _)| *t == ContentType::ApplicationData)
                .flat_map(|(_, d)| d)
                .collect();
            assert_eq!(got, b"ping");
            let mut out = Vec::new();
            w.tx.write(ContentType::ApplicationData, b"pong", &mut out)
                .unwrap();
            for part in out.chunks(chunk) {
                c.handle_input(part).unwrap();
            }
            assert_eq!(
                c.poll_event(),
                Some(Event::ApplicationData(b"pong".to_vec()))
            );
        }
    }
}

// ------------------------------------------------------------------ the Client over the record layer

/// The scripted server's record halves.
struct Wire {
    tx: Tls13Sender,
    rx: Tls13Receiver,
    suite: Tls13Suite,
}

fn read_all(rx: &mut Tls13Receiver, mut input: &[u8]) -> Vec<(ContentType, Vec<u8>)> {
    let mut out = Vec::new();
    while !input.is_empty() {
        let (r, n) = rx.read(input).expect("record");
        input = &input[n..];
        if let Some(r) = r {
            out.push((r.content_type, r.data));
        }
    }
    out
}

fn record_client(
    cfg: Config,
    suite: u16,
    group: u16,
) -> (Client<EcAuth>, Server, Wire, ParsedClientHello) {
    let mut c = Client::new(cfg, inputs(), ec_auth(None)).expect("new");
    let out = c.take_output();
    // The first record is plaintext; its version is the legacy 0x0301 (RFC 9846 section 5.1).
    assert_eq!(out[..3], [0x16, 0x03, 0x01]);
    let mut rx0 = Tls13Receiver::new();
    rx0.set_endpoint(tlskit::record::Endpoint::Server);
    let recs = read_all(&mut rx0, &out);
    assert_eq!(recs.len(), 1);
    let mut s = Server::new(suite, group);
    let ch = s.take_client_hello(&recs[0].1);
    let wire = Wire {
        tx: Tls13Sender::new(),
        rx: Tls13Receiver::new(),
        suite: Tls13Suite::from_code(suite).unwrap(),
    };
    (c, s, wire, ch)
}

/// Runs the whole handshake over records; the server flight is coalesced into one record.
fn record_handshake(suite: u16, group: u16, chunk: usize) -> (Client<EcAuth>, Server, Wire) {
    let (mut c, mut s, mut w, ch) = record_client(config_for(group), suite, group);
    let sh = s.server_hello(&ch);
    let mut bytes = Vec::new();
    w.tx.write(ContentType::Handshake, &sh, &mut bytes).unwrap();
    w.tx.install(w.suite, &s.s_hs).unwrap();
    let flight = s.flight(&fake_chain()).concat();
    w.tx.write(ContentType::Handshake, &flight, &mut bytes)
        .unwrap();
    w.tx.install(w.suite, &s.s_ap).unwrap();
    w.rx.install(w.suite, &s.c_hs).unwrap();
    for part in bytes.chunks(chunk) {
        c.handle_input(part).unwrap();
    }
    assert_eq!(c.poll_event(), Some(Event::HandshakeComplete));
    let out = c.take_output();
    let recs = read_all(&mut w.rx, &out);
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].0, ContentType::Handshake);
    assert_eq!(recs[0].1, s.expected_client_finished());
    w.rx.install(w.suite, &s.c_ap).unwrap();
    assert!(c.is_connected());
    (c, s, w)
}

#[test]
fn client_over_records() {
    for suite in ALL_SUITES {
        for chunk in [usize::MAX, 1] {
            let (mut c, _s, mut w) = record_handshake(suite, 0x001d, chunk);
            // Application data both ways, fragmented over several records when large.
            let big = vec![0x5au8; 40_000];
            c.send_application_data(&big).unwrap();
            c.send_application_data(b"").unwrap();
            let got: Vec<u8> = read_all(&mut w.rx, &c.take_output())
                .into_iter()
                .filter(|(t, _)| *t == ContentType::ApplicationData)
                .flat_map(|(_, d)| d)
                .collect();
            assert_eq!(got, big);
            let mut out = Vec::new();
            w.tx.write(ContentType::ApplicationData, b"hello", &mut out)
                .unwrap();
            for part in out.chunks(chunk) {
                c.handle_input(part).unwrap();
            }
            assert_eq!(
                c.poll_event(),
                Some(Event::ApplicationData(b"hello".to_vec()))
            );
            assert!(c.poll_event().is_none());
            // close_notify both ways; data after the peer's is ignored.
            c.close();
            let recs = read_all(&mut w.rx, &c.take_output());
            assert_eq!(recs, [(ContentType::Alert, vec![1, 0])]);
            assert!(c.send_application_data(b"x").is_err());
            let mut out = Vec::new();
            w.tx.write(ContentType::Alert, &[1, 0], &mut out).unwrap();
            w.tx.write(ContentType::ApplicationData, b"late", &mut out)
                .unwrap();
            c.handle_input(&out).unwrap();
            assert_eq!(c.poll_event(), Some(Event::PeerClosed));
            assert!(c.poll_event().is_none());
        }
    }
    // Other groups complete over records too, and a HelloRetryRequest does (second ClientHello record has 0x0303).
    for group in [0x0017u16, 0x0018] {
        let _ = record_handshake(0x1301, group, usize::MAX);
    }
    let (mut c, mut s, mut w, ch1) = record_client(config_for(0x001d), 0x1301, 0x0017);
    let hrr = s.hello_retry_request(&ch1, Some(0x0017), Some(&[1, 2]));
    let mut out = Vec::new();
    w.tx.write(ContentType::Handshake, &hrr, &mut out).unwrap();
    // (a server's compatibility ChangeCipherSpec is dropped: the client sent no session id, but it is allowed)
    w.tx.write_compat_change_cipher_spec(&mut out);
    c.handle_input(&out).unwrap();
    let o = c.take_output();
    assert_eq!(o[..3], [0x16, 0x03, 0x03]);
    let ch2 = read_all(&mut Tls13Receiver::new(), &o).remove(0).1;
    let ch2 = s.take_client_hello(&ch2);
    let sh = s.server_hello(&ch2);
    let mut out = Vec::new();
    w.tx.write(ContentType::Handshake, &sh, &mut out).unwrap();
    w.tx.install(w.suite, &s.s_hs).unwrap();
    let flight = s.flight(&fake_chain()).concat();
    w.tx.write(ContentType::Handshake, &flight, &mut out)
        .unwrap();
    c.handle_input(&out).unwrap();
    assert!(c.is_connected());
}

#[test]
fn client_key_update_over_records() {
    let (mut c, s, mut w) = record_handshake(0x1302, 0x001d, usize::MAX);
    let alg = Alg::of_suite(0x1302);
    // Server -> client: KeyUpdate(update_requested) under the old key, then the new key; the client answers with
    // its own KeyUpdate under its old key, then switches.
    let mut out = Vec::new();
    w.tx.write(ContentType::Handshake, &frame(24, &[1]), &mut out)
        .unwrap();
    w.tx.key_update().unwrap();
    w.tx.write(ContentType::ApplicationData, b"after", &mut out)
        .unwrap();
    c.handle_input(&out).unwrap();
    assert_eq!(
        c.poll_event(),
        Some(Event::ApplicationData(b"after".to_vec()))
    );
    let reply = c.take_output();
    let recs = read_all(&mut w.rx, &reply);
    assert_eq!(recs, [(ContentType::Handshake, frame(24, &[0]))]);
    // The client's next record is under the ratcheted key: the receiver ratchets on seeing the KeyUpdate.
    w.rx.key_update().unwrap();
    c.send_application_data(b"next").unwrap();
    assert_eq!(
        read_all(&mut w.rx, &c.take_output()),
        [(ContentType::ApplicationData, b"next".to_vec())]
    );
    assert_eq!(
        c.handshake()
            .secrets()
            .client_application_traffic_secret()
            .unwrap(),
        alg.label(&s.c_ap, "traffic upd", b"", 48)
    );
    // (Client-initiated updates are the engine's `key_update`, used by `send_application_data` when the record
    // layer's limit nears; exercised at message level in `key_update_is_answered_and_the_secrets_ratchet`.)
    // A KeyUpdate followed by more handshake octets in the same record is misaligned.
    let mut out = Vec::new();
    let mut two = frame(24, &[0]);
    two.extend_from_slice(&[24, 0]);
    w.tx.write(ContentType::Handshake, &two, &mut out).unwrap();
    assert!(c.handle_input(&out).is_err());
    assert!(c.is_dead());
}

#[test]
fn client_record_level_errors_are_fatal_alerts() {
    fn alert_of(c: &mut Client<EcAuth>, w: &mut Wire) -> Vec<u8> {
        let o = c.take_output();
        let recs = read_all(&mut w.rx, &o);
        let (t, d) = recs.last().cloned().expect("an alert record");
        assert_eq!(t, ContentType::Alert);
        assert_eq!(d[0], 2, "fatal");
        assert!(c.is_dead());
        assert!(c.handle_input(&[0x17, 3, 3, 0, 0]).is_err());
        d
    }
    // A ServerHello record that carries the start of the next message: it would span the key change.
    let (mut c, mut s, mut w, ch) = record_client(config_for(0x001d), 0x1301, 0x001d);
    let mut sh = s.server_hello(&ch);
    sh.extend_from_slice(&[8, 0, 0]);
    let mut out = Vec::new();
    w.tx.write(ContentType::Handshake, &sh, &mut out).unwrap();
    assert_eq!(
        c.handle_input(&out),
        Err(Error::Alert(Alert::UnexpectedMessage))
    );
    w.rx.install(w.suite, &s.c_hs).unwrap();
    assert_eq!(
        alert_of(&mut c, &mut w)[1],
        Alert::UnexpectedMessage.to_u8()
    );
    // Application data before the handshake is complete, under the handshake keys.
    let (mut c, mut s, mut w, ch) = record_client(config_for(0x001d), 0x1301, 0x001d);
    let sh = s.server_hello(&ch);
    let mut out = Vec::new();
    w.tx.write(ContentType::Handshake, &sh, &mut out).unwrap();
    w.tx.install(w.suite, &s.s_hs).unwrap();
    w.rx.install(w.suite, &s.c_hs).unwrap();
    w.tx.write(ContentType::ApplicationData, b"early", &mut out)
        .unwrap();
    assert_eq!(
        c.handle_input(&out),
        Err(Error::Alert(Alert::UnexpectedMessage))
    );
    assert_eq!(alert_of(&mut c, &mut w)[1], 10);
    // A corrupted protected record: bad_record_mac.
    let (mut c, mut s, mut w, ch) = record_client(config_for(0x001d), 0x1301, 0x001d);
    let sh = s.server_hello(&ch);
    let mut out = Vec::new();
    w.tx.write(ContentType::Handshake, &sh, &mut out).unwrap();
    w.tx.install(w.suite, &s.s_hs).unwrap();
    w.rx.install(w.suite, &s.c_hs).unwrap();
    let enc = s.encrypted_extensions(&[]);
    let at = out.len();
    w.tx.write(ContentType::Handshake, &enc, &mut out).unwrap();
    out[at + 6] ^= 1;
    assert_eq!(c.handle_input(&out), Err(Error::Alert(Alert::BadRecordMac)));
    assert_eq!(alert_of(&mut c, &mut w)[1], Alert::BadRecordMac.to_u8());
    // A handshake message split by an alert record (interleaving), a malformed alert, a bad change_cipher_spec.
    let (mut c, mut s, mut w, ch) = record_client(config_for(0x001d), 0x1301, 0x001d);
    let sh = s.server_hello(&ch);
    let mut out = Vec::new();
    w.tx.write(ContentType::Handshake, &sh, &mut out).unwrap();
    w.tx.install(w.suite, &s.s_hs).unwrap();
    w.rx.install(w.suite, &s.c_hs).unwrap();
    let enc = s.encrypted_extensions(&[(0, vec![])]);
    w.tx.write(ContentType::Handshake, &enc[..3], &mut out)
        .unwrap();
    w.tx.write(ContentType::Alert, &[1, 0], &mut out).unwrap();
    assert_eq!(
        c.handle_input(&out),
        Err(Error::Alert(Alert::UnexpectedMessage))
    );
    let _ = alert_of(&mut c, &mut w);
    let (mut c, mut s, mut w, ch) = record_client(config_for(0x001d), 0x1301, 0x001d);
    let sh = s.server_hello(&ch);
    let mut out = Vec::new();
    w.tx.write(ContentType::Handshake, &sh, &mut out).unwrap();
    w.tx.install(w.suite, &s.s_hs).unwrap();
    w.rx.install(w.suite, &s.c_hs).unwrap();
    w.tx.write(ContentType::Alert, &[2], &mut out).unwrap();
    assert_eq!(c.handle_input(&out), Err(Error::Alert(Alert::DecodeError)));
    let _ = alert_of(&mut c, &mut w);
    let (mut c, _s, mut w, _ch) = record_client(config_for(0x001d), 0x1301, 0x001d);
    let bad_ccs = [0x14, 3, 3, 0, 1, 2];
    assert_eq!(
        c.handle_input(&bad_ccs),
        Err(Error::Alert(Alert::UnexpectedMessage))
    );
    let _ = alert_of(&mut c, &mut w);
    // A fatal alert from the server: reported, nothing sent back.
    let (mut c, mut s, mut w, ch) = record_client(config_for(0x001d), 0x1301, 0x001d);
    let sh = s.server_hello(&ch);
    let mut out = Vec::new();
    w.tx.write(ContentType::Handshake, &sh, &mut out).unwrap();
    w.tx.install(w.suite, &s.s_hs).unwrap();
    w.tx.write(ContentType::Alert, &[2, 40], &mut out).unwrap();
    assert_eq!(
        c.handle_input(&out),
        Err(Error::Alert(Alert::HandshakeFailure))
    );
    assert_eq!(
        c.poll_event(),
        Some(Event::AlertReceived(Alert::HandshakeFailure))
    );
    assert_eq!(c.take_output(), Vec::<u8>::new());
    assert!(c.is_dead());
    // An Authenticator rejection is written as the alert it names.
    let mut c = Client::new(
        config_for(0x001d),
        inputs(),
        ec_auth(Some(Alert::UnknownCa)),
    )
    .unwrap();
    let mut rx0 = Tls13Receiver::new();
    rx0.set_endpoint(tlskit::record::Endpoint::Server);
    let ch = {
        let recs = read_all(&mut rx0, &c.take_output());
        recs[0].1.clone()
    };
    let mut s = Server::new(0x1301, 0x001d);
    let ch = s.take_client_hello(&ch);
    let mut w = Wire {
        tx: Tls13Sender::new(),
        rx: Tls13Receiver::new(),
        suite: Tls13Suite::Aes128GcmSha256,
    };
    let sh = s.server_hello(&ch);
    let mut out = Vec::new();
    w.tx.write(ContentType::Handshake, &sh, &mut out).unwrap();
    w.tx.install(w.suite, &s.s_hs).unwrap();
    w.rx.install(w.suite, &s.c_hs).unwrap();
    let flight = s.flight(&fake_chain()).concat();
    w.tx.write(ContentType::Handshake, &flight, &mut out)
        .unwrap();
    assert_eq!(c.handle_input(&out), Err(Error::Alert(Alert::UnknownCa)));
    assert_eq!(alert_of(&mut c, &mut w)[1], Alert::UnknownCa.to_u8());
}
