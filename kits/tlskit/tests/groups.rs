//! secp521r1 and the RFC 7919 finite-field groups through the crate's own engines (the rows `finite_field_groups` and
//! `secp521r1` of ROADMAP M12 B7; decisions D6 and D9; reading record `docs/notes/groups.md`).
//!
//! No third-party peer exists in the dev set (AGENTS.md invariant 10): the evidence is the crate's own TLS 1.3 client and
//! server, its TLS 1.2 client and server, the facade, the published vectors of `tests/ec_p521.rs`, and Wycheproof.
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::too_many_lines,
    clippy::items_after_statements
)]

mod common;
mod cryptokit_src;
mod facade_support;
mod tls12_support;

use facade_support::{hello_of, named};
use tlskit::auth::{Authenticator, ServerAuth, SignatureScheme, Verdict};
use tlskit::ffdhe;
use tlskit::signer::EcdsaSigner;
use tlskit::sigverify::{self, PublicKeyMaterial};
use tlskit::tls::{ConfigBuilder, ConfigError, ProtocolVersion};
use tlskit::tls12::{Client as Client12, Config as Config12, Event as Event12};
use tlskit::tls12_msg::NamedGroup as Group12;
use tlskit::tls12_server::{Credential, Server as Server12, ServerConfig as ServerConfig12};
use tlskit::tls13::{
    CipherSuite, Client as Client13, ClientInputs, Config as Config13, Event as Event13,
    ExtraSecrets, NamedGroup, Server as Server13, ServerConfig as ServerConfig13, ServerInputs,
};
use tlskit::{Alert, Error, p521};

/// Verifies the server's signature the way an `Authenticator` does, with the P-521 key of the test, through
/// `sigverify` (ECDSA P-521 with SHA-512, scheme 0x0603).
struct P521Auth {
    point: Vec<u8>,
    verified: usize,
}

impl Authenticator for P521Auth {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        let key = PublicKeyMaterial::Ec(&self.point);
        match sigverify::verify(a.scheme, &key, a.signed_content, a.signature, a.version) {
            Ok(()) => {
                self.verified += 1;
                Verdict::Accept
            }
            Err(_) => Verdict::Reject(Alert::DecryptError),
        }
    }
}

fn server_key() -> p521::SecretKey {
    let mut d = [0x6bu8; 66];
    d[0] = 0x01;
    p521::SecretKey::from_bytes(&d).unwrap()
}

fn auth() -> P521Auth {
    P521Auth {
        point: server_key().public_key().to_sec1_uncompressed().to_vec(),
        verified: 0,
    }
}

fn exponent(g: ffdhe::Group, seed: u8) -> Vec<u8> {
    (0..g.exponent_len())
        .map(|i| seed.wrapping_add((i as u8).wrapping_mul(13)))
        .collect()
}

/// The secret of `group` in an `ExtraSecrets`: secp521r1 or one RFC 7919 group.
fn extra(groups: &[u16], seed: u8) -> ExtraSecrets {
    let mut e = ExtraSecrets::default();
    for &g in groups {
        if g == 0x0019 {
            let mut s = [seed; 66];
            s[0] = 0;
            e.p521_secret = Some(s);
        } else if let Some(fg) = ffdhe::Group::from_code_point(g) {
            e.ffdhe_secrets.push((fg, exponent(fg, seed)));
        }
    }
    e
}

fn client_inputs(seed: u8) -> ClientInputs {
    ClientInputs {
        random: [seed; 32],
        legacy_session_id: Vec::new(),
        x25519_secret: Some([seed.wrapping_add(1); 32]),
        p256_secret: None,
        p384_secret: None,
    }
}

fn server_inputs(seed: u8) -> ServerInputs {
    ServerInputs {
        random: [seed; 32],
        x25519_secret: None,
        p256_secret: None,
        p384_secret: None,
    }
}

fn client13(groups: &[u16], shares: &[u16], seed: u8) -> Client13<P521Auth> {
    let cfg = Config13 {
        cipher_suites: vec![CipherSuite::AES_128_GCM_SHA256],
        supported_groups: groups.to_vec(),
        key_share_groups: shares.iter().copied().map(NamedGroup).collect(),
        signature_algorithms: vec![0x0603],
        ..Config13::default()
    };
    Client13::new_with_groups(cfg, client_inputs(seed), extra(groups, seed), auth())
        .expect("client")
}

fn server13(groups: &[u16], seed: u8) -> Server13<EcdsaSigner> {
    let cfg = ServerConfig13 {
        cipher_suites: vec![CipherSuite::AES_128_GCM_SHA256],
        groups: groups.iter().copied().map(NamedGroup).collect(),
        certificate_chain: vec![vec![0x30, 0x03, 0x02, 0x01, 0x01]],
        ..ServerConfig13::default()
    };
    let mut inputs = server_inputs(seed);
    inputs.x25519_secret = Some([seed.wrapping_add(7); 32]);
    Server13::new_with_groups(
        cfg,
        inputs,
        extra(groups, seed.wrapping_add(50)),
        EcdsaSigner::p521(server_key()),
    )
    .expect("server")
}

fn pump13(c: &mut Client13<P521Auth>, s: &mut Server13<EcdsaSigner>) -> Result<(), Error> {
    for _ in 0..16 {
        let a = c.take_output();
        let b = s.take_output();
        if a.is_empty() && b.is_empty() {
            break;
        }
        if !a.is_empty() {
            s.handle_input(&a)?;
        }
        if !b.is_empty() {
            c.handle_input(&b)?;
        }
    }
    Ok(())
}

fn complete13(c: &mut Client13<P521Auth>, s: &mut Server13<EcdsaSigner>) {
    assert!(c.is_connected() && s.is_connected());
    let (cs, ss) = (c.handshake().secrets(), s.handshake().secrets());
    assert_eq!(
        cs.client_application_traffic_secret(),
        ss.client_application_traffic_secret()
    );
    assert_eq!(
        cs.server_application_traffic_secret(),
        ss.server_application_traffic_secret()
    );
    assert_eq!(
        c.handshake().authenticator().verified,
        1,
        "the P-521 signature was checked"
    );
    assert_eq!(
        c.server_signature_scheme(),
        Some(SignatureScheme::ECDSA_SECP521R1_SHA512)
    );
    // Application data both ways.
    c.send_application_data(b"ping").unwrap();
    pump13(c, s).unwrap();
    let mut got = Vec::new();
    while let Some(e) = s.poll_event() {
        if let Event13::ApplicationData(d) = e {
            got.extend(d);
        }
    }
    assert_eq!(got, b"ping");
}

const FFDHE: [u16; 5] = [0x0100, 0x0101, 0x0102, 0x0103, 0x0104];

#[test]
fn tls13_negotiates_secp521r1_and_every_finite_field_group_with_a_p521_signature() {
    for g in [0x0019u16, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104] {
        let mut c = client13(&[g], &[g], 0x21);
        let mut s = server13(&[g], 0x44);
        pump13(&mut c, &mut s).unwrap_or_else(|e| panic!("group {g:#06x}: {e:?}"));
        complete13(&mut c, &mut s);
        assert_eq!(c.named_group(), Some(NamedGroup(g)));
        assert_eq!(s.handshake().named_group(), Some(NamedGroup(g)));
        assert!(
            !s.handshake().retry_sent(),
            "the client sent a share for {g:#06x}"
        );
    }
}

#[test]
fn a_hello_retry_request_may_select_secp521r1_or_a_finite_field_group() {
    for g in [0x0019u16, 0x0100, 0x0102] {
        // The client sends only an X25519 share but lists `g` and holds its secret; the server supports only `g`.
        let mut c = client13(&[0x001d, g], &[0x001d], 0x23);
        let mut s = server13(&[g], 0x46);
        pump13(&mut c, &mut s).unwrap_or_else(|e| panic!("group {g:#06x}: {e:?}"));
        complete13(&mut c, &mut s);
        assert!(s.handshake().retry_sent(), "{g:#06x}");
        assert_eq!(c.named_group(), Some(NamedGroup(g)));
    }
}

#[test]
fn a_group_without_its_secret_is_refused_at_construction() {
    let cfg = |g: u16| Config13 {
        cipher_suites: vec![CipherSuite::AES_128_GCM_SHA256],
        supported_groups: vec![g],
        key_share_groups: vec![NamedGroup(g)],
        ..Config13::default()
    };
    for g in [0x0019u16, 0x0100, 0x0104] {
        let r = Client13::new(cfg(g), client_inputs(1), auth());
        assert!(
            matches!(r, Err(Error::Invalid("key share group without a secret"))),
            "{g:#06x}"
        );
        // A secret of another group does not count.
        let other = if g == 0x0019 { 0x0100 } else { 0x0019 };
        let r = Client13::new_with_groups(cfg(g), client_inputs(1), extra(&[other], 2), auth());
        assert!(
            matches!(r, Err(Error::Invalid("key share group without a secret"))),
            "{g:#06x}"
        );
    }
    let server = |g: u16| {
        let cfg = ServerConfig13 {
            groups: vec![NamedGroup(g)],
            certificate_chain: vec![vec![1]],
            ..ServerConfig13::default()
        };
        Server13::new(cfg, server_inputs(3), EcdsaSigner::p521(server_key()))
    };
    for g in [0x0019u16, 0x0101] {
        assert!(
            matches!(server(g), Err(Error::Invalid("group without a secret"))),
            "{g:#06x}"
        );
    }
    // x448 stays unsupported.
    assert!(matches!(
        Client13::new(cfg(0x001e), client_inputs(1), auth()),
        Err(Error::Unsupported(_))
    ));
}

/// Replaces `from` with `to` (same length) in the one ClientHello record and gives it to a fresh server.
fn server_answer_to_edited_hello(group: u16, edit: impl Fn(&mut [u8], &[u8])) -> Result<(), Error> {
    let mut c = client13(&[group], &[group], 0x25);
    let mut hello = c.take_output();
    let share = {
        let ch = &hello[5..];
        let parsed = common::tls13_peer::parse_client_hello(ch);
        parsed
            .shares()
            .into_iter()
            .find(|(g, _)| *g == group)
            .unwrap()
            .1
    };
    edit(&mut hello, &share);
    let mut s = server13(&[group], 0x47);
    s.handle_input(&hello)
}

fn replace(buf: &mut [u8], from: &[u8], to: &[u8]) {
    assert_eq!(from.len(), to.len());
    let at = buf
        .windows(from.len())
        .position(|w| w == from)
        .expect("share in hello");
    buf[at..at + to.len()].copy_from_slice(to);
}

#[test]
fn the_server_refuses_invalid_key_shares_of_the_new_groups_with_illegal_parameter() {
    let illegal = |r: Result<(), Error>, what: &str| {
        assert!(
            matches!(r, Err(Error::Alert(Alert::IllegalParameter))),
            "{what}: {r:?}"
        );
    };
    // P-521: a point off the curve, the compressed form octet, the all-zero point and a coordinate not below p.
    illegal(
        server_answer_to_edited_hello(0x0019, |h, share| {
            let mut bad = share.to_vec();
            bad[132] ^= 1;
            replace(h, share, &bad);
        }),
        "off the curve",
    );
    illegal(
        server_answer_to_edited_hello(0x0019, |h, share| {
            let mut bad = share.to_vec();
            bad[0] = 2;
            replace(h, share, &bad);
        }),
        "form octet",
    );
    illegal(
        server_answer_to_edited_hello(0x0019, |h, share| {
            let mut bad = vec![0u8; share.len()];
            bad[0] = 4;
            replace(h, share, &bad);
        }),
        "all zero",
    );
    illegal(
        server_answer_to_edited_hello(0x0019, |h, share| {
            let mut bad = share.to_vec();
            bad[1] = 0xff; // x >= 2^521
            replace(h, share, &bad);
        }),
        "x not below p",
    );
    // FFDHE: Y = 0, 1, p - 1, p and an all-ones value (RFC 9846 4.3.8.1).
    for g in [0x0100u16, 0x0103] {
        let fg = ffdhe::Group::from_code_point(g).unwrap();
        let p = fg.prime_be();
        let mut one = vec![0u8; p.len()];
        *one.last_mut().unwrap() = 1;
        let mut pm1 = p.clone();
        *pm1.last_mut().unwrap() -= 1; // p ends in ...ff, so p - 1 ends in ...fe
        let cases = [
            ("zero", vec![0u8; p.len()]),
            ("one", one),
            ("p - 1", pm1),
            ("p", p.clone()),
            ("all ones", vec![0xffu8; p.len()]),
        ];
        for (what, bad) in cases {
            illegal(
                server_answer_to_edited_hello(g, |h, share| replace(h, share, &bad)),
                &format!("{g:#06x} {what}"),
            );
        }
    }
}

/// TLS 1.2 uses secp521r1 for ECDHE with an ECDSA P-521 certificate key (RFC 5246 and the group codes of RFC 8422);
/// the finite-field groups are not accepted in a TLS 1.2 configuration at all (RFC 10015, decision D9).
#[test]
fn tls12_ecdhe_uses_secp521r1_and_refuses_the_finite_field_groups() {
    struct Rng(u64);
    impl tlskit::tls12::Random for Rng {
        fn fill(&mut self, out: &mut [u8]) {
            for b in out {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                *b = (self.0 >> 24) as u8;
            }
        }
    }
    let cfg = Config12 {
        groups: vec![Group12::SECP521R1],
        signature_schemes: vec![SignatureScheme::ECDSA_SECP521R1_SHA512],
        ..Config12::default()
    };
    let scfg = ServerConfig12 {
        groups: vec![Group12::SECP521R1],
        ..ServerConfig12::new(vec![Credential::ecdhe(
            vec![vec![0x30, 0x03, 0x02, 0x01, 0x01]],
            Box::new(EcdsaSigner::p521(server_key())),
        )])
    };
    let mut c = Client12::new(cfg, Box::new(Rng(0x1234_5678_9abc)), auth()).expect("client");
    let mut s = Server12::new(scfg, Box::new(Rng(0x0fed_cba9_8765))).expect("server");
    for _ in 0..16 {
        let a = c.take_output();
        let b = s.take_output();
        if a.is_empty() && b.is_empty() {
            break;
        }
        if !a.is_empty() {
            s.handle_input(&a).unwrap();
        }
        if !b.is_empty() {
            c.handle_input(&b).unwrap();
        }
    }
    assert!(c.is_established());
    assert_eq!(s.handshake().group(), Some(Group12::SECP521R1));
    assert_eq!(
        s.handshake().signature_scheme(),
        Some(SignatureScheme::ECDSA_SECP521R1_SHA512)
    );
    let mut got = false;
    while let Some(e) = c.poll_event() {
        got |= e == Event12::HandshakeComplete;
    }
    assert!(got);
    // RFC 10015 / D9: an FFDHE group in a TLS 1.2 configuration is refused by both engines.
    for g in FFDHE {
        let bad = Config12 {
            groups: vec![Group12(g)],
            ..Config12::default()
        };
        assert!(
            Client12::new(bad, Box::new(Rng(1)), auth()).is_err(),
            "client {g:#06x}"
        );
        let sbad = ServerConfig12 {
            groups: vec![Group12(g)],
            ..ServerConfig12::new(vec![Credential::ecdhe(
                vec![vec![1]],
                Box::new(EcdsaSigner::p521(server_key())),
            )])
        };
        assert!(
            Server12::new(sbad, Box::new(Rng(2))).is_err(),
            "server {g:#06x}"
        );
    }
}

/// Decision D9 and the cost argument: no default configuration offers a finite-field group (or secp521r1), and the
/// facade keeps them out of every TLS 1.2 list.
#[test]
fn finite_field_groups_are_never_a_default_and_never_reach_tls12() {
    assert!(
        Config13::default()
            .supported_groups
            .iter()
            .all(|g| !(0x0100..=0x0104).contains(g) && *g != 0x0019)
    );
    assert!(
        ConfigBuilder::default()
            .groups
            .iter()
            .all(|g| !(0x0100..=0x0104).contains(g) && *g != 0x0019)
    );
    assert!(
        ServerConfig13::default()
            .groups
            .iter()
            .all(|g| g.0 != 0x0019 && !(0x0100..=0x0104).contains(&g.0))
    );
    assert!(
        ServerConfig12::new(vec![])
            .groups
            .iter()
            .all(|g| g.0 != 0x0019)
    );
    assert!(Config12::default().groups.iter().all(|g| g.0 != 0x0019));
    // The facade accepts them when listed. A combined hello (TLS 1.3 with TLS 1.2 as the floor) carries the list, the
    // first group gets the key share.
    let listed = vec![0x001d, 0x0019, 0x0100];
    let cfg = ConfigBuilder {
        groups: listed.clone(),
        ..named("example.test")
    }
    .build()
    .unwrap();
    let c = facade_support::client(cfg, 5);
    let mut c = c;
    let hello = hello_of(&c.take_output());
    assert_eq!(hello.groups(), listed);
    // A TLS 1.2 ceiling sends the list without the finite-field group (RFC 10015).
    let cfg = ConfigBuilder {
        ceiling: ProtocolVersion::Tls12,
        cipher_suites: tlskit::tls::Config::builder()
            .cipher_suites
            .iter()
            .copied()
            .filter(|s| ![0x1301, 0x1302, 0x1303].contains(s))
            .collect(),
        groups: listed,
        ..named("example.test")
    }
    .build()
    .unwrap();
    let mut c = facade_support::client(cfg, 6);
    let hello = hello_of(&c.take_output());
    assert_eq!(hello.groups(), vec![0x001d, 0x0019]);
    // ...and a TLS 1.2 ceiling with nothing but finite-field groups has no group at all.
    let r = ConfigBuilder {
        ceiling: ProtocolVersion::Tls12,
        cipher_suites: tlskit::tls::Config::builder()
            .cipher_suites
            .iter()
            .copied()
            .filter(|s| ![0x1301, 0x1302, 0x1303].contains(s))
            .collect(),
        groups: vec![0x0100, 0x0101],
        ..named("example.test")
    }
    .build();
    assert!(matches!(r, Err(ConfigError::NoGroup)));
}

/// The facade draws secrets for the new groups from its random source and completes against a TLS 1.3 server that
/// supports only that group.
#[test]
fn the_facade_completes_tls13_over_secp521r1_and_ffdhe2048() {
    use tlskit::tls::Client;
    for g in [0x0019u16, 0x0100] {
        let cfg = ConfigBuilder {
            groups: vec![g],
            signature_schemes: vec![SignatureScheme::ECDSA_SECP521R1_SHA512],
            floor: ProtocolVersion::Tls13,
            cipher_suites: vec![0x1301],
            ..named("example.test")
        }
        .build()
        .unwrap();
        let mut c = Client::new(cfg, facade_support::rng(77), auth()).unwrap();
        let mut s = server13(&[g], 0x52);
        for _ in 0..16 {
            let a = c.take_output();
            let b = s.take_output();
            if a.is_empty() && b.is_empty() {
                break;
            }
            if !a.is_empty() {
                s.handle_input(&a).unwrap();
            }
            if !b.is_empty() {
                c.handle_input(&b).unwrap();
            }
        }
        assert!(c.is_established() && s.is_connected(), "{g:#06x}");
        assert_eq!(c.named_group(), Some(g));
        assert_eq!(
            c.named_group_name(),
            Some(if g == 0x0019 {
                "secp521r1"
            } else {
                "ffdhe2048"
            })
        );
    }
}

#[test]
fn the_random_helpers_draw_for_the_new_groups_and_the_old_constructors_refuse_them() {
    use tlskit::tls::{Random, RandomError};
    struct Ctr(u8);
    impl Random for Ctr {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
            for b in out.iter_mut() {
                self.0 = self.0.wrapping_add(37);
                *b = self.0;
            }
            Ok(())
        }
    }
    let e = ExtraSecrets::from_random(&mut Ctr(0), &[0x001d, 0x0019, 0x0101, 0x0104]).unwrap();
    assert!(e.p521_secret.is_some());
    assert_eq!(e.ffdhe_secrets.len(), 2);
    assert_eq!(e.ffdhe_secrets[0].1.len(), 35);
    assert_eq!(e.ffdhe_secrets[1].1.len(), 50);
    assert_eq!(format!("{e:?}"), "ExtraSecrets { <redacted> }");
    // The ClientInputs and ServerInputs helpers do not take them (their structs have no field for them).
    assert!(ClientInputs::from_random(&mut Ctr(1), &[NamedGroup::SECP521R1], false).is_err());
    assert!(ClientInputs::from_random(&mut Ctr(1), &[NamedGroup(0x0100)], false).is_err());
    assert!(ServerInputs::from_random(&mut Ctr(1), &[NamedGroup::SECP521R1]).is_err());
}

/// The trace and wipe evidence for the new secret paths lives in cryptokit's unit tests (they need its crate-private
/// `mont::trace`); this test fails when any of them is gone from the `cryptokit` this crate is built against, so the
/// ROADMAP row that cites them cannot go stale unnoticed. The review rows are in `cryptokit`'s own note, which its
/// package does not carry: its repository checks them.
#[test]
fn the_constant_time_evidence_for_the_new_groups_is_in_the_tree() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let read = |p: &str| std::fs::read_to_string(root.join(p)).unwrap();
    // The primitives and their unit tests are cryptokit's; the timing run stays here.
    let prim = |p: &str| std::fs::read_to_string(cryptokit_src::dir().join(p)).unwrap();
    let ecdsa = prim("src/ecdsa.rs");
    for name in [
        "secret_scalar_operations_perform_the_same_operations_for_every_secret",
        "deterministic_signing_wipes_key_nonce_and_inverse",
        "signing_with_a_nonce_wipes_the_nonce_and_its_inverse",
        "ecdh_wipes_the_scalar_copy_and_the_shared_point",
    ] {
        assert!(ecdsa.contains(&format!("fn {name}")), "{name}");
    }
    assert!(
        ecdsa.contains("ecdsa_curve!(p521, p521, 9, 66, 521, 0x01);"),
        "P-521 is instantiated with the shared tests"
    );
    assert!(prim("src/p521.rs").contains("nist_curve_api!(9, 66, 133, \"P-521\", 0x01)"));
    let ffdhe = prim("src/ffdhe.rs");
    assert!(ffdhe.contains(
        "fn secret_exponentiation_performs_the_same_operations_for_every_exponent_and_peer"
    ));
    assert!(ffdhe.contains("mod_exp_secret_bits") && ffdhe.contains("mod_exp_secret_block"));
    let ct = read("tests/constant_time.rs");
    assert!(ct.contains("fn measure_p521_and_ecdsa_nonce_inversion_classes"));
}

/// The one key share of a ClientHello made one octet longer or shorter, every enclosing length fixed up (record,
/// handshake, extension block, `key_share` extension, share list, entry), so that only the share itself is wrong.
fn server_answer_to_resized_share(group: u16, delta: isize) -> Result<(), Error> {
    let mut c = client13(&[group], &[group], 0x26);
    let mut h = c.take_output();
    let share = common::tls13_peer::parse_client_hello(&h[5..])
        .shares()
        .into_iter()
        .find(|(g, _)| *g == group)
        .unwrap()
        .1;
    let at = h
        .windows(share.len())
        .position(|w| w == &share[..])
        .expect("share in hello");
    // The extension block length sits before the extensions: walk the fixed part of the hello.
    let body = &h[5..];
    let mut p = 4 + 2 + 32;
    p += 1 + usize::from(body[p]);
    p += 2 + usize::from(u16::from_be_bytes([body[p], body[p + 1]]));
    p += 1 + usize::from(body[p]);
    let ext_len_at = 5 + p;
    let bump = |h: &mut Vec<u8>, pos: usize, width: usize| {
        let mut v = 0usize;
        for b in &h[pos..pos + width] {
            v = (v << 8) | usize::from(*b);
        }
        let v = v.checked_add_signed(delta).unwrap();
        for (i, b) in h[pos..pos + width].iter_mut().enumerate() {
            *b = (v >> (8 * (width - 1 - i))) as u8;
        }
    };
    // Fix the lengths first (the positions are all before the share), then change the share.
    for (pos, width) in [
        (3, 2),
        (6, 3),
        (ext_len_at, 2),
        (at - 8, 2),
        (at - 6, 2),
        (at - 2, 2),
    ] {
        bump(&mut h, pos, width);
    }
    if delta > 0 {
        h.insert(at + share.len(), 0);
    } else {
        h.remove(at + share.len() - 1);
    }
    let mut s = server13(&[group], 0x48);
    s.handle_input(&h)
}

#[test]
fn a_key_share_of_the_wrong_length_is_illegal_parameter_for_the_new_groups() {
    for g in [0x0019u16, 0x0100, 0x0102] {
        for delta in [1isize, -1] {
            let r = server_answer_to_resized_share(g, delta);
            assert!(
                matches!(r, Err(Error::Alert(Alert::IllegalParameter))),
                "{g:#06x} delta {delta}: {r:?}"
            );
        }
    }
}
