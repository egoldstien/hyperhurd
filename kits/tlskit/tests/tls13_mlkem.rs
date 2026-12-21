//! ML-KEM key exchange in the TLS 1.3 engines: the pure groups of `draft-ietf-tls-mlkem-11` (an Internet-Draft, work in
//! progress) and the hybrids of RFC 10024 (reading record `docs/notes/tls-mlkem.md`).
//!
//! Evidence independent of the engine's own key-share code: the scripted server of `tests/common/tls13_peer.rs` (its
//! share layout and secret order are written there from the RFC text and use only the crate's `mlkem`, `x25519`,
//! `p256` and `p384` primitives), the expected handshake secret computed here from the client's known seeds, and the
//! engine's own client and server over in-memory queues. The third-party evidence (OpenSSL 3.5.6) is recorded in
//! `docs/notes/interop.md`.
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::too_many_lines,
    clippy::items_after_statements
)]

mod common;
mod facade_support;
mod tls12_support;

use common::tls13_peer::{
    self, Alg, KeyPair, fake_chain, kem_join, kem_layout, kem_split, signing_key,
};
use facade_support::{FAuth, hello_of, named, plain_records};
use tlskit::signer::EcdsaSigner;
use tlskit::tls::{ConfigBuilder, ConfigError, ProtocolVersion};
use tlskit::tls13::{
    CipherSuite, Client as Client13, ClientInputs, Config as Config13, ExtraSecrets, NamedGroup,
    Server as Server13, ServerConfig as ServerConfig13, ServerInputs,
};
use tlskit::{Alert, Error, mlkem};

const HYBRID: [u16; 3] = [0x11EC, 0x11EB, 0x11ED];
const ALL: [u16; 6] = [0x0200, 0x0201, 0x0202, 0x11EC, 0x11EB, 0x11ED];

fn classical_len(group: u16) -> usize {
    match kem_layout(group).1 {
        None => 0,
        Some(0x0018) => 48,
        Some(_) => 32,
    }
}

/// The secret octets of one group: the traditional key `[seed; n]` (the same key `KeyPair::new(g, seed)` makes), then
/// 64 octets of ML-KEM seed.
fn kem_secret(group: u16, seed: u8) -> Vec<u8> {
    let mut v = vec![seed; classical_len(group)];
    v.extend((0..64u8).map(|i| seed.wrapping_mul(3).wrapping_add(i.wrapping_mul(11))));
    v
}

fn extra(groups: &[u16], seed: u8) -> ExtraSecrets {
    let mut e = ExtraSecrets::default();
    for &g in groups {
        if kem_secret_wanted(g) {
            e.kem_secrets.push((g, kem_secret(g, seed)));
        }
    }
    e
}

fn kem_secret_wanted(g: u16) -> bool {
    ALL.contains(&g)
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
        x25519_secret: Some([seed.wrapping_add(7); 32]),
        p256_secret: None,
        p384_secret: None,
    }
}

fn client13(groups: &[u16], shares: &[u16], seed: u8) -> Client13<FAuth> {
    let cfg = Config13 {
        cipher_suites: vec![CipherSuite::AES_128_GCM_SHA256],
        supported_groups: groups.to_vec(),
        key_share_groups: shares.iter().copied().map(NamedGroup).collect(),
        signature_algorithms: vec![0x0403],
        ..Config13::default()
    };
    Client13::new_with_groups(
        cfg,
        client_inputs(seed),
        extra(groups, seed),
        FAuth::default(),
    )
    .expect("client")
}

fn server13(groups: &[u16], seed: u8) -> Server13<EcdsaSigner> {
    let cfg = ServerConfig13 {
        cipher_suites: vec![CipherSuite::AES_128_GCM_SHA256],
        groups: groups.iter().copied().map(NamedGroup).collect(),
        certificate_chain: fake_chain(),
        ..ServerConfig13::default()
    };
    Server13::new_with_groups(
        cfg,
        server_inputs(seed),
        extra(groups, seed.wrapping_add(50)),
        EcdsaSigner::p256(signing_key()),
    )
    .expect("server")
}

fn pump13(c: &mut Client13<FAuth>, s: &mut Server13<EcdsaSigner>) -> Result<(), Error> {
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

/// The key share of a ServerHello message: (group, key_exchange).
fn sh_share(msg: &[u8]) -> (u16, Vec<u8>) {
    let body = &msg[4..];
    let mut p = 2 + 32;
    p += 1 + usize::from(body[p]);
    p += 3;
    let end = p + 2 + usize::from(u16::from_be_bytes([body[p], body[p + 1]]));
    p += 2;
    while p < end {
        let t = u16::from_be_bytes([body[p], body[p + 1]]);
        let l = usize::from(u16::from_be_bytes([body[p + 2], body[p + 3]]));
        if t == 51 {
            let d = &body[p + 4..p + 4 + l];
            let g = u16::from_be_bytes([d[0], d[1]]);
            let kl = usize::from(u16::from_be_bytes([d[2], d[3]]));
            return (g, d[4..4 + kl].to_vec());
        }
        p += 4 + l;
    }
    panic!("no key_share in the ServerHello");
}

fn first_handshake_message(bytes: &[u8]) -> Vec<u8> {
    plain_records(bytes)
        .into_iter()
        .find(|(t, _)| *t == 22)
        .expect("a handshake record")
        .1
}

fn sizes(group: u16) -> (usize, usize) {
    let (set, cl, _) = kem_layout(group);
    let c = match cl {
        None => 0,
        Some(0x001d) => 32,
        Some(0x0017) => 65,
        Some(_) => 97,
    };
    (set.encapsulation_key_len() + c, set.ciphertext_len() + c)
}

#[test]
fn every_ml_kem_group_completes_a_handshake_with_the_rfc_share_sizes() {
    for g in ALL {
        let mut c = client13(&[g], &[g], 0x21);
        let mut s = server13(&[g], 0x44);
        let ch = c.take_output();
        let hello = facade_support::hello_of(&ch);
        let shares = hello.shares();
        assert_eq!(shares.len(), 1, "{g:#06x}");
        assert_eq!(shares[0].0, g);
        assert_eq!(shares[0].1.len(), sizes(g).0, "client share of {g:#06x}");
        s.handle_input(&ch)
            .unwrap_or_else(|e| panic!("{g:#06x}: {e:?}"));
        let out = s.take_output();
        let (sg, share) = sh_share(&first_handshake_message(&out));
        assert_eq!(sg, g);
        assert_eq!(share.len(), sizes(g).1, "server share of {g:#06x}");
        c.handle_input(&out)
            .unwrap_or_else(|e| panic!("{g:#06x}: {e:?}"));
        pump13(&mut c, &mut s).unwrap_or_else(|e| panic!("{g:#06x}: {e:?}"));
        assert!(c.is_connected() && s.is_connected(), "{g:#06x}");
        assert_eq!(c.named_group(), Some(NamedGroup(g)));
        assert_eq!(s.handshake().named_group(), Some(NamedGroup(g)));
        assert!(!s.handshake().retry_sent());
        assert_eq!(
            c.handshake().secrets().client_application_traffic_secret(),
            s.handshake().secrets().client_application_traffic_secret()
        );
        assert_eq!(
            c.handshake().secrets().server_application_traffic_secret(),
            s.handshake().secrets().server_application_traffic_secret()
        );
    }
}

/// The handshake secret the server must have derived, computed from the client's known seeds with the primitives and the
/// layout of the scripted peer, not with the engine's share code: this pins the share order, the secret order and the
/// ML-KEM part for the client share and for the server share at once.
#[test]
fn the_handshake_secret_equals_the_one_computed_from_the_rfc_layout() {
    for g in ALL {
        let seed = 0x21u8;
        let mut c = client13(&[g], &[g], seed);
        let mut s = server13(&[g], 0x44);
        let ch = c.take_output();
        let (set, cl, _) = kem_layout(g);
        let secret = kem_secret(g, seed);
        let cn = classical_len(g);
        let d: [u8; 32] = secret[cn..cn + 32].try_into().unwrap();
        let z: [u8; 32] = secret[cn + 32..].try_into().unwrap();
        let (ek, dk) = mlkem::generate_from_seed(set, &d, &z);
        // The client share: encapsulation key and traditional share, in the order of the group.
        let classical_pub = cl
            .map(|c| KeyPair::new(c, seed).public())
            .unwrap_or_default();
        let expect_share = if cl.is_none() {
            ek.as_bytes().to_vec()
        } else {
            kem_join(g, &classical_pub, ek.as_bytes())
        };
        assert_eq!(
            hello_of(&ch).shares()[0].1,
            expect_share,
            "client share {g:#06x}"
        );
        s.handle_input(&ch).unwrap();
        let out = s.take_output();
        let (_, share) = sh_share(&first_handshake_message(&out));
        let (srv_cl, ct) = kem_split(g, &share, set.ciphertext_len());
        let ss = mlkem::decapsulate(&dk, &ct).unwrap();
        let z_total = match cl {
            None => ss.as_bytes().to_vec(),
            Some(c) => kem_join(g, &KeyPair::new(c, seed).agree(&srv_cl), ss.as_bytes()),
        };
        let a = Alg::S256;
        let zeros = vec![0u8; 32];
        let early = a.extract(&[], &zeros);
        let derived = a.derive(&early, "derived", &a.digest(b""));
        let hs = a.extract(&derived, &z_total);
        assert_eq!(
            s.handshake().secrets().handshake_secret(),
            Some(&hs[..]),
            "handshake secret of {g:#06x}"
        );
        assert_eq!(
            z_total.len(),
            if cl.is_none() {
                32
            } else {
                32 + classical_len(g)
            }
        );
    }
}

/// The crate's client against the independent scripted server, through the facade and real records.
#[test]
fn the_facade_client_completes_against_the_scripted_server_for_every_group() {
    for g in ALL {
        for chunk in [usize::MAX, 97] {
            let cfg = ConfigBuilder {
                groups: vec![g],
                floor: ProtocolVersion::Tls13,
                cipher_suites: vec![0x1301],
                ..named("example.test")
            }
            .build()
            .unwrap();
            let mut c = facade_support::client(cfg, 31);
            let _p = facade_support::complete13(&mut c, 0x1301, g, chunk);
            assert_eq!(c.named_group(), Some(g));
        }
    }
}

#[test]
fn hello_retry_request_moves_between_ml_kem_and_other_groups() {
    // (client groups, client shares, server groups)
    let cases: Vec<(Vec<u16>, Vec<u16>, Vec<u16>)> = vec![
        (vec![0x001d, 0x0202], vec![0x001d], vec![0x0202]),
        (vec![0x001d, 0x11EC], vec![0x001d], vec![0x11EC]),
        (vec![0x001d, 0x11ED], vec![0x001d], vec![0x11ED]),
        (vec![0x0202, 0x001d], vec![0x0202], vec![0x001d]),
        (vec![0x11EC, 0x001d], vec![0x11EC], vec![0x001d]),
        (vec![0x0201, 0x0202], vec![0x0201], vec![0x0202]),
        (vec![0x11EB, 0x0200], vec![0x11EB], vec![0x0200]),
        (vec![0x11EC, 0x11EB, 0x11ED], vec![0x11EC], vec![0x11ED]),
    ];
    for (groups, shares, server) in cases {
        let mut c = client13(&groups, &shares, 0x23);
        let mut s = server13(&server, 0x46);
        pump13(&mut c, &mut s).unwrap_or_else(|e| panic!("{groups:x?}: {e:?}"));
        assert!(c.is_connected() && s.is_connected(), "{groups:x?}");
        assert!(s.handshake().retry_sent(), "{groups:x?}");
        assert_eq!(c.named_group(), Some(NamedGroup(server[0])), "{groups:x?}");
    }
}

#[test]
fn the_server_prefers_its_own_order_among_groups_with_a_share() {
    // The client sends shares for both; the server lists MLKEM1024 first, so it answers with it.
    let mut c = client13(&[0x001d, 0x0202], &[0x001d, 0x0202], 0x24);
    let mut s = server13(&[0x0202, 0x001d], 0x47);
    pump13(&mut c, &mut s).unwrap();
    assert_eq!(c.named_group(), Some(NamedGroup(0x0202)));
    assert!(!s.handshake().retry_sent());
}

/// A ClientHello whose one key share is replaced by `new` (every enclosing length fixed up), given to a fresh server.
fn server_answer_to_share(group: u16, new: impl Fn(&[u8]) -> Vec<u8>) -> Result<(), Error> {
    let mut c = client13(&[group], &[group], 0x26);
    let mut h = c.take_output();
    let share = tls13_peer::parse_client_hello(&h[5..])
        .shares()
        .into_iter()
        .find(|(g, _)| *g == group)
        .unwrap()
        .1;
    let new = new(&share);
    let at = h
        .windows(share.len())
        .position(|w| w == &share[..])
        .expect("share in hello");
    let delta = new.len() as isize - share.len() as isize;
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
    h.splice(at..at + share.len(), new);
    server13(&[group], 0x48).handle_input(&h)
}

fn assert_illegal(r: Result<(), Error>, what: &str) {
    assert!(
        matches!(r, Err(Error::Alert(Alert::IllegalParameter))),
        "{what}: {r:?}"
    );
}

#[test]
fn the_server_refuses_a_client_share_of_the_wrong_length_with_illegal_parameter() {
    for g in ALL {
        let n = sizes(g).0;
        for len in [1, 2, n / 2, n - 1, n + 1, n * 2, 3000.min(n - 1)] {
            let r = server_answer_to_share(g, |_| (0..len).map(|i| (i * 7) as u8).collect());
            assert_illegal(r, &format!("{g:#06x} length {len}"));
        }
        // The right length with nothing but zeros is not an error of length: it is checked as a key.
        let r = server_answer_to_share(g, |s| vec![0u8; s.len()]);
        assert!(r.is_err() || kem_layout(g).1.is_none(), "{g:#06x}: {r:?}");
    }
}

#[test]
fn the_server_runs_the_fips_203_modulus_check_on_the_encapsulation_key() {
    for g in ALL {
        let (set, cl, first) = kem_layout(g);
        let off = if first {
            cl.map_or(0, |_| sizes(g).0 - set.encapsulation_key_len())
        } else {
            0
        };
        // The first 12-bit coefficient of `t` set to 4095, which is not below q = 3329.
        let r = server_answer_to_share(g, |s| {
            let mut b = s.to_vec();
            b[off] = 0xff;
            b[off + 1] |= 0x0f;
            b
        });
        assert_illegal(r, &format!("{g:#06x} coefficient 4095"));
        // A valid key (the unmodified share) is accepted: the control for the edit above.
        let r = server_answer_to_share(g, |s| s.to_vec());
        assert!(r.is_ok(), "{g:#06x}: {r:?}");
    }
}

#[test]
fn the_server_validates_the_traditional_part_of_a_hybrid() {
    // X25519: the all-zero share gives the all-zero secret (RFC 9846 7.4.2). P-256 and P-384: a point off the curve, the
    // compressed form octet and the all-zero point (RFC 9846 4.3.8.2).
    for g in HYBRID {
        let (set, cl, first) = kem_layout(g);
        let total = sizes(g).0;
        let clen = total - set.encapsulation_key_len();
        let off = if first {
            0
        } else {
            set.encapsulation_key_len()
        };
        let edits: Vec<(&str, Box<dyn Fn(&mut [u8])>)> = if cl == Some(0x001d) {
            vec![(
                "all zero",
                Box::new(move |b: &mut [u8]| b[off..off + clen].fill(0)),
            )]
        } else {
            vec![
                (
                    "off the curve",
                    Box::new(move |b: &mut [u8]| b[off + clen - 1] ^= 1),
                ),
                ("form octet", Box::new(move |b: &mut [u8]| b[off] = 2)),
                (
                    "all zero",
                    Box::new(move |b: &mut [u8]| {
                        b[off..off + clen].fill(0);
                        b[off] = 4;
                    }),
                ),
            ]
        };
        for (what, f) in edits {
            let r = server_answer_to_share(g, |s| {
                let mut b = s.to_vec();
                f(&mut b);
                b
            });
            assert_illegal(r, &format!("{g:#06x} {what}"));
        }
    }
}

/// The client against the scripted server whose ServerHello share is changed.
fn client_answer_to_server_share(
    group: u16,
    edit: impl Fn(&[u8]) -> Vec<u8>,
) -> (Client13<FAuth>, Result<(), Error>) {
    let mut c = client13(&[group], &[group], 0x27);
    let mut p = facade_support::Peer13::new(&c.take_output(), 0x1301, group);
    let mut params = p.s.sh_params(&p.ch);
    let honest = {
        let kx = &params.extensions[1].1;
        kx[4..].to_vec()
    };
    let mut kx = tls13_peer::u16be(group).to_vec();
    kx.extend_from_slice(&tls13_peer::vec16(&edit(&honest)));
    params.extensions[1] = (51, kx);
    let sh = p.s.server_hello_from(&params, &p.ch);
    let bytes = p.records_of(&sh);
    let r = c.handle_input(&bytes);
    (c, r)
}

#[test]
fn the_client_refuses_a_server_share_of_the_wrong_length_with_illegal_parameter() {
    for g in ALL {
        let n = sizes(g).1;
        for len in [1usize, n / 2, n - 1, n + 1, 2 * n] {
            let (_, r) = client_answer_to_server_share(g, |h| {
                let mut v = h.to_vec();
                v.resize(len, 0x5a);
                v
            });
            assert_illegal(r, &format!("{g:#06x} length {len}"));
        }
        // The control: the unmodified share is accepted by the client (the handshake continues).
        let (c, r) = client_answer_to_server_share(g, |h| h.to_vec());
        assert!(r.is_ok() && !c.is_connected(), "{g:#06x}: {r:?}");
    }
}

#[test]
fn the_client_validates_the_traditional_part_of_a_hybrid_server_share() {
    for g in HYBRID {
        let (set, cl, first) = kem_layout(g);
        let clen = sizes(g).1 - set.ciphertext_len();
        let off = if first { 0 } else { set.ciphertext_len() };
        let (_, r) = client_answer_to_server_share(g, |h| {
            let mut v = h.to_vec();
            if cl == Some(0x001d) {
                v[off..off + clen].fill(0);
            } else {
                v[off + clen - 1] ^= 1;
            }
            v
        });
        assert_illegal(r, &format!("{g:#06x}"));
    }
}

/// A modified ciphertext is not an error of `decapsulate` (implicit rejection): the client derives another secret and the
/// handshake fails closed at the first protected record, with no application keys.
#[test]
fn a_corrupted_ciphertext_fails_closed_without_a_connection() {
    for g in ALL {
        let mut c = client13(&[g], &[g], 0x28);
        let mut p = facade_support::Peer13::new(&c.take_output(), 0x1301, g);
        let mut params = p.s.sh_params(&p.ch);
        let mut kx = params.extensions[1].1.clone();
        // A ciphertext octet (the ML-KEM part, wherever the group puts it).
        let (set, _, first) = kem_layout(g);
        let pos =
            4 + if first {
                sizes(g).1 - set.ciphertext_len()
            } else {
                0
            } + 5;
        kx[pos] ^= 0x40;
        params.extensions[1] = (51, kx);
        let sh = p.s.server_hello_from(&params, &p.ch);
        let mut bytes = p.records_of(&sh);
        let accepted = c.handle_input(&bytes);
        assert!(accepted.is_ok(), "the share is well formed: {accepted:?}");
        // The server's protected flight (made under its own secret) cannot be read by the client.
        p.tx.install(p.suite, &p.s.s_hs).unwrap();
        let ee = p.s.encrypted_extensions(&[]);
        bytes.clear();
        p.tx.write(tlskit::record::ContentType::Handshake, &ee, &mut bytes)
            .unwrap();
        let r = c.handle_input(&bytes);
        assert!(r.is_err(), "{g:#06x}");
        assert!(!c.is_connected());
    }
}

#[test]
fn hostile_key_shares_never_panic_and_are_never_accepted() {
    // A deterministic spread of lengths and contents, to the server (as a client share) and to the client (as a server
    // share). Wrong lengths are always refused; the right length with garbage content is refused by the server for the
    // pure groups only when the modulus check fails, so only the lengths are asserted to be errors there.
    let mut x = 0x2545_f491_4f6c_dd1du64;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for g in ALL {
        let (n_client, n_server) = sizes(g);
        for _ in 0..12 {
            let len = (next() % 6000) as usize + 1;
            let fill: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            if len != n_client {
                assert_illegal(
                    server_answer_to_share(g, |_| fill.clone()),
                    &format!("{g:#06x} server {len}"),
                );
            }
            if len != n_server {
                let (c, r) = client_answer_to_server_share(g, |_| fill.clone());
                assert_illegal(r, &format!("{g:#06x} client {len}"));
                assert!(!c.is_connected());
            }
        }
        // Right-length noise: never a panic, never a completed handshake.
        let noise: Vec<u8> = (0..n_server).map(|_| next() as u8).collect();
        let (c, _) = client_answer_to_server_share(g, |_| noise.clone());
        assert!(!c.is_connected());
        let noise: Vec<u8> = (0..n_client).map(|_| next() as u8).collect();
        let _ = server_answer_to_share(g, |_| noise.clone());
    }
}

#[test]
fn a_group_without_its_secret_is_refused_and_the_wrong_length_does_not_count() {
    let cfg = |g: u16| Config13 {
        cipher_suites: vec![CipherSuite::AES_128_GCM_SHA256],
        supported_groups: vec![g],
        key_share_groups: vec![NamedGroup(g)],
        ..Config13::default()
    };
    for g in ALL {
        let r = Client13::new(cfg(g), client_inputs(1), FAuth::default());
        assert!(
            matches!(r, Err(Error::Invalid("key share group without a secret"))),
            "{g:#06x}"
        );
        // The secret of another group does not count, and neither does a secret of the wrong length.
        let other = ALL
            .iter()
            .copied()
            .find(|o| *o != g && classical_len(*o) != classical_len(g))
            .unwrap();
        let r = Client13::new_with_groups(
            cfg(g),
            client_inputs(1),
            extra(&[other], 2),
            FAuth::default(),
        );
        assert!(
            matches!(r, Err(Error::Invalid("key share group without a secret"))),
            "{g:#06x}"
        );
        let mut e = ExtraSecrets::default();
        e.kem_secrets
            .push((g, vec![1u8; kem_secret(g, 1).len() - 1]));
        let r = Client13::new_with_groups(cfg(g), client_inputs(1), e, FAuth::default());
        assert!(
            matches!(r, Err(Error::Invalid("key share group without a secret"))),
            "{g:#06x}"
        );
        let scfg = ServerConfig13 {
            groups: vec![NamedGroup(g)],
            certificate_chain: vec![vec![1]],
            ..ServerConfig13::default()
        };
        let r = Server13::new(scfg, server_inputs(3), EcdsaSigner::p256(signing_key()));
        assert!(
            matches!(r, Err(Error::Invalid("group without a secret"))),
            "{g:#06x}"
        );
    }
}

#[test]
fn the_random_helpers_draw_for_the_ml_kem_groups_and_the_old_constructors_refuse_them() {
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
    let e =
        ExtraSecrets::from_random(&mut Ctr(0), &[0x001d, 0x0202, 0x11EC, 0x11EB, 0x11ED]).unwrap();
    assert_eq!(e.kem_secrets.len(), 4);
    let lens: Vec<(u16, usize)> = e.kem_secrets.iter().map(|(g, s)| (*g, s.len())).collect();
    assert_eq!(
        lens,
        vec![(0x0202, 64), (0x11EC, 96), (0x11EB, 96), (0x11ED, 112)]
    );
    assert_eq!(format!("{e:?}"), "ExtraSecrets { <redacted> }");
    assert!(ClientInputs::from_random(&mut Ctr(1), &[NamedGroup::MLKEM1024], false).is_err());
    assert!(ServerInputs::from_random(&mut Ctr(1), &[NamedGroup::X25519_MLKEM768]).is_err());
    // A failing source gives no secret.
    struct Fail;
    impl Random for Fail {
        fn fill(&mut self, _: &mut [u8]) -> Result<(), RandomError> {
            Err(RandomError)
        }
    }
    assert!(ExtraSecrets::from_random(&mut Fail, &[0x0202]).is_err());
}

#[test]
fn the_code_points_are_the_registered_ones() {
    assert_eq!(NamedGroup::MLKEM512.0, 0x0200);
    assert_eq!(NamedGroup::MLKEM768.0, 0x0201);
    assert_eq!(NamedGroup::MLKEM1024.0, 0x0202);
    assert_eq!(NamedGroup::SECP256R1_MLKEM768.0, 0x11EB);
    assert_eq!(NamedGroup::X25519_MLKEM768.0, 0x11EC);
    assert_eq!(NamedGroup::SECP384R1_MLKEM1024.0, 0x11ED);
    for (g, name) in [
        (0x0200, "MLKEM512"),
        (0x0201, "MLKEM768"),
        (0x0202, "MLKEM1024"),
        (0x11EB, "SecP256r1MLKEM768"),
        (0x11EC, "X25519MLKEM768"),
        (0x11ED, "SecP384r1MLKEM1024"),
    ] {
        assert_eq!(tlskit::tls::group_name(g), Some(name));
    }
}

#[test]
fn ml_kem_groups_are_never_a_default_and_never_reach_tls12() {
    let is_kem = |g: &u16| ALL.contains(g);
    assert!(!Config13::default().supported_groups.iter().any(is_kem));
    assert!(!ConfigBuilder::default().groups.iter().any(is_kem));
    assert!(
        !ServerConfig13::default()
            .groups
            .iter()
            .any(|g| is_kem(&g.0))
    );
    // Listed explicitly they are accepted, in the order given, and the first gets the share.
    let listed = vec![0x0202, 0x11ED, 0x001d];
    let cfg = ConfigBuilder {
        groups: listed.clone(),
        ..named("example.test")
    }
    .build()
    .unwrap();
    let mut c = facade_support::client(cfg, 5);
    let hello = hello_of(&c.take_output());
    assert_eq!(hello.groups(), listed);
    assert_eq!(hello.shares().len(), 1);
    assert_eq!(hello.shares()[0].0, 0x0202);
    assert_eq!(hello.shares()[0].1.len(), 1568);
    // A TLS 1.2 ceiling sends the list without them, and refuses a list of nothing else.
    let no13: Vec<u16> = Config13::default()
        .cipher_suites
        .iter()
        .map(|s| s.0)
        .collect();
    let suites12: Vec<u16> = ConfigBuilder::default()
        .cipher_suites
        .iter()
        .copied()
        .filter(|s| !no13.contains(s))
        .collect();
    let cfg = ConfigBuilder {
        ceiling: ProtocolVersion::Tls12,
        cipher_suites: suites12.clone(),
        groups: listed,
        ..named("example.test")
    }
    .build()
    .unwrap();
    let mut c = facade_support::client(cfg, 6);
    assert_eq!(hello_of(&c.take_output()).groups(), vec![0x001d]);
    let r = ConfigBuilder {
        ceiling: ProtocolVersion::Tls12,
        cipher_suites: suites12,
        groups: vec![0x0202, 0x11EC],
        ..named("example.test")
    }
    .build();
    assert!(matches!(r, Err(ConfigError::NoGroup)));
}

#[test]
fn the_facade_client_and_server_complete_over_every_ml_kem_group() {
    use tlskit::tls::{Client, Server, ServerTls13};
    for g in ALL {
        let cfg = ConfigBuilder {
            groups: vec![g],
            floor: ProtocolVersion::Tls13,
            cipher_suites: vec![0x1301],
            ..named("example.test")
        }
        .build()
        .unwrap();
        let mut c = Client::new(cfg, facade_support::rng(77), FAuth::default()).unwrap();
        let scfg = ServerConfig13 {
            cipher_suites: vec![CipherSuite::AES_128_GCM_SHA256],
            groups: vec![NamedGroup(g)],
            certificate_chain: fake_chain(),
            ..ServerConfig13::default()
        };
        let mut s = Server::new(
            Some(ServerTls13::new(scfg, EcdsaSigner::p256(signing_key()))),
            None,
            facade_support::rng(78),
        )
        .unwrap();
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
        assert!(c.is_established() && s.is_established(), "{g:#06x}");
        assert_eq!(c.named_group(), Some(g));
        assert_eq!(c.named_group_name(), tlskit::tls::group_name(g));
    }
}
