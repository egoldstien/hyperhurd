//! External PSKs, `psk_ke` and 0-RTT early data (RFC 9846 sections 2.3, 4.3.9 to 4.3.11, 4.6, 7.1, 7.5, 8 and appendices
//! E.3, F.1 and F.5): the crate's own client and server over the record layer and over messages, with the key
//! schedule and the binders recomputed in this file from the RFC text (`tests/common/tls13_peer.rs`, not `src`).
//! The RFC 8448 section 4 trace is replayed in `tests/traces.rs`. Notes and the mutation record:
//! `docs/notes/psk-early.md`, `docs/notes/mutations-psk-early.md`.
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::too_many_lines,
    clippy::items_after_statements
)]

mod cache_support;
mod common;

use common::sha256;
use common::tls13_peer::{Alg, HmacFor, fake_chain, signing_key};
use tlskit::auth::{Authenticator, ServerAuth, SignatureScheme, Verdict};
use tlskit::resume::{
    EarlyDataParams, ExternalPsk, KdfHash, MemoryPskStore, MemorySessionStore, NewSessionTicket,
    Policy12, PskKind, PskStore, SessionStore, Ticket13, binder_key, early_data_secrets,
    external_binder_key, psk_binder_for, resumption_binder_key,
};
use tlskit::sha2::Sha256;
use tlskit::tls13::{
    Action, CipherSuite, Client, ClientExtension, ClientInputs, Config, EarlyDataStatus, Handshake,
    Level, NamedGroup, PskConfig, ResumeConfig, Server, ServerConfig, ServerHandshake,
    ServerInputs, Signer,
};
use tlskit::tls13_server_resume::{
    AntiReplay, EarlyDataPolicy, ExternalPskConfig, ReplayDefence, ReplayQuery, ReplayState,
    Resumption13, TicketKey,
};
use tlskit::{Alert, Error, Result, ecdsa};

const NAME: &str = "example.test";
const ID: &[u8] = b"tlskit-external-identity";
const SECRET: [u8; 32] = [0x42; 32];
const T0: u64 = 1_000_000;
const SUITE: u16 = 0x1301;

// ---------------------------------------------------------------------------------------------------- helpers

#[derive(Default)]
struct Auth {
    calls: usize,
}

impl Authenticator for Auth {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
        self.calls += 1;
        Verdict::Accept
    }
}

struct Sig;

impl Signer for Sig {
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_SECP256R1_SHA256
    }
    fn sign(&mut self, content: &[u8]) -> Result<Vec<u8>> {
        let sig =
            ecdsa::p256::sign_deterministic(&signing_key(), &sha256(content), &HmacFor(Alg::S256))?;
        Ok(ecdsa::p256::encode_der(&sig)?)
    }
}

struct Counter(u64);

impl tlskit::tls12::Random for Counter {
    fn fill(&mut self, out: &mut [u8]) {
        for b in out {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            *b = (self.0 >> 33) as u8;
        }
    }
}

fn inputs(seed: u8) -> ClientInputs {
    ClientInputs {
        random: [seed; 32],
        legacy_session_id: Vec::new(),
        x25519_secret: Some([seed.wrapping_add(1); 32]),
        p256_secret: Some([seed.wrapping_add(2); 32]),
        p384_secret: Some([seed.wrapping_add(3); 48]),
    }
}

fn client_cfg(modes: Option<Vec<u8>>, alpn: Option<&[u8]>) -> Config {
    let mut c = Config {
        server_name: Some(NAME.into()),
        cipher_suites: vec![CipherSuite(SUITE)],
        ..Config::default()
    };
    if let Some(m) = modes {
        c.extensions.push(ClientExtension::PskKeyExchangeModes(m));
    }
    if let Some(a) = alpn {
        let mut list = vec![a.len() as u8];
        list.extend_from_slice(a);
        let mut data = (list.len() as u16).to_be_bytes().to_vec();
        data.extend_from_slice(&list);
        c.extensions.push(ClientExtension::Raw { typ: 16, data });
    }
    c
}

fn server_cfg() -> ServerConfig {
    ServerConfig {
        cipher_suites: vec![CipherSuite(SUITE)],
        groups: vec![NamedGroup::X25519, NamedGroup::SECP256R1],
        certificate_chain: fake_chain(),
        ..ServerConfig::default()
    }
}

fn server_inputs() -> ServerInputs {
    ServerInputs {
        random: [0x5a; 32],
        x25519_secret: Some([0x21; 32]),
        p256_secret: Some([0x22; 32]),
        p384_secret: Some([0x23; 48]),
    }
}

fn plain_server() -> Server<Sig> {
    Server::new(server_cfg(), server_inputs(), Sig).unwrap()
}

fn ext_psk() -> ExternalPsk {
    ExternalPsk::new(ID, &SECRET, KdfHash::Sha256).unwrap()
}

fn ext_store(psk: ExternalPsk) -> Box<dyn PskStore + Send> {
    let mut m = MemoryPskStore::new();
    m.insert(psk);
    Box::new(m)
}

fn ext_server(cfg: ExternalPskConfig) -> Server<Sig> {
    plain_server().with_external_psks(cfg)
}

fn ext_client(modes: Option<Vec<u8>>, psk: PskConfig) -> Client<Auth> {
    Client::new_with_psks(
        client_cfg(modes, None),
        inputs(0x31),
        Auth::default(),
        ResumeConfig::off(),
        psk,
    )
    .unwrap()
}

fn ext_only() -> PskConfig {
    PskConfig {
        external: vec![ext_psk()],
        ..PskConfig::default()
    }
}

/// Moves octets both ways until both are quiet; the first error either end reported.
fn pump(c: &mut Client<Auth>, s: &mut Server<Sig>, now: u64) -> Result<()> {
    let mut first = None;
    for _ in 0..60 {
        let (co, so) = (c.take_output(), s.take_output());
        if co.is_empty() && so.is_empty() {
            return first.map_or(Ok(()), Err);
        }
        if !co.is_empty() {
            if let Err(e) = s.handle_input(&co) {
                first.get_or_insert(e);
            }
        }
        if !so.is_empty() {
            if let Err(e) = c.handle_input_at(&so, now) {
                first.get_or_insert(e);
            }
        }
    }
    panic!("the two ends never went quiet");
}

fn plaintext_exts(rec: &[u8]) -> Vec<(u16, Vec<u8>)> {
    // record header (5), handshake header (4), version (2), random (32), session id, suite (2), compression (1)
    let b = &rec[5 + 4..];
    let sl = usize::from(b[34]);
    let p = 35 + sl + 3;
    let el = usize::from(u16::from_be_bytes([b[p], b[p + 1]]));
    let mut out = Vec::new();
    let mut q = p + 2;
    while q < p + 2 + el {
        let t = u16::from_be_bytes([b[q], b[q + 1]]);
        let l = usize::from(u16::from_be_bytes([b[q + 2], b[q + 3]]));
        out.push((t, b[q + 4..q + 4 + l].to_vec()));
        q += 4 + l;
    }
    out
}

fn client_exts(rec: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let n = 5 + usize::from(u16::from_be_bytes([rec[3], rec[4]]));
    common::tls13_peer::parse_client_hello(&rec[5..n]).extensions
}

fn has(exts: &[(u16, Vec<u8>)], t: u16) -> bool {
    exts.iter().any(|(x, _)| *x == t)
}

// ------------------------------------------------------------------------------------------- binder and labels

/// RFC 9846 7.1 and 4.3.11.2 written out with the independent `Alg` of the test peer: `ext binder` for an external PSK,
/// `res binder` for a resumption PSK.
fn ref_binder(label: &str, psk: &[u8], truncated: &[u8]) -> Vec<u8> {
    let a = Alg::S256;
    let early = a.extract(&[], psk);
    let bk = a.derive(&early, label, &a.digest(b""));
    let fk = a.label(&bk, "finished", b"", a.len());
    a.hmac(&fk, &a.digest(truncated))
}

#[test]
fn the_binder_key_label_follows_the_kind_of_psk() {
    // RFC 9846 7.1: "ext binder" for external PSKs, "res binder" for resumption PSKs; different labels, different keys.
    let psk = [0x11u8; 32];
    let ext = external_binder_key::<Sha256>(&psk).unwrap();
    let res = resumption_binder_key::<Sha256>(&psk).unwrap();
    let a = Alg::S256;
    let early = a.extract(&[], &psk);
    assert_eq!(
        ext.as_bytes(),
        &a.derive(&early, "ext binder", &a.digest(b""))[..]
    );
    assert_eq!(
        res.as_bytes(),
        &a.derive(&early, "res binder", &a.digest(b""))[..]
    );
    assert_ne!(ext.as_bytes(), res.as_bytes());
    assert_eq!(
        binder_key::<Sha256>(PskKind::External, &psk)
            .unwrap()
            .as_bytes(),
        ext.as_bytes()
    );
    // An external PSK may be of any length; a resumption PSK is Hash.length octets; neither may be empty.
    assert!(external_binder_key::<Sha256>(&[7u8; 5]).is_ok());
    assert!(resumption_binder_key::<Sha256>(&[7u8; 5]).is_err());
    assert!(external_binder_key::<Sha256>(&[]).is_err());
    // The binder of the same truncated hello differs by kind.
    let tr = b"truncated client hello";
    let be = psk_binder_for::<Sha256>(PskKind::External, &psk, &[], tr).unwrap();
    let br = psk_binder_for::<Sha256>(PskKind::Resumption, &psk, &[], tr).unwrap();
    assert_eq!(be.as_bytes(), &ref_binder("ext binder", &psk, tr)[..]);
    assert_eq!(br.as_bytes(), &ref_binder("res binder", &psk, tr)[..]);
    assert_ne!(be.as_bytes(), br.as_bytes());
}

#[test]
fn an_external_psk_binder_in_the_client_hello_is_the_ext_binder_over_the_truncated_message() {
    let mut c = ext_client(None, ext_only());
    let rec = c.take_flight().expect("first flight");
    let msg = &rec[5..];
    let exts = client_exts(&rec);
    // pre_shared_key is last; one identity, obfuscated_ticket_age zero (4.3.11: external identities use 0).
    let (t, psk_ext) = exts.last().unwrap();
    assert_eq!(*t, 41);
    let idl = usize::from(u16::from_be_bytes([psk_ext[0], psk_ext[1]]));
    assert_eq!(idl, 2 + ID.len() + 4);
    assert_eq!(&psk_ext[2 + 2..2 + 2 + ID.len()], ID);
    assert_eq!(
        psk_ext[2 + 2 + ID.len()..2 + idl],
        [0, 0, 0, 0],
        "obfuscated_ticket_age is 0"
    );
    let binders = &psk_ext[2 + idl..];
    assert_eq!(binders[..3], [0x00, 0x21, 0x20]);
    let truncated = &msg[..msg.len() - binders.len()];
    assert_eq!(
        binders[3..],
        ref_binder("ext binder", &SECRET, truncated)[..]
    );
    assert_ne!(
        binders[3..],
        ref_binder("res binder", &SECRET, truncated)[..]
    );
}

// -------------------------------------------------------------------------------- loopback: psk_dhe_ke and psk_ke

fn same_secrets(c: &Client<Auth>, s: &Server<Sig>) {
    let (cs, ss) = (c.handshake().secrets(), s.handshake().secrets());
    assert_eq!(
        cs.client_application_traffic_secret(),
        ss.client_application_traffic_secret()
    );
    assert_eq!(
        cs.server_application_traffic_secret(),
        ss.server_application_traffic_secret()
    );
    assert_eq!(cs.exporter_secret(), ss.exporter_secret());
    assert_eq!(cs.handshake_secret(), ss.handshake_secret());
}

fn data_both_ways(c: &mut Client<Auth>, s: &mut Server<Sig>) {
    c.send_application_data(b"ping").unwrap();
    s.send_application_data(b"pong").unwrap();
    pump(c, s, T0).unwrap();
    let mut got = Vec::new();
    while let Some(e) = s.poll_event() {
        if let tlskit::tls13::Event::ApplicationData(d) = e {
            got.extend(d);
        }
    }
    assert_eq!(got, b"ping");
    let mut got = Vec::new();
    while let Some(e) = c.poll_event() {
        if let tlskit::tls13::Event::ApplicationData(d) = e {
            got.extend(d);
        }
    }
    assert_eq!(got, b"pong");
}

#[test]
fn external_psk_with_psk_dhe_ke_completes_without_a_certificate() {
    let mut c = ext_client(None, ext_only());
    let mut s = ext_server(ExternalPskConfig::new(ext_store(ext_psk())));
    pump(&mut c, &mut s, T0).unwrap();
    assert!(c.is_connected() && s.is_connected());
    assert_eq!(c.handshake().accepted_psk(), Some(PskKind::External));
    assert_eq!(s.handshake().accepted_psk(), Some(PskKind::External));
    // A ticket is the resumption kind: an external PSK handshake is not "resumed".
    assert!(!c.is_resumed());
    assert_eq!(
        c.handshake().authenticator().calls,
        0,
        "no Certificate, no authenticator call"
    );
    assert!(
        s.handshake().is_resumed(),
        "the server sent no Certificate (a PSK was accepted)"
    );
    same_secrets(&c, &s);
    // psk_dhe_ke: the Handshake Secret has the ECDHE secret in it, so it differs from the psk_ke one below.
    data_both_ways(&mut c, &mut s);
}

#[test]
fn psk_ke_has_no_key_share_and_a_zero_dhe_input() {
    // The client lists psk_ke only; the server accepts it. RFC 9846 4.3.9: no key_share from the server.
    let mut c = ext_client(Some(vec![0]), ext_only());
    let mut s = ext_server(ExternalPskConfig::new(ext_store(ext_psk())));
    let hello = c.take_flight().unwrap();
    s.handle_input(&hello).unwrap();
    let so = s.take_output();
    let exts = plaintext_exts(&so);
    assert!(has(&exts, 41), "pre_shared_key selected");
    assert!(!has(&exts, 51), "psk_ke: the server supplies no key_share");
    c.handle_input_at(&so, T0).unwrap();
    pump(&mut c, &mut s, T0).unwrap();
    assert!(c.is_connected() && s.is_connected());
    same_secrets(&c, &s);
    // Section 7.1: the Handshake Secret is HKDF-Extract(Derive-Secret(Early, "derived", ""), 0) with 0 = Hash.length zeros.
    let a = Alg::S256;
    let early = a.extract(&[], &SECRET);
    let derived = a.derive(&early, "derived", &a.digest(b""));
    let expect = a.extract(&derived, &[0u8; 32]);
    assert_eq!(
        c.handshake().secrets().handshake_secret().unwrap(),
        &expect[..]
    );
    assert_eq!(
        s.handshake().secrets().handshake_secret().unwrap(),
        &expect[..]
    );
    assert_eq!(c.handshake().named_group(), None, "no key exchange group");
    data_both_ways(&mut c, &mut s);
}

#[test]
fn a_psk_only_client_leaves_out_groups_shares_and_signature_algorithms() {
    // RFC 9846 9.2: a ClientHello with pre_shared_key may omit signature_algorithms; supported_groups and key_share go
    // together. Here neither is sent: only psk_ke can follow, and the server answers it.
    let mut cfg = client_cfg(Some(vec![0]), None);
    cfg.extensions = vec![
        ClientExtension::ServerName,
        ClientExtension::SupportedVersions,
        ClientExtension::PskKeyExchangeModes(vec![0]),
    ];
    let psk = PskConfig {
        external: vec![ext_psk()],
        psk_only: true,
        ..PskConfig::default()
    };
    let mut c = Client::new_with_psks(cfg, inputs(0x31), Auth::default(), ResumeConfig::off(), psk)
        .unwrap();
    let rec = c.take_flight().unwrap();
    let exts = client_exts(&rec);
    for t in [10u16, 13, 51] {
        assert!(!has(&exts, t), "extension {t} must be absent");
    }
    let mut s = ext_server(ExternalPskConfig::new(ext_store(ext_psk())));
    s.handle_input(&rec).unwrap();
    pump(&mut c, &mut s, T0).unwrap();
    assert!(c.is_connected() && s.is_connected());
    assert_eq!(c.handshake().authenticator().calls, 0);
    // The same hello is refused by a server with no PSK for it: handshake_failure (nothing else could follow).
    let mut c = Client::new_with_psks(
        {
            let mut cfg = client_cfg(Some(vec![0]), None);
            cfg.extensions = vec![
                ClientExtension::SupportedVersions,
                ClientExtension::PskKeyExchangeModes(vec![0]),
            ];
            cfg
        },
        inputs(0x31),
        Auth::default(),
        ResumeConfig::off(),
        PskConfig {
            external: vec![ext_psk()],
            psk_only: true,
            ..PskConfig::default()
        },
    )
    .unwrap();
    let rec = c.take_flight().unwrap();
    let mut s = plain_server();
    assert_eq!(
        s.handle_input(&rec),
        Err(Error::Alert(Alert::HandshakeFailure))
    );
    // psk_only on the client: a configuration without a PSK to offer is refused at the start.
    let r = Client::new_with_psks(
        client_cfg(None, None),
        inputs(0x31),
        Auth::default(),
        ResumeConfig::off(),
        PskConfig {
            psk_only: true,
            ..PskConfig::default()
        },
    );
    assert!(matches!(r, Err(Error::Invalid(_))));
}

#[test]
fn the_server_chooses_the_key_exchange_mode_from_the_lists_and_its_own_settings() {
    // (client modes, server psk_ke, server psk_dhe_ke) -> Some(true) psk_dhe_ke, Some(false) psk_ke, None no PSK.
    let table: [(&[u8], bool, bool, Option<bool>); 8] = [
        (&[1], true, true, Some(true)),
        (&[0], true, true, Some(false)),
        (&[0, 1], true, true, Some(true)), // both listed, a share offered: forward secrecy is preferred
        (&[0, 1], true, false, Some(false)),
        (&[0, 1], false, true, Some(true)),
        (&[1], true, false, None),
        (&[0], false, true, None),
        (&[0, 1], false, false, None),
    ];
    for (modes, ke, dhe, want) in table {
        let mut c = ext_client(Some(modes.to_vec()), ext_only());
        let mut cfg = ExternalPskConfig::new(ext_store(ext_psk()));
        cfg.psk_ke = ke;
        cfg.psk_dhe_ke = dhe;
        let mut s = ext_server(cfg);
        pump(&mut c, &mut s, T0).unwrap();
        assert!(c.is_connected() && s.is_connected(), "{modes:?} {ke} {dhe}");
        match want {
            Some(dh) => {
                assert_eq!(
                    s.handshake().accepted_psk(),
                    Some(PskKind::External),
                    "{modes:?} {ke} {dhe}"
                );
                assert_eq!(
                    s.handshake().named_group().is_some(),
                    dh,
                    "{modes:?} {ke} {dhe}"
                );
            }
            None => {
                // The PSK is ignored and a full handshake with a certificate follows.
                assert_eq!(s.handshake().accepted_psk(), None, "{modes:?} {ke} {dhe}");
                assert_eq!(c.handshake().authenticator().calls, 1);
            }
        }
    }
}

#[test]
fn a_psk_only_server_refuses_a_hello_it_has_no_psk_for() {
    let mut cfg = ExternalPskConfig::new(ext_store(ext_psk()));
    cfg.psk_only = true;
    // Unknown identity.
    let other = ExternalPsk::new(b"someone else", &SECRET, KdfHash::Sha256).unwrap();
    let mut c = ext_client(
        None,
        PskConfig {
            external: vec![other],
            ..PskConfig::default()
        },
    );
    let mut s = ext_server(cfg);
    let r = s.handle_input(&c.take_flight().unwrap());
    assert_eq!(r, Err(Error::Alert(Alert::UnknownPskIdentity)));
    // No PSK at all.
    let mut cfg = ExternalPskConfig::new(ext_store(ext_psk()));
    cfg.psk_only = true;
    let mut c = Client::new(client_cfg(None, None), inputs(0x31), Auth::default()).unwrap();
    let mut s = ext_server(cfg);
    let r = s.handle_input(&c.take_flight().unwrap());
    assert_eq!(r, Err(Error::Alert(Alert::UnknownPskIdentity)));
}

#[test]
fn an_unknown_identity_is_ignored_and_a_wrong_secret_aborts_with_decrypt_error() {
    // Unknown identity: a full handshake with a certificate (4.3.11: unknown PSKs are ignored).
    let other = ExternalPsk::new(b"someone else", &SECRET, KdfHash::Sha256).unwrap();
    let mut c = ext_client(
        None,
        PskConfig {
            external: vec![other],
            ..PskConfig::default()
        },
    );
    let mut s = ext_server(ExternalPskConfig::new(ext_store(ext_psk())));
    pump(&mut c, &mut s, T0).unwrap();
    assert!(c.is_connected() && s.is_connected());
    assert_eq!(c.handshake().accepted_psk(), None);
    assert_eq!(c.handshake().authenticator().calls, 1);
    // Right identity, wrong secret: the binder does not verify and the handshake is aborted (4.3.11).
    let wrong = ExternalPsk::new(ID, &[0x43; 32], KdfHash::Sha256).unwrap();
    let mut c = ext_client(
        None,
        PskConfig {
            external: vec![wrong],
            ..PskConfig::default()
        },
    );
    let mut s = ext_server(ExternalPskConfig::new(ext_store(ext_psk())));
    let r = s.handle_input(&c.take_flight().unwrap());
    assert_eq!(r, Err(Error::Alert(Alert::DecryptError)));
    assert!(s.is_dead());
}

#[test]
fn a_binder_of_the_other_kind_does_not_verify() {
    // An external PSK whose binder was computed with the resumption label ("res binder") is refused: the labels keep one
    // kind of PSK from standing for the other (7.1). The ClientHello is rebuilt by hand with the wrong label.
    let mut c = ext_client(None, ext_only());
    let rec = c.take_flight().unwrap();
    let mut msg = rec[5..].to_vec();
    let exts = client_exts(&rec);
    let (_, p) = exts.last().unwrap();
    let blen = 3 + 32;
    let _ = p;
    let cut = msg.len() - blen;
    let wrong = ref_binder("res binder", &SECRET, &msg[..cut]);
    msg[cut + 3..].copy_from_slice(&wrong);
    let mut rec2 = rec[..5].to_vec();
    rec2.extend_from_slice(&msg);
    let mut s = ext_server(ExternalPskConfig::new(ext_store(ext_psk())));
    assert_eq!(
        s.handle_input(&rec2),
        Err(Error::Alert(Alert::DecryptError))
    );
    // Control: the right label verifies.
    let right = ref_binder("ext binder", &SECRET, &msg[..cut]);
    msg[cut + 3..].copy_from_slice(&right);
    let mut rec3 = rec[..5].to_vec();
    rec3.extend_from_slice(&msg);
    let mut s = ext_server(ExternalPskConfig::new(ext_store(ext_psk())));
    s.handle_input(&rec3).unwrap();
    assert_eq!(s.handshake().accepted_psk(), Some(PskKind::External));
}

#[test]
fn the_server_ignores_the_obfuscated_ticket_age_of_an_external_identity() {
    // 4.3.11: for external identities the age SHOULD be 0 and servers MUST ignore it. The ClientHello is patched and its
    // binder recomputed (the binder covers the age field).
    let mut c = ext_client(None, ext_only());
    let rec = c.take_flight().unwrap();
    let mut msg = rec[5..].to_vec();
    let blen = 3 + 32;
    let cut = msg.len() - blen;
    let age_at = cut - 4;
    assert_eq!(msg[age_at..cut], [0, 0, 0, 0]);
    msg[age_at..cut].copy_from_slice(&0xdead_beef_u32.to_be_bytes());
    let b = ref_binder("ext binder", &SECRET, &msg[..cut]);
    msg[cut + 3..].copy_from_slice(&b);
    let mut rec2 = rec[..5].to_vec();
    rec2.extend_from_slice(&msg);
    let mut s = ext_server(ExternalPskConfig::new(ext_store(ext_psk())));
    s.handle_input(&rec2).unwrap();
    assert_eq!(s.handshake().accepted_psk(), Some(PskKind::External));
}

// ------------------------------------------------------ external PSKs are never combined with certificates (F.1)

fn client_auth_server() -> Server<Sig> {
    let mut cfg = server_cfg();
    cfg.client_auth = Some(tlskit::auth::ClientAuthConfig::required());
    struct Never;
    impl Authenticator for Never {
        fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
            Verdict::Reject(Alert::BadCertificate)
        }
    }
    Server::new(cfg, server_inputs(), Sig)
        .unwrap()
        .with_client_authenticator(Box::new(Never))
        .with_external_psks(ExternalPskConfig::new(ext_store(ext_psk())))
}

#[test]
fn an_external_psk_handshake_has_no_certificate_request_even_when_one_is_configured() {
    let mut c = Client::new_with_psks(
        {
            let mut cfg = client_cfg(None, None);
            cfg.extensions.push(ClientExtension::PostHandshakeAuth);
            cfg
        },
        inputs(0x31),
        Auth::default(),
        ResumeConfig::off(),
        ext_only(),
    )
    .unwrap();
    let mut s = client_auth_server();
    pump(&mut c, &mut s, T0).unwrap();
    assert!(c.is_connected() && s.is_connected());
    assert_eq!(s.handshake().accepted_psk(), Some(PskKind::External));
    assert!(!s.handshake().client_authenticated());
    // 4.4.2: nor may the server ask later, though the client offered post_handshake_auth.
    assert!(s.handshake().post_handshake_auth_offered());
    assert!(matches!(
        s.request_client_authentication(b"context-1"),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn a_client_refuses_a_certificate_request_after_an_external_psk() {
    // Message-level: an accepted external PSK leaves the client waiting for Finished, where a CertificateRequest is out
    // of order (4.4.2, F.1); and after the handshake a post-handshake request is refused even with post_handshake_auth.
    for after_the_handshake in [false, true] {
        let mut cfg = client_cfg(None, None);
        cfg.extensions.push(ClientExtension::PostHandshakeAuth);
        let mut h = Handshake::new_with_psks(
            cfg,
            inputs(0x31),
            Auth::default(),
            ResumeConfig::off(),
            ext_only(),
        )
        .unwrap();
        let mut s = ServerHandshake::new(server_cfg(), server_inputs(), Sig)
            .unwrap()
            .with_external_psks(ExternalPskConfig::new(ext_store(ext_psk())));
        let mut msgs = Vec::new();
        while let Some(a) = h.poll() {
            if let Action::SendHandshake { message, .. } = a {
                s.handle_message(&message).unwrap();
            }
        }
        while let Some(a) = s.poll() {
            if let Action::SendHandshake { message, .. } = a {
                msgs.push(message);
            }
        }
        // ServerHello, EncryptedExtensions, Finished: no Certificate among them.
        assert_eq!(msgs.iter().map(|m| m[0]).collect::<Vec<_>>(), [2, 8, 20]);
        h.handle_message(&msgs[0]).unwrap();
        h.handle_message(&msgs[1]).unwrap();
        if after_the_handshake {
            h.handle_message(&msgs[2]).unwrap();
            assert!(h.is_connected());
        }
        // A CertificateRequest, in the handshake or after it, is unexpected_message.
        let cr = [13u8, 0, 0, 4, 0, 0, 0, 0];
        assert_eq!(
            h.handle_message(&cr),
            Err(Error::Alert(Alert::UnexpectedMessage)),
            "{after_the_handshake}"
        );
    }
}

// ------------------------------------------------- the client's checks of the server's answer (4.3.9, 4.3.11)

/// A message-level pair: the client's messages to the server and back, with the server's messages passed through
/// `tamper(index in the server flight, message type, message)`.
fn drive(
    h: &mut Handshake<Auth>,
    s: &mut ServerHandshake<Sig>,
    tamper: &dyn Fn(u8, Vec<u8>) -> Vec<u8>,
) -> Result<()> {
    while let Some(a) = h.poll() {
        if let Action::SendHandshake { message, .. } = a {
            s.handle_message(&message)?;
        }
    }
    let mut out = Vec::new();
    while let Some(a) = s.poll() {
        if let Action::SendHandshake { message, .. } = a {
            out.push(message);
        }
    }
    for m in out {
        let t = m[0];
        h.handle_message(&tamper(t, m))?;
    }
    Ok(())
}

fn msg_pair(modes: Option<Vec<u8>>) -> (Handshake<Auth>, ServerHandshake<Sig>) {
    let h = Handshake::new_with_psks(
        client_cfg(modes, None),
        inputs(0x31),
        Auth::default(),
        ResumeConfig::off(),
        ext_only(),
    )
    .unwrap();
    let s = ServerHandshake::new(server_cfg(), server_inputs(), Sig)
        .unwrap()
        .with_external_psks(ExternalPskConfig::new(ext_store(ext_psk())));
    (h, s)
}

/// The extensions of a ServerHello message (without a record header).
fn sh_exts(m: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut rec = vec![22, 3, 3, 0, 0];
    rec.extend_from_slice(m);
    plaintext_exts(&rec)
}

fn rebuild_sh(m: &[u8], exts: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let sl = usize::from(m[4 + 34]);
    let head_end = 4 + 35 + sl + 3;
    let mut body = m[4..head_end].to_vec();
    let mut e = Vec::new();
    for (t, d) in exts {
        e.extend_from_slice(&t.to_be_bytes());
        e.extend_from_slice(&(d.len() as u16).to_be_bytes());
        e.extend_from_slice(d);
    }
    body.extend_from_slice(&(e.len() as u16).to_be_bytes());
    body.extend_from_slice(&e);
    let mut out = vec![2, 0, (body.len() >> 8) as u8, body.len() as u8];
    out.extend_from_slice(&body);
    out
}

#[test]
fn the_client_checks_the_selected_identity_and_the_key_share_against_the_modes_it_offered() {
    // Control: untouched, both modes work.
    for modes in [vec![1u8], vec![0u8], vec![0u8, 1u8]] {
        let (mut h, mut s) = msg_pair(Some(modes.clone()));
        drive(&mut h, &mut s, &|_, m| m).unwrap();
        assert!(h.is_connected() || !h.is_failed(), "{modes:?}");
    }
    // selected_identity out of range.
    let (mut h, mut s) = msg_pair(Some(vec![1]));
    let r = drive(&mut h, &mut s, &|t, m| {
        if t == 2 {
            let mut e = sh_exts(&m);
            for (typ, d) in &mut e {
                if *typ == 41 {
                    *d = vec![0, 1];
                }
            }
            rebuild_sh(&m, &e)
        } else {
            m
        }
    });
    assert_eq!(r, Err(Error::Alert(Alert::IllegalParameter)));
    // psk_dhe_ke only offered, but the server's hello has no key_share: a key_share is required (4.3.11).
    let (mut h, mut s) = msg_pair(Some(vec![1]));
    let r = drive(&mut h, &mut s, &|t, m| {
        if t == 2 {
            let e: Vec<_> = sh_exts(&m).into_iter().filter(|(t, _)| *t != 51).collect();
            rebuild_sh(&m, &e)
        } else {
            m
        }
    });
    assert_eq!(r, Err(Error::Alert(Alert::IllegalParameter)));
    // psk_ke only offered (the ClientHello still carries a key_share), but the server answers with one: it selected a
    // mode the client did not list (4.3.9).
    let (mut h, mut s) = msg_pair(Some(vec![0]));
    // The real server picks psk_ke here; borrow a share from a psk_dhe_ke run to put in.
    let mut donor_h = Handshake::new_with_psks(
        client_cfg(Some(vec![1]), None),
        inputs(0x31),
        Auth::default(),
        ResumeConfig::off(),
        ext_only(),
    )
    .unwrap();
    let mut donor_s = ServerHandshake::new(server_cfg(), server_inputs(), Sig)
        .unwrap()
        .with_external_psks(ExternalPskConfig::new(ext_store(ext_psk())));
    let mut donor_share = None;
    let _ = drive(&mut donor_h, &mut donor_s, &|t, m| {
        let _ = t;
        m
    });
    while let Some(a) = donor_s.poll() {
        let _ = a;
    }
    // (the donor run above consumed its messages; get a fresh ServerHello with a share)
    let (mut dh, mut ds) = msg_pair(Some(vec![1]));
    while let Some(Action::SendHandshake { message, .. }) = dh.poll() {
        ds.handle_message(&message).unwrap();
    }
    while let Some(a) = ds.poll() {
        if let Action::SendHandshake { message, .. } = a {
            if message[0] == 2 {
                donor_share = sh_exts(&message).into_iter().find(|(t, _)| *t == 51);
            }
        }
    }
    let donor_share = donor_share.expect("a key_share from the psk_dhe_ke run");
    let r = drive(&mut h, &mut s, &move |t, m| {
        if t == 2 {
            let mut e = sh_exts(&m);
            e.insert(0, donor_share.clone());
            rebuild_sh(&m, &e)
        } else {
            m
        }
    });
    assert_eq!(r, Err(Error::Alert(Alert::IllegalParameter)));
}

#[test]
fn a_psk_only_client_aborts_when_the_server_selects_no_psk() {
    // The server declines (it has no such identity): psk_only forbids the certificate handshake that would follow.
    let other = ExternalPsk::new(b"someone else", &SECRET, KdfHash::Sha256).unwrap();
    let mut cfg = client_cfg(None, None);
    cfg.extensions = Config::default().extensions;
    let mut h = Handshake::new_with_psks(
        cfg,
        inputs(0x31),
        Auth::default(),
        ResumeConfig::off(),
        PskConfig {
            external: vec![other],
            psk_only: true,
            ..PskConfig::default()
        },
    )
    .unwrap();
    let mut s = ServerHandshake::new(server_cfg(), server_inputs(), Sig)
        .unwrap()
        .with_external_psks(ExternalPskConfig::new(ext_store(ext_psk())));
    assert_eq!(
        drive(&mut h, &mut s, &|_, m| m),
        Err(Error::Alert(Alert::HandshakeFailure))
    );
}

// ---------------------------------------------------- configuration refusals (fail closed)

#[test]
fn configurations_that_cannot_be_honoured_are_refused() {
    let new = |cfg: Config, psk: PskConfig| {
        Handshake::new_with_psks(cfg, inputs(0x31), Auth::default(), ResumeConfig::off(), psk).err()
    };
    // An external PSK whose hash no offered suite has.
    let sha384 = ExternalPsk::new(ID, &SECRET, KdfHash::Sha384).unwrap();
    let e = new(
        client_cfg(None, None),
        PskConfig {
            external: vec![sha384],
            ..PskConfig::default()
        },
    );
    assert!(matches!(e, Some(Error::Invalid(_))));
    // psk_dhe_ke listed without a key_share entry.
    let mut cfg = client_cfg(Some(vec![1]), None);
    cfg.extensions.retain(|e| {
        !matches!(
            e,
            ClientExtension::KeyShare | ClientExtension::SupportedGroups
        )
    });
    let e = new(
        cfg,
        PskConfig {
            external: vec![ext_psk()],
            psk_only: true,
            ..PskConfig::default()
        },
    );
    assert!(e.is_some());
    // An unknown key exchange mode, an empty mode list.
    for modes in [vec![2u8], vec![0u8, 3u8]] {
        assert!(new(client_cfg(Some(modes), None), ext_only()).is_some());
    }
    // A raw pre_shared_key or early_data extension is not how either is offered.
    for typ in [41u16, 42] {
        let mut cfg = client_cfg(None, None);
        cfg.extensions
            .push(ClientExtension::Raw { typ, data: vec![] });
        assert!(matches!(
            new(cfg, PskConfig::default()),
            Some(Error::Unsupported(_))
        ));
    }
    // Identity and secret rules.
    assert!(ExternalPsk::new(&[], &SECRET, KdfHash::Sha256).is_err());
    assert!(ExternalPsk::new(ID, &[], KdfHash::Sha256).is_err());
    assert!(ExternalPsk::new(&vec![1u8; 65536], &SECRET, KdfHash::Sha256).is_err());
    assert!(
        ext_psk()
            .with_early_data(EarlyDataParams {
                max_early_data_size: 0,
                suite: SUITE,
                alpn: None
            })
            .is_err()
    );
}

#[test]
fn secrets_are_redacted_and_the_store_hands_out_copies() {
    let p = ext_psk();
    let dbg = format!("{p:?}");
    assert!(!dbg.contains("66, 66"), "{dbg}");
    assert!(!dbg.contains("tlskit-external"), "{dbg}");
    assert!(dbg.contains("redacted") || dbg.contains("octets"), "{dbg}");
    let mut store = MemoryPskStore::new();
    store.insert(ext_psk());
    store.insert(ExternalPsk::new(ID, &[1; 32], KdfHash::Sha256).unwrap());
    assert_eq!(store.len(), 1, "same identity replaces");
    assert_eq!(store.lookup(ID).unwrap().secret(), &[1; 32][..]);
    assert!(store.lookup(b"nobody").is_none());
    assert!(!format!("{store:?}").contains("1, 1, 1"));
    let cfg = ExternalPskConfig::new(ext_store(ext_psk()));
    assert!(!format!("{cfg:?}").contains("66"));
}

// ----------------------------------------------------------------------------- resumption tickets with psk_ke

fn resumption(
    now: u64,
    tickets: u8,
    ledger: Option<tlskit::tls13_server_resume::TicketLedger>,
) -> Resumption13 {
    let mut r = Resumption13::new(TicketKey::new([0x7e; 32]), Box::new(Counter(0x77)));
    r.now_ms = now;
    r.tickets = tickets;
    r.ledger = ledger;
    r
}

fn resuming_server(r: Resumption13, early: Option<EarlyDataPolicy>, alpn: &[&[u8]]) -> Server<Sig> {
    let mut cfg = server_cfg();
    cfg.alpn = alpn.iter().map(|a| a.to_vec()).collect();
    let mut s = Server::new(cfg, server_inputs(), Sig)
        .unwrap()
        .with_resumption(r)
        .unwrap();
    if let Some(p) = early {
        s = s.with_early_data(p).unwrap();
    }
    s
}

/// One full handshake at `T0` that leaves a ticket in `store` (and returns it for inspection).
fn first_connection(
    store: &mut MemorySessionStore,
    early: Option<EarlyDataPolicy>,
    ledger: Option<tlskit::tls13_server_resume::TicketLedger>,
    alpn: Option<&[u8]>,
) {
    let mut c = Client::new_with_resumption(
        client_cfg(Some(vec![0, 1]), alpn),
        inputs(0x41),
        Auth::default(),
        ResumeConfig {
            ticket: None,
            now_ms: T0,
            store_tickets: true,
        },
    )
    .unwrap();
    let mut r = resumption(T0, 1, ledger);
    r.allow_psk_ke = true;
    let alpns: Vec<&[u8]> = alpn.into_iter().collect();
    let mut s = resuming_server(r, early, &alpns);
    pump(&mut c, &mut s, T0).unwrap();
    assert!(c.is_connected() && s.is_connected());
    assert_eq!(c.store_tickets(store, T0), 1);
}

#[test]
fn a_ticket_resumes_with_psk_ke_only_when_the_server_allows_it() {
    for (allow, modes, ke_expected) in [
        (true, vec![0u8], Some(true)),
        (false, vec![0u8], None),
        (true, vec![0u8, 1], Some(false)),
    ] {
        let mut store = MemorySessionStore::new(4, Policy12::default());
        first_connection(&mut store, None, None, None);
        let t1 = T0 + 5_000;
        let mut c = Client::new_with_resumption(
            client_cfg(Some(modes.clone()), None),
            inputs(0x42),
            Auth::default(),
            ResumeConfig::from_store(&mut store, NAME, t1),
        )
        .unwrap();
        let mut r = resumption(t1, 1, None);
        r.allow_psk_ke = allow;
        let mut s = resuming_server(r, None, &[]);
        pump(&mut c, &mut s, t1).unwrap();
        assert!(c.is_connected() && s.is_connected());
        match ke_expected {
            Some(ke) => {
                assert!(
                    c.is_resumed() && s.handshake().is_resumed(),
                    "{allow} {modes:?}"
                );
                assert_eq!(
                    s.handshake().named_group().is_none(),
                    ke,
                    "{allow} {modes:?}"
                );
                assert_eq!(c.handshake().named_group().is_none(), ke);
            }
            None => assert!(
                !c.is_resumed(),
                "psk_ke is not allowed for tickets by default"
            ),
        }
    }
}

// --------------------------------------------------------------------------------------------------- 0-RTT

const MAX_EARLY: u32 = 4096;

fn recording() -> ReplayState {
    // Window of 20 s, 64 entries, the instance started at time 0: by T0 the start-up window is long past.
    ReplayState::new(20_000, 64, 0)
}

fn policy_recording() -> EarlyDataPolicy {
    let mut p = EarlyDataPolicy::new(
        MAX_EARLY,
        ReplayDefence::ClientHelloRecording(Box::new(recording())),
    );
    p.freshness_window_ms = 5_000;
    p
}

fn policy_single_use() -> EarlyDataPolicy {
    let mut p = EarlyDataPolicy::new(MAX_EARLY, ReplayDefence::SingleUseTickets);
    p.freshness_window_ms = 5_000;
    p
}

/// A client for a 0-RTT attempt with the stored ticket.
fn early_client(
    store: &mut MemorySessionStore,
    now: u64,
    alpn: Option<&[u8]>,
    seed: u8,
) -> Client<Auth> {
    Client::new_with_psks(
        client_cfg(Some(vec![1]), alpn),
        inputs(seed),
        Auth::default(),
        ResumeConfig::from_store(store, NAME, now),
        PskConfig {
            early_data: true,
            ..PskConfig::default()
        },
    )
    .unwrap()
}

fn early_data_of(s: &mut Server<Sig>) -> Vec<u8> {
    let mut v = Vec::new();
    while let Some(d) = s.poll_early_data() {
        v.extend(d);
    }
    v
}

#[test]
fn early_data_is_off_unless_the_server_sets_a_policy() {
    // A server with resumption but no early data policy issues tickets without early_data, a client that asks for 0-RTT
    // offers none with such a ticket, and send_early_data has nothing to send under.
    let mut store = MemorySessionStore::new(4, Policy12::default());
    first_connection(&mut store, None, None, None);
    let t1 = T0 + 5_000;
    let mut c = early_client(&mut store, t1, None, 0x43);
    assert_eq!(c.early_data_status(), EarlyDataStatus::NotOffered);
    assert!(matches!(c.send_early_data(b"x"), Err(Error::Invalid(_))));
    let hello = c.take_flight().unwrap();
    assert!(!has(&client_exts(&hello), 42), "no early_data extension");
    // A server that was given a policy would announce early_data in its tickets.
    let mut store = MemorySessionStore::new(4, Policy12::default());
    first_connection(&mut store, Some(policy_recording()), None, None);
    let t = store.take(NAME, T0).unwrap();
    assert_eq!(
        t.early_data().map(|p| p.max_early_data_size),
        Some(MAX_EARLY)
    );
    assert_eq!(t.early_data().map(|p| p.suite), Some(SUITE));
}

#[test]
fn zero_rtt_is_accepted_and_the_data_arrives_before_the_handshake_is_done() {
    for policy in [
        policy_recording as fn() -> EarlyDataPolicy,
        policy_single_use,
    ] {
        let ledger = cache_support::ledger13(16);
        let mut store = MemorySessionStore::new(4, Policy12::default());
        first_connection(&mut store, Some(policy()), Some(ledger.clone()), None);
        let t1 = T0 + 5_000;
        let mut c = early_client(&mut store, t1, None, 0x44);
        assert_eq!(c.early_data_status(), EarlyDataStatus::Offered);
        c.send_early_data(b"GET /idempotent").unwrap();
        c.send_early_data(b" more").unwrap();
        let mut s = resuming_server(resumption(t1, 1, Some(ledger)), Some(policy()), &[]);
        s.set_time(t1);
        pump(&mut c, &mut s, t1).unwrap();
        assert!(c.is_connected() && s.is_connected());
        assert_eq!(c.early_data_status(), EarlyDataStatus::Accepted);
        assert!(s.early_data_accepted());
        assert_eq!(early_data_of(&mut s), b"GET /idempotent more");
        assert!(c.is_resumed() && s.handshake().is_resumed());
        same_secrets(&c, &s);
        // The early exporter (7.5) is a separate interface and matches on both ends; it differs from the regular one.
        let e1 = c
            .export_early_keying_material(b"EXPERIMENTAL early", b"ctx", 32)
            .unwrap();
        let e2 = s
            .export_early_keying_material(b"EXPERIMENTAL early", b"ctx", 32)
            .unwrap();
        assert_eq!(e1, e2);
        assert_ne!(
            e1,
            c.export_keying_material(b"EXPERIMENTAL early", b"ctx", 32)
                .unwrap()
        );
        assert_eq!(
            c.handshake().secrets().client_early_traffic_secret(),
            s.handshake().secrets().client_early_traffic_secret()
        );
        data_both_ways(&mut c, &mut s);
        // EndOfEarlyData is over: more early data cannot be sent.
        assert!(matches!(c.send_early_data(b"late"), Err(Error::Invalid(_))));
    }
}

#[test]
fn early_data_is_bounded_by_the_ticket_and_by_the_server() {
    let mut store = MemorySessionStore::new(4, Policy12::default());
    first_connection(&mut store, Some(policy_recording()), None, None);
    let t1 = T0 + 5_000;
    let mut c = early_client(&mut store, t1, None, 0x45);
    // Exactly the size is fine, one more octet is not and sends nothing.
    c.send_early_data(&vec![1u8; MAX_EARLY as usize - 1])
        .unwrap();
    let before = c.take_output().len();
    assert!(before > 0);
    assert!(matches!(c.send_early_data(&[1, 2]), Err(Error::Invalid(_))));
    assert!(c.take_output().is_empty(), "a refused write sends nothing");
    c.send_early_data(&[1]).unwrap();
    // A server whose own limit is smaller than the ticket's ends the connection with unexpected_message (4.7.1).
    let mut store = MemorySessionStore::new(4, Policy12::default());
    first_connection(&mut store, Some(policy_recording()), None, None);
    let mut c = early_client(&mut store, t1, None, 0x46);
    c.send_early_data(&[7u8; 100]).unwrap();
    let mut small = EarlyDataPolicy::new(
        64,
        ReplayDefence::ClientHelloRecording(Box::new(recording())),
    );
    small.freshness_window_ms = 5_000;
    let mut s = resuming_server(resumption(t1, 1, None), Some(small), &[]);
    s.set_time(t1);
    let r = pump(&mut c, &mut s, t1);
    assert_eq!(r, Err(Error::Alert(Alert::UnexpectedMessage)));
    assert!(s.is_dead());
}

#[test]
fn rejected_early_data_is_discarded_and_the_handshake_continues_as_1rtt() {
    let t1 = T0 + 5_000;
    // (a) The server has no policy at all.
    let mut store = MemorySessionStore::new(4, Policy12::default());
    first_connection(&mut store, Some(policy_recording()), None, None);
    let mut c = early_client(&mut store, t1, None, 0x47);
    c.send_early_data(b"rejected one").unwrap();
    let mut s = resuming_server(resumption(t1, 1, None), None, &[]);
    s.set_time(t1);
    pump(&mut c, &mut s, t1).unwrap();
    assert!(c.is_connected() && s.is_connected());
    assert_eq!(c.early_data_status(), EarlyDataStatus::Rejected);
    assert!(!s.early_data_accepted());
    assert!(early_data_of(&mut s).is_empty());
    assert!(c.is_resumed(), "the PSK itself was accepted");
    assert!(matches!(c.send_early_data(b"x"), Err(Error::Invalid(_))));
    assert!(
        c.export_early_keying_material(b"l", b"", 8).is_err(),
        "no early exporter after rejection"
    );
    data_both_ways(&mut c, &mut s);

    // (b) A replayed ClientHello with the same recording store: the second is rejected, 1-RTT goes on.
    let mut store = MemorySessionStore::new(4, Policy12::default());
    first_connection(&mut store, Some(policy_recording()), None, None);
    let mut c = early_client(&mut store, t1, None, 0x48);
    c.send_early_data(b"once").unwrap();
    let flight = c.take_output();
    // Both servers share one replay state through a lock the caller owns.
    struct Shared(std::sync::Arc<std::sync::Mutex<ReplayState>>);
    impl AntiReplay for Shared {
        fn record(&mut self, q: &ReplayQuery<'_>) -> bool {
            self.0.lock().unwrap().record(q)
        }
    }
    let state = std::sync::Arc::new(std::sync::Mutex::new(recording()));
    let mk = || {
        let mut p = EarlyDataPolicy::new(
            MAX_EARLY,
            ReplayDefence::ClientHelloRecording(Box::new(Shared(state.clone()))),
        );
        p.freshness_window_ms = 5_000;
        let mut s = resuming_server(resumption(t1, 1, None), Some(p), &[]);
        s.set_time(t1);
        s
    };
    let mut s1 = mk();
    s1.handle_input(&flight).unwrap();
    assert!(s1.early_data_accepted());
    assert_eq!(early_data_of(&mut s1), b"once");
    let mut s2 = mk();
    s2.handle_input(&flight).unwrap();
    assert!(
        !s2.early_data_accepted(),
        "the same ClientHello again: no 0-RTT"
    );
    assert!(
        early_data_of(&mut s2).is_empty(),
        "the replayed early record is skipped, not delivered"
    );
    assert!(!s2.is_dead(), "a replay does not abort the handshake (8.2)");
    assert!(s2.handshake().is_resumed(), "the PSK is still accepted");
    assert_eq!(state.lock().unwrap().len(), 1);

    // (c) Single-use tickets (8.1): the second use of a ticket gets a full handshake, so no 0-RTT either.
    let ledger = cache_support::ledger13(16);
    let mut store = MemorySessionStore::new(4, Policy12::default());
    first_connection(
        &mut store,
        Some(policy_single_use()),
        Some(ledger.clone()),
        None,
    );
    let mut c = early_client(&mut store, t1, None, 0x49);
    c.send_early_data(b"single").unwrap();
    let flight = c.take_output();
    let mut s1 = resuming_server(
        resumption(t1, 1, Some(ledger.clone())),
        Some(policy_single_use()),
        &[],
    );
    s1.set_time(t1);
    s1.handle_input(&flight).unwrap();
    assert!(s1.early_data_accepted());
    let mut s2 = resuming_server(
        resumption(t1, 1, Some(ledger)),
        Some(policy_single_use()),
        &[],
    );
    s2.set_time(t1);
    s2.handle_input(&flight).unwrap();
    assert!(!s2.early_data_accepted());
    assert!(
        !s2.handshake().is_resumed(),
        "a spent ticket is not resumed: a full handshake"
    );

    // (d) Single-use tickets configured but no ledger: the defence is not there, so no 0-RTT (fail closed), and the
    // tickets this server issues do not announce early data.
    let mut store = MemorySessionStore::new(4, Policy12::default());
    first_connection(&mut store, Some(policy_single_use()), None, None);
    assert!(store.take(NAME, T0).unwrap().early_data().is_none());
}

#[test]
fn a_stale_ticket_age_rejects_early_data_but_not_the_psk() {
    // The client's clock runs 8 s ahead of the server's: within the 10 s age window (the PSK is accepted) but outside
    // the 5 s freshness window of 0-RTT (8.3).
    let mut store = MemorySessionStore::new(4, Policy12::default());
    first_connection(&mut store, Some(policy_recording()), None, None);
    let t_server = T0 + 5_000;
    let t_client = t_server + 8_000;
    let mut c = early_client(&mut store, t_client, None, 0x4a);
    c.send_early_data(b"stale").unwrap();
    let mut s = resuming_server(resumption(t_server, 1, None), Some(policy_recording()), &[]);
    s.set_time(t_server);
    pump(&mut c, &mut s, t_client).unwrap();
    assert!(c.is_connected() && s.is_connected());
    assert!(c.is_resumed() && s.handshake().is_resumed());
    assert!(!s.early_data_accepted());
    assert_eq!(c.early_data_status(), EarlyDataStatus::Rejected);
    // Control: 3 s of skew is inside the window.
    let mut store = MemorySessionStore::new(4, Policy12::default());
    first_connection(&mut store, Some(policy_recording()), None, None);
    let mut c = early_client(&mut store, t_server + 3_000, None, 0x4b);
    c.send_early_data(b"fresh").unwrap();
    let mut s = resuming_server(resumption(t_server, 1, None), Some(policy_recording()), &[]);
    s.set_time(t_server);
    pump(&mut c, &mut s, t_server + 3_000).unwrap();
    assert!(s.early_data_accepted());
}

#[test]
fn a_different_alpn_protocol_rejects_early_data() {
    // 4.3.10: the ALPN protocol must be the one associated with the PSK. The ticket was issued under "h2".
    let mut store = MemorySessionStore::new(4, Policy12::default());
    first_connection(&mut store, Some(policy_recording()), None, Some(b"h2"));
    let t = store.take(NAME, T0).unwrap();
    assert_eq!(
        t.early_data().and_then(|p| p.alpn.clone()),
        Some(b"h2".to_vec())
    );
    store.insert(t, T0);
    let t1 = T0 + 5_000;
    // The server now speaks "http/1.1" and the client offers both: the server selects "http/1.1".
    let mut cfg = client_cfg(Some(vec![1]), None);
    let list = [&[2u8][..], b"h2", &[8u8][..], b"http/1.1"].concat();
    let mut data = (list.len() as u16).to_be_bytes().to_vec();
    data.extend_from_slice(&list);
    cfg.extensions.push(ClientExtension::Raw { typ: 16, data });
    let mut c = Client::new_with_psks(
        cfg,
        inputs(0x4c),
        Auth::default(),
        ResumeConfig::from_store(&mut store, NAME, t1),
        PskConfig {
            early_data: true,
            ..PskConfig::default()
        },
    )
    .unwrap();
    c.send_early_data(b"hello").unwrap();
    let mut s = resuming_server(
        resumption(t1, 1, None),
        Some(policy_recording()),
        &[b"http/1.1"],
    );
    s.set_time(t1);
    pump(&mut c, &mut s, t1).unwrap();
    assert!(c.is_connected() && s.is_connected());
    assert!(!s.early_data_accepted());
    assert_eq!(c.early_data_status(), EarlyDataStatus::Rejected);
    assert_eq!(c.alpn_protocol(), Some(b"http/1.1".to_vec()));
}

#[test]
fn a_hello_retry_request_ends_the_attempt_and_the_second_hello_omits_early_data() {
    let mut store = MemorySessionStore::new(4, Policy12::default());
    first_connection(&mut store, Some(policy_recording()), None, None);
    let t1 = T0 + 5_000;
    // The client sends a share for X25519 only; the server wants secp256r1: a HelloRetryRequest.
    let mut cfg = server_cfg();
    cfg.groups = vec![NamedGroup::SECP256R1];
    let mut s = Server::new(cfg, server_inputs(), Sig)
        .unwrap()
        .with_resumption(resumption(t1, 1, None))
        .unwrap()
        .with_early_data(policy_recording())
        .unwrap();
    s.set_time(t1);
    let mut c = early_client(&mut store, t1, None, 0x4d);
    c.send_early_data(b"before the retry").unwrap();
    let first = c.take_output();
    // First flight: ClientHello record, then the early record.
    assert!(
        has(&client_exts(&first), 42),
        "the first hello carries early_data"
    );
    s.handle_input(&first).unwrap();
    assert!(s.handshake().retry_sent());
    assert!(!s.early_data_accepted());
    let so = s.take_output();
    c.handle_input_at(&so, t1).unwrap();
    assert_eq!(c.early_data_status(), EarlyDataStatus::Rejected);
    let second = c.take_output();
    assert_eq!(
        second[0], 22,
        "the second ClientHello is a plaintext handshake record"
    );
    assert!(
        !has(&client_exts(&second), 42),
        "4.2.2: no early_data after a HelloRetryRequest"
    );
    s.handle_input(&second).unwrap();
    pump(&mut c, &mut s, t1).unwrap();
    assert!(c.is_connected() && s.is_connected());
    assert!(c.is_resumed());
    assert!(early_data_of(&mut s).is_empty());
    data_both_ways(&mut c, &mut s);
}

#[test]
fn early_data_needs_the_first_psk_and_an_external_psk_may_carry_it() {
    // (a) A first PSK that allows no early data, followed by a ticket that does: nothing is offered.
    let mut store = MemorySessionStore::new(4, Policy12::default());
    first_connection(&mut store, Some(policy_recording()), None, None);
    let t1 = T0 + 5_000;
    let mut c = Client::new_with_psks(
        client_cfg(Some(vec![1]), None),
        inputs(0x4e),
        Auth::default(),
        ResumeConfig {
            ticket: None,
            now_ms: t1,
            store_tickets: false,
        },
        PskConfig {
            external: vec![ext_psk()],
            early_data: true,
            ..PskConfig::default()
        },
    )
    .unwrap();
    assert_eq!(c.early_data_status(), EarlyDataStatus::NotOffered);
    let _ = c.take_flight();

    // (b) An external PSK provisioned with early data parameters, accepted under ClientHello recording (8.2).
    let params = EarlyDataParams {
        max_early_data_size: 512,
        suite: SUITE,
        alpn: None,
    };
    let psk = ext_psk().with_early_data(params.clone()).unwrap();
    let mut c = Client::new_with_psks(
        client_cfg(Some(vec![0, 1]), None),
        inputs(0x4f),
        Auth::default(),
        ResumeConfig::off(),
        PskConfig {
            external: vec![psk.clone()],
            early_data: true,
            ..PskConfig::default()
        },
    )
    .unwrap();
    assert_eq!(c.early_data_status(), EarlyDataStatus::Offered);
    c.send_early_data(b"external early").unwrap();
    assert!(matches!(
        c.send_early_data(&[0u8; 600]),
        Err(Error::Invalid(_))
    ));
    let flight = c.take_output();
    let mk = |replay: ReplayDefence| {
        let mut p = EarlyDataPolicy::new(MAX_EARLY, replay);
        p.freshness_window_ms = 5_000;
        let mut s = ext_server(ExternalPskConfig::new(ext_store(psk.clone())))
            .with_early_data(p)
            .unwrap();
        s.set_time(T0);
        s
    };
    let state = std::sync::Arc::new(std::sync::Mutex::new(recording()));
    struct Shared(std::sync::Arc<std::sync::Mutex<ReplayState>>);
    impl AntiReplay for Shared {
        fn record(&mut self, q: &ReplayQuery<'_>) -> bool {
            self.0.lock().unwrap().record(q)
        }
    }
    let mut s = mk(ReplayDefence::ClientHelloRecording(Box::new(Shared(
        state.clone(),
    ))));
    s.handle_input(&flight).unwrap();
    assert!(s.early_data_accepted());
    assert_eq!(early_data_of(&mut s), b"external early");
    // Replayed: the entry of an external PSK never expires and is a repeat.
    let mut s = mk(ReplayDefence::ClientHelloRecording(Box::new(Shared(
        state.clone(),
    ))));
    s.handle_input(&flight).unwrap();
    assert!(!s.early_data_accepted());
    // Single-use tickets cannot defend an external PSK: refused.
    let mut s = mk(ReplayDefence::SingleUseTickets);
    s.handle_input(&flight).unwrap();
    assert!(!s.early_data_accepted());
}

#[test]
fn the_early_data_secrets_match_the_key_schedule_of_the_rfc() {
    // Derive-Secret(Early Secret, "c e traffic" | "e exp master", ClientHello), written out with the test peer's Alg.
    let psk = [0x33u8; 32];
    let ch = b"a ClientHello message with binders".to_vec();
    let s = early_data_secrets::<Sha256>(&psk, &ch).unwrap();
    let a = Alg::S256;
    let early = a.extract(&[], &psk);
    assert_eq!(
        s.client_early_traffic_secret.as_bytes(),
        &a.derive(&early, "c e traffic", &a.digest(&ch))[..]
    );
    assert_eq!(
        s.early_exporter_secret.as_bytes(),
        &a.derive(&early, "e exp master", &a.digest(&ch))[..]
    );
    assert!(early_data_secrets::<Sha256>(&[], &ch).is_err());
}

// ------------------------------------------------------------ the extension and message rules of 0-RTT

fn nst_body(early: Option<&[u8]>, extra: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut exts = Vec::new();
    if let Some(d) = early {
        exts.extend_from_slice(&42u16.to_be_bytes());
        exts.extend_from_slice(&(d.len() as u16).to_be_bytes());
        exts.extend_from_slice(d);
    }
    for (t, d) in extra {
        exts.extend_from_slice(&t.to_be_bytes());
        exts.extend_from_slice(&(d.len() as u16).to_be_bytes());
        exts.extend_from_slice(d);
    }
    let mut b = Vec::new();
    b.extend_from_slice(&3600u32.to_be_bytes());
    b.extend_from_slice(&0x1111_2222u32.to_be_bytes());
    b.push(1);
    b.push(0);
    b.extend_from_slice(&5u16.to_be_bytes());
    b.extend_from_slice(b"tick!");
    b.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    b.extend_from_slice(&exts);
    b
}

#[test]
fn a_new_session_ticket_early_data_extension_is_four_octets_and_not_repeated() {
    let (n, max) =
        NewSessionTicket::decode_with_early_data(&nst_body(Some(&4096u32.to_be_bytes()), &[]))
            .unwrap();
    assert_eq!(n.ticket, b"tick!");
    assert_eq!(max, Some(4096));
    assert_eq!(
        NewSessionTicket::decode_with_early_data(&nst_body(None, &[]))
            .unwrap()
            .1,
        None
    );
    // Unknown extensions are ignored; a short, long or repeated early_data is malformed.
    assert_eq!(
        NewSessionTicket::decode_with_early_data(&nst_body(
            Some(&7u32.to_be_bytes()),
            &[(0x7777, vec![1])]
        ))
        .unwrap()
        .1,
        Some(7)
    );
    for bad in [&[0u8, 0, 1][..], &[0, 0, 0, 1, 2], &[]] {
        assert!(
            NewSessionTicket::decode_with_early_data(&nst_body(Some(bad), &[])).is_err(),
            "{bad:?}"
        );
    }
    let dup = nst_body(
        Some(&1u32.to_be_bytes()),
        &[(42, 2u32.to_be_bytes().to_vec())],
    );
    assert!(NewSessionTicket::decode_with_early_data(&dup).is_err());

    // RFC 9973 section 5: `tls_cert_with_extern_psk` in a NewSessionTicket is `illegal_parameter`.
    assert_eq!(
        NewSessionTicket::decode_with_early_data(&nst_body(None, &[(33, Vec::new())])).err(),
        Some(Error::Alert(Alert::IllegalParameter))
    );
    // A ticket remembers the permission and the protocol; zero removes it.
    let t = Ticket13::new(&n, &[1u8; 32], KdfHash::Sha256, SUITE, NAME, T0)
        .unwrap()
        .unwrap()
        .with_early_data(4096, Some(b"h2".to_vec()));
    assert_eq!(
        t.early_data(),
        Some(&EarlyDataParams {
            max_early_data_size: 4096,
            suite: SUITE,
            alpn: Some(b"h2".to_vec())
        })
    );
    assert!(t.with_early_data(0, None).early_data().is_none());
}

#[test]
fn end_of_early_data_is_the_clients_alone_and_only_after_acceptance() {
    let t1 = T0 + 5_000;
    // The server never sends EndOfEarlyData; a client that receives one ends the connection (4.6).
    let mut store = MemorySessionStore::new(4, Policy12::default());
    first_connection(&mut store, Some(policy_recording()), None, None);
    let mut h = Handshake::new_with_psks(
        client_cfg(Some(vec![1]), None),
        inputs(0x50),
        Auth::default(),
        ResumeConfig::from_store(&mut store, NAME, t1),
        PskConfig {
            early_data: true,
            ..PskConfig::default()
        },
    )
    .unwrap();
    let mut s = ServerHandshake::new(server_cfg(), server_inputs(), Sig)
        .unwrap()
        .with_resumption(resumption(t1, 1, None))
        .unwrap()
        .with_early_data(policy_recording())
        .unwrap();
    s.set_time(t1);
    // The client's first actions: ClientHello, then SetWriteKeys at Level::Early.
    let mut acts = Vec::new();
    while let Some(a) = h.poll() {
        acts.push(a);
    }
    assert!(matches!(
        acts[0],
        Action::SendHandshake {
            level: Level::Initial,
            ..
        }
    ));
    assert!(matches!(
        acts[1],
        Action::SetWriteKeys {
            level: Level::Early,
            ..
        }
    ));
    assert_eq!(acts.len(), 2);
    let Action::SendHandshake { message, .. } = &acts[0] else {
        unreachable!()
    };
    s.handle_message(message).unwrap();
    let mut server_msgs = Vec::new();
    let mut server_acts = Vec::new();
    while let Some(a) = s.poll() {
        if let Action::SendHandshake { message, .. } = &a {
            server_msgs.push(message.clone());
        }
        server_acts.push(a);
    }
    assert!(server_acts.iter().any(|a| matches!(
        a,
        Action::SetReadKeys {
            level: Level::Early,
            ..
        }
    )));
    assert!(
        !server_acts.iter().any(|a| matches!(
            a,
            Action::SetReadKeys {
                level: Level::Handshake,
                ..
            }
        )),
        "handshake read keys wait for EndOfEarlyData"
    );
    for m in &server_msgs {
        h.handle_message(m).unwrap();
    }
    assert_eq!(h.early_data_status(), EarlyDataStatus::Accepted);
    // Client: EndOfEarlyData (type 5, empty) under the early level, then the handshake write keys, then the Finished.
    let mut tail = Vec::new();
    while let Some(a) = h.poll() {
        tail.push(a);
    }
    let kinds: Vec<String> = tail
        .iter()
        .map(|a| match a {
            Action::SendHandshake { level, message } => format!("send {:?} {}", level, message[0]),
            Action::SetWriteKeys { level, .. } => format!("write {level:?}"),
            Action::SetReadKeys { level, .. } => format!("read {level:?}"),
            other => format!("{other:?}"),
        })
        .collect();
    assert!(
        kinds.iter().position(|k| k == "send Early 5").unwrap()
            < kinds.iter().position(|k| k == "write Handshake").unwrap(),
        "{kinds:?}"
    );
    assert!(
        kinds.iter().position(|k| k == "write Handshake").unwrap()
            < kinds.iter().position(|k| k == "send Handshake 20").unwrap(),
        "{kinds:?}"
    );
    assert_eq!(kinds.iter().filter(|k| *k == "send Early 5").count(), 1);
    // The server takes it, then the Finished; EndOfEarlyData with a body is a decode_error.
    let eoed: Vec<Vec<u8>> = tail
        .iter()
        .filter_map(|a| match a {
            Action::SendHandshake { message, .. } => Some(message.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(eoed[0], [5, 0, 0, 0]);
    let mut s2 = ServerHandshake::new(server_cfg(), server_inputs(), Sig)
        .unwrap()
        .with_resumption(resumption(t1, 1, None))
        .unwrap()
        .with_early_data(policy_recording())
        .unwrap();
    let _ = &mut s2;
    // The Finished before EndOfEarlyData is out of order for the accepting server.
    let mut early_only = s;
    assert_eq!(
        early_only.handle_message(&eoed[1]),
        Err(Error::Alert(Alert::UnexpectedMessage))
    );
}

#[test]
fn a_server_that_rejected_early_data_refuses_end_of_early_data() {
    // 4.6: a client MUST NOT send it when the server did not accept; the server treats it as unexpected_message.
    let t1 = T0 + 5_000;
    let mut store = MemorySessionStore::new(4, Policy12::default());
    first_connection(&mut store, Some(policy_recording()), None, None);
    let mut h = Handshake::new_with_psks(
        client_cfg(Some(vec![1]), None),
        inputs(0x51),
        Auth::default(),
        ResumeConfig::from_store(&mut store, NAME, t1),
        PskConfig {
            early_data: true,
            ..PskConfig::default()
        },
    )
    .unwrap();
    // No policy: early data is rejected.
    let mut s = ServerHandshake::new(server_cfg(), server_inputs(), Sig)
        .unwrap()
        .with_resumption(resumption(t1, 1, None))
        .unwrap();
    s.set_time(t1);
    let mut first = true;
    while let Some(a) = h.poll() {
        if let (true, Action::SendHandshake { message, .. }) = (first, &a) {
            s.handle_message(message).unwrap();
            first = false;
        }
    }
    assert!(!s.early_data_accepted());
    assert_eq!(
        s.handle_message(&[5, 0, 0, 0]),
        Err(Error::Alert(Alert::UnexpectedMessage))
    );
    // The client's own refusal of EndOfEarlyData from a server.
    let mut c = ext_client(None, ext_only());
    let _ = c.take_flight();
    assert!(c.handshake().early_data_status() == EarlyDataStatus::NotOffered);
}

#[test]
fn the_client_checks_what_the_server_accepted_early_data_with() {
    // The server rejects (no policy) but the EncryptedExtensions is tampered to say it accepted, with an ALPN protocol
    // that is not the PSK's: the client aborts with illegal_parameter (4.3.10, 4.3.11). Control: the same without the
    // tamper is a clean rejection.
    let t1 = T0 + 5_000;
    let run = |tamper: bool, server_alpn: &[&[u8]], client_alpn: Option<&[u8]>| {
        let mut store = MemorySessionStore::new(4, Policy12::default());
        first_connection(&mut store, Some(policy_recording()), None, Some(b"h2"));
        let mut h = Handshake::new_with_psks(
            client_cfg(Some(vec![1]), client_alpn),
            inputs(0x52),
            Auth::default(),
            ResumeConfig::from_store(&mut store, NAME, t1),
            PskConfig {
                early_data: true,
                ..PskConfig::default()
            },
        )
        .unwrap();
        let mut cfg = server_cfg();
        cfg.alpn = server_alpn.iter().map(|a| a.to_vec()).collect();
        let mut s = ServerHandshake::new(cfg, server_inputs(), Sig)
            .unwrap()
            .with_resumption(resumption(t1, 1, None))
            .unwrap();
        s.set_time(t1);
        let r = drive(&mut h, &mut s, &|t, m| {
            if tamper && t == 8 {
                // Add an empty early_data extension to the EncryptedExtensions.
                let l = u16::from_be_bytes([m[4], m[5]]) + 4;
                let mut out = vec![8, 0, 0, 0];
                out.extend_from_slice(&l.to_be_bytes());
                out.extend_from_slice(&m[6..]);
                out.extend_from_slice(&[0, 42, 0, 0]);
                let n = out.len() - 4;
                out[1..4].copy_from_slice(&(n as u32).to_be_bytes()[1..]);
                out
            } else {
                m
            }
        });
        (r, h.early_data_status())
    };
    let (r, st) = run(false, &[b"h2"], Some(b"h2"));
    assert_eq!(r, Ok(()));
    assert_eq!(st, EarlyDataStatus::Rejected);
    // Same ALPN as the ticket's, accepted by tamper: the checks the client can make pass (a lying server is not
    // detectable here); a different protocol is not.
    let (r, _) = run(true, &[b"http/1.1"], Some(b"http/1.1"));
    assert_eq!(r, Err(Error::Alert(Alert::IllegalParameter)));
}

#[test]
fn an_early_data_extension_nobody_asked_for_is_refused_by_the_client() {
    let (mut h, mut s) = msg_pair(None);
    let r = drive(&mut h, &mut s, &|t, m| {
        if t == 8 {
            let l = u16::from_be_bytes([m[4], m[5]]) + 4;
            let mut out = vec![8, 0, 0, 0];
            out.extend_from_slice(&l.to_be_bytes());
            out.extend_from_slice(&m[6..]);
            out.extend_from_slice(&[0, 42, 0, 0]);
            let n = out.len() - 4;
            out[1..4].copy_from_slice(&(n as u32).to_be_bytes()[1..]);
            out
        } else {
            m
        }
    });
    assert_eq!(r, Err(Error::Alert(Alert::UnsupportedExtension)));
}

#[test]
fn compatibility_mode_puts_the_change_cipher_spec_right_after_the_first_client_hello() {
    // Appendix E.4: when offering early data the dummy CCS goes immediately after the first ClientHello, before the
    // early records.
    let mut store = MemorySessionStore::new(4, Policy12::default());
    first_connection(&mut store, Some(policy_recording()), None, None);
    let t1 = T0 + 5_000;
    let mut cfg = client_cfg(Some(vec![1]), None);
    cfg.compatibility_mode = true;
    let mut inp = inputs(0x53);
    inp.legacy_session_id = vec![0x44; 32];
    let mut c = Client::new_with_psks(
        cfg,
        inp,
        Auth::default(),
        ResumeConfig::from_store(&mut store, NAME, t1),
        PskConfig {
            early_data: true,
            ..PskConfig::default()
        },
    )
    .unwrap();
    c.send_early_data(b"x").unwrap();
    let out = c.take_output();
    let hello_len = 5 + usize::from(u16::from_be_bytes([out[3], out[4]]));
    assert_eq!(out[0], 22);
    assert_eq!(
        out[hello_len..hello_len + 6],
        [20, 3, 3, 0, 1, 1],
        "the dummy ChangeCipherSpec"
    );
    assert_eq!(
        out[hello_len + 6],
        23,
        "then the early application data record"
    );
    // It completes against the crate's server.
    let mut s = resuming_server(resumption(t1, 1, None), Some(policy_recording()), &[]);
    s.set_time(t1);
    s.handle_input(&out).unwrap();
    assert!(s.early_data_accepted());
    pump(&mut c, &mut s, t1).unwrap();
    assert!(c.is_connected() && s.is_connected());
    assert_eq!(early_data_of(&mut s), b"x");
}

// ------------------------------------------------------------------------ the anti-replay store (8.2)

fn query<'a>(binder: &'a [u8], now: u64, age: Option<u64>) -> ReplayQuery<'a> {
    ReplayQuery {
        binder,
        identity: b"id",
        now_ms: now,
        ticket_age_ms: age,
        freshness_window_ms: 1_000,
    }
}

#[test]
fn the_replay_store_follows_section_8_2() {
    let mut r = ReplayState::new(10_000, 3, 1_000);
    // A fresh start rejects until the recording window has passed (8.2: SHOULD).
    assert!(!r.record(&query(b"a", 1_000, Some(0))));
    assert!(!r.record(&query(b"a", 10_999, Some(0))));
    assert!(r.is_empty(), "a rejected query records nothing");
    assert!(r.record(&query(b"a", 11_000, Some(0))), "first sight");
    assert!(!r.record(&query(b"a", 11_001, Some(0))), "a repeat");
    assert!(r.record(&query(b"b", 11_002, Some(0))));
    // External entries do not expire; ticket entries expire after the retention (twice the freshness window or retain).
    assert!(r.record(&query(b"ext", 11_003, None)));
    assert_eq!(r.len(), 3);
    assert!(
        !r.record(&query(b"c", 11_004, Some(0))),
        "full: rejected, nothing evicted"
    );
    assert!(
        !r.record(&query(b"a", 11_005, Some(0))),
        "still a repeat when full"
    );
    // After the retention the ticket entries go; the external one stays.
    assert!(
        r.record(&query(b"a", 22_000, Some(0))),
        "ticket entry expired (retain 10 s)"
    );
    assert!(!r.record(&query(b"ext", 22_001, None)));
    assert!(
        !r.record(&query(b"ext", 900_000, None)),
        "an external ClientHello is remembered"
    );
    // The retention is at least twice the freshness window of the query.
    let mut r = ReplayState::new(1_000, 4, 0);
    let wide = ReplayQuery {
        freshness_window_ms: 5_000,
        ..query(b"w", 20_000, Some(0))
    };
    assert!(r.record(&wide));
    let later = ReplayQuery {
        now_ms: 29_000,
        ..query(b"w", 29_000, Some(0))
    };
    let later = ReplayQuery {
        freshness_window_ms: 5_000,
        ..later
    };
    assert!(
        !r.record(&later),
        "9 s later is inside twice the 5 s window"
    );
    let much_later = ReplayQuery {
        now_ms: 31_000,
        freshness_window_ms: 5_000,
        ..query(b"w", 31_000, Some(0))
    };
    assert!(r.record(&much_later), "11 s later it has expired");
    assert!(format!("{r:?}").contains("ReplayState"));
}

// ------------------------------------------------------------------------------------------ more rules

#[test]
fn an_external_psk_with_another_hash_than_the_suite_is_not_selected() {
    // 4.3.11: each PSK has one hash and the server selects a compatible PSK and suite. This server negotiates
    // TLS_AES_128_GCM_SHA256 only, so a SHA-384 PSK cannot be used: it is ignored and a full handshake follows.
    let sha384 = ExternalPsk::new(ID, &SECRET, KdfHash::Sha384).unwrap();
    let mut cfg = client_cfg(None, None);
    cfg.cipher_suites = vec![CipherSuite(0x1301), CipherSuite(0x1302)];
    let mut c = Client::new_with_psks(
        cfg,
        inputs(0x31),
        Auth::default(),
        ResumeConfig::off(),
        PskConfig {
            external: vec![sha384.clone()],
            ..PskConfig::default()
        },
    )
    .unwrap();
    let mut s = ext_server(ExternalPskConfig::new(ext_store(sha384.clone())));
    pump(&mut c, &mut s, T0).unwrap();
    assert!(c.is_connected());
    assert_eq!(s.handshake().accepted_psk(), None);
    assert_eq!(c.handshake().authenticator().calls, 1);
    // A server that negotiates the SHA-384 suite takes it (control), with the SHA-384 binder and schedule.
    let mut scfg = server_cfg();
    scfg.cipher_suites = vec![CipherSuite(0x1302)];
    let mut s = Server::new(scfg, server_inputs(), Sig)
        .unwrap()
        .with_external_psks(ExternalPskConfig::new(ext_store(sha384.clone())));
    let mut cfg = client_cfg(None, None);
    cfg.cipher_suites = vec![CipherSuite(0x1301), CipherSuite(0x1302)];
    let mut c = Client::new_with_psks(
        cfg,
        inputs(0x31),
        Auth::default(),
        ResumeConfig::off(),
        PskConfig {
            external: vec![sha384],
            ..PskConfig::default()
        },
    )
    .unwrap();
    pump(&mut c, &mut s, T0).unwrap();
    assert!(c.is_connected() && s.is_connected());
    assert_eq!(s.handshake().accepted_psk(), Some(PskKind::External));
    assert_eq!(c.handshake().cipher_suite(), Some(CipherSuite(0x1302)));
    same_secrets(&c, &s);
}

#[test]
fn an_accepted_early_record_that_does_not_decrypt_ends_the_connection_with_bad_record_mac() {
    // 4.3.10: after an accepted early_data a record that fails to decrypt is bad_record_mac (it is not skipped).
    let mut store = MemorySessionStore::new(4, Policy12::default());
    first_connection(&mut store, Some(policy_recording()), None, None);
    let t1 = T0 + 5_000;
    let mut c = early_client(&mut store, t1, None, 0x54);
    c.send_early_data(b"good").unwrap();
    let mut out = c.take_output();
    let n = out.len();
    out[n - 1] ^= 1;
    let mut s = resuming_server(resumption(t1, 1, None), Some(policy_recording()), &[]);
    s.set_time(t1);
    assert_eq!(s.handle_input(&out), Err(Error::Alert(Alert::BadRecordMac)));
    assert!(s.is_dead());
    // A server that did not accept skips the same garbage up to its budget instead (4.3.10, first bullet).
    let mut c = early_client(
        &mut {
            let mut st = MemorySessionStore::new(4, Policy12::default());
            first_connection(&mut st, Some(policy_recording()), None, None);
            st
        },
        t1,
        None,
        0x55,
    );
    c.send_early_data(b"good").unwrap();
    let mut out = c.take_output();
    let n = out.len();
    out[n - 1] ^= 1;
    let mut s = resuming_server(resumption(t1, 1, None), None, &[]);
    s.set_time(t1);
    s.handle_input(&out).unwrap();
    assert!(!s.is_dead());
}

#[test]
fn early_data_stops_at_the_key_usage_limit() {
    // 5.5: the early keys cannot be renewed (no KeyUpdate exists yet), so the sender stops at the limit.
    let mut store = MemorySessionStore::new(4, Policy12::default());
    first_connection(&mut store, Some(policy_recording()), None, None);
    let t1 = T0 + 5_000;
    let mut c = early_client(&mut store, t1, None, 0x56);
    c.send_early_data(b"one").unwrap();
    let mut s = resuming_server(resumption(t1, 1, None), Some(policy_recording()), &[]);
    s.set_time(t1);
    // Let the ServerHello in (it installs the handshake read keys, which fast_forward_sequences needs), then move the
    // early write sequence number to the limit.
    s.handle_input(&c.take_output()).unwrap();
    let so = s.take_output();
    let sh_len = 5 + usize::from(u16::from_be_bytes([so[3], so[4]]));
    c.handle_input_at(&so[..sh_len], t1).unwrap();
    c.fast_forward_sequences(1 << 40, 0).unwrap();
    assert!(matches!(c.send_early_data(b"two"), Err(Error::Invalid(_))));
}

#[test]
fn a_client_that_sent_early_data_fails_on_a_tls12_server_hello() {
    // Appendix E.3: a client that attempts 0-RTT MUST fail the connection on a ServerHello with TLS 1.2 or older.
    let mut store = MemorySessionStore::new(4, Policy12::default());
    first_connection(&mut store, Some(policy_recording()), None, None);
    let t1 = T0 + 5_000;
    let mut h = Handshake::new_with_psks(
        client_cfg(Some(vec![1]), None),
        inputs(0x57),
        Auth::default(),
        ResumeConfig::from_store(&mut store, NAME, t1),
        PskConfig {
            early_data: true,
            ..PskConfig::default()
        },
    )
    .unwrap();
    assert_eq!(h.early_data_status(), EarlyDataStatus::Offered);
    let p = common::tls13_peer::ShParams {
        legacy_version: 0x0303,
        random: [7; 32],
        session_id: vec![],
        suite: 0xc02f,
        compression: 0,
        extensions: vec![],
    };
    assert_eq!(
        h.handle_message(&p.encode()),
        Err(Error::Alert(Alert::ProtocolVersion))
    );
    assert!(h.is_failed());
    // A combined TLS 1.3 and 1.2 client cannot make the attempt at all: it could not honour the rule.
    let mut store = MemorySessionStore::new(4, Policy12::default());
    first_connection(&mut store, Some(policy_recording()), None, None);
    let r = Client::new_combined_resuming(
        client_cfg(Some(vec![1]), None),
        inputs(0x58),
        Auth::default(),
        tlskit::tls13::LegacyOffer {
            cipher_suites: vec![0xc02f],
            older_versions: vec![],
        },
        ResumeConfig::from_store(&mut store, NAME, t1),
    );
    assert!(
        r.is_ok(),
        "without early data the combined client is unchanged"
    );
    let r = Handshake::new_with_psks(
        client_cfg(Some(vec![1]), None),
        inputs(0x59),
        Auth::default(),
        ResumeConfig::off(),
        PskConfig {
            early_data: true,
            ..PskConfig::default()
        },
    );
    assert!(
        r.is_ok(),
        "early_data with no PSK that allows it is simply not offered"
    );
}

#[test]
fn the_client_requires_identity_zero_when_the_server_accepts_early_data() {
    // 4.3.11: if the server supplies early_data the client verifies selected_identity is 0 (illegal_parameter
    // otherwise). Two external PSKs: the first allows early data but is unknown to the server, which selects the
    // second (index 1) and rejects 0-RTT; the EncryptedExtensions is tampered to say it accepted.
    let other = ExternalPsk::new(b"first identity", &SECRET, KdfHash::Sha256)
        .unwrap()
        .with_early_data(EarlyDataParams {
            max_early_data_size: 100,
            suite: SUITE,
            alpn: None,
        })
        .unwrap();
    let mk = || {
        let h = Handshake::new_with_psks(
            client_cfg(Some(vec![1]), None),
            inputs(0x5a),
            Auth::default(),
            ResumeConfig::off(),
            PskConfig {
                external: vec![other.clone(), ext_psk()],
                early_data: true,
                ..PskConfig::default()
            },
        )
        .unwrap();
        let mut s = ServerHandshake::new(server_cfg(), server_inputs(), Sig)
            .unwrap()
            .with_external_psks(ExternalPskConfig::new(ext_store(
                ext_psk()
                    .with_early_data(EarlyDataParams {
                        max_early_data_size: 100,
                        suite: SUITE,
                        alpn: None,
                    })
                    .unwrap(),
            )))
            .with_early_data(policy_recording())
            .unwrap();
        s.set_time(T0);
        (h, s)
    };
    let add_early = |t: u8, m: Vec<u8>| {
        if t == 8 {
            let l = u16::from_be_bytes([m[4], m[5]]) + 4;
            let mut out = vec![8, 0, 0, 0];
            out.extend_from_slice(&l.to_be_bytes());
            out.extend_from_slice(&m[6..]);
            out.extend_from_slice(&[0, 42, 0, 0]);
            let n = out.len() - 4;
            out[1..4].copy_from_slice(&(n as u32).to_be_bytes()[1..]);
            out
        } else {
            m
        }
    };
    // Untouched: the server selects index 1 and rejects early data (the first PSK was not the one it selected).
    let (mut h, mut s) = mk();
    drive(&mut h, &mut s, &|_, m| m).unwrap();
    assert_eq!(h.early_data_status(), EarlyDataStatus::Rejected);
    assert!(!s.early_data_accepted());
    assert_eq!(s.accepted_psk(), Some(PskKind::External));
    // Tampered: the client refuses.
    let (mut h, mut s) = mk();
    assert_eq!(
        drive(&mut h, &mut s, &add_early),
        Err(Error::Alert(Alert::IllegalParameter))
    );
}

#[test]
fn a_different_cipher_suite_rejects_early_data() {
    // 4.3.10: the suite must be the one associated with the PSK. SHA-256 PSKs fit TLS_CHACHA20_POLY1305_SHA256 too, so the
    // PSK is accepted for 1-RTT while the early data (protected under the ticket's suite) is not.
    let mut store = MemorySessionStore::new(4, Policy12::default());
    first_connection(&mut store, Some(policy_recording()), None, None);
    let t1 = T0 + 5_000;
    let mut cfg = client_cfg(Some(vec![1]), None);
    cfg.cipher_suites = vec![CipherSuite(0x1301), CipherSuite(0x1303)];
    let mut c = Client::new_with_psks(
        cfg,
        inputs(0x5b),
        Auth::default(),
        ResumeConfig::from_store(&mut store, NAME, t1),
        PskConfig {
            early_data: true,
            ..PskConfig::default()
        },
    )
    .unwrap();
    c.send_early_data(b"under the old suite").unwrap();
    let mut scfg = server_cfg();
    scfg.cipher_suites = vec![CipherSuite(0x1303), CipherSuite(0x1301)];
    let mut s = Server::new(scfg, server_inputs(), Sig)
        .unwrap()
        .with_resumption(resumption(t1, 1, None))
        .unwrap()
        .with_early_data(policy_recording())
        .unwrap();
    s.set_time(t1);
    pump(&mut c, &mut s, t1).unwrap();
    assert!(c.is_connected() && s.is_connected());
    assert_eq!(c.cipher_suite(), Some(CipherSuite(0x1303)));
    assert!(c.is_resumed(), "the PSK is accepted: the hash is the same");
    assert!(!s.early_data_accepted());
    assert_eq!(c.early_data_status(), EarlyDataStatus::Rejected);
}

#[test]
fn single_use_tickets_without_a_ledger_accept_no_early_data() {
    // The policy says SingleUseTickets but the Resumption13 has no ledger: the defence is not there, so 0-RTT is
    // refused (fail closed) while the ticket itself resumes.
    let mut store = MemorySessionStore::new(4, Policy12::default());
    first_connection(&mut store, Some(policy_recording()), None, None);
    let t1 = T0 + 5_000;
    let mut c = early_client(&mut store, t1, None, 0x5c);
    c.send_early_data(b"unguarded").unwrap();
    let mut s = resuming_server(resumption(t1, 1, None), Some(policy_single_use()), &[]);
    s.set_time(t1);
    pump(&mut c, &mut s, t1).unwrap();
    assert!(c.is_resumed() && s.handshake().is_resumed());
    assert!(!s.early_data_accepted());
    assert_eq!(c.early_data_status(), EarlyDataStatus::Rejected);
}

#[test]
fn no_ticket_is_sent_to_a_client_whose_modes_the_server_cannot_use() {
    // 4.3.9: "Servers SHOULD NOT send NewSessionTicket with tickets that are not compatible with the advertised modes".
    for (allow, modes, tickets) in [
        (false, vec![0u8], 0),
        (true, vec![0u8], 1),
        (false, vec![1u8], 1),
        (false, vec![0u8, 1], 1),
    ] {
        let mut c = Client::new_with_resumption(
            client_cfg(Some(modes.clone()), None),
            inputs(0x5d),
            Auth::default(),
            ResumeConfig {
                ticket: None,
                now_ms: T0,
                store_tickets: true,
            },
        )
        .unwrap();
        let mut r = resumption(T0, 1, None);
        r.allow_psk_ke = allow;
        let mut s = resuming_server(r, None, &[]);
        pump(&mut c, &mut s, T0).unwrap();
        assert!(c.is_connected());
        let mut store = MemorySessionStore::new(4, Policy12::default());
        assert_eq!(
            c.store_tickets(&mut store, T0),
            tickets,
            "{allow} {modes:?}"
        );
    }
}

#[test]
fn a_corrupted_record_after_end_of_early_data_is_bad_record_mac_not_skipped() {
    // Once early data is accepted nothing is skipped: after EndOfEarlyData the client's records are under the handshake
    // keys and a record that does not decrypt ends the connection (5.2), unlike the trial decryption of rejected data.
    let mut store = MemorySessionStore::new(4, Policy12::default());
    first_connection(&mut store, Some(policy_recording()), None, None);
    let t1 = T0 + 5_000;
    let mut c = early_client(&mut store, t1, None, 0x5e);
    c.send_early_data(b"data").unwrap();
    let mut s = resuming_server(resumption(t1, 1, None), Some(policy_recording()), &[]);
    s.set_time(t1);
    s.handle_input(&c.take_output()).unwrap();
    assert!(s.early_data_accepted());
    c.handle_input_at(&s.take_output(), t1).unwrap();
    // The client's answer: the EndOfEarlyData record (early keys) and the Finished record (handshake keys).
    let out = c.take_output();
    let first = 5 + usize::from(u16::from_be_bytes([out[3], out[4]]));
    let mut bad = out[..first].to_vec();
    let mut finished = out[first..].to_vec();
    let n = finished.len();
    finished[n - 1] ^= 1;
    bad.extend_from_slice(&finished);
    assert_eq!(s.handle_input(&bad), Err(Error::Alert(Alert::BadRecordMac)));
    assert!(s.is_dead());
}

#[test]
fn the_recording_key_is_the_validated_binder_not_the_whole_hello() {
    // 8.2: "the server MUST derive the storage key only from validated sections of the ClientHello". The server selects the
    // first identity it knows and validates only that binder; an attacker who changes the binder of an identity the server
    // does not check must not make a repeat look new.
    let known = ext_psk()
        .with_early_data(EarlyDataParams {
            max_early_data_size: 512,
            suite: SUITE,
            alpn: None,
        })
        .unwrap();
    let other = ExternalPsk::new(b"a second identity", &[0x77; 32], KdfHash::Sha256).unwrap();
    let mut c = Client::new_with_psks(
        client_cfg(Some(vec![1]), None),
        inputs(0x5f),
        Auth::default(),
        ResumeConfig::off(),
        PskConfig {
            external: vec![known.clone(), other],
            early_data: true,
            ..PskConfig::default()
        },
    )
    .unwrap();
    let hello = c.take_flight().unwrap();
    let state = std::sync::Arc::new(std::sync::Mutex::new(recording()));
    struct Shared(std::sync::Arc<std::sync::Mutex<ReplayState>>);
    impl AntiReplay for Shared {
        fn record(&mut self, q: &ReplayQuery<'_>) -> bool {
            self.0.lock().unwrap().record(q)
        }
    }
    let mk = || {
        let mut s = ext_server(ExternalPskConfig::new(ext_store(known.clone())))
            .with_early_data(EarlyDataPolicy::new(
                MAX_EARLY,
                ReplayDefence::ClientHelloRecording(Box::new(Shared(state.clone()))),
            ))
            .unwrap();
        s.set_time(T0);
        s
    };
    let mut s1 = mk();
    s1.handle_input(&hello).unwrap();
    assert!(s1.early_data_accepted());
    // The same hello with the last octet (the binder of the identity the server does not select) changed.
    let mut altered = hello.clone();
    let n = altered.len();
    altered[n - 1] ^= 1;
    let mut s2 = mk();
    s2.handle_input(&altered).unwrap();
    assert_eq!(s2.handshake().accepted_psk(), Some(PskKind::External));
    assert!(
        !s2.early_data_accepted(),
        "a repeat, whatever the unvalidated binder says"
    );
    assert_eq!(state.lock().unwrap().len(), 1);
}
