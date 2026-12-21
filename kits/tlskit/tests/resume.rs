//! Tests for the `resume` rows of `ROADMAP.md`.
//!
//! The TLS 1.3 vectors are the resumption trace of RFC 8448 section 4 and the ticket of section 3 (read through
//! `rfc_read` on 2026-12-04; the two errata on file for RFC 8448 concern the X25519 private keys and the DSA
//! signature schemes, neither of which this file uses).
//!
//! `tls13_psk_resumption` and `engines_use_resume_building_blocks` drive the TLS 1.3 client engine against the
//! scripted server of `tests/common/psk_server.rs` (an independent reference for the binder, the resumed key schedule
//! and the ticket PSK). `tls12_session_resumption` runs the TLS 1.2 abbreviated handshake through the engine.
//! The pure pieces are tested below under rows of their own.

#![allow(
    clippy::doc_markdown,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::type_complexity
)]
mod common;
#[path = "common/psk_server.rs"]
mod psk_server;
mod tls12_resume_support;
mod tls12_support;

use common::tls13_peer::{Alg, ParsedClientHello, Server, fake_chain};
use common::{hex, unhex};
use psk_server::{
    CountAuth, accept_psk, binder_ref, config, drain, early_secret, full_connection, hello, inputs,
    new_session_ticket, parse, psk_params, read_all, record_full, resumed_flight, split_offer,
    ticket_psk,
};
use tlskit::error::{Alert, Error};
use tlskit::hash::Hash;
use tlskit::hkdf;
use tlskit::hmac::Hmac;
use tlskit::record::ContentType;
use tlskit::resume::{
    DecodedOfferedPsks, KdfHash, MAX_TICKET_LIFETIME_SECS, MemorySessionStore, NewSessionTicket,
    OfferedPsks, Policy12, PskIdentity, PskKeyExchangeMode, Secret, Session12, SessionStore,
    Ticket12, Ticket13, binder_from_transcript_hash, check_selected_identity, decode_offered_psks,
    deobfuscate_age, encode_psk_key_exchange_modes, obfuscate_age, psk_binder,
    resumption_binder_key, resumption_psk, verify_psk_binder,
};
use tlskit::sha2::{Sha256, Sha384};
use tlskit::tls13::{Action, Client, ClientExtension, Handshake, ResumeConfig};

/// RFC 8448 section 3, `NewSessionTicket` (205 octets).
const RFC8448_NST: &str = "04 00 00 c9 00 00 00 1e fa d6 aa
 c5 02 00 00 00 b2 2c 03 5d 82 93 59 ee 5f f7 af 4e c9 00 00 00
 00 26 2a 64 94 dc 48 6d 2c 8a 34 cb 33 fa 90 bf 1b 00 70 ad 3c
 49 88 83 c9 36 7c 09 a2 be 78 5a bc 55 cd 22 60 97 a3 a9 82 11
 72 83 f8 2a 03 a1 43 ef d3 ff 5d d3 6d 64 e8 61 be 7f d6 1d 28
 27 db 27 9c ce 14 50 77 d4 54 a3 66 4d 4e 6d a4 d2 9e e0 37 25
 a6 a4 da fc d0 fc 67 d2 ae a7 05 29 51 3e 3d a2 67 7f a5 90 6c
 5b 3f 7d 8f 92 f2 28 bd a4 0d da 72 14 70 f9 fb f2 97 b5 ae a6
 17 64 6f ac 5c 03 27 2e 97 07 27 c6 21 a7 91 41 ef 5f 7d e6 50
 5e 5b fb c3 88 e9 33 43 69 40 93 93 4a e4 d3 57 00 08 00 2a 00
 04 00 00 04 00";

/// RFC 8448 section 3, the `resumption_secret` of the original connection ("tls13 res master" expanded).
const RFC8448_RESUMPTION_SECRET: &str = "7d f2 35 f2 03 1d 2a 05 12 87 d0 2b 02 41 b0 bf da f8 6c c8 56 23 1f 2d 5a ba 46 c4 34 ec 19 6c";

/// RFC 8448 section 4, the PSK ("tls13 resumption" expanded with nonce 00 00; also the early-secret IKM).
const RFC8448_PSK: &str = "4e cd 0e b6 ec 3b 4d 87 f5 d6 02 8f 92 2c a4 c5 85 1a 27 7f d4 13 11 c9 e6 2d 2c 94 92 e1 c4 f3";

/// RFC 8448 section 4, the binder key (the PRK of the "finished" expansion in the binder calculation).
const RFC8448_BINDER_KEY: &str = "69 fe 13 1a 3b ba d5 d6 3c 64 ee bc c3 0e 39 5b 9d 81 07 72 6a 13 d0 74 e3 89 db c8 a4 e4 72 56";

/// RFC 8448 section 4, the finished key of the binder.
const RFC8448_FINISHED_KEY: &str = "55 88 67 3e 72 cb 59 c8 7d 22 0c af fe 94 f2 de a9 a3 b1 60 9f 7d 50 e9 0a 48 22 7d b9 ed 7e aa";

/// RFC 8448 section 4, "binder hash": the transcript hash of the 477-octet truncated `ClientHello`.
const RFC8448_BINDER_HASH: &str = "63 22 4b 2e 45 73 f2 d3 45 4c a8 4b 9d 00 9a 04 f6 be 9e 05 71 1a 83 96 47 3a ef a0 1e 92 4a 14";

/// RFC 8448 section 4, the binder ("finished").
const RFC8448_BINDER: &str = "3a dd 4f b2 d8 fd f8 22 a0 ca 3c f7 67 8e f5 e8 8d ae 99 01 41 c5 92 4d 57 bb 6f a3 1b 9e 5f 9d";

/// RFC 8448 section 4, the client's resumption `ClientHello` handshake message as sent (512 octets).
const RFC8448_RESUMPTION_CLIENT_HELLO: &str = "01 00 01 fc 03 03 1b c3 ce b6 bb e3 9c ff 93 83 55 b5 a5 0a db 6d b2 1b 7a 6a f6 49 d7 b4 bc 41
 9d 78 76 48 7d 95 00 00 06 13 01 13 03 13 02 01 00 01 cd 00 00 00 0b 00 09 00 00 06 73 65 72 76 65 72 ff 01 00 01
 00 00 0a 00 14 00 12 00 1d 00 17 00 18 00 19 01 00 01 01 01 02 01 03 01 04 00 33 00 26 00 24 00 1d 00 20 e4 ff b6
 8a c0 5f 8d 96 c9 9d a2 66 98 34 6c 6b e1 64 82 ba dd da fe 05 1a 66 b4 f1 8d 66 8f 0b 00 2a 00 00 00 2b 00 03 02
 03 04 00 0d 00 20 00 1e 04 03 05 03 06 03 02 03 08 04 08 05 08 06 04 01 05 01 06 01 02 01 04 02 05 02 06 02 02 02
 00 2d 00 02 01 01 00 1c 00 02 40 01 00 15 00 57
 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
 00 00 00 00 00 00 00 00 00 00 00 00
 00 29 00 dd 00 b8 00 b2 2c 03 5d 82 93 59 ee 5f f7 af 4e c9 00 00 00 00 26 2a 64 94 dc 48 6d 2c 8a 34 cb 33 fa
 90 bf 1b 00 70 ad 3c 49 88 83 c9 36 7c 09 a2 be 78 5a bc 55 cd 22 60 97 a3 a9 82 11 72 83 f8 2a 03 a1 43 ef d3 ff
 5d d3 6d 64 e8 61 be 7f d6 1d 28 27 db 27 9c ce 14 50 77 d4 54 a3 66 4d 4e 6d a4 d2 9e e0 37 25 a6 a4 da fc d0 fc
 67 d2 ae a7 05 29 51 3e 3d a2 67 7f a5 90 6c 5b 3f 7d 8f 92 f2 28 bd a4 0d da 72 14 70 f9 fb f2 97 b5 ae a6 17 64
 6f ac 5c 03 27 2e 97 07 27 c6 21 a7 91 41 ef 5f 7d e6 50 5e 5b fb c3 88 e9 33 43 69 40 93 93 4a e4 d3 57 fa d6 aa
 cb 00 21 20 3a dd 4f b2 d8 fd f8 22 a0 ca 3c f7 67 8e f5 e8 8d ae 99 01 41 c5 92 4d 57 bb 6f a3 1b 9e 5f 9d";

const RFC8448_AGE_ADD: u32 = 0xfad6_aac5;
const RFC8448_NOW_MS: u64 = 1_000_000;

fn nst() -> NewSessionTicket {
    let body = unhex(RFC8448_NST);
    assert_eq!(body.len(), 205, "transcribed RFC 8448 NewSessionTicket");
    NewSessionTicket::decode(&body[4..]).expect("decode")
}

fn trace_client_hello() -> Vec<u8> {
    let ch = unhex(RFC8448_RESUMPTION_CLIENT_HELLO);
    assert_eq!(ch.len(), 512, "transcribed RFC 8448 ClientHello");
    ch
}

/// The `pre_shared_key` extension data of the trace `ClientHello` and the offset of its 4-octet header, found by
/// walking the `ClientHello` structure, which also shows it is the last extension.
fn psk_extension(ch: &[u8]) -> (usize, &[u8]) {
    use tlskit::wire::Reader;
    let mut r = Reader::new(&ch[4..]);
    r.take(2 + 32).unwrap();
    r.vec8().unwrap();
    r.vec16().unwrap();
    r.vec8().unwrap();
    let mut exts = r.vec16().unwrap();
    assert!(r.is_empty());
    let mut found = None;
    while !exts.is_empty() {
        let header = ch.len() - exts.remaining();
        let ty = exts.u16().unwrap();
        let body = exts.vec16().unwrap().peek_rest();
        if ty == 41 {
            assert!(exts.is_empty(), "pre_shared_key is the last extension");
            found = Some((header, body));
        }
    }
    found.expect("pre_shared_key present")
}

fn mk_ticket(
    hash: KdfHash,
    suite: u16,
    nonce: &[u8],
    ticket: &[u8],
    lifetime: u32,
    age_add: u32,
    at: u64,
) -> (Ticket13, Vec<u8>) {
    let a = if hash == KdfHash::Sha256 {
        Alg::S256
    } else {
        Alg::S384
    };
    let secret = vec![0x5a; a.len()];
    let nst = NewSessionTicket {
        lifetime,
        age_add,
        nonce: nonce.to_vec(),
        ticket: ticket.to_vec(),
    };
    let t = Ticket13::new(&nst, &secret, hash, suite, "example.test", at)
        .unwrap()
        .unwrap();
    let psk = a.label(&secret, "resumption", nonce, a.len());
    assert_eq!(t.psk(), &psk[..]);
    (t, psk)
}

fn rc(ticket: Ticket13, now_ms: u64) -> ResumeConfig {
    ResumeConfig {
        ticket: Some(ticket),
        now_ms,
        store_tickets: true,
    }
}

/// A SHA-256 ticket received at 1 s, valid for an hour, and the PSK the server derives for it.
fn ticket_a() -> (Ticket13, Vec<u8>) {
    mk_ticket(
        KdfHash::Sha256,
        0x1301,
        &[7, 7],
        &[0xa1; 40],
        3600,
        0x0102_0304,
        1_000,
    )
}

/// A resumption ClientHello at `now_ms` against a scripted server of `suite` that has taken it.
fn resumed(
    t: Ticket13,
    now_ms: u64,
    suite: u16,
) -> (Handshake<CountAuth>, Server, ParsedClientHello, Vec<u8>) {
    let mut h =
        Handshake::new_with_resumption(config(), inputs(), CountAuth::default(), rc(t, now_ms))
            .unwrap();
    let msg = hello(&mut h);
    let mut s = Server::new(suite, 0x001d);
    let ch = s.take_client_hello(&msg);
    (h, s, ch, msg)
}

fn alert_of<T: std::fmt::Debug>(r: Result<T, Error>) -> Alert {
    match r {
        Err(Error::Alert(a)) => a,
        other => panic!("expected an alert, got {other:?}"),
    }
}

fn new_resumed(cfg: tlskit::tls13::Config, t: Ticket13) -> Result<Handshake<CountAuth>, Error> {
    Handshake::new_with_resumption(cfg, inputs(), CountAuth::default(), rc(t, 2_000))
}

#[test]
fn tls13_psk_resumption() {
    // ---- NewSessionTicket in, tickets out.
    let (mut h, mut s, cfin) = full_connection(
        0x1301,
        ResumeConfig {
            ticket: None,
            now_ms: 1_000,
            store_tickets: true,
        },
    );
    let psk_a = ticket_psk(&mut s, &cfin, &[7, 7]);
    let psk_c = ticket_psk(&mut s, &cfin, &[]);
    for m in [
        new_session_ticket(3600, 0x0102_0304, &[7, 7], &[0xa1; 40], None),
        new_session_ticket(0, 5, &[8], &[0xb1; 30], None),
        new_session_ticket(7200, 0xffff_ff00, &[], &[0xc1; 33], Some(0x4000)),
    ] {
        h.handle_message(&m).unwrap();
    }
    assert!(drain(&mut h).is_empty());
    let tickets = h.take_tickets();
    assert_eq!(tickets.len(), 2, "the lifetime 0 ticket is discarded");
    assert_eq!(tickets[0].identity(), [0xa1; 40]);
    assert_eq!(tickets[0].psk(), &psk_a[..]);
    assert_eq!(tickets[1].identity(), [0xc1; 33]);
    assert_eq!(tickets[1].psk(), &psk_c[..]);
    assert_eq!(tickets[1].suite(), 0x1301);
    assert_eq!(tickets[1].server_name(), "example.test");
    assert!(h.take_tickets().is_empty());
    // At most eight tickets are kept per connection: the newest ones.
    let (mut hb, _, _) = full_connection(
        0x1301,
        ResumeConfig {
            ticket: None,
            now_ms: 1_000,
            store_tickets: true,
        },
    );
    for i in 0..10u8 {
        hb.handle_message(&new_session_ticket(60, 1, &[i], &[0x40 + i; 16], None))
            .unwrap();
    }
    let kept = hb.take_tickets();
    assert_eq!(kept.len(), 8);
    assert_eq!(kept[0].identity(), [0x42; 16]);
    assert_eq!(kept[7].identity(), [0x49; 16]);
    // A malformed NewSessionTicket is a decode_error even though tickets are kept.
    assert_eq!(
        alert_of(h.handle_message(&[4, 0, 0, 3, 0, 0, 0])),
        Alert::DecodeError
    );

    // ---- off by default: no PSK offered, a NewSessionTicket is accepted and dropped.
    let mut plain = Handshake::new(config(), inputs(), CountAuth::default()).unwrap();
    let chm = hello(&mut plain);
    assert!(parse(&chm).ext(41).is_none() && parse(&chm).ext(45).is_none());
    let mut s0 = Server::new(0x1301, 0x001d);
    let ch0 = s0.take_client_hello(&chm);
    plain.handle_message(&s0.server_hello(&ch0)).unwrap();
    for m in s0.flight(&fake_chain()) {
        plain.handle_message(&m).unwrap();
    }
    plain
        .handle_message(&new_session_ticket(3600, 1, &[1], &[9; 20], None))
        .unwrap();
    assert!(plain.take_tickets().is_empty());

    // ---- the store: single use, keyed by server name, case-insensitive.
    let mut store = MemorySessionStore::new(4, Policy12::default());
    for t in tickets {
        store.insert(t, 1_000);
    }
    let rc_c = ResumeConfig::from_store(&mut store, "EXAMPLE.test", 6_000);
    assert_eq!(store.ticket_count(), 1, "the ticket left the store");
    let t_c = rc_c.ticket.expect("a ticket");
    assert_eq!(t_c.identity(), [0xc1; 33]);

    // ---- resumption: the ClientHello.
    let (mut h2, mut s2, ch, msg) = resumed(t_c, 6_000, 0x1301);
    let (trunc, ids, binders) = split_offer(&msg, &ch);
    assert_eq!(ids, [(vec![0xc1; 33], 5_000u32.wrapping_add(0xffff_ff00))]);
    assert_eq!(binders, [binder_ref(Alg::S256, &psk_c, &[], &trunc)]);
    assert_eq!(ch.ext(45), Some(&[1u8, 1][..]), "psk_dhe_ke only");
    assert!(ch.ext(42).is_none(), "no early_data (decision D5)");
    assert_eq!(ch.extensions.iter().filter(|(t, _)| *t == 41).count(), 1);
    assert_ne!(binders[0], binder_ref(Alg::S256, &[0; 32], &[], &trunc));

    // ---- resumption: the server accepts.
    let sh = accept_psk(&mut s2, &ch, &psk_c);
    h2.handle_message(&sh).unwrap();
    assert!(h2.is_resumed());
    assert_eq!(drain(&mut h2).len(), 2, "handshake read and write keys");
    let sec = h2.secrets();
    assert_eq!(sec.early_secret().unwrap(), early_secret(Alg::S256, &psk_c));
    assert_eq!(sec.handshake_secret().unwrap(), s2.handshake_secret);
    assert_eq!(sec.master_secret().unwrap(), s2.master_secret);
    assert_eq!(sec.client_handshake_traffic_secret().unwrap(), s2.c_hs);
    for m in resumed_flight(&mut s2) {
        h2.handle_message(&m).unwrap();
    }
    let cfin2 = s2.expected_client_finished();
    let acts = drain(&mut h2);
    assert!(
        acts.iter()
            .any(|a| matches!(a, Action::SendHandshake { message, .. } if *message == cfin2))
    );
    assert!(acts.iter().any(|a| matches!(a, Action::Complete)));
    assert!(h2.is_connected());
    assert_eq!(h2.authenticator().calls, 0, "no certificate on resumption");
    assert_eq!(h2.secrets().exporter_secret().unwrap(), s2.exporter);
    // The resumed connection yields tickets of its own.
    let psk_d = ticket_psk(&mut s2, &cfin2, &[3]);
    h2.set_time_ms(9_000);
    h2.handle_message(&new_session_ticket(600, 9, &[3], &[0xd1; 20], None))
        .unwrap();
    let d = h2.take_tickets();
    assert_eq!((d.len(), d[0].psk()), (1, &psk_d[..]));

    // ---- fallback: the server ignores the PSK and runs a full handshake.
    let rc_a = ResumeConfig::from_store(&mut store, "example.test", 7_000);
    assert_eq!(store.ticket_count(), 0);
    let (mut h3, mut s3, ch3, msg3) = resumed(rc_a.ticket.unwrap(), 7_000, 0x1301);
    let (trunc3, _, b3) = split_offer(&msg3, &ch3);
    assert_eq!(b3, [binder_ref(Alg::S256, &psk_a, &[], &trunc3)]);
    h3.handle_message(&s3.server_hello(&ch3)).unwrap();
    assert!(!h3.is_resumed());
    assert_eq!(
        h3.secrets().early_secret().unwrap(),
        Alg::S256.extract(&[], &[0; 32]),
        "no PSK in the key schedule"
    );
    assert_eq!(
        h3.secrets().handshake_secret().unwrap(),
        s3.handshake_secret
    );
    for m in s3.flight(&fake_chain()) {
        h3.handle_message(&m).unwrap();
    }
    assert!(h3.is_connected());
    assert_eq!(
        h3.authenticator().calls,
        1,
        "a full handshake authenticates"
    );
    // The store is empty now: the next connection offers nothing.
    let rc_none = ResumeConfig::from_store(&mut store, "example.test", 8_000);
    assert!(rc_none.ticket.is_none());
    let mut h4 =
        Handshake::new_with_resumption(config(), inputs(), CountAuth::default(), rc_none).unwrap();
    let m4 = hello(&mut h4);
    assert!(parse(&m4).ext(41).is_none() && parse(&m4).ext(45).is_none());

    // ---- the server's answer is checked (RFC 9846 section 4.3.11).
    let hs = |t: u64| resumed(ticket_a().0, t, 0x1301);
    let psk_a = ticket_a().1;
    let (mut h, s, ch, _) = hs(2_000);
    let p = psk_params(&s, &ch, 1);
    assert_eq!(
        alert_of(h.handle_message(&p.encode())),
        Alert::IllegalParameter,
        "selected_identity out of range"
    );
    let (mut h, s, ch, _) = hs(2_000);
    let mut p = psk_params(&s, &ch, 0);
    p.extensions.retain(|(t, _)| *t != 51);
    assert_eq!(
        alert_of(h.handle_message(&p.encode())),
        Alert::IllegalParameter,
        "no key_share although only psk_dhe_ke was offered"
    );
    let (mut h, s, ch, _) = resumed(ticket_a().0, 2_000, 0x1302);
    let p = psk_params(&s, &ch, 0);
    assert_eq!(
        alert_of(h.handle_message(&p.encode())),
        Alert::IllegalParameter,
        "a suite whose hash is not the PSK's"
    );
    let mut h = Handshake::new(config(), inputs(), CountAuth::default()).unwrap();
    let m = hello(&mut h);
    let mut s = Server::new(0x1301, 0x001d);
    let ch = s.take_client_hello(&m);
    assert_eq!(
        alert_of(h.handle_message(&psk_params(&s, &ch, 0).encode())),
        Alert::UnsupportedExtension,
        "a selection when nothing was offered"
    );
    let accepted = || {
        let (mut h, mut s, ch, _) = hs(2_000);
        let sh = accept_psk(&mut s, &ch, &psk_a);
        h.handle_message(&sh).unwrap();
        (h, s)
    };
    let (mut h, mut s) = accepted();
    let cert = s.certificate(&fake_chain());
    assert_eq!(alert_of(h.handle_message(&cert)), Alert::UnexpectedMessage);
    let (mut h, mut s) = accepted();
    let ee = s.encrypted_extensions(&[(42, vec![])]);
    assert_eq!(alert_of(h.handle_message(&ee)), Alert::UnsupportedExtension);
    // RFC 9973 section 5: `tls_cert_with_extern_psk` belongs in the hellos only.
    let (mut h, mut s) = accepted();
    let ee = s.encrypted_extensions(&[(33, vec![])]);
    assert_eq!(alert_of(h.handle_message(&ee)), Alert::IllegalParameter);
    let (mut h, mut s) = accepted();
    h.handle_message(&s.encrypted_extensions(&[])).unwrap();
    let mut fin = s.finished();
    fin[10] ^= 1;
    assert_eq!(alert_of(h.handle_message(&fin)), Alert::DecryptError);
    assert!(h.secrets().exporter_secret().is_none());
    // A server that derived another PSK is caught at its Finished.
    let (mut h, mut s, ch, _) = hs(2_000);
    let sh = accept_psk(&mut s, &ch, &[9; 32]);
    h.handle_message(&sh).unwrap();
    h.handle_message(&s.encrypted_extensions(&[])).unwrap();
    assert_eq!(
        alert_of(h.handle_message(&s.finished())),
        Alert::DecryptError
    );

    // ---- configuration: psk_ke is offered only when the caller lists it (decision D23, tests/psk_early.rs), an unknown
    // mode is refused, the name must match, an unusable ticket is not offered.
    let mut c = config();
    c.extensions
        .push(ClientExtension::PskKeyExchangeModes(vec![0, 1]));
    assert!(new_resumed(c, ticket_a().0).is_ok());
    let mut c = config();
    c.extensions
        .push(ClientExtension::PskKeyExchangeModes(vec![0, 2]));
    assert!(matches!(
        new_resumed(c, ticket_a().0),
        Err(Error::Invalid(_))
    ));
    let mut c = config();
    c.server_name = Some("other.test".into());
    assert!(new_resumed(c, ticket_a().0).is_err());
    let mut c = config();
    c.server_name = None;
    assert!(new_resumed(c, ticket_a().0).is_err());
    let mut c = config();
    c.extensions
        .insert(0, ClientExtension::PskKeyExchangeModes(vec![1]));
    let mut hh = new_resumed(c, ticket_a().0).unwrap();
    let chm = parse(&hello(&mut hh));
    assert_eq!(chm.extensions[0].0, 45, "the caller's own entry is kept");
    assert_eq!(chm.extensions.last().unwrap().0, 41);
    assert_eq!(chm.extensions.iter().filter(|(t, _)| *t == 45).count(), 1);
    // A ticket past its lifetime (3600 s after 1 s) is not offered, and a server that selects it is refused.
    let (mut h, s, ch, _) = resumed(ticket_a().0, 1_000 + 3_600_001, 0x1301);
    assert!(ch.ext(41).is_none());
    assert_eq!(
        alert_of(h.handle_message(&psk_params(&s, &ch, 0).encode())),
        Alert::UnsupportedExtension
    );
    // A ticket whose hash no offered suite has is not offered either.
    let (t384, _) = mk_ticket(KdfHash::Sha384, 0x1302, &[1], &[1; 16], 60, 1, 1_000);
    let mut c = config();
    c.cipher_suites = vec![tlskit::tls13::CipherSuite::AES_128_GCM_SHA256];
    let mut hh = new_resumed(c, t384).unwrap();
    assert!(parse(&hello(&mut hh)).ext(41).is_none());
}
/// TLS 1.2 abbreviated handshakes through the engine: by session id and by ticket, the reversed order of the
/// `ChangeCipherSpec` and Finished messages, fresh randoms with the stored main secret, the key block and the
/// Finished messages checked against the scripted server's independent PRF. The fallback, the extended main
/// secret aborts, ticket expiry and the store are in `tests/tls12_resume.rs`.
#[test]
#[allow(clippy::too_many_lines)] // one scenario table, by id and by ticket, over three suites
fn tls12_session_resumption() {
    use tls12_resume_support::*;
    use tls12_support::{P256, P384, X25519, random, suite_sha384};
    use tlskit::tls12::{Handshake, Resume12};
    let policy = Policy12::default();
    for (suite, group) in [(0xc02b_u16, X25519), (0xc030, P256), (0xcca9, P384)] {
        let sha384 = suite_sha384(suite);
        for by_ticket in [false, true] {
            let mut store = MemorySessionStore::new(4, policy);
            let first = if by_ticket {
                FullOpts {
                    sid: vec![],
                    ticket: Some((b"ticket-one".to_vec(), 3600)),
                    ..FullOpts::default()
                }
            } else {
                FullOpts::default()
            };
            let mut c1 = full(
                suite,
                group,
                Resume12::new(policy, 1_000).with_tickets(by_ticket),
                1,
                first,
            );
            assert!(!c1.hs.resumed());
            let h1 = parse_hello(&c1.ch);
            assert_eq!(h1.ext(SESSION_TICKET).is_some(), by_ticket);
            c1.hs.update_store(&mut store, 1_000);
            assert_eq!(store.session_count(), 1);
            let s = store.get12(NAME, 1_001).unwrap();
            assert_eq!(s.session_id.is_empty(), by_ticket);
            let saved = c1.saved.clone();

            let r = Resume12::from_store(&mut store, NAME, policy, 2_000).with_tickets(by_ticket);
            let (mut hs2, ch2) =
                Handshake::new_resuming(cfg_ems(suite, true), random(2), r).unwrap();
            let h2 = parse_hello(&ch2);
            assert!(
                h2.ext(0x0017).is_some(),
                "the extension is repeated (RFC 7627 section 5.3)"
            );
            if by_ticket {
                assert_eq!(h2.ext(SESSION_TICKET), Some(&b"ticket-one".to_vec()));
                assert_eq!(
                    h2.sid.len(),
                    32,
                    "a client-chosen id lets the echo tell resumption"
                );
            } else {
                assert_eq!(h2.sid, vec![0xaa; 32]);
                assert!(h2.ext(SESSION_TICKET).is_none());
            }
            assert_ne!(
                h2.random, c1.server.client_random,
                "a fresh ClientHello.random"
            );
            let mut o = ResumeOpts::new(&saved);
            if by_ticket {
                o.renew = Some((b"ticket-two".to_vec(), 3600));
            }
            assert_ne!(
                o.server_random, c1.server.random,
                "a fresh ServerHello.random"
            );
            let done = drive_resume(&mut hs2, &ch2, &saved, &o).unwrap();
            // The server sent ChangeCipherSpec and Finished first; the client answers: its CCS, the write keys,
            // its Finished, then the handshake is established.
            assert_eq!(
                done.shape,
                ["ccs", "write_keys", "handshake", "established"]
            );
            assert_eq!(
                done.client_finished,
                tls12_support::hs(20, &done.expected_finished)
            );
            assert_eq!(done.read_keys.key(), done.kb.server.0.as_slice());
            assert_eq!(done.read_keys.fixed_iv(), done.kb.server.1.as_slice());
            assert_eq!(done.write_keys.key(), done.kb.client.0.as_slice());
            assert_eq!(done.write_keys.fixed_iv(), done.kb.client.1.as_slice());
            let old = key_block(
                suite,
                &saved.master,
                &c1.server.client_random,
                &c1.server.random,
            );
            assert_ne!(
                old.client.0, done.kb.client.0,
                "the key block uses the fresh randoms"
            );
            assert!(hs2.resumed() && hs2.accepts_application_data());
            assert!(hs2.extended_master_secret());
            // The exporter of the resumed connection: the stored main secret, this connection's randoms.
            let got = hs2
                .export_keying_material(b"EXPERIMENTAL resumed", Some(b"x"), 48)
                .unwrap();
            assert_eq!(
                got,
                reference_export(
                    sha384,
                    &saved.master,
                    &done.client_random,
                    &done.server_random,
                    b"EXPERIMENTAL resumed",
                    Some(b"x"),
                    48
                )
            );
            // The session to keep: the same main secret and id, with the renewed ticket when one came.
            let s2 = hs2.session().unwrap();
            assert_eq!(s2.main_secret.as_bytes(), saved.master.as_slice());
            assert_eq!(s2.session_id, s.session_id);
            if by_ticket {
                assert_eq!(s2.ticket.as_ref().unwrap().as_bytes(), b"ticket-two");
            }
            hs2.update_store(&mut store, 2_000);
            assert_eq!(store.session_count(), 1);
        }
    }
}

/// ClientHello2 after a HelloRetryRequest: the binder transcript is message_hash(ClientHello1), the
/// HelloRetryRequest and the truncated ClientHello2 (RFC 9846 section 4.3.11.2); the ticket age is recomputed, a PSK
/// of another hash is dropped, and the client uses the SessionStore for received and offered tickets.
#[test]
fn engines_use_resume_building_blocks() {
    // ---- HelloRetryRequest for secp256r1 with the PSK kept.
    let (t, psk) = ticket_a();
    let mut h = new_resumed_at(t, 6_000);
    let m1 = hello(&mut h);
    let mut s = Server::new(0x1301, 0x0017);
    let ch1 = s.take_client_hello(&m1);
    let (trunc1, ids1, b1) = split_offer(&m1, &ch1);
    assert_eq!(ids1[0].1, 5_000 + 0x0102_0304);
    assert_eq!(b1, [binder_ref(Alg::S256, &psk, &[], &trunc1)]);
    let hrr = s.hello_retry_request(&ch1, Some(0x0017), None);
    // The prefix the server hashes: message_hash(ClientHello1) then the HelloRetryRequest.
    let prefix = s.transcript.clone();
    assert_eq!(prefix[..4], [254, 0, 0, 32]);
    assert_eq!(prefix.len(), 4 + 32 + hrr.len());
    h.set_time_ms(6_250);
    h.handle_message(&hrr).unwrap();
    let m2 = hello(&mut h);
    let ch2 = s.take_client_hello(&m2);
    let (trunc2, ids2, b2) = split_offer(&m2, &ch2);
    assert_eq!(ids2[0].0, vec![0xa1; 40]);
    assert_eq!(ids2[0].1, 5_250 + 0x0102_0304, "the age is recomputed");
    assert_eq!(b2, [binder_ref(Alg::S256, &psk, &prefix, &trunc2)]);
    // Every other transcript choice gives another binder.
    assert_ne!(b2, [binder_ref(Alg::S256, &psk, &[], &trunc2)]);
    let naive = [m1.clone(), hrr.clone()].concat();
    assert_ne!(b2, [binder_ref(Alg::S256, &psk, &naive, &trunc2)]);
    assert_ne!(b2, b1);
    assert!(ch2.ext(42).is_none() && ch2.ext(45) == Some(&[1u8, 1][..]));
    assert_eq!(ch2.shares().len(), 1);
    // The server accepts; its transcript (message_hash, HRR, ClientHello2, ServerHello) gives the client's keys.
    let sh = accept_psk(&mut s, &ch2, &psk);
    h.handle_message(&sh).unwrap();
    assert!(h.is_resumed());
    assert_eq!(
        h.secrets().client_handshake_traffic_secret().unwrap(),
        s.c_hs
    );
    for m in resumed_flight(&mut s) {
        h.handle_message(&m).unwrap();
    }
    assert!(h.is_connected());
    assert_eq!(h.authenticator().calls, 0);
    assert_eq!(h.secrets().master_secret().unwrap(), s.master_secret);
    assert_eq!(h.secrets().exporter_secret().unwrap(), s.exporter);
    let cfin = s.expected_client_finished();
    assert!(
        drain(&mut h)
            .iter()
            .any(|a| matches!(a, Action::SendHandshake { message, .. } if *message == cfin))
    );

    // ---- a HelloRetryRequest that chooses a SHA-384 suite: the SHA-256 PSK is dropped, then a full handshake.
    let mut h = new_resumed_at(ticket_a().0, 6_000);
    let m1 = hello(&mut h);
    let mut s = Server::new(0x1302, 0x0017);
    let ch1 = s.take_client_hello(&m1);
    assert!(ch1.ext(41).is_some());
    h.handle_message(&s.hello_retry_request(&ch1, Some(0x0017), None))
        .unwrap();
    let ch2 = s.take_client_hello(&hello(&mut h));
    assert!(ch2.ext(41).is_none(), "the SHA-256 PSK is removed");
    assert_eq!(ch2.ext(45), Some(&[1u8, 1][..]), "the modes stay");
    h.handle_message(&s.server_hello(&ch2)).unwrap();
    assert!(!h.is_resumed());
    for m in s.flight(&fake_chain()) {
        h.handle_message(&m).unwrap();
    }
    assert!(h.is_connected());
    assert_eq!(h.authenticator().calls, 1);
    assert_eq!(h.secrets().exporter_secret().unwrap(), s.exporter);
    // A server that selects the dropped PSK anyway is refused.
    let mut bad = new_resumed_at(ticket_a().0, 6_000);
    let mb = hello(&mut bad);
    let mut sb = Server::new(0x1302, 0x0017);
    let chb = sb.take_client_hello(&mb);
    bad.handle_message(&sb.hello_retry_request(&chb, Some(0x0017), None))
        .unwrap();
    let chb2 = sb.take_client_hello(&hello(&mut bad));
    assert_eq!(
        alert_of(bad.handle_message(&psk_params(&sb, &chb2, 0).encode())),
        Alert::IllegalParameter
    );

    // ---- a ticket that expires between the two ClientHellos is dropped from ClientHello2, and selecting it is refused.
    let (t60, _) = mk_ticket(KdfHash::Sha256, 0x1301, &[1], &[0xf1; 16], 60, 1, 1_000);
    let mut h = new_resumed_at(t60, 30_000);
    let m1 = hello(&mut h);
    let mut s = Server::new(0x1301, 0x0017);
    let ch1 = s.take_client_hello(&m1);
    assert!(ch1.ext(41).is_some());
    let hrr = s.hello_retry_request(&ch1, Some(0x0017), None);
    h.set_time_ms(62_000);
    h.handle_message(&hrr).unwrap();
    let ch2 = s.take_client_hello(&hello(&mut h));
    assert!(ch2.ext(41).is_none());
    assert_eq!(
        alert_of(h.handle_message(&psk_params(&s, &ch2, 0).encode())),
        Alert::IllegalParameter
    );

    // ---- the Client over records stores the NewSessionTicket and offers it again from the store.
    let mut rcn = record_full(
        0x1301,
        ResumeConfig {
            ticket: None,
            now_ms: 0,
            store_tickets: true,
        },
    );
    let psk = ticket_psk(&mut rcn.s, &rcn.cfin, &[4, 2]);
    let mut out = Vec::new();
    rcn.tx
        .write(
            ContentType::Handshake,
            &new_session_ticket(3600, 77, &[4, 2], &[0xee; 24], None),
            &mut out,
        )
        .unwrap();
    rcn.c.handle_input_at(&out, 2_000).unwrap();
    let mut store = MemorySessionStore::new(2, Policy12::default());
    assert_eq!(rcn.c.store_tickets(&mut store, 2_000), 1);
    assert_eq!(rcn.c.store_tickets(&mut store, 2_000), 0);
    assert_eq!(store.ticket_count(), 1);
    let mut c2 = Client::new_with_resumption(
        config(),
        inputs(),
        CountAuth::default(),
        ResumeConfig::from_store(&mut store, "example.test", 3_500),
    )
    .unwrap();
    assert_eq!(store.ticket_count(), 0, "single use");
    let recs = read_all(&mut psk_server::client_rx(), &c2.take_output());
    let ch = parse(&recs[0].1);
    let (trunc, ids, b) = split_offer(&recs[0].1, &ch);
    assert_eq!(ids, [(vec![0xee; 24], 1_500 + 77)]);
    assert_eq!(b, [binder_ref(Alg::S256, &psk, &[], &trunc)]);
    assert!(
        ResumeConfig::from_store(&mut store, "example.test", 3_600)
            .ticket
            .is_none()
    );
}

fn new_resumed_at(t: Ticket13, now_ms: u64) -> Handshake<CountAuth> {
    Handshake::new_with_resumption(config(), inputs(), CountAuth::default(), rc(t, now_ms)).unwrap()
}
#[test]
fn tls13_new_session_ticket_storage() {
    let n = nst();
    assert_eq!(n.lifetime, 30);
    assert_eq!(n.age_add, RFC8448_AGE_ADD);
    assert_eq!(n.nonce, [0, 0]);
    assert_eq!(n.ticket.len(), 0xb2);
    assert_eq!(&n.ticket[..4], [0x2c, 0x03, 0x5d, 0x82]);

    let secret = unhex(RFC8448_RESUMPTION_SECRET);
    let t = Ticket13::new(
        &n,
        &secret,
        KdfHash::Sha256,
        0x1301,
        "server",
        RFC8448_NOW_MS,
    )
    .unwrap()
    .expect("nonzero lifetime");
    assert_eq!(hex(t.psk()), hex(&unhex(RFC8448_PSK)));
    assert_eq!(t.identity(), n.ticket);
    assert_eq!(t.suite(), 0x1301);
    assert_eq!(t.hash(), KdfHash::Sha256);
    assert_eq!(t.server_name(), "server");
    assert_eq!(t.lifetime_secs(), 30);

    // Debug redacts the PSK and the ticket octets.
    let d = format!("{t:?}");
    assert!(!d.contains("4ecd0eb6"), "{d}");
    assert!(!d.contains("78, 205"), "{d}");
    assert!(!d.contains("44, 3, 93"), "{d}");
    assert!(d.contains("psk: Secret(32 octets)"), "{d}");
    assert_eq!(
        format!("{:?}", Secret::new(vec![1, 2, 3])),
        "Secret(3 octets)"
    );
    assert!(!format!("{n:?}").contains("44, 3, 93"));

    // A lifetime of zero: discard at once.
    let mut zero = n.clone();
    zero.lifetime = 0;
    assert!(
        Ticket13::new(&zero, &secret, KdfHash::Sha256, 0x1301, "server", 0)
            .unwrap()
            .is_none()
    );
    // More than 7 days is clamped to 7 days.
    let mut long = n.clone();
    long.lifetime = u32::MAX;
    let t = Ticket13::new(&long, &secret, KdfHash::Sha256, 0x1301, "server", 0)
        .unwrap()
        .unwrap();
    assert_eq!(t.lifetime_secs(), MAX_TICKET_LIFETIME_SECS);
    assert_eq!(MAX_TICKET_LIFETIME_SECS, 7 * 24 * 3600);
    // A resumption secret of the wrong length for the hash is refused.
    assert!(Ticket13::new(&n, &secret[..31], KdfHash::Sha256, 0x1301, "s", 0).is_err());
    assert!(Ticket13::new(&n, &secret, KdfHash::Sha384, 0x1302, "s", 0).is_err());
}

#[test]
fn tls13_new_session_ticket_decode_rejects_malformed() {
    let body = unhex(RFC8448_NST);
    let body = &body[4..];
    // Every proper prefix is truncated or invalid, never a panic and never accepted.
    for n in 0..body.len() {
        assert!(NewSessionTicket::decode(&body[..n]).is_err(), "prefix {n}");
    }
    // Trailing octets.
    let mut extra = body.to_vec();
    extra.push(0);
    assert!(NewSessionTicket::decode(&extra).is_err());
    // An empty ticket: lifetime, age_add, empty nonce, empty ticket, no extensions.
    let empty = [0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 0, 0];
    assert!(matches!(
        NewSessionTicket::decode(&empty),
        Err(Error::Invalid(_))
    ));
    // Minimal valid: one-octet ticket, no extensions.
    let ok = [0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 1, 0xaa, 0, 0];
    let n = NewSessionTicket::decode(&ok).unwrap();
    assert_eq!((n.lifetime, n.age_add, n.ticket), (1, 2, vec![0xaa]));
    // An unknown extension is framed and ignored (type ff fe, 2 octets of body) ...
    let ext = [
        0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 1, 0xaa, 0, 6, 0xff, 0xfe, 0, 2, 9, 9,
    ];
    assert!(NewSessionTicket::decode(&ext).is_ok());
    // ... but a stray fragment in the block, or a body longer than the block, is a framing error.
    let ext = [
        0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 1, 0xaa, 0, 8, 0xff, 0xfe, 0, 2, 9, 9, 0xff, 0xfd,
    ];
    assert!(NewSessionTicket::decode(&ext).is_err());
    let ext = [
        0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 1, 0xaa, 0, 6, 0xff, 0xfe, 0, 3, 9, 9,
    ];
    assert!(NewSessionTicket::decode(&ext).is_err());
}

#[test]
fn rfc8448_resumption_binder() {
    let psk = unhex(RFC8448_PSK);
    let secret = unhex(RFC8448_RESUMPTION_SECRET);

    // resumption_secret + nonce -> PSK (RFC 8448 section 3 "tls13 resumption").
    let derived = resumption_psk::<Sha256>(&secret, &[0, 0]).unwrap();
    assert_eq!(derived.as_bytes(), &psk[..]);
    // A different nonce gives a different PSK (section 4.7.1: one PSK per ticket).
    assert_ne!(
        resumption_psk::<Sha256>(&secret, &[0, 1])
            .unwrap()
            .as_bytes(),
        &psk[..]
    );

    // PSK -> binder_key (RFC 8448 section 4: the PRK of the binder "finished" step).
    let bk = resumption_binder_key::<Sha256>(&psk).unwrap();
    assert_eq!(bk.as_bytes(), &unhex(RFC8448_BINDER_KEY)[..]);

    // finished_key = HKDF-Expand-Label(binder_key, "finished", "", 32) (RFC 8448 section 4 "expanded").
    let mut fk = [0u8; 32];
    hkdf::expand_label::<Sha256>(bk.as_bytes(), b"finished", b"", &mut fk).unwrap();
    assert_eq!(fk.to_vec(), unhex(RFC8448_FINISHED_KEY));

    // The truncated `ClientHello` is the first 477 octets; its hash is the published "binder hash".
    let ch = trace_client_hello();
    let (ext_header, ext_body) = psk_extension(&ch);
    let truncated = &ch[..477];
    assert_eq!(
        Sha256::digest(truncated).as_bytes(),
        &unhex(RFC8448_BINDER_HASH)[..]
    );
    // The binders list (length prefix included) is the 35 octets that truncation removes.
    let dec = decode_offered_psks(ext_body).unwrap();
    assert_eq!(ext_header + 4 + dec.binders_offset, 477);
    assert_eq!(ch.len() - 477, 2 + 1 + 32);

    // Binder from the transcript hash, and from the truncated `ClientHello` directly.
    let b =
        binder_from_transcript_hash::<Sha256>(bk.as_bytes(), &unhex(RFC8448_BINDER_HASH)).unwrap();
    assert_eq!(b.as_bytes(), &unhex(RFC8448_BINDER)[..]);
    let b = psk_binder::<Sha256>(&psk, &[], truncated).unwrap();
    assert_eq!(b.as_bytes(), &unhex(RFC8448_BINDER)[..]);
    // The transcript prefix and the truncated message are just concatenated before hashing.
    let b = psk_binder::<Sha256>(&psk, &truncated[..100], &truncated[100..]).unwrap();
    assert_eq!(b.as_bytes(), &unhex(RFC8448_BINDER)[..]);
    // ... and a different prefix (as after a `HelloRetryRequest`) changes the binder.
    let b = psk_binder::<Sha256>(&psk, &[1], truncated).unwrap();
    assert_ne!(b.as_bytes(), &unhex(RFC8448_BINDER)[..]);

    // The binder in the trace is the one in the sent `ClientHello`.
    assert_eq!(dec.binders, vec![unhex(RFC8448_BINDER)]);
    verify_psk_binder::<Sha256>(&psk, &[], truncated, &dec.binders[0]).unwrap();
    // A flipped bit, a short binder and a wrong PSK are refused with decrypt_error.
    let mut bad = dec.binders[0].clone();
    bad[31] ^= 1;
    assert_eq!(
        verify_psk_binder::<Sha256>(&psk, &[], truncated, &bad),
        Err(Error::Alert(Alert::DecryptError))
    );
    assert!(verify_psk_binder::<Sha256>(&psk, &[], truncated, &bad[..31]).is_err());
    let mut other = psk.clone();
    other[0] ^= 1;
    assert!(verify_psk_binder::<Sha256>(&other, &[], truncated, &dec.binders[0]).is_err());
    // Length checks.
    assert!(resumption_binder_key::<Sha256>(&psk[..31]).is_err());
    assert!(resumption_psk::<Sha256>(&secret[..31], &[]).is_err());
    assert!(binder_from_transcript_hash::<Sha256>(bk.as_bytes(), &[0; 31]).is_err());

    // The identity in the trace is the ticket of section 3 and its age is 6 ms plus the ticket_age_add.
    let n = nst();
    assert_eq!(dec.identities.len(), 1);
    assert_eq!(dec.identities[0].0, n.ticket);
    assert_eq!(dec.identities[0].1, 0xfad6_aacb);
    assert_eq!(obfuscate_age(6, n.age_add), 0xfad6_aacb);
    assert_eq!(deobfuscate_age(0xfad6_aacb, n.age_add), 6);

    // Rebuilding the extension from the ticket reproduces the trace byte for byte (the flights that do not
    // depend on 0-RTT, which this crate never sends: decision D5).
    let mut offer = OfferedPsks::encode(
        &[PskIdentity {
            identity: &n.ticket,
            obfuscated_age: 0xfad6_aacb,
        }],
        &[32],
    )
    .unwrap();
    assert_eq!(offer.binders_offset(), dec.binders_offset);
    assert_eq!(offer.binders_wire_len(), 35);
    assert_eq!(
        &offer.as_bytes()[..offer.binders_offset()],
        &ext_body[..dec.binders_offset]
    );
    offer.set_binders(&[&unhex(RFC8448_BINDER)]).unwrap();
    assert_eq!(offer.as_bytes(), ext_body);
    // psk_key_exchange_modes: the trace sends `01 01` (psk_dhe_ke only).
    let modes = encode_psk_key_exchange_modes(&[PskKeyExchangeMode::PskDheKe]).unwrap();
    assert_eq!(modes, [1, 1]);
    assert!(
        ch.windows(6)
            .any(|w| w == [0x00, 0x2d, 0x00, 0x02, 0x01, 0x01])
    );
}

#[test]
fn tls13_binder_sha384_follows_the_formulas() {
    // No published SHA-384 resumption vector was read: this re-derives the section 7.1 and 4.5.3 formulas with
    // the hkdf and hmac primitives directly and compares (unverified against an outside implementation).
    let rs: Vec<u8> = (0..48u8).collect();
    let psk = resumption_psk::<Sha384>(&rs, b"n").unwrap();
    assert_eq!(psk.len(), 48);
    let mut expect = [0u8; 48];
    hkdf::expand_label::<Sha384>(&rs, b"resumption", b"n", &mut expect).unwrap();
    assert_eq!(psk.as_bytes(), &expect[..]);

    let early = hkdf::extract::<Sha384>(&[0u8; 48], psk.as_bytes());
    let bk = hkdf::derive_secret::<Sha384>(
        early.as_bytes(),
        b"res binder",
        Sha384::digest(b"").as_bytes(),
    )
    .unwrap();
    assert_eq!(
        resumption_binder_key::<Sha384>(psk.as_bytes())
            .unwrap()
            .as_bytes(),
        bk.as_bytes()
    );
    let msg = b"truncated client hello octets";
    let th = Sha384::digest(msg);
    let mut fk = [0u8; 48];
    hkdf::expand_label::<Sha384>(bk.as_bytes(), b"finished", b"", &mut fk).unwrap();
    let want = Hmac::<Sha384>::mac(&fk, th.as_bytes());
    let got = psk_binder::<Sha384>(psk.as_bytes(), &[], msg).unwrap();
    assert_eq!(got.as_bytes(), want.as_bytes());
    assert_eq!(got.len(), KdfHash::Sha384.len());
    assert_eq!(KdfHash::Sha256.len(), 32);
}

#[test]
fn tls13_ticket_age_and_lifetime() {
    let n = nst();
    let secret = unhex(RFC8448_RESUMPTION_SECRET);
    let t = Ticket13::new(
        &n,
        &secret,
        KdfHash::Sha256,
        0x1301,
        "server",
        RFC8448_NOW_MS,
    )
    .unwrap()
    .unwrap();
    // Age counts from receipt, in milliseconds; the obfuscation adds ticket_age_add modulo 2^32.
    assert_eq!(t.obfuscated_age(RFC8448_NOW_MS + 6).unwrap(), 0xfad6_aacb);
    assert_eq!(t.age_ms(RFC8448_NOW_MS + 6), Some(6));
    // Lifetime 30 s: usable at exactly 30 000 ms, not at 30 001 (clients MUST NOT use older tickets).
    assert!(!t.is_expired(RFC8448_NOW_MS + 30_000));
    assert!(t.obfuscated_age(RFC8448_NOW_MS + 30_000).is_ok());
    assert!(t.is_expired(RFC8448_NOW_MS + 30_001));
    assert!(t.obfuscated_age(RFC8448_NOW_MS + 30_001).is_err());
    // A clock that went backwards past receipt: no age, expired, refused.
    assert_eq!(t.age_ms(RFC8448_NOW_MS - 1), None);
    assert!(t.is_expired(RFC8448_NOW_MS - 1));
    assert!(t.obfuscated_age(RFC8448_NOW_MS - 1).is_err());
    // Wrap-around modulo 2^32.
    assert_eq!(obfuscate_age(10, u32::MAX - 4), 5);
    assert_eq!(deobfuscate_age(5, u32::MAX - 4), 10);
    // A ticket of the maximum 7 days is usable for 7 days and not a millisecond longer, whatever the server said.
    let mut long = n.clone();
    long.lifetime = 1_000_000_000;
    let t = Ticket13::new(&long, &secret, KdfHash::Sha256, 0x1301, "server", 5)
        .unwrap()
        .unwrap();
    let week_ms = 7 * 24 * 3600 * 1000u64;
    assert!(t.obfuscated_age(5 + week_ms).is_ok());
    assert!(t.obfuscated_age(5 + week_ms + 1).is_err());
    // The largest age is 604 800 000 ms, well inside 32 bits.
    assert_eq!(
        t.obfuscated_age(5 + week_ms).unwrap(),
        obfuscate_age(u32::try_from(week_ms).unwrap(), n.age_add)
    );
}

#[test]
fn tls13_offered_psks_extension() {
    let a = [0x11u8; 5];
    let b = [0x22u8; 300];
    let mut o = OfferedPsks::encode(
        &[
            PskIdentity {
                identity: &a,
                obfuscated_age: 1,
            },
            PskIdentity {
                identity: &b,
                obfuscated_age: 0xdead_beef,
            },
        ],
        &[32, 48],
    )
    .unwrap();
    // identities: 2 + (2+5+4) + (2+300+4); binders: 2 + (1+32) + (1+48).
    assert_eq!(o.binders_offset(), 2 + 11 + 306);
    assert_eq!(o.binders_wire_len(), 2 + 33 + 49);
    assert_eq!(
        o.as_bytes().len(),
        o.binders_offset() + o.binders_wire_len()
    );
    // Placeholders are zero, then replaced; wrong counts or lengths are refused.
    let zeros = decode_offered_psks(o.as_bytes()).unwrap();
    assert!(zeros.binders.iter().flatten().all(|&x| x == 0));
    let b1 = [0xa1u8; 32];
    let b2 = [0xb2u8; 48];
    assert!(o.set_binders(&[&b1]).is_err());
    assert!(o.set_binders(&[&b1, &b1]).is_err());
    o.set_binders(&[&b1, &b2]).unwrap();
    let d: DecodedOfferedPsks = decode_offered_psks(o.as_bytes()).unwrap();
    assert_eq!(
        d.identities,
        vec![(a.to_vec(), 1), (b.to_vec(), 0xdead_beef)]
    );
    assert_eq!(d.binders, vec![b1.to_vec(), b2.to_vec()]);
    assert_eq!(d.binders_offset, o.binders_offset());

    // Encoder limits: no identities, count mismatch, empty identity, binder length outside 32..255.
    let one = PskIdentity {
        identity: &a,
        obfuscated_age: 0,
    };
    assert!(OfferedPsks::encode(&[], &[]).is_err());
    assert!(OfferedPsks::encode(&[one], &[]).is_err());
    assert!(OfferedPsks::encode(&[one], &[32, 32]).is_err());
    let empty_id = PskIdentity {
        identity: &[],
        obfuscated_age: 0,
    };
    assert!(OfferedPsks::encode(&[empty_id], &[32]).is_err());
    assert!(OfferedPsks::encode(&[one], &[31]).is_err());
    assert!(OfferedPsks::encode(&[one], &[256]).is_err());
    assert!(OfferedPsks::encode(&[one], &[255]).is_ok());
    let huge = vec![1u8; 65_535];
    let huge_id = PskIdentity {
        identity: &huge,
        obfuscated_age: 0,
    };
    assert!(OfferedPsks::encode(&[huge_id], &[32]).is_err());

    // Decoder limits: every proper prefix fails; trailing octets fail; a binder count mismatch fails.
    let enc = o.as_bytes().to_vec();
    for n in 0..enc.len() {
        assert!(decode_offered_psks(&enc[..n]).is_err(), "prefix {n}");
    }
    let mut extra = enc.clone();
    extra.push(0);
    assert!(decode_offered_psks(&extra).is_err());
    let mut two = OfferedPsks::encode(&[one, one], &[32, 32]).unwrap();
    two.set_binders(&[&b1, &b1]).unwrap();
    let mut bytes = two.as_bytes().to_vec();
    // Drop the second binder and fix the list length: one binder for two identities.
    let cut = bytes.len() - 33;
    bytes.truncate(cut);
    let at = two.binders_offset();
    bytes[at..at + 2].copy_from_slice(&33u16.to_be_bytes());
    assert!(decode_offered_psks(&bytes).is_err());

    // psk_key_exchange_modes.
    assert_eq!(
        encode_psk_key_exchange_modes(&[PskKeyExchangeMode::PskKe, PskKeyExchangeMode::PskDheKe])
            .unwrap(),
        [2, 0, 1]
    );
    assert!(encode_psk_key_exchange_modes(&[]).is_err());
}

#[test]
fn tls13_selected_identity_checks() {
    use KdfHash::{Sha256, Sha384};
    let hashes = [Sha256, Sha384];
    // In range, hash matches, key_share present.
    assert_eq!(
        check_selected_identity(0, &hashes, Sha256, true, true),
        Ok(0)
    );
    assert_eq!(
        check_selected_identity(1, &hashes, Sha384, true, true),
        Ok(1)
    );
    let bad = Err(Error::Alert(Alert::IllegalParameter));
    // Out of range (also u16::MAX and exactly the count).
    assert_eq!(check_selected_identity(2, &hashes, Sha256, true, true), bad);
    assert_eq!(
        check_selected_identity(u16::MAX, &hashes, Sha256, true, true),
        bad
    );
    // The suite's hash differs from the PSK's.
    assert_eq!(check_selected_identity(0, &hashes, Sha384, true, true), bad);
    assert_eq!(check_selected_identity(1, &hashes, Sha256, true, true), bad);
    // A key_share is required (psk_dhe_ke) and absent; with psk_ke it is not required.
    assert_eq!(
        check_selected_identity(0, &hashes, Sha256, true, false),
        bad
    );
    assert_eq!(
        check_selected_identity(0, &hashes, Sha256, false, false),
        Ok(0)
    );
}

fn ticket(name: &str, nonce: u8, lifetime: u32, at: u64) -> Ticket13 {
    let n = NewSessionTicket {
        lifetime,
        age_add: 7,
        nonce: vec![nonce],
        ticket: vec![nonce; 4],
    };
    Ticket13::new(&n, &[9u8; 32], KdfHash::Sha256, 0x1301, name, at)
        .unwrap()
        .unwrap()
}

#[test]
fn session_store_single_use_and_bounds() {
    let mut s = MemorySessionStore::new(2, Policy12::default());
    s.insert(ticket("a.example", 1, 100, 0), 0);
    s.insert(ticket("A.Example", 2, 100, 10), 10);
    // Case-insensitive; the newest ticket for the name is taken first and a ticket is handed out once.
    let t = s.take("a.EXAMPLE", 20).unwrap();
    assert_eq!(t.identity(), [2; 4]);
    let t = s.take("a.example", 20).unwrap();
    assert_eq!(t.identity(), [1; 4]);
    assert!(s.take("a.example", 20).is_none());
    assert_eq!(s.ticket_count(), 0);

    // Other names are untouched.
    s.insert(ticket("a.example", 1, 100, 0), 0);
    assert!(s.take("b.example", 1).is_none());
    assert_eq!(s.ticket_count(), 1);

    // Expired tickets are never handed out (lifetime 100 s: expired after 100 000 ms) and are purged.
    assert!(s.take("a.example", 100_001).is_none());
    assert_eq!(s.ticket_count(), 0);

    // The bound: the earliest stored ticket is evicted when full.
    s.insert(ticket("x", 1, 100, 0), 0);
    s.insert(ticket("x", 2, 100, 0), 0);
    s.insert(ticket("x", 3, 100, 0), 0);
    assert_eq!(s.ticket_count(), 2);
    assert_eq!(s.take("x", 1).unwrap().identity(), [3; 4]);
    assert_eq!(s.take("x", 1).unwrap().identity(), [2; 4]);
    assert!(s.take("x", 1).is_none());

    // A store of size zero keeps nothing.
    let mut z = MemorySessionStore::new(0, Policy12::default());
    z.insert(ticket("x", 1, 100, 0), 0);
    assert!(z.take("x", 0).is_none());
    assert_eq!(z.ticket_count(), 0);

    // The Debug of a store shows counts only.
    assert!(format!("{s:?}").contains("max_entries: 2"));
}

fn session(ems: bool) -> Session12 {
    Session12::new(&[5; 32], &[0x42; 48], 0xc02f, ems, "srv", 1_000).unwrap()
}

#[test]
fn tls12_new_session_ticket_decode() {
    // ticket_lifetime_hint 300, ticket of 3 octets.
    let t = Ticket12::decode(&[0, 0, 1, 0x2c, 0, 3, 1, 2, 3], 50)
        .unwrap()
        .unwrap();
    assert_eq!(t.as_bytes(), [1, 2, 3]);
    // A zero-length ticket means "no ticket issued".
    assert!(
        Ticket12::decode(&[0, 0, 1, 0x2c, 0, 0], 50)
            .unwrap()
            .is_none()
    );
    // Malformed: truncated at every length, trailing octets.
    let ok = [0, 0, 1, 0x2c, 0, 3, 1, 2, 3];
    for n in 0..ok.len() {
        assert!(Ticket12::decode(&ok[..n], 0).is_err(), "prefix {n}");
    }
    let mut extra = ok.to_vec();
    extra.push(0);
    assert!(Ticket12::decode(&extra, 0).is_err());
    // Expiry: hint 300 s from receipt at 50 ms.
    let p = Policy12::default();
    assert!(!t.is_expired(50 + 299_999, &p));
    assert!(t.is_expired(50 + 300_000, &p));
    assert!(t.is_expired(49, &p), "clock went backwards");
    // The policy bound wins over a long hint, and a hint of zero (unspecified) uses the policy bound.
    let short = Policy12 {
        allow_legacy_without_ems: false,
        max_age_secs: 10,
    };
    assert!(t.is_expired(50 + 10_000, &short));
    let unspecified = Ticket12::decode(&[0, 0, 0, 0, 0, 1, 9], 0)
        .unwrap()
        .unwrap();
    assert!(!unspecified.is_expired(9_999, &short));
    assert!(unspecified.is_expired(10_000, &short));
    assert!(!format!("{t:?}").contains("1, 2, 3"));
}

#[test]
fn tls12_resumed_session_checks() {
    let p = Policy12::default();
    let mut s = session(true);

    // Offer: the session id, no ticket yet; the extended main secret must be sent again.
    let o = s.offer(2_000, &p).expect("offer");
    assert_eq!(o.session_id, [5; 32]);
    assert!(o.ticket.is_none());
    assert!(o.send_extended_main_secret);
    // With a ticket the offer carries it.
    s.ticket = Ticket12::decode(&[0, 0, 1, 0x2c, 0, 2, 7, 8], 1_000).unwrap();
    let o = s.offer(2_000, &p).unwrap();
    assert_eq!(o.ticket.as_deref(), Some(&[7u8, 8][..]));
    // An expired ticket is not offered, but the id still is.
    let long = Policy12 {
        max_age_secs: 1_000_000,
        ..p
    };
    let o = s.offer(1_000 + 301_000, &long).unwrap();
    assert!(o.ticket.is_none());
    // A session expired by policy (default 86 400 s) is not offered; nor with the clock behind creation.
    assert!(s.offer(1_000 + 86_400_000, &p).is_none());
    assert!(s.offer(999, &p).is_none());
    // No id and no ticket: nothing to offer. A ticket alone is enough.
    let mut ticket_only = Session12::new(&[], &[0x42; 48], 0xc02f, true, "srv", 0).unwrap();
    assert!(ticket_only.offer(1, &p).is_none());
    ticket_only.ticket = Ticket12::decode(&[0, 0, 1, 0x2c, 0, 1, 9], 0).unwrap();
    let o = ticket_only.offer(1, &p).unwrap();
    assert!(o.session_id.is_empty() && o.ticket.is_some());

    // RFC 7627 section 5.3: a session without the extended main secret is not offered (SHOULD NOT) ...
    let legacy = session(false);
    assert!(legacy.offer(2_000, &p).is_none());
    // ... unless legacy resumption is allowed, and then the `ClientHello` does not add the extension.
    let allow = Policy12 {
        allow_legacy_without_ems: true,
        ..p
    };
    let o = legacy.offer(2_000, &allow).unwrap();
    assert!(!o.send_extended_main_secret);

    // `ServerHello` checks. Resumed = the offered non-empty id echoed.
    let id = [5u8; 32];
    assert_eq!(s.accept_server_hello(&id, &id, 0xc02f, true, &p), Ok(true));
    // Another id: the server chose a full handshake, whatever the other fields are.
    assert_eq!(
        s.accept_server_hello(&id, &[6; 32], 0xc030, false, &p),
        Ok(false)
    );
    assert_eq!(
        s.accept_server_hello(&id, &[], 0xc030, false, &p),
        Ok(false)
    );
    // An empty offered id (ticket only) is never "echoed": the engine decides from the message flow.
    assert_eq!(s.accept_server_hello(&[], &[], 0xc02f, true, &p), Ok(false));
    // Resumed with a different suite: abort.
    assert!(s.accept_server_hello(&id, &id, 0xc030, true, &p).is_err());
    // Original used the extension but the `ServerHello` drops it: abort (7627 5.3, client rule 2).
    assert!(s.accept_server_hello(&id, &id, 0xc02f, false, &p).is_err());
    assert!(
        s.accept_server_hello(&id, &id, 0xc02f, false, &allow)
            .is_err()
    );
    // Original did not use it but the `ServerHello` adds it: abort (client rule 1), even if legacy is allowed.
    assert!(
        legacy
            .accept_server_hello(&id, &id, 0xc02f, true, &p)
            .is_err()
    );
    assert!(
        legacy
            .accept_server_hello(&id, &id, 0xc02f, true, &allow)
            .is_err()
    );
    // Neither used it: only with legacy resumption allowed.
    assert!(
        legacy
            .accept_server_hello(&id, &id, 0xc02f, false, &p)
            .is_err()
    );
    assert_eq!(
        legacy.accept_server_hello(&id, &id, 0xc02f, false, &allow),
        Ok(true)
    );
    // check_resumed on its own (the ticket-only path).
    assert!(s.check_resumed(0xc02f, true, &p).is_ok());
    assert!(s.check_resumed(0xc02f, false, &p).is_err());
    assert!(s.check_resumed(0xc030, true, &p).is_err());

    // Constructor limits and redaction.
    assert!(Session12::new(&[0; 33], &[0; 48], 1, true, "x", 0).is_err());
    assert!(Session12::new(&[], &[0; 47], 1, true, "x", 0).is_err());
    assert!(Session12::new(&[], &[0; 49], 1, true, "x", 0).is_err());
    let d = format!("{s:?}");
    assert!(!d.contains("66, 66"), "{d}");
    assert!(d.contains("Secret(48 octets)"), "{d}");
}

#[test]
fn tls12_session_store() {
    let p = Policy12::default();
    let mut st = MemorySessionStore::new(2, p);
    let mk =
        |name: &str, id: u8| Session12::new(&[id; 8], &[id; 48], 0xc02f, true, name, 0).unwrap();
    st.insert12(mk("a", 1), 0);
    st.insert12(mk("a", 2), 0);
    // Sessions are reusable: get returns a copy and keeps the entry; the newest comes first.
    assert_eq!(st.get12("A", 1).unwrap().session_id, [2; 8]);
    assert_eq!(st.get12("a", 1).unwrap().session_id, [2; 8]);
    assert_eq!(st.session_count(), 2);
    // Same name and id replaces.
    st.insert12(mk("a", 2), 1);
    assert_eq!(st.session_count(), 2);
    // The bound evicts the earliest.
    st.insert12(mk("b", 3), 1);
    assert_eq!(st.session_count(), 2);
    assert_eq!(st.get12("a", 1).unwrap().session_id, [2; 8]);
    // remove12 forgets exactly that id for that name.
    st.remove12("a", &[9; 8]);
    assert!(st.get12("a", 1).is_some());
    st.remove12("A", &[2; 8]);
    assert!(st.get12("a", 1).is_none());
    assert!(st.get12("b", 1).is_some());
    // Expiry by policy purges.
    assert!(st.get12("b", 86_400_000).is_none());
    assert_eq!(st.session_count(), 0);
    // Size zero keeps nothing.
    let mut z = MemorySessionStore::new(0, p);
    z.insert12(mk("a", 1), 0);
    assert!(z.get12("a", 0).is_none());
}

/// `Ticket13::from_parts` is the inverse of the accessors: a ticket written to a file by a tool and read back offers
/// exactly what the original would have (identity, PSK, obfuscated age, expiry), and refuses a malformed record.
#[test]
fn ticket13_from_parts_rebuilds_the_ticket_the_accessors_describe() {
    let (t, psk) = ticket_a();
    assert_eq!(t.age_add(), 0x0102_0304);
    assert_eq!(t.received_at_ms(), 1_000);
    let back = Ticket13::from_parts(
        t.identity(),
        t.psk(),
        t.lifetime_secs(),
        t.age_add(),
        t.received_at_ms(),
        t.suite(),
        t.hash(),
        t.server_name(),
    )
    .unwrap();
    assert_eq!(back.identity(), &[0xa1; 40][..]);
    assert_eq!(back.psk(), &psk[..]);
    assert_eq!(
        (back.suite(), back.hash(), back.server_name()),
        (0x1301, KdfHash::Sha256, "example.test")
    );
    for now in [1_000, 61_000, 3_600_000, 3_601_000, 3_602_000] {
        assert_eq!(
            back.obfuscated_age(now).ok(),
            t.obfuscated_age(now).ok(),
            "age at {now}"
        );
        assert_eq!(back.is_expired(now), t.is_expired(now), "expiry at {now}");
    }
    assert_eq!(
        back.obfuscated_age(61_000).unwrap(),
        60_000u32.wrapping_add(0x0102_0304),
        "the age is measured from the stored receipt time and obfuscated with the stored age_add"
    );
    // A lifetime beyond seven days is clamped; an empty identity or a PSK of the wrong length is refused.
    let long =
        Ticket13::from_parts(&[1], &[0; 32], u32::MAX, 0, 0, 0x1301, KdfHash::Sha256, "x").unwrap();
    assert_eq!(long.lifetime_secs(), 604_800);
    assert!(Ticket13::from_parts(&[], &[0; 32], 1, 0, 0, 0x1301, KdfHash::Sha256, "x").is_err());
    assert!(Ticket13::from_parts(&[1], &[0; 31], 1, 0, 0, 0x1301, KdfHash::Sha256, "x").is_err());
    assert!(Ticket13::from_parts(&[1], &[0; 32], 1, 0, 0, 0x1302, KdfHash::Sha384, "x").is_err());
}
