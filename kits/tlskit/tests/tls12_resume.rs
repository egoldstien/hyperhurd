//! TLS 1.2 session resumption and the exporter of the client engine, against the scripted server of
//! `tests/tls12_support` extended by `tests/tls12_resume_support`. Sources and mutation checks:
//! `docs/notes/tls12_resume.md`. The by-id and by-ticket happy paths are `resume::tls12_session_resumption`.

#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::nonminimal_bool,
    clippy::format_collect
)]

mod common;
mod tls12_resume_support;
mod tls12_support;

use tls12_resume_support::*;
use tls12_support::*;
use tlskit::resume::{MemorySessionStore, Policy12, SessionStore, Ticket12};
use tlskit::tls12::{Handshake, Resume12};
use tlskit::{Alert, Error};

const T0: u64 = 1_000;

fn policy() -> Policy12 {
    Policy12::default()
}

fn expect_abort(hs: &mut Handshake, r: Result<Done, Error>, alert: Alert) {
    assert!(r.is_err(), "the handshake must fail");
    assert_eq!(hs.take_alert(), Some(alert));
    assert!(!hs.accepts_application_data());
    assert!(hs.is_closed());
    assert!(hs.session().is_none());
}

/// A first connection by id (no tickets), its session stored; returns the scripted server's memory of it.
fn first_by_id(suite: u16, group: u16, ems: bool, store: &mut MemorySessionStore) -> Saved {
    let mut c = full(
        suite,
        group,
        Resume12::new(policy(), T0).with_tickets(false),
        1,
        FullOpts {
            ems,
            ..FullOpts::default()
        },
    );
    c.hs.update_store(store, T0);
    c.saved
}

fn second(
    suite: u16,
    ems: bool,
    store: &mut MemorySessionStore,
    p: Policy12,
    now: u64,
) -> (Handshake, Vec<u8>) {
    let r = Resume12::from_store(store, NAME, p, now).with_tickets(false);
    Handshake::new_resuming(cfg_ems(suite, ems), random(2), r).unwrap()
}

#[test]
fn resumption_is_off_by_default() {
    // A plain engine never sends session_ticket and refuses an unsolicited one and a NewSessionTicket.
    let (mut hs, ch) = start(cfg_ems(0xc02b, true), 1);
    assert!(parse_hello(&ch).ext(SESSION_TICKET).is_none());
    let mut server = Server::new(0xc02b, X25519);
    server.read_client_hello(&ch);
    let mut sh = server.default_sh();
    sh.exts.as_mut().unwrap().push((SESSION_TICKET, vec![]));
    let mut auth = TestAuth::default();
    let e = hs.handle_handshake(&encode_sh(&sh), &mut auth).unwrap_err();
    assert!(matches!(e, Error::Invalid(_)));
    assert_eq!(hs.take_alert(), Some(Alert::UnsupportedExtension));
    // A resuming engine without a cached session still offers nothing but an empty ticket request, and a
    // ClientHello without tickets is exactly the plain one.
    let (_, plain) = start(cfg_ems(0xc02b, true), 1);
    let (_, none) = Handshake::new_resuming(
        cfg_ems(0xc02b, true),
        random(1),
        Resume12::new(policy(), T0).with_tickets(false),
    )
    .unwrap();
    assert_eq!(plain, none);
    let (_, asks) = Handshake::new_resuming(
        cfg_ems(0xc02b, true),
        random(1),
        Resume12::new(policy(), T0),
    )
    .unwrap();
    let h = parse_hello(&asks);
    assert_eq!(h.ext(SESSION_TICKET), Some(&vec![]));
    assert!(h.sid.is_empty());
}

#[test]
fn fallback_to_a_full_handshake() {
    for (suite, group) in [(0xc02b, X25519), (0xc030, P256)] {
        // By id: the server answers with another session id and a full handshake.
        let mut store = MemorySessionStore::new(4, policy());
        let old = first_by_id(suite, group, true, &mut store);
        let (hs2, ch2) = second(suite, true, &mut store, policy(), T0 + 5);
        assert_eq!(parse_hello(&ch2).sid, old.sid);
        let mut c = full_from(
            hs2,
            ch2,
            suite,
            group,
            FullOpts {
                sid: vec![0xbb; 32],
                server_random: [0x44; 32],
                ..FullOpts::default()
            },
        )
        .unwrap();
        assert!(!c.hs.resumed());
        assert!(c.hs.accepts_application_data());
        assert_ne!(c.saved.master, old.master, "a new session, not the old one");
        // The new session is what the caller keeps, next to the old one.
        c.hs.update_store(&mut store, T0 + 5);
        assert_eq!(store.session_count(), 2);
        assert_eq!(
            store.get12(NAME, T0 + 6).unwrap().session_id,
            vec![0xbb; 32]
        );

        // By ticket: the server rejects the ticket and issues a new one after a full handshake (RFC 5077
        // section 3.1, figure 4).
        let mut store = MemorySessionStore::new(4, policy());
        let mut c1 = full(
            suite,
            group,
            Resume12::new(policy(), T0),
            1,
            FullOpts {
                sid: vec![],
                ticket: Some((b"first-ticket".to_vec(), 3600)),
                ..FullOpts::default()
            },
        );
        c1.hs.update_store(&mut store, T0);
        let r = Resume12::from_store(&mut store, NAME, policy(), T0 + 5);
        let (hs2, ch2) = Handshake::new_resuming(cfg_ems(suite, true), random(2), r).unwrap();
        let h = parse_hello(&ch2);
        assert_eq!(h.ext(SESSION_TICKET), Some(&b"first-ticket".to_vec()));
        let mut c2 = full_from(
            hs2,
            ch2,
            suite,
            group,
            FullOpts {
                sid: vec![],
                ticket: Some((b"second-ticket".to_vec(), 3600)),
                server_random: [0x45; 32],
                ..FullOpts::default()
            },
        )
        .unwrap();
        assert!(!c2.hs.resumed());
        let s = c2.hs.session().unwrap();
        assert_eq!(s.ticket.as_ref().unwrap().as_bytes(), b"second-ticket");
        assert_ne!(s.main_secret.as_bytes(), c1.saved.master.as_slice());
        let _ = &mut c2;
    }
}

#[test]
fn extended_main_secret_rules_abort() {
    let (suite, group) = (0xc02b, X25519);
    let mut store = MemorySessionStore::new(4, policy());
    let saved = first_by_id(suite, group, true, &mut store);

    // The session had the extension and the resumed ServerHello drops it: handshake_failure.
    let (mut hs, ch) = second(suite, true, &mut store, policy(), T0 + 1);
    let mut o = ResumeOpts::new(&saved);
    o.ems = false;
    let r = drive_resume(&mut hs, &ch, &saved, &o);
    expect_abort(&mut hs, r, Alert::HandshakeFailure);

    // The server changes the cipher suite of the session: illegal_parameter.
    let (mut hs, ch) = {
        let r = Resume12::from_store(&mut store, NAME, policy(), T0 + 1).with_tickets(false);
        let mut c = cfg_ems(suite, true);
        c.cipher_suites.push(tlskit::tls12_msg::CipherSuite(0xc02f));
        Handshake::new_resuming(c, random(2), r).unwrap()
    };
    let mut o = ResumeOpts::new(&saved);
    o.suite = Some(0xc02f);
    let r = drive_resume(&mut hs, &ch, &saved, &o);
    expect_abort(&mut hs, r, Alert::IllegalParameter);

    // A suite the connection never offered: illegal_parameter as well.
    let (mut hs, ch) = second(suite, true, &mut store, policy(), T0 + 1);
    let mut o = ResumeOpts::new(&saved);
    o.suite = Some(0xc030);
    let r = drive_resume(&mut hs, &ch, &saved, &o);
    expect_abort(&mut hs, r, Alert::IllegalParameter);

    // A legacy session (no extension), legacy resumption allowed: the ServerHello adds the extension, which we
    // did not offer: unsupported_extension.
    let mut lstore = MemorySessionStore::new(4, policy());
    let lsaved = first_by_id(suite, group, false, &mut lstore);
    let lp = Policy12 {
        allow_legacy_without_ems: true,
        ..policy()
    };
    let (mut hs, ch) = second(suite, false, &mut lstore, lp, T0 + 1);
    let mut o = ResumeOpts::new(&lsaved);
    o.ems = true;
    let r = drive_resume(&mut hs, &ch, &lsaved, &o);
    expect_abort(&mut hs, r, Alert::UnsupportedExtension);
}

#[test]
fn legacy_session_resumption_needs_the_policy() {
    let (suite, group) = (0xc02b, X25519);
    let mut store = MemorySessionStore::new(4, policy());
    let saved = first_by_id(suite, group, false, &mut store);
    // By default a session without the extended main secret is not offered: a full handshake, no session id.
    let (_, ch) = second(suite, true, &mut store, policy(), T0 + 1);
    let h = parse_hello(&ch);
    assert!(h.sid.is_empty());
    assert!(h.ext(0x0017).is_some());
    // With the policy it is offered, without the extension (see the module documentation), and resumes.
    let lp = Policy12 {
        allow_legacy_without_ems: true,
        ..policy()
    };
    let (mut hs, ch) = second(suite, false, &mut store, lp, T0 + 1);
    let h = parse_hello(&ch);
    assert_eq!(h.sid, saved.sid);
    assert!(h.ext(0x0017).is_none());
    let done = drive_resume(&mut hs, &ch, &saved, &ResumeOpts::new(&saved)).unwrap();
    assert_eq!(
        done.shape,
        ["ccs", "write_keys", "handshake", "established"]
    );
    assert!(hs.resumed());
    assert!(!hs.extended_master_secret());
    // The exporter refuses the legacy session unless asked (RFC 7627 section 5.4).
    assert!(matches!(
        hs.export_keying_material(b"EXPERIMENTAL test", None, 16),
        Err(Error::Unsupported(_))
    ));
    let k = hs
        .export_keying_material_without_ems(b"EXPERIMENTAL test", None, 16)
        .unwrap();
    assert_eq!(
        k,
        reference_export(
            false,
            &saved.master,
            &done.client_random,
            &done.server_random,
            b"EXPERIMENTAL test",
            None,
            16
        )
    );
}

#[test]
fn ticket_lifetime_expiry_with_the_caller_clock() {
    let (suite, group) = (0xc02b, X25519);
    // The ticket is received at the caller's clock 5000 (set_time), with a hint of 60 seconds. The first
    // connection starts at T0 and the clock moves before the NewSessionTicket arrives: the receipt time is the
    // last reading.
    let (mut hs, ch) =
        Handshake::new_resuming(cfg_ems(suite, true), random(1), Resume12::new(policy(), T0))
            .unwrap();
    hs.set_time(5_000);
    let c = full_from(
        hs,
        ch,
        suite,
        group,
        FullOpts {
            sid: vec![],
            ticket: Some((b"tkt".to_vec(), 60)),
            ..FullOpts::default()
        },
    )
    .unwrap();
    let mut c = c;
    let mut store = MemorySessionStore::new(4, policy());
    c.hs.update_store(&mut store, 5_000);
    let offered_at = |store: &mut MemorySessionStore, now: u64| {
        let r = Resume12::from_store(store, NAME, policy(), now);
        let (_, ch) = Handshake::new_resuming(cfg_ems(suite, true), random(3), r).unwrap();
        parse_hello(&ch)
    };
    let h = offered_at(&mut store, 5_000 + 59_999);
    assert_eq!(h.ext(SESSION_TICKET), Some(&b"tkt".to_vec()));
    assert_eq!(
        h.sid.len(),
        32,
        "a client-chosen id for a ticket-only session"
    );
    // At the hint the ticket is gone from the offer (and the store drops the session by its own policy only
    // later: the offer decides).
    let session = store.get12(NAME, 5_000 + 60_000);
    if let Some(s) = session {
        assert!(s.offer(5_000 + 60_000, &policy()).is_none());
    }
    let h = offered_at(&mut store, 5_000 + 60_000);
    assert_eq!(
        h.ext(SESSION_TICKET),
        Some(&vec![]),
        "an empty ticket asks for a new one"
    );
    assert!(h.sid.is_empty());
    // A clock that went backwards expires the ticket too.
    let h = offered_at(&mut store, 4_000);
    assert_eq!(h.ext(SESSION_TICKET), Some(&vec![]));

    // The policy bound applies whatever the hint says.
    let p = Policy12 {
        max_age_secs: 10,
        ..policy()
    };
    let mut c = full(
        suite,
        group,
        Resume12::new(p, T0),
        1,
        FullOpts {
            sid: vec![],
            ticket: Some((b"tkt2".to_vec(), 0)),
            ..FullOpts::default()
        },
    );
    let mut store = MemorySessionStore::new(4, p);
    c.hs.update_store(&mut store, T0);
    let r = Resume12::from_store(&mut store, NAME, p, T0 + 9_999);
    let (_, ch) = Handshake::new_resuming(cfg_ems(suite, true), random(3), r).unwrap();
    assert_eq!(
        parse_hello(&ch).ext(SESSION_TICKET),
        Some(&b"tkt2".to_vec())
    );
    let r = Resume12::from_store(&mut store, NAME, p, T0 + 10_000);
    let (_, ch) = Handshake::new_resuming(cfg_ems(suite, true), random(3), r).unwrap();
    assert_eq!(parse_hello(&ch).ext(SESSION_TICKET), Some(&vec![]));

    // A session by id obeys the same clock.
    let mut store = MemorySessionStore::new(4, p);
    let _ = first_by_id(suite, group, true, &mut store);
    let (_, ch) = second(suite, true, &mut store, p, T0 + 9_999);
    assert!(!parse_hello(&ch).sid.is_empty());
    let (_, ch) = second(suite, true, &mut store, p, T0 + 10_000);
    assert!(parse_hello(&ch).sid.is_empty());
}

#[test]
fn new_session_ticket_rules() {
    let (suite, group) = (0xc02b, X25519);
    let mut store = MemorySessionStore::new(4, policy());
    let saved = first_by_id(suite, group, true, &mut store);

    // A NewSessionTicket without the session_ticket extension in the ServerHello: unexpected_message.
    let (mut hs, ch) = second(suite, true, &mut store, policy(), T0 + 1);
    let mut o = ResumeOpts::new(&saved);
    o.nst_raw = Some([&[0, 0, 0, 5][..], &vec16(b"abc")].concat());
    let r = drive_resume(&mut hs, &ch, &saved, &o);
    expect_abort(&mut hs, r, Alert::UnexpectedMessage);

    // The ticket extension is on (the default of `Resume12`) unless a case says otherwise.
    let tickets = |store: &mut MemorySessionStore| {
        let r = Resume12::from_store(store, NAME, policy(), T0 + 1);
        Handshake::new_resuming(cfg_ems(suite, true), random(2), r).unwrap()
    };
    // The extension but no NewSessionTicket before the server's ChangeCipherSpec: unexpected_message.
    let (mut hs, ch) = tickets(&mut store);
    let mut o = ResumeOpts::new(&saved);
    o.ticket_ext = true;
    let r = drive_resume(&mut hs, &ch, &saved, &o);
    expect_abort(&mut hs, r, Alert::UnexpectedMessage);

    // The extension is only valid when the ClientHello carried it (tickets switched off): unsupported_extension.
    let (mut hs, ch) = second(suite, true, &mut store, policy(), T0 + 1);
    let mut o = ResumeOpts::new(&saved);
    o.renew = Some((b"t".to_vec(), 10));
    let r = drive_resume(&mut hs, &ch, &saved, &o);
    expect_abort(&mut hs, r, Alert::UnsupportedExtension);

    // A second NewSessionTicket: unexpected_message.
    let (mut hs, ch) = tickets(&mut store);
    let mut o = ResumeOpts::new(&saved);
    o.renew = Some((b"t".to_vec(), 10));
    o.nst_twice = true;
    let r = drive_resume(&mut hs, &ch, &saved, &o);
    expect_abort(&mut hs, r, Alert::UnexpectedMessage);

    // A malformed body (the ticket is cut short): decode_error.
    let (mut hs, ch) = tickets(&mut store);
    let mut o = ResumeOpts::new(&saved);
    o.ticket_ext = true;
    o.nst_raw = Some(vec![0, 0, 0, 9, 0, 5, 1, 2]);
    let r = drive_resume(&mut hs, &ch, &saved, &o);
    expect_abort(&mut hs, r, Alert::DecodeError);

    // An empty ticket means none was issued: the session keeps what it had.
    let (mut hs, ch) = tickets(&mut store);
    let mut o = ResumeOpts::new(&saved);
    o.ticket_ext = true;
    o.nst_raw = Some(vec![0, 0, 0, 0, 0, 0]);
    drive_resume(&mut hs, &ch, &saved, &o).unwrap();
    assert!(hs.session().unwrap().ticket.is_none());

    // A renewed ticket is held back until the server's Finished verifies (RFC 5077 section 3.3): a bad
    // Finished leaves no session and removes the stored one (RFC 5246 section 7.2.2).
    let (mut hs, ch) = tickets(&mut store);
    let mut o = ResumeOpts::new(&saved);
    o.renew = Some((b"renewed".to_vec(), 600));
    o.bad_finished = true;
    let r = drive_resume(&mut hs, &ch, &saved, &o);
    expect_abort(&mut hs, r, Alert::DecryptError);
    assert_eq!(store.session_count(), 1);
    hs.update_store(&mut store, T0 + 2);
    assert_eq!(store.session_count(), 0, "the failed session is removed");

    // Without the failure the renewed ticket reaches the store, replacing the session record.
    let saved = first_by_id(suite, group, true, &mut store);
    let (mut hs, ch) = tickets(&mut store);
    let mut o = ResumeOpts::new(&saved);
    o.renew = Some((b"renewed".to_vec(), 600));
    drive_resume(&mut hs, &ch, &saved, &o).unwrap();
    hs.update_store(&mut store, T0 + 2);
    assert_eq!(store.session_count(), 1);
    let s = store.get12(NAME, T0 + 3).unwrap();
    assert_eq!(s.ticket.unwrap().as_bytes(), b"renewed");
    assert_eq!(s.session_id, saved.sid);
    assert!(Ticket12::decode(&[0, 0, 0, 1, 0, 0], 0).unwrap().is_none());
}

#[test]
fn full_handshake_ticket_replaces_the_session_id() {
    let (suite, group) = (0xc02f, X25519);
    // A server that issues a ticket and an id: the ticket wins (RFC 5077 section 3.4).
    let mut c = full(
        suite,
        group,
        Resume12::new(policy(), T0),
        1,
        FullOpts {
            ticket: Some((b"abc".to_vec(), 100)),
            ..FullOpts::default()
        },
    );
    let s = c.hs.session().unwrap();
    assert!(s.session_id.is_empty());
    assert_eq!(s.ticket.as_ref().unwrap().as_bytes(), b"abc");
    // An empty NewSessionTicket: the server's id is kept.
    let c2 = full(
        suite,
        group,
        Resume12::new(policy(), T0),
        1,
        FullOpts {
            ticket: Some((vec![], 0)),
            ..FullOpts::default()
        },
    );
    let s = c2.hs.session().unwrap();
    assert_eq!(s.session_id, vec![0xaa; 32]);
    assert!(s.ticket.is_none());
    // No id and no ticket: nothing to resume.
    let c3 = full(
        suite,
        group,
        Resume12::new(policy(), T0),
        1,
        FullOpts {
            sid: vec![],
            ..FullOpts::default()
        },
    );
    assert!(c3.hs.session().is_none());
    // The session carries the negotiated parameters.
    assert_eq!(s.suite, suite);
    assert!(s.extended_main_secret);
    assert_eq!(s.main_secret.as_bytes(), c2.saved.master.as_slice());
    assert_eq!(s.server_name, NAME);
    let _ = &mut c;
}

#[test]
fn tls12_client_exports_keying_material() {
    for (suite, group) in [(0xc02b, X25519), (0xc030, P384), (0xcca8, P256)] {
        let c = full(
            suite,
            group,
            Resume12::new(policy(), T0),
            3,
            FullOpts::default(),
        );
        let sha384 = suite_sha384(suite);
        let want = |label: &[u8], ctx: Option<&[u8]>, n: usize| {
            reference_export(
                sha384,
                &c.server.master,
                &c.server.client_random,
                &c.server.random,
                label,
                ctx,
                n,
            )
        };
        let l = b"EXPERIMENTAL printed secrets";
        for ctx in [None, Some(&b""[..]), Some(&b"context"[..])] {
            for n in [1usize, 32, 100] {
                assert_eq!(
                    c.hs.export_keying_material(l, ctx, n).unwrap(),
                    want(l, ctx, n)
                );
            }
        }
        // Absent and empty contexts differ, and so do labels.
        assert_ne!(
            c.hs.export_keying_material(l, None, 32).unwrap(),
            c.hs.export_keying_material(l, Some(b""), 32).unwrap()
        );
        assert_ne!(
            c.hs.export_keying_material(l, None, 32).unwrap(),
            c.hs.export_keying_material(b"EXPERIMENTAL other", None, 32)
                .unwrap()
        );
        // Refusals of the exporter module apply: reserved label, empty output.
        assert!(
            c.hs.export_keying_material(b"master secret", None, 32)
                .is_err()
        );
        assert!(c.hs.export_keying_material(l, None, 0).is_err());
    }
}

#[test]
fn exporter_needs_a_completed_handshake_and_the_extended_main_secret() {
    let suite = 0xc02b;
    // Before completion: refused.
    let (hs, _ch) =
        Handshake::new_resuming(cfg_ems(suite, true), random(1), Resume12::new(policy(), T0))
            .unwrap();
    assert!(
        hs.export_keying_material(b"EXPERIMENTAL x", None, 8)
            .is_err()
    );
    // After a handshake without the extension: refused unless the caller opts in; the value then matches.
    let c = full(
        suite,
        X25519,
        Resume12::new(policy(), T0),
        1,
        FullOpts {
            ems: false,
            ..FullOpts::default()
        },
    );
    assert!(matches!(
        c.hs.export_keying_material(b"EXPERIMENTAL x", None, 8),
        Err(Error::Unsupported(_))
    ));
    assert_eq!(
        c.hs.export_keying_material_without_ems(b"EXPERIMENTAL x", Some(b"c"), 8)
            .unwrap(),
        reference_export(
            false,
            &c.server.master,
            &c.server.client_random,
            &c.server.random,
            b"EXPERIMENTAL x",
            Some(b"c"),
            8
        )
    );
    // After close the keys are gone: refused.
    let mut c = full(
        suite,
        X25519,
        Resume12::new(policy(), T0),
        1,
        FullOpts::default(),
    );
    c.hs.close().unwrap();
    assert!(
        c.hs.export_keying_material(b"EXPERIMENTAL x", None, 8)
            .is_err()
    );
}

mod over_records {
    use super::*;
    use tlskit::record::{
        ContentType, Tls12Protection, Tls12Receiver, Tls12Sender, Tls12WriteKeys,
    };
    use tlskit::tls12::{Client, Event};

    fn keys(suite: u16, k: &(Vec<u8>, Vec<u8>)) -> Tls12WriteKeys {
        let p = match suite {
            0xc02b | 0xc02f => Tls12Protection::AesGcm128,
            0xc02c | 0xc030 => Tls12Protection::AesGcm256,
            _ => Tls12Protection::ChaCha20Poly1305,
        };
        Tls12WriteKeys::new(p, &[], &k.0, &k.1).unwrap()
    }

    fn records(rx: &mut Tls12Receiver, bytes: &mut Vec<u8>) -> Vec<(ContentType, Vec<u8>)> {
        let mut v = Vec::new();
        while let Ok((r, n)) = rx.read(bytes) {
            bytes.drain(..n);
            v.push((r.content_type, r.data));
        }
        v
    }

    #[test]
    fn client_resumes_over_records_and_exports() {
        let (suite, group) = (0xc02b, X25519);
        let sha384 = suite_sha384(suite);
        // First connection: a full handshake over records.
        let mut c1 = Client::new_resuming(
            cfg_ems(suite, true),
            random(7),
            TestAuth::default(),
            Resume12::new(policy(), T0).with_tickets(false),
        )
        .unwrap();
        let mut rx = Tls12Receiver::new();
        let mut tx = Tls12Sender::new();
        let mut bytes = c1.take_output();
        let recs = records(&mut rx, &mut bytes);
        assert_eq!(recs.len(), 1);
        let ch1 = recs[0].1.clone();
        let mut server = Server::new(suite, group);
        let flight = server.hello_flight(&ch1);
        let mut wire = Vec::new();
        for m in &flight {
            tx.write(ContentType::Handshake, m, &mut wire).unwrap();
        }
        c1.handle_input(&wire).unwrap();
        // ClientKeyExchange, ChangeCipherSpec, then the Finished protected under the client write keys.
        let mut bytes = c1.take_output();
        let (r, n) = rx.read(&bytes).unwrap();
        bytes.drain(..n);
        assert_eq!(r.content_type, ContentType::Handshake);
        server.client_keys(&[r.data]).unwrap();
        let (r, n) = rx.read(&bytes).unwrap();
        bytes.drain(..n);
        assert_eq!(r.content_type, ContentType::ChangeCipherSpec);
        rx.install(&keys(suite, &server.client_write)).unwrap();
        let (r, n) = rx.read(&bytes).unwrap();
        bytes.drain(..n);
        assert!(bytes.is_empty());
        let fin = tls_prf(
            sha384,
            &server.master,
            b"client finished",
            &hash_by(sha384, &server.transcript),
            12,
        );
        assert_eq!(r.data, hs_finished(&fin));
        let mut sfin_transcript = server.transcript.clone();
        sfin_transcript.extend_from_slice(&hs_finished(&fin));
        let sverify = tls_prf(
            sha384,
            &server.master,
            b"server finished",
            &hash_by(sha384, &sfin_transcript),
            12,
        );
        let mut wire = Vec::new();
        tx.write(ContentType::ChangeCipherSpec, &[1], &mut wire)
            .unwrap();
        tx.install(&keys(suite, &server.server_write)).unwrap();
        tx.write(ContentType::Handshake, &hs_finished(&sverify), &mut wire)
            .unwrap();
        c1.handle_input(&wire).unwrap();
        assert_eq!(c1.poll_event(), Some(Event::HandshakeComplete));
        assert!(!c1.resumed());
        let mut store = MemorySessionStore::new(4, policy());
        c1.update_store(&mut store, T0);
        assert_eq!(store.session_count(), 1);
        let want1 = reference_export(
            sha384,
            &server.master,
            &server.client_random,
            &server.random,
            b"EXPERIMENTAL c1",
            Some(b"ctx"),
            40,
        );
        assert_eq!(
            c1.export_keying_material(b"EXPERIMENTAL c1", Some(b"ctx"), 40)
                .unwrap(),
            want1
        );

        // Second connection resumes the stored session over records, fed one octet at a time.
        let r = Resume12::from_store(&mut store, NAME, policy(), T0 + 10).with_tickets(false);
        let mut c2 =
            Client::new_resuming(cfg_ems(suite, true), random(8), TestAuth::default(), r).unwrap();
        let mut rx2 = Tls12Receiver::new();
        let mut tx2 = Tls12Sender::new();
        let mut bytes = c2.take_output();
        let recs = records(&mut rx2, &mut bytes);
        let ch2 = recs[0].1.clone();
        let h2 = parse_hello(&ch2);
        assert_eq!(h2.sid, vec![0xaa; 32], "the stored id is offered");
        let saved = Saved {
            master: server.master.clone(),
            suite,
            ems: true,
            sid: vec![0xaa; 32],
        };
        let srandom: [u8; 32] = core::array::from_fn(|i| 0x10 + i as u8);
        let sh = encode_sh(&Sh {
            version: 0x0303,
            random: srandom,
            sid: h2.sid.clone(),
            suite,
            comp: 0,
            exts: Some(vec![(0xff01, vec![0]), (0x0017, vec![])]),
        });
        let mut transcript = ch2.clone();
        transcript.extend_from_slice(&sh);
        let kb = key_block(suite, &saved.master, &h2.random, &srandom);
        let sverify = tls_prf(
            sha384,
            &saved.master,
            b"server finished",
            &hash_by(sha384, &transcript),
            12,
        );
        let sfin = hs_finished(&sverify);
        let mut wire = Vec::new();
        tx2.write(ContentType::Handshake, &sh, &mut wire).unwrap();
        tx2.write(ContentType::ChangeCipherSpec, &[1], &mut wire)
            .unwrap();
        tx2.install(&keys(suite, &kb.server)).unwrap();
        tx2.write(ContentType::Handshake, &sfin, &mut wire).unwrap();
        for b in wire.chunks(1) {
            c2.handle_input(b).unwrap();
        }
        assert_eq!(c2.poll_event(), Some(Event::HandshakeComplete));
        assert!(c2.resumed() && c2.is_established());
        // The client's reply: ChangeCipherSpec, then Finished protected under the client write keys.
        transcript.extend_from_slice(&sfin);
        let want_fin = tls_prf(
            sha384,
            &saved.master,
            b"client finished",
            &hash_by(sha384, &transcript),
            12,
        );
        let mut bytes = c2.take_output();
        let (r, n) = rx2.read(&bytes).unwrap();
        assert_eq!(
            (r.content_type, r.data.as_slice()),
            (ContentType::ChangeCipherSpec, &[1u8][..])
        );
        bytes.drain(..n);
        rx2.install(&keys(suite, &kb.client)).unwrap();
        let (r, n) = rx2.read(&bytes).unwrap();
        bytes.drain(..n);
        assert!(bytes.is_empty());
        assert_eq!(r.content_type, ContentType::Handshake);
        assert_eq!(r.data, hs_finished(&want_fin));
        // Exporter: the old main secret with this connection's randoms.
        let got = c2
            .export_keying_material(b"EXPERIMENTAL c2", Some(b"ctx"), 40)
            .unwrap();
        assert_eq!(
            got,
            reference_export(
                sha384,
                &saved.master,
                &h2.random,
                &srandom,
                b"EXPERIMENTAL c2",
                Some(b"ctx"),
                40
            )
        );
        assert_ne!(got, want1, "fresh randoms give fresh keying material");
        // Application data flows under the new keys.
        c2.send_application_data(b"hello").unwrap();
        let mut bytes = c2.take_output();
        let recs = records(&mut rx2, &mut bytes);
        assert_eq!(
            recs,
            vec![(ContentType::ApplicationData, b"hello".to_vec())]
        );
        // The resumed session is kept again.
        c2.update_store(&mut store, T0 + 10);
        assert_eq!(store.session_count(), 1);
    }

    fn hs_finished(verify: &[u8]) -> Vec<u8> {
        hs(FINISHED, verify)
    }
}

#[test]
fn a_session_is_offered_only_where_it_fits() {
    let (suite, group) = (0xc02b, X25519);
    let mut store = MemorySessionStore::new(4, policy());
    let _ = first_by_id(suite, group, true, &mut store);
    let session = store.get12(NAME, T0 + 1).unwrap();
    let offer = |cfg: tlskit::tls12::Config, s: tlskit::resume::Session12| {
        let r = Resume12::new(policy(), T0 + 1)
            .with_tickets(false)
            .with_session(s);
        parse_hello(&Handshake::new_resuming(cfg, random(2), r).unwrap().1)
    };
    // The same name (case-insensitively) and a suite still on offer: offered.
    let mut c = cfg_ems(suite, true);
    c.server_name = Some("EXAMPLE.test".into());
    assert_eq!(offer(c, session.clone()).sid, session.session_id);
    // Another server name: a full handshake, the session is not shown to the wrong server.
    let mut c = cfg_ems(suite, true);
    c.server_name = Some("other.test".into());
    assert!(offer(c, session.clone()).sid.is_empty());
    // No server name at all: not offered.
    let mut c = cfg_ems(suite, true);
    c.server_name = None;
    assert!(offer(c, session.clone()).sid.is_empty());
    // A suite this connection no longer offers: not offered.
    let c = cfg_ems(0xc02f, true);
    assert!(offer(c, session.clone()).sid.is_empty());
    // A held ticket is offered even when new tickets are not asked for.
    let mut tstore = MemorySessionStore::new(4, policy());
    let mut c1 = full(
        suite,
        group,
        Resume12::new(policy(), T0),
        1,
        FullOpts {
            sid: vec![],
            ticket: Some((b"held".to_vec(), 3600)),
            ..FullOpts::default()
        },
    );
    c1.hs.update_store(&mut tstore, T0);
    let s = tstore.get12(NAME, T0 + 1).unwrap();
    let h = offer(cfg_ems(suite, true), s);
    assert_eq!(h.ext(SESSION_TICKET), Some(&b"held".to_vec()));
}

#[test]
fn a_fatal_alert_after_completion_forgets_the_session() {
    // RFC 5246 section 7.2.2: a session whose connection ended with a fatal alert must not be resumed.
    let (suite, group) = (0xc02b, X25519);
    let mut store = MemorySessionStore::new(4, policy());
    let saved = first_by_id(suite, group, true, &mut store);
    let (mut hs, ch) = second(suite, true, &mut store, policy(), T0 + 1);
    drive_resume(&mut hs, &ch, &saved, &ResumeOpts::new(&saved)).unwrap();
    assert!(hs.session().is_some());
    assert!(hs.handle_alert(&[2, 40]).is_err());
    assert!(hs.session().is_none());
    hs.update_store(&mut store, T0 + 2);
    assert_eq!(store.session_count(), 0, "the stored session is removed");
    // A clean close keeps it.
    let saved = first_by_id(suite, group, true, &mut store);
    let (mut hs, ch) = second(suite, true, &mut store, policy(), T0 + 1);
    drive_resume(&mut hs, &ch, &saved, &ResumeOpts::new(&saved)).unwrap();
    hs.close().unwrap();
    assert!(hs.session().is_some());
    hs.update_store(&mut store, T0 + 2);
    assert_eq!(store.session_count(), 1);
    // A full handshake that ends in a fatal alert also withdraws the session it created.
    let mut store = MemorySessionStore::new(4, policy());
    let mut c = full(
        suite,
        group,
        Resume12::new(policy(), T0).with_tickets(false),
        1,
        FullOpts::default(),
    );
    assert!(c.hs.handle_alert(&[2, 80]).is_err());
    assert!(c.hs.session().is_none());
    c.hs.update_store(&mut store, T0);
    assert_eq!(store.session_count(), 0);
}

#[test]
fn resumed_server_hello_is_checked_and_nothing_is_exported_midway() {
    let (suite, group) = (0xc02b, X25519);
    let mut store = MemorySessionStore::new(4, policy());
    let saved = first_by_id(suite, group, true, &mut store);
    // A compression method other than null: illegal_parameter.
    let (mut hs, ch) = second(suite, true, &mut store, policy(), T0 + 1);
    let mut o = ResumeOpts::new(&saved);
    o.compression = 1;
    let r = drive_resume(&mut hs, &ch, &saved, &o);
    expect_abort(&mut hs, r, Alert::IllegalParameter);
    // After the resumed ServerHello the main secret is known but the handshake is not complete: the exporter
    // refuses.
    let (mut hs, ch) = second(suite, true, &mut store, policy(), T0 + 1);
    let h = parse_hello(&ch);
    let sh = encode_sh(&Sh {
        version: 0x0303,
        random: [0x33; 32],
        sid: h.sid,
        suite,
        comp: 0,
        exts: Some(vec![(0xff01, vec![0]), (0x0017, vec![])]),
    });
    hs.handle_handshake(&sh, &mut TestAuth::default()).unwrap();
    hs.handle_change_cipher_spec(&[1]).unwrap();
    assert!(!hs.accepts_application_data());
    assert!(
        hs.export_keying_material(b"EXPERIMENTAL x", None, 8)
            .is_err()
    );
}
