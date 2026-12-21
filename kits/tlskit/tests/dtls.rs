//! The DTLS 1.2 client handshake engine against a scripted server over a simulated lossy network (see
//! `tests/dtls_support`). Sources and mutation checks are in `docs/notes/dtls.md`. The server role (M7) is the crate's
//! `dtls_server`, tested in `tests/dtls_server.rs`; its row's own test is here.

// Test code: pedantic style lints add noise without catching defects here; the library is held to the full table.
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::nonminimal_bool,
    clippy::format_collect,
    clippy::field_reassign_with_default,
    clippy::cloned_ref_to_slice_refs,
    clippy::identity_op,
    clippy::wrong_self_convention
)]

mod common;
mod dtls_support;
mod tls12_support;

use common::Rng;
use dtls_support::*;
use tls12_support::{P256, P384, TestAuth, X25519};
use tlskit::dtls::{self, Client, Event, MIN_PMTU};
use tlskit::dtls_cookie::ClientHelloFields;
use tlskit::dtls_frag::{Fragment, fragment_message};
use tlskit::record::ContentType;
use tlskit::tls12::Config as TlsConfig;
use tlskit::tls12_msg::CipherSuite;
use tlskit::{Alert, Error};

// ---- helpers --------------------------------------------------------------------------------------------------

/// The ClientHello bodies in the client's epoch-0 traffic, with their message_seq, reassembled.
fn client_hellos(datagrams: &[Vec<u8>]) -> Vec<(u16, Vec<u8>)> {
    plaintext_messages(datagrams)
        .into_iter()
        .filter(|m| m.msg_type == 1)
        .map(|m| (m.message_seq, m.body))
        .collect()
}

fn client_datagrams(s: &Sim) -> Vec<Vec<u8>> {
    s.log
        .iter()
        .filter(|(d, _, _)| *d == Dir::ClientToServer)
        .map(|(_, d, _)| d.clone())
        .collect()
}

fn established(s: &Sim) {
    assert!(
        s.client.is_established(),
        "client error {:?}, server log {:?}",
        s.client_error,
        s.server.log
    );
    assert!(s.server.log.is_empty(), "{:?}", s.server.log);
    assert_eq!(s.server.stage, Stage::Done);
    assert_eq!(s.events.first(), Some(&Event::HandshakeComplete));
}

/// The extension types of a ClientHello body.
fn extension_types(fields: &ClientHelloFields<'_>) -> Vec<u16> {
    let mut e = fields.extensions;
    let mut v = Vec::new();
    while !e.is_empty() {
        v.push(u16::from_be_bytes([e[0], e[1]]));
        let l = usize::from(u16::from_be_bytes([e[2], e[3]]));
        e = &e[4 + l..];
    }
    v
}

/// Hands `datagrams` to the server and returns the alerts (level, description) it read from them.
fn alert_of_client(server: &mut DtlsServer, datagrams: &[Vec<u8>]) -> Vec<(u8, u8)> {
    let before = server.alerts_received.len();
    for d in datagrams {
        server.handle_datagram(d);
    }
    server.alerts_received[before..].to_vec()
}

// ---- M5 rows --------------------------------------------------------------------------------------------------

#[test]
fn handshake_message_format_and_reassembly() {
    // The client's own messages: every message is cut into contiguous, non-overlapping fragments that cover it,
    // with one message_seq, the same length field and the type, and every record fits the datagram limit.
    for (pmtu, rounds) in [(150usize, 1u8), (1200, 1), (150, 0), (80, 1), (80, 0)] {
        let mut s = sim(0xc02b, P256, pmtu, rounds, NetConfig::default(), 3);
        s.server.inner.request_cert = true;
        s.run_handshake();
        established(&s);
        let mut seen: std::collections::BTreeMap<u16, (u8, u32, Vec<(u32, usize)>)> =
            std::collections::BTreeMap::new();
        let mut fragments_in_hello = 0;
        for d in client_datagrams(&s) {
            assert!(d.len() <= pmtu);
            for (h, f) in records_of(&d) {
                if h.epoch != 0 || h.content_type != ContentType::Handshake {
                    continue;
                }
                for frag in Fragment::parse_all(&f).unwrap() {
                    let e = seen.entry(frag.message_seq).or_insert((
                        frag.msg_type,
                        frag.length,
                        Vec::new(),
                    ));
                    assert_eq!((e.0, e.1), (frag.msg_type, frag.length));
                    if !e.2.contains(&(frag.fragment_offset, frag.body.len())) {
                        e.2.push((frag.fragment_offset, frag.body.len()));
                    }
                    if frag.msg_type == 1 {
                        fragments_in_hello += 1;
                    }
                }
            }
        }
        // ClientHello(s), then the empty Certificate answering the CertificateRequest, then ClientKeyExchange.
        let first = u16::from(rounds);
        let types: Vec<u8> = seen.values().map(|v| v.0).collect();
        let want: Vec<u8> = if rounds == 1 {
            vec![1, 1, 11, 16]
        } else {
            vec![1, 11, 16]
        };
        assert_eq!(types, want, "pmtu {pmtu}");
        assert_eq!(*seen.keys().next().unwrap(), 0);
        assert_eq!(*seen.keys().last().unwrap(), first + 2);
        for (seq, (_, length, mut frs)) in seen {
            frs.sort_unstable();
            let mut at = 0u32;
            for (off, n) in frs {
                assert_eq!(off, at, "message {seq}: contiguous");
                at += n as u32;
            }
            assert_eq!(at, length, "message {seq}: covered");
        }
        if pmtu == 80 {
            let hellos = if rounds == 1 { 2 } else { 1 };
            assert!(
                fragments_in_hello > hellos,
                "the ClientHello is fragmented: {fragments_in_hello} fragments for {hellos}"
            );
        }
    }

    // The server's flight 4 arrives as fragments in any order, repeated, several to a record, and the handshake
    // still completes: the Finished hash covers the messages as if unfragmented, in message_seq order.
    for seed in 0..6u64 {
        let mut p = Pair::new(0xc02b, P256, 150, 1);
        p.server.inner.request_cert = true;
        let _ = p.to_flight4();
        let items = p.server.flight4.clone();
        assert!(items.len() > 15, "{} fragments", items.len());
        p.server.set_pmtu(1200); // records below are bigger than the flight's own datagrams
        let mut rng = Rng(seed + 100);
        let mut order: Vec<usize> = (0..items.len()).collect();
        for i in (1..order.len()).rev() {
            order.swap(i, rng.below(i + 1));
        }
        let mut datagrams = Vec::new();
        let mut group: Vec<u8> = Vec::new();
        for &i in &order {
            let d = &items[i].data;
            if !group.is_empty() && (group.len() + d.len() > 400 || rng.below(3) == 0) {
                datagrams.push(p.server.seal(0, ContentType::Handshake, &group));
                group.clear();
            }
            group.extend_from_slice(d);
        }
        if !group.is_empty() {
            datagrams.push(p.server.seal(0, ContentType::Handshake, &group));
        }
        // Repeat a third of them, then shuffle all.
        let dups: Vec<_> = datagrams
            .iter()
            .filter(|_| rng.below(3) == 0)
            .cloned()
            .collect();
        datagrams.extend(dups);
        for i in (1..datagrams.len()).rev() {
            datagrams.swap(i, rng.below(i + 1));
        }
        p.to_client(&datagrams);
        assert!(p.client_error.is_none(), "{:?}", p.client_error);
        p.settle();
        assert!(p.client.is_established(), "seed {seed}: {:?}", p.server.log);
        assert!(p.server.log.is_empty(), "{:?}", p.server.log);
    }
}

#[test]
fn client_handshake_with_cookie() {
    for &(suite, group) in &MATRIX {
        for pmtu in [1200usize, 150] {
            let mut s = sim(suite, group, pmtu, 1, NetConfig::default(), 11);
            s.run_handshake();
            established(&s);
            // Flight 1 has no cookie and message_seq 0; flight 3 repeats everything and adds the cookie, seq 1.
            let hellos = client_hellos(&client_datagrams(&s));
            assert_eq!(hellos.len(), 2, "suite {suite:#x} group {group:#x}");
            let (seq1, first) = &hellos[0];
            let (seq2, second) = &hellos[1];
            assert_eq!((*seq1, *seq2), (0, 1));
            let a = ClientHelloFields::parse(first).unwrap();
            let b = ClientHelloFields::parse(second).unwrap();
            assert_eq!(a.version, 0xfefd);
            assert_eq!(a.cookie, b"");
            assert_eq!(b.cookie, [1u8; 8]);
            assert_eq!(a.random, b.random);
            assert_eq!(a.session_id, b.session_id);
            assert_eq!(a.cipher_suites, b.cipher_suites);
            assert_eq!(a.compression_methods, b.compression_methods);
            assert_eq!(a.extensions, b.extensions);
            // The server accepted only the second.
            assert_eq!(s.server.client_hellos.len(), 1);
            assert_eq!(s.server.client_hellos[0].0, 1);
            assert_eq!(s.client.hello_verify_requests(), 1);
            assert_eq!(s.client.cipher_suite(), Some(CipherSuite(suite)));
            assert!(s.client.extended_master_secret());
            // The Authenticator got the chain, the name and the signed content with this handshake's randoms.
            let calls = &s.client.authenticator().calls;
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].chain, big_chain());
            assert_eq!(calls[0].name.as_deref(), Some("example.test"));
            assert_eq!(&calls[0].content[..32], a.random);
            assert_eq!(&calls[0].content[32..64], &s.server.inner.random[..]);
            assert_eq!(s.events, vec![Event::HandshakeComplete]);
        }
    }

    // Without a cookie exchange the first ClientHello is the one hashed; with two rounds the third is.
    let mut s = sim(0xc02b, P256, 1200, 0, NetConfig::default(), 12);
    s.run_handshake();
    established(&s);
    assert_eq!(client_hellos(&client_datagrams(&s)).len(), 1);
    assert_eq!(s.server.client_hellos[0].0, 0);
    assert_eq!(s.client.hello_verify_requests(), 0);

    let mut s = sim(0xc02b, P256, 1200, 2, NetConfig::default(), 13);
    s.run_handshake();
    established(&s);
    let hellos = client_hellos(&client_datagrams(&s));
    let seqs: Vec<u16> = hellos.iter().map(|h| h.0).collect();
    assert_eq!(seqs, vec![0, 1, 2]);
    let cookies: Vec<Vec<u8>> = hellos
        .iter()
        .map(|h| ClientHelloFields::parse(&h.1).unwrap().cookie.to_vec())
        .collect();
    assert_eq!(cookies, vec![vec![], vec![1; 8], vec![2; 8]]);
    // The latest cookie replaced the earlier one, and the randoms repeat.
    let r: Vec<Vec<u8>> = hellos
        .iter()
        .map(|h| ClientHelloFields::parse(&h.1).unwrap().random.to_vec())
        .collect();
    assert!(r[0] == r[1] && r[1] == r[2]);
    assert_eq!(s.client.hello_verify_requests(), 2);

    // The HelloVerifyRequest's own version is not negotiated: DTLS 1.0 (the RFC's advice) and 1.2 both pass.
    for v in [0xfeff, 0xfefd] {
        let mut s = sim(0xc02b, P256, 1200, 1, NetConfig::default(), 14);
        s.server.hvr_version = v;
        s.run_handshake();
        established(&s);
    }

    // The transcript rule (RFC 6347 section 4.2.1, 4.2.6): a server that hashes the first ClientHello and the
    // HelloVerifyRequest computes another hash, and the client's Finished does not verify.
    let mut cfg = dtls_config(0xc02b, P256, 1200);
    cfg.tls.require_extended_master_secret = false; // with it the keys would differ and the record would not open
    let mut server = DtlsServer::new(0xc02b, P256);
    server.inner.ems = false;
    server.cookie_rounds = 1;
    server.hash_hvr_wrongly = true;
    let mut s = Sim::new(client_with(cfg, 15), server, NetConfig::default(), 15);
    s.run(60_000, |s| s.client.is_closed());
    assert!(!s.client.is_established());
    assert!(
        s.server
            .log
            .iter()
            .any(|l| l == "client Finished does not verify"),
        "{:?}",
        s.server.log
    );
    // The same server without the mistake accepts the same client.
    let mut cfg = dtls_config(0xc02b, P256, 1200);
    cfg.tls.require_extended_master_secret = false;
    let mut server = DtlsServer::new(0xc02b, P256);
    server.inner.ems = false;
    server.cookie_rounds = 1;
    let mut s = Sim::new(client_with(cfg, 15), server, NetConfig::default(), 15);
    s.run_handshake();
    established(&s);
    assert!(!s.client.extended_master_secret());

    // More HelloVerifyRequests than the bound: the handshake fails with handshake_failure.
    let mut cfg = dtls_config(0xc02b, P256, 1200);
    cfg.max_hello_verify_requests = 1;
    let mut server = DtlsServer::new(0xc02b, P256);
    server.cookie_rounds = 2;
    let mut p = Pair::from_parts(client_with(cfg, 1), server);
    let hvr1 = p.client_says();
    p.to_client(&hvr1);
    let hvr2 = p.client_says();
    p.to_client(&hvr2);
    assert!(p.client_error.is_some());
    assert!(p.client.is_closed());
    let out = p.client_out();
    assert_eq!(alert_of_client(&mut p.server, &out), vec![(2, 40)]);

    // A HelloVerifyRequest after the server has gone on is a protocol violation: unexpected_message.
    let mut p = Pair::new(0xc02b, P256, 1200, 1);
    let flight4 = p.to_flight4();
    assert!(!flight4.is_empty());
    let sh = p.server.flight4[0].clone();
    let d = p.server.pack(&[sh]);
    p.to_client(&d);
    assert!(p.client_error.is_none());
    let hvr = dtls_hvr(0xfeff, b"late");
    let frag = fragment_message(3, 2, &hvr, 1000).unwrap().remove(0);
    let d = p.server.seal(0, ContentType::Handshake, &frag);
    p.to_client(&[d]);
    assert!(p.client_error.is_some());
    let out = p.client_out();
    assert_eq!(alert_of_client(&mut p.server, &out), vec![(2, 10)]);

    // The same HelloVerifyRequest again (a repeat of our first ClientHello, answered twice) is not a new request:
    // the cookie is the same, so no new ClientHello goes out and the count stays at one.
    let mut p = Pair::new(0xc02b, P256, 1200, 1);
    let first = p.client_says();
    p.to_client(&first);
    assert_eq!(p.client_out().len(), 1);
    let hvr = dtls_hvr(0xfeff, &[1u8; 8]);
    let frag = fragment_message(3, 0, &hvr, 1000).unwrap().remove(0);
    let again = p.server.seal(0, ContentType::Handshake, &frag);
    p.to_client(&[again]);
    assert!(p.client_error.is_none());
    assert_eq!(p.client.hello_verify_requests(), 1);
    assert!(p.client_out().is_empty());
    // A different cookie is a new request and replaces the old one.
    let frag = fragment_message(3, 0, &dtls_hvr(0xfeff, &[9u8; 4]), 1000)
        .unwrap()
        .remove(0);
    let newer = p.server.seal(0, ContentType::Handshake, &frag);
    p.to_client(&[newer]);
    assert_eq!(p.client.hello_verify_requests(), 2);
    let out = p.client_out();
    let rs = records_of(&out[0]);
    let frags = Fragment::parse_all(&rs[0].1).unwrap();
    assert_eq!(frags.len(), 1);
    assert_eq!((frags[0].msg_type, frags[0].message_seq), (1, 2));
    assert_eq!(
        ClientHelloFields::parse(frags[0].body).unwrap().cookie,
        [9u8; 4]
    );
}

#[test]
fn retransmission_with_caller_clock() {
    // The caller's clock starts anywhere; the first timer is one second after the first flight.
    let mut c = Client::new(
        dtls_config(0xc02b, P256, 1200),
        tls12_support::random(1),
        TestAuth::default(),
        5_000,
    )
    .unwrap();
    let mut first = Vec::new();
    while let Some(d) = c.poll_transmit() {
        first.push(d);
    }
    assert_eq!(first.len(), 1);
    assert_eq!(c.next_deadline(), Some(6_000));
    // Early and backwards calls do nothing.
    c.handle_timeout(5_999).unwrap();
    c.handle_timeout(0).unwrap();
    assert!(c.poll_transmit().is_none());
    assert_eq!(c.next_deadline(), Some(6_000));
    // Each expiry resends the same fragments in a new record, and the timer doubles to the cap.
    let mut at = 6_000u64;
    let mut gaps = Vec::new();
    let (h0, f0) = records_of(&first[0]).remove(0);
    for n in 1..=10u64 {
        assert_eq!(c.next_deadline(), Some(at), "retransmission {n}");
        c.handle_timeout(at).unwrap();
        let d = c.poll_transmit().expect("a retransmission");
        assert!(c.poll_transmit().is_none());
        let (h, f) = records_of(&d).remove(0);
        assert_eq!(f, f0, "same message_seq, offsets and octets");
        assert_eq!(h.epoch, h0.epoch);
        assert_eq!(h.sequence, n, "a retransmission is a new record");
        let next = c.next_deadline().unwrap();
        gaps.push(next - at);
        at = next;
    }
    assert_eq!(
        gaps,
        vec![
            2_000, 4_000, 8_000, 16_000, 32_000, 60_000, 60_000, 60_000, 60_000, 60_000
        ]
    );
    // The eleventh expiry exceeds the budget: the handshake fails, with no alert for a peer that is not there.
    assert!(matches!(c.handle_timeout(at), Err(Error::Invalid(_))));
    assert!(c.is_closed());
    assert!(c.poll_transmit().is_none());
    assert_eq!(c.next_deadline(), None);
    c.handle_timeout(at + 1_000_000).unwrap();
    c.handle_datagram(at, &first[0]).unwrap();
    assert!(c.poll_transmit().is_none());

    // The timer values and the budget are settings.
    let mut cfg = dtls_config(0xc02b, P256, 1200);
    cfg.timer.initial_ms = 250;
    cfg.timer.max_ms = 800;
    cfg.timer.max_retransmits = 3;
    let mut c = Client::new(cfg, tls12_support::random(2), TestAuth::default(), 0).unwrap();
    let mut fired = Vec::new();
    while let Some(t) = c.next_deadline() {
        fired.push(t);
        if c.handle_timeout(t).is_err() {
            break;
        }
        while c.poll_transmit().is_some() {}
    }
    assert_eq!(fired, vec![250, 750, 1550, 2350]);
    assert!(c.is_closed());

    // The last flight of the client is the one retransmitted: flight 5 carries the keyed Finished again, in the
    // epochs it was first sent in, with new record sequence numbers and the same message_seq.
    let mut p = Pair::new(0xc02b, P256, 1200, 1);
    p.now = 100;
    let flight4 = p.to_flight4();
    p.to_client(&flight4);
    assert!(p.client_error.is_none());
    let f5 = p.client_out();
    assert!(!f5.is_empty());
    let deadline = p.client.next_deadline().unwrap();
    assert_eq!(deadline, 100 + 1_000);
    p.now = deadline;
    p.client.handle_timeout(p.now).unwrap();
    let again = p.client_out();
    assert_eq!(again.len(), f5.len());
    let epochs = |ds: &[Vec<u8>]| -> Vec<(u16, u64)> {
        ds.iter()
            .flat_map(|d| records_of(d))
            .map(|(h, _)| (h.epoch, h.sequence))
            .collect()
    };
    let first_run = epochs(&f5);
    let second_run = epochs(&again);
    assert_eq!(
        first_run.iter().map(|x| x.0).collect::<Vec<_>>(),
        second_run.iter().map(|x| x.0).collect::<Vec<_>>()
    );
    // Epoch 0 carries ClientKeyExchange and ChangeCipherSpec, epoch 1 the Finished.
    assert!(first_run.iter().any(|x| x.0 == 1));
    assert!(first_run.iter().any(|x| x.0 == 0));
    for ((e1, s1), (e2, s2)) in first_run.iter().zip(&second_run) {
        assert_eq!(e1, e2);
        assert!(s2 > s1, "sequence numbers move on: {s1} -> {s2}");
    }
    assert_eq!(p.client.next_deadline(), Some(deadline + 2_000));
    // The server recognises the repeat as the same flight and answers it, and the handshake completes.
    p.to_server(&again);
    assert!(p.server.log.is_empty(), "{:?}", p.server.log);
    p.to_server(&f5);
    let flight6 = p.server.take_output();
    assert!(
        flight6.len() >= 2,
        "the repeat of flight 5 was answered again"
    );
    p.now += 10;
    p.to_client(&flight6);
    assert!(p.client.is_established(), "{:?}", p.client_error);
    assert_eq!(p.client.next_deadline(), None);

    // A repeat of the server's flight (new records, same message_seq) makes the client resend at once, but not
    // more often than the rate limit allows.
    let mut p = Pair::new(0xc02b, P256, 1200, 0);
    let flight4 = p.to_flight4();
    p.now = 10_000;
    p.to_client(&flight4);
    let f5 = p.client_out();
    assert!(!f5.is_empty());
    let items = p.server.flight4.clone();
    let repeat = p.server.pack(&items);
    p.now = 10_100; // within the minimum interval after the send: no amplification
    p.to_client(&repeat);
    assert!(p.client_out().is_empty());
    let repeat = p.server.pack(&items);
    p.now = 10_600;
    p.to_client(&repeat);
    assert_eq!(
        p.client_out().len(),
        f5.len(),
        "retransmitted on a peer duplicate"
    );
    assert!(p.client_error.is_none());
}

#[test]
fn path_mtu_and_record_size() {
    for suite in [0xc02bu16, 0xcca9] {
        for pmtu in [MIN_PMTU, 60, 100, 150, 576, 1132, 1200, 1232, 1500] {
            let mut s = sim(suite, P256, pmtu, 1, NetConfig::default(), 21);
            s.run_handshake();
            established(&s);
            for (dir, d, _) in &s.log {
                assert!(
                    d.len() <= pmtu,
                    "{dir:?} datagram of {} over {pmtu}",
                    d.len()
                );
            }
            // Records may share a datagram, but never leave it.
            for d in client_datagrams(&s) {
                let total: usize = records_of(&d).iter().map(|(_, f)| 13 + f.len()).sum();
                assert_eq!(total, d.len());
            }
            // The largest application data record fits exactly; one more octet is refused, queuing nothing.
            let overhead = if suite == 0xcca9 {
                13 + 16
            } else {
                13 + 8 + 16
            };
            let room = pmtu - overhead;
            s.client.send_application_data(&vec![7u8; room]).unwrap();
            let d = s.client.poll_transmit().unwrap();
            assert_eq!(d.len(), pmtu);
            assert!(matches!(
                s.client.send_application_data(&vec![7u8; room + 1]),
                Err(Error::TooLong(_))
            ));
            assert!(s.client.poll_transmit().is_none());
        }
    }
    // Smaller PMTU, more datagrams for the same handshake.
    let count = |pmtu: usize| {
        let mut s = sim(0xc02b, P256, pmtu, 1, NetConfig::default(), 22);
        s.run_handshake();
        established(&s);
        s.log.len()
    };
    assert!(count(150) > count(1200) + 15);
    // Below the minimum there is no room for one octet of a handshake message: refused up front.
    assert!(matches!(
        Client::new(
            dtls_config(0xc02b, P256, MIN_PMTU - 1),
            tls12_support::random(1),
            TestAuth::default(),
            0
        ),
        Err(Error::Invalid(_))
    ));
    // A plaintext limit of 2^14 applies as well: no datagram can hold more, whatever the caller allows.
    let mut s = sim(0xc02b, P256, 40_000, 1, NetConfig::default(), 23);
    s.run_handshake();
    established(&s);
    assert!(s.client.send_application_data(&vec![0u8; 17_000]).is_err());
    assert!(s.client.poll_transmit().is_none());
}

#[test]
fn alerts_over_datagrams() {
    // A rejection by the Authenticator is fatal: one fatal alert record in the current epoch (0, no keys yet), not
    // retransmitted, and the association is over.
    let mut auth = TestAuth::default();
    auth.reject = Some(Alert::BadCertificate);
    let mut server = DtlsServer::new(0xc02b, P256);
    server.cookie_rounds = 1;
    let mut p = Pair::from_parts(
        client_with_auth(dtls_config(0xc02b, P256, 1200), 1, auth),
        server,
    );
    let flight4 = p.to_flight4();
    p.to_client(&flight4);
    assert!(matches!(
        p.client_error,
        Some(Error::Alert(Alert::BadCertificate))
    ));
    assert!(p.client.is_closed());
    let out = p.client_out();
    assert_eq!(out.len(), 1);
    let rs = records_of(&out[0]);
    assert_eq!(rs.len(), 1);
    assert_eq!(
        (rs[0].0.content_type, rs[0].0.epoch),
        (ContentType::Alert, 0)
    );
    assert_eq!(rs[0].1, vec![2, 42]);
    // Not retransmitted: time passes and nothing more is sent; later datagrams are ignored.
    assert_eq!(p.client.next_deadline(), None);
    p.client.handle_timeout(1_000_000).unwrap();
    p.to_client(&flight4);
    assert!(p.client_out().is_empty());

    // A fatal alert from the server ends the association and nothing is sent back.
    let mut p = Pair::new(0xc02b, P256, 1200, 0);
    let a = p.to_flight4();
    let a2 = p.server.seal(0, ContentType::Alert, &[2, 40]);
    p.to_client(&[a2]);
    assert_eq!(p.events, vec![Event::Alert(Alert::HandshakeFailure)]);
    assert!(p.client.is_closed());
    assert!(p.client_out().is_empty());
    // The alert is the error as well as the event (as in the TLS engines).
    assert_eq!(p.client_error, Some(Error::Alert(Alert::HandshakeFailure)));
    p.to_client(&a);
    assert!(p.client_out().is_empty(), "ignored once over");

    // Malformed alerts are discarded, not answered.
    let mut p = Pair::new(0xc02b, P256, 1200, 0);
    let _ = p.to_flight4();
    for body in [&[2u8][..], &[2, 40, 0][..], &[3, 40][..], &[0, 40][..]] {
        let d = p.server.seal(0, ContentType::Alert, body);
        p.to_client(&[d]);
    }
    assert!(p.events.is_empty());
    assert!(!p.client.is_closed());
    assert!(p.client_out().is_empty());

    // Established: invalid records vanish without a trace.
    let mut p = Pair::new(0xc02b, P256, 1200, 1);
    p.settle_handshake();
    let good = p.server.app_datagram(b"one");
    let mut flipped = good.clone();
    let n = flipped.len();
    flipped[n - 1] ^= 1; // the tag
    let mut truncated = good.clone();
    truncated.truncate(n - 3);
    let mut bad_epoch = good.clone();
    bad_epoch[4] = 7; // epoch 7
    let mut short_header = good.clone();
    short_header.truncate(9);
    let garbage = vec![0x17, 0xfe, 0xfd, 0, 1];
    for d in [&flipped, &truncated, &bad_epoch, &short_header, &garbage] {
        p.to_client(&[d.clone()]);
    }
    p.to_client(&[Vec::new(), vec![0u8; 100], vec![0xff; 13]]);
    assert!(p.events.is_empty(), "{:?}", p.events);
    assert!(p.client_out().is_empty(), "no alert for an invalid record");
    assert!(p.client.is_established() && p.client_error.is_none());
    // The window moved only for what authenticated: the good record is still new.
    p.to_client(&[good.clone()]);
    assert_eq!(p.events, vec![Event::ApplicationData(b"one".to_vec())]);
    // A fatal alert in epoch 1, and our side stays silent.
    let a = p.server.seal(1, ContentType::Alert, &[2, 80]);
    p.to_client(&[a]);
    assert_eq!(p.events.last(), Some(&Event::Alert(Alert::InternalError)));
    assert!(p.client.is_closed());
    assert!(p.client_out().is_empty());
    assert!(p.client.send_application_data(b"x").is_err());
    assert!(p.client.close().is_err());

    // close_notify from the server is answered once, then the association is over.
    let mut p = Pair::new(0xcca8, X25519, 1200, 1);
    p.settle_handshake();
    let a = p.server.seal(1, ContentType::Alert, &[1, 0]);
    p.to_client(&[a.clone()]);
    assert_eq!(p.events.last(), Some(&Event::Closed));
    let out = p.client_out();
    assert_eq!(out.len(), 1);
    assert_eq!(alert_of_client(&mut p.server, &out), vec![(1, 0)]);
    assert!(p.client.is_closed());
    assert!(p.client.send_application_data(b"x").is_err());

    // Closing from our side: a warning close_notify, not retransmitted, then the server's close_notify ends it.
    let mut p = Pair::new(0xc02c, P384, 1200, 0);
    p.settle_handshake();
    p.client.close().unwrap();
    let out = p.client_out();
    assert_eq!(out.len(), 1);
    assert_eq!(alert_of_client(&mut p.server, &out), vec![(1, 0)]);
    assert!(p.client.close().is_err());
    let a = p.server.seal(1, ContentType::Alert, &[1, 0]);
    p.to_client(&[a]);
    assert_eq!(p.events.last(), Some(&Event::Closed));
    assert!(p.client_out().is_empty(), "no reply to the answer");

    // A HelloRequest after the handshake is refused politely: the warning no_renegotiation (100).
    let mut p = Pair::new(0xc02b, P256, 1200, 0);
    p.settle_handshake();
    let hr = fragment_message(0, 0, &[], 100).unwrap().remove(0);
    let d = p.server.seal(1, ContentType::Handshake, &hr);
    p.to_client(&[d]);
    let out = p.client_out();
    assert_eq!(alert_of_client(&mut p.server, &out), vec![(1, 100)]);
    assert!(p.client.is_established());

    // A forged plaintext HelloRequest during the handshake is ignored: no rehandshake inside a handshake.
    let mut p = Pair::new(0xc02b, P256, 1200, 0);
    let flight4 = p.to_flight4();
    let d = p.server.seal(0, ContentType::Handshake, &hr);
    p.to_client(&[d]);
    p.to_client(&flight4);
    p.settle();
    assert!(p.client.is_established(), "{:?}", p.client_error);
}

#[test]
fn dtls10_is_not_offered() {
    let mut s = sim(0xc02b, P256, 1200, 0, NetConfig::default(), 31);
    s.run_handshake();
    established(&s);
    let dg = client_datagrams(&s);
    // Every record carries {254, 253}; the ClientHello says DTLS 1.2 and lists no other version.
    for d in &dg {
        for (h, _) in records_of(d) {
            assert_eq!(h.version, 0xfefd);
        }
    }
    let (_, body) = &client_hellos(&dg)[0];
    let f = ClientHelloFields::parse(body).unwrap();
    assert_eq!(f.version, 0xfefd);

    // A server that answers with DTLS 1.0 (or TLS 1.2) in its ServerHello is refused: protocol_version.
    for v in [0xfeffu16, 0x0303, 0x0302, 0xfefc] {
        let mut s = sim(0xc02b, P256, 1200, 0, NetConfig::default(), 32);
        s.server.sh_version = v;
        s.run_to_close();
        assert!(s.client.is_closed() && !s.client.is_established(), "{v:#x}");
        assert!(s.client_error.is_some(), "{v:#x}");
        assert!(
            s.server.alerts_received.contains(&(2, 70)),
            "{v:#x}: {:?}",
            s.server.alerts_received
        );
    }
}

#[test]
fn dtls13_is_a_later_decision() {
    let mut s = sim(0xc02b, P256, 1200, 0, NetConfig::default(), 33);
    s.run_handshake();
    established(&s);
    let (_, body) = &client_hellos(&client_datagrams(&s))[0];
    let f = ClientHelloFields::parse(body).unwrap();
    let ext = extension_types(&f);
    assert!(!ext.contains(&43), "no supported_versions: {ext:?}");
    assert!(ext.contains(&0x17), "extended_master_secret");
    // A TLS 1.3 capable configuration is refused outright: this is a DTLS 1.2 client.
    let mut cfg = dtls_config(0xc02b, P256, 1200);
    cfg.tls = TlsConfig {
        tls13_capable: true,
        ..cfg.tls
    };
    assert!(matches!(
        Client::new(cfg, tls12_support::random(1), TestAuth::default(), 0),
        Err(Error::Invalid(_))
    ));
    // A server that selects 1.3 by the extension is refused: unsupported_extension.
    let mut s = sim(0xc02b, P256, 1200, 0, NetConfig::default(), 34);
    s.server.extra_sh_exts = vec![(43, vec![0xfe, 0xfc])];
    s.run_to_close();
    assert!(s.client.is_closed() && !s.client.is_established());
    assert!(
        s.server.alerts_received.contains(&(2, 110)),
        "{:?}",
        s.server.alerts_received
    );
}

// The server role (M7, `dtls_server`): the full suite is `tests/dtls_server.rs`; this is the row's own test, the
// cookie exchange and the handshake against the crate's client in lockstep.
#[test]
fn server_handshake_with_cookie() {
    use tlskit::dtls_server::{Config as ServerCfg, Server};
    use tlskit::tls12_server::{Credential, ServerConfig};

    let mut tls = ServerConfig::new(vec![Credential::ecdhe(
        big_chain(),
        Box::new(tls12_support::TestSigner::ecdsa_p256()),
    )]);
    tls.cipher_suites = vec![CipherSuite(0xc02b)];
    tls.groups = vec![tlskit::tls12_msg::NamedGroup(P256)];
    let mut cfg = ServerCfg::new(tls, b"192.0.2.1:4433".to_vec(), [7; 32]);
    cfg.pmtu = 400;
    let mut server = Server::new(cfg, tls12_support::random(9)).unwrap();
    let mut client = client_with(dtls_config(0xc02b, P256, 400), 3);

    // The ClientHello without a cookie gets one HelloVerifyRequest and leaves the server without state.
    let hello = client.poll_transmit().unwrap();
    server.handle_datagram(0, &hello).unwrap();
    assert!(server.is_stateless() && server.next_deadline().is_none());
    let hvr = server.poll_transmit().unwrap();
    assert!(server.poll_transmit().is_none() && hvr.len() <= hello.len());
    client.handle_datagram(0, &hvr).unwrap();
    assert_eq!(client.hello_verify_requests(), 1);

    for now in 1..40 {
        while let Some(d) = client.poll_transmit() {
            server.handle_datagram(now, &d).unwrap();
        }
        while let Some(d) = server.poll_transmit() {
            client.handle_datagram(now, &d).unwrap();
        }
        if client.is_established() && server.is_established() {
            break;
        }
    }
    assert!(client.is_established() && server.is_established());
    assert!(!server.is_stateless());
    assert_eq!(server.cipher_suite(), Some(CipherSuite(0xc02b)));
    assert_eq!(client.poll_event(), Some(Event::HandshakeComplete));
    client.send_application_data(b"hello server").unwrap();
    server
        .handle_datagram(50, &client.poll_transmit().unwrap())
        .unwrap();
    server.poll_event(); // HandshakeComplete
    assert_eq!(
        server.poll_event(),
        Some(Event::ApplicationData(b"hello server".to_vec()))
    );
    server.send_application_data(b"hello client").unwrap();
    client
        .handle_datagram(50, &server.poll_transmit().unwrap())
        .unwrap();
    assert_eq!(
        client.poll_event(),
        Some(Event::ApplicationData(b"hello client".to_vec()))
    );
}

// ---- more rows ------------------------------------------------------------------------------------------------

#[test]
fn offer_is_aead_only_without_compression() {
    // The default offer: six AEAD ECDHE suites, no stream cipher, no CBC, no null, no RSA transport; compression is
    // the null method only.
    let all: Vec<u16> = TlsConfig::default()
        .cipher_suites
        .iter()
        .map(|s| s.0)
        .collect();
    assert_eq!(all, vec![0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030]);
    let mut c = Client::new(
        dtls::Config::default(),
        tls12_support::random(2),
        TestAuth::default(),
        0,
    )
    .unwrap();
    let msgs = plaintext_messages(&[c.poll_transmit().unwrap()]);
    let f = ClientHelloFields::parse(&msgs[0].body).unwrap();
    let on_wire: Vec<u16> = f
        .cipher_suites
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    assert_eq!(on_wire, all);
    assert_eq!(f.compression_methods, [0]);
    // A caller cannot add a suite that DTLS forbids (RC4, RFC 6347 section 4.1.2.2) or this engine does not build.
    for forbidden in [
        0x0004u16, 0x0005, 0xc011, 0xc007, 0x002f, 0x0035, 0xc013, 0xc014, 0x0000, 0x009c,
    ] {
        let mut cfg = dtls::Config::default();
        cfg.tls.cipher_suites = vec![CipherSuite(forbidden)];
        assert!(
            Client::new(cfg, tls12_support::random(1), TestAuth::default(), 0).is_err(),
            "{forbidden:#x} must not be offered"
        );
    }
    // RSA key transport stays off unless the caller says so (RFC 10015).
    let mut cfg = dtls::Config::default();
    cfg.tls = cfg.tls.with_rsa_key_transport();
    assert!(Client::new(cfg, tls12_support::random(3), TestAuth::default(), 0).is_ok());
}

#[test]
fn every_datagram_lost_in_turn_is_recovered() {
    // First count the datagrams of a clean run, then lose each one in turn (once): retransmission recovers.
    for (suite, group, pmtu) in [
        (0xc02bu16, P256, 1200usize),
        (0xcca8, X25519, 150),
        (0xc030, P384, 150),
        (0xc02b, X25519, 400),
    ] {
        let mut clean = sim(suite, group, pmtu, 1, NetConfig::default(), 51);
        clean.run_handshake();
        established(&clean);
        let n = clean.log.len();
        assert!(n >= 6, "{n}");
        let mut slowest = 0;
        for i in 0..n {
            let net = NetConfig {
                latency_ms: 5,
                drop: vec![i],
                ..NetConfig::default()
            };
            let mut s = sim(suite, group, pmtu, 1, net, 51);
            s.run_handshake();
            assert!(s.log[i].2, "datagram {i} was dropped");
            assert!(
                s.client.is_established(),
                "suite {suite:#x} pmtu {pmtu}: losing datagram {i} of {n}: {:?} {:?}",
                s.client_error,
                s.server.log
            );
            assert!(s.server.log.is_empty(), "{:?}", s.server.log);
            assert_eq!(s.server.stage, Stage::Done);
            slowest = slowest.max(s.now);
        }
        assert!(slowest >= 1_000, "losses need the timer: {slowest}");
    }
    // The same without the cookie exchange, and with the whole first flight lost twice.
    let mut s = sim(
        0xc02b,
        P256,
        1200,
        0,
        NetConfig {
            drop: vec![0, 1],
            ..NetConfig::default()
        },
        52,
    );
    s.run_handshake();
    established(&s);
    assert!(s.now >= 3_000, "two lost flights: 1 s then 2 s: {}", s.now);
}

#[test]
fn random_loss_duplication_and_reordering() {
    for seed in 1..=24u64 {
        let net = NetConfig {
            latency_ms: 20,
            jitter_ms: 60,
            loss_permille: 120,
            dup_permille: 150,
            ..NetConfig::default()
        };
        let (suite, group) = MATRIX[usize::try_from(seed).unwrap() % MATRIX.len()];
        let pmtu = [150, 300, 1200][usize::try_from(seed).unwrap() % 3];
        let mut s = sim(
            suite,
            group,
            pmtu,
            u8::try_from(seed % 3).unwrap(),
            net,
            seed,
        );
        s.run_handshake();
        assert!(
            s.client.is_established(),
            "seed {seed}: {:?} {:?}",
            s.client_error,
            s.server.log
        );
        assert!(s.server.log.is_empty(), "seed {seed}: {:?}", s.server.log);
    }
}

#[test]
fn duplicated_and_reordered_datagrams() {
    let mut reordered_runs = 0;
    for seed in 1..=12u64 {
        let net = NetConfig {
            latency_ms: 10,
            jitter_ms: 90,
            dup_permille: 400,
            ..NetConfig::default()
        };
        let pmtu = [150, 1200][usize::try_from(seed).unwrap() % 2];
        let mut s = sim(0xc02b, P256, pmtu, 1, net, seed);
        s.run_handshake();
        established(&s);
        let inversions = s.delivered.windows(2).filter(|w| w[1] < w[0]).count();
        if inversions > 0 {
            reordered_runs += 1;
        }
        // Duplicates reached the endpoints and were recognised: nothing was delivered twice to the application.
        assert_eq!(s.events, vec![Event::HandshakeComplete]);
    }
    assert!(reordered_runs >= 8, "{reordered_runs} runs reordered");
    // A deterministic duplicate of every early datagram: each record is seen twice and acted on once.
    let net = NetConfig {
        duplicate: (0..64).collect(),
        ..NetConfig::default()
    };
    let mut s = sim(0xc02b, P256, 150, 1, net, 9);
    s.run_handshake();
    established(&s);
    assert_eq!(
        s.server.flight4_sends, 1,
        "a duplicate record is not a repeat of the flight"
    );
    assert_eq!(s.server.flight6_sends, 1);
    assert_eq!(s.transmitted, s.log.len());
}

#[test]
fn epoch_and_replay_discipline() {
    // Records of the previous epoch after the server's ChangeCipherSpec are still read until the handshake is
    // complete: a repeat of flight 4 (epoch 0, new records) then makes the client resend flight 5.
    let mut p = Pair::new(0xc02b, P256, 1200, 1);
    let flight4 = p.to_flight4();
    p.now = 1_000;
    p.to_client(&flight4);
    let f5 = p.client_out();
    assert!(!f5.is_empty());
    p.server.take_output();
    p.to_server(&f5);
    let flight6 = p.server.take_output();
    assert_eq!(flight6.len(), 1);
    let ccs_only = p.server.pack(&[p.server.flight6[0].clone()]);
    let finished_only = p.server.pack(&[p.server.flight6[1].clone()]);
    p.now = 2_000;
    p.to_client(&ccs_only); // the epoch changes now
    assert!(p.client_error.is_none());
    // A second ChangeCipherSpec (a repeat of the flight) is dropped, not an error.
    let ccs_twice = p.server.pack(&[p.server.flight6[0].clone()]);
    p.to_client(&ccs_twice);
    assert!(p.client_error.is_none(), "{:?}", p.client_error);
    let items = p.server.flight4.clone();
    let old_epoch = p.server.pack(&items);
    p.to_client(&old_epoch);
    assert!(p.client_error.is_none(), "{:?}", p.client_error);
    assert!(
        !p.client_out().is_empty(),
        "the old-epoch repeat was read and answered"
    );
    // The Finished completes it, and the old epoch is then gone.
    p.to_client(&finished_only);
    assert!(p.client.is_established());
    assert_eq!(p.events, vec![Event::HandshakeComplete]);
    let stale = p.server.pack(&items);
    p.to_client(&stale);
    assert!(p.client_out().is_empty());
    let ccs_again = p.server.pack(&[p.server.flight6[0].clone()]);
    p.to_client(&ccs_again);
    assert!(p.client.is_established() && p.client_error.is_none());

    // After the ChangeCipherSpec the only handshake message of the new epoch is the Finished: another is fatal
    // (the record is authenticated, so it is the server's doing).
    let mut p = Pair::new(0xc02b, P256, 1200, 0);
    let flight4 = p.to_flight4();
    p.to_client(&flight4);
    let f5 = p.client_out();
    p.to_server(&f5);
    let _ = p.server.take_output();
    let ccs = p.server.pack(&[p.server.flight6[0].clone()]);
    p.to_client(&ccs);
    let frag = fragment_message(14, 9, &[], 100).unwrap().remove(0);
    let d = p.server.seal(1, ContentType::Handshake, &frag);
    p.to_client(&[d]);
    assert!(p.client_error.is_some());
    let out = p.client_out();
    assert_eq!(alert_of_client(&mut p.server, &out), vec![(2, 10)]);

    // Records of the new epoch ahead of the ChangeCipherSpec are held, not lost, and not misread.
    let mut p = Pair::new(0xc02b, P256, 1200, 0);
    let flight4 = p.to_flight4();
    p.to_client(&flight4);
    let f5 = p.client_out();
    p.to_server(&f5);
    let _ = p.server.take_output();
    let ccs = p.server.pack(&[p.server.flight6[0].clone()]);
    let fin = p.server.pack(&[p.server.flight6[1].clone()]);
    let early = p.server.app_datagram(b"ahead");
    p.to_client(&fin);
    p.to_client(&[early]);
    assert!(
        !p.client.is_established(),
        "not before the ChangeCipherSpec"
    );
    assert!(p.events.is_empty());
    p.to_client(&ccs);
    assert!(p.client.is_established(), "{:?}", p.client_error);
    assert_eq!(
        p.events,
        vec![
            Event::HandshakeComplete,
            Event::ApplicationData(b"ahead".to_vec())
        ]
    );

    // Application data of the new epoch that outruns the Finished is held until the Finished has verified.
    let mut p = Pair::new(0xc02b, P256, 1200, 0);
    let flight4 = p.to_flight4();
    p.to_client(&flight4);
    let f5 = p.client_out();
    p.to_server(&f5);
    let _ = p.server.take_output();
    let ccs = p.server.pack(&[p.server.flight6[0].clone()]);
    let fin = p.server.pack(&[p.server.flight6[1].clone()]);
    let early = p.server.app_datagram(b"ahead");
    p.to_client(&ccs);
    p.now = 5_000;
    p.to_client(&[early]);
    assert!(p.events.is_empty(), "held, not delivered: {:?}", p.events);
    assert!(!p.client.is_established());
    assert!(
        !p.client_out().is_empty(),
        "data ahead of the Finished suggests our flight was lost in part: it is sent again"
    );
    p.to_client(&fin);
    assert_eq!(
        p.events,
        vec![
            Event::HandshakeComplete,
            Event::ApplicationData(b"ahead".to_vec())
        ]
    );

    // A plaintext Finished is never the Finished, and a ChangeCipherSpec before flight 5 is dropped.
    let mut p = Pair::new(0xc02b, P256, 1200, 0);
    let flight4 = p.to_flight4();
    let fake_ccs = p.server.seal(0, ContentType::ChangeCipherSpec, &[1]);
    let fake_fin = {
        let frag = fragment_message(20, 4, &[0u8; 12], 100).unwrap().remove(0);
        p.server.seal(0, ContentType::Handshake, &frag)
    };
    p.to_client(&[fake_ccs.clone(), fake_fin.clone()]);
    assert!(p.client_error.is_none(), "{:?}", p.client_error);
    p.to_client(&flight4);
    assert!(p.client_error.is_none(), "{:?}", p.client_error);
    p.to_client(&[fake_fin]);
    assert!(p.client_error.is_none(), "{:?}", p.client_error);
    p.settle();
    assert!(p.client.is_established(), "{:?}", p.client_error);
    assert!(p.server.log.is_empty(), "{:?}", p.server.log);
    p.to_client(&[fake_ccs]);
    assert!(p.client.is_established());

    // Replay and wrong epochs after the handshake.
    let mut p = Pair::new(0xcca9, P256, 1200, 1);
    p.settle_handshake();
    let d1 = p.server.app_datagram(b"alpha");
    let d2 = p.server.app_datagram(b"beta");
    p.to_client(&[d2.clone(), d1.clone(), d2.clone(), d1.clone()]);
    assert_eq!(
        p.events,
        vec![
            Event::ApplicationData(b"beta".to_vec()),
            Event::ApplicationData(b"alpha".to_vec())
        ],
        "reordered records both arrive, repeats do not"
    );
    p.events.clear();
    let wrong_epoch = p.server.seal(0, ContentType::ApplicationData, b"plain");
    let future_epoch = {
        let mut d = d1.clone();
        d[4] = 2;
        d
    };
    let old_handshake = {
        let frag = fragment_message(14, 4, &[], 100).unwrap().remove(0);
        p.server.seal(0, ContentType::Handshake, &frag)
    };
    p.to_client(&[wrong_epoch, future_epoch, old_handshake]);
    assert!(p.events.is_empty());
    assert!(p.client_out().is_empty());
    assert!(p.client.is_established());
    // The same on the client's records: the server rejects repeats.
    p.client.send_application_data(b"up").unwrap();
    let up = p.client_out();
    p.to_server(&up);
    p.to_server(&up);
    assert_eq!(p.server.app_received, vec![b"up".to_vec()]);

    // Conflicting or oversize fragments in the unauthenticated epoch are dropped silently.
    let mut p = Pair::new(0xc02b, P256, 150, 0);
    let _ = p.to_flight4();
    let items = p.server.flight4.clone();
    p.server.set_pmtu(1200);
    let first_part: Vec<Vec<u8>> = items[..8]
        .iter()
        .map(|it| p.server.seal(0, ContentType::Handshake, &it.data))
        .collect();
    p.to_client(&first_part);
    let big = Fragment {
        msg_type: 11,
        length: 0x00ff_ffff,
        message_seq: 3,
        fragment_offset: 0,
        body: &[1, 2, 3],
    }
    .encode()
    .unwrap();
    let junk = p.server.seal(0, ContentType::Handshake, &big);
    let clash = {
        let f = Fragment::parse(&items[5].data).unwrap();
        let mut body = f.body.to_vec();
        body[0] ^= 0xff;
        let enc = Fragment { body: &body, ..f }.encode().unwrap();
        p.server.seal(0, ContentType::Handshake, &enc)
    };
    p.to_client(&[junk, clash]);
    assert!(p.client_error.is_none(), "{:?}", p.client_error);
    let rest: Vec<Vec<u8>> = items[8..]
        .iter()
        .map(|it| p.server.seal(0, ContentType::Handshake, &it.data))
        .collect();
    p.to_client(&rest);
    p.settle();
    assert!(p.client.is_established(), "{:?}", p.client_error);
}

#[test]
fn finished_and_authenticator_failures() {
    // A Finished that does not verify: decrypt_error, in the new epoch (the client's keys are installed), and no
    // established association.
    let mut p = Pair::new(0xc02b, P256, 1200, 1);
    p.server.corrupt_finished = true;
    let flight4 = p.to_flight4();
    p.to_client(&flight4);
    let f5 = p.client_out();
    p.to_server(&f5);
    let flight6 = p.server.take_output();
    p.to_client(&flight6);
    assert!(p.client_error.is_some());
    assert!(p.client.is_closed() && !p.client.is_established());
    assert!(p.events.is_empty());
    let out = p.client_out();
    assert_eq!(out.len(), 1);
    let h = &records_of(&out[0])[0].0;
    assert_eq!((h.content_type, h.epoch), (ContentType::Alert, 1));
    assert_eq!(alert_of_client(&mut p.server, &out), vec![(2, 51)]);
    assert!(p.client.send_application_data(b"x").is_err());

    // A ServerKeyExchange whose signature is wrong: the Authenticator says no, and its alert is used.
    let mut s = sim(0xc02b, P256, 1200, 0, NetConfig::default(), 61);
    s.server.corrupt_ske = true;
    s.run_to_close();
    assert!(matches!(
        s.client_error,
        Some(Error::Alert(Alert::DecryptError))
    ));
    assert!(s.server.alerts_received.contains(&(2, 51)));
    assert_eq!(s.client.authenticator().calls.len(), 1);

    // The Authenticator's own alert is the one sent.
    for alert in [
        Alert::UnknownCa,
        Alert::CertificateExpired,
        Alert::AccessDenied,
    ] {
        let mut auth = TestAuth::default();
        auth.reject = Some(alert);
        let client = client_with_auth(dtls_config(0xc02f, X25519, 300), 3, auth);
        let mut server = DtlsServer::new(0xc02f, X25519);
        server.set_pmtu(300);
        let mut s = Sim::new(client, server, NetConfig::default(), 3);
        s.run_to_close();
        assert!(matches!(s.client_error, Some(Error::Alert(a)) if a == alert));
        assert!(
            s.server.alerts_received.contains(&(2, alert.to_u8())),
            "{alert:?}"
        );
        assert!(!s.client.is_established());
    }

    // No extended master secret, a suite that was not offered, and a certificate-less server are refused.
    let mut s = sim(0xc02b, P256, 1200, 0, NetConfig::default(), 62);
    s.server.inner.ems = false;
    s.run_to_close();
    assert!(s.server.alerts_received.contains(&(2, 40)));
    let mut s = sim(0xc02b, P256, 1200, 0, NetConfig::default(), 63);
    s.server.inner.suite = 0xc02c; // answers with a suite the client did not list
    s.run_to_close();
    assert!(
        s.server.alerts_received.contains(&(2, 47)),
        "{:?}",
        s.server.alerts_received
    );
    let mut s = sim(0xc02b, P256, 1200, 0, NetConfig::default(), 64);
    s.server.chain = vec![];
    s.run_to_close();
    assert!(!s.client.is_established());
    assert!(
        s.server.alerts_received.contains(&(2, 40)),
        "{:?}",
        s.server.alerts_received
    );
}

#[test]
fn handshake_timeout_fails_cleanly() {
    // The server never answers at all.
    let net = NetConfig {
        drop: (0..10_000).collect(),
        ..NetConfig::default()
    };
    let mut s = sim(0xc02b, P256, 1200, 1, net, 71);
    s.run(10_000_000, |s| s.client.is_closed());
    assert!(s.client.is_closed());
    assert!(matches!(s.client_error, Some(Error::Invalid(_))));
    assert_eq!(
        s.now, 363_000,
        "1+2+4+8+16+32 then 60 s steps, ten retransmissions"
    );
    assert_eq!(s.client.next_deadline(), None);
    assert_eq!(
        s.transmitted, 11,
        "the first flight and ten retransmissions, no alert"
    );
    assert!(s.events.is_empty());

    // The server answers the cookie round and then goes quiet: flight 3 is the one given up on.
    let mut p = Pair::new(0xc02b, P256, 1200, 1);
    let hvr = p.client_says();
    p.to_client(&hvr);
    let f3 = p.client_out();
    assert_eq!(f3.len(), 1);
    let mut retransmissions = 0;
    while let Some(d) = p.client.next_deadline() {
        match p.client.handle_timeout(d) {
            Ok(()) => retransmissions += p.client_out().len(),
            Err(e) => {
                assert!(matches!(e, Error::Invalid(_)));
                break;
            }
        }
    }
    assert_eq!(retransmissions, 10);
    assert!(p.client.is_closed());
    assert!(p.client_out().is_empty());

    // The server vanishes after flight 5: the Finished flight is given up on the same way.
    let mut p = Pair::new(0xc02b, P256, 1200, 0);
    let flight4 = p.to_flight4();
    p.to_client(&flight4);
    let f5 = p.client_out();
    assert!(!f5.is_empty());
    let mut retx = 0;
    while let Some(d) = p.client.next_deadline() {
        if p.client.handle_timeout(d).is_err() {
            break;
        }
        let out = p.client_out();
        assert_eq!(out.len(), f5.len());
        retx += 1;
    }
    assert_eq!(retx, 10);
    assert!(p.client.is_closed() && !p.client.is_established());
    assert!(p.client.send_application_data(b"x").is_err());
}

#[test]
fn application_data_both_ways_replay_rejected() {
    for &(suite, group) in &[(0xc02bu16, P256), (0xc030, P384), (0xcca8, X25519)] {
        let mut p = Pair::new(suite, group, 1200, 1);
        assert!(
            p.client.send_application_data(b"early").is_err(),
            "not before the handshake"
        );
        p.settle_handshake();
        // Client to server: several records, one datagram each, sequence numbers counting up in epoch 1.
        let mut seqs = Vec::new();
        let messages: Vec<Vec<u8>> = vec![b"a".to_vec(), Vec::new(), vec![9u8; 1000]];
        for (i, m) in messages.iter().enumerate() {
            p.client.send_application_data(m).unwrap();
            let out = p.client_out();
            assert_eq!(out.len(), 1, "one record, one datagram");
            let rs = records_of(&out[0]);
            assert_eq!(rs.len(), 1);
            assert_eq!(
                (rs[0].0.content_type, rs[0].0.epoch),
                (ContentType::ApplicationData, 1)
            );
            seqs.push(rs[0].0.sequence);
            p.to_server(&out);
            p.to_server(&out); // a replay changes nothing
            assert_eq!(p.server.app_received.len(), i + 1);
            assert_eq!(&p.server.app_received[i], m);
        }
        assert_eq!(
            seqs.windows(2).map(|w| w[1] - w[0]).collect::<Vec<_>>(),
            vec![1, 1]
        );
        // Server to client, with a replay and out-of-order delivery.
        let a = p.server.app_datagram(b"first");
        let b = p.server.app_datagram(&vec![1u8; 700]);
        let c = p.server.app_datagram(b"third");
        p.to_client(&[c.clone(), a.clone(), a.clone(), b.clone(), c]);
        assert_eq!(
            p.events,
            vec![
                Event::ApplicationData(b"third".to_vec()),
                Event::ApplicationData(b"first".to_vec()),
                Event::ApplicationData(vec![1u8; 700]),
            ]
        );
        assert!(p.client_error.is_none());
        assert!(p.client_out().is_empty(), "replays are not answered");
    }
}

#[test]
fn engine_is_deterministic_for_the_same_inputs() {
    // Same randomness and same network: the same datagrams, byte for byte (the clock is the caller's).
    let run = || {
        let net = NetConfig {
            latency_ms: 20,
            jitter_ms: 40,
            loss_permille: 100,
            dup_permille: 100,
            ..NetConfig::default()
        };
        let mut s = sim(0xc02f, X25519, 300, 1, net, 77);
        s.run_handshake();
        assert!(s.client.is_established());
        s.log
            .iter()
            .map(|(d, b, l)| (*d == Dir::ClientToServer, b.clone(), *l))
            .collect::<Vec<_>>()
    };
    assert_eq!(run(), run());
}

#[test]
fn a_network_duplicate_of_an_epoch_0_record_is_not_a_retransmission_of_the_flight() {
    // Epoch 0 has no replay window, so a repeated record is delivered again (flagged `repeat`). The client must not
    // take it for the server repeating flight 4: that would answer a duplicated or replayed datagram with flight 5
    // each time. A genuine repeat (the same messages in new records) still does.
    let mut p = Pair::new(0xc02b, P256, 1200, 1);
    let flight4 = p.to_flight4();
    p.now = 1_000;
    p.to_client(&flight4);
    let f5 = p.client_out();
    assert!(!f5.is_empty());
    p.now = 5_000; // past the minimum interval between answers to repeats
    p.to_client(&flight4);
    assert!(p.client_error.is_none(), "{:?}", p.client_error);
    assert!(
        p.client_out().is_empty(),
        "the same datagrams again are not a retransmission"
    );
    let items = p.server.flight4.clone();
    let fresh = p.server.pack(&items);
    p.now = 9_000;
    p.to_client(&fresh);
    assert!(
        !p.client_out().is_empty(),
        "the same messages in new records are one: flight 5 is sent again"
    );
}
