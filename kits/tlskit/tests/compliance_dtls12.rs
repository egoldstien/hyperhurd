//! Tests added by the RFC 6347 conformance matrix (`docs/compliance/rfc6347.tsv`) for obligations that had no named
//! test of their own, and the ignored stubs of the matrix rows that stay open (`ROADMAP.md`, M5). Sources and the
//! decisions are in `docs/compliance/README.md` and `docs/notes/compliance-dtls.md`.

#![allow(clippy::pedantic, clippy::type_complexity)]

mod common;
mod dtls_support;
mod tls12_support;

use dtls_support::{big_chain, client_with, dtls_config};
use tls12_support::{P256, TestAuth, TestSigner, random};
use tlskit::dtls::{Client, DEFAULT_MIN_PMTU, Event};
use tlskit::dtls_assoc::{AssociationTable, Delivery, UNSENT_LIMIT};
use tlskit::dtls_server::{Config as ServerCfg, Server};
use tlskit::error::Error;
use tlskit::record::{ContentType, DtlsReceiver, DtlsSender, split_datagram};
use tlskit::tls12_msg::{CipherSuite, NamedGroup};
use tlskit::tls12_server::{Credential, ServerConfig};

const ADDRESS: &[u8] = b"198.51.100.7:50123";
const SUITE: u16 = 0xc02b;

fn server() -> Server {
    server_from(server_config(ADDRESS), 0x5e57)
}

fn server_from(cfg: ServerCfg, seed: u64) -> Server {
    Server::new(cfg, random(seed)).unwrap()
}

fn server_config(address: &[u8]) -> ServerCfg {
    let mut tls = ServerConfig::new(vec![Credential::ecdhe(
        big_chain(),
        Box::new(TestSigner::ecdsa_p256()),
    )]);
    tls.cipher_suites = vec![CipherSuite(SUITE)];
    tls.groups = vec![NamedGroup(P256)];
    let mut cfg = ServerCfg::new(tls, address.to_vec(), [0x5a; 32]);
    cfg.pmtu = 1200;
    cfg
}

/// Moves datagrams both ways, at `now`, until nothing is left to send.
fn pump(c: &mut Client<TestAuth>, s: &mut Server, now: u64) {
    for _ in 0..64 {
        let mut moved = false;
        while let Some(d) = c.poll_transmit() {
            s.handle_datagram(now, &d).unwrap();
            moved = true;
        }
        while let Some(d) = s.poll_transmit() {
            c.handle_datagram(now, &d).unwrap();
            moved = true;
        }
        if !moved {
            return;
        }
    }
    panic!("the exchange does not settle");
}

fn established_pair() -> (Client<TestAuth>, Server) {
    let mut c = client_with(dtls_config(SUITE, P256, 1200), 7);
    let mut s = server();
    pump(&mut c, &mut s, 0);
    assert!(c.is_established() && s.is_established());
    while c.poll_event().is_some() {}
    while s.poll_event().is_some() {}
    (c, s)
}

// ---- RFC 6347 section 4.1, paragraph 14 ----------------------------------------------------------------------------

#[test]
fn sequence_number_is_used_up_and_not_wrapped() {
    // The 48-bit record sequence number of an epoch ends at 2^48 - 1: the last record is written with it, the next
    // write is refused (an association must be abandoned or rehandshaken first, never wrapped) and writes nothing.
    let last = (1u64 << 48) - 1;
    let mut tx = DtlsSender::new();
    tx.fast_forward_sequence(0, last - 1).unwrap();
    let mut out = Vec::new();
    tx.write(0, ContentType::Handshake, b"one before", &mut out)
        .unwrap();
    let n = out.len();
    tx.write(0, ContentType::Handshake, b"the last", &mut out)
        .unwrap();
    assert_eq!(
        &out[n + 5..n + 11],
        &[0xff; 6],
        "2^48 - 1 is the last number"
    );
    let before = out.len();
    for _ in 0..3 {
        assert!(matches!(
            tx.write(0, ContentType::Handshake, b"wrap", &mut out),
            Err(Error::TooLong(_))
        ));
    }
    assert_eq!(out.len(), before, "a refused write leaves no octets");
    // The numbers never move backwards, so the guard cannot be talked round.
    assert!(tx.fast_forward_sequence(0, 5).is_err());
    // The receiver takes the largest number.
    let mut rx = DtlsReceiver::new();
    let r = rx.open_datagram(&out[n..before]);
    assert_eq!(r.records[0].sequence, last);
}

// ---- RFC 6347 section 4.2.8 ----------------------------------------------------------------------------------------

#[test]
fn an_unproven_client_hello_does_not_destroy_an_established_association() {
    // A client that lost its state (a reboot on the same address and port) starts again with an epoch-0 ClientHello.
    // The server must not give up the association it has until the newcomer has shown it can receive: here the
    // newcomer never answers, so the association stays, with data both ways, whether the hello comes inside the hold
    // after the last flight or long after it.
    for (name, at) in [("inside the hold", 100u64), ("after the hold", 600_000)] {
        let (mut c, mut s) = established_pair();
        let mut stranger = client_with(dtls_config(SUITE, P256, 1200), 99);
        let hello = stranger.poll_transmit().unwrap();
        s.handle_datagram(at, &hello).unwrap();
        // Whatever the server answers (a cookie request or nothing) goes nowhere: the stranger stays silent.
        while s.poll_transmit().is_some() {}
        s.handle_timeout(at + 1).unwrap();
        assert!(
            s.is_established() && !s.is_closed(),
            "{name}: association destroyed"
        );
        assert!(s.poll_event().is_none(), "{name}: spurious event");
        c.send_application_data(b"still here").unwrap();
        s.send_application_data(b"and here").unwrap();
        pump(&mut c, &mut s, at + 2);
        assert_eq!(
            s.poll_event(),
            Some(Event::ApplicationData(b"still here".to_vec())),
            "{name}"
        );
        assert_eq!(
            c.poll_event(),
            Some(Event::ApplicationData(b"and here".to_vec())),
            "{name}"
        );
    }
}

// ---- RFC 6347 section 4.1.1.1 ---------------------------------------------------------------------------------------

fn take_client(c: &mut Client<TestAuth>) -> Vec<Vec<u8>> {
    std::iter::from_fn(|| c.poll_transmit()).collect()
}

fn take_server(s: &mut Server) -> Vec<Vec<u8>> {
    std::iter::from_fn(|| s.poll_transmit()).collect()
}

fn longest(datagrams: &[Vec<u8>]) -> usize {
    datagrams.iter().map(Vec::len).max().expect("datagrams")
}

/// The cookie exchange by hand: returns the client, the server, the `ClientHello` that carried the cookie and the
/// server's flight 2.
fn to_flight2(mut s: Server) -> (Client<TestAuth>, Server, Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let mut c = client_with(dtls_config(SUITE, P256, 1200), 7);
    for d in take_client(&mut c) {
        s.handle_datagram(0, &d).unwrap();
    }
    for d in take_server(&mut s) {
        c.handle_datagram(0, &d).unwrap();
    }
    let hello = take_client(&mut c);
    for d in &hello {
        s.handle_datagram(0, d).unwrap();
    }
    let flight2 = take_server(&mut s);
    assert!(longest(&flight2) > 600, "the chain fills the datagrams");
    (c, s, hello, flight2)
}

fn server_with_floor(min_pmtu: usize) -> Server {
    let mut cfg = server_config(ADDRESS);
    cfg.min_pmtu = min_pmtu;
    server_from(cfg, 0x5e57)
}

/// Fires the server's next timer and returns what it sends.
fn expire(s: &mut Server) -> Vec<Vec<u8>> {
    let at = s.next_deadline().expect("a timer runs");
    s.handle_timeout(at).unwrap();
    take_server(s)
}

/// A whole handshake over a path that drops every server datagram longer than `limit`. True when both sides finish
/// before either gives up.
fn handshake_over_narrow_path(s: &mut Server, limit: usize) -> (Client<TestAuth>, bool) {
    let mut c = client_with(dtls_config(SUITE, P256, 1200), 7);
    let mut now = 0;
    for _ in 0..1000 {
        let up = take_client(&mut c);
        for d in &up {
            s.handle_datagram(now, d).unwrap();
        }
        let down = take_server(s);
        for d in down.iter().filter(|d| d.len() <= limit) {
            c.handle_datagram(now, d).unwrap();
        }
        if c.is_established() && s.is_established() {
            return (c, true);
        }
        if up.is_empty() && down.is_empty() {
            let Some(at) = [c.next_deadline(), s.next_deadline()]
                .into_iter()
                .flatten()
                .min()
            else {
                return (c, false);
            };
            now = at;
            if c.handle_timeout(now).is_err() || s.handle_timeout(now).is_err() {
                return (c, false);
            }
        }
    }
    panic!("the exchange does not settle");
}

#[test]
fn server_backs_off_to_smaller_records_when_retransmissions_go_unanswered() {
    // The first two timer-driven retransmissions keep the size; the third, fifth, seventh and ninth halve it, down to
    // the floor.
    let (mut c, mut s, _, _) = to_flight2(server_with_floor(150));
    let mut last = Vec::new();
    for (i, size) in [1200, 1200, 600, 600, 300, 300, 150, 150, 150, 150]
        .into_iter()
        .enumerate()
    {
        last = expire(&mut s);
        assert_eq!(s.current_pmtu(), size, "retransmission {}", i + 1);
        let n = longest(&last);
        assert!(n <= size && n > size / 2, "retransmission {}: {n}", i + 1);
    }
    // The messages cut small are the same messages: the client completes the handshake from them, and its answer
    // stops the back-off.
    for d in &last {
        c.handle_datagram(100_000, d).unwrap();
    }
    pump(&mut c, &mut s, 100_000);
    assert!(c.is_established() && s.is_established());
    assert_eq!(s.current_pmtu(), 150);

    // The budget is not changed by the back-off.
    let (_, mut s, _, _) = to_flight2(server_with_floor(150));
    for _ in 0..10 {
        expire(&mut s);
    }
    let at = s.next_deadline().unwrap();
    assert!(s.handle_timeout(at).is_err() && s.is_closed());

    // The default floor, and a floor at the starting size, which turns the back-off off.
    for (mut server, floor) in [
        (server(), DEFAULT_MIN_PMTU),
        (server_with_floor(1200), 1200),
    ] {
        server = to_flight2(server).1;
        let mut sent = Vec::new();
        for _ in 0..9 {
            sent = expire(&mut server);
        }
        assert_eq!(server.current_pmtu(), floor);
        assert!(longest(&sent) <= floor && longest(&sent) > floor / 2);
    }

    // A retransmission that answers a repeat of the client's flight is not an unanswered one.
    let (_, mut s, hello, _) = to_flight2(server_with_floor(150));
    for k in 1..=8u64 {
        for d in &hello {
            // The same records again, as a new transmission: the client seals afresh, so give them new numbers.
            let mut again = d.clone();
            again[10] = again[10].wrapping_add(u8::try_from(k).unwrap());
            s.handle_datagram(k * 600, &again).unwrap();
        }
        assert!(!take_server(&mut s).is_empty(), "flight 2 is repeated");
    }
    assert_eq!(s.current_pmtu(), 1200);

    // A path that drops the server's long datagrams is crossed after the back-off, and not with the floor above it.
    let mut s = server_with_floor(150);
    let (_, done) = handshake_over_narrow_path(&mut s, 400);
    assert!(done, "the handshake completes over a 400 octet path");
    assert!(s.current_pmtu() <= 400 && s.current_pmtu() >= 150);
    let mut s = server_with_floor(600);
    let (_, done) = handshake_over_narrow_path(&mut s, 400);
    assert!(!done);
    assert_eq!(s.current_pmtu(), 600);

    let mut bad = server_config(ADDRESS);
    bad.min_pmtu = tlskit::dtls_server::MIN_PMTU - 1;
    assert!(matches!(
        Server::new(bad, random(1)),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn the_caller_can_lower_the_path_mtu_of_a_running_engine() {
    // The client: the retransmission of its ClientHello is cut to the new size, and the back-off floor (512 by
    // default) does not raise it again.
    let mut c = client_with(dtls_config(SUITE, P256, 1200), 7);
    let first = take_client(&mut c);
    assert_eq!(first.len(), 1);
    assert!(first[0].len() > 80);
    c.set_pmtu(80).unwrap();
    assert_eq!(c.current_pmtu(), 80);
    let mut again = Vec::new();
    for _ in 0..4 {
        c.handle_timeout(c.next_deadline().unwrap()).unwrap();
        again = take_client(&mut c);
        assert!(again.len() > 1 && longest(&again) <= 80, "{again:?}");
        assert_eq!(c.current_pmtu(), 80);
    }
    let mut s = server();
    for d in &again {
        s.handle_datagram(20_000, d).unwrap();
    }
    pump(&mut c, &mut s, 20_000);
    assert!(c.is_established() && s.is_established());

    // The server: the same with flight 2.
    let (mut c, mut s, _, _) = to_flight2(server());
    s.set_pmtu(200).unwrap();
    assert_eq!(s.current_pmtu(), 200);
    let mut sent = Vec::new();
    for _ in 0..4 {
        sent = expire(&mut s);
        assert!(longest(&sent) <= 200 && sent.len() > 5);
        assert_eq!(s.current_pmtu(), 200);
    }
    for d in &sent {
        c.handle_datagram(20_000, d).unwrap();
    }
    pump(&mut c, &mut s, 20_000);
    assert!(c.is_established() && s.is_established());

    // A server told before it has heard anything cuts its first flight.
    let mut s = server();
    s.set_pmtu(300).unwrap();
    let mut c = client_with(dtls_config(SUITE, P256, 1200), 7);
    for d in take_client(&mut c) {
        s.handle_datagram(0, &d).unwrap();
    }
    for d in take_server(&mut s) {
        c.handle_datagram(0, &d).unwrap();
    }
    for d in take_client(&mut c) {
        s.handle_datagram(0, &d).unwrap();
    }
    assert!(longest(&take_server(&mut s)) <= 300);

    // Established: the next record sealed obeys the new size, what is already queued is left as it is, and a later
    // larger size is taken too.
    let (mut c, mut s) = established_pair();
    let data = [7u8; 500];
    c.send_application_data(&data).unwrap();
    s.send_application_data(&data).unwrap();
    c.set_pmtu(100).unwrap();
    s.set_pmtu(100).unwrap();
    assert!(c.poll_transmit().unwrap().len() > 500);
    assert!(s.poll_transmit().unwrap().len() > 500);
    assert!(matches!(
        c.send_application_data(&data),
        Err(Error::TooLong(_))
    ));
    assert!(matches!(
        s.send_application_data(&data),
        Err(Error::TooLong(_))
    ));
    c.send_application_data(&data[..40]).unwrap();
    s.send_application_data(&data[..40]).unwrap();
    assert!(c.poll_transmit().unwrap().len() <= 100);
    assert!(s.poll_transmit().unwrap().len() <= 100);
    c.set_pmtu(1200).unwrap();
    s.set_pmtu(1200).unwrap();
    c.send_application_data(&data).unwrap();
    s.send_application_data(&data).unwrap();

    // A size too small to be used is refused and changes nothing.
    assert!(matches!(
        c.set_pmtu(tlskit::dtls::MIN_PMTU - 1),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        s.set_pmtu(tlskit::dtls_server::MIN_PMTU - 1),
        Err(Error::Invalid(_))
    ));
    assert_eq!((c.current_pmtu(), s.current_pmtu()), (1200, 1200));
    c.set_pmtu(tlskit::dtls::MIN_PMTU).unwrap();
    s.set_pmtu(tlskit::dtls_server::MIN_PMTU).unwrap();
}

// ---- RFC 6347 section 4.2.8: the association table -----------------------------------------------------------------

type Table = AssociationTable<&'static str>;

const PEER: &str = "198.51.100.7:50123";
const OTHER: &str = "203.0.113.9:4433";

fn give(t: &mut Table, key: &'static str, now: u64, d: &[u8]) -> Delivery {
    t.handle_datagram(&key, now, d, || {
        Ok(server_from(server_config(key.as_bytes()), 0x5e57 + now))
    })
    .unwrap()
}

/// Everything the table wants to send; every datagram must be for `key`.
fn sent_to(t: &mut Table, key: &str) -> Vec<Vec<u8>> {
    std::iter::from_fn(|| t.poll_transmit())
        .map(|(k, d)| {
            assert_eq!(k, key);
            d
        })
        .collect()
}

/// Moves datagrams between a client at `key` and the table until both are quiet.
fn exchange(t: &mut Table, key: &'static str, c: &mut Client<TestAuth>, now: u64) -> Vec<Delivery> {
    let mut deliveries = Vec::new();
    for _ in 0..64 {
        let up = take_client(c);
        for d in &up {
            deliveries.push(give(t, key, now, d));
        }
        let down = sent_to(t, key);
        for d in &down {
            c.handle_datagram(now, d).unwrap();
        }
        if up.is_empty() && down.is_empty() {
            return deliveries;
        }
    }
    panic!("the exchange does not settle");
}

fn events(t: &mut Table) -> Vec<(&'static str, Event)> {
    std::iter::from_fn(|| t.poll_event()).collect()
}

/// Data both ways between a client and the association in service at `key`.
fn serves(t: &mut Table, key: &'static str, c: &mut Client<TestAuth>, now: u64) {
    c.send_application_data(b"up").unwrap();
    t.active_mut(&key)
        .unwrap()
        .send_application_data(b"down")
        .unwrap();
    exchange(t, key, c, now);
    assert_eq!(
        events(t),
        [(key, Event::ApplicationData(b"up".to_vec()))],
        "to the server"
    );
    assert_eq!(
        c.poll_event(),
        Some(Event::ApplicationData(b"down".to_vec())),
        "to the client"
    );
}

fn connected(t: &mut Table, key: &'static str, seed: u64) -> Client<TestAuth> {
    let mut c = client_with(dtls_config(SUITE, P256, 1200), seed);
    exchange(t, key, &mut c, 0);
    assert!(c.is_established() && t.active(&key).unwrap().is_established());
    assert_eq!(events(t), [(key, Event::HandshakeComplete)]);
    while c.poll_event().is_some() {}
    c
}

/// An epoch-0 record with a fatal `handshake_failure` alert, which anyone can send from any address.
fn forged_alert() -> Vec<u8> {
    let mut d = Vec::new();
    let mut tx = DtlsSender::new();
    tx.fast_forward_sequence(0, 1000).unwrap();
    tx.write(0, ContentType::Alert, &[2, 40], &mut d).unwrap();
    d
}

/// A second client on the same address, up to the point where only the server's last word is missing: the cookie
/// exchange is over and flight 5 is in its hands.
fn newcomer_flight5(t: &mut Table, seed: u64, now: u64) -> (Client<TestAuth>, Vec<Vec<u8>>) {
    let mut c = client_with(dtls_config(SUITE, P256, 1200), seed);
    for d in take_client(&mut c) {
        assert_eq!(give(t, PEER, now, &d), Delivery::Stateless);
    }
    for d in sent_to(t, PEER) {
        c.handle_datagram(now, &d).unwrap();
    }
    assert!(!t.has_pending(&PEER), "the cookie request keeps nothing");
    for d in take_client(&mut c) {
        assert_eq!(give(t, PEER, now, &d), Delivery::Challenger);
    }
    assert!(t.has_pending(&PEER));
    for d in sent_to(t, PEER) {
        c.handle_datagram(now, &d).unwrap();
    }
    let flight5 = take_client(&mut c);
    assert!(!flight5.is_empty());
    (c, flight5)
}

/// The datagram's records of epoch 0 alone.
fn plaintext_records(d: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut at = 0;
    for (h, p) in split_datagram(d).map(Result::unwrap) {
        let end = at + 13 + p.len();
        if h.epoch == 0 {
            out.extend_from_slice(&d[at..end]);
        }
        at = end;
    }
    out
}

#[test]
fn a_listener_swaps_an_association_only_after_the_newcomer_proves_reachability() {
    let mut t = Table::new(4);

    // A first association. Its cookie exchange keeps no state.
    let mut old = client_with(dtls_config(SUITE, P256, 1200), 7);
    let hello = old.poll_transmit().unwrap();
    assert_eq!(give(&mut t, PEER, 0, &hello), Delivery::Stateless);
    assert!(t.is_empty());
    for d in sent_to(&mut t, PEER) {
        old.handle_datagram(0, &d).unwrap();
    }
    assert_eq!(exchange(&mut t, PEER, &mut old, 0)[0], Delivery::Existing);
    assert_eq!(events(&mut t), [(PEER, Event::HandshakeComplete)]);
    while old.poll_event().is_some() {}
    assert_eq!(t.len(), 1);

    // A forged ClientHello (the source never answers) starts nothing.
    let mut stranger = client_with(dtls_config(SUITE, P256, 1200), 99);
    let forged = stranger.poll_transmit().unwrap();
    assert_eq!(give(&mut t, PEER, 100, &forged), Delivery::Stateless);
    assert!(!t.has_pending(&PEER));
    assert!(!sent_to(&mut t, PEER).is_empty(), "the cookie request");
    // Neither does a forged plaintext alert, and the association goes on.
    assert_eq!(give(&mut t, PEER, 101, &forged_alert()), Delivery::Ignored);
    serves(&mut t, PEER, &mut old, 102);

    // A newcomer that passes the cookie exchange gets an engine of its own; until its Finished verifies, the old
    // association is in service, also when everything but the Finished has arrived, and when the Finished is wrong.
    let (mut new, flight5) = newcomer_flight5(&mut t, 11, 1000);
    serves(&mut t, PEER, &mut old, 1001);
    for d in &flight5 {
        let plain = plaintext_records(d);
        if !plain.is_empty() {
            give(&mut t, PEER, 1002, &plain);
        }
    }
    serves(&mut t, PEER, &mut old, 1003);
    for d in &flight5 {
        let mut wrong = d.clone();
        *wrong.last_mut().unwrap() ^= 1;
        assert_eq!(give(&mut t, PEER, 1004, &wrong), Delivery::Existing);
    }
    assert!(t.has_pending(&PEER));
    // The newcomer is given plaintext records, so a forged alert can end its handshake, never the association.
    assert_eq!(
        t.handle_datagram(&PEER, 1005, &forged_alert(), || panic!("no new engine")),
        Err(Error::Alert(tlskit::error::Alert::HandshakeFailure))
    );
    assert!(
        !t.active(&PEER).unwrap().is_closed(),
        "a plaintext alert reached the old one"
    );
    let _ = sent_to(&mut t, PEER);
    assert_eq!(events(&mut t), []);

    // The forged alert ended the newcomer, not the old association.
    assert!(!t.has_pending(&PEER));
    serves(&mut t, PEER, &mut old, 1006);

    // Again, and this time the Finished arrives: the old association is abandoned.
    let (mut newer, flight5) = newcomer_flight5(&mut t, 12, 2000);
    let replaced: Vec<_> = flight5
        .iter()
        .map(|d| give(&mut t, PEER, 2001, d))
        .collect();
    assert_eq!(replaced.last(), Some(&Delivery::Replaced));
    assert!(!t.has_pending(&PEER) && t.len() == 1);
    assert_eq!(events(&mut t), [(PEER, Event::HandshakeComplete)]);
    for d in sent_to(&mut t, PEER) {
        newer.handle_datagram(2002, &d).unwrap();
    }
    assert!(newer.is_established());
    while newer.poll_event().is_some() {}
    serves(&mut t, PEER, &mut newer, 2003);
    old.send_application_data(b"gone").unwrap();
    for d in take_client(&mut old) {
        give(&mut t, PEER, 2004, &d);
    }
    assert_eq!(events(&mut t), [], "the old keys are gone");
    assert!(!new.is_established());
    assert!(new.close().is_ok());

    // A newcomer that stops half way is dropped when its retransmission budget is spent; the association stays.
    let _abandoned = newcomer_flight5(&mut t, 13, 3000);
    for _ in 0..32 {
        let Some(at) = t.next_deadline() else { break };
        t.handle_timeout(at);
        let _ = sent_to(&mut t, PEER);
        if !t.has_pending(&PEER) {
            break;
        }
    }
    assert!(!t.has_pending(&PEER));
    serves(&mut t, PEER, &mut newer, 4_000_000);

    // A datagram with no ClientHello from an unknown address builds no engine.
    let d = forged_alert();
    assert_eq!(
        t.handle_datagram(&OTHER, 0, &d, || panic!("no engine for this")),
        Ok(Delivery::Ignored)
    );

    // The caller ends an association; a closed one is forgotten once its events are read, and a hello on it needs no
    // second engine.
    assert!(t.remove(&PEER).is_some_and(|s| s.is_established()));
    assert!(t.is_empty());
    let mut a = connected(&mut t, PEER, 21);
    a.close().unwrap();
    for d in take_client(&mut a) {
        give(&mut t, PEER, 5000, &d);
    }
    t.collect();
    assert_eq!(t.len(), 1, "an unread event keeps the entry");
    assert_eq!(events(&mut t), [(PEER, Event::Closed)]);
    let mut again = client_with(dtls_config(SUITE, P256, 1200), 22);
    let deliveries = exchange(&mut t, PEER, &mut again, 6000);
    assert!(
        !deliveries.contains(&Delivery::Challenger),
        "{deliveries:?}"
    );
    assert!(again.is_established());
    again.close().unwrap();
    for d in take_client(&mut again) {
        give(&mut t, PEER, 6001, &d);
    }
    let _ = events(&mut t);
    t.collect();
    assert!(t.is_empty());
    assert!(
        !sent_to(&mut t, PEER).is_empty(),
        "the answering close_notify"
    );
}

#[test]
fn the_association_table_is_bounded() {
    // An address that has sent only part of a ClientHello gives up its place; an association does not.
    let mut t = Table::new(1);
    let mut small = client_with(dtls_config(SUITE, P256, 80), 5);
    let part = small.poll_transmit().unwrap();
    assert_eq!(give(&mut t, OTHER, 0, &part), Delivery::Existing);
    assert_eq!(t.len(), 1);
    let _a = connected(&mut t, PEER, 7);
    assert!(t.active(&PEER).is_some() && t.active(&OTHER).is_none());

    // The table is full: the cookie exchange still works (it keeps nothing), the handshake is refused.
    let mut b = client_with(dtls_config(SUITE, P256, 1200), 8);
    let hello = b.poll_transmit().unwrap();
    assert_eq!(give(&mut t, OTHER, 0, &hello), Delivery::Stateless);
    for d in sent_to(&mut t, OTHER) {
        b.handle_datagram(0, &d).unwrap();
    }
    let hello = b.poll_transmit().unwrap();
    assert!(matches!(
        t.handle_datagram(&OTHER, 0, &hello, || Ok(server_from(
            server_config(OTHER.as_bytes()),
            1
        ))),
        Err(Error::Invalid(_))
    ));
    assert_eq!(t.len(), 1);

    // What the engines that were not kept have to say is bounded too.
    let mut t = Table::new(1);
    let mut c = client_with(dtls_config(SUITE, P256, 1200), 9);
    let hello = c.poll_transmit().unwrap();
    for _ in 0..3 * UNSENT_LIMIT {
        assert_eq!(give(&mut t, PEER, 0, &hello), Delivery::Stateless);
    }
    assert_eq!(sent_to(&mut t, PEER).len(), UNSENT_LIMIT);
    assert!(t.is_empty());
}

// ---- RFC 6347 sections 4.1 and 4.1.2.7: unprotected records after the handshake --------------------------------

/// One epoch-0 record, numbered far from anything the engines have used.
fn plaintext(content_type: ContentType, body: &[u8], number: u64) -> Vec<u8> {
    let mut d = Vec::new();
    let mut tx = DtlsSender::new();
    tx.fast_forward_sequence(0, 1000 + number).unwrap();
    tx.write(0, content_type, body, &mut d).unwrap();
    d
}

/// The records of `datagram`, each as a datagram of its own.
fn each_record(datagram: &[u8]) -> Vec<Vec<u8>> {
    let mut at = 0;
    split_datagram(datagram)
        .map(|r| {
            let end = at + 13 + r.unwrap().1.len();
            let record = datagram[at..end].to_vec();
            at = end;
            record
        })
        .collect()
}

/// Two clients' worth of a handshake up to the last flight of `c`, record by record.
fn to_flight5(seed: u64) -> (Client<TestAuth>, Server, Vec<Vec<u8>>) {
    let mut s = server();
    let mut c = client_with(dtls_config(SUITE, P256, 1200), seed);
    for _ in 0..2 {
        for d in take_client(&mut c) {
            s.handle_datagram(0, &d).unwrap();
        }
        for d in take_server(&mut s) {
            c.handle_datagram(0, &d).unwrap();
        }
    }
    let flight5 = take_client(&mut c)
        .iter()
        .flat_map(|d| each_record(d))
        .collect();
    (c, s, flight5)
}

#[test]
fn unprotected_records_cannot_end_or_change_an_established_association() {
    let alerts: [&[u8]; 4] = [&[2, 40], &[1, 0], &[1, 40], &[3, 0]];
    let hello = client_with(dtls_config(SUITE, P256, 1200), 99)
        .poll_transmit()
        .unwrap();
    // Both ends, during the server's hold after its last flight and long after it.
    for at in [1_000u64, 10_000_000] {
        let (mut c, mut s) = established_pair();
        let mut records: Vec<Vec<u8>> = alerts
            .iter()
            .zip(0..)
            .map(|(a, n)| plaintext(ContentType::Alert, a, n))
            .collect();
        records.push(plaintext(ContentType::ChangeCipherSpec, &[1], 4));
        for (i, d) in records.iter().enumerate() {
            assert_eq!(s.handle_datagram(at, d), Ok(()), "server, record {i}");
            assert_eq!(c.handle_datagram(at, d), Ok(()), "client, record {i}");
            assert!(s.is_established() && c.is_established(), "record {i}");
            assert!(s.poll_event().is_none() && c.poll_event().is_none());
            assert!(s.poll_transmit().is_none(), "server answered record {i}");
            assert!(c.poll_transmit().is_none(), "client answered record {i}");
        }
        // An unprotected handshake record may at most have the held last flight said again: nothing else changes.
        for (n, body) in [(5u64, &[0xff; 5][..]), (6, &hello[13..])] {
            let d = plaintext(ContentType::Handshake, body, n);
            assert_eq!(s.handle_datagram(at + 1_000 * n, &d), Ok(()));
            assert_eq!(c.handle_datagram(at + 1_000 * n, &d), Ok(()));
            for out in take_server(&mut s) {
                assert_eq!(c.handle_datagram(at, &out), Ok(()));
            }
            assert!(c.poll_transmit().is_none());
            assert!(s.is_established() && c.is_established());
            assert!(s.poll_event().is_none() && c.poll_event().is_none());
        }
        c.send_application_data(b"up").unwrap();
        s.send_application_data(b"down").unwrap();
        pump(&mut c, &mut s, at + 100_000);
        assert_eq!(s.poll_event(), Some(Event::ApplicationData(b"up".to_vec())));
        assert_eq!(
            c.poll_event(),
            Some(Event::ApplicationData(b"down".to_vec()))
        );
    }

    // In one datagram behind the Finished, which is opened before the Finished is checked: both ends. Flight 5 is
    // ClientKeyExchange, ChangeCipherSpec, Finished; flight 6 is ChangeCipherSpec, Finished.
    let forged = plaintext(ContentType::Alert, &[2, 40], 0);
    let (mut c, mut s, flight5) = to_flight5(7);
    assert_eq!(flight5.len(), 3);
    s.handle_datagram(0, &flight5[0]).unwrap();
    s.handle_datagram(0, &flight5[1]).unwrap();
    let both = [flight5[2].clone(), forged.clone()].concat();
    assert_eq!(s.handle_datagram(0, &both), Ok(()));
    assert!(s.is_established(), "{s:?}");
    let flight6: Vec<Vec<u8>> = take_server(&mut s)
        .iter()
        .flat_map(|d| each_record(d))
        .collect();
    assert_eq!(flight6.len(), 2);
    c.handle_datagram(0, &flight6[0]).unwrap();
    let both = [flight6[1].clone(), forged.clone()].concat();
    assert_eq!(c.handle_datagram(0, &both), Ok(()));
    assert!(c.is_established(), "{c:?}");
    assert_eq!(s.poll_event(), Some(Event::HandshakeComplete));
    assert_eq!(c.poll_event(), Some(Event::HandshakeComplete));
    assert!(s.poll_event().is_none() && c.poll_event().is_none());

    // Before the Finished a plaintext fatal alert still ends the handshake, on both ends.
    let (mut c, mut s, flight5) = to_flight5(8);
    s.handle_datagram(0, &flight5[0]).unwrap();
    for end in [s.handle_datagram(1, &forged), c.handle_datagram(1, &forged)] {
        assert_eq!(
            end,
            Err(Error::Alert(tlskit::error::Alert::HandshakeFailure))
        );
    }
    assert!(s.is_closed() && c.is_closed());

    // The dual-stack server serves DTLS 1.2 with the same engine.
    let mut s: tlskit::dtls_dual::Server<tlskit::signer::EcdsaSigner> =
        tlskit::dtls_dual::Server::new(None, Some(server())).unwrap();
    let mut c = client_with(dtls_config(SUITE, P256, 1200), 7);
    for _ in 0..8 {
        for d in take_client(&mut c) {
            s.handle_datagram(0, &d).unwrap();
        }
        while let Some(d) = s.poll_transmit() {
            c.handle_datagram(0, &d).unwrap();
        }
    }
    assert!(c.is_established() && s.is_established());
    assert_eq!(s.handle_datagram(1_000, &forged), Ok(()));
    assert!(s.is_established() && !s.is_closed());
}

// ---- stubs of the rows that stay open (ROADMAP.md, M-DTLS) -------------------------------------------------------

#[test]
#[ignore = "not implemented: Connection ID for DTLS 1.2 (RFC 9146): the connection_id extension, the tls12_cid record format with its MAC and additional data, lookup by CID"]
fn connection_id_for_dtls12_is_negotiated_and_carried_in_tls12_cid_records() {}
