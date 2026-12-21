//! Audit of the DTLS 1.2 client engine (`src/dtls.rs`): the tests that kill the mutants the original `tests/dtls.rs`
//! left alive, and the corruption sweep of the engine (`robustness::dtls_engine_survives_corruption` in ROADMAP.md
//! is proven here, because `tests/robustness.rs` belongs to another change). The mutant table is in
//! `docs/notes/audit-dtls.md`.
//!
//! The sweep records a valid handshake (the scripted server of `tests/dtls_support`), then replays the server's
//! datagrams to a fresh, identically seeded client with one datagram truncated, bit-flipped, duplicated, dropped or
//! reordered, and with random datagrams. Every call runs under `catch_unwind`. After an error the client must be
//! closed, must have queued at most one alert, must report no handshake completion afterwards, must refuse
//! application data and must ignore further datagrams without output. A flipped or truncated Finished record must
//! never complete the handshake.

// Test code: pedantic style lints add noise without catching defects here; the library is held to the full table.
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::nonminimal_bool,
    clippy::format_collect,
    clippy::field_reassign_with_default,
    clippy::cloned_ref_to_slice_refs,
    clippy::identity_op,
    clippy::wrong_self_convention,
    clippy::too_many_lines,
    clippy::needless_range_loop
)]

mod common;
mod dtls_support;
mod tls12_support;

use std::panic::{AssertUnwindSafe, catch_unwind};

use common::Rng;
use dtls_support::*;
use tls12_support::{P256, X25519};
use tlskit::dtls::{Client, Event};
use tlskit::dtls_frag::fragment_message;
use tlskit::record::ContentType;
use tlskit::{Alert, Error};

// ---- the corruption sweep ---------------------------------------------------------------------------------------

/// A recorded handshake: the datagrams the server sent, in order, and which of them hold an authenticated record.
struct Script {
    suite: u16,
    group: u16,
    pmtu: usize,
    server: Vec<Vec<u8>>,
}

const SEED: u64 = 7;

fn record_script(suite: u16, group: u16, pmtu: usize, rounds: u8) -> Script {
    let mut p = Pair::new(suite, group, pmtu, rounds);
    let mut server = Vec::new();
    for _ in 0..64 {
        let a = p.client_out();
        p.to_server(&a);
        let b = p.server.take_output();
        server.extend(b.iter().cloned());
        p.to_client(&b);
        if a.is_empty() && b.is_empty() {
            break;
        }
    }
    assert!(p.client.is_established(), "{:?}", p.client_error);
    // One datagram of application data after the handshake.
    server.push(p.server.app_datagram(b"sweep"));
    Script {
        suite,
        group,
        pmtu,
        server,
    }
}

#[derive(Default)]
struct Outcome {
    errored: bool,
    established: bool,
    app: Vec<Vec<u8>>,
}

fn alert_records(ds: &[Vec<u8>]) -> usize {
    ds.iter()
        .flat_map(|d| records_of(d))
        .filter(|(h, _)| h.content_type == ContentType::Alert)
        .count()
}

/// Feeds `datagrams` to a fresh client, 10 ms apart, and checks the fail-closed invariants as it goes.
fn drive(sc: &Script, datagrams: &[Vec<u8>]) -> Outcome {
    let mut c: Client<_> = client_with(dtls_config(sc.suite, sc.group, sc.pmtu), SEED);
    let mut sent = Vec::new();
    while let Some(d) = c.poll_transmit() {
        assert!(d.len() <= sc.pmtu);
        sent.push(d);
    }
    let mut out = Outcome::default();
    let mut now = 0u64;
    for d in datagrams {
        now += 10;
        let was_closed = c.is_closed();
        let r = c.handle_datagram(now, d);
        let mut produced = Vec::new();
        while let Some(o) = c.poll_transmit() {
            assert!(o.len() <= sc.pmtu, "datagram over the PMTU");
            produced.push(o);
        }
        while let Some(e) = c.poll_event() {
            match e {
                Event::HandshakeComplete => {
                    assert!(!out.errored, "HandshakeComplete after an error");
                    out.established = true;
                }
                Event::ApplicationData(a) => {
                    out.app.push(a);
                }
                Event::Alert(_) | Event::Closed => {}
            }
        }
        if was_closed {
            assert!(r.is_ok(), "a closed client reports an error again");
            assert!(produced.is_empty(), "a closed client produced output");
        }
        sent.extend(produced);
        match r {
            Ok(()) => {}
            Err(_) => {
                out.errored = true;
                assert!(c.is_closed(), "an error that did not end the association");
                assert!(!c.is_established());
                assert!(c.send_application_data(b"x").is_err());
                assert!(c.next_deadline().is_none());
            }
        }
    }
    assert!(
        alert_records(&sent) <= 1,
        "{} alert records",
        alert_records(&sent)
    );
    if out.errored {
        // Nothing more is accepted, produced or reported.
        for probe in [datagrams.last().unwrap().as_slice(), &[0u8; 3], &[]] {
            assert!(c.handle_datagram(now + 1, probe).is_ok());
            assert!(c.poll_transmit().is_none());
            assert!(c.poll_event().is_none());
        }
        assert!(c.handle_timeout(now + 10_000_000).is_ok());
        assert!(c.poll_transmit().is_none());
        assert!(c.close().is_err());
    }
    out
}

fn guarded(what: &str, sc: &Script, datagrams: &[Vec<u8>]) -> Outcome {
    match catch_unwind(AssertUnwindSafe(|| drive(sc, datagrams))) {
        Ok(o) => o,
        Err(p) => {
            let msg = p
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| p.downcast_ref::<&str>().map(|s| (*s).to_string()))
                .unwrap_or_default();
            panic!(
                "panic or broken invariant in {what}: {msg}\nsuite {:04x} pmtu {} datagrams {}",
                sc.suite,
                sc.pmtu,
                datagrams.len()
            );
        }
    }
}

/// Byte ranges of the datagram that belong to authenticated records of the handshake (epoch 1, content type 22).
fn finished_range(d: &[u8]) -> Option<(usize, usize)> {
    let mut at = 0;
    for (h, f) in records_of(d) {
        let end = at + tlskit::record::DTLS_HEADER_LEN + f.len();
        if h.epoch == 1 && h.content_type == ContentType::Handshake {
            return Some((at, end));
        }
        at = end;
    }
    None
}

fn with(sc: &Script, i: usize, replacement: Vec<u8>) -> Vec<Vec<u8>> {
    let mut v = sc.server.clone();
    v[i] = replacement;
    v
}

fn sweep_script(sc: &Script, rng: &mut Rng) -> usize {
    let n = sc.server.len();
    let mut runs = 0;
    let valid = guarded("the valid script", sc, &sc.server);
    assert!(
        valid.established && !valid.errored,
        "the valid script must complete"
    );
    assert_eq!(valid.app, vec![b"sweep".to_vec()]);
    for i in 0..n {
        let d = sc.server[i].clone();
        let fin = finished_range(&d);
        let must_not_complete = |o: &Outcome, what: &str| {
            assert!(
                !o.established,
                "a damaged Finished completed the handshake ({what}, datagram {i})"
            );
        };
        // Truncation at every length.
        for len in 0..d.len() {
            let o = guarded(
                &format!("datagram {i} cut to {len}"),
                sc,
                &with(sc, i, d[..len].to_vec()),
            );
            if fin.is_some_and(|(_, end)| len < end) {
                must_not_complete(&o, "truncated");
            }
            runs += 1;
        }
        // Every bit of the first 40 octets (record header, handshake header), then one bit per remaining octet.
        let mut flips = Vec::new();
        for (pos, _) in d.iter().enumerate() {
            if pos < 40 {
                flips.extend((0..8).map(|b| (pos, b)));
            } else {
                flips.push((pos, rng.below(8)));
            }
        }
        for (pos, bit) in flips {
            let mut m = d.clone();
            m[pos] ^= 1 << bit;
            let o = guarded(
                &format!("datagram {i} bit {pos}.{bit}"),
                sc,
                &with(sc, i, m),
            );
            if fin.is_some_and(|(a, b)| a <= pos && pos < b) {
                must_not_complete(&o, "bit flip");
            }
            runs += 1;
        }
        // Octets forced to 0x00 and 0xff in the headers and a 16-bit window at the start of the handshake header.
        for pos in 0..d.len().min(30) {
            for v in [0x00u8, 0xff] {
                let mut m = d.clone();
                m[pos] = v;
                guarded(
                    &format!("datagram {i} octet {pos}={v:02x}"),
                    sc,
                    &with(sc, i, m),
                );
                runs += 1;
            }
        }
        // Duplicated in place: the handshake must still complete (every duplicate is dropped or answered).
        let mut dup = sc.server.clone();
        dup.insert(i + 1, d.clone());
        let o = guarded(&format!("datagram {i} duplicated"), sc, &dup);
        assert!(
            o.established && !o.errored,
            "a duplicate of datagram {i} broke the handshake"
        );
        runs += 1;
        // Dropped.
        let mut dropped = sc.server.clone();
        dropped.remove(i);
        let o = guarded(&format!("datagram {i} dropped"), sc, &dropped);
        if i + 2 < n {
            // Anything but the last two datagrams (the Finished flight and the application data) is needed.
            assert!(
                !o.established || o.errored || i + 2 >= n,
                "completed without datagram {i}"
            );
        }
        runs += 1;
        // Swapped with its successor, and moved to the end.
        if i + 1 < n {
            let mut sw = sc.server.clone();
            sw.swap(i, i + 1);
            guarded(&format!("datagrams {i} and {} swapped", i + 1), sc, &sw);
            runs += 1;
        }
        let mut moved = sc.server.clone();
        let x = moved.remove(i);
        moved.push(x);
        guarded(&format!("datagram {i} moved to the end"), sc, &moved);
        runs += 1;
        // Spliced with random octets, and replaced by random octets.
        let keep = rng.below(d.len() + 1);
        let mut m = d[..keep].to_vec();
        let tail = rng.below(60);
        m.extend(rng.bytes(tail));
        guarded(&format!("datagram {i} spliced"), sc, &with(sc, i, m));
        let len = rng.below(300);
        guarded(
            &format!("datagram {i} random"),
            sc,
            &with(sc, i, rng.bytes(len)),
        );
        runs += 2;
    }
    // Everything twice, everything reversed, everything shuffled.
    let twice: Vec<_> = sc.server.iter().chain(sc.server.iter()).cloned().collect();
    let o = guarded("the script twice", sc, &twice);
    assert!(o.established && !o.errored);
    let mut rev = sc.server.clone();
    rev.reverse();
    guarded("the script reversed", sc, &rev);
    for _ in 0..8 {
        let mut sh = sc.server.clone();
        for k in (1..sh.len()).rev() {
            sh.swap(k, rng.below(k + 1));
        }
        guarded("the script shuffled", sc, &sh);
        runs += 1;
    }
    runs + 3
}

#[test]
fn dtls_engine_survives_corruption() {
    // A small PMTU gives many fragments and datagrams; the large one gives few big ones. A cookie round is part of
    // each script (HelloVerifyRequest is the first server datagram).
    let mut total = 0;
    for (suite, group, pmtu, rounds, seed) in
        [(0xc02f, X25519, 400, 1, 1u64), (0xcca8, X25519, 1200, 2, 2)]
    {
        let sc = record_script(suite, group, pmtu, rounds);
        assert!(
            sc.server.len() >= 4,
            "a script of {} datagrams is too small to be a sweep",
            sc.server.len()
        );
        let mut rng = Rng(seed);
        total += sweep_script(&sc, &mut rng);
    }
    eprintln!("dtls sweep: {total} runs");
}

#[test]
fn hostile_datagrams_are_dropped_or_fail_closed() {
    let sc = record_script(0xc02f, X25519, 600, 1);
    let mut rng = Rng(99);
    // Random octets, and random octets behind a valid record header, before and in the middle of the handshake.
    let mut inputs: Vec<Vec<u8>> = Vec::new();
    for _ in 0..200 {
        let len = rng.below(1500);
        inputs.push(rng.bytes(len));
    }
    for ct in [20u8, 21, 22, 23, 24, 0, 255] {
        for epoch in [0u8, 1, 2, 0xff] {
            let body = rng.bytes(40);
            let mut d = vec![ct, 0xfe, 0xfd, 0, epoch, 0, 0, 0, 0, 0, 1, 0, 40];
            d.extend(body);
            inputs.push(d);
        }
    }
    // A handshake fragment that declares the largest message and many disjoint one-octet ranges.
    for seq in [0u16, 1, 2, 3, 40, 0x7fff, 0x8000, 0xffff] {
        let mut frag = vec![
            11u8,
            0xff,
            0xff,
            0xff,
            (seq >> 8) as u8,
            seq as u8,
            0,
            0,
            7,
            0,
            0,
            1,
            9,
        ];
        let mut d = vec![
            22u8,
            0xfe,
            0xfd,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            5,
            0,
            frag.len() as u8,
        ];
        d.append(&mut frag);
        inputs.push(d);
    }
    for (k, junk) in inputs.iter().enumerate() {
        // Alone, and in the middle of the valid stream.
        let alone = guarded(&format!("hostile {k} alone"), &sc, &[junk.clone()]);
        assert!(!alone.established);
        let mut mid = sc.server.clone();
        mid.insert(2.min(mid.len()), junk.clone());
        guarded(&format!("hostile {k} inserted"), &sc, &mid);
    }
}

// ---- killers for the survivors of the mutation audit --------------------------------------------------------------

/// A pair that has run up to the client having sent flight 5 and the server holding its flight 6 undelivered.
fn at_flight6(pmtu: usize) -> Pair {
    let mut p = Pair::new(0xc02b, P256, pmtu, 0);
    let flight4 = p.to_flight4();
    p.to_client(&flight4);
    let f5 = p.client_out();
    p.to_server(&f5);
    let _ = p.server.take_output();
    p
}

fn app_events(events: &[Event]) -> Vec<Vec<u8>> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::ApplicationData(d) => Some(d.clone()),
            _ => None,
        })
        .collect()
}

/// `HOLD_LIMIT` is 16 in `src/dtls.rs`: sixteen datagrams of a not yet started epoch are held, the seventeenth is
/// dropped; sixteen early application data records are kept, the seventeenth is dropped.
#[test]
fn hold_limits_are_sixteen() {
    // Sixteen datagrams ahead of the ChangeCipherSpec fill the hold; the Finished, the seventeenth, is lost.
    let mut p = at_flight6(1200);
    let ccs = p.server.pack(&[p.server.flight6[0].clone()]);
    let fin = p.server.pack(&[p.server.flight6[1].clone()]);
    let apps: Vec<Vec<u8>> = (0..16u8).map(|i| p.server.app_datagram(&[i])).collect();
    p.to_client(&apps);
    p.to_client(&fin);
    assert!(p.events.is_empty());
    p.to_client(&ccs);
    assert!(p.client_error.is_none(), "{:?}", p.client_error);
    assert!(
        !p.client.is_established(),
        "the seventeenth datagram ahead of the ChangeCipherSpec must not have been held"
    );
    // A repeat of the Finished completes it, and the sixteen held records follow.
    let fin_again = p.server.pack(&[p.server.flight6[1].clone()]);
    p.to_client(&fin_again);
    assert!(p.client.is_established());
    assert_eq!(p.events[0], Event::HandshakeComplete);
    assert_eq!(
        app_events(&p.events),
        (0..16u8).map(|i| vec![i]).collect::<Vec<_>>()
    );

    // Sixteen datagrams are held and the Finished among them is the sixteenth: it completes after the change.
    let mut p = at_flight6(1200);
    let ccs = p.server.pack(&[p.server.flight6[0].clone()]);
    let apps: Vec<Vec<u8>> = (0..15u8).map(|i| p.server.app_datagram(&[i])).collect();
    let fin = p.server.pack(&[p.server.flight6[1].clone()]);
    p.to_client(&apps);
    p.to_client(&fin);
    p.to_client(&ccs);
    assert!(p.client.is_established(), "{:?}", p.client_error);
    assert_eq!(app_events(&p.events).len(), 15);

    // Seventeen application data records after the ChangeCipherSpec and before the Finished: sixteen are kept.
    let mut p = at_flight6(1200);
    let ccs = p.server.pack(&[p.server.flight6[0].clone()]);
    let fin = p.server.pack(&[p.server.flight6[1].clone()]);
    p.to_client(&ccs);
    let apps: Vec<Vec<u8>> = (0..17u8).map(|i| p.server.app_datagram(&[i])).collect();
    p.now = 10_000;
    p.to_client(&apps);
    assert!(p.events.is_empty());
    p.to_client(&fin);
    assert!(p.client.is_established(), "{:?}", p.client_error);
    assert_eq!(
        app_events(&p.events),
        (0..16u8).map(|i| vec![i]).collect::<Vec<_>>(),
        "the seventeenth early record is dropped"
    );
}

#[test]
fn close_is_refused_while_closing_and_after() {
    let mut p = Pair::new(0xc02b, P256, 1200, 0);
    p.settle_handshake();
    p.client.close().unwrap();
    assert!(
        p.client.close().is_err(),
        "a second close while waiting for the peer's close_notify"
    );
    let out = p.client_out();
    assert_eq!(out.len(), 1, "exactly one close_notify is queued");
    assert!(p.client.send_application_data(b"late").is_err());
    // The peer's close_notify ends it; closing then is refused as well.
    let notify = p.server.seal(1, ContentType::Alert, &[1, 0]);
    p.to_client(&[notify]);
    assert!(p.client.is_closed());
    assert_eq!(p.events, vec![Event::Closed]);
    assert!(p.client.close().is_err());
}

/// A flight whose records fill the datagram exactly is one datagram; one octet less is two.
#[test]
fn flight_packing_fills_the_datagram_exactly() {
    fn flight5_datagrams(pmtu: usize) -> Vec<Vec<u8>> {
        let client = client_with(dtls_config(0xc02b, P256, pmtu), 7);
        let mut server = DtlsServer::new(0xc02b, P256);
        server.set_pmtu(1200);
        let mut p = Pair::from_parts(client, server);
        let flight4 = p.to_flight4();
        p.to_client(&flight4);
        assert!(p.client_error.is_none(), "{:?}", p.client_error);
        p.client_out()
    }
    let whole = flight5_datagrams(1200);
    assert_eq!(whole.len(), 1);
    let total = whole[0].len();
    assert_eq!(
        records_of(&whole[0]).len(),
        3,
        "key exchange, change cipher spec, finished"
    );
    let exact = flight5_datagrams(total);
    assert_eq!(
        exact.len(),
        1,
        "records that fill the datagram exactly are packed together"
    );
    assert_eq!(exact[0].len(), total);
    let short = flight5_datagrams(total - 1);
    assert_eq!(short.len(), 2, "one octet less splits the last record off");
    assert!(short.iter().all(|d| d.len() < total));
    assert_eq!(records_of(&short[0]).len(), 2);
}

/// A timer call on a client that is over does nothing, however often and however late.
#[test]
fn timer_calls_on_a_finished_client_do_nothing() {
    let mut p = Pair::new(0xc02b, P256, 1200, 0);
    let _ = p.client_out();
    let alert = p.server.seal(0, ContentType::Alert, &[2, 40]);
    p.to_client(&[alert]);
    assert!(p.client.is_closed());
    assert_eq!(p.events, vec![Event::Alert(Alert::HandshakeFailure)]);
    assert!(p.client.next_deadline().is_none());
    for k in 1..=30u64 {
        assert!(
            p.client.handle_timeout(k * 10_000_000).is_ok(),
            "handle_timeout #{k} on a closed client"
        );
        assert!(p.client_out().is_empty());
    }
}

/// Once a datagram ends the association, the datagrams that were held for the same key change are not read.
#[test]
fn nothing_is_read_after_a_held_datagram_ends_the_association() {
    let mut p = at_flight6(1200);
    let ccs = p.server.pack(&[p.server.flight6[0].clone()]);
    let fatal = p.server.seal(1, ContentType::Alert, &[2, 40]);
    // An authenticated handshake message that is not the Finished is fatal when it is read.
    let frag = fragment_message(14, 9, &[], 100).unwrap().remove(0);
    let stray = p.server.seal(1, ContentType::Handshake, &frag);
    p.to_client(&[fatal, stray]);
    p.to_client(&ccs);
    assert_eq!(
        p.client_error,
        Some(Error::Alert(Alert::HandshakeFailure)),
        "the alert is the error; a stray record after it was read"
    );
    assert_eq!(p.events, vec![Event::Alert(Alert::HandshakeFailure)]);
    assert!(p.client.is_closed());
}

// ---- more killers: what the engine does with datagrams in the wrong phase --------------------------------------------

fn hs_record(
    p: &mut Pair,
    epoch: u16,
    msg_type: u8,
    seq: u16,
    body: &[u8],
    len: Option<u32>,
) -> Vec<u8> {
    let f = tlskit::dtls_frag::Fragment {
        msg_type,
        length: len.unwrap_or(body.len() as u32),
        message_seq: seq,
        fragment_offset: 0,
        body,
    }
    .encode()
    .unwrap();
    p.server.seal(epoch, ContentType::Handshake, &f)
}

/// What the server read from the client's queued datagrams: the alerts as (level, description).
fn alerts_from(p: &mut Pair) -> Vec<(u8, u8)> {
    let out = p.client_out();
    let before = p.server.alerts_received.len();
    for d in &out {
        p.server.handle_datagram(d);
    }
    p.server.alerts_received[before..].to_vec()
}

#[test]
fn junk_in_the_wrong_phase_does_not_use_up_the_hold() {
    let mut p = Pair::new(0xc02b, P256, 1200, 0);
    let hello = p.client_out();
    // Datagrams of an epoch the client does not have yet, while it still waits for the ServerHello.
    for i in 0..20u8 {
        let mut d = vec![23, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 0, i, 0, 30];
        d.extend([i; 30]);
        p.to_client(&[d]);
    }
    assert!(p.client_error.is_none());
    p.to_server(&hello);
    let flight4 = p.server.take_output();
    p.to_client(&flight4);
    let f5 = p.client_out();
    p.to_server(&f5);
    let _ = p.server.take_output();
    let ccs = p.server.pack(&[p.server.flight6[0].clone()]);
    let fin = p.server.pack(&[p.server.flight6[1].clone()]);
    p.to_client(&fin);
    p.to_client(&ccs);
    assert!(
        p.client.is_established(),
        "the Finished ahead of the ChangeCipherSpec was not held: {:?}",
        p.client_error
    );
}

#[test]
fn records_after_an_ending_record_are_not_read() {
    let mut p = at_flight6(1200);
    let ccs = p.server.pack(&[p.server.flight6[0].clone()]);
    p.to_client(&ccs);
    let mut both = p.server.seal(1, ContentType::Alert, &[2, 40]);
    let frag = fragment_message(14, 9, &[], 100).unwrap().remove(0);
    both.extend(p.server.seal(1, ContentType::Handshake, &frag));
    p.to_client(&[both]);
    assert_eq!(
        p.client_error,
        Some(Error::Alert(Alert::HandshakeFailure)),
        "the alert ends it; the record after it is not read"
    );
    assert_eq!(p.events, vec![Event::Alert(Alert::HandshakeFailure)]);
}

#[test]
fn unparsable_handshake_records_by_epoch() {
    // Epoch 0 is not authenticated: dropped, no alert, the handshake goes on.
    let mut p = Pair::new(0xc02b, P256, 1200, 0);
    let hello = p.client_out();
    p.to_server(&hello);
    let junk = p.server.seal(0, ContentType::Handshake, &[1, 2, 3]);
    p.to_client(&[junk]);
    assert!(p.client_error.is_none(), "{:?}", p.client_error);
    assert!(p.client_out().is_empty());
    p.settle();
    assert!(p.client.is_established(), "{:?}", p.client_error);
    // Epoch 1 is authenticated: a record that does not parse is the server's doing, fatal, decode_error.
    let mut p = at_flight6(1200);
    let ccs = p.server.pack(&[p.server.flight6[0].clone()]);
    p.to_client(&ccs);
    let bad = p.server.seal(1, ContentType::Handshake, &[20, 0, 0]);
    p.to_client(&[bad]);
    assert!(
        matches!(p.client_error, Some(Error::Truncated | Error::Invalid(_))),
        "{:?}",
        p.client_error
    );
    assert_eq!(alerts_from(&mut p), vec![(2, 50)]);
}

#[test]
fn a_fragment_that_reassembly_refuses_is_fatal_when_authenticated() {
    let mut p = at_flight6(1200);
    let ccs = p.server.pack(&[p.server.flight6[0].clone()]);
    p.to_client(&ccs);
    // A Finished that declares a message far over the reassembly cap.
    let d = hs_record(&mut p, 1, 20, 100, &[0], Some(0x10_0000));
    p.to_client(&[d]);
    assert!(
        matches!(p.client_error, Some(Error::TooLong(_))),
        "{:?}",
        p.client_error
    );
    assert_eq!(alerts_from(&mut p), vec![(2, 22)], "record_overflow");
    // The same in the unauthenticated epoch is dropped without a word.
    let mut p = Pair::new(0xc02b, P256, 1200, 0);
    let _ = p.client_out();
    let d = hs_record(&mut p, 0, 2, 100, &[0], Some(0x10_0000));
    p.to_client(&[d]);
    assert!(p.client_error.is_none());
    assert!(p.client_out().is_empty());
}

#[test]
fn after_close_only_data_is_read_and_handshake_records_mean_nothing() {
    let mut p = Pair::new(0xc02b, P256, 1200, 0);
    p.settle_handshake();
    // Established: an authenticated handshake message other than a HelloRequest, and a repeated Finished, are ignored.
    let stray = hs_record(&mut p, 1, 14, 9, &[], None);
    let again = hs_record(&mut p, 1, 20, 5, &[0; 12], None);
    p.to_client(&[stray, again]);
    assert!(p.client_error.is_none(), "{:?}", p.client_error);
    assert!(p.client_out().is_empty());
    p.client.close().unwrap();
    let _ = p.client_out();
    let stray = hs_record(&mut p, 1, 14, 9, &[], None);
    p.to_client(&[stray]);
    assert!(p.client_error.is_none(), "{:?}", p.client_error);
    let late = p.server.app_datagram(b"late");
    p.to_client(&[late]);
    assert_eq!(p.events, vec![Event::ApplicationData(b"late".to_vec())]);
    assert!(!p.client.is_closed());
}

#[test]
fn hello_verify_request_handling() {
    fn hvr(p: &mut Pair, cookie: &[u8]) -> Vec<u8> {
        let body = dtls_hvr(DTLS10, cookie);
        hs_record(p, 0, 3, 0, &body, None)
    }
    fn hello_seqs(ds: &[Vec<u8>]) -> Vec<u16> {
        let mut v = Vec::new();
        for d in ds {
            for (h, f) in records_of(d) {
                assert_eq!(h.epoch, 0);
                for frag in tlskit::dtls_frag::Fragment::parse_all(&f).unwrap() {
                    if frag.msg_type == 1 && frag.fragment_offset == 0 {
                        v.push(frag.message_seq);
                    }
                }
            }
        }
        v
    }
    // An empty cookie is a HelloVerifyRequest like any other: counted, answered with message_seq 1.
    let mut p = Pair::new(0xc02b, P256, 1200, 0);
    let first = p.client_out();
    assert_eq!(hello_seqs(&first), vec![0]);
    let d = hvr(&mut p, &[]);
    p.to_client(&[d]);
    assert!(p.client_error.is_none());
    assert_eq!(p.client.hello_verify_requests(), 1);
    assert_eq!(hello_seqs(&p.client_out()), vec![1]);

    // The timer restarts with the new ClientHello, which is the only datagram sent.
    let mut p = Pair::new(0xc02b, P256, 1200, 0);
    let _ = p.client_out();
    assert_eq!(p.client.next_deadline(), Some(1_000));
    p.now = 700;
    let d = hvr(&mut p, &[1, 2, 3, 4]);
    p.to_client(&[d]);
    let out = p.client_out();
    assert_eq!(
        hello_seqs(&out),
        vec![1],
        "only the new ClientHello is sent"
    );
    assert_eq!(
        p.client.next_deadline(),
        Some(1_700),
        "a fresh timer from the new ClientHello"
    );
    // The same HelloVerifyRequest again is a repeat: it makes the client send its flight again, at most once per
    // 500 ms.
    p.now = 1_000;
    let d = hvr(&mut p, &[1, 2, 3, 4]);
    p.to_client(&[d]);
    assert!(p.client_error.is_none());
    assert!(
        p.client_out().is_empty(),
        "too soon after the last transmission"
    );
    p.now = 1_200;
    let d = hvr(&mut p, &[1, 2, 3, 4]);
    p.to_client(&[d]);
    assert_eq!(
        hello_seqs(&p.client_out()),
        vec![1],
        "the ClientHello with the cookie is sent again"
    );
    assert_eq!(p.client.hello_verify_requests(), 1);

    // More different cookies than the bound (three): handshake_failure, as an alert error.
    let mut p = Pair::new(0xc02b, P256, 1200, 0);
    let _ = p.client_out();
    for c in 1..=3u8 {
        let d = hvr(&mut p, &[c; 8]);
        p.to_client(&[d]);
        assert!(p.client_error.is_none(), "cookie {c}");
        let _ = p.client_out();
    }
    assert_eq!(p.client.hello_verify_requests(), 3);
    let d = hvr(&mut p, &[4; 8]);
    p.to_client(&[d]);
    assert_eq!(p.client_error, Some(Error::Alert(Alert::HandshakeFailure)));
    assert_eq!(alerts_from(&mut p), vec![(2, 40)]);
}

#[test]
fn a_repeated_hello_verify_request_after_the_server_replied_is_a_repeat() {
    let mut p = Pair::new(0xc02b, P256, 1200, 1);
    let flight4 = p.to_flight4();
    // The ServerHello is in the first datagram; the flight is not complete.
    p.to_client(&flight4[..1]);
    assert!(p.client_error.is_none(), "{:?}", p.client_error);
    let body = dtls_hvr(DTLS10, &[9; 8]);
    let d = hs_record(&mut p, 0, 3, 0, &body, None);
    p.to_client(&[d]);
    assert!(p.client_error.is_none(), "{:?}", p.client_error);
    // And as fragments of a HelloVerifyRequest that are not the whole message.
    let whole = dtls_hvr(DTLS10, &[0xaa; 8]);
    for (off, part) in [(0usize, &whole[..5]), (5, &whole[5..])] {
        let f = tlskit::dtls_frag::Fragment {
            msg_type: 3,
            length: whole.len() as u32,
            message_seq: 0,
            fragment_offset: off as u32,
            body: part,
        }
        .encode()
        .unwrap();
        let d = p.server.seal(0, ContentType::Handshake, &f);
        p.to_client(&[d]);
        assert!(
            p.client_error.is_none(),
            "fragment at {off}: {:?}",
            p.client_error
        );
    }
    p.to_client(&flight4[1..]);
    p.settle();
    assert!(p.client.is_established(), "{:?}", p.client_error);

    // The same partial fragments in the first phase, before any server message, are not a HelloVerifyRequest either.
    let mut p = Pair::new(0xc02b, P256, 1200, 0);
    let _ = p.client_out();
    let hv = dtls_hvr(DTLS10, &[0xaa; 8]);
    let first = hs_record(&mut p, 0, 3, 0, &hv, None);
    p.to_client(&[first]);
    let _ = p.client_out();
    for (off, part) in [(0usize, &hv[..5]), (5, &hv[5..])] {
        let f = tlskit::dtls_frag::Fragment {
            msg_type: 3,
            length: hv.len() as u32,
            message_seq: 0,
            fragment_offset: off as u32,
            body: part,
        }
        .encode()
        .unwrap();
        let d = p.server.seal(0, ContentType::Handshake, &f);
        p.to_client(&[d]);
        assert!(
            p.client_error.is_none(),
            "partial repeat at {off}: {:?}",
            p.client_error
        );
    }
}

#[test]
fn change_cipher_spec_bodies_and_forged_data() {
    // A ChangeCipherSpec whose body is not one octet of value 1 is dropped (epoch 0 is not authenticated).
    let mut p = at_flight6(1200);
    for body in [&[2u8][..], &[1, 1][..], &[0][..]] {
        let bad = p.server.seal(0, ContentType::ChangeCipherSpec, body);
        p.to_client(&[bad]);
        assert!(p.client_error.is_none(), "{body:?}: {:?}", p.client_error);
    }
    let ccs = p.server.pack(&[p.server.flight6[0].clone()]);
    let fin = p.server.pack(&[p.server.flight6[1].clone()]);
    p.to_client(&ccs);
    // Plaintext application data cannot be passed off as early data after the key change.
    let forged = p.server.seal(0, ContentType::ApplicationData, b"forged");
    p.to_client(&[forged]);
    p.to_client(&fin);
    assert!(p.client.is_established(), "{:?}", p.client_error);
    assert_eq!(p.events, vec![Event::HandshakeComplete], "{:?}", p.events);
}

// ---- killers at the module level: the codec, the reassembler, the timer, the record receiver and the TLS engine in DTLS mode ----

#[test]
fn fragment_codec_and_reassembler_boundaries() {
    use tlskit::dtls_frag::{Accepted, Fragment, Limits, Reassembler};
    // A fragment may end exactly at the message length and not one octet past it.
    let ok = Fragment {
        msg_type: 1,
        length: 10,
        message_seq: 0,
        fragment_offset: 0,
        body: &[0; 10],
    };
    assert!(ok.encode().is_ok());
    let past = Fragment {
        body: &[0; 11],
        ..ok
    };
    assert!(past.encode().is_err());
    // A message_seq 0x8000 ahead of next_receive_seq is behind it (the window is the lower half).
    let mut r = Reassembler::new(Limits::default()).unwrap();
    let far = Fragment {
        msg_type: 2,
        length: 1,
        message_seq: 0x8000,
        fragment_offset: 0,
        body: &[1],
    };
    assert_eq!(r.accept(&far).unwrap(), Accepted::Stale);
    let near = Fragment {
        message_seq: 0x7fff,
        ..far
    };
    assert_eq!(r.accept(&near).unwrap(), Accepted::Dropped);
    // The byte cap: a future message that would bring the buffer over the cap is dropped, one that fits is kept.
    let limits = Limits {
        max_message_len: 100,
        max_buffered_bytes: 100,
        max_future_messages: 8,
    };
    let mut r = Reassembler::new(limits).unwrap();
    let wait = Fragment {
        msg_type: 2,
        length: 60,
        message_seq: 0,
        fragment_offset: 0,
        body: &[7; 10],
    };
    assert_eq!(r.accept(&wait).unwrap(), Accepted::Buffered);
    let over = Fragment {
        msg_type: 11,
        length: 41,
        message_seq: 1,
        fragment_offset: 0,
        body: &[7; 5],
    };
    assert_eq!(
        r.accept(&over).unwrap(),
        Accepted::Dropped,
        "60 + 41 is over 100"
    );
    assert_eq!(r.buffered_bytes(), 60);
    let fits = Fragment { length: 40, ..over };
    assert_eq!(
        r.accept(&fits).unwrap(),
        Accepted::Buffered,
        "60 + 40 fits exactly"
    );
    assert_eq!(r.buffered_bytes(), 100);
}

#[test]
fn retransmission_timer_boundaries() {
    use tlskit::dtls_timer::{Action, Config, Event as TEvent, Retransmitter, Role, State};
    let mut t = Retransmitter::new(Role::Client, Config::default());
    t.handle_event(0, TEvent::FlightSent { last: false });
    assert_eq!(t.next_deadline(), Some(1_000));
    // A duplicate exactly one minimum interval after the transmission is answered, one millisecond sooner is not.
    let mut sooner = t.clone();
    assert_eq!(
        sooner.handle_event(499, TEvent::PeerDuplicate),
        Action::None
    );
    assert_eq!(
        t.handle_event(500, TEvent::PeerDuplicate),
        Action::Retransmit
    );
    // While the caller sends the flight there is no deadline to report.
    assert_eq!(t.state(), State::Sending);
    assert_eq!(t.next_deadline(), None);
    assert_eq!(
        t.handle_event(500, TEvent::FlightSent { last: false }),
        Action::None
    );
    assert_eq!(t.next_deadline(), Some(1_500));
}

#[test]
fn record_receiver_accepts_a_full_plaintext_record_and_no_more() {
    use tlskit::record::{DiscardReason, DtlsReceiver};
    fn datagram(len: usize, seq: u8) -> Vec<u8> {
        let mut d = vec![22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, seq];
        d.extend((len as u16).to_be_bytes());
        d.extend(vec![0u8; len]);
        d
    }
    let mut rx = DtlsReceiver::new();
    let out = rx.open_datagram(&datagram(1 << 14, 1));
    assert_eq!(out.records.len(), 1, "{:?}", out.discarded);
    let out = rx.open_datagram(&datagram((1 << 14) + 1, 2));
    assert!(out.records.is_empty());
    assert_eq!(out.discarded, vec![DiscardReason::Overflow]);
}

#[test]
fn tls12_engine_in_dtls_mode_takes_whole_messages_and_one_hello_per_server_hello() {
    use tlskit::dtls_frag::{Fragment, transcript_form};
    use tlskit::tls12::Handshake;
    let mut p = Pair::new(0xc02b, P256, 1200, 0);
    let hello = p.client_out();
    p.to_server(&hello);
    let flight4 = p.server.take_output();
    let msgs = plaintext_messages(&flight4);
    let sh = msgs.iter().find(|m| m.msg_type == 2).unwrap().clone();
    let cfg = dtls_config(0xc02b, P256, 1200).tls;
    let fresh = || {
        let mut hs = Handshake::new_dtls(cfg.clone(), tls12_support::random(7)).unwrap();
        hs.dtls_client_hello(&[], 0).unwrap();
        hs
    };
    let mut auth = tls12_support::TestAuth::default();
    // A message that is only the head of its body is refused (the engine is given whole messages only).
    let head = Fragment {
        msg_type: 2,
        length: sh.body.len() as u32,
        message_seq: sh.message_seq,
        fragment_offset: 0,
        body: &sh.body[..sh.body.len() - 1],
    }
    .encode()
    .unwrap();
    assert!(fresh().handle_handshake(&head, &mut auth).is_err());
    // So is the tail.
    let tail = Fragment {
        msg_type: 2,
        length: sh.body.len() as u32,
        message_seq: sh.message_seq,
        fragment_offset: 1,
        body: &sh.body[1..],
    }
    .encode()
    .unwrap();
    assert!(fresh().handle_handshake(&tail, &mut auth).is_err());
    // The whole message is taken, and after it no other ClientHello can be built.
    let whole = transcript_form(2, sh.message_seq, &sh.body).unwrap();
    let mut hs = fresh();
    hs.handle_handshake(&whole, &mut auth).unwrap();
    assert!(hs.dtls_client_hello(&[], 1).is_err());
}

#[test]
fn retiring_epochs_keeps_the_named_epoch_and_the_newest() {
    use tlskit::record::{DtlsReceiver, DtlsSender, Tls12Protection, Tls12WriteKeys};
    let keys =
        |b: u8| Tls12WriteKeys::new(Tls12Protection::AesGcm128, &[], &[b; 16], &[b; 4]).unwrap();
    let mut tx = DtlsSender::new();
    let mut rx = DtlsReceiver::new();
    for e in 1..=2u8 {
        tx.advance_epoch(&keys(e)).unwrap();
        rx.advance_epoch(&keys(e)).unwrap();
    }
    tx.retire_epochs_before(1);
    rx.retire_epochs_before(1);
    assert_eq!(tx.next_sequence(0), None);
    assert_eq!(tx.next_sequence(1), Some(0), "the epoch named is kept");
    assert_eq!(tx.next_sequence(2), Some(0));
    assert!(rx.window(0).is_none());
    assert!(rx.window(1).is_some());
    assert!(rx.window(2).is_some());
    tx.retire_epochs_before(9);
    rx.retire_epochs_before(9);
    assert_eq!(tx.next_sequence(1), None);
    assert_eq!(tx.next_sequence(2), Some(0), "the newest is always kept");
    assert!(rx.window(1).is_none() && rx.window(2).is_some());
}

#[test]
fn the_tls12_engine_in_dtls_mode_checks_the_server_hello_it_is_given() {
    use tlskit::dtls_frag::{Fragment, transcript_form};
    use tlskit::tls12::Handshake;
    let mut p = Pair::new(0xc02b, P256, 1200, 0);
    let hello = p.client_out();
    p.to_server(&hello);
    let flight4 = p.server.take_output();
    let sh = plaintext_messages(&flight4)
        .into_iter()
        .find(|m| m.msg_type == 2)
        .unwrap();
    let mut cfg = dtls_config(0xc02b, P256, 1200).tls;
    cfg.require_extended_master_secret = false;
    let fresh = |cfg: &tlskit::tls12::Config| {
        let mut hs = Handshake::new_dtls(cfg.clone(), tls12_support::random(7)).unwrap();
        hs.dtls_client_hello(&[], 0).unwrap();
        hs
    };
    let mut auth = tls12_support::TestAuth::default();
    // The ServerHello up to the end of compression_method is a valid ServerHello without extensions; delivered as
    // the head of a longer message it is a fragment, which the engine must refuse, though its octets would parse.
    let sid = usize::from(sh.body[34]);
    let cut = 35 + sid + 3;
    assert!(
        sh.body.len() > cut,
        "the scripted ServerHello has extensions"
    );
    let whole_short = transcript_form(2, sh.message_seq, &sh.body[..cut]).unwrap();
    fresh(&cfg)
        .handle_handshake(&whole_short, &mut auth)
        .unwrap();
    let head = Fragment {
        msg_type: 2,
        length: sh.body.len() as u32,
        message_seq: sh.message_seq,
        fragment_offset: 0,
        body: &sh.body[..cut],
    }
    .encode()
    .unwrap();
    assert!(fresh(&cfg).handle_handshake(&head, &mut auth).is_err());
    // A compression method other than null is refused with illegal_parameter.
    let mut body = sh.body.clone();
    body[35 + sid + 2] = 1;
    let msg = transcript_form(2, sh.message_seq, &body).unwrap();
    let mut hs = fresh(&cfg);
    assert!(hs.handle_handshake(&msg, &mut auth).is_err());
    assert_eq!(hs.take_alert(), Some(Alert::IllegalParameter));
}
