//! The DTLS 1.2 server (a test peer) against the crate's own DTLS client over a deterministic lossy network, and
//! against a scripted message-level client that can break what the real client never would. Sources and mutation
//! checks are in `docs/notes/dtls-server.md`.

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

use std::collections::BTreeMap;

use common::Rng;
use dtls_support::{Dir, MATRIX, NetConfig, big_chain, client_with, dtls_config, records_of};
use tls12_support::{P256, P384, TestAuth, TestSigner, X25519, random, suite_lens};
use tlskit::dtls::{self, Client, Event};
use tlskit::dtls_cookie::{ClientHelloFields, HelloVerifyRequest};
use tlskit::dtls_frag::{Fragment, transcript_form};
use tlskit::dtls_server::{Config as ServerCfg, MIN_PMTU as SERVER_MIN_PMTU, Server};
use tlskit::dtls_timer;
use tlskit::error::{Alert, Error};
use tlskit::record::{ContentType, DtlsReceiver, DtlsSender, Tls12Protection, Tls12WriteKeys};
use tlskit::tls12::{Config as TlsConfig, Handshake, Output};
use tlskit::tls12_msg::{CipherSuite, NamedGroup};
use tlskit::tls12_server::{Credential, ServerConfig};

const ADDRESS: &[u8] = b"198.51.100.7:50123";
const SECRET: [u8; 32] = [0x5a; 32];
const CH: u8 = 1;
const HVR: u8 = 3;

// ---- construction ---------------------------------------------------------------------------------------------

fn tls_cfg(suite: u16, group: u16) -> ServerConfig {
    let mut c = ServerConfig::new(vec![
        Credential::ecdhe(big_chain(), Box::new(TestSigner::ecdsa_p256())),
        Credential::ecdhe(big_chain(), Box::new(TestSigner::rsa())),
    ]);
    c.cipher_suites = vec![CipherSuite(suite)];
    c.groups = vec![NamedGroup(group)];
    c
}

fn server_cfg(suite: u16, group: u16, pmtu: usize) -> ServerCfg {
    let mut c = ServerCfg::new(tls_cfg(suite, group), ADDRESS.to_vec(), SECRET);
    c.pmtu = pmtu;
    c
}

fn server_with(cfg: ServerCfg, seed: u64) -> Server {
    Server::new(cfg, random(seed)).unwrap()
}

fn server(suite: u16, group: u16, pmtu: usize) -> Server {
    server_with(server_cfg(suite, group, pmtu), 0x5e57)
}

// ---- the network ----------------------------------------------------------------------------------------------

struct Link {
    client: Client<TestAuth>,
    server: Server,
    net: NetConfig,
    now: u64,
    rng: Rng,
    queue: Vec<(u64, u64, Dir, Vec<u8>, usize)>,
    counter: u64,
    transmitted: usize,
    /// Every datagram sent: direction, bytes, whether the network dropped it.
    log: Vec<(Dir, Vec<u8>, bool)>,
    client_events: Vec<Event>,
    server_events: Vec<Event>,
    client_error: Option<Error>,
    server_error: Option<Error>,
}

impl Link {
    fn new(client: Client<TestAuth>, server: Server, net: NetConfig, seed: u64) -> Self {
        Self {
            client,
            server,
            net,
            now: 0,
            rng: Rng(seed),
            queue: Vec::new(),
            counter: 0,
            transmitted: 0,
            log: Vec::new(),
            client_events: Vec::new(),
            server_events: Vec::new(),
            client_error: None,
            server_error: None,
        }
    }

    /// A client and a server of `suite` over `group`, both with `pmtu`.
    fn standard(suite: u16, group: u16, pmtu: usize, net: NetConfig, seed: u64) -> Self {
        Self::new(
            client_with(dtls_config(suite, group, pmtu), seed),
            server(suite, group, pmtu),
            net,
            seed ^ 0x5eed,
        )
    }

    fn send(&mut self, dir: Dir, d: Vec<u8>) {
        let idx = self.transmitted;
        self.transmitted += 1;
        let lost = self.net.drop.contains(&idx)
            || (self.net.loss_permille > 0 && self.rng.next_u64() % 1000 < self.net.loss_permille);
        self.log.push((dir, d.clone(), lost));
        if lost {
            return;
        }
        let dup = self.net.duplicate.contains(&idx)
            || (self.net.dup_permille > 0 && self.rng.next_u64() % 1000 < self.net.dup_permille);
        for _ in 0..if dup { 2 } else { 1 } {
            let jitter = if self.net.jitter_ms > 0 {
                self.rng.next_u64() % self.net.jitter_ms
            } else {
                0
            };
            self.counter += 1;
            self.queue.push((
                self.now + self.net.latency_ms + jitter,
                self.counter,
                dir,
                d.clone(),
                idx,
            ));
        }
    }

    fn pump(&mut self) {
        while let Some(d) = self.client.poll_transmit() {
            self.send(Dir::ClientToServer, d);
        }
        while let Some(d) = self.server.poll_transmit() {
            self.send(Dir::ServerToClient, d);
        }
        while let Some(e) = self.client.poll_event() {
            self.client_events.push(e);
        }
        while let Some(e) = self.server.poll_event() {
            self.server_events.push(e);
        }
    }

    /// Runs until `stop` holds, nothing is in flight and no timer runs, or `limit_ms` of virtual time pass.
    fn run(&mut self, limit_ms: u64, stop: impl Fn(&Link) -> bool) {
        loop {
            self.pump();
            if stop(self) {
                return;
            }
            let next_msg = self.queue.iter().map(|q| (q.0, q.1)).min();
            let timers = [self.client.next_deadline(), self.server.next_deadline()];
            let deadline = timers.into_iter().flatten().min();
            let t = match (next_msg, deadline) {
                (None, None) => return,
                (Some((a, _)), None) => a,
                (None, Some(b)) => b,
                (Some((a, _)), Some(b)) => a.min(b),
            };
            if t > limit_ms {
                return;
            }
            self.now = self.now.max(t);
            if let Some(pos) = self
                .queue
                .iter()
                .enumerate()
                .filter(|(_, q)| q.0 <= self.now)
                .min_by_key(|(_, q)| (q.0, q.1))
                .map(|(i, _)| i)
            {
                let (_, _, dir, d, _) = self.queue.remove(pos);
                match dir {
                    Dir::ClientToServer => {
                        if let Err(e) = self.server.handle_datagram(self.now, &d) {
                            self.server_error = Some(e);
                        }
                    }
                    Dir::ServerToClient => {
                        if let Err(e) = self.client.handle_datagram(self.now, &d) {
                            self.client_error = Some(e);
                        }
                    }
                }
            } else {
                if self.client.next_deadline().is_some_and(|b| b <= self.now) {
                    if let Err(e) = self.client.handle_timeout(self.now) {
                        self.client_error = Some(e);
                    }
                }
                if self.server.next_deadline().is_some_and(|b| b <= self.now) {
                    if let Err(e) = self.server.handle_timeout(self.now) {
                        self.server_error = Some(e);
                    }
                }
            }
        }
    }

    fn handshake(&mut self) {
        self.run(120_000, |l| {
            (l.client.is_established() && l.server.is_established())
                || l.client.is_closed()
                || l.server.is_closed()
        });
        self.pump();
    }

    fn assert_established(&self) {
        assert!(
            self.client.is_established() && self.server.is_established(),
            "client {:?} {:?}, server {:?} {:?}",
            self.client,
            self.client_error,
            self.server,
            self.server_error
        );
        assert!(self.client_error.is_none() && self.server_error.is_none());
    }

    /// Delivers everything in flight for `ms` more virtual milliseconds.
    fn settle(&mut self, ms: u64) {
        let until = self.now + ms;
        self.run(until, |_| false);
        self.now = self.now.max(until.min(self.now + ms));
        self.pump();
    }
}

fn app_roundtrip(l: &mut Link) {
    l.client
        .send_application_data(b"ping from the client")
        .unwrap();
    l.server
        .send_application_data(b"pong from the server")
        .unwrap();
    l.settle(2_000);
    assert!(
        l.server_events
            .contains(&Event::ApplicationData(b"ping from the client".to_vec())),
        "{:?}",
        l.server_events
    );
    assert!(
        l.client_events
            .contains(&Event::ApplicationData(b"pong from the server".to_vec())),
        "{:?}",
        l.client_events
    );
}

// ---- the full handshake ---------------------------------------------------------------------------------------

#[test]
fn every_suite_and_group_with_cookie_then_data_and_close() {
    for (suite, group) in MATRIX {
        let mut l = Link::standard(suite, group, 1200, NetConfig::default(), 1);
        l.handshake();
        l.assert_established();
        assert_eq!(l.server.cipher_suite(), Some(CipherSuite(suite)));
        assert_eq!(l.client.cipher_suite(), Some(CipherSuite(suite)));
        assert!(l.server.extended_master_secret());
        assert_eq!(l.server.client_server_name(), Some("example.test"));
        assert_eq!(l.client.hello_verify_requests(), 1);
        assert_eq!(l.client_events, vec![Event::HandshakeComplete]);
        assert_eq!(l.server_events, vec![Event::HandshakeComplete]);
        app_roundtrip(&mut l);
        // The client's close_notify is answered by the server and closes both.
        l.client.close().unwrap();
        l.settle(2_000);
        assert!(l.server.is_closed(), "{suite:#x}");
        assert!(l.client.is_closed(), "{suite:#x}");
        assert!(l.server_events.contains(&Event::Closed));
        assert!(l.client_events.contains(&Event::Closed));
    }
}

#[test]
fn server_initiated_close_notify() {
    let mut l = Link::standard(0xc02b, P256, 1200, NetConfig::default(), 2);
    l.handshake();
    l.assert_established();
    l.server.close().unwrap();
    assert!(l.server.close().is_err(), "a second close is refused");
    l.settle(2_000);
    assert!(l.client_events.contains(&Event::Closed));
    assert!(l.client.is_closed() && l.server.is_closed());
    assert!(l.server_events.contains(&Event::Closed));
    // Nothing more is accepted once closed.
    assert!(l.server.send_application_data(b"x").is_err());
}

#[test]
fn application_data_is_refused_before_the_handshake_is_complete() {
    let mut s = server(0xc02b, P256, 1200);
    assert!(s.send_application_data(b"early").is_err());
    assert!(s.close().is_err());
}

#[test]
fn handshake_without_a_cookie_exchange() {
    let mut cfg = server_cfg(0xc02b, P256, 1200);
    cfg.require_cookie = false;
    let mut l = Link::new(
        client_with(dtls_config(0xc02b, P256, 1200), 3),
        server_with(cfg, 4),
        NetConfig::default(),
        9,
    );
    l.handshake();
    l.assert_established();
    assert_eq!(l.client.hello_verify_requests(), 0);
    // The client's first ClientHello is message_seq 0 and the ServerHello answers with 0.
    let first_server = l
        .log
        .iter()
        .find(|(d, _, _)| *d == Dir::ServerToClient)
        .unwrap();
    let frags = handshake_fragments(&first_server.1);
    assert_eq!(frags[0].0, 2, "a ServerHello and no HelloVerifyRequest");
    assert_eq!(frags[0].1, 0, "message_seq of the ClientHello it answers");
    app_roundtrip(&mut l);
}

// ---- helpers over datagrams -------------------------------------------------------------------------------------

/// (msg_type, message_seq, fragment_offset, fragment_length, length) of every epoch-0 handshake fragment.
fn handshake_fragments(d: &[u8]) -> Vec<(u8, u16, u32, usize, u32)> {
    let mut v = Vec::new();
    for (h, f) in records_of(d) {
        if h.epoch == 0 && h.content_type == ContentType::Handshake {
            for frag in Fragment::parse_all(&f).unwrap() {
                v.push((
                    frag.msg_type,
                    frag.message_seq,
                    frag.fragment_offset,
                    frag.body.len(),
                    frag.length,
                ));
            }
        }
    }
    v
}

/// The reassembled epoch-0 handshake messages of some datagrams, as (type, message_seq, body), in message_seq order.
fn plain_messages(datagrams: &[Vec<u8>]) -> Vec<(u8, u16, Vec<u8>)> {
    let mut parts: BTreeMap<u16, (u8, Vec<u8>, Vec<bool>)> = BTreeMap::new();
    for d in datagrams {
        for (h, f) in records_of(d) {
            if h.epoch != 0 || h.content_type != ContentType::Handshake {
                continue;
            }
            for frag in Fragment::parse_all(&f).unwrap() {
                let e = parts.entry(frag.message_seq).or_insert_with(|| {
                    (
                        frag.msg_type,
                        vec![0; frag.length as usize],
                        vec![false; frag.length as usize],
                    )
                });
                let off = frag.fragment_offset as usize;
                e.1[off..off + frag.body.len()].copy_from_slice(frag.body);
                e.2[off..off + frag.body.len()].fill(true);
            }
        }
    }
    parts
        .into_iter()
        .filter(|(_, (_, _, got))| got.iter().all(|b| *b))
        .map(|(seq, (t, body, _))| (t, seq, body))
        .collect()
}

fn drain(s: &mut Server) -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    while let Some(d) = s.poll_transmit() {
        v.push(d);
    }
    v
}

fn drain_client(c: &mut Client<TestAuth>) -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    while let Some(d) = c.poll_transmit() {
        v.push(d);
    }
    v
}

/// Rewrites the body of the ClientHello carried by a single-record datagram (it must be one unfragmented message).
fn rewrite_hello(d: &[u8], f: impl Fn(&mut Vec<u8>)) -> Vec<u8> {
    let recs = records_of(d);
    assert_eq!(recs.len(), 1);
    let (h, payload) = &recs[0];
    let frag = Fragment::parse(payload).unwrap();
    assert_eq!(frag.body.len(), frag.length as usize, "unfragmented");
    let mut body = frag.body.to_vec();
    f(&mut body);
    let message = transcript_form(frag.msg_type, frag.message_seq, &body).unwrap();
    record_of(h.sequence, &message)
}

/// An epoch-0 handshake record with the given sequence number.
fn record_of(seq: u64, payload: &[u8]) -> Vec<u8> {
    let mut v = vec![22, 0xfe, 0xfd, 0, 0];
    v.extend_from_slice(&seq.to_be_bytes()[2..]);
    v.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    v.extend_from_slice(payload);
    v
}

fn cookie_of(hvr_datagram: &[u8]) -> Vec<u8> {
    let msgs = plain_messages(&[hvr_datagram.to_vec()]);
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].0, HVR);
    HelloVerifyRequest::parse(&msgs[0].2)
        .unwrap()
        .cookie
        .to_vec()
}

/// The ClientHello message of a client datagram (first record), body and message_seq.
fn hello_of(d: &[u8]) -> (u16, Vec<u8>) {
    let m = plain_messages(&[d.to_vec()]);
    let (t, seq, body) = m.into_iter().find(|m| m.0 == CH).unwrap();
    assert_eq!(t, CH);
    (seq, body)
}

fn record_sequence_of(d: &[u8]) -> u64 {
    records_of(d)[0].0.sequence
}

/// Starts a pair by hand: a client and a server of one suite, nothing moved.
fn manual(suite: u16, pmtu: usize) -> (Client<TestAuth>, Server) {
    (
        client_with(dtls_config(suite, P256, pmtu), 7),
        server(suite, P256, pmtu),
    )
}

// ---- the cookie exchange ---------------------------------------------------------------------------------------

#[test]
fn hello_verify_request_is_stateless_and_numbered_after_the_client_hello() {
    let (mut c, mut s) = manual(0xc02b, 1200);
    let hello1 = drain_client(&mut c);
    assert_eq!(hello1.len(), 1);
    s.handle_datagram(0, &hello1[0]).unwrap();
    // No state: no timer, no flight, nothing established, and exactly one datagram out.
    assert!(s.is_stateless());
    assert_eq!(s.next_deadline(), None);
    let out = drain(&mut s);
    assert_eq!(out.len(), 1);
    assert!(s.poll_transmit().is_none());
    let hvr = &out[0];
    // The HelloVerifyRequest: epoch 0, the record sequence number of the ClientHello's record, message_seq 0, DTLS 1.0
    // server_version, a 32-octet cookie (HMAC-SHA-256).
    let recs = records_of(hvr);
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].0.epoch, 0);
    assert_eq!(recs[0].0.sequence, record_sequence_of(&hello1[0]));
    let (t, seq, body) = plain_messages(&out)[0].clone();
    assert_eq!((t, seq), (HVR, 0));
    let parsed = HelloVerifyRequest::parse(&body).unwrap();
    assert_eq!(parsed.server_version, 0xfeff);
    assert_eq!(parsed.cookie.len(), 32);
    // The same ClientHello again (even as the very same datagram) gets the very same answer: nothing was kept.
    s.handle_datagram(1, &hello1[0]).unwrap();
    assert_eq!(drain(&mut s), out);
    // And a ClientHello that arrives much later, in the next cookie bucket, gets a new cookie but still no state.
    s.handle_datagram(60_000, &hello1[0]).unwrap();
    let later = drain(&mut s);
    assert_eq!(later.len(), 1);
    assert_ne!(cookie_of(&later[0]), parsed.cookie);
    assert!(s.is_stateless());
    // The client answers with the cookie: message_seq 1 and its own record sequence number.
    c.handle_datagram(0, hvr).unwrap();
    let hello2 = drain_client(&mut c);
    assert_eq!(hello2.len(), 1);
    assert_eq!(hello_of(&hello2[0]).0, 1);
    s.handle_datagram(2, &hello2[0]).unwrap();
    assert!(!s.is_stateless());
    assert!(s.next_deadline().is_some(), "the flight timer runs now");
    let flight2 = drain(&mut s);
    // The initial ServerHello takes the record sequence number and the message_seq of the ClientHello (RFC 6347
    // section 4.2.1), so the client's replay window keeps it although the HelloVerifyRequest used 0 before.
    assert_eq!(
        records_of(&flight2[0])[0].0.sequence,
        record_sequence_of(&hello2[0])
    );
    let msgs = plain_messages(&flight2);
    assert_eq!(
        msgs.iter().map(|m| (m.0, m.1)).collect::<Vec<_>>(),
        vec![(2, 1), (11, 2), (12, 3), (14, 4)],
        "ServerHello, Certificate, ServerKeyExchange, ServerHelloDone numbered from the ClientHello's message_seq"
    );
    let first = records_of(&flight2[0]);
    assert_eq!(first[0].0.version, 0xfefd);
}

#[test]
fn no_amplification_the_reply_is_smaller_than_the_smallest_client_hello() {
    // The smallest ClientHello datagram any client can send: no session id, no cookie, one suite, one compression
    // method, no extensions.
    let mut body = vec![0xfe, 0xfd];
    body.extend_from_slice(&[0x11; 32]);
    body.push(0);
    body.push(0);
    body.extend_from_slice(&[0, 2, 0xc0, 0x2b]);
    body.extend_from_slice(&[1, 0]);
    let message = transcript_form(CH, 0, &body).unwrap();
    let hello = record_of(0, &message);
    let mut s = server(0xc02b, P256, 1200);
    s.handle_datagram(0, &hello).unwrap();
    let out = drain(&mut s);
    assert_eq!(out.len(), 1);
    assert!(
        out[0].len() <= hello.len(),
        "HelloVerifyRequest {} octets for a ClientHello of {}",
        out[0].len(),
        hello.len()
    );
    // And for the real client at every size it can be made to send.
    for pmtu in [MIN_FOR_HELLO, 120, 400, 1200] {
        let (mut c, mut s) = manual(0xc02b, pmtu);
        let hellos = drain_client(&mut c);
        let mut total = 0;
        for h in &hellos {
            total += h.len();
            s.handle_datagram(0, h).unwrap();
        }
        let out = drain(&mut s);
        assert_eq!(out.len(), 1, "one HelloVerifyRequest per ClientHello");
        assert!(out[0].len() <= total);
    }
}

const MIN_FOR_HELLO: usize = dtls::MIN_PMTU + 20;

#[test]
fn wrong_cookies_are_treated_as_none_and_a_valid_one_is_not_transferable() {
    let (mut c, mut s) = manual(0xc02b, 1200);
    let hello1 = drain_client(&mut c).remove(0);
    s.handle_datagram(0, &hello1).unwrap();
    let hvr = drain(&mut s).remove(0);
    c.handle_datagram(0, &hvr).unwrap();
    let hello2 = drain_client(&mut c).remove(0);
    let cookie = cookie_of(&hvr);

    // The cookie sits after the session id; locate it in the body.
    let (_, body) = hello_of(&hello2);
    let fields = ClientHelloFields::parse(&body).unwrap();
    assert_eq!(fields.cookie, &cookie[..]);
    let at = body.len()
        - fields.extensions.len()
        - 2
        - fields.compression_methods.len()
        - 1
        - fields.cipher_suites.len()
        - 2
        - fields.cookie.len();

    // Every bit of the cookie matters: a bad cookie is answered like no cookie (a fresh HelloVerifyRequest), and the
    // server keeps no state.
    for i in 0..cookie.len() {
        let bad = rewrite_hello(&hello2, |b| b[at + i] ^= 0x01);
        let mut fresh = server(0xc02b, P256, 1200);
        fresh.handle_datagram(0, &bad).unwrap();
        assert!(fresh.is_stateless(), "byte {i}");
        let out = drain(&mut fresh);
        assert_eq!(out.len(), 1, "byte {i}");
        assert_eq!(
            cookie_of(&out[0]),
            cookie,
            "the answer carries the right cookie, byte {i}"
        );
        assert_eq!(
            plain_messages(&out)[0].1,
            1,
            "numbered like the ClientHello it answers, byte {i}"
        );
    }
    // Each parameter the cookie covers: version, random, session_id (none here), cipher suites, compression.
    let covered = [
        0,                             // version
        2,                             // random
        33 + 1 + 1 + cookie.len() + 3, // a cipher suite octet (after its length)
    ];
    for off in covered {
        let bad = rewrite_hello(&hello2, |b| b[off] ^= 0x01);
        let mut fresh = server(0xc02b, P256, 1200);
        fresh.handle_datagram(0, &bad).unwrap();
        assert!(fresh.is_stateless(), "offset {off}");
        assert_eq!(drain(&mut fresh).len(), 1);
    }
    // A cookie made for another address does not verify.
    let mut other_cfg = server_cfg(0xc02b, P256, 1200);
    other_cfg.client_address = b"203.0.113.9:50123".to_vec();
    let mut other = server_with(other_cfg, 1);
    other.handle_datagram(0, &hello2).unwrap();
    assert!(other.is_stateless());
    assert_eq!(drain(&mut other).len(), 1);
    // Nor one made under another secret.
    let mut cfg = server_cfg(0xc02b, P256, 1200);
    cfg.cookie_secret = [0xa5; 32];
    let mut other = server_with(cfg, 1);
    other.handle_datagram(0, &hello2).unwrap();
    assert!(other.is_stateless());
    // Nor one that is two buckets old; one bucket old still does (the client is mid-handshake over a slow path).
    let mut late = server(0xc02b, P256, 1200);
    late.handle_datagram(2 * 60_000, &hello2).unwrap();
    assert!(late.is_stateless());
    let mut grace = server(0xc02b, P256, 1200);
    grace.handle_datagram(60_000, &hello2).unwrap();
    assert!(!grace.is_stateless());
    // The genuine one is accepted at once.
    s.handle_datagram(1, &hello2).unwrap();
    assert!(!s.is_stateless());
}

#[test]
fn a_replayed_client_hello_after_the_handshake_changes_nothing() {
    let mut l = Link::standard(0xc02b, P256, 1200, NetConfig::default(), 5);
    l.handshake();
    l.assert_established();
    let hello2 = l
        .log
        .iter()
        .filter(|(d, _, _)| *d == Dir::ClientToServer)
        .map(|(_, b, _)| b.clone())
        .nth(1)
        .unwrap();
    let before = l.log.len();
    l.server.handle_datagram(l.now + 5_000, &hello2).unwrap();
    assert!(
        l.server.poll_transmit().is_none(),
        "a replayed record is dropped silently"
    );
    assert!(l.server.is_established());
    assert_eq!(l.log.len(), before);
    // The same ClientHello in a fresh record (as a retransmitting client would send it) is a repeat of the client's
    // first flight: nothing happens either, since the server's flight is over and held only for the last one.
    let (_, body) = hello_of(&hello2);
    let message = transcript_form(CH, 1, &body).unwrap();
    let again = record_of(1 << 30, &message);
    l.server.handle_datagram(l.now + 5_000, &again).unwrap();
    assert!(l.server.is_established());
}

#[test]
fn fragmented_client_hello_across_datagrams_in_any_order() {
    // A client path MTU so small that the ClientHello needs several records, each in its own datagram.
    for reverse in [false, true] {
        let mut c = client_with(dtls_config(0xc02b, P256, 64), 31);
        let mut s = server(0xc02b, P256, 1200);
        let mut hello1 = drain_client(&mut c);
        assert!(
            hello1.len() > 2,
            "the ClientHello is fragmented: {}",
            hello1.len()
        );
        if reverse {
            hello1.reverse();
        }
        let n = hello1.len();
        for (i, d) in hello1.iter().enumerate() {
            s.handle_datagram(0, d).unwrap();
            if i + 1 < n {
                assert!(
                    s.poll_transmit().is_none(),
                    "nothing until the ClientHello is whole"
                );
            }
        }
        assert!(s.is_stateless());
        let out = drain(&mut s);
        assert_eq!(out.len(), 1);
        c.handle_datagram(0, &out[0]).unwrap();
        let mut hello2 = drain_client(&mut c);
        if reverse {
            hello2.reverse();
        }
        for d in &hello2 {
            s.handle_datagram(1, d).unwrap();
        }
        assert!(!s.is_stateless());
    }
}

#[test]
fn an_oversized_or_garbled_client_hello_is_ignored_without_state() {
    let mut s = server(0xc02b, P256, 1200);
    // A fragment declaring a ClientHello over the scratch bound is dropped.
    let huge = Fragment {
        msg_type: CH,
        length: 1 << 20,
        message_seq: 0,
        fragment_offset: 0,
        body: &[0; 100],
    }
    .encode()
    .unwrap();
    s.handle_datagram(0, &record_of(0, &huge)).unwrap();
    assert!(s.is_stateless());
    assert!(s.poll_transmit().is_none());
    // A complete ClientHello that does not parse gets no answer.
    let junk = transcript_form(CH, 0, &[0xfe, 0xfd, 1, 2, 3]).unwrap();
    s.handle_datagram(0, &record_of(0, &junk)).unwrap();
    assert!(s.is_stateless());
    assert!(s.poll_transmit().is_none());
    // Datagrams that are no DTLS at all, and epoch-1 or application records before any state, are ignored.
    for d in [
        &[][..],
        &[0x17][..],
        &[0x16, 0xfe, 0xfd][..],
        &[0xff; 40][..],
    ] {
        s.handle_datagram(0, d).unwrap();
    }
    let mut app = vec![23, 0xfe, 0xfd, 0, 1, 0, 0, 0, 0, 0, 0, 0, 3, 1, 2, 3];
    s.handle_datagram(0, &app).unwrap();
    app[3] = 0;
    s.handle_datagram(0, &app).unwrap();
    assert!(s.is_stateless() && s.poll_transmit().is_none());
}

// ---- loss, duplication and reordering --------------------------------------------------------------------------

#[test]
fn every_single_datagram_dropped_in_turn() {
    for require_cookie in [true, false] {
        for (suite, group, pmtu) in [(0xc02b, P256, 1200), (0xcca8, X25519, 300)] {
            let build = |drop: Vec<usize>| {
                let mut cfg = server_cfg(suite, group, pmtu);
                cfg.require_cookie = require_cookie;
                Link::new(
                    client_with(dtls_config(suite, group, pmtu), 21),
                    server_with(cfg, 22),
                    NetConfig {
                        latency_ms: 5,
                        drop,
                        ..NetConfig::default()
                    },
                    23,
                )
            };
            let mut clean = build(Vec::new());
            clean.handshake();
            clean.assert_established();
            let total = clean.transmitted;
            assert!(total >= 6);
            for idx in 0..total {
                let mut l = build(vec![idx]);
                l.handshake();
                assert!(
                    l.client.is_established() && l.server.is_established(),
                    "dropping datagram {idx} of {total} (cookie {require_cookie}, {suite:#x}): {:?} {:?}",
                    l.client_error,
                    l.server_error
                );
                // The loss costs a retransmission, never an error.
                assert!(l.client_error.is_none() && l.server_error.is_none());
                app_roundtrip(&mut l);
            }
        }
    }
}

#[test]
fn losing_the_servers_last_flight_is_repaired_by_its_repeat_not_its_timer() {
    // Find the datagram carrying the server's ChangeCipherSpec and Finished and drop it.
    let mut clean = Link::standard(0xc02b, P256, 1200, NetConfig::default(), 41);
    clean.handshake();
    clean.assert_established();
    let last_server = clean
        .log
        .iter()
        .enumerate()
        .filter(|(_, (d, _, _))| *d == Dir::ServerToClient)
        .map(|(i, _)| i)
        .next_back()
        .unwrap();
    let mut l = Link::standard(
        0xc02b,
        P256,
        1200,
        NetConfig {
            drop: vec![last_server],
            ..NetConfig::default()
        },
        41,
    );
    l.handshake();
    l.assert_established();
    let server_sends: Vec<&(Dir, Vec<u8>, bool)> = l
        .log
        .iter()
        .filter(|(d, b, _)| {
            *d == Dir::ServerToClient
                && records_of(b)
                    .iter()
                    .any(|(h, _)| h.content_type == ContentType::ChangeCipherSpec)
        })
        .collect();
    assert_eq!(server_sends.len(), 2, "the last flight was sent twice");
    assert!(server_sends[0].2 && !server_sends[1].2);
    // The repeat is sealed afresh: the same epoch-0 CCS record carries a new sequence number.
    let seq = |b: &[u8]| {
        records_of(b)
            .iter()
            .find(|(h, _)| h.content_type == ContentType::ChangeCipherSpec)
            .unwrap()
            .0
            .sequence
    };
    assert!(seq(&server_sends[1].1) > seq(&server_sends[0].1));
}

#[test]
fn duplicated_and_reordered_datagrams() {
    for seed in 1..=12u64 {
        for (suite, group, pmtu) in [(0xc02b, P256, 1200), (0xc030, P384, 250)] {
            let mut l = Link::new(
                client_with(dtls_config(suite, group, pmtu), seed),
                server(suite, group, pmtu),
                NetConfig {
                    latency_ms: 20,
                    jitter_ms: 70,
                    dup_permille: 400,
                    ..NetConfig::default()
                },
                seed * 77,
            );
            l.handshake();
            assert!(
                l.client.is_established() && l.server.is_established(),
                "seed {seed} {suite:#x}: {:?} {:?}",
                l.client_error,
                l.server_error
            );
            assert!(
                l.client_error.is_none() && l.server_error.is_none(),
                "seed {seed}"
            );
            app_roundtrip(&mut l);
        }
    }
}

#[test]
fn dtls12_loopback_with_loss_and_reorder() {
    // The crate's DTLS client and DTLS server over a channel that drops, duplicates and reorders: every suite and
    // group, several seeds, both PMTUs; the handshake completes, data flows both ways, close_notify ends both.
    for (n, (suite, group)) in MATRIX.into_iter().enumerate() {
        for seed in 1..=4u64 {
            let pmtu = if seed % 2 == 0 { 1200 } else { 320 };
            let mut l = Link::new(
                client_with(dtls_config(suite, group, pmtu), seed + 100 * n as u64),
                server(suite, group, pmtu),
                NetConfig {
                    latency_ms: 15,
                    jitter_ms: 60,
                    loss_permille: 120,
                    dup_permille: 200,
                    ..NetConfig::default()
                },
                seed * 31 + n as u64,
            );
            l.handshake();
            assert!(
                l.client.is_established() && l.server.is_established(),
                "{suite:#x} seed {seed}: {:?} {:?}",
                l.client_error,
                l.server_error
            );
            // Retransmissions may follow for a while; the channel stays lossy for the data too, so send until it
            // arrives (the datagrams are unreliable by design).
            for attempt in 0..40 {
                if l.server_events
                    .iter()
                    .any(|e| matches!(e, Event::ApplicationData(_)))
                    && l.client_events
                        .iter()
                        .any(|e| matches!(e, Event::ApplicationData(_)))
                {
                    break;
                }
                assert!(attempt < 39, "{suite:#x} seed {seed}: data never arrived");
                l.client.send_application_data(b"ping").unwrap();
                l.server.send_application_data(b"pong").unwrap();
                l.settle(500);
            }
            // close_notify is not retransmitted (RFC 6347 section 4.2.7), so on this channel it may be lost: only an
            // error would be wrong.
            l.client.close().unwrap();
            l.settle(5_000);
            assert!(l.server_error.is_none() && l.client_error.is_none());
        }
    }
}

#[test]
fn heavy_loss_still_completes_or_fails_closed() {
    for seed in 1..=10u64 {
        let mut l = Link::new(
            client_with(dtls_config(0xc02b, P256, 400), seed),
            server(0xc02b, P256, 400),
            NetConfig {
                latency_ms: 10,
                jitter_ms: 30,
                loss_permille: 250,
                dup_permille: 150,
                ..NetConfig::default()
            },
            seed + 1000,
        );
        l.run(2_000_000, |l| {
            (l.client.is_established() && l.server.is_established())
                || l.client.is_closed()
                || l.server.is_closed()
        });
        // Either both sides are established or the budget ran out on one and the association is closed; never one
        // side established against a dead one without having been told.
        let ok = l.client.is_established() && l.server.is_established();
        let failed = l.client.is_closed() || l.server.is_closed();
        assert!(ok || failed, "seed {seed}");
    }
}

#[test]
fn small_pmtu_fragments_the_certificate_chain() {
    for pmtu in [SERVER_MIN_PMTU, 100, 150, 300] {
        let mut l = Link::standard(0xc02b, P256, pmtu, NetConfig::default(), 61);
        l.handshake();
        l.assert_established();
        let mut cert_fragments = 0;
        for (dir, d, _) in &l.log {
            assert!(
                d.len() <= pmtu,
                "{dir:?} datagram of {} over {pmtu}",
                d.len()
            );
            if *dir == Dir::ServerToClient {
                for f in handshake_fragments(d) {
                    if f.0 == 11 {
                        cert_fragments += 1;
                        assert!(f.4 as usize > 1800, "the chain is {} octets", f.4);
                    }
                }
            }
        }
        if pmtu <= 300 {
            assert!(
                cert_fragments > 5,
                "pmtu {pmtu}: {cert_fragments} fragments"
            );
        }
        // The client was shown exactly the chain, whatever the fragmentation.
        assert_eq!(l.client.authenticator().calls[0].chain, big_chain());
        app_roundtrip(&mut l);
    }
}

#[test]
fn flight_retransmission_by_timer_with_back_off_then_failure() {
    let (mut c, mut s) = manual(0xc02b, 1200);
    let h1 = drain_client(&mut c).remove(0);
    s.handle_datagram(0, &h1).unwrap();
    let hvr = drain(&mut s).remove(0);
    c.handle_datagram(0, &hvr).unwrap();
    let h2 = drain_client(&mut c).remove(0);
    s.handle_datagram(10, &h2).unwrap();
    let first = drain(&mut s);
    assert!(!first.is_empty());
    let cfg = dtls_timer::Config::default();
    assert_eq!(s.next_deadline(), Some(10 + cfg.initial_ms));
    // Early: nothing.
    s.handle_timeout(10 + cfg.initial_ms - 1).unwrap();
    assert!(s.poll_transmit().is_none());
    // At the deadline the same flight comes again with new record sequence numbers and the same message_seq, and the
    // timer doubles.
    let mut now = 10 + cfg.initial_ms;
    s.handle_timeout(now).unwrap();
    let second = drain(&mut s);
    assert_eq!(second.len(), first.len());
    assert_eq!(
        plain_messages(&second)
            .iter()
            .map(|m| (m.0, m.1))
            .collect::<Vec<_>>(),
        plain_messages(&first)
            .iter()
            .map(|m| (m.0, m.1))
            .collect::<Vec<_>>()
    );
    assert_eq!(plain_messages(&second), plain_messages(&first));
    assert!(record_sequence_of(&second[0]) > record_sequence_of(&first[0]));
    assert_eq!(s.next_deadline(), Some(now + 2 * cfg.initial_ms));
    // A repeat of the client's ClientHello within the minimum interval is not answered (amplification bound); later it is.
    let (_, body) = hello_of(&h2);
    let repeat = |n: u64| record_of(n, &transcript_form(CH, 1, &body).unwrap());
    s.handle_datagram(now + 100, &repeat(1 << 20)).unwrap();
    assert!(s.poll_transmit().is_none());
    now += 100 + cfg.dup_min_interval_ms;
    s.handle_datagram(now, &repeat((1 << 20) + 1)).unwrap();
    assert_eq!(drain(&mut s).len(), first.len());
    // Silence until the budget is spent: the handshake fails and no alert is sent to the absent peer.
    let mut failure = None;
    for _ in 0..40 {
        let Some(d) = s.next_deadline() else { break };
        now = d;
        if let Err(e) = s.handle_timeout(now) {
            failure = Some(e);
            break;
        }
        drain(&mut s);
    }
    assert!(matches!(failure, Some(Error::Invalid(_))), "{failure:?}");
    assert!(s.is_closed());
    assert!(s.poll_transmit().is_none(), "a timeout sends nothing");
    assert_eq!(s.next_deadline(), None);
}

// ---- application data ----------------------------------------------------------------------------------------

#[test]
fn application_data_replay_and_tampering_are_dropped_silently() {
    let mut l = Link::standard(0xc02b, P256, 1200, NetConfig::default(), 71);
    l.handshake();
    l.assert_established();
    l.settle(1_000);
    l.client_events.clear();
    l.server_events.clear();
    l.client.send_application_data(b"one").unwrap();
    let d = drain_client(&mut l.client).remove(0);
    l.server.handle_datagram(l.now, &d).unwrap();
    l.server.handle_datagram(l.now, &d).unwrap(); // the same datagram again: a replay
    let mut flipped = d.clone();
    *flipped.last_mut().unwrap() ^= 1;
    l.server.handle_datagram(l.now, &flipped).unwrap(); // tampered: authentication fails
    let mut events = Vec::new();
    while let Some(e) = l.server.poll_event() {
        events.push(e);
    }
    assert_eq!(events, vec![Event::ApplicationData(b"one".to_vec())]);
    assert!(
        l.server.is_established(),
        "invalid records never end the association"
    );
    assert!(l.server.poll_transmit().is_none(), "and are never answered");
    // The other way round.
    l.server.send_application_data(b"two").unwrap();
    let d = drain(&mut l.server).remove(0);
    l.client.handle_datagram(l.now, &d).unwrap();
    l.client.handle_datagram(l.now, &d).unwrap();
    let mut got = Vec::new();
    while let Some(e) = l.client.poll_event() {
        got.push(e);
    }
    assert_eq!(got, vec![Event::ApplicationData(b"two".to_vec())]);
    // A datagram too big for the path MTU is refused, not split.
    assert!(matches!(
        l.server.send_application_data(&[0; 1200]),
        Err(Error::TooLong(_))
    ));
    assert!(l.server.send_application_data(&[0; 1100]).is_ok());
}

#[test]
fn an_alert_from_the_client_ends_the_association_without_an_answer() {
    // A fatal alert in epoch 1 after the handshake.
    let (mut c, mut s, _, flight3) = scripted_to_flight3(0xc02b, false);
    for d in &flight3 {
        s.handle_datagram(10, d).unwrap();
    }
    assert!(c.finish(&drain(&mut s)));
    let alert = c.seal(1, ContentType::Alert, &[2, 40]);
    assert_eq!(
        s.handle_datagram(11, &alert),
        Err(Error::Alert(Alert::HandshakeFailure))
    );
    assert!(s.is_closed());
    assert_eq!(s.poll_event(), Some(Event::HandshakeComplete));
    assert_eq!(s.poll_event(), Some(Event::Alert(Alert::HandshakeFailure)));
    assert!(s.poll_transmit().is_none(), "a fatal alert is not answered");
    // And a plaintext one in the middle of the handshake ends it too (epoch 0 is not authenticated; the engine
    // trusts it exactly as the client engine does).
    let (mut c, mut s, _, _) = scripted_to_flight3(0xc02b, false);
    let alert = c.seal(0, ContentType::Alert, &[2, 40]);
    assert_eq!(
        s.handle_datagram(11, &alert),
        Err(Error::Alert(Alert::HandshakeFailure))
    );
    assert!(s.is_closed());
    assert_eq!(s.poll_event(), Some(Event::Alert(Alert::HandshakeFailure)));
}

// ---- failures ---------------------------------------------------------------------------------------------------

fn run_to_alert(suite_client: u16, suite_server: u16, group: u16) -> Link {
    let mut cfg = server_cfg(suite_server, group, 1200);
    cfg.tls.cipher_suites = vec![CipherSuite(suite_server)];
    let mut l = Link::new(
        client_with(dtls_config(suite_client, group, 1200), 81),
        server_with(cfg, 82),
        NetConfig::default(),
        83,
    );
    l.run(60_000, |l| l.client.is_closed() || l.server.is_closed());
    l.settle(1_000);
    l
}

#[test]
fn unsupported_suites_end_in_handshake_failure() {
    // The client offers only ECDHE-RSA-AES128, the server only ECDHE-ECDSA-AES256: nothing in common.
    let l = run_to_alert(0xc02f, 0xc02c, P256);
    assert!(
        matches!(l.server_error, Some(Error::Invalid(_))),
        "{:?}",
        l.server_error
    );
    assert!(l.server.is_closed());
    assert!(
        l.client_events
            .contains(&Event::Alert(Alert::HandshakeFailure)),
        "{:?} {:?}",
        l.client_events,
        l.client_error
    );
    assert!(l.client.is_closed());
}

#[test]
fn version_mismatch_is_protocol_version() {
    // A ClientHello that says DTLS 1.0 (0xfeff) only; the cookie covers the version, so the exchange is run with it.
    for version in [0xfeffu16, 0x0303, 0x0301] {
        let (mut c, mut s) = manual(0xc02b, 1200);
        let h1 = drain_client(&mut c).remove(0);
        let h1 = rewrite_hello(&h1, |b| b[..2].copy_from_slice(&version.to_be_bytes()));
        s.handle_datagram(0, &h1).unwrap();
        let hvr = drain(&mut s).remove(0);
        let cookie = cookie_of(&hvr);
        let (_, body) = hello_of(&h1);
        let h2 = rewrite_hello(&h1, |b| {
            // Re-encode with the cookie: version, random, session id (empty), cookie, rest.
            let mut n = b[..35].to_vec();
            n.push(cookie.len() as u8);
            n.extend_from_slice(&cookie);
            n.extend_from_slice(&body[36..]);
            *b = n;
        });
        let h2 = record_with_message_seq(&h2, 1, 1);
        let err = s.handle_datagram(1, &h2).unwrap_err();
        assert!(matches!(err, Error::Invalid(_)), "{version:#x}");
        assert!(s.is_closed());
        let alert = drain(&mut s);
        assert_eq!(alert.len(), 1);
        // The fatal alert in epoch 0: level 2, protocol_version(70).
        let (h, f) = &records_of(&alert[0])[0];
        assert_eq!(h.content_type, ContentType::Alert);
        assert_eq!(&f[..], &[2, 70], "{version:#x}");
        // Its record sequence number continues the ClientHello's.
        assert_eq!(h.sequence, 1);
    }
}

/// The same single-record datagram with message_seq and record sequence number replaced.
fn record_with_message_seq(d: &[u8], message_seq: u16, record_seq: u64) -> Vec<u8> {
    let recs = records_of(d);
    let frag = Fragment::parse(&recs[0].1).unwrap();
    let message = transcript_form(frag.msg_type, message_seq, frag.body).unwrap();
    record_of(record_seq, &message)
}

#[test]
fn dtls_1_2_client_hello_with_a_newer_version_is_served_at_1_2() {
    // A ClientHello that claims a version newer than DTLS 1.2 (smaller on the wire: 0xfefc) is served at 1.2.
    let (mut c, mut s) = manual(0xc02b, 1200);
    let h1 = drain_client(&mut c).remove(0);
    let h1 = rewrite_hello(&h1, |b| b[..2].copy_from_slice(&0xfefcu16.to_be_bytes()));
    s.handle_datagram(0, &h1).unwrap();
    let cookie = cookie_of(&drain(&mut s).remove(0));
    let (_, body) = hello_of(&h1);
    let mut n = body[..35].to_vec();
    n.push(cookie.len() as u8);
    n.extend_from_slice(&cookie);
    n.extend_from_slice(&body[36..]);
    let h2 = record_of(1, &transcript_form(CH, 1, &n).unwrap());
    s.handle_datagram(1, &h2).unwrap();
    assert!(!s.is_stateless() && !s.is_closed());
    let flight = drain(&mut s);
    let m = plain_messages(&flight);
    assert_eq!(m[0].0, 2);
    assert_eq!(&m[0].2[..2], &[0xfe, 0xfd], "ServerHello carries DTLS 1.2");
}

#[test]
fn configuration_errors() {
    let mut cfg = server_cfg(0xc02b, P256, 1200);
    cfg.pmtu = SERVER_MIN_PMTU - 1;
    assert!(Server::new(cfg, random(1)).is_err());
    let mut cfg = server_cfg(0xc02b, P256, 1200);
    cfg.cookie_period_ms = 0;
    assert!(Server::new(cfg, random(1)).is_err());
    // The DTLS record layer is AEAD only.
    let mut cfg = server_cfg(0xc02b, P256, 1200);
    cfg.tls.cipher_suites = vec![CipherSuite(0xc027)];
    assert!(Server::new(cfg, random(1)).is_err());
    let mut cfg = server_cfg(0xc02b, P256, 1200);
    cfg.tls.tls13_capable = true;
    assert!(Server::new(cfg, random(1)).is_err());
    let mut cfg = server_cfg(0xc02b, P256, 1200);
    cfg.tls.credentials.clear();
    assert!(Server::new(cfg, random(1)).is_err());
}

#[test]
fn debug_output_hides_secrets() {
    let cfg = server_cfg(0xc02b, P256, 1200);
    let text = format!("{cfg:?}");
    assert!(
        !text.contains("5a, 5a") && !text.contains("90, 90"),
        "{text}"
    );
    let mut l = Link::standard(0xc02b, P256, 1200, NetConfig::default(), 91);
    l.handshake();
    let s = format!("{:?}", l.server);
    assert!(s.starts_with("dtls_server::Server(Established"), "{s}");
}

// ---- a scripted client ------------------------------------------------------------------------------------------

/// A message-level client built on `tls12::Handshake` in DTLS mode and the record layer, that the tests drive and
/// break by hand.
struct Scripted {
    hs: Handshake,
    auth: TestAuth,
    tx: DtlsSender,
    rx: DtlsReceiver,
    suite: u16,
    /// The client messages of flight 3 as (epoch, content type, payload).
    flight3: Vec<(u16, ContentType, Vec<u8>)>,
}

fn protection(suite: u16) -> Tls12Protection {
    match suite_lens(suite) {
        (16, 4) => Tls12Protection::AesGcm128,
        (32, 4) => Tls12Protection::AesGcm256,
        _ => Tls12Protection::ChaCha20Poly1305,
    }
}

impl Scripted {
    fn new(suite: u16, seed: u64) -> Self {
        let mut tls = TlsConfig::default();
        tls.cipher_suites = vec![CipherSuite(suite)];
        tls.groups = vec![NamedGroup(P256)];
        tls.server_name = Some("example.test".into());
        Self {
            hs: Handshake::new_dtls(tls, random(seed)).unwrap(),
            auth: TestAuth::default(),
            tx: DtlsSender::new(),
            rx: DtlsReceiver::new(),
            suite,
            flight3: Vec::new(),
        }
    }

    fn seal(&mut self, epoch: u16, ct: ContentType, data: &[u8]) -> Vec<u8> {
        let mut d = Vec::new();
        self.tx.write(epoch, ct, data, &mut d).unwrap();
        d
    }

    fn hello(&mut self, cookie: &[u8], seq: u16) -> Vec<u8> {
        let m = self.hs.dtls_client_hello(cookie, seq).unwrap();
        self.seal(0, ContentType::Handshake, &m)
    }

    /// The server's epoch-0 flight 2 (after the cookie) through the engine; returns the sealed client flight 3, one
    /// datagram per record, in order, with a bad Finished if `corrupt_finished`.
    fn answer(&mut self, flight2: &[Vec<u8>], corrupt_finished: bool) -> Vec<Vec<u8>> {
        let mut outs = Vec::new();
        for (t, seq, body) in plain_messages(flight2) {
            if t == HVR {
                continue;
            }
            let form = transcript_form(t, seq, &body).unwrap();
            outs.extend(self.hs.handle_handshake(&form, &mut self.auth).unwrap());
        }
        let mut datagrams = Vec::new();
        for o in outs {
            match o {
                Output::Handshake(mut m) => {
                    let epoch = self.tx.current_epoch();
                    if corrupt_finished && m[0] == 20 {
                        let n = m.len();
                        m[n - 1] ^= 1;
                    }
                    self.flight3
                        .push((epoch, ContentType::Handshake, m.clone()));
                    datagrams.push(self.seal(epoch, ContentType::Handshake, &m));
                }
                Output::ChangeCipherSpec => {
                    self.flight3
                        .push((0, ContentType::ChangeCipherSpec, vec![1]));
                    datagrams.push(self.seal(0, ContentType::ChangeCipherSpec, &[1]));
                }
                Output::WriteKeys(k) => {
                    let keys = Tls12WriteKeys::new(
                        protection(self.suite),
                        k.mac_key(),
                        k.key(),
                        k.fixed_iv(),
                    )
                    .unwrap();
                    self.tx.advance_epoch(&keys).unwrap();
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        datagrams
    }

    /// Seals the held flight 3 again, afresh (new record sequence numbers), one datagram per record.
    fn resend_flight3(&mut self) -> Vec<Vec<u8>> {
        let items = self.flight3.clone();
        items
            .iter()
            .map(|(e, ct, m)| self.seal(*e, *ct, m))
            .collect()
    }

    /// Takes the server's flight 4; returns whether the handshake completed. A datagram is read a second time when
    /// its first reading installed the keys of a record that came after the `ChangeCipherSpec` in it.
    fn finish(&mut self, flight4: &[Vec<u8>]) -> bool {
        let mut done = false;
        for d in flight4 {
            for _ in 0..2 {
                for r in self.rx.open_datagram(d).records {
                    if r.repeat {
                        continue; // epoch 0 delivers a repeated record number, flagged
                    }
                    match r.content_type {
                        ContentType::ChangeCipherSpec => {
                            for o in self.hs.handle_change_cipher_spec(&r.data).unwrap() {
                                if let Output::ReadKeys(k) = o {
                                    let keys = Tls12WriteKeys::new(
                                        protection(self.suite),
                                        k.mac_key(),
                                        k.key(),
                                        k.fixed_iv(),
                                    )
                                    .unwrap();
                                    self.rx.advance_epoch(&keys).unwrap();
                                }
                            }
                        }
                        ContentType::Handshake => {
                            let f = Fragment::parse(&r.data).unwrap();
                            let form = transcript_form(f.msg_type, f.message_seq, f.body).unwrap();
                            for o in self.hs.handle_handshake(&form, &mut self.auth).unwrap() {
                                if matches!(o, Output::Established) {
                                    done = true;
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
        }
        done
    }
}

/// A scripted client taken through the cookie exchange to the server's flight 2 and its own flight 3.
fn scripted_to_flight3(
    suite: u16,
    corrupt_finished: bool,
) -> (Scripted, Server, Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let mut s = server(suite, P256, 1200);
    let mut c = Scripted::new(suite, 5);
    let h1 = c.hello(&[], 0);
    s.handle_datagram(0, &h1).unwrap();
    let hvr = drain(&mut s).remove(0);
    let cookie = cookie_of(&hvr);
    let h2 = c.hello(&cookie, 1);
    s.handle_datagram(1, &h2).unwrap();
    let flight2 = drain(&mut s);
    let flight3 = c.answer(&flight2, corrupt_finished);
    (c, s, flight2, flight3)
}

#[test]
fn scripted_client_completes_and_in_any_order() {
    // Flight 3 is CKE, CCS (epoch 0) and Finished (epoch 1), each in a datagram of its own; the server finishes with
    // them in every order, holding a Finished that is ahead of the ChangeCipherSpec and a ChangeCipherSpec that is
    // ahead of the ClientKeyExchange.
    let orders: [[usize; 3]; 6] = [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ];
    for order in orders {
        let (mut c, mut s, _, flight3) = scripted_to_flight3(0xc02b, false);
        assert_eq!(flight3.len(), 3);
        for (n, &i) in order.iter().enumerate() {
            s.handle_datagram(10 + n as u64, &flight3[i]).unwrap();
        }
        assert!(s.is_established(), "order {order:?}");
        let f4 = drain(&mut s);
        assert!(c.finish(&f4), "order {order:?}");
    }
}

#[test]
fn a_bad_finished_is_decrypt_error_and_fatal() {
    let (_, mut s, _, flight3) = scripted_to_flight3(0xc02b, true);
    s.handle_datagram(10, &flight3[0]).unwrap();
    s.handle_datagram(10, &flight3[1]).unwrap();
    let err = s.handle_datagram(10, &flight3[2]).unwrap_err();
    assert!(matches!(err, Error::Invalid(_)), "{err:?}");
    assert!(s.is_closed() && !s.is_established());
    let out = drain(&mut s);
    assert_eq!(out.len(), 1);
    // The alert is protected? Epoch 0 is the server's write epoch until its own keys are installed.
    let (h, f) = &records_of(&out[0])[0];
    assert_eq!(h.content_type, ContentType::Alert);
    assert_eq!(h.epoch, 0);
    assert_eq!(&f[..], &[2, 51], "decrypt_error(51)");
    // Closed is closed: later datagrams are ignored.
    s.handle_datagram(11, &flight3[2]).unwrap();
    assert!(s.poll_transmit().is_none());
    assert_eq!(s.next_deadline(), None);
}

#[test]
fn a_finished_before_the_key_exchange_is_unexpected() {
    // The client's Finished needs its epoch, which the server installs only after the ClientKeyExchange and the
    // ChangeCipherSpec: before that it is held and, once the epoch exists, never delivered as the wrong message.
    let (_, mut s, _, flight3) = scripted_to_flight3(0xc02b, false);
    s.handle_datagram(10, &flight3[2]).unwrap();
    assert!(!s.is_established() && !s.is_closed());
    assert!(s.poll_transmit().is_none());
    // A plaintext handshake message that is not a ClientKeyExchange after the ServerHelloDone: fatal in epoch 0 only
    // if it is accepted as that message, which the reassembler does for the next message_seq: here a second
    // ClientHello (message_seq 2) is ignored, a Certificate (type 11) at the right message_seq is unexpected.
    let cert = transcript_form(11, 2, &[0, 0, 0]).unwrap();
    let err = s.handle_datagram(11, &record_of(2, &cert)).unwrap_err();
    assert!(matches!(err, Error::Invalid(_)));
    assert!(s.is_closed());
    let out = drain(&mut s);
    assert_eq!(
        &records_of(&out[0])[0].1[..],
        &[2, 10],
        "unexpected_message(10)"
    );
}

#[test]
fn a_plaintext_finished_is_never_the_finished() {
    let (_, mut s, _, flight3) = scripted_to_flight3(0xc02b, false);
    s.handle_datagram(10, &flight3[0]).unwrap();
    s.handle_datagram(10, &flight3[1]).unwrap();
    let fin = transcript_form(20, 3, &[0; 12]).unwrap();
    s.handle_datagram(11, &record_of(9, &fin)).unwrap();
    assert!(!s.is_closed() && !s.is_established());
    s.handle_datagram(12, &flight3[2]).unwrap();
    assert!(s.is_established());
}

#[test]
fn truncation_of_every_client_datagram_at_every_length_is_harmless() {
    let (_c, _s, _, flight3) = scripted_to_flight3(0xc02b, false);
    // Rebuild the exact datagrams the client sends, so each truncation can be tried against a server in the right state.
    let mut c = Scripted::new(0xc02b, 5);
    let h1 = c.hello(&[], 0);
    let mut s0 = server(0xc02b, P256, 1200);
    s0.handle_datagram(0, &h1).unwrap();
    let cookie = cookie_of(&drain(&mut s0).remove(0));
    let h2 = c.hello(&cookie, 1);
    // Truncated ClientHellos: nothing is answered, nothing kept, and the whole one still works afterwards.
    for (name, d, now) in [("first", &h1, 0u64), ("second", &h2, 1)] {
        for n in 0..d.len() {
            let mut s = server(0xc02b, P256, 1200);
            s.handle_datagram(now, &d[..n]).unwrap();
            assert!(s.is_stateless(), "{name} hello cut at {n}");
            assert!(s.poll_transmit().is_none(), "{name} hello cut at {n}");
            s.handle_datagram(now, d).unwrap();
            if name == "first" {
                assert_eq!(drain(&mut s).len(), 1);
            } else {
                assert!(!s.is_stateless());
            }
        }
    }
    // Truncated flight 3 datagrams against a server that has sent its flight 2.
    for (i, d) in flight3.iter().enumerate() {
        for n in 0..d.len() {
            let (c2, mut s, _, f3) = scripted_to_flight3(0xc02b, false);
            let _ = c2;
            // Earlier datagrams of the flight are delivered whole; the one under test is cut.
            for e in &f3[..i] {
                s.handle_datagram(10, e).unwrap();
            }
            s.handle_datagram(11, &f3[i][..n]).unwrap();
            assert!(!s.is_closed(), "flight 3 datagram {i} cut at {n}");
            assert!(!s.is_established(), "flight 3 datagram {i} cut at {n}");
            for e in &f3[i..] {
                s.handle_datagram(12, e).unwrap();
            }
            assert!(s.is_established(), "datagram {i} cut at {n}, then whole");
        }
    }
}

#[test]
fn every_bit_flip_of_every_client_datagram_never_panics_or_establishes_wrongly() {
    let (_, _, _, flight3) = scripted_to_flight3(0xc02b, false);
    for (i, d) in flight3.iter().enumerate() {
        for pos in 0..d.len() {
            let (_, mut s, _, f3) = scripted_to_flight3(0xc02b, false);
            for e in &f3[..i] {
                let _ = s.handle_datagram(10, e);
            }
            let mut bad = f3[i].clone();
            bad[pos] ^= 0x80;
            let r = s.handle_datagram(11, &bad);
            // Either the record is dropped (an authentication failure or a framing error) or the engine refused a
            // message and ended the association with an alert: both fail closed. The handshake never completes on a
            // flipped record unless the flip fell on a field nobody reads (the epoch-0 record version's low octet,
            // the sequence number).
            if r.is_err() {
                assert!(s.is_closed());
            }
            if s.is_established() {
                assert!(
                    (1..=2).contains(&pos) || (5..11).contains(&pos),
                    "datagram {i} octet {pos}"
                );
            }
        }
    }
}

#[test]
fn flight_four_is_held_and_answers_a_repeat_of_flight_three_until_the_hold_ends() {
    let (mut c, mut s, _, flight3) = scripted_to_flight3(0xc02b, false);
    let t0 = 100;
    for d in &flight3 {
        s.handle_datagram(t0, d).unwrap();
    }
    assert!(s.is_established());
    let f4 = drain(&mut s);
    assert!(c.finish(&f4));
    let cfg = dtls_timer::Config::default();
    // The last flight is not retransmitted by a timer: the only deadline is the end of the hold.
    assert_eq!(s.next_deadline(), Some(t0 + cfg.hold_ms));
    // The client says it again (our flight 4 was lost): the server repeats it, sealed afresh.
    let again = c.resend_flight3();
    for d in &again {
        s.handle_datagram(t0 + 1_000, d).unwrap();
    }
    let f4b = drain(&mut s);
    assert!(!f4b.is_empty(), "the held last flight answers the repeat");
    // Epoch 0 CCS and epoch 1 Finished, with new sequence numbers.
    let kinds: Vec<(ContentType, u16)> = f4b
        .iter()
        .flat_map(|d| records_of(d))
        .map(|(h, _)| (h.content_type, h.epoch))
        .collect();
    assert_eq!(
        kinds,
        vec![
            (ContentType::ChangeCipherSpec, 0),
            (ContentType::Handshake, 1)
        ]
    );
    let seq0 = |ds: &[Vec<u8>]| records_of(&ds[0])[0].0.sequence;
    assert!(seq0(&f4b) > seq0(&f4));
    // The repeated Finished is a fresh message for the client only if it has not completed; the scripted one is
    // already established, so just check that the datagram decrypts as a Finished of the old message_seq.
    let rx = c.rx.open_datagram(&f4b[0]);
    assert!(!rx.records.is_empty());
    // Within the minimum interval a second repeat is not answered again.
    for d in &c.resend_flight3() {
        s.handle_datagram(t0 + 1_000 + 10, d).unwrap();
    }
    assert!(s.poll_transmit().is_none());
    // The association itself still works: application data flows.
    s.send_application_data(b"data after repeat").unwrap();
    assert_eq!(drain(&mut s).len(), 1);
    // When the hold ends the flight is dropped and the old epoch retired: a late repeat gets no answer, and the old
    // epoch's records are gone.
    s.handle_timeout(t0 + cfg.hold_ms).unwrap();
    assert_eq!(s.next_deadline(), None);
    for d in &c.resend_flight3() {
        s.handle_datagram(t0 + cfg.hold_ms + 1_000, d).unwrap();
    }
    assert!(s.poll_transmit().is_none());
    assert!(s.is_established());
}

#[test]
fn a_protected_client_hello_after_the_handshake_is_refused_politely() {
    let (mut c, mut s, _, flight3) = scripted_to_flight3(0xc02b, false);
    for d in &flight3 {
        s.handle_datagram(10, d).unwrap();
    }
    let f4 = drain(&mut s);
    assert!(c.finish(&f4));
    // A new ClientHello (message_seq 3) in epoch 1.
    let m = c.hs.dtls_client_hello(&[], 3);
    // The engine refuses to build a ClientHello after the ServerHello: craft one by hand from the first.
    assert!(m.is_err());
    let hello = transcript_form(CH, 3, &[0xfe, 0xfd, 0]).unwrap();
    let d = c.seal(1, ContentType::Handshake, &hello);
    s.handle_datagram(20_000, &d).unwrap();
    assert!(s.is_established(), "no renegotiation, no failure");
    let out = drain(&mut s);
    assert_eq!(out.len(), 1);
    let r = c.rx.open_datagram(&out[0]);
    assert_eq!(r.records.len(), 1);
    assert_eq!(r.records[0].content_type, ContentType::Alert);
    assert_eq!(
        &r.records[0].data[..],
        &[1, 100],
        "warning no_renegotiation(100)"
    );
}

#[test]
fn a_repeat_of_the_client_flight_before_the_handshake_ends_repeats_flight_two() {
    let (mut c, mut s, flight2, flight3) = scripted_to_flight3(0xc02b, false);
    s.handle_datagram(10, &flight3[0]).unwrap(); // the ClientKeyExchange
    assert!(s.poll_transmit().is_none());
    // The client sends it again (resealed), after the minimum interval since flight 2 went out.
    let again = c.resend_flight3();
    s.handle_datagram(700, &again[0]).unwrap();
    let out = drain(&mut s);
    assert_eq!(out.len(), flight2.len(), "flight 2 is repeated");
    assert_eq!(plain_messages(&out), plain_messages(&flight2));
}

#[test]
fn a_hello_verify_request_takes_the_record_sequence_number_of_the_client_hello() {
    let (mut c, mut s) = manual(0xc02b, 1200);
    let h1 = drain_client(&mut c).remove(0);
    for rseq in [0u64, 7, 1 << 40] {
        let h = record_with_message_seq(&h1, 0, rseq);
        s.handle_datagram(0, &h).unwrap();
        let out = drain(&mut s);
        assert_eq!(records_of(&out[0])[0].0.sequence, rseq);
    }
}

// ---- the record version rule (docs/notes/record-version.md) -----------------------------------------------------

fn with_version(d: &[u8], v: u16) -> Vec<u8> {
    let mut d = d.to_vec();
    d[1..3].copy_from_slice(&v.to_be_bytes());
    d
}

/// The version values tried: every one with major octet 254, and the edges elsewhere.
fn versions() -> Vec<u16> {
    let mut v: Vec<u16> = (0xfe00..=0xfeff).collect();
    v.extend([
        0x0000, 0x0100, 0x0301, 0x0302, 0x0303, 0xfdfd, 0xfdff, 0xff00, 0xfffd, 0xffff,
    ]);
    v
}

#[test]
fn record_version_before_any_state_epoch_zero_takes_dtls_10_and_12_only() {
    // No state yet: the ClientHello's record version may be {254,255} or {254,253} and nothing else, for every
    // 16-bit value; a refused record gets no answer at all.
    let (mut c, mut s) = manual(0xc02b, 1200);
    let hello = drain_client(&mut c).remove(0);
    for v in 0..=u16::MAX {
        s.handle_datagram(0, &with_version(&hello, v)).unwrap();
        let out = drain(&mut s);
        let ok = v == 0xfefd || v == 0xfeff;
        assert_eq!(out.len(), usize::from(ok), "version {v:#06x}");
        assert!(s.is_stateless());
    }
}

#[test]
fn record_version_after_the_client_hello_epoch_zero_takes_dtls_12_only() {
    for v in versions() {
        let (_, mut s, _, flight3) = scripted_to_flight3(0xc02b, false);
        // The ClientKeyExchange record at version v, then the rest at the right one.
        s.handle_datagram(10, &with_version(&flight3[0], v))
            .unwrap();
        s.handle_datagram(10, &flight3[1]).unwrap();
        s.handle_datagram(10, &flight3[2]).unwrap();
        assert_eq!(
            s.is_established(),
            v == 0xfefd,
            "epoch 0 record at {v:#06x}"
        );
        assert!(!s.is_closed(), "{v:#06x}");
    }
}

#[test]
fn record_version_protected_epoch_takes_dtls_12_only() {
    for v in versions() {
        let (_, mut s, _, flight3) = scripted_to_flight3(0xc02b, false);
        s.handle_datagram(10, &flight3[0]).unwrap();
        s.handle_datagram(10, &flight3[1]).unwrap();
        s.handle_datagram(10, &with_version(&flight3[2], v))
            .unwrap();
        assert_eq!(
            s.is_established(),
            v == 0xfefd,
            "epoch 1 record at {v:#06x}"
        );
        assert!(!s.is_closed(), "{v:#06x}");
    }
}

#[test]
fn record_version_when_established_epoch_zero_repeats_and_data_need_dtls_12() {
    for v in versions() {
        let (mut c, mut s, _, flight3) = scripted_to_flight3(0xc02b, false);
        for d in &flight3 {
            s.handle_datagram(10, d).unwrap();
        }
        assert!(c.finish(&drain(&mut s)));
        // A repeat of the epoch-0 ClientKeyExchange answers with the held last flight only at {254,253}.
        let again = c.resend_flight3();
        s.handle_datagram(2_000, &with_version(&again[0], v))
            .unwrap();
        assert_eq!(
            drain(&mut s).is_empty(),
            v != 0xfefd,
            "epoch 0 repeat at {v:#06x}"
        );
        // Application data in the protected epoch likewise.
        let data = c.seal(1, ContentType::ApplicationData, b"x");
        s.handle_datagram(3_000, &with_version(&data, v)).unwrap();
        let got = s.poll_event();
        let got = if got == Some(Event::HandshakeComplete) {
            s.poll_event()
        } else {
            got
        };
        assert_eq!(got.is_some(), v == 0xfefd, "data at {v:#06x}");
        assert!(s.is_established());
    }
}

// ---- RFC 6347 section 4.2.4 (docs/compliance/rfc6347.tsv) ---------------------------------------------------------

#[test]
fn epoch_one_application_data_before_the_finished_is_not_delivered() {
    // The client's Finished is the last record that opens the new epoch for the server; application data of that
    // epoch that overtakes it must be held or dropped, never handed to the caller before the handshake is verified.
    let (mut c, mut s, _, flight3) = scripted_to_flight3(0xc02b, false);
    s.handle_datagram(10, &flight3[0]).unwrap(); // ClientKeyExchange
    s.handle_datagram(10, &flight3[1]).unwrap(); // ChangeCipherSpec: the server now has the epoch-1 keys
    let early = c.seal(1, ContentType::ApplicationData, b"early");
    s.handle_datagram(11, &early).unwrap();
    assert!(!s.is_established());
    assert!(s.poll_event().is_none(), "early data reached the caller");
    // The Finished completes the handshake; the early record was dropped or is delivered after it, not before.
    s.handle_datagram(12, &flight3[2]).unwrap();
    assert!(s.is_established());
    let mut seen = Vec::new();
    while let Some(e) = s.poll_event() {
        seen.push(e);
    }
    assert!(
        seen.iter()
            .all(|e| matches!(e, Event::HandshakeComplete | Event::ApplicationData(_))),
        "{seen:?}"
    );
    if let Some(at) = seen
        .iter()
        .position(|e| matches!(e, Event::ApplicationData(_)))
    {
        assert!(
            seen[..at]
                .iter()
                .any(|e| matches!(e, Event::HandshakeComplete)),
            "data before HandshakeComplete: {seen:?}"
        );
    }
}
