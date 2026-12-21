//! The TLS 1.3 server against a hostile client, through the public API: what a peer can make it queue, how much work
//! a peer can make it do per octet, and what it says after it has stopped.
//!
//! The timing tests compare the same work at two sizes (eight times apart): linear work grows about eightfold,
//! quadratic work about sixty-fourfold.

#![allow(clippy::assert_is_empty)]

use std::time::{Duration, Instant};

use tlskit::auth::{Authenticator, ServerAuth, SignatureScheme, Verdict};
use tlskit::record::{ContentType, Tls13Receiver, Tls13Sender, Tls13Suite};
use tlskit::tls::{Random, RandomError};
use tlskit::tls13::{
    Client, ClientInputs, Config, Event, Server, ServerConfig, ServerHandshake, ServerInputs,
    Signer,
};
use tlskit::{Alert, Error, Result};

/// The server never verifies its own signature, so any octets will do.
struct DummySigner;

impl Signer for DummySigner {
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_SECP256R1_SHA256
    }

    fn sign(&mut self, _content: &[u8]) -> Result<Vec<u8>> {
        Ok(vec![0x30; 70])
    }
}

struct AcceptAll;

impl Authenticator for AcceptAll {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
        Verdict::Accept
    }
}

fn server_config() -> ServerConfig {
    ServerConfig {
        certificate_chain: vec![vec![0x30; 100]],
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

fn server() -> Server<DummySigner> {
    Server::new(server_config(), server_inputs(), DummySigner).expect("server")
}

fn client() -> Client<AcceptAll> {
    let cfg = Config {
        server_name: Some("example.test".into()),
        ..Config::default()
    };
    let inputs = ClientInputs {
        random: [0x31; 32],
        legacy_session_id: Vec::new(),
        x25519_secret: Some([0x32; 32]),
        p256_secret: Some([0x33; 32]),
        p384_secret: Some([0x34; 48]),
    };
    Client::new(cfg, inputs, AcceptAll).expect("client")
}

fn client_hello_record() -> Vec<u8> {
    client().take_output()
}

/// The records of `wire`, header included.
fn records(mut wire: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    while !wire.is_empty() {
        let n = 5 + usize::from(u16::from_be_bytes([wire[3], wire[4]]));
        out.push(wire[..n].to_vec());
        wire = &wire[n..];
    }
    out
}

fn plain_record(content_type: u8, payload: &[u8]) -> Vec<u8> {
    let mut r = vec![content_type, 3, 3];
    r.extend_from_slice(&u16::try_from(payload.len()).unwrap().to_be_bytes());
    r.extend_from_slice(payload);
    r
}

struct Established {
    server: Server<DummySigner>,
    suite: Tls13Suite,
    /// Protects what the "client" sends.
    send: Tls13Sender,
    /// Reads what the server sends.
    recv: Tls13Receiver,
}

fn established() -> Established {
    let mut s = server();
    let mut c = client();
    s.handle_input(&c.take_output()).unwrap();
    c.handle_input(&s.take_output()).unwrap();
    s.handle_input(&c.take_output()).unwrap();
    assert_eq!(s.poll_event(), Some(Event::HandshakeComplete));
    assert!(s.take_output().is_empty());
    let suite =
        Tls13Suite::from_code(s.handshake().cipher_suite().expect("suite").0).expect("suite");
    let secrets = s.handshake().secrets();
    let mut send = Tls13Sender::new();
    send.install(suite, secrets.client_application_traffic_secret().unwrap())
        .unwrap();
    let mut recv = Tls13Receiver::new();
    recv.install(suite, secrets.server_application_traffic_secret().unwrap())
        .unwrap();
    Established {
        server: s,
        suite,
        send,
        recv,
    }
}

impl Established {
    /// One `KeyUpdate` with `update_requested`, under the current key; the sender then ratchets.
    fn key_update_request(&mut self) -> Vec<u8> {
        let mut wire = Vec::new();
        self.send
            .write(ContentType::Handshake, &[24, 0, 0, 1, 1], &mut wire)
            .unwrap();
        self.send.key_update().unwrap();
        wire
    }
}

// ------------------------------------------------------------------ queued output and closure

#[test]
fn key_update_requests_while_the_server_is_silent_are_answered_once() {
    // RFC 9846 section 4.7.3: several requests received while silent get a single update. Otherwise a caller that
    // does not (or cannot) write holds one queued record for every request the peer sends.
    let mut e = established();
    assert_eq!(e.suite.hash_len(), 32);
    for _ in 0..50 {
        let wire = e.key_update_request();
        e.server.handle_input(&wire).unwrap();
    }
    e.server.send_application_data(b"250 ok\r\n").unwrap();
    let out = records(&e.server.take_output());
    assert_eq!(out.len(), 2, "one KeyUpdate, then the data");
    let answer = e.recv.read(&out[0]).unwrap().0.unwrap();
    assert_eq!(answer.data, [24, 0, 0, 1, 0]);
    e.recv.key_update().unwrap();
    let data = e.recv.read(&out[1]).unwrap().0.unwrap();
    assert_eq!(data.data, b"250 ok\r\n");
    // And a later request is answered again.
    let wire = e.key_update_request();
    e.server.handle_input(&wire).unwrap();
    let out = records(&e.server.take_output());
    assert_eq!(out.len(), 1);
    assert_eq!(
        e.recv.read(&out[0]).unwrap().0.unwrap().data,
        [24, 0, 0, 1, 0]
    );
}

#[test]
fn nothing_is_written_after_close_notify() {
    // RFC 9846 section 6.1: after close_notify the sender sends no more messages.
    let mut e = established();
    e.server.close();
    assert_eq!(records(&e.server.take_output()).len(), 1);
    let wire = e.key_update_request();
    e.server.handle_input(&wire).unwrap();
    assert!(e.server.take_output().is_empty(), "a KeyUpdate answer");
    // Not an error alert either.
    let mut bad = Vec::new();
    e.send
        .write(ContentType::Handshake, &[4, 0, 0, 0], &mut bad)
        .unwrap();
    assert!(e.server.handle_input(&bad).is_err());
    assert!(e.server.take_output().is_empty(), "an alert");
}

#[test]
fn close_before_the_client_finished_is_the_last_thing_written() {
    let mut s = server();
    let mut c = client();
    s.handle_input(&c.take_output()).unwrap();
    c.handle_input(&s.take_output()).unwrap();
    s.close();
    assert_eq!(records(&s.take_output()).len(), 1);
    let _ = s.handle_input(&c.take_output());
    assert!(s.take_output().is_empty());
}

// ------------------------------------------------------------------ handshake data across a key change

#[test]
fn a_finished_followed_by_octets_in_its_record_completes_nothing() {
    // RFC 9846 section 5.1: the message before a key change ends its record.
    let mut s = server();
    let mut c = client();
    s.handle_input(&c.take_output()).unwrap();
    c.handle_input(&s.take_output()).unwrap();
    let flight = c.take_output();
    let suite = Tls13Suite::from_code(s.handshake().cipher_suite().unwrap().0).unwrap();
    let secret = s
        .handshake()
        .secrets()
        .client_handshake_traffic_secret()
        .unwrap()
        .to_vec();
    let mut rx = Tls13Receiver::new();
    rx.install(suite, &secret).unwrap();
    let mut finished = rx.read(&flight).unwrap().0.unwrap().data;
    finished.push(24);
    let mut tx = Tls13Sender::new();
    tx.install(suite, &secret).unwrap();
    let mut wire = Vec::new();
    tx.write(ContentType::Handshake, &finished, &mut wire)
        .unwrap();
    assert_eq!(
        s.handle_input(&wire),
        Err(Error::Alert(Alert::UnexpectedMessage))
    );
    assert_eq!(s.poll_event(), None, "no HandshakeComplete");
    assert_eq!(records(&s.take_output()).len(), 1, "the alert alone");
}

#[test]
fn a_client_hello_followed_by_octets_in_its_record_stops_the_flight() {
    let ch = client_hello_record();
    let mut body = ch[5..].to_vec();
    body.push(20);
    let mut s = server();
    assert_eq!(
        s.handle_input(&plain_record(22, &body)),
        Err(Error::Alert(Alert::UnexpectedMessage))
    );
    // The ServerHello that fixes the alert's key, and the alert: no certificate flight.
    assert_eq!(records(&s.take_output()).len(), 2);
}

// ------------------------------------------------------------------ work per octet

fn time(f: impl FnOnce()) -> Duration {
    let t = Instant::now();
    f();
    t.elapsed()
}

/// The quickest of three runs, so that a busy machine does not look like a quadratic one.
fn assert_about_linear(small: usize, run: impl Fn(usize) -> Duration) {
    let best = |n| (0..3).map(|_| run(n)).min().unwrap();
    let (a, b) = (best(small), best(small * 8));
    assert!(
        b < a * 20 + Duration::from_millis(20),
        "eight times the input cost {b:?} against {a:?}"
    );
}

#[test]
fn many_small_records_in_one_input_cost_linear_time() {
    let ch = client_hello_record();
    let run = |n: usize| {
        let mut s = server();
        s.handle_input(&ch).unwrap();
        // RFC 9846 section 5: the dummy change_cipher_spec is dropped, any number of times before the Finished.
        let flood = plain_record(20, &[1]).repeat(n);
        time(|| s.handle_input(&flood).unwrap())
    };
    assert_about_linear(10_000, run);
}

/// A `ClientHello` of the crate's client with `add` appended to its extensions, as one handshake message.
fn hello_with(add: &[u8]) -> Vec<u8> {
    let msg = client_hello_record()[5..].to_vec();
    // header, version, random, session id, cipher suites, compression, extensions
    let mut at = 4 + 2 + 32;
    at += 1 + usize::from(msg[at]);
    at += 2 + usize::from(u16::from_be_bytes([msg[at], msg[at + 1]]));
    at += 1 + usize::from(msg[at]);
    let mut exts = msg[at + 2..].to_vec();
    exts.extend_from_slice(add);
    let mut body = msg[4..at].to_vec();
    body.extend_from_slice(&u16::try_from(exts.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&exts);
    let mut out = vec![1, 0];
    out.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
    out.extend_from_slice(&body);
    out
}

#[test]
fn a_client_hello_with_thousands_of_extensions_costs_linear_time() {
    let run = |n: usize| {
        let add: Vec<u8> = (0..u16::try_from(n).unwrap())
            .flat_map(|i| {
                let t = (0x4000 + i).to_be_bytes();
                [t[0], t[1], 0, 0]
            })
            .collect();
        let msg = hello_with(&add);
        let mut s = ServerHandshake::new(server_config(), server_inputs(), DummySigner).unwrap();
        time(|| s.handle_message(&msg).unwrap())
    };
    assert_about_linear(2_000, run);
}

/// The client's `ClientHello` without its `supported_groups` and `key_share`, and with `add` appended.
fn hello_with_instead(add: &[u8]) -> Vec<u8> {
    let msg = hello_with(&[]);
    let mut at = 4 + 2 + 32;
    at += 1 + usize::from(msg[at]);
    at += 2 + usize::from(u16::from_be_bytes([msg[at], msg[at + 1]]));
    at += 1 + usize::from(msg[at]);
    let mut old = &msg[at + 2..];
    let mut exts = Vec::new();
    while !old.is_empty() {
        let n = 4 + usize::from(u16::from_be_bytes([old[2], old[3]]));
        if !matches!(u16::from_be_bytes([old[0], old[1]]), 10 | 51) {
            exts.extend_from_slice(&old[..n]);
        }
        old = &old[n..];
    }
    exts.extend_from_slice(add);
    let mut body = msg[4..at].to_vec();
    body.extend_from_slice(&u16::try_from(exts.len()).unwrap().to_be_bytes());
    body.extend_from_slice(&exts);
    let mut out = vec![1, 0];
    out.extend_from_slice(&u16::try_from(body.len()).unwrap().to_be_bytes());
    out.extend_from_slice(&body);
    out
}

fn extension(typ: u16, data: &[u8]) -> Vec<u8> {
    let mut e = typ.to_be_bytes().to_vec();
    e.extend_from_slice(&u16::try_from(data.len()).unwrap().to_be_bytes());
    e.extend_from_slice(data);
    e
}

fn list(entries: &[u8]) -> Vec<u8> {
    let mut l = u16::try_from(entries.len()).unwrap().to_be_bytes().to_vec();
    l.extend_from_slice(entries);
    l
}

/// `supported_groups` of `n` groups ending in X25519.
fn many_groups(n: u16) -> Vec<u8> {
    let groups: Vec<u8> = (0..n - 1)
        .map(|i| 0x4000 + i)
        .chain([0x001d])
        .flat_map(u16::to_be_bytes)
        .collect();
    extension(10, &list(&groups))
}

#[test]
fn a_client_hello_with_thousands_of_key_shares_costs_linear_time() {
    // 8 `n` groups listed, a share for each of the last 3 `n`.
    let run = |n: usize| {
        let n = u16::try_from(n).unwrap();
        let shares: Vec<u8> = (8 * n - 1 - 3 * n..8 * n - 1)
            .flat_map(|i| {
                let g = (0x4000 + i).to_be_bytes();
                [g[0], g[1], 0, 1, 0]
            })
            .collect();
        let mut add = many_groups(8 * n);
        add.extend(extension(51, &list(&shares)));
        let msg = hello_with_instead(&add);
        let mut s = ServerHandshake::new(server_config(), server_inputs(), DummySigner).unwrap();
        // No share the server can use: it asks for X25519.
        time(|| s.handle_message(&msg).unwrap())
    };
    assert_about_linear(250, run);
}

#[test]
fn a_second_client_hello_with_thousands_of_extensions_costs_linear_time() {
    let run = |n: usize| {
        let many: Vec<u8> = (0..u16::try_from(n).unwrap())
            .flat_map(|i| extension(0x4000 + i, &[]))
            .collect();
        let mut add = many_groups(1);
        add.extend(many);
        let mut first = add.clone();
        first.extend(extension(51, &list(&[])));
        // The client's X25519 share, in the second hello.
        let public = tlskit::x25519::SecretKey::from_random_octets([0x32; 32]).public_key();
        let mut entry = vec![0, 0x1d, 0, 32];
        entry.extend_from_slice(&public);
        let mut second = add;
        second.extend(extension(51, &list(&entry)));
        let (first, second) = (hello_with_instead(&first), hello_with_instead(&second));
        let mut s = ServerHandshake::new(server_config(), server_inputs(), DummySigner).unwrap();
        s.handle_message(&first).unwrap();
        assert!(s.retry_sent());
        time(|| s.handle_message(&second).unwrap())
    };
    assert_about_linear(2_000, run);
}

// ------------------------------------------------------------------ the front end that chooses the version

struct Counter(u8);

impl Random for Counter {
    fn fill(&mut self, out: &mut [u8]) -> core::result::Result<(), RandomError> {
        for b in out {
            self.0 = self.0.wrapping_add(1);
            *b = self.0;
        }
        Ok(())
    }
}

fn front_end() -> tlskit::tls::Server<DummySigner> {
    let t13 = tlskit::tls::ServerTls13::new(server_config(), DummySigner);
    tlskit::tls::Server::new(Some(t13), None, Box::new(Counter(0))).expect("front end")
}

#[test]
fn the_front_end_refuses_empty_handshake_records() {
    // RFC 9846 section 5.1 forbids zero-length handshake fragments; accepting them before the version is chosen
    // lets a client grow the buffer for ever without ever completing a message.
    let mut s = front_end();
    assert_eq!(
        s.handle_input(&plain_record(22, &[])),
        Err(Error::Alert(Alert::UnexpectedMessage))
    );
}

#[test]
fn the_front_end_refuses_an_oversize_first_record_from_its_header() {
    let mut s = front_end();
    assert_eq!(
        s.handle_input(&[22, 3, 1, 0x40, 0x01]),
        Err(Error::Alert(Alert::RecordOverflow))
    );
}

#[test]
fn the_front_end_reads_a_hello_in_tiny_records_in_linear_time() {
    let run = |n: usize| {
        let mut s = front_end();
        // A ClientHello that announces 128 KiB less a little, then one octet per record and per call.
        s.handle_input(&plain_record(22, &[1, 1, 0xff, 0])).unwrap();
        let one = plain_record(22, &[0]);
        time(|| {
            for _ in 0..n {
                s.handle_input(&one).unwrap();
            }
        })
    };
    assert_about_linear(2_000, run);
}

#[test]
fn a_hello_split_over_many_calls_still_completes_through_the_front_end() {
    let mut s = front_end();
    let mut c = client();
    let ch = c.take_output();
    let split: Vec<u8> = ch[5..]
        .chunks(7)
        .flat_map(|p| plain_record(22, p))
        .collect();
    for octet in split {
        s.handle_input(&[octet]).unwrap();
    }
    c.handle_input(&s.take_output()).unwrap();
    s.handle_input(&c.take_output()).unwrap();
    assert!(s.is_established());
}
