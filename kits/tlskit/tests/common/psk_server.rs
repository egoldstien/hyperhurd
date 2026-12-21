//! The PSK side of the scripted TLS 1.3 server: ticket issuing, binder checking and the resumed key schedule, written
//! from RFC 9846 sections 4.3.11.2, 4.7.1 and 7.1 over `tls13_peer::Alg` only (no code of `src/resume.rs` or the
//! engine). Included by `#[path]` from the test files that need it.
#![allow(dead_code)]
#![allow(clippy::doc_markdown)]
#![allow(missing_docs)]
#![allow(clippy::type_complexity)]

use crate::common::tls13_peer::{
    Alg, ParsedClientHello, Server, ShParams, fake_chain, frame, parse_client_hello, u16be, vec8,
    vec16,
};
use tlskit::auth::{Authenticator, ServerAuth, Verdict};
use tlskit::record::{ContentType, Tls13Receiver, Tls13Sender, Tls13Suite};
use tlskit::tls13::{Action, Client, ClientInputs, Config, Event, Handshake, Level, ResumeConfig};

/// `HKDF-Extract(0, PSK)`.
pub fn early_secret(a: Alg, psk: &[u8]) -> Vec<u8> {
    a.extract(&[], psk)
}

/// The binder a client must send: HMAC(finished_key(binder_key), Hash(prefix || truncated ClientHello)).
pub fn binder_ref(a: Alg, psk: &[u8], prefix: &[u8], truncated: &[u8]) -> Vec<u8> {
    let early = early_secret(a, psk);
    let bk = a.derive(&early, "res binder", &a.digest(b""));
    let fk = a.label(&bk, "finished", b"", a.len());
    let mut t = prefix.to_vec();
    t.extend_from_slice(truncated);
    a.hmac(&fk, &a.digest(&t))
}

/// Splits a ClientHello message whose last extension is `pre_shared_key` into the truncated message, the identities
/// `(identity, obfuscated_age)` and the binders.
pub fn split_offer(
    ch_msg: &[u8],
    ch: &ParsedClientHello,
) -> (Vec<u8>, Vec<(Vec<u8>, u32)>, Vec<Vec<u8>>) {
    let (last_type, d) = ch.extensions.last().expect("extensions");
    assert_eq!(*last_type, 41, "pre_shared_key must be the last extension");
    let id_len = usize::from(u16::from_be_bytes([d[0], d[1]]));
    let mut ids = Vec::new();
    let mut p = 2;
    while p < 2 + id_len {
        let l = usize::from(u16::from_be_bytes([d[p], d[p + 1]]));
        let id = d[p + 2..p + 2 + l].to_vec();
        let age = u32::from_be_bytes(d[p + 2 + l..p + 6 + l].try_into().unwrap());
        ids.push((id, age));
        p += 6 + l;
    }
    let bl = usize::from(u16::from_be_bytes([d[p], d[p + 1]]));
    assert_eq!(p + 2 + bl, d.len());
    let mut binders = Vec::new();
    let mut q = p + 2;
    while q < d.len() {
        let l = usize::from(d[q]);
        binders.push(d[q + 1..q + 1 + l].to_vec());
        q += 1 + l;
    }
    let cut = ch_msg.len() - (d.len() - p);
    (ch_msg[..cut].to_vec(), ids, binders)
}

/// A ServerHello that selects identity `selected` and derives the resumed key schedule (Early Secret from the PSK).
pub fn server_hello_psk(
    s: &mut Server,
    p: &ShParams,
    ch: &ParsedClientHello,
    psk: &[u8],
) -> Vec<u8> {
    let m = p.encode();
    s.add(&m);
    let (_, share) = ch
        .shares()
        .into_iter()
        .find(|(g, _)| *g == s.group)
        .expect("share");
    let z = s.key.agree(&share);
    let a = s.alg;
    let zeros = vec![0u8; a.len()];
    let early = early_secret(a, psk);
    let d = a.derive(&early, "derived", &a.digest(b""));
    s.handshake_secret = a.extract(&d, &z);
    let th = s.th();
    s.c_hs = a.derive(&s.handshake_secret, "c hs traffic", &th);
    s.s_hs = a.derive(&s.handshake_secret, "s hs traffic", &th);
    let d2 = a.derive(&s.handshake_secret, "derived", &a.digest(b""));
    s.master_secret = a.extract(&d2, &zeros);
    m
}

/// The default ServerHello parameters of `s` with `pre_shared_key` selecting `selected` added.
pub fn psk_params(s: &Server, ch: &ParsedClientHello, selected: u16) -> ShParams {
    let mut p = s.sh_params(ch);
    p.extensions.push((41, u16be(selected).to_vec()));
    p
}

/// A ServerHello accepting identity 0.
pub fn accept_psk(s: &mut Server, ch: &ParsedClientHello, psk: &[u8]) -> Vec<u8> {
    let p = psk_params(s, ch, 0);
    server_hello_psk(s, &p, ch, psk)
}

/// A resumed server flight: EncryptedExtensions and Finished (no Certificate, section 2.2).
pub fn resumed_flight(s: &mut Server) -> Vec<Vec<u8>> {
    vec![s.encrypted_extensions(&[]), s.finished()]
}

/// A NewSessionTicket message (type 4), with an `early_data` extension when `max_early` is given.
pub fn new_session_ticket(
    lifetime: u32,
    age_add: u32,
    nonce: &[u8],
    ticket: &[u8],
    max_early: Option<u32>,
) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&lifetime.to_be_bytes());
    b.extend_from_slice(&age_add.to_be_bytes());
    b.extend_from_slice(&vec8(nonce));
    b.extend_from_slice(&vec16(ticket));
    let mut e = Vec::new();
    if let Some(m) = max_early {
        e.extend_from_slice(&u16be(42));
        e.extend_from_slice(&vec16(&m.to_be_bytes()));
    }
    b.extend_from_slice(&vec16(&e));
    frame(4, &b)
}

/// The resumption secret and the PSK a ticket with `nonce` carries, once the client Finished is in the transcript.
pub fn ticket_psk(s: &mut Server, client_finished: &[u8], nonce: &[u8]) -> Vec<u8> {
    let a = s.alg;
    let mut t = s.transcript.clone();
    t.extend_from_slice(client_finished);
    let res = a.derive(&s.master_secret, "res master", &a.digest(&t));
    a.label(&res, "resumption", nonce, a.len())
}

// ------------------------------------------------------------------ drivers

/// Accepts every server and counts how often it was asked (a resumed handshake must not ask).
#[derive(Default)]
pub struct CountAuth {
    pub calls: usize,
}

impl Authenticator for CountAuth {
    fn authenticate_server(&mut self, _a: &ServerAuth<'_>) -> Verdict {
        self.calls += 1;
        Verdict::Accept
    }
}

pub fn inputs() -> ClientInputs {
    ClientInputs {
        random: [0x11; 32],
        legacy_session_id: Vec::new(),
        x25519_secret: Some([0x22; 32]),
        p256_secret: Some([0x33; 32]),
        p384_secret: Some([0x44; 48]),
    }
}

pub fn config() -> Config {
    Config {
        server_name: Some("example.test".into()),
        ..Config::default()
    }
}

pub fn drain<A: Authenticator>(h: &mut Handshake<A>) -> Vec<Action> {
    std::iter::from_fn(|| h.poll()).collect()
}

/// The next ClientHello the engine queued.
pub fn hello<A: Authenticator>(h: &mut Handshake<A>) -> Vec<u8> {
    match h.poll() {
        Some(Action::SendHandshake {
            level: Level::Initial,
            message,
        }) => message,
        other => panic!("expected a ClientHello, got {other:?}"),
    }
}

/// A message-level handshake with the scripted server, resumption configured by `rc`, to completion. Returns the
/// client, the server and the client Finished.
pub fn full_connection(suite: u16, rc: ResumeConfig) -> (Handshake<CountAuth>, Server, Vec<u8>) {
    let mut h =
        Handshake::new_with_resumption(config(), inputs(), CountAuth::default(), rc).unwrap();
    let chm = hello(&mut h);
    let mut s = Server::new(suite, 0x001d);
    let ch = s.take_client_hello(&chm);
    let sh = s.server_hello(&ch);
    h.handle_message(&sh).unwrap();
    for m in s.flight(&fake_chain()) {
        h.handle_message(&m).unwrap();
    }
    let cfin = s.expected_client_finished();
    let sent = drain(&mut h).into_iter().any(|a| {
        matches!(&a, Action::SendHandshake { level: Level::Handshake, message } if *message == cfin)
    });
    assert!(sent, "the client Finished was sent");
    assert!(h.is_connected());
    (h, s, cfin)
}

/// A receiver for what a client sends: its first record may carry the `0x0301` an initial `ClientHello` is allowed
/// (RFC 9846 section 5.1), which only a server-side reader accepts under the strict record version policy.
pub fn client_rx() -> Tls13Receiver {
    let mut rx = Tls13Receiver::new();
    rx.set_endpoint(tlskit::record::Endpoint::Server);
    rx
}

pub fn read_all(rx: &mut Tls13Receiver, mut input: &[u8]) -> Vec<(ContentType, Vec<u8>)> {
    let mut out = Vec::new();
    while !input.is_empty() {
        let (r, n) = rx.read(input).expect("record");
        input = &input[n..];
        if let Some(r) = r {
            out.push((r.content_type, r.data));
        }
    }
    out
}

/// A client over records, connected to the scripted server (full handshake), plus the server's record sender.
pub struct RecConn {
    pub c: Client<CountAuth>,
    pub s: Server,
    pub tx: Tls13Sender,
    pub cfin: Vec<u8>,
}

pub fn record_full(suite: u16, rc: ResumeConfig) -> RecConn {
    let mut c = Client::new_with_resumption(config(), inputs(), CountAuth::default(), rc).unwrap();
    let out = c.take_output();
    let recs = read_all(&mut client_rx(), &out);
    let mut s = Server::new(suite, 0x001d);
    let ch = s.take_client_hello(&recs[0].1);
    let st = Tls13Suite::from_code(suite).unwrap();
    let (mut tx, mut rx) = (Tls13Sender::new(), Tls13Receiver::new());
    let sh = s.server_hello(&ch);
    let mut bytes = Vec::new();
    tx.write(ContentType::Handshake, &sh, &mut bytes).unwrap();
    tx.install(st, &s.s_hs).unwrap();
    let flight = s.flight(&fake_chain()).concat();
    tx.write(ContentType::Handshake, &flight, &mut bytes)
        .unwrap();
    tx.install(st, &s.s_ap).unwrap();
    rx.install(st, &s.c_hs).unwrap();
    c.handle_input(&bytes).unwrap();
    assert_eq!(c.poll_event(), Some(Event::HandshakeComplete));
    let recs = read_all(&mut rx, &c.take_output());
    let cfin = s.expected_client_finished();
    assert_eq!(recs, [(ContentType::Handshake, cfin.clone())]);
    RecConn { c, s, tx, cfin }
}

pub fn parse(msg: &[u8]) -> ParsedClientHello {
    parse_client_hello(msg)
}
