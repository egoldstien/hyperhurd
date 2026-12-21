//! Scripted servers and drivers for the `tls::Client` tests: a TLS 1.3 server (`tests/common/tls13_peer.rs`) and a
//! TLS 1.2 server (`tests/tls12_support`), both written against the RFCs and sharing no code with the client, driven
//! over real records. The including test crate declares `mod common; mod tls12_support; mod facade_support;`.
#![allow(dead_code)]
#![allow(clippy::pedantic, clippy::type_complexity)]

use crate::common::tls13_peer::{self, ParsedClientHello, fake_chain, parse_client_hello};
use crate::common::{Rng, sha256};
use crate::tls12_support::{self, Server as Server12};
use tlskit::Alert;
use tlskit::auth::{Authenticator, ServerAuth, Verdict};
use tlskit::record::{
    ContentType, HandshakeBuffer, Tls12Protection, Tls12Receiver, Tls12Sender, Tls12WriteKeys,
    Tls13Receiver, Tls13Sender, Tls13Suite,
};
use tlskit::tls::{Client, Config, ConfigBuilder, Event, Random, RandomError};

// ---- randomness ----------------------------------------------------------------------------------------------------

/// A deterministic generator that fails on the `fail_at`-th call to `fill` (counting from 0) and on every later one.
pub struct TestRandom {
    pub rng: Rng,
    pub calls: usize,
    pub fail_at: Option<usize>,
}

pub fn rng(seed: u64) -> Box<dyn Random + Send> {
    Box::new(TestRandom {
        rng: Rng(seed),
        calls: 0,
        fail_at: None,
    })
}

pub fn rng_failing_at(seed: u64, n: usize) -> Box<dyn Random + Send> {
    Box::new(TestRandom {
        rng: Rng(seed),
        calls: 0,
        fail_at: Some(n),
    })
}

impl Random for TestRandom {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        let n = self.calls;
        self.calls += 1;
        if self.fail_at.is_some_and(|f| n >= f) {
            return Err(RandomError);
        }
        out.copy_from_slice(&self.rng.bytes(out.len()));
        Ok(())
    }
}

// ---- the caller's Authenticator -------------------------------------------------------------------------------------

/// Accepts an ECDSA P-256 signature made with the scripted servers' key (both use the same fixed key) and records
/// what it was handed.
#[derive(Default)]
pub struct FAuth {
    pub calls: usize,
    pub names: Vec<Option<String>>,
    pub chains: Vec<Vec<Vec<u8>>>,
}

impl Authenticator for FAuth {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        self.calls += 1;
        self.names.push(a.server_name.map(str::to_owned));
        self.chains
            .push(a.certificates.iter().map(|c| c.to_vec()).collect());
        let key = tls13_peer::signing_key().public_key();
        if a.scheme.0 == 0x0403
            && tlskit::ecdsa::p256::verify_der(&key, &sha256(a.signed_content), a.signature).is_ok()
        {
            Verdict::Accept
        } else {
            Verdict::Reject(Alert::DecryptError)
        }
    }
}

pub fn client(cfg: Config, seed: u64) -> Client<FAuth> {
    Client::new(cfg, rng(seed), FAuth::default()).expect("new")
}

pub fn named(name: &str) -> ConfigBuilder {
    ConfigBuilder {
        server_name: Some(name.to_owned()),
        ..Config::builder()
    }
}

// ---- records ---------------------------------------------------------------------------------------------------------

/// The handshake message in the single plaintext record the client sent first.
pub fn hello_message(out: &[u8]) -> Vec<u8> {
    assert_eq!(out[0], 22, "a handshake record");
    let n = usize::from(u16::from_be_bytes([out[3], out[4]]));
    assert_eq!(out.len(), 5 + n, "exactly one record");
    out[5..].to_vec()
}

pub fn hello_of(out: &[u8]) -> ParsedClientHello {
    parse_client_hello(&hello_message(out))
}

/// Plaintext records of any version, read without keys.
pub fn plain_records(mut bytes: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut v = Vec::new();
    while !bytes.is_empty() {
        let n = usize::from(u16::from_be_bytes([bytes[3], bytes[4]]));
        v.push((bytes[0], bytes[5..5 + n].to_vec()));
        bytes = &bytes[5 + n..];
    }
    v
}

pub fn feed(c: &mut Client<FAuth>, bytes: &[u8], chunk: usize) -> Result<(), tlskit::Error> {
    for part in bytes.chunks(chunk.max(1)) {
        c.handle_input(part)?;
    }
    Ok(())
}

// ---- the TLS 1.3 server -----------------------------------------------------------------------------------------------

pub struct Peer13 {
    pub s: tls13_peer::Server,
    pub tx: Tls13Sender,
    pub rx: Tls13Receiver,
    pub suite: Tls13Suite,
    pub ch: ParsedClientHello,
}

pub fn read13(rx: &mut Tls13Receiver, mut input: &[u8]) -> Vec<(ContentType, Vec<u8>)> {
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

impl Peer13 {
    /// Takes the client's first octets (its ClientHello record).
    pub fn new(client_out: &[u8], suite: u16, group: u16) -> Self {
        let mut s = tls13_peer::Server::new(suite, group);
        let ch = s.take_client_hello(&hello_message(client_out));
        Self {
            s,
            tx: Tls13Sender::new(),
            rx: Tls13Receiver::new(),
            suite: Tls13Suite::from_code(suite).unwrap(),
            ch,
        }
    }

    /// One handshake message as a plaintext record.
    pub fn records_of(&mut self, msg: &[u8]) -> Vec<u8> {
        let mut wire = Vec::new();
        self.tx
            .write(ContentType::Handshake, msg, &mut wire)
            .unwrap();
        wire
    }

    /// ServerHello, then the encrypted flight with `ee` as EncryptedExtensions content, as records.
    pub fn flight(&mut self, ee: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let sh = self.s.server_hello(&self.ch);
        let mut bytes = Vec::new();
        self.tx
            .write(ContentType::Handshake, &sh, &mut bytes)
            .unwrap();
        self.tx.install(self.suite, &self.s.s_hs).unwrap();
        let flight = [
            self.s.encrypted_extensions(ee),
            self.s.certificate(&fake_chain()),
            self.s.certificate_verify(),
            self.s.finished(),
        ]
        .concat();
        self.tx
            .write(ContentType::Handshake, &flight, &mut bytes)
            .unwrap();
        self.tx.install(self.suite, &self.s.s_ap).unwrap();
        self.rx.install(self.suite, &self.s.c_hs).unwrap();
        bytes
    }

    /// Checks the client's Finished and installs the application read key.
    pub fn take_client_finished(&mut self, client_out: &[u8]) {
        let recs = read13(&mut self.rx, client_out);
        assert_eq!(recs.len(), 1, "{recs:?}");
        assert_eq!(recs[0].0, ContentType::Handshake);
        assert_eq!(recs[0].1, self.s.expected_client_finished());
        self.rx.install(self.suite, &self.s.c_ap).unwrap();
    }
}

/// Runs a complete TLS 1.3 handshake of `c` (which has queued its ClientHello) against a scripted server.
pub fn complete13(c: &mut Client<FAuth>, suite: u16, group: u16, chunk: usize) -> Peer13 {
    let mut p = Peer13::new(&c.take_output(), suite, group);
    let flight = p.flight(&[]);
    feed(c, &flight, chunk).unwrap();
    assert_eq!(c.poll_event(), Some(Event::HandshakeComplete));
    p.take_client_finished(&c.take_output());
    p
}

// ---- the TLS 1.2 server -----------------------------------------------------------------------------------------------

pub struct Peer12 {
    pub server: Server12,
    pub tx: Tls12Sender,
    pub rx: Tls12Receiver,
}

pub fn protection(suite: u16) -> Tls12Protection {
    match suite {
        0xc02b | 0xc02f => Tls12Protection::AesGcm128,
        0xc02c | 0xc030 => Tls12Protection::AesGcm256,
        _ => Tls12Protection::ChaCha20Poly1305,
    }
}

pub fn keys12(suite: u16, k: &(Vec<u8>, Vec<u8>)) -> Tls12WriteKeys {
    Tls12WriteKeys::new(protection(suite), &[], &k.0, &k.1).unwrap()
}

impl Peer12 {
    pub fn new(server: Server12) -> Self {
        Self {
            server,
            tx: Tls12Sender::new(),
            rx: Tls12Receiver::new(),
        }
    }

    /// The server's first flight (ServerHello .. ServerHelloDone) as records, for the ClientHello in `client_out`.
    pub fn hello_flight(&mut self, client_out: &[u8]) -> Vec<u8> {
        let msgs = self.server.hello_flight(&hello_message(client_out));
        self.records(&msgs)
    }

    /// As `hello_flight` with the ServerHello changed by `edit`.
    pub fn hello_flight_edit(
        &mut self,
        client_out: &[u8],
        edit: impl FnOnce(&mut tls12_support::Sh),
    ) -> Vec<u8> {
        self.server.read_client_hello(&hello_message(client_out));
        let mut msgs = self.server.hello_parts();
        let mut sh = self.server.default_sh();
        edit(&mut sh);
        msgs[0] = tls12_support::encode_sh(&sh);
        for m in &msgs {
            self.server.record(m);
        }
        self.records(&msgs)
    }

    pub fn records(&mut self, msgs: &[Vec<u8>]) -> Vec<u8> {
        let mut wire = Vec::new();
        for m in msgs {
            self.tx.write(ContentType::Handshake, m, &mut wire).unwrap();
        }
        wire
    }

    /// Reads the client's second flight (ClientKeyExchange, ChangeCipherSpec, Finished) from `bytes`, checks it, and
    /// returns the server's ChangeCipherSpec and Finished records. Also reports how many records the flight used.
    pub fn second_flight(&mut self, mut bytes: Vec<u8>) -> (Vec<u8>, usize) {
        let suite = self.server.suite;
        let mut re = HandshakeBuffer::new();
        let (mut cke, mut finished, mut saw_ccs, mut records) = (Vec::new(), None, false, 0);
        while let Ok((r, n)) = self.rx.read(&bytes) {
            bytes.drain(..n);
            records += 1;
            match r.content_type {
                ContentType::Handshake => {
                    re.push(&r.data).unwrap();
                    while let Some(m) = re.next_message().unwrap() {
                        if saw_ccs {
                            finished = Some(m.encoded);
                        } else {
                            cke.push(m.encoded);
                        }
                    }
                }
                ContentType::ChangeCipherSpec => {
                    assert_eq!(r.data, [1]);
                    self.server.client_keys(&cke).unwrap();
                    self.rx
                        .install(&keys12(suite, &self.server.client_write))
                        .unwrap();
                    saw_ccs = true;
                }
                other => panic!("unexpected {other:?}"),
            }
        }
        assert!(bytes.is_empty() && saw_ccs);
        let fin = self.server.client_finished(&finished.unwrap()).unwrap();
        let mut wire = Vec::new();
        self.tx
            .write(ContentType::ChangeCipherSpec, &[1], &mut wire)
            .unwrap();
        self.tx
            .install(&keys12(suite, &self.server.server_write))
            .unwrap();
        self.tx
            .write(ContentType::Handshake, &fin, &mut wire)
            .unwrap();
        (wire, records)
    }
}

/// Runs a complete TLS 1.2 handshake of `c` (which has queued its ClientHello) against `server`.
pub fn complete12(c: &mut Client<FAuth>, server: Server12, chunk: usize) -> Peer12 {
    let mut p = Peer12::new(server);
    let flight = p.hello_flight(&c.take_output());
    feed(c, &flight, chunk).unwrap();
    assert!(c.poll_event().is_none());
    let (wire, _) = p.second_flight(c.take_output());
    feed(c, &wire, chunk).unwrap();
    assert_eq!(c.poll_event(), Some(Event::HandshakeComplete));
    p
}

/// As `complete12`, with the ServerHello changed by `edit` (the server's transcript includes the change).
pub fn complete12_edit(
    c: &mut Client<FAuth>,
    server: Server12,
    chunk: usize,
    edit: impl FnOnce(&mut tls12_support::Sh),
) -> Peer12 {
    let mut p = Peer12::new(server);
    let flight = p.hello_flight_edit(&c.take_output(), edit);
    feed(c, &flight, chunk).unwrap();
    assert!(c.poll_event().is_none());
    let (wire, _) = p.second_flight(c.take_output());
    feed(c, &wire, chunk).unwrap();
    assert_eq!(c.poll_event(), Some(Event::HandshakeComplete));
    p
}

pub fn server12() -> Server12 {
    Server12::new(0xc02b, tls12_support::X25519)
}

/// Application data both ways over a completed TLS 1.2 or TLS 1.3 connection (`read` decrypts what the client sent).
pub fn exchange13(c: &mut Client<FAuth>, p: &mut Peer13) {
    c.send_application_data(b"ping").unwrap();
    let got = read13(&mut p.rx, &c.take_output());
    assert_eq!(got, [(ContentType::ApplicationData, b"ping".to_vec())]);
    let mut wire = Vec::new();
    p.tx.write(ContentType::ApplicationData, b"pong", &mut wire)
        .unwrap();
    c.handle_input(&wire).unwrap();
    assert_eq!(
        c.poll_event(),
        Some(Event::ApplicationData(b"pong".to_vec()))
    );
}

pub fn exchange12(c: &mut Client<FAuth>, p: &mut Peer12) {
    c.send_application_data(b"ping").unwrap();
    let mut out = c.take_output();
    let (r, n) = p.rx.read(&out).unwrap();
    assert_eq!(n, out.len());
    out.clear();
    assert_eq!(
        (r.content_type, r.data),
        (ContentType::ApplicationData, b"ping".to_vec())
    );
    let mut wire = Vec::new();
    p.tx.write(ContentType::ApplicationData, b"pong", &mut wire)
        .unwrap();
    c.handle_input(&wire).unwrap();
    assert_eq!(
        c.poll_event(),
        Some(Event::ApplicationData(b"pong".to_vec()))
    );
}
