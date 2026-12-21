//! Test-only scripted DTLS 1.2 server and a deterministic lossy network simulator for the `dtls` tests.
//!
//! The server is built from the crate's own pieces (`record`, `dtls_frag`, `dtls_cookie`) and from the independent
//! test-side crypto of `tests/tls12_support` (its own `P_hash`, its own signature code, the known test keys). It
//! computes the Finished hash over the DTLS form of every message, as the test reads RFC 6347 section 4.2.6, so an
//! agreement with the engine is evidence and not an echo of the engine's own transcript code. Nothing here is used
//! by the library. The server is reactive: it never reads a clock and answers a repeat of the client's previous
//! flight with its own last flight, as RFC 6347 section 4.2.4 asks of the sender of a last flight.
#![allow(dead_code)]
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::nonminimal_bool,
    clippy::format_collect,
    clippy::field_reassign_with_default,
    clippy::cloned_ref_to_slice_refs,
    clippy::identity_op,
    clippy::wrong_self_convention,
    clippy::many_single_char_names
)]

use std::collections::{BTreeMap, VecDeque};

use crate::common::Rng;
use crate::tls12_support::{self as t12, Server, TestAuth};
use tlskit::dtls::{self, Client, Event};
use tlskit::dtls_cookie::ClientHelloFields;
use tlskit::dtls_frag::{
    Accepted, Fragment, Limits, Message, Reassembler, fragment_message, transcript_form,
};
use tlskit::error::Error;
use tlskit::record::{
    ContentType, DiscardReason, DtlsReceived, DtlsReceiver, DtlsSender, Tls12Protection,
    Tls12WriteKeys,
};
use tlskit::tls12::Config as TlsConfig;
use tlskit::tls12_msg::{CipherSuite, NamedGroup};

pub const DTLS12: u16 = 0xfefd;
pub const DTLS10: u16 = 0xfeff;
pub const HELLO_VERIFY_REQUEST: u8 = 3;

/// A certificate chain big enough that the Certificate message needs several records at any usual PMTU.
pub fn big_chain() -> Vec<Vec<u8>> {
    (0..3u8)
        .map(|i| {
            let mut c = vec![0x30, 0x82, 0x02, 0x00 + i];
            c.extend((0..600).map(|k| (k as u8).wrapping_mul(7).wrapping_add(i)));
            c
        })
        .collect()
}

fn protection_for(suite: u16) -> Tls12Protection {
    match t12::suite_lens(suite) {
        (16, 4) => Tls12Protection::AesGcm128,
        (32, 4) => Tls12Protection::AesGcm256,
        (32, 12) => Tls12Protection::ChaCha20Poly1305,
        other => panic!("suite {other:?}"),
    }
}

/// One record payload of a flight and the epoch it travels in.
#[derive(Clone)]
pub struct Item {
    pub epoch: u16,
    pub ct: ContentType,
    pub data: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    /// Nothing proceeded yet (a cookie may be pending).
    Start,
    /// Flight 4 is sent.
    SentFlight4,
    /// Flight 6 is sent: the handshake is complete on this side.
    Done,
    Failed,
}

/// A scripted DTLS 1.2 server. Public fields are knobs the tests turn.
pub struct DtlsServer {
    /// The TLS 1.2 scripted server, used for its message building (ServerHello, ServerKeyExchange) and knobs.
    pub inner: Server,
    pub pmtu: usize,
    pub chain: Vec<Vec<u8>>,
    /// How many HelloVerifyRequest rounds are demanded (0: no cookie exchange).
    pub cookie_rounds: u8,
    pub hvr_version: u16,
    pub sh_version: u16,
    pub corrupt_finished: bool,
    /// Flip the last octet of the ServerKeyExchange signature.
    pub corrupt_ske: bool,
    /// Extra ServerHello extensions.
    pub extra_sh_exts: Vec<(u16, Vec<u8>)>,
    /// Wrongly include the first ClientHello and the HelloVerifyRequest in the transcript (a test of the rule).
    pub hash_hvr_wrongly: bool,
    /// Complaints about what the client sent; a clean run leaves this empty.
    pub log: Vec<String>,
    pub app_received: Vec<Vec<u8>>,
    pub alerts_received: Vec<(u8, u8)>,
    pub stage: Stage,
    pub flight4_sends: usize,
    pub flight6_sends: usize,
    /// Every record the client sent that arrived in a datagram, as (epoch, sequence).
    pub seen_records: Vec<(u16, u64)>,
    /// The ClientHello bodies that were processed, with their message_seq.
    pub client_hellos: Vec<(u16, Vec<u8>)>,
    rx: DtlsReceiver,
    tx: DtlsSender,
    ch_parts: BTreeMap<u16, Reassembler>,
    cl: Option<Reassembler>,
    transcript: Vec<u8>,
    hvr_transcript: Vec<u8>,
    pub flight4: Vec<Item>,
    pub flight6: Vec<Item>,
    ch2: Option<(u16, Vec<u8>)>,
    next_srv_seq: u16,
    has_keys: bool,
    got_ccs: bool,
    rx_advanced: bool,
    just_advanced: bool,
    future: VecDeque<Vec<u8>>,
    out: Vec<Vec<u8>>,
}

fn cookie_for(round: u8) -> Vec<u8> {
    vec![round; 8]
}

impl DtlsServer {
    pub fn new(suite: u16, group: u16) -> Self {
        let mut tx = DtlsSender::new();
        tx.set_pmtu(Some(1200));
        let mut inner = Server::new(suite, group);
        inner.random = core::array::from_fn(|i| 0xc0u8.wrapping_add(i as u8));
        Self {
            inner,
            pmtu: 1200,
            chain: big_chain(),
            cookie_rounds: 0,
            hvr_version: DTLS10,
            sh_version: DTLS12,
            corrupt_finished: false,
            corrupt_ske: false,
            extra_sh_exts: Vec::new(),
            hash_hvr_wrongly: false,
            log: Vec::new(),
            app_received: Vec::new(),
            alerts_received: Vec::new(),
            stage: Stage::Start,
            flight4_sends: 0,
            flight6_sends: 0,
            seen_records: Vec::new(),
            client_hellos: Vec::new(),
            rx: DtlsReceiver::new(),
            tx,
            ch_parts: BTreeMap::new(),
            cl: None,
            transcript: Vec::new(),
            hvr_transcript: Vec::new(),
            flight4: Vec::new(),
            flight6: Vec::new(),
            ch2: None,
            next_srv_seq: 0,
            has_keys: false,
            got_ccs: false,
            rx_advanced: false,
            just_advanced: false,
            future: VecDeque::new(),
            out: Vec::new(),
        }
    }

    pub fn set_pmtu(&mut self, pmtu: usize) {
        self.pmtu = pmtu;
        self.tx.set_pmtu(Some(pmtu));
    }

    pub fn take_output(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.out)
    }

    fn complain(&mut self, why: impl Into<String>) {
        self.log.push(why.into());
    }

    // ---- sending -------------------------------------------------------------------------------------------------

    /// Seals one record (for tests that craft datagrams by hand).
    pub fn seal(&mut self, epoch: u16, ct: ContentType, data: &[u8]) -> Vec<u8> {
        let mut d = Vec::new();
        self.tx.write(epoch, ct, data, &mut d).unwrap();
        d
    }

    /// One application data record in epoch 1, as a datagram.
    pub fn app_datagram(&mut self, data: &[u8]) -> Vec<u8> {
        let e = self.tx.current_epoch();
        assert!(e >= 1);
        self.seal(e, ContentType::ApplicationData, data)
    }

    pub fn current_tx_epoch(&self) -> u16 {
        self.tx.current_epoch()
    }

    fn msg_items(&self, epoch: u16, t: u8, seq: u16, body: &[u8]) -> Vec<Item> {
        let max = self.tx.max_plaintext_len(epoch).unwrap();
        fragment_message(t, seq, body, max)
            .unwrap()
            .into_iter()
            .map(|data| Item {
                epoch,
                ct: ContentType::Handshake,
                data,
            })
            .collect()
    }

    /// Seals `items` and packs records into datagrams of at most the server's PMTU.
    pub fn pack(&mut self, items: &[Item]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut d = Vec::new();
        for it in items {
            let len = self.tx.record_len(it.epoch, it.data.len()).unwrap();
            if !d.is_empty() && d.len() + len > self.pmtu {
                out.push(std::mem::take(&mut d));
            }
            self.tx.write(it.epoch, it.ct, &it.data, &mut d).unwrap();
        }
        if !d.is_empty() {
            out.push(d);
        }
        out
    }

    fn send(&mut self, items: &[Item]) {
        let d = self.pack(items);
        self.out.extend(d);
    }

    // ---- receiving -----------------------------------------------------------------------------------------------

    pub fn handle_datagram(&mut self, datagram: &[u8]) {
        let opened = self.rx.open_datagram(datagram);
        if opened.discarded.contains(&DiscardReason::FutureEpoch) && self.future.len() < 16 {
            self.future.push_back(datagram.to_vec());
        }
        for r in opened.records {
            if r.repeat {
                // An epoch-0 record number seen before: the receiver delivers it (nothing there is authenticated)
                // and flags it; a network duplicate is not a retransmission of the flight.
                continue;
            }
            self.seen_records.push((r.epoch, r.sequence));
            self.on_record(r);
        }
        if std::mem::take(&mut self.just_advanced) {
            let pending: Vec<_> = self.future.drain(..).collect();
            for d in pending {
                self.handle_datagram(&d);
            }
        }
    }

    fn on_record(&mut self, r: DtlsReceived) {
        match r.content_type {
            ContentType::Handshake => {
                let frags = match Fragment::parse_all(&r.data) {
                    Ok(f) => f,
                    Err(e) => {
                        self.complain(format!("malformed handshake record: {e:?}"));
                        return;
                    }
                };
                for f in frags {
                    self.on_fragment(&f);
                }
            }
            ContentType::ChangeCipherSpec => {
                if r.data != [1] {
                    self.complain("ChangeCipherSpec body");
                }
                self.got_ccs = true;
                self.try_advance();
            }
            ContentType::Alert => {
                if let [l, d] = r.data[..] {
                    self.alerts_received.push((l, d));
                }
            }
            ContentType::ApplicationData => {
                if r.epoch >= 1 && self.rx_advanced {
                    self.app_received.push(r.data);
                }
            }
        }
    }

    fn on_fragment(&mut self, f: &Fragment<'_>) {
        if f.msg_type == t12::CLIENT_HELLO {
            // ClientHellos are reassembled by themselves, statelessly: each message_seq in its own reassembler
            // numbered from zero, dropped when complete, so a repeated flight completes again.
            let seq = f.message_seq;
            let re = self
                .ch_parts
                .entry(seq)
                .or_insert_with(|| Reassembler::new(Limits::default()).unwrap());
            let shifted = Fragment {
                message_seq: 0,
                ..*f
            };
            if re.accept(&shifted).is_err() {
                self.complain("ClientHello fragments conflict");
                return;
            }
            if let Some(m) = re.pop() {
                self.ch_parts.remove(&seq);
                self.on_client_hello(seq, &m.body);
            }
            return;
        }
        let Some(cl) = self.cl.as_mut() else {
            return;
        };
        match cl.accept(f) {
            Ok(Accepted::Stale) => {
                if self.stage == Stage::Done {
                    // The client repeated its flight: our last flight was lost in part.
                    self.flight6_sends += 1;
                    let items = self.flight6.clone();
                    self.send(&items);
                }
            }
            Ok(_) => {}
            Err(e) => self.complain(format!("client fragment: {e:?}")),
        }
        while let Some(m) = self.cl.as_mut().and_then(Reassembler::pop) {
            self.on_client_message(&m);
        }
    }

    fn on_client_hello(&mut self, seq: u16, body: &[u8]) {
        let fields = match ClientHelloFields::parse(body) {
            Ok(f) => f,
            Err(e) => {
                self.complain(format!("ClientHello: {e:?}"));
                return;
            }
        };
        if fields.version != DTLS12 {
            self.complain(format!("ClientHello version {:#06x}", fields.version));
        }
        if fields.compression_methods != [0] {
            self.complain("compression offered");
        }
        // The cookie rounds: a hello with the final cookie proceeds, any other gets the next cookie.
        let rounds = self.cookie_rounds;
        if rounds > 0 && fields.cookie != cookie_for(rounds).as_slice() {
            let next = (1..=rounds)
                .find(|&i| fields.cookie == cookie_for(i).as_slice())
                .map_or(1, |c| c + 1);
            let hvr = dtls_hvr(self.hvr_version, &cookie_for(next));
            self.hvr_transcript.clear();
            self.hvr_transcript
                .extend(transcript_form(t12::CLIENT_HELLO, seq, body).unwrap());
            self.hvr_transcript
                .extend(transcript_form(HELVR, 0, &hvr).unwrap());
            let items = self.msg_items(0, HELVR, 0, &hvr);
            self.send(&items);
            return;
        }
        if let Some((s, prev)) = &self.ch2 {
            // A repeat of the proceeding ClientHello: answer with flight 4 again.
            if *s == seq && prev == body {
                if self.stage == Stage::SentFlight4 {
                    self.flight4_sends += 1;
                    let items = self.flight4.clone();
                    self.send(&items);
                }
            } else {
                self.complain("a different ClientHello after proceeding");
            }
            return;
        }
        self.ch2 = Some((seq, body.to_vec()));
        self.client_hellos.push((seq, body.to_vec()));
        if let Some(f) = self.client_hello_checks(&fields) {
            self.complain(f);
        }
        self.inner.client_random = fields.random.try_into().unwrap();
        self.transcript.clear();
        if self.hash_hvr_wrongly {
            self.transcript.extend_from_slice(&self.hvr_transcript);
        }
        self.transcript
            .extend(transcript_form(t12::CLIENT_HELLO, seq, body).unwrap());
        // Flight 4: ServerHello, Certificate, ServerKeyExchange, [CertificateRequest], ServerHelloDone.
        self.next_srv_seq = if rounds > 0 { 1 } else { 0 };
        let mut sh = self.inner.default_sh();
        sh.version = self.sh_version;
        if let Some(exts) = sh.exts.as_mut() {
            exts.extend(self.extra_sh_exts.clone());
        }
        let mut ske = self.inner.default_ske();
        if self.corrupt_ske {
            *ske.last_mut().unwrap() ^= 1;
        }
        let mut parts: Vec<Vec<u8>> = vec![
            t12::encode_sh(&sh),
            t12::encode_certificate(&self.chain),
            ske,
        ];
        if self.inner.request_cert {
            parts.push(t12::encode_certificate_request());
        }
        parts.push(t12::hs(t12::SERVER_HELLO_DONE, &[]));
        let mut items = Vec::new();
        for p in parts {
            let (t, b) = t12::split(&p);
            let s = self.next_srv_seq;
            self.next_srv_seq += 1;
            self.transcript.extend(transcript_form(t, s, b).unwrap());
            items.extend(self.msg_items(0, t, s, b));
        }
        self.flight4 = items.clone();
        // The client's next message follows its ClientHello in message_seq.
        let mut cl = Reassembler::new(Limits::default()).unwrap();
        for k in 0..=seq {
            cl.accept(&Fragment {
                msg_type: t12::CLIENT_HELLO,
                length: 0,
                message_seq: k,
                fragment_offset: 0,
                body: &[],
            })
            .unwrap();
            assert!(cl.pop().is_some());
        }
        self.cl = Some(cl);
        self.stage = Stage::SentFlight4;
        self.flight4_sends += 1;
        self.send(&items);
    }

    fn client_hello_checks(&self, f: &ClientHelloFields<'_>) -> Option<String> {
        let want = self.inner.suite.to_be_bytes();
        if !f.cipher_suites.chunks(2).any(|c| c == want) {
            return Some("the chosen suite was not offered".into());
        }
        if f.cipher_suites.chunks(2).any(|c| {
            let s = u16::from_be_bytes([c[0], c[1]]);
            !t12::SUITES.iter().any(|(x, _)| *x == s) && !matches!(s, 0x009c | 0x009d)
        }) {
            return Some("a suite outside the AEAD ECDHE list was offered".into());
        }
        None
    }

    fn try_advance(&mut self) {
        if self.got_ccs && self.has_keys && !self.rx_advanced {
            let (k, iv) = self.inner.client_write.clone();
            let keys = Tls12WriteKeys::new(protection_for(self.inner.suite), &[], &k, &iv).unwrap();
            self.rx.advance_epoch(&keys).unwrap();
            self.rx_advanced = true;
            self.just_advanced = true;
        }
    }

    fn on_client_message(&mut self, m: &Message) {
        match m.msg_type {
            t12::CERTIFICATE => {
                if !self.inner.request_cert || m.body != [0, 0, 0] {
                    self.complain("unexpected or non-empty client Certificate");
                }
                self.transcript
                    .extend(transcript_form(m.msg_type, m.message_seq, &m.body).unwrap());
            }
            t12::CLIENT_KEY_EXCHANGE => {
                self.transcript
                    .extend(transcript_form(m.msg_type, m.message_seq, &m.body).unwrap());
                self.derive(&m.body);
                self.try_advance();
            }
            t12::FINISHED => self.on_finished(m),
            other => self.complain(format!("unexpected client message {other}")),
        }
    }

    fn ecdh_secret(&self) -> Vec<u8> {
        match self.inner.group {
            t12::X25519 => vec![0x55; 32],
            t12::P256 => vec![0x66; 32],
            t12::P384 => vec![0x77; 48],
            _ => panic!("group"),
        }
    }

    fn premaster(&self, cke: &[u8]) -> Result<Vec<u8>, String> {
        let mut r = tlskit::wire::Reader::new(cke);
        let point = r.vec8().map_err(|e| format!("{e:?}"))?;
        r.finish().map_err(|e| format!("{e:?}"))?;
        let point = point.peek_rest();
        match self.inner.group {
            t12::X25519 => {
                let peer: [u8; 32] = point.try_into().map_err(|_| "x25519 length".to_string())?;
                let sk = tlskit::x25519::SecretKey::from_random_octets([0x55; 32]);
                Ok(tlskit::x25519::diffie_hellman(&sk, &peer)
                    .map_err(|e| format!("{e:?}"))?
                    .as_bytes()
                    .to_vec())
            }
            t12::P256 => {
                let peer = tlskit::p256::PublicKey::from_sec1_uncompressed(point)
                    .map_err(|e| format!("{e:?}"))?;
                let sk = tlskit::p256::SecretKey::from_bytes(&self.ecdh_secret()).unwrap();
                Ok(tlskit::p256::ecdh(&sk, &peer).unwrap().as_bytes().to_vec())
            }
            t12::P384 => {
                let peer = tlskit::p384::PublicKey::from_sec1_uncompressed(point)
                    .map_err(|e| format!("{e:?}"))?;
                let sk = tlskit::p384::SecretKey::from_bytes(&self.ecdh_secret()).unwrap();
                Ok(tlskit::p384::ecdh(&sk, &peer).unwrap().as_bytes().to_vec())
            }
            _ => panic!("group"),
        }
    }

    fn derive(&mut self, cke: &[u8]) {
        let sha384 = self.inner.sha384();
        let pms = match self.premaster(cke) {
            Ok(p) => p,
            Err(e) => {
                self.complain(format!("ClientKeyExchange: {e}"));
                return;
            }
        };
        let hash = t12::hash_by(sha384, &self.transcript);
        let master = if self.inner.ems {
            t12::tls_prf(sha384, &pms, b"extended master secret", &hash, 48)
        } else {
            let seed = [&self.inner.client_random[..], &self.inner.random[..]].concat();
            t12::tls_prf(sha384, &pms, b"master secret", &seed, 48)
        };
        let (k, v) = t12::suite_lens(self.inner.suite);
        let seed = [&self.inner.random[..], &self.inner.client_random[..]].concat();
        let kb = t12::tls_prf(sha384, &master, b"key expansion", &seed, 2 * k + 2 * v);
        self.inner.master = master;
        self.inner.client_write = (kb[..k].to_vec(), kb[2 * k..2 * k + v].to_vec());
        self.inner.server_write = (kb[k..2 * k].to_vec(), kb[2 * k + v..].to_vec());
        self.has_keys = true;
    }

    fn on_finished(&mut self, m: &Message) {
        if self.stage != Stage::SentFlight4 || !self.has_keys {
            self.complain("Finished out of place");
            return;
        }
        let sha384 = self.inner.sha384();
        let want = t12::tls_prf(
            sha384,
            &self.inner.master,
            b"client finished",
            &t12::hash_by(sha384, &self.transcript),
            12,
        );
        if m.body != want {
            self.complain("client Finished does not verify");
            self.stage = Stage::Failed;
            return;
        }
        self.transcript
            .extend(transcript_form(m.msg_type, m.message_seq, &m.body).unwrap());
        let mut verify = t12::tls_prf(
            sha384,
            &self.inner.master,
            b"server finished",
            &t12::hash_by(sha384, &self.transcript),
            12,
        );
        if self.corrupt_finished {
            verify[0] ^= 1;
        }
        // Flight 6: ChangeCipherSpec in epoch 0, Finished in epoch 1.
        let mut items = vec![Item {
            epoch: 0,
            ct: ContentType::ChangeCipherSpec,
            data: vec![1],
        }];
        let (k, iv) = self.inner.server_write.clone();
        let keys = Tls12WriteKeys::new(protection_for(self.inner.suite), &[], &k, &iv).unwrap();
        self.tx.advance_epoch(&keys).unwrap();
        let seq = self.next_srv_seq;
        self.next_srv_seq += 1;
        items.extend(self.msg_items(1, t12::FINISHED, seq, &verify));
        self.flight6 = items.clone();
        self.stage = Stage::Done;
        self.flight6_sends += 1;
        self.send(&items);
    }
}

const HELVR: u8 = HELLO_VERIFY_REQUEST;

/// A HelloVerifyRequest body.
pub fn dtls_hvr(version: u16, cookie: &[u8]) -> Vec<u8> {
    let mut b = version.to_be_bytes().to_vec();
    b.push(u8::try_from(cookie.len()).unwrap());
    b.extend_from_slice(cookie);
    b
}

// ---- the network ----------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    ClientToServer,
    ServerToClient,
}

#[derive(Clone, Debug, Default)]
pub struct NetConfig {
    pub latency_ms: u64,
    /// Extra delay drawn from `0..jitter_ms` per datagram: more than the spacing of sends reorders.
    pub jitter_ms: u64,
    /// Chance of loss per datagram in 1/1000.
    pub loss_permille: u64,
    /// Chance of a duplicate in 1/1000.
    pub dup_permille: u64,
    /// Datagrams (by global transmit index) that are dropped.
    pub drop: Vec<usize>,
    /// Datagrams (by global transmit index) that are delivered twice.
    pub duplicate: Vec<usize>,
    /// A path MTU: a client-to-server datagram longer than this is dropped (a black hole, as when ICMP is filtered).
    pub drop_client_datagrams_over: Option<usize>,
}

pub struct Sim {
    pub client: Client<TestAuth>,
    pub server: DtlsServer,
    pub net: NetConfig,
    pub now: u64,
    pub rng: Rng,
    pub queue: Vec<(u64, u64, Dir, Vec<u8>, usize)>,
    /// Transmit indices in the order the datagrams were delivered.
    pub delivered: Vec<usize>,
    pub transmitted: usize,
    /// Every datagram sent, in order, with the direction and whether it was dropped.
    pub log: Vec<(Dir, Vec<u8>, bool)>,
    pub events: Vec<Event>,
    pub client_error: Option<Error>,
    pub max_client_datagram: usize,
    counter: u64,
}

impl Sim {
    pub fn new(client: Client<TestAuth>, server: DtlsServer, net: NetConfig, seed: u64) -> Self {
        Self {
            client,
            server,
            net,
            now: 0,
            rng: Rng(seed),
            queue: Vec::new(),
            delivered: Vec::new(),
            transmitted: 0,
            log: Vec::new(),
            events: Vec::new(),
            client_error: None,
            max_client_datagram: 0,
            counter: 0,
        }
    }

    fn send(&mut self, dir: Dir, d: Vec<u8>) {
        let idx = self.transmitted;
        self.transmitted += 1;
        let too_big = dir == Dir::ClientToServer
            && self
                .net
                .drop_client_datagrams_over
                .is_some_and(|m| d.len() > m);
        let lost = too_big
            || self.net.drop.contains(&idx)
            || (self.net.loss_permille > 0 && self.rng.next_u64() % 1000 < self.net.loss_permille);
        self.log.push((dir, d.clone(), lost));
        if dir == Dir::ClientToServer {
            self.max_client_datagram = self.max_client_datagram.max(d.len());
        }
        if lost {
            return;
        }
        let dup = self.net.duplicate.contains(&idx)
            || (self.net.dup_permille > 0 && self.rng.next_u64() % 1000 < self.net.dup_permille);
        let copies = if dup { 2 } else { 1 };
        for _ in 0..copies {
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
        for d in self.server.take_output() {
            self.send(Dir::ServerToClient, d);
        }
        while let Some(e) = self.client.poll_event() {
            self.events.push(e);
        }
    }

    /// Runs until `stop` holds, the network is quiet and no timer runs, or `limit_ms` of virtual time pass.
    pub fn run(&mut self, limit_ms: u64, stop: impl Fn(&Sim) -> bool) {
        loop {
            self.pump();
            if stop(self) {
                return;
            }
            let next_msg = self.queue.iter().map(|q| (q.0, q.1)).min();
            let deadline = self.client.next_deadline();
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
                let (_, _, dir, d, idx) = self.queue.remove(pos);
                self.delivered.push(idx);
                match dir {
                    Dir::ClientToServer => self.server.handle_datagram(&d),
                    Dir::ServerToClient => {
                        if let Err(e) = self.client.handle_datagram(self.now, &d) {
                            self.client_error = Some(e);
                        }
                    }
                }
            } else if deadline.is_some_and(|b| b <= self.now) {
                if let Err(e) = self.client.handle_timeout(self.now) {
                    self.client_error = Some(e);
                }
            }
        }
    }

    /// Runs until the client is over and every datagram in flight (its last alert, say) has been delivered.
    pub fn run_to_close(&mut self) {
        self.run(600_000, |s| s.client.is_closed() && s.queue.is_empty());
        self.pump();
    }

    pub fn run_handshake(&mut self) {
        self.run(600_000, |s| {
            s.client.is_established() || s.client.is_closed()
        });
        self.pump();
    }
}

// ---- construction ----------------------------------------------------------------------------------------------------

pub fn dtls_config(suite: u16, group: u16, pmtu: usize) -> dtls::Config {
    let mut c = dtls::Config::default();
    c.tls = TlsConfig {
        cipher_suites: vec![CipherSuite(suite)],
        groups: vec![NamedGroup(group)],
        server_name: Some("example.test".into()),
        ..TlsConfig::default()
    };
    c.pmtu = pmtu;
    c
}

pub fn client_with(config: dtls::Config, seed: u64) -> Client<TestAuth> {
    Client::new(config, t12::random(seed), TestAuth::default(), 0).unwrap()
}

/// A simulation of a full handshake of `suite` over `group` with the given PMTU on both sides and cookie rounds.
pub fn sim(
    suite: u16,
    group: u16,
    pmtu: usize,
    cookie_rounds: u8,
    net: NetConfig,
    seed: u64,
) -> Sim {
    let client = client_with(dtls_config(suite, group, pmtu), seed);
    let mut server = DtlsServer::new(suite, group);
    server.set_pmtu(pmtu);
    server.cookie_rounds = cookie_rounds;
    Sim::new(client, server, net, seed ^ 0x5eed)
}

/// Every suite of the tls12 table with a group each, for the full matrix.
pub const MATRIX: [(u16, u16); 9] = [
    (0xc02b, t12::P256),
    (0xc02b, t12::X25519),
    (0xc02c, t12::P384),
    (0xc02f, t12::X25519),
    (0xc030, t12::P256),
    (0xcca8, t12::X25519),
    (0xcca9, t12::P256),
    (0xc02f, t12::P384),
    (0xc02c, t12::X25519),
];

pub fn client_with_auth(config: dtls::Config, seed: u64, auth: TestAuth) -> Client<TestAuth> {
    Client::new(config, t12::random(seed), auth, 0).unwrap()
}

/// A client and a server stepped by hand: nothing moves until a test moves it.
pub struct Pair {
    pub client: Client<TestAuth>,
    pub server: DtlsServer,
    pub now: u64,
    pub client_error: Option<Error>,
    pub events: Vec<Event>,
    /// Everything the client sent, in order.
    pub sent: Vec<Vec<u8>>,
}

impl Pair {
    pub fn new(suite: u16, group: u16, pmtu: usize, cookie_rounds: u8) -> Self {
        let client = client_with(dtls_config(suite, group, pmtu), 7);
        let mut server = DtlsServer::new(suite, group);
        server.set_pmtu(pmtu);
        server.cookie_rounds = cookie_rounds;
        Self::from_parts(client, server)
    }

    pub fn from_parts(client: Client<TestAuth>, server: DtlsServer) -> Self {
        Self {
            client,
            server,
            now: 0,
            client_error: None,
            events: Vec::new(),
            sent: Vec::new(),
        }
    }

    /// The datagrams the client has queued.
    pub fn client_out(&mut self) -> Vec<Vec<u8>> {
        let mut v = Vec::new();
        while let Some(d) = self.client.poll_transmit() {
            v.push(d);
        }
        while let Some(e) = self.client.poll_event() {
            self.events.push(e);
        }
        self.sent.extend(v.iter().cloned());
        v
    }

    pub fn to_server(&mut self, ds: &[Vec<u8>]) {
        for d in ds {
            self.server.handle_datagram(d);
        }
    }

    pub fn to_client(&mut self, ds: &[Vec<u8>]) {
        for d in ds {
            if let Err(e) = self.client.handle_datagram(self.now, d) {
                self.client_error = Some(e);
            }
        }
        while let Some(e) = self.client.poll_event() {
            self.events.push(e);
        }
    }

    /// Moves the client's output to the server and returns the server's answer, without delivering it.
    pub fn client_says(&mut self) -> Vec<Vec<u8>> {
        let ds = self.client_out();
        self.to_server(&ds);
        self.server.take_output()
    }

    /// Runs the handshake by hand up to the client having sent flight 3 (or 1 without cookie) and the server having
    /// answered with flight 4; returns the server's flight 4 datagrams, undelivered.
    pub fn to_flight4(&mut self) -> Vec<Vec<u8>> {
        let mut answer = self.client_says();
        while self.server.stage == Stage::Start {
            // A HelloVerifyRequest: deliver it and send the new ClientHello.
            self.to_client(&answer);
            answer = self.client_says();
        }
        answer
    }

    /// Settles, then insists the handshake completed cleanly and forgets the events so far.
    pub fn settle_handshake(&mut self) {
        self.settle();
        assert!(
            self.client.is_established(),
            "{:?} {:?}",
            self.client_error,
            self.server.log
        );
        assert!(self.server.log.is_empty(), "{:?}", self.server.log);
        assert_eq!(self.events, vec![Event::HandshakeComplete]);
        self.events.clear();
    }

    /// Delivers everything both ways until quiet, no loss, no time passing.
    pub fn settle(&mut self) {
        for _ in 0..64 {
            let a = self.client_out();
            let b = {
                self.to_server(&a);
                self.server.take_output()
            };
            if a.is_empty() && b.is_empty() {
                break;
            }
            self.to_client(&b);
        }
    }
}

/// The records of a datagram as (header, fragment).
pub fn records_of(d: &[u8]) -> Vec<(tlskit::record::DtlsHeader, Vec<u8>)> {
    tlskit::record::split_datagram(d)
        .map(|r| {
            let (h, f) = r.unwrap();
            (h, f.to_vec())
        })
        .collect()
}

/// The messages in the epoch-0 handshake records of `datagrams`, reassembled in message_seq order.
pub fn plaintext_messages(datagrams: &[Vec<u8>]) -> Vec<Message> {
    let mut re = Reassembler::new(Limits::default()).unwrap();
    let mut out = Vec::new();
    for d in datagrams {
        for (h, f) in records_of(d) {
            if h.epoch == 0 && h.content_type == ContentType::Handshake {
                for frag in Fragment::parse_all(&f).unwrap() {
                    let _ = re.accept(&frag).unwrap();
                    while let Some(m) = re.pop() {
                        out.push(m);
                    }
                }
            }
        }
    }
    out
}
