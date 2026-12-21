//! Test support for the DTLS 1.3 handshake rows: a deterministic simulated network (loss, duplication, reordering by
//! jitter, drop of chosen datagrams) between the crate's own client and server, the shared constructors, and the
//! record-level helpers the scripted peers use. Nothing here is used by the library.
#![allow(dead_code)]
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::nonminimal_bool,
    clippy::field_reassign_with_default,
    clippy::collapsible_if
)]

use std::collections::VecDeque;

use crate::common::Rng;
use tlskit::auth::{Authenticator, ServerAuth, Verdict};
use tlskit::dtls13_client::{Client, Config as ClientCfg};
use tlskit::dtls13_server::{Config as ServerCfg, Server};
use tlskit::error::Alert;
use tlskit::error::Error;
use tlskit::hash::Hash;
use tlskit::signer::EcdsaSigner;
use tlskit::tls::{Random, RandomError};
use tlskit::{dtls13_client::Event, p256};
use tlskit::{ecdsa, sha2::Sha256};

pub const ADDRESS: &[u8] = b"198.51.100.7:50123";
pub const SECRET: [u8; 32] = [0x5a; 32];
pub const ECDSA256_SECRET: [u8; 32] = [0x42; 32];

/// What the authenticator was asked.
#[derive(Clone, Debug)]
pub struct Call {
    pub name: Option<String>,
    pub chain: Vec<Vec<u8>>,
    pub scheme: u16,
    pub content: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Verifies the CertificateVerify signature with the known test key, the way a real `Authenticator` would after
/// parsing the leaf: the "certificate" is opaque here.
#[derive(Default)]
pub struct Auth {
    pub reject: Option<Alert>,
    pub calls: Vec<Call>,
}

impl Authenticator for Auth {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        self.calls.push(Call {
            name: a.server_name.map(str::to_owned),
            chain: a.certificates.iter().map(|c| c.to_vec()).collect(),
            scheme: a.scheme.0,
            content: a.signed_content.to_vec(),
            signature: a.signature.to_vec(),
        });
        if let Some(alert) = self.reject {
            return Verdict::Reject(alert);
        }
        let pk = p256::SecretKey::from_bytes(&ECDSA256_SECRET)
            .unwrap()
            .public_key();
        let digest = Sha256::digest(a.signed_content);
        if a.scheme.0 == 0x0403
            && ecdsa::p256::verify_der(&pk, digest.as_bytes(), a.signature).is_ok()
        {
            Verdict::Accept
        } else {
            Verdict::Reject(Alert::DecryptError)
        }
    }
}

/// A deterministic `tlskit::tls::Random`.
pub struct TestRandom(pub Rng);

impl Random for TestRandom {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        let b = self.0.bytes(out.len());
        out.copy_from_slice(&b);
        Ok(())
    }
}

pub fn random(seed: u64) -> Box<dyn Random + Send> {
    Box::new(TestRandom(Rng(seed)))
}

/// A certificate chain big enough that the Certificate message needs several fragments at small datagram sizes. The
/// engines treat it as opaque, as does `Auth`, which checks only the signature with the known key.
pub fn big_chain() -> Vec<Vec<u8>> {
    (0..3u8)
        .map(|i| {
            let mut c = vec![0x30, 0x82, 0x02, i];
            c.extend((0..600).map(|k| (k as u8).wrapping_mul(7).wrapping_add(i)));
            c
        })
        .collect()
}

pub fn signer() -> EcdsaSigner {
    EcdsaSigner::p256(p256::SecretKey::from_bytes(&ECDSA256_SECRET).unwrap())
}

pub fn client_cfg(pmtu: usize) -> ClientCfg {
    let mut c = ClientCfg::default();
    c.server_name = Some("example.test".to_owned());
    c.pmtu = pmtu;
    c
}

pub fn server_cfg(pmtu: usize) -> ServerCfg {
    let mut c = ServerCfg::new(big_chain(), ADDRESS.to_vec(), SECRET);
    c.pmtu = pmtu;
    c
}

pub fn new_client(cfg: ClientCfg, seed: u64) -> Client<Auth> {
    Client::new(cfg, random(seed), Auth::default(), 0).unwrap()
}

pub fn new_server(cfg: ServerCfg, seed: u64) -> Server<EcdsaSigner> {
    Server::new(cfg, random(seed), signer()).unwrap()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    ClientToServer,
    ServerToClient,
}

#[derive(Clone, Debug, Default)]
pub struct Net {
    pub latency_ms: u64,
    /// Extra delay drawn from `0..jitter_ms` per datagram (reorders when larger than the spacing of sends).
    pub jitter_ms: u64,
    /// Chance of loss per datagram in 1/1000.
    pub loss_permille: u64,
    /// Chance of a duplicate in 1/1000.
    pub dup_permille: u64,
    /// Datagrams (by global transmit index) that are dropped.
    pub drop: Vec<usize>,
    /// Datagrams (by global transmit index) delivered twice.
    pub duplicate: Vec<usize>,
    /// A black hole: a datagram of this direction longer than this is dropped (a path MTU nobody reports).
    pub max_len: Option<(Dir, usize)>,
    /// Flip `xor` into byte `at` of the datagram with this transmit index (a damaged datagram).
    pub corrupt: Option<(usize, usize, u8)>,
    /// Every datagram of this direction sent in `[from, to)` ms is lost.
    pub blackout: Option<(Dir, u64, u64)>,
}

pub struct Sim {
    pub client: Client<Auth>,
    pub server: Server<EcdsaSigner>,
    pub net: Net,
    pub now: u64,
    pub rng: Rng,
    queue: Vec<(u64, u64, Dir, Vec<u8>)>,
    counter: u64,
    pub transmitted: usize,
    /// Every datagram sent: direction, bytes, whether the network dropped it, send time.
    pub log: Vec<(Dir, Vec<u8>, bool, u64)>,
    pub cevents: Vec<Event>,
    pub sevents: Vec<Event>,
    pub cerr: Option<Error>,
    pub serr: Option<Error>,
    /// When each side reported `HandshakeComplete`.
    pub c_done_at: Option<u64>,
    pub s_done_at: Option<u64>,
}

impl Sim {
    pub fn new(client: Client<Auth>, server: Server<EcdsaSigner>, net: Net, seed: u64) -> Self {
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
            cevents: Vec::new(),
            sevents: Vec::new(),
            cerr: None,
            serr: None,
            c_done_at: None,
            s_done_at: None,
        }
    }

    fn send(&mut self, dir: Dir, d: Vec<u8>) {
        let idx = self.transmitted;
        self.transmitted += 1;
        let mut d = d;
        if let Some((i, at, x)) = self.net.corrupt {
            if i == idx && at < d.len() {
                d[at] ^= x;
            }
        }
        let too_long = self
            .net
            .max_len
            .is_some_and(|(dd, m)| dd == dir && d.len() > m);
        let dark = self
            .net
            .blackout
            .is_some_and(|(dd, from, to)| dd == dir && self.now >= from && self.now < to);
        let lost = too_long
            || dark
            || self.net.drop.contains(&idx)
            || (self.net.loss_permille > 0 && self.rng.next_u64() % 1000 < self.net.loss_permille);
        self.log.push((dir, d.clone(), lost, self.now));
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
            ));
        }
    }

    pub fn flush(&mut self) {
        while let Some(d) = self.client.poll_transmit() {
            self.send(Dir::ClientToServer, d);
        }
        while let Some(d) = self.server.poll_transmit() {
            self.send(Dir::ServerToClient, d);
        }
        while let Some(e) = self.client.poll_event() {
            if e == Event::HandshakeComplete {
                self.c_done_at.get_or_insert(self.now);
            }
            self.cevents.push(e);
        }
        while let Some(e) = self.server.poll_event() {
            if e == Event::HandshakeComplete {
                self.s_done_at.get_or_insert(self.now);
            }
            self.sevents.push(e);
        }
    }

    /// Runs the clock forward until `now >= until` or nothing is left to happen.
    pub fn run(&mut self, until: u64) {
        self.flush();
        loop {
            let next_delivery = self.queue.iter().map(|q| (q.0, q.1)).min();
            let next_timer = [self.client.next_deadline(), self.server.next_deadline()]
                .into_iter()
                .flatten()
                .min();
            let t = match (next_delivery.map(|d| d.0), next_timer) {
                (Some(a), Some(b)) => a.min(b),
                (Some(a), None) => a,
                (None, Some(b)) => b,
                (None, None) => return,
            };
            if t > until {
                self.now = until;
                return;
            }
            self.now = self.now.max(t);
            if let Some(&(at, ord)) = next_delivery.as_ref() {
                if at <= self.now {
                    let i = self
                        .queue
                        .iter()
                        .position(|q| q.0 == at && q.1 == ord)
                        .unwrap();
                    let (_, _, dir, d) = self.queue.remove(i);
                    match dir {
                        Dir::ClientToServer => {
                            if let Err(e) = self.server.handle_datagram(self.now, &d) {
                                self.serr = Some(e);
                            }
                        }
                        Dir::ServerToClient => {
                            if let Err(e) = self.client.handle_datagram(self.now, &d) {
                                self.cerr = Some(e);
                            }
                        }
                    }
                    self.flush();
                    continue;
                }
            }
            if self.client.next_deadline().is_some_and(|d| d <= self.now) {
                if let Err(e) = self.client.handle_timeout(self.now) {
                    self.cerr = Some(e);
                }
            }
            if self.server.next_deadline().is_some_and(|d| d <= self.now) {
                if let Err(e) = self.server.handle_timeout(self.now) {
                    self.serr = Some(e);
                }
            }
            self.flush();
            if self.cerr.is_some() || self.serr.is_some() {
                return;
            }
        }
    }

    pub fn send_client(&mut self, data: &[u8]) {
        self.client.send_application_data(self.now, data).unwrap();
        self.flush();
    }

    pub fn send_server(&mut self, data: &[u8]) {
        self.server.send_application_data(self.now, data).unwrap();
        self.flush();
    }

    pub fn handshake_done(&self) -> bool {
        self.client.is_established() && self.server.is_established()
    }

    pub fn datagrams(&self, dir: Dir) -> Vec<&Vec<u8>> {
        self.log
            .iter()
            .filter(|l| l.0 == dir)
            .map(|l| &l.1)
            .collect()
    }
}

pub fn events_have(events: &[Event], pred: impl Fn(&Event) -> bool) -> bool {
    events.iter().any(pred)
}

pub fn app_data(events: &[Event]) -> Vec<Vec<u8>> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::ApplicationData(d) => Some(d.clone()),
            _ => None,
        })
        .collect()
}

pub type Queue = VecDeque<Vec<u8>>;

// ---------------------------------------------------------------------------------------------------------------
// An independent key schedule and the scripted peers.
//
// The schedule below is written from RFC 9846 section 7.1 with the label prefix as a parameter, and it is checked
// against the RFC 8448 trace with the `tls13 ` prefix in `tests/dtls13.rs` before it is used with `dtls13`.

use tlskit::dtls13::{ContentType13, Datagram, Dtls13Receiver, Dtls13Sender, SealOptions};
use tlskit::hkdf::{expand_label_with_prefix, extract};
use tlskit::hmac::Hmac;
use tlskit::record::Tls13Suite;

pub const DTLS: &[u8] = b"dtls13";
pub const TLS: &[u8] = b"tls13 ";

pub fn xl<H: Hash>(prefix: &[u8], secret: &[u8], label: &str, ctx: &[u8], len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    expand_label_with_prefix::<H>(secret, prefix, label.as_bytes(), ctx, &mut out).unwrap();
    out
}

pub struct HsStage {
    pub handshake_secret: Vec<u8>,
    pub c_hs: Vec<u8>,
    pub s_hs: Vec<u8>,
}

pub fn handshake_stage<H: Hash>(prefix: &[u8], ecdhe: &[u8], th_sh: &[u8]) -> HsStage {
    let n = H::OUTPUT_LEN;
    let zeros = vec![0u8; n];
    let early = extract::<H>(&zeros, &zeros).as_bytes().to_vec();
    let empty = H::digest(b"").as_bytes().to_vec();
    let derived = xl::<H>(prefix, &early, "derived", &empty, n);
    let hs = extract::<H>(&derived, ecdhe).as_bytes().to_vec();
    HsStage {
        c_hs: xl::<H>(prefix, &hs, "c hs traffic", th_sh, n),
        s_hs: xl::<H>(prefix, &hs, "s hs traffic", th_sh, n),
        handshake_secret: hs,
    }
}

pub fn application_stage<H: Hash>(
    prefix: &[u8],
    handshake_secret: &[u8],
    th_sf: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let n = H::OUTPUT_LEN;
    let empty = H::digest(b"").as_bytes().to_vec();
    let derived = xl::<H>(prefix, handshake_secret, "derived", &empty, n);
    let master = extract::<H>(&derived, &vec![0u8; n]).as_bytes().to_vec();
    (
        xl::<H>(prefix, &master, "c ap traffic", th_sf, n),
        xl::<H>(prefix, &master, "s ap traffic", th_sf, n),
    )
}

pub fn finished_mac<H: Hash>(prefix: &[u8], base: &[u8], th: &[u8]) -> Vec<u8> {
    let fk = xl::<H>(prefix, base, "finished", b"", H::OUTPUT_LEN);
    Hmac::<H>::mac(&fk, th).as_bytes().to_vec()
}

pub fn sha256(d: &[u8]) -> Vec<u8> {
    Sha256::digest(d).as_bytes().to_vec()
}

/// A TLS handshake message: type, 24-bit length, body.
pub fn tls_msg(typ: u8, body: &[u8]) -> Vec<u8> {
    let mut v = vec![typ];
    v.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    v.extend_from_slice(body);
    v
}

/// A DTLSHandshake fragment (RFC 9147 section 5.2): the TLS header fields plus `message_seq`, offset and length.
pub fn dtls_fragment(typ: u8, len: usize, seq: u16, off: usize, body: &[u8]) -> Vec<u8> {
    let mut v = vec![typ];
    v.extend_from_slice(&(len as u32).to_be_bytes()[1..]);
    v.extend_from_slice(&seq.to_be_bytes());
    v.extend_from_slice(&(off as u32).to_be_bytes()[1..]);
    v.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    v.extend_from_slice(body);
    v
}

/// A parsed DTLSHandshake fragment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frag {
    pub typ: u8,
    pub len: usize,
    pub seq: u16,
    pub off: usize,
    pub body: Vec<u8>,
}

pub fn parse_frags(mut b: &[u8]) -> Vec<Frag> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let u24 =
            |x: &[u8]| (usize::from(x[0]) << 16) | (usize::from(x[1]) << 8) | usize::from(x[2]);
        let flen = u24(&b[9..12]);
        out.push(Frag {
            typ: b[0],
            len: u24(&b[1..4]),
            seq: u16::from_be_bytes([b[4], b[5]]),
            off: u24(&b[6..9]),
            body: b[12..12 + flen].to_vec(),
        });
        b = &b[12 + flen..];
    }
    out
}

/// An epoch-0 record, written by hand: type, `legacy_record_version`, epoch, 48-bit sequence number, length.
pub fn plain_record(ct: u8, version: u16, seq: u64, data: &[u8]) -> Vec<u8> {
    let mut v = vec![ct];
    v.extend_from_slice(&version.to_be_bytes());
    v.extend_from_slice(&0u16.to_be_bytes());
    v.extend_from_slice(&seq.to_be_bytes()[2..]);
    v.extend_from_slice(&(data.len() as u16).to_be_bytes());
    v.extend_from_slice(data);
    v
}

/// The records of a datagram as `(epoch, sequence, content type, data)`, plaintext ones read by hand and protected
/// ones by the crate's receiver.
pub fn open(rx: &mut Dtls13Receiver, d: &[u8]) -> Vec<(u64, u64, ContentType13, Vec<u8>)> {
    rx.open_datagram(d)
        .records
        .into_iter()
        .map(|r| (r.epoch, r.sequence, r.content_type, r.data))
        .collect()
}

/// The message-level state both scripted peers share: keys per epoch and the next record numbers.
pub struct Wire {
    pub tx: Dtls13Sender,
    pub rx: Dtls13Receiver,
    pub seq0: u64,
}

impl Wire {
    pub fn new() -> Self {
        Self {
            tx: Dtls13Sender::new(),
            rx: Dtls13Receiver::new(),
            seq0: 0,
        }
    }

    pub fn plain(&mut self, ct: u8, data: &[u8]) -> Vec<u8> {
        self.seq0 += 1;
        plain_record(ct, 0xFEFD, self.seq0 - 1, data)
    }

    pub fn seal(&mut self, epoch: u64, ct: ContentType13, data: &[u8]) -> Vec<u8> {
        let mut dg = Datagram::new();
        self.tx
            .write(epoch, ct, data, SealOptions::default(), &mut dg)
            .unwrap();
        dg.into_vec()
    }

    pub fn next_seq(&self, epoch: u64) -> u64 {
        self.tx.next_sequence(epoch).unwrap()
    }
}

/// What a scripted server does differently from a correct one.
#[derive(Clone, Debug, Default)]
pub struct ServerOpts {
    /// Answer the first ClientHello with a HelloRetryRequest carrying this cookie.
    pub hrr_cookie: Option<Vec<u8>>,
    /// Echo the client's `legacy_session_id` (forbidden in DTLS 1.3).
    pub echo_session_id: Option<Vec<u8>>,
    /// Fragment every message into pieces of at most this many body octets (0: do not fragment).
    pub fragment: usize,
    /// The ServerHello's `legacy_version`, when it is not {254,253}.
    pub server_version: Option<u16>,
    /// Answer a `connection_id` and an `rrc` extension in the ServerHello, with this one-octet connection ID (the
    /// client's own is read from its ClientHello): records after the ServerHello carry the connection IDs.
    pub answer_cid_rrc: Option<u8>,
    /// Ask for a client certificate (a CertificateRequest after EncryptedExtensions, `signature_algorithms` =
    /// ecdsa_secp256r1_sha256 only).
    pub request_certificate: bool,
}

/// A message-level DTLS 1.3 server written for the tests: its own key schedule, its own transcript, the crate's
/// record layer, nothing of the engines' handshake code.
pub struct ScriptedServer {
    pub wire: Wire,
    pub opts: ServerOpts,
    secret: [u8; 32],
    pub transcript: Vec<u8>,
    pub next_seq: u16,
    pub client_hello: Vec<u8>,
    pub cookie_seen: Option<Vec<u8>>,
    pub hs: Option<HsStage>,
    pub app: Option<(Vec<u8>, Vec<u8>)>,
    pub th_sf: Vec<u8>,
    pub client_finished_ok: Option<bool>,
    pub chain: Vec<Vec<u8>>,
    pub got_client_hello: usize,
    /// The connection ID the client asked the server to use, when it offered `connection_id`.
    pub client_cid: Option<Vec<u8>>,
}

impl ScriptedServer {
    pub fn new(opts: ServerOpts) -> Self {
        Self {
            wire: Wire::new(),
            opts,
            secret: [0x77; 32],
            transcript: Vec::new(),
            next_seq: 0,
            client_hello: Vec::new(),
            cookie_seen: None,
            hs: None,
            app: None,
            th_sf: Vec::new(),
            client_finished_ok: None,
            chain: big_chain(),
            got_client_hello: 0,
            client_cid: None,
        }
    }

    /// The fragments of one message as sealed or plaintext records, one per datagram.
    pub fn send(&mut self, epoch: u64, typ: u8, seq: u16, body: &[u8]) -> Vec<Vec<u8>> {
        let step = if self.opts.fragment == 0 {
            body.len().max(1)
        } else {
            self.opts.fragment
        };
        let mut out = Vec::new();
        let mut off = 0;
        loop {
            let end = body.len().min(off + step);
            let f = dtls_fragment(typ, body.len(), seq, off, &body[off..end]);
            out.push(if epoch == 0 {
                self.wire.plain(22, &f)
            } else {
                self.wire.seal(epoch, ContentType13::Handshake, &f)
            });
            off = end;
            if off >= body.len() {
                return out;
            }
        }
    }

    /// Reads the client's first datagram(s): a ClientHello. Returns the datagrams to send back.
    pub fn on_client_hello(&mut self, datagram: &[u8]) -> Vec<Vec<u8>> {
        // Epoch-0 record: 13 octets of header, then one unfragmented ClientHello fragment.
        assert_eq!(datagram[0], 22, "a plaintext handshake record");
        let rec_len = usize::from(u16::from_be_bytes([datagram[11], datagram[12]]));
        let f = &parse_frags(&datagram[13..13 + rec_len])[0];
        assert_eq!(
            (f.typ, f.off, f.len),
            (1, 0, f.body.len()),
            "whole ClientHello"
        );
        self.got_client_hello += 1;
        let body = &f.body;
        // legacy_version, random, legacy_session_id, legacy_cookie, cipher_suites, compression, extensions
        let mut p = 2 + 32;
        let sid_len = usize::from(body[p]);
        let sid = body[p + 1..p + 1 + sid_len].to_vec();
        p += 1 + sid_len;
        let cookie_len = usize::from(body[p]);
        assert_eq!(
            cookie_len, 0,
            "legacy_cookie is empty (RFC 9147 section 5.3)"
        );
        p += 1 + cookie_len;
        let suites_len = usize::from(u16::from_be_bytes([body[p], body[p + 1]]));
        p += 2 + suites_len;
        let comp_len = usize::from(body[p]);
        p += 1 + comp_len;
        let ext_len = usize::from(u16::from_be_bytes([body[p], body[p + 1]]));
        p += 2;
        let mut exts = &body[p..p + ext_len];
        let mut share: Option<Vec<u8>> = None;
        let mut cookie = None;
        let mut versions = Vec::new();
        while !exts.is_empty() {
            let t = u16::from_be_bytes([exts[0], exts[1]]);
            let l = usize::from(u16::from_be_bytes([exts[2], exts[3]]));
            let d = &exts[4..4 + l];
            match t {
                43 => {
                    versions = d[1..]
                        .chunks(2)
                        .map(|c| u16::from_be_bytes([c[0], c[1]]))
                        .collect()
                }
                44 => cookie = Some(d[2..].to_vec()),
                54 => self.client_cid = Some(d[1..1 + usize::from(d[0])].to_vec()),
                51 => {
                    // client_shares: list length, group, key length, key
                    let g = u16::from_be_bytes([d[2], d[3]]);
                    let kl = usize::from(u16::from_be_bytes([d[4], d[5]]));
                    if g == 0x001d {
                        share = Some(d[6..6 + kl].to_vec());
                    }
                }
                _ => {}
            }
            exts = &exts[4 + l..];
        }
        assert_eq!(
            versions,
            vec![0xFEFC],
            "supported_versions is DTLS 1.3 only"
        );
        let whole = tls_msg(1, body);
        let mut out = Vec::new();
        if let Some(c) = self.opts.hrr_cookie.clone() {
            if cookie.is_none() {
                // HelloRetryRequest: the first ClientHello enters the transcript as message_hash.
                let mut b = vec![0xFE, 0xFD];
                b.extend_from_slice(&HRR_RANDOM);
                b.push(0);
                b.extend_from_slice(&[0x13, 0x01, 0x00]);
                let mut e = Vec::new();
                e.extend_from_slice(&[0, 43, 0, 2, 0xFE, 0xFC]);
                e.extend_from_slice(&[0, 44]);
                e.extend_from_slice(&((c.len() + 2) as u16).to_be_bytes());
                e.extend_from_slice(&(c.len() as u16).to_be_bytes());
                e.extend_from_slice(&c);
                b.extend_from_slice(&(e.len() as u16).to_be_bytes());
                b.extend_from_slice(&e);
                let h = sha256(&whole);
                self.transcript = [vec![254, 0, 0, 32], h].concat();
                self.transcript.extend_from_slice(&tls_msg(2, &b));
                out.extend(self.send(0, 2, 0, &b));
                self.next_seq = 1;
                self.opts.hrr_cookie = Some(c);
                return out;
            }
            assert_eq!(
                cookie.as_deref(),
                Some(c.as_slice()),
                "the cookie is echoed exactly"
            );
            self.cookie_seen = cookie;
            assert_eq!(f.seq, 1, "the second ClientHello is message_seq 1");
        } else {
            assert_eq!(f.seq, 0);
        }
        self.transcript.extend_from_slice(&whole);
        self.client_hello = body.clone();
        // ServerHello
        let share = share.expect("an x25519 share");
        let sk = tlskit::x25519::SecretKey::from_random_octets(self.secret);
        let public = sk.public_key();
        let peer: [u8; 32] = share.as_slice().try_into().unwrap();
        let ecdhe = tlskit::x25519::diffie_hellman(&sk, &peer).unwrap();
        let mut sh = self
            .opts
            .server_version
            .unwrap_or(0xFEFD)
            .to_be_bytes()
            .to_vec();
        sh.extend_from_slice(&[0x99; 32]);
        match &self.opts.echo_session_id {
            Some(s) => {
                sh.push(s.len() as u8);
                sh.extend_from_slice(s);
            }
            None => {
                let _ = sid;
                sh.push(0);
            }
        }
        sh.extend_from_slice(&[0x13, 0x01, 0x00]);
        let mut e = vec![0, 43, 0, 2, 0xFE, 0xFC, 0, 51, 0, 36, 0, 0x1d, 0, 32];
        e.extend_from_slice(&public);
        if let Some(b) = self.opts.answer_cid_rrc {
            e.extend_from_slice(&[0, 54, 0, 2, 1, b, 0, 61, 0, 0]);
        }
        sh.extend_from_slice(&(e.len() as u16).to_be_bytes());
        sh.extend_from_slice(&e);
        self.transcript.extend_from_slice(&tls_msg(2, &sh));
        let seq = self.next_seq;
        out.extend(self.send(0, 2, seq, &sh));
        self.next_seq += 1;
        let hs = handshake_stage::<Sha256>(DTLS, ecdhe.as_bytes(), &sha256(&self.transcript));
        self.wire
            .tx
            .install_epoch(2, Tls13Suite::Aes128GcmSha256, &hs.s_hs)
            .unwrap();
        self.wire
            .rx
            .install_epoch(2, Tls13Suite::Aes128GcmSha256, &hs.c_hs)
            .unwrap();
        // EncryptedExtensions, Certificate, CertificateVerify, Finished
        let ee = vec![0, 0];
        let mut cert = vec![0u8];
        let mut list = Vec::new();
        for c in &self.chain {
            list.extend_from_slice(&(c.len() as u32).to_be_bytes()[1..]);
            list.extend_from_slice(c);
            list.extend_from_slice(&[0, 0]);
        }
        cert.extend_from_slice(&(list.len() as u32).to_be_bytes()[1..]);
        cert.extend_from_slice(&list);
        let mut msgs: Vec<(u8, Vec<u8>)> = vec![(8, ee)];
        if self.opts.request_certificate {
            msgs.push((13, vec![0, 0, 8, 0, 13, 0, 4, 0, 2, 4, 3]));
        }
        msgs.push((11, cert));
        for (t, b) in &msgs {
            self.transcript.extend_from_slice(&tls_msg(*t, b));
        }
        let mut content = vec![0x20u8; 64];
        content.extend_from_slice(b"TLS 1.3, server CertificateVerify\0");
        content.extend_from_slice(&sha256(&self.transcript));
        let mut signer = signer();
        let sig = tlskit::tls13_server::Signer::sign(&mut signer, &content).unwrap();
        let mut cv = vec![0x04, 0x03];
        cv.extend_from_slice(&(sig.len() as u16).to_be_bytes());
        cv.extend_from_slice(&sig);
        self.transcript.extend_from_slice(&tls_msg(15, &cv));
        msgs.push((15, cv));
        let fin = finished_mac::<Sha256>(DTLS, &hs.s_hs, &sha256(&self.transcript));
        self.transcript.extend_from_slice(&tls_msg(20, &fin));
        msgs.push((20, fin));
        self.th_sf = sha256(&self.transcript);
        self.app = Some(application_stage::<Sha256>(
            DTLS,
            &hs.handshake_secret,
            &self.th_sf,
        ));
        let (c_ap, s_ap) = self.app.clone().unwrap();
        self.wire
            .tx
            .install_epoch(3, Tls13Suite::Aes128GcmSha256, &s_ap)
            .unwrap();
        self.wire
            .rx
            .install_epoch(3, Tls13Suite::Aes128GcmSha256, &c_ap)
            .unwrap();
        self.hs = Some(hs);
        if let (Some(b), Some(client)) = (self.opts.answer_cid_rrc, self.client_cid.clone()) {
            self.wire.tx.set_connection_id(&client).unwrap();
            self.wire.rx.set_connection_id(&[b]).unwrap();
        }
        for (t, b) in msgs {
            let seq = self.next_seq;
            out.extend(self.send(2, t, seq, &b));
            self.next_seq += 1;
        }
        out
    }

    /// Reads a datagram from the client after its ServerHello flight: decrypts, and checks the Finished against the
    /// independent computation. Returns the records.
    pub fn on_client_datagram(&mut self, d: &[u8]) -> Vec<(u64, u64, ContentType13, Vec<u8>)> {
        let recs = open(&mut self.wire.rx, d);
        for (epoch, _, ct, data) in &recs {
            if *epoch == 2 && *ct == ContentType13::Handshake {
                for f in parse_frags(data) {
                    if f.typ == 20 && f.off == 0 && f.len == f.body.len() {
                        let want = finished_mac::<Sha256>(
                            DTLS,
                            &self.hs.as_ref().unwrap().c_hs,
                            &self.th_sf,
                        );
                        self.client_finished_ok = Some(f.body == want);
                    }
                }
            }
        }
        recs
    }
}

/// A HelloRetryRequest body with a cookie (and, when `group` is not zero, a `key_share` naming it).
pub fn hrr_body(cookie: Option<&[u8]>, group: u16) -> Vec<u8> {
    let mut b = vec![0xFE, 0xFD];
    b.extend_from_slice(&HRR_RANDOM);
    b.push(0);
    b.extend_from_slice(&[0x13, 0x01, 0x00]);
    let mut e = vec![0, 43, 0, 2, 0xFE, 0xFC];
    if group != 0 {
        e.extend_from_slice(&[0, 51, 0, 2]);
        e.extend_from_slice(&group.to_be_bytes());
    }
    if let Some(c) = cookie {
        e.extend_from_slice(&[0, 44]);
        e.extend_from_slice(&((c.len() + 2) as u16).to_be_bytes());
        e.extend_from_slice(&(c.len() as u16).to_be_bytes());
        e.extend_from_slice(c);
    }
    b.extend_from_slice(&(e.len() as u16).to_be_bytes());
    b.extend_from_slice(&e);
    b
}

pub const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// What a scripted client does differently from a correct one.
#[derive(Clone, Debug)]
pub struct ClientOpts {
    pub legacy_cookie: Vec<u8>,
    pub legacy_session_id: Vec<u8>,
    pub versions: Vec<u16>,
    pub group: u16,
    /// Hash the transcript with the DTLS handshake header fields (the DTLS 1.2 form): wrong in DTLS 1.3.
    pub dtls_form_transcript: bool,
}

impl Default for ClientOpts {
    fn default() -> Self {
        Self {
            legacy_cookie: Vec::new(),
            legacy_session_id: Vec::new(),
            versions: vec![0xFEFC],
            group: 0x001d,
            dtls_form_transcript: false,
        }
    }
}

/// A message-level DTLS 1.3 client written for the tests (see [`ScriptedServer`]).
pub struct ScriptedClient {
    pub wire: Wire,
    pub opts: ClientOpts,
    secret: [u8; 32],
    pub transcript: Vec<u8>,
    pub next_seq: u16,
    /// Reassembled server messages by `message_seq`: (type, length, bytes seen).
    pub msgs: std::collections::BTreeMap<u16, (u8, usize, Vec<u8>)>,
    seen: std::collections::BTreeMap<u16, Vec<(usize, usize)>>,
    pub hs: Option<HsStage>,
    pub app: Option<(Vec<u8>, Vec<u8>)>,
    pub got_hrr: Option<Vec<u8>>,
    pub processed: u16,
    pub finished_seen: bool,
    pub cookie: Option<Vec<u8>>,
    pub ch_count: u16,
    /// `(epoch, sequence)` of the handshake records read, for the ACK.
    pub seen_records: Vec<(u64, u64)>,
    /// Every fragment read, in order: the server's own fragmentation as seen on the wire.
    pub fragments: Vec<Frag>,
    pub datagram_sizes: Vec<usize>,
    /// The ACKs read: the epoch of the ACK record and the record numbers it lists.
    pub acks: Vec<(u64, Vec<(u64, u64)>)>,
    /// The record number of the Finished record sent, and the fragment, for a retransmission.
    pub finished_record: Option<(u64, u64)>,
    pub finished_fragment: Vec<u8>,
    /// Application data read.
    pub app_data: Vec<Vec<u8>>,
    /// Alerts read: epoch and the two octets.
    pub alerts: Vec<(u64, Vec<u8>)>,
}

impl ScriptedClient {
    pub fn new(opts: ClientOpts) -> Self {
        Self {
            wire: Wire::new(),
            opts,
            secret: [0x33; 32],
            transcript: Vec::new(),
            next_seq: 0,
            msgs: Default::default(),
            seen: Default::default(),
            hs: None,
            app: None,
            got_hrr: None,
            processed: 0,
            finished_seen: false,
            cookie: None,
            ch_count: 0,
            seen_records: Vec::new(),
            fragments: Vec::new(),
            datagram_sizes: Vec::new(),
            acks: Vec::new(),
            finished_record: None,
            finished_fragment: Vec::new(),
            app_data: Vec::new(),
            alerts: Vec::new(),
        }
    }

    /// Seals the Finished fragment again in epoch 2: a retransmission with a new record number.
    pub fn resend_finished(&mut self) -> Vec<u8> {
        let f = self.finished_fragment.clone();
        self.wire.seal(2, ContentType13::Handshake, &f)
    }

    /// An ACK of every handshake record read so far (RFC 9147 section 7): in epoch 2 once the keys exist.
    pub fn ack(&mut self) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&((self.seen_records.len() * 16) as u16).to_be_bytes());
        for (e, q) in &self.seen_records {
            body.extend_from_slice(&e.to_be_bytes());
            body.extend_from_slice(&q.to_be_bytes());
        }
        if self.hs.is_some() {
            self.wire.seal(2, ContentType13::Ack, &body)
        } else {
            self.wire.plain(26, &body)
        }
    }

    pub fn client_hello_body(&self) -> Vec<u8> {
        let sk = tlskit::x25519::SecretKey::from_random_octets(self.secret);
        let mut b = vec![0xFE, 0xFD];
        b.extend_from_slice(&[0x11; 32]);
        b.push(self.opts.legacy_session_id.len() as u8);
        b.extend_from_slice(&self.opts.legacy_session_id);
        b.push(self.opts.legacy_cookie.len() as u8);
        b.extend_from_slice(&self.opts.legacy_cookie);
        b.extend_from_slice(&[0, 2, 0x13, 0x01]);
        b.extend_from_slice(&[1, 0]);
        let mut e = Vec::new();
        let v: Vec<u8> = self
            .opts
            .versions
            .iter()
            .flat_map(|x| x.to_be_bytes())
            .collect();
        e.extend_from_slice(&[0, 43, 0, (v.len() + 1) as u8, v.len() as u8]);
        e.extend_from_slice(&v);
        e.extend_from_slice(&[
            0,
            10,
            0,
            4,
            0,
            2,
            (self.opts.group >> 8) as u8,
            self.opts.group as u8,
        ]);
        e.extend_from_slice(&[0, 13, 0, 4, 0, 2, 0x04, 0x03]);
        let mut ks = Vec::new();
        ks.extend_from_slice(&self.opts.group.to_be_bytes());
        ks.extend_from_slice(&[0, 32]);
        ks.extend_from_slice(&sk.public_key());
        e.extend_from_slice(&[0, 51]);
        e.extend_from_slice(&((ks.len() + 2) as u16).to_be_bytes());
        e.extend_from_slice(&(ks.len() as u16).to_be_bytes());
        e.extend_from_slice(&ks);
        if let Some(c) = &self.cookie {
            e.extend_from_slice(&[0, 44]);
            e.extend_from_slice(&((c.len() + 2) as u16).to_be_bytes());
            e.extend_from_slice(&(c.len() as u16).to_be_bytes());
            e.extend_from_slice(c);
        }
        b.extend_from_slice(&(e.len() as u16).to_be_bytes());
        b.extend_from_slice(&e);
        b
    }

    /// The next ClientHello as one datagram (`legacy_record_version` {254,255} on the first, as section 4 allows).
    pub fn send_client_hello(&mut self) -> Vec<u8> {
        let body = self.client_hello_body();
        let msg = tls_msg(1, &body);
        if self.ch_count == 0 {
            self.transcript.extend_from_slice(&msg);
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        self.ch_count += 1;
        let f = dtls_fragment(1, body.len(), seq, 0, &body);
        let s = self.wire.seq0;
        self.wire.seq0 += 1;
        plain_record(22, 0xFEFF, s, &f)
    }

    /// Reads one server datagram. Returns the datagrams to send in reply (a second ClientHello after a
    /// HelloRetryRequest, or the final flight once the server's Finished is verified).
    pub fn on_server_datagram(&mut self, d: &[u8]) -> Vec<Vec<u8>> {
        let mut reply = Vec::new();
        // A datagram can carry the ServerHello and protected records after it: read it again once the keys exist.
        self.datagram_sizes.push(d.len());
        for pass in 0..2 {
            for (epoch, seq, ct, data) in open(&mut self.wire.rx, d) {
                match ct {
                    ContentType13::Ack if pass == 0 => {
                        let n = usize::from(u16::from_be_bytes([data[0], data[1]]));
                        let list = data[2..2 + n]
                            .chunks(16)
                            .map(|c| {
                                (
                                    u64::from_be_bytes(c[..8].try_into().unwrap()),
                                    u64::from_be_bytes(c[8..].try_into().unwrap()),
                                )
                            })
                            .collect();
                        self.acks.push((epoch, list));
                        continue;
                    }
                    ContentType13::ApplicationData if pass == 0 => {
                        self.app_data.push(data);
                        continue;
                    }
                    ContentType13::Alert if pass == 0 => {
                        self.alerts.push((epoch, data));
                        continue;
                    }
                    _ => {}
                }
                if ct != ContentType13::Handshake {
                    continue;
                }
                if pass == 0 || !self.seen_records.contains(&(epoch, seq)) {
                    if !self.seen_records.contains(&(epoch, seq)) {
                        self.seen_records.push((epoch, seq));
                    }
                }
                for f in parse_frags(&data) {
                    if pass == 0 || epoch != 0 {
                        self.fragments.push(f.clone());
                    }
                    let e = self
                        .msgs
                        .entry(f.seq)
                        .or_insert((f.typ, f.len, vec![0; f.len]));
                    e.2[f.off..f.off + f.body.len()].copy_from_slice(&f.body);
                    self.seen
                        .entry(f.seq)
                        .or_default()
                        .push((f.off, f.off + f.body.len()));
                }
            }
            reply.extend(self.advance());
        }
        reply
    }

    fn complete(&self, seq: u16) -> Option<(u8, Vec<u8>)> {
        let (t, l, b) = self.msgs.get(&seq)?;
        let mut covered = vec![false; *l];
        for (s, e) in self.seen.get(&seq)? {
            for c in &mut covered[*s..*e] {
                *c = true;
            }
        }
        covered.iter().all(|c| *c).then(|| (*t, b.clone()))
    }

    fn advance(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while let Some((t, b)) = self.complete(self.processed) {
            let whole = tls_msg(t, &b);
            match t {
                2 if self.hs.is_none() && b[2..34] == HRR_RANDOM => {
                    // HelloRetryRequest: message_hash of the first ClientHello, then the HRR, then ClientHello2.
                    let h = sha256(&self.transcript);
                    self.transcript = [vec![254, 0, 0, 32], h].concat();
                    self.transcript.extend_from_slice(&whole);
                    let ext = &b[2 + 32 + 1 + 3 + 2..];
                    let mut p = 0;
                    while p < ext.len() {
                        let et = u16::from_be_bytes([ext[p], ext[p + 1]]);
                        let el = usize::from(u16::from_be_bytes([ext[p + 2], ext[p + 3]]));
                        if et == 44 {
                            self.cookie = Some(ext[p + 6..p + 4 + el].to_vec());
                        }
                        p += 4 + el;
                    }
                    self.got_hrr = self.cookie.clone();
                    let ch2 = tls_msg(1, &self.client_hello_body());
                    self.transcript.extend_from_slice(&ch2);
                    let seq = self.next_seq;
                    self.next_seq += 1;
                    self.ch_count += 1;
                    let body = self.client_hello_body();
                    let f = dtls_fragment(1, body.len(), seq, 0, &body);
                    let s = self.wire.seq0;
                    self.wire.seq0 += 1;
                    out.push(plain_record(22, 0xFEFD, s, &f));
                }
                2 => {
                    self.transcript.extend_from_slice(&whole);
                    let sid_len = usize::from(b[34]);
                    assert_eq!(sid_len, 0, "legacy_session_id_echo is empty in DTLS 1.3");
                    let ext = &b[35 + sid_len + 3 + 2..];
                    let mut p = 0;
                    let mut share = None;
                    while p < ext.len() {
                        let et = u16::from_be_bytes([ext[p], ext[p + 1]]);
                        let el = usize::from(u16::from_be_bytes([ext[p + 2], ext[p + 3]]));
                        if et == 51 {
                            share = Some(ext[p + 8..p + 8 + 32].to_vec());
                        }
                        p += 4 + el;
                    }
                    let sk = tlskit::x25519::SecretKey::from_random_octets(self.secret);
                    let peer: [u8; 32] = share.unwrap().as_slice().try_into().unwrap();
                    let z = tlskit::x25519::diffie_hellman(&sk, &peer).unwrap();
                    let hs =
                        handshake_stage::<Sha256>(DTLS, z.as_bytes(), &sha256(&self.transcript));
                    self.wire
                        .tx
                        .install_epoch(2, Tls13Suite::Aes128GcmSha256, &hs.c_hs)
                        .unwrap();
                    self.wire
                        .rx
                        .install_epoch(2, Tls13Suite::Aes128GcmSha256, &hs.s_hs)
                        .unwrap();
                    self.hs = Some(hs);
                }
                20 => {
                    // The server's Finished: check it, then answer with ours.
                    let hs = self.hs.as_ref().unwrap();
                    let want = finished_mac::<Sha256>(DTLS, &hs.s_hs, &sha256(&self.transcript));
                    assert_eq!(
                        b, want,
                        "the server's Finished matches the independent computation"
                    );
                    self.transcript.extend_from_slice(&whole);
                    let th_sf = sha256(&self.transcript);
                    let (c_ap, s_ap) =
                        application_stage::<Sha256>(DTLS, &hs.handshake_secret, &th_sf);
                    let th = if self.opts.dtls_form_transcript {
                        // The DTLS 1.2 form, wrongly: every message with its DTLS header fields.
                        sha256(&[self.transcript.clone(), vec![0xDD]].concat())
                    } else {
                        th_sf
                    };
                    let fin = finished_mac::<Sha256>(DTLS, &hs.c_hs, &th);
                    let seq = self.next_seq;
                    self.next_seq += 1;
                    let f = dtls_fragment(20, fin.len(), seq, 0, &fin);
                    self.finished_record = Some((2, self.wire.next_seq(2)));
                    self.finished_fragment = f.clone();
                    out.push(self.wire.seal(2, ContentType13::Handshake, &f));
                    self.wire
                        .tx
                        .install_epoch(3, Tls13Suite::Aes128GcmSha256, &c_ap)
                        .unwrap();
                    self.wire
                        .rx
                        .install_epoch(3, Tls13Suite::Aes128GcmSha256, &s_ap)
                        .unwrap();
                    self.app = Some((c_ap, s_ap));
                    self.finished_seen = true;
                }
                _ => self.transcript.extend_from_slice(&whole),
            }
            self.processed += 1;
        }
        out
    }
}
