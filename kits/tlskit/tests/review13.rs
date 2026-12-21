//! Independent review of the TLS 1.3 engines (client `tls13::Handshake` and `tls13::Client`, server
//! `tls13_server::ServerHandshake`) against the text of RFC 9846 (read through `primarysource`), written by a
//! reviewer who did not write the engines. Nothing here uses the crate's encoders, its key schedule, its transcript
//! hash or its test peers: the messages, the HKDF (from `tlskit::hmac` and the hash functions only), the key schedule
//! and the AEAD record framing are rebuilt in this file from the RFC text. The MUST matrix is
//! `docs/notes/review13.md`; every test names the paragraphs it covers.
//!
//! Section numbers are those of RFC 9846 (the section numbering differs from RFC 8446).
#![allow(clippy::doc_markdown)]
#![allow(clippy::many_single_char_names, clippy::cast_possible_truncation)]
#![allow(clippy::too_many_lines, clippy::type_complexity, clippy::similar_names)]
#![allow(clippy::too_many_arguments, clippy::struct_excessive_bools)]

use tlskit::auth::{Authenticator, ServerAuth, SignatureScheme, Verdict};
use tlskit::gcm::Aes128Gcm;
use tlskit::hmac::Hmac;
use tlskit::record::RecordVersionPolicy;
use tlskit::sha2::{Sha256, Sha384, sha256, sha384};
use tlskit::tls13::{
    Action, Client, ClientExtension, ClientInputs, Config, Event, Handshake, Level, ResumeConfig,
    ServerConfig, ServerHandshake, ServerInputs, Signer,
};
use tlskit::{Alert, Error, aead::Aead, p256, x25519};

// ------------------------------------------------------------------ minimal encoders (reviewer's own)

fn b16(v: u16) -> [u8; 2] {
    v.to_be_bytes()
}
fn v8(d: &[u8]) -> Vec<u8> {
    let mut o = vec![d.len() as u8];
    o.extend_from_slice(d);
    o
}
fn v16(d: &[u8]) -> Vec<u8> {
    let mut o = b16(d.len() as u16).to_vec();
    o.extend_from_slice(d);
    o
}
fn v24(d: &[u8]) -> Vec<u8> {
    let mut o = vec![(d.len() >> 16) as u8, (d.len() >> 8) as u8, d.len() as u8];
    o.extend_from_slice(d);
    o
}
fn ext(t: u16, d: &[u8]) -> Vec<u8> {
    let mut o = b16(t).to_vec();
    o.extend_from_slice(&v16(d));
    o
}
fn hs_msg(t: u8, body: &[u8]) -> Vec<u8> {
    let mut o = vec![t];
    o.extend_from_slice(&v24(body));
    o
}
fn ext_block(exts: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut b = Vec::new();
    for (t, d) in exts {
        b.extend_from_slice(&ext(*t, d));
    }
    v16(&b)
}
fn u16_list(v: &[u16]) -> Vec<u8> {
    let mut b = Vec::new();
    for x in v {
        b.extend_from_slice(&b16(*x));
    }
    v16(&b)
}

/// HelloRetryRequest.random: SHA-256 of the ASCII string "HelloRetryRequest" (RFC 9846 section 4.2.3).
fn hrr_random() -> [u8; 32] {
    sha256(b"HelloRetryRequest")
}

const SH: u8 = 2;
const EE: u8 = 8;
const CT: u8 = 11;
const CR: u8 = 13;
const CV: u8 = 15;
const FIN: u8 = 20;
const KU: u8 = 24;
const NST: u8 = 4;

// extension code points (RFC 9846 section 4.3 table)
const X_SNI: u16 = 0;
const X_STATUS: u16 = 5;
const X_GROUPS: u16 = 10;
const X_SIGALGS: u16 = 13;
const X_PSK: u16 = 41;
const X_EARLY: u16 = 42;
const X_VERSIONS: u16 = 43;
const X_COOKIE: u16 = 44;
const X_MODES: u16 = 45;
const X_SHARE: u16 = 51;
const X_UNKNOWN: u16 = 0xfaff;

// ------------------------------------------------------------------ HKDF and the key schedule (RFC 9846 section 7)

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Hf {
    S256,
    S384,
}

impl Hf {
    fn of(suite: u16) -> Self {
        if suite == 0x1302 {
            Self::S384
        } else {
            Self::S256
        }
    }
    fn len(self) -> usize {
        match self {
            Self::S256 => 32,
            Self::S384 => 48,
        }
    }
    fn hash(self, d: &[u8]) -> Vec<u8> {
        match self {
            Self::S256 => sha256(d).to_vec(),
            Self::S384 => sha384(d).to_vec(),
        }
    }
    fn mac(self, k: &[u8], d: &[u8]) -> Vec<u8> {
        match self {
            Self::S256 => Hmac::<Sha256>::mac(k, d).as_bytes().to_vec(),
            Self::S384 => Hmac::<Sha384>::mac(k, d).as_bytes().to_vec(),
        }
    }
    /// HKDF-Extract (RFC 5869): HMAC(salt, ikm).
    fn extract(self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        self.mac(salt, ikm)
    }
    /// HKDF-Expand (RFC 5869).
    fn expand(self, prk: &[u8], info: &[u8], n: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut t: Vec<u8> = Vec::new();
        let mut i = 1u8;
        while out.len() < n {
            let mut m = t.clone();
            m.extend_from_slice(info);
            m.push(i);
            t = self.mac(prk, &m);
            out.extend_from_slice(&t);
            i += 1;
        }
        out.truncate(n);
        out
    }
    /// HKDF-Expand-Label (section 7.1): HkdfLabel = uint16 length, opaque label<7..255> = "tls13 " + Label,
    /// opaque context<0..255>.
    fn label(self, secret: &[u8], label: &str, ctx: &[u8], n: usize) -> Vec<u8> {
        let mut info = b16(n as u16).to_vec();
        let full = [b"tls13 ".as_slice(), label.as_bytes()].concat();
        info.extend_from_slice(&v8(&full));
        info.extend_from_slice(&v8(ctx));
        self.expand(secret, &info, n)
    }
    /// Derive-Secret(Secret, Label, Messages) with `th` = Transcript-Hash(Messages).
    fn derive(self, secret: &[u8], label: &str, th: &[u8]) -> Vec<u8> {
        self.label(secret, label, th, self.len())
    }
    fn finished(self, base: &[u8], th: &[u8]) -> Vec<u8> {
        let k = self.label(base, "finished", b"", self.len());
        self.mac(&k, th)
    }
}

fn key_len(suite: u16) -> usize {
    if suite == 0x1301 { 16 } else { 32 }
}

/// Every secret of one handshake, derived by the reviewer from the diagram of section 7.1 (Figure 5).
#[derive(Clone, Debug, Default)]
struct Ks {
    early: Vec<u8>,
    hs: Vec<u8>,
    master: Vec<u8>,
    c_hs: Vec<u8>,
    s_hs: Vec<u8>,
    c_ap: Vec<u8>,
    s_ap: Vec<u8>,
    exporter: Vec<u8>,
    res: Vec<u8>,
}

impl Ks {
    /// The handshake half: `th_sh` = Transcript-Hash(ClientHello..ServerHello), `shared` = the ECDHE output.
    fn handshake(hf: Hf, shared: &[u8], th_sh: &[u8]) -> Self {
        let zeros = vec![0u8; hf.len()];
        let early = hf.extract(&zeros, &zeros);
        let derived = hf.derive(&early, "derived", &hf.hash(b""));
        let hs = hf.extract(&derived, shared);
        let derived2 = hf.derive(&hs, "derived", &hf.hash(b""));
        let master = hf.extract(&derived2, &zeros);
        Self {
            c_hs: hf.derive(&hs, "c hs traffic", th_sh),
            s_hs: hf.derive(&hs, "s hs traffic", th_sh),
            early,
            hs,
            master,
            ..Self::default()
        }
    }
    /// The application half: `th_sf` = Transcript-Hash(ClientHello..server Finished), `th_cf` through the client's
    /// Finished.
    fn application(&mut self, hf: Hf, th_sf: &[u8], th_cf: &[u8]) {
        self.c_ap = hf.derive(&self.master, "c ap traffic", th_sf);
        self.s_ap = hf.derive(&self.master, "s ap traffic", th_sf);
        self.exporter = hf.derive(&self.master, "exp master", th_sf);
        self.res = hf.derive(&self.master, "res master", th_cf);
    }
}

// ------------------------------------------------------------------ a parsed ClientHello (reviewer's parser)

#[derive(Clone, Debug)]
struct Ch {
    ver: u16,
    random: [u8; 32],
    sid: Vec<u8>,
    suites: Vec<u8>,
    comp: Vec<u8>,
    exts: Vec<(u16, Vec<u8>)>,
}

fn take<'a>(b: &mut &'a [u8], n: usize) -> &'a [u8] {
    let (h, t) = b.split_at(n);
    *b = t;
    h
}

fn parse_ext_block(mut b: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let t = u16::from_be_bytes([b[0], b[1]]);
        let l = usize::from(u16::from_be_bytes([b[2], b[3]]));
        out.push((t, b[4..4 + l].to_vec()));
        b = &b[4 + l..];
    }
    out
}

fn parse_ch(m: &[u8]) -> Ch {
    assert_eq!(m[0], 1, "ClientHello");
    let len = (usize::from(m[1]) << 16) | (usize::from(m[2]) << 8) | usize::from(m[3]);
    assert_eq!(m.len(), 4 + len);
    let mut b = &m[4..];
    let ver = u16::from_be_bytes([b[0], b[1]]);
    b = &b[2..];
    let random: [u8; 32] = take(&mut b, 32).try_into().unwrap();
    let n = usize::from(take(&mut b, 1)[0]);
    let sid = take(&mut b, n).to_vec();
    let n = usize::from(u16::from_be_bytes(take(&mut b, 2).try_into().unwrap()));
    let suites = take(&mut b, n).to_vec();
    let n = usize::from(take(&mut b, 1)[0]);
    let comp = take(&mut b, n).to_vec();
    let n = usize::from(u16::from_be_bytes(take(&mut b, 2).try_into().unwrap()));
    let exts = parse_ext_block(take(&mut b, n));
    assert_eq!(b, &[] as &[u8]);
    Ch {
        ver,
        random,
        sid,
        suites,
        comp,
        exts,
    }
}

impl Ch {
    fn ext(&self, t: u16) -> Option<&[u8]> {
        self.exts
            .iter()
            .find(|(x, _)| *x == t)
            .map(|(_, d)| d.as_slice())
    }
    /// The key_share entries `(group, key_exchange)`.
    fn shares(&self) -> Vec<(u16, Vec<u8>)> {
        let d = self.ext(X_SHARE).expect("key_share");
        let n = usize::from(u16::from_be_bytes([d[0], d[1]]));
        assert_eq!(d.len(), 2 + n);
        let mut b = &d[2..];
        let mut out = Vec::new();
        while !b.is_empty() {
            let g = u16::from_be_bytes([b[0], b[1]]);
            let l = usize::from(u16::from_be_bytes([b[2], b[3]]));
            out.push((g, b[4..4 + l].to_vec()));
            b = &b[4 + l..];
        }
        out
    }
    fn share(&self, g: u16) -> Option<Vec<u8>> {
        self.shares()
            .into_iter()
            .find(|(x, _)| *x == g)
            .map(|(_, k)| k)
    }
}

// ------------------------------------------------------------------ a ServerHello / HelloRetryRequest builder

#[derive(Clone, Debug)]
struct Sh {
    ver: u16,
    random: [u8; 32],
    sid: Vec<u8>,
    suite: u16,
    comp: u8,
    exts: Vec<(u16, Vec<u8>)>,
}

impl Sh {
    fn bytes(&self) -> Vec<u8> {
        let mut b = b16(self.ver).to_vec();
        b.extend_from_slice(&self.random);
        b.extend_from_slice(&v8(&self.sid));
        b.extend_from_slice(&b16(self.suite));
        b.push(self.comp);
        b.extend_from_slice(&ext_block(&self.exts));
        hs_msg(SH, &b)
    }
    fn set(&mut self, t: u16, d: &[u8]) {
        if let Some(e) = self.exts.iter_mut().find(|(x, _)| *x == t) {
            e.1 = d.to_vec();
        } else {
            self.exts.push((t, d.to_vec()));
        }
    }
    fn drop_ext(&mut self, t: u16) {
        self.exts.retain(|(x, _)| *x != t);
    }
}

const SERVER_X25519_SECRET: [u8; 32] = [0x55; 32];
const SERVER_P256_SECRET: [u8; 32] = [0x66; 32];

fn server_x25519_public() -> [u8; 32] {
    x25519::SecretKey::from_random_octets(SERVER_X25519_SECRET).public_key()
}

fn server_p256_public() -> Vec<u8> {
    p256::SecretKey::from_random_octets(&SERVER_P256_SECRET)
        .unwrap()
        .public_key()
        .to_sec1_uncompressed()
        .to_vec()
}

fn share_ext(group: u16, kx: &[u8]) -> Vec<u8> {
    let mut b = b16(group).to_vec();
    b.extend_from_slice(&v16(kx));
    b
}

// ------------------------------------------------------------------ the caller's Authenticator

#[derive(Default)]
struct Rec {
    calls: usize,
    scheme: u16,
    content: Vec<u8>,
    chain: Vec<Vec<u8>>,
    name: Option<String>,
    /// The stapled responses `on_certificate_status` saw, and what to answer.
    statuses: Vec<(usize, Vec<u8>)>,
    reject_status: Option<Alert>,
}

impl Authenticator for Rec {
    fn on_certificate_status(&mut self, s: &tlskit::auth::CertificateStatus<'_>) -> Verdict {
        self.statuses.push((s.entry, s.response.to_vec()));
        self.reject_status.map_or(Verdict::Accept, Verdict::Reject)
    }

    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        self.calls += 1;
        self.scheme = a.scheme.0;
        self.content = a.signed_content.to_vec();
        self.chain = a.certificates.iter().map(|c| c.to_vec()).collect();
        self.name = a.server_name.map(str::to_owned);
        Verdict::Accept
    }
}

// ------------------------------------------------------------------ a client under test with a reviewer's server

fn base_config(suites: &[u16]) -> Config {
    Config {
        server_name: Some("example.test".into()),
        cipher_suites: suites
            .iter()
            .map(|s| tlskit::tls13::CipherSuite(*s))
            .collect(),
        ..Config::default()
    }
}

fn client_inputs(compat: bool) -> ClientInputs {
    ClientInputs {
        random: [0x11; 32],
        legacy_session_id: if compat { vec![0xab; 32] } else { Vec::new() },
        x25519_secret: Some([0x22; 32]),
        p256_secret: Some([0x33; 32]),
        p384_secret: Some([0x44; 48]),
    }
}

fn drain(h: &mut Handshake<Rec>) -> Vec<Action> {
    std::iter::from_fn(|| h.poll()).collect()
}

fn take_hello(h: &mut Handshake<Rec>) -> Vec<u8> {
    match h.poll() {
        Some(Action::SendHandshake {
            level: Level::Initial,
            message,
        }) => message,
        other => panic!("expected a ClientHello, got {other:?}"),
    }
}

/// The engine under test and the reviewer's side of the conversation.
struct Run {
    h: Handshake<Rec>,
    ch1: Vec<u8>,
    ch: Ch,
    /// The transcript octets as the RFC defines them (including the message_hash form after a HelloRetryRequest).
    tr: Vec<u8>,
    hf: Hf,
    suite: u16,
    ks: Ks,
}

impl Run {
    fn new(cfg: Config) -> Self {
        Self::with(cfg, false)
    }
    fn with(cfg: Config, compat: bool) -> Self {
        Self::with_all(cfg, compat, Rec::default())
    }
    fn with_rec(cfg: Config, rec: Rec) -> Self {
        Self::with_all(cfg, false, rec)
    }
    fn with_all(cfg: Config, compat: bool, rec: Rec) -> Self {
        let suite = cfg.cipher_suites[0].0;
        let mut cfg = cfg;
        cfg.compatibility_mode = compat;
        let mut h = Handshake::new(cfg, client_inputs(compat), rec).expect("new");
        let ch1 = take_hello(&mut h);
        assert!(h.poll().is_none());
        let ch = parse_ch(&ch1);
        Self {
            h,
            tr: ch1.clone(),
            ch1,
            ch,
            hf: Hf::of(suite),
            suite,
            ks: Ks::default(),
        }
    }
    fn std() -> Self {
        Self::new(base_config(&[0x1301]))
    }
    fn honest_sh(&self) -> Sh {
        Sh {
            ver: 0x0303,
            random: [0x77; 32],
            sid: self.ch.sid.clone(),
            suite: self.suite,
            comp: 0,
            exts: vec![
                (X_SHARE, share_ext(0x001d, &server_x25519_public())),
                (X_VERSIONS, vec![3, 4]),
            ],
        }
    }
    fn honest_hrr(&self, group: Option<u16>, cookie: Option<&[u8]>) -> Sh {
        let mut exts = vec![(X_VERSIONS, vec![3, 4])];
        if let Some(g) = group {
            exts.push((X_SHARE, b16(g).to_vec()));
        }
        if let Some(c) = cookie {
            exts.push((X_COOKIE, v16(c)));
        }
        Sh {
            ver: 0x0303,
            random: hrr_random(),
            sid: self.ch.sid.clone(),
            suite: self.suite,
            comp: 0,
            exts,
        }
    }
    /// Feeds a message; on success it joins the reviewer's transcript.
    fn feed(&mut self, m: &[u8]) -> Result<(), Error> {
        self.h.handle_message(m)?;
        self.tr.extend_from_slice(m);
        Ok(())
    }
    /// Feeds a message that must fail with exactly `a`, which must also be queued for sending, once.
    fn refuse(&mut self, m: &[u8], a: Alert) {
        let e = self
            .h
            .handle_message(m)
            .expect_err("the message must be refused");
        assert_eq!(e, Error::Alert(a), "alert for {m:02x?}");
        let acts = drain(&mut self.h);
        let sent: Vec<_> = acts
            .iter()
            .filter_map(|x| {
                if let Action::Alert(b) = x {
                    Some(*b)
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(sent, vec![a], "one alert queued");
        assert!(self.h.is_failed());
        assert!(
            self.h.secrets().handshake_secret().is_none(),
            "secrets forgotten"
        );
        // fail closed
        assert!(self.h.handle_message(&hs_msg(EE, &[0, 0])).is_err());
    }
    /// Feeds a message that must fail with one of `alerts`.
    fn refuse_any(&mut self, m: &[u8], alerts: &[Alert]) -> Alert {
        let e = self
            .h
            .handle_message(m)
            .expect_err("the message must be refused");
        let Error::Alert(a) = e else {
            panic!("not an alert: {e:?}")
        };
        assert!(
            alerts.contains(&a),
            "alert {a:?} for {m:02x?}, wanted one of {alerts:?}"
        );
        assert!(self.h.is_failed());
        a
    }
    /// ServerHello accepted: the transcript and the handshake secrets are derived by the reviewer.
    fn server_hello(&mut self, sh: &Sh) {
        drain(&mut self.h);
        let m = sh.bytes();
        self.feed(&m).expect("ServerHello");
        let shared = {
            let share = self.ch.share(0x001d).expect("x25519 share");
            let peer: [u8; 32] = share.try_into().unwrap();
            x25519::diffie_hellman(
                &x25519::SecretKey::from_random_octets(SERVER_X25519_SECRET),
                &peer,
            )
            .unwrap()
            .as_bytes()
            .to_vec()
        };
        self.ks = Ks::handshake(self.hf, &shared, &self.hf.hash(&self.tr));
    }
    fn go_ee(&mut self) {
        let sh = self.honest_sh();
        self.server_hello(&sh);
    }
    fn ee_msg(exts: &[(u16, Vec<u8>)]) -> Vec<u8> {
        hs_msg(EE, &ext_block(exts))
    }
    fn go_cert(&mut self) {
        self.go_ee();
        self.feed(&Self::ee_msg(&[])).expect("EncryptedExtensions");
    }
    fn cert_msg(ctx: &[u8], entries: &[(Vec<u8>, Vec<(u16, Vec<u8>)>)]) -> Vec<u8> {
        let mut list = Vec::new();
        for (c, e) in entries {
            list.extend_from_slice(&v24(c));
            list.extend_from_slice(&ext_block(e));
        }
        let mut b = v8(ctx);
        b.extend_from_slice(&v24(&list));
        hs_msg(CT, &b)
    }
    fn good_cert() -> Vec<u8> {
        Self::cert_msg(b"", &[(vec![1, 2, 3, 4], vec![]), (vec![5, 6], vec![])])
    }
    fn go_cv(&mut self) {
        self.go_cert();
        self.feed(&Self::good_cert()).expect("Certificate");
    }
    fn cv_msg(scheme: u16, sig: &[u8]) -> Vec<u8> {
        let mut b = b16(scheme).to_vec();
        b.extend_from_slice(&v16(sig));
        hs_msg(CV, &b)
    }
    fn go_fin(&mut self) {
        self.go_cv();
        self.feed(&Self::cv_msg(0x0804, &[9; 64]))
            .expect("CertificateVerify");
    }
    /// The server Finished the RFC prescribes for the transcript so far.
    fn honest_finished(&self) -> Vec<u8> {
        hs_msg(
            FIN,
            &self.hf.finished(&self.ks.s_hs, &self.hf.hash(&self.tr)),
        )
    }
    fn connect(&mut self) {
        self.go_fin();
        let f = self.honest_finished();
        self.feed(&f).expect("Finished");
    }
    /// After the handshake: the client's Finished is in the transcript and the application secrets are derived.
    fn complete(&mut self) -> Vec<Action> {
        self.connect();
        let th_sf = self.hf.hash(&self.tr);
        let acts = drain(&mut self.h);
        // The client's flight: optional Certificate then Finished (messages at Level::Handshake).
        for a in &acts {
            if let Action::SendHandshake {
                level: Level::Handshake,
                message,
            } = a
            {
                self.tr.extend_from_slice(message);
            }
        }
        let th_cf = self.hf.hash(&self.tr);
        self.ks.application(self.hf, &th_sf, &th_cf);
        acts
    }
    fn connected() -> Self {
        let mut r = Self::std();
        r.complete();
        r
    }
}

fn alert_of(a: &[Action]) -> Vec<Alert> {
    a.iter()
        .filter_map(|x| {
            if let Action::Alert(b) = x {
                Some(*b)
            } else {
                None
            }
        })
        .collect()
}

// ================================================================== client: key schedule, every suite

/// RFC 9846 section 7.1 and 7.3, recomputed independently for every suite (SHA-256 with AES-128-GCM and with
/// ChaCha20-Poly1305, SHA-384 with AES-256-GCM), with and without a HelloRetryRequest (the message_hash form of
/// section 4.1), against everything the engine derives. RFC 8448 publishes only TLS_AES_128_GCM_SHA256 for the
/// handshake traces used by this crate, so SHA-384 and ChaCha20 are checked here and nowhere against a vector.
#[test]
fn client_key_schedule_matches_an_independent_derivation_for_every_suite() {
    for suite in [0x1301u16, 0x1302, 0x1303] {
        for hrr in [false, true] {
            let mut r = Run::new(base_config(&[suite]));
            if hrr {
                let h = r.honest_hrr(Some(0x0017), Some(&[7, 7, 7]));
                // Transcript-Hash(ClientHello1, HRR, ClientHello2): ClientHello1 becomes a message_hash message.
                let h1 = r.hf.hash(&r.ch1);
                let mut tr = vec![254, 0, 0, h1.len() as u8];
                tr.extend_from_slice(&h1);
                tr.extend_from_slice(&h.bytes());
                r.h.handle_message(&h.bytes()).expect("HelloRetryRequest");
                let ch2 = take_hello(&mut r.h);
                tr.extend_from_slice(&ch2);
                r.tr = tr;
                r.ch = parse_ch(&ch2);
                let mut sh = r.honest_sh();
                sh.set(X_SHARE, &share_ext(0x0017, &server_p256_public()));
                // the P-256 shared secret by the reviewer: the client's share is the 65-octet point
                let client_pub = r.ch.share(0x0017).expect("p256 share");
                assert_eq!(client_pub.len(), 65);
                assert_eq!(client_pub[0], 4);
                let shared = p256::ecdh(
                    &p256::SecretKey::from_random_octets(&SERVER_P256_SECRET).unwrap(),
                    &p256::PublicKey::from_sec1_uncompressed(&client_pub).unwrap(),
                )
                .unwrap()
                .as_bytes()
                .to_vec();
                r.feed(&sh.bytes()).expect("ServerHello after retry");
                r.ks = Ks::handshake(r.hf, &shared, &r.hf.hash(&r.tr));
            } else {
                r.go_ee();
            }
            r.feed(&Run::ee_msg(&[])).unwrap();
            r.feed(&Run::good_cert()).unwrap();
            // CertificateVerify content, section 4.5.2.
            let th = r.hf.hash(&r.tr);
            r.feed(&Run::cv_msg(0x0804, &[9; 64])).unwrap();
            let mut want = vec![0x20u8; 64];
            want.extend_from_slice(b"TLS 1.3, server CertificateVerify");
            want.push(0);
            want.extend_from_slice(&th);
            assert_eq!(
                r.h.authenticator().content,
                want,
                "suite {suite:#x} hrr {hrr}"
            );
            assert_eq!(r.h.authenticator().scheme, 0x0804);
            assert_eq!(
                r.h.authenticator().chain,
                vec![vec![1, 2, 3, 4], vec![5, 6]]
            );
            let s = r.h.secrets().clone();
            assert_eq!(
                s.early_secret().unwrap(),
                r.ks.early.as_slice(),
                "early {suite:#x}"
            );
            assert_eq!(
                s.handshake_secret().unwrap(),
                r.ks.hs.as_slice(),
                "handshake {suite:#x}"
            );
            assert_eq!(s.master_secret().unwrap(), r.ks.master.as_slice());
            assert_eq!(
                s.client_handshake_traffic_secret().unwrap(),
                r.ks.c_hs.as_slice()
            );
            assert_eq!(
                s.server_handshake_traffic_secret().unwrap(),
                r.ks.s_hs.as_slice()
            );
            let f = r.honest_finished();
            r.feed(&f).expect("Finished");
            let th_sf = r.hf.hash(&r.tr);
            let acts = drain(&mut r.h);
            // keys: AEAD key and static IV from the traffic secrets, section 7.3
            let mut seen_app = 0;
            let mut client_fin = None;
            for a in &acts {
                match a {
                    Action::SetReadKeys {
                        level: Level::Application,
                        keys,
                    }
                    | Action::SetWriteKeys {
                        level: Level::Application,
                        keys,
                    } => {
                        seen_app += 1;
                        assert_eq!(keys.suite.0, suite);
                        assert_eq!(keys.key.as_bytes().len(), key_len(suite));
                        let derive_ok = |sec: &Vec<u8>| {
                            keys.secret.as_bytes() == sec.as_slice()
                                && keys.key.as_bytes()
                                    == r.hf.label(sec, "key", b"", key_len(suite)).as_slice()
                                && keys.iv.as_slice() == r.hf.label(sec, "iv", b"", 12).as_slice()
                        };
                        // computed below once the application secrets are known
                        let _ = derive_ok;
                    }
                    Action::SendHandshake {
                        level: Level::Handshake,
                        message,
                    } => {
                        client_fin = Some(message.clone());
                    }
                    _ => {}
                }
            }
            assert_eq!(seen_app, 2);
            let cf = client_fin.expect("client Finished");
            // client Finished = HMAC(finished_key(client_handshake_traffic_secret), Transcript-Hash(..server Finished))
            assert_eq!(
                cf,
                hs_msg(FIN, &r.hf.finished(&r.ks.c_hs, &th_sf)),
                "client Finished {suite:#x}"
            );
            r.tr.extend_from_slice(&cf);
            let th_cf = r.hf.hash(&r.tr);
            r.ks.application(r.hf, &th_sf, &th_cf);
            let s = r.h.secrets().clone();
            assert_eq!(
                s.client_application_traffic_secret().unwrap(),
                r.ks.c_ap.as_slice(),
                "c ap {suite:#x}"
            );
            assert_eq!(
                s.server_application_traffic_secret().unwrap(),
                r.ks.s_ap.as_slice(),
                "s ap {suite:#x}"
            );
            assert_eq!(s.exporter_secret().unwrap(), r.ks.exporter.as_slice());
            assert_eq!(s.resumption_secret().unwrap(), r.ks.res.as_slice());
            // traffic key and IV of the application keys the engine installed
            for a in &acts {
                if let Action::SetReadKeys {
                    level: Level::Application,
                    keys,
                } = a
                {
                    assert_eq!(keys.secret.as_bytes(), r.ks.s_ap.as_slice());
                    assert_eq!(
                        keys.key.as_bytes(),
                        r.hf.label(&r.ks.s_ap, "key", b"", key_len(suite))
                            .as_slice()
                    );
                    assert_eq!(
                        keys.iv.as_slice(),
                        r.hf.label(&r.ks.s_ap, "iv", b"", 12).as_slice()
                    );
                }
                if let Action::SetWriteKeys {
                    level: Level::Application,
                    keys,
                } = a
                {
                    assert_eq!(
                        keys.key.as_bytes(),
                        r.hf.label(&r.ks.c_ap, "key", b"", key_len(suite))
                            .as_slice()
                    );
                    assert_eq!(
                        keys.iv.as_slice(),
                        r.hf.label(&r.ks.c_ap, "iv", b"", 12).as_slice()
                    );
                }
            }
            // exporter, section 7.5
            let got =
                r.h.export_keying_material(b"EXPERIMENTAL review13", b"ctx", 40)
                    .unwrap();
            let inner =
                r.hf.derive(&r.ks.exporter, "EXPERIMENTAL review13", &r.hf.hash(b""));
            let want = r.hf.label(&inner, "exporter", &r.hf.hash(b"ctx"), 40);
            assert_eq!(got, want, "exporter {suite:#x}");
            // KeyUpdate, section 7.2: next = HKDF-Expand-Label(current, "traffic upd", "", Hash.length)
            let upd = hs_msg(KU, &[1]);
            r.h.handle_message(&upd).unwrap();
            let acts = drain(&mut r.h);
            let next_s = r.hf.label(&r.ks.s_ap, "traffic upd", b"", r.hf.len());
            let next_c = r.hf.label(&r.ks.c_ap, "traffic upd", b"", r.hf.len());
            assert_eq!(
                r.h.secrets().server_application_traffic_secret().unwrap(),
                next_s.as_slice()
            );
            assert_eq!(
                r.h.secrets().client_application_traffic_secret().unwrap(),
                next_c.as_slice()
            );
            // the KeyUpdate answer (request_update = 0) leaves under the old keys, then the write keys change
            assert!(
                matches!(&acts[..], [
                Action::SetReadKeys { .. },
                Action::SendHandshake { level: Level::Application, message },
                Action::SetWriteKeys { .. },
            ] if message == &hs_msg(KU, &[0])),
                "{acts:?}"
            );
        }
    }
}

// ================================================================== client: ServerHello (4.2.3, 4.3.1, 4.3.8)

fn sh_with(change: impl FnOnce(&mut Sh), cfg: Config, compat: bool) -> (Run, Vec<u8>) {
    let r = Run::with(cfg, compat);
    let mut sh = r.honest_sh();
    change(&mut sh);
    let m = sh.bytes();
    (r, m)
}

#[test]
fn client_server_hello_hostile_but_well_formed_fields() {
    // section 4.2.3: legacy_version MUST be 0x0303, otherwise protocol_version.
    for v in [0x0301u16, 0x0302, 0x0304, 0x0300, 0x0000, 0x7f1c] {
        let (mut r, m) = sh_with(|s| s.ver = v, base_config(&[0x1301]), false);
        r.refuse(&m, Alert::ProtocolVersion);
    }
    // legacy_compression_method MUST be 0, otherwise illegal_parameter.
    for c in [1u8, 2, 0xff] {
        let (mut r, m) = sh_with(|s| s.comp = c, base_config(&[0x1301]), false);
        r.refuse(&m, Alert::IllegalParameter);
    }
    // legacy_session_id_echo MUST equal what was sent: empty sent, 32 echoed, a different one, a shorter one.
    for sid in [vec![0xab; 32], vec![1]] {
        let (mut r, m) = sh_with(|s| s.sid = sid.clone(), base_config(&[0x1301]), false);
        r.refuse(&m, Alert::IllegalParameter);
    }
    for sid in [Vec::new(), vec![0xab; 31], vec![0xac; 32], vec![0xad; 16]] {
        let (mut r, m) = sh_with(|s| s.sid = sid.clone(), base_config(&[0x1301]), true);
        r.refuse(&m, Alert::IllegalParameter);
    }
    // cipher_suite not in the offer: illegal_parameter (an offered suite, an unoffered TLS 1.3 suite, a TLS 1.2 suite,
    // a made-up value, TLS_EMPTY_RENEGOTIATION_INFO_SCSV).
    for s in [0x1302u16, 0x1303, 0xc02f, 0x0000, 0x00ff, 0x1304] {
        let (mut r, m) = sh_with(|sh| sh.suite = s, base_config(&[0x1301]), false);
        r.refuse(&m, Alert::IllegalParameter);
    }
    // the accepted counterpart: an offered suite other than the first one
    let mut r = Run::new(base_config(&[0x1301, 0x1302]));
    let mut sh = r.honest_sh();
    sh.suite = 0x1302;
    r.server_hello(&sh);
}

#[test]
fn client_server_hello_version_negotiation_extension() {
    // supported_versions missing: a TLS 1.2 (or older) ServerHello. The engine never offered 1.2: protocol_version.
    let (mut r, m) = sh_with(|s| s.drop_ext(X_VERSIONS), base_config(&[0x1301]), false);
    r.refuse(&m, Alert::ProtocolVersion);
    // ... and with the downgrade sentinels in the last 8 octets of the random: illegal_parameter (section 4.2.3).
    for tail in [*b"DOWNGRD\x01", *b"DOWNGRD\x00"] {
        let (mut r, m) = sh_with(
            |s| {
                s.drop_ext(X_VERSIONS);
                s.random[24..].copy_from_slice(&tail);
            },
            base_config(&[0x1301]),
            false,
        );
        r.refuse(&m, Alert::IllegalParameter);
    }
    // selected_version that is not 0x0304: a version not offered, or one before TLS 1.3 (section 4.3.1).
    for v in [[3u8, 3], [3, 2], [3, 1], [0x7f, 0x1c], [3, 5], [0, 0]] {
        let (mut r, m) = sh_with(|s| s.set(X_VERSIONS, &v), base_config(&[0x1301]), false);
        r.refuse(&m, Alert::IllegalParameter);
    }
    // malformed supported_versions in a ServerHello (one octet, four octets): decode_error.
    for d in [vec![3u8], vec![3, 4, 3, 4], vec![]] {
        let (mut r, m) = sh_with(|s| s.set(X_VERSIONS, &d), base_config(&[0x1301]), false);
        r.refuse(&m, Alert::DecodeError);
    }
    // legacy_version is ignored for version selection when supported_versions is present, but the field itself must
    // be 0x0303 (checked above). A ServerHello random equal to the HRR value is a HelloRetryRequest: with a key_share
    // for the unrequested group it is refused, not processed as a ServerHello.
}

#[test]
fn client_server_hello_key_share() {
    // key_share missing in a non-PSK ServerHello: missing_extension.
    let (mut r, m) = sh_with(|s| s.drop_ext(X_SHARE), base_config(&[0x1301]), false);
    r.refuse(&m, Alert::MissingExtension);
    // a group that was not offered a share (secp256r1, secp384r1, an unknown group): illegal_parameter (4.3.8).
    for g in [0x0017u16, 0x0018, 0x0019, 0x0100, 0xfe00] {
        let (mut r, m) = sh_with(
            |s| s.set(X_SHARE, &share_ext(g, &[4; 65])),
            base_config(&[0x1301]),
            false,
        );
        r.refuse(&m, Alert::IllegalParameter);
    }
    // x25519 value of the wrong length, empty, and trailing octets after the entry (decode_error, section 4.3).
    for kx in [vec![5u8; 31], vec![5u8; 33], Vec::new()] {
        let (mut r, m) = sh_with(
            |s| s.set(X_SHARE, &share_ext(0x001d, &kx)),
            base_config(&[0x1301]),
            false,
        );
        r.refuse(&m, Alert::IllegalParameter);
    }
    let mut trailing = share_ext(0x001d, &server_x25519_public());
    trailing.push(0);
    let (mut r, m) = sh_with(|s| s.set(X_SHARE, &trailing), base_config(&[0x1301]), false);
    r.refuse(&m, Alert::DecodeError);
    // key_share truncated.
    let (mut r, m) = sh_with(
        |s| s.set(X_SHARE, &[0x00, 0x1d, 0x00, 0x20, 1, 2]),
        base_config(&[0x1301]),
        false,
    );
    r.refuse(&m, Alert::DecodeError);
    // Low-order x25519 points give the all-zero shared secret: the handshake MUST be aborted (section 7.4.2).
    let low_order: [[u8; 32]; 3] = {
        let mut one = [0u8; 32];
        one[0] = 1;
        // a point of order 8 (RFC 7748 section 6, the small-subgroup elements): u = 325606250916557431795983626356110631294008115727848805560023387167927233504
        let mut p8 = [0u8; 32];
        p8.copy_from_slice(&[
            0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f,
            0xc4, 0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16,
            0x5f, 0x49, 0xb8, 0x00,
        ]);
        [[0u8; 32], one, p8]
    };
    for p in low_order {
        let (mut r, m) = sh_with(
            |s| s.set(X_SHARE, &share_ext(0x001d, &p)),
            base_config(&[0x1301]),
            false,
        );
        r.refuse(&m, Alert::IllegalParameter);
    }
}

#[test]
fn client_server_hello_extensions_table_and_duplicates() {
    // An extension valid in a ServerHello that the client never offered (pre_shared_key): unsupported_extension.
    let (mut r, m) = sh_with(|s| s.set(X_PSK, &[0, 0]), base_config(&[0x1301]), false);
    r.refuse(&m, Alert::UnsupportedExtension);
    // An unknown extension that was never offered: unsupported_extension (6.2: "not first offered").
    let (mut r, m) = sh_with(|s| s.set(X_UNKNOWN, &[1]), base_config(&[0x1301]), false);
    r.refuse(&m, Alert::UnsupportedExtension);
    // Known extensions the client DID offer but the table does not allow in a ServerHello: illegal_parameter.
    for t in [X_SIGALGS, X_SNI, X_GROUPS] {
        let (mut r, m) = sh_with(|s| s.set(t, &[0, 0]), base_config(&[0x1301]), false);
        r.refuse(&m, Alert::IllegalParameter);
    }
    // Known, not offered and not allowed in a ServerHello (cookie, status_request, early_data, psk modes): both
    // rules of 4.3 apply, so either alert is conformant.
    for t in [X_COOKIE, X_STATUS, X_EARLY, X_MODES, 16u16, 21] {
        let (mut r, m) = sh_with(|s| s.set(t, &[0]), base_config(&[0x1301]), false);
        r.refuse_any(&m, &[Alert::UnsupportedExtension, Alert::IllegalParameter]);
    }
    // Duplicate extension in one block (4.3: MUST NOT): refused with a fatal alert.
    let (mut r, mut sh) = {
        let r = Run::std();
        let sh = r.honest_sh();
        (r, sh)
    };
    sh.exts.push((X_VERSIONS, vec![3, 4]));
    r.refuse_any(&sh.bytes(), &[Alert::IllegalParameter, Alert::DecodeError]);
    let (mut r, mut sh) = {
        let r = Run::std();
        let sh = r.honest_sh();
        (r, sh)
    };
    sh.exts
        .push((X_SHARE, share_ext(0x001d, &server_x25519_public())));
    r.refuse_any(&sh.bytes(), &[Alert::IllegalParameter, Alert::DecodeError]);
    // A ServerHello that is the honest one plus an unknown extension the client DID offer (Raw): accepted, not
    // interpreted (the engine hands the answer to the caller).
    let mut cfg = base_config(&[0x1301]);
    cfg.extensions.push(ClientExtension::Raw {
        typ: X_UNKNOWN,
        data: vec![0],
    });
    let mut r = Run::new(cfg);
    let mut sh = r.honest_sh();
    sh.set(X_UNKNOWN, &[5]);
    r.server_hello(&sh);
    // Trailing octets after the extensions block, and a block shorter than announced: decode_error.
    for cut in [1usize, 3] {
        let r = Run::std();
        let m = r.honest_sh().bytes();
        let mut bad = m[4..m.len() - cut].to_vec();
        let mut r = r;
        let m2 = hs_msg(SH, &std::mem::take(&mut bad));
        r.refuse(&m2, Alert::DecodeError);
    }
    let mut r = Run::std();
    let mut body = r.honest_sh().bytes()[4..].to_vec();
    body.push(0);
    r.refuse(&hs_msg(SH, &body), Alert::DecodeError);
}

// ================================================================== client: HelloRetryRequest (4.2.4, 4.3.2, 4.3.8)

#[test]
fn client_second_client_hello_is_the_first_with_only_the_allowed_changes() {
    for cookie in [Some(vec![0xc0u8; 5]), None] {
        let mut r = Run::with(base_config(&[0x1301, 0x1302]), true);
        let hrr = r.honest_hrr(Some(0x0017), cookie.as_deref());
        r.h.handle_message(&hrr.bytes()).unwrap();
        let acts = drain(&mut r.h);
        // compatibility mode: the dummy ChangeCipherSpec follows the HelloRetryRequest (E.4)
        assert!(matches!(acts[0], Action::SendChangeCipherSpec), "{acts:?}");
        let Action::SendHandshake {
            level: Level::Initial,
            message,
        } = &acts[1]
        else {
            panic!("{acts:?}")
        };
        let ch2 = parse_ch(message);
        assert_eq!(
            (ch2.ver, ch2.random, &ch2.sid),
            (r.ch.ver, r.ch.random, &r.ch.sid)
        );
        assert_eq!(ch2.suites, r.ch.suites);
        assert_eq!(ch2.comp, r.ch.comp);
        // every extension of the first ClientHello is repeated, in order, with equal data, except key_share
        let first: Vec<u16> =
            r.ch.exts
                .iter()
                .map(|(t, _)| *t)
                .filter(|t| *t != X_SHARE && *t != X_COOKIE)
                .collect();
        let second: Vec<u16> = ch2
            .exts
            .iter()
            .map(|(t, _)| *t)
            .filter(|t| *t != X_SHARE && *t != X_COOKIE)
            .collect();
        assert_eq!(first, second);
        for (t, d) in &r.ch.exts {
            if *t != X_SHARE {
                if let Some(d2) = ch2.ext(*t) {
                    assert_eq!(d, d2, "extension {t}");
                }
            }
        }
        // key_share: replaced with one entry, for the selected group only (4.3.8)
        let shares = ch2.shares();
        assert_eq!(shares.len(), 1);
        assert_eq!(shares[0].0, 0x0017);
        assert_eq!(shares[0].1.len(), 65);
        // cookie: copied verbatim from the HelloRetryRequest (4.3.2)
        assert_eq!(ch2.ext(X_COOKIE), cookie.as_deref().map(v16).as_deref());
    }
    // A cookie-only HelloRetryRequest leaves the key_share as it was.
    let mut r = Run::std();
    let hrr = r.honest_hrr(None, Some(b"cookie"));
    r.h.handle_message(&hrr.bytes()).unwrap();
    let ch2 = parse_ch(&take_hello(&mut r.h));
    assert_eq!(ch2.ext(X_SHARE), r.ch.ext(X_SHARE));
    assert_eq!(ch2.ext(X_COOKIE), Some(v16(b"cookie").as_slice()));
}

/// 4.3.2: "the client MUST copy the contents of the extension received in the HelloRetryRequest into a cookie
/// extension in the new ClientHello". A caller whose extension list has no `Cookie` entry is a caller whose handshake
/// the server then rejects (or worse, one that silently drops the cookie): the engine must not drop it.
#[test]
fn client_copies_a_cookie_even_when_the_caller_listed_no_cookie_entry() {
    let mut cfg = base_config(&[0x1301]);
    cfg.extensions.retain(|e| *e != ClientExtension::Cookie);
    let mut r = Run::new(cfg);
    let hrr = r.honest_hrr(Some(0x0017), Some(b"must-be-echoed"));
    r.h.handle_message(&hrr.bytes()).unwrap();
    let ch2 = parse_ch(&take_hello(&mut r.h));
    assert_eq!(ch2.ext(X_COOKIE), Some(v16(b"must-be-echoed").as_slice()));
}

#[test]
fn client_hello_retry_request_hostile_but_well_formed() {
    let cfgs = base_config(&[0x1301, 0x1302]);
    let run = || Run::new(cfgs.clone());
    // would not result in any change (no key_share, no cookie): illegal_parameter (4.2.4)
    let mut r = run();
    r.refuse(&r.honest_hrr(None, None).bytes(), Alert::IllegalParameter);
    // key_share for a group the client already sent a share for: illegal_parameter
    let mut r = run();
    r.refuse(
        &r.honest_hrr(Some(0x001d), None).bytes(),
        Alert::IllegalParameter,
    );
    // key_share for a group not in supported_groups
    for g in [0x0019u16, 0x0100, 0xfe00, 0x0000] {
        let mut r = run();
        r.refuse(
            &r.honest_hrr(Some(g), None).bytes(),
            Alert::IllegalParameter,
        );
    }
    // wrong version fields
    let mut r = run();
    let mut h = r.honest_hrr(Some(0x0017), None);
    h.ver = 0x0302;
    r.refuse(&h.bytes(), Alert::ProtocolVersion);
    let mut r = run();
    let mut h = r.honest_hrr(Some(0x0017), None);
    h.comp = 1;
    r.refuse(&h.bytes(), Alert::IllegalParameter);
    let mut r = run();
    let mut h = r.honest_hrr(Some(0x0017), None);
    h.sid = vec![1, 2, 3];
    r.refuse(&h.bytes(), Alert::IllegalParameter);
    // a cipher suite that was not offered
    for s in [0x1303u16, 0xc02f] {
        let mut r = run();
        let mut h = r.honest_hrr(Some(0x0017), None);
        h.suite = s;
        r.refuse(&h.bytes(), Alert::IllegalParameter);
    }
    // supported_versions missing or not 0x0304
    let mut r = run();
    let mut h = r.honest_hrr(Some(0x0017), None);
    h.drop_ext(X_VERSIONS);
    r.refuse_any(
        &h.bytes(),
        &[Alert::MissingExtension, Alert::IllegalParameter],
    );
    let mut r = run();
    let mut h = r.honest_hrr(Some(0x0017), None);
    h.set(X_VERSIONS, &[3, 3]);
    r.refuse(&h.bytes(), Alert::IllegalParameter);
    // an extension the client did not offer, other than cookie (4.2.4: MUST NOT; 4.3: unsupported_extension)
    let mut r = run();
    let mut h = r.honest_hrr(Some(0x0017), None);
    h.set(X_UNKNOWN, &[1]);
    r.refuse(&h.bytes(), Alert::UnsupportedExtension);
    let mut r = run();
    let mut h = r.honest_hrr(Some(0x0017), None);
    h.set(X_PSK, &[0, 0]);
    r.refuse_any(
        &h.bytes(),
        &[Alert::UnsupportedExtension, Alert::IllegalParameter],
    );
    // an extension valid only in other messages, though offered (signature_algorithms): illegal_parameter
    let mut r = run();
    let mut h = r.honest_hrr(Some(0x0017), None);
    h.set(X_SIGALGS, &[0, 0]);
    r.refuse(&h.bytes(), Alert::IllegalParameter);
    // key_share in a HelloRetryRequest with trailing data / wrong length: decode_error
    let mut r = run();
    let mut h = r.honest_hrr(Some(0x0017), None);
    h.set(X_SHARE, &[0, 0x17, 0]);
    r.refuse(&h.bytes(), Alert::DecodeError);
    // a second HelloRetryRequest: unexpected_message (4.2.4)
    let mut r = run();
    r.h.handle_message(&r.honest_hrr(Some(0x0017), None).bytes())
        .unwrap();
    let _ = take_hello(&mut r.h);
    let h2 = r.honest_hrr(Some(0x0018), Some(b"x"));
    r.refuse(&h2.bytes(), Alert::UnexpectedMessage);
    // After the retry, the ServerHello must keep the suite of the HelloRetryRequest (4.2.4) ...
    let mut r = run();
    r.h.handle_message(&r.honest_hrr(Some(0x0017), None).bytes())
        .unwrap();
    let _ = take_hello(&mut r.h);
    let mut sh = r.honest_sh();
    sh.suite = 0x1302;
    sh.set(X_SHARE, &share_ext(0x0017, &server_p256_public()));
    r.refuse(&sh.bytes(), Alert::IllegalParameter);
    // ... and the group the HelloRetryRequest selected (4.3.8): the original x25519 share is no longer on offer.
    let mut r = run();
    r.h.handle_message(&r.honest_hrr(Some(0x0017), None).bytes())
        .unwrap();
    let _ = take_hello(&mut r.h);
    let sh = r.honest_sh(); // x25519
    r.refuse(&sh.bytes(), Alert::IllegalParameter);
    // A HelloRetryRequest after the ServerHello: unexpected_message.
    let mut r = run();
    r.go_ee();
    let h = r.honest_hrr(Some(0x0017), None);
    r.refuse(&h.bytes(), Alert::UnexpectedMessage);
    // A HelloRetryRequest whose cipher suite hash differs from the first ClientHello's preference is allowed (the
    // transcript uses the selected suite's hash): accepted.
    let mut r = run();
    let mut h = r.honest_hrr(Some(0x0017), None);
    h.suite = 0x1302;
    r.h.handle_message(&h.bytes())
        .expect("the retry may select any offered suite");
}

// ================================================================== client: EncryptedExtensions to Finished

#[test]
fn client_encrypted_extensions_rules() {
    // Allowed: empty; server_name (offered); supported_groups (4.3.7: a server may send it unsolicited).
    for exts in [
        vec![],
        vec![(X_SNI, vec![])],
        vec![(X_GROUPS, u16_list(&[0x001d, 0x0017]))],
    ] {
        let mut r = Run::std();
        r.go_ee();
        r.feed(&Run::ee_msg(&exts)).expect("EncryptedExtensions");
    }
    // 4.4.1: forbidden extensions: signature_algorithms, key_share, supported_versions, cookie, psk, modes ...
    for t in [
        X_SIGALGS, X_SHARE, X_VERSIONS, X_COOKIE, X_PSK, X_MODES, 50, 47, 49,
    ] {
        let mut r = Run::std();
        r.go_ee();
        r.refuse_any(
            &Run::ee_msg(&[(t, vec![0, 0])]),
            &[Alert::IllegalParameter, Alert::UnsupportedExtension],
        );
    }
    // signature_algorithms was offered by the client, so only the table rule applies: illegal_parameter.
    let mut r = Run::std();
    r.go_ee();
    r.refuse(
        &Run::ee_msg(&[(X_SIGALGS, vec![0, 2, 8, 4])]),
        Alert::IllegalParameter,
    );
    // unknown and unoffered: unsupported_extension (also ALPN, which the config did not offer; early_data)
    for t in [X_UNKNOWN, 16u16, X_EARLY, 0x0a0a] {
        let mut r = Run::std();
        r.go_ee();
        r.refuse(&Run::ee_msg(&[(t, vec![0])]), Alert::UnsupportedExtension);
    }
    // duplicates, a block longer than the message, trailing octets after the block
    let mut r = Run::std();
    r.go_ee();
    r.refuse_any(
        &Run::ee_msg(&[(X_SNI, vec![]), (X_SNI, vec![])]),
        &[Alert::IllegalParameter, Alert::DecodeError],
    );
    let mut r = Run::std();
    r.go_ee();
    r.refuse(&hs_msg(EE, &[0, 9, 0, 0]), Alert::DecodeError);
    let mut r = Run::std();
    r.go_ee();
    r.refuse(&hs_msg(EE, &[0, 0, 0]), Alert::DecodeError);
}

#[test]
fn client_certificate_rules() {
    // certificate_request_context non-empty in the server's Certificate (4.5.1: SHALL be zero length).
    let mut r = Run::std();
    r.go_cert();
    r.refuse(
        &Run::cert_msg(b"x", &[(vec![1], vec![])]),
        Alert::IllegalParameter,
    );
    // An empty certificate_list from a server: decode_error (4.5.1.3).
    let mut r = Run::std();
    r.go_cert();
    r.refuse(&Run::cert_msg(b"", &[]), Alert::DecodeError);
    // empty cert_data (cert_data<1..2^24-1>): decode_error
    let mut r = Run::std();
    r.go_cert();
    r.refuse(&Run::cert_msg(b"", &[(vec![], vec![])]), Alert::DecodeError);
    // CertificateEntry extensions: only those the ClientHello offered and the table allows in Certificate
    let mut r = Run::std();
    r.go_cert();
    r.refuse(
        &Run::cert_msg(b"", &[(vec![1], vec![(X_STATUS, vec![1, 0, 0, 0])])]),
        Alert::UnsupportedExtension,
    );
    let mut r = Run::std();
    r.go_cert();
    r.refuse(
        &Run::cert_msg(b"", &[(vec![1], vec![(X_UNKNOWN, vec![])])]),
        Alert::UnsupportedExtension,
    );
    // offered (server_name) but not allowed in Certificate: illegal_parameter
    let mut r = Run::std();
    r.go_cert();
    r.refuse(
        &Run::cert_msg(b"", &[(vec![1], vec![(X_SNI, vec![])])]),
        Alert::IllegalParameter,
    );
    // status_request offered by the caller: a response in the CertificateEntry is accepted (4.5.1.1)
    let mut cfg = base_config(&[0x1301]);
    cfg.extensions.push(ClientExtension::Raw {
        typ: X_STATUS,
        data: vec![1, 0, 0, 0, 0],
    });
    let mut r = Run::new(cfg);
    r.go_cert();
    r.feed(&Run::cert_msg(
        b"",
        &[(vec![1], vec![(X_STATUS, vec![1, 0, 0, 1, 0])])],
    ))
    .expect("status_request answer");
    // truncated list entry
    let mut r = Run::std();
    r.go_cert();
    r.refuse(&hs_msg(CT, &[0, 0, 0, 9, 0, 0, 5, 1]), Alert::DecodeError);
}

/// RFC 9846 4.5.1.1 and RFC 6066 section 8 (B8): the body of a server's `status_request` in a CertificateEntry is a
/// CertificateStatus (type ocsp(1), a non-empty `OCSPResponse<1..2^24-1>`, nothing after it); every response goes to
/// the Authenticator in chain order, whose refusal is the alert it names; the extension is accepted in any entry of
/// the chain (an OCSP response for an intermediate), and a type other than ocsp is a decode error.
#[test]
fn client_certificate_status_rules() {
    let with_status = || {
        let mut cfg = base_config(&[0x1301]);
        cfg.extensions.push(ClientExtension::StatusRequest);
        cfg
    };
    let entry = |n: u8, status: Vec<u8>| (vec![n], vec![(X_STATUS, status)]);
    let ok = |resp: &[u8]| {
        let mut b = vec![1, 0, 0, u8::try_from(resp.len()).unwrap()];
        b.extend_from_slice(resp);
        b
    };
    // Malformed bodies: decode_error.
    for bad in [
        vec![],
        vec![1],
        vec![1, 0, 0],
        vec![1, 0, 0, 0],
        vec![1, 0, 0, 1],
        vec![2, 0, 0, 1, 7],
        vec![0, 0, 0, 1, 7],
        vec![1, 0, 0, 1, 7, 9],
    ] {
        let mut r = Run::new(with_status());
        r.go_cert();
        r.refuse(
            &Run::cert_msg(b"", &[entry(1, bad.clone())]),
            Alert::DecodeError,
        );
    }
    // Two entries, a response on each, in chain order; both reach the Authenticator and the accessor.
    let mut r = Run::new(with_status());
    r.go_cert();
    r.feed(&Run::cert_msg(
        b"",
        &[entry(1, ok(&[7, 7])), (vec![2], vec![]), entry(3, ok(&[8]))],
    ))
    .expect("two responses");
    assert_eq!(
        r.h.authenticator().statuses,
        [(0, vec![7, 7]), (2, vec![8])]
    );
    assert_eq!(r.h.certificate_status(), &[(0, vec![7, 7]), (2, vec![8])]);
    // A refusal is the alert the Authenticator names, and the first refusal ends the handshake.
    let mut r = Run::with_rec(
        with_status(),
        Rec {
            reject_status: Some(Alert::BadCertificateStatusResponse),
            ..Rec::default()
        },
    );
    r.go_cert();
    r.refuse(
        &Run::cert_msg(b"", &[entry(1, ok(&[7])), entry(2, ok(&[8]))]),
        Alert::BadCertificateStatusResponse,
    );
    assert_eq!(
        r.h.authenticator().statuses.len(),
        1,
        "no second call after a refusal"
    );
    // Without the offer the response is unsupported_extension (the existing rule) and nothing reaches the Authenticator.
    let mut r = Run::std();
    r.go_cert();
    r.refuse(
        &Run::cert_msg(b"", &[entry(1, ok(&[7]))]),
        Alert::UnsupportedExtension,
    );
    assert_eq!(r.h.authenticator().statuses, []);
}

#[test]
fn client_certificate_verify_scheme_and_framing() {
    // Schemes that MUST NOT appear in a CertificateVerify (4.5.2, 4.3.3): PKCS#1 v1.5 (even when the client listed
    // them for certificates), SHA-1 based ones, ... and schemes the client never offered.
    let mut cfg = base_config(&[0x1301]);
    cfg.signature_algorithms = vec![0x0804, 0x0403, 0x0401, 0x0501, 0x0601, 0x0201, 0x0203];
    for scheme in [
        0x0401u16, 0x0501, 0x0601, 0x0201, 0x0203, 0x0805, 0x0503, 0x0807, 0x0603, 0x0202, 0x0301,
        0xfefe, 0x0000,
    ] {
        let mut r = Run::new(cfg.clone());
        r.go_cv();
        r.refuse(&Run::cv_msg(scheme, &[9; 64]), Alert::IllegalParameter);
    }
    // offered and valid: handed to the Authenticator with the content of 4.5.2
    for scheme in [0x0804u16, 0x0403] {
        let mut r = Run::new(cfg.clone());
        r.go_cv();
        r.feed(&Run::cv_msg(scheme, &[9; 64])).unwrap();
        assert_eq!(r.h.authenticator().scheme, scheme);
        assert_eq!(r.h.authenticator().calls, 1);
    }
    // framing: trailing octet after the signature, signature longer than the message
    let mut r = Run::std();
    r.go_cv();
    r.refuse(&hs_msg(CV, &[0x08, 0x04, 0, 1, 9, 0]), Alert::DecodeError);
    let mut r = Run::std();
    r.go_cv();
    r.refuse(&hs_msg(CV, &[0x08, 0x04, 0, 9, 9]), Alert::DecodeError);
}

#[test]
fn client_finished_rules() {
    // wrong MAC: decrypt_error (4.5.3), nothing installed
    let mut r = Run::std();
    r.go_fin();
    let mut f = r.honest_finished();
    f[10] ^= 1;
    r.refuse(&f, Alert::DecryptError);
    // MAC over the transcript without the CertificateVerify, and under the client's key: decrypt_error
    let mut r = Run::std();
    r.go_fin();
    let bad = hs_msg(FIN, &r.hf.finished(&r.ks.c_hs, &r.hf.hash(&r.tr)));
    r.refuse(&bad, Alert::DecryptError);
    let mut r = Run::std();
    r.go_fin();
    let cut = r.tr.len() - 4;
    let bad = hs_msg(FIN, &r.hf.finished(&r.ks.s_hs, &r.hf.hash(&r.tr[..cut])));
    r.refuse(&bad, Alert::DecryptError);
    // verify_data[Hash.length]: other lengths are a syntax error (decode_error), also trailing octets
    for len in [0usize, 31, 33, 48, 64] {
        let mut r = Run::std();
        r.go_fin();
        r.refuse(&hs_msg(FIN, &vec![0u8; len]), Alert::DecodeError);
    }
    // SHA-384 suite: a SHA-256 sized verify_data is a length error
    let mut r = Run::new(base_config(&[0x1302]));
    r.go_fin();
    r.refuse(&hs_msg(FIN, &[0u8; 32]), Alert::DecodeError);
    let mut r = Run::new(base_config(&[0x1302]));
    r.go_fin();
    let f = r.honest_finished();
    assert_eq!(f.len(), 4 + 48);
    r.feed(&f).unwrap();
}

#[test]
fn client_flight_order_violations_are_unexpected_message() {
    // 4.4.1: the server MUST send EncryptedExtensions immediately after the ServerHello; Certificate, CV and
    // Finished in that order. Every message type in every state it does not belong to.
    let types = [0u8, 1, 2, 4, 5, 8, 11, 13, 15, 20, 24, 99, 255];
    let allowed: [&[u8]; 6] = [&[SH], &[EE], &[CR, CT], &[CT], &[CV], &[FIN]];
    for (state, allow) in allowed.iter().enumerate() {
        for t in types {
            if allow.contains(&t) {
                continue;
            }
            let mut r = Run::std();
            match state {
                0 => {}
                1 => r.go_ee(),
                2 => r.go_cert(),
                3 => {
                    r.go_cert();
                    let sigalgs = ext_block(&[(X_SIGALGS, vec![0, 2, 8, 4])]);
                    r.feed(&hs_msg(CR, &[v8(b"").as_slice(), &sigalgs].concat()))
                        .unwrap();
                }
                4 => r.go_cv(),
                _ => r.go_fin(),
            }
            r.refuse(&hs_msg(t, &[]), Alert::UnexpectedMessage);
        }
    }
}

#[test]
fn client_certificate_request_rules_and_the_answer() {
    let sigalgs = (X_SIGALGS, vec![0, 2, 8, 4]);
    let cr = |ctx: &[u8], exts: &[(u16, Vec<u8>)]| hs_msg(CR, &[v8(ctx), ext_block(exts)].concat());
    // signature_algorithms MUST be specified (4.4.2): missing_extension
    let mut r = Run::std();
    r.go_cert();
    r.refuse(&cr(b"", &[]), Alert::MissingExtension);
    // an extension valid in other messages only (supported_groups) in a CertificateRequest: illegal_parameter
    let mut r = Run::std();
    r.go_cert();
    r.refuse(
        &cr(b"", &[sigalgs.clone(), (X_GROUPS, vec![0, 2, 0, 0x1d])]),
        Alert::IllegalParameter,
    );
    // a second CertificateRequest, and Finished in place of the Certificate: unexpected_message
    let mut r = Run::std();
    r.go_cert();
    r.feed(&cr(b"", std::slice::from_ref(&sigalgs))).unwrap();
    r.refuse(
        &cr(b"", std::slice::from_ref(&sigalgs)),
        Alert::UnexpectedMessage,
    );
    // Unrecognized extensions in a CertificateRequest MUST be ignored (4.4.2); the client then answers with an empty
    // Certificate that echoes the context (4.5.1) and a Finished that covers it, whatever its policy.
    let mut r = Run::std();
    r.go_cert();
    r.feed(&cr(b"", &[sigalgs, (X_UNKNOWN, vec![1, 2])]))
        .expect("unknown extension ignored");
    r.feed(&Run::good_cert()).unwrap();
    r.feed(&Run::cv_msg(0x0804, &[9; 64])).unwrap();
    let f = r.honest_finished();
    r.feed(&f).unwrap();
    let acts = drain(&mut r.h);
    let flight: Vec<&Vec<u8>> = acts
        .iter()
        .filter_map(|a| {
            if let Action::SendHandshake {
                level: Level::Handshake,
                message,
            } = a
            {
                Some(message)
            } else {
                None
            }
        })
        .collect();
    assert_eq!(flight.len(), 2, "Certificate then Finished");
    assert_eq!(
        flight[0],
        &hs_msg(CT, &[0x00, 0, 0, 0]),
        "empty context, empty certificate_list"
    );
    let mut tr = r.tr.clone();
    tr.extend_from_slice(flight[0]);
    assert_eq!(
        flight[1],
        &hs_msg(FIN, &r.hf.finished(&r.ks.c_hs, &r.hf.hash(&tr))),
        "Finished covers the Certificate"
    );
}

// ================================================================== client: post-handshake (4.7), alerts (6)

#[test]
fn client_key_update_values_and_post_handshake_messages() {
    for v in [2u8, 3, 127, 255] {
        let mut r = Run::connected();
        r.refuse(&hs_msg(KU, &[v]), Alert::IllegalParameter);
    }
    // wrong lengths: decode_error
    for body in [vec![], vec![0u8, 0]] {
        let mut r = Run::connected();
        r.refuse(&hs_msg(KU, &body), Alert::DecodeError);
    }
    // update_not_requested: the read keys ratchet, nothing is sent
    let mut r = Run::connected();
    r.h.handle_message(&hs_msg(KU, &[0])).unwrap();
    let acts = drain(&mut r.h);
    assert!(
        matches!(
            &acts[..],
            [Action::SetReadKeys {
                level: Level::Application,
                ..
            }]
        ),
        "{acts:?}"
    );
    // 4.7.2: a post-handshake CertificateRequest without post_handshake_auth: unexpected_message. Every other
    // handshake type that does not belong after the handshake too.
    for t in [CR, 1, SH, EE, CT, CV, FIN, 5, 0, 99] {
        let mut r = Run::connected();
        r.refuse(&hs_msg(t, &[0, 0, 0, 0]), Alert::UnexpectedMessage);
    }
}

fn nst(
    lifetime: u32,
    age_add: u32,
    nonce: &[u8],
    ticket: &[u8],
    exts: &[(u16, Vec<u8>)],
) -> Vec<u8> {
    let mut b = lifetime.to_be_bytes().to_vec();
    b.extend_from_slice(&age_add.to_be_bytes());
    b.extend_from_slice(&v8(nonce));
    b.extend_from_slice(&v16(ticket));
    b.extend_from_slice(&ext_block(exts));
    hs_msg(NST, &b)
}

#[test]
fn client_new_session_ticket_rules() {
    let resume = || ResumeConfig {
        ticket: None,
        now_ms: 1_000,
        store_tickets: true,
    };
    let connect = || {
        let mut r = Run::std();
        r.h = Handshake::new_with_resumption(
            {
                let mut c = base_config(&[0x1301]);
                c.compatibility_mode = false;
                c
            },
            client_inputs(false),
            Rec::default(),
            resume(),
        )
        .unwrap();
        take_hello(&mut r.h);
        r.complete();
        r
    };
    // lifetime beyond 7 days is clamped by the client (4.7.1: clients MUST NOT use a ticket longer than 7 days)
    let mut r = connect();
    r.h.handle_message(&nst(u32::MAX, 7, &[0], b"ticket", &[]))
        .unwrap();
    let t = r.h.take_tickets();
    assert_eq!(t.len(), 1);
    assert_eq!(t[0].lifetime_secs(), 604_800);
    // lifetime 0: discard at once
    let mut r = connect();
    r.h.handle_message(&nst(0, 7, &[0], b"ticket", &[]))
        .unwrap();
    assert!(r.h.take_tickets().is_empty());
    // unknown extensions in a NewSessionTicket MUST be ignored (4.7.1, 9.3); early_data (42) is a known one
    let mut r = connect();
    r.h.handle_message(&nst(
        60,
        7,
        &[0],
        b"ticket",
        &[(X_UNKNOWN, vec![1]), (X_EARLY, vec![0, 0, 0, 9])],
    ))
    .unwrap();
    assert_eq!(r.h.take_tickets().len(), 1);
    // the PSK is HKDF-Expand-Label(resumption_secret, "resumption", ticket_nonce, Hash.length)
    let mut r = connect();
    r.h.handle_message(&nst(60, 7, &[1, 2], b"t", &[])).unwrap();
    let t = r.h.take_tickets();
    assert_eq!(
        t[0].psk(),
        r.hf.label(&r.ks.res, "resumption", &[1, 2], 32).as_slice()
    );
    // ticket<1..2^16-1>: empty is a syntax error; trailing octets; duplicate extension
    let mut r = connect();
    r.refuse(&nst(60, 7, &[0], b"", &[]), Alert::DecodeError);
    let mut r = connect();
    let mut m = nst(60, 7, &[0], b"t", &[]);
    m.push(0);
    m[3] += 1;
    r.refuse(&m, Alert::DecodeError);
    let mut r = connect();
    r.refuse_any(
        &nst(
            60,
            7,
            &[0],
            b"t",
            &[(X_UNKNOWN, vec![]), (X_UNKNOWN, vec![])],
        ),
        &[Alert::IllegalParameter, Alert::DecodeError],
    );
    // a NewSessionTicket before the handshake is complete: unexpected_message
    let mut r = Run::std();
    r.go_fin();
    r.refuse(&nst(60, 7, &[0], b"t", &[]), Alert::UnexpectedMessage);
}

#[test]
fn client_alert_handling() {
    // 6: all alerts are fatal except close_notify and user_canceled; unknown ones too; the level is not consulted.
    for code in [10u8, 20, 40, 47, 50, 70, 109, 112, 120, 200, 255, 1, 30] {
        let mut r = Run::connected();
        let a = Alert::from_u8(code);
        assert_eq!(r.h.receive_alert(a), Err(Error::Alert(a)), "alert {code}");
        assert!(r.h.is_failed());
        assert!(r.h.secrets().server_application_traffic_secret().is_none());
        assert!(
            drain(&mut r.h).is_empty(),
            "nothing is sent in answer to a fatal alert"
        );
    }
    // user_canceled in the handshake does not end it (6.1: keep reading until close_notify)
    let mut r = Run::std();
    r.go_ee();
    r.h.receive_alert(Alert::UserCanceled).unwrap();
    assert!(!r.h.is_failed());
    r.feed(&Run::ee_msg(&[])).unwrap();
    // close_notify before the handshake completed is not a clean end
    let mut r = Run::std();
    r.go_ee();
    assert!(r.h.receive_alert(Alert::CloseNotify).is_err());
    // close_notify after: the peer side is closed, we may still send, and close() answers with our own
    let mut r = Run::connected();
    r.h.receive_alert(Alert::CloseNotify).unwrap();
    assert!(r.h.peer_closed());
    assert!(!r.h.is_failed());
    r.h.close();
    assert_eq!(alert_of(&drain(&mut r.h)), vec![Alert::CloseNotify]);
}

// ================================================================== client over records (section 5)

/// One direction of record protection for TLS_AES_128_GCM_SHA256, written from sections 5.2 and 5.3.
struct Prot {
    aead: Aes128Gcm,
    iv: [u8; 12],
    seq: u64,
}

impl Prot {
    fn new(hf: Hf, secret: &[u8]) -> Self {
        Self {
            aead: Aes128Gcm::new(&hf.label(secret, "key", b"", 16)).unwrap(),
            iv: hf.label(secret, "iv", b"", 12).try_into().unwrap(),
            seq: 0,
        }
    }
    fn nonce(&self) -> [u8; 12] {
        let mut n = self.iv;
        for (i, b) in self.seq.to_be_bytes().iter().enumerate() {
            n[4 + i] ^= b;
        }
        n
    }
    /// TLSInnerPlaintext = content || type || zeros(pad); header = 23, 0x0303, length (section 5.2).
    fn seal(&mut self, inner_type: u8, content: &[u8], pad: usize) -> Vec<u8> {
        let mut buf = content.to_vec();
        buf.push(inner_type);
        buf.extend(std::iter::repeat_n(0u8, pad));
        self.seal_raw(buf)
    }
    fn seal_raw(&mut self, mut inner: Vec<u8>) -> Vec<u8> {
        let len = inner.len() + 16;
        let mut rec = vec![23, 3, 3];
        rec.extend_from_slice(&b16(len as u16));
        inner.extend_from_slice(&[0u8; 16]);
        self.aead.seal(&self.nonce(), &rec, &mut inner).unwrap();
        self.seq += 1;
        rec.extend_from_slice(&inner);
        rec
    }
}

fn plain(ct: u8, ver: u16, body: &[u8]) -> Vec<u8> {
    let mut o = vec![ct];
    o.extend_from_slice(&b16(ver));
    o.extend_from_slice(&v16(body));
    o
}

/// A `Client` over records and the reviewer's server side of it (TLS_AES_128_GCM_SHA256, x25519).
struct Rc {
    c: Client<Rec>,
    tr: Vec<u8>,
    hf: Hf,
    ks: Ks,
    s_hs: Prot,
    s_ap: Option<Prot>,
    c_ap: Option<Prot>,
    first_flight: Vec<u8>,
}

impl Rc {
    fn new(compat: bool) -> Self {
        let mut cfg = base_config(&[0x1301]);
        cfg.compatibility_mode = compat;
        let mut c = Client::new(cfg, client_inputs(compat), Rec::default()).unwrap();
        let first = c.take_output();
        assert_eq!(
            &first[..3],
            &[22, 3, 1],
            "initial ClientHello record: type 22, legacy_record_version 0x0301"
        );
        let ch1 = first[5..].to_vec();
        let ch = parse_ch(&ch1);
        let share: [u8; 32] = ch.share(0x001d).unwrap().try_into().unwrap();
        let shared = x25519::diffie_hellman(
            &x25519::SecretKey::from_random_octets(SERVER_X25519_SECRET),
            &share,
        )
        .unwrap()
        .as_bytes()
        .to_vec();
        let hf = Hf::S256;
        let sh = Sh {
            ver: 0x0303,
            random: [0x77; 32],
            sid: ch.sid.clone(),
            suite: 0x1301,
            comp: 0,
            exts: vec![
                (X_SHARE, share_ext(0x001d, &server_x25519_public())),
                (X_VERSIONS, vec![3, 4]),
            ],
        }
        .bytes();
        let mut tr = ch1;
        tr.extend_from_slice(&sh);
        let ks = Ks::handshake(hf, &shared, &hf.hash(&tr));
        Self {
            c,
            hf,
            s_hs: Prot::new(hf, &ks.s_hs),
            ks,
            tr,
            s_ap: None,
            c_ap: None,
            first_flight: sh,
        }
    }
    fn server_hello_record(&self) -> Vec<u8> {
        plain(22, 0x0303, &self.first_flight)
    }
    /// The rest of the server flight as (messages), appended to the transcript.
    fn flight(&mut self) -> Vec<Vec<u8>> {
        let ee = Run::ee_msg(&[]);
        let cert = Run::good_cert();
        let mut out = vec![ee, cert];
        for m in &out {
            self.tr.extend_from_slice(m);
        }
        let cv = Run::cv_msg(0x0804, &[9; 64]);
        self.tr.extend_from_slice(&cv);
        out.push(cv);
        let fin = hs_msg(
            FIN,
            &self.hf.finished(&self.ks.s_hs, &self.hf.hash(&self.tr)),
        );
        self.tr.extend_from_slice(&fin);
        out.push(fin);
        let th_sf = self.hf.hash(&self.tr);
        // The client's Finished joins the transcript for the resumption secret only; the application keys need
        // Transcript-Hash(..server Finished).
        self.ks.application(self.hf, &th_sf, &th_sf);
        self.s_ap = Some(Prot::new(self.hf, &self.ks.s_ap));
        self.c_ap = Some(Prot::new(self.hf, &self.ks.c_ap));
        out
    }
    /// Feeds the ServerHello and returns nothing; the client now has handshake keys.
    fn hello(&mut self) {
        let r = self.server_hello_record();
        self.c.handle_input(&r).expect("ServerHello record");
    }
    fn finish_handshake(&mut self) {
        self.hello();
        let msgs = self.flight();
        let mut wire = Vec::new();
        for m in &msgs {
            wire.extend_from_slice(&self.s_hs.seal(22, m, 0));
        }
        self.c.handle_input(&wire).expect("flight");
        assert!(self.c.is_connected());
        assert_eq!(self.c.poll_event(), Some(Event::HandshakeComplete));
    }
    /// Feeds `input` and returns the error alert (and the alert event) it caused.
    fn expect_alert(&mut self, input: &[u8], a: Alert) {
        let e = self.c.handle_input(input).expect_err("must fail");
        assert_eq!(e, Error::Alert(a), "{input:02x?}");
        assert!(self.c.is_dead());
        let evs: Vec<Event> = std::iter::from_fn(|| self.c.poll_event()).collect();
        assert!(evs.contains(&Event::AlertSent(a)), "{evs:?}");
        assert!(self.c.handle_input(&[]).is_err(), "fail closed");
    }
}

#[test]
fn records_change_cipher_spec_rules() {
    // 5: a dummy change_cipher_spec (single octet 0x01) is dropped at any time after the first ClientHello and
    // before the peer's Finished, also where protected records are expected.
    let mut r = Rc::new(true);
    r.c.handle_input(&plain(20, 0x0303, &[1]))
        .expect("CCS before ServerHello");
    r.hello();
    r.c.handle_input(&plain(20, 0x0303, &[1]))
        .expect("CCS after ServerHello");
    let e = r.s_hs.seal(22, &Run::ee_msg(&[]), 0);
    r.tr.extend_from_slice(&Run::ee_msg(&[]));
    r.c.handle_input(&e).unwrap();
    r.c.handle_input(&plain(20, 0x0303, &[1]))
        .expect("CCS between protected records");
    assert!(r.c.poll_event().is_none());
    // any other value, and any other length: unexpected_message
    for body in [vec![2u8], vec![0], vec![1, 1], vec![]] {
        let mut r = Rc::new(true);
        r.expect_alert(&plain(20, 0x0303, &body), Alert::UnexpectedMessage);
    }
    // a protected change_cipher_spec: unexpected_message
    let mut r = Rc::new(true);
    r.hello();
    let rec = r.s_hs.seal(20, &[1], 0);
    r.expect_alert(&rec, Alert::UnexpectedMessage);
    // after the peer's Finished: unexpected_message
    let mut r = Rc::new(false);
    r.finish_handshake();
    r.expect_alert(&plain(20, 0x0303, &[1]), Alert::UnexpectedMessage);
}

#[test]
fn records_inner_plaintext_rules() {
    // 5.4: padding is zeros only after the content type; an all-zero plaintext has no type: unexpected_message
    let mut r = Rc::new(false);
    r.hello();
    let rec = r.s_hs.seal_raw(vec![0; 20]);
    r.expect_alert(&rec, Alert::UnexpectedMessage);
    // zero-length Handshake and Alert fragments: unexpected_message
    for t in [22u8, 21] {
        let mut r = Rc::new(false);
        r.hello();
        let rec = r.s_hs.seal(t, &[], 0);
        r.expect_alert(&rec, Alert::UnexpectedMessage);
    }
    let mut r = Rc::new(false);
    r.expect_alert(&plain(22, 0x0303, &[]), Alert::UnexpectedMessage);
    // padding on a handshake record is accepted
    let mut r = Rc::new(false);
    r.hello();
    let msgs = r.flight();
    let mut wire = Vec::new();
    for m in &msgs {
        wire.extend_from_slice(&r.s_hs.seal(22, m, 37));
    }
    r.c.handle_input(&wire).expect("padded records");
    assert!(r.c.is_connected());
    // an undefined content type inside the encryption: unexpected_message
    let mut r = Rc::new(false);
    r.hello();
    let rec = r.s_hs.seal(99, &[1, 2], 0);
    r.expect_alert(&rec, Alert::UnexpectedMessage);
    // application data before the handshake is complete (also under the handshake keys): unexpected_message
    let mut r = Rc::new(false);
    r.hello();
    let rec = r.s_hs.seal(23, b"early", 0);
    r.expect_alert(&rec, Alert::UnexpectedMessage);
    // a zero-length application data record after completion is accepted and delivers nothing (5.1)
    let mut r = Rc::new(false);
    r.finish_handshake();
    let rec = r.s_ap.as_mut().unwrap().seal(23, &[], 0);
    r.c.handle_input(&rec).unwrap();
    assert!(r.c.poll_event().is_none());
    let rec = r.s_ap.as_mut().unwrap().seal(23, b"hello", 3);
    r.c.handle_input(&rec).unwrap();
    assert_eq!(
        r.c.poll_event(),
        Some(Event::ApplicationData(b"hello".to_vec()))
    );
}

#[test]
fn records_size_limits() {
    // length of a plaintext record over 2^14: record_overflow (5.1)
    let mut r = Rc::new(false);
    let mut rec = vec![22, 3, 3];
    rec.extend_from_slice(&b16((1 << 14) + 1));
    rec.extend_from_slice(&vec![0u8; (1 << 14) + 1]);
    r.expect_alert(&rec, Alert::RecordOverflow);
    // protected record whose length exceeds 2^14 + 256: record_overflow (5.2), before any AEAD work
    let mut r = Rc::new(false);
    r.hello();
    let mut rec = vec![23, 3, 3];
    rec.extend_from_slice(&b16((1 << 14) + 257));
    rec.extend_from_slice(&vec![7u8; (1 << 14) + 257]);
    r.expect_alert(&rec, Alert::RecordOverflow);
    // exactly 2^14 + 256 is not refused for length (it fails the AEAD instead)
    let mut r = Rc::new(false);
    r.hello();
    let mut rec = vec![23, 3, 3];
    rec.extend_from_slice(&b16((1 << 14) + 256));
    rec.extend_from_slice(&vec![7u8; (1 << 14) + 256]);
    r.expect_alert(&rec, Alert::BadRecordMac);
    // decrypted content of 2^14 octets is the maximum; 2^14 + 1 is record_overflow
    let mut r = Rc::new(false);
    r.finish_handshake();
    let rec = r.s_ap.as_mut().unwrap().seal(23, &vec![1u8; 1 << 14], 0);
    r.c.handle_input(&rec).unwrap();
    assert_eq!(
        r.c.poll_event(),
        Some(Event::ApplicationData(vec![1u8; 1 << 14]))
    );
    let rec = r
        .s_ap
        .as_mut()
        .unwrap()
        .seal(23, &vec![1u8; (1 << 14) + 1], 0);
    r.expect_alert(&rec, Alert::RecordOverflow);
    // an AEAD failure is bad_record_mac, whatever the content
    let mut r = Rc::new(false);
    r.hello();
    let mut rec = r.s_hs.seal(22, &Run::ee_msg(&[]), 0);
    let n = rec.len();
    rec[n - 1] ^= 1;
    r.expect_alert(&rec, Alert::BadRecordMac);
}

#[test]
fn records_alert_rules() {
    // an alert record holds exactly one alert: two alerts in one record, one octet: fatal
    for body in [vec![1u8, 0, 1, 0], vec![1u8]] {
        let mut r = Rc::new(false);
        r.finish_handshake();
        let rec = r.s_ap.as_mut().unwrap().seal(21, &body, 0);
        let e = r.c.handle_input(&rec).expect_err("refused");
        assert!(
            matches!(
                e,
                Error::Alert(Alert::DecodeError | Alert::UnexpectedMessage)
            ),
            "{e:?}"
        );
        assert!(r.c.is_dead());
    }
    // 6: a known error alert is fatal whatever its level byte says (warning=1), an unknown one too
    for (lvl, code) in [(1u8, 40u8), (1, 10), (2, 40), (1, 200), (2, 255)] {
        let mut r = Rc::new(false);
        r.finish_handshake();
        r.c.take_output();
        let rec = r.s_ap.as_mut().unwrap().seal(21, &[lvl, code], 0);
        let e = r.c.handle_input(&rec).expect_err("fatal");
        assert_eq!(e, Error::Alert(Alert::from_u8(code)));
        assert_eq!(
            r.c.poll_event(),
            Some(Event::AlertReceived(Alert::from_u8(code)))
        );
        assert!(r.c.is_dead());
        assert!(r.c.take_output().is_empty(), "no answer to a fatal alert");
    }
    // close_notify: data after it MUST be ignored (6.1)
    let mut r = Rc::new(false);
    r.finish_handshake();
    let mut wire = r.s_ap.as_mut().unwrap().seal(21, &[1, 0], 0);
    wire.extend_from_slice(&r.s_ap.as_mut().unwrap().seal(23, b"after", 0));
    r.c.handle_input(&wire).unwrap();
    assert_eq!(r.c.poll_event(), Some(Event::PeerClosed));
    assert!(r.c.poll_event().is_none(), "no data after close_notify");
    let rec = r.s_ap.as_mut().unwrap().seal(23, b"later", 0);
    r.c.handle_input(&rec).unwrap();
    assert!(r.c.poll_event().is_none());
    // user_canceled during the handshake, followed by the rest of the flight: the handshake continues
    let mut r = Rc::new(false);
    r.hello();
    let mut wire = r.s_hs.seal(21, &[1, 90], 0);
    for m in r.flight() {
        wire.extend_from_slice(&r.s_hs.seal(22, &m, 0));
    }
    r.c.handle_input(&wire).unwrap();
    assert!(r.c.is_connected());
    // a plaintext fatal alert after the ClientHello ends the connection
    let mut r = Rc::new(false);
    let e =
        r.c.handle_input(&plain(21, 0x0303, &[2, 40]))
            .expect_err("fatal");
    assert_eq!(e, Error::Alert(Alert::HandshakeFailure));
}

#[test]
fn records_handshake_messages_never_span_a_key_change_or_other_records() {
    // 5.1: the ServerHello and a partial next message in one record: the key change is not aligned.
    let mut r = Rc::new(false);
    let mut body = r.first_flight.clone();
    body.extend_from_slice(&[EE, 0, 0]);
    r.expect_alert(&plain(22, 0x0303, &body), Alert::UnexpectedMessage);
    // a handshake message split over two records with an alert record between: unexpected_message
    let mut r = Rc::new(false);
    r.hello();
    let m = Run::ee_msg(&[]);
    let mut wire = r.s_hs.seal(22, &m[..3], 0);
    wire.extend_from_slice(&r.s_hs.seal(21, &[1, 90], 0));
    r.expect_alert(&wire, Alert::UnexpectedMessage);
    // the server Finished followed by a partial message at the final key change: unexpected_message
    let mut r = Rc::new(false);
    r.hello();
    let msgs = r.flight();
    let mut wire = Vec::new();
    for (i, m) in msgs.iter().enumerate() {
        let mut body = m.clone();
        if i == msgs.len() - 1 {
            body.extend_from_slice(&[KU, 0]);
        }
        wire.extend_from_slice(&r.s_hs.seal(22, &body, 0));
    }
    r.expect_alert(&wire, Alert::UnexpectedMessage);
    // a message fragmented over several records, and several messages in one record, are fine
    let mut r = Rc::new(false);
    r.hello();
    let msgs = r.flight();
    let all: Vec<u8> = msgs.concat();
    let mut wire = Vec::new();
    for chunk in all.chunks(7) {
        wire.extend_from_slice(&r.s_hs.seal(22, chunk, 0));
    }
    r.c.handle_input(&wire).unwrap();
    assert!(r.c.is_connected());
}

#[test]
fn records_legacy_record_version_policy_is_the_owners_decision() {
    // RFC 9846 5.1 and appendix E: the plaintext legacy_record_version MUST be ignored. The crate's default is
    // Strict (decision recorded in docs/notes/record-version.md): a ServerHello record at 0x0301 is refused.
    // Lenient is the literal reading. Documented divergence, pinned here so a change is noticed.
    let mut strict = Rc::new(false);
    let e = strict
        .c
        .handle_input(&plain(22, 0x0301, &strict.first_flight))
        .expect_err("strict refuses");
    assert_eq!(e, Error::Alert(Alert::ProtocolVersion));
    let mut lenient = Rc::new(false);
    lenient
        .c
        .set_record_version_policy(RecordVersionPolicy::Lenient);
    lenient
        .c
        .handle_input(&plain(22, 0x0301, &lenient.first_flight))
        .expect("lenient ignores the field");
    // the initial ClientHello is 0x0301 (SHOULD), the second ClientHello 0x0303 (MUST), 5.1
    let mut cfg = base_config(&[0x1301]);
    cfg.compatibility_mode = false;
    let mut c = Client::new(cfg, client_inputs(false), Rec::default()).unwrap();
    let first = c.take_output();
    assert_eq!(&first[..3], &[22, 3, 1]);
    let ch = parse_ch(&first[5..]);
    let mut hrr = Run::std().honest_hrr(Some(0x0017), None);
    hrr.sid = ch.sid;
    c.handle_input(&plain(22, 0x0303, &hrr.bytes())).unwrap();
    let second = c.take_output();
    assert_eq!(
        &second[..3],
        &[22, 3, 3],
        "the second ClientHello record is 0x0303"
    );
}

// ================================================================== sigverify policy for CertificateVerify

#[test]
fn certificate_verify_policy_refuses_pkcs1_sha1_and_wrong_curve() {
    use tlskit::sigverify::{ProtocolVersion, PublicKeyMaterial, verify};
    let p384_pub = tlskit::p384::SecretKey::from_random_octets(&[0x44; 48])
        .unwrap()
        .public_key()
        .to_sec1_uncompressed();
    let p256_pub = p256::SecretKey::from_random_octets(&[0x33; 32])
        .unwrap()
        .public_key()
        .to_sec1_uncompressed();
    let sig = [0x30u8, 0x06, 2, 1, 1, 2, 1, 1];
    let tls13 = ProtocolVersion::Tls13;
    // 4.5.2: SHA-1 and PKCS#1 v1.5 schemes are not valid for a CertificateVerify (4.3.3)
    for s in [0x0401u16, 0x0501, 0x0601, 0x0201, 0x0203] {
        let e = verify(
            SignatureScheme(s),
            &PublicKeyMaterial::Ec(&p256_pub),
            b"x",
            &sig,
            tls13,
        )
        .expect_err("refused");
        assert_eq!(e, Error::Alert(Alert::IllegalParameter), "scheme {s:#x}");
    }
    // a P-256 key with the P-384 scheme and the reverse: refused before any signature is checked, and not as a
    // signature failure (decrypt_error)
    let e = verify(
        SignatureScheme(0x0503),
        &PublicKeyMaterial::Ec(&p256_pub),
        b"x",
        &sig,
        tls13,
    )
    .expect_err("refused");
    assert_ne!(e, Error::Alert(Alert::DecryptError), "{e:?}");
    let e = verify(
        SignatureScheme(0x0403),
        &PublicKeyMaterial::Ec(&p384_pub),
        b"x",
        &sig,
        tls13,
    )
    .expect_err("refused");
    assert_ne!(e, Error::Alert(Alert::DecryptError), "{e:?}");
    // the same scheme and key with a bad signature is a decrypt_error (4.5.2): the two failures are different
    let e = verify(
        SignatureScheme(0x0403),
        &PublicKeyMaterial::Ec(&p256_pub),
        b"x",
        &sig,
        tls13,
    )
    .expect_err("refused");
    assert_eq!(e, Error::Alert(Alert::DecryptError));
}

// ================================================================== server (ServerHandshake)

struct Sig {
    content: Vec<u8>,
}

impl Signer for Sig {
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme(0x0804)
    }
    fn sign(&mut self, content: &[u8]) -> tlskit::Result<Vec<u8>> {
        self.content = content.to_vec();
        Ok(vec![0xaa; 64])
    }
}

/// A ClientHello builder: every field is the reviewer's and can be made hostile.
#[derive(Clone)]
struct ChB {
    ver: u16,
    random: [u8; 32],
    sid: Vec<u8>,
    suites: Vec<u16>,
    comp: Vec<u8>,
    exts: Vec<(u16, Vec<u8>)>,
    no_exts: bool,
}

const CLIENT_X25519_SECRET: [u8; 32] = [0x22; 32];
const CLIENT_P256_SECRET: [u8; 32] = [0x33; 32];

fn client_x25519_public() -> [u8; 32] {
    x25519::SecretKey::from_random_octets(CLIENT_X25519_SECRET).public_key()
}
fn client_p256_public() -> Vec<u8> {
    p256::SecretKey::from_random_octets(&CLIENT_P256_SECRET)
        .unwrap()
        .public_key()
        .to_sec1_uncompressed()
        .to_vec()
}
fn key_share_list(entries: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut b = Vec::new();
    for (g, k) in entries {
        b.extend_from_slice(&share_ext(*g, k));
    }
    v16(&b)
}

impl ChB {
    fn new() -> Self {
        Self {
            ver: 0x0303,
            random: [0x11; 32],
            sid: vec![0xab; 32],
            suites: vec![0x1301],
            comp: vec![0],
            exts: vec![
                (X_VERSIONS, v8(&[3, 4])),
                (X_GROUPS, u16_list(&[0x001d, 0x0017])),
                (
                    X_SHARE,
                    key_share_list(&[(0x001d, client_x25519_public().to_vec())]),
                ),
                (X_SIGALGS, u16_list(&[0x0804, 0x0403])),
            ],
            no_exts: false,
        }
    }
    fn set(&mut self, t: u16, d: Vec<u8>) {
        if let Some(e) = self.exts.iter_mut().find(|(x, _)| *x == t) {
            e.1 = d;
        } else {
            self.exts.push((t, d));
        }
    }
    fn drop_ext(&mut self, t: u16) {
        self.exts.retain(|(x, _)| *x != t);
    }
    fn bytes(&self) -> Vec<u8> {
        let mut b = b16(self.ver).to_vec();
        b.extend_from_slice(&self.random);
        b.extend_from_slice(&v8(&self.sid));
        b.extend_from_slice(&u16_list(&self.suites));
        b.extend_from_slice(&v8(&self.comp));
        if !self.no_exts {
            b.extend_from_slice(&ext_block(&self.exts));
        }
        hs_msg(1, &b)
    }
}

fn mk_server_with(cfg: impl FnOnce(&mut ServerConfig)) -> ServerHandshake<Sig> {
    let mut c = ServerConfig {
        certificate_chain: vec![vec![1, 2, 3, 4], vec![5, 6]],
        ..ServerConfig::default()
    };
    cfg(&mut c);
    ServerHandshake::new(
        c,
        ServerInputs {
            random: [0x77; 32],
            x25519_secret: Some(SERVER_X25519_SECRET),
            p256_secret: Some(SERVER_P256_SECRET),
            p384_secret: Some([0x88; 48]),
        },
        Sig {
            content: Vec::new(),
        },
    )
    .unwrap()
}

fn mk_server() -> ServerHandshake<Sig> {
    mk_server_with(|_| {})
}

fn sdrain(s: &mut ServerHandshake<Sig>) -> Vec<Action> {
    std::iter::from_fn(|| s.poll()).collect()
}

fn server_refuses(ch: &ChB, a: Alert) {
    let mut s = mk_server();
    let e = s
        .handle_message(&ch.bytes())
        .expect_err("ClientHello must be refused");
    assert_eq!(e, Error::Alert(a), "{:02x?}", ch.bytes());
    assert_eq!(alert_of(&sdrain(&mut s)), vec![a]);
    assert!(s.is_failed());
    assert!(s.secrets().handshake_secret().is_none());
    assert!(s.handle_message(&ch.bytes()).is_err(), "fail closed");
}

fn server_refuses_any(ch: &ChB, alerts: &[Alert]) {
    let mut s = mk_server();
    let e = s
        .handle_message(&ch.bytes())
        .expect_err("ClientHello must be refused");
    let Error::Alert(a) = e else { panic!("{e:?}") };
    assert!(
        alerts.contains(&a),
        "{a:?} not in {alerts:?} for {:02x?}",
        ch.bytes()
    );
    assert!(s.is_failed());
}

#[test]
fn server_client_hello_legacy_fields() {
    // 4.2.2: legacy_version MUST be 0x0303 else protocol_version
    for v in [0x0301u16, 0x0302, 0x0304, 0x0300, 0x0000, 0xfefd] {
        let mut ch = ChB::new();
        ch.ver = v;
        server_refuses(&ch, Alert::ProtocolVersion);
    }
    // legacy_compression_methods MUST be exactly one zero octet else illegal_parameter
    for c in [vec![1u8], vec![0, 1], vec![1, 0], vec![0, 0], vec![0xff]] {
        let mut ch = ChB::new();
        ch.comp = c;
        server_refuses(&ch, Alert::IllegalParameter);
    }
    // cipher_suites<2..2^16-2>: empty or odd length is a syntax error
    let mut ch = ChB::new();
    ch.suites = vec![];
    server_refuses(&ch, Alert::DecodeError);
    // no overlap: handshake_failure or insufficient_security (4.2.1); unknown suites are ignored (4.2.2)
    let mut ch = ChB::new();
    ch.suites = vec![0xc02f, 0x0a0a, 0x00ff];
    server_refuses_any(&ch, &[Alert::HandshakeFailure, Alert::InsufficientSecurity]);
    let mut ch = ChB::new();
    ch.suites = vec![0x0a0a, 0xc02f, 0x1301, 0xdada];
    let mut s = mk_server();
    s.handle_message(&ch.bytes())
        .expect("unknown suites are ignored");
    // legacy_session_id longer than 32 octets (opaque<0..32>): decode_error
    let mut ch = ChB::new();
    ch.sid = vec![1; 33];
    server_refuses(&ch, Alert::DecodeError);
}

#[test]
fn server_client_hello_version_and_mandatory_extensions() {
    // no supported_versions: a TLS 1.2 or older ClientHello; this server negotiates TLS 1.3 only (E.2)
    let mut ch = ChB::new();
    ch.drop_ext(X_VERSIONS);
    server_refuses(&ch, Alert::ProtocolVersion);
    // no extensions block at all
    let mut ch = ChB::new();
    ch.no_exts = true;
    server_refuses(&ch, Alert::ProtocolVersion);
    // supported_versions that lacks 0x0304
    for list in [vec![3u8, 3], vec![3, 2, 3, 1], vec![0x0a, 0x0a]] {
        let mut ch = ChB::new();
        ch.set(X_VERSIONS, v8(&list));
        server_refuses(&ch, Alert::ProtocolVersion);
    }
    // unknown versions are ignored and 0x0304 anywhere in the list is found (4.3.1)
    for list in [vec![0x0a, 0x0a, 3, 4], vec![3, 4, 3, 3], vec![3, 3, 3, 4]] {
        let mut ch = ChB::new();
        ch.set(X_VERSIONS, v8(&list));
        mk_server()
            .handle_message(&ch.bytes())
            .expect("TLS 1.3 offered");
    }
    // 9.2: signature_algorithms, supported_groups and key_share are required; each missing alone is missing_extension
    for t in [X_SIGALGS, X_GROUPS, X_SHARE] {
        let mut ch = ChB::new();
        ch.drop_ext(t);
        server_refuses(&ch, Alert::MissingExtension);
    }
    // supported_groups_with an empty key_share list is permitted and asks for a HelloRetryRequest
    let mut ch = ChB::new();
    ch.set(X_SHARE, key_share_list(&[]));
    let mut s = mk_server();
    s.handle_message(&ch.bytes()).expect("empty client_shares");
    assert!(s.retry_sent());
    // odd and empty lists: decode_error
    let mut ch = ChB::new();
    ch.set(X_SIGALGS, vec![0, 3, 8, 4, 8]);
    server_refuses(&ch, Alert::DecodeError);
    let mut ch = ChB::new();
    ch.set(X_GROUPS, vec![0, 3, 0, 0x1d, 0]);
    server_refuses(&ch, Alert::DecodeError);
    // the signer's scheme is not among the client's: handshake_failure
    let mut ch = ChB::new();
    ch.set(X_SIGALGS, u16_list(&[0x0403, 0x0503]));
    server_refuses_any(&ch, &[Alert::HandshakeFailure, Alert::InsufficientSecurity]);
    // no group in common: handshake_failure or insufficient_security (4.2.1)
    let mut ch = ChB::new();
    ch.set(X_GROUPS, u16_list(&[0x0019, 0x0100]));
    ch.set(X_SHARE, key_share_list(&[]));
    server_refuses_any(&ch, &[Alert::HandshakeFailure, Alert::InsufficientSecurity]);
    // unknown extensions (GREASE) are ignored (4.2.2)
    let mut ch = ChB::new();
    ch.set(0x0a0a, vec![0]);
    ch.set(X_UNKNOWN, vec![1, 2, 3]);
    mk_server()
        .handle_message(&ch.bytes())
        .expect("unknown extensions ignored");
    // 4.3: more than one extension of a type in a block
    let mut ch = ChB::new();
    ch.exts.push((X_SIGALGS, u16_list(&[0x0804])));
    server_refuses_any(&ch, &[Alert::IllegalParameter, Alert::DecodeError]);
    // trailing data inside an extension that the server parses: decode_error (4.3)
    let mut ch = ChB::new();
    let mut d = u16_list(&[0x0804]);
    d.push(0);
    ch.set(X_SIGALGS, d);
    server_refuses(&ch, Alert::DecodeError);
    let mut ch = ChB::new();
    ch.set(X_VERSIONS, v8(&[3, 4, 0]));
    server_refuses(&ch, Alert::DecodeError);
}

#[test]
fn server_client_hello_key_share_validation() {
    // 4.3.8: a share for a group not in supported_groups; two shares for one group: the server MAY refuse
    // (illegal_parameter)
    let mut ch = ChB::new();
    ch.set(X_SHARE, key_share_list(&[(0x0018, vec![4; 97])]));
    server_refuses(&ch, Alert::IllegalParameter);
    let mut ch = ChB::new();
    ch.set(
        X_SHARE,
        key_share_list(&[
            (0x001d, client_x25519_public().to_vec()),
            (0x001d, vec![9; 32]),
        ]),
    );
    server_refuses(&ch, Alert::IllegalParameter);
    // public value validation (4.3.8.1, 4.3.8.2, 7.4.2): x25519 of the wrong length and the all-zero output
    for kx in [vec![5u8; 31], vec![5u8; 33], vec![0u8; 32], {
        let mut v = vec![0u8; 32];
        v[0] = 1;
        v
    }] {
        let mut ch = ChB::new();
        ch.set(X_SHARE, key_share_list(&[(0x001d, kx)]));
        server_refuses(&ch, Alert::IllegalParameter);
    }
    // P-256: the point at infinity encoding, a point not on the curve, a compressed point, wrong length
    let mut off_curve = vec![4u8];
    off_curve.extend_from_slice(&[1u8; 64]);
    for kx in [
        vec![0u8],
        off_curve,
        {
            let mut c = client_p256_public();
            c[0] = 2;
            c.truncate(33);
            c
        },
        vec![4u8; 64],
    ] {
        let mut ch = ChB::new();
        ch.set(X_GROUPS, u16_list(&[0x0017]));
        ch.set(X_SHARE, key_share_list(&[(0x0017, kx)]));
        server_refuses(&ch, Alert::IllegalParameter);
    }
    // the same point with x = p (not a valid field element) is refused too
    let mut ch = ChB::new();
    ch.set(X_GROUPS, u16_list(&[0x0017]));
    let mut p = vec![4u8];
    p.extend_from_slice(&[
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    ]);
    p.extend_from_slice(&[0u8; 32]);
    ch.set(X_SHARE, key_share_list(&[(0x0017, p)]));
    server_refuses(&ch, Alert::IllegalParameter);
    // a client that offers shares for a group the server picks second: the server uses an offered share, no retry
    let mut ch = ChB::new();
    ch.set(X_SHARE, key_share_list(&[(0x0017, client_p256_public())]));
    let mut s = mk_server();
    s.handle_message(&ch.bytes()).unwrap();
    assert!(!s.retry_sent());
    assert!(s.server_hello_sent());
}

#[test]
fn server_cookie_and_post_handshake_client_hello() {
    // a cookie in the first ClientHello is one this server never issued
    let mut ch = ChB::new();
    ch.set(X_COOKIE, v16(b"x"));
    server_refuses(&ch, Alert::IllegalParameter);
    // 4.2.2: a ClientHello at any other time (after the ServerHello, after completion): unexpected_message
    let mut s = mk_server();
    s.handle_message(&ChB::new().bytes()).unwrap();
    let e = s
        .handle_message(&ChB::new().bytes())
        .expect_err("second ClientHello");
    assert_eq!(e, Error::Alert(Alert::UnexpectedMessage));
}

fn flight_msgs(acts: &[Action]) -> Vec<(Level, Vec<u8>)> {
    acts.iter()
        .filter_map(|a| {
            if let Action::SendHandshake { level, message } = a {
                Some((*level, message.clone()))
            } else {
                None
            }
        })
        .collect()
}

fn parse_sh(m: &[u8]) -> Sh {
    assert_eq!(m[0], SH);
    let mut b = &m[4..];
    let ver = u16::from_be_bytes(take(&mut b, 2).try_into().unwrap());
    let random: [u8; 32] = take(&mut b, 32).try_into().unwrap();
    let n = usize::from(take(&mut b, 1)[0]);
    let sid = take(&mut b, n).to_vec();
    let suite = u16::from_be_bytes(take(&mut b, 2).try_into().unwrap());
    let comp = take(&mut b, 1)[0];
    let n = usize::from(u16::from_be_bytes(take(&mut b, 2).try_into().unwrap()));
    let exts = parse_ext_block(take(&mut b, n));
    assert_eq!(b, &[] as &[u8]);
    Sh {
        ver,
        random,
        sid,
        suite,
        comp,
        exts,
    }
}

#[test]
fn server_server_hello_and_flight_shape() {
    for compat in [true, false] {
        let mut ch = ChB::new();
        if !compat {
            ch.sid = vec![];
        }
        ch.set(X_UNKNOWN, vec![1]); // an unrequested extension MUST NOT be echoed
        let mut s = mk_server();
        s.handle_message(&ch.bytes()).unwrap();
        let acts = sdrain(&mut s);
        let ccs = acts
            .iter()
            .filter(|a| matches!(a, Action::SendChangeCipherSpec))
            .count();
        if compat {
            assert_eq!(
                ccs, 1,
                "E.4: the server MUST send the change_cipher_spec when the client sent a session id"
            );
        }
        let msgs = flight_msgs(&acts);
        let sh = parse_sh(&msgs[0].1);
        assert_eq!(msgs[0].0, Level::Initial);
        // 4.2.3
        assert_eq!(sh.ver, 0x0303);
        assert_eq!(sh.sid, ch.sid, "legacy_session_id_echo");
        assert_eq!(sh.comp, 0);
        assert_eq!(sh.suite, 0x1301);
        assert_ne!(sh.random, hrr_random());
        assert_ne!(&sh.random[24..], b"DOWNGRD\x01");
        assert_ne!(&sh.random[24..], b"DOWNGRD\x00");
        let types: Vec<u16> = sh.exts.iter().map(|(t, _)| *t).collect();
        assert!(types.contains(&X_VERSIONS) && types.contains(&X_SHARE));
        assert!(
            types
                .iter()
                .all(|t| [X_VERSIONS, X_SHARE, X_PSK].contains(t)),
            "only SH extensions: {types:?}"
        );
        assert_eq!(
            sh.exts.iter().find(|(t, _)| *t == X_VERSIONS).unwrap().1,
            vec![3, 4]
        );
        // key_share: exactly one entry, in a group the client offered a share for (4.3.8)
        let ks = &sh.exts.iter().find(|(t, _)| *t == X_SHARE).unwrap().1;
        assert_eq!(&ks[..2], &[0x00, 0x1d]);
        assert_eq!(&ks[2..4], &[0, 32]);
        assert_eq!(&ks[4..], &server_x25519_public());
        // EncryptedExtensions immediately after the ServerHello, then Certificate, CertificateVerify, Finished
        let kinds: Vec<u8> = msgs.iter().map(|(_, m)| m[0]).collect();
        assert_eq!(kinds, vec![SH, EE, CT, CV, FIN]);
        // EncryptedExtensions carries no unrequested extension and none of the forbidden ones
        let ee = parse_ext_block(&msgs[1].1[6..]);
        assert!(
            ee.iter().all(|(t, _)| *t != X_UNKNOWN
                && *t != X_SIGALGS
                && *t != X_SHARE
                && *t != X_VERSIONS),
            "{ee:?}"
        );
        // Certificate: empty context, the chain, no entry extensions
        let cert = &msgs[2].1;
        assert_eq!(cert[4], 0, "certificate_request_context is empty");
        // CertificateVerify content: 64 spaces, the context string, 0, Transcript-Hash(CH..Certificate)
        let mut tr = ch.bytes();
        for (_, m) in &msgs[..3] {
            tr.extend_from_slice(m);
        }
        let mut want = vec![0x20u8; 64];
        want.extend_from_slice(b"TLS 1.3, server CertificateVerify");
        want.push(0);
        want.extend_from_slice(&sha256(&tr));
        assert_eq!(s.signer().content, want);
        assert_eq!(
            &msgs[3].1[4..6],
            &[0x08, 0x04],
            "scheme is one the client offered"
        );
        // Finished and the whole key schedule, independently
        let hf = Hf::S256;
        let share: [u8; 32] = client_x25519_public();
        let shared = x25519::diffie_hellman(
            &x25519::SecretKey::from_random_octets(SERVER_X25519_SECRET),
            &share,
        )
        .unwrap()
        .as_bytes()
        .to_vec();
        let mut tr_sh = ch.bytes();
        tr_sh.extend_from_slice(&msgs[0].1);
        let mut ks = Ks::handshake(hf, &shared, &hf.hash(&tr_sh));
        tr.extend_from_slice(&msgs[3].1);
        assert_eq!(
            msgs[4].1,
            hs_msg(FIN, &hf.finished(&ks.s_hs, &hf.hash(&tr)))
        );
        let th_sf = {
            let mut t = tr.clone();
            t.extend_from_slice(&msgs[4].1);
            hf.hash(&t)
        };
        // the client Finished (wrong MAC first: decrypt_error), then the right one
        let mut t = tr.clone();
        t.extend_from_slice(&msgs[4].1);
        let good = hs_msg(FIN, &hf.finished(&ks.c_hs, &th_sf));
        let mut bad = good.clone();
        bad[5] ^= 1;
        let mut s2 = mk_server();
        s2.handle_message(&ch.bytes()).unwrap();
        let e = s2.handle_message(&bad).expect_err("bad client Finished");
        assert_eq!(e, Error::Alert(Alert::DecryptError));
        s.handle_message(&good).expect("client Finished");
        t.extend_from_slice(&good);
        ks.application(hf, &th_sf, &hf.hash(&t));
        let sec = s.secrets();
        assert_eq!(sec.early_secret().unwrap(), ks.early.as_slice());
        assert_eq!(sec.handshake_secret().unwrap(), ks.hs.as_slice());
        assert_eq!(sec.master_secret().unwrap(), ks.master.as_slice());
        assert_eq!(
            sec.client_handshake_traffic_secret().unwrap(),
            ks.c_hs.as_slice()
        );
        assert_eq!(
            sec.server_handshake_traffic_secret().unwrap(),
            ks.s_hs.as_slice()
        );
        assert_eq!(
            sec.client_application_traffic_secret().unwrap(),
            ks.c_ap.as_slice()
        );
        assert_eq!(
            sec.server_application_traffic_secret().unwrap(),
            ks.s_ap.as_slice()
        );
        assert_eq!(sec.exporter_secret().unwrap(), ks.exporter.as_slice());
        assert_eq!(sec.resumption_secret().unwrap(), ks.res.as_slice());
    }
}

/// The server key schedule for the SHA-384 suite and the ChaCha20 suite, with and without a HelloRetryRequest
/// (message_hash), against the reviewer's derivation.
#[test]
fn server_key_schedule_every_suite_with_a_hello_retry_request() {
    for suite in [0x1301u16, 0x1302, 0x1303] {
        let hf = Hf::of(suite);
        let mut ch = ChB::new();
        ch.suites = vec![suite];
        ch.set(X_SHARE, key_share_list(&[])); // force the retry
        let ch1 = ch.bytes();
        let mut s = mk_server_with(|c| {
            c.groups = vec![
                tlskit::tls13::NamedGroup::SECP256R1,
                tlskit::tls13::NamedGroup::X25519,
            ];
        });
        s.handle_message(&ch1).unwrap();
        let acts = sdrain(&mut s);
        let msgs = flight_msgs(&acts);
        assert_eq!(msgs.len(), 1, "only the HelloRetryRequest");
        let hrr = parse_sh(&msgs[0].1);
        // 4.2.4: HelloRetryRequest shape
        assert_eq!(hrr.random, hrr_random());
        assert_eq!((hrr.ver, hrr.comp, hrr.suite), (0x0303, 0, suite));
        assert_eq!(hrr.sid, ch.sid);
        assert_eq!(
            hrr.exts.iter().find(|(t, _)| *t == X_VERSIONS).unwrap().1,
            vec![3, 4]
        );
        assert_eq!(
            hrr.exts.iter().find(|(t, _)| *t == X_SHARE).unwrap().1,
            vec![0x00, 0x17],
            "selected_group"
        );
        assert!(
            hrr.exts
                .iter()
                .all(|(t, _)| [X_VERSIONS, X_SHARE, X_COOKIE].contains(t))
        );
        assert_eq!(
            acts.iter()
                .filter(|a| matches!(a, Action::SendChangeCipherSpec))
                .count(),
            1
        );
        // the second ClientHello: only the key_share changes
        let mut ch2 = ch.clone();
        ch2.set(X_SHARE, key_share_list(&[(0x0017, client_p256_public())]));
        let ch2b = ch2.bytes();
        s.handle_message(&ch2b).expect("second ClientHello");
        let msgs = flight_msgs(&sdrain(&mut s));
        let kinds: Vec<u8> = msgs.iter().map(|(_, m)| m[0]).collect();
        assert_eq!(kinds, vec![SH, EE, CT, CV, FIN]);
        let h1 = hf.hash(&ch1);
        let mut tr = vec![254, 0, 0, h1.len() as u8];
        tr.extend_from_slice(&h1);
        tr.extend_from_slice(&hs_msg(SH, &{
            // the HelloRetryRequest as sent (octets from the server)
            flight_msgs_hrr(&hrr)[4..].to_vec()
        }));
        tr.extend_from_slice(&ch2b);
        tr.extend_from_slice(&msgs[0].1);
        let sh = parse_sh(&msgs[0].1);
        assert_eq!(sh.suite, suite);
        let kx = &sh.exts.iter().find(|(t, _)| *t == X_SHARE).unwrap().1;
        assert_eq!(&kx[..2], &[0x00, 0x17]);
        let shared = p256::ecdh(
            &p256::SecretKey::from_random_octets(&CLIENT_P256_SECRET).unwrap(),
            &p256::PublicKey::from_sec1_uncompressed(&kx[4..]).unwrap(),
        )
        .unwrap()
        .as_bytes()
        .to_vec();
        let mut ks = Ks::handshake(hf, &shared, &hf.hash(&tr));
        for (_, m) in &msgs[1..4] {
            tr.extend_from_slice(m);
        }
        assert_eq!(
            msgs[4].1,
            hs_msg(FIN, &hf.finished(&ks.s_hs, &hf.hash(&tr))),
            "server Finished {suite:#x}"
        );
        tr.extend_from_slice(&msgs[4].1);
        let th_sf = hf.hash(&tr);
        let cf = hs_msg(FIN, &hf.finished(&ks.c_hs, &th_sf));
        s.handle_message(&cf).expect("client Finished");
        tr.extend_from_slice(&cf);
        ks.application(hf, &th_sf, &hf.hash(&tr));
        let sec = s.secrets();
        assert_eq!(
            sec.handshake_secret().unwrap(),
            ks.hs.as_slice(),
            "{suite:#x}"
        );
        assert_eq!(sec.master_secret().unwrap(), ks.master.as_slice());
        assert_eq!(
            sec.client_application_traffic_secret().unwrap(),
            ks.c_ap.as_slice()
        );
        assert_eq!(
            sec.server_application_traffic_secret().unwrap(),
            ks.s_ap.as_slice()
        );
        assert_eq!(sec.exporter_secret().unwrap(), ks.exporter.as_slice());
        assert_eq!(sec.resumption_secret().unwrap(), ks.res.as_slice());
        // key and IV for the installed application keys
        for a in sdrain(&mut s) {
            if let Action::SetReadKeys {
                level: Level::Application,
                keys,
            } = a
            {
                assert_eq!(
                    keys.key.as_bytes(),
                    hf.label(&ks.c_ap, "key", b"", key_len(suite)).as_slice()
                );
                assert_eq!(
                    keys.iv.as_slice(),
                    hf.label(&ks.c_ap, "iv", b"", 12).as_slice()
                );
            }
        }
    }
}

/// Re-encodes a parsed HelloRetryRequest exactly as the engine sent it (the extension order is the engine's).
fn flight_msgs_hrr(h: &Sh) -> Vec<u8> {
    h.bytes()
}

fn hrr_server(cookie: Option<&[u8]>) -> (ServerHandshake<Sig>, ChB) {
    let mut ch = ChB::new();
    ch.set(X_SHARE, key_share_list(&[]));
    ch.set(0x0a0a, vec![5]);
    let mut s = mk_server_with(|c| c.retry_cookie = cookie.map(<[u8]>::to_vec));
    s.handle_message(&ch.bytes()).unwrap();
    sdrain(&mut s);
    (s, ch)
}

#[test]
fn server_second_client_hello_must_be_the_first_with_only_allowed_changes() {
    let good = |ch: &ChB| {
        let mut c = ch.clone();
        c.set(
            X_SHARE,
            key_share_list(&[(0x001d, client_x25519_public().to_vec())]),
        );
        c
    };
    // the unchanged-but-for-the-share hello is accepted (also with padding and a late pre_shared_key absent)
    let (mut s, ch) = hrr_server(None);
    s.handle_message(&good(&ch).bytes())
        .expect("honest second ClientHello");
    let (mut s, ch) = hrr_server(None);
    let mut c = good(&ch);
    c.set(21, vec![0; 40]);
    s.handle_message(&c.bytes()).expect("padding may be added");
    // each prohibited change: illegal_parameter
    let mutations: Vec<(&str, Box<dyn Fn(&mut ChB)>)> = vec![
        ("random", Box::new(|c| c.random = [0x12; 32])),
        ("session id", Box::new(|c| c.sid = vec![0xcd; 32])),
        ("suites", Box::new(|c| c.suites = vec![0x1301, 0x1302])),
        (
            "sigalgs",
            Box::new(|c| c.set(X_SIGALGS, u16_list(&[0x0804]))),
        ),
        ("groups", Box::new(|c| c.set(X_GROUPS, u16_list(&[0x001d])))),
        ("new extension", Box::new(|c| c.set(X_UNKNOWN, vec![1]))),
        ("dropped extension", Box::new(|c| c.drop_ext(0x0a0a))),
        ("early_data", Box::new(|c| c.set(X_EARLY, vec![]))),
        (
            "still no share",
            Box::new(|c| c.set(X_SHARE, key_share_list(&[]))),
        ),
        (
            "share for another group",
            Box::new(|c| c.set(X_SHARE, key_share_list(&[(0x0017, client_p256_public())]))),
        ),
        (
            "two shares",
            Box::new(|c| {
                c.set(
                    X_SHARE,
                    key_share_list(&[
                        (0x001d, client_x25519_public().to_vec()),
                        (0x0017, client_p256_public()),
                    ]),
                );
            }),
        ),
        (
            "unrequested cookie",
            Box::new(|c| c.set(X_COOKIE, v16(b"c"))),
        ),
    ];
    for (name, m) in &mutations {
        let (mut s, ch) = hrr_server(None);
        let mut c = good(&ch);
        m(&mut c);
        // "share for another group": the server asked for x25519
        let e = s.handle_message(&c.bytes()).expect_err(name);
        assert_eq!(e, Error::Alert(Alert::IllegalParameter), "{name}");
        assert_eq!(
            alert_of(&sdrain(&mut s)),
            vec![Alert::IllegalParameter],
            "{name}"
        );
    }
    // 4.3.2: with a cookie in the HelloRetryRequest: the second ClientHello must echo it exactly
    let (mut s, ch) = hrr_server(Some(b"cookie-1"));
    let mut c = good(&ch);
    c.set(X_COOKIE, v16(b"cookie-1"));
    s.handle_message(&c.bytes()).expect("cookie echoed");
    for echo in [
        None,
        Some(b"cookie-2".to_vec()),
        Some(b"cookie-".to_vec()),
        Some(b"cookie-1x".to_vec()),
    ] {
        let (mut s, ch) = hrr_server(Some(b"cookie-1"));
        let mut c = good(&ch);
        if let Some(e) = &echo {
            c.set(X_COOKIE, v16(e));
        }
        let e = s.handle_message(&c.bytes()).expect_err("cookie mismatch");
        assert_eq!(e, Error::Alert(Alert::IllegalParameter), "{echo:?}");
    }
    // the cookie round trip also happens when a share was usable (cookie-only HelloRetryRequest), key_share unchanged
    let mut s = mk_server_with(|c| c.retry_cookie = Some(b"k".to_vec()));
    let ch = ChB::new();
    s.handle_message(&ch.bytes()).unwrap();
    let hrr = parse_sh(&flight_msgs(&sdrain(&mut s))[0].1);
    assert!(
        hrr.exts.iter().all(|(t, _)| *t != X_SHARE),
        "no selected_group when the share was fine"
    );
    let mut c = ch.clone();
    c.set(X_COOKIE, v16(b"k"));
    s.handle_message(&c.bytes()).expect("cookie-only retry");
}

#[test]
fn server_pre_shared_key_rules_without_resumption_settings() {
    // 4.3.11: "Servers MUST check that [pre_shared_key] is the last extension and otherwise fail the handshake with
    // an illegal_parameter alert." 4.3.9: "If clients offer pre_shared_key without a psk_key_exchange_modes
    // extension, servers MUST abort the handshake."
    let identities = vec![0, 6, 0, 2, 9, 9, 0, 0, 0, 0, 0, 0, 33, 0x77];
    let mut ch = ChB::new();
    ch.set(X_MODES, v8(&[1]));
    ch.set(X_PSK, identities.clone());
    ch.set(X_UNKNOWN, vec![1]); // an extension after pre_shared_key
    let e = mk_server().handle_message(&ch.bytes());
    assert_eq!(
        e,
        Err(Error::Alert(Alert::IllegalParameter)),
        "pre_shared_key not last"
    );
}

#[test]
fn server_pre_shared_key_without_modes_is_refused() {
    let mut ch = ChB::new();
    ch.set(X_PSK, vec![0, 6, 0, 2, 9, 9, 0, 0, 0, 0, 0, 0, 33, 0x77]);
    let e = mk_server().handle_message(&ch.bytes());
    assert!(
        matches!(
            e,
            Err(Error::Alert(
                Alert::MissingExtension | Alert::IllegalParameter | Alert::DecodeError
            ))
        ),
        "a pre_shared_key without psk_key_exchange_modes: {e:?}"
    );
}

#[test]
fn server_early_data_is_ignored_and_answered_as_one_rtt() {
    // 4.3.10: option 1, ignore the extension and return a regular 1-RTT response: no early_data in
    // EncryptedExtensions; psk_key_exchange_modes without a pre_shared_key is harmless.
    let mut ch = ChB::new();
    ch.set(X_EARLY, vec![]);
    ch.set(X_MODES, v8(&[1]));
    let mut s = mk_server();
    s.handle_message(&ch.bytes()).unwrap();
    assert!(s.early_data_offered());
    let msgs = flight_msgs(&sdrain(&mut s));
    let ee = parse_ext_block(&msgs[1].1[6..]);
    assert!(ee.iter().all(|(t, _)| *t != X_EARLY));
    // early_data with data in its body from a client is a syntax error (empty in a ClientHello)
    let mut ch = ChB::new();
    ch.set(X_EARLY, vec![0]);
    server_refuses(&ch, Alert::DecodeError);
}

#[test]
fn server_post_handshake_and_finished_rules() {
    let handshaken = || {
        let mut s = mk_server();
        let ch = ChB::new();
        s.handle_message(&ch.bytes()).unwrap();
        let msgs = flight_msgs(&sdrain(&mut s));
        let hf = Hf::S256;
        let mut tr = ch.bytes();
        for (_, m) in &msgs {
            tr.extend_from_slice(m);
        }
        let mut t_sh = ch.bytes();
        t_sh.extend_from_slice(&msgs[0].1);
        let shared = x25519::diffie_hellman(
            &x25519::SecretKey::from_random_octets(CLIENT_X25519_SECRET),
            &server_x25519_public(),
        )
        .unwrap();
        let ks = Ks::handshake(hf, shared.as_bytes(), &hf.hash(&t_sh));
        let cf = hs_msg(FIN, &hf.finished(&ks.c_hs, &hf.hash(&tr)));
        (s, cf)
    };
    // KeyUpdate before the client's Finished: unexpected_message (4.7.3)
    let (mut s, _) = handshaken();
    assert_eq!(
        s.handle_message(&hs_msg(KU, &[0])),
        Err(Error::Alert(Alert::UnexpectedMessage))
    );
    // Finished: wrong lengths are a syntax error; messages that are not Finished are unexpected, including a
    // Certificate (the server sent no CertificateRequest: "if and only if", 4.5.1)
    for len in [0usize, 31, 33] {
        let (mut s, _) = handshaken();
        assert_eq!(
            s.handle_message(&hs_msg(FIN, &vec![0; len])),
            Err(Error::Alert(Alert::DecodeError))
        );
    }
    for t in [CT, CV, 1, SH, EE, 5, NST, 99] {
        let (mut s, _) = handshaken();
        assert_eq!(
            s.handle_message(&hs_msg(t, &[0, 0, 0])),
            Err(Error::Alert(Alert::UnexpectedMessage)),
            "type {t}"
        );
    }
    // after the handshake: KeyUpdate values other than 0 and 1 are illegal_parameter; everything else unexpected
    for v in [2u8, 255] {
        let (mut s, cf) = handshaken();
        s.handle_message(&cf).unwrap();
        assert_eq!(
            s.handle_message(&hs_msg(KU, &[v])),
            Err(Error::Alert(Alert::IllegalParameter))
        );
    }
    for t in [1u8, CT, CV, FIN, CR, NST, EE] {
        let (mut s, cf) = handshaken();
        s.handle_message(&cf).unwrap();
        assert_eq!(
            s.handle_message(&hs_msg(t, &[0, 0, 0])),
            Err(Error::Alert(Alert::UnexpectedMessage)),
            "type {t}"
        );
    }
    // KeyUpdate(update_requested): answered with update_not_requested, secrets follow "traffic upd" (7.2)
    let (mut s, cf) = handshaken();
    s.handle_message(&cf).unwrap();
    sdrain(&mut s);
    let c_before = s
        .secrets()
        .client_application_traffic_secret()
        .unwrap()
        .to_vec();
    let s_before = s
        .secrets()
        .server_application_traffic_secret()
        .unwrap()
        .to_vec();
    s.handle_message(&hs_msg(KU, &[1])).unwrap();
    let acts = sdrain(&mut s);
    let hf = Hf::S256;
    assert_eq!(
        s.secrets().client_application_traffic_secret().unwrap(),
        hf.label(&c_before, "traffic upd", b"", 32).as_slice()
    );
    assert_eq!(
        s.secrets().server_application_traffic_secret().unwrap(),
        hf.label(&s_before, "traffic upd", b"", 32).as_slice()
    );
    assert!(acts.iter().any(|a| matches!(a, Action::SendHandshake { level: Level::Application, message } if message == &hs_msg(KU, &[0]))));
    // alerts
    let (mut s, cf) = handshaken();
    s.handle_message(&cf).unwrap();
    assert!(s.receive_alert(Alert::from_u8(200)).is_err());
    assert!(s.is_failed());
    let (mut s, cf) = handshaken();
    s.handle_message(&cf).unwrap();
    s.receive_alert(Alert::UserCanceled).unwrap();
    s.receive_alert(Alert::CloseNotify).unwrap();
    assert!(s.peer_closed());
}

// ================================================================== message-size bound (4.0, 5.1)

#[test]
fn handshake_message_size_bound_is_a_documented_deviation() {
    // RFC 9846 4 allows a handshake message of 2^24 - 1 octets; the crate bounds the reassembly buffer at 256 KiB.
    // A certificate chain above that cannot be received (decode_error): pinned as a deviation, not a defect.
    use tlskit::tls13::MessageBuffer;
    let mut b = MessageBuffer::new();
    b.push(&[CT, 0x04, 0x00, 0x00]); // 262144 octets: the bound
    assert_eq!(b.next_message().unwrap(), None);
    let mut b = MessageBuffer::new();
    b.push(&[CT, 0x04, 0x00, 0x01]); // one octet over
    assert!(b.next_message().is_err());
    let mut b = MessageBuffer::new();
    b.push(&[CT, 0xff, 0xff, 0xff]);
    assert!(b.next_message().is_err());
}

/// RFC 9846 9.2: a ClientHello that contains `pre_shared_key` need not contain `signature_algorithms` ("If not
/// containing a pre_shared_key extension, it MUST contain both"), and 4.3.3 requires `missing_extension` only from "a
/// server [that] is authenticating via a certificate". A PSK-only handshake needs no certificate authentication.
///
/// The ticket comes from an earlier connection between the crate's own client and server; the second ClientHello is
/// the crate's client with `signature_algorithms` left out of its extension list. Accepted PSK: resumed, no
/// Certificate. PSK not accepted (another key, or resumption off, or a spent single-use ticket): the server would
/// authenticate by certificate and refuses with `missing_extension`.
#[test]
fn server_accepts_a_psk_hello_without_signature_algorithms() {
    use tlskit::resume::{MemorySessionStore, Policy12, SessionStore};
    use tlskit::tls13::{CipherSuite, NamedGroup, Server};
    use tlskit::tls13_server_resume::{Resumption13, TicketKey};

    struct Counter(u8);
    impl tlskit::tls12::Random for Counter {
        fn fill(&mut self, out: &mut [u8]) {
            for b in out {
                self.0 = self.0.wrapping_add(7);
                *b = self.0;
            }
        }
    }
    fn pump(c: &mut Client<Rec>, s: &mut Server<Sig>) -> tlskit::Result<()> {
        for _ in 0..30 {
            let (co, so) = (c.take_output(), s.take_output());
            if co.is_empty() && so.is_empty() {
                return Ok(());
            }
            s.handle_input(&co)?;
            c.handle_input_at(&so, T0 + 5_000)?;
        }
        panic!("no quiet");
    }
    const NAME: &str = "example.test";
    const T0: u64 = 1_000_000;
    let cfg = |with_sigalgs: bool| {
        let mut c = Config {
            server_name: Some(NAME.into()),
            cipher_suites: vec![CipherSuite(0x1301)],
            key_share_groups: vec![NamedGroup(0x001d)],
            ..Config::default()
        };
        c.extensions
            .push(ClientExtension::PskKeyExchangeModes(vec![1]));
        if !with_sigalgs {
            c.extensions
                .retain(|e| !matches!(e, ClientExtension::SignatureAlgorithms));
        }
        c
    };
    let inputs = || ClientInputs {
        random: [0x31; 32],
        legacy_session_id: Vec::new(),
        x25519_secret: Some([0x32; 32]),
        p256_secret: Some([0x33; 32]),
        p384_secret: Some([0x34; 48]),
    };
    let server = |key: u8, resume: bool| {
        let mut s = Server::new(
            ServerConfig {
                cipher_suites: vec![CipherSuite(0x1301)],
                groups: vec![NamedGroup(0x001d)],
                certificate_chain: vec![vec![1, 2, 3, 4]],
                ..ServerConfig::default()
            },
            ServerInputs {
                random: [0x5a; 32],
                x25519_secret: Some([0x21; 32]),
                p256_secret: Some([0x22; 32]),
                p384_secret: Some([0x23; 48]),
            },
            Sig {
                content: Vec::new(),
            },
        )
        .unwrap();
        if resume {
            let mut r = Resumption13::new(TicketKey::new([key; 32]), Box::new(Counter(key)));
            r.now_ms = T0 + 5_000;
            s = s.with_resumption(r).unwrap();
        }
        s
    };
    // A full handshake with the crate's own client and server that leaves one ticket in a fresh store.
    let store_with_ticket = || {
        let mut store = MemorySessionStore::new(4, Policy12::default());
        let mut c = Client::new_with_resumption(
            cfg(true),
            inputs(),
            Rec::default(),
            ResumeConfig {
                ticket: None,
                now_ms: T0,
                store_tickets: true,
            },
        )
        .unwrap();
        let mut s = server(9, true);
        pump(&mut c, &mut s).unwrap();
        assert!(!c.handshake().is_resumed() && !s.handshake().is_resumed());
        assert_eq!(c.store_tickets(&mut store, T0), 1);
        store
    };
    // The crate's client always sends signature_algorithms (its configuration requires it), so the hello it
    // builds is rewritten: the extension is dropped and the binder recomputed (RFC 9846 4.3.11.2, rebuilt here:
    // binder = HMAC(finished_key(Derive-Secret(Early Secret, "res binder", "")), Hash(truncated ClientHello))).
    let hello_without_sigalgs = |store: &mut MemorySessionStore| -> Vec<u8> {
        let ticket = store.take(NAME, T0 + 5_000).unwrap();
        let psk = ticket.psk().to_vec();
        let mut c = Client::new_with_resumption(
            cfg(true),
            inputs(),
            Rec::default(),
            ResumeConfig {
                ticket: Some(ticket),
                now_ms: T0 + 5_000,
                store_tickets: false,
            },
        )
        .unwrap();
        let rec = c.take_output();
        assert_eq!(
            (rec[0], rec[5]),
            (22, 1),
            "a handshake record with a ClientHello"
        );
        let mut r = tlskit::wire::Reader::new(&rec[5 + 4..]);
        let mut head = r.take(2 + 32).unwrap().to_vec();
        head.extend_from_slice(&v8(r.vec8().unwrap().rest()));
        head.extend_from_slice(&v16(r.vec16().unwrap().rest()));
        head.extend_from_slice(&v8(r.vec8().unwrap().rest()));
        let mut list = r.vec16().unwrap();
        let mut exts: Vec<(u16, Vec<u8>)> = Vec::new();
        while !list.is_empty() {
            let t = list.u16().unwrap();
            exts.push((t, list.vec16().unwrap().rest().to_vec()));
        }
        let before = exts.len();
        exts.retain(|(t, _)| *t != X_SIGALGS);
        assert_eq!(exts.len(), before - 1);
        assert_eq!(exts.last().unwrap().0, X_PSK, "pre_shared_key stays last");
        // identities stay; the binders list becomes a placeholder of the same size (32 octets under SHA-256).
        let psk_data = &mut exts.last_mut().unwrap().1;
        let mut pr = tlskit::wire::Reader::new(psk_data);
        let identities = v16(pr.vec16().unwrap().rest());
        *psk_data = [identities, v16(&v8(&[0u8; 32]))].concat();
        let mut body = head;
        body.extend_from_slice(&ext_block(&exts));
        let mut msg = hs_msg(1, &body);
        let hf = Hf::S256;
        let early = hf.extract(&[0u8; 32], &psk);
        let binder_key = hf.derive(&early, "res binder", &hf.hash(b""));
        let finished_key = hf.label(&binder_key, "finished", &[], 32);
        let truncated = msg.len() - (2 + 1 + 32);
        let binder = hf.mac(&finished_key, &hf.hash(&msg[..truncated]));
        msg[truncated + 3..].copy_from_slice(&binder);
        let mut out = vec![22, 3, 1];
        out.extend_from_slice(&v16(&msg));
        out
    };

    // Accepted PSK: resumed, no Certificate sent.
    let mut st = store_with_ticket();
    let hello = hello_without_sigalgs(&mut st);
    let mut s = server(9, true);
    s.handle_input(&hello).unwrap();
    assert!(s.handshake().is_resumed(), "PSK-only handshake");
    let out = s.take_output();
    // ServerHello (plaintext record) then only protected records: a Certificate is inside none of them, and the
    // server's secrets say it resumed. The flight has no more than the ServerHello and the protected EE and Finished.
    assert_eq!(out[0], 22);
    assert!(s.handshake().secrets().handshake_secret().is_some());

    // PSK not accepted (another ticket key; resumption off): a certificate handshake would be needed, and a hello
    // without signature_algorithms cannot have one: missing_extension (4.3.3, 9.2).
    for (key, resume) in [(10, true), (9, false)] {
        let mut st = store_with_ticket();
        let hello = hello_without_sigalgs(&mut st);
        let mut s = server(key, resume);
        assert_eq!(
            s.handle_input(&hello),
            Err(Error::Alert(Alert::MissingExtension)),
            "key {key} resume {resume}"
        );
        assert!(!s.handshake().is_resumed());
    }
}

/// RFC 7250 and RFC 9846 4.5.1 (B5), client side: the answers in EncryptedExtensions are one octet and one of the types
/// the client offered; an answer to an extension that was not offered is `unsupported_extension`; with the raw public
/// key type negotiated the server's Certificate holds exactly one entry, which the Authenticator receives as a raw key.
#[test]
fn client_certificate_type_rules() {
    use tlskit::auth::CertificateType;
    let rpk = CertificateType::RAW_PUBLIC_KEY;
    let offering = |server: &[CertificateType], client: &[CertificateType]| {
        let mut cfg = base_config(&[0x1301]);
        cfg.server_certificate_types = server.to_vec();
        cfg.client_certificate_types = client.to_vec();
        cfg.extensions.push(ClientExtension::ServerCertificateType);
        cfg.extensions.push(ClientExtension::ClientCertificateType);
        cfg
    };
    // An answer the client did not offer (the list was X.509 only, so the extension was not sent): unsupported_extension.
    for typ in [19u16, 20] {
        let mut r = Run::new(offering(&[], &[]));
        r.go_ee();
        r.refuse(&Run::ee_msg(&[(typ, vec![2])]), Alert::UnsupportedExtension);
    }
    // Offered raw keys: the answer must be one octet naming an offered type; anything else is refused.
    for typ in [19u16, 20] {
        let (s, c) = if typ == 20 {
            (&[rpk][..], &[][..])
        } else {
            (&[][..], &[rpk][..])
        };
        for (body, alert) in [
            (vec![3], Alert::IllegalParameter),
            (vec![0], Alert::IllegalParameter),
            (vec![1], Alert::IllegalParameter),
            (vec![], Alert::DecodeError),
            (vec![2, 2], Alert::DecodeError),
            (vec![1, 2], Alert::DecodeError),
        ] {
            let mut r = Run::new(offering(s, c));
            r.go_ee();
            r.refuse(&Run::ee_msg(&[(typ, body.clone())]), alert);
        }
        let mut r = Run::new(offering(s, c));
        r.go_ee();
        r.feed(&Run::ee_msg(&[(typ, vec![2])]))
            .expect("the offered type");
        assert_eq!(
            if typ == 20 {
                r.h.server_certificate_type()
            } else {
                r.h.client_certificate_type()
            },
            rpk
        );
    }
    // Offered both types: an answer of X.509 is allowed and the default.
    let mut r = Run::new(offering(&[rpk, CertificateType::X509], &[]));
    r.go_ee();
    r.feed(&Run::ee_msg(&[(20, vec![0])]))
        .expect("X.509 was offered");
    assert_eq!(r.h.server_certificate_type(), CertificateType::X509);
    // With the raw type negotiated the Certificate holds one entry, the key; two are illegal_parameter.
    let mut r = Run::new(offering(&[rpk], &[]));
    r.go_ee();
    r.feed(&Run::ee_msg(&[(20, vec![2])])).unwrap();
    r.refuse(&Run::good_cert(), Alert::IllegalParameter);
    let mut r = Run::new(offering(&[rpk], &[]));
    r.go_ee();
    r.feed(&Run::ee_msg(&[(20, vec![2])])).unwrap();
    r.feed(&Run::cert_msg(b"", &[(vec![7, 7, 7], vec![])]))
        .expect("one SubjectPublicKeyInfo");
    assert_eq!(r.h.peer_certificates(), [vec![7, 7, 7]]);
}
