//! Tests of the TLS 1.3 server role (`tlskit::tls13::Server` over records, `ServerHandshake` over messages): the
//! crate's own client against it for every suite, group and signer (with HelloRetryRequest, compatibility mode, KeyUpdate
//! and close); a scripted client written with the primitives only (`tests/common/tls13_peer.rs` for the key schedule)
//! for the message-level checks and every negative case; and the RFC 8448 traces from the server's side, byte for byte.
//!
//! The server is a *test peer* (decision D3), which is what these tests make of it.
#![allow(clippy::doc_markdown)]
#![allow(clippy::many_single_char_names, clippy::cast_possible_truncation)]
#![allow(clippy::type_complexity, clippy::too_many_lines)]
#![allow(clippy::assert_is_empty, clippy::items_after_statements)]
#![allow(clippy::semicolon_if_nothing_returned, clippy::needless_pass_by_value)]

mod common;

use std::sync::OnceLock;

use common::rfc8448_trace::{Block, COMPAT, HRR, SIMPLE};
use common::tls13_peer::{
    Alg, HmacFor, KeyPair, exts, fake_chain, frame, u16be, vec8, vec16, vec24,
};
use common::{TestHasher, TestKey, gen_key, pattern, sha256, sha384, unhex};
use tlskit::auth::{Authenticator, ServerAuth, SignatureScheme, Verdict};
use tlskit::bignum::Uint;
use tlskit::record::{ContentType, Tls13Receiver, Tls13Sender, Tls13Suite};
use tlskit::rsa::{HashAlg, RsaPrivateKey, RsaPublicKey};
use tlskit::tls13::{
    Action, CipherSuite, Client, ClientExtension, ClientInputs, Config, CredentialChoice,
    CredentialInfo, CredentialRequest, CredentialSelector, Event, Level, NamedGroup, Server,
    ServerConfig, ServerCredential, ServerExtension, ServerHandshake, ServerInputs, Signer,
    UnrecognizedNamePolicy,
};
use tlskit::{Alert, Error, Result, ecdsa, p256, p384};

// ------------------------------------------------------------------ the caller's signers and verifier

/// The three kinds of server key the tests use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    P256,
    P384,
    Rsa,
}

const ALL_KINDS: [Kind; 3] = [Kind::P256, Kind::P384, Kind::Rsa];
const ALL_SUITES: [u16; 3] = [0x1301, 0x1302, 0x1303];
const ALL_GROUPS: [u16; 3] = [0x001d, 0x0017, 0x0018];

fn rsa_key() -> &'static TestKey {
    static KEY: OnceLock<TestKey> = OnceLock::new();
    KEY.get_or_init(|| gen_key(0x5eed_0013, 1024, 65537))
}

/// Signs with the crate's `ecdsa` (deterministic) or `rsa` (PSS, salt chosen by the test) primitives and records what
/// it was asked to sign.
struct AnySigner {
    kind: Kind,
    salt: Vec<u8>,
    calls: usize,
    last: Vec<u8>,
    fail: bool,
}

fn signer(kind: Kind) -> AnySigner {
    AnySigner {
        kind,
        salt: pattern(32),
        calls: 0,
        last: Vec::new(),
        fail: false,
    }
}

impl Signer for AnySigner {
    fn scheme(&self) -> SignatureScheme {
        match self.kind {
            Kind::P256 => SignatureScheme::ECDSA_SECP256R1_SHA256,
            Kind::P384 => SignatureScheme::ECDSA_SECP384R1_SHA384,
            Kind::Rsa => SignatureScheme::RSA_PSS_RSAE_SHA256,
        }
    }

    fn sign(&mut self, content: &[u8]) -> Result<Vec<u8>> {
        self.calls += 1;
        self.last = content.to_vec();
        if self.fail {
            return Err(Error::Invalid("the signer refused"));
        }
        match self.kind {
            Kind::P256 => {
                let k = p256::SecretKey::from_random_octets(&[0x42; 32])?;
                let sig =
                    ecdsa::p256::sign_deterministic(&k, &sha256(content), &HmacFor(Alg::S256))?;
                Ok(ecdsa::p256::encode_der(&sig)?)
            }
            Kind::P384 => {
                let k = p384::SecretKey::from_random_octets(&[0x43; 48])?;
                let sig =
                    ecdsa::p384::sign_deterministic(&k, &sha384(content), &HmacFor(Alg::S384))?;
                Ok(ecdsa::p384::encode_der(&sig)?)
            }
            Kind::Rsa => {
                let t = rsa_key();
                let k = RsaPrivateKey::from_be_bytes(&t.n, &t.e, &t.d)?;
                Ok(k.sign_pss(
                    &TestHasher,
                    HashAlg::Sha256,
                    HashAlg::Sha256,
                    &sha256(content),
                    &self.salt,
                )?)
            }
        }
    }
}

/// Verifies a CertificateVerify the way a caller's `Authenticator` would, with the matching public key.
struct VerifyAuth {
    kind: Kind,
    calls: usize,
    chain: Vec<Vec<u8>>,
    name: Option<String>,
}

fn verifier(kind: Kind) -> VerifyAuth {
    VerifyAuth {
        kind,
        calls: 0,
        chain: Vec::new(),
        name: None,
    }
}

fn verify_signature(kind: Kind, content: &[u8], sig: &[u8]) -> bool {
    match kind {
        Kind::P256 => {
            let k = p256::SecretKey::from_random_octets(&[0x42; 32]).unwrap();
            ecdsa::p256::verify_der(&k.public_key(), &sha256(content), sig).is_ok()
        }
        Kind::P384 => {
            let k = p384::SecretKey::from_random_octets(&[0x43; 48]).unwrap();
            ecdsa::p384::verify_der(&k.public_key(), &sha384(content), sig).is_ok()
        }
        Kind::Rsa => {
            let t = rsa_key();
            let k = RsaPublicKey::from_be_bytes(&t.n, &t.e).unwrap();
            k.verify_pss(
                &TestHasher,
                HashAlg::Sha256,
                HashAlg::Sha256,
                32,
                &sha256(content),
                sig,
            )
            .is_ok()
        }
    }
}

impl Authenticator for VerifyAuth {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        self.calls += 1;
        self.chain = a.certificates.iter().map(|c| c.to_vec()).collect();
        self.name = a.server_name.map(str::to_owned);
        let want = match self.kind {
            Kind::P256 => SignatureScheme::ECDSA_SECP256R1_SHA256,
            Kind::P384 => SignatureScheme::ECDSA_SECP384R1_SHA384,
            Kind::Rsa => SignatureScheme::RSA_PSS_RSAE_SHA256,
        };
        if a.scheme == want && verify_signature(self.kind, a.signed_content, a.signature) {
            Verdict::Accept
        } else {
            Verdict::Reject(Alert::DecryptError)
        }
    }
}

// ------------------------------------------------------------------ server construction

fn server_inputs() -> ServerInputs {
    ServerInputs {
        random: [0x5a; 32],
        x25519_secret: Some([0x21; 32]),
        p256_secret: Some([0x22; 32]),
        p384_secret: Some([0x23; 48]),
    }
}

fn server_config() -> ServerConfig {
    ServerConfig {
        certificate_chain: fake_chain(),
        ..ServerConfig::default()
    }
}

fn mk_server(f: impl FnOnce(&mut ServerConfig)) -> ServerHandshake<AnySigner> {
    let mut cfg = server_config();
    f(&mut cfg);
    ServerHandshake::new(cfg, server_inputs(), signer(Kind::P256)).expect("new")
}

fn drain<S: Signer>(h: &mut ServerHandshake<S>) -> Vec<Action> {
    std::iter::from_fn(|| h.poll()).collect()
}

// ------------------------------------------------------------------ ClientHello builder and scripted client

/// A ClientHello the test can change field by field.
#[derive(Clone)]
struct Ch {
    legacy_version: u16,
    random: [u8; 32],
    session_id: Vec<u8>,
    suites: Vec<u16>,
    compression: Vec<u8>,
    exts: Vec<(u16, Vec<u8>)>,
    with_exts: bool,
}

impl Ch {
    fn body(&self) -> Vec<u8> {
        let mut b = u16be(self.legacy_version).to_vec();
        b.extend_from_slice(&self.random);
        b.extend_from_slice(&vec8(&self.session_id));
        let mut s = Vec::new();
        for x in &self.suites {
            s.extend_from_slice(&x.to_be_bytes());
        }
        b.extend_from_slice(&vec16(&s));
        b.extend_from_slice(&vec8(&self.compression));
        if self.with_exts {
            b.extend_from_slice(&exts(&self.exts));
        }
        b
    }

    fn encode(&self) -> Vec<u8> {
        frame(1, &self.body())
    }

    fn set(&mut self, t: u16, d: Vec<u8>) {
        if let Some(e) = self.exts.iter_mut().find(|(x, _)| *x == t) {
            e.1 = d;
        } else {
            self.exts.push((t, d));
        }
    }

    fn remove(&mut self, t: u16) {
        self.exts.retain(|(x, _)| *x != t);
    }
}

fn key_share_ext(shares: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut l = Vec::new();
    for (g, k) in shares {
        l.extend_from_slice(&u16be(*g));
        l.extend_from_slice(&vec16(k));
    }
    vec16(&l)
}

fn list16(v: &[u16]) -> Vec<u8> {
    let mut l = Vec::new();
    for x in v {
        l.extend_from_slice(&x.to_be_bytes());
    }
    vec16(&l)
}

fn sni_ext(name: &str) -> Vec<u8> {
    let mut e = vec![0u8];
    e.extend_from_slice(&vec16(name.as_bytes()));
    vec16(&e)
}

fn alpn_ext(protos: &[&[u8]]) -> Vec<u8> {
    let mut l = Vec::new();
    for p in protos {
        l.extend_from_slice(&vec8(p));
    }
    vec16(&l)
}

const SIGALGS: [u16; 6] = [0x0403, 0x0503, 0x0804, 0x0805, 0x0401, 0x0201];

/// A well-formed ClientHello for `suite` with one share of `group` from `kp`.
fn base_ch(suite: u16, group: u16, kp: &KeyPair) -> Ch {
    Ch {
        legacy_version: 0x0303,
        random: [0x11; 32],
        session_id: Vec::new(),
        suites: vec![suite],
        compression: vec![0],
        exts: vec![
            (0, sni_ext("example.test")),
            (10, list16(&ALL_GROUPS)),
            (51, key_share_ext(&[(group, kp.public())])),
            (43, vec8(&[3, 4])),
            (13, list16(&SIGALGS)),
        ],
        with_exts: true,
    }
}

fn ext_of(msg: &[u8], typ: u16) -> Option<&[u8]> {
    // msg is a ServerHello or ClientHello; skip to the extension list.
    let b = &msg[4..];
    let sl = usize::from(b[34]);
    let mut p = 35 + sl;
    if msg[0] == 1 {
        let cl = usize::from(u16::from_be_bytes([b[p], b[p + 1]]));
        p += 2 + cl;
        p += 1 + usize::from(b[p]);
    } else {
        p += 3;
    }
    let el = usize::from(u16::from_be_bytes([b[p], b[p + 1]]));
    let e = &b[p + 2..p + 2 + el];
    let mut q = 0;
    while q < e.len() {
        let t = u16::from_be_bytes([e[q], e[q + 1]]);
        let l = usize::from(u16::from_be_bytes([e[q + 2], e[q + 3]]));
        if t == typ {
            return Some(&e[q + 4..q + 4 + l]);
        }
        q += 4 + l;
    }
    None
}

fn ext_types(msg: &[u8]) -> Vec<u16> {
    let b = &msg[4..];
    let sl = usize::from(b[34]);
    let p = 35 + sl + 3;
    let el = usize::from(u16::from_be_bytes([b[p], b[p + 1]]));
    let e = &b[p + 2..p + 2 + el];
    let mut out = Vec::new();
    let mut q = 0;
    while q < e.len() {
        out.push(u16::from_be_bytes([e[q], e[q + 1]]));
        q += 4 + usize::from(u16::from_be_bytes([e[q + 2], e[q + 3]]));
    }
    out
}

/// The client side of the key schedule, written with the primitives only: it checks the engine and makes the
/// client's Finished.
struct Sc {
    alg: Alg,
    group: u16,
    kp: KeyPair,
    transcript: Vec<u8>,
    master: Vec<u8>,
    c_hs: Vec<u8>,
    s_hs: Vec<u8>,
    c_ap: Vec<u8>,
    s_ap: Vec<u8>,
    exporter: Vec<u8>,
}

impl Sc {
    fn new(suite: u16, group: u16) -> Self {
        Self {
            alg: Alg::of_suite(suite),
            group,
            kp: KeyPair::new(group, 0x61),
            transcript: Vec::new(),
            master: Vec::new(),
            c_hs: Vec::new(),
            s_hs: Vec::new(),
            c_ap: Vec::new(),
            s_ap: Vec::new(),
            exporter: Vec::new(),
        }
    }

    fn th(&self) -> Vec<u8> {
        self.alg.digest(&self.transcript)
    }

    fn add(&mut self, m: &[u8]) {
        self.transcript.extend_from_slice(m);
    }

    /// After a HelloRetryRequest: the transcript restarts as `message_hash`.
    fn hello_retry(&mut self, hrr: &[u8]) {
        let h = self.alg.digest(&self.transcript);
        let mut t = vec![254, 0, 0, u8::try_from(h.len()).unwrap()];
        t.extend_from_slice(&h);
        self.transcript = t;
        self.add(hrr);
    }

    /// The ServerHello: adds it, derives everything up to the handshake traffic secrets.
    fn server_hello(&mut self, sh: &[u8]) {
        self.add(sh);
        let ks = ext_of(sh, 51).expect("key_share");
        assert_eq!(u16::from_be_bytes([ks[0], ks[1]]), self.group);
        let n = usize::from(u16::from_be_bytes([ks[2], ks[3]]));
        assert_eq!(ks.len(), 4 + n);
        let z = self.kp.agree(&ks[4..]);
        let a = self.alg;
        let zeros = vec![0u8; a.len()];
        let early = a.extract(&[], &zeros);
        let d = a.derive(&early, "derived", &a.digest(b""));
        let hs = a.extract(&d, &z);
        let th = self.th();
        self.c_hs = a.derive(&hs, "c hs traffic", &th);
        self.s_hs = a.derive(&hs, "s hs traffic", &th);
        let d2 = a.derive(&hs, "derived", &a.digest(b""));
        self.master = a.extract(&d2, &zeros);
    }

    fn verify_data(&self, base: &[u8]) -> Vec<u8> {
        let a = self.alg;
        let fk = a.label(base, "finished", b"", a.len());
        a.hmac(&fk, &self.th())
    }

    /// The server's Finished must be what the transcript says; then the application secrets exist.
    fn server_finished(&mut self, fin: &[u8]) {
        assert_eq!(fin[0], 20);
        assert_eq!(&fin[4..], self.verify_data(&self.s_hs).as_slice());
        self.add(fin);
        let a = self.alg;
        let th = self.th();
        self.c_ap = a.derive(&self.master, "c ap traffic", &th);
        self.s_ap = a.derive(&self.master, "s ap traffic", &th);
        self.exporter = a.derive(&self.master, "exp master", &th);
    }

    fn finished(&self) -> Vec<u8> {
        frame(20, &self.verify_data(&self.c_hs))
    }

    fn resumption(&mut self, cfin: &[u8]) -> Vec<u8> {
        self.add(cfin);
        let th = self.th();
        self.alg.derive(&self.master, "res master", &th)
    }
}

/// What a ClientHello produced, in order.
struct Flight {
    sh: Vec<u8>,
    ccs: usize,
    messages: Vec<Vec<u8>>,
    actions: Vec<Action>,
}

/// Splits the actions after a successful ClientHello: ServerHello, optional ChangeCipherSpec, the key installs
/// and the four encrypted messages, checking their order.
fn flight_of(actions: Vec<Action>) -> Flight {
    let mut it = actions.into_iter();
    let Some(Action::SendHandshake {
        level: Level::Initial,
        message: sh,
    }) = it.next()
    else {
        panic!("the first action is the ServerHello");
    };
    let mut ccs = 0;
    let mut messages = Vec::new();
    let mut rest = Vec::new();
    for a in it {
        match a {
            Action::SendChangeCipherSpec => ccs += 1,
            Action::SendHandshake {
                level: Level::Handshake,
                message,
            } => messages.push(message),
            other => rest.push(other),
        }
    }
    Flight {
        sh,
        ccs,
        messages,
        actions: rest,
    }
}

fn expect_alert<S: Signer>(h: &mut ServerHandshake<S>, msg: &[u8], a: Alert) {
    assert_eq!(h.handle_message(msg), Err(Error::Alert(a)), "{a:?}");
    let acts = drain(h);
    assert!(
        matches!(acts.as_slice(), [Action::Alert(x)] if *x == a),
        "only the alert {a:?} is queued, got {acts:?}"
    );
    assert!(h.is_failed());
    assert!(h.secrets().handshake_secret().is_none());
    assert!(h.secrets().client_application_traffic_secret().is_none());
    assert_eq!(
        h.handle_message(msg),
        Err(Error::Alert(Alert::UnexpectedMessage))
    );
}

fn key_pair_for(group: u16) -> KeyPair {
    KeyPair::new(group, 0x61)
}

fn ch_for(suite: u16, group: u16) -> Ch {
    base_ch(suite, group, &key_pair_for(group))
}

// ------------------------------------------------------------------ the message-level handshake

/// Runs a whole handshake at message level against the scripted client and checks every message and secret.
fn message_level(suite: u16, group: u16, kind: Kind, session_id: Vec<u8>) {
    let mut ch = ch_for(suite, group);
    ch.session_id = session_id.clone();
    let mut s = ServerHandshake::new(
        ServerConfig {
            cipher_suites: vec![CipherSuite(suite)],
            groups: vec![NamedGroup(group)],
            ..server_config()
        },
        server_inputs(),
        signer(kind),
    )
    .expect("new");
    let mut c = Sc::new(suite, group);
    // The client's share must be for the group the server holds: both use the seed of `KeyPair::new`.
    let ch_bytes = ch.encode();
    c.add(&ch_bytes);
    s.handle_message(&ch_bytes).expect("ClientHello");
    let f = flight_of(drain(&mut s));
    // ServerHello (4.2.3).
    assert_eq!(f.sh[0], 2);
    assert_eq!(&f.sh[4..6], &[3, 3]);
    assert_eq!(&f.sh[6..38], &[0x5a; 32]);
    assert_eq!(usize::from(f.sh[38]), session_id.len());
    assert_eq!(&f.sh[39..39 + session_id.len()], session_id.as_slice());
    let p = 39 + session_id.len();
    assert_eq!(&f.sh[p..p + 2], &suite.to_be_bytes());
    assert_eq!(f.sh[p + 2], 0);
    assert_eq!(ext_types(&f.sh), vec![51, 43]);
    assert_eq!(ext_of(&f.sh, 43), Some(&[3u8, 4][..]));
    assert_eq!(f.ccs, usize::from(!session_id.is_empty()));
    c.server_hello(&f.sh);
    assert_eq!(s.cipher_suite(), Some(CipherSuite(suite)));
    assert_eq!(s.named_group(), Some(NamedGroup(group)));
    assert_eq!(
        s.secrets().client_handshake_traffic_secret().unwrap(),
        c.c_hs
    );
    assert_eq!(
        s.secrets().server_handshake_traffic_secret().unwrap(),
        c.s_hs
    );
    assert_eq!(s.secrets().master_secret().unwrap(), c.master);
    // The key installs: write handshake (server secret), read handshake (client secret), then application write.
    let a = c.alg;
    let key_len = if suite == 0x1301 { 16 } else { 32 };
    let mut installs = f.actions.into_iter();
    // The ServerHello flight order: SetWriteKeys(Handshake), SetReadKeys(Handshake) came before the messages in
    // the action list; `flight_of` kept the keys in `rest` in order.
    let Some(Action::SetWriteKeys { level, keys }) = installs.next() else {
        panic!("write keys")
    };
    assert_eq!(level, Level::Handshake);
    assert_eq!(keys.secret.as_bytes(), c.s_hs.as_slice());
    assert_eq!(
        keys.key.as_bytes(),
        a.label(&c.s_hs, "key", b"", key_len).as_slice()
    );
    assert_eq!(keys.iv.as_slice(), a.label(&c.s_hs, "iv", b"", 12));
    let Some(Action::SetReadKeys { level, keys }) = installs.next() else {
        panic!("read keys")
    };
    assert_eq!(level, Level::Handshake);
    assert_eq!(keys.secret.as_bytes(), c.c_hs.as_slice());
    // EncryptedExtensions: no extension offered by the client that the server answers except the SNI ack.
    assert_eq!(f.messages.len(), 4);
    let ee = &f.messages[0];
    assert_eq!(ee[0], 8);
    assert_eq!(&ee[4..], exts(&[(0, vec![])]).as_slice());
    c.add(ee);
    // Certificate: empty context, the chain, no entry extensions.
    let cert = &f.messages[1];
    assert_eq!(cert[0], 11);
    assert_eq!(
        &cert[4..],
        common::tls13_peer::Server::certificate_body(&fake_chain(), &[]).as_slice()
    );
    c.add(cert);
    // CertificateVerify: the scheme, and a signature over the transcript through the Certificate.
    let cv = &f.messages[2];
    assert_eq!(cv[0], 15);
    let mut content = vec![0x20u8; 64];
    content.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    content.push(0);
    content.extend_from_slice(&c.th());
    assert_eq!(s.signer().last, content);
    assert_eq!(s.signer().calls, 1);
    let scheme = u16::from_be_bytes([cv[4], cv[5]]);
    assert_eq!(scheme, s.signer().scheme().0);
    let sl = usize::from(u16::from_be_bytes([cv[6], cv[7]]));
    assert_eq!(cv.len(), 8 + sl);
    assert!(verify_signature(kind, &content, &cv[8..]));
    c.add(cv);
    // Finished, and the application secrets.
    c.server_finished(&f.messages[3]);
    let Some(Action::SetWriteKeys { level, keys }) = installs.next() else {
        panic!("application write keys")
    };
    assert_eq!(level, Level::Application);
    assert_eq!(keys.secret.as_bytes(), c.s_ap.as_slice());
    assert!(installs.next().is_none());
    assert!(s.poll().is_none());
    assert!(!s.is_connected());
    // Nothing is installed for reading before the client's Finished is checked.
    let cfin = c.finished();
    s.handle_message(&cfin).expect("client Finished");
    let acts = drain(&mut s);
    assert_eq!(acts.len(), 2, "{acts:?}");
    let Action::SetReadKeys { level, keys } = &acts[0] else {
        panic!("application read keys")
    };
    assert_eq!(*level, Level::Application);
    assert_eq!(keys.secret.as_bytes(), c.c_ap.as_slice());
    assert!(matches!(acts[1], Action::Complete));
    assert!(s.is_connected());
    let sec = s.secrets();
    assert_eq!(sec.client_application_traffic_secret().unwrap(), c.c_ap);
    assert_eq!(sec.server_application_traffic_secret().unwrap(), c.s_ap);
    assert_eq!(sec.exporter_secret().unwrap(), c.exporter);
    assert_eq!(sec.resumption_secret().unwrap(), c.resumption(&cfin));
    assert_eq!(s.server_name(), Some("example.test"));
}

#[test]
fn server_handshake() {
    for suite in ALL_SUITES {
        for group in ALL_GROUPS {
            message_level(suite, group, Kind::P256, Vec::new());
        }
    }
    for kind in ALL_KINDS {
        message_level(0x1301, 0x001d, kind, Vec::new());
    }
    // Compatibility mode: the client's session id is echoed and one ChangeCipherSpec follows the ServerHello.
    message_level(0x1303, 0x0017, Kind::P256, vec![0x77; 32]);
    message_level(0x1301, 0x001d, Kind::P256, vec![1]);
}

// ------------------------------------------------------------------ the client against the server

fn client_cfg(suite: u16, shares: &[u16]) -> Config {
    Config {
        server_name: Some("example.test".into()),
        cipher_suites: vec![CipherSuite(suite)],
        key_share_groups: shares.iter().copied().map(NamedGroup).collect(),
        ..Config::default()
    }
}

fn client_inputs(sid: &[u8]) -> ClientInputs {
    ClientInputs {
        random: [0x31; 32],
        legacy_session_id: sid.to_vec(),
        x25519_secret: Some([0x32; 32]),
        p256_secret: Some([0x33; 32]),
        p384_secret: Some([0x34; 48]),
    }
}

/// Moves the octets between the two until both are quiet, in pieces of `chunk` octets.
fn run<S: Signer>(c: &mut Client<VerifyAuth>, s: &mut Server<S>, chunk: usize) {
    for _ in 0..30 {
        let co = c.take_output();
        let so = s.take_output();
        if co.is_empty() && so.is_empty() {
            return;
        }
        for part in co.chunks(chunk) {
            s.handle_input(part).expect("server input");
        }
        for part in so.chunks(chunk) {
            c.handle_input(part).expect("client input");
        }
    }
    panic!("no quiet");
}

struct Pair {
    c: Client<VerifyAuth>,
    s: Server<AnySigner>,
}

fn pair(
    suite: u16,
    client_shares: &[u16],
    server_groups: &[u16],
    kind: Kind,
    compat: bool,
    cookie: Option<&[u8]>,
) -> Pair {
    let mut cfg = client_cfg(suite, client_shares);
    cfg.compatibility_mode = compat;
    let sid = if compat { vec![0x9c; 32] } else { Vec::new() };
    let c = Client::new(cfg, client_inputs(&sid), verifier(kind)).expect("client");
    let s = Server::new(
        ServerConfig {
            cipher_suites: vec![CipherSuite(suite)],
            groups: server_groups.iter().copied().map(NamedGroup).collect(),
            retry_cookie: cookie.map(<[u8]>::to_vec),
            ..server_config()
        },
        server_inputs(),
        signer(kind),
    )
    .expect("server");
    Pair { c, s }
}

fn data_both_ways(p: &mut Pair, chunk: usize) {
    let big = vec![0xa5u8; 40_000];
    p.c.send_application_data(&big).unwrap();
    p.s.send_application_data(b"hello from the server").unwrap();
    p.s.send_application_data(b"").unwrap();
    run(&mut p.c, &mut p.s, chunk);
    let mut got = Vec::new();
    while let Some(e) = p.s.poll_event() {
        if let Event::ApplicationData(d) = e {
            got.extend_from_slice(&d);
        }
    }
    assert_eq!(got, big);
    let mut got = Vec::new();
    while let Some(e) = p.c.poll_event() {
        if let Event::ApplicationData(d) = e {
            got.extend_from_slice(&d);
        }
    }
    assert_eq!(got, b"hello from the server");
}

fn handshake_events(p: &mut Pair) {
    assert_eq!(p.c.poll_event(), Some(Event::HandshakeComplete));
    assert_eq!(p.s.poll_event(), Some(Event::HandshakeComplete));
    assert!(p.c.is_connected() && p.s.is_connected());
    // Both sides derived the same secrets.
    let (cs, ss) = (p.c.handshake().secrets(), p.s.handshake().secrets());
    assert_eq!(
        cs.client_application_traffic_secret(),
        ss.client_application_traffic_secret()
    );
    assert_eq!(
        cs.server_application_traffic_secret(),
        ss.server_application_traffic_secret()
    );
    assert_eq!(cs.exporter_secret(), ss.exporter_secret());
    assert_eq!(cs.resumption_secret(), ss.resumption_secret());
    assert_eq!(cs.master_secret(), ss.master_secret());
}

#[test]
fn client_against_server_over_records() {
    for suite in ALL_SUITES {
        for group in ALL_GROUPS {
            for chunk in [usize::MAX, 1] {
                let mut p = pair(suite, &[group], &[group], Kind::P256, false, None);
                run(&mut p.c, &mut p.s, chunk);
                handshake_events(&mut p);
                assert_eq!(p.s.handshake().cipher_suite(), Some(CipherSuite(suite)));
                assert_eq!(p.s.handshake().named_group(), Some(NamedGroup(group)));
                assert!(!p.s.handshake().retry_sent());
                data_both_ways(&mut p, chunk);
            }
        }
    }
    // Every signer, with the name and chain reaching the client's Authenticator.
    for kind in ALL_KINDS {
        let mut p = pair(0x1301, &[0x001d], &[0x001d], kind, false, None);
        run(&mut p.c, &mut p.s, usize::MAX);
        handshake_events(&mut p);
        assert_eq!(p.c.handshake().authenticator().chain, fake_chain());
        assert_eq!(
            p.c.handshake().authenticator().name.as_deref(),
            Some("example.test")
        );
        assert_eq!(p.s.handshake().signer().calls, 1);
        data_both_ways(&mut p, usize::MAX);
    }
}

#[test]
fn hello_retry_request_loopback() {
    // The client's only share is not the server's group: one HelloRetryRequest, then the same handshake. Every pair
    // of groups, a cookie or none, compatibility mode or not.
    for (cg, sg) in [
        (0x001d, 0x0017),
        (0x001d, 0x0018),
        (0x0017, 0x001d),
        (0x0017, 0x0018),
        (0x0018, 0x001d),
    ] {
        for suite in ALL_SUITES {
            for cookie in [None, Some(&b"stateless-cookie"[..])] {
                for compat in [false, true] {
                    let mut p = pair(suite, &[cg], &[sg], Kind::P256, compat, cookie);
                    run(&mut p.c, &mut p.s, 7);
                    handshake_events(&mut p);
                    assert!(p.s.handshake().retry_sent());
                    assert_eq!(p.s.handshake().named_group(), Some(NamedGroup(sg)));
                    assert_eq!(p.s.handshake().cipher_suite(), Some(CipherSuite(suite)));
                    data_both_ways(&mut p, 1000);
                }
            }
        }
    }
    // A cookie with an acceptable share still costs one round trip, and a group retry is not needed.
    let mut p = pair(0x1301, &[0x001d], &[0x001d], Kind::P256, false, Some(b"c"));
    run(&mut p.c, &mut p.s, usize::MAX);
    handshake_events(&mut p);
    assert!(p.s.handshake().retry_sent());
    assert_eq!(p.s.handshake().named_group(), Some(NamedGroup(0x001d)));
}

#[test]
fn the_server_prefers_a_share_it_can_use_over_a_retry() {
    // The client sends shares for X25519 and P-256; the server prefers P-256 and holds X25519 too: P-256 is used
    // (the server's order among the shares offered) without a HelloRetryRequest.
    let cfg = client_cfg(0x1301, &[0x001d, 0x0017]);
    let mut c = Client::new(cfg, client_inputs(&[]), verifier(Kind::P256)).unwrap();
    let mut s = Server::new(
        ServerConfig {
            groups: vec![
                NamedGroup::SECP384R1,
                NamedGroup::SECP256R1,
                NamedGroup::X25519,
            ],
            ..server_config()
        },
        server_inputs(),
        signer(Kind::P256),
    )
    .unwrap();
    run(&mut c, &mut s, usize::MAX);
    assert!(s.handshake().secrets().master_secret().is_some());
    assert!(!s.handshake().retry_sent());
    assert_eq!(s.handshake().named_group(), Some(NamedGroup::SECP256R1));
    assert_eq!(c.poll_event(), Some(Event::HandshakeComplete));
}

#[test]
fn compatibility_mode_change_cipher_spec_is_sent_once_after_the_first_message() {
    for (shares, groups) in [(0x001du16, 0x001du16), (0x001d, 0x0017)] {
        let mut p = pair(0x1301, &[shares], &[groups], Kind::P256, true, None);
        let ch = p.c.take_output();
        p.s.handle_input(&ch).unwrap();
        let out = p.s.take_output();
        // The first record is the ServerHello or HelloRetryRequest, the second the dummy ChangeCipherSpec.
        assert_eq!(&out[..3], &[0x16, 3, 3]);
        let n = 5 + usize::from(u16::from_be_bytes([out[3], out[4]]));
        assert_eq!(&out[n..n + 6], &[0x14, 3, 3, 0, 1, 1]);
        // Exactly one such record in the whole server output.
        let mut count = 0;
        let mut rest = &out[..];
        while !rest.is_empty() {
            let l = 5 + usize::from(u16::from_be_bytes([rest[3], rest[4]]));
            count += usize::from(rest[0] == 0x14);
            rest = &rest[l..];
        }
        assert_eq!(count, 1);
        p.c.handle_input(&out).unwrap();
        run(&mut p.c, &mut p.s, usize::MAX);
        handshake_events(&mut p);
    }
    // Without a session id the server sends none.
    let mut p = pair(0x1301, &[0x001d], &[0x001d], Kind::P256, false, None);
    run(&mut p.c, &mut p.s, usize::MAX);
    handshake_events(&mut p);
}

#[test]
fn key_update_and_close_over_records() {
    let mut p = pair(0x1302, &[0x001d], &[0x001d], Kind::P256, false, None);
    run(&mut p.c, &mut p.s, usize::MAX);
    handshake_events(&mut p);
    let before =
        p.s.handshake()
            .secrets()
            .server_application_traffic_secret()
            .unwrap()
            .to_vec();
    // The server updates its sending keys and asks the client to answer; both directions ratchet.
    p.s.key_update(true).unwrap();
    p.s.send_application_data(b"after the update").unwrap();
    run(&mut p.c, &mut p.s, 5);
    let mut got = Vec::new();
    while let Some(e) = p.c.poll_event() {
        if let Event::ApplicationData(d) = e {
            got.extend_from_slice(&d);
        }
    }
    assert_eq!(got, b"after the update");
    let after =
        p.s.handshake()
            .secrets()
            .server_application_traffic_secret()
            .unwrap()
            .to_vec();
    assert_ne!(before, after);
    assert_eq!(
        p.c.handshake()
            .secrets()
            .server_application_traffic_secret(),
        Some(after.as_slice())
    );
    // The client answered: its secret moved, and the server's receiving secret moved with it.
    assert_eq!(
        p.c.handshake()
            .secrets()
            .client_application_traffic_secret(),
        p.s.handshake()
            .secrets()
            .client_application_traffic_secret()
    );
    data_both_ways(&mut p, usize::MAX);
    // close_notify from the server: the client sees PeerClosed and the server stops writing.
    p.s.close();
    run(&mut p.c, &mut p.s, usize::MAX);
    assert_eq!(p.c.poll_event(), Some(Event::PeerClosed));
    assert!(p.s.send_application_data(b"x").is_err());
    // And from the client's side: close_notify arrives as PeerClosed on the server.
    let mut p = pair(0x1301, &[0x001d], &[0x001d], Kind::P256, false, None);
    run(&mut p.c, &mut p.s, usize::MAX);
    handshake_events(&mut p);
    p.c.close();
    run(&mut p.c, &mut p.s, usize::MAX);
    assert_eq!(p.s.poll_event(), Some(Event::PeerClosed));
    assert!(p.s.handshake().peer_closed());
}

// ------------------------------------------------------------------ the rules of the ClientHello

fn run_hello(ch: &Ch) -> (ServerHandshake<AnySigner>, Result<()>) {
    let mut s = mk_server(|_| {});
    let r = s.handle_message(&ch.encode());
    (s, r)
}

fn hello_rejected(name: &str, change: impl FnOnce(&mut Ch), a: Alert) {
    let mut ch = ch_for(0x1301, 0x001d);
    change(&mut ch);
    let (mut s, r) = run_hello(&ch);
    assert_eq!(r, Err(Error::Alert(a)), "{name}");
    let acts = drain(&mut s);
    assert!(
        matches!(acts.as_slice(), [Action::Alert(x)] if *x == a),
        "{name}: {acts:?}"
    );
    assert!(s.is_failed(), "{name}");
}

#[test]
fn client_hello_rules() {
    // The honest one passes.
    let (mut s, r) = run_hello(&ch_for(0x1301, 0x001d));
    r.expect("honest hello");
    assert!(drain(&mut s).len() > 4);

    // Version negotiation (RFC 9846 4.2.2, 4.3.1): a server that speaks only 1.3 gives protocol_version.
    hello_rejected(
        "legacy_version",
        |c| c.legacy_version = 0x0301,
        Alert::ProtocolVersion,
    );
    hello_rejected(
        "legacy_version 0x0304",
        |c| c.legacy_version = 0x0304,
        Alert::ProtocolVersion,
    );
    hello_rejected(
        "no supported_versions",
        |c| c.remove(43),
        Alert::ProtocolVersion,
    );
    hello_rejected(
        "TLS 1.2 only",
        |c| c.set(43, vec8(&[3, 3])),
        Alert::ProtocolVersion,
    );
    hello_rejected(
        "TLS 1.2 and 1.1",
        |c| c.set(43, vec8(&[3, 3, 3, 2])),
        Alert::ProtocolVersion,
    );
    hello_rejected(
        "no extensions at all (a TLS 1.2 hello)",
        |c| c.with_exts = false,
        Alert::ProtocolVersion,
    );
    // Unknown versions are ignored (4.3.1): the list may contain 1.3 among others.
    let mut ch = ch_for(0x1301, 0x001d);
    ch.set(43, vec8(&[0x7a, 0x7a, 3, 4, 3, 3]));
    run_hello(&ch)
        .1
        .expect("unknown and old versions are ignored");
    // A malformed list is a decode_error.
    hello_rejected(
        "odd versions",
        |c| c.set(43, vec8(&[3, 4, 3])),
        Alert::DecodeError,
    );
    hello_rejected(
        "empty versions",
        |c| c.set(43, vec8(&[])),
        Alert::DecodeError,
    );
    hello_rejected(
        "versions trailing",
        |c| c.set(43, [vec8(&[3, 4]), vec![0]].concat()),
        Alert::DecodeError,
    );

    // Mandatory extensions (9.2): missing_extension.
    hello_rejected(
        "no signature_algorithms",
        |c| c.remove(13),
        Alert::MissingExtension,
    );
    hello_rejected(
        "no supported_groups",
        |c| c.remove(10),
        Alert::MissingExtension,
    );
    hello_rejected("no key_share", |c| c.remove(51), Alert::MissingExtension);
    hello_rejected(
        "neither groups nor share",
        |c| {
            c.remove(10);
            c.remove(51);
        },
        Alert::MissingExtension,
    );
    // An empty share list is legal: it asks for a HelloRetryRequest.
    let mut ch = ch_for(0x1301, 0x001d);
    ch.set(51, key_share_ext(&[]));
    let (mut s, r) = run_hello(&ch);
    r.expect("empty client_shares");
    assert!(s.retry_sent());
    assert!(matches!(
        drain(&mut s).first(),
        Some(Action::SendHandshake {
            level: Level::Initial,
            ..
        })
    ));

    // Legacy fields.
    hello_rejected(
        "compression 1",
        |c| c.compression = vec![1],
        Alert::IllegalParameter,
    );
    hello_rejected(
        "compression 0 and 1",
        |c| c.compression = vec![0, 1],
        Alert::IllegalParameter,
    );
    hello_rejected(
        "compression empty",
        |c| c.compression = vec![],
        Alert::DecodeError,
    );
    hello_rejected("no suites", |c| c.suites = vec![], Alert::DecodeError);
    hello_rejected(
        "session id 33",
        |c| c.session_id = vec![1; 33],
        Alert::DecodeError,
    );

    // Duplicate extensions (4.3).
    hello_rejected(
        "duplicate extension",
        |c| {
            let e = c.exts[0].clone();
            c.exts.push(e);
        },
        Alert::IllegalParameter,
    );
    hello_rejected(
        "duplicate unknown extension",
        |c| {
            c.exts.push((0x4242, vec![1]));
            c.exts.push((0x4242, vec![2]));
        },
        Alert::IllegalParameter,
    );
    // Unknown extensions are ignored (4.2.2).
    let mut ch = ch_for(0x1301, 0x001d);
    ch.exts.push((0x4242, vec![1, 2, 3]));
    run_hello(&ch).1.expect("unknown extensions are ignored");

    // Malformed extension bodies: decode_error.
    hello_rejected(
        "empty sigalgs",
        |c| c.set(13, vec16(&[])),
        Alert::DecodeError,
    );
    hello_rejected(
        "odd sigalgs",
        |c| c.set(13, vec16(&[4, 3, 8])),
        Alert::DecodeError,
    );
    hello_rejected(
        "sigalgs trailing",
        |c| c.set(13, [list16(&[0x0403]), vec![0]].concat()),
        Alert::DecodeError,
    );
    hello_rejected(
        "empty groups",
        |c| c.set(10, vec16(&[])),
        Alert::DecodeError,
    );
    hello_rejected(
        "odd groups",
        |c| c.set(10, vec16(&[0, 0x1d, 0])),
        Alert::DecodeError,
    );
    hello_rejected("empty sni", |c| c.set(0, vec16(&[])), Alert::DecodeError);
    hello_rejected(
        "sni trailing",
        |c| c.set(0, [sni_ext("a"), vec![0]].concat()),
        Alert::DecodeError,
    );
    hello_rejected(
        "two host names",
        |c| {
            let mut e = vec![0u8];
            e.extend_from_slice(&vec16(b"a.test"));
            e.push(0);
            e.extend_from_slice(&vec16(b"b.test"));
            c.set(0, vec16(&e));
        },
        Alert::IllegalParameter,
    );
    hello_rejected(
        "early_data with a body",
        |c| c.set(42, vec![0]),
        Alert::DecodeError,
    );
    hello_rejected(
        "empty cookie",
        |c| c.set(44, vec16(&[])),
        Alert::DecodeError,
    );
    hello_rejected("empty alpn", |c| c.set(16, vec16(&[])), Alert::DecodeError);
    hello_rejected(
        "empty alpn name",
        |c| c.set(16, vec16(&[0])),
        Alert::DecodeError,
    );
    // A cookie in a first ClientHello is not one this server issued.
    hello_rejected(
        "cookie in the first hello",
        |c| c.set(44, vec16(b"x")),
        Alert::IllegalParameter,
    );

    // Key shares (4.3.8).
    let kp = key_pair_for(0x001d);
    hello_rejected(
        "share for an unlisted group",
        |c| c.set(10, list16(&[0x0017, 0x0018])),
        Alert::IllegalParameter,
    );
    hello_rejected(
        "two shares for one group",
        |c| {
            c.set(
                51,
                key_share_ext(&[(0x001d, kp.public()), (0x001d, kp.public())]),
            )
        },
        Alert::IllegalParameter,
    );
    hello_rejected(
        "empty key_exchange",
        |c| c.set(51, key_share_ext(&[(0x001d, vec![])])),
        Alert::DecodeError,
    );
    hello_rejected(
        "short x25519 share",
        |c| c.set(51, key_share_ext(&[(0x001d, vec![7; 31])])),
        Alert::IllegalParameter,
    );
    hello_rejected(
        "all-zero x25519 share",
        |c| c.set(51, key_share_ext(&[(0x001d, vec![0; 32])])),
        Alert::IllegalParameter,
    );
    hello_rejected(
        "P-256 point off the curve",
        |c| {
            let mut p = vec![4u8];
            p.extend_from_slice(&[1; 64]);
            c.set(51, key_share_ext(&[(0x0017, p)]));
        },
        Alert::IllegalParameter,
    );
    hello_rejected(
        "compressed P-256 point",
        |c| {
            let mut p = vec![2u8];
            p.extend_from_slice(&[1; 32]);
            c.set(51, key_share_ext(&[(0x0017, p)]));
        },
        Alert::IllegalParameter,
    );
    hello_rejected(
        "P-384 point off the curve",
        |c| {
            let mut p = vec![4u8];
            p.extend_from_slice(&[1; 96]);
            c.set(51, key_share_ext(&[(0x0018, p)]));
        },
        Alert::IllegalParameter,
    );

    // Selection failures: handshake_failure.
    hello_rejected(
        "only unknown suites",
        |c| c.suites = vec![0x0a0a, 0xc02f, 0x1304],
        Alert::HandshakeFailure,
    );
    hello_rejected(
        "only unsupported groups",
        |c| {
            c.set(10, list16(&[0x0019, 0x001e, 0x0100]));
            c.set(51, key_share_ext(&[(0x0019, vec![4; 133])]));
        },
        Alert::HandshakeFailure,
    );
    hello_rejected(
        "no group at all in common, no share",
        |c| {
            c.set(10, list16(&[0x0100]));
            c.set(51, key_share_ext(&[]));
        },
        Alert::HandshakeFailure,
    );
    hello_rejected(
        "signature_algorithms without the signer's scheme",
        |c| c.set(13, list16(&[0x0503, 0x0804, 0x0401])),
        Alert::HandshakeFailure,
    );
    hello_rejected(
        "only legacy and unknown signature schemes",
        |c| c.set(13, list16(&[0x0201, 0x0203, 0x0807])),
        Alert::HandshakeFailure,
    );
    // The client's suite order does not matter; unknown ones are ignored (4.2.2).
    let mut ch = ch_for(0x1301, 0x001d);
    ch.suites = vec![0x0a0a, 0x1303, 0xc02f, 0x1301];
    let (mut s, r) = run_hello(&ch);
    r.expect("unknown suites are ignored");
    assert_eq!(s.cipher_suite(), Some(CipherSuite::AES_128_GCM_SHA256));
    let _ = drain(&mut s);
    // The server's preference decides: with the default order it picks 0x1301 even if the client lists 0x1303 first.
    let mut ch = ch_for(0x1301, 0x001d);
    ch.suites = vec![0x1303, 0x1302, 0x1301];
    let (s, r) = run_hello(&ch);
    r.unwrap();
    assert_eq!(s.cipher_suite(), Some(CipherSuite::AES_128_GCM_SHA256));
}

#[test]
fn a_signer_that_fails_ends_the_handshake_with_internal_error() {
    let mut s = ServerHandshake::new(
        server_config(),
        server_inputs(),
        AnySigner {
            fail: true,
            ..signer(Kind::P256)
        },
    )
    .unwrap();
    let r = s.handle_message(&ch_for(0x1301, 0x001d).encode());
    assert_eq!(r, Err(Error::Alert(Alert::InternalError)));
    assert!(s.is_failed());
}

#[test]
fn every_truncation_and_extension_of_a_client_hello_is_an_error() {
    let ch = ch_for(0x1301, 0x001d);
    let body = ch.body();
    let msg = ch.encode();
    // The body without its extension block is a TLS 1.2 style hello: protocol_version. Everything shorter or in the
    // middle of the block is a decode_error.
    let ext_start = body.len() - exts(&ch.exts).len();
    for n in 0..body.len() {
        let mut s = mk_server(|_| {});
        let r = s.handle_message(&frame(1, &body[..n]));
        let want = if n == ext_start {
            Alert::ProtocolVersion
        } else {
            Alert::DecodeError
        };
        assert_eq!(r, Err(Error::Alert(want)), "body cut at {n}");
    }
    // The message cut anywhere, with the length field saying more.
    for n in 0..msg.len() {
        let mut s = mk_server(|_| {});
        assert_eq!(
            s.handle_message(&msg[..n]),
            Err(Error::Alert(Alert::DecodeError)),
            "message cut at {n}"
        );
    }
    // Octets after the extension block, or after the message.
    let mut longer = body.clone();
    longer.push(0);
    let mut s = mk_server(|_| {});
    assert_eq!(
        s.handle_message(&frame(1, &longer)),
        Err(Error::Alert(Alert::DecodeError))
    );
    let mut longer = msg.clone();
    longer.push(0);
    let mut s = mk_server(|_| {});
    assert_eq!(
        s.handle_message(&longer),
        Err(Error::Alert(Alert::DecodeError))
    );
    // Every extension body cut by one octet, with its length fields fixed up, is rejected or at least never a panic
    // (a few cuts leave a well-formed shorter list).
    for i in 0..ch.exts.len() {
        let mut c2 = ch.clone();
        let d = &mut c2.exts[i].1;
        if d.is_empty() {
            continue;
        }
        d.pop();
        let mut s = mk_server(|_| {});
        assert!(s.handle_message(&c2.encode()).is_err(), "extension {i}");
    }
}

#[test]
fn messages_out_of_order_are_unexpected_message() {
    let ch = ch_for(0x1301, 0x001d);
    // Before the ClientHello.
    for t in [2u8, 8, 11, 15, 20, 24, 4, 5] {
        let mut s = mk_server(|_| {});
        expect_alert(&mut s, &frame(t, &[0; 4]), Alert::UnexpectedMessage);
    }
    // After the ClientHello: another ClientHello (no retry was sent), a Certificate or a KeyUpdate.
    for t in [1u8, 11, 15, 24, 4, 5, 8, 2] {
        let mut s = mk_server(|_| {});
        s.handle_message(&ch.encode()).unwrap();
        let _ = drain(&mut s);
        expect_alert(&mut s, &frame(t, &[0; 4]), Alert::UnexpectedMessage);
    }
    // After the handshake: a ClientHello (4.2.2), a NewSessionTicket (a client sends none), a Certificate, an
    // EndOfEarlyData (0-RTT is not accepted).
    for t in [1u8, 4, 11, 15, 20, 5, 2] {
        let (mut s, _c) = connected(0x1301, 0x001d);
        expect_alert(&mut s, &frame(t, &[0; 4]), Alert::UnexpectedMessage);
    }
}

/// A server that completed a handshake with the scripted client.
fn connected(suite: u16, group: u16) -> (ServerHandshake<AnySigner>, Sc) {
    let ch = ch_for(suite, group);
    let mut s = ServerHandshake::new(
        ServerConfig {
            cipher_suites: vec![CipherSuite(suite)],
            groups: vec![NamedGroup(group)],
            ..server_config()
        },
        server_inputs(),
        signer(Kind::P256),
    )
    .unwrap();
    let mut c = Sc::new(suite, group);
    c.add(&ch.encode());
    s.handle_message(&ch.encode()).unwrap();
    let f = flight_of(drain(&mut s));
    c.server_hello(&f.sh);
    for m in &f.messages[..3] {
        c.add(m);
    }
    c.server_finished(&f.messages[3]);
    s.handle_message(&c.finished()).unwrap();
    let _ = drain(&mut s);
    assert!(s.is_connected());
    (s, c)
}

#[test]
fn client_finished_checks() {
    for suite in ALL_SUITES {
        let ch = ch_for(suite, 0x001d);
        let mk = || {
            let mut s = ServerHandshake::new(
                ServerConfig {
                    cipher_suites: vec![CipherSuite(suite)],
                    ..server_config()
                },
                server_inputs(),
                signer(Kind::P256),
            )
            .unwrap();
            let mut c = Sc::new(suite, 0x001d);
            c.add(&ch.encode());
            s.handle_message(&ch.encode()).unwrap();
            let f = flight_of(drain(&mut s));
            c.server_hello(&f.sh);
            for m in &f.messages[..3] {
                c.add(m);
            }
            c.server_finished(&f.messages[3]);
            (s, c)
        };
        let (_, c) = mk();
        let good = c.finished();
        // Every bit of the verify data matters.
        for i in 4..good.len() {
            for bit in [0x01u8, 0x80] {
                let (mut s, _) = mk();
                let mut bad = good.clone();
                bad[i] ^= bit;
                expect_alert(&mut s, &bad, Alert::DecryptError);
            }
        }
        // The wrong length, in both directions.
        let (mut s, _) = mk();
        expect_alert(&mut s, &good[..good.len() - 1], Alert::DecodeError);
        let (mut s, _) = mk();
        let longer = frame(20, &[&good[4..], &[0u8][..]].concat());
        expect_alert(&mut s, &longer, Alert::DecodeError);
        let (mut s, _) = mk();
        expect_alert(&mut s, &frame(20, &[]), Alert::DecodeError);
        // A Finished made with the server's key (a reflection) is refused.
        let (mut s, c) = mk();
        let reflected = frame(20, &c.verify_data(&c.s_hs));
        expect_alert(&mut s, &reflected, Alert::DecryptError);
        // A Finished over a transcript without the server's Finished.
        let (mut s, mut c) = mk();
        let n = c.transcript.len() - (4 + c.alg.len());
        c.transcript.truncate(n);
        let wrong = c.finished();
        expect_alert(&mut s, &wrong, Alert::DecryptError);
        // The honest one completes, and nothing was installed before it.
        let (mut s, c) = mk();
        assert!(s.poll().is_none());
        s.handle_message(&c.finished()).unwrap();
        assert!(s.is_connected());
    }
}

#[test]
fn post_handshake_key_update_and_alerts() {
    let (mut s, c) = connected(0x1302, 0x0017);
    let a = c.alg;
    // The client's KeyUpdate without a request: the receiving secret moves, nothing is sent back.
    s.handle_message(&frame(24, &[0])).unwrap();
    let next = a.label(&c.c_ap, "traffic upd", b"", a.len());
    assert_eq!(
        s.secrets().client_application_traffic_secret().unwrap(),
        next.as_slice()
    );
    let acts = drain(&mut s);
    assert!(
        matches!(acts.as_slice(), [Action::SetReadKeys { level: Level::Application, keys }] if keys.secret.as_bytes() == next.as_slice())
    );
    // With a request: the server answers with its own KeyUpdate under the old key, then switches.
    s.handle_message(&frame(24, &[1])).unwrap();
    let acts = drain(&mut s);
    assert_eq!(acts.len(), 3, "{acts:?}");
    assert!(matches!(&acts[0], Action::SetReadKeys { .. }));
    assert!(
        matches!(&acts[1], Action::SendHandshake { level: Level::Application, message } if message == &frame(24, &[0]))
    );
    let Action::SetWriteKeys { keys, .. } = &acts[2] else {
        panic!("write keys")
    };
    assert_eq!(
        keys.secret.as_bytes(),
        a.label(&c.s_ap, "traffic upd", b"", a.len()).as_slice()
    );
    // A bad request value, and a bad length.
    let (mut s, _) = connected(0x1301, 0x001d);
    expect_alert(&mut s, &frame(24, &[2]), Alert::IllegalParameter);
    let (mut s, _) = connected(0x1301, 0x001d);
    expect_alert(&mut s, &frame(24, &[]), Alert::DecodeError);
    let (mut s, _) = connected(0x1301, 0x001d);
    expect_alert(&mut s, &frame(24, &[0, 0]), Alert::DecodeError);
    // The server's own update.
    let (mut s, c) = connected(0x1301, 0x001d);
    s.key_update(true).unwrap();
    assert!(s.key_update(true).is_err(), "one request at a time");
    let acts = drain(&mut s);
    assert!(
        matches!(&acts[0], Action::SendHandshake { message, .. } if message == &frame(24, &[1]))
    );
    assert_eq!(
        s.secrets().server_application_traffic_secret().unwrap(),
        c.alg.label(&c.s_ap, "traffic upd", b"", 32).as_slice()
    );
    // A peer KeyUpdate clears the outstanding request.
    s.handle_message(&frame(24, &[0])).unwrap();
    s.key_update(true).unwrap();

    // Alerts: close_notify after the handshake ends the peer's side, user_canceled is ignored, everything else is
    // fatal and queues nothing.
    let (mut s, _) = connected(0x1301, 0x001d);
    s.receive_alert(Alert::UserCanceled).unwrap();
    assert!(!s.peer_closed());
    s.receive_alert(Alert::CloseNotify).unwrap();
    assert!(s.peer_closed());
    s.close();
    assert_eq!(drain(&mut s).len(), 1);
    assert!(!s.is_connected());
    let (mut s, _) = connected(0x1301, 0x001d);
    assert_eq!(
        s.receive_alert(Alert::HandshakeFailure),
        Err(Error::Alert(Alert::HandshakeFailure))
    );
    assert!(s.is_failed());
    assert!(drain(&mut s).is_empty());
    // close_notify before the handshake completes is fatal (6.1).
    let mut s = mk_server(|_| {});
    assert_eq!(
        s.receive_alert(Alert::CloseNotify),
        Err(Error::Alert(Alert::CloseNotify))
    );
    // The record layer's abort path.
    let (mut s, _) = connected(0x1301, 0x001d);
    s.abort(Alert::BadRecordMac);
    assert!(matches!(
        drain(&mut s).as_slice(),
        [Action::Alert(Alert::BadRecordMac)]
    ));
    assert!(s.secrets().server_application_traffic_secret().is_none());
}

// ------------------------------------------------------------------ HelloRetryRequest and the second ClientHello

/// Runs a retry: the first ClientHello offers a share the server cannot use. Returns the server, the scripted
/// client (transcript through the HelloRetryRequest) and the HelloRetryRequest.
fn after_retry(cookie: Option<&[u8]>) -> (ServerHandshake<AnySigner>, Sc, Ch, Vec<u8>) {
    let ch1 = ch_for(0x1301, 0x001d);
    let mut s = mk_server(|c| {
        c.cipher_suites = vec![CipherSuite::AES_128_GCM_SHA256];
        c.groups = vec![NamedGroup::SECP256R1];
        c.retry_cookie = cookie.map(<[u8]>::to_vec);
    });
    let mut c = Sc::new(0x1301, 0x0017);
    c.add(&ch1.encode());
    s.handle_message(&ch1.encode()).unwrap();
    let acts = drain(&mut s);
    let [
        Action::SendHandshake {
            level: Level::Initial,
            message: hrr,
        },
    ] = acts.as_slice()
    else {
        panic!("only the HelloRetryRequest: {acts:?}")
    };
    c.hello_retry(hrr);
    let mut ch2 = ch1.clone();
    ch2.set(
        51,
        key_share_ext(&[(0x0017, key_pair_for(0x0017).public())]),
    );
    if let Some(ck) = cookie {
        ch2.exts.push((44, vec16(ck)));
    }
    (s, c, ch2, hrr.clone())
}

#[test]
fn hello_retry_request_message() {
    let (s, _, _, hrr) = after_retry(Some(b"abc"));
    assert!(s.retry_sent() && !s.server_hello_sent());
    assert_eq!(hrr[0], 2);
    assert_eq!(&hrr[4..6], &[3, 3]);
    assert_eq!(&hrr[6..38], &tlskit_hrr_random());
    assert_eq!(hrr[38], 0);
    assert_eq!(&hrr[39..41], &[0x13, 0x01]);
    assert_eq!(hrr[41], 0);
    // key_share (the group), cookie, supported_versions: the order of RFC 8448.
    assert_eq!(ext_types(&hrr), vec![51, 44, 43]);
    assert_eq!(ext_of(&hrr, 51), Some(&[0x00, 0x17][..]));
    assert_eq!(ext_of(&hrr, 44), Some(&[0, 3, b'a', b'b', b'c'][..]));
    assert_eq!(ext_of(&hrr, 43), Some(&[3, 4][..]));
    // Without a cookie there is none, and it must still change something: the group.
    let (_, _, _, hrr) = after_retry(None);
    assert_eq!(ext_types(&hrr), vec![51, 43]);
    // The legacy session id is echoed in the retry, and the ChangeCipherSpec comes once, after it.
    let mut ch1 = ch_for(0x1301, 0x001d);
    ch1.session_id = vec![5; 32];
    let mut s = mk_server(|c| c.groups = vec![NamedGroup::SECP256R1]);
    s.handle_message(&ch1.encode()).unwrap();
    let acts = drain(&mut s);
    assert_eq!(acts.len(), 2);
    let Action::SendHandshake { message, .. } = &acts[0] else {
        panic!()
    };
    assert_eq!(message[38], 32);
    assert_eq!(&message[39..71], &[5u8; 32]);
    assert!(matches!(acts[1], Action::SendChangeCipherSpec));
    let mut ch2 = ch1.clone();
    ch2.set(
        51,
        key_share_ext(&[(0x0017, key_pair_for(0x0017).public())]),
    );
    s.handle_message(&ch2.encode()).unwrap();
    let f = flight_of(drain(&mut s));
    assert_eq!(f.ccs, 0, "one ChangeCipherSpec per handshake");
    assert_eq!(f.sh[38], 32);
}

fn tlskit_hrr_random() -> [u8; 32] {
    // SHA-256("HelloRetryRequest"), computed here rather than copied: RFC 9846 4.2.3.
    sha256(b"HelloRetryRequest").try_into().unwrap()
}

#[test]
fn the_second_client_hello_completes_the_handshake_with_the_retry_transcript() {
    for cookie in [None, Some(&b"ck"[..])] {
        let (mut s, mut c, ch2, _) = after_retry(cookie);
        c.add(&ch2.encode());
        s.handle_message(&ch2.encode()).unwrap();
        let f = flight_of(drain(&mut s));
        c.server_hello(&f.sh);
        // The key schedule is over message_hash(ClientHello1), the HelloRetryRequest and ClientHello2.
        assert_eq!(
            s.secrets().client_handshake_traffic_secret().unwrap(),
            c.c_hs
        );
        for m in &f.messages[..3] {
            c.add(m);
        }
        c.server_finished(&f.messages[3]);
        s.handle_message(&c.finished()).unwrap();
        assert!(s.is_connected());
        assert_eq!(s.named_group(), Some(NamedGroup::SECP256R1));
    }
}

#[test]
fn second_client_hello_checks() {
    let bad = |name: &str, cookie: Option<&[u8]>, change: &dyn Fn(&mut Ch), a: Alert| {
        let (mut s, _, mut ch2, _) = after_retry(cookie);
        change(&mut ch2);
        let msg = ch2.encode();
        assert_eq!(s.handle_message(&msg), Err(Error::Alert(a)), "{name}");
        assert!(
            matches!(drain(&mut s).as_slice(), [Action::Alert(x)] if *x == a),
            "{name}"
        );
    };
    let ill = Alert::IllegalParameter;
    bad("random changed", None, &|c| c.random = [0x12; 32], ill);
    bad(
        "session id changed",
        None,
        &|c| c.session_id = vec![1; 32],
        ill,
    );
    bad(
        "suites changed",
        None,
        &|c| c.suites = vec![0x1301, 0x1302],
        ill,
    );
    bad(
        "suite offer changed to another",
        None,
        &|c| c.suites = vec![0x1302],
        ill,
    );
    bad(
        "sni changed",
        None,
        &|c| c.set(0, sni_ext("other.test")),
        ill,
    );
    bad(
        "signature_algorithms changed",
        None,
        &|c| c.set(13, list16(&[0x0403])),
        ill,
    );
    bad(
        "supported_groups changed",
        None,
        &|c| c.set(10, list16(&[0x0017, 0x001d])),
        ill,
    );
    bad("an extension removed", None, &|c| c.remove(0), ill);
    bad(
        "an extension added",
        None,
        &|c| c.exts.push((0x4242, vec![1])),
        ill,
    );
    bad("alpn added", None, &|c| c.set(16, alpn_ext(&[b"h2"])), ill);
    bad(
        "still the old share",
        None,
        &|c| {
            c.set(
                51,
                key_share_ext(&[(0x001d, key_pair_for(0x001d).public())]),
            )
        },
        ill,
    );
    bad(
        "two shares",
        None,
        &|c| {
            c.set(
                51,
                key_share_ext(&[
                    (0x0017, key_pair_for(0x0017).public()),
                    (0x0018, key_pair_for(0x0018).public()),
                ]),
            );
        },
        ill,
    );
    bad("no shares", None, &|c| c.set(51, key_share_ext(&[])), ill);
    bad(
        "share for a group not asked for",
        None,
        &|c| {
            c.set(
                51,
                key_share_ext(&[(0x0018, key_pair_for(0x0018).public())]),
            )
        },
        ill,
    );
    bad(
        "early_data after a retry",
        None,
        &|c| c.set(42, vec![]),
        ill,
    );
    bad("cookie unsolicited", None, &|c| c.set(44, vec16(b"x")), ill);
    bad("cookie missing", Some(b"ck"), &|c| c.remove(44), ill);
    bad(
        "cookie wrong",
        Some(b"ck"),
        &|c| c.set(44, vec16(b"cx")),
        ill,
    );
    bad(
        "cookie longer",
        Some(b"ck"),
        &|c| c.set(44, vec16(b"ckk")),
        ill,
    );
    bad(
        "cookie shorter",
        Some(b"ck"),
        &|c| c.set(44, vec16(b"c")),
        ill,
    );
    // The things that may change: padding and the key share; a pre_shared_key without psk_key_exchange_modes is
    // refused (RFC 9846 4.3.9, found by docs/notes/review13.md).
    let (mut s, _, mut ch2, _) = after_retry(None);
    ch2.exts.push((21, vec![0; 100]));
    s.handle_message(&ch2.encode()).expect("padding may change");
    let (mut s, _, mut ch2, _) = after_retry(None);
    ch2.exts.push((41, vec![1, 2, 3]));
    assert_eq!(
        s.handle_message(&ch2.encode()),
        Err(Error::Alert(Alert::MissingExtension))
    );
    // A third ClientHello after the second.
    let (mut s, _, ch2, _) = after_retry(None);
    s.handle_message(&ch2.encode()).unwrap();
    let _ = drain(&mut s);
    expect_alert(&mut s, &ch2.encode(), Alert::UnexpectedMessage);
    // A ClientHello after a retry that is itself malformed or truncated.
    let (mut s, _, ch2, _) = after_retry(None);
    let m = ch2.encode();
    assert_eq!(
        s.handle_message(&m[..m.len() - 3]),
        Err(Error::Alert(Alert::DecodeError))
    );
    // The suite in a second hello must not shift (4.2.4) even when the offered list is unchanged: the server
    // configuration with two suites keeps the first choice.
    let ch1 = {
        let mut c = ch_for(0x1301, 0x001d);
        c.suites = vec![0x1303, 0x1301];
        c
    };
    let mut s = mk_server(|c| c.groups = vec![NamedGroup::SECP256R1]);
    s.handle_message(&ch1.encode()).unwrap();
    let _ = drain(&mut s);
    let mut ch2 = ch1.clone();
    ch2.set(
        51,
        key_share_ext(&[(0x0017, key_pair_for(0x0017).public())]),
    );
    s.handle_message(&ch2.encode()).unwrap();
    assert_eq!(s.cipher_suite(), Some(CipherSuite::AES_128_GCM_SHA256));
}

// ------------------------------------------------------------------ PSK, early data, ALPN, server name

#[test]
fn psk_is_ignored_and_early_data_is_not_accepted() {
    let mut ch = ch_for(0x1301, 0x001d);
    ch.set(45, vec8(&[1]));
    ch.set(42, vec![]);
    // pre_shared_key is last in a ClientHello (4.3): an identity and a binder, any bytes.
    ch.set(41, vec![0, 6, 0, 2, 9, 9, 0, 0, 0, 0, 0, 0, 33, 0x77]);
    let mut s = mk_server(|_| {});
    s.handle_message(&ch.encode()).expect("full handshake");
    assert!(s.early_data_offered());
    let f = flight_of(drain(&mut s));
    // No pre_shared_key and no early_data in the answers.
    assert_eq!(ext_types(&f.sh), vec![51, 43]);
    assert_eq!(&f.messages[0][4..], exts(&[(0, vec![])]).as_slice());
}

#[test]
fn early_data_records_are_skipped_by_trial_decryption() {
    // A client that sent early data: records it protected with a key the server never has, between the
    // ClientHello and its Finished. The server discards them (RFC 9846 4.3.10) and finishes the handshake.
    for retry in [false, true] {
        let suite = 0x1301;
        let mut ch = ch_for(suite, 0x001d);
        ch.set(45, vec8(&[1]));
        ch.set(42, vec![]);
        let mut s = Server::new(
            ServerConfig {
                cipher_suites: vec![CipherSuite(suite)],
                groups: vec![if retry {
                    NamedGroup::SECP256R1
                } else {
                    NamedGroup::X25519
                }],
                max_skipped_early_data: 1000,
                ..server_config()
            },
            server_inputs(),
            signer(Kind::P256),
        )
        .unwrap();
        let mut c = Sc::new(suite, if retry { 0x0017 } else { 0x001d });
        let mut tx = Tls13Sender::new();
        let mut wire = Vec::new();
        tx.write(ContentType::Handshake, &ch.encode(), &mut wire)
            .unwrap();
        c.add(&ch.encode());
        // Early data under a made-up key: two records.
        let mut early = Tls13Sender::new();
        early
            .install(Tls13Suite::Aes128GcmSha256, &[0xee; 32])
            .unwrap();
        early
            .write(ContentType::ApplicationData, &[7; 50], &mut wire)
            .unwrap();
        early
            .write(ContentType::ApplicationData, &[8; 100], &mut wire)
            .unwrap();
        s.handle_input(&wire).unwrap();
        let mut out = s.take_output();
        let mut ch2 = ch.clone();
        if retry {
            // The first reply is the HelloRetryRequest: read it from the plaintext record, answer with ClientHello2.
            assert_eq!(out[0], 0x16);
            let n = usize::from(u16::from_be_bytes([out[3], out[4]]));
            c.hello_retry(&out[5..5 + n]);
            ch2.set(
                51,
                key_share_ext(&[(0x0017, key_pair_for(0x0017).public())]),
            );
            ch2.remove(42);
            let mut w2 = Vec::new();
            tx.write(ContentType::Handshake, &ch2.encode(), &mut w2)
                .unwrap();
            c.add(&ch2.encode());
            s.handle_input(&w2).unwrap();
            out = s.take_output();
        }
        // The ServerHello record, then the encrypted flight.
        let n = usize::from(u16::from_be_bytes([out[3], out[4]]));
        c.server_hello(&out[5..5 + n]);
        let mut rx = Tls13Receiver::new();
        rx.install(Tls13Suite::Aes128GcmSha256, &c.s_hs).unwrap();
        let mut rest = &out[5 + n..];
        let mut msgs = Vec::new();
        while !rest.is_empty() {
            let (r, used) = rx.read(rest).unwrap();
            rest = &rest[used..];
            msgs.push(r.unwrap().data);
        }
        assert_eq!(msgs.len(), 4);
        for m in &msgs[..3] {
            c.add(m);
        }
        c.server_finished(&msgs[3]);
        // More early data after the flight, still before the client's Finished, then the Finished.
        let mut wire = Vec::new();
        early
            .write(ContentType::ApplicationData, &[9; 30], &mut wire)
            .unwrap();
        let mut hs_tx = Tls13Sender::new();
        hs_tx.install(Tls13Suite::Aes128GcmSha256, &c.c_hs).unwrap();
        hs_tx
            .write(ContentType::Handshake, &c.finished(), &mut wire)
            .unwrap();
        for part in wire.chunks(13) {
            s.handle_input(part).unwrap();
        }
        assert_eq!(s.poll_event(), Some(Event::HandshakeComplete));
        assert!(s.is_connected());
        // The handshake keys now work and nothing skips any more: a garbage record is a fatal bad_record_mac.
        let mut junk = Vec::new();
        early
            .write(ContentType::ApplicationData, &[1; 10], &mut junk)
            .unwrap();
        assert!(s.handle_input(&junk).is_err());
    }
}

#[test]
fn early_data_beyond_the_budget_is_bad_record_mac() {
    let mut ch = ch_for(0x1301, 0x001d);
    ch.set(45, vec8(&[1]));
    ch.set(42, vec![]);
    let mut s = Server::new(
        ServerConfig {
            max_skipped_early_data: 100,
            ..server_config()
        },
        server_inputs(),
        signer(Kind::P256),
    )
    .unwrap();
    let mut wire = Vec::new();
    Tls13Sender::new()
        .write(ContentType::Handshake, &ch.encode(), &mut wire)
        .unwrap();
    let mut early = Tls13Sender::new();
    early
        .install(Tls13Suite::Aes128GcmSha256, &[0xee; 32])
        .unwrap();
    for _ in 0..3 {
        early
            .write(ContentType::ApplicationData, &[7; 50], &mut wire)
            .unwrap();
    }
    assert_eq!(
        s.handle_input(&wire),
        Err(Error::Alert(Alert::BadRecordMac))
    );
    assert!(s.is_dead());
    // The alert record is in the output after the flight.
    assert!(!s.take_output().is_empty());
    // Without early_data in the hello, application data before the Finished is not skipped but fatal.
    let ch = ch_for(0x1301, 0x001d);
    let mut s = Server::new(server_config(), server_inputs(), signer(Kind::P256)).unwrap();
    let mut wire = Vec::new();
    Tls13Sender::new()
        .write(ContentType::Handshake, &ch.encode(), &mut wire)
        .unwrap();
    let mut early = Tls13Sender::new();
    early
        .install(Tls13Suite::Aes128GcmSha256, &[0xee; 32])
        .unwrap();
    early
        .write(ContentType::ApplicationData, &[7; 50], &mut wire)
        .unwrap();
    assert_eq!(
        s.handle_input(&wire),
        Err(Error::Alert(Alert::BadRecordMac))
    );
}

#[test]
fn alpn_and_server_name() {
    let mk = |alpn: &[&[u8]], names: &[&str], require: bool| {
        mk_server(|c| {
            c.alpn = alpn.iter().map(|p| p.to_vec()).collect();
            c.server_names = names.iter().map(|n| (*n).to_owned()).collect();
            c.require_server_name = require;
            c.extensions = vec![ServerExtension::Alpn, ServerExtension::ServerName];
        })
    };
    // The server's first preference that the client offers; surfaced both ways, answered in EncryptedExtensions.
    let mut ch = ch_for(0x1301, 0x001d);
    ch.set(16, alpn_ext(&[b"http/1.1", b"h2", b"x"]));
    let mut s = mk(&[b"h3", b"h2", b"http/1.1"], &[], false);
    s.handle_message(&ch.encode()).unwrap();
    assert_eq!(s.alpn(), Some(&b"h2"[..]));
    assert_eq!(
        s.client_alpn(),
        &[b"http/1.1".to_vec(), b"h2".to_vec(), b"x".to_vec()]
    );
    assert_eq!(s.server_name(), Some("example.test"));
    let f = flight_of(drain(&mut s));
    // The extensions in the order the configuration lists them: ALPN, then the empty server_name.
    let e = exts(&[(16, vec16(&vec8(b"h2"))), (0, vec![])]);
    assert_eq!(&f.messages[0][4..], e.as_slice());
    assert!(s.client_extensions().iter().any(|(t, _)| *t == 16));
    // No overlap: no_application_protocol (RFC 7301 3.2).
    let mut s = mk(&[b"h3"], &[], false);
    expect_alert(&mut s, &ch.encode(), Alert::NoApplicationProtocol);
    // The client offered none: nothing is selected and nothing is sent.
    let ch0 = ch_for(0x1301, 0x001d);
    let mut s = mk(&[b"h2"], &[], false);
    s.handle_message(&ch0.encode()).unwrap();
    assert_eq!(s.alpn(), None);
    assert!(s.client_alpn().is_empty());
    let f = flight_of(drain(&mut s));
    assert_eq!(&f.messages[0][4..], exts(&[(0, vec![])]).as_slice());
    // The server does not use ALPN: an offer is ignored.
    let mut s = mk(&[], &[], false);
    s.handle_message(&ch.encode()).unwrap();
    assert_eq!(s.alpn(), None);
    // Server names: case-insensitive allow list; the unknown one is unrecognized_name; a required one is missing_extension.
    let mut s = mk(&[], &["EXAMPLE.test"], false);
    s.handle_message(&ch0.encode()).unwrap();
    let mut s = mk(&[], &["other.test"], false);
    expect_alert(&mut s, &ch0.encode(), Alert::UnrecognizedName);
    let mut nosni = ch0.clone();
    nosni.remove(0);
    let mut s = mk(&[], &["other.test"], false);
    s.handle_message(&nosni.encode()).unwrap();
    assert_eq!(s.server_name(), None);
    let f = flight_of(drain(&mut s));
    assert_eq!(
        &f.messages[0][4..],
        exts(&[]).as_slice(),
        "no name, no acknowledgement"
    );
    let mut s = mk(&[], &[], true);
    expect_alert(&mut s, &nosni.encode(), Alert::MissingExtension);
    // The client's ALPN and name through the real client: a loopback.
    let mut cfg = client_cfg(0x1301, &[0x001d]);
    cfg.extensions.push(ClientExtension::Raw {
        typ: 16,
        data: alpn_ext(&[b"h2", b"http/1.1"]),
    });
    let mut c = Client::new(cfg, client_inputs(&[]), verifier(Kind::P256)).unwrap();
    let mut s = Server::new(
        ServerConfig {
            alpn: vec![b"http/1.1".to_vec()],
            ..server_config()
        },
        server_inputs(),
        signer(Kind::P256),
    )
    .unwrap();
    run(&mut c, &mut s, usize::MAX);
    assert_eq!(c.poll_event(), Some(Event::HandshakeComplete));
    assert_eq!(s.handshake().alpn(), Some(&b"http/1.1"[..]));
    assert_eq!(
        c.handshake().server_extensions(),
        &[(0, vec![]), (16, vec16(&vec8(b"http/1.1")))]
    );
}

// ------------------------------------------------------------------ configuration

#[test]
fn configuration_is_validated() {
    let new = |f: &dyn Fn(&mut ServerConfig, &mut ServerInputs)| {
        let mut cfg = server_config();
        let mut inp = server_inputs();
        f(&mut cfg, &mut inp);
        ServerHandshake::new(cfg, inp, signer(Kind::P256)).err()
    };
    assert!(new(&|_, _| {}).is_none());
    assert!(new(&|c, _| c.certificate_chain.clear()).is_some());
    assert!(new(&|c, _| c.certificate_chain = vec![vec![]]).is_some());
    assert!(new(&|c, _| c.cipher_suites.clear()).is_some());
    assert!(new(&|c, _| c.cipher_suites = vec![CipherSuite(0xc02f)]).is_some());
    assert!(new(&|c, _| c.groups.clear()).is_some());
    assert!(new(&|c, _| c.groups = vec![NamedGroup(0x0019)]).is_some());
    assert!(new(&|c, _| c.groups = vec![NamedGroup::X25519, NamedGroup::X25519]).is_some());
    assert!(
        new(&|_, i| i.x25519_secret = None).is_some(),
        "a group without its secret"
    );
    assert!(
        new(&|_, i| i.p256_secret = Some([0; 32])).is_some(),
        "an invalid scalar"
    );
    assert!(new(&|c, _| c.retry_cookie = Some(vec![])).is_some());
    assert!(new(&|c, _| c.alpn = vec![vec![]]).is_some());
    assert!(new(&|c, _| c.server_names = vec![String::new()]).is_some());
    // Reserved server randoms: the HelloRetryRequest value and the downgrade sentinels (4.2.3).
    assert!(new(&|_, i| i.random = tlskit_hrr_random()).is_some());
    assert!(new(&|_, i| i.random[24..].copy_from_slice(b"DOWNGRD\x01")).is_some());
    assert!(new(&|_, i| i.random[24..].copy_from_slice(b"DOWNGRD\x00")).is_some());
    assert!(new(&|_, i| i.random[24..].copy_from_slice(b"DOWNGRD\x02")).is_none());
    // Encrypted extensions: duplicates, early_data, types the table does not allow there.
    let dup = |c: &mut ServerConfig| {
        c.extensions = vec![ServerExtension::ServerName, ServerExtension::ServerName];
    };
    assert!(new(&|c, _| dup(c)).is_some());
    for typ in [42u16, 0, 16, 13, 51, 43, 44, 41, 45] {
        assert!(
            new(&|c, _| c.extensions = vec![ServerExtension::Raw { typ, data: vec![] }]).is_some(),
            "{typ}"
        );
    }
    for typ in [10u16, 28, 0x4242] {
        assert!(
            new(&|c, _| c.extensions = vec![ServerExtension::Raw { typ, data: vec![] }]).is_none(),
            "{typ}"
        );
    }
    // A signer whose scheme is not valid in a CertificateVerify.
    struct Pkcs1;
    impl Signer for Pkcs1 {
        fn scheme(&self) -> SignatureScheme {
            SignatureScheme::RSA_PKCS1_SHA256
        }
        fn sign(&mut self, _: &[u8]) -> Result<Vec<u8>> {
            Ok(vec![])
        }
    }
    assert!(ServerHandshake::new(server_config(), server_inputs(), Pkcs1).is_err());
    // Debug output carries no secret.
    assert!(format!("{:?}", server_inputs()).contains("redacted"));
    assert!(!format!("{:?}", mk_server(|_| {})).contains("secret"));
}

#[test]
fn unsolicited_extensions_are_not_sent() {
    // A Raw extension in EncryptedExtensions is sent only when the client asked for that type (4.3), except
    // supported_groups, which a server may send on its own (4.3.7).
    let mut ch = ch_for(0x1301, 0x001d);
    let mut s = mk_server(|c| {
        c.extensions = vec![
            ServerExtension::Raw {
                typ: 28,
                data: vec![0x40, 0x01],
            },
            ServerExtension::Raw {
                typ: 10,
                data: vec16(&[0, 0x17]),
            },
            ServerExtension::Raw {
                typ: 0x4242,
                data: vec![9],
            },
        ];
    });
    s.handle_message(&ch.encode()).unwrap();
    let f = flight_of(drain(&mut s));
    assert_eq!(
        &f.messages[0][4..],
        exts(&[(10, vec16(&[0, 0x17]))]).as_slice()
    );
    ch.set(28, vec![0x40, 0x00]);
    ch.set(0x4242, vec![]);
    let mut s = mk_server(|c| {
        c.extensions = vec![
            ServerExtension::Raw {
                typ: 28,
                data: vec![0x40, 0x01],
            },
            ServerExtension::Raw {
                typ: 0x4242,
                data: vec![9],
            },
        ];
    });
    s.handle_message(&ch.encode()).unwrap();
    let f = flight_of(drain(&mut s));
    assert_eq!(
        &f.messages[0][4..],
        exts(&[(28, vec![0x40, 0x01]), (0x4242, vec![9])]).as_slice()
    );
}

#[test]
fn server_hello_never_carries_a_downgrade_sentinel_and_a_tls12_client_is_refused() {
    // A TLS 1.2 only client gets protocol_version and no ServerHello (this server never negotiates below 1.3).
    let mut ch = ch_for(0x1301, 0x001d);
    ch.set(43, vec8(&[3, 3]));
    let mut s = mk_server(|_| {});
    expect_alert(&mut s, &ch.encode(), Alert::ProtocolVersion);
    // For every handshake the server random is the caller's and ends in no sentinel.
    let mut s = mk_server(|_| {});
    s.handle_message(&ch_for(0x1301, 0x001d).encode()).unwrap();
    let f = flight_of(drain(&mut s));
    assert_ne!(&f.sh[30..38], b"DOWNGRD\x01");
    assert_ne!(&f.sh[30..38], b"DOWNGRD\x00");
    assert_eq!(&f.sh[6..38], &[0x5a; 32]);
}

#[test]
fn server_over_records_refuses_garbage_with_alerts() {
    // Not a handshake record first, a bad version, an overlong record, an alert in the clear, data too early.
    let hello = {
        let mut w = Vec::new();
        Tls13Sender::new()
            .write(
                ContentType::Handshake,
                &ch_for(0x1301, 0x001d).encode(),
                &mut w,
            )
            .unwrap();
        w
    };
    let new = || Server::new(server_config(), server_inputs(), signer(Kind::P256)).unwrap();
    for (name, bytes, a) in [
        (
            "application data first",
            vec![0x17, 3, 3, 0, 1, 0],
            Alert::UnexpectedMessage,
        ),
        (
            "ChangeCipherSpec first",
            vec![0x14, 3, 3, 0, 1, 1],
            Alert::UnexpectedMessage,
        ),
        (
            "overlong record",
            vec![0x16, 3, 3, 0xff, 0xff],
            Alert::RecordOverflow,
        ),
    ] {
        let mut s = new();
        assert_eq!(s.handle_input(&bytes), Err(Error::Alert(a)), "{name}");
        assert!(s.is_dead());
        assert!(!s.take_output().is_empty(), "{name}: the alert is sent");
        assert!(
            s.handle_input(&hello).is_err(),
            "{name}: nothing is accepted after"
        );
    }
    // A fatal alert from the peer ends it without a reply.
    let mut s = new();
    assert_eq!(
        s.handle_input(&[0x15, 3, 3, 0, 2, 2, 40]),
        Err(Error::Alert(Alert::HandshakeFailure))
    );
    assert_eq!(
        s.poll_event(),
        Some(Event::AlertReceived(Alert::HandshakeFailure))
    );
    assert!(s.take_output().is_empty());
    // A ClientHello split across records and arriving one octet at a time works; garbage handshake data is decode_error.
    let mut s = new();
    for b in &hello {
        s.handle_input(&[*b]).unwrap();
    }
    assert!(!s.take_output().is_empty());
    let mut s = new();
    let mut w = Vec::new();
    Tls13Sender::new()
        .write(ContentType::Handshake, &[1, 0, 0, 2, 0, 0], &mut w)
        .unwrap();
    assert_eq!(s.handle_input(&w), Err(Error::Alert(Alert::DecodeError)));
    // Sending application data before the end of the handshake is refused locally.
    let mut s = new();
    assert!(s.send_application_data(b"x").is_err());
    assert!(!s.is_connected());
    assert!(format!("{s:?}").contains("Server"));
}

#[test]
fn a_bad_client_finished_over_records_is_decrypt_error_and_nothing_is_readable_after() {
    let suite = 0x1301;
    let ch = ch_for(suite, 0x001d);
    let mut s = Server::new(server_config(), server_inputs(), signer(Kind::P256)).unwrap();
    let mut c = Sc::new(suite, 0x001d);
    let mut wire = Vec::new();
    Tls13Sender::new()
        .write(ContentType::Handshake, &ch.encode(), &mut wire)
        .unwrap();
    c.add(&ch.encode());
    s.handle_input(&wire).unwrap();
    let out = s.take_output();
    let n = usize::from(u16::from_be_bytes([out[3], out[4]]));
    c.server_hello(&out[5..5 + n]);
    let mut rx = Tls13Receiver::new();
    rx.install(Tls13Suite::Aes128GcmSha256, &c.s_hs).unwrap();
    let mut rest = &out[5 + n..];
    let mut msgs = Vec::new();
    while !rest.is_empty() {
        let (r, used) = rx.read(rest).unwrap();
        rest = &rest[used..];
        msgs.push(r.unwrap().data);
    }
    for m in &msgs[..3] {
        c.add(m);
    }
    c.server_finished(&msgs[3]);
    let mut fin = c.finished();
    let last = fin.len() - 1;
    fin[last] ^= 1;
    let mut tx = Tls13Sender::new();
    tx.install(Tls13Suite::Aes128GcmSha256, &c.c_hs).unwrap();
    let mut w = Vec::new();
    tx.write(ContentType::Handshake, &fin, &mut w).unwrap();
    assert_eq!(s.handle_input(&w), Err(Error::Alert(Alert::DecryptError)));
    assert!(s.is_dead());
    assert!(!s.is_connected());
    assert_eq!(s.poll_event(), None, "no HandshakeComplete");
    assert!(
        s.handshake()
            .secrets()
            .client_application_traffic_secret()
            .is_none()
    );
    // The alert follows the server's Finished, so it is protected under the application key (RFC 9846 4.5.3) and
    // says decrypt_error.
    let out = s.take_output();
    let mut rx = Tls13Receiver::new();
    rx.install(Tls13Suite::Aes128GcmSha256, &c.s_ap).unwrap();
    let (r, _) = rx.read(&out).unwrap();
    let r = r.unwrap();
    assert_eq!(r.content_type, ContentType::Alert);
    assert_eq!(r.data, vec![2, Alert::DecryptError.to_u8()]);
    assert!(s.send_application_data(b"x").is_err());
}

// ------------------------------------------------------------------ RFC 8448, from the server's side

fn nth<'a>(t: &'a [Block], role: &str, prefix: &str, n: usize) -> &'a Block {
    t.iter()
        .filter(|b| b.role == role && b.desc.starts_with(prefix))
        .nth(n)
        .unwrap_or_else(|| panic!("no block {role} {prefix} #{n}"))
}

fn val(t: &[Block], role: &str, prefix: &str, n: usize, name: &str) -> Vec<u8> {
    let b = nth(t, role, prefix, n);
    let (_, h) = b
        .fields
        .iter()
        .find(|(f, _)| *f == name)
        .unwrap_or_else(|| panic!("no field {name} in {}", b.desc));
    unhex(h)
}

/// The salt of an RSA-PSS signature, recovered with the public key (RFC 8017 9.1.2): the RFC prints the signature,
/// not the salt, and the crate's signer takes the salt from the caller.
fn pss_salt(n: &[u8], e: &[u8], sig: &[u8]) -> Vec<u8> {
    let (nn, ee) = (
        Uint::from_be_bytes(n).unwrap(),
        Uint::from_be_bytes(e).unwrap(),
    );
    let em_bits = nn.bits() - 1;
    let em_len = em_bits.div_ceil(8);
    let em = Uint::from_be_bytes(sig)
        .unwrap()
        .mod_exp(&ee, &nn)
        .unwrap()
        .to_be_bytes_padded(em_len)
        .unwrap();
    let hlen = 32;
    let db_len = em_len - hlen - 1;
    let (masked, rest) = em.split_at(db_len);
    let h = &rest[..hlen];
    // MGF1 with SHA-256.
    let mut mask = Vec::new();
    let mut counter = 0u32;
    while mask.len() < db_len {
        mask.extend_from_slice(&sha256(&[h, &counter.to_be_bytes()].concat()));
        counter += 1;
    }
    let mut db: Vec<u8> = masked.iter().zip(&mask).map(|(a, b)| a ^ b).collect();
    db[0] &= 0xffu8 >> (8 * em_len - em_bits);
    let sep = db_len - hlen - 1;
    assert!(db[..sep].iter().all(|b| *b == 0) && db[sep] == 1);
    db[sep + 1..].to_vec()
}

/// The RFC 8448 server key (section 2) with the salt of the trace's signature.
struct TraceSigner {
    key: RsaPrivateKey,
    salt: Vec<u8>,
    signed: Vec<u8>,
}

const RFC8448_D: &str = "04dea705d43a6ea7209dd8072111a83c81 e322a59278b33480641eaf7c0a6985b8e31c44f6de62 \
e1b4c2309f6126e77b7c41e923314bbfa3881305dc12 17f16c819ce538e922f369828d0e57195d8c8488 4602 \
07b2faa726bcf708bbd7db7f679f893492fc2a622e08 970aac441ce4e0c3088df25ae679233df8a3bda2ff99 41";

fn trace_signer(cv_message: &[u8]) -> TraceSigner {
    let n = unhex(common::rfc8448::RFC8448_0_N);
    let e = vec![1u8, 0, 1];
    assert_eq!(common::rfc8448::RFC8448_0_E, 65537);
    let d = unhex(RFC8448_D);
    assert_eq!(d.len(), 128, "the private exponent as printed in section 2");
    let key = RsaPrivateKey::from_be_bytes(&n, &e, &d).unwrap();
    assert!(key.check_pair().unwrap());
    // CertificateVerify: type, length, scheme 0x0804, length 128, signature.
    assert_eq!(&cv_message[4..8], &[0x08, 0x04, 0x00, 0x80]);
    let sig = &cv_message[8..];
    let salt = pss_salt(&n, &e, sig);
    TraceSigner {
        key,
        salt,
        signed: Vec::new(),
    }
}

impl Signer for TraceSigner {
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::RSA_PSS_RSAE_SHA256
    }
    fn sign(&mut self, content: &[u8]) -> Result<Vec<u8>> {
        self.signed = content.to_vec();
        Ok(self.key.sign_pss(
            &TestHasher,
            HashAlg::Sha256,
            HashAlg::Sha256,
            &sha256(content),
            &self.salt,
        )?)
    }
}

/// The encrypted extensions of the trace as a server configuration: the same list, the same order.
fn trace_extensions(ee: &[u8]) -> Vec<ServerExtension> {
    let body = &ee[4..];
    let n = usize::from(u16::from_be_bytes([body[0], body[1]]));
    assert_eq!(body.len(), 2 + n);
    let mut out = Vec::new();
    let mut p = 2;
    while p < body.len() {
        let typ = u16::from_be_bytes([body[p], body[p + 1]]);
        let l = usize::from(u16::from_be_bytes([body[p + 2], body[p + 3]]));
        let data = body[p + 4..p + 4 + l].to_vec();
        out.push(if typ == 0 {
            assert!(data.is_empty());
            ServerExtension::ServerName
        } else {
            ServerExtension::Raw { typ, data }
        });
        p += 4 + l;
    }
    out
}

fn assert_traffic_keys(
    k: &tlskit::tls13::TrafficKeys,
    t: &[Block],
    secret: &[u8],
    block: (&str, &str, usize),
) {
    assert_eq!(k.suite, CipherSuite::AES_128_GCM_SHA256);
    assert_eq!(k.secret.as_bytes(), secret);
    assert_eq!(
        k.key.as_bytes(),
        val(t, block.0, block.1, block.2, "key expanded")
    );
    assert_eq!(
        k.iv.as_slice(),
        val(t, block.0, block.1, block.2, "iv expanded")
    );
}

/// Drives the server through the trace. `hrr`: the trace has a HelloRetryRequest. `p256`: the server's key is P-256.
fn trace_server(t: &[Block], hrr: bool, compat: bool) {
    let ch1 = val(t, "client", "construct a ClientHello", 0, "ClientHello");
    let sh = val(
        t,
        "server",
        "construct a ServerHello",
        usize::from(hrr),
        "ServerHello",
    );
    let ee = val(
        t,
        "server",
        "construct an EncryptedExtensions",
        0,
        "EncryptedExtensions",
    );
    let cert = val(t, "server", "construct a Certificate", 0, "Certificate");
    let cv = val(
        t,
        "server",
        "construct a CertificateVerify",
        0,
        "CertificateVerify",
    );
    let sfin = val(t, "server", "construct a Finished", 0, "Finished");
    let cfin = val(t, "client", "construct a Finished", 0, "Finished");
    // The server's ephemeral key and random come from the trace.
    let mut inputs = ServerInputs {
        random: sh[6..38].try_into().unwrap(),
        x25519_secret: None,
        p256_secret: None,
        p384_secret: None,
    };
    let group = if hrr {
        inputs.p256_secret = Some(
            val(t, "server", "create an ephemeral P-256", 0, "private key")
                .try_into()
                .unwrap(),
        );
        NamedGroup::SECP256R1
    } else {
        inputs.x25519_secret = Some(
            val(t, "server", "create an ephemeral x25519", 0, "private key")
                .try_into()
                .unwrap(),
        );
        NamedGroup::X25519
    };
    let mut cfg = ServerConfig {
        cipher_suites: vec![CipherSuite::AES_128_GCM_SHA256],
        groups: vec![group],
        certificate_chain: vec![],
        extensions: trace_extensions(&ee),
        ..ServerConfig::default()
    };
    // The chain is the certificate of the trace, read back out of its Certificate message (opaque octets).
    let body = &cert[4..];
    assert_eq!(body[0], 0);
    let list_len =
        (usize::from(body[1]) << 16) | (usize::from(body[2]) << 8) | usize::from(body[3]);
    let cl = (usize::from(body[4]) << 16) | (usize::from(body[5]) << 8) | usize::from(body[6]);
    cfg.certificate_chain.push(body[7..7 + cl].to_vec());
    assert_eq!(list_len, 3 + cl + 2);
    let hrr_msg = val(t, "server", "construct a ServerHello", 0, "ServerHello");
    if hrr {
        // The cookie is the trace's: a caller-supplied input of the configuration.
        let e = ext_of(&hrr_msg, 44).expect("cookie in the trace");
        cfg.retry_cookie = Some(e[2..].to_vec());
    }
    let mut s = ServerHandshake::new(cfg, inputs, trace_signer(&cv)).unwrap();
    let mut th_prefix = ch1.clone();
    if hrr {
        s.handle_message(&ch1).expect("first ClientHello");
        let acts = drain(&mut s);
        let [
            Action::SendHandshake {
                level: Level::Initial,
                message,
            },
        ] = acts.as_slice()
        else {
            panic!("only the HelloRetryRequest: {acts:?}")
        };
        assert_eq!(message, &hrr_msg, "HelloRetryRequest");
        // Transcript prefix: message_hash(ClientHello1), HelloRetryRequest, ClientHello2.
        let ch2 = val(t, "client", "construct a ClientHello", 1, "ClientHello");
        let mut p = vec![254, 0, 0, 32];
        p.extend_from_slice(&sha256(&ch1));
        p.extend_from_slice(&hrr_msg);
        p.extend_from_slice(&ch2);
        th_prefix = p;
        s.handle_message(&ch2).expect("second ClientHello");
    } else {
        s.handle_message(&ch1).expect("ClientHello");
    }
    let acts = drain(&mut s);
    let f = flight_of(acts);
    assert_eq!(f.sh, sh, "ServerHello");
    assert_eq!(f.ccs, usize::from(compat), "dummy ChangeCipherSpec");
    assert_eq!(f.messages.len(), 4);
    assert_eq!(f.messages[0], ee, "EncryptedExtensions");
    assert_eq!(f.messages[1], cert, "Certificate");
    assert_eq!(
        f.messages[2], cv,
        "CertificateVerify (RSA-PSS with the recovered salt)"
    );
    assert_eq!(f.messages[3], sfin, "Finished");
    // The content the signer was asked to sign: the transcript through the Certificate.
    let th_cert = sha256(&[&th_prefix[..], &sh, &ee, &cert].concat());
    let mut content = vec![0x20u8; 64];
    content.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    content.push(0);
    content.extend_from_slice(&th_cert);
    assert_eq!(s.signer().signed, content);
    // Every secret of the trace.
    let sec = s.secrets();
    let named = |prefix: &str, name: &str| val(t, "server", prefix, 0, name);
    assert_eq!(
        sec.early_secret().unwrap(),
        named("extract secret \"early\"", "secret")
    );
    assert_eq!(
        sec.handshake_secret().unwrap(),
        named("extract secret \"handshake\"", "secret")
    );
    assert_eq!(
        sec.master_secret().unwrap(),
        named("extract secret \"master\"", "secret")
    );
    let c_hs = named("derive secret \"tls13 c hs traffic\"", "expanded");
    let s_hs = named("derive secret \"tls13 s hs traffic\"", "expanded");
    assert_eq!(sec.client_handshake_traffic_secret().unwrap(), c_hs);
    assert_eq!(sec.server_handshake_traffic_secret().unwrap(), s_hs);
    let c_ap = named("derive secret \"tls13 c ap traffic\"", "expanded");
    let s_ap = named("derive secret \"tls13 s ap traffic\"", "expanded");
    assert_eq!(sec.client_application_traffic_secret().unwrap(), c_ap);
    assert_eq!(sec.server_application_traffic_secret().unwrap(), s_ap);
    assert_eq!(
        sec.exporter_secret().unwrap(),
        named("derive secret \"tls13 exp master\"", "expanded")
    );
    // The key installs, with the key and IV of the trace's "derive ... traffic keys" blocks.
    let mut it = f.actions.into_iter();
    let Some(Action::SetWriteKeys {
        level: Level::Handshake,
        keys,
    }) = it.next()
    else {
        panic!("handshake write keys")
    };
    assert_traffic_keys(
        &keys,
        t,
        &s_hs,
        ("server", "derive write traffic keys for handshake data", 0),
    );
    let Some(Action::SetReadKeys {
        level: Level::Handshake,
        keys,
    }) = it.next()
    else {
        panic!("handshake read keys")
    };
    assert_traffic_keys(
        &keys,
        t,
        &c_hs,
        ("server", "derive read traffic keys for handshake data", 0),
    );
    let Some(Action::SetWriteKeys {
        level: Level::Application,
        keys,
    }) = it.next()
    else {
        panic!("application write keys")
    };
    assert_traffic_keys(
        &keys,
        t,
        &s_ap,
        (
            "server",
            "derive write traffic keys for application data",
            0,
        ),
    );
    assert!(it.next().is_none());
    // The client's Finished of the trace completes the handshake, and the application read keys are the trace's.
    s.handle_message(&cfin).expect("client Finished");
    let acts = drain(&mut s);
    let Action::SetReadKeys {
        level: Level::Application,
        keys,
    } = &acts[0]
    else {
        panic!("application read keys")
    };
    assert_eq!(keys.secret.as_bytes(), c_ap.as_slice());
    assert!(matches!(acts[1], Action::Complete));
    assert_eq!(
        s.secrets().resumption_secret().unwrap(),
        val(
            t,
            "client",
            "derive secret \"tls13 res master\"",
            0,
            "expanded"
        )
    );
    assert_eq!(s.server_name(), Some("server"));
}

#[test]
fn rfc8448_server_side_byte_for_byte() {
    // Section 3, simple 1-RTT; section 5, HelloRetryRequest with a cookie and P-256; section 7, compatibility mode.
    trace_server(SIMPLE, false, false);
    trace_server(HRR, true, false);
    trace_server(COMPAT, false, true);
}

#[test]
fn rfc8448_server_over_records_sends_the_trace_records() {
    // The ServerHello record, and in compatibility mode the ChangeCipherSpec record, are the trace's complete records.
    for (t, compat) in [(SIMPLE, false), (COMPAT, true)] {
        let ch = val(t, "client", "send handshake record", 0, "complete record");
        let sh_record = val(t, "server", "send handshake record", 0, "complete record");
        let sh = val(t, "server", "construct a ServerHello", 0, "ServerHello");
        let ee = val(
            t,
            "server",
            "construct an EncryptedExtensions",
            0,
            "EncryptedExtensions",
        );
        let cert = val(t, "server", "construct a Certificate", 0, "Certificate");
        let cv = val(
            t,
            "server",
            "construct a CertificateVerify",
            0,
            "CertificateVerify",
        );
        let body = &cert[4..];
        let cl = (usize::from(body[4]) << 16) | (usize::from(body[5]) << 8) | usize::from(body[6]);
        let cfg = ServerConfig {
            cipher_suites: vec![CipherSuite::AES_128_GCM_SHA256],
            groups: vec![NamedGroup::X25519],
            certificate_chain: vec![body[7..7 + cl].to_vec()],
            extensions: trace_extensions(&ee),
            ..ServerConfig::default()
        };
        let inputs = ServerInputs {
            random: sh[6..38].try_into().unwrap(),
            x25519_secret: Some(
                val(t, "server", "create an ephemeral x25519", 0, "private key")
                    .try_into()
                    .unwrap(),
            ),
            p256_secret: None,
            p384_secret: None,
        };
        let mut s = Server::new(cfg, inputs, trace_signer(&cv)).unwrap();
        s.handle_input(&ch).unwrap();
        let out = s.take_output();
        assert_eq!(
            &out[..sh_record.len()],
            sh_record.as_slice(),
            "ServerHello record"
        );
        let mut rest = &out[sh_record.len()..];
        if compat {
            let ccs = val(
                t,
                "server",
                "send change_cipher_spec record",
                0,
                "complete record",
            );
            assert_eq!(&rest[..ccs.len()], ccs.as_slice());
            rest = &rest[ccs.len()..];
        }
        // The rest is the encrypted flight: the trace's keys decrypt it to the trace's messages.
        let s_hs = val(
            t,
            "server",
            "derive secret \"tls13 s hs traffic\"",
            0,
            "expanded",
        );
        let mut rx = Tls13Receiver::new();
        rx.install(Tls13Suite::Aes128GcmSha256, &s_hs).unwrap();
        let mut got = Vec::new();
        while !rest.is_empty() {
            let (r, used) = rx.read(rest).unwrap();
            rest = &rest[used..];
            got.extend_from_slice(&r.unwrap().data);
        }
        let want = val(t, "server", "send handshake record", 1, "payload");
        assert_eq!(got, want, "encrypted flight");
        // The trace's client Finished record is accepted and the handshake completes.
        let c_hs = val(
            t,
            "server",
            "derive secret \"tls13 c hs traffic\"",
            0,
            "expanded",
        );
        let mut tx = Tls13Sender::new();
        tx.install(Tls13Suite::Aes128GcmSha256, &c_hs).unwrap();
        let mut w = Vec::new();
        if compat {
            tx.write_compat_change_cipher_spec(&mut w);
        }
        tx.write(
            ContentType::Handshake,
            &val(t, "client", "construct a Finished", 0, "Finished"),
            &mut w,
        )
        .unwrap();
        s.handle_input(&w).unwrap();
        assert_eq!(s.poll_event(), Some(Event::HandshakeComplete));
    }
}

// ------------------------------------------------------------------ credential selection (backlog B10, M12)

/// A distinct fake chain: the first certificate is `tag` repeated, so a test can tell which chain was sent.
fn chain_of(tag: u8) -> Vec<Vec<u8>> {
    vec![vec![tag; 40], vec![0x30, 0x03, 0x02, 0x01, tag]]
}

/// Two named credentials: `a.test` (P-256, tag 1) and `*.b.test` (P-384, tag 2).
fn two_named_credentials() -> Vec<ServerCredential<AnySigner>> {
    let mut c = three_credentials();
    c.pop();
    c
}

/// Three credentials: `a.test` (P-256), `*.b.test` (P-384) and a catch-all with no name (P-256, tag 3).
fn three_credentials() -> Vec<ServerCredential<AnySigner>> {
    vec![
        ServerCredential::new(chain_of(1), signer(Kind::P256)).with_server_names(&["a.test"]),
        ServerCredential::new(chain_of(2), signer(Kind::P384)).with_server_names(&["*.b.test"]),
        ServerCredential::new(chain_of(3), signer(Kind::P256)),
    ]
}

fn credential_server(
    creds: Vec<ServerCredential<AnySigner>>,
    policy: UnrecognizedNamePolicy,
) -> Server<AnySigner> {
    let cfg = ServerConfig {
        cipher_suites: vec![CipherSuite(0x1301)],
        groups: vec![NamedGroup(0x001d)],
        unrecognized_name: policy,
        ..ServerConfig::default()
    };
    Server::new_with_credentials(
        cfg,
        server_inputs(),
        tlskit::tls13::ExtraSecrets::default(),
        creds,
    )
    .expect("server")
}

/// A client for `name` that accepts only `schemes` and verifies with the signer kind `kind`.
fn named_client(name: &str, schemes: &[u16], kind: Kind) -> Client<VerifyAuth> {
    let mut cfg = client_cfg(0x1301, &[0x001d]);
    cfg.server_name = Some(name.into());
    cfg.signature_algorithms = schemes.to_vec();
    // Every client of this section asks for an OCSP response; no credential here has one to staple.
    cfg.extensions.push(ClientExtension::StatusRequest);
    Client::new(cfg, client_inputs(&[]), verifier(kind)).expect("client")
}

const P256_ONLY: [u16; 1] = [0x0403];
const P384_ONLY: [u16; 1] = [0x0503];
const BOTH_EC: [u16; 2] = [0x0403, 0x0503];

#[test]
fn the_selector_picks_the_chain_by_server_name() {
    for (name, kind, schemes, tag, index) in [
        ("a.test", Kind::P256, &P256_ONLY[..], 1u8, 0usize),
        ("A.TEST", Kind::P256, &BOTH_EC[..], 1, 0),
        ("x.b.test", Kind::P384, &BOTH_EC[..], 2, 1),
    ] {
        let mut c = named_client(name, schemes, kind);
        let mut s = credential_server(three_credentials(), UnrecognizedNamePolicy::Abort);
        run(&mut c, &mut s, usize::MAX);
        assert!(c.is_connected() && s.is_connected(), "{name}");
        assert_eq!(s.handshake().selected_credential(), Some(index), "{name}");
        assert_eq!(
            c.handshake().authenticator().chain,
            chain_of(tag),
            "{name}: the chain of the credential"
        );
        assert_eq!(
            s.handshake().signer().scheme().0,
            schemes_of(kind),
            "{name}"
        );
        // The name was used to choose: RFC 6066 section 3 wants the empty server_name in EncryptedExtensions.
        assert_eq!(c.handshake().server_extensions(), &[(0, vec![])], "{name}");
    }
}

fn schemes_of(kind: Kind) -> u16 {
    match kind {
        Kind::P256 => 0x0403,
        Kind::P384 => 0x0503,
        Kind::Rsa => 0x0804,
    }
}

#[test]
fn a_wildcard_name_serves_one_label_only() {
    // `*.b.test` serves one label: `b.test`, `x.y.b.test` and `.b.test` are unrecognised by a server whose credentials
    // are all named, which aborts under `Abort` and goes on with the first credential under `Continue`.
    for name in ["b.test", "x.y.b.test", ".b.test"] {
        let mut c = named_client(name, &BOTH_EC, Kind::P256);
        let mut s = credential_server(two_named_credentials(), UnrecognizedNamePolicy::Abort);
        let err = (0..8).find_map(|_| {
            let co = c.take_output();
            s.handle_input(&co).err()
        });
        assert_eq!(err, Some(Error::Alert(Alert::UnrecognizedName)), "{name}");
        let mut c = named_client(name, &BOTH_EC, Kind::P256);
        let mut s = credential_server(two_named_credentials(), UnrecognizedNamePolicy::Continue);
        run(&mut c, &mut s, usize::MAX);
        assert_eq!(s.handshake().selected_credential(), Some(0), "{name}");
    }
}

/// RFC 6066 section 3: an unrecognised name is a fatal `unrecognized_name` or the handshake continues; with
/// `Continue` the first credential answers and no `server_name` is acknowledged (the server did not use it).
#[test]
fn an_unrecognised_name_aborts_or_continues_without_an_acknowledgement() {
    let mut c = named_client("c.test", &P256_ONLY, Kind::P256);
    let mut s = credential_server(two_named_credentials(), UnrecognizedNamePolicy::Abort);
    let hello = c.take_output();
    assert_eq!(
        s.handle_input(&hello),
        Err(Error::Alert(Alert::UnrecognizedName))
    );
    // The alert is fatal-level (2), never a warning (RFC 6066 section 3: NOT RECOMMENDED).
    let out = s.take_output();
    assert_eq!(out, [21, 3, 3, 0, 2, 2, Alert::UnrecognizedName.to_u8()]);
    assert_eq!(s.handshake().selected_credential(), None);

    let mut c = named_client("c.test", &P256_ONLY, Kind::P256);
    let mut s = credential_server(two_named_credentials(), UnrecognizedNamePolicy::Continue);
    run(&mut c, &mut s, usize::MAX);
    assert!(c.is_connected() && s.is_connected());
    assert_eq!(s.handshake().selected_credential(), Some(0));
    assert_eq!(c.handshake().authenticator().chain, chain_of(1));
    assert_eq!(c.handshake().server_extensions(), &[], "no acknowledgement");
    assert_eq!(
        s.handshake().server_name(),
        Some("c.test"),
        "still surfaced"
    );
}

/// A credential with no names serves every name no named credential serves, acknowledges it, and answers a client
/// that sent no name; under either policy.
#[test]
fn a_credential_without_names_is_the_catch_all() {
    for policy in [
        UnrecognizedNamePolicy::Abort,
        UnrecognizedNamePolicy::Continue,
    ] {
        let mut c = named_client("c.test", &P256_ONLY, Kind::P256);
        let mut s = credential_server(three_credentials(), policy);
        run(&mut c, &mut s, usize::MAX);
        assert_eq!(s.handshake().selected_credential(), Some(2), "{policy:?}");
        assert_eq!(c.handshake().authenticator().chain, chain_of(3));
        assert_eq!(c.handshake().server_extensions(), &[(0, vec![])]);
        // A client without a name: the catch-all too, and nothing to acknowledge.
        let mut cfg = client_cfg(0x1301, &[0x001d]);
        cfg.server_name = None;
        let mut c = Client::new(cfg, client_inputs(&[]), verifier(Kind::P256)).unwrap();
        let mut s = credential_server(three_credentials(), policy);
        run(&mut c, &mut s, usize::MAX);
        assert_eq!(s.handshake().selected_credential(), Some(2));
        assert_eq!(c.handshake().server_extensions(), &[]);
    }
    // Without a catch-all, a client with no name gets the first credential.
    let mut cfg = client_cfg(0x1301, &[0x001d]);
    cfg.server_name = None;
    let mut c = Client::new(cfg, client_inputs(&[]), verifier(Kind::P256)).unwrap();
    let mut s = credential_server(two_named_credentials(), UnrecognizedNamePolicy::Abort);
    run(&mut c, &mut s, usize::MAX);
    assert_eq!(s.handshake().selected_credential(), Some(0));
}

/// The signature schemes the client lists choose among credentials that serve the same name, and a name whose only
/// credential signs with a scheme the client lacks is `handshake_failure`, not another chain.
#[test]
fn the_selector_honours_the_offered_signature_schemes() {
    let both = || {
        vec![
            ServerCredential::new(chain_of(1), signer(Kind::P256)).with_server_names(&["a.test"]),
            ServerCredential::new(chain_of(2), signer(Kind::P384)).with_server_names(&["a.test"]),
        ]
    };
    for (schemes, kind, want) in [
        (&BOTH_EC[..], Kind::P256, 0usize),
        (&P384_ONLY[..], Kind::P384, 1),
        (&[0x0503u16, 0x0403][..], Kind::P384, 0),
    ] {
        // The third row lists P-384 first, but this server's order of credentials wins (P-256 first).
        let kind = if want == 0 { Kind::P256 } else { kind };
        let mut c = named_client("a.test", schemes, kind);
        let mut s = credential_server(both(), UnrecognizedNamePolicy::Abort);
        run(&mut c, &mut s, usize::MAX);
        assert_eq!(
            s.handshake().selected_credential(),
            Some(want),
            "{schemes:?}"
        );
    }
    let mut c = named_client("a.test", &[0x0804], Kind::Rsa);
    let mut s = credential_server(both(), UnrecognizedNamePolicy::Continue);
    assert_eq!(
        s.handle_input(&c.take_output()),
        Err(Error::Alert(Alert::HandshakeFailure))
    );
}

/// A caller's hook sees the request and the candidates and decides; its alert and a bad index are fatal.
#[test]
fn a_caller_hook_chooses_the_credential_and_its_failures_are_fatal() {
    struct Hook {
        seen: std::sync::Arc<std::sync::Mutex<Vec<(CredentialRequest, usize)>>>,
        answer: std::result::Result<CredentialChoice, Alert>,
    }
    impl CredentialSelector for Hook {
        fn select(
            &mut self,
            request: &CredentialRequest,
            candidates: &[CredentialInfo<'_>],
        ) -> std::result::Result<CredentialChoice, Alert> {
            self.seen
                .lock()
                .unwrap()
                .push((request.clone(), candidates.len()));
            assert_eq!(candidates[0].server_names, ["a.test".to_owned()]);
            assert!(!candidates[0].has_ocsp_response);
            assert_eq!(
                candidates[1].scheme,
                SignatureScheme::ECDSA_SECP384R1_SHA384
            );
            self.answer
        }
    }
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let hook = |answer| {
        Box::new(Hook {
            seen: seen.clone(),
            answer,
        })
    };
    // The hook ignores the name and takes credential 1.
    let mut c = named_client("a.test", &BOTH_EC, Kind::P384);
    let mut s = credential_server(three_credentials(), UnrecognizedNamePolicy::Abort)
        .with_credential_selector(hook(Ok(CredentialChoice {
            index: 1,
            name_used: false,
        })));
    run(&mut c, &mut s, usize::MAX);
    assert_eq!(c.handshake().authenticator().chain, chain_of(2));
    assert_eq!(
        c.handshake().server_extensions(),
        &[],
        "the hook said the name was not used"
    );
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1, "once per connection");
        let (req, n) = &seen[0];
        assert_eq!(req.server_name.as_deref(), Some("a.test"));
        assert_eq!(
            req.signature_algorithms,
            [
                SignatureScheme::ECDSA_SECP256R1_SHA256,
                SignatureScheme::ECDSA_SECP384R1_SHA384
            ]
        );
        assert_eq!(*n, 3);
        assert!(req.status_request, "the client asked for an OCSP response");
    }
    // Its alert is the connection's alert; an index out of range is an internal error.
    for (answer, want) in [
        (Err(Alert::AccessDenied), Alert::AccessDenied),
        (
            Ok(CredentialChoice {
                index: 3,
                name_used: true,
            }),
            Alert::InternalError,
        ),
    ] {
        let mut c = named_client("a.test", &BOTH_EC, Kind::P256);
        let mut s = credential_server(three_credentials(), UnrecognizedNamePolicy::Abort)
            .with_credential_selector(hook(answer));
        assert_eq!(s.handle_input(&c.take_output()), Err(Error::Alert(want)));
    }
}

/// A hello retry round trip asks the selector once: the second ClientHello repeats every extension that matters.
#[test]
fn the_selector_is_asked_once_across_a_hello_retry_request() {
    let scfg = ServerConfig {
        cipher_suites: vec![CipherSuite(0x1301)],
        groups: vec![NamedGroup(0x001d)],
        ..ServerConfig::default()
    };
    let mut cfg2 = client_cfg(0x1301, &[0x0017]);
    cfg2.server_name = Some("a.test".into());
    cfg2.supported_groups = vec![0x0017, 0x001d];
    let mut c2 = Client::new(cfg2, client_inputs(&[]), verifier(Kind::P256)).unwrap();
    /// The default selector, counting its calls.
    struct Counting(std::sync::Arc<std::sync::atomic::AtomicUsize>);
    impl CredentialSelector for Counting {
        fn select(
            &mut self,
            request: &CredentialRequest,
            candidates: &[CredentialInfo<'_>],
        ) -> std::result::Result<CredentialChoice, Alert> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tlskit::tls13::NameSelector.select(request, candidates)
        }
    }
    let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut s = Server::new_with_credentials(
        scfg,
        server_inputs(),
        tlskit::tls13::ExtraSecrets::default(),
        three_credentials(),
    )
    .unwrap()
    .with_credential_selector(Box::new(Counting(calls.clone())));
    run(&mut c2, &mut s, usize::MAX);
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "asked once for two hellos"
    );
    assert!(
        s.handshake().retry_sent(),
        "the share was for another group"
    );
    assert!(c2.is_connected() && s.is_connected());
    assert_eq!(s.handshake().selected_credential(), Some(0));
    assert_eq!(c2.handshake().authenticator().chain, chain_of(1));
}

#[test]
fn credentials_are_validated() {
    let new = |creds: Vec<ServerCredential<AnySigner>>| {
        Server::new_with_credentials(
            ServerConfig::default(),
            server_inputs(),
            tlskit::tls13::ExtraSecrets::default(),
            creds,
        )
        .err()
    };
    assert_eq!(new(vec![]), Some(Error::Invalid("no credential")));
    assert_eq!(
        new(vec![ServerCredential::new(vec![], signer(Kind::P256))]),
        Some(Error::Invalid("certificate chain"))
    );
    assert_eq!(
        new(vec![
            ServerCredential::new(chain_of(1), signer(Kind::P256)).with_server_names(&[""])
        ]),
        Some(Error::Invalid("empty server name"))
    );
    assert!(new(three_credentials()).is_none());
}

/// RFC 9846 4.5.1 (B5), the server reading a client's raw key: with the raw public key type negotiated for the client its
/// Certificate holds no more than one entry (`illegal_parameter` otherwise); with X.509 a chain of any length is read.
#[test]
fn a_client_certificate_with_two_entries_is_illegal_when_a_raw_key_was_negotiated() {
    use tlskit::auth::{CertificateType, ClientAuthConfig};
    #[derive(Default)]
    struct Spy(std::sync::Arc<std::sync::Mutex<Vec<(&'static str, Vec<u8>)>>>);
    impl Authenticator for Spy {
        fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
            Verdict::Accept
        }
        fn authenticate_client(&mut self, a: &tlskit::auth::ClientAuth<'_>) -> Verdict {
            self.0
                .lock()
                .unwrap()
                .push(("x509", a.certificates[0].to_vec()));
            Verdict::Accept
        }
        fn authenticate_client_raw_public_key(
            &mut self,
            a: &tlskit::auth::RawPublicKeyAuth<'_>,
        ) -> Verdict {
            self.0.lock().unwrap().push(("raw", a.public_key.to_vec()));
            Verdict::Accept
        }
    }
    let run = |types: &[CertificateType], offered: Option<Vec<u8>>, entries: usize| {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let mut s = mk_server(|c| {
            c.client_auth = Some(ClientAuthConfig::optional());
            c.client_certificate_types = types.to_vec();
        })
        .with_client_authenticator(Box::new(Spy(seen.clone())));
        let mut ch = ch_for(0x1301, 0x001d);
        if let Some(o) = offered {
            ch.set(19, vec8(&o));
        }
        s.handle_message(&ch.encode()).unwrap();
        drain(&mut s);
        let mut list = Vec::new();
        for n in 0..entries {
            list.extend_from_slice(&vec24(&[0x30, 0x03, n as u8]));
            list.extend_from_slice(&vec16(&[]));
        }
        let mut body = vec8(&[]);
        body.extend_from_slice(&vec24(&list));
        let r = s.handle_message(&frame(11, &body));
        (r, seen.lock().unwrap().clone(), s)
    };
    let rpk = CertificateType::RAW_PUBLIC_KEY;
    // Raw type negotiated: two entries refused, one accepted (the entry is kept as the client's key).
    let (r, _, mut s) = run(&[rpk], Some(vec![2]), 2);
    assert_eq!(r, Err(Error::Alert(Alert::IllegalParameter)));
    assert!(s.is_failed());
    assert!(
        drain(&mut s)
            .iter()
            .any(|a| matches!(a, Action::Alert(Alert::IllegalParameter)))
    );
    let (r, _, s) = run(&[rpk], Some(vec![2]), 1);
    assert_eq!(r, Ok(()));
    assert_eq!(s.client_certificates(), [vec![0x30, 0x03, 0]]);
    assert_eq!(s.client_certificate_type(), rpk);
    // X.509 negotiated (the client listed nothing): a chain of two is fine.
    let (r, _, s) = run(&[rpk, CertificateType::X509], None, 2);
    assert_eq!(r, Ok(()));
    assert_eq!(s.client_certificate_type(), CertificateType::X509);
}
