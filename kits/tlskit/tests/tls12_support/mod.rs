//! Test-only scripted TLS 1.2 server and authenticator for the `tls12` and `auth` tests.
//!
//! The server works on handshake messages, like the engine, and derives everything it needs (premaster, master
//! secret, key block, Finished) with its own `P_hash` written from RFC 5246 section 5, not with the crate's `prf`
//! module, so an agreement between the two is evidence and not an echo. Nothing here is used by the library.
#![allow(dead_code)]
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::nonminimal_bool,
    clippy::format_collect,
    clippy::many_single_char_names
)]

use std::sync::OnceLock;

use crate::common::{Rng, TestKey, gen_key, sha256, sha384};
use tlskit::auth::{Authenticator, ServerAuth, Verdict};
use tlskit::ecdsa;
use tlskit::error::{Alert, Error};
use tlskit::hash::Hash;
use tlskit::hmac::Hmac;
use tlskit::rsa::{HashAlg, RsaPrivateKey, RsaPublicKey};
use tlskit::sha2::{Sha256, Sha384};
use tlskit::tls12::{Config, Handshake, Output, Random, TrafficKeys};
use tlskit::wire::{Reader, Writer};
use tlskit::{p256, p384, x25519};

pub const CLIENT_HELLO: u8 = 1;
pub const SERVER_HELLO: u8 = 2;
pub const CERTIFICATE: u8 = 11;
pub const SERVER_KEY_EXCHANGE: u8 = 12;
pub const CERTIFICATE_REQUEST: u8 = 13;
pub const SERVER_HELLO_DONE: u8 = 14;
pub const CERTIFICATE_VERIFY: u8 = 15;
pub const CLIENT_KEY_EXCHANGE: u8 = 16;
pub const FINISHED: u8 = 20;

pub const SUITES: [(u16, &str); 6] = [
    (0xc02b, "ECDHE-ECDSA-AES128-GCM-SHA256"),
    (0xc02c, "ECDHE-ECDSA-AES256-GCM-SHA384"),
    (0xc02f, "ECDHE-RSA-AES128-GCM-SHA256"),
    (0xc030, "ECDHE-RSA-AES256-GCM-SHA384"),
    (0xcca8, "ECDHE-RSA-CHACHA20-POLY1305"),
    (0xcca9, "ECDHE-ECDSA-CHACHA20-POLY1305"),
];

pub const X25519: u16 = 0x001d;
pub const P256: u16 = 0x0017;
pub const P384: u16 = 0x0018;

pub const ECDSA_P256_SHA256: u16 = 0x0403;
pub const ECDSA_P384_SHA384: u16 = 0x0503;
pub const RSA_PKCS1_SHA256: u16 = 0x0401;
pub const RSA_PKCS1_SHA384: u16 = 0x0501;

/// The "certificate chain": opaque octets, since the crate parses no X.509.
pub fn chain() -> Vec<Vec<u8>> {
    vec![b"\x30\x05leaf!".to_vec(), b"\x30\x03ca!".to_vec()]
}

pub struct TestRandom(pub Rng);

impl tlskit::tls12::Random for TestRandom {
    fn fill(&mut self, out: &mut [u8]) {
        let b = self.0.bytes(out.len());
        out.copy_from_slice(&b);
    }
}

pub fn random(seed: u64) -> Box<dyn Random + Send> {
    Box::new(TestRandom(Rng(seed)))
}

/// The first 32 octets a [`TestRandom`] with this seed produces: the `ClientHello.random` the engine draws.
pub fn client_random_for(seed: u64) -> [u8; 32] {
    Rng(seed).bytes(32).try_into().unwrap()
}

// ---- the independent PRF -------------------------------------------------------------------------------------

fn hmac_h<H: Hash>(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut m = Hmac::<H>::new(key);
    for p in parts {
        m.update(p);
    }
    m.finalize().as_bytes().to_vec()
}

fn hmac_by(sha384: bool, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    if sha384 {
        hmac_h::<Sha384>(key, parts)
    } else {
        hmac_h::<Sha256>(key, parts)
    }
}

/// `PRF(secret, label, seed)` of RFC 5246 section 5: `P_hash(secret, label + seed)` cut to `n` octets.
pub fn tls_prf(sha384: bool, secret: &[u8], label: &[u8], seed: &[u8], n: usize) -> Vec<u8> {
    let ls = [label, seed].concat();
    let mut out = Vec::new();
    let mut a = hmac_by(sha384, secret, &[&ls]); // A(1)
    while out.len() < n {
        out.extend(hmac_by(sha384, secret, &[&a, &ls]));
        a = hmac_by(sha384, secret, &[&a]);
    }
    out.truncate(n);
    out
}

pub fn hash_by(use_sha384: bool, data: &[u8]) -> Vec<u8> {
    if use_sha384 {
        sha384(data)
    } else {
        sha256(data)
    }
}

// ---- keys ------------------------------------------------------------------------------------------------------

pub const ECDSA256_SECRET: [u8; 32] = [0x42; 32];
pub const ECDSA384_SECRET: [u8; 48] = [0x37; 48];

pub fn rsa_key() -> &'static TestKey {
    static KEY: OnceLock<TestKey> = OnceLock::new();
    KEY.get_or_init(|| gen_key(0x7154_0001, 1024, 65537))
}

pub fn rsa_private() -> RsaPrivateKey {
    let k = rsa_key();
    RsaPrivateKey::from_be_bytes(&k.n, &k.e, &k.d).unwrap()
}

pub fn rsa_public() -> RsaPublicKey {
    let k = rsa_key();
    RsaPublicKey::from_be_bytes(&k.n, &k.e).unwrap()
}

// ---- message building -------------------------------------------------------------------------------------------

pub fn hs(t: u8, body: &[u8]) -> Vec<u8> {
    let mut m = vec![t];
    m.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes()[1..]);
    m.extend_from_slice(body);
    m
}

pub fn split(msg: &[u8]) -> (u8, &[u8]) {
    let n = (usize::from(msg[1]) << 16) | (usize::from(msg[2]) << 8) | usize::from(msg[3]);
    assert_eq!(msg.len(), 4 + n, "message length");
    (msg[0], &msg[4..])
}

#[derive(Clone)]
pub struct Sh {
    pub version: u16,
    pub random: [u8; 32],
    pub sid: Vec<u8>,
    pub suite: u16,
    pub comp: u8,
    pub exts: Option<Vec<(u16, Vec<u8>)>>,
}

pub fn encode_sh(sh: &Sh) -> Vec<u8> {
    let mut b = sh.version.to_be_bytes().to_vec();
    b.extend_from_slice(&sh.random);
    b.push(u8::try_from(sh.sid.len()).unwrap());
    b.extend_from_slice(&sh.sid);
    b.extend_from_slice(&sh.suite.to_be_bytes());
    b.push(sh.comp);
    if let Some(exts) = &sh.exts {
        let mut e = Vec::new();
        for (t, d) in exts {
            e.extend_from_slice(&t.to_be_bytes());
            e.extend_from_slice(&u16::try_from(d.len()).unwrap().to_be_bytes());
            e.extend_from_slice(d);
        }
        b.extend_from_slice(&u16::try_from(e.len()).unwrap().to_be_bytes());
        b.extend_from_slice(&e);
    }
    hs(SERVER_HELLO, &b)
}

pub fn encode_certificate(chain: &[Vec<u8>]) -> Vec<u8> {
    let mut list = Vec::new();
    for c in chain {
        list.extend_from_slice(&u32::try_from(c.len()).unwrap().to_be_bytes()[1..]);
        list.extend_from_slice(c);
    }
    let mut b = u32::try_from(list.len()).unwrap().to_be_bytes()[1..].to_vec();
    b.extend_from_slice(&list);
    hs(CERTIFICATE, &b)
}

pub fn encode_ske_raw(params: &[u8], scheme: u16, sig: &[u8]) -> Vec<u8> {
    let mut b = params.to_vec();
    b.extend_from_slice(&scheme.to_be_bytes());
    b.extend_from_slice(&u16::try_from(sig.len()).unwrap().to_be_bytes());
    b.extend_from_slice(sig);
    hs(SERVER_KEY_EXCHANGE, &b)
}

pub fn ecdh_params(curve_type: u8, group: u16, point: &[u8]) -> Vec<u8> {
    let mut p = vec![curve_type];
    p.extend_from_slice(&group.to_be_bytes());
    p.push(u8::try_from(point.len()).unwrap());
    p.extend_from_slice(point);
    p
}

pub fn encode_certificate_request() -> Vec<u8> {
    // certificate_types<1..2^8-1> {rsa_sign(1), ecdsa_sign(64)}, two schemes, no CA names.
    let body = [2, 1, 64, 0, 4, 4, 3, 8, 4, 0, 0];
    hs(CERTIFICATE_REQUEST, &body)
}

// ---- the scripted server ------------------------------------------------------------------------------------------

/// A scripted TLS 1.2 server. Public fields are knobs the tests turn.
pub struct Server {
    pub suite: u16,
    pub group: u16,
    /// The signature scheme of the ServerKeyExchange.
    pub scheme: u16,
    pub ems: bool,
    pub request_cert: bool,
    pub echo_sni: bool,
    pub random: [u8; 32],
    pub transcript: Vec<u8>,
    pub client_random: [u8; 32],
    pub pms: Vec<u8>,
    pub master: Vec<u8>,
    /// (key, iv) of the client's and the server's direction as this server derived them.
    pub client_write: (Vec<u8>, Vec<u8>),
    pub server_write: (Vec<u8>, Vec<u8>),
    /// The MAC keys of the CBC suites (empty for an AEAD suite).
    pub client_mac: Vec<u8>,
    pub server_mac: Vec<u8>,
    pub client_finished: Vec<u8>,
    pub session_hash: Vec<u8>,
    /// The uncompressed P-256 point of the key a client certificate is allowed to prove (RFC 5246 section 7.4.8
    /// checked here, independently of the engine). `None`: only an empty client Certificate is accepted.
    pub client_pub: Option<Vec<u8>>,
    /// The chain of the client's Certificate and the scheme of its CertificateVerify, once seen.
    pub client_chain: Vec<Vec<u8>>,
    pub client_cv_scheme: Option<u16>,
}

fn suite_is_rsa_transport(s: u16) -> bool {
    matches!(s, 0x009c | 0x009d)
}

fn suite_is_ecdsa(s: u16) -> bool {
    matches!(
        s,
        0xc02b | 0xc02c | 0xcca9 | 0xc009 | 0xc00a | 0xc023 | 0xc024
    )
}

pub fn suite_sha384(s: u16) -> bool {
    matches!(s, 0xc02c | 0xc030 | 0x009d | 0xc024 | 0xc028)
}

pub fn suite_lens(s: u16) -> (usize, usize) {
    match s {
        0xc02b | 0xc02f | 0x009c => (16, 4),
        0xc02c | 0xc030 | 0x009d => (32, 4),
        0xcca8 | 0xcca9 => (32, 12),
        // CBC: AES key length and no fixed IV (RFC 5246 section 6.3); the MAC key is `suite_mac_len`.
        0xc009 | 0xc013 | 0xc023 | 0xc027 => (16, 0),
        0xc00a | 0xc014 | 0xc024 | 0xc028 => (32, 0),
        _ => panic!("suite"),
    }
}

/// `mac_key_length` of a suite: the HMAC output length for CBC, 0 for an AEAD.
pub fn suite_mac_len(s: u16) -> usize {
    match s {
        0xc009 | 0xc00a | 0xc013 | 0xc014 => 20,
        0xc023 | 0xc027 => 32,
        0xc024 | 0xc028 => 48,
        _ => 0,
    }
}

impl Server {
    pub fn new(suite: u16, group: u16) -> Self {
        let scheme = if suite_is_ecdsa(suite) {
            if suite_sha384(suite) {
                ECDSA_P384_SHA384
            } else {
                ECDSA_P256_SHA256
            }
        } else {
            RSA_PKCS1_SHA256
        };
        Self {
            suite,
            group,
            scheme,
            ems: true,
            request_cert: false,
            echo_sni: false,
            random: core::array::from_fn(|i| 0xa0u8.wrapping_add(i as u8)),
            transcript: Vec::new(),
            client_random: [0; 32],
            pms: Vec::new(),
            master: Vec::new(),
            client_write: (Vec::new(), Vec::new()),
            server_write: (Vec::new(), Vec::new()),
            client_mac: Vec::new(),
            server_mac: Vec::new(),
            client_finished: Vec::new(),
            client_pub: None,
            client_chain: Vec::new(),
            client_cv_scheme: None,
            session_hash: Vec::new(),
        }
    }

    pub fn sha384(&self) -> bool {
        suite_sha384(self.suite)
    }

    pub fn default_sh(&self) -> Sh {
        let mut exts = vec![(0xff01, vec![0])];
        if self.ems {
            exts.push((0x0017, vec![]));
        }
        if !suite_is_rsa_transport(self.suite) {
            exts.push((0x000b, vec![1, 0]));
        }
        if self.echo_sni {
            exts.push((0x0000, vec![]));
        }
        Sh {
            version: 0x0303,
            random: self.random,
            sid: vec![0xaa; 32],
            suite: self.suite,
            comp: 0,
            exts: Some(exts),
        }
    }

    fn ecdh_secret(&self) -> Vec<u8> {
        match self.group {
            X25519 => vec![0x55; 32],
            P256 => vec![0x66; 32],
            P384 => vec![0x77; 48],
            _ => panic!("group"),
        }
    }

    pub fn ecdh_public(&self) -> Vec<u8> {
        match self.group {
            X25519 => x25519::SecretKey::from_random_octets([0x55; 32])
                .public_key()
                .to_vec(),
            P256 => p256::SecretKey::from_bytes(&self.ecdh_secret())
                .unwrap()
                .public_key()
                .to_sec1_uncompressed()
                .to_vec(),
            P384 => p384::SecretKey::from_bytes(&self.ecdh_secret())
                .unwrap()
                .public_key()
                .to_sec1_uncompressed()
                .to_vec(),
            _ => panic!("group"),
        }
    }

    /// The signature (DER for ECDSA) over `content` with the scheme's hash.
    pub fn sign(&self, scheme: u16, content: &[u8]) -> Vec<u8> {
        match scheme {
            ECDSA_P256_SHA256 => {
                let sk = p256::SecretKey::from_bytes(&ECDSA256_SECRET).unwrap();
                let raw = ecdsa::p256::sign_with_nonce(&sk, &sha256(content), &[0x13; 32]).unwrap();
                ecdsa::p256::encode_der(&raw).unwrap()
            }
            ECDSA_P384_SHA384 => {
                let sk = p384::SecretKey::from_bytes(&ECDSA384_SECRET).unwrap();
                let raw = ecdsa::p384::sign_with_nonce(&sk, &sha384(content), &[0x14; 48]).unwrap();
                ecdsa::p384::encode_der(&raw).unwrap()
            }
            RSA_PKCS1_SHA256 => rsa_private()
                .sign_pkcs1_v15(HashAlg::Sha256, &sha256(content))
                .unwrap(),
            RSA_PKCS1_SHA384 => rsa_private()
                .sign_pkcs1_v15(HashAlg::Sha384, &sha384(content))
                .unwrap(),
            _ => vec![0x30, 0x00], // a scheme the test keys cannot sign: any octets will do
        }
    }

    /// A correctly signed ServerKeyExchange for `params`.
    pub fn ske_for(&self, params: &[u8], scheme: u16) -> Vec<u8> {
        let content = [&self.client_random[..], &self.random[..], params].concat();
        encode_ske_raw(params, scheme, &self.sign(scheme, &content))
    }

    pub fn default_ske(&self) -> Vec<u8> {
        let params = ecdh_params(3, self.group, &self.ecdh_public());
        self.ske_for(&params, self.scheme)
    }

    pub fn record(&mut self, msg: &[u8]) {
        self.transcript.extend_from_slice(msg);
    }

    /// Reads the client's random from a ClientHello handshake message.
    pub fn read_client_hello(&mut self, ch: &[u8]) {
        let (t, body) = split(ch);
        assert_eq!(t, CLIENT_HELLO);
        self.client_random = body[2..34].try_into().unwrap();
        self.transcript.clear();
        self.record(ch);
    }

    /// ServerHello, Certificate, ServerKeyExchange (ECDHE), CertificateRequest (if asked), ServerHelloDone;
    /// not recorded in the transcript.
    pub fn hello_parts(&self) -> Vec<Vec<u8>> {
        let mut v = vec![encode_sh(&self.default_sh()), encode_certificate(&chain())];
        if !suite_is_rsa_transport(self.suite) {
            v.push(self.default_ske());
        }
        if self.request_cert {
            v.push(encode_certificate_request());
        }
        v.push(hs(SERVER_HELLO_DONE, &[]));
        v
    }

    /// `hello_parts`, recorded.
    pub fn hello_flight(&mut self, ch: &[u8]) -> Vec<Vec<u8>> {
        self.read_client_hello(ch);
        let parts = self.hello_parts();
        for p in &parts {
            self.record(p);
        }
        parts
    }

    /// Takes the client's second flight (optional empty Certificate, ClientKeyExchange, Finished), derives the
    /// keys and checks the client's Finished. Returns the server's Finished message.
    pub fn client_flight(&mut self, msgs: &[Vec<u8>]) -> Result<Vec<u8>, String> {
        let sha384 = self.sha384();
        let mut saw_cke = false;
        for (i, m) in msgs.iter().enumerate() {
            let (t, body) = split(m);
            match t {
                CERTIFICATE => {
                    if !self.request_cert || saw_cke {
                        return Err("unexpected client Certificate".into());
                    }
                    if body != [0, 0, 0] {
                        if self.client_pub.is_none() {
                            return Err("client Certificate is not empty".into());
                        }
                        let mut r = Reader::new(body);
                        let mut list = r.vec24().map_err(|e| format!("{e:?}"))?;
                        r.finish().map_err(|e| format!("{e:?}"))?;
                        while !list.is_empty() {
                            let c = list.vec24().map_err(|e| format!("{e:?}"))?;
                            self.client_chain.push(c.peek_rest().to_vec());
                        }
                    }
                    self.record(m);
                }
                CERTIFICATE_VERIFY => {
                    // RFC 5246 section 7.4.8: it immediately follows the ClientKeyExchange, and the signature is
                    // over every handshake message before it.
                    if !saw_cke || self.client_chain.is_empty() || self.client_cv_scheme.is_some() {
                        return Err("CertificateVerify out of place".into());
                    }
                    let mut r = Reader::new(body);
                    let scheme = r.u16().map_err(|e| format!("{e:?}"))?;
                    let sig = r.vec16().map_err(|e| format!("{e:?}"))?;
                    r.finish().map_err(|e| format!("{e:?}"))?;
                    if scheme != ECDSA_P256_SHA256 {
                        return Err(format!("unexpected CertificateVerify scheme {scheme:#06x}"));
                    }
                    let point = self.client_pub.clone().unwrap();
                    let pk = p256::PublicKey::from_sec1_uncompressed(&point)
                        .map_err(|e| format!("{e:?}"))?;
                    ecdsa::p256::verify_der(&pk, &sha256(&self.transcript), sig.peek_rest())
                        .map_err(|e| format!("CertificateVerify does not verify: {e:?}"))?;
                    self.client_cv_scheme = Some(scheme);
                    self.record(m);
                }
                CLIENT_KEY_EXCHANGE => {
                    saw_cke = true;
                    self.record(m);
                    self.pms = self.server_premaster(body)?;
                    self.session_hash = hash_by(sha384, &self.transcript);
                    self.master = if self.ems {
                        tls_prf(
                            sha384,
                            &self.pms,
                            b"extended master secret",
                            &self.session_hash,
                            48,
                        )
                    } else {
                        let seed = [&self.client_random[..], &self.random[..]].concat();
                        tls_prf(sha384, &self.pms, b"master secret", &seed, 48)
                    };
                    let (k, v) = suite_lens(self.suite);
                    let m = suite_mac_len(self.suite);
                    let seed = [&self.random[..], &self.client_random[..]].concat();
                    let kb = tls_prf(
                        sha384,
                        &self.master,
                        b"key expansion",
                        &seed,
                        2 * (m + k + v),
                    );
                    // client MAC, server MAC, client key, server key, client IV, server IV.
                    self.client_mac = kb[..m].to_vec();
                    self.server_mac = kb[m..2 * m].to_vec();
                    let (kb_k, kb_v) = (&kb[2 * m..2 * m + 2 * k], &kb[2 * m + 2 * k..]);
                    self.client_write = (kb_k[..k].to_vec(), kb_v[..v].to_vec());
                    self.server_write = (kb_k[k..].to_vec(), kb_v[v..].to_vec());
                }
                FINISHED => {
                    if !self.client_chain.is_empty() && self.client_cv_scheme.is_none() {
                        return Err("a client certificate without a CertificateVerify".into());
                    }
                    if !saw_cke || i + 1 != msgs.len() {
                        return Err("Finished out of place".into());
                    }
                    let want = tls_prf(
                        sha384,
                        &self.master,
                        b"client finished",
                        &hash_by(sha384, &self.transcript),
                        12,
                    );
                    if body != want {
                        return Err("client Finished does not verify".into());
                    }
                    self.client_finished = body.to_vec();
                    self.record(m);
                }
                _ => return Err(format!("unexpected client message {t}")),
            }
        }
        let verify = tls_prf(
            sha384,
            &self.master,
            b"server finished",
            &hash_by(sha384, &self.transcript),
            12,
        );
        Ok(hs(FINISHED, &verify))
    }

    /// The part of `client_flight` before Finished: takes the optional Certificate and the ClientKeyExchange.
    pub fn client_keys(&mut self, msgs: &[Vec<u8>]) -> Result<(), String> {
        self.client_flight(msgs).map(|_| ())
    }

    /// Checks the client Finished (after `client_keys`) and returns the server Finished message.
    pub fn client_finished(&mut self, fin: &[u8]) -> Result<Vec<u8>, String> {
        let sha384 = self.sha384();
        let (t, body) = split(fin);
        assert_eq!(t, FINISHED);
        let want = tls_prf(
            sha384,
            &self.master,
            b"client finished",
            &hash_by(sha384, &self.transcript),
            12,
        );
        if body != want {
            return Err("client Finished does not verify".into());
        }
        self.client_finished = body.to_vec();
        self.record(fin);
        let verify = tls_prf(
            sha384,
            &self.master,
            b"server finished",
            &hash_by(sha384, &self.transcript),
            12,
        );
        Ok(hs(FINISHED, &verify))
    }

    fn server_premaster(&self, cke_body: &[u8]) -> Result<Vec<u8>, String> {
        let mut r = Reader::new(cke_body);
        if suite_is_rsa_transport(self.suite) {
            let ct = r.vec16().map_err(|e| format!("{e:?}"))?;
            r.finish().map_err(|e| format!("{e:?}"))?;
            let m = rsa_private()
                .decrypt_pkcs1_v15(ct.peek_rest())
                .map_err(|e| format!("{e:?}"))?;
            if m.len() != 48 || m[..2] != [3, 3] {
                return Err("bad premaster".into());
            }
            return Ok(m);
        }
        let point = r.vec8().map_err(|e| format!("{e:?}"))?;
        r.finish().map_err(|e| format!("{e:?}"))?;
        let point = point.peek_rest();
        match self.group {
            X25519 => {
                let peer: [u8; 32] = point.try_into().map_err(|_| "x25519 length".to_string())?;
                let sk = x25519::SecretKey::from_random_octets([0x55; 32]);
                Ok(x25519::diffie_hellman(&sk, &peer)
                    .map_err(|e| format!("{e:?}"))?
                    .as_bytes()
                    .to_vec())
            }
            P256 => {
                let peer =
                    p256::PublicKey::from_sec1_uncompressed(point).map_err(|e| format!("{e:?}"))?;
                let sk = p256::SecretKey::from_bytes(&self.ecdh_secret()).unwrap();
                Ok(p256::ecdh(&sk, &peer).unwrap().as_bytes().to_vec())
            }
            P384 => {
                let peer =
                    p384::PublicKey::from_sec1_uncompressed(point).map_err(|e| format!("{e:?}"))?;
                let sk = p384::SecretKey::from_bytes(&self.ecdh_secret()).unwrap();
                Ok(p384::ecdh(&sk, &peer).unwrap().as_bytes().to_vec())
            }
            _ => panic!("group"),
        }
    }
}

// ---- the test authenticator ------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct Call {
    pub name: Option<String>,
    pub chain: Vec<Vec<u8>>,
    pub scheme: u16,
    pub content: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Verifies the ServerKeyExchange signature with the known test keys, the way a real Authenticator would after
/// parsing the leaf; the "certificate" is opaque here.
#[derive(Default)]
pub struct TestAuth {
    pub reject: Option<Alert>,
    pub calls: Vec<Call>,
    pub rsa_calls: Vec<(Option<String>, Vec<Vec<u8>>)>,
    /// Do not accept RSA key transport (behave like the trait default).
    pub no_rsa: bool,
}

impl Authenticator for TestAuth {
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
        let ok = match a.scheme.0 {
            ECDSA_P256_SHA256 => {
                let pk = p256::SecretKey::from_bytes(&ECDSA256_SECRET)
                    .unwrap()
                    .public_key();
                ecdsa::p256::verify_der(&pk, &sha256(a.signed_content), a.signature).is_ok()
            }
            ECDSA_P384_SHA384 => {
                let pk = p384::SecretKey::from_bytes(&ECDSA384_SECRET)
                    .unwrap()
                    .public_key();
                ecdsa::p384::verify_der(&pk, &sha384(a.signed_content), a.signature).is_ok()
            }
            RSA_PKCS1_SHA256 => rsa_public()
                .verify_pkcs1_v15(HashAlg::Sha256, &sha256(a.signed_content), a.signature)
                .is_ok(),
            RSA_PKCS1_SHA384 => rsa_public()
                .verify_pkcs1_v15(HashAlg::Sha384, &sha384(a.signed_content), a.signature)
                .is_ok(),
            _ => false,
        };
        if ok {
            Verdict::Accept
        } else {
            Verdict::Reject(Alert::DecryptError)
        }
    }

    fn authenticate_rsa_key_transport(
        &mut self,
        server_name: Option<&str>,
        certificates: &[&[u8]],
    ) -> Result<RsaPublicKey, Alert> {
        if self.no_rsa {
            return Err(Alert::UnsupportedCertificate);
        }
        self.rsa_calls.push((
            server_name.map(str::to_owned),
            certificates.iter().map(|c| c.to_vec()).collect(),
        ));
        if let Some(alert) = self.reject {
            return Err(alert);
        }
        Ok(rsa_public())
    }
}

// ---- drivers ---------------------------------------------------------------------------------------------------------

/// What `complete` leaves for the tests to inspect.
pub struct Complete {
    pub hs: Handshake,
    pub client_hello: Vec<u8>,
    pub server_msgs: Vec<Vec<u8>>,
    pub client_msgs: Vec<Vec<u8>>,
    pub write_keys: TrafficKeys,
    pub read_keys: TrafficKeys,
    pub shape: Vec<&'static str>,
}

/// Delivers messages one by one; stops at the first error. Outputs of all deliveries are concatenated.
pub fn deliver(
    hs: &mut Handshake,
    msgs: &[Vec<u8>],
    auth: &mut TestAuth,
) -> Result<Vec<Output>, Error> {
    let mut all = Vec::new();
    for m in msgs {
        all.extend(hs.handle_handshake(m, auth)?);
    }
    Ok(all)
}

/// A whole handshake against `server`; panics on any failure.
pub fn complete(cfg: Config, server: &mut Server, auth: &mut TestAuth, seed: u64) -> Complete {
    complete_with(cfg, server, auth, random(seed))
}

/// As `complete`, with the caller's randomness.
pub fn complete_with(
    cfg: Config,
    server: &mut Server,
    auth: &mut TestAuth,
    rng: Box<dyn Random + Send>,
) -> Complete {
    let (mut hs, ch) = Handshake::new(cfg, rng).unwrap();
    let server_msgs = server.hello_flight(&ch);
    let outputs = deliver(&mut hs, &server_msgs, auth).unwrap();
    let mut shape = Vec::new();
    let mut client_msgs = Vec::new();
    let mut write_keys = None;
    for o in outputs {
        match o {
            Output::Handshake(m) => {
                shape.push("handshake");
                client_msgs.push(m);
            }
            Output::ChangeCipherSpec => shape.push("ccs"),
            Output::WriteKeys(k) => {
                shape.push("write_keys");
                write_keys = Some(k);
            }
            other => panic!("unexpected output {other:?}"),
        }
    }
    let server_finished = server.client_flight(&client_msgs).unwrap();
    let mut read = hs.handle_change_cipher_spec(&[1]).unwrap();
    assert_eq!(read.len(), 1);
    let Output::ReadKeys(read_keys) = read.remove(0) else {
        panic!("expected ReadKeys")
    };
    let done = hs.handle_handshake(&server_finished, auth).unwrap();
    assert!(matches!(done.as_slice(), [Output::Established]));
    assert!(hs.accepts_application_data());
    Complete {
        hs,
        client_hello: ch,
        server_msgs,
        client_msgs,
        write_keys: write_keys.unwrap(),
        read_keys,
        shape,
    }
}

/// The ClientHello bytes and the engine for `cfg`.
pub fn start(cfg: Config, seed: u64) -> (Handshake, Vec<u8>) {
    Handshake::new(cfg, random(seed)).unwrap()
}

/// Starts an engine and a server, delivers the server's flight up to (not including) the message at index
/// `stop`; returns the engine and the remaining messages.
pub fn up_to(
    cfg: Config,
    server: &mut Server,
    auth: &mut TestAuth,
    stop: usize,
) -> (Handshake, Vec<Vec<u8>>) {
    let (mut hs, ch) = start(cfg, 1);
    let msgs = server.hello_flight(&ch);
    deliver(&mut hs, &msgs[..stop], auth).unwrap();
    (hs, msgs[stop..].to_vec())
}

pub fn vec16(body: &[u8]) -> Vec<u8> {
    let mut w = Writer::new();
    w.vec16(|w| {
        w.bytes(body);
        Ok(())
    })
    .unwrap();
    w.into_vec()
}

// ---- a signer for the real TLS 1.2 server (`tlskit::tls12_server`) ---------------------------------------------------

/// HMAC for RFC 6979 deterministic signing, over the crate's own `Hmac`.
pub struct SignerHmac(pub u32);

impl ecdsa::Hmac for SignerHmac {
    fn output_len(&self) -> usize {
        (self.0 / 8) as usize
    }
    fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        if self.0 == 256 {
            let mut m = Hmac::<Sha256>::new(key);
            parts.iter().for_each(|p| m.update(p));
            m.finalize().as_bytes().to_vec()
        } else {
            let mut m = Hmac::<Sha384>::new(key);
            parts.iter().for_each(|p| m.update(p));
            m.finalize().as_bytes().to_vec()
        }
    }
}

/// A `tlskit::tls12_server::Signer` over the fixed test keys: ECDSA P-256, ECDSA P-384 or RSA PKCS#1 v1.5.
pub struct TestSigner {
    pub kind: tlskit::tls12_server::SignerKind,
    pub schemes: Vec<tlskit::auth::SignatureScheme>,
}

impl TestSigner {
    pub fn ecdsa_p256() -> Self {
        Self::of(
            tlskit::tls12_server::SignerKind::Ecdsa,
            &[ECDSA_P256_SHA256],
        )
    }
    pub fn ecdsa_p384() -> Self {
        Self::of(
            tlskit::tls12_server::SignerKind::Ecdsa,
            &[ECDSA_P384_SHA384],
        )
    }
    pub fn rsa() -> Self {
        Self::of(
            tlskit::tls12_server::SignerKind::Rsa,
            &[RSA_PKCS1_SHA256, RSA_PKCS1_SHA384],
        )
    }
    fn of(kind: tlskit::tls12_server::SignerKind, schemes: &[u16]) -> Self {
        Self {
            kind,
            schemes: schemes
                .iter()
                .map(|s| tlskit::auth::SignatureScheme(*s))
                .collect(),
        }
    }
}

impl tlskit::tls12_server::Signer for TestSigner {
    fn kind(&self) -> tlskit::tls12_server::SignerKind {
        self.kind
    }
    fn schemes(&self) -> &[tlskit::auth::SignatureScheme] {
        &self.schemes
    }
    fn sign(
        &mut self,
        scheme: tlskit::auth::SignatureScheme,
        content: &[u8],
    ) -> tlskit::Result<Vec<u8>> {
        match scheme.0 {
            ECDSA_P256_SHA256 => {
                let sk = p256::SecretKey::from_bytes(&ECDSA256_SECRET).unwrap();
                let raw = ecdsa::p256::sign_deterministic(&sk, &sha256(content), &SignerHmac(256))?;
                Ok(ecdsa::p256::encode_der(&raw)?)
            }
            ECDSA_P384_SHA384 => {
                let sk = p384::SecretKey::from_bytes(&ECDSA384_SECRET).unwrap();
                let raw = ecdsa::p384::sign_deterministic(&sk, &sha384(content), &SignerHmac(384))?;
                Ok(ecdsa::p384::encode_der(&raw)?)
            }
            RSA_PKCS1_SHA256 => {
                Ok(rsa_private().sign_pkcs1_v15(HashAlg::Sha256, &sha256(content))?)
            }
            RSA_PKCS1_SHA384 => {
                Ok(rsa_private().sign_pkcs1_v15(HashAlg::Sha384, &sha384(content))?)
            }
            _ => Err(Error::Unsupported("scheme")),
        }
    }
}
