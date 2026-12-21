//! A scripted TLS 1.3 server for the engine tests, written against RFC 9846 sections 4 and 7 and the crate's public
//! primitives only (hkdf, hmac, sha2, x25519, p256, p384, ecdsa); it shares no code with the engine under test.
//! It builds server messages and keeps its own transcript and key schedule, so a test can tamper with one message
//! and still have the rest consistent.
#![allow(dead_code)]
#![allow(clippy::doc_markdown)]
#![allow(clippy::many_single_char_names, clippy::cast_possible_truncation)]
#![allow(missing_docs)]

use tlskit::ecdsa::Hmac as EcdsaHmac;
use tlskit::hash::Hash;
use tlskit::hkdf;
use tlskit::hmac::Hmac;
use tlskit::sha2::{Sha256, Sha384};
use tlskit::{mlkem, p256, p384, x25519};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alg {
    S256,
    S384,
}

impl Alg {
    pub fn of_suite(suite: u16) -> Self {
        if suite == 0x1302 {
            Self::S384
        } else {
            Self::S256
        }
    }
    pub fn len(self) -> usize {
        if self == Self::S256 { 32 } else { 48 }
    }
    pub fn digest(self, d: &[u8]) -> Vec<u8> {
        match self {
            Self::S256 => Sha256::digest(d).as_bytes().to_vec(),
            Self::S384 => Sha384::digest(d).as_bytes().to_vec(),
        }
    }
    pub fn extract(self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        match self {
            Self::S256 => hkdf::extract::<Sha256>(salt, ikm).as_bytes().to_vec(),
            Self::S384 => hkdf::extract::<Sha384>(salt, ikm).as_bytes().to_vec(),
        }
    }
    pub fn label(self, secret: &[u8], label: &str, ctx: &[u8], n: usize) -> Vec<u8> {
        let mut out = vec![0u8; n];
        match self {
            Self::S256 => hkdf::expand_label::<Sha256>(secret, label.as_bytes(), ctx, &mut out),
            Self::S384 => hkdf::expand_label::<Sha384>(secret, label.as_bytes(), ctx, &mut out),
        }
        .unwrap();
        out
    }
    pub fn derive(self, secret: &[u8], label: &str, th: &[u8]) -> Vec<u8> {
        self.label(secret, label, th, self.len())
    }
    pub fn hmac(self, key: &[u8], d: &[u8]) -> Vec<u8> {
        match self {
            Self::S256 => Hmac::<Sha256>::mac(key, d).as_bytes().to_vec(),
            Self::S384 => Hmac::<Sha384>::mac(key, d).as_bytes().to_vec(),
        }
    }
}

pub struct HmacFor(pub Alg);

impl EcdsaHmac for HmacFor {
    fn output_len(&self) -> usize {
        self.0.len()
    }
    fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        self.0.hmac(key, &parts.concat())
    }
}

pub fn key_len(suite: u16) -> usize {
    if suite == 0x1301 { 16 } else { 32 }
}

pub fn u16be(v: u16) -> [u8; 2] {
    v.to_be_bytes()
}

pub fn frame(t: u8, body: &[u8]) -> Vec<u8> {
    let n = body.len();
    let mut v = vec![t, (n >> 16) as u8, (n >> 8) as u8, n as u8];
    v.extend_from_slice(body);
    v
}

pub fn vec8(b: &[u8]) -> Vec<u8> {
    let mut v = vec![u8::try_from(b.len()).unwrap()];
    v.extend_from_slice(b);
    v
}

pub fn vec16(b: &[u8]) -> Vec<u8> {
    let mut v = u16be(u16::try_from(b.len()).unwrap()).to_vec();
    v.extend_from_slice(b);
    v
}

pub fn vec24(b: &[u8]) -> Vec<u8> {
    let n = b.len();
    let mut v = vec![(n >> 16) as u8, (n >> 8) as u8, n as u8];
    v.extend_from_slice(b);
    v
}

pub fn ext(typ: u16, data: &[u8]) -> Vec<u8> {
    let mut v = u16be(typ).to_vec();
    v.extend_from_slice(&vec16(data));
    v
}

pub fn exts(list: &[(u16, Vec<u8>)]) -> Vec<u8> {
    let mut v = Vec::new();
    for (t, d) in list {
        v.extend_from_slice(&ext(*t, d));
    }
    vec16(&v)
}

/// A ClientHello taken apart by the test.
#[derive(Debug, Clone)]
pub struct ParsedClientHello {
    pub legacy_version: u16,
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    pub suites: Vec<u16>,
    pub compression: Vec<u8>,
    pub extensions: Vec<(u16, Vec<u8>)>,
}

impl ParsedClientHello {
    pub fn ext(&self, typ: u16) -> Option<&[u8]> {
        self.extensions
            .iter()
            .find(|(t, _)| *t == typ)
            .map(|(_, d)| d.as_slice())
    }
    pub fn groups(&self) -> Vec<u16> {
        let d = self.ext(10).expect("supported_groups");
        assert_eq!(usize::from(u16::from_be_bytes([d[0], d[1]])) + 2, d.len());
        d[2..]
            .chunks(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect()
    }
    pub fn shares(&self) -> Vec<(u16, Vec<u8>)> {
        let d = self.ext(51).expect("key_share");
        assert_eq!(usize::from(u16::from_be_bytes([d[0], d[1]])) + 2, d.len());
        let mut out = Vec::new();
        let mut p = 2;
        while p < d.len() {
            let g = u16::from_be_bytes([d[p], d[p + 1]]);
            let l = usize::from(u16::from_be_bytes([d[p + 2], d[p + 3]]));
            out.push((g, d[p + 4..p + 4 + l].to_vec()));
            p += 4 + l;
        }
        out
    }
}

pub fn parse_client_hello(msg: &[u8]) -> ParsedClientHello {
    assert_eq!(msg[0], 1);
    let n = (usize::from(msg[1]) << 16) | (usize::from(msg[2]) << 8) | usize::from(msg[3]);
    assert_eq!(n + 4, msg.len());
    let b = &msg[4..];
    let legacy_version = u16::from_be_bytes([b[0], b[1]]);
    let random: [u8; 32] = b[2..34].try_into().unwrap();
    let sl = usize::from(b[34]);
    let session_id = b[35..35 + sl].to_vec();
    let mut p = 35 + sl;
    let cl = usize::from(u16::from_be_bytes([b[p], b[p + 1]]));
    let suites = b[p + 2..p + 2 + cl]
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], c[1]]))
        .collect();
    p += 2 + cl;
    let ml = usize::from(b[p]);
    let compression = b[p + 1..p + 1 + ml].to_vec();
    p += 1 + ml;
    let el = usize::from(u16::from_be_bytes([b[p], b[p + 1]]));
    p += 2;
    assert_eq!(p + el, b.len());
    let mut extensions = Vec::new();
    let e = &b[p..];
    let mut q = 0;
    while q < e.len() {
        let t = u16::from_be_bytes([e[q], e[q + 1]]);
        let l = usize::from(u16::from_be_bytes([e[q + 2], e[q + 3]]));
        extensions.push((t, e[q + 4..q + 4 + l].to_vec()));
        q += 4 + l;
    }
    ParsedClientHello {
        legacy_version,
        random,
        session_id,
        suites,
        compression,
        extensions,
    }
}

/// A server ephemeral key of one of the three supported groups, from a fixed byte.
pub enum KeyPair {
    X25519(x25519::SecretKey),
    P256(p256::SecretKey),
    P384(p384::SecretKey),
    /// An ML-KEM group as the server (pure, or a hybrid with the traditional key): the share depends on the client's, so
    /// use [`KeyPair::respond`]. The layout is written here from the text of `draft-ietf-tls-mlkem-11` section 4.2 and
    /// RFC 10024 sections 4.1 to 4.3, not taken from the crate's engine.
    Kem {
        group: u16,
        m: [u8; 32],
        classical: Option<Box<KeyPair>>,
    },
}

/// (ML-KEM parameter set, traditional group, traditional part first) of an ML-KEM group, from RFC 10024 4.1 to 4.3 and
/// `draft-ietf-tls-mlkem-11` section 4.1.
pub fn kem_layout(group: u16) -> (mlkem::ParameterSet, Option<u16>, bool) {
    use mlkem::ParameterSet::{MlKem512, MlKem768, MlKem1024};
    match group {
        0x0200 => (MlKem512, None, false),
        0x0201 => (MlKem768, None, false),
        0x0202 => (MlKem1024, None, false),
        0x11EC => (MlKem768, Some(0x001d), false),
        0x11EB => (MlKem768, Some(0x0017), true),
        0x11ED => (MlKem1024, Some(0x0018), true),
        _ => panic!("not an ML-KEM group"),
    }
}

/// Joins the traditional and the ML-KEM part in the order of the group.
pub fn kem_join(group: u16, classical: &[u8], kem: &[u8]) -> Vec<u8> {
    if kem_layout(group).2 {
        [classical, kem].concat()
    } else {
        [kem, classical].concat()
    }
}

/// Splits a client share (`ek_len` = true) or a server share into (traditional part, ML-KEM part).
pub fn kem_split(group: u16, share: &[u8], kem_len: usize) -> (Vec<u8>, Vec<u8>) {
    assert!(share.len() >= kem_len);
    let c = share.len() - kem_len;
    if kem_layout(group).2 {
        (share[..c].to_vec(), share[c..].to_vec())
    } else {
        (share[kem_len..].to_vec(), share[..kem_len].to_vec())
    }
}

impl KeyPair {
    pub fn new(group: u16, seed: u8) -> Self {
        match group {
            0x001d => Self::X25519(x25519::SecretKey::from_random_octets([seed; 32])),
            0x0017 => Self::P256(p256::SecretKey::from_random_octets(&[seed; 32]).unwrap()),
            0x0018 => Self::P384(p384::SecretKey::from_random_octets(&[seed; 48]).unwrap()),
            0x0200..=0x0202 | 0x11EB..=0x11ED => Self::Kem {
                group,
                m: [seed ^ 0x5c; 32],
                classical: kem_layout(group)
                    .1
                    .map(|g| Box::new(Self::new(g, seed.wrapping_add(3)))),
            },
            _ => panic!("group"),
        }
    }
    pub fn public(&self) -> Vec<u8> {
        match self {
            Self::X25519(k) => k.public_key().to_vec(),
            Self::P256(k) => k.public_key().to_sec1_uncompressed().to_vec(),
            Self::P384(k) => k.public_key().to_sec1_uncompressed().to_vec(),
            Self::Kem { .. } => {
                panic!("an ML-KEM server share depends on the client's: use respond")
            }
        }
    }
    /// The server's `key_exchange` and the shared secret for the client's share.
    pub fn respond(&self, client_share: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let Self::Kem {
            group,
            m,
            classical,
        } = self
        else {
            return (self.public(), self.agree(client_share));
        };
        let (set, _, _) = kem_layout(*group);
        let (cl, ek) = kem_split(*group, client_share, set.encapsulation_key_len());
        let ek = mlkem::EncapsulationKey::from_bytes(set, &ek).expect("a valid encapsulation key");
        let (ct, ss) = mlkem::encapsulate_with_message(&ek, m);
        match classical {
            None => (ct, ss.as_bytes().to_vec()),
            Some(k) => (
                kem_join(*group, &k.public(), &ct),
                kem_join(*group, &k.agree(&cl), ss.as_bytes()),
            ),
        }
    }
    pub fn agree(&self, peer: &[u8]) -> Vec<u8> {
        match self {
            Self::X25519(k) => {
                let p: [u8; 32] = peer.try_into().unwrap();
                x25519::diffie_hellman(k, &p).unwrap().as_bytes().to_vec()
            }
            Self::P256(k) => {
                let p = p256::PublicKey::from_sec1_uncompressed(peer).unwrap();
                p256::ecdh(k, &p).unwrap().as_bytes().to_vec()
            }
            Self::P384(k) => {
                let p = p384::PublicKey::from_sec1_uncompressed(peer).unwrap();
                p384::ecdh(k, &p).unwrap().as_bytes().to_vec()
            }
            Self::Kem { .. } => panic!("use respond"),
        }
    }
}

/// The fields of a ServerHello, public so a test can change one before encoding.
#[derive(Debug, Clone)]
pub struct ShParams {
    pub legacy_version: u16,
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    pub suite: u16,
    pub compression: u8,
    pub extensions: Vec<(u16, Vec<u8>)>,
}

impl ShParams {
    pub fn encode(&self) -> Vec<u8> {
        let mut b = u16be(self.legacy_version).to_vec();
        b.extend_from_slice(&self.random);
        b.extend_from_slice(&vec8(&self.session_id));
        b.extend_from_slice(&u16be(self.suite));
        b.push(self.compression);
        b.extend_from_slice(&exts(&self.extensions));
        frame(2, &b)
    }
}

pub const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// The scripted server: negotiates `suite` and `group`, keeps the transcript and the key schedule.
pub struct Server {
    pub suite: u16,
    pub alg: Alg,
    pub group: u16,
    pub key: KeyPair,
    pub transcript: Vec<u8>,
    pub handshake_secret: Vec<u8>,
    pub master_secret: Vec<u8>,
    pub c_hs: Vec<u8>,
    pub s_hs: Vec<u8>,
    pub c_ap: Vec<u8>,
    pub s_ap: Vec<u8>,
    pub exporter: Vec<u8>,
    pub signing_key: p256::SecretKey,
    pub client_hello: Vec<u8>,
}

pub fn signing_key() -> p256::SecretKey {
    p256::SecretKey::from_random_octets(&[0x42; 32]).unwrap()
}

impl Server {
    pub fn new(suite: u16, group: u16) -> Self {
        Self {
            suite,
            alg: Alg::of_suite(suite),
            group,
            key: KeyPair::new(group, 0x61),
            transcript: Vec::new(),
            handshake_secret: Vec::new(),
            master_secret: Vec::new(),
            c_hs: Vec::new(),
            s_hs: Vec::new(),
            c_ap: Vec::new(),
            s_ap: Vec::new(),
            exporter: Vec::new(),
            signing_key: signing_key(),
            client_hello: Vec::new(),
        }
    }

    pub fn add(&mut self, msg: &[u8]) {
        self.transcript.extend_from_slice(msg);
    }

    pub fn th(&self) -> Vec<u8> {
        self.alg.digest(&self.transcript)
    }

    /// The default ServerHello parameters answering `ch`.
    pub fn sh_params(&self, ch: &ParsedClientHello) -> ShParams {
        let (_, share) = ch
            .shares()
            .into_iter()
            .find(|(g, _)| *g == self.group)
            .expect("the client offered a share for the group");
        let mut kx = u16be(self.group).to_vec();
        kx.extend_from_slice(&vec16(&self.key.respond(&share).0));
        ShParams {
            legacy_version: 0x0303,
            random: [0x5a; 32],
            session_id: ch.session_id.clone(),
            suite: self.suite,
            compression: 0,
            extensions: vec![(43, vec![3, 4]), (51, kx)],
        }
    }

    /// Records the ClientHello (the first or the second) in the transcript.
    pub fn take_client_hello(&mut self, ch: &[u8]) -> ParsedClientHello {
        self.client_hello = ch.to_vec();
        self.add(ch);
        parse_client_hello(ch)
    }

    /// A HelloRetryRequest for the ClientHello `ch1` already taken: replaces it in the transcript by `message_hash`.
    pub fn hello_retry_request(
        &mut self,
        ch1: &ParsedClientHello,
        select: Option<u16>,
        cookie: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut e = vec![(43u16, vec![3u8, 4])];
        if let Some(g) = select {
            e.push((51, u16be(g).to_vec()));
        }
        if let Some(c) = cookie {
            e.push((44, vec16(c)));
        }
        let p = ShParams {
            legacy_version: 0x0303,
            random: HRR_RANDOM,
            session_id: ch1.session_id.clone(),
            suite: self.suite,
            compression: 0,
            extensions: e,
        };
        self.hello_retry_request_from(&p)
    }

    pub fn hello_retry_request_from(&mut self, p: &ShParams) -> Vec<u8> {
        let h = self.alg.digest(&self.transcript);
        let mut t = vec![254, 0, 0, u8::try_from(h.len()).unwrap()];
        t.extend_from_slice(&h);
        self.transcript = t;
        let m = p.encode();
        self.add(&m);
        m
    }

    /// Encodes `p` as the ServerHello, adds it to the transcript, derives the handshake secrets from the share of
    /// `ch` and returns the message.
    pub fn server_hello_from(&mut self, p: &ShParams, ch: &ParsedClientHello) -> Vec<u8> {
        let m = p.encode();
        self.add(&m);
        let (_, share) = ch
            .shares()
            .into_iter()
            .find(|(g, _)| *g == self.group)
            .expect("share");
        let z = self.key.respond(&share).1;
        let a = self.alg;
        let zeros = vec![0u8; a.len()];
        let early = a.extract(&[], &zeros);
        let d = a.derive(&early, "derived", &a.digest(b""));
        self.handshake_secret = a.extract(&d, &z);
        let th = self.th();
        self.c_hs = a.derive(&self.handshake_secret, "c hs traffic", &th);
        self.s_hs = a.derive(&self.handshake_secret, "s hs traffic", &th);
        let d2 = a.derive(&self.handshake_secret, "derived", &a.digest(b""));
        self.master_secret = a.extract(&d2, &zeros);
        m
    }

    pub fn server_hello(&mut self, ch: &ParsedClientHello) -> Vec<u8> {
        let p = self.sh_params(ch);
        self.server_hello_from(&p, ch)
    }

    pub fn message(&mut self, t: u8, body: &[u8]) -> Vec<u8> {
        let m = frame(t, body);
        self.add(&m);
        m
    }

    pub fn encrypted_extensions(&mut self, list: &[(u16, Vec<u8>)]) -> Vec<u8> {
        self.message(8, &exts(list))
    }

    pub fn certificate_body(chain: &[Vec<u8>], ctx: &[u8]) -> Vec<u8> {
        let mut l = Vec::new();
        for c in chain {
            l.extend_from_slice(&vec24(c));
            l.extend_from_slice(&vec16(&[]));
        }
        let mut b = vec8(ctx);
        b.extend_from_slice(&vec24(&l));
        b
    }

    pub fn certificate(&mut self, chain: &[Vec<u8>]) -> Vec<u8> {
        let b = Self::certificate_body(chain, &[]);
        self.message(11, &b)
    }

    pub fn certificate_request(&mut self, ctx: &[u8], with_sigalgs: bool) -> Vec<u8> {
        let list = if with_sigalgs {
            vec![(13u16, vec16(&[0x08, 0x04, 0x04, 0x03]))]
        } else {
            vec![]
        };
        let mut b = vec8(ctx);
        b.extend_from_slice(&exts(&list));
        self.message(13, &b)
    }

    /// The content a server CertificateVerify covers at this point of the transcript.
    pub fn cv_content(&self) -> Vec<u8> {
        let mut c = vec![0x20u8; 64];
        c.extend_from_slice(b"TLS 1.3, server CertificateVerify");
        c.push(0);
        c.extend_from_slice(&self.th());
        c
    }

    /// An ECDSA P-256 CertificateVerify (`ecdsa_secp256r1_sha256`), signed deterministically, DER encoded.
    pub fn certificate_verify(&mut self) -> Vec<u8> {
        let digest = Sha256::digest(&self.cv_content());
        let sig = tlskit::ecdsa::p256::sign_deterministic(
            &self.signing_key,
            digest.as_bytes(),
            &HmacFor(Alg::S256),
        )
        .unwrap();
        let der = tlskit::ecdsa::p256::encode_der(&sig).unwrap();
        let mut b = u16be(0x0403).to_vec();
        b.extend_from_slice(&vec16(&der));
        self.message(15, &b)
    }

    pub fn certificate_verify_with(&mut self, scheme: u16, sig: &[u8]) -> Vec<u8> {
        let mut b = u16be(scheme).to_vec();
        b.extend_from_slice(&vec16(sig));
        self.message(15, &b)
    }

    pub fn verify_data(&self, base: &[u8]) -> Vec<u8> {
        let a = self.alg;
        let fk = a.label(base, "finished", b"", a.len());
        a.hmac(&fk, &self.th())
    }

    /// The server Finished; derives the application secrets.
    pub fn finished(&mut self) -> Vec<u8> {
        let v = self.verify_data(&self.s_hs.clone());
        let m = self.message(20, &v);
        self.derive_application();
        m
    }

    pub fn derive_application(&mut self) {
        let a = self.alg;
        let th = self.th();
        self.c_ap = a.derive(&self.master_secret, "c ap traffic", &th);
        self.s_ap = a.derive(&self.master_secret, "s ap traffic", &th);
        self.exporter = a.derive(&self.master_secret, "exp master", &th);
    }

    /// The Finished the client must send now.
    pub fn expected_client_finished(&self) -> Vec<u8> {
        frame(20, &self.verify_data(&self.c_hs))
    }

    /// A whole honest flight after the ServerHello: EncryptedExtensions, Certificate, CertificateVerify, Finished.
    pub fn flight(&mut self, chain: &[Vec<u8>]) -> Vec<Vec<u8>> {
        vec![
            self.encrypted_extensions(&[]),
            self.certificate(chain),
            self.certificate_verify(),
            self.finished(),
        ]
    }
}

pub fn fake_chain() -> Vec<Vec<u8>> {
    // Opaque octets: the crate parses no certificate, so these only have to travel intact.
    vec![
        (0..200u8).map(|i| i.wrapping_mul(7)).collect(),
        vec![0x30, 0x03, 0x02, 0x01, 0x05],
    ]
}
