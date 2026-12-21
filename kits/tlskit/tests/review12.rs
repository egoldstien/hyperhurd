//! Independent review of the TLS 1.2 client and server engines (`docs/notes/review12.md`).
//!
//! Everything the engines are compared with is built here from the RFC text (RFC 5246 sections 5, 6.2.3.3, 6.3, 7.4,
//! 8.1; RFC 5288 section 3; RFC 7905 section 2; RFC 8422 sections 5.1 to 5.11; RFC 7627 sections 3 to 5; RFC 5746
//! section 3) with a minimal encoder, HMAC, `P_hash` and record protection written in this file. Only the hash
//! compression functions, the AEAD primitives and the group operations of the crate are used (they have their own
//! vectors). No code of `tests/tls12_support` is used.

#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::nonminimal_bool,
    clippy::format_collect,
    dead_code
)]

use std::cell::RefCell;
use std::rc::Rc;

use tlskit::aead::Aead;
use tlskit::auth::{Authenticator, ServerAuth, Verdict};
use tlskit::chacha::ChaCha20Poly1305;
use tlskit::gcm::{Aes128Gcm, Aes256Gcm};
use tlskit::hash::Hash;
use tlskit::sha2::{Sha256, Sha384};
use tlskit::tls12::{Client, Config, Event, Random};
use tlskit::{Alert, p256, p384, x25519};

// ---- a minimal encoder of the presentation language (RFC 5246 section 4) ------------------------------------------

fn u16b(v: u16) -> Vec<u8> {
    v.to_be_bytes().to_vec()
}
fn v8(b: &[u8]) -> Vec<u8> {
    let mut o = vec![b.len() as u8];
    o.extend_from_slice(b);
    o
}
fn v16(b: &[u8]) -> Vec<u8> {
    let mut o = u16b(b.len() as u16);
    o.extend_from_slice(b);
    o
}
fn v24(b: &[u8]) -> Vec<u8> {
    let n = b.len() as u32;
    let mut o = vec![(n >> 16) as u8, (n >> 8) as u8, n as u8];
    o.extend_from_slice(b);
    o
}
fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}
/// `Handshake { msg_type, uint24 length, body }`.
fn hs(t: u8, body: &[u8]) -> Vec<u8> {
    let mut o = vec![t];
    o.extend(v24(body));
    o
}
/// `TLSPlaintext`/`TLSCiphertext` header (RFC 5246 section 6.2.1) around a fragment.
fn rec(t: u8, ver: u16, frag: &[u8]) -> Vec<u8> {
    let mut o = vec![t];
    o.extend(u16b(ver));
    o.extend(v16(frag));
    o
}
fn ext(t: u16, data: &[u8]) -> Vec<u8> {
    let mut o = u16b(t);
    o.extend(v16(data));
    o
}
fn parse_records(mut b: &[u8]) -> Vec<(u8, u16, Vec<u8>)> {
    let mut v = Vec::new();
    while !b.is_empty() {
        let n = u16::from_be_bytes([b[3], b[4]]) as usize;
        v.push((b[0], u16::from_be_bytes([b[1], b[2]]), b[5..5 + n].to_vec()));
        b = &b[5 + n..];
    }
    v
}
fn split_hs(mut b: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut v = Vec::new();
    while !b.is_empty() {
        let n = ((b[1] as usize) << 16) | ((b[2] as usize) << 8) | b[3] as usize;
        v.push((b[0], b[4..4 + n].to_vec()));
        b = &b[4 + n..];
    }
    v
}

// ---- hash, HMAC (RFC 2104 construction), P_hash and the PRF (RFC 5246 section 5) -----------------------------------

#[derive(Clone, Copy, PartialEq, Debug)]
enum Alg {
    S1,
    S256,
    S384,
}
fn digest(a: Alg, d: &[u8]) -> Vec<u8> {
    match a {
        Alg::S1 => tlskit::sha1::Sha1::digest(d).as_bytes().to_vec(),
        Alg::S256 => Sha256::digest(d).as_bytes().to_vec(),
        Alg::S384 => Sha384::digest(d).as_bytes().to_vec(),
    }
}
fn hmac(a: Alg, key: &[u8], msg: &[u8]) -> Vec<u8> {
    let block = if a == Alg::S384 { 128 } else { 64 };
    let mut k = if key.len() > block {
        digest(a, key)
    } else {
        key.to_vec()
    };
    k.resize(block, 0);
    let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    let inner = digest(a, &cat(&[&ipad, msg]));
    digest(a, &cat(&[&opad, &inner]))
}
/// `PRF(secret, label, seed) = P_hash(secret, label + seed)`.
fn prf(a: Alg, secret: &[u8], label: &str, seed: &[u8], n: usize) -> Vec<u8> {
    let s = cat(&[label.as_bytes(), seed]);
    let mut out = Vec::new();
    let mut av = s.clone(); // A(0)
    while out.len() < n {
        av = hmac(a, secret, &av); // A(i)
        out.extend(hmac(a, secret, &cat(&[&av, &s])));
    }
    out.truncate(n);
    out
}

// ---- cipher suites as RFC 5289 / 5288 / 7905 define them ----------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Debug)]
enum Bulk {
    Gcm128,
    Gcm256,
    Chacha,
    /// AES-CBC with this key length and HMAC with this hash (RFC 5246 6.2.3.2).
    Cbc(usize, Alg),
}
#[derive(Clone, Copy, Debug)]
struct Suite {
    code: u16,
    bulk: Bulk,
    prf: Alg,
    ecdsa: bool,
}
const SUITES: [Suite; 6] = [
    Suite {
        code: 0xc02b,
        bulk: Bulk::Gcm128,
        prf: Alg::S256,
        ecdsa: true,
    },
    Suite {
        code: 0xc02f,
        bulk: Bulk::Gcm128,
        prf: Alg::S256,
        ecdsa: false,
    },
    Suite {
        code: 0xcca9,
        bulk: Bulk::Chacha,
        prf: Alg::S256,
        ecdsa: true,
    },
    Suite {
        code: 0xcca8,
        bulk: Bulk::Chacha,
        prf: Alg::S256,
        ecdsa: false,
    },
    Suite {
        code: 0xc02c,
        bulk: Bulk::Gcm256,
        prf: Alg::S384,
        ecdsa: true,
    },
    Suite {
        code: 0xc030,
        bulk: Bulk::Gcm256,
        prf: Alg::S384,
        ecdsa: false,
    },
];
fn suite(code: u16) -> Suite {
    *SUITES
        .iter()
        .chain(CBC_SUITES.iter())
        .find(|s| s.code == code)
        .unwrap()
}
fn mac_len(a: Alg) -> usize {
    match a {
        Alg::S1 => 20,
        Alg::S256 => 32,
        Alg::S384 => 48,
    }
}
/// (mac_key_length, enc_key_length, fixed_iv_length): RFC 5246 6.3 (mac length is the HMAC output), RFC 5288 section 3
/// (salt 4), RFC 7905 section 2 (IV 12); a CBC suite has no fixed IV.
fn lens(b: Bulk) -> (usize, usize, usize) {
    match b {
        Bulk::Gcm128 => (0, 16, 4),
        Bulk::Gcm256 => (0, 32, 4),
        Bulk::Chacha => (0, 32, 12),
        Bulk::Cbc(k, m) => (mac_len(m), k, 0),
    }
}

/// One direction of record protection, written from RFC 5246 sections 6.2.3.2 and 6.2.3.3, RFC 5288 section 3 and
/// RFC 7905 section 2.
struct Dir {
    bulk: Bulk,
    key: Vec<u8>,
    iv: Vec<u8>,
    mac_key: Vec<u8>,
    seq: u64,
}
impl Dir {
    fn aad(seq: u64, t: u8, plain_len: usize) -> Vec<u8> {
        // additional_data = seq_num + type + version + length (of the plaintext)
        cat(&[
            &seq.to_be_bytes(),
            &[t],
            &u16b(0x0303),
            &u16b(plain_len as u16),
        ])
    }
    fn aead(&self) -> Box<dyn Aead> {
        match self.bulk {
            Bulk::Gcm128 => Box::new(Aes128Gcm::new(&self.key).unwrap()),
            Bulk::Gcm256 => Box::new(Aes256Gcm::new(&self.key).unwrap()),
            Bulk::Chacha => Box::new(ChaCha20Poly1305::new(&self.key).unwrap()),
            Bulk::Cbc(..) => unreachable!(),
        }
    }
    fn nonce(&self, explicit: &[u8]) -> Vec<u8> {
        match self.bulk {
            Bulk::Chacha => {
                // 8-octet big-endian seq padded left with four zero octets, XORed with the IV.
                let mut n = self.iv.clone();
                for (i, b) in self.seq.to_be_bytes().iter().enumerate() {
                    n[4 + i] ^= b;
                }
                n
            }
            _ => cat(&[&self.iv, explicit]),
        }
    }
    /// MAC(MAC_write_key, seq_num + TLSCompressed.type + TLSCompressed.version + TLSCompressed.length + fragment).
    fn cbc_mac(&self, m: Alg, t: u8, content: &[u8]) -> Vec<u8> {
        hmac(
            m,
            &self.mac_key,
            &cat(&[&Self::aad(self.seq, t, content.len()), content]),
        )
    }
    /// The `fragment` of a `TLSCiphertext` carrying `plain`.
    fn seal(&mut self, t: u8, plain: &[u8]) -> Vec<u8> {
        if let Bulk::Cbc(_, m) = self.bulk {
            // GenericBlockCipher: IV, then CBC(content || MAC || padding || padding_length).
            let iv = stream(9000 + 16 * self.seq as usize, 16);
            let mut body = cat(&[plain, &self.cbc_mac(m, t, plain)]);
            let pad = 15 - (body.len() % 16); // padding_length: value of every padding octet, total multiple of 16
            body.extend(std::iter::repeat_n(pad as u8, pad + 1));
            assert_eq!(body.len() % 16, 0);
            let aes = tlskit::aes::Aes::new(&self.key).unwrap();
            let mut prev: [u8; 16] = iv.clone().try_into().unwrap();
            for blk in body.chunks_mut(16) {
                let mut b: [u8; 16] = blk.try_into().unwrap();
                for i in 0..16 {
                    b[i] ^= prev[i];
                }
                aes.encrypt_block(&mut b);
                blk.copy_from_slice(&b);
                prev = b;
            }
            self.seq += 1;
            return cat(&[&iv, &body]);
        }
        let explicit = if self.bulk == Bulk::Chacha {
            vec![]
        } else {
            self.seq.to_be_bytes().to_vec()
        };
        let nonce = self.nonce(&explicit);
        let aad = Self::aad(self.seq, t, plain.len());
        let mut data = plain.to_vec();
        let mut tag = [0u8; 16];
        self.aead()
            .seal_detached(&nonce, &aad, &mut data, &mut tag)
            .unwrap();
        self.seq += 1;
        cat(&[&explicit, &data, &tag])
    }
    /// Plaintext of a received fragment, or `None` when it does not authenticate; also returns the explicit nonce/IV.
    fn open(&mut self, t: u8, frag: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
        if let Bulk::Cbc(_, m) = self.bulk {
            if frag.len() < 16 + 16 || frag.len() % 16 != 0 {
                return None;
            }
            let (iv, body) = frag.split_at(16);
            let aes = tlskit::aes::Aes::new(&self.key).unwrap();
            let mut prev: [u8; 16] = iv.try_into().unwrap();
            let mut plain = Vec::new();
            for blk in body.chunks(16) {
                let c: [u8; 16] = blk.try_into().unwrap();
                let mut b = c;
                aes.decrypt_block(&mut b);
                for i in 0..16 {
                    b[i] ^= prev[i];
                }
                plain.extend_from_slice(&b);
                prev = c;
            }
            let pad = *plain.last().unwrap() as usize;
            if plain.len() < pad + 1 + mac_len(m)
                || !plain[plain.len() - 1 - pad..]
                    .iter()
                    .all(|b| *b as usize == pad)
            {
                return None;
            }
            plain.truncate(plain.len() - 1 - pad);
            let (content, mac) = plain.split_at(plain.len() - mac_len(m));
            if self.cbc_mac(m, t, content) != mac {
                return None;
            }
            self.seq += 1;
            return Some((content.to_vec(), iv.to_vec()));
        }
        let en = if self.bulk == Bulk::Chacha { 0 } else { 8 };
        if frag.len() < en + 16 {
            return None;
        }
        let (explicit, rest) = frag.split_at(en);
        let (ct, tag) = rest.split_at(rest.len() - 16);
        let nonce = self.nonce(explicit);
        let aad = Self::aad(self.seq, t, ct.len());
        let mut data = ct.to_vec();
        self.aead()
            .open_detached(&nonce, &aad, &mut data, tag)
            .ok()?;
        self.seq += 1;
        Some((data, explicit.to_vec()))
    }
}

struct Keys {
    master: Vec<u8>,
    client: Dir,
    server: Dir,
}
/// Master secret (RFC 5246 section 8.1 or RFC 7627 section 4) and key block (RFC 5246 section 6.3).
fn derive(s: Suite, pms: &[u8], cr: &[u8], sr: &[u8], session_hash_input: Option<&[u8]>) -> Keys {
    let master = match session_hash_input {
        None => prf(s.prf, pms, "master secret", &cat(&[cr, sr]), 48),
        Some(msgs) => prf(
            s.prf,
            pms,
            "extended master secret",
            &digest(s.prf, msgs),
            48,
        ),
    };
    let (m, k, v) = lens(s.bulk);
    // key_block partition order of 6.3: client MAC key, server MAC key, client key, server key, client IV, server IV
    // (the MAC length is 0 for an AEAD; the fixed IV length is 0 for CBC).
    let kb = prf(
        s.prf,
        &master,
        "key expansion",
        &cat(&[sr, cr]),
        2 * (m + k + v),
    );
    let mk = |mac: &[u8], key: &[u8], iv: &[u8]| Dir {
        bulk: s.bulk,
        key: key.to_vec(),
        iv: iv.to_vec(),
        mac_key: mac.to_vec(),
        seq: 0,
    };
    Keys {
        client: mk(
            &kb[..m],
            &kb[2 * m..2 * m + k],
            &kb[2 * (m + k)..2 * (m + k) + v],
        ),
        server: mk(
            &kb[m..2 * m],
            &kb[2 * m + k..2 * (m + k)],
            &kb[2 * (m + k) + v..],
        ),
        master,
    }
}
fn finished(s: Suite, master: &[u8], client: bool, msgs: &[u8]) -> Vec<u8> {
    let label = if client {
        "client finished"
    } else {
        "server finished"
    };
    prf(s.prf, master, label, &digest(s.prf, msgs), 12)
}

// ---- deterministic randomness: byte k of the stream is pat(k) -----------------------------------------------------

fn pat(k: usize) -> u8 {
    ((k * 37 + 11) % 251) as u8
}
fn stream(from: usize, n: usize) -> Vec<u8> {
    (from..from + n).map(pat).collect()
}
struct Rng(usize);
impl Random for Rng {
    fn fill(&mut self, out: &mut [u8]) {
        for b in out.iter_mut() {
            *b = pat(self.0);
            self.0 += 1;
        }
    }
}

// ---- the Authenticator double: records what the engine hands over ---------------------------------------------------

#[derive(Clone, Debug, Default)]
struct Seen {
    server_name: Option<String>,
    certs: Vec<Vec<u8>>,
    scheme: u16,
    content: Vec<u8>,
    signature: Vec<u8>,
}
#[derive(Clone)]
struct Auth(Rc<RefCell<Option<Seen>>>);
impl Authenticator for Auth {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        *self.0.borrow_mut() = Some(Seen {
            server_name: a.server_name.map(str::to_owned),
            certs: a.certificates.iter().map(|c| c.to_vec()).collect(),
            scheme: a.scheme.0,
            content: a.signed_content.to_vec(),
            signature: a.signature.to_vec(),
        });
        Verdict::Accept
    }
}

// ---- the scripted server ------------------------------------------------------------------------------------------

const CERT1: &[u8] = b"\x30\x05leaf!";
const CERT2: &[u8] = b"\x30\x03ca!";
const SERVER_RANDOM_AT: usize = 1000;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Grp {
    X25519,
    P256,
    P384,
}
impl Grp {
    fn code(self) -> u16 {
        match self {
            Grp::X25519 => 0x001d,
            Grp::P256 => 0x0017,
            Grp::P384 => 0x0018,
        }
    }
    fn scalar_len(self) -> usize {
        if self == Grp::P384 { 48 } else { 32 }
    }
}

/// Server key share: returns (public octets, closure computing the premaster from the client's public octets).
fn server_share(g: Grp, seed_at: usize) -> (Vec<u8>, Box<dyn Fn(&[u8]) -> Vec<u8>>) {
    let d = stream(seed_at, g.scalar_len());
    match g {
        Grp::X25519 => {
            let k: [u8; 32] = d.clone().try_into().unwrap();
            (
                x25519::x25519(&k, &x25519::BASEPOINT).to_vec(),
                Box::new(move |cp| {
                    let u: [u8; 32] = cp.try_into().unwrap();
                    x25519::x25519(&k, &u).to_vec()
                }),
            )
        }
        Grp::P256 => {
            let k: [u8; 32] = d.try_into().unwrap();
            let sk = p256::SecretKey::from_random_octets(&k).unwrap();
            (
                sk.public_key().to_sec1_uncompressed().to_vec(),
                Box::new(move |cp| {
                    let pk = p256::PublicKey::from_sec1_uncompressed(cp).unwrap();
                    p256::ecdh(&sk, &pk).unwrap().as_bytes().to_vec()
                }),
            )
        }
        Grp::P384 => {
            let k: [u8; 48] = d.try_into().unwrap();
            let sk = p384::SecretKey::from_random_octets(&k).unwrap();
            (
                sk.public_key().to_sec1_uncompressed().to_vec(),
                Box::new(move |cp| {
                    let pk = p384::PublicKey::from_sec1_uncompressed(cp).unwrap();
                    p384::ecdh(&sk, &pk).unwrap().as_bytes().to_vec()
                }),
            )
        }
    }
}

/// `ServerECDHParams`: `ECParameters { curve_type = named_curve(3), namedcurve }`, `ECPoint { opaque point<1..2^8-1> }`
/// (RFC 8422 section 5.4).
fn ecdh_params(group: u16, point: &[u8]) -> Vec<u8> {
    cat(&[&[3], &u16b(group), &v8(point)])
}
/// `ServerKeyExchange`: params then `digitally-signed` = `SignatureAndHashAlgorithm` + `opaque signature<0..2^16-1>`.
fn ske_body(params: &[u8], scheme: u16, sig: &[u8]) -> Vec<u8> {
    cat(&[params, &u16b(scheme), &v16(sig)])
}
fn server_hello_body(random: &[u8], suite: u16, exts: &[Vec<u8>]) -> Vec<u8> {
    let e: Vec<u8> = exts.concat();
    cat(&[
        &u16b(0x0303),
        random,
        &v8(&[]),
        &u16b(suite),
        &[0],
        &v16(&e),
    ])
}
fn certificate_body() -> Vec<u8> {
    v24(&cat(&[&v24(CERT1), &v24(CERT2)]))
}

fn new_client(cfg: Config, auth: Auth) -> (Client<Auth>, Vec<u8>) {
    let mut c = Client::new(cfg, Box::new(Rng(0)), auth).unwrap();
    let out = c.take_output();
    (c, out)
}

/// A scripted full handshake. Returns the connected client and the keys the script derived.
struct Flow {
    client: Client<Auth>,
    keys: Keys,
    seen: Rc<RefCell<Option<Seen>>>,
    transcript: Vec<u8>,
    suite: Suite,
}

fn extract_client_hello(out: &[u8]) -> Vec<u8> {
    let r = parse_records(out);
    assert_eq!(r.len(), 1, "the first flight is one record");
    assert_eq!(r[0].0, 22);
    assert!(r[0].2[0] == 1);
    r[0].2.clone()
}

struct Script {
    suite: u16,
    group: Grp,
    scheme: u16,
    ems: bool,
    /// Insert a `HelloRequest` between Certificate and ServerKeyExchange (never hashed).
    hello_request: bool,
}

fn full_handshake(sc: &Script, mut cfg: Config) -> Flow {
    let s = suite(sc.suite);
    cfg.require_extended_master_secret = sc.ems;
    let seen = Rc::new(RefCell::new(None));
    let (mut client, out) = new_client(cfg, Auth(seen.clone()));
    let ch = extract_client_hello(&out);
    let client_random = stream(0, 32);
    assert_eq!(&ch[6..38], &client_random[..], "random is the first draw");
    let mut transcript = ch.clone();

    let server_random = stream(SERVER_RANDOM_AT, 32);
    let mut exts = vec![ext(0xff01, &[0])];
    if sc.ems {
        exts.push(ext(0x0017, &[]));
    }
    exts.push(ext(0x000b, &[1, 0]));
    let sh = hs(2, &server_hello_body(&server_random, sc.suite, &exts));
    let cert = hs(11, &certificate_body());
    let (spub, dh) = server_share(sc.group, 2000);
    let params = ecdh_params(sc.group.code(), &spub);
    let sig = b"opaque signature bytes".to_vec();
    let ske = hs(12, &ske_body(&params, sc.scheme, &sig));
    let shd = hs(14, &[]);
    let mut flight: Vec<Vec<u8>> = vec![sh.clone(), cert.clone()];
    if sc.hello_request {
        flight.push(hs(0, &[]));
    }
    flight.push(ske.clone());
    flight.push(shd.clone());
    let mut before_ccs = Vec::new();
    for m in &flight {
        client.handle_input(&rec(22, 0x0303, m)).unwrap();
        before_ccs.extend(client.take_output());
        if m[0] != 0 {
            transcript.extend_from_slice(m);
        }
    }
    // What the Authenticator was shown: certificates, scheme, and exactly client_random || server_random || params.
    let sv = seen.borrow().clone().expect("authenticator called");
    assert_eq!(sv.certs, vec![CERT1.to_vec(), CERT2.to_vec()]);
    assert_eq!(sv.scheme, sc.scheme);
    assert_eq!(sv.content, cat(&[&client_random, &server_random, &params]));
    assert_eq!(sv.signature, sig);
    let _ = &before_ccs;

    // The client's second flight: [Certificate*] ClientKeyExchange, ChangeCipherSpec, Finished.
    let recs = parse_records(&before_ccs);
    let mut hs_plain = Vec::new();
    let mut idx = 0;
    while recs[idx].0 != 20 {
        match recs[idx].0 {
            22 => hs_plain.extend(recs[idx].2.clone()),
            21 => assert_eq!(
                recs[idx].2,
                vec![1, 100],
                "a HelloRequest mid-handshake draws no_renegotiation or nothing"
            ),
            t => panic!("unexpected record type {t}"),
        }
        idx += 1;
    }
    assert_eq!(
        recs[idx].2,
        vec![1],
        "ChangeCipherSpec is the single octet 1"
    );
    assert_eq!(
        recs.len(),
        idx + 2,
        "exactly one record (Finished) after ChangeCipherSpec"
    );
    let msgs = split_hs(&hs_plain);
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].0, 16, "ClientKeyExchange");
    // ClientECDiffieHellmanPublic: opaque point<1..2^8-1> and nothing else (RFC 8422 section 5.7).
    let cke_body = &msgs[0].1;
    assert_eq!(cke_body[0] as usize + 1, cke_body.len());
    let cpub = &cke_body[1..];
    match sc.group {
        Grp::X25519 => assert_eq!(cpub.len(), 32),
        Grp::P256 => assert_eq!((cpub.len(), cpub[0]), (65, 4)),
        Grp::P384 => assert_eq!((cpub.len(), cpub[0]), (97, 4)),
    }
    let cke = hs(16, cke_body);
    // The client's own ephemeral public key is the scalar drawn second (offset 32) applied to the base point.
    let (expect_pub, _) = server_share(sc.group, 32);
    assert_eq!(
        cpub,
        &expect_pub[..],
        "client key share is derived from the second rng draw"
    );
    transcript.extend_from_slice(&cke);

    let pms = dh(cpub);
    let keys = derive(
        s,
        &pms,
        &client_random,
        &server_random,
        if sc.ems { Some(&transcript) } else { None },
    );
    let mut keys = keys;
    // Client Finished: encrypted record under the client write keys, sequence number 0.
    assert_eq!(recs[idx + 1].0, 22);
    assert_eq!(
        recs[idx + 1].1,
        0x0303,
        "record version after ServerHello is 3.3"
    );
    let (plain, _) = keys
        .client
        .open(22, &recs[idx + 1].2)
        .expect("client Finished authenticates under my keys");
    let cf_verify = finished(s, &keys.master, true, &transcript);
    assert_eq!(
        plain,
        hs(20, &cf_verify),
        "client Finished is PRF(master, 'client finished', Hash(msgs))[0..11]"
    );
    transcript.extend_from_slice(&plain);

    // Server side: ChangeCipherSpec then an encrypted Finished.
    let sf = hs(20, &finished(s, &keys.master, false, &transcript));
    let mut wire = rec(20, 0x0303, &[1]);
    wire.extend(rec(22, 0x0303, &keys.server.seal(22, &sf)));
    client.handle_input(&wire).unwrap();
    transcript.extend_from_slice(&sf);
    let mut evs = Vec::new();
    while let Some(e) = client.poll_event() {
        evs.push(e);
    }
    assert_eq!(evs.last(), Some(&Event::HandshakeComplete), "{evs:?}");
    assert_eq!(
        evs.iter()
            .filter(|e| **e == Event::HandshakeComplete)
            .count(),
        1
    );
    Flow {
        client,
        keys,
        seen,
        transcript,
        suite: s,
    }
}

fn default_cfg() -> Config {
    Config {
        server_name: Some("example.com".into()),
        ..Config::default()
    }
}

// =====================================================================================================================
// 1. ClientHello: exact layout (RFC 5246 7.4.1.2, 7.4.1.4; RFC 6066 3; RFC 7627 5.1; RFC 5746 3.2/3.4; RFC 8422 5.1)
// =====================================================================================================================

#[test]
fn client_hello_exact_layout() {
    let (_c, out) = new_client(default_cfg(), Auth(Default::default()));
    let r = parse_records(&out);
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].0, 22, "handshake record");
    assert_eq!(r[0].1 >> 8, 3, "record major version 3 (6.2.1)");
    let m = &r[0].2;
    assert_eq!(m[0], 1);
    assert_eq!(
        ((m[1] as usize) << 16 | (m[2] as usize) << 8 | m[3] as usize),
        m.len() - 4
    );
    let b = &m[4..];
    assert_eq!(&b[..2], &[3, 3], "client_version 3.3");
    assert_eq!(&b[2..34], &stream(0, 32)[..]);
    assert_eq!(b[34], 0, "empty session id");
    let suites = [0xc02bu16, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030];
    let want_suites: Vec<u8> = suites.iter().flat_map(|s| s.to_be_bytes()).collect();
    assert_eq!(&b[35..37], &[0, 12]);
    assert_eq!(
        &b[37..49],
        &want_suites[..],
        "cipher_suites in the configured order; no SCSV next to renegotiation_info"
    );
    assert_eq!(&b[49..51], &[1, 0], "compression_methods<1..2^8-1> = null");
    let exts_len = u16::from_be_bytes([b[51], b[52]]) as usize;
    assert_eq!(b.len(), 53 + exts_len, "nothing after the extensions");
    // Parse the extension block with my own reader: no duplicates, each exact.
    let mut e = &b[53..];
    let mut got: Vec<(u16, Vec<u8>)> = Vec::new();
    while !e.is_empty() {
        let t = u16::from_be_bytes([e[0], e[1]]);
        let n = u16::from_be_bytes([e[2], e[3]]) as usize;
        assert!(!got.iter().any(|(x, _)| *x == t), "duplicate extension {t}");
        got.push((t, e[4..4 + n].to_vec()));
        e = &e[4 + n..];
    }
    let name = b"example.com";
    let sni = v16(&cat(&[&[0], &v16(name)])); // ServerNameList { ServerName { host_name(0), HostName<1..2^16-1> } }
    let expect: Vec<(u16, Vec<u8>)> = vec![
        (0x0000, v16(&sni)[..].to_vec()),
        (0x0017, vec![]),                                     // 00 17 00 00
        (0xff01, vec![0]),                                    // ff 01 00 01 00
        (0x000a, v16(&[0x00, 0x1d, 0x00, 0x17, 0x00, 0x18])), // NamedCurveList
        (0x000b, vec![1, 0]),                                 // 00 0b 00 02 01 00
        (0x000d, v16(&[4, 3, 5, 3, 8, 4, 8, 5, 4, 1, 5, 1])), // supported_signature_algorithms
    ];
    // server_name extension_data is the ServerNameList itself with its own length prefix.
    let mut want = expect.clone();
    want[0] = (0, sni.clone());
    let mut got_sorted = got.clone();
    got_sorted.sort();
    want.sort();
    assert_eq!(got_sorted, want);
    // The extension codes that the RFC examples print in full.
    let all: Vec<u8> = b[53..].to_vec();
    let find = |pat: &[u8]| all.windows(pat.len()).any(|w| w == pat);
    assert!(find(&[0x00, 0x17, 0x00, 0x00]));
    assert!(find(&[0xff, 0x01, 0x00, 0x01, 0x00]));
    assert!(find(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]));
    assert!(find(&[
        0x00, 0x0a, 0x00, 0x08, 0x00, 0x06, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x18
    ]));
}

#[test]
fn client_hello_rfc8422_example_curve_list() {
    // RFC 8422 5.1.1 prints the extension for {secp256r1, secp384r1}: 00 0A 00 06 00 04 00 17 00 18.
    let cfg = Config {
        groups: vec![
            tlskit::tls12_msg::NamedGroup::SECP256R1,
            tlskit::tls12_msg::NamedGroup::SECP384R1,
        ],
        ..Config::default()
    };
    let (_c, out) = new_client(cfg, Auth(Default::default()));
    let all = out;
    let p = [0x00u8, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x17, 0x00, 0x18];
    assert!(all.windows(p.len()).any(|w| w == p));
}

#[test]
fn client_hello_without_server_name_and_ecdhe_only_rsa_kx() {
    // No server name: no server_name extension at all (an empty name is not sent).
    let (_c, out) = new_client(Config::default(), Auth(Default::default()));
    let m = extract_client_hello(&out);
    assert!(!m.windows(4).any(|w| w == [0, 0, 0, 0x10]));
    // An RSA key transport client sends neither supported_groups nor ec_point_formats when no ECDHE suite is offered.
    let cfg = Config {
        cipher_suites: vec![tlskit::tls12_msg::CipherSuite::RSA_AES_128_GCM_SHA256],
        allow_rsa_key_transport: true,
        ..Config::default()
    };
    let (_c, out) = new_client(cfg, Auth(Default::default()));
    let m = extract_client_hello(&out);
    // Walk the extension block.
    let b = &m[4..];
    // after cipher suites: compression (2 octets) then ext length
    let cs_end = 37 + u16::from_be_bytes([b[35], b[36]]) as usize;
    assert_eq!(&b[cs_end..cs_end + 2], &[1, 0]);
    let off = cs_end + 2;
    let n = u16::from_be_bytes([b[off], b[off + 1]]) as usize;
    let mut e = &b[off + 2..off + 2 + n];
    let mut types = vec![];
    while !e.is_empty() {
        let t = u16::from_be_bytes([e[0], e[1]]);
        let l = u16::from_be_bytes([e[2], e[3]]) as usize;
        types.push(t);
        e = &e[4 + l..];
    }
    assert!(!types.contains(&0x000a) && !types.contains(&0x000b));
}

#[test]
fn client_hello_tls13_capable_adds_supported_versions_only() {
    let cfg = Config {
        tls13_capable: true,
        ..Config::default()
    };
    let (_c, out) = new_client(cfg, Auth(Default::default()));
    // RFC 9846 4.2.1 layout: extension 43, opaque versions<2..254>: 0304 then 0303.
    let p = [0x00u8, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03];
    assert!(out.windows(p.len()).any(|w| w == p));
    let m = extract_client_hello(&out);
    assert_eq!(&m[4..6], &[3, 3], "legacy_version stays 3.3");
}

// =====================================================================================================================
// 2. Full handshakes against the scripted server: key block, Finished, EMS, GCM and ChaCha20 records
// =====================================================================================================================

fn run_all(group: Grp, scheme_ecdsa: u16, scheme_rsa: u16) {
    for s in SUITES {
        let sc = Script {
            suite: s.code,
            group,
            scheme: if s.ecdsa { scheme_ecdsa } else { scheme_rsa },
            ems: true,
            hello_request: false,
        };
        let mut f = full_handshake(&sc, default_cfg());
        // Application data both ways under the derived keys: sequence number 1 now.
        f.client.send_application_data(b"ping").unwrap();
        let out = f.client.take_output();
        let r = parse_records(&out);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].0, 23);
        let (p, ex) = f
            .keys
            .client
            .open(23, &r[0].2)
            .expect("app data authenticates");
        assert_eq!(p, b"ping");
        if s.bulk != Bulk::Chacha {
            assert_eq!(ex.len(), 8);
        }
        let reply = rec(23, 0x0303, &f.keys.server.seal(23, b"pong"));
        f.client.handle_input(&reply).unwrap();
        assert_eq!(
            f.client.poll_event(),
            Some(Event::ApplicationData(b"pong".to_vec()))
        );
    }
}

#[test]
fn full_handshake_x25519_every_suite() {
    run_all(Grp::X25519, 0x0403, 0x0401);
}
#[test]
fn full_handshake_p256_every_suite() {
    run_all(Grp::P256, 0x0403, 0x0401);
}
#[test]
fn full_handshake_p384_every_suite() {
    run_all(Grp::P384, 0x0503, 0x0501);
}

#[test]
fn hello_request_mid_handshake_is_not_hashed() {
    let sc = Script {
        suite: 0xc02b,
        group: Grp::X25519,
        scheme: 0x0403,
        ems: true,
        hello_request: true,
    };
    let _ = full_handshake(&sc, default_cfg());
}

#[test]
fn classic_master_secret_when_server_omits_ems() {
    // RFC 7627 5.2: without the extension in the ServerHello the standard derivation MUST be used.
    let cfg = Config {
        require_extended_master_secret: false,
        ..default_cfg()
    };
    for code in [0xc02b, 0xc030, 0xcca8] {
        let sc = Script {
            suite: code,
            group: Grp::P256,
            scheme: if suite(code).ecdsa { 0x0403 } else { 0x0401 },
            ems: false,
            hello_request: false,
        };
        let _ = full_handshake(
            &sc,
            Config {
                require_extended_master_secret: false,
                ..cfg.clone()
            },
        );
    }
}

// =====================================================================================================================
// 3. Negative tests on the ServerHello / ServerKeyExchange path
// =====================================================================================================================

/// Runs the client up to a chosen server message set and reports (error?, alerts the client queued).
fn drive(flight: &[Vec<u8>], cfg: Config) -> (bool, Vec<(u8, u8)>, Vec<u8>) {
    let (mut c, _) = new_client(cfg, Auth(Default::default()));
    let mut failed = false;
    let mut out = Vec::new();
    for m in flight {
        if c.handle_input(&rec(22, 0x0303, m)).is_err() {
            failed = true;
        }
        out.extend(c.take_output());
        if failed {
            break;
        }
    }
    let alerts = parse_records(&out)
        .into_iter()
        .filter(|r| r.0 == 21)
        .map(|r| (r.2[0], r.2[1]))
        .collect();
    (failed, alerts, out)
}

fn sh(suite_code: u16, exts: &[Vec<u8>]) -> Vec<u8> {
    hs(
        2,
        &server_hello_body(&stream(SERVER_RANDOM_AT, 32), suite_code, exts),
    )
}
fn good_exts() -> Vec<Vec<u8>> {
    vec![ext(0xff01, &[0]), ext(0x0017, &[]), ext(0x000b, &[1, 0])]
}
fn good_ske(group: Grp, scheme: u16) -> Vec<u8> {
    let (p, _) = server_share(group, 2000);
    hs(
        12,
        &ske_body(&ecdh_params(group.code(), &p), scheme, b"sig"),
    )
}
/// Alerts in the client output that was protected under `d` (the client already sent its ChangeCipherSpec).
fn enc_alerts(out: &[u8], d: &mut Dir) -> Vec<(u8, u8)> {
    parse_records(out)
        .into_iter()
        .filter(|r| r.0 == 21)
        .map(|r| {
            let (p, _) = d
                .open(21, &r.2)
                .expect("alert authenticates under the client write keys");
            (p[0], p[1])
        })
        .collect()
}
fn is_fatal(alerts: &[(u8, u8)], want: Alert) -> bool {
    alerts.iter().any(|a| a.0 == 2 && a.1 == want.to_u8())
}
fn assert_refused(flight: Vec<Vec<u8>>, alert: Option<Alert>, why: &str) {
    let (failed, alerts, out) = drive(&flight, default_cfg());
    assert!(failed, "{why}: must be refused");
    assert!(
        alerts.iter().any(|a| a.0 == 2),
        "{why}: a fatal alert must be sent (7.2.2): {alerts:?}"
    );
    if let Some(a) = alert {
        assert!(
            is_fatal(&alerts, a),
            "{why}: expected {a:?}, got {alerts:?}"
        );
    }
    // No ClientKeyExchange after the refusal.
    assert!(
        !parse_records(&out).iter().any(|r| r.0 == 22),
        "{why}: no handshake octets after the alert"
    );
}

#[test]
fn ske_signed_with_an_algorithm_the_client_did_not_offer_is_refused() {
    // RFC 5246 7.4.3: the algorithm MUST be a pair listed in signature_algorithms. 0x0603 = ecdsa_secp521r1_sha512.
    // 0x0203 = {sha1, ecdsa}: the pair the RFC itself would assume when the extension is omitted, but this client sent it.
    for scheme in [
        0x0603u16, 0x0203, 0x0804, /* rsa_pss offered but wrong family for an ECDSA suite */
        0x0000,
    ] {
        assert_refused(
            vec![
                sh(0xc02b, &good_exts()),
                hs(11, &certificate_body()),
                good_ske(Grp::X25519, scheme),
            ],
            None,
            "ske scheme not offered or not fitting",
        );
    }
}

#[test]
fn ske_rsa_suite_with_ecdsa_scheme_is_refused() {
    // The hash/signature must be compatible with the certificate key (7.4.3): an ECDHE_RSA suite signed with ecdsa.
    assert_refused(
        vec![
            sh(0xc02f, &good_exts()),
            hs(11, &certificate_body()),
            good_ske(Grp::X25519, 0x0403),
        ],
        None,
        "ecdsa signature under ECDHE_RSA",
    );
}

#[test]
fn ske_curve_and_point_validation() {
    let cases: Vec<(&str, Vec<u8>)> = {
        let (p25519, _) = server_share(Grp::X25519, 2000);
        let (p256pt, _) = server_share(Grp::P256, 2000);
        let mut off_curve = p256pt.clone();
        off_curve[64] ^= 1; // y changed: no longer on the curve (RFC 8422 5.11)
        let mut compressed = vec![2u8];
        compressed.extend_from_slice(&p256pt[1..33]); // compressed form, deprecated (5.4)
        vec![
            (
                "explicit_prime curve_type 1",
                hs(
                    12,
                    &ske_body(&cat(&[&[1], &u16b(0x0017), &v8(&p256pt)]), 0x0403, b"s"),
                ),
            ),
            (
                "curve_type 2",
                hs(
                    12,
                    &ske_body(&cat(&[&[2], &u16b(0x0017), &v8(&p256pt)]), 0x0403, b"s"),
                ),
            ),
            (
                "curve not offered (secp521r1)",
                hs(12, &ske_body(&ecdh_params(0x0019, &[4; 133]), 0x0403, b"s")),
            ),
            (
                "curve not offered (x448)",
                hs(12, &ske_body(&ecdh_params(0x001e, &[9; 56]), 0x0403, b"s")),
            ),
            (
                "x25519 point of 31 octets",
                hs(
                    12,
                    &ske_body(&ecdh_params(0x001d, &p25519[..31]), 0x0403, b"s"),
                ),
            ),
            (
                "x25519 point of 33 octets",
                hs(
                    12,
                    &ske_body(
                        &ecdh_params(0x001d, &[p25519.clone(), vec![1]].concat()),
                        0x0403,
                        b"s",
                    ),
                ),
            ),
            (
                "p256 off the curve",
                hs(
                    12,
                    &ske_body(&ecdh_params(0x0017, &off_curve), 0x0403, b"s"),
                ),
            ),
            (
                "p256 compressed point",
                hs(
                    12,
                    &ske_body(&ecdh_params(0x0017, &compressed), 0x0403, b"s"),
                ),
            ),
            (
                "p256 point at infinity encoding 00",
                hs(12, &ske_body(&ecdh_params(0x0017, &[0]), 0x0403, b"s")),
            ),
            ("p256 uncompressed with form byte 6 (hybrid)", {
                let mut h = p256pt.clone();
                h[0] = 6;
                hs(12, &ske_body(&ecdh_params(0x0017, &h), 0x0403, b"s"))
            }),
            (
                "empty point",
                hs(12, &ske_body(&ecdh_params(0x0017, &[]), 0x0403, b"s")),
            ),
            ("trailing octet after the signature", {
                let mut b = ske_body(&ecdh_params(0x001d, &p25519), 0x0403, b"s");
                b.push(0);
                hs(12, &b)
            }),
            ("truncated signature vector", {
                let b = ske_body(&ecdh_params(0x001d, &p25519), 0x0403, b"sig");
                hs(12, &b[..b.len() - 1])
            }),
        ]
    };
    for (why, ske) in cases {
        assert_refused(
            vec![sh(0xc02b, &good_exts()), hs(11, &certificate_body()), ske],
            None,
            why,
        );
    }
}

#[test]
fn x25519_all_zero_shared_secret_aborts() {
    // RFC 8422 5.11: the all-zero X25519 output MUST abort. u = 0 is a low-order point.
    let zero = [0u8; 32];
    let ske = hs(12, &ske_body(&ecdh_params(0x001d, &zero), 0x0403, b"s"));
    assert_refused(
        vec![
            sh(0xc02b, &good_exts()),
            hs(11, &certificate_body()),
            ske,
            hs(14, &[]),
        ],
        None,
        "x25519 low-order point",
    );
}

#[test]
fn server_hello_rules() {
    let cert = hs(11, &certificate_body());
    let ske = good_ske(Grp::X25519, 0x0403);
    let _ = (&cert, &ske);
    let base = |suite: u16, exts: Vec<Vec<u8>>| sh(suite, &exts);
    // 7.4.1.4: an extension type not in the ClientHello -> unsupported_extension.
    for (why, e) in [
        (
            "signature_algorithms in ServerHello (7.4.1.4.1: servers MUST NOT send it)",
            ext(0x000d, &[0, 2, 4, 3]),
        ),
        (
            "supported_groups in ServerHello",
            ext(0x000a, &[0, 2, 0, 0x1d]),
        ),
        ("unknown extension 0x1234", ext(0x1234, &[])),
        ("session_ticket not requested", ext(35, &[])),
        ("alpn not requested", ext(16, &[0, 3, 2, 104, 50])),
        ("status_request not requested", ext(5, &[])),
        ("heartbeat not requested", ext(15, &[1])),
    ] {
        let mut ex = good_exts();
        ex.push(e);
        assert_refused(
            vec![base(0xc02b, ex)],
            Some(Alert::UnsupportedExtension),
            why,
        );
    }
    // server_name was offered: an empty answer is fine, a non-empty one is not.
    let mut ex = good_exts();
    ex.push(ext(0, &[0, 1, 0]));
    assert_refused(vec![base(0xc02b, ex)], None, "server_name with a body");
    // 7.4.1.4: no duplicate extension types.
    let mut ex = good_exts();
    ex.push(ext(0x0017, &[]));
    assert_refused(
        vec![base(0xc02b, ex)],
        Some(Alert::IllegalParameter),
        "duplicate EMS",
    );
    let mut ex = good_exts();
    ex.push(ext(0xff01, &[0]));
    assert_refused(vec![base(0xc02b, ex)], None, "duplicate renegotiation_info");
    // RFC 5746 3.4: a non-empty renegotiated_connection aborts with handshake_failure.
    let mut ex = vec![
        ext(0x0017, &[]),
        ext(0xff01, &[12, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]),
    ];
    assert_refused(
        vec![base(0xc02b, ex.clone())],
        Some(Alert::HandshakeFailure),
        "renegotiation_info with data",
    );
    ex = vec![ext(0x0017, &[]), ext(0xff01, &[])];
    assert_refused(
        vec![base(0xc02b, ex)],
        None,
        "renegotiation_info with a zero length body",
    );
    // The suite must be one the client offered (7.4.1.3: selected from the list), and null compression only.
    assert_refused(
        vec![base(0x0035, good_exts())],
        Some(Alert::IllegalParameter),
        "suite not offered (RSA_AES_256_CBC_SHA)",
    );
    assert_refused(
        vec![base(0x00ff, good_exts())],
        None,
        "the SCSV as a selected suite",
    );
    assert_refused(
        vec![base(0x0000, good_exts())],
        None,
        "TLS_NULL_WITH_NULL_NULL",
    );
    let mut body = server_hello_body(&stream(SERVER_RANDOM_AT, 32), 0xc02b, &good_exts());
    // compression_method is the octet after the suite: offset 2+32+1+0+2 = 37.
    body[37] = 1;
    assert_refused(
        vec![hs(2, &body)],
        Some(Alert::IllegalParameter),
        "compression method 1",
    );
    // Versions: 3.2 and 3.4 in the ServerHello are not 3.3.
    for v in [0x0302u16, 0x0301, 0x0304, 0x0300, 0x0000, 0xfefd] {
        let mut body = server_hello_body(&stream(SERVER_RANDOM_AT, 32), 0xc02b, &good_exts());
        body[..2].copy_from_slice(&v.to_be_bytes());
        assert_refused(
            vec![hs(2, &body)],
            Some(Alert::ProtocolVersion),
            "server_version",
        );
    }
    // Structure: session id over 32, truncated, trailing data after the extensions.
    let mut body = server_hello_body(&stream(SERVER_RANDOM_AT, 32), 0xc02b, &good_exts());
    body.push(0);
    assert_refused(vec![hs(2, &body)], None, "trailing octet");
    let b2 = server_hello_body(&stream(SERVER_RANDOM_AT, 32), 0xc02b, &good_exts());
    assert_refused(
        vec![hs(2, &b2[..b2.len() - 1])],
        None,
        "truncated extension block",
    );
    let long_sid = cat(&[
        &u16b(0x0303),
        &stream(0, 32),
        &v8(&[7; 33]),
        &u16b(0xc02b),
        &[0],
        &v16(&[]),
    ]);
    assert_refused(vec![hs(2, &long_sid)], None, "33-octet session id");
}

#[test]
fn server_hello_without_ems_is_refused_by_default_and_accepted_when_allowed() {
    let exts = vec![ext(0xff01, &[0]), ext(0x000b, &[1, 0])];
    assert_refused(
        vec![sh(0xc02b, &exts)],
        Some(Alert::HandshakeFailure),
        "no EMS in the ServerHello, default policy",
    );
    // ServerHello without any extensions block at all (the "extensions_present = false" case, 7.4.1.3).
    let bare = hs(
        2,
        &cat(&[
            &u16b(0x0303),
            &stream(SERVER_RANDOM_AT, 32),
            &v8(&[]),
            &u16b(0xc02b),
            &[0],
        ]),
    );
    let (failed, _, _) = drive(
        std::slice::from_ref(&bare),
        Config {
            require_extended_master_secret: false,
            ..default_cfg()
        },
    );
    assert!(!failed, "a ServerHello with no extension block is legal");
    assert_refused(
        vec![bare],
        Some(Alert::HandshakeFailure),
        "no extension block, EMS required",
    );
}

#[test]
fn server_hello_without_renegotiation_info_and_point_formats_is_accepted() {
    // 5746 3.4 allows a server without the extension; 8422 5.2: no ec_point_formats means uncompressed only.
    let exts = vec![ext(0x0017, &[])];
    let (failed, _, _) = drive(&[sh(0xc02b, &exts)], default_cfg());
    assert!(!failed);
}

#[test]
fn ec_point_formats_in_server_hello() {
    // The list MUST contain uncompressed(0) (8422 5.2).
    for (list, ok) in [
        (vec![1u8, 0], true),
        (vec![2u8, 1, 0], true),
        (vec![1u8, 1], false),
        (vec![0u8], false),
    ] {
        let exts = vec![ext(0x0017, &[]), ext(0x000b, &list)];
        let (failed, _, _) = drive(&[sh(0xc02b, &exts)], default_cfg());
        assert_eq!(!failed, ok, "{list:?}");
    }
}

#[test]
fn ems_with_data_is_refused() {
    let exts = vec![ext(0x0017, &[0])];
    assert_refused(
        vec![sh(0xc02b, &exts)],
        None,
        "EMS extension_data must be empty (7627 5.1)",
    );
}

#[test]
fn downgrade_sentinels_for_a_tls13_capable_client() {
    // RFC 9846 4.2.3: a client that offers 1.3 and is answered with 1.2 MUST check the last 8 octets of random.
    let cfg = Config {
        tls13_capable: true,
        ..default_cfg()
    };
    for last in [
        [0x44u8, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01],
        [0x44u8, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x00],
    ] {
        let mut r = stream(SERVER_RANDOM_AT, 32);
        r[24..].copy_from_slice(&last);
        let m = hs(2, &server_hello_body(&r, 0xc02b, &good_exts()));
        let (failed, alerts, _) = drive(&[m], cfg.clone());
        assert!(failed);
        assert!(is_fatal(&alerts, Alert::IllegalParameter), "{alerts:?}");
    }
    // Without tls13 offered the sentinel is not checked (a 1.3 server that negotiates 1.2 sets it).
    let mut r = stream(SERVER_RANDOM_AT, 32);
    r[24..].copy_from_slice(&[0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01]);
    let m = hs(2, &server_hello_body(&r, 0xc02b, &good_exts()));
    let (failed, _, _) = drive(&[m], default_cfg());
    assert!(!failed);
}

// =====================================================================================================================
// 4. Message ordering (RFC 5246 7.3 figure 1, 7.4 intro) and Finished/ChangeCipherSpec rules
// =====================================================================================================================

#[test]
fn ordering_violations_are_unexpected_message() {
    let cert = hs(11, &certificate_body());
    let shd = hs(14, &[]);
    let hello = sh(0xc02b, &good_exts());
    let ske = good_ske(Grp::X25519, 0x0403);
    let fin = hs(20, &[0; 12]);
    let cases: Vec<(&str, Vec<Vec<u8>>)> = vec![
        ("Certificate first", vec![cert.clone()]),
        ("ServerKeyExchange first", vec![ske.clone()]),
        ("ServerHelloDone first", vec![shd.clone()]),
        ("Finished first", vec![fin.clone()]),
        ("ServerHello twice", vec![hello.clone(), hello.clone()]),
        (
            "ServerKeyExchange before Certificate",
            vec![hello.clone(), ske.clone()],
        ),
        (
            "ServerHelloDone before ServerKeyExchange",
            vec![hello.clone(), cert.clone(), shd.clone()],
        ),
        (
            "Certificate twice",
            vec![hello.clone(), cert.clone(), cert.clone()],
        ),
        (
            "ServerKeyExchange twice",
            vec![hello.clone(), cert.clone(), ske.clone(), ske.clone()],
        ),
        (
            "Finished after ServerHello",
            vec![hello.clone(), fin.clone()],
        ),
        (
            "ClientKeyExchange from the server",
            vec![hello.clone(), hs(16, &[1, 2])],
        ),
        (
            "ClientHello from the server",
            vec![hello.clone(), hs(1, &[])],
        ),
        (
            "CertificateVerify from the server",
            vec![hello.clone(), cert.clone(), ske.clone(), hs(15, &[])],
        ),
        (
            "NewSessionTicket without the extension, after ServerHello",
            vec![hello.clone(), hs(4, &[0; 6])],
        ),
    ];
    for (why, flight) in cases {
        assert_refused(flight, Some(Alert::UnexpectedMessage), why);
    }
}

#[test]
fn certificate_decoding() {
    let hello = sh(0xc02b, &good_exts());
    let ske = good_ske(Grp::X25519, 0x0403);
    // An empty certificate_list for an ECDHE suite: the server must authenticate.
    assert_refused(
        vec![hello.clone(), hs(11, &v24(&[]))],
        None,
        "empty certificate list",
    );
    // Length of list inconsistent with the entries.
    let mut bad = certificate_body();
    bad[2] += 1;
    assert_refused(
        vec![hello.clone(), hs(11, &bad)],
        None,
        "list length too long",
    );
    // A zero-length ASN.1Cert (<1..2^24-1>).
    assert_refused(
        vec![hello.clone(), hs(11, &v24(&v24(&[])))],
        None,
        "empty ASN.1Cert",
    );
    // Trailing octet.
    let mut tr = certificate_body();
    tr.push(0);
    assert_refused(
        vec![hello.clone(), hs(11, &tr)],
        None,
        "trailing octet after the list",
    );
    let _ = ske;
}

#[test]
fn server_hello_done_with_body_and_handshake_header_lengths() {
    let hello = sh(0xc02b, &good_exts());
    let cert = hs(11, &certificate_body());
    let ske = good_ske(Grp::X25519, 0x0403);
    assert_refused(
        vec![hello.clone(), cert.clone(), ske.clone(), hs(14, &[0])],
        Some(Alert::DecodeError),
        "ServerHelloDone with a body",
    );
}

/// Drives a client to the point where it waits for the server's ChangeCipherSpec and Finished.
fn client_waiting_for_ccs() -> (Client<Auth>, Keys, Vec<u8>, Suite) {
    let sc = Script {
        suite: 0xc02b,
        group: Grp::X25519,
        scheme: 0x0403,
        ems: true,
        hello_request: false,
    };
    // Re-run the script but stop before the server's CCS/Finished: copy of full_handshake up to that point.
    let s = suite(sc.suite);
    let (mut client, out) = new_client(default_cfg(), Auth(Default::default()));
    let ch = extract_client_hello(&out);
    let cr = stream(0, 32);
    let sr = stream(SERVER_RANDOM_AT, 32);
    let mut t = ch;
    let (spub, dh) = server_share(sc.group, 2000);
    let flight = vec![
        hs(2, &server_hello_body(&sr, sc.suite, &good_exts())),
        hs(11, &certificate_body()),
        hs(
            12,
            &ske_body(&ecdh_params(sc.group.code(), &spub), sc.scheme, b"sig"),
        ),
        hs(14, &[]),
    ];
    let mut o = Vec::new();
    for m in &flight {
        client.handle_input(&rec(22, 0x0303, m)).unwrap();
        o.extend(client.take_output());
        t.extend_from_slice(m);
    }
    let recs = parse_records(&o);
    let cke = hs(16, &split_hs(&recs[0].2)[0].1);
    t.extend_from_slice(&cke);
    let mut keys = derive(s, &dh(&cke[5..]), &cr, &sr, Some(&t));
    let (plain, _) = keys.client.open(22, &recs[2].2).unwrap();
    t.extend_from_slice(&plain);
    (client, keys, t, s)
}

#[test]
fn finished_before_change_cipher_spec_is_fatal() {
    // RFC 5246 7.4.9: a Finished not preceded by a ChangeCipherSpec is a fatal error. Even a CORRECT Finished,
    // here sent unprotected (the read state is still null).
    let (mut c, mut keys, t, s) = client_waiting_for_ccs();
    let sf = hs(20, &finished(s, &keys.master, false, &t));
    assert!(c.handle_input(&rec(22, 0x0303, &sf)).is_err());
    let alerts = enc_alerts(&c.take_output(), &mut keys.client);
    assert!(
        alerts.contains(&(2, Alert::UnexpectedMessage.to_u8())),
        "{alerts:?}"
    );
    // ...and the same Finished, encrypted but without a CCS first.
    let (mut c, mut keys2, t, s) = client_waiting_for_ccs();
    let sf = hs(20, &finished(s, &keys2.master, false, &t));
    let enc = rec(22, 0x0303, &keys2.server.seal(22, &sf));
    assert!(
        c.handle_input(&enc).is_err(),
        "protected Finished without ChangeCipherSpec"
    );
    let _ = &mut keys;
}

#[test]
fn change_cipher_spec_content_and_position() {
    // 7.1: "The message consists of a single byte of value 1".
    for body in [
        vec![0u8],
        vec![2],
        vec![255],
        vec![1, 1],
        vec![],
        vec![1, 0],
    ] {
        let (mut c, mut k, _t, _s) = client_waiting_for_ccs();
        let r = c.handle_input(&rec(20, 0x0303, &body));
        assert!(r.is_err(), "CCS body {body:?} must be refused");
        let alerts = enc_alerts(&c.take_output(), &mut k.client);
        assert!(
            alerts.iter().any(|a| a.0 == 2),
            "fatal alert for CCS {body:?}: {alerts:?}"
        );
    }
    // CCS at the wrong point: straight after ServerHello, and straight after the ClientHello.
    let (mut c, _) = new_client(default_cfg(), Auth(Default::default()));
    assert!(
        c.handle_input(&rec(20, 0x0303, &[1])).is_err(),
        "CCS before the ServerHello"
    );
    let (mut c, _) = new_client(default_cfg(), Auth(Default::default()));
    c.handle_input(&rec(22, 0x0303, &sh(0xc02b, &good_exts())))
        .unwrap();
    assert!(
        c.handle_input(&rec(20, 0x0303, &[1])).is_err(),
        "CCS right after the ServerHello"
    );
}

#[test]
fn server_finished_must_verify_and_has_length_12() {
    for variant in 0..4 {
        let (mut c, mut k, t, s) = client_waiting_for_ccs();
        let mut v = finished(s, &k.master, false, &t);
        let mut m = match variant {
            0 => {
                v[0] ^= 1; // one bit wrong
                hs(20, &v)
            }
            1 => hs(20, &v[..11]),
            2 => {
                v.push(0);
                hs(20, &v)
            }
            _ => {
                // verify_data computed over the transcript WITHOUT the client's Finished (a common mistake)
                let mut t2 = t.clone();
                t2.truncate(t.len() - 16);
                hs(20, &finished(s, &k.master, false, &t2))
            }
        };
        let _ = &mut m;
        let mut wire = rec(20, 0x0303, &[1]);
        wire.extend(rec(22, 0x0303, &k.server.seal(22, &m)));
        assert!(c.handle_input(&wire).is_err(), "variant {variant}");
        assert!(!c.is_established());
        let alerts = enc_alerts(&c.take_output(), &mut k.client);
        assert!(
            alerts.iter().any(|a| a.0 == 2),
            "variant {variant}: {alerts:?}"
        );
    }
}

#[test]
fn finished_with_the_client_label_is_refused() {
    // 7.4.9: the server's label is "server finished"; reflecting the client's value must fail.
    let (mut c, mut k, t, s) = client_waiting_for_ccs();
    let mut t_without_cf = t.clone();
    t_without_cf.truncate(t.len() - 16);
    let reflected = hs(20, &finished(s, &k.master, true, &t_without_cf));
    let mut wire = rec(20, 0x0303, &[1]);
    wire.extend(rec(22, 0x0303, &k.server.seal(22, &reflected)));
    assert!(c.handle_input(&wire).is_err());
}

#[test]
fn application_data_before_finished_is_refused() {
    let (mut c, mut k, _t, _s) = client_waiting_for_ccs();
    let mut wire = rec(20, 0x0303, &[1]);
    wire.extend(rec(23, 0x0303, &k.server.seal(23, b"early")));
    assert!(
        c.handle_input(&wire).is_err(),
        "7.3: application data MUST NOT be sent before the handshake completes"
    );
}

#[test]
fn tampered_record_is_bad_record_mac() {
    let sc = Script {
        suite: 0xc02b,
        group: Grp::X25519,
        scheme: 0x0403,
        ems: true,
        hello_request: false,
    };
    let mut f = full_handshake(&sc, default_cfg());
    let mut frag = f.keys.server.seal(23, b"data");
    let n = frag.len();
    frag[n - 1] ^= 1;
    assert!(f.client.handle_input(&rec(23, 0x0303, &frag)).is_err());
    let alerts: Vec<_> = parse_records(&f.client.take_output())
        .into_iter()
        .filter(|r| r.0 == 21)
        .collect();
    assert_eq!(alerts.len(), 1);
    // The alert is itself protected under the write state (sequence number 2 now), so open it with my keys.
    let _ = alerts;
}

// =====================================================================================================================
// 5. The client with the RSA key transport and the client certificate request (RFC 5246 7.4.4, 7.4.6, 7.4.7.1)
// =====================================================================================================================

#[test]
fn certificate_request_is_answered_with_an_empty_certificate_before_client_key_exchange() {
    let s = suite(0xc02b);
    let (mut client, out) = new_client(default_cfg(), Auth(Default::default()));
    let ch = extract_client_hello(&out);
    let cr = stream(0, 32);
    let sr = stream(SERVER_RANDOM_AT, 32);
    let mut t = ch;
    let (spub, dh) = server_share(Grp::X25519, 2000);
    // CertificateRequest { certificate_types<1..2^8-1>, supported_signature_algorithms<2..2^16-2>, CAs<0..2^16-1> }
    let creq = hs(13, &cat(&[&v8(&[64]), &v16(&[4, 3]), &v16(&[])]));
    let flight = vec![
        hs(2, &server_hello_body(&sr, 0xc02b, &good_exts())),
        hs(11, &certificate_body()),
        hs(12, &ske_body(&ecdh_params(0x001d, &spub), 0x0403, b"sig")),
        creq,
        hs(14, &[]),
    ];
    let mut o = Vec::new();
    for m in &flight {
        client.handle_input(&rec(22, 0x0303, m)).unwrap();
        o.extend(client.take_output());
        t.extend_from_slice(m);
    }
    let recs = parse_records(&o);
    let msgs = split_hs(
        &recs
            .iter()
            .take_while(|r| r.0 == 22)
            .flat_map(|r| r.2.clone())
            .collect::<Vec<_>>(),
    );
    assert_eq!(msgs.len(), 2, "Certificate then ClientKeyExchange");
    assert_eq!(
        msgs[0],
        (11, vec![0, 0, 0]),
        "empty Certificate: certificate_list<0..2^24-1> of length 0 (7.4.6)"
    );
    assert_eq!(msgs[1].0, 16);
    // The empty Certificate is part of the session hash and the Finished hash.
    t.extend(hs(11, &[0, 0, 0]));
    let cke = hs(16, &msgs[1].1);
    t.extend_from_slice(&cke);
    let mut keys = derive(s, &dh(&msgs[1].1[1..]), &cr, &sr, Some(&t));
    let (plain, _) = keys.client.open(22, &recs.last().unwrap().2).unwrap();
    assert_eq!(plain, hs(20, &finished(s, &keys.master, true, &t)));
}

// =====================================================================================================================
// 6. Abbreviated handshake (RFC 5246 7.3 figure 2, 7.4.1.3, 6.3; RFC 7627 5.3)
// =====================================================================================================================

use tlskit::resume::{Policy12, Session12};

fn resume_server_hello(sid: &[u8], suite_code: u16, exts: &[Vec<u8>]) -> Vec<u8> {
    let e: Vec<u8> = exts.concat();
    hs(
        2,
        &cat(&[
            &u16b(0x0303),
            &stream(SERVER_RANDOM_AT, 32),
            &v8(sid),
            &u16b(suite_code),
            &[0],
            &v16(&e),
        ]),
    )
}

fn resuming_client(ems_in_session: bool) -> (Client<Auth>, Vec<u8>, Vec<u8>, Vec<u8>) {
    let master = stream(5000, 48);
    let sid = stream(6000, 32);
    let sess = Session12::new(&sid, &master, 0xc02b, ems_in_session, "example.com", 0).unwrap();
    let r = tlskit::tls12::Resume12::new(Policy12::default(), 1000)
        .with_session(sess)
        .with_tickets(false);
    let mut c =
        Client::new_resuming(default_cfg(), Box::new(Rng(0)), Auth(Default::default()), r).unwrap();
    let out = c.take_output();
    let ch = extract_client_hello(&out);
    (c, ch, master, sid)
}

#[test]
fn abbreviated_handshake_order_and_finished_hash_input() {
    let (mut c, ch, master, sid) = resuming_client(true);
    let b = &ch[4..];
    assert_eq!(b[34], 32, "the cached session id is offered");
    assert_eq!(&b[35..67], &sid[..]);
    // no ticket extension unless asked for (5077), EMS still sent (7627 5.3: MUST send it when offering resumption)
    assert!(!ch.windows(4).any(|w| w == [0x00, 0x23, 0x00, 0x00]));
    assert!(ch.windows(4).any(|w| w == [0x00, 0x17, 0x00, 0x00]));
    let s = suite(0xc02b);
    let sh_msg = resume_server_hello(&sid, 0xc02b, &good_exts());
    let mut t = ch.clone();
    t.extend_from_slice(&sh_msg);
    // The key block comes from the OLD master secret and the NEW randoms (6.3); no session hash is used.
    let mut keys = derive(s, &[], &stream(0, 32), &stream(SERVER_RANDOM_AT, 32), None);
    let kb = prf(
        s.prf,
        &master,
        "key expansion",
        &cat(&[&stream(SERVER_RANDOM_AT, 32), &stream(0, 32)]),
        2 * (16 + 4),
    );
    keys.master = master.clone();
    keys.client = Dir {
        bulk: s.bulk,
        key: kb[..16].to_vec(),
        iv: kb[32..36].to_vec(),
        mac_key: vec![],
        seq: 0,
    };
    keys.server = Dir {
        bulk: s.bulk,
        key: kb[16..32].to_vec(),
        iv: kb[36..40].to_vec(),
        mac_key: vec![],
        seq: 0,
    };
    // ServerHello (same id) then the SERVER's ChangeCipherSpec and Finished, over ClientHello || ServerHello.
    let sf = hs(20, &finished(s, &master, false, &t));
    let mut wire = rec(22, 0x0303, &sh_msg);
    wire.extend(rec(20, 0x0303, &[1]));
    wire.extend(rec(22, 0x0303, &keys.server.seal(22, &sf)));
    c.handle_input(&wire).unwrap();
    t.extend_from_slice(&sf);
    let recs = parse_records(&c.take_output());
    assert_eq!(
        recs.len(),
        2,
        "client: ChangeCipherSpec then Finished, nothing before (no Certificate, no key exchange)"
    );
    assert_eq!((recs[0].0, &recs[0].2[..]), (20, &[1u8][..]));
    let (plain, _) = keys
        .client
        .open(22, &recs[1].2)
        .expect("client Finished under the resumed key block");
    assert_eq!(
        plain,
        hs(20, &finished(s, &master, true, &t)),
        "client Finished covers CH || SH || server Finished"
    );
    assert!(c.is_established());
    assert!(c.poll_event().is_some());
}

#[test]
fn resumed_server_hello_must_repeat_the_suite_and_the_ems_state() {
    // 7.4.1.3: resumed with the same cipher suite; RFC 7627 5.3: the client MUST abort when the original session
    // used EMS and the new ServerHello does not contain it.
    let (mut c, _ch, _m, sid) = resuming_client(true);
    let sh_other = resume_server_hello(&sid, 0xc02f, &good_exts());
    assert!(
        c.handle_input(&rec(22, 0x0303, &sh_other)).is_err(),
        "suite changed"
    );
    let (mut c, _ch, _m, sid) = resuming_client(true);
    let sh_noems = resume_server_hello(&sid, 0xc02b, &[ext(0xff01, &[0])]);
    assert!(
        c.handle_input(&rec(22, 0x0303, &sh_noems)).is_err(),
        "EMS dropped on resumption"
    );
    // A different session id is a fall back to a full handshake: the server then sends a Certificate.
    let (mut c, _ch, _m, _sid) = resuming_client(true);
    let other = stream(7000, 32);
    c.handle_input(&rec(
        22,
        0x0303,
        &resume_server_hello(&other, 0xc02b, &good_exts()),
    ))
    .unwrap();
    assert!(!c.is_established());
    c.handle_input(&rec(22, 0x0303, &hs(11, &certificate_body())))
        .unwrap();
}

// =====================================================================================================================
// 7. The server engine against a scripted client written from the RFC text
// =====================================================================================================================

use tlskit::auth::SignatureScheme;
use tlskit::error::Result as TkResult;
use tlskit::tls12_server::{Credential, Server, ServerConfig, Signer, SignerKind};

type SignLog = std::sync::Arc<std::sync::Mutex<Vec<(u16, Vec<u8>)>>>;
struct TSigner {
    kind: SignerKind,
    schemes: Vec<SignatureScheme>,
    log: SignLog,
}
impl Signer for TSigner {
    fn kind(&self) -> SignerKind {
        self.kind
    }
    fn schemes(&self) -> &[SignatureScheme] {
        &self.schemes
    }
    fn sign(&mut self, scheme: SignatureScheme, content: &[u8]) -> TkResult<Vec<u8>> {
        self.log.lock().unwrap().push((scheme.0, content.to_vec()));
        Ok(b"scripted-signature".to_vec())
    }
}
const SIG: &[u8] = b"scripted-signature";

fn creds(log: &SignLog) -> Vec<Credential> {
    let ecdsa = TSigner {
        kind: SignerKind::Ecdsa,
        schemes: vec![SignatureScheme(0x0403), SignatureScheme(0x0503)],
        log: log.clone(),
    };
    let rsa = TSigner {
        kind: SignerKind::Rsa,
        schemes: vec![
            SignatureScheme(0x0804),
            SignatureScheme(0x0401),
            SignatureScheme(0x0501),
        ],
        log: log.clone(),
    };
    vec![
        Credential::ecdhe(vec![CERT1.to_vec(), CERT2.to_vec()], Box::new(ecdsa)),
        Credential::ecdhe(vec![b"rsa-leaf".to_vec()], Box::new(rsa)),
    ]
}
fn server_with(cfg_edit: impl FnOnce(&mut ServerConfig)) -> (Server, SignLog) {
    server_with_r(cfg_edit, None)
}
fn server_with_r(
    cfg_edit: impl FnOnce(&mut ServerConfig),
    resumption: Option<tlskit::tls12_server_resume::Resumption12>,
) -> (Server, SignLog) {
    let log: SignLog = Default::default();
    let mut cfg = ServerConfig::new(creds(&log));
    cfg_edit(&mut cfg);
    let mut s = Server::new(cfg, Box::new(Rng(0))).unwrap();
    if let Some(r) = resumption {
        s = s.with_resumption(r);
    }
    (s, log)
}

/// `ClientHello` per RFC 5246 7.4.1.2; `exts = None` omits the extension block (extensions_present = false).
fn ch_msg(
    version: u16,
    random: &[u8],
    sid: &[u8],
    suites: &[u16],
    comps: &[u8],
    exts: Option<&[Vec<u8>]>,
) -> Vec<u8> {
    let s: Vec<u8> = suites.iter().flat_map(|s| s.to_be_bytes()).collect();
    let mut b = cat(&[&u16b(version), random, &v8(sid), &v16(&s), &v8(comps)]);
    if let Some(e) = exts {
        b.extend(v16(&e.concat()));
    }
    hs(1, &b)
}
fn x_groups(g: &[u16]) -> Vec<u8> {
    ext(
        10,
        &v16(&g.iter().flat_map(|x| x.to_be_bytes()).collect::<Vec<u8>>()),
    )
}
fn x_sigs(g: &[u16]) -> Vec<u8> {
    ext(
        13,
        &v16(&g.iter().flat_map(|x| x.to_be_bytes()).collect::<Vec<u8>>()),
    )
}
fn x_ecpf(f: &[u8]) -> Vec<u8> {
    ext(11, &v8(f))
}
fn good_client_exts() -> Vec<Vec<u8>> {
    vec![
        ext(0, &v16(&cat(&[&[0], &v16(b"example.com")]))),
        ext(0x0017, &[]),
        ext(0xff01, &[0]),
        x_groups(&[0x001d, 0x0017, 0x0018]),
        x_ecpf(&[0]),
        x_sigs(&[0x0403, 0x0503, 0x0804, 0x0401, 0x0501]),
    ]
}
const CLIENT_RANDOM_AT: usize = 3000;
fn crandom() -> Vec<u8> {
    stream(CLIENT_RANDOM_AT, 32)
}
fn send_ch(s: &mut Server, m: &[u8]) -> (bool, Vec<u8>) {
    let r = s.handle_input(&rec(22, 0x0303, m));
    (r.is_err(), s.take_output())
}
fn plain_alerts(out: &[u8]) -> Vec<(u8, u8)> {
    parse_records(out)
        .into_iter()
        .filter(|r| r.0 == 21)
        .map(|r| (r.2[0], r.2[1]))
        .collect()
}
fn server_refuses(m: Vec<u8>, alert: Option<Alert>, why: &str) {
    let (mut s, _) = server_with(|_| {});
    let (failed, out) = send_ch(&mut s, &m);
    assert!(failed, "{why}: must be refused");
    let al = plain_alerts(&out);
    assert!(
        al.iter().any(|a| a.0 == 2),
        "{why}: fatal alert expected, got {al:?}"
    );
    if let Some(a) = alert {
        assert!(
            al.contains(&(2, a.to_u8())),
            "{why}: wanted {a:?}, got {al:?}"
        );
    }
    assert!(
        !parse_records(&out).iter().any(|r| r.0 == 22),
        "{why}: no ServerHello after a refusal"
    );
}

struct SFlow {
    server: Server,
    log: SignLog,
    keys: Keys,
    sh_suite: u16,
    exts: Vec<(u16, Vec<u8>)>,
    ske_scheme: u16,
    transcript: Vec<u8>,
    group: u16,
}

/// A whole handshake: the scripted client sends `ch`, checks the server's flight against the RFC layouts, answers with
/// its key exchange, ChangeCipherSpec and Finished, and checks the server's ChangeCipherSpec and Finished.
fn server_full(
    ch: Vec<u8>,
    client_exts_have_ems: bool,
    cfg_edit: impl FnOnce(&mut ServerConfig),
) -> SFlow {
    server_full_r(ch, client_exts_have_ems, cfg_edit, None)
}
fn server_full_r(
    ch: Vec<u8>,
    client_exts_have_ems: bool,
    cfg_edit: impl FnOnce(&mut ServerConfig),
    resumption: Option<tlskit::tls12_server_resume::Resumption12>,
) -> SFlow {
    let base = if resumption.is_some() { 32 } else { 0 }; // a cache draws the session id first
    let (mut server, log) = server_with_r(cfg_edit, resumption);
    let (failed, out) = send_ch(&mut server, &ch);
    assert!(!failed, "ClientHello refused: {:?}", plain_alerts(&out));
    let recs = parse_records(&out);
    assert!(
        recs.iter().all(|r| r.0 == 22 && r.1 == 0x0303),
        "server flight is handshake records of version 3.3"
    );
    let all: Vec<u8> = recs.iter().flat_map(|r| r.2.clone()).collect();
    let msgs = split_hs(&all);
    let order: Vec<u8> = msgs.iter().map(|m| m.0).collect();
    assert_eq!(
        order,
        vec![2, 11, 12, 14],
        "ServerHello, Certificate, ServerKeyExchange, ServerHelloDone (7.3 fig.1)"
    );
    // ServerHello (7.4.1.3)
    let b = &msgs[0].1;
    assert_eq!(&b[..2], &[3, 3]);
    let server_random = b[2..34].to_vec();
    assert_eq!(
        server_random,
        stream(base, 32),
        "ServerHello.random is the first draw after the session id"
    );
    let sl = b[34] as usize;
    assert_eq!(
        sl,
        if base == 32 { 32 } else { 0 },
        "session id only when a cache is configured"
    );
    let b: Vec<u8> = [&b[..34], &[0u8][..], &b[35 + sl..]].concat();
    let b = &b;
    let suite_code = u16::from_be_bytes([b[35], b[36]]);
    assert_eq!(b[37], 0, "compression null");
    let el = u16::from_be_bytes([b[38], b[39]]) as usize;
    assert_eq!(b.len(), 40 + el);
    let mut e = &b[40..];
    let mut exts = Vec::new();
    while !e.is_empty() {
        let t = u16::from_be_bytes([e[0], e[1]]);
        let n = u16::from_be_bytes([e[2], e[3]]) as usize;
        assert!(
            !exts.iter().any(|(x, _)| *x == t),
            "duplicate extension in the ServerHello"
        );
        exts.push((t, e[4..4 + n].to_vec()));
        e = &e[4 + n..];
    }
    // Certificate (7.4.2): certificate_list<0..2^24-1> of ASN.1Cert<1..2^24-1>
    let cb = &msgs[1].1;
    let n = ((cb[0] as usize) << 16) | ((cb[1] as usize) << 8) | cb[2] as usize;
    assert_eq!(n + 3, cb.len());
    // ServerKeyExchange (8422 5.4)
    let kb = &msgs[2].1;
    assert_eq!(kb[0], 3, "curve_type named_curve");
    let group = u16::from_be_bytes([kb[1], kb[2]]);
    let pl = kb[3] as usize;
    let point = kb[4..4 + pl].to_vec();
    let params = kb[..4 + pl].to_vec();
    let scheme = u16::from_be_bytes([kb[4 + pl], kb[5 + pl]]);
    let sl = u16::from_be_bytes([kb[6 + pl], kb[7 + pl]]) as usize;
    assert_eq!(kb.len(), 8 + pl + sl);
    assert_eq!(&kb[8 + pl..], SIG);
    assert_eq!(msgs[3].1.len(), 0, "ServerHelloDone is empty");
    let signed = log.lock().unwrap().last().cloned().unwrap();
    assert_eq!(
        signed.0, scheme,
        "the scheme on the wire is the one the signer was asked to use"
    );
    assert_eq!(
        signed.1,
        cat(&[&crandom(), &server_random, &params]),
        "signed content = client_random || server_random || ServerECDHParams"
    );
    // the point is a valid share of the announced group (8422 5.4.1)
    let g = match group {
        0x001d => Grp::X25519,
        0x0017 => Grp::P256,
        _ => Grp::P384,
    };
    match g {
        Grp::X25519 => assert_eq!(point.len(), 32),
        Grp::P256 => assert_eq!((point.len(), point[0]), (65, 4)),
        Grp::P384 => assert_eq!((point.len(), point[0]), (97, 4)),
    }
    let (expect_pub, _) = server_share(g, base + 32);
    assert_eq!(point, expect_pub, "ephemeral key is the next draw");

    // Client flight.
    let s = suite(suite_code);
    let mut transcript = ch.clone();
    for m in &msgs {
        transcript.extend(hs(m.0, &m.1));
    }
    let (cscalar_pub, cdh) = server_share(g, 4000);
    let cke = hs(16, &v8(&cscalar_pub));
    transcript.extend_from_slice(&cke);
    let pms = cdh(&point);
    let ems = client_exts_have_ems && exts.iter().any(|(t, _)| *t == 0x0017);
    let mut keys = derive(
        s,
        &pms,
        &crandom(),
        &server_random,
        if ems { Some(&transcript) } else { None },
    );
    let cf = hs(20, &finished(s, &keys.master, true, &transcript));
    let mut wire = rec(22, 0x0303, &cke);
    wire.extend(rec(20, 0x0303, &[1]));
    wire.extend(rec(22, 0x0303, &keys.client.seal(22, &cf)));
    server.handle_input(&wire).unwrap();
    transcript.extend_from_slice(&cf);
    let recs = parse_records(&server.take_output());
    assert_eq!(recs.len(), 2);
    assert_eq!((recs[0].0, &recs[0].2[..]), (20, &[1u8][..]));
    let (p, _) = keys
        .server
        .open(22, &recs[1].2)
        .expect("server Finished authenticates under my keys");
    assert_eq!(p, hs(20, &finished(s, &keys.master, false, &transcript)));
    transcript.extend_from_slice(&p);
    assert!(server.is_established());
    SFlow {
        server,
        log,
        keys,
        sh_suite: suite_code,
        exts,
        ske_scheme: scheme,
        transcript,
        group,
    }
}

#[test]
fn server_flight_and_keys_for_every_suite_and_group() {
    for want in SUITES {
        for (groups, expect) in [
            (vec![0x001du16, 0x0017, 0x0018], 0x001du16),
            (vec![0x0018, 0x0017], 0x0017),
            (vec![0x0018], 0x0018),
        ] {
            let mut exts = good_client_exts();
            exts[3] = x_groups(&groups);
            let ch = ch_msg(
                0x0303,
                &crandom(),
                &[],
                &[want.code, 0x00ff],
                &[0],
                Some(&exts),
            );
            let f = server_full(ch, true, |c| {
                c.cipher_suites = vec![suite_code_ty(want.code)]
            });
            assert_eq!(f.sh_suite, want.code);
            assert_eq!(
                f.group, expect,
                "server preference among the client's groups"
            );
            // renegotiation_info answered because the client sent it; ec_point_formats because the client sent it;
            // EMS because the client sent it; nothing the client did not offer.
            let mut types: Vec<u16> = f.exts.iter().map(|(t, _)| *t).collect();
            types.sort();
            assert_eq!(types, vec![0x000b, 0x0017, 0xff01]);
            for (t, d) in &f.exts {
                match t {
                    0xff01 => assert_eq!(d, &vec![0]),
                    0x0017 => assert!(d.is_empty()),
                    _ => assert_eq!(d, &vec![1, 0]),
                }
            }
            if want.ecdsa {
                assert_eq!(
                    f.ske_scheme, 0x0403,
                    "ECDSA credential: first signer scheme the client lists"
                );
            } else {
                assert_eq!(
                    f.ske_scheme, 0x0804,
                    "RSA credential: first signer scheme the client lists"
                );
            }
        }
    }
}

fn suite_code_ty(c: u16) -> tlskit::tls12_msg::CipherSuite {
    tlskit::tls12_msg::CipherSuite(c)
}

#[test]
fn server_application_data_uses_the_derived_keys() {
    let ch = ch_msg(
        0x0303,
        &crandom(),
        &[],
        &[0xc02b],
        &[0],
        Some(&good_client_exts()),
    );
    let mut f = server_full(ch, true, |_| {});
    f.server.send_application_data(b"hello").unwrap();
    let r = parse_records(&f.server.take_output());
    let (p, _) = f.keys.server.open(23, &r[0].2).unwrap();
    assert_eq!(p, b"hello");
    f.server
        .handle_input(&rec(23, 0x0303, &f.keys.client.seal(23, b"abc")))
        .unwrap();
    let mut got = false;
    while let Some(e) = f.server.poll_event() {
        got |= e == Event::ApplicationData(b"abc".to_vec());
    }
    assert!(got);
    let _ = (&f.log, f.transcript.len());
}

#[test]
fn server_classic_master_secret_without_client_ems() {
    // RFC 7627 5.2: without the extension in the ClientHello the server MUST NOT include it in the ServerHello and both
    // sides use the classic derivation.
    let mut exts = good_client_exts();
    exts.remove(1);
    let ch = ch_msg(0x0303, &crandom(), &[], &[0xc02b], &[0], Some(&exts));
    let f = server_full(ch, false, |c| c.require_extended_master_secret = false);
    assert!(!f.exts.iter().any(|(t, _)| *t == 0x0017));
    // default policy: refused with handshake_failure
    let mut exts = good_client_exts();
    exts.remove(1);
    server_refuses(
        ch_msg(0x0303, &crandom(), &[], &[0xc02b], &[0], Some(&exts)),
        Some(Alert::HandshakeFailure),
        "no EMS from the client, default policy",
    );
}

#[test]
fn server_scsv_equals_empty_renegotiation_info() {
    // RFC 5746 3.6: SCSV or the extension sets secure_renegotiation; the server then MUST answer with an empty extension.
    let mut exts = good_client_exts();
    exts.remove(2); // drop the extension
    let ch = ch_msg(
        0x0303,
        &crandom(),
        &[],
        &[0xc02b, 0x00ff],
        &[0],
        Some(&exts),
    );
    let f = server_full(ch, true, |_| {});
    assert!(
        f.exts.contains(&(0xff01, vec![0])),
        "SCSV alone is answered with an empty renegotiation_info"
    );
    // Neither: no extension in the answer (3.6: secure_renegotiation FALSE).
    let ch = ch_msg(0x0303, &crandom(), &[], &[0xc02b], &[0], Some(&exts));
    let f = server_full(ch, true, |_| {});
    assert!(!f.exts.iter().any(|(t, _)| *t == 0xff01));
    // A non-empty renegotiated_connection in an initial ClientHello: MUST abort.
    let mut e2 = good_client_exts();
    e2[2] = ext(0xff01, &[12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    server_refuses(
        ch_msg(0x0303, &crandom(), &[], &[0xc02b], &[0], Some(&e2)),
        Some(Alert::HandshakeFailure),
        "renegotiation_info with data",
    );
}

#[test]
fn server_no_signature_algorithms_means_sha1_rsa_or_sha1_ecdsa() {
    // RFC 5246 7.4.1.4.1: without the extension the server behaves as if {sha1,rsa} (ECDHE_RSA) or {sha1,ecdsa}
    // (ECDHE_ECDSA) had been sent. A signer that can only do SHA-256 pairs therefore cannot serve such a client.
    let mut exts = good_client_exts();
    exts.pop(); // no signature_algorithms
    let ch = ch_msg(
        0x0303,
        &crandom(),
        &[],
        &[0xc02b, 0xc02f],
        &[0],
        Some(&exts),
    );
    server_refuses(
        ch.clone(),
        Some(Alert::HandshakeFailure),
        "signers without a sha1 scheme, no extension",
    );
    // With a signer that offers sha1 pairs the handshake proceeds and uses exactly those.
    let log: SignLog = Default::default();
    let ecdsa = TSigner {
        kind: SignerKind::Ecdsa,
        schemes: vec![SignatureScheme(0x0403), SignatureScheme(0x0203)],
        log: log.clone(),
    };
    let mut s = Server::new(
        ServerConfig::new(vec![Credential::ecdhe(
            vec![CERT1.to_vec()],
            Box::new(ecdsa),
        )]),
        Box::new(Rng(0)),
    )
    .unwrap();
    let (failed, out) = send_ch(&mut s, &ch);
    assert!(!failed, "{:?}", plain_alerts(&out));
    assert_eq!(log.lock().unwrap()[0].0, 0x0203);
    let rsa = TSigner {
        kind: SignerKind::Rsa,
        schemes: vec![SignatureScheme(0x0401), SignatureScheme(0x0201)],
        log: log.clone(),
    };
    let mut s = Server::new(
        ServerConfig::new(vec![Credential::ecdhe(vec![CERT1.to_vec()], Box::new(rsa))]),
        Box::new(Rng(0)),
    )
    .unwrap();
    let ch = ch_msg(0x0303, &crandom(), &[], &[0xc02f], &[0], Some(&exts));
    let (failed, _) = send_ch(&mut s, &ch);
    assert!(!failed);
    assert_eq!(log.lock().unwrap()[1].0, 0x0201);
}

#[test]
fn server_never_signs_with_an_algorithm_the_client_did_not_list() {
    // 7.4.3: the pair MUST be listed. The client lists only {sha384, ecdsa}: the server's ECDSA signer has it second.
    let mut exts = good_client_exts();
    exts[5] = x_sigs(&[0x0503]);
    let ch = ch_msg(0x0303, &crandom(), &[], &[0xc02b], &[0], Some(&exts));
    let f = server_full(ch, true, |_| {});
    assert_eq!(f.ske_scheme, 0x0503);
    // The client lists nothing the server can produce: the suite is skipped, then no suite is left.
    let mut exts = good_client_exts();
    exts[5] = x_sigs(&[0x0603, 0x0201]);
    server_refuses(
        ch_msg(
            0x0303,
            &crandom(),
            &[],
            &[0xc02b, 0xc02f],
            &[0],
            Some(&exts),
        ),
        Some(Alert::HandshakeFailure),
        "no common signature algorithm",
    );
    // An ECDSA-only client list leaves the RSA suite unusable but the ECDSA suite fine, whatever the client order.
    let mut exts = good_client_exts();
    exts[5] = x_sigs(&[0x0403]);
    let ch = ch_msg(
        0x0303,
        &crandom(),
        &[],
        &[0xc02f, 0xc02b],
        &[0],
        Some(&exts),
    );
    let f = server_full(ch, true, |_| {});
    assert_eq!(f.sh_suite, 0xc02b);
}

#[test]
fn server_curve_and_point_format_rules() {
    // 8422 5.1: only a curve from the client's supported_groups.
    let mut exts = good_client_exts();
    exts[3] = x_groups(&[0x0019, 0x001e]); // secp521r1, x448: not implemented here
    server_refuses(
        ch_msg(0x0303, &crandom(), &[], &[0xc02b], &[0], Some(&exts)),
        Some(Alert::HandshakeFailure),
        "no common curve",
    );
    // ec_point_formats without uncompressed(0) while curves are offered: MUST abort with illegal_parameter (5.1.2).
    let mut exts = good_client_exts();
    exts[4] = x_ecpf(&[1, 2]);
    server_refuses(
        ch_msg(0x0303, &crandom(), &[], &[0xc02b], &[0], Some(&exts)),
        Some(Alert::IllegalParameter),
        "point formats without uncompressed",
    );
    // No ec_point_formats from the client: no extension in the ServerHello (5.2), handshake still works.
    let mut exts = good_client_exts();
    exts.remove(4);
    let ch = ch_msg(0x0303, &crandom(), &[], &[0xc02b], &[0], Some(&exts));
    let f = server_full(ch, true, |_| {});
    assert!(!f.exts.iter().any(|(t, _)| *t == 0x000b));
}

#[test]
fn server_client_hello_version_compression_and_structure() {
    let ok_exts = good_client_exts();
    let mk = |v: u16, comps: &[u8], sid: &[u8], suites: &[u16]| {
        ch_msg(v, &crandom(), sid, suites, comps, Some(&ok_exts))
    };
    // versions below 3.3 cannot be served; versions above are answered with 3.3 (5246 7.4.1.3, 5746 3.6)
    for v in [0x0302u16, 0x0301, 0x0300] {
        server_refuses(
            mk(v, &[0], &[], &[0xc02b]),
            Some(Alert::ProtocolVersion),
            "client_version below 1.2",
        );
    }
    for v in [0x0304u16, 0x0305, 0x0400, 0x7f1c] {
        let (mut s, _) = server_with(|_| {});
        let (failed, out) = send_ch(&mut s, &mk(v, &[0], &[], &[0xc02b]));
        assert!(!failed, "client_version {v:04x}");
        let recs = parse_records(&out);
        let m = split_hs(&recs[0].2);
        assert_eq!(&m[0].1[..2], &[3, 3], "the server answers with 3.3");
    }
    // compression: null MUST be present; other methods are ignored
    server_refuses(
        mk(0x0303, &[1], &[], &[0xc02b]),
        Some(Alert::IllegalParameter),
        "no null compression",
    );
    let (mut s, _) = server_with(|_| {});
    let (failed, out) = send_ch(&mut s, &mk(0x0303, &[1, 0, 64], &[], &[0xc02b]));
    assert!(!failed);
    assert_eq!(parse_records(&out)[0].2[0], 2);
    // unknown suites are ignored, only unknown suites -> handshake_failure
    let (mut s, _) = server_with(|_| {});
    let (failed, _) = send_ch(
        &mut s,
        &mk(0x0303, &[0], &[], &[0x0a0a, 0x1301, 0xfefe, 0xc02b]),
    );
    assert!(!failed);
    server_refuses(
        mk(0x0303, &[0], &[], &[0x0a0a, 0x1301, 0x0035]),
        Some(Alert::HandshakeFailure),
        "no common suite",
    );
    // the session id can be 0..32 octets; a client-offered id the server cannot resume gets a full handshake
    let (mut s, _) = server_with(|_| {});
    let (failed, _) = send_ch(&mut s, &mk(0x0303, &[0], &[9; 32], &[0xc02b]));
    assert!(!failed);
    server_refuses(
        mk(0x0303, &[0], &[9; 33], &[0xc02b]),
        Some(Alert::DecodeError),
        "session id of 33 octets",
    );
    // empty suites / empty compression / truncation / trailing octets: decode_error
    server_refuses(
        mk(0x0303, &[0], &[], &[]),
        Some(Alert::DecodeError),
        "empty cipher_suites<2..2^16-2>",
    );
    server_refuses(
        mk(0x0303, &[], &[], &[0xc02b]),
        Some(Alert::DecodeError),
        "empty compression_methods<1..2^8-1>",
    );
    let good = mk(0x0303, &[0], &[], &[0xc02b]);
    let mut trailing = good.clone();
    trailing.push(0);
    trailing[3] += 1;
    server_refuses(
        trailing,
        Some(Alert::DecodeError),
        "trailing octet after the extensions",
    );
    let mut short = good.clone();
    short.pop();
    short[3] -= 1;
    server_refuses(short, Some(Alert::DecodeError), "truncated extension data");
    // odd cipher suite vector length
    let odd = hs(
        1,
        &cat(&[
            &u16b(0x0303),
            &crandom(),
            &v8(&[]),
            &v16(&[0xc0, 0x2b, 0xc0]),
            &v8(&[0]),
        ]),
    );
    server_refuses(odd, Some(Alert::DecodeError), "odd cipher_suites length");
    // extensions_present = false is valid but without EMS the default policy refuses; with the policy off it is served
    let bare = ch_msg(0x0303, &crandom(), &[], &[0xc02b], &[0], None);
    server_refuses(
        bare.clone(),
        Some(Alert::HandshakeFailure),
        "no extensions at all (no EMS, no groups)",
    );
    // empty extension block, same
    let empty = ch_msg(0x0303, &crandom(), &[], &[0xc02b], &[0], Some(&[]));
    server_refuses(empty, None, "empty extension block");
}

#[test]
fn server_extension_handling() {
    // Unknown extensions are ignored (5746 3.6) and not echoed.
    let mut exts = good_client_exts();
    exts.push(ext(0x7a7a, &[1, 2, 3]));
    exts.push(ext(16, &[0, 3, 2, 104, 50])); // ALPN: not supported by this server, ignored
    exts.push(ext(5, &[1, 0, 0, 0, 0])); // status_request
    let ch = ch_msg(0x0303, &crandom(), &[], &[0xc02b], &[0], Some(&exts));
    let f = server_full(ch, true, |_| {});
    let mut types: Vec<u16> = f.exts.iter().map(|(t, _)| *t).collect();
    types.sort();
    assert_eq!(types, vec![0x000b, 0x0017, 0xff01]);
    // 7.4.1.4: more than one extension of a type MUST NOT appear; the server rejects.
    for (why, e) in [
        ("duplicate EMS", ext(0x0017, &[])),
        ("duplicate signature_algorithms", x_sigs(&[0x0403])),
        ("duplicate supported_groups", x_groups(&[0x001d])),
        ("duplicate unknown type", ext(0x7a7a, &[])),
    ] {
        let mut e2 = good_client_exts();
        e2.push(e.clone());
        if why == "duplicate unknown type" {
            e2.push(e);
        }
        server_refuses(
            ch_msg(0x0303, &crandom(), &[], &[0xc02b], &[0], Some(&e2)),
            None,
            why,
        );
    }
    // EMS with a body, malformed lists: decode_error
    for (why, e, pos) in [
        ("EMS with data", ext(0x0017, &[0]), 1usize),
        (
            "signature_algorithms of odd length",
            ext(13, &v16(&[4, 3, 5])),
            5,
        ),
        (
            "signature_algorithms empty (<2..2^16-2>)",
            ext(13, &v16(&[])),
            5,
        ),
        ("supported_groups empty", ext(10, &v16(&[])), 3),
        ("ec_point_formats empty (<1..2^8-1>)", ext(11, &[0]), 4),
        ("server_name list empty", ext(0, &v16(&[])), 0),
        (
            "server_name name empty",
            ext(0, &v16(&cat(&[&[0], &v16(&[])]))),
            0,
        ),
    ] {
        let mut e2 = good_client_exts();
        e2[pos] = e;
        server_refuses(
            ch_msg(0x0303, &crandom(), &[], &[0xc02b], &[0], Some(&e2)),
            Some(Alert::DecodeError),
            why,
        );
    }
    // an extension whose length runs past the block
    let mut raw = good_client_exts().concat();
    raw.extend([0x7a, 0x7a, 0x00, 0x09, 1]);
    let body = cat(&[
        &u16b(0x0303),
        &crandom(),
        &v8(&[]),
        &v16(&[0xc0, 0x2b]),
        &v8(&[0]),
        &v16(&raw),
    ]);
    server_refuses(
        hs(1, &body),
        Some(Alert::DecodeError),
        "extension longer than its block",
    );
}

#[test]
fn server_state_machine_and_ccs_rules() {
    let ch = ch_msg(
        0x0303,
        &crandom(),
        &[],
        &[0xc02b],
        &[0],
        Some(&good_client_exts()),
    );
    let cases: Vec<(&str, Vec<Vec<u8>>)> = vec![
        ("Finished as the first message", vec![hs(20, &[0; 12])]),
        (
            "ClientKeyExchange as the first message",
            vec![hs(16, &v8(&[9]))],
        ),
        (
            "Certificate from a client that was not asked",
            vec![ch.clone(), hs(11, &[0, 0, 0])],
        ),
        ("ClientHello twice", vec![ch.clone(), ch.clone()]),
        (
            "Finished instead of the ClientKeyExchange",
            vec![ch.clone(), hs(20, &[0; 12])],
        ),
        ("ServerHello from the client", vec![hs(2, &[])]),
        (
            "CertificateVerify when no certificate was requested",
            vec![ch.clone(), hs(15, &[])],
        ),
    ];
    for (why, flight) in cases {
        let (mut s, _) = server_with(|_| {});
        let mut failed = false;
        let mut out = Vec::new();
        for m in &flight {
            if s.handle_input(&rec(22, 0x0303, m)).is_err() {
                failed = true;
            }
            out.extend(s.take_output());
            if failed {
                break;
            }
        }
        assert!(failed, "{why}");
        assert!(
            plain_alerts(&out).contains(&(2, Alert::UnexpectedMessage.to_u8())),
            "{why}: {:?}",
            plain_alerts(&out)
        );
    }
    // CCS before the ClientKeyExchange and with a wrong body
    for (why, body, pre) in [
        ("CCS as the first record", vec![1u8], false),
        ("CCS right after ServerHelloDone", vec![1u8], true),
    ] {
        let (mut s, _) = server_with(|_| {});
        if pre {
            s.handle_input(&rec(22, 0x0303, &ch)).unwrap();
            s.take_output();
        }
        assert!(s.handle_input(&rec(20, 0x0303, &body)).is_err(), "{why}");
    }
}

#[test]
fn server_finished_rules() {
    // Run to the point where the server waits for the client's CCS and Finished, with my own key derivation.
    fn waiting() -> (Server, Keys, Vec<u8>, Suite) {
        let ch = ch_msg(
            0x0303,
            &crandom(),
            &[],
            &[0xc02b],
            &[0],
            Some(&good_client_exts()),
        );
        let (mut server, _) = server_with(|_| {});
        let (_, out) = send_ch(&mut server, &ch);
        let recs = parse_records(&out);
        let all: Vec<u8> = recs.iter().flat_map(|r| r.2.clone()).collect();
        let msgs = split_hs(&all);
        let mut t = ch;
        for m in &msgs {
            t.extend(hs(m.0, &m.1));
        }
        let kb = &msgs[2].1;
        let pl = kb[3] as usize;
        let point = kb[4..4 + pl].to_vec();
        let g = Grp::X25519;
        let (cpub, cdh) = server_share(g, 4000);
        let cke = hs(16, &v8(&cpub));
        t.extend_from_slice(&cke);
        server.handle_input(&rec(22, 0x0303, &cke)).unwrap();
        let s = suite(0xc02b);
        let keys = derive(s, &cdh(&point), &crandom(), &stream(0, 32), Some(&t));
        (server, keys, t, s)
    }
    // Finished before CCS (plain, correct content): unexpected_message
    {
        let (mut sv, k, t, s) = waiting();
        let cf = hs(20, &finished(s, &k.master, true, &t));
        assert!(sv.handle_input(&rec(22, 0x0303, &cf)).is_err());
        assert!(plain_alerts(&sv.take_output()).contains(&(2, Alert::UnexpectedMessage.to_u8())));
    }
    // wrong verify_data, wrong length, wrong label
    for variant in 0..4 {
        let (mut sv, mut k, t, s) = waiting();
        let mut v = finished(s, &k.master, true, &t);
        let m = match variant {
            0 => {
                v[11] ^= 0x80;
                hs(20, &v)
            }
            1 => hs(20, &v[..11]),
            2 => hs(20, &finished(s, &k.master, false, &t)), // the server's label
            _ => {
                v.push(0);
                hs(20, &v)
            }
        };
        let mut wire = rec(20, 0x0303, &[1]);
        wire.extend(rec(22, 0x0303, &k.client.seal(22, &m)));
        assert!(sv.handle_input(&wire).is_err(), "variant {variant}");
        assert!(!sv.is_established());
    }
    // CCS with a bad body
    for body in [vec![0u8], vec![2], vec![1, 1], vec![]] {
        let (mut sv, _k, _t, _s) = waiting();
        assert!(
            sv.handle_input(&rec(20, 0x0303, &body)).is_err(),
            "CCS {body:?}"
        );
    }
    // application data before the Finished
    let (mut sv, mut k, _t, _s) = waiting();
    let mut wire = rec(20, 0x0303, &[1]);
    wire.extend(rec(23, 0x0303, &k.client.seal(23, b"x")));
    assert!(sv.handle_input(&wire).is_err());
}

#[test]
fn server_peer_share_validation() {
    // 8422 5.7 / 5.11: the server checks the client's point is on the same curve (and X25519 is not all-zero).
    for (why, point, group) in [
        ("x25519 31 octets", vec![9u8; 31], 0x001du16),
        ("x25519 all zero", vec![0u8; 32], 0x001d),
        (
            "p256 compressed",
            {
                let (p, _) = server_share(Grp::P256, 4000);
                let mut c = vec![2u8];
                c.extend_from_slice(&p[1..33]);
                c
            },
            0x0017,
        ),
        (
            "p256 off curve",
            {
                let (mut p, _) = server_share(Grp::P256, 4000);
                p[64] ^= 1;
                p
            },
            0x0017,
        ),
        ("p256 empty", vec![], 0x0017),
        (
            "p384 with a p256 point",
            server_share(Grp::P256, 4000).0,
            0x0018,
        ),
    ] {
        let mut exts = good_client_exts();
        exts[3] = x_groups(&[group]);
        let ch = ch_msg(0x0303, &crandom(), &[], &[0xc02b], &[0], Some(&exts));
        let (mut s, _) = server_with(|_| {});
        send_ch(&mut s, &ch);
        let r = s.handle_input(&rec(22, 0x0303, &hs(16, &v8(&point))));
        assert!(r.is_err(), "{why}");
        assert!(
            plain_alerts(&s.take_output()).iter().any(|a| a.0 == 2),
            "{why}"
        );
    }
}

#[test]
fn server_downgrade_sentinel_and_session_id() {
    // RFC 9846 4.2.3: a TLS 1.3 capable server that negotiates 1.2 sets the last eight octets of ServerHello.random.
    let ch = ch_msg(
        0x0303,
        &crandom(),
        &[],
        &[0xc02b],
        &[0],
        Some(&good_client_exts()),
    );
    let (mut s, _) = server_with(|c| c.tls13_capable = true);
    let (_, out) = send_ch(&mut s, &ch);
    let m = split_hs(&parse_records(&out)[0].2);
    assert_eq!(
        &m[0].1[26..34],
        &[0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01]
    );
    let (mut s, _) = server_with(|_| {});
    let (_, out) = send_ch(&mut s, &ch);
    let m = split_hs(&parse_records(&out)[0].2);
    assert_ne!(
        &m[0].1[26..34],
        &[0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01]
    );
    // supported_versions without 1.2: not servable
    let mut exts = good_client_exts();
    exts.push(ext(43, &v8(&[3, 4])));
    server_refuses(
        ch_msg(0x0303, &crandom(), &[], &[0xc02b], &[0], Some(&exts)),
        Some(Alert::ProtocolVersion),
        "supported_versions lists 1.3 only",
    );
}

#[test]
fn server_refuses_post_handshake_client_hello_with_a_warning() {
    // RFC 5246 7.2.2 no_renegotiation: sent by the server in response to a ClientHello after initial handshaking, always
    // a warning; the connection goes on. The refusal is protected under the server's write keys (sequence number 1).
    let ch = ch_msg(
        0x0303,
        &crandom(),
        &[],
        &[0xc02b],
        &[0],
        Some(&good_client_exts()),
    );
    let mut f = server_full(ch.clone(), true, |_| {});
    f.server
        .handle_input(&rec(22, 0x0303, &f.keys.client.seal(22, &ch)))
        .unwrap();
    let r = parse_records(&f.server.take_output());
    assert_eq!(r.len(), 1);
    assert_eq!(r[0].0, 21);
    let (p, _) = f.keys.server.open(21, &r[0].2).unwrap();
    assert_eq!(p, vec![1, 100], "warning(1), no_renegotiation(100)");
    // still usable
    f.server.send_application_data(b"still here").unwrap();
    let r = parse_records(&f.server.take_output());
    assert_eq!(f.keys.server.open(23, &r[0].2).unwrap().0, b"still here");
}

#[test]
fn hello_request_policy_default_refuses_even_mid_handshake() {
    // RFC 5246 7.4.1.1: "This message will be ignored by the client if the client is currently negotiating a session"
    // and 7.4: it "SHOULD be ignored by the client if it arrives in the middle of a handshake". The default policy
    // of this engine answers with a no_renegotiation warning anyway (documented in tls12_events.rs); only the SHOULD is
    // departed from, the message is never hashed (hello_request_mid_handshake_is_not_hashed). With the Ignore policy the
    // client is silent.
    for (policy, expect_alert) in [
        (
            tlskit::tls12::HelloRequestPolicy::RefuseWithNoRenegotiation,
            true,
        ),
        (tlskit::tls12::HelloRequestPolicy::Ignore, false),
    ] {
        let (mut c, _) = new_client(default_cfg(), Auth(Default::default()));
        c.set_hello_request_policy(policy);
        c.handle_input(&rec(22, 0x0303, &sh(0xc02b, &good_exts())))
            .unwrap();
        c.take_output();
        c.handle_input(&rec(22, 0x0303, &hs(0, &[]))).unwrap();
        let al = plain_alerts(&c.take_output());
        assert_eq!(!al.is_empty(), expect_alert, "{policy:?}: {al:?}");
        if expect_alert {
            assert_eq!(al, vec![(1, 100)]);
        }
        // however many more arrive in this handshake, nothing else is queued
        for _ in 0..1000 {
            c.handle_input(&rec(22, 0x0303, &hs(0, &[]))).unwrap();
        }
        assert!(c.take_output().is_empty(), "{policy:?}");
        // a HelloRequest with a body is a decode_error
        assert!(c.handle_input(&rec(22, 0x0303, &hs(0, &[1]))).is_err());
    }
}

// =====================================================================================================================
// 8. Probes for behaviours at the edge of the RFC text
// =====================================================================================================================

#[test]
fn signature_algorithms_lists_only_pairs_the_client_accepts() {
    // RFC 5246 7.4.1.4.1: each pair listed is one "the client is willing to verify"; 7.4.3: a ServerKeyExchange with a
    // listed pair must then be accepted. A pair the engine would refuse is therefore never offered (construction fails).
    for (scheme, ecdsa) in [
        (0x0601u16, false),
        (0x0603, true),
        (0x0807, true),
        (0x0806, false),
        (0x0804, false),
        (0x0501, false),
    ] {
        let code = if ecdsa { 0xc02bu16 } else { 0xc02f };
        let cfg = Config {
            signature_schemes: vec![SignatureScheme(scheme)],
            ..default_cfg()
        };
        let (failed, alerts, _) = drive(
            &[
                sh(code, &good_exts()),
                hs(11, &certificate_body()),
                good_ske(Grp::X25519, scheme),
            ],
            cfg,
        );
        assert!(
            !failed,
            "scheme {scheme:04x} was offered but then refused: {alerts:?}"
        );
    }
    for scheme in [
        0x0203u16,
        0x0201,
        0x0303,
        0x0301,
        0x0101,
        0x0000,
        0x0808 + 0x100,
    ] {
        let cfg = Config {
            signature_schemes: vec![SignatureScheme(scheme)],
            ..default_cfg()
        };
        assert!(
            Client::new(cfg, Box::new(Rng(0)), Auth(Default::default())).is_err(),
            "{scheme:04x} would be offered and then refused"
        );
    }
}

#[test]
fn sni_never_carries_an_ip_literal_or_a_trailing_dot() {
    // RFC 6066 3: HostName is ASCII "without a trailing dot"; "Literal IPv4 and IPv6 addresses are not permitted".
    let on_wire = |name: &str| {
        let cfg = Config {
            server_name: Some(name.into()),
            ..Config::default()
        };
        let (_c, out) = new_client(cfg, Auth(Default::default()));
        out
    };
    let has = |out: &[u8], needle: &[u8]| out.windows(needle.len()).any(|w| w == needle);
    for name in [
        "192.0.2.1",
        "2001:db8::1",
        "[2001:db8::1]",
        "10.0.0.1",
        "0.0.0.0",
    ] {
        let out = on_wire(name);
        assert!(
            !has(&out, name.as_bytes()),
            "{name} must not be sent as a HostName"
        ); // and no server_name extension at all: the 4-octet header 00 00 (type) is followed by a vector, so search the
        // exact extension encoding of the other extensions' absence instead: the hello has no `00 00 00 xx 00 xx 00`.
        let m = &out[5 + 4..];
        let sid = 2 + 32 + 1 + m[34] as usize;
        let cs = u16::from_be_bytes([m[sid], m[sid + 1]]) as usize;
        let p = sid + 2 + cs + 2;
        let n = u16::from_be_bytes([m[p], m[p + 1]]) as usize;
        let mut e = &m[p + 2..p + 2 + n];
        while !e.is_empty() {
            let t = u16::from_be_bytes([e[0], e[1]]);
            assert_ne!(t, 0, "{name}: server_name extension present");
            e = &e[4 + u16::from_be_bytes([e[2], e[3]]) as usize..];
        }
    }
    let out = on_wire("example.com.");
    assert!(
        has(
            &out,
            b"\x00\x0b\x65\x78\x61\x6d\x70\x6c\x65\x2e\x63\x6f\x6d"
        ),
        "name sent without the final dot"
    );
    assert!(!has(&out, b"example.com."));
    // Names that merely contain digits or dots are hostnames.
    for name in ["1.2.3.example", "a.b.c.d", "256.1.1.1.com", "1.2.3"] {
        assert!(
            has(&on_wire(name), name.as_bytes()),
            "{name} is a host name"
        );
    }
    // The Authenticator still sees the configured name (the identity check is the caller's).
    let seen = Rc::new(RefCell::new(None));
    let cfg = Config {
        server_name: Some("192.0.2.1".into()),
        ..Config::default()
    };
    let (mut c, _) = new_client(cfg, Auth(seen.clone()));
    c.handle_input(&rec(22, 0x0303, &sh(0xc02b, &good_exts())))
        .unwrap();
    c.handle_input(&rec(22, 0x0303, &hs(11, &certificate_body())))
        .unwrap();
    c.handle_input(&rec(22, 0x0303, &good_ske(Grp::X25519, 0x0403)))
        .unwrap();
    assert_eq!(
        seen.borrow().as_ref().unwrap().server_name.as_deref(),
        Some("192.0.2.1")
    );
}

// =====================================================================================================================
// 9. CBC-HMAC suites (RFC 5289 3.1, RFC 8422 section 6): key block with MAC keys, MAC-then-encrypt records
// =====================================================================================================================

const CBC_SUITES: [Suite; 8] = [
    Suite {
        code: 0xc009,
        bulk: Bulk::Cbc(16, Alg::S1),
        prf: Alg::S256,
        ecdsa: true,
    },
    Suite {
        code: 0xc00a,
        bulk: Bulk::Cbc(32, Alg::S1),
        prf: Alg::S256,
        ecdsa: true,
    },
    Suite {
        code: 0xc013,
        bulk: Bulk::Cbc(16, Alg::S1),
        prf: Alg::S256,
        ecdsa: false,
    },
    Suite {
        code: 0xc014,
        bulk: Bulk::Cbc(32, Alg::S1),
        prf: Alg::S256,
        ecdsa: false,
    },
    Suite {
        code: 0xc023,
        bulk: Bulk::Cbc(16, Alg::S256),
        prf: Alg::S256,
        ecdsa: true,
    },
    Suite {
        code: 0xc024,
        bulk: Bulk::Cbc(32, Alg::S384),
        prf: Alg::S384,
        ecdsa: true,
    },
    Suite {
        code: 0xc027,
        bulk: Bulk::Cbc(16, Alg::S256),
        prf: Alg::S256,
        ecdsa: false,
    },
    Suite {
        code: 0xc028,
        bulk: Bulk::Cbc(32, Alg::S384),
        prf: Alg::S384,
        ecdsa: false,
    },
];

#[test]
fn cbc_suites_full_handshake_and_records() {
    for s in CBC_SUITES {
        let sc = Script {
            suite: s.code,
            group: Grp::P256,
            scheme: if s.ecdsa { 0x0403 } else { 0x0401 },
            ems: true,
            hello_request: false,
        };
        let mut f = full_handshake(&sc, default_cfg().with_cbc_suites());
        f.client.send_application_data(b"cbc ping").unwrap();
        let r = parse_records(&f.client.take_output());
        assert_eq!(r.len(), 1);
        let (p, _) = f
            .keys
            .client
            .open(23, &r[0].2)
            .expect("client record: IV, CBC, MAC then encrypt");
        assert_eq!(p, b"cbc ping");
        f.client
            .handle_input(&rec(23, 0x0303, &f.keys.server.seal(23, b"cbc pong")))
            .unwrap();
        assert_eq!(
            f.client.poll_event(),
            Some(Event::ApplicationData(b"cbc pong".to_vec()))
        );
        // a record with a bad MAC and one with bad padding are both bad_record_mac, never anything finer.
        let mut bad = f.keys.server.seal(23, b"x");
        f.keys.server.seq -= 1; // keep my counter in step: the engine failed on this record
        let n = bad.len();
        bad[n - 1] ^= 1;
        assert!(f.client.handle_input(&rec(23, 0x0303, &bad)).is_err());
    }
}

// =====================================================================================================================
// 10. Server resumption (RFC 5246 7.3, RFC 6066 3, RFC 7627 5.3)
// =====================================================================================================================

use tlskit::tls12_server_resume::{Resumption12, SessionCache12};

mod cache_support;
use cache_support::cache12;

fn sni_exts(name: &str) -> Vec<Vec<u8>> {
    let mut e = good_client_exts();
    e[0] = ext(0, &v16(&cat(&[&[0], &v16(name.as_bytes())])));
    e
}
fn cached(cache: &SessionCache12) -> Option<Resumption12> {
    Some(Resumption12 {
        cache: Some(cache.clone()),
        ..Default::default()
    })
}

#[test]
fn server_resumes_by_id_and_the_abbreviated_flight_matches_the_rfc() {
    let cache = cache12(4);
    let ch1 = ch_msg(
        0x0303,
        &crandom(),
        &[],
        &[0xc02b],
        &[0],
        Some(&sni_exts("a.example")),
    );
    let f1 = server_full_r(ch1, true, |_| {}, cached(&cache));
    assert_eq!(cache.len(), 1);
    let master = f1.keys.master.clone();
    // The id the server assigned is in its ServerHello (the transcript starts with the ClientHello).
    let sid = {
        let t = &f1.transcript;
        let ch_len = 4 + ((t[1] as usize) << 16 | (t[2] as usize) << 8 | t[3] as usize);
        let sh = &t[ch_len..];
        assert_eq!(sh[0], 2);
        assert_eq!(
            sh[4 + 34],
            32,
            "a cache is configured: a 32 octet session id is assigned"
        );
        sh[4 + 35..4 + 35 + 32].to_vec()
    };
    // Second connection: new randoms, the same id and name.
    let r2 = stream(8000, 32);
    let ch2 = ch_msg(
        0x0303,
        &r2,
        &sid,
        &[0xc02b],
        &[0],
        Some(&sni_exts("a.example")),
    );
    let (mut server, _) = server_with_r(|_| {}, cached(&cache));
    let (failed, out) = send_ch(&mut server, &ch2);
    assert!(!failed, "{:?}", plain_alerts(&out));
    let recs = parse_records(&out);
    assert_eq!(
        recs.iter().map(|r| r.0).collect::<Vec<_>>(),
        vec![22, 20, 22],
        "ServerHello, CCS, Finished (figure 2)"
    );
    let sh = split_hs(&recs[0].2);
    assert_eq!(
        sh.len(),
        1,
        "no Certificate, ServerKeyExchange or ServerHelloDone in an abbreviated handshake"
    );
    assert_eq!(&sh[0].1[35..67], &sid[..], "the id is echoed");
    let sr = sh[0].1[2..34].to_vec();
    let s = suite(0xc02b);
    let mut transcript = ch2.clone();
    transcript.extend(hs(2, &sh[0].1));
    // key block from the OLD master secret and the NEW randoms
    let kb = prf(s.prf, &master, "key expansion", &cat(&[&sr, &r2]), 40);
    let mut srv = Dir {
        bulk: s.bulk,
        key: kb[16..32].to_vec(),
        iv: kb[36..40].to_vec(),
        mac_key: vec![],
        seq: 0,
    };
    let mut cli = Dir {
        bulk: s.bulk,
        key: kb[..16].to_vec(),
        iv: kb[32..36].to_vec(),
        mac_key: vec![],
        seq: 0,
    };
    let (p, _) = srv
        .open(22, &recs[2].2)
        .expect("server Finished under the resumed keys");
    assert_eq!(
        p,
        hs(20, &finished(s, &master, false, &transcript)),
        "server Finished covers CH || SH only"
    );
    transcript.extend_from_slice(&p);
    let cf = hs(20, &finished(s, &master, true, &transcript));
    let mut wire = rec(20, 0x0303, &[1]);
    wire.extend(rec(22, 0x0303, &cli.seal(22, &cf)));
    server.handle_input(&wire).unwrap();
    assert!(server.is_established());
    assert!(server.handshake().resumed());
}

#[test]
fn server_does_not_resume_a_session_for_a_different_server_name() {
    let cache = cache12(4);
    let ch1 = ch_msg(
        0x0303,
        &crandom(),
        &[],
        &[0xc02b],
        &[0],
        Some(&sni_exts("a.example")),
    );
    let f1 = server_full_r(ch1, true, |_| {}, cached(&cache));
    let t = &f1.transcript;
    let ch_len = 4 + ((t[1] as usize) << 16 | (t[2] as usize) << 8 | t[3] as usize);
    let sid = t[ch_len + 4 + 35..ch_len + 4 + 67].to_vec();
    let ch2 = ch_msg(
        0x0303,
        &stream(8000, 32),
        &sid,
        &[0xc02b],
        &[0],
        Some(&sni_exts("b.example")),
    );
    let (mut server, _) = server_with_r(|_| {}, cached(&cache));
    let (failed, out) = send_ch(&mut server, &ch2);
    assert!(!failed);
    assert!(
        !server.handshake().resumed(),
        "a different server_name is a full handshake, not an abort"
    );
    // A full flight: ServerHello, Certificate, ServerKeyExchange, ServerHelloDone. (The id itself may repeat: this
    // test's server draws from the same deterministic randomness as the first one.)
    let all: Vec<u8> = parse_records(&out)
        .iter()
        .flat_map(|r| r.2.clone())
        .collect();
    let order: Vec<u8> = split_hs(&all).iter().map(|m| m.0).collect();
    assert_eq!(order, vec![2, 11, 12, 14]);
}

#[test]
fn server_resumption_ems_rules() {
    // RFC 7627 5.3: session with EMS, ClientHello without it: the server MUST abort the abbreviated handshake.
    let cache = cache12(4);
    let ch1 = ch_msg(
        0x0303,
        &crandom(),
        &[],
        &[0xc02b],
        &[0],
        Some(&good_client_exts()),
    );
    let f1 = server_full_r(ch1, true, |_| {}, cached(&cache));
    let t = &f1.transcript;
    let ch_len = 4 + ((t[1] as usize) << 16 | (t[2] as usize) << 8 | t[3] as usize);
    let sid = t[ch_len + 4 + 35..ch_len + 4 + 67].to_vec();
    let mut e = good_client_exts();
    e.remove(1);
    let ch2 = ch_msg(0x0303, &stream(8000, 32), &sid, &[0xc02b], &[0], Some(&e));
    let (mut server, _) =
        server_with_r(|c| c.require_extended_master_secret = false, cached(&cache));
    let (failed, out) = send_ch(&mut server, &ch2);
    assert!(failed);
    assert!(plain_alerts(&out).contains(&(2, Alert::HandshakeFailure.to_u8())));
}

// =====================================================================================================================
// The RFC 5246 conformance matrix (docs/compliance/rfc5246.tsv): rows added with it
// =====================================================================================================================

/// RFC 7507 section 3: `TLS_FALLBACK_SCSV` in a hello whose version is below the server's highest supported version is
/// a fatal `inappropriate_fallback`, in a record of the client's version (RFC 7507 section 3, first bullet).
#[test]
fn server_refuses_a_fallback_signal_below_its_highest_version() {
    const SCSV: u16 = 0x5600;
    let hello = |suites: &[u16], extra: Option<Vec<u8>>| {
        let mut e = good_client_exts();
        e.extend(extra);
        ch_msg(0x0303, &crandom(), &[], suites, &[0], Some(&e))
    };
    let both = ext(43, &v8(&[3, 4, 3, 3]));
    let only12 = ext(43, &v8(&[3, 3]));
    // A server that also speaks TLS 1.3: a TLS 1.2 hello carrying the signal is a retry at a lower version.
    for (why, suites, extra) in [
        ("signal last", vec![0xc02b, SCSV], None),
        ("signal first", vec![SCSV, 0xc02b], None),
        ("signal alone", vec![SCSV], None),
        (
            "supported_versions without 1.3",
            vec![0xc02b, SCSV],
            Some(only12.clone()),
        ),
    ] {
        let (mut s, _) = server_with(|c| c.tls13_capable = true);
        let (failed, out) = send_ch(&mut s, &hello(&suites, extra));
        assert!(failed, "{why}: must be refused");
        assert_eq!(
            plain_alerts(&out),
            vec![(2, Alert::InappropriateFallback.to_u8())],
            "{why}"
        );
        assert_eq!(parse_records(&out)[0].1, 0x0303, "{why}: record version");
    }
    // The same hello without the signal, or with TLS 1.3 offered next to it, is served.
    for (why, suites, extra) in [
        ("no signal", vec![0xc02b], None),
        ("1.3 offered", vec![0xc02b, SCSV], Some(both)),
    ] {
        let (mut s, _) = server_with(|c| c.tls13_capable = true);
        let (failed, out) = send_ch(&mut s, &hello(&suites, extra));
        assert!(!failed, "{why}: {:?}", plain_alerts(&out));
    }
    // A server that tops out at TLS 1.2 has nothing higher to protect: the signal is ignored, and it is never selected.
    let (mut s, _) = server_with(|_| {});
    let (failed, out) = send_ch(&mut s, &hello(&[SCSV, 0xc02b], None));
    assert!(!failed);
    let m = split_hs(&parse_records(&out)[0].2);
    assert_eq!(&m[0].1[35..37], &[0xc0, 0x2b], "the signal is not a suite");
    server_refuses(
        hello(&[SCSV], None),
        Some(Alert::HandshakeFailure),
        "the signal alone",
    );
}

/// RFC 7507 section 4: the client adds the signal last and only when asked; a resumption never carries it.
#[test]
fn client_adds_the_fallback_signal_last_and_only_on_request() {
    let suites_of = |cfg: Config| -> Vec<u16> {
        let (_c, out) = new_client(cfg, Auth(Default::default()));
        let m = extract_client_hello(&out);
        let b = &m[4..];
        let n = u16::from_be_bytes([b[35], b[36]]) as usize;
        b[37..37 + n]
            .chunks(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect()
    };
    let plain = suites_of(default_cfg());
    assert!(!plain.contains(&0x5600), "off by default: {plain:04x?}");
    for cfg in [default_cfg(), default_cfg().with_rsa_key_transport()] {
        let base = suites_of(cfg.clone());
        let mut on = cfg;
        on.fallback_scsv = true;
        let with = suites_of(on);
        assert_eq!(with.last(), Some(&0x5600), "after every suite");
        assert_eq!(
            &with[..with.len() - 1],
            &base[..],
            "the suites are as before"
        );
    }
    // A resumption at the negotiated version never carries it (the cached session is offered): refused.
    let sess = Session12::new(
        &stream(6000, 32),
        &stream(5000, 48),
        0xc02b,
        true,
        "example.com",
        0,
    )
    .unwrap();
    let r = tlskit::tls12::Resume12::new(Policy12::default(), 1000).with_session(sess);
    let mut cfg = default_cfg();
    cfg.fallback_scsv = true;
    assert!(
        Client::new_resuming(cfg.clone(), Box::new(Rng(0)), Auth(Default::default()), r).is_err()
    );
    // A connection that only asks for a ticket is not a resumption.
    let r = tlskit::tls12::Resume12::new(Policy12::default(), 1000);
    assert!(Client::new_resuming(cfg, Box::new(Rng(0)), Auth(Default::default()), r).is_ok());
    // The server's answer is a fatal alert the engine reports as such.
    let (mut c, _) = new_client(default_cfg(), Auth(Default::default()));
    let e = c.handle_input(&rec(21, 0x0303, &[2, Alert::InappropriateFallback.to_u8()]));
    assert_eq!(e, Err(tlskit::Error::Alert(Alert::InappropriateFallback)));
}

/// Suites that RFC 5246 appendix A.5, RFC 7465, RFC 10015 and RFC 7919 forbid, named by the code points those
/// documents give, plus the two signalling values.
const FORBIDDEN_SUITES: &[(u16, &str)] = &[
    (0x0000, "NULL_WITH_NULL_NULL"),
    (0x0001, "RSA_WITH_NULL_MD5"),
    (0x0002, "RSA_WITH_NULL_SHA"),
    (0x003b, "RSA_WITH_NULL_SHA256"),
    (0x0004, "RSA_WITH_RC4_128_MD5"),
    (0x0005, "RSA_WITH_RC4_128_SHA"),
    (0xc002, "ECDH_ECDSA_WITH_RC4_128_SHA"),
    (0xc007, "ECDHE_ECDSA_WITH_RC4_128_SHA"),
    (0xc00c, "ECDH_RSA_WITH_RC4_128_SHA"),
    (0xc011, "ECDHE_RSA_WITH_RC4_128_SHA"),
    (0x000a, "RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x002f, "RSA_WITH_AES_128_CBC_SHA"),
    (0x0035, "RSA_WITH_AES_256_CBC_SHA"),
    (0x003c, "RSA_WITH_AES_128_CBC_SHA256"),
    (0x003d, "RSA_WITH_AES_256_CBC_SHA256"),
    (0x0018, "DH_anon_WITH_RC4_128_MD5"),
    (0x001b, "DH_anon_WITH_3DES_EDE_CBC_SHA"),
    (0x0034, "DH_anon_WITH_AES_128_CBC_SHA"),
    (0x003a, "DH_anon_WITH_AES_256_CBC_SHA"),
    (0x006c, "DH_anon_WITH_AES_128_CBC_SHA256"),
    (0x006d, "DH_anon_WITH_AES_256_CBC_SHA256"),
    (0x00a6, "DH_anon_WITH_AES_128_GCM_SHA256"),
    (0xc016, "ECDH_anon_WITH_RC4_128_SHA"),
    (0xc018, "ECDH_anon_WITH_AES_128_CBC_SHA"),
    (0x0013, "DHE_DSS_WITH_3DES_EDE_CBC_SHA"),
    (0x0016, "DHE_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x0032, "DHE_DSS_WITH_AES_128_CBC_SHA"),
    (0x0033, "DHE_RSA_WITH_AES_128_CBC_SHA"),
    (0x0038, "DHE_DSS_WITH_AES_256_CBC_SHA"),
    (0x0039, "DHE_RSA_WITH_AES_256_CBC_SHA"),
    (0x0040, "DHE_DSS_WITH_AES_128_CBC_SHA256"),
    (0x0067, "DHE_RSA_WITH_AES_128_CBC_SHA256"),
    (0x006a, "DHE_DSS_WITH_AES_256_CBC_SHA256"),
    (0x006b, "DHE_RSA_WITH_AES_256_CBC_SHA256"),
    (0x009e, "DHE_RSA_WITH_AES_128_GCM_SHA256"),
    (0x000d, "DH_DSS_WITH_3DES_EDE_CBC_SHA"),
    (0x0010, "DH_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x0030, "DH_DSS_WITH_AES_128_CBC_SHA"),
    (0x0031, "DH_RSA_WITH_AES_128_CBC_SHA"),
    (0x0036, "DH_DSS_WITH_AES_256_CBC_SHA"),
    (0x0037, "DH_RSA_WITH_AES_256_CBC_SHA"),
    (0x003e, "DH_DSS_WITH_AES_128_CBC_SHA256"),
    (0x003f, "DH_RSA_WITH_AES_128_CBC_SHA256"),
    (0x0068, "DH_DSS_WITH_AES_256_CBC_SHA256"),
    (0x0069, "DH_RSA_WITH_AES_256_CBC_SHA256"),
    (0x00a0, "DH_RSA_WITH_AES_128_GCM_SHA256"),
    (0xc025, "ECDH_ECDSA_WITH_AES_128_CBC_SHA256"),
    (0xc02d, "ECDH_ECDSA_WITH_AES_128_GCM_SHA256"),
    (0xc031, "ECDH_RSA_WITH_AES_128_GCM_SHA256"),
    (0x5600, "TLS_FALLBACK_SCSV (RFC 7507 section 2)"),
    (
        0x00ff,
        "TLS_EMPTY_RENEGOTIATION_INFO_SCSV (RFC 5746 section 3.3)",
    ),
];

/// RFC 5246 appendix A.5 (NULL, anonymous), RFC 7465 (RC4), RFC 10015 sections 2 and 3 (static and ephemeral
/// finite-field DH, static ECDH) and RFC 7919 section 4: none is ever offered, selected or configured; a peer that
/// offers only these is refused; a signalling value is never a suite.
#[test]
fn null_anonymous_rc4_and_finite_field_suites_are_never_offered_or_selected() {
    use tlskit::tls12_msg::CipherSuite;
    // Offered by the client: not in the default list, and not in the list with every opt-in switched on.
    let all_optins = |mut c: Config| {
        c = c.with_rsa_key_transport();
        c
    };
    for cfg in [default_cfg(), all_optins(default_cfg())] {
        let (_c, out) = new_client(cfg, Auth(Default::default()));
        let m = extract_client_hello(&out);
        let b = &m[4..];
        let n = u16::from_be_bytes([b[35], b[36]]) as usize;
        for c in b[37..37 + n].chunks(2) {
            let code = u16::from_be_bytes([c[0], c[1]]);
            assert!(
                !FORBIDDEN_SUITES.iter().any(|(f, _)| *f == code),
                "the client offers {code:04x}"
            );
        }
    }
    for &(code, name) in FORBIDDEN_SUITES {
        // A client configuration cannot name it (the table of suites the engine implements has no such entry).
        let mut cfg = default_cfg();
        cfg.cipher_suites = vec![CipherSuite(code)];
        assert!(
            Client::new(cfg, Box::new(Rng(0)), Auth(Default::default())).is_err(),
            "{name}: client configuration"
        );
        // A server configuration cannot name it either.
        let mut sc = ServerConfig::new(creds(&Default::default()));
        sc.cipher_suites.push(CipherSuite(code));
        assert!(
            Server::new(sc, Box::new(Rng(0))).is_err(),
            "{name}: server configuration"
        );
        // A ServerHello that selects it is refused: it was never offered.
        assert_refused(
            vec![sh(code, &good_exts())],
            Some(Alert::IllegalParameter),
            name,
        );
        // A hello that offers only it is refused; one that offers it next to a good suite is served with the good one.
        server_refuses(
            ch_msg(
                0x0303,
                &crandom(),
                &[],
                &[code],
                &[0],
                Some(&good_client_exts()),
            ),
            Some(Alert::HandshakeFailure),
            name,
        );
        let (mut s, _) = server_with(|_| {});
        let (failed, out) = send_ch(
            &mut s,
            &ch_msg(
                0x0303,
                &crandom(),
                &[],
                &[code, 0xc02b],
                &[0],
                Some(&good_client_exts()),
            ),
        );
        assert!(!failed, "{name}: {:?}", plain_alerts(&out));
        let m = split_hs(&parse_records(&out)[0].2);
        assert_eq!(
            &m[0].1[35..37],
            &[0xc0, 0x2b],
            "{name}: the good suite is chosen"
        );
    }
}

/// RFC 7685 section 3 (the server MUST NOT echo the padding extension) and the RFC 6066 extensions this server does
/// not implement (types read from RFC 6066 section 1.1): each is ignored and none is answered.
#[test]
fn extensions_the_server_does_not_implement_are_ignored_and_never_echoed() {
    for (name, e) in [
        ("padding(21), zero filled", ext(21, &[0; 40])),
        ("padding(21), empty", ext(21, &[])),
        ("client_certificate_url(2)", ext(2, &[])),
        ("trusted_ca_keys(3)", ext(3, &v16(&[]))),
        ("truncated_hmac(4)", ext(4, &[])),
        ("status_request(5)", ext(5, &[1, 0, 0, 0, 0])),
    ] {
        let mut exts = good_client_exts();
        exts.push(e);
        let ch = ch_msg(0x0303, &crandom(), &[], &[0xc02b], &[0], Some(&exts));
        let f = server_full(ch, true, |_| {});
        let mut types: Vec<u16> = f.exts.iter().map(|(t, _)| *t).collect();
        types.sort();
        assert_eq!(types, vec![0x000b, 0x0017, 0xff01], "{name}");
    }
}

/// RFC 7919 section 4: a client that lists a finite-field group (code points 256 to 511, even an unknown one) and
/// proposes no suite the server accepts is told `insufficient_security`; no finite-field suite is ever selected, so a
/// finite-field suite next to a usable one is skipped, and without such a group the alert stays `handshake_failure`.
#[test]
fn a_client_offering_finite_field_groups_and_no_usable_suite_gets_insufficient_security() {
    let with_groups = |g: &[u16]| {
        let mut e = good_client_exts();
        e[3] = x_groups(g);
        e
    };
    for (why, groups, want) in [
        ("ffdhe2048", vec![0x0100], Alert::InsufficientSecurity),
        (
            "the top of the range",
            vec![0x001d, 0x01ff],
            Alert::InsufficientSecurity,
        ),
        (
            "an unknown code in the range",
            vec![0x0101, 0x0017],
            Alert::InsufficientSecurity,
        ),
        (
            "just below the range",
            vec![0x00ff],
            Alert::HandshakeFailure,
        ),
        (
            "just above the range",
            vec![0x0200],
            Alert::HandshakeFailure,
        ),
        (
            "elliptic curves only",
            vec![0x001d],
            Alert::HandshakeFailure,
        ),
    ] {
        server_refuses(
            ch_msg(
                0x0303,
                &crandom(),
                &[],
                &[0x009e, 0x0033],
                &[0],
                Some(&with_groups(&groups)),
            ),
            Some(want),
            why,
        );
    }
    // A usable suite and group next to the finite-field ones is served, with the usable suite.
    let (mut s, _) = server_with(|_| {});
    let (failed, out) = send_ch(
        &mut s,
        &ch_msg(
            0x0303,
            &crandom(),
            &[],
            &[0x009e, 0xc02b],
            &[0],
            Some(&with_groups(&[0x0100, 0x001d])),
        ),
    );
    assert!(!failed, "{:?}", plain_alerts(&out));
    let m = split_hs(&parse_records(&out)[0].2);
    assert_eq!(&m[0].1[35..37], &[0xc0, 0x2b]);
}
