//! The TLS 1.2 server (a test peer) against the crate's own TLS 1.2 client over in-memory queues, and against an
//! independent scripted client that derives every secret with a test-local `P_hash`. Sources and mutation checks
//! are in `docs/notes/tls12-server.md`.

// Test code: pedantic style lints add noise without catching defects here; the library is held to the full table.
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::nonminimal_bool,
    clippy::format_collect
)]

mod common;
mod tls12_support;

use common::{sha256, sha384};
use tls12_support::{
    ECDSA_P256_SHA256, ECDSA_P384_SHA384, ECDSA256_SECRET, ECDSA384_SECRET, P256, P384,
    RSA_PKCS1_SHA256, RSA_PKCS1_SHA384, SUITES, TestAuth, X25519, chain, hash_by, hs, random,
    rsa_private, rsa_public, split, suite_lens, suite_sha384, tls_prf,
};
use tlskit::auth::SignatureScheme;
use tlskit::ecdsa;
use tlskit::record::{
    ContentType, HandshakeBuffer, Tls12Protection, Tls12Receiver, Tls12Sender, Tls12WriteKeys,
};
use tlskit::rsa::HashAlg;
use tlskit::tls12::{Client, Config, DOWNGRADE_TLS12, Event, Output};
use tlskit::tls12_msg::{CipherSuite, NamedGroup};
use tlskit::tls12_server::{Credential, Server, ServerConfig, ServerHandshake, Signer, SignerKind};
use tlskit::{Alert, Error, p256, p384, x25519};

// ---- test signers and credentials ---------------------------------------------------------------------------------

struct HmacT {
    bits: u32,
}

impl ecdsa::Hmac for HmacT {
    fn output_len(&self) -> usize {
        (self.bits / 8) as usize
    }
    fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        use tlskit::hmac::Hmac;
        use tlskit::sha2::{Sha256, Sha384};
        if self.bits == 256 {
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

type SignLog = std::sync::Arc<std::sync::Mutex<Vec<(u16, Vec<u8>)>>>;

/// Signs with the fixed test keys over `ecdsa::sign_deterministic` and the RSA private key helpers.
struct TestSigner {
    kind: SignerKind,
    schemes: Vec<SignatureScheme>,
    fail: bool,
    log: SignLog,
}

impl TestSigner {
    fn new(kind: SignerKind, schemes: &[u16]) -> Self {
        Self {
            kind,
            schemes: schemes.iter().map(|s| SignatureScheme(*s)).collect(),
            fail: false,
            log: std::sync::Arc::default(),
        }
    }
    fn p256() -> Self {
        Self::new(SignerKind::Ecdsa, &[ECDSA_P256_SHA256])
    }
    fn p384() -> Self {
        Self::new(SignerKind::Ecdsa, &[ECDSA_P384_SHA384])
    }
    fn rsa() -> Self {
        Self::new(SignerKind::Rsa, &[RSA_PKCS1_SHA256, RSA_PKCS1_SHA384])
    }
}

impl Signer for TestSigner {
    fn kind(&self) -> SignerKind {
        self.kind
    }
    fn schemes(&self) -> &[SignatureScheme] {
        &self.schemes
    }
    fn sign(&mut self, scheme: SignatureScheme, content: &[u8]) -> tlskit::Result<Vec<u8>> {
        self.log.lock().unwrap().push((scheme.0, content.to_vec()));
        if self.fail {
            return Err(Error::Invalid("signer refuses"));
        }
        match scheme.0 {
            ECDSA_P256_SHA256 => {
                let sk = p256::SecretKey::from_bytes(&ECDSA256_SECRET).unwrap();
                let raw =
                    ecdsa::p256::sign_deterministic(&sk, &sha256(content), &HmacT { bits: 256 })?;
                Ok(ecdsa::p256::encode_der(&raw)?)
            }
            ECDSA_P384_SHA384 => {
                let sk = p384::SecretKey::from_bytes(&ECDSA384_SECRET).unwrap();
                let raw =
                    ecdsa::p384::sign_deterministic(&sk, &sha384(content), &HmacT { bits: 384 })?;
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

fn rsa_chain() -> Vec<Vec<u8>> {
    vec![b"\x30\x05rsa!!".to_vec()]
}

fn ecdsa_cred() -> Credential {
    Credential::ecdhe(chain(), Box::new(TestSigner::p256()))
}

fn rsa_cred() -> Credential {
    Credential::ecdhe(rsa_chain(), Box::new(TestSigner::rsa()))
        .with_rsa_decryption_key(rsa_private())
}

fn both_creds() -> ServerConfig {
    ServerConfig::new(vec![ecdsa_cred(), rsa_cred()])
}

fn engine(cfg: ServerConfig) -> ServerHandshake {
    ServerHandshake::new(cfg, random(0x5e)).unwrap()
}

// ---- the real client against the real server, over records ----------------------------------------------------------

fn client_config(suite: u16, group: u16) -> Config {
    Config {
        server_name: Some("example.test".into()),
        cipher_suites: vec![CipherSuite(suite)],
        groups: vec![NamedGroup(group)],
        ..Config::default()
    }
}

/// Moves octets between the two ends until both are silent, delivering `chunk` octets at a time. The first error
/// from either end is returned after the alert (if any) has been delivered to the other end.
fn pump(c: &mut Client<TestAuth>, s: &mut Server, chunk: usize) -> Result<(), Error> {
    let mut first = None;
    for _ in 0..50 {
        let from_c = c.take_output();
        let from_s = s.take_output();
        if from_c.is_empty() && from_s.is_empty() {
            break;
        }
        for p in from_c.chunks(chunk) {
            if let Err(e) = s.handle_input(p) {
                first.get_or_insert(e);
            }
        }
        for p in from_s.chunks(chunk) {
            if let Err(e) = c.handle_input(p) {
                first.get_or_insert(e);
            }
        }
    }
    first.map_or(Ok(()), Err)
}

fn app_data(e: &mut impl FnMut() -> Option<Event>) -> Vec<u8> {
    let mut v = Vec::new();
    while let Some(ev) = e() {
        if let Event::ApplicationData(d) = ev {
            v.extend(d);
        }
    }
    v
}

#[test]
fn loopback_every_suite_group_and_signer() {
    // The closing of the M7 "client against server" rows: every AEAD suite, every group, ECDSA and RSA
    // authentication, octets delivered in pieces of every size that matters.
    for (suite, name) in SUITES {
        for group in [X25519, P256, P384] {
            for chunk in [1usize, 13, 100_000] {
                let mut client =
                    Client::new(client_config(suite, group), random(3), TestAuth::default())
                        .unwrap();
                let mut server = Server::new(both_creds(), random(9)).unwrap();
                pump(&mut client, &mut server, chunk).unwrap();
                assert!(
                    client.is_established() && server.is_established(),
                    "{name} {group:#x}"
                );
                let h = server.handshake();
                assert_eq!(h.cipher_suite(), Some(CipherSuite(suite)));
                assert_eq!(h.group(), Some(NamedGroup(group)));
                assert!(h.extended_master_secret() && h.secure_renegotiation());
                assert_eq!(h.client_server_name(), Some("example.test"));
                assert_eq!(client.handshake().cipher_suite(), Some(CipherSuite(suite)));
                // The client authenticated the right credential: chain and a verified signature.
                let call = &client.authenticator().calls[0];
                let want = if matches!(suite, 0xc02b | 0xc02c | 0xcca9) {
                    chain()
                } else {
                    rsa_chain()
                };
                assert_eq!(call.chain, want, "{name}");
                // Application data both ways, a message over the record limit, then close_notify.
                client.send_application_data(b"ping").unwrap();
                let big = vec![0x5au8; 40_000];
                server.send_application_data(&big).unwrap();
                pump(&mut client, &mut server, chunk).unwrap();
                assert_eq!(app_data(&mut || server.poll_event()), b"ping");
                assert_eq!(app_data(&mut || client.poll_event()), big);
                assert_eq!(server.poll_event(), None);
                client.close().unwrap();
                pump(&mut client, &mut server, chunk).unwrap();
                assert_eq!(server.poll_event(), Some(Event::Closed));
                assert_eq!(client.poll_event(), Some(Event::Closed));
                assert!(server.is_closed() && client.is_closed());
            }
        }
    }
}

#[test]
fn p384_signer_and_scheme_choice() {
    // A P-384 credential signs with ecdsa_secp384r1_sha384 and the client verifies it with the P-384 key.
    let signer = TestSigner::p384();
    let log = signer.log.clone();
    let cfg = ServerConfig::new(vec![Credential::ecdhe(chain(), Box::new(signer))]);
    let mut client =
        Client::new(client_config(0xc02c, P384), random(3), TestAuth::default()).unwrap();
    let mut server = Server::new(cfg, random(9)).unwrap();
    pump(&mut client, &mut server, 1000).unwrap();
    assert_eq!(
        server.handshake().signature_scheme(),
        Some(SignatureScheme(ECDSA_P384_SHA384))
    );
    assert_eq!(client.authenticator().calls[0].scheme, ECDSA_P384_SHA384);
    // The signer was handed exactly what the client verified: client_random || server_random || params.
    assert_eq!(log.lock().unwrap().len(), 1);
    assert_eq!(
        log.lock().unwrap()[0].1,
        client.authenticator().calls[0].content
    );
}

// ---- an independent scripted client ----------------------------------------------------------------------------------

/// A ClientHello written for this test only, so the server's reader does not share a bug with the crate's encoder.
#[derive(Clone)]
struct Spec {
    version: u16,
    random: [u8; 32],
    sid: Vec<u8>,
    suites: Vec<u16>,
    comps: Vec<u8>,
    exts: Vec<(u16, Vec<u8>)>,
    ext_block: bool,
}

fn v16(b: &[u8]) -> Vec<u8> {
    let mut v = (b.len() as u16).to_be_bytes().to_vec();
    v.extend_from_slice(b);
    v
}

fn v8(b: &[u8]) -> Vec<u8> {
    let mut v = vec![b.len() as u8];
    v.extend_from_slice(b);
    v
}

const SNI: u16 = 0;
const GROUPS: u16 = 10;
const POINTS: u16 = 11;
const SIGALGS: u16 = 13;
const SUPPORTED_VERSIONS: u16 = 43;
const EMS: u16 = 0x0017;
const RENEG: u16 = 0xff01;

impl Spec {
    fn new(suite: u16, group: u16) -> Self {
        Self {
            version: 0x0303,
            random: [0xc1; 32],
            sid: vec![],
            suites: vec![suite],
            comps: vec![0],
            exts: vec![
                (SNI, v16(&[&[0u8][..], &v16(b"example.test")].concat())),
                (EMS, vec![]),
                (RENEG, v8(&[])),
                (GROUPS, v16(&group.to_be_bytes())),
                (POINTS, v8(&[0])),
                (
                    SIGALGS,
                    v16(&[0x04, 0x03, 0x05, 0x03, 0x04, 0x01, 0x05, 0x01]),
                ),
            ],
            ext_block: true,
        }
    }
    fn set(mut self, t: u16, d: &[u8]) -> Self {
        self.exts.retain(|(x, _)| *x != t);
        self.exts.push((t, d.to_vec()));
        self
    }
    fn without(mut self, t: u16) -> Self {
        self.exts.retain(|(x, _)| *x != t);
        self
    }
    fn body(&self) -> Vec<u8> {
        let mut b = self.version.to_be_bytes().to_vec();
        b.extend_from_slice(&self.random);
        b.extend(v8(&self.sid));
        let s: Vec<u8> = self.suites.iter().flat_map(|s| s.to_be_bytes()).collect();
        b.extend(v16(&s));
        b.extend(v8(&self.comps));
        if self.ext_block {
            let e: Vec<u8> = self
                .exts
                .iter()
                .flat_map(|(t, d)| [t.to_be_bytes().to_vec(), v16(d)].concat())
                .collect();
            b.extend(v16(&e));
        }
        b
    }
    fn msg(&self) -> Vec<u8> {
        hs(1, &self.body())
    }
}

/// The server's flight, parsed by a reader written for this test.
#[derive(Debug)]
struct Flight {
    version: u16,
    random: Vec<u8>,
    sid: Vec<u8>,
    suite: u16,
    comp: u8,
    exts: Vec<(u16, Vec<u8>)>,
    certs: Vec<Vec<u8>>,
    ske: Option<Ske>,
    types: Vec<u8>,
}

#[derive(Debug)]
struct Ske {
    group: u16,
    point: Vec<u8>,
    params: Vec<u8>,
    scheme: u16,
    sig: Vec<u8>,
}

fn u16_at(b: &[u8], i: usize) -> u16 {
    u16::from_be_bytes([b[i], b[i + 1]])
}

fn parse_flight(msgs: &[Vec<u8>]) -> Flight {
    let types: Vec<u8> = msgs.iter().map(|m| m[0]).collect();
    let (t, b) = split(&msgs[0]);
    assert_eq!(t, 2);
    let sl = usize::from(b[34]);
    let mut i = 35 + sl;
    let suite = u16_at(b, i);
    let comp = b[i + 2];
    i += 3;
    let mut exts = Vec::new();
    if i < b.len() {
        let el = usize::from(u16_at(b, i));
        i += 2;
        assert_eq!(b.len(), i + el);
        while i < b.len() {
            let l = usize::from(u16_at(b, i + 2));
            exts.push((u16_at(b, i), b[i + 4..i + 4 + l].to_vec()));
            i += 4 + l;
        }
    }
    let mut certs = Vec::new();
    let (t, c) = split(&msgs[1]);
    assert_eq!(t, 11);
    let total = (usize::from(c[0]) << 16) | (usize::from(c[1]) << 8) | usize::from(c[2]);
    assert_eq!(total + 3, c.len());
    let mut j = 3;
    while j < c.len() {
        let l = (usize::from(c[j]) << 16) | (usize::from(c[j + 1]) << 8) | usize::from(c[j + 2]);
        certs.push(c[j + 3..j + 3 + l].to_vec());
        j += 3 + l;
    }
    let ske = msgs.get(2).filter(|m| m[0] == 12).map(|m| {
        let (_, k) = split(m);
        assert_eq!(k[0], 3);
        let pl = usize::from(k[3]);
        let params = k[..4 + pl].to_vec();
        let scheme = u16_at(k, 4 + pl);
        let sl = usize::from(u16_at(k, 6 + pl));
        assert_eq!(k.len(), 8 + pl + sl);
        Ske {
            group: u16_at(k, 1),
            point: k[4..4 + pl].to_vec(),
            params,
            scheme,
            sig: k[8 + pl..].to_vec(),
        }
    });
    Flight {
        version: u16_at(b, 0),
        random: b[2..34].to_vec(),
        sid: b[35..35 + sl].to_vec(),
        suite,
        comp,
        exts,
        certs,
        ske,
        types,
    }
}

struct Session {
    spec: Spec,
    flight: Vec<Vec<u8>>,
    f: Flight,
    transcript: Vec<u8>,
}

fn handshake_msgs(outs: Vec<Output>) -> Vec<Vec<u8>> {
    outs.into_iter()
        .map(|o| match o {
            Output::Handshake(m) => m,
            other => panic!("unexpected output {other:?}"),
        })
        .collect()
}

fn start(server: &mut ServerHandshake, spec: &Spec) -> Result<Session, Error> {
    let hello = spec.msg();
    let flight = handshake_msgs(server.handle_handshake(&hello)?);
    let mut transcript = hello;
    for m in &flight {
        transcript.extend_from_slice(m);
    }
    let f = parse_flight(&flight);
    Ok(Session {
        spec: spec.clone(),
        flight,
        f,
        transcript,
    })
}

/// The client's ephemeral share and the shared secret with the server's point.
fn ecdh(group: u16, server_point: &[u8]) -> (Vec<u8>, Vec<u8>) {
    match group {
        X25519 => {
            let sk = x25519::SecretKey::from_random_octets([0x66; 32]);
            let peer: [u8; 32] = server_point.try_into().unwrap();
            let z = x25519::diffie_hellman(&sk, &peer).unwrap();
            (sk.public_key().to_vec(), z.as_bytes().to_vec())
        }
        P256 => {
            let sk = p256::SecretKey::from_bytes(&[0x21; 32]).unwrap();
            let peer = p256::PublicKey::from_sec1_uncompressed(server_point).unwrap();
            let z = p256::ecdh(&sk, &peer).unwrap();
            (
                sk.public_key().to_sec1_uncompressed().to_vec(),
                z.as_bytes().to_vec(),
            )
        }
        P384 => {
            let sk = p384::SecretKey::from_bytes(&[0x22; 48]).unwrap();
            let peer = p384::PublicKey::from_sec1_uncompressed(server_point).unwrap();
            let z = p384::ecdh(&sk, &peer).unwrap();
            (
                sk.public_key().to_sec1_uncompressed().to_vec(),
                z.as_bytes().to_vec(),
            )
        }
        _ => panic!("group"),
    }
}

struct Keys {
    master: Vec<u8>,
    client_write: (Vec<u8>, Vec<u8>),
    server_write: (Vec<u8>, Vec<u8>),
}

impl Session {
    fn sha384(&self) -> bool {
        suite_sha384(self.f.suite)
    }
    fn ems(&self) -> bool {
        self.f.exts.iter().any(|(t, _)| *t == EMS)
    }
    fn is_rsa_transport(&self) -> bool {
        matches!(self.f.suite, 0x009c | 0x009d)
    }
    /// A correct ClientKeyExchange body and the premaster secret it carries.
    fn honest_cke(&self) -> (Vec<u8>, Vec<u8>) {
        if self.is_rsa_transport() {
            let mut pms = vec![3u8, 3];
            pms.extend((0..46).map(|i| (i * 5 + 1) as u8));
            return (self.rsa_cke(&pms), pms);
        }
        let ske = self.f.ske.as_ref().unwrap();
        let (public, z) = ecdh(ske.group, &ske.point);
        (v8(&public), z)
    }
    fn rsa_cke(&self, pms: &[u8]) -> Vec<u8> {
        let ps: Vec<u8> = (0..128 - pms.len() - 3)
            .map(|i| (i % 250 + 1) as u8)
            .collect();
        v16(&rsa_public().encrypt_pkcs1_v15(pms, &ps).unwrap())
    }
    fn keys(&self, pms: &[u8], transcript_through_cke: &[u8]) -> Keys {
        let s = self.sha384();
        let master = if self.ems() {
            let sh = hash_by(s, transcript_through_cke);
            tls_prf(s, pms, b"extended master secret", &sh, 48)
        } else {
            let seed = [&self.spec.random[..], &self.f.random[..]].concat();
            tls_prf(s, pms, b"master secret", &seed, 48)
        };
        let (k, v) = suite_lens(self.f.suite);
        let seed = [&self.f.random[..], &self.spec.random[..]].concat();
        let kb = tls_prf(s, &master, b"key expansion", &seed, 2 * k + 2 * v);
        Keys {
            client_write: (kb[..k].to_vec(), kb[2 * k..2 * k + v].to_vec()),
            server_write: (kb[k..2 * k].to_vec(), kb[2 * k + v..].to_vec()),
            master,
        }
    }
    fn verify(&self, keys: &Keys, label: &[u8], transcript: &[u8]) -> Vec<u8> {
        let s = self.sha384();
        tls_prf(s, &keys.master, label, &hash_by(s, transcript), 12)
    }
}

/// Runs the honest client side to the server's Finished at message level. Returns the session, the keys the client
/// derived independently, the final outputs of the server and the transcript.
fn complete(server: &mut ServerHandshake, spec: &Spec) -> (Session, Keys, Vec<Output>) {
    let s = start(server, spec).unwrap();
    let (cke_body, pms) = s.honest_cke();
    let cke = hs(16, &cke_body);
    assert!(server.handle_handshake(&cke).unwrap().is_empty());
    let mut t = s.transcript.clone();
    t.extend_from_slice(&cke);
    let keys = s.keys(&pms, &t);
    let mut outs = server.handle_change_cipher_spec(&[1]).unwrap();
    assert!(matches!(outs.as_slice(), [Output::ReadKeys(_)]));
    let Output::ReadKeys(read) = outs.remove(0) else {
        unreachable!()
    };
    assert_eq!(
        (read.key(), read.fixed_iv()),
        (&keys.client_write.0[..], &keys.client_write.1[..])
    );
    let fin = hs(20, &s.verify(&keys, b"client finished", &t));
    let outs = server.handle_handshake(&fin).unwrap();
    let mut t2 = t;
    t2.extend_from_slice(&fin);
    let want_fin = hs(20, &s.verify(&keys, b"server finished", &t2));
    match outs.as_slice() {
        [
            Output::ChangeCipherSpec,
            Output::WriteKeys(w),
            Output::Handshake(f),
            Output::Established,
        ] => {
            assert_eq!(
                (w.key(), w.fixed_iv()),
                (&keys.server_write.0[..], &keys.server_write.1[..])
            );
            assert_eq!(f, &want_fin);
        }
        other => panic!("unexpected finish {other:?}"),
    }
    assert!(server.accepts_application_data());
    (s, keys, outs)
}

fn expect_fail(server: &mut ServerHandshake, r: Result<impl std::fmt::Debug, Error>, alert: Alert) {
    assert!(r.is_err(), "expected a failure with {alert:?}, got {r:?}");
    assert_eq!(server.take_alert(), Some(alert), "{r:?}");
    assert!(server.is_closed());
    assert!(!server.accepts_application_data());
    // Fatal: every later call is an error.
    assert!(
        server
            .handle_handshake(&Spec::new(0xc02b, X25519).msg())
            .is_err()
    );
    assert!(server.handle_change_cipher_spec(&[1]).is_err());
}

// ---- the flight ----------------------------------------------------------------------------------------------------------

#[test]
fn server_flight_contents_and_signature() {
    for (suite, name) in SUITES {
        for group in [X25519, P256, P384] {
            let mut server = engine(both_creds());
            let s = start(&mut server, &Spec::new(suite, group)).unwrap();
            let f = &s.f;
            assert_eq!(f.types, vec![2, 11, 12, 14], "{name}");
            assert_eq!(
                (f.version, f.sid.len(), f.suite, f.comp),
                (0x0303, 0, suite, 0)
            );
            assert_eq!(f.random.len(), 32);
            // Extensions: extended_master_secret (empty), renegotiation_info (ff 01 00 01 00), ec_point_formats [0]
            // because the client sent it; nothing else (RFC 5246 section 7.4.1.4: only what was offered).
            let mut ids: Vec<u16> = f.exts.iter().map(|(t, _)| *t).collect();
            ids.sort();
            assert_eq!(ids, vec![POINTS, EMS, RENEG]);
            for (t, d) in &f.exts {
                match *t {
                    EMS => assert!(d.is_empty()),
                    RENEG => assert_eq!(d, &[0]),
                    POINTS => assert_eq!(d, &[1, 0]),
                    _ => unreachable!(),
                }
            }
            let want = if matches!(suite, 0xc02b | 0xc02c | 0xcca9) {
                chain()
            } else {
                rsa_chain()
            };
            assert_eq!(f.certs, want, "{name}");
            let (t, done) = split(&s.flight[3]);
            assert_eq!((t, done.len()), (14, 0));
            // The ServerKeyExchange: named curve, a validated point, the scheme, a signature over
            // client_random || server_random || params that verifies independently.
            let ske = f.ske.as_ref().unwrap();
            assert_eq!(ske.group, group);
            assert_eq!(ske.params[..3], [3, (group >> 8) as u8, group as u8]);
            let content = [&s.spec.random[..], &f.random[..], &ske.params[..]].concat();
            match ske.scheme {
                ECDSA_P256_SHA256 => {
                    let pk = p256::SecretKey::from_bytes(&ECDSA256_SECRET)
                        .unwrap()
                        .public_key();
                    ecdsa::p256::verify_der(&pk, &sha256(&content), &ske.sig).unwrap();
                    // A swapped-randoms content must not verify.
                    let bad = [&f.random[..], &s.spec.random[..], &ske.params[..]].concat();
                    assert!(ecdsa::p256::verify_der(&pk, &sha256(&bad), &ske.sig).is_err());
                }
                RSA_PKCS1_SHA256 => {
                    rsa_public()
                        .verify_pkcs1_v15(HashAlg::Sha256, &sha256(&content), &ske.sig)
                        .unwrap();
                }
                other => panic!("scheme {other:#x}"),
            }
            match group {
                X25519 => assert_eq!(ske.point.len(), 32),
                P256 => {
                    assert_eq!((ske.point.len(), ske.point[0]), (65, 4));
                    p256::PublicKey::from_sec1_uncompressed(&ske.point).unwrap();
                }
                _ => {
                    assert_eq!((ske.point.len(), ske.point[0]), (97, 4));
                    p384::PublicKey::from_sec1_uncompressed(&ske.point).unwrap();
                }
            }
            // The extension list of the ServerHello is exactly what was offered: without ec_point_formats in the
            // ClientHello none is sent.
            let mut server = engine(both_creds());
            let s = start(&mut server, &Spec::new(suite, group).without(POINTS)).unwrap();
            assert!(s.f.exts.iter().all(|(t, _)| *t != POINTS));
        }
    }
}

#[test]
fn independent_key_derivation_and_finished() {
    // The scripted client derives the premaster (from its own ECDH), master secret (classic and extended), key block
    // and both Finished values with a test-local P_hash; the server must agree byte for byte.
    for (suite, _) in SUITES {
        for group in [X25519, P256, P384] {
            for ems in [true, false] {
                let mut cfg = both_creds();
                cfg.require_extended_master_secret = false;
                let mut server = engine(cfg);
                let mut spec = Spec::new(suite, group);
                if !ems {
                    spec = spec.without(EMS);
                }
                let (s, _, _) = complete(&mut server, &spec);
                assert_eq!(s.ems(), ems);
                assert_eq!(server.extended_master_secret(), ems);
            }
        }
    }
}

#[test]
fn extended_master_secret_policy() {
    // Without the extension in the ClientHello: handshake_failure by default (RFC 7627 section 5.2 permits it).
    let mut server = engine(both_creds());
    let r = server.handle_handshake(&Spec::new(0xc02b, X25519).without(EMS).msg());
    expect_fail(&mut server, r, Alert::HandshakeFailure);
    // With the flag off the handshake continues and the ServerHello must not carry the extension; the master
    // secret is the classic one (checked in independent_key_derivation_and_finished).
    let mut cfg = both_creds();
    cfg.require_extended_master_secret = false;
    let mut server = engine(cfg);
    let s = start(&mut server, &Spec::new(0xc02b, X25519).without(EMS)).unwrap();
    assert!(s.f.exts.iter().all(|(t, _)| *t != EMS));
    assert!(!server.extended_master_secret());
    // With the extension, and the flag off, it is still negotiated.
    let mut cfg = both_creds();
    cfg.require_extended_master_secret = false;
    let mut server = engine(cfg);
    let s = start(&mut server, &Spec::new(0xc02b, X25519)).unwrap();
    assert!(s.f.exts.iter().any(|(t, d)| *t == EMS && d.is_empty()));
    // A non-empty extension is a decode error.
    let mut server = engine(both_creds());
    let r = server.handle_handshake(&Spec::new(0xc02b, X25519).set(EMS, &[0]).msg());
    expect_fail(&mut server, r, Alert::DecodeError);
}

// ---- selection --------------------------------------------------------------------------------------------------------

fn selected(cfg: ServerConfig, spec: &Spec) -> Result<Session, (Error, Option<Alert>)> {
    let mut server = engine(cfg);
    start(&mut server, spec).map_err(|e| (e, server.take_alert()))
}

#[test]
fn selection_rules() {
    // Nothing in common: handshake_failure.
    for spec in [
        Spec::new(0x1301, X25519),
        Spec::new(0x002f, X25519),
        Spec::new(0xc013, X25519),
    ] {
        let (_, a) = selected(both_creds(), &spec).err().unwrap();
        assert_eq!(a, Some(Alert::HandshakeFailure));
    }
    // Unknown suites are skipped, known ones used (RFC 5246 section 7.4.1.2).
    let mut spec = Spec::new(0x1301, X25519);
    spec.suites = vec![0x1301, 0x00ff, 0xc02f];
    assert_eq!(selected(both_creds(), &spec).unwrap().f.suite, 0xc02f);
    // The server's order wins, not the client's.
    let mut spec = Spec::new(0xc02f, X25519);
    spec.suites = vec![0xc030, 0xc02f, 0xc02b];
    assert_eq!(selected(both_creds(), &spec).unwrap().f.suite, 0xc02b);
    let mut cfg = both_creds();
    cfg.cipher_suites = vec![CipherSuite(0xc030), CipherSuite(0xc02b)];
    assert_eq!(selected(cfg, &spec).unwrap().f.suite, 0xc030);
    // A suite needs a credential of its kind: an RSA-only server skips ECDSA suites, an ECDSA-only server RSA ones.
    let mut spec = Spec::new(0xc02b, X25519);
    spec.suites = vec![0xc02b, 0xc02f];
    let only_rsa = ServerConfig::new(vec![rsa_cred()]);
    assert_eq!(selected(only_rsa, &spec).unwrap().f.suite, 0xc02f);
    let only_ecdsa = ServerConfig::new(vec![ecdsa_cred()]);
    assert_eq!(selected(only_ecdsa, &spec).unwrap().f.suite, 0xc02b);
    let only_rsa = ServerConfig::new(vec![rsa_cred()]);
    let (_, a) = selected(only_rsa, &Spec::new(0xc02b, X25519))
        .err()
        .unwrap();
    assert_eq!(a, Some(Alert::HandshakeFailure));
    // Groups: the server's preference among the client's; none in common is handshake_failure; no
    // supported_groups extension means no ECDHE suite (RFC 8422 section 5.1).
    let mut spec = Spec::new(0xc02b, X25519).set(GROUPS, &v16(&[0, 24, 0, 23, 0, 29]));
    assert_eq!(
        selected(both_creds(), &spec).unwrap().f.ske.unwrap().group,
        X25519
    );
    let mut cfg = both_creds();
    cfg.groups = vec![NamedGroup::SECP384R1, NamedGroup::X25519];
    assert_eq!(selected(cfg, &spec).unwrap().f.ske.unwrap().group, P384);
    // A finite-field group in the list (0x0100 is ffdhe2048) and no acceptable suite: insufficient_security (RFC 7919
    // section 4); without the finite-field group the same hello is handshake_failure.
    spec = Spec::new(0xc02b, X25519).set(GROUPS, &v16(&[0, 25, 0x01, 0x00]));
    let (_, a) = selected(both_creds(), &spec).err().unwrap();
    assert_eq!(a, Some(Alert::InsufficientSecurity));
    spec = Spec::new(0xc02b, X25519).set(GROUPS, &v16(&[0, 25]));
    let (_, a) = selected(both_creds(), &spec).err().unwrap();
    assert_eq!(a, Some(Alert::HandshakeFailure));
    let (_, a) = selected(both_creds(), &Spec::new(0xc02b, X25519).without(GROUPS))
        .err()
        .unwrap();
    assert_eq!(a, Some(Alert::HandshakeFailure));
    // Signature schemes: the signer's first scheme that the client listed; none listed is handshake_failure; an
    // absent extension means {sha1, rsa} or {sha1, ecdsa}, which these signers cannot produce.
    let both = Spec::new(0xc02f, X25519).set(SIGALGS, &v16(&[0x05, 0x01, 0x04, 0x01]));
    assert_eq!(
        selected(both_creds(), &both).unwrap().f.ske.unwrap().scheme,
        RSA_PKCS1_SHA256
    );
    let only384 = Spec::new(0xc02f, X25519).set(SIGALGS, &v16(&[0x05, 0x01]));
    assert_eq!(
        selected(both_creds(), &only384)
            .unwrap()
            .f
            .ske
            .unwrap()
            .scheme,
        RSA_PKCS1_SHA384
    );
    for spec in [
        Spec::new(0xc02f, X25519).set(SIGALGS, &v16(&[0x08, 0x07])),
        Spec::new(0xc02f, X25519).set(SIGALGS, &v16(&[0x04, 0x03])),
        Spec::new(0xc02b, X25519).set(SIGALGS, &v16(&[0x04, 0x01])),
        Spec::new(0xc02f, X25519).without(SIGALGS),
        Spec::new(0xc02b, X25519).without(SIGALGS),
    ] {
        let (_, a) = selected(both_creds(), &spec).err().unwrap();
        assert_eq!(a, Some(Alert::HandshakeFailure));
    }
    // Several credentials of one kind: the first whose signer fits the client's schemes.
    let p384_first = ServerConfig::new(vec![
        Credential::ecdhe(vec![b"\x30\x01a".to_vec()], Box::new(TestSigner::p384())),
        ecdsa_cred(),
    ]);
    let spec = Spec::new(0xc02b, X25519).set(SIGALGS, &v16(&[0x04, 0x03]));
    let s = selected(p384_first, &spec).unwrap();
    assert_eq!(
        (s.f.certs, s.f.ske.unwrap().scheme),
        (chain(), ECDSA_P256_SHA256)
    );
    // renegotiation_info: answered for the extension or for the SCSV, absent otherwise.
    let s = selected(both_creds(), &Spec::new(0xc02b, X25519)).unwrap();
    assert!(s.f.exts.iter().any(|(t, d)| *t == RENEG && d == &[0]));
    let mut spec = Spec::new(0xc02b, X25519).without(RENEG);
    assert!(
        selected(both_creds(), &spec)
            .unwrap()
            .f
            .exts
            .iter()
            .all(|(t, _)| *t != RENEG)
    );
    spec.suites = vec![0x00ff, 0xc02b];
    assert!(
        selected(both_creds(), &spec)
            .unwrap()
            .f
            .exts
            .iter()
            .any(|(t, d)| *t == RENEG && d == &[0])
    );
    // A client version above 1.2 is served at 1.2; server_name is not echoed; an unknown extension is ignored.
    let mut spec = Spec::new(0xc02b, X25519).set(0x7a7a, &[1, 2, 3]);
    spec.version = 0x0304;
    let s = selected(both_creds(), &spec).unwrap();
    assert_eq!(s.f.version, 0x0303);
    assert!(s.f.exts.iter().all(|(t, _)| *t != SNI && *t != 0x7a7a));
    // A session id is not resumed: the ServerHello's is empty.
    let mut spec = Spec::new(0xc02b, X25519);
    spec.sid = vec![7; 32];
    assert!(selected(both_creds(), &spec).unwrap().f.sid.is_empty());
}

// ---- ClientHello validation ---------------------------------------------------------------------------------------------

#[test]
fn client_hello_validation() {
    let base = || Spec::new(0xc02b, X25519);
    let cases: Vec<(&str, Spec, Alert)> = vec![
        (
            "version 1.1",
            {
                let mut s = base();
                s.version = 0x0302;
                s
            },
            Alert::ProtocolVersion,
        ),
        (
            "supported_versions without 1.2",
            base().set(SUPPORTED_VERSIONS, &v8(&[3, 4])),
            Alert::ProtocolVersion,
        ),
        (
            "no null compression",
            {
                let mut s = base();
                s.comps = vec![1];
                s
            },
            Alert::IllegalParameter,
        ),
        (
            "empty compression list",
            {
                let mut s = base();
                s.comps = vec![];
                s
            },
            Alert::DecodeError,
        ),
        (
            "session id over 32",
            {
                let mut s = base();
                s.sid = vec![1; 33];
                s
            },
            Alert::DecodeError,
        ),
        (
            "no suites",
            {
                let mut s = base();
                s.suites = vec![];
                s
            },
            Alert::DecodeError,
        ),
        ("odd suite list", base(), Alert::DecodeError),
        (
            "empty server name list",
            base().set(SNI, &v16(&[])),
            Alert::DecodeError,
        ),
        (
            "two host names",
            base().set(
                SNI,
                &v16(&[&[0u8][..], &v16(b"a"), &[0u8][..], &v16(b"b")].concat()),
            ),
            Alert::IllegalParameter,
        ),
        (
            "empty host name",
            base().set(SNI, &v16(&[&[0u8][..], &v16(b"")].concat())),
            Alert::DecodeError,
        ),
        (
            "trailing octets in server_name",
            base().set(
                SNI,
                &[&v16(&[&[0u8][..], &v16(b"a")].concat())[..], &[9u8][..]].concat(),
            ),
            Alert::DecodeError,
        ),
        (
            "odd groups",
            base().set(GROUPS, &v16(&[0, 29, 0])),
            Alert::DecodeError,
        ),
        (
            "empty groups",
            base().set(GROUPS, &v16(&[])),
            Alert::DecodeError,
        ),
        (
            "point formats without 0",
            base().set(POINTS, &v8(&[1])),
            Alert::IllegalParameter,
        ),
        (
            "empty point formats",
            base().set(POINTS, &v8(&[])),
            Alert::DecodeError,
        ),
        (
            "odd signature algorithms",
            base().set(SIGALGS, &v16(&[4, 3, 4])),
            Alert::DecodeError,
        ),
        (
            "empty signature algorithms",
            base().set(SIGALGS, &v16(&[])),
            Alert::DecodeError,
        ),
        (
            "non-empty renegotiation_info",
            base().set(RENEG, &v8(&[1, 2])),
            Alert::HandshakeFailure,
        ),
        (
            "renegotiation_info with trailing octet",
            base().set(RENEG, &[0, 0]),
            Alert::DecodeError,
        ),
        (
            "duplicate EMS",
            {
                let mut s = base();
                s.exts.push((EMS, vec![]));
                s
            },
            Alert::IllegalParameter,
        ),
        (
            "duplicate unknown extension",
            {
                let mut s = base();
                s.exts.push((0x7a7a, vec![]));
                s.exts.push((0x7a7a, vec![1]));
                s
            },
            Alert::IllegalParameter,
        ),
        (
            "duplicate supported_groups",
            {
                let mut s = base();
                s.exts.push((GROUPS, v16(&[0, 23])));
                s
            },
            Alert::IllegalParameter,
        ),
    ];
    for (name, spec, alert) in cases {
        let mut server = engine(both_creds());
        let mut msg = spec.msg();
        if name == "odd suite list" {
            // Cut one octet out of the suite list and fix the lengths so only the list is odd.
            let mut s = base();
            s.suites = vec![0xc02b];
            let mut b = s.body();
            let at = 2 + 32 + 1; // the suite list length
            b[at + 1] = 1;
            b.remove(at + 2);
            msg = hs(1, &b);
        }
        let r = server.handle_handshake(&msg);
        let _ = name;
        assert!(r.is_err(), "{name}");
        assert_eq!(server.take_alert(), Some(alert), "{name}");
        assert!(server.is_closed(), "{name}");
    }
    // supported_versions that lists 1.2 is fine, and so is a ClientHello without an extension block when the
    // extended master secret is not required and a (not ECDHE) RSA suite is allowed.
    let s = selected(
        both_creds(),
        &base().set(SUPPORTED_VERSIONS, &v8(&[3, 4, 3, 3])),
    )
    .unwrap();
    assert_eq!(s.f.version, 0x0303);
    // Octets after the extension block.
    let mut server = engine(both_creds());
    let mut m = base().body();
    m.push(0);
    let r = server.handle_handshake(&hs(1, &m));
    expect_fail(&mut server, r, Alert::DecodeError);
    // A ClientHello with no extension block at all (a legacy client) is structurally fine; it then fails selection
    // for want of the extended master secret, or, with that not required, of any group.
    let mut s = base();
    s.ext_block = false;
    let mut server = engine(both_creds());
    let r = server.handle_handshake(&s.msg());
    expect_fail(&mut server, r, Alert::HandshakeFailure);
    let mut cfg = both_creds();
    cfg.require_extended_master_secret = false;
    let mut server = engine(cfg);
    let r = server.handle_handshake(&s.msg());
    expect_fail(&mut server, r, Alert::HandshakeFailure);
    // An empty extension block likewise.
    let mut s = base();
    s.exts.clear();
    let mut server = engine(both_creds());
    let r = server.handle_handshake(&s.msg());
    expect_fail(&mut server, r, Alert::HandshakeFailure);
}

#[test]
fn client_hello_truncated_at_every_length() {
    let spec = Spec::new(0xc02b, X25519);
    let body = spec.body();
    let mut no_ext = spec.clone();
    no_ext.ext_block = false;
    let boundary = no_ext.body().len();
    for n in 0..body.len() {
        let mut server = engine(both_creds());
        let r = server.handle_handshake(&hs(1, &body[..n]));
        assert!(r.is_err(), "truncation to {n} was accepted");
        let want = if n == boundary {
            Alert::HandshakeFailure
        } else {
            Alert::DecodeError
        };
        assert_eq!(server.take_alert(), Some(want), "truncated to {n}");
    }
    // The header itself: every cut of the whole message.
    let msg = spec.msg();
    for n in 0..msg.len() {
        let mut server = engine(both_creds());
        assert!(
            server.handle_handshake(&msg[..n]).is_err(),
            "message cut to {n}"
        );
    }
    // The untouched message is accepted.
    assert!(engine(both_creds()).handle_handshake(&msg).is_ok());
}

// ---- ClientKeyExchange -------------------------------------------------------------------------------------------------

fn at_cke(suite: u16, group: u16) -> (ServerHandshake, Session) {
    let mut server = engine(both_creds());
    let s = start(&mut server, &Spec::new(suite, group)).unwrap();
    (server, s)
}

#[test]
fn client_key_exchange_validation() {
    // X25519.
    let bad_x: Vec<(&str, Vec<u8>, Alert)> = vec![
        ("empty point", v8(&[]), Alert::DecodeError),
        ("31 octets", v8(&[7; 31]), Alert::IllegalParameter),
        ("33 octets", v8(&[7; 33]), Alert::IllegalParameter),
        (
            "all-zero share (zero shared secret)",
            v8(&[0; 32]),
            Alert::IllegalParameter,
        ),
        (
            "trailing octet",
            [v8(&[9; 32]), vec![0]].concat(),
            Alert::DecodeError,
        ),
        (
            "length longer than the body",
            vec![40, 1, 2, 3],
            Alert::DecodeError,
        ),
        ("no body", vec![], Alert::DecodeError),
    ];
    for (name, body, alert) in bad_x {
        let (mut server, _) = at_cke(0xc02b, X25519);
        let r = server.handle_handshake(&hs(16, &body));
        assert!(r.is_err(), "{name}");
        assert_eq!(server.take_alert(), Some(alert), "{name}");
    }
    // P-256 and P-384: structure and point validation.
    for group in [P256, P384] {
        let (_, s) = at_cke(0xc02b, group);
        let (honest, _) = s.honest_cke();
        let point = honest[1..].to_vec();
        let n = point.len();
        let mut off_curve = point.clone();
        off_curve[n - 1] ^= 1;
        let mut compressed = point[..1 + (n - 1) / 2].to_vec();
        compressed[0] = 2;
        let mut bad_form = point.clone();
        bad_form[0] = 6;
        let mut infinity = vec![0u8];
        let cases: Vec<(&str, Vec<u8>, Alert)> = vec![
            (
                "point off the curve",
                v8(&off_curve),
                Alert::IllegalParameter,
            ),
            ("compressed point", v8(&compressed), Alert::IllegalParameter),
            ("hybrid form octet", v8(&bad_form), Alert::IllegalParameter),
            ("point at infinity", v8(&infinity), Alert::IllegalParameter),
            ("short by one", v8(&point[..n - 1]), Alert::IllegalParameter),
            (
                "long by one",
                v8(&[point.clone(), vec![0]].concat()),
                Alert::IllegalParameter,
            ),
            ("empty", v8(&[]), Alert::DecodeError),
            (
                "trailing octet",
                [v8(&point), vec![0]].concat(),
                Alert::DecodeError,
            ),
        ];
        infinity.clear();
        for (name, body, alert) in cases {
            let (mut server, _) = at_cke(0xc02b, group);
            let r = server.handle_handshake(&hs(16, &body));
            assert!(r.is_err(), "{group:#x} {name}");
            assert_eq!(server.take_alert(), Some(alert), "{group:#x} {name}");
        }
        // The honest one passes.
        let (mut server, _) = at_cke(0xc02b, group);
        server.handle_handshake(&hs(16, &honest)).unwrap();
    }
}

#[test]
fn client_key_exchange_truncated_at_every_length() {
    for group in [X25519, P256, P384] {
        let (_, s) = at_cke(0xc02b, group);
        let (honest, _) = s.honest_cke();
        for n in 0..honest.len() {
            let (mut server, _) = at_cke(0xc02b, group);
            let r = server.handle_handshake(&hs(16, &honest[..n]));
            assert!(
                r.is_err(),
                "group {group:#x}, {n} of {} accepted",
                honest.len()
            );
            let a = server.take_alert();
            assert!(
                a == Some(Alert::DecodeError) || a == Some(Alert::IllegalParameter),
                "{a:?}"
            );
            assert!(server.is_closed());
        }
    }
    // RSA key transport: a cut ciphertext is a structure error, not a padding failure.
    let mut cfg = both_creds().with_rsa_key_transport();
    cfg.cipher_suites = vec![CipherSuite::RSA_AES_128_GCM_SHA256];
    let mut server = engine(cfg);
    let s = start(&mut server, &Spec::new(0x009c, X25519).without(GROUPS)).unwrap();
    let (honest, _) = s.honest_cke();
    for n in [0usize, 1, 2, 50, honest.len() - 1] {
        let mut cfg = both_creds().with_rsa_key_transport();
        cfg.cipher_suites = vec![CipherSuite::RSA_AES_128_GCM_SHA256];
        let mut server = engine(cfg);
        start(&mut server, &Spec::new(0x009c, X25519).without(GROUPS)).unwrap();
        let r = server.handle_handshake(&hs(16, &honest[..n]));
        assert!(r.is_err(), "RSA cut to {n}");
        assert_eq!(server.take_alert(), Some(Alert::DecodeError));
    }
}

// ---- RSA key transport ------------------------------------------------------------------------------------------------

fn rsa_server(suites: &[u16]) -> ServerHandshake {
    let mut cfg = both_creds().with_rsa_key_transport();
    cfg.cipher_suites = suites.iter().map(|s| CipherSuite(*s)).collect();
    engine(cfg)
}

fn rsa_spec(suite: u16) -> Spec {
    let mut s = Spec::new(suite, X25519).without(GROUPS).without(POINTS);
    s.suites = vec![suite];
    s
}

#[test]
fn rsa_key_transport_is_opt_in_and_never_alerts() {
    // Off by default: a configuration listing the suites without the flag is refused, and a server with the
    // flag off never selects them even though the client offers them first.
    let mut cfg = both_creds();
    cfg.cipher_suites.push(CipherSuite::RSA_AES_128_GCM_SHA256);
    assert!(ServerHandshake::new(cfg, random(1)).is_err());
    let mut server = engine(both_creds());
    let mut spec = Spec::new(0xc02b, X25519);
    spec.suites = vec![0x009c, 0x009d, 0xc02b];
    assert_eq!(start(&mut server, &spec).unwrap().f.suite, 0xc02b);
    let mut server = engine(both_creds());
    let r = server.handle_handshake(&rsa_spec(0x009c).msg());
    expect_fail(&mut server, r, Alert::HandshakeFailure);
    // With the flag the server prefers its own ECDHE suites (they are listed first) and uses RSA only when that
    // is all the client offers.
    let mut server = engine(both_creds().with_rsa_key_transport());
    let mut spec = Spec::new(0xc02b, X25519);
    spec.suites = vec![0x009c, 0xc02f];
    assert_eq!(start(&mut server, &spec).unwrap().f.suite, 0xc02f);
    // No SKE for RSA key transport, and no ec_point_formats in the ServerHello.
    let mut server = rsa_server(&[0x009c]);
    let s = start(&mut server, &rsa_spec(0x009c)).unwrap();
    assert_eq!(s.f.types, vec![2, 11, 14]);
    assert!(s.f.ske.is_none());
    assert_eq!(s.f.certs, rsa_chain());
    // Both RSA suites, with the independent derivation.
    for suite in [0x009c, 0x009d] {
        let mut server = rsa_server(&[suite]);
        complete(&mut server, &rsa_spec(suite));
    }
    // Every kind of defective premaster secret: no alert at the ClientKeyExchange; the handshake continues with a
    // random premaster secret and fails only at the Finished with decrypt_error (RFC 5246 section 7.4.7.1).
    let good = |s: &Session| {
        let mut pms = vec![3u8, 3];
        pms.extend((0..46).map(|i| i as u8));
        let _ = s;
        pms
    };
    // Each defect yields the ClientKeyExchange body and the premaster secret the client believes it sent.
    let defects: Vec<(&str, Box<dyn Fn(&Session) -> (Vec<u8>, Vec<u8>)>)> = vec![
        (
            "wrong version 3.2",
            Box::new(move |s| {
                let mut p = good(s);
                p[1] = 2;
                (s.rsa_cke(&p), p)
            }),
        ),
        (
            "wrong version 0.0",
            Box::new(move |s| {
                let mut p = good(s);
                p[0] = 0;
                p[1] = 0;
                (s.rsa_cke(&p), p)
            }),
        ),
        (
            "47 octets",
            Box::new(move |s| {
                let mut p = good(s);
                p.push(1);
                (s.rsa_cke(&p), p)
            }),
        ),
        (
            "47 octets with 0 inside",
            Box::new(move |s| {
                let mut p = good(s);
                p.insert(5, 0);
                (s.rsa_cke(&p), p)
            }),
        ),
        (
            "49 octets",
            Box::new(move |s| {
                let mut p = good(s);
                p.extend([1, 2]);
                (s.rsa_cke(&p), p)
            }),
        ),
        (
            "32 octets",
            Box::new(move |s| {
                let mut p = good(s);
                p.truncate(32);
                (s.rsa_cke(&p), p)
            }),
        ),
        (
            "ciphertext all zero",
            Box::new(move |s| (v16(&[0; 128]), good(s))),
        ),
        (
            "ciphertext all ff",
            Box::new(move |s| (v16(&[0xff; 128]), good(s))),
        ),
        (
            "ciphertext too short",
            Box::new(move |s| (v16(&[5; 127]), good(s))),
        ),
        (
            "ciphertext too long",
            Box::new(move |s| (v16(&[5; 129]), good(s))),
        ),
        (
            "ciphertext 1 octet",
            Box::new(move |s| (v16(&[5]), good(s))),
        ),
        ("ciphertext empty", Box::new(move |s| (v16(&[]), good(s)))),
    ];
    for (name, make) in defects {
        let mut server = rsa_server(&[0x009c]);
        let s = start(&mut server, &rsa_spec(0x009c)).unwrap();
        let (body, believed) = make(&s);
        let cke = hs(16, &body);
        let r = server.handle_handshake(&cke);
        assert!(
            r.is_ok(),
            "{name}: the ClientKeyExchange must not be refused: {r:?}"
        );
        assert!(server.take_alert().is_none(), "{name}");
        // Whatever premaster the client believes in, its Finished cannot match the server's random one.
        let mut t = s.transcript.clone();
        t.extend_from_slice(&cke);
        let keys = s.keys(&believed, &t);
        server.handle_change_cipher_spec(&[1]).unwrap();
        let fin = hs(20, &s.verify(&keys, b"client finished", &t));
        let r = server.handle_handshake(&fin);
        assert!(r.is_err(), "{name}");
        assert_eq!(server.take_alert(), Some(Alert::DecryptError), "{name}");
    }
    // The failures of the first construction are indistinguishable by the server's outputs: two different defects
    // yield different (random) secrets, so only the Finished tells. And the honest message is the control above.
}

#[test]
fn rsa_decrypt_checks_the_modulus_size_of_the_ciphertext() {
    // A well-formed ciphertext for the wrong key (a key of another size) is just a defective premaster: no alert at
    // the ClientKeyExchange.
    let other = common::gen_key(0x1234_5678, 1024, 65537);
    let pk = tlskit::rsa::RsaPublicKey::from_be_bytes(&other.n, &other.e).unwrap();
    let ps: Vec<u8> = (0..128 - 48 - 3).map(|i| (i % 200 + 1) as u8).collect();
    let mut pms = vec![3u8, 3];
    pms.extend([9u8; 46]);
    let ct = pk.encrypt_pkcs1_v15(&pms, &ps).unwrap();
    let mut server = rsa_server(&[0x009c]);
    start(&mut server, &rsa_spec(0x009c)).unwrap();
    assert!(server.handle_handshake(&hs(16, &v16(&ct))).is_ok());
    assert!(server.take_alert().is_none());
}

#[test]
fn rsa_key_transport_loopback_with_the_real_client() {
    for suite in [0x009cu16, 0x009d] {
        let mut ccfg = client_config(suite, X25519).with_rsa_key_transport();
        ccfg.cipher_suites = vec![CipherSuite(suite)];
        let mut client = Client::new(ccfg, random(3), TestAuth::default()).unwrap();
        let mut scfg = both_creds().with_rsa_key_transport();
        scfg.cipher_suites = vec![CipherSuite(suite)];
        let mut server = Server::new(scfg, random(4)).unwrap();
        pump(&mut client, &mut server, 64).unwrap();
        assert!(client.is_established() && server.is_established());
        assert_eq!(server.handshake().cipher_suite(), Some(CipherSuite(suite)));
        assert_eq!(server.handshake().group(), None);
        assert_eq!(server.poll_event(), Some(Event::HandshakeComplete));
        client.send_application_data(b"x").unwrap();
        pump(&mut client, &mut server, 64).unwrap();
        assert_eq!(
            server.poll_event(),
            Some(Event::ApplicationData(b"x".to_vec()))
        );
    }
    // A server without the flag refuses a client that offers only RSA key transport.
    let mut ccfg = client_config(0x009c, X25519).with_rsa_key_transport();
    ccfg.cipher_suites = vec![CipherSuite(0x009c)];
    let mut client = Client::new(ccfg, random(3), TestAuth::default()).unwrap();
    let mut server = Server::new(both_creds(), random(4)).unwrap();
    assert!(pump(&mut client, &mut server, 1000).is_err());
    assert!(server.is_closed() && client.is_closed());
}

// ---- Finished, ordering, failure ---------------------------------------------------------------------------------------------

fn at_finished() -> (ServerHandshake, Session, Keys, Vec<u8>) {
    let mut server = engine(both_creds());
    let s = start(&mut server, &Spec::new(0xc02b, X25519)).unwrap();
    let (body, pms) = s.honest_cke();
    let cke = hs(16, &body);
    server.handle_handshake(&cke).unwrap();
    let mut t = s.transcript.clone();
    t.extend_from_slice(&cke);
    let keys = s.keys(&pms, &t);
    server.handle_change_cipher_spec(&[1]).unwrap();
    (server, s, keys, t)
}

#[test]
fn finished_and_ordering_failures() {
    // A bad Finished: decrypt_error, and nothing is installed or sent.
    let (mut server, s, keys, t) = at_finished();
    let mut good = s.verify(&keys, b"client finished", &t);
    for i in 0..12 {
        let (mut server, ..) = at_finished();
        let mut bad = good.clone();
        bad[i] ^= 0x80;
        let r = server.handle_handshake(&hs(20, &bad));
        expect_fail(&mut server, r, Alert::DecryptError);
    }
    // The wrong label ("server finished"), a wrong transcript, a wrong length.
    let r = server.handle_handshake(&hs(20, &s.verify(&keys, b"server finished", &t)));
    expect_fail(&mut server, r, Alert::DecryptError);
    let (mut server, s2, keys2, t2) = at_finished();
    let mut t_short = t2.clone();
    t_short.pop();
    let r = server.handle_handshake(&hs(20, &s2.verify(&keys2, b"client finished", &t_short)));
    expect_fail(&mut server, r, Alert::DecryptError);
    for len in [0usize, 11, 13, 32] {
        let (mut server, ..) = at_finished();
        let mut b = good.clone();
        b.resize(len, 0);
        let r = server.handle_handshake(&hs(20, &b));
        expect_fail(&mut server, r, Alert::DecodeError);
    }
    // The correct one completes; a Finished repeated afterwards is unexpected.
    let (mut server, ..) = at_finished();
    let outs = server.handle_handshake(&hs(20, &good)).unwrap();
    assert!(matches!(outs.last(), Some(Output::Established)));
    let r = server.handle_handshake(&hs(20, &good));
    expect_fail(&mut server, r, Alert::UnexpectedMessage);
    good.clear();

    // Ordering. A Finished before the ChangeCipherSpec, a CCS before the ClientKeyExchange or twice, a CCS body
    // other than 1, a handshake message in the wrong state.
    let mut server = engine(both_creds());
    let s = start(&mut server, &Spec::new(0xc02b, X25519)).unwrap();
    let (body, pms) = s.honest_cke();
    let r = server.handle_change_cipher_spec(&[1]);
    expect_fail(&mut server, r, Alert::UnexpectedMessage);
    let mut server = engine(both_creds());
    let r = server.handle_change_cipher_spec(&[1]);
    expect_fail(&mut server, r, Alert::UnexpectedMessage);
    let mut server = engine(both_creds());
    start(&mut server, &Spec::new(0xc02b, X25519)).unwrap();
    server.handle_handshake(&hs(16, &body)).unwrap();
    let r = server.handle_handshake(&hs(20, &[0; 12]));
    expect_fail(&mut server, r, Alert::UnexpectedMessage);
    for bad in [&[2u8][..], &[][..], &[1, 1][..], &[0][..]] {
        let mut server = engine(both_creds());
        start(&mut server, &Spec::new(0xc02b, X25519)).unwrap();
        server.handle_handshake(&hs(16, &body)).unwrap();
        let r = server.handle_change_cipher_spec(bad);
        expect_fail(&mut server, r, Alert::IllegalParameter);
    }
    let mut server = engine(both_creds());
    start(&mut server, &Spec::new(0xc02b, X25519)).unwrap();
    server.handle_handshake(&hs(16, &body)).unwrap();
    server.handle_change_cipher_spec(&[1]).unwrap();
    let r = server.handle_change_cipher_spec(&[1]);
    expect_fail(&mut server, r, Alert::UnexpectedMessage);
    // Wrong messages in each state.
    for (state, msgs) in [
        (
            "start",
            vec![
                hs(16, &[1, 0]),
                hs(20, &[0; 12]),
                hs(11, &[0, 0, 0]),
                hs(14, &[]),
                hs(0, &[]),
                hs(2, &[]),
            ],
        ),
        (
            "after ClientHello",
            vec![
                Spec::new(0xc02b, X25519).msg(),
                hs(20, &[0; 12]),
                hs(11, &[0, 0, 0]),
                hs(15, &[]),
                hs(0, &[]),
            ],
        ),
    ] {
        for m in msgs {
            let mut server = engine(both_creds());
            if state != "start" {
                start(&mut server, &Spec::new(0xc02b, X25519)).unwrap();
            }
            let r = server.handle_handshake(&m);
            expect_fail(&mut server, r, Alert::UnexpectedMessage);
        }
    }
    // A header whose length disagrees with the body is a decode error.
    let mut server = engine(both_creds());
    let mut m = Spec::new(0xc02b, X25519).msg();
    m.push(0);
    let r = server.handle_handshake(&m);
    expect_fail(&mut server, r, Alert::DecodeError);
    let _ = pms;
}

#[test]
fn transcript_covers_the_right_messages() {
    // A client that leaves a message out of its Finished transcript (the ClientHello, a server message, the
    // ClientKeyExchange) or adds one is refused: the server hashes exactly ClientHello..ClientKeyExchange.
    let (_, s, keys, t) = at_finished();
    let cuts: Vec<(&str, Vec<u8>)> = vec![
        ("without the ClientHello", t[s.spec.msg().len()..].to_vec()),
        ("without the ServerHelloDone", {
            let mut v = t.clone();
            let n = s.flight[3].len();
            let cke_len = t.len() - s.transcript.len();
            v.drain(s.transcript.len() - n..s.transcript.len());
            let _ = cke_len;
            v
        }),
        ("without the ClientKeyExchange", s.transcript.clone()),
        (
            "with a repeated ClientHello",
            [s.spec.msg(), t.clone()].concat(),
        ),
    ];
    for (name, tr) in cuts {
        let (mut server, ..) = at_finished();
        let r = server.handle_handshake(&hs(20, &s.verify(&keys, b"client finished", &tr)));
        assert!(r.is_err(), "{name}");
        assert_eq!(server.take_alert(), Some(Alert::DecryptError), "{name}");
    }
}

#[test]
fn signer_failure_is_internal_error() {
    let mut signer = TestSigner::p256();
    signer.fail = true;
    let mut server = engine(ServerConfig::new(vec![Credential::ecdhe(
        chain(),
        Box::new(signer),
    )]));
    let r = server.handle_handshake(&Spec::new(0xc02b, X25519).msg());
    expect_fail(&mut server, r, Alert::InternalError);
}

// ---- downgrade protection ---------------------------------------------------------------------------------------------------

#[test]
fn downgrade_sentinel_only_when_tls13_capable() {
    // The ServerHello.random is the random source's output; with the flag the last eight octets are the sentinel.
    let plain = start(&mut engine(both_creds()), &Spec::new(0xc02b, X25519)).unwrap();
    let mut cfg = both_creds();
    cfg.tls13_capable = true;
    let capable = start(&mut engine(cfg), &Spec::new(0xc02b, X25519)).unwrap();
    assert_ne!(plain.f.random[24..], DOWNGRADE_TLS12);
    assert_eq!(capable.f.random[24..], DOWNGRADE_TLS12);
    assert_eq!(capable.f.random[..24], plain.f.random[..24]);
    // The sentinel is covered by the ServerKeyExchange signature, so the client's check and the signature agree.
    // A TLS 1.3 capable client (here the crate's own) refuses the sentinel with illegal_parameter; a plain 1.2
    // client does not check.
    let mut ccfg = client_config(0xc02b, X25519);
    ccfg.tls13_capable = true;
    let mut client = Client::new(ccfg.clone(), random(3), TestAuth::default()).unwrap();
    let mut scfg = both_creds();
    scfg.tls13_capable = true;
    let mut server = Server::new(scfg, random(9)).unwrap();
    assert!(pump(&mut client, &mut server, 1000).is_err());
    assert!(client.is_closed());
    let mut client = Client::new(ccfg, random(3), TestAuth::default()).unwrap();
    let mut server = Server::new(both_creds(), random(9)).unwrap();
    pump(&mut client, &mut server, 1000).unwrap();
    assert!(client.is_established());
    let mut client = Client::new(
        client_config(0xc02b, X25519),
        random(3),
        TestAuth::default(),
    )
    .unwrap();
    let mut scfg = both_creds();
    scfg.tls13_capable = true;
    let mut server = Server::new(scfg, random(9)).unwrap();
    pump(&mut client, &mut server, 1000).unwrap();
    assert!(client.is_established());
}

// ---- records: renegotiation, alerts, close -------------------------------------------------------------------------------------

/// A raw record-layer peer for the scripted client, keyed from the independently derived secrets.
struct RawPeer {
    tx: Tls12Sender,
    rx: Tls12Receiver,
}

fn protection(suite: u16) -> Tls12Protection {
    match suite {
        0xc02b | 0xc02f => Tls12Protection::AesGcm128,
        0xc02c | 0xc030 => Tls12Protection::AesGcm256,
        _ => Tls12Protection::ChaCha20Poly1305,
    }
}

fn read_records(rx: &mut Tls12Receiver, mut bytes: Vec<u8>) -> Vec<(ContentType, Vec<u8>)> {
    let mut v = Vec::new();
    while let Ok((r, n)) = rx.read(&bytes) {
        bytes.drain(..n);
        v.push((r.content_type, r.data));
    }
    v
}

/// Scripted client over the `Server` record adapter, completed; returns the server and the raw peer.
fn raw_connect(suite: u16) -> (Server, RawPeer) {
    let mut server = Server::new(both_creds(), random(9)).unwrap();
    let spec = Spec::new(suite, X25519);
    let mut tx = Tls12Sender::new();
    let mut rx = Tls12Receiver::new();
    let mut wire = Vec::new();
    tx.write(ContentType::Handshake, &spec.msg(), &mut wire)
        .unwrap();
    server.handle_input(&wire).unwrap();
    let recs = read_records(&mut rx, server.take_output());
    let mut flight = Vec::new();
    let mut re = HandshakeBuffer::new();
    for (ct, d) in &recs {
        assert_eq!(*ct, ContentType::Handshake);
        re.push(d).unwrap();
        while let Some(m) = re.next_message().unwrap() {
            flight.push(m.encoded);
        }
    }
    let f = parse_flight(&flight);
    let mut transcript = spec.msg();
    for m in &flight {
        transcript.extend_from_slice(m);
    }
    let s = Session {
        spec,
        flight,
        f,
        transcript,
    };
    let (body, pms) = s.honest_cke();
    let cke = hs(16, &body);
    let mut t = s.transcript.clone();
    t.extend_from_slice(&cke);
    let keys = s.keys(&pms, &t);
    let fin = hs(20, &s.verify(&keys, b"client finished", &t));
    let mut wire = Vec::new();
    tx.write(ContentType::Handshake, &cke, &mut wire).unwrap();
    tx.write(ContentType::ChangeCipherSpec, &[1], &mut wire)
        .unwrap();
    let ck = Tls12WriteKeys::new(
        protection(suite),
        &[],
        &keys.client_write.0,
        &keys.client_write.1,
    )
    .unwrap();
    tx.install(&ck).unwrap();
    tx.write(ContentType::Handshake, &fin, &mut wire).unwrap();
    server.handle_input(&wire).unwrap();
    assert_eq!(server.poll_event(), Some(Event::HandshakeComplete));
    // The server's CCS, then its protected Finished.
    let bytes = server.take_output();
    let (ccs, rest) = {
        let (r, n) = rx.read(&bytes).unwrap();
        (r, bytes[n..].to_vec())
    };
    assert_eq!(
        (ccs.content_type, ccs.data),
        (ContentType::ChangeCipherSpec, vec![1])
    );
    let sk = Tls12WriteKeys::new(
        protection(suite),
        &[],
        &keys.server_write.0,
        &keys.server_write.1,
    )
    .unwrap();
    rx.install(&sk).unwrap();
    let recs = read_records(&mut rx, rest);
    assert_eq!(recs.len(), 1);
    let mut t2 = t;
    t2.extend_from_slice(&fin);
    assert_eq!(recs[0].1, hs(20, &s.verify(&keys, b"server finished", &t2)));
    (server, RawPeer { tx, rx })
}

#[test]
fn no_renegotiation_after_the_handshake() {
    for suite in [0xc02bu16, 0xcca9, 0xc030] {
        let suite = if suite == 0xc030 { 0xc02b } else { suite };
        let (mut server, mut peer) = raw_connect(suite);
        // A ClientHello after the handshake: a warning no_renegotiation (1, 100), the connection carries on.
        let mut wire = Vec::new();
        peer.tx
            .write(
                ContentType::Handshake,
                &Spec::new(suite, X25519).msg(),
                &mut wire,
            )
            .unwrap();
        server.handle_input(&wire).unwrap();
        assert!(server.is_established() && !server.is_closed());
        let recs = read_records(&mut peer.rx, server.take_output());
        assert_eq!(recs, vec![(ContentType::Alert, vec![1, 100])]);
        // Still usable both ways.
        let mut wire = Vec::new();
        peer.tx
            .write(ContentType::ApplicationData, b"hello", &mut wire)
            .unwrap();
        server.handle_input(&wire).unwrap();
        assert_eq!(
            server.poll_event(),
            Some(Event::ApplicationData(b"hello".to_vec()))
        );
        server.send_application_data(b"world").unwrap();
        let recs = read_records(&mut peer.rx, server.take_output());
        assert_eq!(
            recs,
            vec![(ContentType::ApplicationData, b"world".to_vec())]
        );
        // Any other handshake message after the handshake is fatal and answered with unexpected_message.
        let mut wire = Vec::new();
        peer.tx
            .write(ContentType::Handshake, &hs(20, &[0; 12]), &mut wire)
            .unwrap();
        assert!(server.handle_input(&wire).is_err());
        assert!(server.is_closed());
        let recs = read_records(&mut peer.rx, server.take_output());
        assert_eq!(recs, vec![(ContentType::Alert, vec![2, 10])]);
        assert!(server.send_application_data(b"x").is_err());
        assert!(server.handle_input(b"x").is_err());
    }
}

#[test]
fn alerts_and_close_over_records() {
    // close_notify from the client is answered and ends the connection; nothing after it is read.
    let (mut server, mut peer) = raw_connect(0xc02b);
    let mut wire = Vec::new();
    peer.tx
        .write(ContentType::Alert, &[1, 0], &mut wire)
        .unwrap();
    server.handle_input(&wire).unwrap();
    assert_eq!(server.poll_event(), Some(Event::Closed));
    assert_eq!(
        read_records(&mut peer.rx, server.take_output()),
        vec![(ContentType::Alert, vec![1, 0])]
    );
    assert!(server.is_closed());
    assert!(server.send_application_data(b"x").is_err());
    server.handle_input(b"garbage").unwrap();
    assert!(server.take_output().is_empty());
    // The server closes first: close_notify goes out, the client's then yields Closed without a second reply.
    let (mut server, mut peer) = raw_connect(0xc02b);
    server.close().unwrap();
    assert_eq!(
        read_records(&mut peer.rx, server.take_output()),
        vec![(ContentType::Alert, vec![1, 0])]
    );
    assert!(server.send_application_data(b"x").is_err());
    let mut wire = Vec::new();
    peer.tx
        .write(ContentType::Alert, &[1, 0], &mut wire)
        .unwrap();
    server.handle_input(&wire).unwrap();
    assert_eq!(server.poll_event(), Some(Event::Closed));
    assert!(server.take_output().is_empty());
    // A fatal alert from the client: an error, no alert back.
    let (mut server, mut peer) = raw_connect(0xc02b);
    let mut wire = Vec::new();
    peer.tx
        .write(ContentType::Alert, &[2, 40], &mut wire)
        .unwrap();
    assert!(matches!(
        server.handle_input(&wire),
        Err(Error::Alert(Alert::HandshakeFailure))
    ));
    assert!(server.take_output().is_empty() && server.is_closed());
    // Warnings: no_renegotiation, user_canceled and unrecognized_name are ignored; another warning is an error
    // answered with a fatal alert; a malformed alert is decode_error.
    let (mut server, mut peer) = raw_connect(0xc02b);
    for w in [[1u8, 100], [1, 90], [1, 112]] {
        let mut wire = Vec::new();
        peer.tx.write(ContentType::Alert, &w, &mut wire).unwrap();
        server.handle_input(&wire).unwrap();
    }
    assert!(server.is_established() && server.take_output().is_empty());
    let mut wire = Vec::new();
    peer.tx
        .write(ContentType::Alert, &[1, 40], &mut wire)
        .unwrap();
    assert!(server.handle_input(&wire).is_err());
    let (mut server, mut peer) = raw_connect(0xc02b);
    let mut wire = Vec::new();
    peer.tx.write(ContentType::Alert, &[1], &mut wire).unwrap();
    assert!(server.handle_input(&wire).is_err());
    assert_eq!(
        read_records(&mut peer.rx, server.take_output()),
        vec![(ContentType::Alert, vec![2, 50])]
    );
    // A corrupted protected record: bad_record_mac, fatal.
    let (mut server, mut peer) = raw_connect(0xc02b);
    let mut wire = Vec::new();
    peer.tx
        .write(ContentType::ApplicationData, b"data", &mut wire)
        .unwrap();
    let n = wire.len();
    wire[n - 1] ^= 1;
    assert!(server.handle_input(&wire).is_err());
    assert_eq!(
        read_records(&mut peer.rx, server.take_output()),
        vec![(ContentType::Alert, vec![2, 20])]
    );
    // Application data before the handshake is complete: unexpected_message.
    let mut server = Server::new(both_creds(), random(9)).unwrap();
    let mut tx = Tls12Sender::new();
    let mut wire = Vec::new();
    tx.write(ContentType::ApplicationData, b"early", &mut wire)
        .unwrap();
    assert!(server.handle_input(&wire).is_err());
    assert!(server.send_application_data(b"x").is_err());
    // The record layer on the server's side after a fatal error ignores further input with an error.
    assert!(server.handle_input(&wire).is_err());
}

#[test]
fn debug_output_hides_secrets() {
    let mut server = engine(both_creds());
    let (s, keys, outs) = complete(&mut server, &Spec::new(0xc02b, X25519));
    let text = format!("{server:?} {outs:?} {:?}", both_creds());
    let _ = s;
    let hexm: String = keys.master.iter().map(|b| format!("{b:02x}")).collect();
    assert!(!text.contains(&hexm));
    let hexk: String = keys
        .server_write
        .0
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert!(!text.contains(&hexk));
    assert!(!format!("{:?}", keys.server_write.0).is_empty());
    assert!(text.contains("redacted"));
}

#[test]
fn config_is_validated() {
    let ok = || ServerHandshake::new(both_creds(), random(1));
    assert!(ok().is_ok());
    assert!(ServerHandshake::new(ServerConfig::new(vec![]), random(1)).is_err());
    let mut cfg = both_creds();
    cfg.credentials[0].chain = vec![];
    assert!(ServerHandshake::new(cfg, random(1)).is_err());
    let mut cfg = both_creds();
    cfg.credentials[0].chain = vec![vec![]];
    assert!(ServerHandshake::new(cfg, random(1)).is_err());
    let mut cfg = both_creds();
    cfg.cipher_suites = vec![];
    assert!(ServerHandshake::new(cfg, random(1)).is_err());
    let mut cfg = both_creds();
    cfg.cipher_suites.push(CipherSuite(0x1301));
    assert!(ServerHandshake::new(cfg, random(1)).is_err());
    let mut cfg = both_creds();
    cfg.cipher_suites.push(CipherSuite::RSA_AES_256_GCM_SHA384);
    assert!(ServerHandshake::new(cfg, random(1)).is_err());
    let mut cfg = both_creds();
    cfg.groups = vec![];
    assert!(ServerHandshake::new(cfg, random(1)).is_err());
    let mut cfg = both_creds();
    cfg.groups = vec![NamedGroup(30)];
    assert!(ServerHandshake::new(cfg, random(1)).is_err());
    let mut cfg = both_creds();
    cfg.groups = vec![NamedGroup(0x0100)];
    assert!(
        ServerHandshake::new(cfg, random(1)).is_err(),
        "no FFDHE in TLS 1.2 (RFC 10015)"
    );
    let mut cfg = both_creds();
    cfg.groups = vec![NamedGroup(25)];
    assert!(
        ServerHandshake::new(cfg, random(1)).is_ok(),
        "secp521r1 is implemented"
    );
    // The extended master secret is required by default; RSA key transport is off.
    let cfg = ServerConfig::new(vec![]);
    assert!(
        cfg.require_extended_master_secret && !cfg.allow_rsa_key_transport && !cfg.tls13_capable
    );
    assert!(
        ServerConfig::new(vec![])
            .with_rsa_key_transport()
            .allow_rsa_key_transport
    );
}

#[test]
fn interleaved_records_are_refused() {
    // A handshake message split over two records may not be interrupted by another record type, and a
    // ChangeCipherSpec may not arrive while a message is half received (RFC 9846 section 5.1 for the framing rule the
    // record layer enforces; unexpected_message).
    let spec = Spec::new(0xc02b, X25519);
    let hello = spec.msg();
    let mut server = Server::new(both_creds(), random(9)).unwrap();
    let mut tx = Tls12Sender::new();
    let mut wire = Vec::new();
    tx.write(ContentType::Handshake, &hello[..10], &mut wire)
        .unwrap();
    tx.write(ContentType::ChangeCipherSpec, &[1], &mut wire)
        .unwrap();
    assert!(server.handle_input(&wire).is_err());
    let mut rx = Tls12Receiver::new();
    assert_eq!(
        read_records(&mut rx, server.take_output()),
        vec![(ContentType::Alert, vec![2, 10])]
    );
    // An ignorable warning alert between the halves is refused too: the engine alone would let it pass.
    let mut server = Server::new(both_creds(), random(9)).unwrap();
    let mut tx = Tls12Sender::new();
    let mut wire = Vec::new();
    tx.write(ContentType::Handshake, &hello[..10], &mut wire)
        .unwrap();
    tx.write(ContentType::Alert, &[1, 100], &mut wire).unwrap();
    tx.write(ContentType::Handshake, &hello[10..], &mut wire)
        .unwrap();
    assert!(server.handle_input(&wire).is_err());
    let mut rx = Tls12Receiver::new();
    assert_eq!(
        read_records(&mut rx, server.take_output()),
        vec![(ContentType::Alert, vec![2, 10])]
    );
    // The same message in two records with nothing between is fine.
    let mut server = Server::new(both_creds(), random(9)).unwrap();
    let mut tx = Tls12Sender::new();
    let mut wire = Vec::new();
    tx.write(ContentType::Handshake, &hello[..10], &mut wire)
        .unwrap();
    tx.write(ContentType::Handshake, &hello[10..], &mut wire)
        .unwrap();
    server.handle_input(&wire).unwrap();
    assert!(!server.take_output().is_empty());
}
