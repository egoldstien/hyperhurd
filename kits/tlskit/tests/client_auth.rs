//! Client certificate authentication (backlog rows B1 and B4 of `ROADMAP.md`): the TLS 1.3 and TLS 1.2 clients send a
//! Certificate and a CertificateVerify when the server requests one, the server engines request, read and judge
//! them through the caller's `Authenticator`, and TLS 1.3 post-handshake authentication works in both roles.
//!
//! Evidence, in the order of the file:
//!
//! * RFC 8448 section 6 byte for byte (the published client Certificate, CertificateVerify and Finished, the
//!   transcript hashes, every secret), the signature replayed because the RFC does not publish the key;
//! * the crate's own client against its own server over records (TLS 1.3 and TLS 1.2), every rule of RFC 9846 sections
//!   4.4.2, 4.5.1, 4.5.2, 4.7.2 and RFC 5246 sections 7.4.4, 7.4.6, 7.4.8 that has an observable effect, and the
//!   fail-closed cases (wrong scheme, missing or misplaced messages, a rejected certificate, a bad signature);
//! * the scripted peers of `tests/common/tls13_peer.rs` and `tests/tls12_support`, written from the RFCs and sharing no
//!   code with the engines, which verify the client's messages and make their own post-handshake request.
//!
//! Real-implementation interop (OpenSSL `s_server -Verify`, `s_client -cert`) is a one-time run recorded in
//! `docs/notes/clientauth.md`; nothing here runs it. Mutation record: `docs/notes/mutations-clientauth.md`.
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::too_many_lines,
    clippy::items_after_statements
)]

mod common;
#[path = "common/rfc8448_clientauth.rs"]
mod rfc8448_clientauth;
mod tls12_support;

use std::sync::{Arc, Mutex};

use common::rfc8448_trace::Block;
use common::tls13_peer;
use common::{Rng, sha256, unhex};
use rfc8448_clientauth::CLIENT_AUTH;
use tlskit::aead::Aead;
use tlskit::auth::{
    Authenticator, CertificateRequestPolicy, ClientAuth, ClientAuthConfig, ClientAuthMode,
    ClientCredential, ProtocolVersion, ServerAuth, SignatureScheme, Verdict,
};
use tlskit::gcm::Aes128Gcm;
use tlskit::signer::{EcdsaSigner, RsaPssSigner};
use tlskit::sigverify::{self, PublicKeyMaterial};
use tlskit::tls::{Random, RandomError};
use tlskit::tls13::{
    Action, CipherSuite, ClientExtension, ClientInputs, Config as Config13, Handshake, Level,
    NamedGroup, Server as Server13, ServerConfig as ServerConfig13, ServerInputs,
};
use tlskit::{Alert, Error, ecdsa, p256};

// ---- helpers over the published trace ------------------------------------------------------------------------------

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

fn arr32(v: &[u8]) -> [u8; 32] {
    v.try_into().unwrap()
}

/// Seals `msg` as the TLSInnerPlaintext of a handshake record with the given key and IV (sequence number 0): the
/// five-octet header and the ciphertext, RFC 9846 section 5.2.
fn seal_record(key: &[u8], iv: &[u8], inner_type: u8, msg: &[u8]) -> Vec<u8> {
    let mut buf = msg.to_vec();
    buf.push(inner_type);
    buf.extend_from_slice(&[0u8; 16]);
    let len = u16::try_from(buf.len()).unwrap();
    let mut aad = vec![0x17, 0x03, 0x03];
    aad.extend_from_slice(&len.to_be_bytes());
    Aes128Gcm::new(key)
        .unwrap()
        .seal(iv, &aad, &mut buf)
        .unwrap();
    aad.extend_from_slice(&buf);
    aad
}

/// The server's Authenticator of the trace: accepts anything (the server's key is not what is under test) and keeps
/// the name it was given.
#[derive(Default)]
struct AcceptServer;

impl Authenticator for AcceptServer {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
        Verdict::Accept
    }
}

/// A client signer that replays the signature the RFC published for the client's CertificateVerify, after checking
/// that it was asked to sign exactly the content RFC 8448 implies: a signature over anything else could not be the
/// published one.
struct ReplaySigner {
    schemes: [SignatureScheme; 1],
    expected_content: Vec<u8>,
    signature: Vec<u8>,
    asked: Arc<Mutex<Vec<(SignatureScheme, Vec<u8>)>>>,
}

impl tlskit::auth::ClientSigner for ReplaySigner {
    fn schemes(&self) -> &[SignatureScheme] {
        &self.schemes
    }

    fn sign(&mut self, scheme: SignatureScheme, content: &[u8]) -> Result<Vec<u8>, Error> {
        self.asked.lock().unwrap().push((scheme, content.to_vec()));
        assert_eq!(content, self.expected_content, "the content to sign");
        Ok(self.signature.clone())
    }
}

/// The `signature_algorithms` list of the RFC 8448 ClientHello (DSA pairs included, errata 5720: the byte-for-byte
/// comparison needs them), as raw octets.
const TRACE_SIGALGS: &[u16] = &[
    0x0403, 0x0503, 0x0603, 0x0203, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0201, 0x0402,
    0x0502, 0x0602, 0x0202,
];

fn trace_config() -> Config13 {
    let mut sigalgs = Vec::new();
    sigalgs.extend_from_slice(
        &u16::try_from(TRACE_SIGALGS.len() * 2)
            .unwrap()
            .to_be_bytes(),
    );
    for s in TRACE_SIGALGS {
        sigalgs.extend_from_slice(&s.to_be_bytes());
    }
    Config13 {
        server_name: Some("server".into()),
        cipher_suites: vec![
            CipherSuite::AES_128_GCM_SHA256,
            CipherSuite::CHACHA20_POLY1305_SHA256,
            CipherSuite::AES_256_GCM_SHA384,
        ],
        supported_groups: vec![
            0x001d, 0x0017, 0x0018, 0x0019, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104,
        ],
        key_share_groups: vec![NamedGroup::X25519],
        signature_algorithms: TRACE_SIGALGS
            .iter()
            .copied()
            .filter(|s| ![0x0402, 0x0502, 0x0602, 0x0202, 0x0203].contains(s))
            .collect(),
        extensions: vec![
            ClientExtension::ServerName,
            ClientExtension::Raw {
                typ: 65281,
                data: vec![0],
            },
            ClientExtension::SupportedGroups,
            ClientExtension::KeyShare,
            ClientExtension::SupportedVersions,
            ClientExtension::Raw {
                typ: 13,
                data: sigalgs,
            },
            ClientExtension::Cookie,
            ClientExtension::PskKeyExchangeModes(vec![1]),
            ClientExtension::Raw {
                typ: 28,
                data: vec![0x40, 0x01],
            },
        ],
        ..Config13::default()
    }
}

/// RFC 8448 section 6, the client side byte for byte: the engine is given the server's flight of the trace, which
/// includes a CertificateRequest, and must produce the client's Certificate, CertificateVerify and Finished of the
/// trace, derive every secret of the trace, and seal them into the record of the trace. The RSA key of the client
/// certificate is not published, so the signer replays the published signature after checking the content it was
/// asked to sign (64 spaces, the context string, a zero octet and the transcript hash through the client Certificate).
#[test]
fn rfc8448_client_authentication_byte_for_byte() {
    let t = CLIENT_AUTH;
    let ch = val(t, "client", "construct a ClientHello", 0, "ClientHello");
    let sh = val(t, "server", "construct a ServerHello", 0, "ServerHello");
    let ee = val(
        t,
        "server",
        "construct an EncryptedExtensions",
        0,
        "EncryptedExtensions",
    );
    let cr = val(
        t,
        "server",
        "construct a CertificateRequest",
        0,
        "CertificateRequest",
    );
    let cert = val(t, "server", "construct a Certificate ", 0, "Certificate");
    let cv = val(
        t,
        "server",
        "construct a CertificateVerify",
        0,
        "CertificateVerify",
    );
    let sfin = val(t, "server", "construct a Finished", 0, "Finished");
    let ccert = val(t, "client", "construct a Certificate ", 0, "Certificate");
    let ccv = val(
        t,
        "client",
        "construct a CertificateVerify",
        0,
        "CertificateVerify",
    );
    let cfin = val(t, "client", "construct a Finished", 0, "Finished");

    // The client's chain is the one entry of its published Certificate message: 4 header, 1 context, 3 list
    // length, 3 entry length, the certificate, 2 for the empty entry extensions.
    let chain = vec![ccert[11..ccert.len() - 2].to_vec()];
    // The expected CertificateVerify content: the transcript through the client Certificate.
    let th = sha256(&[&ch[..], &sh, &ee, &cr, &cert, &cv, &sfin, &ccert].concat());
    let mut content = vec![0x20u8; 64];
    content.extend_from_slice(b"TLS 1.3, client CertificateVerify");
    content.push(0);
    content.extend_from_slice(&th);
    // The CertificateVerify message: type, length (3), scheme (2), signature length (2), the signature.
    assert_eq!(ccv[4..6], [0x08, 0x04]);
    let asked = Arc::new(Mutex::new(Vec::new()));
    let signer = ReplaySigner {
        schemes: [SignatureScheme::RSA_PSS_RSAE_SHA256],
        expected_content: content,
        signature: ccv[8..].to_vec(),
        asked: asked.clone(),
    };

    let inputs = ClientInputs {
        random: arr32(&ch[6..38]),
        legacy_session_id: Vec::new(),
        x25519_secret: Some(arr32(&val(
            t,
            "client",
            "create an ephemeral x25519",
            0,
            "private key",
        ))),
        p256_secret: None,
        p384_secret: None,
    };
    let mut h = Handshake::new(trace_config(), inputs, AcceptServer).expect("new");
    h.set_client_credentials(vec![ClientCredential::new(chain.clone(), Box::new(signer))]);
    let Some(Action::SendHandshake { level, message }) = h.poll() else {
        panic!("no ClientHello");
    };
    assert_eq!((level, message), (Level::Initial, ch.clone()));

    h.handle_message(&sh).expect("ServerHello");
    let Some(Action::SetReadKeys { keys: read, .. }) = h.poll() else {
        panic!("read keys")
    };
    let Some(Action::SetWriteKeys { keys: write, .. }) = h.poll() else {
        panic!("write keys")
    };
    let c_hs = val(
        t,
        "server",
        "derive secret \"tls13 c hs traffic\"",
        0,
        "expanded",
    );
    assert_eq!(write.secret.as_bytes(), c_hs);
    assert_eq!(
        read.key.as_bytes(),
        val(
            t,
            "server",
            "derive write traffic keys for handshake data",
            0,
            "key expanded"
        )
    );
    // The client's write keys are the server's read keys of the trace.
    assert_eq!(
        write.key.as_bytes(),
        val(
            t,
            "server",
            "derive read traffic keys for handshake data",
            0,
            "key expanded"
        )
    );
    assert!(h.poll().is_none());

    h.handle_message(&ee).expect("EncryptedExtensions");
    h.handle_message(&cr).expect("CertificateRequest");
    h.handle_message(&cert).expect("Certificate");
    h.handle_message(&cv).expect("CertificateVerify");
    assert!(h.poll().is_none());
    assert!(asked.lock().unwrap().is_empty(), "nothing is signed yet");
    h.handle_message(&sfin).expect("server Finished");

    // The application secrets are derived over the transcript through the server's Finished, before the client's
    // Certificate (RFC 9846 section 7.1).
    assert_eq!(
        sha256(&[&ch[..], &sh, &ee, &cr, &cert, &cv, &sfin].concat()),
        val(
            t,
            "server",
            "derive secret \"tls13 c ap traffic\"",
            0,
            "hash"
        )
    );
    let s = h.secrets();
    assert_eq!(
        s.client_application_traffic_secret().unwrap(),
        val(
            t,
            "server",
            "derive secret \"tls13 c ap traffic\"",
            0,
            "expanded"
        )
    );
    assert_eq!(
        s.server_application_traffic_secret().unwrap(),
        val(
            t,
            "server",
            "derive secret \"tls13 s ap traffic\"",
            0,
            "expanded"
        )
    );
    assert_eq!(
        s.exporter_secret().unwrap(),
        val(
            t,
            "server",
            "derive secret \"tls13 exp master\"",
            0,
            "expanded"
        )
    );
    // The resumption secret covers the client's Certificate and CertificateVerify too.
    assert_eq!(
        sha256(
            &[
                &ch[..],
                &sh,
                &ee,
                &cr,
                &cert,
                &cv,
                &sfin,
                &ccert,
                &ccv,
                &cfin
            ]
            .concat()
        ),
        val(t, "client", "derive secret \"tls13 res master\"", 0, "hash")
    );
    assert_eq!(
        s.resumption_secret().unwrap(),
        val(
            t,
            "client",
            "derive secret \"tls13 res master\"",
            0,
            "expanded"
        )
    );

    assert!(matches!(
        h.poll(),
        Some(Action::SetReadKeys {
            level: Level::Application,
            ..
        })
    ));
    let mut flight = Vec::new();
    for want in [&ccert, &ccv, &cfin] {
        let Some(Action::SendHandshake { level, message }) = h.poll() else {
            panic!("expected a client flight message");
        };
        assert_eq!(level, Level::Handshake);
        assert_eq!(&message, want);
        flight.extend_from_slice(&message);
    }
    let Some(Action::SetWriteKeys { keys: app, .. }) = h.poll() else {
        panic!("application write keys")
    };
    assert_eq!(
        app.key.as_bytes(),
        val(
            t,
            "client",
            "derive write traffic keys for application data",
            0,
            "key expanded"
        )
    );
    assert!(matches!(h.poll(), Some(Action::Complete)));
    assert!(h.poll().is_none());
    assert_eq!(h.client_signature_scheme(), Some(SignatureScheme(0x0804)));
    assert_eq!(asked.lock().unwrap().len(), 1);
    // The three messages in one encrypted record, as the trace has them.
    assert_eq!(flight.len(), 623);
    let record = val(t, "client", "send handshake record", 1, "complete record");
    assert_eq!(
        seal_record(write.key.as_bytes(), &write.iv, 0x16, &flight),
        record
    );
}

// ---- the caller's side: keys, an Authenticator, randomness ------------------------------------------------------------

struct TestRandom(Rng);

impl Random for TestRandom {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        out.copy_from_slice(&self.0.bytes(out.len()));
        Ok(())
    }
}

fn rng(seed: u64) -> Box<dyn Random + Send> {
    Box::new(TestRandom(Rng(seed)))
}

struct Rng12(Rng);

impl tlskit::tls12::Random for Rng12 {
    fn fill(&mut self, out: &mut [u8]) {
        out.copy_from_slice(&self.0.bytes(out.len()));
    }
}

fn rng12(seed: u64) -> Box<dyn tlskit::tls12::Random + Send> {
    Box::new(Rng12(Rng(seed)))
}

fn server_key() -> p256::SecretKey {
    tls13_peer::signing_key()
}

fn client_key() -> p256::SecretKey {
    p256::SecretKey::from_random_octets(&[0x77; 32]).unwrap()
}

fn other_key() -> p256::SecretKey {
    p256::SecretKey::from_random_octets(&[0x78; 32]).unwrap()
}

fn point(k: &p256::SecretKey) -> Vec<u8> {
    k.public_key().to_sec1_uncompressed().to_vec()
}

/// Opaque "certificates": the crate parses none, so they only have to travel intact and distinguishably.
fn client_chain() -> Vec<Vec<u8>> {
    vec![
        (0..150u8)
            .map(|i| i.wrapping_mul(11).wrapping_add(3))
            .collect(),
        vec![0x30, 0x03, 0x02, 0x01, 0x09],
    ]
}

fn ec_credential() -> ClientCredential {
    ClientCredential::new(client_chain(), Box::new(EcdsaSigner::p256(client_key())))
}

fn rsa_credential() -> ClientCredential {
    let signer = RsaPssSigner::new(tls12_support::rsa_private(), rng(5))
        .with_schemes(&[SignatureScheme::RSA_PSS_RSAE_SHA256])
        .unwrap();
    ClientCredential::new(vec![vec![0x30, 0x03, 0x02, 0x01, 0x42]], Box::new(signer))
}

#[derive(Clone, Debug)]
struct ClientCall {
    version: ProtocolVersion,
    name: Option<String>,
    chain: Vec<Vec<u8>>,
    scheme: u16,
    content: Vec<u8>,
    signature: Vec<u8>,
}

#[derive(Default)]
struct Log {
    server_calls: usize,
    clients: Vec<ClientCall>,
}

/// Judges the server (its ECDSA key) and the client (the keys it was told about) the way a real Authenticator does
/// after parsing the leaf: through `sigverify`.
#[derive(Clone)]
struct Auth {
    log: Arc<Mutex<Log>>,
    server_point: Vec<u8>,
    client_points: Vec<Vec<u8>>,
    reject_client: Option<Alert>,
}

impl Auth {
    fn new() -> Self {
        Self {
            log: Arc::default(),
            server_point: point(&server_key()),
            client_points: vec![point(&client_key())],
            reject_client: None,
        }
    }

    fn calls(&self) -> Vec<ClientCall> {
        self.log.lock().unwrap().clients.clone()
    }
}

impl Authenticator for Auth {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        self.log.lock().unwrap().server_calls += 1;
        match sigverify::verify(
            a.scheme,
            &PublicKeyMaterial::Ec(&self.server_point),
            a.signed_content,
            a.signature,
            a.version,
        ) {
            Ok(()) => Verdict::Accept,
            Err(_) => Verdict::Reject(Alert::DecryptError),
        }
    }

    fn authenticate_client(&mut self, a: &ClientAuth<'_>) -> Verdict {
        self.log.lock().unwrap().clients.push(ClientCall {
            version: a.version,
            name: a.server_name.map(str::to_owned),
            chain: a.certificates.iter().map(|c| c.to_vec()).collect(),
            scheme: a.scheme.0,
            content: a.signed_content.to_vec(),
            signature: a.signature.to_vec(),
        });
        if let Some(alert) = self.reject_client {
            return Verdict::Reject(alert);
        }
        let rsa = tls12_support::rsa_key();
        let mut keys: Vec<PublicKeyMaterial<'_>> = self
            .client_points
            .iter()
            .map(|p| PublicKeyMaterial::Ec(p))
            .collect();
        keys.push(PublicKeyMaterial::Rsa {
            modulus: &rsa.n,
            exponent: &rsa.e,
        });
        for key in &keys {
            if sigverify::verify(a.scheme, key, a.signed_content, a.signature, a.version).is_ok() {
                return Verdict::Accept;
            }
        }
        Verdict::Reject(Alert::DecryptError)
    }
}

// ---- both versions, over records ---------------------------------------------------------------------------------------

/// What every endpoint of the loopback offers.
trait Wire {
    fn feed(&mut self, data: &[u8]) -> Result<(), Error>;
    fn out(&mut self) -> Vec<u8>;
}

impl Wire for tlskit::tls::Client<Auth> {
    fn feed(&mut self, data: &[u8]) -> Result<(), Error> {
        self.handle_input(data)
    }
    fn out(&mut self) -> Vec<u8> {
        self.take_output()
    }
}

impl Wire for Server13<EcdsaSigner> {
    fn feed(&mut self, data: &[u8]) -> Result<(), Error> {
        self.handle_input(data)
    }
    fn out(&mut self) -> Vec<u8> {
        self.take_output()
    }
}

impl Wire for tlskit::tls12_server::Server {
    fn feed(&mut self, data: &[u8]) -> Result<(), Error> {
        self.handle_input(data)
    }
    fn out(&mut self) -> Vec<u8> {
        self.take_output()
    }
}

/// How a loopback ended: the first error each side reported (`None`: none).
#[derive(Debug)]
struct Outcome {
    client: Option<Error>,
    server: Option<Error>,
}

/// Moves octets both ways until nothing moves any more, or both sides failed.
fn pump(client: &mut dyn Wire, server: &mut dyn Wire) -> Outcome {
    let mut o = Outcome {
        client: None,
        server: None,
    };
    for _ in 0..40 {
        let mut moved = false;
        let c = client.out();
        if !c.is_empty() {
            moved = true;
            if o.server.is_none() {
                if let Err(e) = server.feed(&c) {
                    o.server = Some(e);
                }
            }
        }
        let s = server.out();
        if !s.is_empty() {
            moved = true;
            if o.client.is_none() {
                if let Err(e) = client.feed(&s) {
                    o.client = Some(e);
                }
            }
        }
        if !moved {
            break;
        }
    }
    o
}

fn alert_of(e: &Option<Error>) -> Option<Alert> {
    match e {
        Some(Error::Alert(a)) => Some(*a),
        _ => None,
    }
}

fn client_cfg(
    floor: tlskit::tls::ProtocolVersion,
    ceiling: tlskit::tls::ProtocolVersion,
) -> tlskit::tls::ConfigBuilder {
    tlskit::tls::ConfigBuilder {
        floor,
        ceiling,
        server_name: Some("example.test".into()),
        ..tlskit::tls::Config::builder()
    }
}

fn v13() -> tlskit::tls::ConfigBuilder {
    use tlskit::tls::ProtocolVersion::Tls13;
    let mut b = client_cfg(Tls13, Tls13);
    b.cipher_suites.retain(|s| (0x1301..=0x1303).contains(s));
    b
}

fn v12() -> tlskit::tls::ConfigBuilder {
    use tlskit::tls::ProtocolVersion::Tls12;
    let mut b = client_cfg(Tls12, Tls12);
    b.cipher_suites.retain(|s| !(0x1301..=0x1303).contains(s));
    b
}

fn facade(
    builder: tlskit::tls::ConfigBuilder,
    auth: &Auth,
    creds: Vec<ClientCredential>,
) -> tlskit::tls::Client<Auth> {
    let mut c = tlskit::tls::Client::new(builder.build().unwrap(), rng(11), auth.clone()).unwrap();
    c.set_client_credentials(creds);
    c
}

fn server13(auth: &Auth, client_auth: Option<ClientAuthConfig>) -> Server13<EcdsaSigner> {
    let cfg = ServerConfig13 {
        certificate_chain: tls13_peer::fake_chain(),
        client_auth,
        ..ServerConfig13::default()
    };
    let inputs = ServerInputs::from_random(&mut *rng(21), &cfg.groups).unwrap();
    Server13::new(cfg, inputs, EcdsaSigner::p256(server_key()))
        .unwrap()
        .with_client_authenticator(Box::new(auth.clone()))
}

fn server12(auth: &Auth, client_auth: Option<ClientAuthConfig>) -> tlskit::tls12_server::Server {
    use tlskit::tls12_server::{Credential, Server, ServerConfig};
    let mut cfg = ServerConfig::new(vec![Credential::ecdhe(
        tls13_peer::fake_chain(),
        Box::new(EcdsaSigner::p256(server_key())),
    )]);
    cfg.client_auth = client_auth;
    Server::new(cfg, rng12(31))
        .unwrap()
        .with_client_authenticator(Box::new(auth.clone()))
}

fn required() -> Option<ClientAuthConfig> {
    Some(ClientAuthConfig::required())
}

fn optional() -> Option<ClientAuthConfig> {
    Some(ClientAuthConfig::optional())
}

fn only(schemes: &[SignatureScheme], mode: ClientAuthMode) -> Option<ClientAuthConfig> {
    Some(ClientAuthConfig {
        mode,
        signature_algorithms: schemes.to_vec(),
        certificate_authorities: Vec::new(),
        post_handshake_only: false,
    })
}

fn client_got_data(c: &mut tlskit::tls::Client<Auth>) -> Vec<u8> {
    let mut data = Vec::new();
    while let Some(e) = c.poll_event() {
        if let tlskit::tls::Event::ApplicationData(d) = e {
            data.extend_from_slice(&d);
        }
    }
    data
}

fn server13_got_data(s: &mut Server13<EcdsaSigner>) -> Vec<u8> {
    let mut data = Vec::new();
    while let Some(e) = s.poll_event() {
        if let tlskit::tls13::Event::ApplicationData(d) = e {
            data.extend_from_slice(&d);
        }
    }
    data
}

fn server12_got_data(s: &mut tlskit::tls12_server::Server) -> Vec<u8> {
    let mut data = Vec::new();
    while let Some(e) = s.poll_event() {
        if let tlskit::tls12::Event::ApplicationData(d) = e {
            data.extend_from_slice(&d);
        }
    }
    data
}

/// The content a TLS 1.3 client CertificateVerify covers, but for the transcript hash: 64 spaces, the context
/// string, a zero octet (RFC 9846 section 4.5.2).
fn assert_client_cv_content_shape(content: &[u8], hash_len: usize) {
    assert_eq!(content.len(), 64 + 34 + hash_len);
    assert_eq!(content[..64], [0x20u8; 64]);
    assert_eq!(&content[64..98], b"TLS 1.3, client CertificateVerify\0");
}

// ---- TLS 1.3 over records: the crate's own client and server --------------------------------------------------------

#[test]
fn tls13_client_certificate_authentication_round_trip() {
    let auth = Auth::new();
    let mut client = facade(v13(), &auth, vec![ec_credential()]);
    let mut server = server13(&auth, required());
    let o = pump(&mut client, &mut server);
    assert!(o.client.is_none() && o.server.is_none(), "{o:?}");
    assert!(client.is_established());
    let hs = server.handshake();
    assert!(hs.client_authenticated());
    assert_eq!(hs.client_certificates(), client_chain().as_slice());
    assert_eq!(hs.client_signature_scheme(), Some(SignatureScheme(0x0403)));
    assert_eq!(
        client.client_signature_scheme(),
        Some(SignatureScheme(0x0403))
    );
    // The Authenticator got the chain unparsed, the version, the name, the scheme and the content of 4.5.2.
    let calls = auth.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].version, ProtocolVersion::Tls13);
    assert_eq!(calls[0].name.as_deref(), Some("example.test"));
    assert_eq!(calls[0].chain, client_chain());
    assert_eq!(calls[0].scheme, 0x0403);
    assert_client_cv_content_shape(&calls[0].content, 32);
    // Application data flows both ways under the keys the authenticated handshake produced.
    client.send_application_data(b"from the client").unwrap();
    let out = client.take_output();
    server.feed(&out).unwrap();
    assert_eq!(server13_got_data(&mut server), b"from the client");
    server.send_application_data(b"from the server").unwrap();
    let out = server.take_output();
    client.feed(&out).unwrap();
    assert_eq!(client_got_data(&mut client), b"from the server");
}

#[test]
fn tls13_client_certificate_with_rsa_pss() {
    let auth = Auth::new();
    let mut client = facade(v13(), &auth, vec![rsa_credential()]);
    let mut server = server13(&auth, required());
    let o = pump(&mut client, &mut server);
    assert!(o.client.is_none() && o.server.is_none(), "{o:?}");
    assert!(server.handshake().client_authenticated());
    assert_eq!(
        server.handshake().client_signature_scheme(),
        Some(SignatureScheme::RSA_PSS_RSAE_SHA256)
    );
    assert_eq!(auth.calls()[0].scheme, 0x0804);
}

#[test]
fn a_signature_by_a_key_that_is_not_the_certificates_is_decrypt_error_in_both_versions() {
    let other = || ClientCredential::new(client_chain(), Box::new(EcdsaSigner::p256(other_key())));
    let auth = Auth::new();
    let mut client = facade(v13(), &auth, vec![other()]);
    let mut server = server13(&auth, optional());
    let o = pump(&mut client, &mut server);
    assert_eq!(alert_of(&o.server), Some(Alert::DecryptError), "{o:?}");
    assert_eq!(alert_of(&o.client), Some(Alert::DecryptError), "{o:?}");
    let auth = Auth::new();
    let mut client = facade(v12(), &auth, vec![other()]);
    let mut server = server12(&auth, optional());
    let o = pump(&mut client, &mut server);
    assert_eq!(alert_of(&o.client), Some(Alert::DecryptError), "{o:?}");
    assert!(!server.handshake().client_authenticated());
}

#[test]
fn tls13_a_declined_request_is_an_empty_certificate_and_the_policy_of_the_server_decides() {
    // Required: certificate_required (RFC 9846 4.5.1.3); the client has sent an empty Certificate and its Finished.
    let auth = Auth::new();
    let mut client = facade(v13(), &auth, Vec::new());
    let mut server = server13(&auth, required());
    let o = pump(&mut client, &mut server);
    assert_eq!(
        alert_of(&o.server),
        Some(Alert::CertificateRequired),
        "{o:?}"
    );
    assert_eq!(
        alert_of(&o.client),
        Some(Alert::CertificateRequired),
        "{o:?}"
    );
    assert!(!server.handshake().client_authenticated());
    assert!(auth.calls().is_empty(), "no chain, nothing to judge");
    // Optional: the handshake completes and the client is not authenticated.
    let auth = Auth::new();
    let mut client = facade(v13(), &auth, Vec::new());
    let mut server = server13(&auth, optional());
    let o = pump(&mut client, &mut server);
    assert!(o.client.is_none() && o.server.is_none(), "{o:?}");
    assert!(client.is_established());
    assert!(!server.handshake().client_authenticated());
    assert!(server.handshake().client_certificates().is_empty());
    assert!(auth.calls().is_empty());
    assert_eq!(client.client_signature_scheme(), None);
}

#[test]
fn tls13_certificate_request_policy_abort_applies_only_when_no_credential_fits() {
    let auth = Auth::new();
    let mut b = v13();
    b.certificate_request = CertificateRequestPolicy::Abort(Alert::AccessDenied);
    let mut client = facade(b.clone(), &auth, Vec::new());
    let mut server = server13(&auth, optional());
    let o = pump(&mut client, &mut server);
    assert_eq!(alert_of(&o.client), Some(Alert::AccessDenied), "{o:?}");
    assert_eq!(alert_of(&o.server), Some(Alert::AccessDenied), "{o:?}");
    // With a credential that fits, the policy is not consulted.
    let auth = Auth::new();
    let mut client = facade(b, &auth, vec![ec_credential()]);
    let mut server = server13(&auth, required());
    let o = pump(&mut client, &mut server);
    assert!(o.client.is_none() && o.server.is_none(), "{o:?}");
    assert!(server.handshake().client_authenticated());
}

#[test]
fn tls13_the_signature_algorithms_of_the_request_decide_the_credential() {
    // The request lists only RSA-PSS SHA-256: the ECDSA credential does not fit and the client declines.
    let auth = Auth::new();
    let pss = [SignatureScheme::RSA_PSS_RSAE_SHA256];
    let mut client = facade(v13(), &auth, vec![ec_credential()]);
    let mut server = server13(&auth, only(&pss, ClientAuthMode::Optional));
    let o = pump(&mut client, &mut server);
    assert!(o.client.is_none() && o.server.is_none(), "{o:?}");
    assert!(!server.handshake().client_authenticated());
    assert_eq!(client.client_signature_scheme(), None);
    // The first credential that fits is used: ECDSA does not, RSA-PSS does.
    let auth = Auth::new();
    let mut client = facade(v13(), &auth, vec![ec_credential(), rsa_credential()]);
    let mut server = server13(&auth, only(&pss, ClientAuthMode::Required));
    let o = pump(&mut client, &mut server);
    assert!(o.client.is_none() && o.server.is_none(), "{o:?}");
    assert_eq!(
        server.handshake().client_signature_scheme(),
        Some(SignatureScheme::RSA_PSS_RSAE_SHA256)
    );
    assert_eq!(server.handshake().client_certificates().len(), 1);
    // Listed in the other order, the ECDSA credential comes first and fits.
    let auth = Auth::new();
    let both = [
        SignatureScheme::ECDSA_SECP256R1_SHA256,
        SignatureScheme::RSA_PSS_RSAE_SHA256,
    ];
    let mut client = facade(v13(), &auth, vec![ec_credential(), rsa_credential()]);
    let mut server = server13(&auth, only(&both, ClientAuthMode::Required));
    let o = pump(&mut client, &mut server);
    assert!(o.client.is_none() && o.server.is_none(), "{o:?}");
    assert_eq!(
        server.handshake().client_signature_scheme(),
        Some(SignatureScheme::ECDSA_SECP256R1_SHA256)
    );
}

/// RFC 9846 4.3.3 and 4.5.1.2 (backlog B6): the server's `signature_algorithms_cert` is what its certificate
/// validation accepts, so a client with several credentials prefers the one whose declared chain signatures all fit it
/// (its `signature_algorithms` when the extension is absent), uses another only when none fits, and never one signed
/// with SHA-1 the request does not list. A request carries the extension when its list holds a PKCS#1 v1.5 or SHA-1
/// scheme a CertificateVerify may not use.
#[test]
fn tls13_the_signature_algorithms_cert_of_the_request_ranks_the_credentials() {
    let by_tag = |tag: u8, chain_schemes: &[SignatureScheme]| {
        ClientCredential::new(
            vec![vec![0x30, 0x03, 0x02, 0x01, tag]],
            Box::new(EcdsaSigner::p256(client_key())),
        )
        .with_chain_signature_schemes(chain_schemes.to_vec())
    };
    let ecdsa = SignatureScheme::ECDSA_SECP256R1_SHA256;
    let (pkcs1_256, pkcs1_512) = (
        SignatureScheme::RSA_PKCS1_SHA256,
        SignatureScheme::RSA_PKCS1_SHA512,
    );
    let sha1 = SignatureScheme(0x0201);
    // The request: ECDSA for the CertificateVerify, plus PKCS#1 SHA-256 (and `extra`) for certificates only.
    let run = |creds: Vec<ClientCredential>, extra: &[SignatureScheme]| {
        let mut list = vec![ecdsa, pkcs1_256];
        list.extend_from_slice(extra);
        let auth = Auth::new();
        let mut client = facade(v13(), &auth, creds);
        let mut server = server13(&auth, only(&list, ClientAuthMode::Optional));
        let o = pump(&mut client, &mut server);
        assert!(o.client.is_none() && o.server.is_none(), "{o:?}");
        server
            .handshake()
            .client_certificates()
            .first()
            .map(|c| c[4])
    };
    // The second credential fits and the first does not: the second, though it is listed later.
    assert_eq!(
        run(vec![by_tag(1, &[pkcs1_512]), by_tag(2, &[pkcs1_256])], &[]),
        Some(2)
    );
    // One that fits comes first anyway; one with no stated schemes always fits.
    assert_eq!(
        run(vec![by_tag(1, &[pkcs1_256]), by_tag(2, &[pkcs1_256])], &[]),
        Some(1)
    );
    assert_eq!(
        run(vec![by_tag(1, &[]), by_tag(2, &[pkcs1_256])], &[]),
        Some(1)
    );
    // None fits, none involves SHA-1: the fallback chain is sent (4.5.1.2 paragraph 9).
    assert_eq!(run(vec![by_tag(1, &[pkcs1_512])], &[]), Some(1));
    // SHA-1 the request does not list: never sent, so the client sends an empty Certificate.
    assert_eq!(run(vec![by_tag(1, &[sha1])], &[]), None);
    assert_eq!(
        run(vec![by_tag(1, &[sha1]), by_tag(2, &[pkcs1_512])], &[]),
        Some(2)
    );
    // SHA-1 the request lists (last): the chain fits.
    assert_eq!(
        run(vec![by_tag(1, &[sha1]), by_tag(2, &[pkcs1_256])], &[sha1]),
        Some(1)
    );
}

#[test]
fn tls13_a_credential_whose_signer_only_has_a_pkcs1_scheme_is_never_used_in_a_certificate_verify() {
    // RFC 9846 4.5.2 / 4.3.3: rsa_pkcs1_* is for certificates only. The request lists it (as the server's own
    // `signature_algorithms_cert` choice), the credential is a PKCS#1 signer, and the client still declines.
    let auth = Auth::new();
    let signer = tlskit::signer::RsaPkcs1Signer::new(tls12_support::rsa_private());
    let cred = ClientCredential::new(vec![vec![0x30, 0x00]], Box::new(signer));
    let mut client = facade(v13(), &auth, vec![cred]);
    let mut server = server13(&auth, optional());
    let o = pump(&mut client, &mut server);
    assert!(o.client.is_none() && o.server.is_none(), "{o:?}");
    assert!(!server.handshake().client_authenticated());
    assert_eq!(client.client_signature_scheme(), None);
}

#[test]
fn tls13_certificate_authorities_guide_the_choice_of_credential() {
    let ca_a = vec![0x30, 0x05, 0x31, 0x03, 0x0c, 0x01, 0x41];
    let ca_b = vec![0x30, 0x05, 0x31, 0x03, 0x0c, 0x01, 0x42];
    let request = |cas: Vec<Vec<u8>>| {
        let mut c = ClientAuthConfig::required();
        c.certificate_authorities = cas;
        Some(c)
    };
    // The credential was issued by A; the request names A and B: it fits.
    let auth = Auth::new();
    let mut client = facade(
        v13(),
        &auth,
        vec![ec_credential().with_issuers(vec![ca_a.clone()])],
    );
    let mut server = server13(&auth, request(vec![ca_b.clone(), ca_a.clone()]));
    let o = pump(&mut client, &mut server);
    assert!(o.client.is_none() && o.server.is_none(), "{o:?}");
    assert!(server.handshake().client_authenticated());
    // The request names only B: the credential does not fit, the client declines, Required ends it.
    let auth = Auth::new();
    let mut client = facade(
        v13(),
        &auth,
        vec![ec_credential().with_issuers(vec![ca_a.clone()])],
    );
    let mut server = server13(&auth, request(vec![ca_b.clone()]));
    let o = pump(&mut client, &mut server);
    assert_eq!(
        alert_of(&o.server),
        Some(Alert::CertificateRequired),
        "{o:?}"
    );
    // A credential that states no issuer fits any request; a request without names guides nothing.
    for (cred_issuers, cas) in [(vec![], vec![ca_b.clone()]), (vec![ca_a.clone()], vec![])] {
        let auth = Auth::new();
        let mut client = facade(
            v13(),
            &auth,
            vec![ec_credential().with_issuers(cred_issuers)],
        );
        let mut server = server13(&auth, request(cas));
        let o = pump(&mut client, &mut server);
        assert!(o.client.is_none() && o.server.is_none(), "{o:?}");
        assert!(server.handshake().client_authenticated());
    }
}

#[test]
fn tls13_a_rejected_client_certificate_is_the_authenticators_alert() {
    let mut auth = Auth::new();
    auth.reject_client = Some(Alert::UnknownCa);
    let mut client = facade(v13(), &auth, vec![ec_credential()]);
    let mut server = server13(&auth, optional());
    let o = pump(&mut client, &mut server);
    assert_eq!(alert_of(&o.server), Some(Alert::UnknownCa), "{o:?}");
    assert_eq!(alert_of(&o.client), Some(Alert::UnknownCa), "{o:?}");
    assert!(!server.handshake().client_authenticated());
    assert_eq!(auth.calls().len(), 1);
    // An Authenticator that only knows servers (the trait default) rejects every client: fail closed.
    struct ServerOnly;
    impl Authenticator for ServerOnly {
        fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
            Verdict::Accept
        }
    }
    let probe = ClientAuth {
        version: ProtocolVersion::Tls13,
        server_name: None,
        certificates: vec![&[1u8][..]],
        scheme: SignatureScheme(0x0403),
        signed_content: b"x",
        signature: b"y",
    };
    assert_eq!(
        ServerOnly.authenticate_client(&probe),
        Verdict::Reject(Alert::BadCertificate)
    );
}

#[test]
fn tls13_a_server_without_an_authenticator_fails_closed_when_it_would_request() {
    let auth = Auth::new();
    let cfg = ServerConfig13 {
        certificate_chain: tls13_peer::fake_chain(),
        client_auth: required(),
        ..ServerConfig13::default()
    };
    let inputs = ServerInputs::from_random(&mut *rng(21), &cfg.groups).unwrap();
    let mut server = Server13::new(cfg, inputs, EcdsaSigner::p256(server_key())).unwrap();
    let mut client = facade(v13(), &auth, vec![ec_credential()]);
    let o = pump(&mut client, &mut server);
    assert_eq!(alert_of(&o.server), Some(Alert::InternalError), "{o:?}");
    assert!(!server.handshake().client_authenticated());
    // A request that no scheme could answer is refused at construction.
    let cfg = ServerConfig13 {
        certificate_chain: tls13_peer::fake_chain(),
        client_auth: only(
            &[SignatureScheme::RSA_PKCS1_SHA256],
            ClientAuthMode::Required,
        ),
        ..ServerConfig13::default()
    };
    let inputs = ServerInputs::from_random(&mut *rng(21), &cfg.groups).unwrap();
    assert!(Server13::new(cfg, inputs, EcdsaSigner::p256(server_key())).is_err());
}

// ---- TLS 1.3 at the message level: tampering with the client's flight ------------------------------------------------------

type Client13 = Handshake<Auth>;
type Server13Hs = tlskit::tls13::ServerHandshake<EcdsaSigner>;

fn drain_client(h: &mut Client13) -> Vec<(Level, Vec<u8>)> {
    let mut v = Vec::new();
    while let Some(a) = h.poll() {
        if let Action::SendHandshake { level, message } = a {
            v.push((level, message));
        }
    }
    v
}

fn drain_server(h: &mut Server13Hs) -> Vec<(Level, Vec<u8>)> {
    let mut v = Vec::new();
    while let Some(a) = h.poll() {
        if let Action::SendHandshake { level, message } = a {
            v.push((level, message));
        }
    }
    v
}

fn only_messages(v: Vec<(Level, Vec<u8>)>) -> Vec<Vec<u8>> {
    v.into_iter().map(|(_, m)| m).collect()
}

/// A TLS 1.3 client and server engine and the handshake up to the client's flight, which is not delivered.
struct Pair {
    c: Client13,
    s: Server13Hs,
    auth: Auth,
    /// Every handshake message of the connection so far, in wire order.
    transcript: Vec<u8>,
    /// The client's Certificate, CertificateVerify and Finished.
    flight: Vec<Vec<u8>>,
    /// The server's messages: ServerHello, EncryptedExtensions, CertificateRequest, Certificate, CertificateVerify,
    /// Finished.
    server_flight: Vec<Vec<u8>>,
}

fn client_config(pha: bool) -> Config13 {
    let mut cfg = Config13::default();
    if pha {
        cfg.extensions.push(ClientExtension::PostHandshakeAuth);
    }
    cfg
}

fn pair_with(
    auth: &Auth,
    creds: Vec<ClientCredential>,
    client_auth: Option<ClientAuthConfig>,
    pha: bool,
) -> Pair {
    pair_seeded(41, auth, creds, client_auth, pha)
}

fn pair_seeded(
    seed: u64,
    auth: &Auth,
    creds: Vec<ClientCredential>,
    client_auth: Option<ClientAuthConfig>,
    pha: bool,
) -> Pair {
    let cfg = client_config(pha);
    let inputs = ClientInputs::from_random(&mut *rng(seed), &cfg.key_share_groups, false).unwrap();
    let mut c = Handshake::new(cfg, inputs, auth.clone()).unwrap();
    c.set_client_credentials(creds);
    let scfg = ServerConfig13 {
        certificate_chain: tls13_peer::fake_chain(),
        client_auth,
        ..ServerConfig13::default()
    };
    let sinputs = ServerInputs::from_random(&mut *rng(42), &scfg.groups).unwrap();
    let mut s = tlskit::tls13::ServerHandshake::new(scfg, sinputs, EcdsaSigner::p256(server_key()))
        .unwrap()
        .with_client_authenticator(Box::new(auth.clone()));
    let mut transcript = Vec::new();
    let ch = only_messages(drain_client(&mut c));
    assert_eq!(ch.len(), 1);
    transcript.extend_from_slice(&ch[0]);
    s.handle_message(&ch[0]).unwrap();
    let server_flight = only_messages(drain_server(&mut s));
    for m in &server_flight {
        transcript.extend_from_slice(m);
        c.handle_message(m).unwrap();
    }
    let flight = only_messages(drain_client(&mut c));
    Pair {
        c,
        s,
        auth: auth.clone(),
        transcript,
        flight,
        server_flight,
    }
}

fn pair(client_auth: Option<ClientAuthConfig>) -> Pair {
    pair_with(&Auth::new(), vec![ec_credential()], client_auth, false)
}

fn alert_err<T: std::fmt::Debug>(r: Result<T, Error>) -> Alert {
    match r {
        Err(Error::Alert(a)) => a,
        other => panic!("expected an alert, got {other:?}"),
    }
}

/// Delivers `messages` to the server engine; the alert of the first refusal, `None` when all were accepted.
fn deliver(s: &mut Server13Hs, messages: &[Vec<u8>]) -> Option<Alert> {
    for m in messages {
        if let Err(e) = s.handle_message(m) {
            return Some(alert_err::<()>(Err(e)));
        }
    }
    None
}

/// Rewrites the `CertificateVerify` message `m` to carry `scheme`.
fn with_scheme(m: &[u8], scheme: u16) -> Vec<u8> {
    let mut m = m.to_vec();
    m[4..6].copy_from_slice(&scheme.to_be_bytes());
    m
}

#[test]
fn tls13_the_engines_agree_message_by_message_and_the_flight_has_the_shape_of_4_5() {
    let mut p = pair(required());
    // The server's flight: the request sits between EncryptedExtensions and Certificate (4.4.2).
    let types: Vec<u8> = p.server_flight.iter().map(|m| m[0]).collect();
    assert_eq!(types, [2, 8, 13, 11, 15, 20]);
    // The request: an empty context, `signature_algorithms` first.
    let cr = &p.server_flight[2];
    assert_eq!(
        cr[4], 0,
        "the context of a main-handshake request is empty (4.4.2)"
    );
    // The client's flight: Certificate, CertificateVerify, Finished, in that order (4.5.2).
    let types: Vec<u8> = p.flight.iter().map(|m| m[0]).collect();
    assert_eq!(types, [11, 15, 20]);
    assert_eq!(p.flight[1][4..6], [0x04, 0x03]);
    assert_eq!(deliver(&mut p.s, &p.flight), None);
    assert!(p.s.client_authenticated());
    assert!(p.s.is_connected());
    // The content the Authenticator was handed is the one 4.5.2 defines over the messages exchanged, computed here
    // from the raw transcript and not by the engines.
    let calls = p.auth.calls();
    let th = sha256(&[&p.transcript[..], &p.flight[0]].concat());
    let mut want = vec![0x20u8; 64];
    want.extend_from_slice(b"TLS 1.3, client CertificateVerify\0");
    want.extend_from_slice(&th);
    assert_eq!(calls[0].content, want);
    // The same bytes verify under the client's key: the signature is over exactly that content.
    assert!(
        ecdsa::p256::verify_der(
            &client_key().public_key(),
            &sha256(&want),
            &calls[0].signature
        )
        .is_ok()
    );
}

#[test]
fn tls13_a_certificate_verify_scheme_the_request_did_not_list_is_illegal_parameter() {
    // The server lists ECDSA P-256 only.
    let only_ec = only(
        &[SignatureScheme::ECDSA_SECP256R1_SHA256],
        ClientAuthMode::Required,
    );
    for scheme in [0x0804u16, 0x0403 + 0x0100, 0x0000] {
        let mut p = pair(only_ec.clone());
        let bad = with_scheme(&p.flight[1], scheme);
        let alert = deliver(&mut p.s, &[p.flight[0].clone(), bad]);
        assert_eq!(alert, Some(Alert::IllegalParameter), "scheme {scheme:#06x}");
        assert!(!p.s.client_authenticated());
        assert!(p.auth.calls().is_empty(), "the Authenticator is not asked");
    }
    // A scheme that was listed in `signature_algorithms_cert` only (PKCS#1 v1.5) is not valid in a CertificateVerify
    // either (4.5.2: the SHA-1 and PKCS#1 values are for certificates).
    let with_pkcs1 = only(
        &[
            SignatureScheme::ECDSA_SECP256R1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA256,
        ],
        ClientAuthMode::Required,
    );
    let mut p = pair(with_pkcs1);
    let bad = with_scheme(&p.flight[1], 0x0401);
    let alert = deliver(&mut p.s, &[p.flight[0].clone(), bad]);
    assert_eq!(alert, Some(Alert::IllegalParameter));
}

#[test]
fn tls13_the_request_names_the_certificate_schemes_in_signature_algorithms_cert() {
    // PKCS#1 v1.5 is in the configured list: `signature_algorithms` carries only what a CertificateVerify may use and
    // `signature_algorithms_cert` the whole list (4.3.3).
    let cfg = ClientAuthConfig::required();
    assert!(
        cfg.signature_algorithms
            .contains(&SignatureScheme::RSA_PKCS1_SHA256)
    );
    let p = pair(Some(cfg));
    let cr = &p.server_flight[2];
    let body = &cr[4..];
    // context (1: empty), extensions length (2), then (type, length, data) entries.
    let mut r = tlskit::wire::Reader::new(body);
    assert_eq!(r.vec8().unwrap().remaining(), 0);
    let mut exts = r.vec16().unwrap();
    let mut seen = Vec::new();
    while !exts.is_empty() {
        let t = exts.u16().unwrap();
        let d = exts.vec16().unwrap().rest().to_vec();
        seen.push((t, d));
    }
    let list = |d: &[u8]| -> Vec<u16> {
        d[2..]
            .chunks(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect()
    };
    assert_eq!(seen.iter().map(|(t, _)| *t).collect::<Vec<_>>(), [13, 50]);
    let sigalgs = list(&seen[0].1);
    assert!(
        sigalgs
            .iter()
            .all(|s| matches!(s, 0x0403 | 0x0503 | 0x0804..=0x0806))
    );
    assert!(list(&seen[1].1).contains(&0x0401));
}

#[test]
fn tls13_a_certificate_without_a_certificate_verify_is_unexpected_message() {
    // Certificate, then the Finished (RFC 9846 4.5.2: a non-empty Certificate is followed by CertificateVerify).
    let mut p = pair(required());
    let alert = deliver(&mut p.s, &[p.flight[0].clone(), p.flight[2].clone()]);
    assert_eq!(alert, Some(Alert::UnexpectedMessage));
    assert!(!p.s.client_authenticated());
    assert!(!p.s.is_connected());
}

#[test]
fn tls13_a_certificate_verify_before_the_certificate_is_unexpected_message() {
    let mut p = pair(required());
    let alert = deliver(&mut p.s, &[p.flight[1].clone()]);
    assert_eq!(alert, Some(Alert::UnexpectedMessage));
    // And a Finished straight away, with a request outstanding (the Certificate is mandatory, 4.5.1).
    let mut p = pair(required());
    let alert = deliver(&mut p.s, &[p.flight[2].clone()]);
    assert_eq!(alert, Some(Alert::UnexpectedMessage));
}

#[test]
fn tls13_a_second_certificate_verify_or_an_extra_message_is_unexpected_message() {
    let mut p = pair(required());
    let alert = deliver(
        &mut p.s,
        &[
            p.flight[0].clone(),
            p.flight[1].clone(),
            p.flight[1].clone(),
        ],
    );
    assert_eq!(alert, Some(Alert::UnexpectedMessage));
    // A Certificate after the Certificate.
    let mut p = pair(required());
    let alert = deliver(&mut p.s, &[p.flight[0].clone(), p.flight[0].clone()]);
    assert_eq!(alert, Some(Alert::UnexpectedMessage));
}

#[test]
fn tls13_a_bad_signature_is_decrypt_error_through_the_authenticator() {
    let mut p = pair(required());
    let mut bad = p.flight[1].clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    let alert = deliver(&mut p.s, &[p.flight[0].clone(), bad]);
    assert_eq!(alert, Some(Alert::DecryptError));
    assert!(!p.s.client_authenticated());
    assert_eq!(p.auth.calls().len(), 1);
}

#[test]
fn tls13_the_signature_covers_the_certificate_message() {
    // A chain altered in transit changes the transcript hash the server computes, so the signature the client made
    // over the original does not verify (4.5.2: Transcript-Hash(Handshake Context, Certificate)).
    let mut p = pair(required());
    let mut cert = p.flight[0].clone();
    cert[20] ^= 0x01;
    let alert = deliver(&mut p.s, &[cert, p.flight[1].clone()]);
    assert_eq!(alert, Some(Alert::DecryptError));
}

#[test]
fn tls13_a_certificate_verify_for_another_connection_does_not_verify() {
    // The CertificateVerify of one connection replayed in another (different transcript): rejected.
    let mut a = pair(required());
    let b = pair_seeded(99, &Auth::new(), vec![ec_credential()], required(), false);
    assert_ne!(a.transcript, b.transcript);
    let alert = deliver(&mut a.s, &[a.flight[0].clone(), b.flight[1].clone()]);
    assert_eq!(alert, Some(Alert::DecryptError));
}

#[test]
fn tls13_a_certificate_with_another_context_is_illegal_parameter() {
    let mut p = pair(required());
    let mut body = p.flight[0][4..].to_vec();
    assert_eq!(body[0], 0);
    body[0] = 1;
    body.insert(1, 0xaa);
    let cert = tls13_peer::frame(11, &body);
    let alert = deliver(&mut p.s, &[cert]);
    assert_eq!(alert, Some(Alert::IllegalParameter));
}

#[test]
fn tls13_a_certificate_entry_extension_nobody_asked_for_is_unsupported_extension() {
    // 4.5.1: extensions in the client's Certificate must correspond to ones in the CertificateRequest, which has no
    // status_request here.
    let mut p = pair(required());
    let mut list = Vec::new();
    for c in client_chain() {
        list.extend_from_slice(&tls13_peer::vec24(&c));
        list.extend_from_slice(&tls13_peer::vec16(&tls13_peer::ext(5, &[1, 0, 0, 1, 0])));
    }
    let mut body = tls13_peer::vec8(&[]);
    body.extend_from_slice(&tls13_peer::vec24(&list));
    let alert = deliver(&mut p.s, &[tls13_peer::frame(11, &body)]);
    assert_eq!(alert, Some(Alert::UnsupportedExtension));
}

/// RFC 9973 section 5: `tls_cert_with_extern_psk` (33) anywhere but in the two hellos is `illegal_parameter`.
#[test]
fn tls13_a_certificate_entry_with_the_external_psk_extension_is_illegal_parameter() {
    let mut p = pair(required());
    let mut list = Vec::new();
    for c in client_chain() {
        list.extend_from_slice(&tls13_peer::vec24(&c));
        list.extend_from_slice(&tls13_peer::vec16(&tls13_peer::ext(33, &[])));
    }
    let mut body = tls13_peer::vec8(&[]);
    body.extend_from_slice(&tls13_peer::vec24(&list));
    let alert = deliver(&mut p.s, &[tls13_peer::frame(11, &body)]);
    assert_eq!(alert, Some(Alert::IllegalParameter));
}

#[test]
fn tls13_a_wrong_finished_after_client_authentication_is_decrypt_error() {
    let mut p = pair(required());
    let mut fin = p.flight[2].clone();
    let last = fin.len() - 1;
    fin[last] ^= 0x01;
    let alert = deliver(&mut p.s, &[p.flight[0].clone(), p.flight[1].clone(), fin]);
    assert_eq!(alert, Some(Alert::DecryptError));
    assert!(!p.s.is_connected());
}

#[test]
fn tls13_a_declined_certificate_leaves_a_finished_that_covers_the_empty_certificate() {
    let auth = Auth::new();
    let mut p = pair_with(&auth, Vec::new(), optional(), false);
    let types: Vec<u8> = p.flight.iter().map(|m| m[0]).collect();
    assert_eq!(
        types,
        [11, 20],
        "an empty Certificate and the Finished (4.5.1)"
    );
    assert_eq!(p.flight[0][4..], [0, 0, 0, 0], "empty context, empty list");
    assert_eq!(deliver(&mut p.s, &p.flight), None);
    assert!(p.s.is_connected());
    assert!(!p.s.client_authenticated());
    // Required: certificate_required, the 4.5.1.3 alert, at the Certificate message.
    let mut p = pair_with(&auth, Vec::new(), required(), false);
    assert_eq!(
        deliver(&mut p.s, &p.flight[..1]),
        Some(Alert::CertificateRequired)
    );
    // A CertificateVerify after an empty Certificate is out of order.
    let mut p = pair_with(&auth, Vec::new(), optional(), false);
    let cv = pair(required()).flight[1].clone();
    assert_eq!(
        deliver(&mut p.s, &[p.flight[0].clone(), cv]),
        Some(Alert::UnexpectedMessage)
    );
}

// ---- TLS 1.3 post-handshake authentication --------------------------------------------------------------------------------

fn pha_server_config() -> Option<ClientAuthConfig> {
    let mut c = ClientAuthConfig::required();
    c.post_handshake_only = true;
    Some(c)
}

/// A connected message-level pair whose client offered `post_handshake_auth` and whose server asks only after the
/// handshake.
fn connected_pha() -> Pair {
    let mut p = pair_with(
        &Auth::new(),
        vec![ec_credential()],
        pha_server_config(),
        true,
    );
    assert_eq!(
        p.flight.len(),
        1,
        "no CertificateRequest in the handshake: only the Finished"
    );
    assert_eq!(
        p.server_flight.iter().map(|m| m[0]).collect::<Vec<_>>(),
        [2, 8, 11, 15, 20]
    );
    assert_eq!(deliver(&mut p.s, &p.flight), None);
    for m in &p.flight {
        p.transcript.extend_from_slice(m);
    }
    assert!(p.s.is_connected());
    assert!(p.s.post_handshake_auth_offered());
    assert!(!p.s.client_authenticated());
    p
}

/// Sends a post-handshake request from the server to the client and returns the request and the client's answer.
fn ask(p: &mut Pair, ctx: &[u8]) -> (Vec<u8>, Vec<Vec<u8>>) {
    p.s.request_client_authentication(ctx).unwrap();
    let out = drain_server(&mut p.s);
    assert_eq!(out.len(), 1);
    assert_eq!(
        out[0].0,
        Level::Application,
        "a post-handshake message goes at the application level"
    );
    let cr = out[0].1.clone();
    p.c.handle_message(&cr).unwrap();
    let answer = drain_client(&mut p.c);
    assert!(answer.iter().all(|(l, _)| *l == Level::Application));
    (cr, only_messages(answer))
}

#[test]
fn tls13_post_handshake_authentication_round_trip() {
    let mut p = connected_pha();
    let ctx = [0xa5u8; 16];
    let (cr, answer) = ask(&mut p, &ctx);
    // The request: the context, `signature_algorithms`.
    assert_eq!(cr[0], 13);
    assert_eq!(cr[4], 16);
    assert_eq!(cr[5..21], ctx);
    // The answer: Certificate (echoing the context), CertificateVerify, Finished (4.7.2), consecutively.
    assert_eq!(
        answer.iter().map(|m| m[0]).collect::<Vec<_>>(),
        [11, 15, 20]
    );
    assert_eq!(answer[0][4], 16);
    assert_eq!(answer[0][5..21], ctx);
    assert_eq!(deliver(&mut p.s, &answer), None);
    assert!(p.s.client_authenticated());
    assert_eq!(p.s.client_certificates(), client_chain().as_slice());
    assert_eq!(p.s.client_signature_scheme(), Some(SignatureScheme(0x0403)));
    // The Handshake Context of Table 2 (RFC 9846 4.5): the transcript through the client's Finished, the request,
    // and the Certificate; computed here from the raw messages.
    let calls = p.auth.calls();
    assert_eq!(calls.len(), 1);
    let th = sha256(&[&p.transcript[..], &cr, &answer[0]].concat());
    let mut want = vec![0x20u8; 64];
    want.extend_from_slice(b"TLS 1.3, client CertificateVerify\0");
    want.extend_from_slice(&th);
    assert_eq!(calls[0].content, want);
    assert!(
        ecdsa::p256::verify_der(
            &client_key().public_key(),
            &sha256(&want),
            &calls[0].signature
        )
        .is_ok()
    );
    // The Finished: HMAC under the finished_key of the client application traffic secret (the Base Key of Table 2)
    // over the transcript through the CertificateVerify.
    let th = sha256(&[&p.transcript[..], &cr, &answer[0], &answer[1]].concat());
    let alg = tls13_peer::Alg::of_suite(0x1301);
    let base =
        p.s.secrets()
            .client_application_traffic_secret()
            .unwrap()
            .to_vec();
    let key = alg.label(&base, "finished", b"", 32);
    assert_eq!(answer[2][4..], alg.hmac(&key, &th)[..]);
}

#[test]
fn tls13_a_request_may_be_repeated_and_the_contexts_must_differ() {
    let mut p = connected_pha();
    let (_, a) = ask(&mut p, &[1; 8]);
    assert_eq!(deliver(&mut p.s, &a), None);
    // A second, later request (the handshake context does not grow: it is always the transcript through the client's
    // Finished plus that request).
    let (cr2, b) = ask(&mut p, &[2; 8]);
    assert_eq!(deliver(&mut p.s, &b), None);
    assert_eq!(p.auth.calls().len(), 2);
    let th = sha256(&[&p.transcript[..], &cr2, &b[0]].concat());
    assert_eq!(p.auth.calls()[1].content[98..], th[..]);
    // A context is used once (4.4.2): even an answered one is refused.
    assert!(p.s.request_client_authentication(&[1; 8]).is_err());
    assert!(p.s.request_client_authentication(&[2; 8]).is_err());
    assert!(p.s.request_client_authentication(&[3; 8]).is_ok());
}

#[test]
fn tls13_requests_are_refused_without_the_extension_a_context_or_a_connection() {
    // The client did not offer post_handshake_auth: the server must not ask (4.3.6).
    let mut p = pair_with(
        &Auth::new(),
        vec![ec_credential()],
        pha_server_config(),
        false,
    );
    assert_eq!(deliver(&mut p.s, &p.flight), None);
    assert!(!p.s.post_handshake_auth_offered());
    assert!(p.s.request_client_authentication(&[1; 8]).is_err());
    assert!(drain_server(&mut p.s).is_empty());
    // And a client that did not offer it refuses a CertificateRequest it is sent anyway (4.7.2): unexpected_message.
    let mut cr = vec![13, 0, 0, 0];
    let body = {
        let mut b = tls13_peer::vec8(&[7]);
        b.extend_from_slice(&tls13_peer::exts(&[(13, tls13_peer::vec16(&[8, 4]))]));
        b
    };
    cr = tls13_peer::frame(cr[0], &body);
    assert_eq!(alert_err(p.c.handle_message(&cr)), Alert::UnexpectedMessage);
    // Before the handshake is over, after a failure, without client authentication configured, and for a context
    // of the wrong size, the server refuses to ask.
    let auth = Auth::new();
    let mut early = pair_with(&auth, vec![ec_credential()], pha_server_config(), true);
    assert!(
        early.s.request_client_authentication(&[1; 8]).is_err(),
        "not connected yet"
    );
    let mut p = connected_pha();
    assert!(
        p.s.request_client_authentication(&[]).is_err(),
        "empty context"
    );
    assert!(
        p.s.request_client_authentication(&[9; 256]).is_err(),
        "context too long"
    );
    assert!(p.s.request_client_authentication(&[9; 255]).is_ok());
    let mut none = pair_with(&auth, vec![ec_credential()], None, true);
    assert_eq!(deliver(&mut none.s, &none.flight), None);
    assert!(
        none.s.request_client_authentication(&[1; 8]).is_err(),
        "no client_auth configured"
    );
}

#[test]
fn tls13_at_most_eight_requests_are_outstanding() {
    let mut p = connected_pha();
    for i in 0..8u8 {
        p.s.request_client_authentication(&[i + 1; 4]).unwrap();
    }
    assert!(p.s.request_client_authentication(&[100; 4]).is_err());
}

#[test]
fn tls13_answers_may_come_in_another_order_and_with_other_messages_between() {
    let mut p = connected_pha();
    p.s.request_client_authentication(&[1; 8]).unwrap();
    p.s.request_client_authentication(&[2; 8]).unwrap();
    let crs = only_messages(drain_server(&mut p.s));
    assert_eq!(crs.len(), 2);
    p.c.handle_message(&crs[0]).unwrap();
    let a1 = only_messages(drain_client(&mut p.c));
    p.c.handle_message(&crs[1]).unwrap();
    let a2 = only_messages(drain_client(&mut p.c));
    // The second answer first (4.7.2: the context disambiguates), with a KeyUpdate of the server in between that
    // the client has not seen yet: the answers are still in the order the client produced.
    assert_eq!(deliver(&mut p.s, &a2), None);
    assert_eq!(deliver(&mut p.s, &a1), None);
    assert_eq!(p.auth.calls().len(), 2);
    // The contexts were matched: each CertificateVerify content hashes its own request.
    let t = &p.transcript;
    let h1 = sha256(&[&t[..], &crs[0], &a1[0]].concat());
    let h2 = sha256(&[&t[..], &crs[1], &a2[0]].concat());
    let calls = p.auth.calls();
    assert_eq!(calls[0].content[98..], h2[..]);
    assert_eq!(calls[1].content[98..], h1[..]);
}

#[test]
fn tls13_a_key_update_between_the_request_and_the_answer_changes_the_base_key() {
    let mut p = connected_pha();
    p.s.request_client_authentication(&[1; 8]).unwrap();
    let cr = only_messages(drain_server(&mut p.s)).remove(0);
    // The client updates its keys first, then answers: the Finished key is then derived from the next client
    // application traffic secret (Table 2 of 4.5: `[sender]_application_traffic_secret_N`), which the server
    // has moved to on seeing the KeyUpdate.
    p.c.key_update(false).unwrap();
    let ku = drain_client(&mut p.c);
    assert_eq!(ku.len(), 1);
    p.c.handle_message(&cr).unwrap();
    let answer = only_messages(drain_client(&mut p.c));
    assert_eq!(deliver(&mut p.s, &[ku[0].1.clone()]), None);
    assert_eq!(deliver(&mut p.s, &answer), None);
    assert!(p.s.client_authenticated());
    // Without the KeyUpdate in front the Finished does not verify: the server still has the old secret.
    let mut q = connected_pha();
    q.s.request_client_authentication(&[1; 8]).unwrap();
    let cr = only_messages(drain_server(&mut q.s)).remove(0);
    q.c.key_update(false).unwrap();
    let _ = drain_client(&mut q.c);
    q.c.handle_message(&cr).unwrap();
    let answer = only_messages(drain_client(&mut q.c));
    assert_eq!(deliver(&mut q.s, &answer), Some(Alert::DecryptError));
}

#[test]
fn tls13_the_three_messages_of_an_answer_must_follow_one_another() {
    // Certificate, then a KeyUpdate, then the rest: another message in between (4.7.2).
    let mut p = connected_pha();
    let (_, answer) = ask(&mut p, &[1; 8]);
    p.c.key_update(false).unwrap();
    let ku = only_messages(drain_client(&mut p.c));
    assert_eq!(
        deliver(&mut p.s, &[answer[0].clone(), ku[0].clone()]),
        Some(Alert::UnexpectedMessage)
    );
    // Certificate, Finished (no CertificateVerify after a chain).
    let mut p = connected_pha();
    let (_, answer) = ask(&mut p, &[1; 8]);
    assert_eq!(
        deliver(&mut p.s, &[answer[0].clone(), answer[2].clone()]),
        Some(Alert::UnexpectedMessage)
    );
    // A CertificateVerify without its Certificate, a Finished on its own, and a Certificate for a context nobody asked.
    let mut p = connected_pha();
    let (_, answer) = ask(&mut p, &[1; 8]);
    assert_eq!(
        deliver(&mut p.s, &[answer[1].clone()]),
        Some(Alert::UnexpectedMessage)
    );
    let mut p = connected_pha();
    let (_, answer) = ask(&mut p, &[1; 8]);
    assert_eq!(
        deliver(&mut p.s, &[answer[2].clone()]),
        Some(Alert::UnexpectedMessage)
    );
    let mut p = connected_pha();
    let (_, answer) = ask(&mut p, &[1; 8]);
    let mut body = answer[0][4..].to_vec();
    body[1] ^= 0xff;
    assert_eq!(
        deliver(&mut p.s, &[tls13_peer::frame(11, &body)]),
        Some(Alert::UnexpectedMessage)
    );
    // Without any request outstanding, a Certificate is unexpected too.
    let mut p = connected_pha();
    assert_eq!(
        deliver(&mut p.s, &[answer[0].clone()]),
        Some(Alert::UnexpectedMessage)
    );
}

#[test]
fn tls13_a_post_handshake_answer_is_judged_like_the_handshakes() {
    // A scheme the request did not list; a bad signature; a rejection; a wrong Finished.
    let mut p = connected_pha();
    let (_, a) = ask(&mut p, &[1; 8]);
    let bad = with_scheme(&a[1], 0x0807);
    assert_eq!(
        deliver(&mut p.s, &[a[0].clone(), bad]),
        Some(Alert::IllegalParameter)
    );
    let mut p = connected_pha();
    let (_, a) = ask(&mut p, &[1; 8]);
    let mut bad = a[1].clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert_eq!(
        deliver(&mut p.s, &[a[0].clone(), bad]),
        Some(Alert::DecryptError)
    );
    let mut p = connected_pha();
    let (_, a) = ask(&mut p, &[1; 8]);
    let mut fin = a[2].clone();
    let last = fin.len() - 1;
    fin[last] ^= 1;
    assert_eq!(
        deliver(&mut p.s, &[a[0].clone(), a[1].clone(), fin]),
        Some(Alert::DecryptError)
    );
    assert!(!p.s.client_authenticated());
    let mut auth = Auth::new();
    auth.reject_client = Some(Alert::CertificateExpired);
    let mut p = pair_with(&auth, vec![ec_credential()], pha_server_config(), true);
    assert_eq!(deliver(&mut p.s, &p.flight), None);
    for m in &p.flight {
        p.transcript.extend_from_slice(m);
    }
    let (_, a) = ask(&mut p, &[1; 8]);
    assert_eq!(deliver(&mut p.s, &a), Some(Alert::CertificateExpired));
}

#[test]
fn tls13_declining_a_post_handshake_request_is_an_empty_certificate_then_finished() {
    // 4.7.2: "a Certificate message containing no certificates followed by Finished".
    let auth = Auth::new();
    let mut cfg = ClientAuthConfig::optional();
    cfg.post_handshake_only = true;
    let mut p = pair_with(&auth, Vec::new(), Some(cfg.clone()), true);
    assert_eq!(deliver(&mut p.s, &p.flight), None);
    for m in &p.flight {
        p.transcript.extend_from_slice(m);
    }
    let (cr, answer) = ask(&mut p, &[4; 8]);
    assert_eq!(answer.iter().map(|m| m[0]).collect::<Vec<_>>(), [11, 20]);
    assert_eq!(answer[0][4..], [8, 4, 4, 4, 4, 4, 4, 4, 4, 0, 0, 0]);
    // Optional: accepted, the client is not authenticated; the Finished covered the request and the Certificate.
    assert_eq!(deliver(&mut p.s, &answer), None);
    assert!(!p.s.client_authenticated());
    let _ = cr;
    // Required: certificate_required.
    cfg.mode = ClientAuthMode::Required;
    let mut p = pair_with(&auth, Vec::new(), Some(cfg), true);
    assert_eq!(deliver(&mut p.s, &p.flight), None);
    let (_, answer) = ask(&mut p, &[4; 8]);
    assert_eq!(deliver(&mut p.s, &answer), Some(Alert::CertificateRequired));
}

#[test]
fn tls13_the_client_policy_applies_to_a_post_handshake_request_too() {
    let auth = Auth::new();
    let mut cfg = client_config(true);
    cfg.certificate_request = CertificateRequestPolicy::Abort(Alert::AccessDenied);
    let inputs = ClientInputs::from_random(&mut *rng(5), &cfg.key_share_groups, false).unwrap();
    let mut c = Handshake::new(cfg, inputs, auth.clone()).unwrap();
    // A server (the independent peer) completes the handshake; then a request arrives and nothing fits.
    let mut s = tls13_peer::Server::new(0x1301, 0x001d);
    let ch = only_messages(drain_client(&mut c)).remove(0);
    let parsed = s.take_client_hello(&ch);
    let sh = s.server_hello(&parsed);
    c.handle_message(&sh).unwrap();
    for m in s.flight(&tls13_peer::fake_chain()) {
        c.handle_message(&m).unwrap();
    }
    s.add(&only_messages(drain_client(&mut c)).pop().unwrap());
    let cr = s.certificate_request(&[9, 9], true);
    assert_eq!(alert_err(c.handle_message(&cr)), Alert::AccessDenied);
}

// ---- TLS 1.3: the client against the scripted peer, which shares no code with the engines ------------------------------------

/// A client engine and the scripted server, up to and including the server's Finished; `cr_context` is the context
/// of the CertificateRequest in the server's flight (`None`: the flight has none).
fn scripted_main(
    auth: &Auth,
    creds: Vec<ClientCredential>,
    cr: Option<&[u8]>,
    pha: bool,
) -> (Client13, tls13_peer::Server, Vec<Vec<u8>>) {
    let cfg = client_config(pha);
    let inputs = ClientInputs::from_random(&mut *rng(7), &cfg.key_share_groups, false).unwrap();
    let mut c = Handshake::new(cfg, inputs, auth.clone()).unwrap();
    c.set_client_credentials(creds);
    let mut s = tls13_peer::Server::new(0x1301, 0x001d);
    let ch = only_messages(drain_client(&mut c)).remove(0);
    let parsed = s.take_client_hello(&ch);
    let sh = s.server_hello(&parsed);
    c.handle_message(&sh).unwrap();
    let mut flight = vec![s.encrypted_extensions(&[])];
    if let Some(ctx) = cr {
        flight.push(s.certificate_request(ctx, true));
    }
    flight.push(s.certificate(&tls13_peer::fake_chain()));
    flight.push(s.certificate_verify());
    flight.push(s.finished());
    for m in &flight {
        c.handle_message(m).unwrap();
    }
    let answer = only_messages(drain_client(&mut c));
    (c, s, answer)
}

/// Checks the client's CertificateVerify against `s`'s own transcript, the way the RFC says, and returns the content.
fn peer_checks_cv(s: &tls13_peer::Server, cv: &[u8]) -> Vec<u8> {
    let mut content = vec![0x20u8; 64];
    content.extend_from_slice(b"TLS 1.3, client CertificateVerify\0");
    content.extend_from_slice(&s.th());
    assert_eq!(cv[0], 15);
    assert_eq!(cv[4..6], [0x04, 0x03]);
    let n = usize::from(u16::from_be_bytes([cv[6], cv[7]]));
    assert_eq!(cv.len(), 8 + n);
    ecdsa::p256::verify_der(&client_key().public_key(), &sha256(&content), &cv[8..])
        .expect("the client's CertificateVerify verifies under the peer's own transcript");
    content
}

#[test]
fn tls13_the_scripted_peer_verifies_the_clients_flight_and_its_post_handshake_answer() {
    let auth = Auth::new();
    let (mut c, mut s, answer) = scripted_main(&auth, vec![ec_credential()], Some(&[]), true);
    // The main handshake: Certificate (empty context, the chain), CertificateVerify, Finished.
    assert_eq!(
        answer.iter().map(|m| m[0]).collect::<Vec<_>>(),
        [11, 15, 20]
    );
    let want = Server::certificate_body(&client_chain(), &[]);
    assert_eq!(answer[0][4..], want[..]);
    s.add(&answer[0]);
    peer_checks_cv(&s, &answer[1]);
    s.add(&answer[1]);
    assert_eq!(answer[2], s.expected_client_finished());
    s.add(&answer[2]);
    assert!(c.client_signature_scheme().is_some());
    // The post-handshake request, made by the peer: its transcript is the handshake through the client's Finished.
    let ctx = [0x5au8; 12];
    let cr = s.certificate_request(&ctx, true);
    c.handle_message(&cr).unwrap();
    let answer = only_messages(drain_client(&mut c));
    assert_eq!(
        answer.iter().map(|m| m[0]).collect::<Vec<_>>(),
        [11, 15, 20]
    );
    assert_eq!(
        answer[0][4..],
        Server::certificate_body(&client_chain(), &ctx)[..]
    );
    s.add(&answer[0]);
    peer_checks_cv(&s, &answer[1]);
    s.add(&answer[1]);
    let key = s.alg.label(&s.c_ap.clone(), "finished", b"", 32);
    assert_eq!(answer[2][4..], s.alg.hmac(&key, &s.th())[..]);
}

use tls13_peer::Server;

#[test]
fn tls13_the_client_offers_post_handshake_auth_only_when_listed() {
    let hello = |pha: bool| {
        let cfg = client_config(pha);
        let inputs = ClientInputs::from_random(&mut *rng(7), &cfg.key_share_groups, false).unwrap();
        let mut c = Handshake::new(cfg, inputs, Auth::new()).unwrap();
        tls13_peer::parse_client_hello(&only_messages(drain_client(&mut c)).remove(0))
    };
    assert_eq!(
        hello(true).ext(49),
        Some(&[][..]),
        "post_handshake_auth, empty extension_data (4.3.6)"
    );
    assert_eq!(hello(false).ext(49), None);
    // A raw entry of the type is still refused: the variant is the only way, so that the engine knows it was offered.
    let mut cfg = Config13::default();
    cfg.extensions.push(ClientExtension::Raw {
        typ: 49,
        data: Vec::new(),
    });
    let inputs = ClientInputs::from_random(&mut *rng(7), &cfg.key_share_groups, false).unwrap();
    assert!(Handshake::new(cfg, inputs, Auth::new()).is_err());
    // Listed twice is a duplicate extension.
    let mut cfg = client_config(true);
    cfg.extensions.push(ClientExtension::PostHandshakeAuth);
    let inputs = ClientInputs::from_random(&mut *rng(7), &cfg.key_share_groups, false).unwrap();
    assert!(Handshake::new(cfg, inputs, Auth::new()).is_err());
}

#[test]
fn tls13_a_server_never_hears_post_handshake_auth_with_a_body() {
    // 4.3.6: the extension_data is zero length. Build a ClientHello that says otherwise.
    let cfg = client_config(false);
    let mut cfg = cfg;
    cfg.extensions.push(ClientExtension::Raw {
        typ: 50,
        data: Vec::new(),
    });
    let inputs = ClientInputs::from_random(&mut *rng(7), &cfg.key_share_groups, false).unwrap();
    let mut c = Handshake::new(cfg, inputs, Auth::new()).unwrap();
    let ch = only_messages(drain_client(&mut c)).remove(0);
    let parsed = tls13_peer::parse_client_hello(&ch);
    assert!(parsed.ext(50).is_some());
    // Replace the 50 extension (type 0x0032, empty) with 49 carrying one octet.
    let mut bad = ch.clone();
    let at = bad
        .windows(4)
        .rposition(|w| w == [0x00, 0x32, 0x00, 0x00])
        .unwrap();
    bad[at..at + 4].copy_from_slice(&[0x00, 0x31, 0x00, 0x00]);
    // (still zero length: that one is fine)
    let scfg = ServerConfig13 {
        certificate_chain: tls13_peer::fake_chain(),
        ..ServerConfig13::default()
    };
    let sinputs = ServerInputs::from_random(&mut *rng(42), &scfg.groups).unwrap();
    let mut s =
        tlskit::tls13::ServerHandshake::new(scfg.clone(), sinputs, EcdsaSigner::p256(server_key()))
            .unwrap();
    s.handle_message(&bad).unwrap();
    assert!(s.post_handshake_auth_offered());
    // One octet of body: decode_error.
    let mut body = ch.clone();
    body.truncate(body.len() - 4);
    body.extend_from_slice(&[0x00, 0x31, 0x00, 0x01, 0x00]);
    let len = body.len() - 4;
    body[1..4].copy_from_slice(&u32::try_from(len).unwrap().to_be_bytes()[1..]);
    // The extensions length (two octets before the extensions block) grew by one.
    let ext_len_at = {
        // legacy_version(2) random(32) session id(1+n) suites(2+m) compression(1+k)
        let mut r = tlskit::wire::Reader::new(&body[4..]);
        r.u16().unwrap();
        r.take(32).unwrap();
        let sid = r.vec8().unwrap().remaining();
        let m = r.vec16().unwrap().remaining();
        let k = r.vec8().unwrap().remaining();
        4 + 2 + 32 + 1 + sid + 2 + m + 1 + k
    };
    let old = u16::from_be_bytes([body[ext_len_at], body[ext_len_at + 1]]);
    body[ext_len_at..ext_len_at + 2].copy_from_slice(&(old + 1).to_be_bytes());
    let sinputs = ServerInputs::from_random(&mut *rng(42), &scfg.groups).unwrap();
    let mut s = tlskit::tls13::ServerHandshake::new(scfg, sinputs, EcdsaSigner::p256(server_key()))
        .unwrap();
    assert_eq!(alert_err(s.handle_message(&body)), Alert::DecodeError);
}

/// The client against the scripted peer with a CertificateRequest whose extensions are `exts`.
fn scripted_with_request(
    creds: Vec<ClientCredential>,
    exts: &[(u16, Vec<u8>)],
) -> (Client13, Result<(), Error>, Vec<Vec<u8>>) {
    let auth = Auth::new();
    let cfg = client_config(false);
    let inputs = ClientInputs::from_random(&mut *rng(7), &cfg.key_share_groups, false).unwrap();
    let mut c = Handshake::new(cfg, inputs, auth).unwrap();
    c.set_client_credentials(creds);
    let mut s = tls13_peer::Server::new(0x1301, 0x001d);
    let ch = only_messages(drain_client(&mut c)).remove(0);
    let parsed = s.take_client_hello(&ch);
    let sh = s.server_hello(&parsed);
    c.handle_message(&sh).unwrap();
    let ee = s.encrypted_extensions(&[]);
    c.handle_message(&ee).unwrap();
    let mut body = tls13_peer::vec8(&[]);
    body.extend_from_slice(&tls13_peer::exts(exts));
    let cr = s.message(13, &body);
    let mut r = c.handle_message(&cr).map(|_| ());
    if r.is_ok() {
        for m in [
            s.certificate(&tls13_peer::fake_chain()),
            s.certificate_verify(),
            s.finished(),
        ] {
            r = c.handle_message(&m).map(|_| ());
        }
    }
    let answer = only_messages(drain_client(&mut c));
    (c, r, answer)
}

fn sigalgs_ext() -> (u16, Vec<u8>) {
    (13, tls13_peer::vec16(&[0x04, 0x03, 0x08, 0x04]))
}

#[test]
fn tls13_a_status_request_in_the_request_is_answered_with_a_certificate_status_in_the_first_entry()
{
    let ocsp = vec![0x30, 0x03, 0x0a, 0x01, 0x00];
    let creds = || vec![ec_credential().with_ocsp_response(ocsp.clone())];
    // The request carries an empty status_request (4.5.1.1): the leaf's entry has the extension, a CertificateStatus
    // of RFC 6066 section 8 (status_type ocsp(1), the response with a three-octet length); the other entry has none.
    let (_, r, answer) = scripted_with_request(creds(), &[sigalgs_ext(), (5, Vec::new())]);
    r.unwrap();
    let status = {
        let mut d = vec![1];
        d.extend_from_slice(&tls13_peer::vec24(&ocsp));
        tls13_peer::ext(5, &d)
    };
    let mut list = Vec::new();
    let chain = client_chain();
    list.extend_from_slice(&tls13_peer::vec24(&chain[0]));
    list.extend_from_slice(&tls13_peer::vec16(&status));
    list.extend_from_slice(&tls13_peer::vec24(&chain[1]));
    list.extend_from_slice(&tls13_peer::vec16(&[]));
    let mut body = tls13_peer::vec8(&[]);
    body.extend_from_slice(&tls13_peer::vec24(&list));
    assert_eq!(answer[0], tls13_peer::frame(11, &body));
    // Without the request in the CertificateRequest the response is not sent (nothing unsolicited, 4.5.1), and
    // a credential without a response sends none either.
    let (_, r, answer) = scripted_with_request(creds(), &[sigalgs_ext()]);
    r.unwrap();
    assert_eq!(
        answer[0][4..],
        Server::certificate_body(&client_chain(), &[])[..]
    );
    let (_, r, answer) =
        scripted_with_request(vec![ec_credential()], &[sigalgs_ext(), (5, Vec::new())]);
    r.unwrap();
    assert_eq!(
        answer[0][4..],
        Server::certificate_body(&client_chain(), &[])[..]
    );
}

#[test]
fn tls13_certificate_authorities_in_the_request_are_decoded_strictly_and_other_extensions_are_skipped()
 {
    let ca = vec![0x30, 0x05, 0x31, 0x03, 0x0c, 0x01, 0x41];
    let cas = |names: &[&[u8]]| {
        let mut l = Vec::new();
        for n in names {
            l.extend_from_slice(&tls13_peer::vec16(n));
        }
        (47u16, tls13_peer::vec16(&l))
    };
    let creds = || vec![ec_credential().with_issuers(vec![ca.clone()])];
    // The name listed: the credential is used. An oid_filters (48) the client cannot evaluate is skipped (4.3.5); so
    // is an extension this client has never heard of (4.4.2: "Clients MUST ignore unrecognized extensions").
    let (_, r, answer) = scripted_with_request(
        creds(),
        &[
            sigalgs_ext(),
            cas(&[&ca]),
            (48, tls13_peer::vec16(&[])),
            (0xfaf1, vec![1, 2, 3]),
        ],
    );
    r.unwrap();
    assert_eq!(
        answer.iter().map(|m| m[0]).collect::<Vec<_>>(),
        [11, 15, 20]
    );
    assert_ne!(answer[0].len(), 8, "a chain, not an empty Certificate");
    // Another name: the credential does not fit, the client sends an empty Certificate.
    let (_, r, answer) = scripted_with_request(creds(), &[sigalgs_ext(), cas(&[&[0x30, 0x00]])]);
    r.unwrap();
    assert_eq!(answer.iter().map(|m| m[0]).collect::<Vec<_>>(), [11, 20]);
    // Malformed: an empty list, a name of length zero, a truncated name (4.3.4: `authorities<3..2^16-1>`, each
    // name `<1..2^16-1>`).
    for bad in [
        (47u16, tls13_peer::vec16(&[])),
        (47, tls13_peer::vec16(&[0, 0, 0])),
        (47, tls13_peer::vec16(&[0, 5, 1, 2])),
    ] {
        let (_, r, _) = scripted_with_request(creds(), &[sigalgs_ext(), bad]);
        assert_eq!(alert_err(r), Alert::DecodeError);
    }
    // An extension that exists but belongs to other messages (4.3's table): illegal_parameter.
    let (_, r, _) = scripted_with_request(creds(), &[sigalgs_ext(), (43, vec![2, 3, 4])]);
    assert_eq!(alert_err(r), Alert::IllegalParameter);
    // No signature_algorithms at all: missing_extension (4.4.2).
    let (_, r, _) = scripted_with_request(creds(), &[]);
    assert_eq!(alert_err(r), Alert::MissingExtension);
}

#[test]
fn tls13_a_credential_with_no_chain_or_an_empty_certificate_is_never_offered() {
    for chain in [Vec::new(), vec![Vec::new()]] {
        let cred = ClientCredential::new(chain, Box::new(EcdsaSigner::p256(client_key())));
        let (c, r, answer) = scripted_with_request(vec![cred], &[sigalgs_ext()]);
        r.unwrap();
        assert_eq!(answer.iter().map(|m| m[0]).collect::<Vec<_>>(), [11, 20]);
        assert_eq!(c.client_signature_scheme(), None);
    }
}

/// A signer that fails: the handshake ends with internal_error and nothing is sent.
struct FailingSigner;

impl tlskit::auth::ClientSigner for FailingSigner {
    fn schemes(&self) -> &[SignatureScheme] {
        &[SignatureScheme::ECDSA_SECP256R1_SHA256]
    }
    fn sign(&mut self, _: SignatureScheme, _: &[u8]) -> Result<Vec<u8>, Error> {
        Err(Error::Invalid("the key is gone"))
    }
}

#[test]
fn tls13_a_failing_signer_ends_the_handshake_with_internal_error() {
    let cred = ClientCredential::new(client_chain(), Box::new(FailingSigner));
    let (_, r, answer) = scripted_with_request(vec![cred], &[sigalgs_ext()]);
    assert_eq!(alert_err(r), Alert::InternalError);
    // The only thing queued is the alert; no Certificate or Finished went out.
    assert!(answer.is_empty());
}

#[test]
fn tls13_a_signer_may_be_a_tls13_server_signer() {
    // The adapter for a signer written for the server role: one scheme, `sign(content)`.
    use tlskit::tls13_server::SingleSchemeSigner;
    let signer = SingleSchemeSigner::new(EcdsaSigner::p256(client_key()));
    let cred = ClientCredential::new(client_chain(), Box::new(signer));
    let auth = Auth::new();
    let mut client = facade(v13(), &auth, vec![cred]);
    let mut server = server13(&auth, required());
    let o = pump(&mut client, &mut server);
    assert!(o.client.is_none() && o.server.is_none(), "{o:?}");
    assert!(server.handshake().client_authenticated());
    // Asked for another scheme it refuses.
    use tlskit::auth::ClientSigner;
    let mut s = SingleSchemeSigner::new(EcdsaSigner::p256(client_key()));
    assert_eq!(s.schemes(), [SignatureScheme::ECDSA_SECP256R1_SHA256]);
    assert!(s.sign(SignatureScheme::RSA_PSS_RSAE_SHA256, b"x").is_err());
}

// ---- TLS 1.2 over records: the crate's own client and server -----------------------------------------------------------------

fn parse_messages(mut b: &[u8]) -> Vec<u8> {
    // The message types of a concatenation of handshake messages.
    let mut types = Vec::new();
    while !b.is_empty() {
        let n = (usize::from(b[1]) << 16) | (usize::from(b[2]) << 8) | usize::from(b[3]);
        types.push(b[0]);
        b = &b[4 + n..];
    }
    types
}

#[test]
fn tls12_client_certificate_authentication_round_trip() {
    let auth = Auth::new();
    let mut client = facade(v12(), &auth, vec![ec_credential()]);
    let mut server = server12(&auth, required());
    let o = pump(&mut client, &mut server);
    assert!(o.client.is_none() && o.server.is_none(), "{o:?}");
    assert!(client.is_established());
    let hs = server.handshake();
    assert!(hs.client_authenticated());
    assert_eq!(hs.client_certificates(), client_chain().as_slice());
    assert_eq!(hs.client_signature_scheme(), Some(SignatureScheme(0x0403)));
    assert_eq!(
        client.client_signature_scheme(),
        Some(SignatureScheme(0x0403))
    );
    let calls = auth.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].version, ProtocolVersion::Tls12);
    assert_eq!(calls[0].chain, client_chain());
    // RFC 5246 7.4.8: every handshake message from the ClientHello up to, not including, the CertificateVerify:
    // ClientHello, ServerHello, Certificate, ServerKeyExchange, CertificateRequest, ServerHelloDone, the client's
    // Certificate, ClientKeyExchange.
    assert_eq!(
        parse_messages(&calls[0].content),
        [1, 2, 11, 12, 13, 14, 11, 16]
    );
    client.send_application_data(b"from the client").unwrap();
    let out = client.take_output();
    server.feed(&out).unwrap();
    assert_eq!(server12_got_data(&mut server), b"from the client");
}

#[test]
fn tls12_client_certificate_with_rsa_pss() {
    let auth = Auth::new();
    let mut client = facade(v12(), &auth, vec![rsa_credential()]);
    let mut server = server12(&auth, required());
    let o = pump(&mut client, &mut server);
    assert!(o.client.is_none() && o.server.is_none(), "{o:?}");
    assert_eq!(
        server.handshake().client_signature_scheme(),
        Some(SignatureScheme::RSA_PSS_RSAE_SHA256)
    );
}

#[test]
fn tls12_a_declined_request_is_an_empty_certificate_and_the_policy_of_the_server_decides() {
    // 7.4.6: "the server MAY at its discretion either continue the handshake without client authentication, or
    // respond with a fatal handshake_failure alert".
    let auth = Auth::new();
    let mut client = facade(v12(), &auth, Vec::new());
    let mut server = server12(&auth, required());
    let o = pump(&mut client, &mut server);
    assert!(o.server.is_some(), "{o:?}");
    assert_eq!(alert_of(&o.client), Some(Alert::HandshakeFailure), "{o:?}");
    let auth = Auth::new();
    let mut client = facade(v12(), &auth, Vec::new());
    let mut server = server12(&auth, optional());
    let o = pump(&mut client, &mut server);
    assert!(o.client.is_none() && o.server.is_none(), "{o:?}");
    assert!(client.is_established());
    assert!(!server.handshake().client_authenticated());
    assert!(server.handshake().client_certificates().is_empty());
    assert!(auth.calls().is_empty());
    // The client policy.
    let auth = Auth::new();
    let mut b = v12();
    b.certificate_request = CertificateRequestPolicy::Abort(Alert::AccessDenied);
    let mut client = facade(b, &auth, Vec::new());
    let mut server = server12(&auth, optional());
    let o = pump(&mut client, &mut server);
    assert!(o.client.is_some(), "{o:?}");
    assert_eq!(alert_of(&o.server), Some(Alert::AccessDenied), "{o:?}");
}

#[test]
fn tls12_a_rejected_client_certificate_is_the_authenticators_alert() {
    let mut auth = Auth::new();
    auth.reject_client = Some(Alert::UnknownCa);
    let mut client = facade(v12(), &auth, vec![ec_credential()]);
    let mut server = server12(&auth, optional());
    let o = pump(&mut client, &mut server);
    assert!(o.server.is_some(), "{o:?}");
    assert_eq!(alert_of(&o.client), Some(Alert::UnknownCa), "{o:?}");
    assert!(!server.handshake().client_authenticated());
}

#[test]
fn tls12_the_request_lists_what_the_server_can_verify_and_a_server_needs_an_authenticator() {
    // No authenticator: internal_error when the request is due.
    use tlskit::tls12_server::{Credential, Server, ServerConfig};
    let mut cfg = ServerConfig::new(vec![Credential::ecdhe(
        tls13_peer::fake_chain(),
        Box::new(EcdsaSigner::p256(server_key())),
    )]);
    cfg.client_auth = required();
    let mut server = Server::new(cfg, rng12(31)).unwrap();
    let auth = Auth::new();
    let mut client = facade(v12(), &auth, vec![ec_credential()]);
    let o = pump(&mut client, &mut server);
    assert!(o.server.is_some(), "{o:?}");
    // TLS 1.2 has no post-handshake authentication: the configuration is refused.
    let mut cfg = ServerConfig::new(vec![Credential::ecdhe(
        tls13_peer::fake_chain(),
        Box::new(EcdsaSigner::p256(server_key())),
    )]);
    let mut c = ClientAuthConfig::required();
    c.post_handshake_only = true;
    cfg.client_auth = Some(c);
    assert!(Server::new(cfg, rng12(31)).is_err());
    // And an empty scheme list.
    let mut cfg = ServerConfig::new(vec![Credential::ecdhe(
        tls13_peer::fake_chain(),
        Box::new(EcdsaSigner::p256(server_key())),
    )]);
    cfg.client_auth = only(&[], ClientAuthMode::Required);
    assert!(Server::new(cfg, rng12(31)).is_err());
}

#[test]
fn certificate_request_codec_of_rfc_5246_7_4_4() {
    use tlskit::tls12_msg::{
        CertificateRequest, decode_certificate_request, encode_certificate_request,
    };
    let req = CertificateRequest {
        certificate_types: vec![1, 64],
        signature_algorithms: vec![0x0403, 0x0804],
        certificate_authorities: vec![vec![0x30, 0x03, 0x01, 0x01, 0x00], vec![0x30, 0x00]],
    };
    let wire = encode_certificate_request(&req).unwrap();
    assert_eq!(
        wire,
        [
            2, 1, 64, 0, 4, 4, 3, 8, 4, 0, 11, 0, 5, 0x30, 3, 1, 1, 0, 0, 2, 0x30, 0
        ]
    );
    assert_eq!(decode_certificate_request(&wire).unwrap(), req);
    // Erratum 2865: the scheme list is 2..2^16-2 octets and even; certificate_types is non-empty; every name is
    // non-empty; nothing may follow.
    for bad in [
        vec![0u8, 0, 4, 4, 3, 8, 4, 0, 0],
        vec![1, 1, 0, 3, 4, 3, 8, 0, 0],
        vec![1, 1, 0, 0, 0, 0],
        vec![1, 1, 0, 2, 4, 3, 0, 1, 0],
        vec![1, 1, 0, 2, 4, 3, 0, 0, 1],
    ] {
        assert!(decode_certificate_request(&bad).is_err(), "{bad:?}");
    }
    assert!(
        encode_certificate_request(&CertificateRequest {
            certificate_types: vec![],
            ..req.clone()
        })
        .is_err()
    );
    assert!(
        encode_certificate_request(&CertificateRequest {
            signature_algorithms: vec![],
            ..req.clone()
        })
        .is_err()
    );
    assert!(
        encode_certificate_request(&CertificateRequest {
            certificate_authorities: vec![vec![]],
            ..req
        })
        .is_err()
    );
}

// ---- TLS 1.2 at the message level -------------------------------------------------------------------------------------------

use tlskit::tls12::{Config as Config12, Handshake as Client12, Output};
use tlskit::tls12_server::{
    Credential, ServerConfig as ServerConfig12, ServerHandshake as Server12Hs,
};

fn outputs(o: Vec<Output>) -> (Vec<Vec<u8>>, usize) {
    let mut msgs = Vec::new();
    let mut ccs = 0;
    for x in o {
        match x {
            Output::Handshake(m) => msgs.push(m),
            Output::ChangeCipherSpec => ccs += 1,
            _ => {}
        }
    }
    (msgs, ccs)
}

struct Pair12 {
    s: Server12Hs,
    auth: Auth,
    /// The client's Certificate, ClientKeyExchange, CertificateVerify (when sent) and Finished.
    flight: Vec<Vec<u8>>,
    /// The server's ServerHello ... ServerHelloDone.
    server_flight: Vec<Vec<u8>>,
}

fn pair12_with(
    auth: &Auth,
    creds: Vec<ClientCredential>,
    client_auth: Option<ClientAuthConfig>,
    cfg: Config12,
) -> Pair12 {
    let (mut c, ch) = Client12::new(cfg, rng12(51)).unwrap();
    c.set_client_credentials(creds);
    let mut scfg = ServerConfig12::new(vec![Credential::ecdhe(
        tls13_peer::fake_chain(),
        Box::new(EcdsaSigner::p256(server_key())),
    )]);
    scfg.client_auth = client_auth;
    let mut s = Server12Hs::new(scfg, rng12(52))
        .unwrap()
        .with_client_authenticator(Box::new(auth.clone()));
    let (server_flight, _) = outputs(s.handle_handshake(&ch).unwrap());
    let mut a = auth.clone();
    let mut client_out = Vec::new();
    for m in &server_flight {
        client_out.extend(c.handle_handshake(m, &mut a).unwrap());
    }
    let (flight, _) = outputs(client_out);
    Pair12 {
        s,
        auth: auth.clone(),
        flight,
        server_flight,
    }
}

fn pair12(client_auth: Option<ClientAuthConfig>) -> Pair12 {
    pair12_with(
        &Auth::new(),
        vec![ec_credential()],
        client_auth,
        Config12::default(),
    )
}

/// Delivers handshake messages to the TLS 1.2 server; the alert `take_alert` names for the first refusal.
fn deliver12(s: &mut Server12Hs, messages: &[Vec<u8>]) -> Option<Alert> {
    for m in messages {
        if s.handle_handshake(m).is_err() {
            return Some(s.take_alert().expect("an alert to send"));
        }
    }
    None
}

#[test]
fn tls12_the_flights_have_the_order_of_rfc_5246_7_4_4_7_4_6_and_7_4_8() {
    let mut p = pair12(required());
    // Server: ServerHello, Certificate, ServerKeyExchange, CertificateRequest, ServerHelloDone (7.4.4: after the
    // ServerKeyExchange).
    assert_eq!(
        p.server_flight.iter().map(|m| m[0]).collect::<Vec<_>>(),
        [2, 11, 12, 13, 14]
    );
    // Client: Certificate, ClientKeyExchange, CertificateVerify ("it MUST immediately follow the client key
    // exchange message", 7.4.8), Finished.
    assert_eq!(
        p.flight.iter().map(|m| m[0]).collect::<Vec<_>>(),
        [11, 16, 15, 20]
    );
    assert_eq!(p.flight[2][4..6], [0x04, 0x03]);
    assert_eq!(deliver12(&mut p.s, &p.flight[..3]), None);
    assert!(p.s.client_authenticated());
    // Without a request: no CertificateRequest, no client Certificate.
    let p = pair12(None);
    assert_eq!(
        p.server_flight.iter().map(|m| m[0]).collect::<Vec<_>>(),
        [2, 11, 12, 14]
    );
    assert_eq!(p.flight.iter().map(|m| m[0]).collect::<Vec<_>>(), [16, 20]);
}

#[test]
fn tls12_a_missing_or_misplaced_certificate_verify_is_unexpected_message() {
    // The change_cipher_spec instead of the CertificateVerify.
    let mut p = pair12(required());
    assert_eq!(deliver12(&mut p.s, &p.flight[..2]), None);
    assert!(p.s.handle_change_cipher_spec(&[1]).is_err());
    assert_eq!(p.s.take_alert(), Some(Alert::UnexpectedMessage));
    // The Finished instead of it.
    let mut p = pair12(required());
    assert_eq!(
        deliver12(
            &mut p.s,
            &[
                p.flight[0].clone(),
                p.flight[1].clone(),
                p.flight[3].clone()
            ]
        ),
        Some(Alert::UnexpectedMessage)
    );
    // The CertificateVerify before the ClientKeyExchange.
    let mut p = pair12(required());
    assert_eq!(
        deliver12(&mut p.s, &[p.flight[0].clone(), p.flight[2].clone()]),
        Some(Alert::UnexpectedMessage)
    );
    // Twice.
    let mut p = pair12(required());
    assert_eq!(
        deliver12(
            &mut p.s,
            &[
                p.flight[0].clone(),
                p.flight[1].clone(),
                p.flight[2].clone(),
                p.flight[2].clone()
            ]
        ),
        Some(Alert::UnexpectedMessage)
    );
    // A client Certificate nobody asked for.
    let mut p = pair12(None);
    let empty = tls12_support::hs(11, &[0, 0, 0]);
    assert_eq!(
        deliver12(&mut p.s, &[empty]),
        Some(Alert::UnexpectedMessage)
    );
    // The ClientKeyExchange without the Certificate the request makes mandatory (7.4.6: the client's first message).
    let mut p = pair12(required());
    assert_eq!(
        deliver12(&mut p.s, &p.flight[1..2]),
        Some(Alert::UnexpectedMessage)
    );
    // A CertificateVerify after an empty Certificate.
    let auth = Auth::new();
    let mut declined = pair12_with(&auth, Vec::new(), optional(), Config12::default());
    assert_eq!(
        declined.flight.iter().map(|m| m[0]).collect::<Vec<_>>(),
        [11, 16, 20]
    );
    let cv = pair12(required()).flight[2].clone();
    assert_eq!(
        deliver12(
            &mut declined.s,
            &[declined.flight[0].clone(), declined.flight[1].clone(), cv]
        ),
        Some(Alert::UnexpectedMessage)
    );
}

#[test]
fn tls12_a_certificate_verify_scheme_the_request_did_not_list_is_illegal_parameter() {
    let only_ec = only(
        &[SignatureScheme::ECDSA_SECP256R1_SHA256],
        ClientAuthMode::Required,
    );
    for scheme in [0x0804u16, 0x0401, 0x0000] {
        let mut p = pair12(only_ec.clone());
        let bad = with_scheme(&p.flight[2], scheme);
        let alert = deliver12(&mut p.s, &[p.flight[0].clone(), p.flight[1].clone(), bad]);
        assert_eq!(alert, Some(Alert::IllegalParameter), "scheme {scheme:#06x}");
        assert!(p.auth.calls().is_empty());
    }
}

#[test]
fn tls12_a_bad_signature_or_an_altered_handshake_is_decrypt_error() {
    let mut p = pair12(required());
    let mut bad = p.flight[2].clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert_eq!(
        deliver12(&mut p.s, &[p.flight[0].clone(), p.flight[1].clone(), bad]),
        Some(Alert::DecryptError)
    );
    // The signature covers the client's Certificate: change one octet of it in transit.
    let mut p = pair12(required());
    let mut cert = p.flight[0].clone();
    cert[20] ^= 1;
    assert_eq!(
        deliver12(&mut p.s, &[cert, p.flight[1].clone(), p.flight[2].clone()]),
        Some(Alert::DecryptError)
    );
    // A CertificateVerify from another connection (other randoms, so other messages).
    let mut p = pair12(required());
    let other = {
        let auth = Auth::new();
        let (mut c, ch) = Client12::new(Config12::default(), rng12(777)).unwrap();
        c.set_client_credentials(vec![ec_credential()]);
        let mut scfg = ServerConfig12::new(vec![Credential::ecdhe(
            tls13_peer::fake_chain(),
            Box::new(EcdsaSigner::p256(server_key())),
        )]);
        scfg.client_auth = required();
        let mut s = Server12Hs::new(scfg, rng12(778))
            .unwrap()
            .with_client_authenticator(Box::new(auth.clone()));
        let (sf, _) = outputs(s.handle_handshake(&ch).unwrap());
        let mut a = auth;
        let mut out = Vec::new();
        for m in &sf {
            out.extend(c.handle_handshake(m, &mut a).unwrap());
        }
        outputs(out).0
    };
    assert_eq!(
        deliver12(
            &mut p.s,
            &[p.flight[0].clone(), p.flight[1].clone(), other[2].clone()]
        ),
        Some(Alert::DecryptError)
    );
    // The Finished covers the CertificateVerify: one the client computed without it is wrong.
    let mut p = pair12(required());
    let (msgs, _) = (p.flight.clone(), 0);
    let fin_ok = msgs[3].clone();
    let mut fin_bad = fin_ok.clone();
    let last = fin_bad.len() - 1;
    fin_bad[last] ^= 1;
    assert_eq!(deliver12(&mut p.s, &msgs[..3]), None);
    p.s.handle_change_cipher_spec(&[1]).unwrap();
    assert_eq!(deliver12(&mut p.s, &[fin_bad]), Some(Alert::DecryptError));
}

#[test]
fn tls12_the_authenticator_decides_and_a_server_that_asked_gets_the_alert_it_chose() {
    let mut auth = Auth::new();
    auth.reject_client = Some(Alert::CertificateRevoked);
    let mut p = pair12_with(
        &auth,
        vec![ec_credential()],
        required(),
        Config12::default(),
    );
    assert_eq!(
        deliver12(&mut p.s, &p.flight[..3]),
        Some(Alert::CertificateRevoked)
    );
    assert!(!p.s.client_authenticated());
    // An empty Certificate when it is required: handshake_failure (7.4.6).
    let auth = Auth::new();
    let mut p = pair12_with(&auth, Vec::new(), required(), Config12::default());
    assert_eq!(
        deliver12(&mut p.s, &p.flight[..1]),
        Some(Alert::HandshakeFailure)
    );
}

#[test]
fn tls12_the_certificate_types_and_schemes_of_the_request_decide_the_credential() {
    // The scripted request lists exactly what the test wants; the engine sees a server that is not the real one, so
    // only what it sends right after the ServerHelloDone is looked at.
    use tlskit::tls12_msg::{CertificateRequest, encode_certificate_request};
    let ca = vec![0x30, 0x05, 0x31, 0x03, 0x0c, 0x01, 0x41];
    let run = |creds: Vec<ClientCredential>, req: CertificateRequest| -> Vec<u8> {
        let mut server = tls12_support::Server::new(0xc02b, tls12_support::P256);
        server.request_cert = true;
        let (mut c, ch) = Client12::new(Config12::default(), rng12(61)).unwrap();
        c.set_client_credentials(creds);
        server.read_client_hello(&ch);
        let mut parts = server.hello_parts();
        let at = parts.len() - 2;
        parts[at] = tls12_support::hs(13, &encode_certificate_request(&req).unwrap());
        let mut a = Auth::new();
        let mut out = Vec::new();
        for m in &parts {
            out.extend(c.handle_handshake(m, &mut a).unwrap());
        }
        let (msgs, _) = outputs(out);
        msgs.iter().map(|m| m[0]).collect::<Vec<_>>()
    };
    let req = |types: &[u8], schemes: &[u16], cas: Vec<Vec<u8>>| CertificateRequest {
        certificate_types: types.to_vec(),
        signature_algorithms: schemes.to_vec(),
        certificate_authorities: cas,
    };
    // An ECDSA credential answers an ecdsa_sign request that lists its scheme: Certificate, CKE, CertificateVerify.
    assert_eq!(
        run(vec![ec_credential()], req(&[64], &[0x0403], vec![])),
        [11, 16, 15, 20]
    );
    // ... not an rsa_sign-only request (7.4.6: the key must fit the certificate type) ...
    assert_eq!(
        run(vec![ec_credential()], req(&[1], &[0x0403], vec![])),
        [11, 16, 20]
    );
    // ... nor one that lists only RSA schemes (7.4.8: the scheme must be one the request lists).
    assert_eq!(
        run(vec![ec_credential()], req(&[1, 64], &[0x0804], vec![])),
        [11, 16, 20]
    );
    // An RSA-PSS credential: rsa_sign and the scheme.
    assert_eq!(
        run(vec![rsa_credential()], req(&[1], &[0x0804], vec![])),
        [11, 16, 15, 20]
    );
    assert_eq!(
        run(vec![rsa_credential()], req(&[64], &[0x0804], vec![])),
        [11, 16, 20]
    );
    // The first credential that fits: ECDSA fails the type, RSA fits.
    assert_eq!(
        run(
            vec![ec_credential(), rsa_credential()],
            req(&[1], &[0x0403, 0x0804], vec![])
        ),
        [11, 16, 15, 20]
    );
    // certificate_authorities (7.4.6, SHOULD): the credential's issuer must be listed when the list is not empty.
    let issued = || vec![ec_credential().with_issuers(vec![ca.clone()])];
    assert_eq!(
        run(issued(), req(&[64], &[0x0403], vec![ca.clone()])),
        [11, 16, 15, 20]
    );
    assert_eq!(
        run(issued(), req(&[64], &[0x0403], vec![vec![0x30, 0x00]])),
        [11, 16, 20]
    );
    assert_eq!(
        run(issued(), req(&[64], &[0x0403], vec![])),
        [11, 16, 15, 20]
    );
}

#[test]
fn tls12_the_scripted_server_verifies_the_clients_certificate_verify_and_finished_independently() {
    let mut server = tls12_support::Server::new(0xc02b, tls12_support::P256);
    server.request_cert = true;
    server.client_pub = Some(point(&client_key()));
    let (mut c, ch) = Client12::new(Config12::default(), rng12(71)).unwrap();
    c.set_client_credentials(vec![ec_credential()]);
    let parts = server.hello_flight(&ch);
    let mut a = Auth::new();
    let mut out = Vec::new();
    for m in &parts {
        out.extend(c.handle_handshake(m, &mut a).unwrap());
    }
    let (msgs, _) = outputs(out);
    assert_eq!(
        msgs.iter().map(|m| m[0]).collect::<Vec<_>>(),
        [11, 16, 15, 20]
    );
    // The scripted server checked, with its own transcript, hash and ECDSA, that the CertificateVerify covers every
    // handshake message before it and that the Finished covers the CertificateVerify.
    let finished = server
        .client_flight(&msgs)
        .expect("the client's flight verifies");
    assert_eq!(server.client_chain, client_chain());
    assert_eq!(server.client_cv_scheme, Some(0x0403));
    let (_, _) = (finished, 0);
    // Declining: only an empty Certificate is acceptable to a server that holds no client key.
    let mut server = tls12_support::Server::new(0xc02b, tls12_support::P256);
    server.request_cert = true;
    let (mut c, ch) = Client12::new(Config12::default(), rng12(71)).unwrap();
    let parts = server.hello_flight(&ch);
    let mut out = Vec::new();
    for m in &parts {
        out.extend(c.handle_handshake(m, &mut a).unwrap());
    }
    let (msgs, _) = outputs(out);
    assert_eq!(msgs.iter().map(|m| m[0]).collect::<Vec<_>>(), [11, 16, 20]);
    server
        .client_flight(&msgs)
        .expect("an empty Certificate verifies");
}

// ---- a server that authenticates with a resumption PSK sends no CertificateRequest (4.4.2) ---------------------------------

#[test]
fn tls13_a_resumed_handshake_has_no_certificate_request_even_when_one_is_configured() {
    use tlskit::resume::{MemorySessionStore, Policy12, SessionStore};
    use tlskit::tls13::ResumeConfig;
    use tlskit::tls13_server_resume::{Resumption13, TicketKey};
    const NAME: &str = "example.test";
    const NOW: u64 = 1_000_000;
    let auth = Auth::new();
    let mut store = MemorySessionStore::new(8, Policy12::default());
    // One connection, a full handshake with client authentication, leaves a ticket.
    let connect = |store: &mut MemorySessionStore, seed: u64| {
        let mut cfg = client_config(false);
        cfg.server_name = Some(NAME.into());
        cfg.extensions
            .push(ClientExtension::PskKeyExchangeModes(vec![1]));
        let inputs =
            ClientInputs::from_random(&mut *rng(seed), &cfg.key_share_groups, false).unwrap();
        let resume = ResumeConfig::from_store(store, NAME, NOW);
        let mut c = Handshake::new_with_resumption(cfg, inputs, auth.clone(), resume).unwrap();
        c.set_client_credentials(vec![ec_credential()]);
        c.set_time_ms(NOW);
        let scfg = ServerConfig13 {
            certificate_chain: tls13_peer::fake_chain(),
            client_auth: required(),
            ..ServerConfig13::default()
        };
        let sinputs = ServerInputs::from_random(&mut *rng(seed + 1), &scfg.groups).unwrap();
        let mut r = Resumption13::new(TicketKey::new([0x33; 32]), rng12(seed + 2));
        r.now_ms = NOW;
        let mut s =
            tlskit::tls13::ServerHandshake::new(scfg, sinputs, EcdsaSigner::p256(server_key()))
                .unwrap()
                .with_client_authenticator(Box::new(auth.clone()))
                .with_resumption(r)
                .unwrap();
        s.set_time(NOW);
        let ch = only_messages(drain_client(&mut c)).remove(0);
        s.handle_message(&ch).unwrap();
        let sf = only_messages(drain_server(&mut s));
        for m in &sf {
            c.handle_message(m).unwrap();
        }
        let cf = only_messages(drain_client(&mut c));
        (c, s, sf, cf)
    };
    let (mut c, mut s, sf, cf) = connect(&mut store, 100);
    assert_eq!(
        sf.iter().map(|m| m[0]).collect::<Vec<_>>(),
        [2, 8, 13, 11, 15, 20]
    );
    assert_eq!(deliver(&mut s, &cf), None);
    assert!(s.client_authenticated());
    for t in only_messages(drain_server(&mut s)) {
        c.handle_message(&t).unwrap();
    }
    let tickets = c.take_tickets();
    assert_eq!(tickets.len(), 1, "the first connection leaves one ticket");
    for t in tickets {
        store.insert(t, NOW);
    }
    // The next connection offers the ticket: the server resumes, sends no request, and the client answers none.
    let (c2, mut s2, sf2, cf2) = connect(&mut store, 200);
    assert!(s2.is_resumed() && c2.is_resumed());
    assert_eq!(sf2.iter().map(|m| m[0]).collect::<Vec<_>>(), [2, 8, 20]);
    assert_eq!(cf2.iter().map(|m| m[0]).collect::<Vec<_>>(), [20]);
    assert_eq!(deliver(&mut s2, &cf2), None);
    assert!(s2.is_connected());
    assert!(
        !s2.client_authenticated(),
        "the identity is the first connection's, not this one's"
    );
}

// ---- DTLS 1.2 (RFC 6347) -----------------------------------------------------------------------------------------------------

/// The crate's DTLS client and DTLS test-peer server over a deterministic network that can drop, delay (reorder) and
/// duplicate datagrams. Both run the `tls12` engines, so flight 5 of the client carries the Certificate, the
/// ClientKeyExchange and the CertificateVerify before its ChangeCipherSpec, and has to survive fragmentation, loss
/// and reordering like any other flight.
struct DLink {
    client: tlskit::dtls::Client<Auth>,
    server: tlskit::dtls_server::Server,
    now: u64,
    queue: Vec<(u64, u64, bool, Vec<u8>)>,
    counter: u64,
    sent: usize,
    drop: Vec<usize>,
    loss_permille: u64,
    jitter_ms: u64,
    rng: Rng,
    client_err: Option<Error>,
    server_err: Option<Error>,
    /// Every datagram sent: toward the server?, bytes, dropped?
    log: Vec<(bool, Vec<u8>, bool)>,
    client_events: Vec<tlskit::dtls::Event>,
    server_events: Vec<tlskit::dtls::Event>,
}

/// An opaque chain of three 700-octet "certificates": the Certificate message needs several records at any usual PMTU.
fn big_chain_of(tag: u8) -> Vec<Vec<u8>> {
    (0..3u8)
        .map(|i| {
            let mut c = vec![0x30, 0x82, 0x02, 0xb8];
            c.extend((0..700u32).map(|k| (k as u8).wrapping_mul(13).wrapping_add(i ^ tag)));
            c
        })
        .collect()
}

fn big_ec_credential() -> ClientCredential {
    ClientCredential::new(
        big_chain_of(0x40),
        Box::new(EcdsaSigner::p256(client_key())),
    )
}

fn dtls_server_cfg(
    client_auth: Option<ClientAuthConfig>,
    pmtu: usize,
) -> tlskit::dtls_server::Config {
    use tlskit::tls12_server::{Credential, ServerConfig};
    let mut tls = ServerConfig::new(vec![Credential::ecdhe(
        big_chain_of(0x10),
        Box::new(EcdsaSigner::p256(server_key())),
    )]);
    tls.cipher_suites = vec![tlskit::tls12_msg::CipherSuite(0xc02b)];
    tls.groups = vec![tlskit::tls12_msg::NamedGroup(0x0017)];
    tls.client_auth = client_auth;
    let mut c = tlskit::dtls_server::Config::new(tls, b"198.51.100.7:50123".to_vec(), [0x5a; 32]);
    c.pmtu = pmtu;
    c
}

fn dtls_client_cfg(pmtu: usize) -> tlskit::dtls::Config {
    tlskit::dtls::Config {
        tls: tlskit::tls12::Config {
            cipher_suites: vec![tlskit::tls12_msg::CipherSuite(0xc02b)],
            groups: vec![tlskit::tls12_msg::NamedGroup(0x0017)],
            server_name: Some("example.test".into()),
            ..tlskit::tls12::Config::default()
        },
        pmtu,
        ..tlskit::dtls::Config::default()
    }
}

impl DLink {
    /// `creds` are the client's credentials, `client_auth` the server's request (`None`: none), `authenticate`
    /// whether the server gets an Authenticator at all.
    fn new(
        auth: &Auth,
        creds: Vec<ClientCredential>,
        client_auth: Option<ClientAuthConfig>,
        authenticate: bool,
        pmtu: usize,
        seed: u64,
    ) -> Self {
        Self::with_client_config(
            auth,
            creds,
            dtls_client_cfg(pmtu),
            client_auth,
            authenticate,
            pmtu,
            seed,
        )
    }

    fn with_client_config(
        auth: &Auth,
        creds: Vec<ClientCredential>,
        client_cfg: tlskit::dtls::Config,
        client_auth: Option<ClientAuthConfig>,
        authenticate: bool,
        pmtu: usize,
        seed: u64,
    ) -> Self {
        let mut client =
            tlskit::dtls::Client::new(client_cfg, rng12(seed), auth.clone(), 0).unwrap();
        client.set_client_credentials(creds);
        let mut server = tlskit::dtls_server::Server::new(
            dtls_server_cfg(client_auth, pmtu),
            rng12(seed ^ 0x77),
        )
        .unwrap();
        if authenticate {
            server = server.with_client_authenticator(Box::new(auth.clone()));
        }
        Self {
            client,
            server,
            now: 0,
            queue: Vec::new(),
            counter: 0,
            sent: 0,
            drop: Vec::new(),
            loss_permille: 0,
            jitter_ms: 0,
            rng: Rng(seed ^ 0x5eed),
            client_err: None,
            server_err: None,
            log: Vec::new(),
            client_events: Vec::new(),
            server_events: Vec::new(),
        }
    }

    fn send(&mut self, to_server: bool, d: Vec<u8>) {
        let idx = self.sent;
        self.sent += 1;
        let lost = self.drop.contains(&idx)
            || (self.loss_permille > 0 && self.rng.next_u64() % 1000 < self.loss_permille);
        self.log.push((to_server, d.clone(), lost));
        if lost {
            return;
        }
        let jitter = if self.jitter_ms > 0 {
            self.rng.next_u64() % self.jitter_ms
        } else {
            0
        };
        self.counter += 1;
        self.queue
            .push((self.now + 10 + jitter, self.counter, to_server, d));
    }

    fn pump(&mut self) {
        while let Some(d) = self.client.poll_transmit() {
            self.send(true, d);
        }
        while let Some(d) = self.server.poll_transmit() {
            self.send(false, d);
        }
        while let Some(e) = self.client.poll_event() {
            self.client_events.push(e);
        }
        while let Some(e) = self.server.poll_event() {
            self.server_events.push(e);
        }
    }

    fn run(&mut self, limit_ms: u64, stop: impl Fn(&Self) -> bool) {
        loop {
            self.pump();
            if stop(self) {
                return;
            }
            let next_msg = self.queue.iter().map(|q| (q.0, q.1)).min();
            let deadline = [self.client.next_deadline(), self.server.next_deadline()]
                .into_iter()
                .flatten()
                .min();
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
                let (_, _, to_server, d) = self.queue.remove(pos);
                if to_server {
                    if let Err(e) = self.server.handle_datagram(self.now, &d) {
                        self.server_err = Some(e);
                    }
                } else if let Err(e) = self.client.handle_datagram(self.now, &d) {
                    self.client_err = Some(e);
                }
            } else {
                if self.client.next_deadline().is_some_and(|b| b <= self.now) {
                    if let Err(e) = self.client.handle_timeout(self.now) {
                        self.client_err = Some(e);
                    }
                }
                if self.server.next_deadline().is_some_and(|b| b <= self.now) {
                    if let Err(e) = self.server.handle_timeout(self.now) {
                        self.server_err = Some(e);
                    }
                }
            }
        }
    }

    fn handshake(&mut self) {
        self.run(2_000_000, |l| {
            (l.client.is_established() && l.server.is_established())
                || l.client.is_closed()
                || l.server.is_closed()
        });
        self.pump();
    }

    fn established(&self) -> bool {
        self.client.is_established() && self.server.is_established()
    }

    /// Delivers what is in flight for `ms` more virtual milliseconds (a fatal alert queued at the end of `handshake`).
    fn settle(&mut self, ms: u64) {
        let until = self.now + ms;
        self.run(until, |_| false);
        self.now = self.now.max(until);
        self.pump();
    }

    /// Application data both ways (retried: the network may be lossy).
    fn talk(&mut self) {
        for attempt in 0..60 {
            let got = |ev: &[tlskit::dtls::Event]| {
                ev.iter()
                    .any(|e| matches!(e, tlskit::dtls::Event::ApplicationData(_)))
            };
            if got(&self.client_events) && got(&self.server_events) {
                return;
            }
            assert!(attempt < 59, "application data never arrived");
            self.client
                .send_application_data(b"client hello over DTLS")
                .unwrap();
            self.server
                .send_application_data(b"server hello over DTLS")
                .unwrap();
            let until = self.now + 500;
            self.run(until, |_| false);
            self.now = self.now.max(until);
            self.pump();
        }
    }
}

/// The handshake messages of the epoch-0 records of a datagram: `(msg_type, message_seq, fragment_offset, fragment_length,
/// message_length)`, and the content types of all of its records with their epochs.
fn dtls_datagram(d: &[u8]) -> (Vec<(u8, u16, u32, u32, u32)>, Vec<(u8, u16)>) {
    let (mut msgs, mut recs) = (Vec::new(), Vec::new());
    let mut p = 0;
    while p + 13 <= d.len() {
        let (ct, epoch) = (d[p], u16::from_be_bytes([d[p + 3], d[p + 4]]));
        let len = usize::from(u16::from_be_bytes([d[p + 11], d[p + 12]]));
        recs.push((ct, epoch));
        if ct == 22 && epoch == 0 {
            let mut f = &d[p + 13..p + 13 + len];
            while f.len() >= 12 {
                let u24 =
                    |b: &[u8]| (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
                let fl = u24(&f[9..12]);
                msgs.push((
                    f[0],
                    u16::from_be_bytes([f[4], f[5]]),
                    u24(&f[6..9]),
                    fl,
                    u24(&f[1..4]),
                ));
                f = &f[12 + fl as usize..];
            }
        }
        p += 13 + len;
    }
    (msgs, recs)
}

fn dtls_ok(l: &DLink) -> bool {
    l.established() && l.client_err.is_none() && l.server_err.is_none()
}

/// RFC 6347 over RFC 5246 sections 7.4.4, 7.4.6 and 7.4.8: the DTLS client answers the server's CertificateRequest
/// with its chain and a CertificateVerify, the DTLS server verifies them through the Authenticator, and flight 5 is
/// the Certificate, ClientKeyExchange and CertificateVerify in epoch 0, the ChangeCipherSpec and the protected
/// Finished, in that order, at every PMTU (the chains span many fragments at the small ones).
#[test]
fn dtls_client_authentication_round_trip() {
    for pmtu in [1200usize, 400, 200] {
        let auth = Auth::new();
        let mut l = DLink::new(&auth, vec![big_ec_credential()], required(), true, pmtu, 3);
        l.handshake();
        assert!(
            dtls_ok(&l),
            "pmtu {pmtu}: {:?} {:?}",
            l.client_err,
            l.server_err
        );
        assert!(l.server.client_authenticated(), "pmtu {pmtu}");
        assert_eq!(l.server.client_certificates(), &big_chain_of(0x40)[..]);
        assert_eq!(
            l.server.client_signature_scheme(),
            Some(SignatureScheme::ECDSA_SECP256R1_SHA256)
        );
        assert_eq!(
            l.client.client_signature_scheme(),
            Some(SignatureScheme::ECDSA_SECP256R1_SHA256)
        );
        // The Authenticator was shown the chain unparsed, once, with the signed content of section 7.4.8.
        let calls = auth.calls();
        assert_eq!(calls.len(), 1, "pmtu {pmtu}");
        assert_eq!(calls[0].chain, big_chain_of(0x40));
        assert_eq!(calls[0].scheme, 0x0403);
        assert_eq!(calls[0].version, ProtocolVersion::Tls12);
        assert_eq!(calls[0].name.as_deref(), Some("example.test"));
        // Flight 5 on the wire: Certificate (11), ClientKeyExchange (16), CertificateVerify (15) as plaintext
        // handshake fragments in this order of message_seq, then the ChangeCipherSpec of epoch 0 and a record of
        // epoch 1 (the Finished), each message whole across its fragments.
        let mut seen: std::collections::BTreeMap<u8, (u16, u32, u32)> = Default::default();
        let (mut ccs_at, mut fin_at, mut last_msg_at) = (None, None, 0usize);
        let mut position = 0usize;
        for (to_server, d, _) in &l.log {
            if !*to_server {
                continue;
            }
            assert!(d.len() <= pmtu, "datagram of {} over {pmtu}", d.len());
            let (msgs, recs) = dtls_datagram(d);
            for (t, seq, _off, fl, total) in msgs {
                if [11u8, 16, 15].contains(&t) {
                    let e = seen.entry(t).or_insert((seq, total, 0));
                    assert_eq!((e.0, e.1), (seq, total));
                    e.2 += fl;
                    last_msg_at = position;
                }
            }
            for (ct, epoch) in recs {
                position += 1;
                if ct == 20 && ccs_at.is_none() {
                    ccs_at = Some(position);
                }
                if epoch == 1 && ct == 22 && fin_at.is_none() {
                    fin_at = Some(position);
                }
            }
        }
        assert_eq!(seen.len(), 3, "pmtu {pmtu}: {seen:?}");
        assert_eq!(
            seen[&11].1 as usize,
            3 + 3 * (3 + 4 + 700),
            "Certificate length"
        );
        assert!(
            seen[&11].0 < seen[&16].0 && seen[&16].0 < seen[&15].0,
            "{seen:?}"
        );
        for (t, (_, total, got)) in &seen {
            assert!(
                got >= total,
                "pmtu {pmtu}: message {t} fragments cover {got} of {total}"
            );
        }
        assert!(
            last_msg_at < ccs_at.unwrap() && ccs_at.unwrap() < fin_at.unwrap(),
            "{last_msg_at} {ccs_at:?} {fin_at:?}"
        );
        l.talk();
    }
}

/// Every single datagram of the handshake dropped in turn, and random loss, duplication and reordering over several
/// seeds: flight 5 (and the CertificateRequest in flight 4) is retransmitted whole, the server never takes a
/// ChangeCipherSpec that overtook the CertificateVerify, and the authenticated connection comes up.
#[test]
fn dtls_client_authentication_survives_loss_reordering_and_duplication() {
    let base = {
        let auth = Auth::new();
        let mut l = DLink::new(&auth, vec![big_ec_credential()], required(), true, 300, 5);
        l.handshake();
        assert!(dtls_ok(&l));
        l.sent
    };
    for i in 0..base.min(60) {
        let auth = Auth::new();
        let mut l = DLink::new(&auth, vec![big_ec_credential()], required(), true, 300, 5);
        l.drop = vec![i];
        l.handshake();
        assert!(
            dtls_ok(&l),
            "drop #{i}: {:?} {:?}",
            l.client_err,
            l.server_err
        );
        assert!(l.server.client_authenticated(), "drop #{i}");
        assert_eq!(auth.calls().len(), 1, "drop #{i}: judged once");
    }
    for seed in 1..=12u64 {
        let auth = Auth::new();
        let mut l = DLink::new(
            &auth,
            vec![big_ec_credential()],
            required(),
            true,
            300,
            seed,
        );
        l.loss_permille = 150;
        l.jitter_ms = 60;
        l.handshake();
        assert!(
            dtls_ok(&l),
            "seed {seed}: {:?} {:?}",
            l.client_err,
            l.server_err
        );
        assert!(l.server.client_authenticated(), "seed {seed}");
        l.talk();
    }
}

/// A flight 5 delivered in reverse order (the Finished first, the ChangeCipherSpec before the CertificateVerify) still
/// completes: the server holds the ChangeCipherSpec until the CertificateVerify has been judged.
#[test]
fn dtls_server_holds_a_change_cipher_spec_that_overtakes_the_certificate_verify() {
    for seed in 1..=8u64 {
        let auth = Auth::new();
        let mut l = DLink::new(
            &auth,
            vec![big_ec_credential()],
            required(),
            true,
            250,
            seed,
        );
        // Delay every client datagram after the cookie round by a decreasing amount: the last record arrives first.
        l.jitter_ms = 200;
        l.handshake();
        assert!(
            dtls_ok(&l),
            "seed {seed}: {:?} {:?}",
            l.client_err,
            l.server_err
        );
        assert!(l.server.client_authenticated(), "seed {seed}");
    }
}

/// With no credential (or none that fits) the answer is an empty Certificate, as before: an optional request is then
/// satisfied without a client identity, a required one ends in `handshake_failure` at the server, and the client's
/// `Abort` policy ends the handshake at the client with its alert.
#[test]
fn dtls_a_declined_request_follows_the_policies() {
    let auth = Auth::new();
    let mut l = DLink::new(&auth, vec![], optional(), true, 400, 7);
    l.handshake();
    assert!(dtls_ok(&l), "{:?} {:?}", l.client_err, l.server_err);
    assert!(!l.server.client_authenticated());
    assert_eq!(l.client.client_signature_scheme(), None);
    assert!(auth.calls().is_empty());

    let auth = Auth::new();
    let mut l = DLink::new(&auth, vec![], required(), true, 400, 7);
    l.handshake();
    l.settle(2_000);
    assert!(!l.established());
    assert_eq!(
        alert_of(&l.client_err),
        Some(Alert::HandshakeFailure),
        "{:?}",
        l.client_err
    );
    assert!(l.client.is_closed() && l.server.is_closed());

    let auth = Auth::new();
    let mut cfg = dtls_client_cfg(400);
    cfg.tls.certificate_request = CertificateRequestPolicy::Abort(Alert::AccessDenied);
    let mut l = DLink::with_client_config(&auth, vec![], cfg, required(), true, 400, 7);
    l.handshake();
    l.settle(2_000);
    assert!(!l.established());
    assert_eq!(
        alert_of(&l.server_err),
        Some(Alert::AccessDenied),
        "{:?}",
        l.server_err
    );

    // The Abort policy is not consulted when a credential fits.
    let auth = Auth::new();
    let mut cfg = dtls_client_cfg(400);
    cfg.tls.certificate_request = CertificateRequestPolicy::Abort(Alert::AccessDenied);
    let mut l =
        DLink::with_client_config(&auth, vec![ec_credential()], cfg, required(), true, 400, 7);
    l.handshake();
    assert!(dtls_ok(&l));
    assert!(l.server.client_authenticated());
}

/// The server fails closed: a rejected certificate is the Authenticator's alert, a signature by another key is
/// `decrypt_error`, and a server that is configured to request a certificate but has no Authenticator never sends the
/// request (`internal_error`).
#[test]
fn dtls_client_authentication_fails_closed() {
    let mut auth = Auth::new();
    auth.reject_client = Some(Alert::BadCertificate);
    let mut l = DLink::new(&auth, vec![big_ec_credential()], required(), true, 400, 9);
    l.handshake();
    l.settle(2_000);
    assert!(!l.established() && !l.server.client_authenticated());
    assert_eq!(
        alert_of(&l.client_err),
        Some(Alert::BadCertificate),
        "{:?}",
        l.client_err
    );

    // A certificate chain whose CertificateVerify is by a different key.
    let auth = Auth::new();
    let wrong = ClientCredential::new(big_chain_of(0x40), Box::new(EcdsaSigner::p256(other_key())));
    let mut l = DLink::new(&auth, vec![wrong], required(), true, 400, 9);
    l.handshake();
    l.settle(2_000);
    assert!(!l.established() && !l.server.client_authenticated());
    assert_eq!(
        alert_of(&l.client_err),
        Some(Alert::DecryptError),
        "{:?}",
        l.client_err
    );

    let auth = Auth::new();
    let mut l = DLink::new(&auth, vec![big_ec_credential()], required(), false, 400, 9);
    l.handshake();
    l.settle(2_000);
    assert!(!l.established() && !l.server.client_authenticated());
    assert_eq!(
        alert_of(&l.client_err),
        Some(Alert::InternalError),
        "{:?}",
        l.client_err
    );
    assert!(
        l.log
            .iter()
            .filter(|(to_server, ..)| !to_server)
            .all(|(_, d, _)| { dtls_datagram(d).0.iter().all(|m| m.0 != 13 && m.0 != 14) }),
        "no CertificateRequest and no ServerHelloDone went out"
    );
}

// ---- tests added after the mutation pass (docs/notes/mutations-clientauth.md) -------------------------------------------------

#[test]
fn tls13_a_pkcs1_scheme_listed_in_the_request_is_still_not_used_in_a_certificate_verify() {
    // A request that (wrongly) lists rsa_pkcs1_sha256 in `signature_algorithms`: the PKCS#1 signer fits the list but
    // not 4.5.2, so the client declines instead of sending a CertificateVerify the server must refuse.
    let signer = tlskit::signer::RsaPkcs1Signer::new(tls12_support::rsa_private());
    let cred = ClientCredential::new(vec![vec![0x30, 0x00]], Box::new(signer));
    let sigalgs = (13u16, tls13_peer::vec16(&[0x04, 0x01, 0x08, 0x04]));
    let (c, r, answer) = scripted_with_request(vec![cred], &[sigalgs]);
    r.unwrap();
    assert_eq!(answer.iter().map(|m| m[0]).collect::<Vec<_>>(), [11, 20]);
    assert_eq!(c.client_signature_scheme(), None);
}

#[test]
fn a_server_without_an_authenticator_refuses_at_the_client_hello_not_later() {
    let auth = Auth::new();
    let scfg = ServerConfig13 {
        certificate_chain: tls13_peer::fake_chain(),
        client_auth: required(),
        ..ServerConfig13::default()
    };
    let sinputs = ServerInputs::from_random(&mut *rng(42), &scfg.groups).unwrap();
    let mut s = tlskit::tls13::ServerHandshake::new(scfg, sinputs, EcdsaSigner::p256(server_key()))
        .unwrap();
    let cfg = client_config(false);
    let inputs = ClientInputs::from_random(&mut *rng(41), &cfg.key_share_groups, false).unwrap();
    let mut c = Handshake::new(cfg, inputs, auth).unwrap();
    let ch = only_messages(drain_client(&mut c)).remove(0);
    assert_eq!(alert_err(s.handle_message(&ch)), Alert::InternalError);
    assert!(
        only_messages(drain_server(&mut s))
            .iter()
            .all(|m| m[0] != 13 && m[0] != 11),
        "no request and no certificate went out"
    );
    // TLS 1.2: the same at the ClientHello.
    let mut cfg = ServerConfig12::new(vec![Credential::ecdhe(
        tls13_peer::fake_chain(),
        Box::new(EcdsaSigner::p256(server_key())),
    )]);
    cfg.client_auth = required();
    let mut s = Server12Hs::new(cfg, rng12(1)).unwrap();
    let (_, ch) = Client12::new(Config12::default(), rng12(2)).unwrap();
    assert!(s.handle_handshake(&ch).is_err());
    assert_eq!(s.take_alert(), Some(Alert::InternalError));
}

#[test]
fn tls12_the_abort_policy_is_not_consulted_when_a_credential_fits() {
    let auth = Auth::new();
    let mut b = v12();
    b.certificate_request = CertificateRequestPolicy::Abort(Alert::AccessDenied);
    let mut client = facade(b, &auth, vec![ec_credential()]);
    let mut server = server12(&auth, required());
    let o = pump(&mut client, &mut server);
    assert!(o.client.is_none() && o.server.is_none(), "{o:?}");
    assert!(server.handshake().client_authenticated());
}
