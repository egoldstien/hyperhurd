//! Tests added by the RFC 9846 conformance matrix (`docs/compliance/rfc9846.tsv`, `docs/compliance/README.md`).
//!
//! Two kinds of test live here:
//!
//! * live tests for the rows the matrix work closed (the TLS 1.3 client's ClientHello configuration rules of 4.3.3,
//!   4.3.7, 4.3.8 and Appendix B.3.1, and the server's refusal of a PSK offer it cannot honour);
//! * `#[ignore = "not implemented: ..."]` stubs, one per backlog row of `ROADMAP.md` (milestone M12), each the first
//!   test of its row. A stub is filled in when its row is built and never deleted.
#![allow(
    clippy::doc_markdown,
    clippy::too_many_lines,
    clippy::many_single_char_names,
    clippy::type_complexity,
    clippy::assert_is_empty,
    clippy::items_after_statements
)]

use tlskit::auth::{Authenticator, ServerAuth, SignatureScheme, Verdict};
use tlskit::record::{ContentType, Endpoint, HandshakeBuffer, Tls13Receiver, Tls13Suite};
use tlskit::resume::{MemorySessionStore, Policy12, SessionStore};
use tlskit::tls13::{
    CipherSuite, Client, ClientExtension, ClientInputs, Config, Handshake, NamedGroup,
    ResumeConfig, Server, ServerConfig, ServerInputs, Signer,
};
use tlskit::tls13_server_resume::{Resumption13, TicketKey};
use tlskit::{Alert, Error};

/// Refuses everything: these tests never reach the Certificate.
struct Nobody;

impl Authenticator for Nobody {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
        Verdict::Reject(Alert::BadCertificate)
    }
}

fn inputs() -> ClientInputs {
    ClientInputs {
        random: [0x31; 32],
        legacy_session_id: Vec::new(),
        x25519_secret: Some([0x32; 32]),
        p256_secret: Some([0x33; 32]),
        p384_secret: Some([0x34; 48]),
    }
}

fn config() -> Config {
    Config {
        server_name: Some("example.test".into()),
        cipher_suites: vec![CipherSuite::AES_128_GCM_SHA256],
        ..Config::default()
    }
}

fn refused(cfg: Config) -> Option<&'static str> {
    match Handshake::new(cfg, inputs(), Nobody) {
        Err(Error::Invalid(why)) => Some(why),
        Err(other) => panic!("wrong error {other:?}"),
        Ok(_) => None,
    }
}

/// RFC 9846 4.3.7: the `named_group_list` has no duplicate entry.
#[test]
fn client_refuses_duplicate_supported_groups() {
    let mut cfg = config();
    assert_eq!(refused(cfg.clone()), None, "the default list is fine");
    cfg.supported_groups = vec![0x001d, 0x0017, 0x001d];
    assert_eq!(refused(cfg), Some("duplicate supported group"));
}

/// RFC 9846 B.3.1.4 and 4.3.3 with B.3.1.3: groups and schemes in the `obsolete_RESERVED` ranges (and the MD5, SHA-224
/// and DSA pairs among them) are never offered.
#[test]
fn client_refuses_obsolete_groups_and_schemes() {
    // The edges of every group range: 0x0000, 0x0001 to 0x0016 (secp256k1 is 0x0016), 0x001a to 0x001c, 0xff01 and
    // 0xff02. 0x0017 to 0x0019, 0x001d and 0x001e are live, and so is the FFDHE block.
    for g in [0x0000, 0x0001, 0x0016, 0x001a, 0x001c, 0xff01, 0xff02] {
        let mut cfg = config();
        cfg.supported_groups = vec![0x001d, g];
        assert_eq!(refused(cfg), Some("obsolete supported group"), "{g:#06x}");
    }
    for g in [0x0017, 0x0018, 0x0019, 0x001e, 0x0100, 0x0104, 0xfe00] {
        let mut cfg = config();
        cfg.supported_groups = vec![0x001d, g];
        assert_eq!(refused(cfg), None, "{g:#06x}");
    }
    // The edges of every scheme range: MD5 (0x01xx), SHA-224 (0x03xx), DSA (0x0202, 0x0402, 0x0502, 0x0602) and the
    // reserved ranges around them.
    for s in [
        0x0000, 0x0101, 0x0200, 0x0202, 0x0204, 0x0301, 0x0400, 0x0402, 0x0404, 0x0500, 0x0502,
        0x0504, 0x0600, 0x0602, 0x0604, 0x06ff,
    ] {
        let mut cfg = config();
        cfg.signature_algorithms = vec![0x0403, s];
        assert_eq!(refused(cfg), Some("obsolete signature scheme"), "{s:#06x}");
    }
    for s in [
        0x0201, 0x0203, 0x0401, 0x0403, 0x0501, 0x0503, 0x0601, 0x0603, 0x0700, 0x0804, 0x080b,
        0x0807,
    ] {
        let mut cfg = config();
        cfg.signature_algorithms = vec![s];
        assert_eq!(refused(cfg), None, "{s:#06x}");
    }
}

/// RFC 9846 4.3.3: a client that offers the legacy SHA-1 schemes lists them after every other scheme.
#[test]
fn client_refuses_sha1_schemes_listed_before_others() {
    for list in [
        vec![0x0201, 0x0403],
        vec![0x0403, 0x0203, 0x0804],
        vec![0x0201, 0x0203, 0x0804],
    ] {
        let mut cfg = config();
        cfg.signature_algorithms = list;
        assert_eq!(refused(cfg), Some("SHA-1 signature schemes must come last"));
    }
    for list in [
        vec![0x0403, 0x0201],
        vec![0x0403, 0x0201, 0x0203],
        vec![0x0201],
    ] {
        let mut cfg = config();
        cfg.signature_algorithms = list;
        assert_eq!(refused(cfg), None);
    }
}

/// RFC 9846 4.3.8: the key shares follow the order of `supported_groups`, though they may be a non-contiguous subset.
#[test]
fn client_refuses_key_shares_out_of_supported_groups_order() {
    let x = NamedGroup::X25519;
    let p = NamedGroup::SECP256R1;
    let q = NamedGroup::SECP384R1;
    let mut cfg = config();
    cfg.supported_groups = vec![x.0, p.0, q.0];
    cfg.key_share_groups = vec![p, x];
    assert_eq!(
        refused(cfg.clone()),
        Some("key share groups are not in supported_groups order")
    );
    cfg.key_share_groups = vec![x, q];
    assert_eq!(refused(cfg.clone()), None, "a subset in order is fine");
    cfg.key_share_groups = vec![q, p];
    assert_eq!(
        refused(cfg.clone()),
        Some("key share groups are not in supported_groups order")
    );
    cfg.key_share_groups = vec![x, p, q];
    assert_eq!(refused(cfg), None);
    // The extension list does not matter: the rule is about the shares.
    let mut cfg = config();
    cfg.extensions.retain(|e| *e != ClientExtension::Cookie);
    assert_eq!(refused(cfg), None);
}

/// Accepts every certificate: these tests look at what the server does with a ClientHello, not at authentication.
struct Anyone;

impl Authenticator for Anyone {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
        Verdict::Accept
    }
}

/// Signs nothing real; the peer is the crate's own client, which hands the signature to `Anyone`.
struct Stub;

impl Signer for Stub {
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_SECP256R1_SHA256
    }
    fn sign(&mut self, _: &[u8]) -> tlskit::Result<Vec<u8>> {
        Ok(vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01])
    }
}

struct Counter(u8);

impl tlskit::tls12::Random for Counter {
    fn fill(&mut self, out: &mut [u8]) {
        for b in out {
            self.0 = self.0.wrapping_add(7);
            *b = self.0;
        }
    }
}

const NAME: &str = "example.test";
const T0: u64 = 1_000_000;

fn resuming_server() -> Server<Stub> {
    let mut s = Server::new(
        ServerConfig {
            cipher_suites: vec![CipherSuite::AES_128_GCM_SHA256],
            groups: vec![NamedGroup::X25519],
            certificate_chain: vec![vec![1, 2, 3, 4]],
            ..ServerConfig::default()
        },
        ServerInputs {
            random: [0x5a; 32],
            x25519_secret: Some([0x21; 32]),
            p256_secret: Some([0x22; 32]),
            p384_secret: Some([0x23; 48]),
        },
        Stub,
    )
    .unwrap();
    let mut r = Resumption13::new(TicketKey::new([9; 32]), Box::new(Counter(9)));
    r.now_ms = T0 + 5_000;
    s = s.with_resumption(r).unwrap();
    s
}

fn ticket_client_config() -> Config {
    let mut c = Config {
        server_name: Some(NAME.into()),
        cipher_suites: vec![CipherSuite::AES_128_GCM_SHA256],
        key_share_groups: vec![NamedGroup::X25519],
        ..Config::default()
    };
    c.extensions
        .push(ClientExtension::PskKeyExchangeModes(vec![1]));
    c
}

/// A store holding one ticket from a full handshake between the crate's own client and server.
fn store_with_one_ticket() -> MemorySessionStore {
    let mut store = MemorySessionStore::new(4, Policy12::default());
    let mut c = Client::new_with_resumption(
        ticket_client_config(),
        inputs(),
        Anyone,
        ResumeConfig {
            ticket: None,
            now_ms: T0,
            store_tickets: true,
        },
    )
    .unwrap();
    let mut s = resuming_server();
    for _ in 0..30 {
        let (co, so) = (c.take_output(), s.take_output());
        if co.is_empty() && so.is_empty() {
            break;
        }
        s.handle_input(&co).unwrap();
        c.handle_input_at(&so, T0 + 5_000).unwrap();
    }
    assert!(c.is_connected() && s.is_connected() && !s.handshake().is_resumed());
    assert_eq!(c.store_tickets(&mut store, T0), 1);
    store
}

/// The first flight (one plaintext record) of a client that offers the stored ticket.
fn psk_hello(store: &mut MemorySessionStore) -> Vec<u8> {
    let ticket = store.take(NAME, T0 + 5_000).unwrap();
    let mut c = Client::new_with_resumption(
        ticket_client_config(),
        inputs(),
        Anyone,
        ResumeConfig {
            ticket: Some(ticket),
            now_ms: T0 + 5_000,
            store_tickets: false,
        },
    )
    .unwrap();
    c.take_output()
}

/// RFC 9846 4.2.1 and 4.3.9: a server that selects a PSK takes a mode the client listed. This server has only
/// `psk_dhe_ke`, so a PSK offer whose `psk_key_exchange_modes` lists only `psk_ke` is declined and a full handshake
/// follows (4.3.11: a PSK that cannot be used is ignored); the same offer with `psk_dhe_ke` listed is accepted (the
/// control). The
/// crate's client never lists `psk_ke` with a ticket, so the octet is patched in the record it wrote (the binder then
/// no longer matches, which proves the server decided on the modes before it looked at the binder).
#[test]
fn server_declines_a_psk_offer_that_lists_only_psk_ke() {
    let mut store = store_with_one_ticket();
    let hello = psk_hello(&mut store);
    let at = hello
        .windows(6)
        .position(|w| w == [0x00, 0x2d, 0x00, 0x02, 0x01, 0x01])
        .expect("the psk_key_exchange_modes extension");
    assert_eq!(
        hello[at + 1..]
            .windows(6)
            .position(|w| w == [0x00, 0x2d, 0x00, 0x02, 0x01, 0x01]),
        None,
        "exactly one"
    );
    // Control: as written, the offer is accepted.
    let mut s = resuming_server();
    s.handle_input(&hello).unwrap();
    assert!(s.handshake().is_resumed(), "the unpatched offer resumes");
    // psk_ke only: no PSK is selected, the handshake carries on as a full one.
    let mut patched = hello.clone();
    patched[at + 5] = 0x00;
    let mut s = resuming_server();
    s.handle_input(&patched).unwrap();
    assert!(
        !s.handshake().is_resumed(),
        "psk_ke is not offered by this server"
    );
}

/// Reads one direction's octets with the crate's own receiver, switching keys where the handshake does, and returns
/// the handshake message types in order, the application data and the number of alerts. The receiver already refuses
/// an empty Handshake or Alert record and a plaintext record after keys are installed; this reader adds that every
/// message that precedes a key change (ClientHello, ServerHello, Finished, KeyUpdate) ends on a record boundary and
/// that an Alert record holds exactly one alert (RFC 9846 5.1, 5.4).
fn read_stream(
    stream: &[u8],
    endpoint: Endpoint,
    handshake_secret: &[u8],
    application_secret: &[u8],
) -> (Vec<u8>, Vec<u8>, usize) {
    let mut rx = Tls13Receiver::new();
    rx.set_endpoint(endpoint);
    rx.set_compat_ccs_allowed(true);
    let mut buf = HandshakeBuffer::new();
    let mut finished_seen = false;
    let (mut types, mut data, mut alerts) = (Vec::new(), Vec::new(), 0);
    let mut at = 0;
    while at < stream.len() {
        let (rec, used) = rx.read(&stream[at..]).expect("a well-formed record");
        at += used;
        let Some(rec) = rec else { continue };
        match rec.content_type {
            ContentType::Handshake => {
                buf.push(&rec.data).unwrap();
                while let Some(m) = buf.next_message().unwrap() {
                    types.push(m.msg_type);
                    match m.msg_type {
                        // ClientHello, ServerHello: the next record is under the handshake keys.
                        1 | 2 => {
                            assert!(buf.is_aligned(), "a hello ends its record");
                            rx.install(Tls13Suite::Aes128GcmSha256, handshake_secret)
                                .unwrap();
                        }
                        // Finished: the next record is under the application keys.
                        20 if !finished_seen => {
                            finished_seen = true;
                            assert!(buf.is_aligned(), "the first Finished ends its record");
                            rx.install(Tls13Suite::Aes128GcmSha256, application_secret)
                                .unwrap();
                        }
                        // KeyUpdate: the next record is under the next generation.
                        24 => {
                            assert!(buf.is_aligned(), "a KeyUpdate ends its record");
                            rx.key_update().unwrap();
                        }
                        _ => {}
                    }
                }
            }
            ContentType::Alert => {
                assert_eq!(rec.data.len(), 2, "one alert per record");
                alerts += 1;
            }
            ContentType::ApplicationData => data.extend_from_slice(&rec.data),
            ContentType::ChangeCipherSpec => panic!("the receiver drops the dummy record"),
        }
    }
    assert!(buf.is_aligned(), "no message is left half sent");
    (types, data, alerts)
}

/// RFC 9846 5.1 and 5.4, the sending side: everything two engines write in a full handshake that issues tickets, a
/// KeyUpdate that asks for an answer, application data and a closure is read back by the receiver (which refuses a
/// zero-length Handshake or Alert record), the messages that precede a key change end their records, and every Alert
/// record holds one alert. Nothing in the stream is read until the end, so a record that the receiver would not take
/// is a failure of the sender.
#[test]
fn what_the_engines_write_is_aligned_never_empty_and_one_alert_per_record() {
    let mut c = Client::new_with_resumption(
        ticket_client_config(),
        inputs(),
        Anyone,
        ResumeConfig {
            ticket: None,
            now_ms: T0,
            store_tickets: true,
        },
    )
    .unwrap();
    let mut s = resuming_server();
    let (mut c2s, mut s2c) = (Vec::new(), Vec::new());
    let mut pump = |c: &mut Client<Anyone>, s: &mut Server<Stub>| {
        for _ in 0..30 {
            let (co, so) = (c.take_output(), s.take_output());
            if co.is_empty() && so.is_empty() {
                return;
            }
            c2s.extend_from_slice(&co);
            s2c.extend_from_slice(&so);
            s.handle_input(&co).unwrap();
            c.handle_input_at(&so, T0 + 5_000).unwrap();
        }
        panic!("the two sides never went quiet");
    };
    pump(&mut c, &mut s);
    assert!(c.is_connected() && s.is_connected());
    let secret = |v: Option<&[u8]>| v.expect("a secret").to_vec();
    let cs = c.handshake().secrets();
    let (chs, shs) = (
        secret(cs.client_handshake_traffic_secret()),
        secret(cs.server_handshake_traffic_secret()),
    );
    let (cap, sap) = (
        secret(cs.client_application_traffic_secret()),
        secret(cs.server_application_traffic_secret()),
    );
    // A KeyUpdate that asks for an answer, data both ways, then both close.
    c.key_update(true).unwrap();
    pump(&mut c, &mut s);
    c.send_application_data(b"ping").unwrap();
    s.send_application_data(b"pong").unwrap();
    pump(&mut c, &mut s);
    c.close();
    s.close();
    pump(&mut c, &mut s);

    let (types, data, alerts) = read_stream(&c2s, Endpoint::Server, &chs, &cap);
    assert_eq!(
        types,
        [1, 20, 24],
        "ClientHello, Finished and the KeyUpdate that asks for an answer"
    );
    assert_eq!(data, b"ping");
    assert_eq!(alerts, 1, "close_notify");
    let (types, data, alerts) = read_stream(&s2c, Endpoint::Client, &shs, &sap);
    // ServerHello, EncryptedExtensions, Certificate, CertificateVerify, Finished, the ticket, the answer to the
    // client's KeyUpdate request (a KeyUpdate that asks for nothing).
    assert_eq!(types, [2, 8, 11, 15, 20, 4, 24]);
    assert_eq!(data, b"pong");
    assert_eq!(alerts, 1, "close_notify");
}

// ---------------------------------------------------------------------------------------------------------------------
// Stubs, one per backlog row of ROADMAP.md (M12). Each is the first test of its row and is filled in, never deleted,
// when the row is built.

/// Judges raw public keys the way a caller's Authenticator would: it knows the one key it expects out of band (here the
/// public point of a test key; the crate parses no `SubjectPublicKeyInfo`) and verifies the CertificateVerify with it.
#[derive(Default)]
struct Rpk {
    point: Vec<u8>,
    server_keys: Vec<Vec<u8>>,
    client_keys: Vec<Vec<u8>>,
    x509_servers: usize,
}

impl Rpk {
    fn expecting(key: &tlskit::p256::SecretKey) -> Self {
        Self {
            point: key.public_key().to_sec1_uncompressed().to_vec(),
            ..Self::default()
        }
    }
    fn check(&self, a: &tlskit::auth::RawPublicKeyAuth<'_>) -> Verdict {
        let key = tlskit::sigverify::PublicKeyMaterial::Ec(&self.point);
        match tlskit::sigverify::verify(a.scheme, &key, a.signed_content, a.signature, a.version) {
            Ok(()) => Verdict::Accept,
            Err(_) => Verdict::Reject(Alert::DecryptError),
        }
    }
}

impl Authenticator for Rpk {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
        self.x509_servers += 1;
        Verdict::Accept
    }
    fn authenticate_server_raw_public_key(
        &mut self,
        a: &tlskit::auth::RawPublicKeyAuth<'_>,
    ) -> Verdict {
        self.server_keys.push(a.public_key.to_vec());
        self.check(a)
    }
    fn authenticate_client_raw_public_key(
        &mut self,
        a: &tlskit::auth::RawPublicKeyAuth<'_>,
    ) -> Verdict {
        self.client_keys.push(a.public_key.to_vec());
        self.check(a)
    }
}

/// RFC 7250 and RFC 9846 4.5.1 (backlog B5, built 2026-12-05; the stub of this row is filled in here): raw public keys and
/// certificate type negotiation in TLS 1.3, both roles. The client offers `server_certificate_type` and
/// `client_certificate_type` (omitted when only X.509 is left); the server answers in EncryptedExtensions with one type
/// each, and sends a Certificate whose one entry is the `SubjectPublicKeyInfo`; the Authenticator gets the key through
/// the new hooks, whose defaults reject; no type in common is `unsupported_certificate`; a client with no raw key
/// answers a raw key request with an empty Certificate.
#[test]
fn raw_public_key_not_implemented() {
    use tlskit::auth::{CertificateType, ClientAuthConfig, ClientCredential};
    use tlskit::signer::EcdsaSigner;
    use tlskit::tls13::ServerCredential;
    let key = |seed: u8| tlskit::p256::SecretKey::from_random_octets(&[seed; 32]).unwrap();
    let (spki_s, spki_c) = (
        vec![0x30, 0x06, 1, 2, 3, 4, 5, 6],
        vec![0x30, 0x04, 9, 8, 7, 6],
    );
    let (rpk, x509) = (CertificateType::RAW_PUBLIC_KEY, CertificateType::X509);
    let client_cfg = |server_types: &[CertificateType], client_types: &[CertificateType]| {
        let mut cfg = config();
        cfg.server_certificate_types = server_types.to_vec();
        cfg.client_certificate_types = client_types.to_vec();
        cfg.extensions.push(ClientExtension::ServerCertificateType);
        cfg.extensions.push(ClientExtension::ClientCertificateType);
        cfg
    };
    // On the wire: the extensions are omitted unless a type other than X.509 is offered, and obey RFC 7250 section 3.
    let ext = |cfg: Config, typ: u16| {
        let hello = Client::new(cfg, inputs(), Anyone).unwrap().take_output();
        hello_extensions(&hello)
            .into_iter()
            .find(|(t, _)| *t == typ)
            .map(|(_, d)| d)
    };
    assert_eq!(ext(client_cfg(&[rpk], &[]), 20), Some(vec![1, 2]));
    assert_eq!(ext(client_cfg(&[rpk, x509], &[]), 20), Some(vec![2, 2, 0]));
    assert_eq!(ext(client_cfg(&[], &[rpk]), 19), Some(vec![1, 2]));
    assert_eq!(ext(client_cfg(&[x509, rpk], &[rpk]), 19), Some(vec![1, 2]));
    for none in [&[][..], &[x509][..]] {
        assert_eq!(
            ext(client_cfg(none, none), 20),
            None,
            "only the default type left: omitted"
        );
        assert_eq!(ext(client_cfg(none, none), 19), None);
    }
    assert_eq!(ext(config(), 20), None);
    for bad in [
        vec![CertificateType(1)],
        vec![CertificateType(99)],
        vec![rpk, rpk],
    ] {
        let r = Client::new(client_cfg(&bad, &[]), inputs(), Anyone).map(|_| ());
        assert!(
            matches!(r, Err(Error::Unsupported(_) | Error::Invalid(_))),
            "{bad:?}"
        );
        let r = Client::new(client_cfg(&[], &bad), inputs(), Anyone).map(|_| ());
        assert!(
            matches!(r, Err(Error::Unsupported(_) | Error::Invalid(_))),
            "{bad:?}"
        );
    }
    // The server and the pair.
    let make_server = |creds: Vec<ServerCredential<EcdsaSigner>>,
                       f: &dyn Fn(&mut ServerConfig),
                       auth: Option<Box<dyn Authenticator + Send>>| {
        let mut cfg = ServerConfig {
            cipher_suites: vec![CipherSuite::AES_128_GCM_SHA256],
            groups: vec![NamedGroup::X25519],
            ..ServerConfig::default()
        };
        f(&mut cfg);
        let mut s = Server::new_with_credentials(
            cfg,
            ServerInputs {
                random: [0x5a; 32],
                x25519_secret: Some([0x21; 32]),
                p256_secret: Some([0x22; 32]),
                p384_secret: Some([0x23; 48]),
            },
            tlskit::tls13::ExtraSecrets::default(),
            creds,
        )
        .unwrap();
        if let Some(a) = auth {
            s = s.with_client_authenticator(a);
        }
        s
    };
    fn drive<A: Authenticator>(
        c: &mut Client<A>,
        s: &mut Server<EcdsaSigner>,
    ) -> Result<(), Error> {
        for _ in 0..30 {
            let (co, so) = (c.take_output(), s.take_output());
            if co.is_empty() && so.is_empty() {
                return Ok(());
            }
            s.handle_input(&co)?;
            c.handle_input(&so)?;
        }
        Ok(())
    }
    let raw_cred = || {
        ServerCredential::new(vec![], EcdsaSigner::p256(key(0x61)))
            .with_raw_public_key(spki_s.clone())
    };
    let chain_cred = || ServerCredential::new(vec![vec![1, 2, 3, 4]], EcdsaSigner::p256(key(0x61)));
    let no_hook = |_: &mut ServerConfig| {};
    // 1. The server's raw key: one entry, the SubjectPublicKeyInfo; the Authenticator verifies the signature with it.
    let mut c = Client::new(
        client_cfg(&[rpk], &[]),
        inputs(),
        Rpk::expecting(&key(0x61)),
    )
    .unwrap();
    let mut s = make_server(vec![raw_cred()], &no_hook, None);
    drive(&mut c, &mut s).unwrap();
    assert!(c.is_connected() && s.is_connected());
    assert_eq!(c.handshake().server_certificate_type(), rpk);
    assert_eq!(s.handshake().server_certificate_type(), rpk);
    assert_eq!(
        c.handshake().peer_certificates(),
        std::slice::from_ref(&spki_s)
    );
    assert_eq!(
        c.handshake().authenticator().server_keys,
        std::slice::from_ref(&spki_s)
    );
    assert_eq!(c.handshake().authenticator().x509_servers, 0);
    assert!(c.handshake().server_extensions().contains(&(20, vec![2])));
    // 2. Offered [raw, X.509] to a server with a chain only: X.509, answered as such.
    let mut c = Client::new(
        client_cfg(&[rpk, x509], &[]),
        inputs(),
        Rpk::expecting(&key(0x61)),
    )
    .unwrap();
    let mut s = make_server(vec![chain_cred()], &no_hook, None);
    drive(&mut c, &mut s).unwrap();
    assert_eq!(c.handshake().server_certificate_type(), x509);
    assert!(c.handshake().server_extensions().contains(&(20, vec![0])));
    assert_eq!(
        (
            c.handshake().authenticator().x509_servers,
            c.handshake().authenticator().server_keys.len()
        ),
        (1, 0)
    );
    // The client's order of preference decides between two types the credential can send; a credential with both.
    let both = ServerCredential::new(vec![vec![1, 2, 3, 4]], EcdsaSigner::p256(key(0x61)))
        .with_raw_public_key(spki_s.clone());
    for (offer, want) in [(&[x509, rpk][..], x509), (&[rpk, x509][..], rpk)] {
        let mut c =
            Client::new(client_cfg(offer, &[]), inputs(), Rpk::expecting(&key(0x61))).unwrap();
        let both = ServerCredential::new(both.chain.clone(), EcdsaSigner::p256(key(0x61)))
            .with_raw_public_key(spki_s.clone());
        let mut s = make_server(vec![both], &no_hook, None);
        drive(&mut c, &mut s).unwrap();
        assert_eq!(s.handshake().server_certificate_type(), want, "{offer:?}");
    }
    // 3. Only a raw key offered, only a chain held: fatal unsupported_certificate (RFC 7250 section 4.2).
    let mut c = Client::new(
        client_cfg(&[rpk], &[]),
        inputs(),
        Rpk::expecting(&key(0x61)),
    )
    .unwrap();
    let mut s = make_server(vec![chain_cred()], &no_hook, None);
    assert_eq!(
        drive(&mut c, &mut s),
        Err(Error::Alert(Alert::UnsupportedCertificate))
    );
    // Likewise a list of types the server does not know.
    let mut cfg = config();
    cfg.extensions.push(ClientExtension::Raw {
        typ: 20,
        data: vec![2, 99, 98],
    });
    let mut c = Client::new(cfg, inputs(), Anyone).unwrap();
    let mut s = make_server(vec![chain_cred()], &no_hook, None);
    assert_eq!(
        drive(&mut c, &mut s),
        Err(Error::Alert(Alert::UnsupportedCertificate))
    );
    // 4. An Authenticator that does not implement the hook rejects a raw key (the default).
    let mut c = Client::new(client_cfg(&[rpk], &[]), inputs(), Anyone).unwrap();
    let mut s = make_server(vec![raw_cred()], &no_hook, None);
    assert_eq!(
        drive(&mut c, &mut s),
        Err(Error::Alert(Alert::UnsupportedCertificate))
    );
    // 5. A wrong signature is the Authenticator's decrypt_error.
    let mut c = Client::new(
        client_cfg(&[rpk], &[]),
        inputs(),
        Rpk::expecting(&key(0x70)),
    )
    .unwrap();
    let mut s = make_server(vec![raw_cred()], &no_hook, None);
    assert_eq!(
        drive(&mut c, &mut s),
        Err(Error::Alert(Alert::DecryptError))
    );
    // 6. The client's raw key: the server asks (client_auth), accepts the type, and the Authenticator gets the key.
    let accept_raw = |c: &mut ServerConfig| {
        c.client_auth = Some(ClientAuthConfig::required());
        c.client_certificate_types = vec![rpk];
    };
    let client_cred =
        || ClientCredential::raw(spki_c.clone(), Box::new(EcdsaSigner::p256(key(0x62))));
    let mut c = Client::new(client_cfg(&[], &[rpk]), inputs(), Rpk::default()).unwrap();
    c.set_client_credentials(vec![client_cred()]);
    let mut s = make_server(
        vec![chain_cred()],
        &accept_raw,
        Some(Box::new(Rpk::expecting(&key(0x62)))),
    );
    drive(&mut c, &mut s).unwrap();
    assert!(c.is_connected() && s.is_connected() && s.handshake().client_authenticated());
    assert_eq!(s.handshake().client_certificate_type(), rpk);
    assert_eq!(c.handshake().client_certificate_type(), rpk);
    assert_eq!(
        s.handshake().client_certificates(),
        std::slice::from_ref(&spki_c)
    );
    assert!(c.handshake().server_extensions().contains(&(19, vec![2])));
    // ... and the server did not choose a type for the server: X.509 stays.
    assert_eq!(c.handshake().server_certificate_type(), x509);
    // 7. The server accepts X.509 only: no type in common, fatal.
    let mut c = Client::new(client_cfg(&[], &[rpk]), inputs(), Rpk::default()).unwrap();
    c.set_client_credentials(vec![client_cred()]);
    let mut s = make_server(
        vec![chain_cred()],
        &|c: &mut ServerConfig| c.client_auth = Some(ClientAuthConfig::required()),
        Some(Box::new(Rpk::default())),
    );
    assert_eq!(
        drive(&mut c, &mut s),
        Err(Error::Alert(Alert::UnsupportedCertificate))
    );
    // 8. The server's Authenticator does not implement the client hook: the default rejects.
    struct OnlyX509;
    impl Authenticator for OnlyX509 {
        fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
            Verdict::Accept
        }
        fn authenticate_client(&mut self, _: &tlskit::auth::ClientAuth<'_>) -> Verdict {
            Verdict::Accept
        }
    }
    let mut c = Client::new(client_cfg(&[], &[rpk]), inputs(), Rpk::default()).unwrap();
    c.set_client_credentials(vec![client_cred()]);
    let mut s = make_server(vec![chain_cred()], &accept_raw, Some(Box::new(OnlyX509)));
    assert_eq!(
        drive(&mut c, &mut s),
        Err(Error::Alert(Alert::UnsupportedCertificate))
    );
    // 9. The client offers a raw key for itself but holds only a chain: the server selected the raw type, the client has
    // nothing to send and answers with an empty Certificate; a required client is refused with certificate_required.
    let chain_only =
        ClientCredential::new(vec![vec![5, 5]], Box::new(EcdsaSigner::p256(key(0x62))));
    let mut c = Client::new(client_cfg(&[], &[rpk]), inputs(), Rpk::default()).unwrap();
    c.set_client_credentials(vec![chain_only]);
    let mut s = make_server(
        vec![chain_cred()],
        &accept_raw,
        Some(Box::new(Rpk::expecting(&key(0x62)))),
    );
    assert_eq!(
        drive(&mut c, &mut s),
        Err(Error::Alert(Alert::CertificateRequired))
    );
    // 10. A server that asks for no certificate sends no client_certificate_type, whatever the client listed.
    let mut c = Client::new(client_cfg(&[], &[rpk]), inputs(), Rpk::default()).unwrap();
    let mut s = make_server(vec![chain_cred()], &no_hook, None);
    drive(&mut c, &mut s).unwrap();
    assert!(
        c.handshake()
            .server_extensions()
            .iter()
            .all(|(t, _)| *t != 19)
    );
    assert_eq!(c.handshake().client_certificate_type(), x509);
    // 11. Malformed lists: an empty list, a length that overruns, trailing octets are decode_error.
    for body in [vec![0], vec![1], vec![1, 2, 9], vec![]] {
        for typ in [19u16, 20] {
            let mut cfg = config();
            cfg.extensions.push(ClientExtension::Raw {
                typ,
                data: body.clone(),
            });
            let mut c = Client::new(cfg, inputs(), Anyone).unwrap();
            let mut s = make_server(vec![chain_cred()], &no_hook, None);
            assert_eq!(
                drive(&mut c, &mut s),
                Err(Error::Alert(Alert::DecodeError)),
                "{typ} {body:?}"
            );
        }
    }
    // The selector skips a credential that cannot send an offered type: [chain, raw key] and a raw-only client.
    let mut c = Client::new(
        client_cfg(&[rpk], &[]),
        inputs(),
        Rpk::expecting(&key(0x61)),
    )
    .unwrap();
    let mut s = make_server(vec![chain_cred(), raw_cred()], &no_hook, None);
    drive(&mut c, &mut s).unwrap();
    assert_eq!(s.handshake().selected_credential(), Some(1));
    assert_eq!(c.handshake().server_certificate_type(), rpk);
    // An X.509-only client takes the first credential, which has a chain.
    let mut c = Client::new(config(), inputs(), Rpk::expecting(&key(0x61))).unwrap();
    let mut s = make_server(vec![raw_cred(), chain_cred()], &no_hook, None);
    drive(&mut c, &mut s).unwrap();
    assert_eq!(s.handshake().selected_credential(), Some(1));
    // The engine builds the two certificate type answers; a caller's raw entry for either is refused.
    for typ in [19u16, 20] {
        let r = Server::new_with_credentials(
            ServerConfig {
                extensions: vec![tlskit::tls13::ServerExtension::Raw { typ, data: vec![2] }],
                ..ServerConfig::default()
            },
            ServerInputs {
                random: [0x5a; 32],
                x25519_secret: Some([0x21; 32]),
                p256_secret: Some([0x22; 32]),
                p384_secret: Some([0x23; 48]),
            },
            tlskit::tls13::ExtraSecrets::default(),
            vec![chain_cred()],
        );
        assert!(matches!(r, Err(Error::Invalid(_))), "{typ}");
    }
    // 12. A credential holding neither a chain nor a key, or an empty key, is refused at construction.
    for bad in [
        ServerCredential::new(vec![], EcdsaSigner::p256(key(0x61))),
        ServerCredential::new(vec![vec![1]], EcdsaSigner::p256(key(0x61)))
            .with_raw_public_key(vec![]),
    ] {
        let r = Server::new_with_credentials(
            ServerConfig::default(),
            ServerInputs {
                random: [0x5a; 32],
                x25519_secret: Some([0x21; 32]),
                p256_secret: Some([0x22; 32]),
                p384_secret: Some([0x23; 48]),
            },
            tlskit::tls13::ExtraSecrets::default(),
            vec![bad],
        );
        assert!(matches!(r, Err(Error::Invalid(_))));
    }
}

/// The extensions of the ClientHello in the first record a client wrote.
fn hello_extensions(record: &[u8]) -> Vec<(u16, Vec<u8>)> {
    use tlskit::wire::Reader;
    let mut r = Reader::new(record);
    assert_eq!(r.u8().unwrap(), 22, "a handshake record");
    r.u16().unwrap();
    let mut body = r.vec16().unwrap();
    assert_eq!(body.u8().unwrap(), 1, "a ClientHello");
    let mut hello = body.vec24().unwrap();
    hello.u16().unwrap();
    hello.take(32).unwrap();
    hello.vec8().unwrap();
    hello.vec16().unwrap();
    hello.vec8().unwrap();
    let mut exts = hello.vec16().unwrap();
    let mut out = Vec::new();
    while !exts.is_empty() {
        let typ = exts.u16().unwrap();
        out.push((typ, exts.vec16().unwrap().rest().to_vec()));
    }
    out
}

/// RFC 9846 4.3.3 and 9.2 (backlog B6, built 2026-12-05; the stub of this row is filled in here):
/// `signature_algorithms_cert` is sent by a client whose list for certificates differs from the one for the
/// handshake, directly after `signature_algorithms`, and not otherwise; its list obeys the rules of the first one; and
/// a server reads it: it chooses, among several chains, the one signed only with schemes the client accepts for
/// certificates (the extension, else `signature_algorithms`), falls back to another chain when none fits (4.5.1.2:
/// never one signed with SHA-1 the client did not advertise), and refuses a malformed extension with `decode_error`.
#[test]
fn signature_algorithms_cert_is_not_interpreted() {
    use tlskit::tls13::ServerCredential;
    let sig = |l: &[u16]| {
        let mut v = u16::try_from(l.len() * 2).unwrap().to_be_bytes().to_vec();
        for s in l {
            v.extend_from_slice(&s.to_be_bytes());
        }
        v
    };
    // The client. Different lists: sent, right after signature_algorithms.
    let first_hello = |cfg: Config| Client::new(cfg, inputs(), Anyone).map(|mut c| c.take_output());
    let default_list = Config::default().signature_algorithms;
    let hello = first_hello(config().with_signature_algorithms_cert(vec![0x0403, 0x0201])).unwrap();
    let exts = hello_extensions(&hello);
    let at = exts.iter().position(|(t, _)| *t == 13).unwrap();
    assert_eq!(
        exts[at].1,
        sig(&default_list),
        "signature_algorithms is unchanged"
    );
    assert_eq!(exts[at + 1], (50, sig(&[0x0403, 0x0201])));
    // The same list for both, or none: nothing is sent.
    for cfg in [
        config().with_signature_algorithms_cert(default_list.clone()),
        config(),
    ] {
        let exts = hello_extensions(&first_hello(cfg).unwrap());
        assert!(exts.iter().all(|(t, _)| *t != 50));
    }
    // Its list obeys the rules of signature_algorithms (4.3.3): no obsolete scheme, SHA-1 last, not empty.
    for bad in [vec![0x0403, 0x0301], vec![0x0201, 0x0403], vec![]] {
        assert!(
            matches!(
                first_hello(config().with_signature_algorithms_cert(bad.clone())),
                Err(Error::Invalid(_))
            ),
            "{bad:?}"
        );
    }
    // The server: a full handshake with the crate's own client; the chain that arrived is the tag of the first octet.
    let (rsa, ecdsa, sha1) = ([0x0401], [0x0403], [0x0201]);
    let cred = |tag: u8, schemes: &[u16]| {
        ServerCredential::new(vec![vec![tag; 8]], Stub).with_chain_signature_schemes(
            &schemes
                .iter()
                .map(|s| SignatureScheme(*s))
                .collect::<Vec<_>>(),
        )
    };
    let serve = |creds: Vec<ServerCredential<Stub>>, cert_list: Option<Vec<u16>>| {
        let mut s = Server::new_with_credentials(
            ServerConfig {
                cipher_suites: vec![CipherSuite::AES_128_GCM_SHA256],
                groups: vec![NamedGroup::X25519],
                ..ServerConfig::default()
            },
            ServerInputs {
                random: [0x5a; 32],
                x25519_secret: Some([0x21; 32]),
                p256_secret: Some([0x22; 32]),
                p384_secret: Some([0x23; 48]),
            },
            tlskit::tls13::ExtraSecrets::default(),
            creds,
        )
        .unwrap();
        let cfg = match cert_list {
            Some(l) => config().with_signature_algorithms_cert(l),
            None => config(),
        };
        let mut c = Client::new(cfg, inputs(), Anyone).unwrap();
        for _ in 0..30 {
            let (co, so) = (c.take_output(), s.take_output());
            if co.is_empty() && so.is_empty() {
                break;
            }
            s.handle_input(&co)?;
            c.handle_input(&so).unwrap();
        }
        assert!(c.is_connected() && s.is_connected());
        Ok::<u8, Error>(c.handshake().peer_certificates()[0][0])
    };
    let got = |creds: Vec<ServerCredential<Stub>>, l: Option<Vec<u16>>| serve(creds, l);
    // a: no extension, so the handshake list also applies to certificates: it has rsa_pkcs1_sha256, the first chain.
    assert_eq!(got(vec![cred(1, &rsa), cred(2, &ecdsa)], None), Ok(1));
    // b: the client takes only ECDSA in certificates: the second chain, though the first is listed first.
    assert_eq!(
        got(vec![cred(1, &rsa), cred(2, &ecdsa)], Some(vec![0x0403])),
        Ok(2)
    );
    // c: and only RSA PKCS#1 SHA-256 in certificates: the first.
    assert_eq!(
        got(vec![cred(2, &ecdsa), cred(1, &rsa)], Some(vec![0x0401])),
        Ok(1)
    );
    // d: a SHA-1 chain is not sent unless the client advertised SHA-1 ...
    assert_eq!(
        got(vec![cred(3, &sha1), cred(2, &ecdsa)], Some(vec![0x0403])),
        Ok(2)
    );
    assert_eq!(
        got(vec![cred(3, &sha1)], Some(vec![0x0403])),
        Err(Error::Alert(Alert::UnsupportedCertificate))
    );
    // e: ... and is, when it did.
    assert_eq!(
        got(
            vec![cred(3, &sha1), cred(2, &ecdsa)],
            Some(vec![0x0403, 0x0201])
        ),
        Ok(3)
    );
    // f: no chain fits but none involves SHA-1: the fallback chain is sent (4.5.1.2 paragraph 8).
    assert_eq!(got(vec![cred(1, &rsa)], Some(vec![0x0403])), Ok(1));
    // Every signature of the chain must be accepted, not one of them: leaf ECDSA with an RSA intermediate does not
    // fit a client that takes ECDSA only.
    assert_eq!(
        got(
            vec![cred(5, &[0x0403, 0x0401]), cred(2, &ecdsa)],
            Some(vec![0x0403])
        ),
        Ok(2)
    );
    // A chain with no stated schemes always fits.
    assert_eq!(
        got(vec![cred(4, &[]), cred(2, &ecdsa)], Some(vec![0x0403])),
        Ok(4)
    );
    // A malformed signature_algorithms_cert is a decode_error: odd length, trailing octets, empty.
    for body in [
        vec![0, 3, 4, 3, 5],
        vec![0, 2, 4, 3, 9],
        vec![0, 0],
        vec![0, 4, 4, 3],
    ] {
        let mut cfg = config();
        cfg.extensions.push(ClientExtension::Raw {
            typ: 50,
            data: body.clone(),
        });
        let mut s = resuming_server();
        let hello = Client::new(cfg, inputs(), Anyone).unwrap().take_output();
        assert_eq!(
            s.handle_input(&hello),
            Err(Error::Alert(Alert::DecodeError)),
            "{body:?}"
        );
    }
}

/// RFC 6066 section 8 in TLS 1.2 (built 2026-12-06, branch `smallfixes`; the stub of this row is filled in here): the
/// combined server's TLS 1.2 side staples the response of its credential in a `CertificateStatus` message to a facade
/// client that asked (`request_certificate_status`) and whose ceiling is TLS 1.2, and the client reports it as an event
/// before the handshake completes; a TLS 1.3 capable server answers a client that can do both in TLS 1.3. The message
/// rules are `tests/smallfixes.rs`.
#[test]
fn tls12_certificate_status_message_not_implemented() {
    use tlskit::signer::EcdsaSigner;
    use tlskit::tls::{self, Event, ProtocolVersion};
    use tlskit::tls12_server::{Credential, ServerConfig as ServerConfig12};
    use tlskit::tls13::ServerConfig as ServerConfig13;
    let key = || tlskit::p256::SecretKey::from_random_octets(&[0x61; 32]).unwrap();
    let response = vec![0x30u8, 0x03, 0x0a, 0x01, 0x00, 0xaa, 0xbb];
    let run = |ceiling: ProtocolVersion, with13: bool| {
        let mut cfg12 = ServerConfig12::new(vec![
            Credential::ecdhe(vec![vec![1u8, 2, 3, 4]], Box::new(EcdsaSigner::p256(key())))
                .with_ocsp_response(response.clone()),
        ]);
        cfg12.cipher_suites = vec![tlskit::tls12_msg::CipherSuite(0xc02b)];
        let tls13 = with13.then(|| {
            tls::ServerTls13::new(
                ServerConfig13 {
                    certificate_chain: vec![vec![1u8, 2, 3, 4]],
                    ..ServerConfig13::default()
                },
                EcdsaSigner::p256(key()),
            )
        });
        let mut s = tls::Server::new(tls13, Some(cfg12), Box::new(Seq(1, false))).unwrap();
        let mut b = tls::Config::builder();
        b.ceiling = ceiling;
        b.request_certificate_status = true;
        b.server_name = Some(NAME.to_owned());
        b.cipher_suites.retain(|x| {
            let is13 = (0x1301..=0x1303).contains(x);
            !is13 || ceiling >= ProtocolVersion::Tls13
        });
        let mut c = tls::Client::new(b.build().unwrap(), Box::new(Seq(9, false)), Anyone).unwrap();
        for _ in 0..40 {
            let (co, so) = (c.take_output(), s.take_output());
            if co.is_empty() && so.is_empty() {
                break;
            }
            s.handle_input(&co).unwrap();
            c.handle_input(&so).unwrap();
        }
        assert!(c.is_established() && s.is_established());
        let mut events = Vec::new();
        while let Some(e) = c.poll_event() {
            events.push(e);
        }
        (c.version(), events)
    };
    let (version, events) = run(ProtocolVersion::Tls12, true);
    assert_eq!(version, Some(ProtocolVersion::Tls12));
    assert_eq!(
        events,
        vec![
            Event::CertificateStatus {
                entry: 0,
                response: response.clone()
            },
            Event::HandshakeComplete
        ]
    );
    // A server with only the TLS 1.2 engine does the same for a client that could also do TLS 1.3.
    let (version, events) = run(ProtocolVersion::Tls13, false);
    assert_eq!(version, Some(ProtocolVersion::Tls12));
    assert!(matches!(
        events[0],
        Event::CertificateStatus { entry: 0, .. }
    ));
}

#[test]
#[ignore = "not implemented: a server that sends supported_groups from its configuration and certificate_authorities in a ClientHello; ROADMAP row M12 small optional extensions"]
fn server_supported_groups_and_certificate_authorities_not_implemented() {
    unimplemented!(
        "no ServerExtension builds supported_groups; no ClientExtension carries certificate_authorities"
    );
}

/// Records what the engine hands to `on_certificate_status` and answers as told.
#[derive(Default)]
struct Stapled {
    seen: Vec<(
        tlskit::auth::ProtocolVersion,
        Option<String>,
        usize,
        usize,
        u8,
        Vec<u8>,
    )>,
    reject: Option<Alert>,
}

impl Authenticator for Stapled {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
        Verdict::Accept
    }
    fn on_certificate_status(&mut self, s: &tlskit::auth::CertificateStatus<'_>) -> Verdict {
        self.seen.push((
            s.version,
            s.server_name.map(str::to_owned),
            s.certificates.len(),
            s.entry,
            s.status_type,
            s.response.to_vec(),
        ));
        self.reject.map_or(Verdict::Accept, Verdict::Reject)
    }
}

/// RFC 9846 4.5.1.1 and RFC 6066 section 8 (backlog B8, built 2026-12-05; the stub of this row is filled in here): a
/// client that offers `status_request` gets the server's OCSP response in the leaf's CertificateEntry as a
/// `CertificateStatus`, hands it to `Authenticator::on_certificate_status`, reports it as an event before the
/// handshake completes, and aborts with `bad_certificate_status_response` (113) when the Authenticator refuses it; a
/// server staples only for a client that asked and only what it was given; malformed requests are `decode_error`.
#[test]
fn certificate_status_not_implemented() {
    use tlskit::auth::ProtocolVersion;
    use tlskit::tls13::{Event, ServerCredential};
    let ocsp = vec![0x30, 0x03, 0x0a, 0x01, 0x00];
    let server = |staple: Option<Vec<u8>>| {
        let mut cred = ServerCredential::new(vec![vec![1, 2, 3, 4]], Stub);
        cred.ocsp_response = staple;
        Server::new_with_credentials(
            ServerConfig {
                cipher_suites: vec![CipherSuite::AES_128_GCM_SHA256],
                groups: vec![NamedGroup::X25519],
                ..ServerConfig::default()
            },
            ServerInputs {
                random: [0x5a; 32],
                x25519_secret: Some([0x21; 32]),
                p256_secret: Some([0x22; 32]),
                p384_secret: Some([0x23; 48]),
            },
            tlskit::tls13::ExtraSecrets::default(),
            vec![cred],
        )
        .unwrap()
    };
    let client = |ext: Option<ClientExtension>, reject: Option<Alert>| {
        let mut cfg = config();
        cfg.extensions.extend(ext);
        Client::new(
            cfg,
            inputs(),
            Stapled {
                reject,
                ..Stapled::default()
            },
        )
        .unwrap()
    };
    let go = |c: &mut Client<Stapled>, s: &mut Server<Stub>| -> Result<(), Error> {
        for _ in 0..30 {
            let (co, so) = (c.take_output(), s.take_output());
            if co.is_empty() && so.is_empty() {
                break;
            }
            s.handle_input(&co)?;
            c.handle_input(&so)?;
        }
        Ok(())
    };
    let events =
        |c: &mut Client<Stapled>| std::iter::from_fn(|| c.poll_event()).collect::<Vec<_>>();
    // The request on the wire: status_type ocsp, no responder IDs, no request extensions.
    let hello = client(Some(ClientExtension::StatusRequest), None).take_output();
    assert!(hello_extensions(&hello).contains(&(5, vec![1, 0, 0, 0, 0])));
    assert!(
        hello_extensions(&client(None, None).take_output())
            .iter()
            .all(|(t, _)| *t != 5)
    );
    // Asked and stapled: the Authenticator and the event see the response, before the handshake completes.
    let (mut c, mut s) = (
        client(Some(ClientExtension::StatusRequest), None),
        server(Some(ocsp.clone())),
    );
    go(&mut c, &mut s).unwrap();
    assert!(c.is_connected() && s.is_connected() && s.handshake().status_request_offered());
    assert_eq!(c.handshake().certificate_status(), &[(0, ocsp.clone())]);
    assert_eq!(
        c.handshake().authenticator().seen,
        [(
            ProtocolVersion::Tls13,
            Some(NAME.to_owned()),
            1,
            0,
            1,
            ocsp.clone()
        )]
    );
    assert_eq!(
        events(&mut c),
        [
            Event::CertificateStatus {
                entry: 0,
                response: ocsp.clone()
            },
            Event::HandshakeComplete
        ]
    );
    // Asked, nothing to staple: no response, no call, a handshake as before.
    let (mut c, mut s) = (
        client(Some(ClientExtension::StatusRequest), None),
        server(None),
    );
    go(&mut c, &mut s).unwrap();
    assert!(c.is_connected() && c.handshake().certificate_status().is_empty());
    assert!(c.handshake().authenticator().seen.is_empty());
    // Not asked: nothing is stapled even when the server has a response (an unsolicited one would be
    // unsupported_extension, 4.3 paragraph 9, so the handshake completing proves none was sent).
    let (mut c, mut s) = (client(None, None), server(Some(ocsp.clone())));
    go(&mut c, &mut s).unwrap();
    assert!(c.is_connected() && c.handshake().certificate_status().is_empty());
    assert!(!s.handshake().status_request_offered());
    // The Authenticator refuses the response: bad_certificate_status_response, no handshake.
    let (mut c, mut s) = (
        client(
            Some(ClientExtension::StatusRequest),
            Some(Alert::BadCertificateStatusResponse),
        ),
        server(Some(ocsp.clone())),
    );
    assert_eq!(
        go(&mut c, &mut s),
        Err(Error::Alert(Alert::BadCertificateStatusResponse))
    );
    assert!(!c.is_connected());
    let ev = events(&mut c);
    assert!(
        ev.contains(&Event::AlertSent(Alert::BadCertificateStatusResponse)),
        "{ev:?}"
    );
    assert!(!ev.contains(&Event::HandshakeComplete));
    // A server refuses a malformed request (decode_error) and ignores a status type it does not know.
    let raw = |body: &[u8]| {
        let mut c = client(
            Some(ClientExtension::Raw {
                typ: 5,
                data: body.to_vec(),
            }),
            None,
        );
        let mut s = server(Some(ocsp.clone()));
        let r = go(&mut c, &mut s);
        (r, c)
    };
    for bad in [
        &[1u8, 0, 2, 0, 0, 0, 0][..],
        &[1, 0, 0, 0, 0, 9],
        &[1, 0, 0, 0],
        &[1],
        &[],
    ] {
        assert_eq!(raw(bad).0, Err(Error::Alert(Alert::DecodeError)), "{bad:?}");
    }
    let (r, c) = raw(&[2, 9, 9]);
    assert!(
        r.is_ok() && c.handshake().certificate_status().is_empty(),
        "an unknown status type is not answered"
    );
    let (r, c) = raw(&[1, 0, 3, 0, 1, 0x41, 0, 0]);
    assert!(r.is_ok());
    assert_eq!(
        c.handshake().certificate_status(),
        &[(0, ocsp.clone())],
        "with a responder ID"
    );
    // A response must be non-empty and below 2^24 octets.
    let bad = ServerCredential::new(vec![vec![1]], Stub).with_ocsp_response(vec![]);
    assert!(matches!(
        Server::new_with_credentials(
            ServerConfig::default(),
            ServerInputs {
                random: [0x5a; 32],
                x25519_secret: Some([0x21; 32]),
                p256_secret: Some([0x22; 32]),
                p384_secret: Some([0x23; 48]),
            },
            tlskit::tls13::ExtraSecrets::default(),
            vec![bad],
        ),
        Err(Error::Invalid("OCSP response length"))
    ));
}

/// RFC 9846 9.2 (backlog B10, built 2026-12-05; the stub of this row is filled in here): a server MAY require
/// `server_name` and SHOULD answer a ClientHello without it with a fatal `missing_extension` (109). The crate's own
/// client, run without a name, gets exactly that alert from a server with `require_server_name`, and with a name the
/// same pair completes (the control); a server without the switch accepts the nameless hello. RFC 6066 section 3: a
/// name this server does not serve is a fatal `unrecognized_name` (112) under the default policy and the handshake
/// goes on, with no `server_name` acknowledgement, under `Continue`.
#[test]
fn server_cannot_require_server_name() {
    use tlskit::tls13::UnrecognizedNamePolicy;
    let server = |f: &dyn Fn(&mut ServerConfig)| {
        let mut cfg = ServerConfig {
            cipher_suites: vec![CipherSuite::AES_128_GCM_SHA256],
            groups: vec![NamedGroup::X25519],
            certificate_chain: vec![vec![1, 2, 3, 4]],
            ..ServerConfig::default()
        };
        f(&mut cfg);
        Server::new(
            cfg,
            ServerInputs {
                random: [0x5a; 32],
                x25519_secret: Some([0x21; 32]),
                p256_secret: Some([0x22; 32]),
                p384_secret: Some([0x23; 48]),
            },
            Stub,
        )
        .unwrap()
    };
    let client = |name: Option<&str>| {
        let cfg = Config {
            server_name: name.map(str::to_owned),
            cipher_suites: vec![CipherSuite::AES_128_GCM_SHA256],
            ..Config::default()
        };
        Client::new(cfg, inputs(), Anyone).unwrap()
    };
    let fatal = |a: Alert| [21, 3, 3, 0, 2, 2, a.to_u8()];
    let finish = |mut c: Client<Anyone>, mut s: Server<Stub>| {
        for _ in 0..30 {
            let (co, so) = (c.take_output(), s.take_output());
            if co.is_empty() && so.is_empty() {
                break;
            }
            s.handle_input(&co).unwrap();
            c.handle_input(&so).unwrap();
        }
        assert!(c.is_connected() && s.is_connected());
        c
    };
    // Required, absent: missing_extension, fatal, and nothing else sent.
    let mut s = server(&|c| c.require_server_name = true);
    let mut c = client(None);
    assert_eq!(
        s.handle_input(&c.take_output()),
        Err(Error::Alert(Alert::MissingExtension))
    );
    assert_eq!(s.take_output(), fatal(Alert::MissingExtension));
    // Required, present: the same pair completes. Not required, absent: accepted.
    finish(
        client(Some(NAME)),
        server(&|c| c.require_server_name = true),
    );
    finish(client(None), server(&|_| {}));
    // An unrecognised name: fatal unrecognized_name, or continue with no acknowledgement.
    let serves_other = |c: &mut ServerConfig| c.server_names = vec!["other.test".into()];
    let mut s = server(&serves_other);
    assert_eq!(
        s.handle_input(&client(Some(NAME)).take_output()),
        Err(Error::Alert(Alert::UnrecognizedName))
    );
    assert_eq!(s.take_output(), fatal(Alert::UnrecognizedName));
    let c = finish(
        client(Some(NAME)),
        server(&|c| {
            serves_other(c);
            c.unrecognized_name = UnrecognizedNamePolicy::Continue;
        }),
    );
    assert!(
        c.handshake().server_extensions().is_empty(),
        "no acknowledgement of a name that was not used"
    );
    // The recognised name is acknowledged, in the control run.
    let c = finish(
        client(Some(NAME)),
        server(&|c| c.server_names = vec![NAME.into()]),
    );
    assert_eq!(c.handshake().server_extensions(), &[(0, vec![])]);
}

/// RFC 9846 4.3.8.1 and 4.3.8.2 (backlog B7, built 2026-12-05; the stub `finite_field_groups_not_implemented` of this row
/// is filled in here): a ClientHello with shares for secp521r1 and the five finite-field groups carries each share at
/// the length the RFC fixes (a 133-octet uncompressed P-521 point, a value padded to the size of the prime), in the
/// order of `supported_groups`; the engine refuses a share group without its secret; FFDHE is in no default list; and
/// the full exchanges are in `tests/groups.rs`.
#[test]
fn finite_field_groups_and_secp521r1_are_negotiated() {
    use tlskit::ffdhe::Group;
    use tlskit::tls13::ExtraSecrets;
    let groups = [0x001d, 0x0019, 0x0100, 0x0101, 0x0102, 0x0103, 0x0104];
    let mut extra = ExtraSecrets::default();
    extra.p521_secret = Some([0x41; 66]);
    for g in Group::ALL {
        extra.ffdhe_secrets.push((g, vec![0x42; g.exponent_len()]));
    }
    let cfg = Config {
        supported_groups: groups.to_vec(),
        key_share_groups: groups.iter().copied().map(NamedGroup).collect(),
        ..config()
    };
    Handshake::new_with_groups(cfg.clone(), inputs(), extra, Nobody)
        .expect("the message-level engine builds");
    // The hello through the record client, read back by a walker that shares no code with the engine.
    let mut extra = ExtraSecrets::default();
    extra.p521_secret = Some([0x41; 66]);
    for g in Group::ALL {
        extra.ffdhe_secrets.push((g, vec![0x42; g.exponent_len()]));
    }
    let mut c = Client::new_with_groups(cfg, inputs(), extra, Nobody).expect("builds");
    let out = c.take_output();
    let (typ, ver_len, body) = (out[0], &out[3..5], &out[5..]);
    assert_eq!(
        (
            typ,
            usize::from(u16::from_be_bytes([ver_len[0], ver_len[1]]))
        ),
        (22, body.len())
    );
    // Walk the ClientHello to the key_share extension (type 51).
    let mut p = 4 + 2 + 32; // handshake header, version, random
    p += 1 + usize::from(body[p]); // legacy_session_id
    p += 2 + usize::from(u16::from_be_bytes([body[p], body[p + 1]])); // cipher_suites
    p += 1 + usize::from(body[p]); // compression_methods
    let ext_len = usize::from(u16::from_be_bytes([body[p], body[p + 1]]));
    p += 2;
    let end = p + ext_len;
    let mut shares = Vec::new();
    while p < end {
        let typ = u16::from_be_bytes([body[p], body[p + 1]]);
        let len = usize::from(u16::from_be_bytes([body[p + 2], body[p + 3]]));
        if typ == 51 {
            let list = &body[p + 4 + 2..p + 4 + len];
            let mut q = 0;
            while q < list.len() {
                let g = u16::from_be_bytes([list[q], list[q + 1]]);
                let l = usize::from(u16::from_be_bytes([list[q + 2], list[q + 3]]));
                shares.push((g, list[q + 4..q + 4 + l].to_vec()));
                q += 4 + l;
            }
        }
        p += 4 + len;
    }
    let got: Vec<(u16, usize)> = shares.iter().map(|(g, v)| (*g, v.len())).collect();
    assert_eq!(
        got,
        vec![
            (0x001d, 32),
            (0x0019, 133),
            (0x0100, 256),
            (0x0101, 384),
            (0x0102, 512),
            (0x0103, 768),
            (0x0104, 1024)
        ]
    );
    assert_eq!(shares[1].1[0], 4, "uncompressed point form");
    // The group list defaults never offer a finite-field group.
    assert!(
        !Config::default()
            .supported_groups
            .iter()
            .any(|g| (0x0100..=0x0104).contains(g))
    );
    // A share group without its secret is refused.
    let cfg = Config {
        supported_groups: vec![0x0100],
        key_share_groups: vec![NamedGroup(0x0100)],
        ..config()
    };
    assert!(matches!(
        Handshake::new(cfg, inputs(), Nobody),
        Err(Error::Invalid("key share group without a secret"))
    ));
}

/// A counter, not a random source: the facade's `Random` for the combined server of the next test.
struct Seq(u8, bool);

impl tlskit::tls::Random for Seq {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), tlskit::tls::RandomError> {
        if self.1 {
            return Err(tlskit::tls::RandomError);
        }
        for b in out {
            self.0 = self.0.wrapping_add(7);
            *b = self.0;
        }
        Ok(())
    }
}

/// RFC 9846 4.3.1, 4.2.3 and Appendix E.2 with erratum 9040 (backlog B9, built 2026-12-05; the stub of this row is
/// filled in here): one server, `tls::Server`, reads the first ClientHello and serves TLS 1.3 or TLS 1.2 from
/// `supported_versions`, or TLS 1.2 alone when the extension is absent and `legacy_version` is 0x0303 (any other
/// version, or no common version, is a fatal `protocol_version`); a TLS 1.3 capable server that negotiates TLS 1.2 sets
/// `DOWNGRD\x01` in `ServerHello.random`; a first record that is not a handshake record, a first message that is not a
/// ClientHello and one that is too long end the connection with `unexpected_message`, `unexpected_message` and
/// `illegal_parameter`; a hello split over records or over calls is read whole; a server that requires `server_name`
/// refuses a hello without it in both versions; a failing random source ends a TLS 1.2 connection with `internal_error`.
#[test]
fn combined_server_negotiation_not_implemented() {
    use tlskit::signer::EcdsaSigner;
    use tlskit::tls::{self, Event, ProtocolVersion};
    use tlskit::tls12_server::{Credential, ServerConfig as ServerConfig12};
    use tlskit::tls13::ServerConfig as ServerConfig13;
    let key = || tlskit::p256::SecretKey::from_random_octets(&[0x61; 32]).unwrap();
    let chain = || vec![vec![1u8, 2, 3, 4]];
    let cfg13 = |require: bool| ServerConfig13 {
        certificate_chain: chain(),
        require_server_name: require,
        ..ServerConfig13::default()
    };
    let cfg12 = |require: bool| {
        let mut c = ServerConfig12::new(vec![Credential::ecdhe(
            chain(),
            Box::new(EcdsaSigner::p256(key())),
        )]);
        c.require_server_name = require;
        c
    };
    let server = |v13: bool, v12: bool, require: bool| {
        tls::Server::new(
            v13.then(|| tls::ServerTls13::new(cfg13(require), EcdsaSigner::p256(key()))),
            v12.then(|| cfg12(require)),
            Box::new(Seq(1, false)),
        )
        .unwrap()
    };
    let facade_client = |floor: ProtocolVersion, ceiling: ProtocolVersion, name: Option<&str>| {
        let mut b = tls::Config::builder();
        b.floor = floor;
        b.ceiling = ceiling;
        b.server_name = name.map(str::to_owned);
        b.cipher_suites.retain(|s| {
            let is13 = (0x1301..=0x1303).contains(s);
            (is13 && ceiling >= ProtocolVersion::Tls13)
                || (!is13 && floor <= ProtocolVersion::Tls12)
        });
        tls::Client::new(b.build().unwrap(), Box::new(Seq(9, false)), Anyone).unwrap()
    };
    let pump =
        |c: &mut tls::Client<Anyone>, s: &mut tls::Server<EcdsaSigner>| -> Result<(), Error> {
            for _ in 0..40 {
                let (co, so) = (c.take_output(), s.take_output());
                if co.is_empty() && so.is_empty() {
                    return Ok(());
                }
                s.handle_input(&co)?;
                c.handle_input(&so)?;
            }
            Ok(())
        };
    let (t12, t13) = (ProtocolVersion::Tls12, ProtocolVersion::Tls13);
    let fatal = |a: Alert| [21, 3, 3, 0, 2, 2, a.to_u8()].to_vec();
    // The tail of ServerHello.random in the first record a server wrote.
    let random_tail = |out: &[u8]| -> [u8; 8] {
        assert_eq!((out[0], out[5]), (22, 2), "a ServerHello record");
        out[5 + 4 + 2 + 24..5 + 4 + 2 + 32].try_into().unwrap()
    };
    let downgrd = [0x44, 0x4f, 0x57, 0x4e, 0x47, 0x52, 0x44, 0x01];
    // Both versions on both sides: TLS 1.3, and data both ways, and close.
    let (mut c, mut s) = (
        facade_client(t12, t13, Some(NAME)),
        server(true, true, false),
    );
    pump(&mut c, &mut s).unwrap();
    assert_eq!((c.version(), s.version()), (Some(t13), Some(t13)));
    assert!(c.is_established() && s.is_established());
    c.send_application_data(b"ping").unwrap();
    s.handle_input(&c.take_output()).unwrap();
    s.send_application_data(b"pong").unwrap();
    c.handle_input(&s.take_output()).unwrap();
    assert_eq!(s.poll_event(), Some(Event::HandshakeComplete));
    assert_eq!(
        s.poll_event(),
        Some(Event::ApplicationData(b"ping".to_vec()))
    );
    assert_eq!(c.poll_event(), Some(Event::HandshakeComplete));
    assert_eq!(
        c.poll_event(),
        Some(Event::ApplicationData(b"pong".to_vec()))
    );
    assert_eq!(s.server_name(), Some(NAME));
    assert!(
        s.cipher_suite()
            .is_some_and(|x| (0x1301..=0x1303).contains(&x))
    );
    s.close().unwrap();
    c.handle_input(&s.take_output()).unwrap();
    assert_eq!(c.poll_event(), Some(Event::PeerClosed));
    // A TLS 1.2 client (ceiling 1.2): TLS 1.2 with the downgrade sentinel, data both ways.
    let (mut c, mut s) = (
        facade_client(t12, t12, Some(NAME)),
        server(true, true, false),
    );
    let first = c.take_output();
    s.handle_input(&first).unwrap();
    let flight = s.take_output();
    assert_eq!(
        random_tail(&flight),
        downgrd,
        "TLS 1.3 capable and negotiating TLS 1.2"
    );
    c.handle_input(&flight).unwrap();
    pump(&mut c, &mut s).unwrap();
    assert_eq!((c.version(), s.version()), (Some(t12), Some(t12)));
    assert!(c.is_established() && s.is_established());
    c.send_application_data(b"ping").unwrap();
    s.handle_input(&c.take_output()).unwrap();
    assert!(
        std::iter::from_fn(|| s.poll_event())
            .any(|e| e == Event::ApplicationData(b"ping".to_vec()))
    );
    // A TLS 1.2 only server: no sentinel, and a combined client (which would refuse one) is served TLS 1.2.
    let (mut c, mut s) = (
        facade_client(t12, t13, Some(NAME)),
        server(false, true, false),
    );
    let first = c.take_output();
    s.handle_input(&first).unwrap();
    let flight = s.take_output();
    assert_ne!(random_tail(&flight), downgrd);
    c.handle_input(&flight).unwrap();
    pump(&mut c, &mut s).unwrap();
    assert_eq!((c.version(), s.version()), (Some(t12), Some(t12)));
    // No common version: protocol_version, fatal, in the clear, and the connection is over.
    for (cf, cc, v13, v12) in [(t12, t12, true, false), (t13, t13, false, true)] {
        let mut c = facade_client(cf, cc, Some(NAME));
        let mut s = server(v13, v12, false);
        assert_eq!(
            s.handle_input(&c.take_output()),
            Err(Error::Alert(Alert::ProtocolVersion))
        );
        assert_eq!(s.take_output(), fatal(Alert::ProtocolVersion));
        assert!(s.is_closed());
        assert_eq!(
            s.poll_event(),
            Some(Event::AlertSent(Alert::ProtocolVersion))
        );
        assert!(
            s.handle_input(b"x").is_err(),
            "nothing is accepted after the refusal"
        );
    }
    // A ClientHello made by hand: legacy_version and supported_versions are the variables.
    let vec16 = |b: &[u8]| {
        let mut v = u16::try_from(b.len()).unwrap().to_be_bytes().to_vec();
        v.extend_from_slice(b);
        v
    };
    let hello = |legacy: u16, versions: Option<&[u8]>| {
        let mut exts: Vec<(u16, Vec<u8>)> = vec![
            (10, vec![0, 2, 0, 0x1d]),
            (13, vec![0, 2, 4, 3]),
            (11, vec![1, 0]),
            (23, vec![]),
            (0xff01, vec![0]),
        ];
        if let Some(v) = versions {
            exts.push((43, v.to_vec()));
        }
        let mut e = Vec::new();
        for (typ, data) in &exts {
            e.extend_from_slice(&typ.to_be_bytes());
            e.extend_from_slice(&vec16(data));
        }
        let mut body = legacy.to_be_bytes().to_vec();
        body.extend_from_slice(&[0x11; 32]);
        body.push(0);
        body.extend_from_slice(&vec16(&[0xc0, 0x2b, 0x13, 0x01]));
        body.extend_from_slice(&[1, 0]);
        body.extend_from_slice(&vec16(&e));
        let mut msg = vec![
            1,
            0,
            u8::try_from(body.len() >> 8).unwrap(),
            u8::try_from(body.len() & 0xff).unwrap(),
        ];
        msg.extend_from_slice(&body);
        let mut rec = vec![22, 3, 1];
        rec.extend_from_slice(&vec16(&msg));
        rec
    };
    let run = |v13: bool, v12: bool, input: &[u8]| {
        let mut s = server(v13, v12, false);
        let r = s.handle_input(input);
        (r, s)
    };
    // Absent supported_versions: TLS 1.2 when legacy_version is 0x0303 (erratum 9040), else protocol_version.
    let (r, mut s) = run(true, true, &hello(0x0303, None));
    assert_eq!(r, Ok(()));
    assert_eq!(s.version(), Some(t12));
    assert_eq!(random_tail(&s.take_output()), downgrd);
    for legacy in [0x0302, 0x0301, 0x0304, 0x0305] {
        let (r, mut s) = run(true, true, &hello(legacy, None));
        assert_eq!(
            r,
            Err(Error::Alert(Alert::ProtocolVersion)),
            "{legacy:#06x}"
        );
        assert_eq!(s.take_output(), fatal(Alert::ProtocolVersion));
    }
    // Present: only it decides, whatever legacy_version says; unknown versions are ignored.
    let (r, s) = run(true, true, &hello(0x0301, Some(&[4, 3, 3, 0x0a, 0x0a])));
    assert_eq!(
        (r, s.version()),
        (Ok(()), Some(t12)),
        "0x0303 listed, legacy_version not used"
    );
    let (r, s) = run(
        false,
        true,
        &hello(0x0303, Some(&[6, 3, 4, 3, 3, 0x0a, 0x0a])),
    );
    assert_eq!(
        (r, s.version()),
        (Ok(()), Some(t12)),
        "a TLS 1.2 only server ignores 0x0304"
    );
    let (r, s) = run(true, true, &hello(0x0303, Some(&[2, 3, 4])));
    assert_eq!(
        (r, s.version()),
        (
            Err(Error::Alert(Alert::MissingExtension)),
            None.or(Some(t13))
        ),
        "0x0304 listed: the TLS 1.3 engine judges this hello, which has no key_share"
    );
    for versions in [&[4u8, 3, 2, 3, 1][..], &[2, 0x0a, 0x0a][..]] {
        let (r, mut s) = run(true, true, &hello(0x0303, Some(versions)));
        assert_eq!(r, Err(Error::Alert(Alert::ProtocolVersion)), "{versions:?}");
        assert_eq!(s.take_output(), fatal(Alert::ProtocolVersion));
    }
    // An unreadable supported_versions goes to the TLS 1.3 engine (decode_error), or the TLS 1.2 one without it.
    let (r, _) = run(true, true, &hello(0x0303, Some(&[3, 3, 3, 3])));
    assert_eq!(r, Err(Error::Alert(Alert::DecodeError)));
    // Only one version on the server: the other is refused at once.
    let (r, _) = run(true, false, &hello(0x0303, None));
    assert_eq!(r, Err(Error::Alert(Alert::ProtocolVersion)));
    let (r, _) = run(false, true, &hello(0x0303, Some(&[2, 3, 4])));
    assert_eq!(r, Err(Error::Alert(Alert::ProtocolVersion)));
    // The first record must be a handshake record carrying a ClientHello, and not an absurd one.
    for (input, alert) in [
        (vec![23, 3, 3, 0, 1, 0xaa], Alert::UnexpectedMessage),
        (vec![21, 3, 3, 0, 2, 1, 0], Alert::UnexpectedMessage),
        (vec![22, 3, 3, 0, 4, 2, 0, 0, 0], Alert::UnexpectedMessage),
        (
            vec![22, 3, 3, 0, 4, 1, 0xff, 0xff, 0xff],
            Alert::IllegalParameter,
        ),
    ] {
        let (r, mut s) = run(true, true, &input);
        assert_eq!(r, Err(Error::Alert(alert)), "{input:?}");
        assert_eq!(s.take_output(), fatal(alert));
    }
    // Nothing is decided on a partial header or a partial message.
    let first = hello(0x0303, None);
    for cut in [0, 3, 5, 9, first.len() - 1] {
        let (r, s) = run(true, true, &first[..cut]);
        assert_eq!((r, s.version()), (Ok(()), None), "cut at {cut}");
    }
    // A hello split over two handshake records, and one fed a byte at a time, is read whole.
    let split = |rec: &[u8], at: usize| {
        let msg = &rec[5..];
        let mut out = Vec::new();
        for part in [&msg[..at], &msg[at..]] {
            out.extend_from_slice(&[22, 3, 1]);
            out.extend_from_slice(&u16::try_from(part.len()).unwrap().to_be_bytes());
            out.extend_from_slice(part);
        }
        out
    };
    let (r, s) = run(true, true, &split(&first, 20));
    assert_eq!((r, s.version()), (Ok(()), Some(t12)));
    let (r, s) = run(true, true, &split(&first, 2));
    assert_eq!(
        (r, s.version()),
        (Ok(()), Some(t12)),
        "the handshake header itself split"
    );
    let mut s = server(true, true, false);
    for b in &first {
        s.handle_input(&[*b]).unwrap();
    }
    assert_eq!(s.version(), Some(t12));
    // The same for a real TLS 1.3 client, a byte at a time in both directions.
    let (mut c, mut s) = (
        facade_client(t12, t13, Some(NAME)),
        server(true, true, false),
    );
    for _ in 0..40 {
        let (co, so) = (c.take_output(), s.take_output());
        if co.is_empty() && so.is_empty() {
            break;
        }
        for b in &co {
            s.handle_input(&[*b]).unwrap();
        }
        for b in &so {
            c.handle_input(&[*b]).unwrap();
        }
    }
    assert!(c.is_established() && s.is_established() && s.version() == Some(t13));
    // A server that requires server_name: the TLS 1.3 engine and the TLS 1.2 engine each answer missing_extension (the
    // TLS 1.2 engine reports it as an error of its own and queues the alert).
    for (floor, ceiling) in [(t12, t13), (t12, t12)] {
        let mut c = facade_client(floor, ceiling, None);
        let mut s = server(true, true, true);
        assert!(s.handle_input(&c.take_output()).is_err(), "{ceiling:?}");
        assert_eq!(
            s.take_output(),
            fatal(Alert::MissingExtension),
            "{ceiling:?}"
        );
        let mut c = facade_client(floor, ceiling, Some(NAME));
        let mut s = server(true, true, true);
        pump(&mut c, &mut s).unwrap();
        assert!(s.is_established(), "{ceiling:?}");
    }
    // The single credential of `ServerTls13::new` serves the names of the configuration: another name is refused.
    let mut s = tls::Server::new(
        Some(tls::ServerTls13::new(
            ServerConfig13 {
                server_names: vec!["other.test".into()],
                ..cfg13(false)
            },
            EcdsaSigner::p256(key()),
        )),
        None,
        Box::new(Seq(1, false)),
    )
    .unwrap();
    let mut c = facade_client(t12, t13, Some(NAME));
    assert_eq!(
        s.handle_input(&c.take_output()),
        Err(Error::Alert(Alert::UnrecognizedName))
    );
    // A source that fails: at construction for TLS 1.3 (the key shares are drawn there), and for TLS 1.2 on the first
    // draw, which ends the connection with internal_error and sends nothing else.
    let bad = tls::Server::new(
        Some(tls::ServerTls13::new(
            cfg13(false),
            EcdsaSigner::p256(key()),
        )),
        None,
        Box::new(Seq(1, true)),
    );
    assert!(matches!(bad, Err(Error::Invalid(_))));
    let mut s =
        tls::Server::<EcdsaSigner>::new(None, Some(cfg12(false)), Box::new(Seq(1, true))).unwrap();
    let mut c = facade_client(t12, t12, Some(NAME));
    assert!(s.handle_input(&c.take_output()).is_err());
    assert_eq!(s.take_output(), fatal(Alert::InternalError));
    assert!(s.is_closed());
    // No version at all is a configuration error.
    assert!(matches!(
        tls::Server::<EcdsaSigner>::new(None, None, Box::new(Seq(1, false))),
        Err(Error::Invalid("no protocol version"))
    ));
}
