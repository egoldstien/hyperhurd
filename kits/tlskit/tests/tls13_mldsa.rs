//! ML-DSA as a TLS 1.3 and DTLS 1.3 handshake signature (`draft-ietf-tls-mldsa-06`, an Internet-Draft, work in
//! progress; reading record `docs/notes/tls-cnsa2.md`): the three schemes in both directions, listed only, never under
//! TLS 1.2, and the message sizes of ML-DSA-87 chains and signatures.
//!
//! The Authenticator of `tests/mldsa_support` verifies through `sigverify` under the public key it was built with.
//! Third-party evidence is the one-off OpenSSL 3.5.6 run in `docs/notes/interop.md`.
#![allow(clippy::pedantic, clippy::too_many_lines)]

mod common;
mod mldsa_support;

use mldsa_support::*;
use tlskit::auth::{ClientAuthConfig, ClientCredential, SignatureScheme};
use tlskit::dtls13_client::{Client as DtlsClient, Config as DtlsClientConfig};
use tlskit::dtls13_server::{Config as DtlsServerConfig, Server as DtlsServer};
use tlskit::mldsa::ParameterSet;
use tlskit::signer::{EcdsaSigner, MlDsaSigner};
use tlskit::tls::{Client, Config, ConfigError, ProtocolVersion, Server, ServerTls13};
use tlskit::tls12_msg::{CipherSuite as Suite12, handshake_type};
use tlskit::tls12_server::{Credential, ServerConfig as ServerConfig12, SignerKind};
use tlskit::tls13_server::{ServerConfig, Signer};
use tlskit::{Alert, Error, p256};

const MLDSA: [u16; 3] = [0x0904, 0x0905, 0x0906];

fn config(schemes: &[u16]) -> Config {
    let mut b = Config::builder();
    b.server_name = Some("example.test".to_owned());
    b.signature_schemes = schemes.iter().map(|s| SignatureScheme(*s)).collect();
    b.build().unwrap()
}

fn request(schemes: &[u16]) -> ClientAuthConfig {
    let mut c = ClientAuthConfig::required();
    c.signature_algorithms = schemes.iter().map(|s| SignatureScheme(*s)).collect();
    c
}

fn ecdsa() -> EcdsaSigner {
    EcdsaSigner::p256(p256::SecretKey::from_bytes(&[0x42; 32]).unwrap())
}

/// Each parameter set signs the server's and the client's CertificateVerify: the code point of the set, a signature of
/// the set's length over the "64 spaces, context string, 0, transcript hash" content with an empty FIPS 204 context,
/// and a Certificate message longer than one record.
#[test]
fn every_parameter_set_signs_both_certificate_verifies() {
    for (set, scheme, signature_len) in SETS {
        let (check, server_seen) = Check::new(set, SERVER_SEED);
        let mut client = Client::new(config(&[scheme]), rng(1), check).unwrap();
        client.set_client_credentials(vec![credential(set, CLIENT_SEED)]);
        let cfg = ServerConfig {
            certificate_chain: chain(1),
            client_auth: Some(request(&[scheme])),
            ..ServerConfig::default()
        };
        let (judge, client_seen) = Check::new(set, CLIENT_SEED);
        let mut server = ServerTls13::new(cfg, signer(set, SERVER_SEED))
            .into_server(&mut *rng(2))
            .unwrap()
            .with_client_authenticator(Box::new(judge));
        let run = pump(&mut client, &mut server);
        run.ok();
        assert!(client.is_established() && server.handshake().is_connected());
        assert_eq!(client.signature_scheme(), Some(SignatureScheme(scheme)));
        assert_eq!(
            client.client_signature_scheme(),
            Some(SignatureScheme(scheme))
        );
        assert_eq!(
            server.handshake().client_signature_scheme(),
            Some(SignatureScheme(scheme))
        );
        for (log, context) in [
            (&server_seen, "TLS 1.3, server CertificateVerify"),
            (&client_seen, "TLS 1.3, client CertificateVerify"),
        ] {
            let seen = log.lock().unwrap()[0].clone();
            assert_eq!((seen.scheme, seen.signature.len()), (scheme, signature_len));
            assert!(seen.content.starts_with(&[0x20; 64]));
            assert!(seen.content[64..].starts_with(context.as_bytes()));
            assert_eq!(seen.certificates.len(), 3);
            // The FIPS 204 context is empty (draft section 3.2): the same signature does not verify under the TLS
            // context string used as one.
            let seed = if context.contains("server") {
                SERVER_SEED
            } else {
                CLIENT_SEED
            };
            tlskit::mldsa::verify(&public(set, seed), &seen.content, b"", &seen.signature).unwrap();
        }
        // Both flights carry more than 16 KiB of certificates and signature, in records within the limit.
        for stream in [&run.from_client, &run.from_server] {
            let r = records(stream);
            assert!(r.iter().map(|x| x.1).sum::<usize>() > (1 << 14) + signature_len);
            assert!(r.iter().all(|x| x.1 <= (1 << 14) + 256), "{r:?}");
        }
    }
}

/// A signature under another key is refused by the Authenticator, in both directions.
#[test]
fn a_signature_under_another_key_is_refused() {
    let (set, scheme, _) = SETS[2];
    let (check, _) = Check::new(set, 99);
    let mut client = Client::new(config(&[scheme]), rng(1), check).unwrap();
    let cfg = ServerConfig {
        certificate_chain: chain(1),
        ..ServerConfig::default()
    };
    let mut server = Server::new(
        Some(ServerTls13::new(cfg, signer(set, SERVER_SEED))),
        None,
        rng(2),
    )
    .unwrap();
    let run = pump(&mut client, &mut server);
    assert_eq!(run.client, Some(Error::Alert(Alert::DecryptError)));
    assert!(!client.is_established() && !server.is_established());
}

/// A server whose only key is ML-DSA serves only a client that lists that set's scheme; a client's ML-DSA credential
/// answers only a request that lists it.
#[test]
fn the_schemes_are_used_only_when_both_sides_list_them() {
    let serve = |schemes: &[u16]| {
        let mut client = Client::new(config(schemes), rng(1), Accept).unwrap();
        let cfg = ServerConfig {
            certificate_chain: chain(1),
            ..ServerConfig::default()
        };
        let mut server = Server::new(
            Some(ServerTls13::new(
                cfg,
                signer(ParameterSet::MlDsa87, SERVER_SEED),
            )),
            None,
            rng(2),
        )
        .unwrap();
        pump(&mut client, &mut server)
    };
    for others in [&[0x0403u16][..], &[0x0904, 0x0905], &[0x0403, 0x0804]] {
        assert_eq!(
            serve(others).server,
            Some(Error::Alert(Alert::HandshakeFailure)),
            "{others:?}"
        );
    }
    serve(&[0x0403, 0x0906]).ok();

    // The request lists ECDSA only: the ML-DSA credential is not used and an empty Certificate is refused.
    let mut client = Client::new(config(&[0x0403]), rng(3), Accept).unwrap();
    client.set_client_credentials(vec![credential(ParameterSet::MlDsa87, CLIENT_SEED)]);
    let cfg = ServerConfig {
        certificate_chain: chain(1),
        client_auth: Some(request(&[0x0403])),
        ..ServerConfig::default()
    };
    let mut server = ServerTls13::new(cfg, ecdsa())
        .into_server(&mut *rng(4))
        .unwrap()
        .with_client_authenticator(Box::new(Accept));
    let run = pump(&mut client, &mut server);
    assert_eq!(run.server, Some(Error::Alert(Alert::CertificateRequired)));
    assert_eq!(client.client_signature_scheme(), None);
}

/// No default list of any engine names an ML-DSA scheme.
#[test]
fn ml_dsa_is_in_no_default_list() {
    let (_, exts) = client_hello(
        &Client::new(Config::builder().build().unwrap(), rng(1), Accept)
            .unwrap()
            .take_output(),
    );
    let offered = list16(extension(&exts, 13).unwrap());
    assert!(!offered.is_empty() && offered.iter().all(|s| !MLDSA.contains(s)));
    let lists: [Vec<u16>; 4] = [
        tlskit::tls13::Config::default().signature_algorithms,
        tlskit::tls12::Config::default()
            .signature_schemes
            .iter()
            .map(|s| s.0)
            .collect(),
        DtlsClientConfig::default().signature_algorithms,
        ClientAuthConfig::required()
            .signature_algorithms
            .iter()
            .map(|s| s.0)
            .collect(),
    ];
    for l in lists {
        assert!(
            !l.is_empty() && l.iter().all(|s| !MLDSA.contains(s)),
            "{l:?}"
        );
    }
}

/// An RSA or ECDSA TLS 1.2 signer that also claims ML-DSA-87, first: what a careless caller could write.
struct Claims12 {
    inner: EcdsaSigner,
    schemes: [SignatureScheme; 2],
}

impl tlskit::tls12_server::Signer for Claims12 {
    fn kind(&self) -> SignerKind {
        SignerKind::Ecdsa
    }
    fn schemes(&self) -> &[SignatureScheme] {
        &self.schemes
    }
    fn sign(&mut self, scheme: SignatureScheme, content: &[u8]) -> tlskit::Result<Vec<u8>> {
        assert_eq!(
            scheme.0, 0x0403,
            "a TLS 1.2 server asked for an ML-DSA signature"
        );
        self.inner.sign_with(scheme, content)
    }
}

fn server12(client_auth: Option<ClientAuthConfig>) -> ServerConfig12 {
    let mut c = ServerConfig12::new(vec![Credential::ecdhe(
        chain(1),
        Box::new(Claims12 {
            inner: ecdsa(),
            schemes: [
                SignatureScheme::MLDSA87,
                SignatureScheme::ECDSA_SECP256R1_SHA256,
            ],
        }),
    )]);
    c.cipher_suites = vec![Suite12(0xc02b)];
    c.client_auth = client_auth;
    c
}

fn tls12_server(client_auth: Option<ClientAuthConfig>) -> Server<EcdsaSigner> {
    Server::new(None, Some(server12(client_auth)), rng(8))
        .unwrap()
        .with_client_authenticator(Box::new(Accept))
}

/// TLS 1.2 never negotiates ML-DSA: not in a TLS 1.2 ClientHello, not for the server's signature even when the signer
/// claims it and the combined hello lists it, not in a certificate request, and a list of nothing else is refused.
#[test]
fn tls12_never_negotiates_ml_dsa() {
    // A TLS 1.2 ceiling: the list is filtered, and nothing but ML-DSA is not a configuration.
    let mut b = Config::builder();
    b.ceiling = ProtocolVersion::Tls12;
    b.cipher_suites = vec![0xc02b];
    b.signature_schemes = vec![SignatureScheme::MLDSA87];
    assert_eq!(
        b.clone().build().unwrap_err(),
        ConfigError::NoSignatureScheme
    );
    b.signature_schemes
        .push(SignatureScheme::ECDSA_SECP256R1_SHA256);
    let mut client = Client::new(b.build().unwrap(), rng(1), Accept).unwrap();
    let hello = client.take_output();
    let (_, exts) = client_hello(&hello);
    assert_eq!(list16(extension(&exts, 13).unwrap()), [0x0403]);

    // The combined hello lists ML-DSA-87 first and the server falls to TLS 1.2: ECDSA signs.
    let mut client = Client::new(config(&[0x0906, 0x0403]), rng(2), Accept).unwrap();
    let mut server = tls12_server(None);
    pump(&mut client, &mut server).ok();
    assert_eq!(client.version(), Some(ProtocolVersion::Tls12));
    assert_eq!(client.signature_scheme(), Some(SignatureScheme(0x0403)));

    // A request that lists ML-DSA: the TLS 1.2 CertificateRequest leaves it out, and an ML-DSA credential is unused.
    let mut client = Client::new(config(&[0x0906, 0x0403]), rng(3), Accept).unwrap();
    client.set_client_credentials(vec![credential(ParameterSet::MlDsa87, CLIENT_SEED)]);
    let mut server = tls12_server(Some(request(&[0x0906, 0x0403])));
    let run = pump(&mut client, &mut server);
    assert_eq!(client.client_signature_scheme(), None);
    let mut flight = Vec::new();
    let mut b = &run.from_server[..];
    while b.len() >= 5 && b[0] == 22 {
        let n = usize::from(u16::from_be_bytes([b[3], b[4]]));
        flight.extend_from_slice(&b[5..5 + n]);
        b = &b[5 + n..];
    }
    let mut m = &flight[..];
    loop {
        let n = usize::from(m[1]) << 16 | usize::from(m[2]) << 8 | usize::from(m[3]);
        if m[0] == handshake_type::CERTIFICATE_REQUEST {
            let body = &m[4..4 + n];
            let at = 1 + usize::from(body[0]);
            let len = usize::from(u16::from_be_bytes([body[at], body[at + 1]]));
            assert_eq!(list16(&body[at..at + 2 + len]), [0x0403]);
            break;
        }
        m = &m[4 + n..];
    }

    // A request that only ML-DSA could answer is no TLS 1.2 request.
    assert!(
        Server::<EcdsaSigner>::new(None, Some(server12(Some(request(&[0x0906])))), rng(4)).is_err()
    );
}

/// The TLS 1.2 server refuses a client CertificateVerify that names ML-DSA even when the caller's request listed it:
/// the code point of an honest ECDSA CertificateVerify (sent in the clear) is rewritten on the way.
#[test]
fn a_tls12_server_refuses_an_ml_dsa_certificate_verify() {
    let mut b = Config::builder();
    b.ceiling = ProtocolVersion::Tls12;
    b.cipher_suites = vec![0xc02b];
    let mut client = Client::new(b.build().unwrap(), rng(1), Accept).unwrap();
    client.set_client_credentials(vec![ClientCredential::new(chain(2), Box::new(ecdsa()))]);
    let mut server = tls12_server(Some(request(&[0x0906, 0x0403])));
    server.handle_input(&client.take_output()).unwrap();
    client.handle_input(&server.take_output()).unwrap();
    let mut flight = client.take_output();
    // Find the CertificateVerify (handshake type 15) among the plaintext handshake records.
    let mut at = 0;
    let found = loop {
        let n = usize::from(u16::from_be_bytes([flight[at + 3], flight[at + 4]]));
        if flight[at] == 22 && flight[at + 5] == 15 {
            break at + 9;
        }
        at += 5 + n;
    };
    assert_eq!(flight[found..found + 2], [0x04, 0x03]);
    flight[found..found + 2].copy_from_slice(&[0x09, 0x06]);
    assert!(server.handle_input(&flight).is_err());
    // The fatal alert the server queued: illegal_parameter, in the clear.
    assert_eq!(
        server.take_output(),
        [21, 3, 3, 0, 2, 2, Alert::IllegalParameter.to_u8()]
    );
}

// ---- DTLS 1.3 ---------------------------------------------------------------------------------------------------

fn dtls_pair(
    pmtu: usize,
    require_cookie: bool,
) -> (DtlsClient<Check>, DtlsServer<MlDsaSigner>, Log, Log) {
    let (set, scheme, _) = SETS[2];
    let (check, server_seen) = Check::new(set, SERVER_SEED);
    let cc = DtlsClientConfig {
        server_name: Some("example.test".to_owned()),
        signature_algorithms: vec![scheme],
        pmtu,
        ..DtlsClientConfig::default()
    };
    let mut client = DtlsClient::new(cc, rng(31), check, 0).unwrap();
    client.set_client_credentials(vec![credential(set, CLIENT_SEED)]);
    let mut sc = DtlsServerConfig::new(chain(1), b"192.0.2.1:4433".to_vec(), [7; 32]);
    sc.pmtu = pmtu;
    sc.require_cookie = require_cookie;
    let (judge, client_seen) = Check::new(set, CLIENT_SEED);
    let server = DtlsServer::new(sc, rng(32), signer(set, SERVER_SEED))
        .unwrap()
        .with_client_auth(request(&[scheme]), Box::new(judge));
    (client, server, server_seen, client_seen)
}

/// DTLS 1.3 with ML-DSA-87 both ways over a chain of 22 KB each way: every handshake message is fragmented to the
/// path size (the flights are longer than the ten records of one transmission), with and without loss and the cookie.
#[test]
fn dtls13_fragments_ml_dsa_87_certificates_and_signatures() {
    for (pmtu, cookie, lose_every) in [
        (1200, true, 0),
        (512, true, 0),
        (1200, false, 0),
        (1200, true, 7),
        (600, false, 5),
    ] {
        let (mut client, mut server, server_seen, client_seen) = dtls_pair(pmtu, cookie);
        let run = drive(&mut client, &mut server, lose_every);
        let what = format!("pmtu {pmtu}, cookie {cookie}, loss {lose_every}");
        assert!(
            client.is_established() && server.is_established(),
            "{what}: {:?} {:?} at {}",
            run.client,
            run.server,
            run.now
        );
        assert!(run.longest() <= pmtu, "{what}: {}", run.longest());
        assert!(run.octets(true) > 22_500 + 4627 && run.octets(false) > 22_500 + 4627);
        for log in [&server_seen, &client_seen] {
            let seen = log.lock().unwrap()[0].clone();
            assert_eq!(
                (seen.scheme, seen.signature.len()),
                (0x0906, 4627),
                "{what}"
            );
            assert_eq!(seen.certificates.len(), 3);
        }
        assert_eq!(server.client_signature_scheme(), Some(0x0906));
    }
}

/// With every ACK of the client lost, only the server's timer moves its flight along: a Certificate message longer
/// than the ten records of one transmission must still arrive whole (RFC 9147 section 5.8.3).
#[test]
fn a_flight_longer_than_one_transmission_arrives_without_any_ack() {
    let (mut client, mut server, _, _) = dtls_pair(1200, true);
    let mut now = 0u64;
    for _ in 0..200 {
        let mut moved = false;
        while let Some(d) = client.poll_transmit() {
            moved = true;
            // A protected record before the client is established is an ACK (unified header, 001xxxxx).
            if client.is_established() || d[0] & 0xe0 != 0x20 {
                server.handle_datagram(now, &d).unwrap();
            }
        }
        while let Some(d) = server.poll_transmit() {
            moved = true;
            client.handle_datagram(now, &d).unwrap();
        }
        if moved {
            continue;
        }
        if client.is_established() && server.is_established() {
            return;
        }
        now = [client.next_deadline(), server.next_deadline()]
            .into_iter()
            .flatten()
            .min()
            .expect("a timer");
        client.handle_timeout(now).unwrap();
        server.handle_timeout(now).unwrap();
    }
    panic!("not established at {now}");
}

/// A signer that claims one scheme while the server checks it and another once it has signed.
struct Turncoat(EcdsaSigner, bool);

impl Signer for Turncoat {
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme(if self.1 { 0x0401 } else { 0x0403 })
    }
    fn sign(&mut self, content: &[u8]) -> tlskit::Result<Vec<u8>> {
        let sig = self.0.sign_with(SignatureScheme(0x0403), content)?;
        self.1 = true;
        Ok(sig)
    }
}

/// The DTLS 1.3 client refuses a CertificateVerify scheme that a CertificateVerify may not carry (RFC 9846 section
/// 4.3.3), listed or not: here `rsa_pkcs1_sha256`.
#[test]
fn a_dtls13_client_refuses_a_certificate_only_scheme_in_certificate_verify() {
    let cc = DtlsClientConfig {
        signature_algorithms: vec![0x0403, 0x0401],
        ..DtlsClientConfig::default()
    };
    let mut client = DtlsClient::new(cc, rng(41), Accept, 0).unwrap();
    let sc = DtlsServerConfig::new(chain(1), b"192.0.2.1:4433".to_vec(), [7; 32]);
    let mut server = DtlsServer::new(sc, rng(42), Turncoat(ecdsa(), false)).unwrap();
    let run = drive(&mut client, &mut server, 0);
    assert_eq!(run.client, Some(Error::Alert(Alert::IllegalParameter)));
    assert!(!client.is_established());
}

/// A deterministic signer repeats its signature; a hedged one does not; a failing random source signs nothing; and
/// neither signs for another scheme.
#[test]
fn the_signer_signs_for_its_own_scheme_only() {
    for (set, scheme, len) in SETS {
        let content = b"the CertificateVerify content";
        let mut d = MlDsaSigner::deterministic(key(set, 5));
        let mut h = signer(set, 5);
        assert_eq!(Signer::scheme(&d), SignatureScheme(scheme));
        let a = Signer::sign(&mut d, content).unwrap();
        assert_eq!(
            (a.len(), &a),
            (len, &Signer::sign(&mut d, content).unwrap())
        );
        let b = Signer::sign(&mut h, content).unwrap();
        assert_ne!(b, Signer::sign(&mut h, content).unwrap());
        assert_ne!(a, b);
        for sig in [&a, &b] {
            tlskit::mldsa::verify(&public(set, 5), content, b"", sig).unwrap();
        }
        for other in [0x0403, 0x0904, 0x0905, 0x0906] {
            assert_eq!(
                h.sign_with(SignatureScheme(other), content).is_ok(),
                other == scheme
            );
        }
        let debug = format!("{h:?}");
        assert!(debug.contains("redacted") && debug.len() < 64, "{debug}");
    }
    struct Broken;
    impl tlskit::tls::Random for Broken {
        fn fill(&mut self, _: &mut [u8]) -> Result<(), tlskit::tls::RandomError> {
            Err(tlskit::tls::RandomError)
        }
    }
    let mut s = MlDsaSigner::new(key(ParameterSet::MlDsa44, 1), Box::new(Broken));
    assert!(Signer::sign(&mut s, b"x").is_err());
}
