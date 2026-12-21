//! The tests of rows of the RFC 5246 conformance matrix (`docs/compliance/rfc5246.tsv`,
//! `docs/compliance/rfc5246-updates.tsv`; `ROADMAP.md` milestone M12a) and checks that read the tree.
//!
//! A row not yet built has an `#[ignore = "not implemented: ..."]` stub here: fill it in when it is built, never
//! delete it.

mod common;
mod tls12_support;

use std::fs;
use std::path::Path;

/// RFC 5246 section 7.2.2: `decryption_failed_RESERVED` (21), `no_certificate_RESERVED` (41) and
/// `export_restriction_RESERVED` (60) "MUST NOT be sent by compliant implementations". No engine builds an alert
/// from a bare code point: every alert it sends is a named `Alert`, and the three reserved values have no name, so
/// they can only arrive as `Alert::Unknown`. This test reads the sources: no code point 21, 41 or 60 is named in the
/// decoder of `src/error.rs`, and `Alert::Unknown` is constructed nowhere else (the engines call `Alert::from_u8`
/// only on an alert they received).
#[test]
fn reserved_alert_codes_are_never_sent() {
    let error_rs = fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/error.rs"))
        .expect("error.rs");
    for code in ["21", "41", "60"] {
        let named = error_rs.lines().any(|l| {
            let t = l.trim_start();
            t.strip_prefix(code)
                .is_some_and(|rest| rest.trim_start().starts_with("=>"))
        });
        assert!(
            !named,
            "{code} has a name in src/error.rs: a code that RFC 5246 reserves could now be sent by name"
        );
    }
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut offenders = Vec::new();
    for entry in fs::read_dir(&src).expect("src") {
        let path = entry.expect("entry").path();
        if path.extension().is_none_or(|e| e != "rs")
            || path.file_name().is_some_and(|n| n == "error.rs")
        {
            continue;
        }
        let text = fs::read_to_string(&path).expect("source");
        for (i, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or_default();
            if code.contains("Alert::Unknown(") {
                offenders.push(format!("{}:{}: {}", path.display(), i + 1, line.trim()));
            }
        }
    }
    assert!(
        offenders.is_empty(),
        "an alert is built from a bare code point (`Alert::Unknown`), which could be a reserved one:\n{}",
        offenders.join("\n")
    );
}

// ---- TLS 1.2 client authentication and max_fragment_length --------------------------------------------------------------

use common::Rng;
use tlskit::auth::{
    Authenticator, CertificateRequestPolicy, ClientAuth, ClientAuthConfig, ClientCredential,
    ServerAuth, SignatureScheme, Verdict,
};
use tlskit::signer::EcdsaSigner;
use tlskit::sigverify::{self, PublicKeyMaterial};
use tlskit::tls12::{Client, Config, Handshake, Output, Random};
use tlskit::tls12_msg::{
    CertificateRequest, CipherSuite, MaxFragmentLength, decode_certificate_request,
    encode_certificate_request,
};
use tlskit::tls12_server::{Credential, Server, ServerConfig, ServerHandshake};
use tlskit::{Alert, Error, p256};

const ECDSA_SHA256: u16 = 0x0403;
/// ECDHE-ECDSA with AES-128-GCM.
const SUITE: u16 = 0xc02b;

struct Draws(Rng);
impl Random for Draws {
    fn fill(&mut self, out: &mut [u8]) {
        out.copy_from_slice(&self.0.bytes(out.len()));
    }
}

fn draws(seed: u64) -> Box<dyn Random + Send> {
    Box::new(Draws(Rng(seed)))
}

fn key(fill: u8) -> p256::SecretKey {
    p256::SecretKey::from_random_octets(&[fill; 32]).unwrap()
}

/// The client's key and the server's.
const CLIENT_KEY: u8 = 0x77;
const SERVER_KEY: u8 = 0x61;

/// Opaque certificates: the crate parses none.
fn client_chain() -> Vec<Vec<u8>> {
    vec![vec![0x30, 0x03, 0x02, 0x01, 0x05], vec![0xab; 90]]
}

fn credential() -> ClientCredential {
    ClientCredential::new(client_chain(), Box::new(EcdsaSigner::p256(key(CLIENT_KEY))))
}

/// What a server's Authenticator was shown: chain, scheme, signed content.
type Shown = std::sync::Arc<std::sync::Mutex<Vec<(Vec<Vec<u8>>, u16, Vec<u8>)>>>;

/// Trusts the server it talks to; judges a client by verifying its signature with the client's known key.
#[derive(Clone, Default)]
struct Judge {
    shown: Shown,
    refuse: Option<Alert>,
}

impl Authenticator for Judge {
    fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
        Verdict::Accept
    }
    fn authenticate_client(&mut self, a: &ClientAuth<'_>) -> Verdict {
        self.shown.lock().unwrap().push((
            a.certificates.iter().map(|c| c.to_vec()).collect(),
            a.scheme.0,
            a.signed_content.to_vec(),
        ));
        if let Some(alert) = self.refuse {
            return Verdict::Reject(alert);
        }
        let point = key(CLIENT_KEY).public_key().to_sec1_uncompressed();
        match sigverify::verify(
            a.scheme,
            &PublicKeyMaterial::Ec(&point),
            a.signed_content,
            a.signature,
            a.version,
        ) {
            Ok(()) => Verdict::Accept,
            Err(_) => Verdict::Reject(Alert::DecryptError),
        }
    }
}

fn messages(outputs: Vec<Output>) -> Vec<Vec<u8>> {
    outputs
        .into_iter()
        .filter_map(|o| match o {
            Output::Handshake(m) => Some(m),
            _ => None,
        })
        .collect()
}

fn types(messages: &[Vec<u8>]) -> Vec<u8> {
    messages.iter().map(|m| m[0]).collect()
}

/// The `certificate_list` of a Certificate message.
fn certificate_list(message: &[u8]) -> Vec<Vec<u8>> {
    let u24 = |b: &[u8]| usize::from(b[0]) << 16 | usize::from(b[1]) << 8 | usize::from(b[2]);
    let mut rest = &message[7..];
    assert_eq!(u24(&message[4..]), rest.len());
    let mut list = Vec::new();
    while !rest.is_empty() {
        let n = u24(rest);
        list.push(rest[3..3 + n].to_vec());
        rest = &rest[3 + n..];
    }
    list
}

/// A client that is sent `request` by the scripted server of `tests/tls12_support`; what it answers after the
/// `ServerHelloDone`.
fn answer(
    credentials: Vec<ClientCredential>,
    request: &CertificateRequest,
    policy: CertificateRequestPolicy,
) -> Result<Vec<Vec<u8>>, Alert> {
    let mut server = tls12_support::Server::new(SUITE, tls12_support::P256);
    server.request_cert = true;
    let cfg = Config {
        certificate_request: policy,
        ..Config::default()
    };
    let (mut client, hello) = Handshake::new(cfg, draws(1)).unwrap();
    client.set_client_credentials(credentials);
    server.read_client_hello(&hello);
    let mut flight = server.hello_parts();
    let at = flight.len() - 2;
    flight[at] = tls12_support::hs(13, &encode_certificate_request(request).unwrap());
    let mut out = Vec::new();
    for m in &flight {
        match client.handle_handshake(m, &mut Judge::default()) {
            Ok(o) => out.extend(o),
            Err(_) => return Err(client.take_alert().expect("an alert")),
        }
    }
    Ok(messages(out))
}

/// RFC 5246 sections 7.4.4, 7.4.6 and 7.4.8 and RFC 8422 sections 3, 3.1 and 5.6, client role. The server is the
/// scripted one, which verifies the `CertificateVerify` and `Finished` with its own transcript; the rules for choosing a
/// credential are driven by crafted `CertificateRequest`s.
#[test]
fn tls12_client_authentication_client_role() {
    // Certificate (first message), ClientKeyExchange, CertificateVerify immediately after it, Finished.
    let mut server = tls12_support::Server::new(SUITE, tls12_support::P256);
    server.request_cert = true;
    server.client_pub = Some(key(CLIENT_KEY).public_key().to_sec1_uncompressed().to_vec());
    let (mut client, hello) = Handshake::new(Config::default(), draws(2)).unwrap();
    client.set_client_credentials(vec![credential()]);
    let mut out = Vec::new();
    for m in &server.hello_flight(&hello) {
        out.extend(client.handle_handshake(m, &mut Judge::default()).unwrap());
    }
    let flight = messages(out);
    assert_eq!(types(&flight), [11, 16, 15, 20]);
    assert_eq!(certificate_list(&flight[0]), client_chain());
    server
        .client_flight(&flight)
        .expect("CertificateVerify covers every message before it, Finished covers it");
    assert_eq!(server.client_cv_scheme, Some(ECDSA_SHA256));

    let request = |types: &[u8], schemes: &[u16], cas: Vec<Vec<u8>>| CertificateRequest {
        certificate_types: types.to_vec(),
        signature_algorithms: schemes.to_vec(),
        certificate_authorities: cas,
    };
    let send = CertificateRequestPolicy::SendEmptyCertificate;
    let shape = |credentials, request: &CertificateRequest| {
        types(&answer(credentials, request, send).unwrap())
    };
    let signed = [11, 16, 15, 20];
    let declined = [11, 16, 20];
    let ecdsa = request(&[64], &[ECDSA_SHA256], vec![]);
    assert_eq!(shape(vec![credential()], &ecdsa), signed);
    // With nothing suitable: a Certificate with no certificates and no CertificateVerify (7.4.6, RFC 8422 section 3).
    let empty = answer(Vec::new(), &ecdsa, send).unwrap();
    assert_eq!(types(&empty), declined);
    assert_eq!(empty[0], [11, 0, 0, 3, 0, 0, 0]);
    // The key must fit certificate_types (7.4.4, 7.4.6) and the scheme must be one listed (7.4.8).
    assert_eq!(
        shape(vec![credential()], &request(&[1], &[ECDSA_SHA256], vec![])),
        declined
    );
    assert_eq!(
        shape(
            vec![credential()],
            &request(&[1, 64], &[0x0401, 0x0503], vec![])
        ),
        declined
    );
    // The certificates themselves must be signed with listed pairs (7.4.4, 7.4.6): the crate parses none, so this is
    // what the caller declares, and there is no fallback to a chain that does not fit.
    let chain_signed = |s| credential().with_chain_signature_schemes(vec![s]);
    assert_eq!(
        shape(
            vec![chain_signed(SignatureScheme::RSA_PKCS1_SHA256)],
            &ecdsa
        ),
        declined
    );
    assert_eq!(
        shape(
            vec![chain_signed(SignatureScheme::ECDSA_SECP256R1_SHA256)],
            &ecdsa
        ),
        signed
    );
    let fits = ClientCredential::new(
        vec![vec![9, 9]],
        Box::new(EcdsaSigner::p256(key(CLIENT_KEY))),
    );
    let second = answer(
        vec![chain_signed(SignatureScheme::RSA_PKCS1_SHA256), fits],
        &ecdsa,
        send,
    )
    .unwrap();
    assert_eq!(certificate_list(&second[0]), [vec![9, 9]]);
    // The caller's Abort policy replaces the empty Certificate.
    assert_eq!(
        answer(
            vec![chain_signed(SignatureScheme::RSA_PKCS1_SHA256)],
            &ecdsa,
            CertificateRequestPolicy::Abort(Alert::HandshakeFailure)
        ),
        Err(Alert::HandshakeFailure)
    );
    // certificate_authorities (7.4.6, SHOULD): a chain whose issuers are not listed is not sent.
    let ca = vec![0x30, 0x03, 0x31, 0x01, 0x00];
    let issued = || vec![credential().with_issuers(vec![ca.clone()])];
    let listing = |name: &[u8]| request(&[64], &[ECDSA_SHA256], vec![name.to_vec()]);
    assert_eq!(shape(issued(), &listing(&ca)), signed);
    assert_eq!(shape(issued(), &listing(&[0x30, 0x00])), declined);
    // Only X.509 is negotiated (7.4.6): a raw public key credential is not a certificate chain.
    let raw = ClientCredential::raw(
        vec![0x30, 0x00],
        Box::new(EcdsaSigner::p256(key(CLIENT_KEY))),
    );
    assert_eq!(shape(vec![raw], &ecdsa), declined);
}

fn server_config(client_auth: Option<ClientAuthConfig>) -> ServerConfig {
    let mut cfg = ServerConfig::new(vec![Credential::ecdhe(
        vec![vec![1, 2, 3, 4]],
        Box::new(EcdsaSigner::p256(key(SERVER_KEY))),
    )]);
    cfg.cipher_suites = vec![CipherSuite(SUITE)];
    cfg.client_auth = client_auth;
    cfg
}

/// The server engine, the `ClientHello`, the server's flight and the client's answer.
type Exchanged = (ServerHandshake, Vec<u8>, Vec<Vec<u8>>, Vec<Vec<u8>>);

/// The server engine against the client engine, message by message.
fn exchange(
    client_auth: ClientAuthConfig,
    judge: &Judge,
    credentials: Vec<ClientCredential>,
) -> Exchanged {
    let (mut client, hello) = Handshake::new(Config::default(), draws(3)).unwrap();
    client.set_client_credentials(credentials);
    let mut server = ServerHandshake::new(server_config(Some(client_auth)), draws(4))
        .unwrap()
        .with_client_authenticator(Box::new(judge.clone()));
    let flight = messages(server.handle_handshake(&hello).unwrap());
    let mut out = Vec::new();
    for m in &flight {
        out.extend(client.handle_handshake(m, &mut Judge::default()).unwrap());
    }
    (server, hello, flight, messages(out))
}

/// The alert of the first message the server refuses.
fn refused(server: &mut ServerHandshake, messages: &[Vec<u8>]) -> Option<Alert> {
    for m in messages {
        if server.handle_handshake(m).is_err() {
            return Some(server.take_alert().expect("an alert"));
        }
    }
    None
}

/// Takes the client's flight up to its `Finished` and returns whether the server completes.
fn completes(server: &mut ServerHandshake, flight: &[Vec<u8>]) -> bool {
    let (finished, before) = flight.split_last().unwrap();
    assert_eq!(refused(server, before), None);
    server.handle_change_cipher_spec(&[1]).unwrap();
    server
        .handle_handshake(finished)
        .unwrap()
        .iter()
        .any(|o| matches!(o, Output::Established))
}

/// RFC 5246 sections 7.4.4, 7.4.6 and 7.4.8, server role: the request and its contents, what the Authenticator is
/// handed, and how the server continues or fails.
#[test]
fn tls12_client_authentication_server_role() {
    let ca = vec![0x30, 0x03, 0x31, 0x01, 0x00];
    let mut auth = ClientAuthConfig::required();
    auth.signature_algorithms = vec![
        SignatureScheme::ECDSA_SECP256R1_SHA256,
        SignatureScheme::RSA_PSS_RSAE_SHA256,
    ];
    auth.certificate_authorities = vec![ca.clone()];
    let judge = Judge::default();
    let (mut server, hello, flight, answer) = exchange(auth.clone(), &judge, vec![credential()]);
    // The CertificateRequest follows the ServerKeyExchange (7.4.4).
    assert_eq!(types(&flight), [2, 11, 12, 13, 14]);
    let request = decode_certificate_request(&flight[3][4..]).unwrap();
    assert_eq!(request.certificate_types, [1, 64]);
    assert_eq!(request.signature_algorithms, [ECDSA_SHA256, 0x0804]);
    assert_eq!(request.certificate_authorities, [ca]);
    assert!(completes(&mut server, &answer));
    assert!(server.client_authenticated());
    assert_eq!(server.client_certificates(), client_chain());
    // The Authenticator saw the chain, the scheme and the handshake messages before the CertificateVerify (7.4.8).
    let mut content = hello;
    for m in flight.iter().chain(&answer[..2]) {
        content.extend_from_slice(m);
    }
    assert_eq!(
        *judge.shown.lock().unwrap(),
        [(client_chain(), ECDSA_SHA256, content)]
    );

    // A signature that does not verify, and the Authenticator's own refusal.
    let (mut server, _, _, mut answer) = exchange(auth.clone(), &judge, vec![credential()]);
    *answer[2].last_mut().unwrap() ^= 1;
    assert_eq!(
        refused(&mut server, &answer[..3]),
        Some(Alert::DecryptError)
    );
    assert!(!server.client_authenticated());
    let strict = Judge {
        refuse: Some(Alert::UnknownCa),
        ..Judge::default()
    };
    let (mut server, _, _, answer) = exchange(auth.clone(), &strict, vec![credential()]);
    assert_eq!(refused(&mut server, &answer[..3]), Some(Alert::UnknownCa));

    // No certificate (7.4.6): handshake_failure when required, an unauthenticated client when optional.
    let (mut server, _, _, answer) = exchange(auth.clone(), &Judge::default(), Vec::new());
    assert_eq!(
        refused(&mut server, &answer[..1]),
        Some(Alert::HandshakeFailure)
    );
    let mut optional = ClientAuthConfig::optional();
    optional.signature_algorithms = auth.signature_algorithms;
    let judge = Judge::default();
    let (mut server, _, _, answer) = exchange(optional, &judge, Vec::new());
    assert!(completes(&mut server, &answer));
    assert!(!server.client_authenticated());
    assert_eq!(server.client_certificates(), Vec::<Vec<u8>>::new());
    assert!(judge.shown.lock().unwrap().is_empty());
}

/// Each record's content type and body length.
fn records(mut wire: &[u8]) -> Vec<(u8, usize)> {
    let mut out = Vec::new();
    while !wire.is_empty() {
        let n = usize::from(u16::from_be_bytes([wire[3], wire[4]]));
        out.push((wire[0], n));
        wire = &wire[5 + n..];
    }
    out
}

/// The most an AES-GCM record adds to its plaintext: explicit nonce and tag.
const GCM_EXPANSION: usize = 24;

/// A client and a server over records, and every record each of them wrote.
struct Link {
    client: Client<Judge>,
    server: Server,
    from_client: Vec<(u8, usize)>,
    from_server: Vec<(u8, usize)>,
}

impl Link {
    fn new(client: Client<Judge>, server: Server) -> Self {
        Self {
            client,
            server,
            from_client: Vec::new(),
            from_server: Vec::new(),
        }
    }

    fn pump(&mut self) {
        for _ in 0..20 {
            let c = self.client.take_output();
            let s = self.server.take_output();
            if c.is_empty() && s.is_empty() {
                return;
            }
            self.from_client.extend(records(&c));
            self.from_server.extend(records(&s));
            self.server.handle_input(&c).unwrap();
            self.client.handle_input(&s).unwrap();
        }
        panic!("the handshake does not settle");
    }

    /// Application data both ways, delivered whole.
    fn data(&mut self, len: usize) {
        let data: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect();
        self.client.send_application_data(&data).unwrap();
        self.server.send_application_data(&data).unwrap();
        self.pump();
        let (mut at_server, mut at_client) = (Vec::new(), Vec::new());
        while let Some(e) = self.server.poll_event() {
            if let tlskit::tls12::Event::ApplicationData(d) = e {
                at_server.extend(d);
            }
        }
        while let Some(e) = self.client.poll_event() {
            if let tlskit::tls12::Event::ApplicationData(d) = e {
                at_client.extend(d);
            }
        }
        assert_eq!(at_server, data);
        assert_eq!(at_client, data);
    }

    fn longest(&self) -> usize {
        self.from_client
            .iter()
            .chain(&self.from_server)
            .map(|(_, n)| *n)
            .max()
            .unwrap()
    }
}

/// A server whose certificate chain is far longer than the smaller fragment lengths.
fn big_server(seed: u64) -> Server {
    let mut cfg = server_config(None);
    cfg.credentials = vec![Credential::ecdhe(
        vec![vec![0x5a; 6000]],
        Box::new(EcdsaSigner::p256(key(SERVER_KEY))),
    )];
    Server::new(cfg, draws(seed)).unwrap()
}

fn asking(length: Option<MaxFragmentLength>) -> Config {
    Config {
        server_name: Some("mfl.test".into()),
        cipher_suites: vec![CipherSuite(SUITE)],
        max_fragment_length: length,
        ..Config::default()
    }
}

/// The `max_fragment_length` extension data of a `ClientHello` or `ServerHello` message.
fn fragment_extension(message: &[u8]) -> Option<Vec<u8>> {
    let body = &message[4..];
    let mut p = 34 + 1 + usize::from(body[34]);
    if message[0] == 1 {
        p += 2 + usize::from(u16::from_be_bytes([body[p], body[p + 1]]));
        p += 1 + usize::from(body[p]);
    } else {
        p += 3;
    }
    let mut rest = &body[p + 2..];
    while !rest.is_empty() {
        let t = u16::from_be_bytes([rest[0], rest[1]]);
        let n = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
        if t == 1 {
            return Some(rest[4..4 + n].to_vec());
        }
        rest = &rest[4 + n..];
    }
    None
}

/// Rewrites the one-octet `max_fragment_length` of a hello that carries 2^9.
fn with_fragment_code(message: &[u8], code: u8) -> Vec<u8> {
    let at = message
        .windows(5)
        .position(|w| w == [0, 1, 0, 1, 1])
        .expect("the extension");
    let mut m = message.to_vec();
    m[at + 4] = code;
    m
}

/// A record header announcing `n` octets of application data.
fn header(n: usize) -> [u8; 5] {
    let n = u16::try_from(n).unwrap().to_be_bytes();
    [23, 3, 3, n[0], n[1]]
}

/// RFC 6066 section 4, over records and by message: the four lengths are negotiated and obeyed, records past the
/// bound are refused, wrong values are `illegal_parameter`, resumption keeps the length and DTLS does not negotiate it.
#[test]
fn tls12_max_fragment_length_negotiation() {
    use MaxFragmentLength::{Octets512, Octets1024, Octets2048, Octets4096};
    // Each value: both sides fragment every record after the hellos, the certificate chain included.
    for (length, code, octets) in [
        (Octets512, 1u8, 512usize),
        (Octets1024, 2, 1024),
        (Octets2048, 3, 2048),
        (Octets4096, 4, 4096),
    ] {
        let (mut engine, hello) = Handshake::new(asking(Some(length)), draws(5)).unwrap();
        assert_eq!(fragment_extension(&hello), Some(vec![code]));
        let mut server = ServerHandshake::new(server_config(None), draws(6)).unwrap();
        let flight = messages(server.handle_handshake(&hello).unwrap());
        assert_eq!(fragment_extension(&flight[0]), Some(vec![code]));
        assert_eq!(server.max_fragment_length(), Some(length));
        engine
            .handle_handshake(&flight[0], &mut Judge::default())
            .unwrap();
        assert_eq!(engine.max_fragment_length(), Some(length));

        let established = || {
            let client = Client::new(asking(Some(length)), draws(7), Judge::default()).unwrap();
            let mut link = Link::new(client, big_server(8));
            link.pump();
            assert!(link.client.is_established() && link.server.is_established());
            link
        };
        let mut link = established();
        link.data(10_000);
        assert!(link.longest() <= octets + GCM_EXPANSION, "{octets}");
        assert!(
            link.from_server.iter().filter(|(t, _)| *t == 22).count() > 6000 / octets,
            "the Certificate is fragmented"
        );
        let full = octets + GCM_EXPANSION;
        assert!(link.from_client.iter().any(|(_, n)| *n == full));
        assert!(link.from_server.iter().any(|(_, n)| *n == full));

        // A record announced as longer than the bound is record_overflow from its header, before any decryption;
        // one of exactly the bound is awaited. Both roles.
        link.client
            .handle_input(&header(full))
            .expect("within the bound: waits for the body");
        assert_eq!(
            link.server.handle_input(&header(full + 1)),
            Err(Error::Alert(Alert::RecordOverflow))
        );
        let mut link = established();
        link.server.handle_input(&header(full)).unwrap();
        assert_eq!(
            link.client.handle_input(&header(full + 1)),
            Err(Error::Alert(Alert::RecordOverflow))
        );
    }

    // The bound holds for the server's unprotected records too.
    let mut client = Client::new(asking(Some(Octets512)), draws(9), Judge::default()).unwrap();
    let mut server = big_server(10);
    server.handle_input(&client.take_output()).unwrap();
    let flight = server.take_output();
    let first = 5 + usize::from(u16::from_be_bytes([flight[3], flight[4]]));
    client.handle_input(&flight[..first]).unwrap();
    assert_eq!(
        client.handle_input(&[22, 3, 3, 0x02, 0x01]),
        Err(Error::Alert(Alert::RecordOverflow))
    );

    // Not asked: nothing is sent or echoed and records are as long as before.
    let (_, hello) = Handshake::new(asking(None), draws(11)).unwrap();
    assert_eq!(fragment_extension(&hello), None);
    let client = Client::new(asking(None), draws(11), Judge::default()).unwrap();
    let mut link = Link::new(client, big_server(12));
    link.pump();
    link.data(10_000);
    assert!(link.longest() > 6000);

    // The server: a value that is not one of the four is illegal_parameter.
    let (_, hello) = Handshake::new(asking(Some(Octets512)), draws(13)).unwrap();
    for code in [0u8, 5, 255] {
        let mut server = ServerHandshake::new(server_config(None), draws(14)).unwrap();
        assert_eq!(
            refused(&mut server, &[with_fragment_code(&hello, code)]),
            Some(Alert::IllegalParameter),
            "{code}"
        );
    }
    // The client: an answer other than what it asked for is illegal_parameter, one it did not ask for
    // unsupported_extension.
    let mut server = ServerHandshake::new(server_config(None), draws(14)).unwrap();
    let echo = messages(server.handle_handshake(&hello).unwrap()).remove(0);
    let refusal = |length, answer: &[u8]| {
        let (mut engine, _) = Handshake::new(asking(length), draws(13)).unwrap();
        assert!(
            engine
                .handle_handshake(answer, &mut Judge::default())
                .is_err()
        );
        engine.take_alert()
    };
    for code in [0u8, 2, 5] {
        assert_eq!(
            refusal(Some(Octets512), &with_fragment_code(&echo, code)),
            Some(Alert::IllegalParameter),
            "{code}"
        );
    }
    assert_eq!(refusal(None, &echo), Some(Alert::UnsupportedExtension));

    fragment_length_record_layer();
    fragment_length_resumption();
    fragment_length_over_dtls(&hello);
}

/// The receiver's bound for the CBC suites (the server never selects one), where padding leaves slack that only the
/// check after decryption closes.
fn fragment_length_record_layer() {
    use tlskit::record::{ContentType, MacAlg, Tls12Protection, Tls12Receiver, Tls12Sender};
    let protection = Tls12Protection::AesCbcHmac {
        aes_key_len: 16,
        mac: MacAlg::Sha1,
    };
    let keys = protection
        .split_key_block(&vec![7; protection.key_block_len()])
        .unwrap();
    let receiver = || {
        let mut rx = Tls12Receiver::new();
        rx.install(&keys.client).unwrap();
        rx.set_max_fragment(512).unwrap();
        rx
    };
    for (len, fits) in [(512usize, true), (513, false)] {
        let mut tx = Tls12Sender::new();
        tx.set_entropy(Box::new(|out: &mut [u8]| out.fill(3)));
        tx.install(&keys.client).unwrap();
        let mut wire = Vec::new();
        tx.write(ContentType::ApplicationData, &vec![1; len], &mut wire)
            .unwrap();
        match receiver().read(&wire) {
            Ok((record, _)) => assert!(fits && record.data.len() == len),
            Err(e) => assert!(
                !fits && e == Error::Alert(Alert::RecordOverflow),
                "{len}: {e}"
            ),
        }
    }
    // IV 16, then 512 + 20 (MAC) + up to 256 of padding in whole blocks: 800 octets.
    assert_eq!(receiver().read(&header(800)).unwrap_err(), Error::Truncated);
    assert_eq!(
        receiver().read(&header(801)).unwrap_err(),
        Error::Alert(Alert::RecordOverflow)
    );
    assert!(Tls12Receiver::new().set_max_fragment(0).is_err());
}

struct Locked(std::sync::Mutex<CacheState12>);

impl SharedCache12 for Locked {
    fn with(&self, f: &mut dyn FnMut(&mut CacheState12)) {
        f(&mut self.0.lock().unwrap());
    }
}

use tlskit::resume::{MemorySessionStore, Policy12, SessionStore};
use tlskit::tls12::Resume12;
use tlskit::tls12_server_resume::{CacheState12, Resumption12, SessionCache12, SharedCache12};
use tlskit::tls13_server_resume::TicketKey;

/// The length belongs to the session (RFC 6066 section 4): a resumption by id or by ticket keeps it, and neither hello
/// renegotiates it (section 1.1).
fn fragment_length_resumption() {
    use MaxFragmentLength::{Octets512, Octets4096};
    for by_ticket in [false, true] {
        let cache = SessionCache12::new(Locked(std::sync::Mutex::new(CacheState12::new(4))));
        let mut store = MemorySessionStore::new(4, Policy12::default());
        let resumption = || Resumption12 {
            cache: Some(cache.clone()),
            ticket_key: by_ticket.then(|| TicketKey::new([9; 32])),
            now_ms: 1000,
            ..Resumption12::default()
        };
        let offer = |store: &mut MemorySessionStore| {
            Resume12::from_store(store, "mfl.test", Policy12::default(), 1000)
                .with_tickets(by_ticket)
        };
        let first = Client::new_resuming(
            asking(Some(Octets512)),
            draws(20),
            Judge::default(),
            offer(&mut store),
        )
        .unwrap();
        let mut link = Link::new(first, big_server(21).with_resumption(resumption()));
        link.pump();
        assert!(!link.client.resumed());
        link.client.update_store(&mut store, 1000);
        let session = store.get12("mfl.test", 1000).expect("a session");
        assert_eq!(session.max_fragment_length, Some(Octets512));
        assert_eq!(session.ticket.is_some(), by_ticket);

        // Whatever the second connection asks for, or nothing: the session's length is what applies.
        for asked in [None, Some(Octets512), Some(Octets4096)] {
            let second = Client::new_resuming(
                asking(asked),
                draws(22),
                Judge::default(),
                offer(&mut store),
            )
            .unwrap();
            let mut link = Link::new(second, big_server(23).with_resumption(resumption()));
            link.pump();
            assert!(link.client.resumed(), "{by_ticket} {asked:?}");
            let client = link.client.handshake().max_fragment_length();
            let server = link.server.handshake().max_fragment_length();
            assert_eq!((client, server), (Some(Octets512), Some(Octets512)));
            link.data(3000);
            // The hellos apart, nothing is longer than the session's length.
            assert!(
                link.from_client[1..]
                    .iter()
                    .chain(&link.from_server[1..])
                    .all(|(_, n)| *n <= 512 + GCM_EXPANSION)
            );
        }

        // The resumed ServerHello carries no extension, and a client refuses one that does.
        let (mut engine, hello) =
            Handshake::new_resuming(asking(Some(Octets512)), draws(24), offer(&mut store)).unwrap();
        let mut server = ServerHandshake::new(server_config(None), draws(25))
            .unwrap()
            .with_resumption(resumption());
        let mut answer = messages(server.handle_handshake(&hello).unwrap()).remove(0);
        assert!(server.resumed());
        assert_eq!(fragment_extension(&answer), None);
        // Append the extension to the ServerHello: the message and its extension block grow by five octets.
        let at = 4 + 34 + 1 + usize::from(answer[38]) + 3;
        let block = u16::from_be_bytes([answer[at], answer[at + 1]]) + 5;
        answer[at..at + 2].copy_from_slice(&block.to_be_bytes());
        answer.extend_from_slice(&[0, 1, 0, 1, 1]);
        let body = u32::try_from(answer.len() - 4).unwrap().to_be_bytes();
        answer[1..4].copy_from_slice(&body[1..]);
        assert!(
            engine
                .handle_handshake(&answer, &mut Judge::default())
                .is_err()
        );
        assert_eq!(engine.take_alert(), Some(Alert::IllegalParameter));
    }
}

/// DTLS 1.2 here does not apply the length: the client refuses to ask and the server never agrees.
fn fragment_length_over_dtls(tls_hello: &[u8]) {
    let asked = asking(Some(MaxFragmentLength::Octets512));
    assert!(Handshake::new_dtls(asked, draws(30)).is_err());
    // The TLS hello in DTLS form: version {254, 253} and an empty cookie after the session id.
    let body = &tls_hello[4..];
    let sid_end = 35 + usize::from(body[34]);
    let mut dtls = vec![0xfe, 0xfd];
    dtls.extend_from_slice(&body[2..sid_end]);
    dtls.push(0);
    dtls.extend_from_slice(&body[sid_end..]);
    let message = tlskit::dtls_frag::transcript_form(1, 0, &dtls).unwrap();
    let mut server = ServerHandshake::new_dtls(server_config(None), draws(31)).unwrap();
    let flight = messages(server.handle_handshake(&message).unwrap());
    assert_eq!(server.max_fragment_length(), None);
    // A 12-octet DTLS header; after it the ServerHello body is as in TLS.
    let mut tls_form = vec![2, 0, 0, 0];
    tls_form.extend_from_slice(&flight[0][12..]);
    assert_eq!(fragment_extension(&tls_form), None);
}

/// RFC 6066 section 8 (built 2026-12-06, branch `smallfixes`; the stub of this row is filled in here): the TLS 1.2 client
/// asks for a certificate status with `status_request`, the server staples a response in a `CertificateStatus` message
/// after its `Certificate`, and the client hands it to the Authenticator, which judges it (the crate parses no OCSP
/// response): an unsatisfactory one aborts with `bad_certificate_status_response`. The message rules, the unsolicited
/// cases and the DTLS 1.2 and combined-client paths are `tests/smallfixes.rs`.
#[test]
fn tls12_status_request_ocsp_stapling() {
    use tlskit::auth::CertificateStatus;
    use tlskit::tls12::Event;
    struct Counter(u8);
    impl Random for Counter {
        fn fill(&mut self, out: &mut [u8]) {
            for b in out {
                self.0 = self.0.wrapping_add(13);
                *b = self.0;
            }
        }
    }
    struct Judge {
        verdict: Verdict,
        seen: Vec<Vec<u8>>,
    }
    impl Authenticator for Judge {
        fn authenticate_server(&mut self, _: &ServerAuth<'_>) -> Verdict {
            Verdict::Accept
        }
        fn on_certificate_status(&mut self, s: &CertificateStatus<'_>) -> Verdict {
            self.seen.push(s.response.to_vec());
            match self.verdict {
                Verdict::Reject(a) => Verdict::Reject(a),
                _ => Verdict::Accept,
            }
        }
    }
    let response = b"\x30\x03\x0a\x01\x00 a DER OCSPResponse the crate never parses".to_vec();
    let run = |verdict: Verdict, ask: bool| {
        let key = p256::SecretKey::from_random_octets(&[0x61; 32]).unwrap();
        let credential =
            Credential::ecdhe(vec![vec![1, 2, 3, 4]], Box::new(EcdsaSigner::p256(key)))
                .with_ocsp_response(response.clone());
        let mut server_cfg = ServerConfig::new(vec![credential]);
        server_cfg.cipher_suites = vec![tlskit::tls12_msg::CipherSuite(0xc02b)];
        let mut server = Server::new(server_cfg, Box::new(Counter(1))).unwrap();
        let cfg = Config {
            cipher_suites: vec![tlskit::tls12_msg::CipherSuite(0xc02b)],
            request_certificate_status: ask,
            ..Config::default()
        };
        let mut client = Client::new(
            cfg,
            Box::new(Counter(77)),
            Judge {
                verdict,
                seen: Vec::new(),
            },
        )
        .unwrap();
        let mut failed = false;
        for _ in 0..20 {
            let (co, so) = (client.take_output(), server.take_output());
            if co.is_empty() && so.is_empty() {
                break;
            }
            failed |= server.handle_input(&co).is_err();
            failed |= client.handle_input(&so).is_err();
        }
        let mut events = Vec::new();
        while let Some(e) = client.poll_event() {
            events.push(e);
        }
        (failed, client.authenticator().seen.clone(), events)
    };
    // Asked and satisfactory: the Authenticator saw the response, the event precedes the end of the handshake.
    let (failed, seen, events) = run(Verdict::Accept, true);
    assert!(!failed);
    assert_eq!(seen, vec![response.clone()]);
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
    // Not asked: nothing is stapled.
    let (failed, seen, events) = run(Verdict::Accept, false);
    assert!(!failed && seen.is_empty());
    assert_eq!(events, vec![Event::HandshakeComplete]);
    // Asked and unsatisfactory: the handshake is aborted with the alert RFC 6066 section 8 names.
    let (failed, seen, events) = run(Verdict::Reject(Alert::BadCertificateStatusResponse), true);
    assert!(failed);
    assert_eq!(seen.len(), 1);
    assert!(events.contains(&Event::AlertSent(Alert::BadCertificateStatusResponse)));
    assert!(!events.contains(&Event::HandshakeComplete));
}

/// RFC 7507 section 4 for the combined client of `tls`: its `ClientHello` is built outside `tls12`, so the option
/// (`tls::ConfigBuilder::fallback_scsv`, default off) adds `TLS_FALLBACK_SCSV` after every suite of the retry's hello.
/// The fuller tests (legacy hellos, server answers, resumption, the TLS 1.3 ceiling) are `tests/facade_options.rs`.
#[test]
fn tls_facade_fallback_scsv_option() {
    use tlskit::auth::{Authenticator, ServerAuth, Verdict};
    use tlskit::error::Alert;
    use tlskit::tls::{self, ProtocolVersion, RandomError};

    struct NoAuth;
    impl Authenticator for NoAuth {
        fn authenticate_server(&mut self, _a: &ServerAuth<'_>) -> Verdict {
            Verdict::Reject(Alert::BadCertificate)
        }
    }
    struct Fixed;
    impl tls::Random for Fixed {
        fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
            out.fill(0x5a);
            Ok(())
        }
    }
    let suites = |fallback: bool| -> Vec<u16> {
        let mut b = tls::Config::builder();
        b.ceiling = ProtocolVersion::Tls12;
        b.cipher_suites.retain(|s| !(0x1301..=0x1303).contains(s));
        b.fallback_scsv = fallback;
        let mut c = tls::Client::new(b.build().unwrap(), Box::new(Fixed), NoAuth).unwrap();
        let out = c.take_output();
        // record header (5), handshake header (4), version (2), random (32), session id.
        let body = &out[9..];
        let p = 34 + 1 + usize::from(body[34]);
        let n = usize::from(u16::from_be_bytes([body[p], body[p + 1]]));
        body[p + 2..p + 2 + n]
            .chunks(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]))
            .collect()
    };
    let off = suites(false);
    let on = suites(true);
    assert!(!off.contains(&0x5600), "off by default");
    assert_eq!(on.last(), Some(&0x5600), "after every suite");
    assert_eq!(&on[..on.len() - 1], &off[..], "the suites are as before");
    // The highest version never carries it.
    let mut b = tls::Config::builder();
    b.fallback_scsv = true;
    assert!(b.build().is_err());
}

/// RFC 5246 section 4.7 says an implementation MUST accept a PKCS#1 v1.5 `DigestInfo` with the hash parameters absent as
/// well as with NULL. The owner decision (2026-12-05, D23): the default stays strict (the absent form, Wycheproof
/// `MissingNull`, is refused) and `RsaVerifyPolicy::AcceptMissingNullParameters` is the explicit opt-in that
/// complies, on `RsaPublicKey::verify_pkcs1_v15_with_policy` and through `sigverify::Policy::rsa` for TLS 1.2. The
/// detailed tests are `rsa::digestinfo_without_null_is_refused_by_default_and_accepted_by_the_opt_in`,
/// `rsa::the_opt_in_admits_no_other_digestinfo_deviation`, `sigverify::rsa_pkcs1_without_null_parameters_follows_the_policy`
/// and the Wycheproof `*_accepting_missing_null` tests; this one pins the default and the matrix claim.
#[test]
fn digestinfo_without_null_parameters_is_an_owner_decision() {
    use tlskit::auth::SignatureScheme;
    use tlskit::error::{Alert, Error};
    use tlskit::rsa::{HashAlg, RsaPrivateKey, RsaPublicKey, RsaVerifyPolicy};
    use tlskit::sigverify::{self, Policy, PublicKeyMaterial};

    assert_eq!(RsaVerifyPolicy::default(), RsaVerifyPolicy::Strict);
    assert_eq!(Policy::default().rsa, RsaVerifyPolicy::Strict);
    let k = common::gen_key(0x5246_0407, 1024, 65537);
    let private = RsaPrivateKey::from_be_bytes(&k.n, &k.e, &k.d).unwrap();
    let public = RsaPublicKey::from_be_bytes(&k.n, &k.e).unwrap();
    let content = b"ServerKeyExchange signed parameters";
    let digest = common::sha256(content);
    // DigestInfo for SHA-256 with the parameters absent (30 2f 30 0b 06 09 <oid> 04 20 <digest>), from the ASN.1 shape.
    let mut info = vec![0x30, 0x2f, 0x30, 0x0b, 0x06, 0x09];
    info.extend([
        0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x04, 0x20,
    ]);
    info.extend(&digest);
    let absent = private.sign_pkcs1_v15_raw(&info).unwrap();
    let with_null = private.sign_pkcs1_v15(HashAlg::Sha256, &digest).unwrap();
    let strict = RsaVerifyPolicy::Strict;
    let accept = RsaVerifyPolicy::AcceptMissingNullParameters;
    let v = |sig: &[u8], p| public.verify_pkcs1_v15_with_policy(HashAlg::Sha256, &digest, sig, p);
    assert!(v(&with_null, strict).is_ok() && v(&with_null, accept).is_ok());
    assert!(
        v(&absent, strict).is_err(),
        "documented deviation by default"
    );
    assert!(
        public
            .verify_pkcs1_v15(HashAlg::Sha256, &digest, &absent)
            .is_err()
    );
    assert!(
        v(&absent, accept).is_ok(),
        "RFC 5246 section 4.7 with the opt-in"
    );
    // Through the TLS 1.2 signature helper.
    let key = PublicKeyMaterial::Rsa {
        modulus: &k.n,
        exponent: &k.e,
    };
    let s = SignatureScheme::RSA_PKCS1_SHA256;
    let v12 = tlskit::auth::ProtocolVersion::Tls12;
    let accepting = Policy {
        rsa: accept,
        ..Policy::default()
    };
    assert_eq!(
        sigverify::verify(s, &key, content, &absent, v12),
        Err(Error::Alert(Alert::DecryptError))
    );
    assert_eq!(
        sigverify::verify_with_policy(s, &key, content, &absent, v12, accepting),
        Ok(())
    );
}

/// RFC 6066 section 9: the four alerts of that document (`certificate_unobtainable` (111), `unrecognized_name`,
/// `bad_certificate_status_response`, `bad_certificate_hash_value` (114)) are not sent to a peer that has not sent an
/// extended hello. No TLS 1.2 engine ever builds one: the only mentions are the match arms that classify a *received*
/// alert (`unrecognized_name` is one of the warnings the engines tolerate). `Alert` has no name for 111 and 114, so those
/// could only be built as `Alert::Unknown`, which `reserved_alert_codes_are_never_sent` rules out.
#[test]
fn the_tls12_engines_never_send_the_rfc_6066_alerts() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let files = [
        "tls12.rs",
        "tls12_msg.rs",
        "tls12_cbc.rs",
        "tls12_resume.rs",
        "tls12_server.rs",
        "tls12_server_resume.rs",
        "record_tls12.rs",
    ];
    let names = [
        "Alert::UnrecognizedName",
        "Alert::BadCertificateStatusResponse",
    ];
    let mut seen = 0;
    for f in files {
        let text = fs::read_to_string(src.join(f)).expect("source");
        for (i, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or_default();
            if names.iter().any(|n| code.contains(n)) {
                seen += 1;
                assert!(
                    code.contains("Alert::UserCanceled | "),
                    "{f}:{}: an alert of RFC 6066 section 9 is built outside the received-alert match: {line}",
                    i + 1
                );
            }
        }
    }
    assert!(
        seen >= 2,
        "the scan found the two classification arms ({seen})"
    );
}

/// The RFC 5246 matrices exist, carry their columns and a status on every row; `compliance_sync` checks each row's tests,
/// this test names the two files themselves so deleting or truncating one fails here.
#[test]
fn the_rfc_5246_matrices_are_present_and_well_shaped() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/compliance");
    for (name, at_least) in [("rfc5246.tsv", 100usize), ("rfc5246-updates.tsv", 150)] {
        let text = std::fs::read_to_string(root.join(name)).unwrap();
        let mut lines = text.lines();
        assert_eq!(
            lines
                .next()
                .unwrap()
                .split('\t')
                .take(6)
                .collect::<Vec<_>>(),
            ["id", "level", "role", "requirement", "status", "test"],
            "{name} header"
        );
        let rows: Vec<&str> = lines.filter(|l| !l.is_empty()).collect();
        assert!(rows.len() >= at_least, "{name} has {} rows", rows.len());
        for r in rows {
            let c: Vec<&str> = r.split('\t').collect();
            assert!(c.len() >= 6, "{name}: {r}");
            assert!(
                ["ok", "partial", "open", "na", "deviation"].contains(&c[4]),
                "{name}: status of {}",
                c[0]
            );
        }
    }
}
