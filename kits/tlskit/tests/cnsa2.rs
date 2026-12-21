//! The CNSA 2.0 presets of TLS 1.3 and DTLS 1.3 (`draft-becker-cnsa2-tls-profile-07`, an Internet-Draft, work in
//! progress; `tlskit::cnsa2`, reading record `docs/notes/tls-cnsa2.md`): what they offer and accept, and that every
//! way of weakening them, by a peer or by a later call, is an error.
#![allow(clippy::pedantic, clippy::too_many_lines)]

mod common;
mod mldsa_support;

use std::sync::{Arc, Mutex};

use mldsa_support::*;
use tlskit::auth::{
    CertificateRequestPolicy, ClientAuthConfig, ClientAuthMode, ClientCredential, SignatureScheme,
};
use tlskit::dtls13_client::{Client as DtlsClient, Config as DtlsClientConfig};
use tlskit::dtls13_psk::{PskOffer, ServerPsk};
use tlskit::dtls13_server::{Config as DtlsServerConfig, Server as DtlsServer};
use tlskit::mldsa::ParameterSet;
use tlskit::resume::{
    EarlyDataParams, ExternalPsk, KdfHash, MemoryPskStore, MemorySessionStore, Policy12,
    SessionStore,
};
use tlskit::signer::{EcdsaSigner, MlDsaSigner};
use tlskit::tls::{
    Client, Config, ProtocolVersion, Server, ServerTls13, SessionStoreHandle, SharedSessionStore,
};
use tlskit::tls13_server::{ServerConfig, ServerCredential};
use tlskit::tls13_server_resume::{
    EarlyDataPolicy, ExternalPskConfig, ReplayDefence, ReplayState, Resumption13, TicketKey,
};
use tlskit::{Alert, Error, p256};

const SET: ParameterSet = ParameterSet::MlDsa87;

fn preset() -> Config {
    let mut p = Config::cnsa2();
    p.server_name = Some("example.test".to_owned());
    p.build().unwrap()
}

fn preset_client() -> Client<Check> {
    Client::new(preset(), rng(1), Check::new(SET, SERVER_SEED).0).unwrap()
}

fn preset_server() -> ServerTls13<MlDsaSigner> {
    ServerTls13::cnsa2(chain(1), signer(SET, SERVER_SEED)).unwrap()
}

fn ecdsa() -> EcdsaSigner {
    EcdsaSigner::p256(p256::SecretKey::from_bytes(&[0x42; 32]).unwrap())
}

/// A client with the profile's lists made by hand, not by the preset: a peer that behaves.
fn lists(edit: impl FnOnce(&mut tlskit::tls::ConfigBuilder)) -> Config {
    let mut b = Config::builder();
    b.floor = ProtocolVersion::Tls13;
    b.cipher_suites = vec![0x1302];
    b.groups = vec![0x0202];
    b.signature_schemes = vec![SignatureScheme::MLDSA87];
    b.server_name = Some("example.test".to_owned());
    edit(&mut b);
    b.build().unwrap()
}

/// The preset's ClientHello, from the wire: one version, one suite, one group with its 1568-octet share, one scheme,
/// `psk_dhe_ke` alone, and neither `early_data`, `pre_shared_key` nor `signature_algorithms_cert`.
#[test]
fn the_preset_client_hello_offers_the_profile_and_nothing_else() {
    let hello = preset_client().take_output();
    let (suites, exts) = client_hello(&hello);
    assert_eq!(suites, [0x1302]);
    assert_eq!(
        extension(&exts, 43),
        Some(&[2, 3, 4][..]),
        "supported_versions"
    );
    assert_eq!(list16(extension(&exts, 10).unwrap()), [0x0202]);
    assert_eq!(list16(extension(&exts, 13).unwrap()), [0x0906]);
    let shares = extension(&exts, 51).unwrap();
    assert_eq!(&shares[..6], &[0x06, 0x24, 0x02, 0x02, 0x06, 0x20]);
    assert_eq!(shares.len(), 6 + 1568);
    assert_eq!(
        extension(&exts, 45),
        Some(&[1, 1][..]),
        "psk_key_exchange_modes"
    );
    for absent in [41, 42, 50, 23, 35, 65281] {
        assert!(extension(&exts, absent).is_none(), "extension {absent}");
    }
    let c = preset();
    assert!(c.is_cnsa2() && !c.resumption_active());
    assert!(!Config::builder().build().unwrap().is_cnsa2());
}

/// The preset client and the preset server, with and without a client certificate: TLS 1.3, `TLS_AES_256_GCM_SHA384`,
/// `MLKEM1024`, `mldsa87` both ways.
#[test]
fn the_presets_interoperate_with_mutual_authentication() {
    for mutual in [false, true] {
        let mut client = preset_client();
        client.set_client_credentials(vec![credential(SET, CLIENT_SEED)]);
        let mut cfg = preset_server();
        if mutual {
            cfg = cfg.require_client_certificate(Vec::new());
        }
        let (judge, seen) = Check::new(SET, CLIENT_SEED);
        let mut server = cfg
            .into_server(&mut *rng(2))
            .unwrap()
            .with_client_authenticator(Box::new(judge));
        pump(&mut client, &mut server).ok();
        assert!(client.is_established() && server.handshake().is_connected());
        assert_eq!(client.version(), Some(ProtocolVersion::Tls13));
        assert_eq!(client.cipher_suite(), Some(0x1302));
        assert_eq!(client.named_group(), Some(0x0202));
        assert_eq!(client.signature_scheme(), Some(SignatureScheme::MLDSA87));
        assert_eq!(
            server.handshake().client_signature_scheme(),
            mutual.then_some(SignatureScheme::MLDSA87)
        );
        assert_eq!(seen.lock().unwrap().len(), usize::from(mutual));
    }
    // The facade server runs the preset too.
    let mut client = preset_client();
    let mut server = Server::new(Some(preset_server()), None, rng(3)).unwrap();
    pump(&mut client, &mut server).ok();
    assert!(client.is_established() && server.is_established());
}

/// A server that cannot do the whole profile gets no connection from the preset client: another suite, another group
/// (hybrid included), another signature algorithm, or TLS 1.2.
#[test]
fn the_preset_client_fails_against_any_weaker_server() {
    let run = |edit: fn(&mut ServerConfig), mldsa: ParameterSet| {
        let mut cfg = ServerConfig {
            certificate_chain: chain(1),
            ..ServerConfig::default()
        };
        cfg.groups = vec![tlskit::tls13::NamedGroup(0x0202)];
        edit(&mut cfg);
        let mut client = preset_client();
        let mut server = Server::new(
            Some(ServerTls13::new(cfg, signer(mldsa, SERVER_SEED))),
            None,
            rng(2),
        )
        .unwrap();
        let r = pump(&mut client, &mut server);
        (r, client.is_established())
    };
    // The control: these settings otherwise connect.
    assert!(run(|_| {}, SET).1);
    for (what, edit, set) in [
        (
            "AES-128 only",
            (|c: &mut ServerConfig| c.cipher_suites = vec![tlskit::tls13::CipherSuite(0x1301)])
                as fn(&mut ServerConfig),
            SET,
        ),
        (
            "x25519 only",
            |c| c.groups = vec![tlskit::tls13::NamedGroup(0x001d)],
            SET,
        ),
        (
            "a hybrid only",
            |c| c.groups = vec![tlskit::tls13::NamedGroup(0x11ed)],
            SET,
        ),
        (
            "ML-KEM-768 only",
            |c| c.groups = vec![tlskit::tls13::NamedGroup(0x0201)],
            SET,
        ),
        ("an ML-DSA-65 key", |_| {}, ParameterSet::MlDsa65),
    ] {
        let (r, up) = run(edit, set);
        assert!(!up, "{what}");
        assert_eq!(
            r.server,
            Some(Error::Alert(Alert::HandshakeFailure)),
            "{what}"
        );
    }
    let mut c12 =
        tlskit::tls12_server::ServerConfig::new(vec![tlskit::tls12_server::Credential::ecdhe(
            chain(1),
            Box::new(ecdsa()),
        )]);
    c12.tls13_capable = false;
    let mut client = preset_client();
    let mut server = Server::<MlDsaSigner>::new(None, Some(c12), rng(4)).unwrap();
    let r = pump(&mut client, &mut server);
    assert!(!client.is_established());
    assert_eq!(r.server, Some(Error::Alert(Alert::ProtocolVersion)));
}

/// A certificate request the preset client cannot answer with ML-DSA-87 ends the handshake: an ECDSA credential for an
/// ECDSA request is not used, and no credential at all is not answered with an empty Certificate.
#[test]
fn the_preset_client_answers_a_certificate_request_with_ml_dsa_87_or_not_at_all() {
    let attempt = |schemes: &[SignatureScheme], credentials: Vec<ClientCredential>| {
        let mut client = preset_client();
        client.set_client_credentials(credentials);
        let mut request = ClientAuthConfig::optional();
        request.signature_algorithms = schemes.to_vec();
        let cfg = ServerConfig {
            certificate_chain: chain(1),
            groups: vec![tlskit::tls13::NamedGroup(0x0202)],
            client_auth: Some(request),
            ..ServerConfig::default()
        };
        let mut server = ServerTls13::new(cfg, signer(SET, SERVER_SEED))
            .into_server(&mut *rng(2))
            .unwrap()
            .with_client_authenticator(Box::new(Accept));
        let r = pump(&mut client, &mut server);
        (r.client, client.client_signature_scheme())
    };
    for with_ecdsa in [false, true] {
        for schemes in [
            &[SignatureScheme::ECDSA_SECP256R1_SHA256][..],
            &[
                SignatureScheme::ECDSA_SECP256R1_SHA256,
                SignatureScheme::MLDSA87,
            ],
        ] {
            let credentials = if with_ecdsa {
                vec![ClientCredential::new(chain(2), Box::new(ecdsa()))]
            } else {
                Vec::new()
            };
            assert_eq!(
                attempt(schemes, credentials),
                (Some(Error::Alert(Alert::HandshakeFailure)), None),
                "{with_ecdsa} {schemes:?}"
            );
        }
    }
    assert_eq!(
        attempt(
            &[SignatureScheme::MLDSA87],
            vec![credential(SET, CLIENT_SEED)]
        ),
        (None, Some(SignatureScheme::MLDSA87))
    );
}

/// What a client must have to get a preset server's ServerHello, and what the server does with more than that.
#[test]
fn the_preset_server_accepts_only_the_profile() {
    let run = |config: Config| {
        let mut client = Client::new(config, rng(1), Accept).unwrap();
        let mut server = Server::new(Some(preset_server()), None, rng(2)).unwrap();
        let r = pump(&mut client, &mut server);
        (r, client.is_established(), client.named_group())
    };
    for (what, config) in [
        ("no AES-256", lists(|b| b.cipher_suites = vec![0x1301])),
        ("no ML-KEM-1024", lists(|b| b.groups = vec![0x001d, 0x11ed])),
        (
            "no ML-DSA-87",
            lists(|b| b.signature_schemes = vec![SignatureScheme::MLDSA65]),
        ),
    ] {
        let (r, up, _) = run(config);
        assert!(!up, "{what}");
        assert_eq!(
            r.server,
            Some(Error::Alert(Alert::HandshakeFailure)),
            "{what}"
        );
    }
    // A client that prefers weaker things but can do the profile is moved to it, by a HelloRetryRequest.
    let (r, up, group) = run(lists(|b| {
        b.cipher_suites = vec![0x1301, 0x1302];
        b.groups = vec![0x001d, 0x0202];
        b.signature_schemes = vec![
            SignatureScheme::ECDSA_SECP256R1_SHA256,
            SignatureScheme::MLDSA87,
        ];
    }));
    r.ok();
    assert!(up);
    assert_eq!(group, Some(0x0202));
}

/// A client that offers early data is refused: `early_data` has no place in a CNSA 2.0 handshake (section 12).
#[test]
fn the_preset_server_aborts_a_client_hello_with_early_data() {
    let psk = ExternalPsk::new(b"id", &[9; 48], KdfHash::Sha384)
        .unwrap()
        .with_early_data(EarlyDataParams {
            max_early_data_size: 100,
            suite: 0x1302,
            alpn: None,
        })
        .unwrap();
    // `new_with_psks` takes classical secrets only, so the hello lists ML-KEM-1024 and shares x25519; the server
    // refuses the extension before it looks at the group.
    let cfg = tlskit::tls13::Config {
        cipher_suites: vec![tlskit::tls13::CipherSuite(0x1302)],
        supported_groups: vec![0x001d, 0x0202],
        key_share_groups: vec![tlskit::tls13::NamedGroup(0x001d)],
        signature_algorithms: vec![0x0906],
        ..tlskit::tls13::Config::default()
    };
    let mut inputs = tlskit::tls13::ClientInputs::from_random(&mut *rng(5), &[], false).unwrap();
    inputs.x25519_secret = Some([4; 32]);
    let mut client = tlskit::tls13::Client::new_with_psks(
        cfg,
        inputs,
        Accept,
        tlskit::tls13::ResumeConfig::off(),
        tlskit::tls13::PskConfig {
            external: vec![psk],
            early_data: true,
            ..tlskit::tls13::PskConfig::default()
        },
    )
    .unwrap();
    let hello = client.take_output();
    assert!(extension(&client_hello(&hello).1, 42).is_some());
    let mut server = preset_server().into_server(&mut *rng(2)).unwrap();
    assert_eq!(
        server.handle_input(&hello),
        Err(Error::Alert(Alert::IllegalParameter))
    );
}

/// Everything that could be changed after the preset was made is refused.
#[test]
fn a_later_call_cannot_weaken_the_preset_server() {
    // The constructor.
    assert!(ServerTls13::cnsa2(chain(1), signer(ParameterSet::MlDsa65, 1)).is_err());
    assert!(ServerTls13::cnsa2(Vec::new(), signer(SET, 1)).is_err());
    assert!(ServerTls13::cnsa2(chain(1), ecdsa()).is_err());
    assert!(
        ServerTls13::cnsa2_with_credentials(vec![
            ServerCredential::new(chain(1), signer(SET, 1)).with_raw_public_key(vec![1])
        ])
        .is_err()
    );
    assert!(ServerTls13::<MlDsaSigner>::cnsa2_with_credentials(Vec::new()).is_err());
    // No TLS 1.2 beside it.
    let c12 =
        tlskit::tls12_server::ServerConfig::new(vec![tlskit::tls12_server::Credential::ecdhe(
            chain(1),
            Box::new(ecdsa()),
        )]);
    assert!(Server::new(Some(preset_server()), Some(c12), rng(2)).is_err());
    // Early data and psk_ke: refused at once.
    let engine = || preset_server().into_server(&mut *rng(2)).unwrap();
    assert!(
        engine()
            .with_early_data(EarlyDataPolicy::new(
                100,
                ReplayDefence::ClientHelloRecording(Box::new(Replays(ReplayState::new(
                    1000, 8, 0
                ))))
            ))
            .is_err()
    );
    let mut r = Resumption13::new(
        TicketKey::new([1; 32]),
        Box::new(tlskit::tls::FailClosedRandom::new(rng(9)).0),
    );
    r.allow_psk_ke = true;
    assert!(engine().with_resumption(r).is_err());
    // An external PSK: the connection fails at the first octet.
    let mut store = MemoryPskStore::new();
    store.insert(ExternalPsk::new(b"id", &[9; 48], KdfHash::Sha384).unwrap());
    let mut server = engine().with_external_psks(ExternalPskConfig::new(Box::new(store)));
    let mut client = preset_client();
    let r = pump(&mut client, &mut server);
    assert_eq!(r.server, Some(Error::Alert(Alert::InternalError)));
    assert!(!client.is_established());
    // The client certificate request of the preset requires one and lists ML-DSA-87 alone.
    let request = tlskit::cnsa2::client_auth_request();
    assert_eq!(request.mode, ClientAuthMode::Required);
    assert_eq!(request.signature_algorithms, [SignatureScheme::MLDSA87]);
    let mut client = preset_client();
    client.set_client_credentials(vec![credential(SET, CLIENT_SEED)]);
    let mut server = preset_server()
        .require_client_certificate(Vec::new())
        .into_server(&mut *rng(2))
        .unwrap()
        .with_client_authenticator(Box::new(Accept));
    pump(&mut client, &mut server).ok();
    // A client outside the preset that has no certificate is refused by the server.
    let mut lenient = Client::new(lists(|_| {}), rng(1), Accept).unwrap();
    let mut server = preset_server()
        .require_client_certificate(Vec::new())
        .into_server(&mut *rng(2))
        .unwrap()
        .with_client_authenticator(Box::new(Accept));
    assert_eq!(
        pump(&mut lenient, &mut server).server,
        Some(Error::Alert(Alert::CertificateRequired))
    );
}

struct Replays(ReplayState);

impl tlskit::tls13_server_resume::AntiReplay for Replays {
    fn record(&mut self, q: &tlskit::tls13_server_resume::ReplayQuery<'_>) -> bool {
        self.0.record(q)
    }
}

// ---- resumption ---------------------------------------------------------------------------------------------------

struct Store(Mutex<MemorySessionStore>);

impl SharedSessionStore for Store {
    fn with(&self, f: &mut dyn FnMut(&mut dyn SessionStore)) -> bool {
        f(&mut *self.0.lock().unwrap());
        true
    }
}

fn store() -> (Arc<Store>, SessionStoreHandle) {
    let s = Arc::new(Store(Mutex::new(MemorySessionStore::new(
        8,
        Policy12::default(),
    ))));
    (s.clone(), SessionStoreHandle::shared(s))
}

const NOW: u64 = 1_000_000;

fn tickets(key: u8) -> Resumption13 {
    let mut r = Resumption13::new(
        TicketKey::new([key; 32]),
        Box::new(tlskit::tls::FailClosedRandom::new(rng(77)).0),
    );
    r.now_ms = NOW;
    r
}

/// One connection of a client with a store against a server engine with tickets: (resumed, group, offered a PSK).
fn connect(
    config: Config,
    server: tlskit::tls13_server::Server<MlDsaSigner>,
) -> (bool, Option<u16>, bool) {
    let mut client = Client::new_at(config, rng(1), Accept, NOW).unwrap();
    let mut server = server;
    server.set_time(NOW);
    let run = pump(&mut client, &mut server);
    run.ok();
    assert!(client.is_established());
    assert_eq!(client.resumed(), server.handshake().is_resumed());
    let offered = extension(&client_hello(&run.from_client).1, 41).is_some();
    (client.resumed(), client.named_group(), offered)
}

fn preset_resuming(handle: SessionStoreHandle) -> Config {
    let mut p = Config::cnsa2();
    p.server_name = Some("example.test".to_owned());
    p.session_store = Some(handle);
    p.build().unwrap()
}

fn lists_resuming(handle: SessionStoreHandle) -> Config {
    lists(|b| {
        b.resumption = true;
        b.session_store = Some(handle);
    })
}

fn preset_engine(key: u8) -> tlskit::tls13_server::Server<MlDsaSigner> {
    preset_server()
        .into_server(&mut *rng(2))
        .unwrap()
        .with_resumption(tickets(key))
        .unwrap()
}

fn plain_engine(key: u8) -> tlskit::tls13_server::Server<MlDsaSigner> {
    let cfg = ServerConfig {
        certificate_chain: chain(1),
        cipher_suites: vec![tlskit::tls13::CipherSuite(0x1302)],
        groups: vec![tlskit::tls13::NamedGroup(0x0202)],
        ..ServerConfig::default()
    };
    ServerTls13::new(cfg, signer(SET, SERVER_SEED))
        .into_server(&mut *rng(2))
        .unwrap()
        .with_resumption(tickets(key))
        .unwrap()
}

/// The preset resumes its own tickets with a fresh ML-KEM-1024 exchange.
#[test]
fn a_preset_session_resumes_with_ml_kem_1024() {
    let (_, handle) = store();
    assert_eq!(
        connect(preset_resuming(handle.clone()), preset_engine(1)),
        (false, Some(0x0202), false)
    );
    assert_eq!(
        connect(preset_resuming(handle), preset_engine(1)),
        (true, Some(0x0202), true)
    );
}

/// A ticket a connection outside the preset received is not offered by the preset client, although everything it
/// negotiated was in the profile.
#[test]
fn the_preset_client_offers_only_tickets_a_preset_connection_received() {
    let (_, handle) = store();
    connect(lists_resuming(handle.clone()), plain_engine(1));
    // The control: such a ticket resumes outside the preset.
    assert!(connect(lists_resuming(handle.clone()), plain_engine(1)).0);
    assert_eq!(
        connect(preset_resuming(handle), plain_engine(1)),
        (false, Some(0x0202), false)
    );
}

/// A preset server opens no ticket another server sealed under the same key, and one that requires a client
/// certificate opens none of a preset server that did not.
#[test]
fn the_preset_server_opens_only_its_own_tickets() {
    let (_, handle) = store();
    connect(lists_resuming(handle.clone()), plain_engine(1));
    let (resumed, _, offered) = connect(lists_resuming(handle.clone()), preset_engine(1));
    assert!(offered && !resumed);
    // The same ticket flow within the preset server resumes.
    assert!(connect(lists_resuming(handle.clone()), preset_engine(1)).0);

    let requiring = || {
        preset_server()
            .require_client_certificate(Vec::new())
            .into_server(&mut *rng(2))
            .unwrap()
            .with_client_authenticator(Box::new(Accept))
            .with_resumption(tickets(1))
            .unwrap()
    };
    let mut client = Client::new_at(lists_resuming(handle), rng(1), Accept, NOW).unwrap();
    client.set_client_credentials(vec![credential(SET, CLIENT_SEED)]);
    let mut server = requiring();
    server.set_time(NOW);
    pump(&mut client, &mut server).ok();
    assert!(!server.handshake().is_resumed());
    assert_eq!(
        server.handshake().client_signature_scheme(),
        Some(SignatureScheme::MLDSA87)
    );
}

/// A server that advertises early data in a ticket is not a CNSA 2.0 server: the preset client aborts.
#[test]
fn the_preset_client_aborts_a_ticket_that_offers_early_data() {
    let mut engine = plain_engine(1)
        .with_early_data(EarlyDataPolicy::new(
            100,
            ReplayDefence::ClientHelloRecording(Box::new(Replays(ReplayState::new(100_000, 8, 0)))),
        ))
        .unwrap();
    let (_, handle) = store();
    let mut client = Client::new_at(preset_resuming(handle), rng(1), Accept, NOW).unwrap();
    engine.set_time(NOW);
    let run = pump(&mut client, &mut engine);
    assert_eq!(run.client, Some(Error::Alert(Alert::IllegalParameter)));
}

// ---- DTLS 1.3 -----------------------------------------------------------------------------------------------------

fn dtls_client() -> DtlsClient<Check> {
    let mut c = DtlsClientConfig::cnsa2();
    c.server_name = Some("example.test".to_owned());
    DtlsClient::new_cnsa2(c, rng(31), Check::new(SET, SERVER_SEED).0, 0).unwrap()
}

fn dtls_server() -> DtlsServer<MlDsaSigner> {
    let c = DtlsServerConfig::cnsa2(chain(1), b"192.0.2.1:4433".to_vec(), [7; 32]);
    DtlsServer::new_cnsa2(c, rng(32), signer(SET, SERVER_SEED)).unwrap()
}

/// The DTLS 1.3 presets, with mutual authentication: the hello (fragmented, it carries a 1568-octet share) offers the
/// profile alone, and both sides agree on it.
#[test]
fn the_dtls13_presets_interoperate_and_offer_only_the_profile() {
    let mut client = dtls_client();
    client.set_client_credentials(vec![credential(SET, CLIENT_SEED)]);
    let (judge, seen) = Check::new(SET, CLIENT_SEED);
    let mut server =
        dtls_server().with_client_auth(tlskit::cnsa2::client_auth_request(), Box::new(judge));
    let run = drive(&mut client, &mut server, 0);
    assert!(
        client.is_established() && server.is_established(),
        "{:?} {:?}",
        run.client,
        run.server
    );
    assert_eq!(client.cipher_suite().map(|s| s.0), Some(0x1302));
    assert_eq!(server.client_signature_scheme(), Some(0x0906));
    assert_eq!(seen.lock().unwrap().len(), 1);
    assert!(run.longest() <= 1200);

    // Reassemble the first ClientHello from its plaintext fragments.
    let mut body = Vec::new();
    for (_, d) in run.sent.iter().filter(|(c, d)| *c && d[0] == 22) {
        let f = &d[13..];
        if f[0] == 1 && f[4..6] == [0, 0] {
            let off = usize::from(f[6]) << 16 | usize::from(f[7]) << 8 | usize::from(f[8]);
            assert_eq!(off, body.len(), "in order");
            body.extend_from_slice(&f[12..]);
        }
    }
    assert!(body.len() > 1568);
    let (suites, exts) = hello_body(&body, true);
    assert_eq!(suites, [0x1302]);
    assert_eq!(extension(&exts, 43), Some(&[2, 0xfe, 0xfc][..]));
    assert_eq!(list16(extension(&exts, 10).unwrap()), [0x0202]);
    assert_eq!(list16(extension(&exts, 13).unwrap()), [0x0906]);
    assert_eq!(&extension(&exts, 51).unwrap()[2..4], &[0x02, 0x02]);
    for absent in [41, 42, 23, 65281] {
        assert!(extension(&exts, absent).is_none(), "extension {absent}");
    }
}

/// The DTLS presets refuse weaker peers and later calls that would weaken them.
#[test]
fn the_dtls13_presets_fail_closed() {
    // A server that is not of the profile.
    let mut client = dtls_client();
    let sc = DtlsServerConfig::new(chain(1), b"192.0.2.1:4433".to_vec(), [7; 32]);
    let mut server = DtlsServer::new(sc, rng(2), signer(SET, SERVER_SEED)).unwrap();
    let run = drive(&mut client, &mut server, 0);
    assert_eq!(run.server, Some(Error::Alert(Alert::HandshakeFailure)));
    // A client that is not.
    let mut client = DtlsClient::new(DtlsClientConfig::default(), rng(3), Accept, 0).unwrap();
    let mut server = dtls_server();
    let run = drive(&mut client, &mut server, 0);
    assert_eq!(run.server, Some(Error::Alert(Alert::HandshakeFailure)));

    // The constructor.
    let c = DtlsServerConfig::cnsa2(chain(1), vec![1], [7; 32]);
    assert!(DtlsServer::new_cnsa2(c.clone(), rng(2), ecdsa()).is_err());
    assert!(DtlsServer::new_cnsa2(c, rng(2), signer(ParameterSet::MlDsa65, 1)).is_err());

    let refused = |server: DtlsServer<MlDsaSigner>| {
        let mut client = dtls_client();
        client.set_client_credentials(vec![credential(SET, CLIENT_SEED)]);
        let mut server = server;
        let run = drive(&mut client, &mut server, 0);
        assert!(!client.is_established() && !server.is_established());
        assert_eq!(run.server, Some(Error::Alert(Alert::InternalError)));
    };
    // PSKs that would replace the certificate, `psk_ke` and early data.
    let external = |edit: fn(&mut ExternalPskConfig)| {
        let mut x = ExternalPskConfig::new(Box::new(psk_store(&[9; 48])));
        edit(&mut x);
        ServerPsk {
            external: Some(x),
            ..ServerPsk::default()
        }
    };
    refused(dtls_server().with_psks(external(|_| {})));
    refused(dtls_server().with_psks(external(|x| x.psk_only = true)));
    let mut ke = tickets(1);
    ke.allow_psk_ke = true;
    refused(dtls_server().with_psks(ServerPsk {
        resumption: Some(ke),
        ..ServerPsk::default()
    }));
    refused(dtls_server().with_psks(ServerPsk {
        early_data: Some(EarlyDataPolicy::new(
            100,
            ReplayDefence::ClientHelloRecording(Box::new(Replays(ReplayState::new(1000, 8, 0)))),
        )),
        ..ServerPsk::default()
    }));
    let mut optional = tlskit::cnsa2::client_auth_request();
    optional.mode = ClientAuthMode::Optional;
    refused(dtls_server().with_client_auth(optional, Box::new(Accept)));
    let mut ecdsa_too = tlskit::cnsa2::client_auth_request();
    ecdsa_too
        .signature_algorithms
        .push(SignatureScheme::ECDSA_SECP256R1_SHA256);
    refused(dtls_server().with_client_auth(ecdsa_too, Box::new(Accept)));

    // The client: an ECDSA request is not answered, nor is an empty Certificate allowed by a later call.
    let request = |scheme| {
        let mut q = ClientAuthConfig::optional();
        q.signature_algorithms = vec![scheme];
        q
    };
    let lists_server = |scheme| {
        let mut sc = DtlsServerConfig::new(chain(1), b"192.0.2.1:4433".to_vec(), [7; 32]);
        sc.cipher_suites = vec![tlskit::tls13::CipherSuite(0x1302)];
        sc.groups = vec![tlskit::tls13::NamedGroup(0x0202)];
        DtlsServer::new(sc, rng(2), signer(SET, SERVER_SEED))
            .unwrap()
            .with_client_auth(request(scheme), Box::new(Accept))
    };
    let mut client = dtls_client();
    client.set_client_credentials(vec![ClientCredential::new(chain(2), Box::new(ecdsa()))]);
    let mut server = lists_server(SignatureScheme::ECDSA_SECP256R1_SHA256);
    let run = drive(&mut client, &mut server, 0);
    assert_eq!(run.client, Some(Error::Alert(Alert::HandshakeFailure)));

    let mut client = dtls_client();
    let mut server = lists_server(SignatureScheme::MLDSA87);
    let run = drive(&mut client, &mut server, 0);
    assert_eq!(run.client, Some(Error::Alert(Alert::HandshakeFailure)));

    let mut client = dtls_client();
    client.set_certificate_request_policy(CertificateRequestPolicy::SendEmptyCertificate);
    let mut server = lists_server(SignatureScheme::MLDSA87);
    let run = drive(&mut client, &mut server, 0);
    assert_eq!(run.client, Some(Error::Alert(Alert::InternalError)));
    assert!(!client.is_established());
}

/// A DTLS client that offers early data to the preset server is refused.
#[test]
fn the_dtls13_preset_server_aborts_a_client_hello_with_early_data() {
    let psk = ExternalPsk::new(b"id", &[9; 48], KdfHash::Sha384)
        .unwrap()
        .with_early_data(EarlyDataParams {
            max_early_data_size: 100,
            suite: 0x1302,
            alpn: None,
        })
        .unwrap();
    let cc = DtlsClientConfig {
        cipher_suites: vec![tlskit::tls13::CipherSuite(0x1302)],
        groups: vec![tlskit::tls13::NamedGroup(0x0202)],
        signature_algorithms: vec![0x0906],
        ..DtlsClientConfig::default()
    };
    let offer = PskOffer {
        external: vec![psk],
        early_data: true,
        ..PskOffer::default()
    };
    let mut client = DtlsClient::new_with_psks(cc, rng(3), Accept, 0, offer).unwrap();
    let mut server = dtls_server();
    let run = drive(&mut client, &mut server, 0);
    assert_eq!(run.server, Some(Error::Alert(Alert::IllegalParameter)));
}

// ---- an external PSK beside certificates (RFC 9973) ----------------------------------------------------------------

fn psk_store(secret: &[u8]) -> MemoryPskStore {
    let mut store = MemoryPskStore::new();
    store.insert(ExternalPsk::new(b"gateway-7", secret, KdfHash::Sha384).unwrap());
    store
}

fn beside_certificates(secret: &[u8]) -> ExternalPskConfig {
    ExternalPskConfig::with_certificate(Box::new(psk_store(secret)))
}

fn preset_with_psk(secret: &[u8]) -> Config {
    let mut p = Config::cnsa2();
    p.server_name = Some("example.test".to_owned());
    p.external_psks_with_certificate =
        vec![ExternalPsk::new(b"gateway-7", secret, KdfHash::Sha384).unwrap()];
    p.build().unwrap()
}

/// The presets with an external PSK: certificates both ways, ML-KEM-1024 with `psk_dhe_ke` alone, and the profile's
/// terms for the PSK (draft section 9) held on both sides, over TLS 1.3 and DTLS 1.3.
#[test]
fn an_external_psk_beside_certificates_rfc_9973() {
    let mut client = Client::new(
        preset_with_psk(&[9; 32]),
        rng(1),
        Check::new(SET, SERVER_SEED).0,
    )
    .unwrap();
    client.set_client_credentials(vec![credential(SET, CLIENT_SEED)]);
    let (judge, seen) = Check::new(SET, CLIENT_SEED);
    let mut server = preset_server()
        .require_client_certificate(Vec::new())
        .into_server(&mut *rng(2))
        .unwrap()
        .with_client_authenticator(Box::new(judge))
        .with_external_psks(beside_certificates(&[9; 32]));
    let run = pump(&mut client, &mut server);
    run.ok();
    assert!(client.is_established() && server.handshake().is_connected());
    assert!(client.external_psk_with_certificate());
    assert!(server.handshake().external_psk_with_certificate());
    assert!(!client.resumed() && !server.handshake().is_resumed());
    assert_eq!(client.named_group(), Some(0x0202));
    assert_eq!(client.signature_scheme(), Some(SignatureScheme::MLDSA87));
    assert_eq!(seen.lock().unwrap().len(), 1, "the client certificate");
    let (_, exts) = client_hello(&run.from_client);
    assert_eq!(extension(&exts, 33), Some(&[][..]));
    assert_eq!(extension(&exts, 45), Some(&[1, 1][..]), "psk_dhe_ke alone");
    assert_eq!(exts.last().unwrap().0, 41);

    // The client: a PSK below 256 bits or with SHA-256 is not a configuration.
    for (secret, hash) in [(&[9; 31][..], KdfHash::Sha384), (&[9; 48], KdfHash::Sha256)] {
        let mut p = Config::cnsa2();
        p.server_name = Some("example.test".to_owned());
        p.external_psks_with_certificate = vec![ExternalPsk::new(b"a", secret, hash).unwrap()];
        assert!(matches!(
            p.build(),
            Err(tlskit::tls::ConfigError::ExternalPsk(_))
        ));
    }
    // The server: it does not select a short one, which a lax client can offer.
    let lax = |secret: &[u8]| {
        let secret = secret.to_vec();
        lists(|b| {
            b.external_psks_with_certificate =
                vec![ExternalPsk::new(b"gateway-7", &secret, KdfHash::Sha384).unwrap()];
        })
    };
    for (secret, ok) in [(&[9; 32][..], true), (&[9; 31], false)] {
        let mut client = Client::new(lax(secret), rng(1), Accept).unwrap();
        let mut server = preset_server()
            .into_server(&mut *rng(2))
            .unwrap()
            .with_external_psks(beside_certificates(secret));
        let run = pump(&mut client, &mut server);
        assert_eq!(client.is_established(), ok);
        assert_eq!(
            run.server,
            (!ok).then_some(Error::Alert(Alert::UnknownPskIdentity))
        );
    }
    // A preset server that requires the PSK takes no connection without it.
    let mut client = preset_client();
    let mut server = preset_server()
        .into_server(&mut *rng(2))
        .unwrap()
        .with_external_psks(beside_certificates(&[9; 32]));
    assert_eq!(
        pump(&mut client, &mut server).server,
        Some(Error::Alert(Alert::HandshakeFailure))
    );

    // DTLS 1.3.
    let offer = |secret: &[u8]| PskOffer {
        external: vec![ExternalPsk::new(b"gateway-7", secret, KdfHash::Sha384).unwrap()],
        with_certificate: true,
        ..PskOffer::default()
    };
    let start = |offer| {
        let mut c = DtlsClientConfig::cnsa2();
        c.server_name = Some("example.test".to_owned());
        DtlsClient::new_cnsa2_with_psks(c, rng(31), Check::new(SET, SERVER_SEED).0, 0, offer)
    };
    let server_psk = |secret: &[u8]| ServerPsk {
        external: Some(beside_certificates(secret)),
        ..ServerPsk::default()
    };
    let mut client = start(offer(&[9; 32])).unwrap();
    client.set_client_credentials(vec![credential(SET, CLIENT_SEED)]);
    let (judge, seen) = Check::new(SET, CLIENT_SEED);
    let mut server = dtls_server()
        .with_psks(server_psk(&[9; 32]))
        .with_client_auth(tlskit::cnsa2::client_auth_request(), Box::new(judge));
    let run = drive(&mut client, &mut server, 0);
    assert!(
        client.is_established() && server.is_established(),
        "{:?} {:?}",
        run.client,
        run.server
    );
    assert!(client.external_psk_with_certificate() && server.external_psk_with_certificate());
    assert_eq!(seen.lock().unwrap().len(), 1);
    assert!(client.take_tickets().is_empty());

    assert!(start(offer(&[9; 31])).is_err());
    let mut alone = offer(&[9; 32]);
    alone.with_certificate = false;
    assert!(
        start(alone).is_err(),
        "an external PSK without certificates"
    );
    let mut client = dtls_client();
    let mut server = dtls_server().with_psks(server_psk(&[9; 32]));
    assert_eq!(
        drive(&mut client, &mut server, 0).server,
        Some(Error::Alert(Alert::HandshakeFailure))
    );
    // The preset server's own floor, against a client outside the preset.
    let cc = DtlsClientConfig {
        cipher_suites: vec![tlskit::tls13::CipherSuite(0x1302)],
        groups: vec![tlskit::tls13::NamedGroup(0x0202)],
        signature_algorithms: vec![0x0906],
        ..DtlsClientConfig::default()
    };
    let mut client = DtlsClient::new_with_psks(cc, rng(3), Accept, 0, offer(&[9; 31])).unwrap();
    let mut server = dtls_server().with_psks(server_psk(&[9; 31]));
    assert_eq!(
        drive(&mut client, &mut server, 0).server,
        Some(Error::Alert(Alert::UnknownPskIdentity))
    );
}

// ---- resumption over DTLS 1.3 --------------------------------------------------------------------------------------

/// A connection that offers a ticket happens some seconds after the one that received it.
const LATER: u64 = NOW + 10_000;

fn dtls_resuming(offer: PskOffer) -> DtlsClient<Check> {
    let now = if offer.ticket.is_some() { LATER } else { NOW };
    let mut c = DtlsClientConfig::cnsa2();
    c.server_name = Some("example.test".to_owned());
    DtlsClient::new_cnsa2_with_psks(c, rng(31), Check::new(SET, SERVER_SEED).0, now, offer).unwrap()
}

fn offering(ticket: Option<tlskit::resume::Ticket13>) -> PskOffer {
    PskOffer {
        ticket,
        request_tickets: true,
        ..PskOffer::default()
    }
}

fn dtls_ticket_server(key: u8) -> DtlsServer<MlDsaSigner> {
    dtls_server().with_psks(ServerPsk {
        resumption: Some(tickets(key)),
        ..ServerPsk::default()
    })
}

/// A server outside the preset with the profile's lists and tickets.
fn dtls_plain_ticket_server(key: u8) -> DtlsServer<MlDsaSigner> {
    let mut sc = DtlsServerConfig::new(chain(1), b"192.0.2.1:4433".to_vec(), [7; 32]);
    sc.cipher_suites = vec![tlskit::tls13::CipherSuite(0x1302)];
    sc.groups = vec![tlskit::tls13::NamedGroup(0x0202)];
    DtlsServer::new(sc, rng(32), signer(SET, SERVER_SEED))
        .unwrap()
        .with_psks(ServerPsk {
            resumption: Some(tickets(key)),
            ..ServerPsk::default()
        })
}

/// A client outside the preset with the profile's lists.
fn dtls_lists_client(offer: PskOffer) -> DtlsClient<Accept> {
    let now = if offer.ticket.is_some() { LATER } else { NOW };
    let cc = DtlsClientConfig {
        cipher_suites: vec![tlskit::tls13::CipherSuite(0x1302)],
        groups: vec![tlskit::tls13::NamedGroup(0x0202)],
        signature_algorithms: vec![0x0906],
        server_name: Some("example.test".to_owned()),
        ..DtlsClientConfig::default()
    };
    DtlsClient::new_with_psks(cc, rng(3), Accept, now, offer).unwrap()
}

/// Connects and returns (resumed, the first ticket).
fn dtls_connect<A: tlskit::auth::Authenticator>(
    mut client: DtlsClient<A>,
    mut server: DtlsServer<MlDsaSigner>,
    now: u64,
) -> (bool, Option<tlskit::resume::Ticket13>) {
    let run = drive_at(&mut client, &mut server, 0, now);
    assert!(
        client.is_established() && server.is_established(),
        "{:?} {:?}",
        run.client,
        run.server
    );
    // The ticket follows the handshake.
    drive_at(&mut client, &mut server, 0, run.now);
    assert_eq!(client.psk_accepted(), server.psk_used());
    (
        client.psk_accepted(),
        client.take_tickets().into_iter().next(),
    )
}

/// A preset ticket stays with the transport it was received on: a DTLS preset client offers no ticket a TLS preset
/// connection received, and the other way round.
#[test]
fn a_preset_ticket_stays_with_its_transport() {
    // TLS to DTLS.
    let (kept, handle) = store();
    connect(preset_resuming(handle), preset_engine(1));
    let over_tls = kept
        .0
        .lock()
        .unwrap()
        .take("example.test", NOW)
        .expect("a ticket");
    // The ClientHello spans datagrams: all of them are counted.
    let hello = |offer| {
        let mut c = dtls_resuming(offer);
        std::iter::from_fn(|| c.transmit())
            .map(|d| d.len())
            .sum::<usize>()
    };
    assert_eq!(
        hello(offering(Some(over_tls))),
        hello(offering(None)),
        "no pre_shared_key"
    );
    // DTLS to TLS.
    let (_, over_dtls) = dtls_connect(dtls_resuming(offering(None)), dtls_ticket_server(1), NOW);
    let (kept, handle) = store();
    kept.0
        .lock()
        .unwrap()
        .insert(over_dtls.expect("a ticket"), NOW);
    // Read after it was received: an age below zero would drop it for another reason.
    let mut client = Client::new_at(preset_resuming(handle), rng(1), Accept, LATER).unwrap();
    let mut server = preset_engine(1);
    server.set_time(LATER);
    let run = pump(&mut client, &mut server);
    run.ok();
    assert!(extension(&client_hello(&run.from_client).1, 41).is_none());
}

/// The DTLS presets resume their own tickets with a fresh ML-KEM-1024 exchange, offer no ticket anything else received,
/// open no ticket anything else sealed, and take neither early data nor `psk_ke`.
#[test]
fn a_dtls13_preset_session_resumes() {
    let (resumed, ticket) = dtls_connect(dtls_resuming(offering(None)), dtls_ticket_server(1), NOW);
    assert!(!resumed);
    let ticket = ticket.expect("a ticket");
    let mut client = dtls_resuming(offering(Some(ticket)));
    let mut server = dtls_ticket_server(1);
    let run = drive_at(&mut client, &mut server, 0, LATER);
    assert!(
        client.is_established() && server.is_established(),
        "{run:?}"
    );
    assert!(client.psk_accepted() && server.psk_used());
    assert!(!client.external_psk_with_certificate());
    assert_eq!(client.cipher_suite().map(|s| s.0), Some(0x1302));
    assert!(
        run.octets(true) > 1568 && run.octets(false) > 1568,
        "ML-KEM"
    );

    // A ticket a connection outside the preset received, although all it negotiated was in the profile: not offered.
    let (_, plain) = dtls_connect(
        dtls_lists_client(offering(None)),
        dtls_plain_ticket_server(1),
        NOW,
    );
    // The control: it resumes outside the preset.
    let (resumed, again) = dtls_connect(
        dtls_lists_client(offering(plain)),
        dtls_plain_ticket_server(1),
        LATER,
    );
    assert!(resumed);
    let (resumed, _) = dtls_connect(
        dtls_resuming(offering(again)),
        dtls_plain_ticket_server(1),
        LATER,
    );
    assert!(!resumed);
    // Nor a ticket of a TLS preset connection.
    let (s, handle) = store();
    connect(preset_resuming(handle), preset_engine(1));
    let tls_ticket =
        s.0.lock()
            .unwrap()
            .take("example.test", NOW)
            .expect("stored");
    let (resumed, _) = dtls_connect(
        dtls_resuming(offering(Some(tls_ticket))),
        dtls_ticket_server(1),
        LATER,
    );
    assert!(!resumed);

    // A preset server opens no ticket another server sealed under its key.
    let (_, plain) = dtls_connect(
        dtls_lists_client(offering(None)),
        dtls_plain_ticket_server(1),
        NOW,
    );
    let (resumed, _) = dtls_connect(
        dtls_lists_client(offering(plain)),
        dtls_ticket_server(1),
        LATER,
    );
    assert!(!resumed);
    // One that requires a client certificate opens none of a preset server that did not.
    let (_, anonymous) = dtls_connect(dtls_resuming(offering(None)), dtls_ticket_server(1), NOW);
    let mut client = dtls_resuming(offering(anonymous));
    client.set_client_credentials(vec![credential(SET, CLIENT_SEED)]);
    let mut server = dtls_ticket_server(1)
        .with_client_auth(tlskit::cnsa2::client_auth_request(), Box::new(Accept));
    let run = drive_at(&mut client, &mut server, 0, LATER);
    assert!(
        client.is_established() && server.is_established(),
        "{run:?}"
    );
    assert!(!server.psk_used());
    assert_eq!(server.client_signature_scheme(), Some(0x0906));

    // What the client refuses to offer.
    for offer in [
        PskOffer {
            early_data: true,
            ..PskOffer::default()
        },
        PskOffer {
            allow_psk_ke: true,
            ..PskOffer::default()
        },
    ] {
        let mut c = DtlsClientConfig::cnsa2();
        c.server_name = Some("example.test".to_owned());
        assert!(DtlsClient::new_cnsa2_with_psks(c, rng(31), Accept, NOW, offer).is_err());
    }
}

/// Section 5 of the profile: an implementation that must also reach peers outside it still lists the profile's
/// algorithms first and uses them when the peer can. No preset does that; an ordinary configuration does, by its order.
#[test]
fn a_configuration_that_lists_the_profile_first_prefers_it_and_still_reaches_others() {
    let preferring = || {
        lists(|b| {
            b.cipher_suites = vec![0x1302, 0x1301];
            b.groups = vec![0x0202, 0x001d];
            b.signature_schemes = vec![
                SignatureScheme::MLDSA87,
                SignatureScheme::ECDSA_SECP256R1_SHA256,
            ];
        })
    };
    let hello = Client::new(preferring(), rng(1), Accept)
        .unwrap()
        .take_output();
    let (suites, exts) = client_hello(&hello);
    assert_eq!(suites[0], 0x1302);
    assert_eq!(list16(extension(&exts, 10).unwrap())[0], 0x0202);
    assert_eq!(list16(extension(&exts, 13).unwrap())[0], 0x0906);
    assert_eq!(&extension(&exts, 51).unwrap()[2..4], &[0x02, 0x02]);

    // With a CNSA 2.0 peer the connection is the profile's.
    let mut client = Client::new(preferring(), rng(1), Accept).unwrap();
    let mut server = Server::new(Some(preset_server()), None, rng(2)).unwrap();
    pump(&mut client, &mut server).ok();
    assert_eq!(client.cipher_suite(), Some(0x1302));
    assert_eq!(client.named_group(), Some(0x0202));
    assert_eq!(client.signature_scheme(), Some(SignatureScheme::MLDSA87));

    // With a peer that has none of it the connection still comes up, on what that peer can do.
    let mut client = Client::new(preferring(), rng(1), Accept).unwrap();
    let classical = ServerConfig {
        certificate_chain: chain(1),
        cipher_suites: vec![tlskit::tls13::CipherSuite(0x1301)],
        groups: vec![tlskit::tls13::NamedGroup(0x001d)],
        ..ServerConfig::default()
    };
    let mut server = ServerTls13::new(classical, ecdsa())
        .into_server(&mut *rng(2))
        .unwrap();
    pump(&mut client, &mut server).ok();
    assert!(client.is_established());
    assert_eq!(client.cipher_suite(), Some(0x1301));
    assert_eq!(client.named_group(), Some(0x001d));
}
