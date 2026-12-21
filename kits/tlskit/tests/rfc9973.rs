//! Certificate-based authentication with an external PSK (`tls_cert_with_extern_psk`, RFC 9973) outside the CNSA 2.0
//! presets (those are in `tests/cnsa2.rs`), for TLS 1.3 and DTLS 1.3: what each role sends and requires, and that
//! every departure from sections 4 and 5 is the alert the RFC names. There is no third-party peer: both ends are this
//! crate's, and the hostile messages are these tests' rewrites of its hellos.
#![allow(clippy::pedantic, clippy::too_many_lines)]

mod common;
mod mldsa_support;

use mldsa_support::*;
use tlskit::auth::{ClientAuthConfig, SignatureScheme};
use tlskit::dtls13_client::{Client as DtlsClient, Config as DtlsClientConfig};
use tlskit::dtls13_psk::{PskOffer, ServerPsk};
use tlskit::dtls13_server::{Config as DtlsServerConfig, Server as DtlsServer};
use tlskit::mldsa::ParameterSet;
use tlskit::resume::{
    ExternalPsk, KdfHash, MemoryPskStore, MemorySessionStore, Policy12, PskKind, SessionStore,
    Ticket13,
};
use tlskit::signer::MlDsaSigner;
use tlskit::tls::{Client, Config, ConfigError, ProtocolVersion, ServerTls13};
use tlskit::tls13_server::{Server, ServerConfig};
use tlskit::tls13_server_resume::{CertificatePsk, ExternalPskConfig, Resumption13, TicketKey};
use tlskit::{Alert, Error, tls13};

const SET: ParameterSet = ParameterSet::MlDsa87;
const NOW: u64 = 1_000_000;
const ID: &[u8] = b"gateway-7";
const KEY: [u8; 32] = [9; 32];

fn psk(identity: &[u8], secret: &[u8]) -> ExternalPsk {
    ExternalPsk::new(identity, secret, KdfHash::Sha256).unwrap()
}

fn store(secret: &[u8]) -> MemoryPskStore {
    let mut s = MemoryPskStore::new();
    s.insert(psk(ID, secret));
    s
}

fn external(mode: CertificatePsk, secret: &[u8]) -> ExternalPskConfig {
    let mut x = ExternalPskConfig::new(Box::new(store(secret)));
    x.certificate = mode;
    x
}

fn required() -> ExternalPskConfig {
    ExternalPskConfig::with_certificate(Box::new(store(&KEY)))
}

/// A CertificateRequest for the client's ML-DSA-87 key.
fn request() -> ClientAuthConfig {
    let mut r = ClientAuthConfig::required();
    r.signature_algorithms = vec![SignatureScheme::MLDSA87];
    r
}

fn tickets() -> Resumption13 {
    let mut r = Resumption13::new(
        TicketKey::new([3; 32]),
        Box::new(tlskit::tls::FailClosedRandom::new(rng(77)).0),
    );
    r.now_ms = NOW;
    r
}

fn plain_server() -> Server<MlDsaSigner> {
    let cfg = ServerConfig {
        certificate_chain: chain(1),
        ..ServerConfig::default()
    };
    ServerTls13::new(cfg, signer(SET, SERVER_SEED))
        .into_server(&mut *rng(2))
        .unwrap()
}

/// A TLS 1.3 client with the external PSKs of `external`, beside certificates.
fn config(external: Vec<ExternalPsk>) -> Config {
    let mut b = Config::builder();
    b.floor = ProtocolVersion::Tls13;
    b.cipher_suites = vec![0x1301];
    b.signature_schemes = vec![SignatureScheme::MLDSA87];
    b.server_name = Some("example.test".to_owned());
    b.external_psks_with_certificate = external;
    b.build().unwrap()
}

fn client() -> Client<Check> {
    Client::new(
        config(vec![psk(ID, &KEY)]),
        rng(1),
        Check::new(SET, SERVER_SEED).0,
    )
    .unwrap()
}

/// A TLS 1.3 engine client that offers `psks` the ordinary way (RFC 9846: no certificate follows).
fn engine_config() -> tls13::Config {
    tls13::Config {
        server_name: Some("example.test".to_owned()),
        cipher_suites: vec![tls13::CipherSuite(0x1301)],
        supported_groups: vec![0x001d, 0x0017],
        key_share_groups: vec![tls13::NamedGroup(0x001d)],
        signature_algorithms: vec![0x0906],
        ..tls13::Config::default()
    }
}

fn engine_client(
    cfg: tls13::Config,
    resume: tls13::ResumeConfig,
    psks: tls13::PskConfig,
) -> Result<tls13::Client<Accept>, Error> {
    let mut inputs = tls13::ClientInputs::from_random(&mut *rng(5), &[], false).unwrap();
    inputs.x25519_secret = Some([4; 32]);
    tls13::Client::new_with_psks(cfg, inputs, Accept, resume, psks)
}

fn psks(with_certificate: bool) -> tls13::PskConfig {
    tls13::PskConfig {
        external: vec![psk(ID, &KEY)],
        with_certificate,
        ..tls13::PskConfig::default()
    }
}

// ---- hello rewrites -------------------------------------------------------------------------------------------------

type Extensions = Vec<(u16, Vec<u8>)>;

/// The extension block at `at` of `body`, edited, with `body`'s length prefixes rewritten.
fn edit_extensions(body: &[u8], at: usize, edit: impl FnOnce(&mut Extensions)) -> Vec<u8> {
    let mut exts = Vec::new();
    let mut i = at + 2;
    while i < body.len() {
        let t = u16::from_be_bytes([body[i], body[i + 1]]);
        let n = usize::from(u16::from_be_bytes([body[i + 2], body[i + 3]]));
        exts.push((t, body[i + 4..i + 4 + n].to_vec()));
        i += 4 + n;
    }
    edit(&mut exts);
    let mut block = Vec::new();
    for (t, d) in exts {
        block.extend_from_slice(&t.to_be_bytes());
        block.extend_from_slice(&u16::try_from(d.len()).unwrap().to_be_bytes());
        block.extend_from_slice(&d);
    }
    let mut out = body[..at].to_vec();
    out.extend_from_slice(&u16::try_from(block.len()).unwrap().to_be_bytes());
    out.extend_from_slice(&block);
    out
}

/// Where the extension block of a ClientHello body (`client`) or a ServerHello body starts.
fn extensions_at(body: &[u8], client: bool) -> usize {
    let mut i = 34;
    i += 1 + usize::from(body[i]);
    if client {
        i += 2 + usize::from(u16::from_be_bytes([body[i], body[i + 1]]));
        i += 1 + usize::from(body[i]);
    } else {
        i += 3;
    }
    i
}

/// The first record of `stream` (a whole hello) with its extensions edited, followed by the rest of the stream.
fn rewrite(stream: &[u8], edit: impl FnOnce(&mut Extensions)) -> Vec<u8> {
    let n = usize::from(u16::from_be_bytes([stream[3], stream[4]]));
    let message = &stream[5..5 + n];
    let body = &message[4..];
    let body = edit_extensions(body, extensions_at(body, message[0] == 1), edit);
    let mut out = stream[..3].to_vec();
    out.extend_from_slice(&u16::try_from(body.len() + 4).unwrap().to_be_bytes());
    out.push(message[0]);
    out.extend_from_slice(&u32::try_from(body.len()).unwrap().to_be_bytes()[1..]);
    out.extend_from_slice(&body);
    out.extend_from_slice(&stream[5 + n..]);
    out
}

fn drop_extension(exts: &mut Extensions, t: u16) {
    exts.retain(|(x, _)| *x != t);
}

fn set_extension(exts: &mut Extensions, t: u16, data: &[u8]) {
    match exts.iter_mut().find(|(x, _)| *x == t) {
        Some((_, d)) => *d = data.to_vec(),
        // Before pre_shared_key, which stays last.
        None => {
            let at = exts
                .iter()
                .position(|(x, _)| *x == 41)
                .unwrap_or(exts.len());
            exts.insert(at, (t, data.to_vec()));
        }
    }
}

// ---- TLS 1.3 --------------------------------------------------------------------------------------------------------

/// Both ends, with and without a client certificate: the server's certificate is judged, the PSK is used, neither side
/// calls it a resumption, and the two hellos carry the empty extension beside `psk_dhe_ke`.
#[test]
fn a_certificate_and_an_external_psk_authenticate_together() {
    for mutual in [false, true] {
        let mut c = client();
        c.set_client_credentials(vec![credential(SET, CLIENT_SEED)]);
        let (judge, seen) = Check::new(SET, CLIENT_SEED);
        let mut server = plain_server().with_external_psks(required());
        if mutual {
            let cfg = ServerConfig {
                certificate_chain: chain(1),
                client_auth: Some(request()),
                ..ServerConfig::default()
            };
            server = ServerTls13::new(cfg, signer(SET, SERVER_SEED))
                .into_server(&mut *rng(2))
                .unwrap()
                .with_client_authenticator(Box::new(judge))
                .with_external_psks(required());
        }
        let run = pump(&mut c, &mut server);
        run.ok();
        assert!(c.is_established() && server.handshake().is_connected());
        assert!(c.external_psk_with_certificate());
        assert!(server.handshake().external_psk_with_certificate());
        assert!(!c.resumed() && !server.handshake().is_resumed());
        assert_eq!(server.handshake().accepted_psk(), Some(PskKind::External));
        assert!(c.signature_scheme().is_some(), "a CertificateVerify");
        assert_eq!(seen.lock().unwrap().len(), usize::from(mutual));
        let (_, exts) = client_hello(&run.from_client);
        assert_eq!(extension(&exts, 33), Some(&[][..]));
        assert_eq!(extension(&exts, 45), Some(&[1, 1][..]));
        let body = &run.from_server
            [9..5 + usize::from(run.from_server[4]) + (usize::from(run.from_server[3]) << 8)];
        let mut answered = Vec::new();
        edit_extensions(body, extensions_at(body, false), |e| answered = e.clone());
        assert_eq!(extension(&answered, 33), Some(&[][..]));
        assert!(extension(&answered, 41).is_some() && extension(&answered, 51).is_some());
    }
}

/// After a HelloRetryRequest the second ClientHello carries the extension again and the handshake completes.
#[test]
fn the_extension_survives_a_hello_retry_request() {
    let cfg = ServerConfig {
        certificate_chain: chain(1),
        groups: vec![tls13::NamedGroup(0x0017)],
        ..ServerConfig::default()
    };
    let mut server = ServerTls13::new(cfg, signer(SET, SERVER_SEED))
        .into_server(&mut *rng(2))
        .unwrap()
        .with_external_psks(required());
    let mut c = client();
    let run = pump(&mut c, &mut server);
    run.ok();
    assert!(c.external_psk_with_certificate());
    assert_eq!(c.named_group(), Some(0x0017));
    let flags = run
        .from_client
        .windows(4)
        .filter(|w| *w == [0, 33, 0, 0])
        .count();
    assert_eq!(flags, 2, "both ClientHellos");
}

/// A HelloRetryRequest whose suite has another hash than the PSK leaves nothing to put beside the certificate: the
/// client aborts rather than send a second ClientHello without its PSK.
#[test]
fn a_retry_that_drops_every_psk_aborts() {
    let mut b = Config::builder();
    b.floor = ProtocolVersion::Tls13;
    b.cipher_suites = vec![0x1301, 0x1302];
    b.signature_schemes = vec![SignatureScheme::MLDSA87];
    b.server_name = Some("example.test".to_owned());
    b.external_psks_with_certificate = vec![psk(ID, &KEY)];
    let mut c = Client::new(b.build().unwrap(), rng(1), Accept).unwrap();
    let cfg = ServerConfig {
        certificate_chain: chain(1),
        cipher_suites: vec![tls13::CipherSuite(0x1302)],
        groups: vec![tls13::NamedGroup(0x0017)],
        ..ServerConfig::default()
    };
    let mut server = ServerTls13::new(cfg, signer(SET, SERVER_SEED))
        .into_server(&mut *rng(2))
        .unwrap();
    let run = pump(&mut c, &mut server);
    assert_eq!(run.client, Some(Error::Alert(Alert::HandshakeFailure)));
}

/// The client takes nothing less than a certificate and the PSK: not a server that ignores the extension, not one that
/// takes the PSK alone, not one that does not know the identity.
#[test]
fn the_client_requires_the_server_to_take_it_up() {
    for (what, mut server) in [
        ("no external PSKs", plain_server()),
        (
            "PSK without certificate",
            plain_server().with_external_psks(external(CertificatePsk::Off, &KEY)),
        ),
        ("an unknown identity", {
            let mut s = MemoryPskStore::new();
            s.insert(psk(b"other", &KEY));
            let mut x = ExternalPskConfig::new(Box::new(s));
            x.certificate = CertificatePsk::Preferred;
            plain_server().with_external_psks(x)
        }),
    ] {
        let mut c = client();
        let run = pump(&mut c, &mut server);
        assert!(!c.is_established(), "{what}");
        assert_eq!(
            run.client,
            Some(Error::Alert(Alert::HandshakeFailure)),
            "{what}"
        );
    }
}

/// Edits the ServerHello of an otherwise good handshake and returns the client's answer.
fn with_server_hello(c: &mut impl End, edit: impl FnOnce(&mut Extensions)) -> Result<(), Error> {
    let mut server = plain_server().with_external_psks(required());
    server.handle_input(&c.out()).unwrap();
    c.input(&rewrite(&server.take_output(), edit))
}

#[test]
fn the_client_checks_the_extension_in_the_server_hello() {
    for (edit, alert) in [
        (
            (|e: &mut Extensions| set_extension(e, 33, &[0])) as fn(&mut Extensions),
            Alert::DecodeError,
        ),
        (|e| drop_extension(e, 41), Alert::MissingExtension),
        (|e| drop_extension(e, 33), Alert::HandshakeFailure),
    ] {
        assert_eq!(
            with_server_hello(&mut client(), edit),
            Err(Error::Alert(alert))
        );
    }
    // Unsolicited: a client that did not send it.
    let mut c = engine_client(engine_config(), tls13::ResumeConfig::off(), psks(false)).unwrap();
    let mut server = plain_server().with_external_psks(external(CertificatePsk::Off, &KEY));
    server.handle_input(&c.take_output()).unwrap();
    let hello = rewrite(&server.take_output(), |e| set_extension(e, 33, &[]));
    assert_eq!(
        c.handle_input(&hello),
        Err(Error::Alert(Alert::UnsupportedExtension))
    );
}

/// Feeds a rewritten ClientHello to a server.
fn with_client_hello(
    mut server: Server<MlDsaSigner>,
    edit: impl FnOnce(&mut Extensions),
) -> Result<(), Error> {
    server.handle_input(&rewrite(&client().take_output(), edit))
}

/// Sections 4 and 5.1: what must go with the extension, and what must not.
#[test]
fn the_server_checks_the_client_hello_that_carries_the_extension() {
    let server = || plain_server().with_external_psks(required());
    for (what, edit, alert) in [
        (
            "a body",
            (|e: &mut Extensions| set_extension(e, 33, &[0])) as fn(&mut Extensions),
            Alert::DecodeError,
        ),
        (
            "early_data",
            |e| set_extension(e, 42, &[]),
            Alert::IllegalParameter,
        ),
        (
            "neither key_share nor supported_groups",
            |e| {
                drop_extension(e, 51);
                drop_extension(e, 10);
            },
            Alert::MissingExtension,
        ),
        (
            "no pre_shared_key",
            |e| drop_extension(e, 41),
            Alert::MissingExtension,
        ),
        (
            "psk_ke alone",
            |e| set_extension(e, 45, &[1, 0]),
            Alert::IllegalParameter,
        ),
    ] {
        assert_eq!(
            with_client_hello(server(), edit),
            Err(Error::Alert(alert)),
            "{what}"
        );
    }
    // The rules of section 4 hold at a server that does not use external PSKs at all.
    assert_eq!(
        with_client_hello(plain_server(), |e| set_extension(e, 42, &[])),
        Err(Error::Alert(Alert::IllegalParameter))
    );
}

/// A server that requires the PSK beside the certificate: no connection without the extension, without a PSK it knows,
/// with another key (`illegal_parameter`, section 5.1) or with a stored PSK under 16 octets.
#[test]
fn a_server_that_requires_both_takes_nothing_less() {
    let run = |c: &mut Client<Check>, x: ExternalPskConfig| {
        let mut server = plain_server().with_external_psks(x);
        let r = pump(c, &mut server);
        assert!(!c.is_established());
        r.server
    };
    let lists = config(Vec::new());
    let mut without = Client::new(lists, rng(1), Check::new(SET, SERVER_SEED).0).unwrap();
    assert_eq!(
        run(&mut without, required()),
        Some(Error::Alert(Alert::HandshakeFailure))
    );
    let mut offering_alone =
        engine_client(engine_config(), tls13::ResumeConfig::off(), psks(false)).unwrap();
    let mut server = plain_server().with_external_psks(required());
    assert_eq!(
        pump(&mut offering_alone, &mut server).server,
        Some(Error::Alert(Alert::HandshakeFailure))
    );
    let with = |identity: &[u8], secret: &[u8]| {
        Client::new(
            config(vec![psk(identity, secret)]),
            rng(1),
            Check::new(SET, SERVER_SEED).0,
        )
        .unwrap()
    };
    assert_eq!(
        run(&mut with(b"nobody", &KEY), required()),
        Some(Error::Alert(Alert::UnknownPskIdentity))
    );
    assert_eq!(
        run(&mut with(ID, &[8; 32]), required()),
        Some(Error::Alert(Alert::IllegalParameter))
    );
    assert_eq!(
        run(
            &mut with(ID, &KEY),
            ExternalPskConfig::with_certificate(Box::new(store(&[9; 15])))
        ),
        Some(Error::Alert(Alert::UnknownPskIdentity))
    );
    // The control for the PSK-only rule: without the extension the same wrong key is `decrypt_error`.
    let mut wrong = psks(false);
    wrong.external = vec![psk(ID, &[8; 32])];
    let mut c = engine_client(engine_config(), tls13::ResumeConfig::off(), wrong).unwrap();
    let mut server = plain_server().with_external_psks(external(CertificatePsk::Off, &KEY));
    assert_eq!(
        pump(&mut c, &mut server).server,
        Some(Error::Alert(Alert::DecryptError))
    );
}

/// A server that prefers both serves other clients with a certificate alone and never uses these PSKs without one.
#[test]
fn a_server_that_prefers_both_never_uses_the_psk_without_a_certificate() {
    let server = || plain_server().with_external_psks(external(CertificatePsk::Preferred, &KEY));
    let mut c = client();
    let mut s = server();
    pump(&mut c, &mut s).ok();
    assert!(c.external_psk_with_certificate());

    let mut alone =
        engine_client(engine_config(), tls13::ResumeConfig::off(), psks(false)).unwrap();
    let mut s = server();
    pump(&mut alone, &mut s).ok();
    assert!(alone.is_connected() && s.handshake().is_connected());
    assert_eq!(s.handshake().accepted_psk(), None);
    assert!(!s.handshake().external_psk_with_certificate() && !s.handshake().is_resumed());
}

/// Section 5.1: every PSK listed beside the extension is external. A ticket of the server's own among them aborts.
#[test]
fn a_resumption_psk_beside_the_extension_aborts() {
    let mut b = Config::builder();
    b.floor = ProtocolVersion::Tls13;
    b.cipher_suites = vec![0x1301];
    b.signature_schemes = vec![SignatureScheme::MLDSA87];
    b.server_name = Some("example.test".to_owned());
    b.resumption = true;
    let held = common::Locked::new(MemorySessionStore::new(4, Policy12::default()));
    b.session_store = Some(held.handle());
    let server = || plain_server().with_resumption(tickets()).unwrap();
    let mut first = Client::new_at(b.build().unwrap(), rng(1), Accept, NOW).unwrap();
    let mut s = server();
    s.set_time(NOW);
    pump(&mut first, &mut s).ok();
    let ticket: Ticket13 = held
        .lock()
        .take("example.test", NOW)
        .expect("a ticket was stored");

    let psks = vec![psk(ticket.identity(), &KEY), psk(ID, &KEY)];
    let mut c = Client::new(config(psks), rng(1), Accept).unwrap();
    let mut s = server().with_external_psks(required());
    s.set_time(NOW);
    assert_eq!(
        pump(&mut c, &mut s).server,
        Some(Error::Alert(Alert::IllegalParameter))
    );
}

/// The octets of the server's flights that are protected records, to see whether tickets followed.
fn protected(from_server: &[u8]) -> usize {
    records(from_server)
        .iter()
        .filter(|(t, _)| *t == 23)
        .count()
}

/// A server that requires both sends no ticket, since it could not take one back; one that prefers both does, and this
/// client keeps none either way.
#[test]
fn no_ticket_of_such_a_connection_is_issued_or_kept() {
    let run = |x: ExternalPskConfig, resume: bool| {
        let mut server = plain_server();
        if resume {
            server = server.with_resumption(tickets()).unwrap();
        }
        let mut server = server.with_external_psks(x);
        server.set_time(NOW);
        let mut c = engine_client(
            engine_config(),
            tls13::ResumeConfig {
                ticket: None,
                now_ms: NOW,
                store_tickets: true,
            },
            psks(true),
        )
        .unwrap();
        let r = pump(&mut c, &mut server);
        r.ok();
        let mut kept = MemorySessionStore::new(4, Policy12::default());
        (protected(&r.from_server), c.store_tickets(&mut kept, NOW))
    };
    let preferred = || external(CertificatePsk::Preferred, &KEY);
    let none = run(required(), false).0;
    assert_eq!(run(required(), true), (none, 0));
    let (records, kept) = run(preferred(), true);
    assert!(records > none, "the preferring server sends tickets");
    assert_eq!(kept, 0);
}

/// Section 5.2: unlike an external PSK alone, this one admits a later CertificateRequest.
#[test]
fn post_handshake_authentication_is_allowed_beside_the_psk() {
    let mut b = Config::builder();
    b.floor = ProtocolVersion::Tls13;
    b.cipher_suites = vec![0x1301];
    b.signature_schemes = vec![SignatureScheme::MLDSA87];
    b.server_name = Some("example.test".to_owned());
    b.external_psks_with_certificate = vec![psk(ID, &KEY)];
    b.post_handshake_auth = true;
    let mut c = Client::new(b.build().unwrap(), rng(1), Accept).unwrap();
    c.set_client_credentials(vec![credential(SET, CLIENT_SEED)]);
    let (judge, seen) = Check::new(SET, CLIENT_SEED);
    let cfg = ServerConfig {
        certificate_chain: chain(1),
        client_auth: Some(ClientAuthConfig {
            post_handshake_only: true,
            ..request()
        }),
        ..ServerConfig::default()
    };
    let mut server = ServerTls13::new(cfg, signer(SET, SERVER_SEED))
        .into_server(&mut *rng(2))
        .unwrap()
        .with_client_authenticator(Box::new(judge))
        .with_external_psks(required());
    pump(&mut c, &mut server).ok();
    server.request_client_authentication(b"later").unwrap();
    pump(&mut c, &mut server).ok();
    assert_eq!(seen.lock().unwrap().len(), 1);
}

/// What the client will not offer beside the extension.
#[test]
fn the_client_refuses_what_the_extension_excludes() {
    let refused = |cfg: tls13::Config, p: tls13::PskConfig| {
        assert!(matches!(
            engine_client(cfg, tls13::ResumeConfig::off(), p),
            Err(Error::Invalid(_))
        ));
    };
    // The control.
    engine_client(engine_config(), tls13::ResumeConfig::off(), psks(true)).unwrap();
    let edit = |f: fn(&mut tls13::PskConfig)| {
        let mut p = psks(true);
        f(&mut p);
        p
    };
    refused(engine_config(), edit(|p| p.external.clear()));
    refused(engine_config(), edit(|p| p.psk_only = true));
    refused(engine_config(), edit(|p| p.early_data = true));
    refused(
        engine_config(),
        edit(|p| p.external = vec![psk(ID, &[9; 15])]),
    );
    let mut ke = engine_config();
    ke.extensions = vec![
        tls13::ClientExtension::SupportedGroups,
        tls13::ClientExtension::KeyShare,
        tls13::ClientExtension::SupportedVersions,
        tls13::ClientExtension::SignatureAlgorithms,
        tls13::ClientExtension::PskKeyExchangeModes(vec![1, 0]),
    ];
    refused(ke, psks(true));
    let ticket = Ticket13::from_parts(
        b"ticket",
        &[1; 32],
        100,
        0,
        NOW,
        0x1301,
        KdfHash::Sha256,
        "example.test",
    )
    .unwrap();
    assert!(matches!(
        engine_client(
            engine_config(),
            tls13::ResumeConfig {
                ticket: Some(ticket),
                now_ms: NOW,
                store_tickets: false,
            },
            psks(true),
        ),
        Err(Error::Invalid(_))
    ));

    // The facade.
    let build = |f: fn(&mut tlskit::tls::ConfigBuilder)| {
        let mut b = Config::builder();
        b.floor = ProtocolVersion::Tls13;
        b.cipher_suites = vec![0x1301];
        b.signature_schemes = vec![SignatureScheme::MLDSA87];
        b.server_name = Some("example.test".to_owned());
        b.external_psks_with_certificate = vec![psk(ID, &KEY)];
        f(&mut b);
        b.build()
    };
    build(|_| {}).unwrap();
    for f in [
        (|b: &mut tlskit::tls::ConfigBuilder| {
            b.floor = ProtocolVersion::Tls12;
            b.cipher_suites.push(0xc02b);
        }) as fn(&mut tlskit::tls::ConfigBuilder),
        |b| {
            b.resumption = true;
            b.session_store =
                Some(common::Locked::new(MemorySessionStore::new(4, Policy12::default())).handle());
        },
        |b| b.external_psks_with_certificate = vec![psk(ID, &[9; 15])],
    ] {
        assert!(matches!(build(f), Err(ConfigError::ExternalPsk(_))));
    }
}

// ---- DTLS 1.3 -------------------------------------------------------------------------------------------------------

fn offer(secret: &[u8], with_certificate: bool) -> PskOffer {
    PskOffer {
        external: vec![psk(ID, secret)],
        with_certificate,
        ..PskOffer::default()
    }
}

fn dtls_config() -> DtlsClientConfig {
    DtlsClientConfig {
        server_name: Some("example.test".to_owned()),
        cipher_suites: vec![tls13::CipherSuite(0x1301)],
        signature_algorithms: vec![0x0906],
        ..DtlsClientConfig::default()
    }
}

fn dtls_client(offer: PskOffer) -> DtlsClient<Check> {
    DtlsClient::new_with_psks(
        dtls_config(),
        rng(3),
        Check::new(SET, SERVER_SEED).0,
        NOW,
        offer,
    )
    .unwrap()
}

fn dtls_server(x: Option<ExternalPskConfig>, resume: bool) -> DtlsServer<MlDsaSigner> {
    let cfg = DtlsServerConfig::new(chain(1), b"192.0.2.1:4433".to_vec(), [7; 32]);
    DtlsServer::new(cfg, rng(32), signer(SET, SERVER_SEED))
        .unwrap()
        .with_psks(ServerPsk {
            resumption: resume.then(tickets),
            external: x,
            ..ServerPsk::default()
        })
}

fn dtls_run<A: tlskit::auth::Authenticator>(
    client: &mut DtlsClient<A>,
    server: &mut DtlsServer<MlDsaSigner>,
) -> DatagramRun {
    drive_at(client, server, 0, NOW)
}

#[test]
fn dtls13_authenticates_with_a_certificate_and_an_external_psk() {
    let mut c = dtls_client(offer(&KEY, true));
    c.set_client_credentials(vec![credential(SET, CLIENT_SEED)]);
    let (judge, seen) = Check::new(SET, CLIENT_SEED);
    let mut s = dtls_server(Some(required()), true).with_client_auth(request(), Box::new(judge));
    let run = dtls_run(&mut c, &mut s);
    assert!(
        c.is_established() && s.is_established(),
        "{:?} {:?}",
        run.client,
        run.server
    );
    assert!(c.external_psk_with_certificate() && s.external_psk_with_certificate());
    assert!(c.psk_accepted() && s.psk_used());
    assert_eq!(seen.lock().unwrap().len(), 1);
    dtls_run(&mut c, &mut s);
    assert!(c.take_tickets().is_empty());
}

#[test]
fn dtls13_fails_closed_on_either_side() {
    // The client: a server that ignores the extension or takes the PSK alone.
    for x in [None, Some(external(CertificatePsk::Off, &KEY))] {
        let mut c = dtls_client(offer(&KEY, true));
        let mut s = dtls_server(x, false);
        let run = dtls_run(&mut c, &mut s);
        assert!(!c.is_established());
        assert_eq!(run.client, Some(Error::Alert(Alert::HandshakeFailure)));
    }
    // The server that requires both.
    let server_alert = |o: PskOffer, x: ExternalPskConfig| {
        let mut c = dtls_client(o);
        let mut s = dtls_server(Some(x), false);
        let run = dtls_run(&mut c, &mut s);
        assert!(!c.is_established() && !s.is_established());
        run.server
    };
    assert_eq!(
        server_alert(PskOffer::default(), required()),
        Some(Error::Alert(Alert::HandshakeFailure))
    );
    assert_eq!(
        server_alert(offer(&KEY, false), required()),
        Some(Error::Alert(Alert::HandshakeFailure))
    );
    assert_eq!(
        server_alert(offer(&[8; 32], true), required()),
        Some(Error::Alert(Alert::IllegalParameter))
    );
    assert_eq!(
        server_alert(
            offer(&KEY, true),
            ExternalPskConfig::with_certificate(Box::new(store(&[9; 15])))
        ),
        Some(Error::Alert(Alert::UnknownPskIdentity))
    );
    // The server that prefers both never takes the PSK alone.
    let mut c = dtls_client(offer(&KEY, false));
    let mut s = dtls_server(Some(external(CertificatePsk::Preferred, &KEY)), false);
    dtls_run(&mut c, &mut s);
    assert!(c.is_established() && !c.psk_accepted() && !s.psk_used());

    // Not beside a DTLS 1.2 offer.
    let mut dual = dtls_config();
    dual.v12 = Some(tlskit::dtls13_client::V12Offer {
        cipher_suites: vec![0xc02b],
        ..tlskit::dtls13_client::V12Offer::default()
    });
    assert!(matches!(
        DtlsClient::new_with_psks(dual.clone(), rng(3), Accept, NOW, offer(&KEY, true)),
        Err(Error::Invalid(_))
    ));
    DtlsClient::new_with_psks(dual, rng(3), Accept, NOW, offer(&KEY, false)).unwrap();

    // What the client will not offer.
    for edit in [
        (|o: &mut PskOffer| o.external.clear()) as fn(&mut PskOffer),
        |o| o.request_tickets = true,
        |o| o.early_data = true,
        |o| o.allow_psk_ke = true,
        |o| o.external = vec![psk(ID, &[9; 15])],
        |o| {
            o.ticket = Some(
                Ticket13::from_parts(
                    b"ticket",
                    &[1; 32],
                    100,
                    0,
                    NOW,
                    0x1301,
                    KdfHash::Sha256,
                    "example.test",
                )
                .unwrap(),
            );
        },
    ] {
        let mut o = offer(&KEY, true);
        edit(&mut o);
        assert!(matches!(
            DtlsClient::new_with_psks(dtls_config(), rng(3), Accept, NOW, o),
            Err(Error::Invalid(_))
        ));
    }
}

/// As over TLS: a HelloRetryRequest that leaves no PSK to offer ends the DTLS connection.
#[test]
fn dtls13_a_retry_that_drops_every_psk_aborts() {
    let mut cc = dtls_config();
    cc.cipher_suites = vec![tls13::CipherSuite(0x1301), tls13::CipherSuite(0x1302)];
    let mut c = DtlsClient::new_with_psks(
        cc,
        rng(3),
        Check::new(SET, SERVER_SEED).0,
        NOW,
        offer(&KEY, true),
    )
    .unwrap();
    let mut sc = DtlsServerConfig::new(chain(1), b"192.0.2.1:4433".to_vec(), [7; 32]);
    sc.cipher_suites = vec![tls13::CipherSuite(0x1302)];
    let mut s = DtlsServer::new(sc, rng(32), signer(SET, SERVER_SEED)).unwrap();
    let run = dtls_run(&mut c, &mut s);
    assert_eq!(run.client, Some(Error::Alert(Alert::HandshakeFailure)));
}

/// A DTLS server that requires both sends no ticket either: it sends what a server without resumption sends.
#[test]
fn dtls13_issues_no_ticket_where_it_requires_both() {
    let sent = |x: ExternalPskConfig, resume: bool| {
        let mut c = dtls_client(offer(&KEY, true));
        let mut s = dtls_server(Some(x), resume);
        let run = dtls_run(&mut c, &mut s);
        assert!(c.is_established() && s.is_established());
        run.octets(false)
    };
    let preferred = || external(CertificatePsk::Preferred, &KEY);
    let none = sent(required(), false);
    assert_eq!(sent(required(), true), none);
    assert!(sent(preferred(), true) > none, "the preferring server does");
}

/// Section 5.1 over DTLS: a DTLS ticket of the server's own beside the extension aborts.
#[test]
fn dtls13_aborts_a_resumption_psk_beside_the_extension() {
    let mut first = dtls_client(PskOffer {
        request_tickets: true,
        ..PskOffer::default()
    });
    let mut s = dtls_server(None, true);
    dtls_run(&mut first, &mut s);
    dtls_run(&mut first, &mut s);
    let ticket = first.take_tickets().into_iter().next().expect("a ticket");
    let mut o = offer(&KEY, true);
    o.external.insert(0, psk(ticket.identity(), &KEY));
    let mut c = dtls_client(o);
    let mut s = dtls_server(Some(required()), true);
    assert_eq!(
        dtls_run(&mut c, &mut s).server,
        Some(Error::Alert(Alert::IllegalParameter))
    );
}

/// A DTLS datagram that starts with a whole ServerHello that is not a HelloRetryRequest, with its extensions edited.
fn rewrite_datagram(d: &[u8], edit: fn(&mut Extensions)) -> Option<Vec<u8>> {
    const RETRY: [u8; 4] = [0xcf, 0x21, 0xad, 0x74];
    // Record header (13), then the handshake header (12): type, length, sequence, offset, fragment length.
    if d.len() < 25 || d[0] != 22 || d[13] != 2 || d[27..31] == RETRY {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([d[11], d[12]]));
    let body = &d[25..13 + len];
    let body = edit_extensions(body, extensions_at(body, false), edit);
    let n = u32::try_from(body.len()).unwrap().to_be_bytes();
    let mut out = d[..11].to_vec();
    out.extend_from_slice(&u16::try_from(body.len() + 12).unwrap().to_be_bytes());
    out.push(2);
    out.extend_from_slice(&n[1..]);
    out.extend_from_slice(&d[17..19]);
    out.extend_from_slice(&[0, 0, 0]);
    out.extend_from_slice(&n[1..]);
    out.extend_from_slice(&body);
    out.extend_from_slice(&d[13 + len..]);
    Some(out)
}

#[test]
fn dtls13_checks_the_extension_in_the_server_hello() {
    for (edit, alert) in [
        (
            (|e: &mut Extensions| set_extension(e, 33, &[0])) as fn(&mut Extensions),
            Alert::DecodeError,
        ),
        (|e| drop_extension(e, 41), Alert::MissingExtension),
        (|e| drop_extension(e, 33), Alert::HandshakeFailure),
    ] {
        let mut c = dtls_client(offer(&KEY, true));
        let mut s = dtls_server(Some(required()), false);
        let mut answer = None;
        for _ in 0..8 {
            while let Some(d) = c.poll_transmit() {
                s.handle_datagram(NOW, &d).unwrap();
            }
            while let Some(d) = s.poll_transmit() {
                if let Some(bad) = rewrite_datagram(&d, edit) {
                    answer = Some(c.handle_datagram(NOW, &bad));
                } else if answer.is_none() {
                    c.handle_datagram(NOW, &d).unwrap();
                }
            }
            if answer.is_some() {
                break;
            }
        }
        assert_eq!(answer, Some(Err(Error::Alert(alert))));
    }
}
