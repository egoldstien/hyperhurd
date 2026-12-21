//! The `apigaps` rows of `ROADMAP.md`: the gaps the first real consumer (the `rdpconnect` tool of `rdpkit`) found in the
//! API, closed here. The Authenticator is told the negotiated version; `tls::Client` has `peer_certificates`; a
//! received alert is a typed error and an event in every engine; ready-made RSA and ECDSA signers serve the test peers
//! (checked end to end against a `sigverify`-based Authenticator); every engine can be driven by the fallible `Random`.
//! Sources, decisions and the mutation table: `docs/notes/apigaps.md`.
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::too_many_lines,
    clippy::items_after_statements,
    clippy::field_reassign_with_default
)]

mod common;
mod dtls_support;
mod facade_support;
mod tls12_support;

use std::sync::OnceLock;

use common::tls13_peer::fake_chain;
use common::{Rng, TestKey, gen_key};
use facade_support::rng;
use tlskit::auth::{Authenticator, ProtocolVersion, ServerAuth, SignatureScheme, Verdict};
use tlskit::dtls::{self, Client as DtlsClient, Event as DtlsEvent};
use tlskit::dtls_server::{Config as DtlsServerConfig, Server as DtlsServer};
use tlskit::rsa::RsaPrivateKey;
use tlskit::signer::{EcdsaSigner, RsaPkcs1Signer, RsaPssSigner};
use tlskit::sigverify::{self, PublicKeyMaterial};
use tlskit::tls::{
    Client as Facade, ConfigBuilder, Event as FEvent, FailClosedRandom, Random, RandomError,
};
use tlskit::tls12::{Client as Client12, Config as Config12, Event as Event12};
use tlskit::tls12_msg::{CipherSuite as Suite12, NamedGroup as Group12};
use tlskit::tls12_server::{Credential, Server as Server12, ServerConfig as ServerConfig12};
use tlskit::tls13::{
    Client as Client13, ClientInputs, Config as Config13, Event as Event13, NamedGroup,
};
use tlskit::tls13_server::{Server as Server13, ServerConfig as ServerConfig13, ServerInputs};
use tlskit::{Alert, Error, Result, p256, p384};

const NAME: &str = "example.test";

// ------------------------------------------------------------------------------------------------ keys and signers

fn rsa_key() -> &'static TestKey {
    static K: OnceLock<TestKey> = OnceLock::new();
    K.get_or_init(|| gen_key(0x5eed_2048, 2048, 65537))
}

fn rsa_private() -> RsaPrivateKey {
    let k = rsa_key();
    RsaPrivateKey::from_be_bytes(&k.n, &k.e, &k.d).unwrap()
}

fn p256_key() -> p256::SecretKey {
    p256::SecretKey::from_random_octets(&[0x42; 32]).unwrap()
}

fn p384_key() -> p384::SecretKey {
    p384::SecretKey::from_random_octets(&[0x37; 48]).unwrap()
}

#[derive(Clone)]
enum Pk {
    Rsa(Vec<u8>, Vec<u8>),
    Ec(Vec<u8>),
}

fn rsa_pk() -> Pk {
    Pk::Rsa(rsa_key().n.clone(), rsa_key().e.clone())
}

fn p256_pk() -> Pk {
    Pk::Ec(p256_key().public_key().to_sec1_uncompressed().to_vec())
}

fn p384_pk() -> Pk {
    Pk::Ec(p384_key().public_key().to_sec1_uncompressed().to_vec())
}

/// An Authenticator that does what the crate's documentation says a real one does: it verifies the signature with
/// `sigverify`, passing on the version it was told. `claim` makes it pass another version instead (to show the field
/// matters), `defer` makes it answer `Defer` once the signature checked out.
struct SigAuth {
    pk: Pk,
    versions: Vec<ProtocolVersion>,
    schemes: Vec<SignatureScheme>,
    chains: Vec<Vec<Vec<u8>>>,
    claim: Option<ProtocolVersion>,
    defer: bool,
}

impl SigAuth {
    fn new(pk: Pk) -> Self {
        Self {
            pk,
            versions: Vec::new(),
            schemes: Vec::new(),
            chains: Vec::new(),
            claim: None,
            defer: false,
        }
    }
}

impl Authenticator for SigAuth {
    fn authenticate_server(&mut self, a: &ServerAuth<'_>) -> Verdict {
        self.versions.push(a.version);
        self.schemes.push(a.scheme);
        self.chains
            .push(a.certificates.iter().map(|c| c.to_vec()).collect());
        let material = match &self.pk {
            Pk::Rsa(n, e) => PublicKeyMaterial::Rsa {
                modulus: n,
                exponent: e,
            },
            Pk::Ec(q) => PublicKeyMaterial::Ec(q),
        };
        let version = self.claim.unwrap_or(a.version);
        match sigverify::verify(a.scheme, &material, a.signed_content, a.signature, version) {
            Ok(()) if self.defer => Verdict::Defer,
            Ok(()) => Verdict::Accept,
            Err(Error::Alert(alert)) => Verdict::Reject(alert),
            Err(_) => Verdict::Reject(Alert::InternalError),
        }
    }
}

// ------------------------------------------------------------------------------------------------ one interface

trait End {
    fn feed(&mut self, data: &[u8]) -> Result<()>;
    fn take_out(&mut self) -> Vec<u8>;
}

/// Moves octets between the two until both are quiet; returns the first error either side reported.
fn run(a: &mut dyn End, b: &mut dyn End) -> Result<()> {
    let mut first = None;
    for _ in 0..40 {
        let oa = a.take_out();
        let ob = b.take_out();
        if oa.is_empty() && ob.is_empty() {
            return first.map_or(Ok(()), Err);
        }
        if !oa.is_empty() {
            if let Err(e) = b.feed(&oa) {
                first.get_or_insert(e);
            }
        }
        if !ob.is_empty() {
            if let Err(e) = a.feed(&ob) {
                first.get_or_insert(e);
            }
        }
    }
    panic!("the two ends never went quiet");
}

impl End for Client13<SigAuth> {
    fn feed(&mut self, data: &[u8]) -> Result<()> {
        self.handle_input(data)
    }
    fn take_out(&mut self) -> Vec<u8> {
        self.take_output()
    }
}

impl<S: tlskit::tls13_server::Signer> End for Server13<S> {
    fn feed(&mut self, data: &[u8]) -> Result<()> {
        self.handle_input(data)
    }
    fn take_out(&mut self) -> Vec<u8> {
        self.take_output()
    }
}

impl End for Client12<SigAuth> {
    fn feed(&mut self, data: &[u8]) -> Result<()> {
        self.handle_input(data)
    }
    fn take_out(&mut self) -> Vec<u8> {
        self.take_output()
    }
}

impl End for Server12 {
    fn feed(&mut self, data: &[u8]) -> Result<()> {
        self.handle_input(data)
    }
    fn take_out(&mut self) -> Vec<u8> {
        self.take_output()
    }
}

impl End for Facade<SigAuth> {
    fn feed(&mut self, data: &[u8]) -> Result<()> {
        self.handle_input(data)
    }
    fn take_out(&mut self) -> Vec<u8> {
        self.take_output()
    }
}

// ------------------------------------------------------------------------------------------------ the peers

fn client13(auth: SigAuth, seed: u64) -> Client13<SigAuth> {
    let cfg = Config13 {
        server_name: Some(NAME.into()),
        ..Config13::default()
    };
    let inputs = ClientInputs::from_random(&mut *rng(seed), &cfg.key_share_groups, false).unwrap();
    Client13::new(cfg, inputs, auth).unwrap()
}

fn server13<S: tlskit::tls13_server::Signer>(signer: S, seed: u64) -> Server13<S> {
    let cfg = ServerConfig13 {
        certificate_chain: fake_chain(),
        ..ServerConfig13::default()
    };
    let inputs = ServerInputs::from_random(&mut *rng(seed), &cfg.groups).unwrap();
    Server13::new(cfg, inputs, signer).unwrap()
}

fn tls12_chain() -> Vec<Vec<u8>> {
    tls12_support::chain()
}

const ECDHE_RSA_GCM128: u16 = 0xc02f;
const ECDHE_ECDSA_GCM128: u16 = 0xc02b;

fn client12_cfg(suite: u16, schemes: &[SignatureScheme]) -> Config12 {
    Config12 {
        server_name: Some(NAME.into()),
        cipher_suites: vec![Suite12(suite)],
        groups: vec![Group12(0x0017)],
        signature_schemes: schemes.to_vec(),
        ..Config12::default()
    }
}

fn client12(
    suite: u16,
    schemes: &[SignatureScheme],
    auth: SigAuth,
    seed: u64,
) -> Client12<SigAuth> {
    Client12::new(
        client12_cfg(suite, schemes),
        tls12_support::random(seed),
        auth,
    )
    .unwrap()
}

fn server12_cfg(
    suite: u16,
    signer: Box<dyn tlskit::tls12_server::Signer + Send>,
) -> ServerConfig12 {
    let mut c = ServerConfig12::new(vec![Credential::ecdhe(tls12_chain(), signer)]);
    c.cipher_suites = vec![Suite12(suite)];
    c.groups = vec![Group12(0x0017)];
    c
}

fn server12(
    suite: u16,
    signer: Box<dyn tlskit::tls12_server::Signer + Send>,
    seed: u64,
) -> Server12 {
    Server12::new(server12_cfg(suite, signer), tls12_support::random(seed)).unwrap()
}

fn facade(auth: SigAuth, floor_12_only: bool, seed: u64) -> Facade<SigAuth> {
    let mut b = ConfigBuilder {
        server_name: Some(NAME.into()),
        ..tlskit::tls::Config::builder()
    };
    if floor_12_only {
        b.ceiling = ProtocolVersion::Tls12;
        b.cipher_suites.retain(|s| !(0x1301..=0x1305).contains(s));
    }
    Facade::new(b.build().unwrap(), rng(seed), auth).unwrap()
}

fn pss(seed: u64) -> RsaPssSigner {
    RsaPssSigner::new(rsa_private(), rng(seed))
}

// ================================================================ (1) the Authenticator is told the version

#[test]
fn authenticator_is_told_the_version_tls13() {
    for (signer_is_rsa, pk) in [(false, p256_pk()), (true, rsa_pk())] {
        let mut c = client13(SigAuth::new(pk), 1);
        let ok = if signer_is_rsa {
            let mut s = server13(pss(2), 2);
            run(&mut c, &mut s).unwrap();
            s.is_connected()
        } else {
            let mut s = server13(EcdsaSigner::p256(p256_key()), 2);
            run(&mut c, &mut s).unwrap();
            s.is_connected()
        };
        assert!(ok && c.is_connected());
        assert_eq!(
            c.handshake().authenticator().versions,
            [ProtocolVersion::Tls13]
        );
    }
}

#[test]
fn authenticator_is_told_the_version_tls12() {
    let mut c = client12(
        ECDHE_ECDSA_GCM128,
        &[SignatureScheme::ECDSA_SECP256R1_SHA256],
        SigAuth::new(p256_pk()),
        3,
    );
    let mut s = server12(
        ECDHE_ECDSA_GCM128,
        Box::new(EcdsaSigner::p256(p256_key())),
        4,
    );
    run(&mut c, &mut s).unwrap();
    assert!(c.is_established());
    assert_eq!(c.authenticator().versions, [ProtocolVersion::Tls12]);
}

#[test]
fn authenticator_is_told_the_version_through_the_facade() {
    // TLS 1.3 and TLS 1.2 through the one front end.
    let mut c = facade(SigAuth::new(p256_pk()), false, 5);
    let mut s = server13(EcdsaSigner::p256(p256_key()), 6);
    run(&mut c, &mut s).unwrap();
    assert_eq!(c.version(), Some(ProtocolVersion::Tls13));
    assert_eq!(
        c.authenticator().unwrap().versions,
        [ProtocolVersion::Tls13]
    );

    let mut c = facade(SigAuth::new(p256_pk()), false, 7);
    let mut s = server12(
        ECDHE_ECDSA_GCM128,
        Box::new(EcdsaSigner::p256(p256_key())),
        8,
    );
    run(&mut c, &mut s).unwrap();
    assert_eq!(c.version(), Some(ProtocolVersion::Tls12));
    assert_eq!(
        c.authenticator().unwrap().versions,
        [ProtocolVersion::Tls12]
    );
}

#[test]
fn authenticator_is_told_the_version_dtls() {
    let mut c = dtls_client(SigAuth::new(p256_pk()), 9);
    let mut s = dtls_server(Box::new(EcdsaSigner::p256(p256_key())), 10);
    dtls_run(&mut c, &mut s).unwrap();
    assert!(c.is_established());
    assert_eq!(c.authenticator().versions, [ProtocolVersion::Tls12]);
}

#[test]
fn the_version_decides_what_sigverify_accepts() {
    // A TLS 1.2 handshake with an RSA PKCS#1 v1.5 signature: valid for TLS 1.2, never for TLS 1.3. An
    // Authenticator that passes the version it was told accepts it; one that claims TLS 1.3 is refused with
    // `illegal_parameter` by sigverify, so the field is what carries the rule.
    let schemes = [SignatureScheme::RSA_PKCS1_SHA256];
    let mut c = client12(ECDHE_RSA_GCM128, &schemes, SigAuth::new(rsa_pk()), 11);
    let mut s = server12(
        ECDHE_RSA_GCM128,
        Box::new(RsaPkcs1Signer::new(rsa_private())),
        12,
    );
    run(&mut c, &mut s).unwrap();
    assert!(c.is_established());

    let mut auth = SigAuth::new(rsa_pk());
    auth.claim = Some(ProtocolVersion::Tls13);
    let mut c = client12(ECDHE_RSA_GCM128, &schemes, auth, 13);
    let mut s = server12(
        ECDHE_RSA_GCM128,
        Box::new(RsaPkcs1Signer::new(rsa_private())),
        14,
    );
    assert_eq!(
        run(&mut c, &mut s),
        Err(Error::Alert(Alert::IllegalParameter))
    );
    assert!(!c.is_established());
}

// ================================================================ (2) tls::Client::peer_certificates

#[test]
fn facade_peer_certificates() {
    // TLS 1.3: empty before the Certificate message, the chain after, and also while a verdict is deferred.
    let mut auth = SigAuth::new(p256_pk());
    auth.defer = true;
    let mut c = facade(auth, false, 15);
    let mut s = server13(EcdsaSigner::p256(p256_key()), 16);
    assert!(c.peer_certificates().is_empty(), "nothing before the hello");
    run(&mut c, &mut s).unwrap();
    let mut needed = false;
    while let Some(e) = c.poll_event() {
        needed |= matches!(e, FEvent::AuthenticationNeeded);
    }
    assert!(needed && !c.is_established());
    assert_eq!(c.peer_certificates(), fake_chain().as_slice());
    c.resolve_authentication(Verdict::Accept).unwrap();
    run(&mut c, &mut s).unwrap();
    assert!(c.is_established());
    assert_eq!(c.peer_certificates(), fake_chain().as_slice());

    // TLS 1.2: the same.
    let mut auth = SigAuth::new(p256_pk());
    auth.defer = true;
    let mut c = facade(auth, false, 17);
    let mut s = server12(
        ECDHE_ECDSA_GCM128,
        Box::new(EcdsaSigner::p256(p256_key())),
        18,
    );
    assert!(c.peer_certificates().is_empty());
    run(&mut c, &mut s).unwrap();
    assert_eq!(c.version(), Some(ProtocolVersion::Tls12));
    assert_eq!(c.peer_certificates(), tls12_chain().as_slice());
    c.resolve_authentication(Verdict::Accept).unwrap();
    run(&mut c, &mut s).unwrap();
    assert!(c.is_established());
    assert_eq!(c.peer_certificates(), tls12_chain().as_slice());
}

#[test]
fn facade_peer_certificates_agree_with_the_engine() {
    // The front end reports exactly what the engine under it reports.
    let mut c = facade(SigAuth::new(p256_pk()), true, 19);
    let mut s = server12(
        ECDHE_ECDSA_GCM128,
        Box::new(EcdsaSigner::p256(p256_key())),
        20,
    );
    run(&mut c, &mut s).unwrap();
    assert!(!c.peer_certificates().is_empty());
    assert_eq!(c.authenticator().unwrap().chains[0], c.peer_certificates());
}

// ================================================================ (4) the ready-made signers, end to end

fn hashes() -> [(SignatureScheme, &'static str); 3] {
    [
        (SignatureScheme::RSA_PSS_RSAE_SHA256, "sha256"),
        (SignatureScheme::RSA_PSS_RSAE_SHA384, "sha384"),
        (SignatureScheme::RSA_PSS_RSAE_SHA512, "sha512"),
    ]
}

#[test]
fn rsa_pss_signer_serves_tls13_end_to_end() {
    for (scheme, name) in hashes() {
        let signer = pss(30).with_schemes(&[scheme]).unwrap();
        let mut c = client13(SigAuth::new(rsa_pk()), 31);
        let mut s = server13(signer, 32);
        run(&mut c, &mut s).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert!(c.is_connected() && s.is_connected(), "{name}");
        assert_eq!(c.handshake().authenticator().schemes, [scheme], "{name}");
        // Application data flows over the keys that handshake made.
        c.send_application_data(b"ping").unwrap();
        s.feed(&c.take_output()).unwrap();
        let mut got = Vec::new();
        while let Some(e) = s.poll_event() {
            if let Event13::ApplicationData(d) = e {
                got.extend(d);
            }
        }
        assert_eq!(got, b"ping", "{name}");
    }
}

#[test]
fn rsa_signers_serve_tls12_end_to_end() {
    // PSS and PKCS#1 v1.5, each hash, through a client that offers only that scheme.
    for (scheme, name) in hashes() {
        let mut c = client12(ECDHE_RSA_GCM128, &[scheme], SigAuth::new(rsa_pk()), 33);
        let mut s = server12(
            ECDHE_RSA_GCM128,
            Box::new(pss(34).with_schemes(&[scheme]).unwrap()),
            35,
        );
        run(&mut c, &mut s).unwrap_or_else(|e| panic!("pss {name}: {e:?}"));
        assert!(c.is_established() && s.is_established(), "pss {name}");
        assert_eq!(c.authenticator().schemes, [scheme], "pss {name}");
    }
    for scheme in [
        SignatureScheme::RSA_PKCS1_SHA256,
        SignatureScheme::RSA_PKCS1_SHA384,
        SignatureScheme::RSA_PKCS1_SHA512,
    ] {
        let mut c = client12(ECDHE_RSA_GCM128, &[scheme], SigAuth::new(rsa_pk()), 36);
        let mut s = server12(
            ECDHE_RSA_GCM128,
            Box::new(
                RsaPkcs1Signer::new(rsa_private())
                    .with_schemes(&[scheme])
                    .unwrap(),
            ),
            37,
        );
        run(&mut c, &mut s).unwrap_or_else(|e| panic!("pkcs1 {scheme:?}: {e:?}"));
        assert!(c.is_established(), "pkcs1 {scheme:?}");
        assert_eq!(c.authenticator().schemes, [scheme]);
    }
}

#[test]
fn ecdsa_signer_serves_both_curves_in_tls13_and_tls12() {
    // P-256 and P-384 in TLS 1.3 ...
    let mut c = client13(SigAuth::new(p384_pk()), 40);
    let mut s = server13(EcdsaSigner::p384(p384_key()), 41);
    run(&mut c, &mut s).unwrap();
    assert_eq!(
        c.handshake().authenticator().schemes,
        [SignatureScheme::ECDSA_SECP384R1_SHA384]
    );
    // ... and in TLS 1.2.
    let mut c = client12(
        ECDHE_ECDSA_GCM128,
        &[SignatureScheme::ECDSA_SECP384R1_SHA384],
        SigAuth::new(p384_pk()),
        42,
    );
    let mut s = server12(
        ECDHE_ECDSA_GCM128,
        Box::new(EcdsaSigner::p384(p384_key())),
        43,
    );
    run(&mut c, &mut s).unwrap();
    assert!(c.is_established());
    assert_eq!(
        c.authenticator().schemes,
        [SignatureScheme::ECDSA_SECP384R1_SHA384]
    );
}

#[test]
fn facade_with_rsa_servers() {
    // The front end against an RSA server of each version.
    let mut c = facade(SigAuth::new(rsa_pk()), false, 44);
    let mut s = server13(pss(45), 46);
    run(&mut c, &mut s).unwrap();
    assert!(c.is_established() && c.version() == Some(ProtocolVersion::Tls13));

    let mut c = facade(SigAuth::new(rsa_pk()), true, 47);
    let mut s = server12(ECDHE_RSA_GCM128, Box::new(pss(48)), 49);
    run(&mut c, &mut s).unwrap();
    assert!(c.is_established() && c.version() == Some(ProtocolVersion::Tls12));
}

#[test]
fn a_signature_by_the_wrong_key_is_rejected_by_the_authenticator() {
    // The loopbacks above would pass if the Authenticator accepted everything: it does not. A server whose RSA
    // key is not the one the client trusts ends in `decrypt_error`, in both versions.
    let other = gen_key(0x0bad_cafe, 2048, 65537);
    let wrong = RsaPrivateKey::from_be_bytes(&other.n, &other.e, &other.d).unwrap();
    let mut c = client13(SigAuth::new(rsa_pk()), 50);
    let mut s = server13(RsaPssSigner::new(wrong.clone(), rng(51)), 52);
    assert_eq!(run(&mut c, &mut s), Err(Error::Alert(Alert::DecryptError)));
    assert!(!c.is_connected());

    let mut c = client12(
        ECDHE_RSA_GCM128,
        &[SignatureScheme::RSA_PKCS1_SHA256],
        SigAuth::new(rsa_pk()),
        53,
    );
    let mut s = server12(ECDHE_RSA_GCM128, Box::new(RsaPkcs1Signer::new(wrong)), 54);
    assert_eq!(run(&mut c, &mut s), Err(Error::Alert(Alert::DecryptError)));
}

#[test]
fn a_failing_random_source_ends_the_server_handshake_without_a_signature() {
    struct Dead;
    impl Random for Dead {
        fn fill(&mut self, _: &mut [u8]) -> core::result::Result<(), RandomError> {
            Err(RandomError)
        }
    }
    let mut c = client13(SigAuth::new(rsa_pk()), 55);
    let mut s = server13(RsaPssSigner::new(rsa_private(), Box::new(Dead)), 56);
    let r = run(&mut c, &mut s);
    assert!(r.is_err(), "the handshake cannot complete without a salt");
    assert!(!s.is_connected() && !c.is_connected());
    assert!(
        c.handshake().authenticator().schemes.is_empty(),
        "no signature was sent"
    );
}

#[test]
fn pss_draws_a_fresh_salt_and_the_others_are_deterministic() {
    let content = b"the signed content";
    let scheme = SignatureScheme::RSA_PSS_RSAE_SHA256;
    let mut a = pss(60);
    let first = a.sign_with(scheme, content).unwrap();
    let second = a.sign_with(scheme, content).unwrap();
    assert_ne!(first, second, "the salt differs per signature");
    // The same source gives the same salt: the randomness comes from the caller and nowhere else.
    assert_eq!(first, pss(60).sign_with(scheme, content).unwrap());
    // Both verify, with the salt as long as the digest, as the strict verifier requires.
    let (n, e) = (&rsa_key().n, &rsa_key().e);
    let pk = PublicKeyMaterial::Rsa {
        modulus: n,
        exponent: e,
    };
    for sig in [&first, &second] {
        sigverify::verify(scheme, &pk, content, sig, ProtocolVersion::Tls13).unwrap();
        sigverify::verify(scheme, &pk, content, sig, ProtocolVersion::Tls12).unwrap();
    }
    // PKCS#1 v1.5 and ECDSA (RFC 6979) have no randomness.
    let mut p = RsaPkcs1Signer::new(rsa_private());
    let s1 = p
        .sign_with(SignatureScheme::RSA_PKCS1_SHA256, content)
        .unwrap();
    assert_eq!(
        s1,
        p.sign_with(SignatureScheme::RSA_PKCS1_SHA256, content)
            .unwrap()
    );
    sigverify::verify(
        SignatureScheme::RSA_PKCS1_SHA256,
        &pk,
        content,
        &s1,
        ProtocolVersion::Tls12,
    )
    .unwrap();
    let mut e256 = EcdsaSigner::p256(p256_key());
    let sc = SignatureScheme::ECDSA_SECP256R1_SHA256;
    let d1 = e256.sign_with(sc, content).unwrap();
    assert_eq!(d1, e256.sign_with(sc, content).unwrap());
    let q = p256_key().public_key().to_sec1_uncompressed();
    sigverify::verify(
        sc,
        &PublicKeyMaterial::Ec(&q),
        content,
        &d1,
        ProtocolVersion::Tls13,
    )
    .unwrap();
}

#[test]
fn signers_refuse_what_they_were_not_configured_for() {
    let mut p = pss(61);
    assert_eq!(
        p.sign_with(SignatureScheme::RSA_PKCS1_SHA256, b"x"),
        Err(Error::Unsupported("signature scheme for this signer"))
    );
    assert!(pss(62).with_schemes(&[]).is_err());
    assert!(
        pss(62)
            .with_schemes(&[SignatureScheme::RSA_PKCS1_SHA256])
            .is_err()
    );
    let mut only384 = pss(63)
        .with_schemes(&[SignatureScheme::RSA_PSS_RSAE_SHA384])
        .unwrap();
    assert!(
        only384
            .sign_with(SignatureScheme::RSA_PSS_RSAE_SHA256, b"x")
            .is_err()
    );
    assert!(
        only384
            .sign_with(SignatureScheme::RSA_PSS_RSAE_SHA384, b"x")
            .is_ok()
    );
    let mut k = RsaPkcs1Signer::new(rsa_private());
    assert!(
        k.sign_with(SignatureScheme::RSA_PSS_RSAE_SHA256, b"x")
            .is_err()
    );
    assert!(
        RsaPkcs1Signer::new(rsa_private())
            .with_schemes(&[SignatureScheme::RSA_PSS_RSAE_SHA256])
            .is_err()
    );
    let mut e = EcdsaSigner::p256(p256_key());
    assert!(
        e.sign_with(SignatureScheme::ECDSA_SECP384R1_SHA384, b"x")
            .is_err()
    );
    // The traits report what the type can do.
    use tlskit::tls12_server::{Signer as S12, SignerKind};
    use tlskit::tls13_server::Signer as S13;
    assert_eq!(S12::kind(&p), SignerKind::Rsa);
    assert_eq!(S12::kind(&k), SignerKind::Rsa);
    assert_eq!(S12::kind(&e), SignerKind::Ecdsa);
    assert_eq!(S13::scheme(&p), SignatureScheme::RSA_PSS_RSAE_SHA256);
    assert_eq!(S13::scheme(&only384), SignatureScheme::RSA_PSS_RSAE_SHA384);
    assert_eq!(S12::schemes(&p), hashes().map(|h| h.0));
    assert_eq!(
        S12::schemes(&k),
        [
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512
        ]
    );
}

// ================================================================ (5) the randomness contract

/// A source that records its calls and can fail from the `fail_at`-th call on.
struct Script {
    rng: Rng,
    calls: usize,
    fail_at: Option<usize>,
    sizes: std::sync::Arc<std::sync::Mutex<Vec<usize>>>,
}

impl Random for Script {
    fn fill(&mut self, out: &mut [u8]) -> core::result::Result<(), RandomError> {
        let n = self.calls;
        self.calls += 1;
        if self.fail_at.is_some_and(|f| n >= f) {
            return Err(RandomError);
        }
        self.sizes.lock().unwrap().push(out.len());
        out.copy_from_slice(&self.rng.bytes(out.len()));
        Ok(())
    }
}

fn script(seed: u64, fail_at: Option<usize>) -> Script {
    Script {
        rng: Rng(seed),
        calls: 0,
        fail_at,
        sizes: Default::default(),
    }
}

#[test]
fn tls13_inputs_come_from_a_random_in_a_fixed_order() {
    let mut src = Rng(70);
    let want_random = src.bytes(32);
    let want_sid = src.bytes(32);
    let want_x = src.bytes(32);
    let groups = [NamedGroup::X25519];
    let i = ClientInputs::from_random(&mut script(70, None), &groups, true).unwrap();
    assert_eq!(i.random.to_vec(), want_random);
    assert_eq!(i.legacy_session_id, want_sid);
    assert_eq!(i.x25519_secret.map(|s| s.to_vec()), Some(want_x.clone()));
    assert!(i.p256_secret.is_none() && i.p384_secret.is_none());
    // Without compatibility mode the session id is empty and the secret is the next draw.
    let i = ClientInputs::from_random(&mut script(70, None), &groups, false).unwrap();
    assert!(i.legacy_session_id.is_empty());
    assert_eq!(i.x25519_secret.map(|s| s.to_vec()), Some(want_sid));
    // All three groups get a secret; the server's inputs have no session id.
    let all = [
        NamedGroup::X25519,
        NamedGroup::SECP256R1,
        NamedGroup::SECP384R1,
    ];
    let i = ClientInputs::from_random(&mut script(71, None), &all, false).unwrap();
    assert!(i.x25519_secret.is_some() && i.p256_secret.is_some() && i.p384_secret.is_some());
    let s = ServerInputs::from_random(&mut script(72, None), &all).unwrap();
    assert_eq!(s.random.to_vec(), Rng(72).bytes(32));
    assert!(s.x25519_secret.is_some() && s.p256_secret.is_some() && s.p384_secret.is_some());
    let s = ServerInputs::from_random(&mut script(72, None), &[NamedGroup::SECP256R1]).unwrap();
    assert!(s.x25519_secret.is_none() && s.p256_secret.is_some() && s.p384_secret.is_none());
}

#[test]
fn tls13_inputs_report_a_failing_source_and_an_unknown_group() {
    // A failure at each draw, in turn, is an error and no inputs.
    for fail_at in 0..4 {
        let all = [NamedGroup::X25519, NamedGroup::SECP256R1];
        assert!(
            ClientInputs::from_random(&mut script(73, Some(fail_at)), &all, true).is_err(),
            "client, failing at {fail_at}"
        );
    }
    for fail_at in 0..3 {
        let all = [NamedGroup::X25519, NamedGroup::SECP384R1];
        assert!(
            ServerInputs::from_random(&mut script(73, Some(fail_at)), &all).is_err(),
            "server, failing at {fail_at}"
        );
    }
    assert!(
        ClientInputs::from_random(&mut script(74, None), &[NamedGroup(0x0100)], false).is_err()
    );
    assert!(ServerInputs::from_random(&mut script(74, None), &[NamedGroup(0x0100)]).is_err());
}

#[test]
fn a_scalar_the_curve_refuses_is_drawn_again() {
    // The first 32 octets are zero (no valid P-256 scalar): the second draw is used.
    struct ZeroThenGood(usize);
    impl Random for ZeroThenGood {
        fn fill(&mut self, out: &mut [u8]) -> core::result::Result<(), RandomError> {
            self.0 += 1;
            // draw 1 is `random`, draw 2 is the first scalar attempt
            out.fill(if self.0 == 2 { 0 } else { 0x11 });
            Ok(())
        }
    }
    let i =
        ClientInputs::from_random(&mut ZeroThenGood(0), &[NamedGroup::SECP256R1], false).unwrap();
    assert_eq!(i.p256_secret, Some([0x11; 32]));
    let s = ServerInputs::from_random(&mut ZeroThenGood(0), &[NamedGroup::SECP256R1]).unwrap();
    assert_eq!(s.p256_secret, Some([0x11; 32]));
    // A source that never gives a valid scalar ends in an error, not a loop.
    struct Zeros;
    impl Random for Zeros {
        fn fill(&mut self, out: &mut [u8]) -> core::result::Result<(), RandomError> {
            out.fill(0);
            Ok(())
        }
    }
    assert!(ClientInputs::from_random(&mut Zeros, &[NamedGroup::SECP256R1], false).is_err());
}

#[test]
fn tls12_and_dtls_engines_run_on_the_fallible_random() {
    // tls12 client and server, both driven by FailClosedRandom over a fallible source.
    let (rc, fc) = FailClosedRandom::new(Box::new(script(80, None)));
    let (rs, fs) = FailClosedRandom::new(Box::new(script(81, None)));
    let mut c = Client12::new(
        client12_cfg(
            ECDHE_ECDSA_GCM128,
            &[SignatureScheme::ECDSA_SECP256R1_SHA256],
        ),
        Box::new(rc),
        SigAuth::new(p256_pk()),
    )
    .unwrap();
    let mut s = Server12::new(
        server12_cfg(ECDHE_ECDSA_GCM128, Box::new(EcdsaSigner::p256(p256_key()))),
        Box::new(rs),
    )
    .unwrap();
    run(&mut c, &mut s).unwrap();
    assert!(c.is_established() && s.is_established());
    assert!(!fc.has_failed() && !fs.has_failed());

    // dtls client and server too.
    let (rc, fc) = FailClosedRandom::new(Box::new(script(82, None)));
    let (rs, fs) = FailClosedRandom::new(Box::new(script(83, None)));
    let mut c = DtlsClient::new(dtls_cfg(), Box::new(rc), SigAuth::new(p256_pk()), 0).unwrap();
    let mut s = DtlsServer::new(
        dtls_server_cfg(Box::new(EcdsaSigner::p256(p256_key()))),
        Box::new(rs),
    )
    .unwrap();
    dtls_run(&mut c, &mut s).unwrap();
    assert!(c.is_established() && s.is_established());
    assert!(!fc.has_failed() && !fs.has_failed());
}

#[test]
fn the_adapter_fails_closed_and_stays_failed() {
    // A source that fails once, on its second request, and would work again afterwards.
    struct FailsOnce(usize);
    impl Random for FailsOnce {
        fn fill(&mut self, out: &mut [u8]) -> core::result::Result<(), RandomError> {
            self.0 += 1;
            if self.0 == 2 {
                return Err(RandomError);
            }
            out.fill(0x33);
            Ok(())
        }
    }
    let (adapter, failure) = FailClosedRandom::new(Box::new(FailsOnce(0)));
    let mut r: Box<dyn tlskit::tls12::Random + Send> = Box::new(adapter);
    let mut a = [0u8; 8];
    r.fill(&mut a);
    assert_eq!(a, [0x33; 8]);
    assert!(!failure.has_failed());
    // The second request fails: zeroes, and the verdict is shared with every clone of the handle.
    let mut b = [0xffu8; 8];
    r.fill(&mut b);
    assert_eq!(b, [0; 8]);
    let seen_by_clone = failure.clone();
    assert!(failure.has_failed() && seen_by_clone.has_failed());
    // Sticky: the source would give octets again, but it is not asked and its octets are not used.
    let mut c = [0xffu8; 8];
    r.fill(&mut c);
    assert_eq!(c, [0; 8]);
    // A failure while a client is built is visible straight after construction.
    let (adapter, failure) = FailClosedRandom::new(Box::new(script(85, Some(0))));
    let _ = Client12::new(
        client12_cfg(
            ECDHE_ECDSA_GCM128,
            &[SignatureScheme::ECDSA_SECP256R1_SHA256],
        ),
        Box::new(adapter),
        SigAuth::new(p256_pk()),
    );
    assert!(failure.has_failed());
}

// ================================================================ DTLS helpers

fn dtls_cfg() -> dtls::Config {
    let mut c = dtls::Config::default();
    c.tls = client12_cfg(
        ECDHE_ECDSA_GCM128,
        &[SignatureScheme::ECDSA_SECP256R1_SHA256],
    );
    c
}

fn dtls_server_cfg(signer: Box<dyn tlskit::tls12_server::Signer + Send>) -> DtlsServerConfig {
    DtlsServerConfig::new(
        server12_cfg(ECDHE_ECDSA_GCM128, signer),
        b"198.51.100.7:50123".to_vec(),
        [0x5a; 32],
    )
}

fn dtls_client(auth: SigAuth, seed: u64) -> DtlsClient<SigAuth> {
    DtlsClient::new(dtls_cfg(), tls12_support::random(seed), auth, 0).unwrap()
}

fn dtls_server(signer: Box<dyn tlskit::tls12_server::Signer + Send>, seed: u64) -> DtlsServer {
    DtlsServer::new(dtls_server_cfg(signer), tls12_support::random(seed)).unwrap()
}

/// Lock-step datagram exchange, no loss; the first error either side reports.
fn dtls_run(c: &mut DtlsClient<SigAuth>, s: &mut DtlsServer) -> Result<()> {
    let mut first = None;
    for step in 0..60u64 {
        let now = step * 10;
        let mut moved = false;
        while let Some(d) = c.poll_transmit() {
            moved = true;
            if let Err(e) = s.handle_datagram(now, &d) {
                first.get_or_insert(e);
            }
        }
        while let Some(d) = s.poll_transmit() {
            moved = true;
            if let Err(e) = c.handle_datagram(now, &d) {
                first.get_or_insert(e);
            }
        }
        if !moved {
            break;
        }
    }
    first.map_or(Ok(()), Err)
}

/// Round four, case H (`docs/notes/interop.md`): `tlskit dtls connect --sigalgs rsa_pss_pss_sha256` to an OpenSSL
/// `s_server -dtls1_2` with an `id-RSASSA-PSS` certificate ended in OpenSSL's "no shared cipher". The cause is not in
/// this crate: the DTLS 1.2 `ClientHello` carries the same suites and `signature_algorithms` as the TLS 1.2 one (checked
/// byte for byte in round five), OpenSSL's own `s_client -dtls1_2` fails against that `s_server` in the same way, and
/// the crate's DTLS client and server complete with `rsa_pss_pss_sha256` as this test shows: the scheme is offered, chosen
/// by the server, and verified by the client's Authenticator.
#[test]
fn a_dtls12_handshake_with_a_pss_pss_signer_completes_and_reports_the_pss_pss_scheme() {
    let mut cfg = dtls_cfg();
    cfg.tls = client12_cfg(ECDHE_RSA_GCM128, &[sigverify::RSA_PSS_PSS_SHA256]);
    let mut c =
        DtlsClient::new(cfg, tls12_support::random(140), SigAuth::new(rsa_pk()), 0).unwrap();
    let server_cfg = DtlsServerConfig::new(
        server12_cfg(
            ECDHE_RSA_GCM128,
            Box::new(RsaPssSigner::new_pss_pss(rsa_private(), rng(141))),
        ),
        b"198.51.100.7:50123".to_vec(),
        [0x5a; 32],
    );
    let mut s = DtlsServer::new(server_cfg, tls12_support::random(142)).unwrap();
    dtls_run(&mut c, &mut s).unwrap();
    assert!(c.is_established() && s.is_established());
    assert_eq!(c.authenticator().schemes, [sigverify::RSA_PSS_PSS_SHA256]);
    // A server that signs with a scheme the client did not list is refused.
    let mut cfg = dtls_cfg();
    cfg.tls = client12_cfg(ECDHE_RSA_GCM128, &[SignatureScheme::RSA_PSS_RSAE_SHA256]);
    let mut c =
        DtlsClient::new(cfg, tls12_support::random(143), SigAuth::new(rsa_pk()), 0).unwrap();
    let server_cfg = DtlsServerConfig::new(
        server12_cfg(
            ECDHE_RSA_GCM128,
            Box::new(RsaPssSigner::new_pss_pss(rsa_private(), rng(144))),
        ),
        b"198.51.100.7:50123".to_vec(),
        [0x5a; 32],
    );
    let mut s = DtlsServer::new(server_cfg, tls12_support::random(145)).unwrap();
    assert!(dtls_run(&mut c, &mut s).is_err());
    assert!(!c.is_established());
}

// ================================================================ (3) a received alert, in every engine

/// A plaintext alert record as a TLS peer sends before any key exists.
fn tls_alert_record(level: u8, code: u8) -> Vec<u8> {
    vec![21, 3, 3, 0, 2, level, code]
}

/// The same as one epoch-0 DTLS 1.2 record.
fn dtls_alert_record(level: u8, code: u8) -> Vec<u8> {
    vec![21, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 7, 0, 2, level, code]
}

/// What an engine did with an alert: the error `handle_input` returned and the events it queued.
#[derive(Debug, PartialEq, Eq)]
struct Reaction {
    error: Option<Error>,
    /// `Some(alert)` when an `AlertReceived` event was queued.
    alert_event: Option<Alert>,
    /// A closure event (`Closed`/`PeerClosed`).
    closed: bool,
    /// Octets the engine queued in answer.
    answered: bool,
}

type Probe = Box<dyn Fn(u8, u8) -> Reaction>;

fn probe_client13() -> Probe {
    Box::new(|level, code| {
        let mut c = client13(SigAuth::new(p256_pk()), 90);
        let _hello = c.take_output();
        let error = c.handle_input(&tls_alert_record(level, code)).err();
        let (mut alert_event, mut closed) = (None, false);
        while let Some(e) = c.poll_event() {
            match e {
                Event13::AlertReceived(a) => alert_event = Some(a),
                Event13::PeerClosed => closed = true,
                _ => {}
            }
        }
        Reaction {
            error,
            alert_event,
            closed,
            answered: !c.take_output().is_empty(),
        }
    })
}

fn probe_server13() -> Probe {
    Box::new(|level, code| {
        let mut s = server13(EcdsaSigner::p256(p256_key()), 91);
        let error = s.handle_input(&tls_alert_record(level, code)).err();
        let (mut alert_event, mut closed) = (None, false);
        while let Some(e) = s.poll_event() {
            match e {
                Event13::AlertReceived(a) => alert_event = Some(a),
                Event13::PeerClosed => closed = true,
                _ => {}
            }
        }
        Reaction {
            error,
            alert_event,
            closed,
            answered: !s.take_output().is_empty(),
        }
    })
}

fn events12(poll: &mut dyn FnMut() -> Option<Event12>) -> (Option<Alert>, bool) {
    let (mut alert_event, mut closed) = (None, false);
    while let Some(e) = poll() {
        match e {
            Event12::AlertReceived(a) => alert_event = Some(a),
            Event12::Closed => closed = true,
            _ => {}
        }
    }
    (alert_event, closed)
}

fn probe_client12() -> Probe {
    Box::new(|level, code| {
        let mut c = client12(
            ECDHE_ECDSA_GCM128,
            &[SignatureScheme::ECDSA_SECP256R1_SHA256],
            SigAuth::new(p256_pk()),
            92,
        );
        let _hello = c.take_output();
        let error = c.handle_input(&tls_alert_record(level, code)).err();
        let (alert_event, closed) = events12(&mut || c.poll_event());
        Reaction {
            error,
            alert_event,
            closed,
            answered: !c.take_output().is_empty(),
        }
    })
}

fn probe_server12() -> Probe {
    Box::new(|level, code| {
        let mut s = server12(
            ECDHE_ECDSA_GCM128,
            Box::new(EcdsaSigner::p256(p256_key())),
            93,
        );
        let error = s.handle_input(&tls_alert_record(level, code)).err();
        let (alert_event, closed) = events12(&mut || s.poll_event());
        Reaction {
            error,
            alert_event,
            closed,
            answered: !s.take_output().is_empty(),
        }
    })
}

fn probe_facade(only12: bool) -> Probe {
    Box::new(move |level, code| {
        let mut c = facade(SigAuth::new(p256_pk()), only12, 94);
        let _hello = c.take_output();
        let error = c.handle_input(&tls_alert_record(level, code)).err();
        let (mut alert_event, mut closed) = (None, false);
        while let Some(e) = c.poll_event() {
            match e {
                FEvent::AlertReceived(a) => alert_event = Some(a),
                FEvent::PeerClosed => closed = true,
                _ => {}
            }
        }
        Reaction {
            error,
            alert_event,
            closed,
            answered: !c.take_output().is_empty(),
        }
    })
}

fn dtls_events(poll: &mut dyn FnMut() -> Option<DtlsEvent>) -> (Option<Alert>, bool) {
    let (mut alert_event, mut closed) = (None, false);
    while let Some(e) = poll() {
        match e {
            DtlsEvent::Alert(a) => alert_event = Some(a),
            DtlsEvent::Closed => closed = true,
            _ => {}
        }
    }
    (alert_event, closed)
}

fn probe_dtls_client() -> Probe {
    Box::new(|level, code| {
        let mut c = dtls_client(SigAuth::new(p256_pk()), 95);
        while c.poll_transmit().is_some() {}
        let error = c.handle_datagram(1, &dtls_alert_record(level, code)).err();
        let (alert_event, closed) = dtls_events(&mut || c.poll_event());
        Reaction {
            error,
            alert_event,
            closed,
            answered: c.poll_transmit().is_some(),
        }
    })
}

fn probe_dtls_server() -> Probe {
    Box::new(|level, code| {
        // Past the cookie round: the server holds state and waits for the client's second flight.
        let mut c = dtls_client(SigAuth::new(p256_pk()), 96);
        let mut s = dtls_server(Box::new(EcdsaSigner::p256(p256_key())), 97);
        let mut now = 0;
        while s.is_stateless() {
            now += 1;
            while let Some(d) = c.poll_transmit() {
                s.handle_datagram(now, &d).unwrap();
            }
            while let Some(d) = s.poll_transmit() {
                c.handle_datagram(now, &d).unwrap();
            }
        }
        while s.poll_transmit().is_some() {}
        let error = s
            .handle_datagram(now + 1, &dtls_alert_record(level, code))
            .err();
        let (alert_event, closed) = dtls_events(&mut || s.poll_event());
        Reaction {
            error,
            alert_event,
            closed,
            answered: s.poll_transmit().is_some(),
        }
    })
}

/// The engines of each family: (name, probe).
fn tls13_family() -> Vec<(&'static str, Probe)> {
    vec![
        ("tls13 client", probe_client13()),
        ("tls13 server", probe_server13()),
        ("facade client (tls13)", probe_facade(false)),
    ]
}

fn tls12_family() -> Vec<(&'static str, Probe)> {
    vec![
        ("tls12 client", probe_client12()),
        ("tls12 server", probe_server12()),
        ("dtls client", probe_dtls_client()),
        ("dtls server", probe_dtls_server()),
    ]
}

#[test]
fn a_fatal_alert_is_a_typed_error_and_an_event_in_every_engine() {
    // Every description code, at the fatal level, before the handshake has keys: the error carries the alert, the
    // alert event carries the same alert, nothing is sent back, no closure is reported. The four TLS 1.2 family
    // engines do this for every code including `close_notify` and `user_canceled` (the level decides in TLS 1.2).
    for (name, probe) in tls12_family() {
        for code in 0..=255u8 {
            let r = probe(2, code);
            let a = Alert::from_u8(code);
            assert_eq!(
                r,
                Reaction {
                    error: Some(Error::Alert(a)),
                    alert_event: Some(a),
                    closed: false,
                    answered: false
                },
                "{name}, code {code}"
            );
        }
    }
}

#[test]
fn tls13_engines_take_the_description_not_the_level() {
    // TLS 1.3 has no alert levels (RFC 9846 section 6): the description alone decides. Before the handshake is
    // done `close_notify` is a fatal protocol error like any other; `user_canceled` is ignored.
    for (name, probe) in tls13_family() {
        for level in [1u8, 2] {
            for code in 0..=255u8 {
                let r = probe(level, code);
                let a = Alert::from_u8(code);
                if a == Alert::UserCanceled {
                    assert_eq!(
                        r,
                        Reaction {
                            error: None,
                            alert_event: None,
                            closed: false,
                            answered: false
                        },
                        "{name}, level {level}, user_canceled is ignored"
                    );
                } else {
                    assert_eq!(
                        r,
                        Reaction {
                            error: Some(Error::Alert(a)),
                            alert_event: Some(a),
                            closed: false,
                            answered: false
                        },
                        "{name}, level {level}, code {code}"
                    );
                }
            }
        }
    }
}

#[test]
fn tls12_warning_alerts_are_closure_ignored_or_fatal_by_code() {
    // A warning-level alert in the TLS 1.2 family: `close_notify` closes (answered, `Closed`, no error);
    // `user_canceled`, `unrecognized_name` and `no_renegotiation` are ignored; any other warning is fatal and typed.
    for (name, probe) in tls12_family() {
        for code in 0..=255u8 {
            let r = probe(1, code);
            let a = Alert::from_u8(code);
            match a {
                Alert::CloseNotify => {
                    assert_eq!(r.error, None, "{name}: close_notify is not an error");
                    assert_eq!(
                        r.alert_event, None,
                        "{name}: close_notify is not an alert event"
                    );
                    assert!(r.closed, "{name}: close_notify closes");
                }
                Alert::UserCanceled | Alert::UnrecognizedName | Alert::NoRenegotiation => {
                    assert_eq!(
                        r,
                        Reaction {
                            error: None,
                            alert_event: None,
                            closed: false,
                            answered: false
                        },
                        "{name}: {a:?} is ignored"
                    );
                }
                _ => assert_eq!(
                    r,
                    Reaction {
                        error: Some(Error::Alert(a)),
                        alert_event: Some(a),
                        closed: false,
                        answered: false
                    },
                    "{name}, warning code {code}"
                ),
            }
        }
    }
}

#[test]
fn the_facade_reports_alerts_as_its_engine_does() {
    // Before the ServerHello, and on a TLS 1.2-only configuration, for every code at both levels.
    let probe = probe_facade(true);
    for level in [1u8, 2] {
        for code in 0..=255u8 {
            let r = probe(level, code);
            let a = Alert::from_u8(code);
            match (level, a) {
                (1, Alert::CloseNotify) => {
                    assert!(r.closed && r.error.is_none(), "close_notify closes")
                }
                (1, Alert::UserCanceled | Alert::UnrecognizedName | Alert::NoRenegotiation) => {
                    assert_eq!(r.error, None, "{a:?} is ignored")
                }
                _ => assert_eq!(r.error, Some(Error::Alert(a)), "level {level}, code {code}"),
            }
        }
    }
}

#[test]
fn an_alert_level_other_than_one_or_two() {
    // TLS 1.2: `illegal_parameter` goes out and the error is not a received alert; DTLS discards the record; TLS 1.3
    // has no levels, so the code alone decides (a fatal description is fatal at level 0 or 3 too).
    for level in [0u8, 3, 255] {
        for (name, probe) in [
            ("tls12 client", probe_client12()),
            ("tls12 server", probe_server12()),
        ] {
            let r = probe(level, 40);
            assert_eq!(
                r.error,
                Some(Error::Invalid("alert level")),
                "{name}, level {level}"
            );
            assert!(
                r.answered && r.alert_event.is_none() && !r.closed,
                "{name}, level {level}"
            );
        }
        for (name, probe) in [
            ("dtls client", probe_dtls_client()),
            ("dtls server", probe_dtls_server()),
        ] {
            let r = probe(level, 40);
            assert_eq!(
                r,
                Reaction {
                    error: None,
                    alert_event: None,
                    closed: false,
                    answered: false
                },
                "{name}, level {level}"
            );
        }
        for (name, probe) in tls13_family() {
            let r = probe(level, 40);
            assert_eq!(
                r.error,
                Some(Error::Alert(Alert::HandshakeFailure)),
                "{name}, level {level}"
            );
            assert_eq!(
                r.alert_event,
                Some(Alert::HandshakeFailure),
                "{name}, level {level}"
            );
        }
    }
}

/// A fatal alert after the handshake, protected: the client abort reaches the server engine of each kind as the
/// same typed error and event, and a `close_notify` is a closure, not an error.
#[test]
fn a_protected_alert_after_the_handshake_reaches_every_server_engine() {
    // TLS 1.3 server.
    let mut c = client13(SigAuth::new(p256_pk()), 100);
    let mut s = server13(EcdsaSigner::p256(p256_key()), 101);
    run(&mut c, &mut s).unwrap();
    c.abort_with_alert(Alert::AccessDenied).unwrap();
    assert_eq!(
        s.handle_input(&c.take_output()),
        Err(Error::Alert(Alert::AccessDenied))
    );
    let mut saw = None;
    while let Some(e) = s.poll_event() {
        if let Event13::AlertReceived(a) = e {
            saw = Some(a);
        }
    }
    assert_eq!(saw, Some(Alert::AccessDenied));

    // TLS 1.2 server (the gap: this was only the error before).
    for code in [40u8, 21, 100, 255] {
        let alert = Alert::from_u8(code);
        let mut c = client12(
            ECDHE_ECDSA_GCM128,
            &[SignatureScheme::ECDSA_SECP256R1_SHA256],
            SigAuth::new(p256_pk()),
            102,
        );
        let mut s = server12(
            ECDHE_ECDSA_GCM128,
            Box::new(EcdsaSigner::p256(p256_key())),
            103,
        );
        run(&mut c, &mut s).unwrap();
        c.abort_with_alert(alert).unwrap();
        assert_eq!(
            s.handle_input(&c.take_output()),
            Err(Error::Alert(alert)),
            "code {code}"
        );
        assert_eq!(
            events12(&mut || s.poll_event()),
            (Some(alert), false),
            "code {code}"
        );
        assert!(
            s.take_output().is_empty(),
            "nothing is sent in answer to an alert"
        );
        assert!(s.is_closed());
    }

    // close_notify from the client is a closure for the TLS 1.2 server: no error, `Closed`, answered.
    let mut c = client12(
        ECDHE_ECDSA_GCM128,
        &[SignatureScheme::ECDSA_SECP256R1_SHA256],
        SigAuth::new(p256_pk()),
        104,
    );
    let mut s = server12(
        ECDHE_ECDSA_GCM128,
        Box::new(EcdsaSigner::p256(p256_key())),
        105,
    );
    run(&mut c, &mut s).unwrap();
    c.close().unwrap();
    s.handle_input(&c.take_output()).unwrap();
    assert_eq!(events12(&mut || s.poll_event()), (None, true));
    assert!(
        !s.take_output().is_empty(),
        "the server answers with its own close_notify"
    );
}

#[test]
fn a_protected_alert_after_the_handshake_reaches_the_dtls_engines() {
    // The server side: the DTLS client has no abort, so a TLS-level close is the closure case, and a scripted
    // protected alert is covered by tests/dtls_server.rs; here the client sees the server's close_notify.
    let mut c = dtls_client(SigAuth::new(p256_pk()), 110);
    let mut s = dtls_server(Box::new(EcdsaSigner::p256(p256_key())), 111);
    dtls_run(&mut c, &mut s).unwrap();
    s.close().unwrap();
    dtls_run(&mut c, &mut s).unwrap();
    let (alert, closed) = dtls_events(&mut || c.poll_event());
    assert_eq!((alert, closed), (None, true));
}

// ================================================================ (6) legacy TLS 1.0 and 1.1: built as an opt-in (2026-12-05)

// RFC 8996 (BCP 195, current) says TLS 1.0 and 1.1 MUST NOT be used and that their negotiation MUST NOT be permitted.
// The owner decision of 2026-12-05 (D12) builds them anyway as an explicit, named opt-in that no default path reaches
// (`docs/notes/legacy-tls.md`; the engine and its loopback, interop and mutation tests are `tests/legacy_tls.rs`).
// This was the stub of the open row; it is filled in with the one property that belongs to the API-gap list: the
// default configuration refuses a floor below TLS 1.2, and the opt-in is a typed value of its own.
#[test]
fn legacy_tls_1_0_and_1_1_opt_in_is_an_owner_decision() {
    use tlskit::tls::{Config, ConfigError, LegacyTls};
    let default = Config::builder().build().unwrap();
    assert_eq!(default.legacy_tls(), LegacyTls::Refused);
    assert_eq!(default.floor(), ProtocolVersion::Tls12);
    for floor in [ProtocolVersion::Tls10, ProtocolVersion::Tls11] {
        let mut b = Config::builder();
        b.floor = floor;
        assert_eq!(b.build().unwrap_err(), ConfigError::LegacyTlsNotAllowed);
    }
    let opted = Config::builder()
        .with_legacy_tls(ProtocolVersion::Tls11)
        .build()
        .unwrap();
    assert_eq!(
        (opted.legacy_tls(), opted.floor()),
        (LegacyTls::Allowed, ProtocolVersion::Tls11)
    );
}

// ================================================================ (7) RsaPssSigner for an id-RSASSA-PSS key (clikeys, 2026-12-05)

// RFC 9846 section 4.3.3: `rsa_pss_pss_*` is the same RSASSA-PSS (MGF1 with the scheme's hash, a salt as long as the
// digest) as `rsa_pss_rsae_*`; the difference is the OID of the certificate key. `RsaPssSigner::new_pss_pss` is the
// signer of the first, `new` of the second, and neither signs the other's schemes.
#[test]
fn the_pss_pss_signer_signs_only_pss_pss_schemes_and_the_rsae_signer_only_rsae() {
    for (scheme, version) in [
        (sigverify::RSA_PSS_PSS_SHA256, ProtocolVersion::Tls13),
        (sigverify::RSA_PSS_PSS_SHA384, ProtocolVersion::Tls13),
        (sigverify::RSA_PSS_PSS_SHA512, ProtocolVersion::Tls12),
    ] {
        let mut s = RsaPssSigner::new_pss_pss(rsa_private(), rng(120))
            .with_schemes(&[scheme])
            .unwrap();
        let sig = s.sign_with(scheme, b"content").unwrap();
        let k = rsa_key();
        sigverify::verify(
            scheme,
            &PublicKeyMaterial::Rsa {
                modulus: &k.n,
                exponent: &k.e,
            },
            b"content",
            &sig,
            version,
        )
        .unwrap();
        // The other family is refused, by `with_schemes` and by `sign_with`.
        assert!(
            RsaPssSigner::new_pss_pss(rsa_private(), rng(121))
                .with_schemes(&[SignatureScheme::RSA_PSS_RSAE_SHA256])
                .is_err()
        );
        assert!(
            s.sign_with(SignatureScheme::RSA_PSS_RSAE_SHA256, b"x")
                .is_err()
        );
    }
    assert!(
        RsaPssSigner::new(rsa_private(), rng(122))
            .with_schemes(&[sigverify::RSA_PSS_PSS_SHA256])
            .is_err()
    );
    let mut rsae = pss(123);
    assert!(rsae.sign_with(sigverify::RSA_PSS_PSS_SHA256, b"x").is_err());
    // The default list of the pss_pss signer, and what each of the two traits offers first.
    let p = RsaPssSigner::new_pss_pss(rsa_private(), rng(124));
    assert_eq!(
        tlskit::tls12_server::Signer::schemes(&p),
        &[
            sigverify::RSA_PSS_PSS_SHA256,
            sigverify::RSA_PSS_PSS_SHA384,
            sigverify::RSA_PSS_PSS_SHA512
        ]
    );
    assert_eq!(
        tlskit::tls13_server::Signer::scheme(&p),
        sigverify::RSA_PSS_PSS_SHA256
    );
}

#[test]
fn a_tls13_handshake_with_a_pss_pss_signer_reports_the_pss_pss_scheme() {
    let cfg = Config13 {
        server_name: Some(NAME.into()),
        signature_algorithms: vec![
            sigverify::RSA_PSS_PSS_SHA256.0,
            SignatureScheme::ECDSA_SECP256R1_SHA256.0,
        ],
        ..Config13::default()
    };
    let inputs = ClientInputs::from_random(&mut *rng(125), &cfg.key_share_groups, false).unwrap();
    let mut c = Client13::new(cfg, inputs, SigAuth::new(rsa_pk())).unwrap();
    let mut s = server13(RsaPssSigner::new_pss_pss(rsa_private(), rng(126)), 127);
    run(&mut c, &mut s).unwrap();
    assert!(c.is_connected() && s.is_connected());
    assert_eq!(
        c.handshake().authenticator().schemes,
        [sigverify::RSA_PSS_PSS_SHA256]
    );
}

#[test]
fn a_tls12_handshake_with_a_pss_pss_signer_completes_and_reports_the_pss_pss_scheme() {
    // RFC 9846 section 4.3.3: the scheme values are the same in TLS 1.2; a certificate that carries the id-RSASSA-PSS OID
    // is signed with `rsa_pss_pss_*` there too (the Authenticator judges the key, as for every scheme).
    let mut c = client12(
        ECDHE_RSA_GCM128,
        &[sigverify::RSA_PSS_PSS_SHA256],
        SigAuth::new(rsa_pk()),
        128,
    );
    let signer = RsaPssSigner::new_pss_pss(rsa_private(), rng(129));
    let mut s = server12(ECDHE_RSA_GCM128, Box::new(signer), 130);
    run(&mut c, &mut s).unwrap();
    assert!(c.is_established());
    assert_eq!(c.authenticator().schemes, [sigverify::RSA_PSS_PSS_SHA256]);
    // A server that signs with a scheme the client did not list is still refused.
    let mut c = client12(
        ECDHE_RSA_GCM128,
        &[SignatureScheme::RSA_PSS_RSAE_SHA256],
        SigAuth::new(rsa_pk()),
        131,
    );
    let signer = RsaPssSigner::new_pss_pss(rsa_private(), rng(132));
    let mut s = server12(ECDHE_RSA_GCM128, Box::new(signer), 133);
    assert!(run(&mut c, &mut s).is_err());
    assert!(!c.is_established());
}
