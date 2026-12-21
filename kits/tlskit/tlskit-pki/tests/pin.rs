//! SPKI pinning (`tlskit_pki::pin`): the pin text, each rejection with its alert, and whole handshakes of
//! `tlskit::tls::Client` against the crate's own `tlskit::tls::Server` in TLS 1.3 and TLS 1.2, for a pinned server and,
//! in the other direction, a pinned client.

// Test code: narrowing casts on small test values and short names from the specifications.
#![allow(clippy::pedantic)]

mod support;

use support::*;
use tlskit::Alert;
use tlskit::auth::{
    Authenticator, ClientAuthConfig, ClientCredential, ProtocolVersion, RawPublicKeyAuth,
    ServerAuth, SignatureScheme, Verdict,
};
use tlskit::signer::{EcdsaSigner, RsaPkcs1Signer, RsaPssSigner};
use tlskit::spki::Error;
use tlskit::tls::{Client, Config, ConfigBuilder, Random, RandomError, Server, ServerTls13};
use tlskit::tls12_server::{Credential, ServerConfig as Config12, Signer as Signer12};
use tlskit::tls13_server::ServerConfig as Config13;
use tlskit_pki::key::{self, PrivateKey};
use tlskit_pki::pin::{SpkiPin, SpkiPinAuthenticator};

const BOTH: [ProtocolVersion; 2] = [ProtocolVersion::Tls13, ProtocolVersion::Tls12];
const CONTENT: &[u8] = b"the content a handshake signature covers";

// ---- the pin and its text ------------------------------------------------------------------------------------------

fn pin_of(pem: &str) -> SpkiPin {
    SpkiPin::of_certificate(&der_of(pem)).unwrap()
}

#[test]
fn a_pin_is_read_from_the_cli_text_and_from_base64() {
    let pin = pin_of(P256_CRT);
    // The base64 is what `openssl` printed for the fixture (support/mod.rs).
    assert_eq!(P256_PIN.parse::<SpkiPin>().unwrap(), pin);
    let hex: String = pin.digest().iter().map(|b| format!("{b:02x}")).collect();
    let colons: Vec<String> = pin.digest().iter().map(|b| format!("{b:02X}")).collect();
    for text in [
        format!("spki-sha256:{hex}"),
        format!("spki-sha256:{}", hex.to_uppercase()),
        format!("spki-sha256:{}", colons.join(":")),
    ] {
        assert_eq!(text.parse::<SpkiPin>().unwrap(), pin, "{text}");
    }
    assert_eq!(pin.to_string(), format!("spki-sha256:{hex}"));
    assert_eq!(SpkiPin::new(pin.digest()), pin);
    assert!(pin.matches_certificate(&der_of(P256_CRT)));
    assert!(!pin.matches_certificate(&der_of(RSA_CRT)));
    assert!(!pin.matches_certificate(&[0x30, 0x00]));

    for bad in [
        String::new(),
        hex.clone(),
        format!("sha256:{hex}"),
        format!("spki-sha256:{}", &hex[2..]),
        format!("spki-sha256:{hex}00"),
        format!("spki-sha256:{}g", &hex[1..]),
        format!("spki-sha256:{}+f", &hex[2..]),
        format!("spki-sha256:{P256_PIN}"),
        P256_PIN.trim_end_matches('=').to_owned(),
        "AAAA".to_owned(),
    ] {
        assert!(bad.parse::<SpkiPin>().is_err(), "{bad}");
    }
}

#[test]
fn an_empty_pin_set_is_refused() {
    assert_eq!(
        SpkiPinAuthenticator::new([]).unwrap_err(),
        Error::Invalid("the pin set is empty")
    );
}

// ---- the verdict, called by hand -----------------------------------------------------------------------------------

fn judge(
    pin: SpkiPin,
    chain: &[&[u8]],
    scheme: SignatureScheme,
    signature: &[u8],
    version: ProtocolVersion,
) -> Verdict {
    SpkiPinAuthenticator::new([pin])
        .unwrap()
        .authenticate_server(&ServerAuth {
            version,
            server_name: None,
            certificates: chain.to_vec(),
            scheme,
            signed_content: CONTENT,
            signature,
        })
}

#[test]
fn a_leaf_that_is_missing_unreadable_or_of_an_unsupported_kind_is_refused() {
    let scheme = SignatureScheme::ECDSA_SECP256R1_SHA256;
    let v = ProtocolVersion::Tls13;
    let pin = pin_of(P256_CRT);
    assert_eq!(
        judge(pin, &[], scheme, b"", v),
        Verdict::Reject(Alert::BadCertificate)
    );
    assert_eq!(
        judge(pin, &[&[0x30, 0x00]], scheme, b"", v),
        Verdict::Reject(Alert::BadCertificate)
    );
    // A well formed certificate around a key this crate does not handle (the OID is Ed25519's), pinned.
    let spki = tlv(
        0x30,
        &[
            tlv(0x30, &tlv(0x06, &[0x2b, 0x65, 0x70])),
            tlv(0x03, &[0; 33]),
        ]
        .concat(),
    );
    let cert = cert_around(&spki);
    let pin = SpkiPin::of_certificate(&cert).unwrap();
    assert_eq!(
        judge(pin, &[&cert], SignatureScheme(0x0807), b"", v),
        Verdict::Reject(Alert::UnsupportedCertificate)
    );
}

#[test]
fn a_raw_public_key_is_refused() {
    let cert = der_of(P256_CRT);
    let spki = tlskit_pki::spki::spki_of_certificate(&cert).unwrap();
    let verdict = SpkiPinAuthenticator::new([pin_of(P256_CRT)])
        .unwrap()
        .authenticate_server_raw_public_key(&RawPublicKeyAuth {
            version: ProtocolVersion::Tls13,
            server_name: None,
            public_key: spki,
            scheme: SignatureScheme::ECDSA_SECP256R1_SHA256,
            signed_content: CONTENT,
            signature: b"",
        });
    assert_eq!(verdict, Verdict::Reject(Alert::UnsupportedCertificate));
}

#[test]
fn the_version_reaches_the_signature_check_unchanged() {
    // `rsa_pkcs1_sha256` is a TLS 1.2 scheme and never a TLS 1.3 one: the same signature, accepted and refused.
    let PrivateKey::Rsa(key) = key::from_pem(RSA_PK8).unwrap() else {
        panic!("not an RSA key")
    };
    let scheme = SignatureScheme::RSA_PKCS1_SHA256;
    let signature = Signer12::sign(&mut RsaPkcs1Signer::new(key), scheme, CONTENT).unwrap();
    let cert = der_of(RSA_CRT);
    let pin = pin_of(RSA_CRT);
    assert_eq!(
        judge(pin, &[&cert], scheme, &signature, ProtocolVersion::Tls12),
        Verdict::Accept
    );
    assert_eq!(
        judge(pin, &[&cert], scheme, &signature, ProtocolVersion::Tls13),
        Verdict::Reject(Alert::IllegalParameter)
    );
}

#[test]
fn a_scheme_that_does_not_fit_the_type_of_the_pinned_key_is_refused() {
    // An id-RSASSA-PSS key may not sign `rsa_pss_rsae_*` (RFC 9846 section 4.3.3). The arithmetic is the same, so
    // the signature would verify: only the check of the key's type refuses it.
    let PrivateKey::RsaPss { key, .. } = key::from_pem(PSS_PK8).unwrap() else {
        panic!("not an RSASSA-PSS key")
    };
    let scheme = SignatureScheme::RSA_PSS_RSAE_SHA256;
    let signature = RsaPssSigner::new(key, rng(3))
        .sign_with(scheme, CONTENT)
        .unwrap();
    let cert = der_of(PSS_CRT);
    assert_eq!(
        judge(
            pin_of(PSS_CRT),
            &[&cert],
            scheme,
            &signature,
            ProtocolVersion::Tls13
        ),
        Verdict::Reject(Alert::IllegalParameter)
    );
}

// ---- whole handshakes ----------------------------------------------------------------------------------------------

/// Not random: a test generator.
struct Xorshift(u64);

impl Random for Xorshift {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        for b in out {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            *b = self.0 as u8;
        }
        Ok(())
    }
}

fn rng(seed: u64) -> Box<dyn Random + Send> {
    Box::new(Xorshift(0x9e37_79b9_7f4a_7c15 ^ seed))
}

fn signer(pem: &str) -> EcdsaSigner {
    match key::from_pem(pem).unwrap() {
        PrivateKey::P256(k) => EcdsaSigner::p256(k),
        PrivateKey::P384(k) => EcdsaSigner::p384(k),
        _ => panic!("not an EC key"),
    }
}

/// A P-256 key that is nobody's certificate here: the server that only copied one.
fn stranger() -> EcdsaSigner {
    EcdsaSigner::p256(tlskit::p256::SecretKey::from_random_octets(&[0x42; 32]).unwrap())
}

/// A server of one version only, so that the version is what the test says.
fn server(
    version: ProtocolVersion,
    chain: Vec<Vec<u8>>,
    signer: EcdsaSigner,
    client_auth: Option<SpkiPinAuthenticator>,
) -> Server<EcdsaSigner> {
    let request = client_auth.is_some().then(ClientAuthConfig::required);
    let (tls13, tls12) = if version == ProtocolVersion::Tls13 {
        let config = Config13 {
            certificate_chain: chain,
            client_auth: request,
            ..Config13::default()
        };
        (Some(ServerTls13::new(config, signer)), None)
    } else {
        let mut config = Config12::new(vec![Credential::ecdhe(chain, Box::new(signer))]);
        config.client_auth = request;
        (None, Some(config))
    };
    let server = Server::new(tls13, tls12, rng(1)).unwrap();
    match client_auth {
        Some(auth) => server.with_client_authenticator(Box::new(auth)),
        None => server,
    }
}

fn client(pins: &[SpkiPin]) -> Client<SpkiPinAuthenticator> {
    let config = ConfigBuilder {
        server_name: Some("dns.example".into()),
        ..Config::builder()
    };
    let auth = SpkiPinAuthenticator::new(pins.iter().copied()).unwrap();
    Client::new(config.build().unwrap(), rng(2), auth).unwrap()
}

/// Moves octets until both are quiet; the first error of the client and of the server.
fn run(
    c: &mut Client<SpkiPinAuthenticator>,
    s: &mut Server<EcdsaSigner>,
) -> (Option<tlskit::Error>, Option<tlskit::Error>) {
    let (mut ce, mut se) = (None, None);
    for _ in 0..20 {
        let (to_server, to_client) = (c.take_output(), s.take_output());
        if to_server.is_empty() && to_client.is_empty() {
            return (ce, se);
        }
        if let Err(e) = s.handle_input(&to_server) {
            se.get_or_insert(e);
        }
        if let Err(e) = c.handle_input(&to_client) {
            ce.get_or_insert(e);
        }
    }
    panic!("never quiet");
}

/// The server presents `chain` and signs with `signer`; the client pins `pins`. What the client made of it.
fn handshake(
    version: ProtocolVersion,
    chain: &[&str],
    signer: EcdsaSigner,
    pins: &[SpkiPin],
) -> Result<(), tlskit::Error> {
    let chain = chain.iter().map(|p| der_of(p)).collect();
    let mut s = server(version, chain, signer, None);
    let mut c = client(pins);
    let (ce, se) = run(&mut c, &mut s);
    match ce {
        None => {
            assert_eq!(se, None);
            assert!(c.is_established() && s.is_established());
            assert_eq!(c.version(), Some(version));
            Ok(())
        }
        Some(e) => {
            assert!(!c.is_established() && !s.is_established());
            Err(e)
        }
    }
}

fn alert(a: Alert) -> Result<(), tlskit::Error> {
    Err(tlskit::Error::Alert(a))
}

#[test]
fn a_pinned_server_completes_in_tls13_and_tls12() {
    for v in BOTH {
        let got = handshake(v, &[P256_CRT], signer(P256_PK8), &[pin_of(P256_CRT)]);
        assert_eq!(got, Ok(()), "{v:?}");
    }
}

#[test]
fn any_pin_of_the_set_is_enough() {
    // The key in use is listed second, behind the one the server has moved away from (and then first).
    for v in BOTH {
        for pins in [
            [pin_of(P384_CRT), pin_of(P256_CRT)],
            [pin_of(P256_CRT), pin_of(P384_CRT)],
        ] {
            assert_eq!(
                handshake(v, &[P256_CRT], signer(P256_PK8), &pins),
                Ok(()),
                "{v:?}"
            );
        }
    }
}

#[test]
fn a_server_whose_key_is_not_pinned_is_refused() {
    for v in BOTH {
        let got = handshake(v, &[P256_CRT], signer(P256_PK8), &[pin_of(P384_CRT)]);
        assert_eq!(got, alert(Alert::CertificateUnknown), "{v:?}");
    }
}

#[test]
fn a_pinned_certificate_without_its_private_key_is_refused() {
    for v in BOTH {
        let got = handshake(v, &[P256_CRT], stranger(), &[pin_of(P256_CRT)]);
        assert_eq!(got, alert(Alert::DecryptError), "{v:?}");
    }
}

#[test]
fn a_pin_that_matches_only_a_certificate_after_the_leaf_is_refused() {
    // The server has its own key and appends the pinned certificate, which anyone can copy.
    for v in BOTH {
        let got = handshake(
            v,
            &[P256_CRT, RSA_CRT],
            signer(P256_PK8),
            &[pin_of(RSA_CRT)],
        );
        assert_eq!(got, alert(Alert::CertificateUnknown), "{v:?}");
    }
}

// ---- the other direction: a server that pins its clients -----------------------------------------------------------

/// A client that pins the server and answers the request with `cert` and `signer`. The alert the server sent, as the
/// client received it, and whether the server holds a connection.
fn client_auth(
    version: ProtocolVersion,
    pinned_client: SpkiPin,
    cert: &str,
    signer_of_client: EcdsaSigner,
) -> (Option<tlskit::Error>, bool) {
    let auth = SpkiPinAuthenticator::new([pinned_client]).unwrap();
    let mut s = server(
        version,
        vec![der_of(P256_CRT)],
        signer(P256_PK8),
        Some(auth),
    );
    let mut c = client(&[pin_of(P256_CRT)]);
    c.set_client_credentials(vec![ClientCredential::new(
        vec![der_of(cert)],
        Box::new(signer_of_client),
    )]);
    let (ce, _) = run(&mut c, &mut s);
    (ce, s.is_established())
}

#[test]
fn a_server_admits_a_pinned_client_key_and_no_other() {
    for v in BOTH {
        let pin = pin_of(P384_CRT);
        assert_eq!(
            client_auth(v, pin, P384_CRT, signer(P384_PK8)),
            (None, true),
            "{v:?}"
        );
        assert_eq!(
            client_auth(v, pin, P256_CRT, signer(P256_PK8)),
            (Some(tlskit::Error::Alert(Alert::CertificateUnknown)), false),
            "{v:?}"
        );
        // The pinned certificate without its key (a P-256 client, so that the stranger's key has its scheme).
        assert_eq!(
            client_auth(v, pin_of(P256_CRT), P256_CRT, stranger()),
            (Some(tlskit::Error::Alert(Alert::DecryptError)), false),
            "{v:?}"
        );
    }
}
