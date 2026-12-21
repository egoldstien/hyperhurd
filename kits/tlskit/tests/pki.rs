//! The `pki` feature: `tlskit::spki` and `tlskit::pin` without any other crate of the workspace. The RSA, P-384, P-521,
//! RSASSA-PSS, ML-DSA and refusal cases are in `tlskit-pki/tests/{spki,pin}.rs`, which run the same code through the
//! adapter's re-exports.
//!
//! The certificate (`tests/data/pki/p256.crt.der`), its private scalar and the pin text are those of the P-256 fixture
//! of `tlskit-pki/tests/data`, made and computed with `openssl` (`docs/notes/oracles.md`).

#![cfg(feature = "pki")]
// Test code: narrowing casts on small test values.
#![allow(clippy::pedantic)]

use tlskit::Alert;
use tlskit::auth::ProtocolVersion;
use tlskit::p256::SecretKey;
use tlskit::pin::{SpkiPin, SpkiPinAuthenticator};
use tlskit::signer::EcdsaSigner;
use tlskit::sigverify::PublicKeyMaterial;
use tlskit::spki::{self, Curve, Error, PublicKey};
use tlskit::tls::{Client, Config, ConfigBuilder, Random, RandomError, Server, ServerTls13};
use tlskit::tls12_server::{Credential, ServerConfig as Config12};
use tlskit::tls13_server::ServerConfig as Config13;

const CERT: &[u8] = include_bytes!("data/pki/p256.crt.der");
const SCALAR: &str = "c90c7f56dc5e9c8dfdbee5874a4dceec70f6f785c6831377f4ea18a4c8a2124b";
/// `openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64` of the certificate's key.
const PIN: &str = "kL+DeBe/V2XCo7BEfjAcdr4GXpcSNKbm6O/XiAe2Ctw=";

fn key() -> SecretKey {
    let octets: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&SCALAR[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    SecretKey::from_bytes(&octets).unwrap()
}

#[test]
fn the_public_key_of_a_certificate_is_read_and_pinned_as_openssl_does() {
    let spki_der = spki::spki_of_certificate(CERT).unwrap();
    let point = key().public_key().to_sec1_uncompressed();
    let public = spki::public_key_of_certificate(CERT).unwrap();
    assert_eq!(
        public,
        PublicKey::Ec {
            curve: Curve::P256,
            point: &point
        }
    );
    assert_eq!(public.material(), PublicKeyMaterial::Ec(&point));
    assert_eq!(spki::public_key_of_spki_der(spki_der).unwrap(), public);

    let digest = spki::spki_fingerprint_of_certificate(CERT).unwrap();
    assert_eq!(digest, spki::fingerprint_sha256(spki_der));
    assert_eq!(spki::pin_text(&digest), PIN);
    let pin: SpkiPin = PIN.parse().unwrap();
    assert_eq!(pin, SpkiPin::of_certificate(CERT).unwrap());
    assert_eq!(pin, pin.to_string().parse().unwrap());
}

#[test]
fn errors_carry_no_input() {
    let marker = "not-a-pin-SECRETMARKER";
    let bad_pin = marker.parse::<SpkiPin>().unwrap_err();
    let bad_cert = spki::public_key_of_certificate(marker.as_bytes()).unwrap_err();
    assert!(matches!(bad_pin, Error::Invalid(_)));
    assert!(matches!(bad_cert, Error::Certificate(_)));
    for e in [bad_pin, bad_cert] {
        let text = format!("{e} {e:?}");
        assert!(!text.contains("SECRETMARKER"), "{text}");
    }
    assert_eq!(
        SpkiPinAuthenticator::new([]).unwrap_err(),
        Error::Invalid("the pin set is empty")
    );
}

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

/// The crate's client pinning `pin` against its server presenting the fixture and signing with `signing`; the client's
/// first error.
fn handshake(
    version: ProtocolVersion,
    signing: SecretKey,
    pin: SpkiPin,
) -> Result<(), tlskit::Error> {
    let chain = vec![CERT.to_vec()];
    let signer = EcdsaSigner::p256(signing);
    let (tls13, tls12) = if version == ProtocolVersion::Tls13 {
        let config = Config13 {
            certificate_chain: chain,
            ..Config13::default()
        };
        (Some(ServerTls13::new(config, signer)), None)
    } else {
        let config = Config12::new(vec![Credential::ecdhe(chain, Box::new(signer))]);
        (None, Some(config))
    };
    let mut server: Server<EcdsaSigner> = Server::new(tls13, tls12, rng(1)).unwrap();
    let config = ConfigBuilder {
        server_name: Some("dns.example".into()),
        ..Config::builder()
    };
    let auth = SpkiPinAuthenticator::new([pin]).unwrap();
    let mut client = Client::new(config.build().unwrap(), rng(2), auth).unwrap();
    for _ in 0..20 {
        let (to_server, to_client) = (client.take_output(), server.take_output());
        if to_server.is_empty() && to_client.is_empty() {
            assert!(client.is_established() && server.is_established());
            return Ok(());
        }
        // The server's own complaint is the client's alert coming back.
        let _ = server.handle_input(&to_server);
        client.handle_input(&to_client)?;
    }
    panic!("never quiet");
}

#[test]
fn a_pinned_server_completes_and_any_other_is_refused() {
    let pin: SpkiPin = PIN.parse().unwrap();
    let other = SpkiPin::new([0; 32]);
    let stranger = || SecretKey::from_random_octets(&[0x42; 32]).unwrap();
    for v in [ProtocolVersion::Tls13, ProtocolVersion::Tls12] {
        assert_eq!(handshake(v, key(), pin), Ok(()), "{v:?}");
        assert_eq!(
            handshake(v, key(), other),
            Err(tlskit::Error::Alert(Alert::CertificateUnknown)),
            "{v:?}"
        );
        assert_eq!(
            handshake(v, stranger(), pin),
            Err(tlskit::Error::Alert(Alert::DecryptError)),
            "{v:?}"
        );
    }
}
