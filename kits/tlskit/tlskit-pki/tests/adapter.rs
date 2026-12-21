//! The `tlskit-pki` rows of `ROADMAP.md` (M11) in one end-to-end pass: a certificate and its key from PEM text to a
//! pin, a summary and a signature that verifies. The detail is in `spki.rs`, `key.rs`, `summary.rs` and
//! `hostile.rs`; PEM, base64, the key containers, the certificate reader and its names and times are tested in
//! `pemkit` and `x509kit`.

// Test code: narrowing casts on small test values and short names from the specifications.
#![allow(clippy::pedantic)]

mod support;

use support::*;
use tlskit::auth::{ProtocolVersion, SignatureScheme};
use tlskit::signer::EcdsaSigner;
use tlskit::sigverify;
use tlskit::tls13_server::Signer;
use tlskit_pki::key::{self, PrivateKey};
use tlskit_pki::{pem, spki, summary};

#[test]
fn the_adapter_joins_pemkit_x509kit_and_tlskit_end_to_end() {
    // PEM text -> DER -> SPKI -> pin; the same DER -> summary; the PKCS#8 key signs and the certificate's key verifies.
    let block = pem::parse_one(P256_CRT).unwrap();
    assert_eq!(block.label, "CERTIFICATE");
    let pin = spki::spki_fingerprint_of_certificate(&block.data).unwrap();
    assert_eq!(spki::pin_text(&pin), P256_PIN);
    assert_eq!(
        spki::colon_hex(&spki::fingerprint_sha256(&block.data)),
        P256_FP
    );
    let text = summary::summarize(&block.data).unwrap().to_string();
    assert!(
        text.contains("display only, not a trust decision") && text.contains("p256.example.test")
    );

    let PrivateKey::P256(secret) = key::from_pem(P256_PK8).unwrap() else {
        panic!("not a P-256 key")
    };
    let mut signer = EcdsaSigner::p256(secret);
    let content = b"end to end";
    let signature = signer.sign(content).unwrap();
    let public = spki::public_key_of_certificate(&block.data).unwrap();
    sigverify::verify(
        SignatureScheme::ECDSA_SECP256R1_SHA256,
        &public.material(),
        content,
        &signature,
        ProtocolVersion::Tls13,
    )
    .unwrap();
    // And back out: encoding the DER reproduces the PEM text modulo the openssl line ends.
    assert_eq!(
        pem::encode("CERTIFICATE", &block.data)
            .unwrap()
            .replace("\r\n", "\n"),
        P256_CRT.replace("\r\n", "\n")
    );
}
