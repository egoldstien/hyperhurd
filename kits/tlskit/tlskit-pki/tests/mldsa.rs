//! ML-DSA private keys (RFC 9881 sections 6 and 8.2) and certificate keys through the adapter.
//!
//! The files `data/mldsa*` are throw-away keys and self-signed certificates made with OpenSSL 3.5.6 (`genpkey`, the
//! three `ml-dsa.output_formats` from one seed for ML-DSA-87; `req -x509`), so the key forms, the certificate key and
//! the agreement between them come from another implementation.

use tlskit::auth::{ProtocolVersion, SignatureScheme};
use tlskit::mldsa::{MlDsaKey, ParameterSet};
use tlskit::sigverify;
use tlskit_pki::key::{self, PrivateKey};
use tlskit_pki::{Error, pem, spki};

const SEED: &str = include_str!("data/mldsa87.seed.pk8.pem");
const EXPANDED: &str = include_str!("data/mldsa87.expanded.pk8.pem");
const BOTH: &str = include_str!("data/mldsa87.both.pk8.pem");

fn ml(pem_text: &str) -> MlDsaKey {
    match key::from_pem(pem_text) {
        Ok(PrivateKey::MlDsa(k)) => *k,
        other => panic!("{other:?}"),
    }
}

fn der(pem_text: &str) -> Vec<u8> {
    pem::parse_one(pem_text).unwrap().data.clone()
}

/// The seed, expanded and both forms OpenSSL writes for one seed are one key, and it is the key of OpenSSL's
/// certificate: the certificate's public key is the loaded one's, and a signature by the loaded key verifies under it.
#[test]
fn every_form_of_one_openssl_key_loads_as_the_key_of_its_certificate() {
    let cert = der(include_str!("data/mldsa87.crt.pem"));
    let public = spki::public_key_of_certificate(&cert).unwrap();
    assert_eq!(public.describe(), "ML-DSA-87");
    let spki::PublicKey::MlDsa { set, key: octets } = public else {
        panic!("{public:?}")
    };
    assert_eq!(set, ParameterSet::MlDsa87);
    for (form, text) in [("seed", SEED), ("expanded", EXPANDED), ("both", BOTH)] {
        let k = ml(text);
        assert_eq!(k.parameter_set(), ParameterSet::MlDsa87, "{form}");
        assert_eq!(k.public_key().as_bytes(), octets, "{form}");
        let sig = k.sign_deterministic(b"content", b"").unwrap();
        sigverify::verify(
            SignatureScheme::MLDSA87,
            &public.material(),
            b"content",
            &sig,
            ProtocolVersion::Tls13,
        )
        .unwrap();
    }
    assert!(ml(SEED).seed().is_some() && ml(EXPANDED).seed().is_none());
}

/// ML-DSA-44 and ML-DSA-65 keys and certificates, and the one scheme each certificate key admits.
#[test]
fn the_other_parameter_sets_and_the_scheme_each_certificate_key_admits() {
    for (key_text, cert_text, set, scheme) in [
        (
            include_str!("data/mldsa44.pk8.pem"),
            include_str!("data/mldsa44.crt.pem"),
            ParameterSet::MlDsa44,
            0x0904u16,
        ),
        (
            include_str!("data/mldsa65.pk8.pem"),
            include_str!("data/mldsa65.crt.pem"),
            ParameterSet::MlDsa65,
            0x0905,
        ),
        (
            BOTH,
            include_str!("data/mldsa87.crt.pem"),
            ParameterSet::MlDsa87,
            0x0906,
        ),
    ] {
        let k = ml(key_text);
        assert_eq!(k.parameter_set(), set);
        let cert = der(cert_text);
        let public = spki::public_key_of_certificate(&cert).unwrap();
        assert_eq!(
            public,
            spki::PublicKey::MlDsa {
                set,
                key: k.public_key().as_bytes()
            }
        );
        for s in [0x0403, 0x0804, 0x0807, 0x0904, 0x0905, 0x0906] {
            assert_eq!(
                public.admits_scheme(SignatureScheme(s)),
                s == scheme,
                "{set:?} {s:#06x}"
            );
        }
    }
}

/// RFC 9881 section 8.2: a `both` whose expanded key is not the expansion of its seed is refused, and so are an
/// expanded key that does not hang together and a `publicKey` of another key.
#[test]
fn inconsistent_keys_are_refused() {
    // The last octet of the DER is the last octet of the expandedKey (part of t0).
    for text in [BOTH, EXPANDED] {
        let mut bytes = der(text);
        *bytes.last_mut().unwrap() ^= 1;
        let altered = pem::encode("PRIVATE KEY", &bytes).unwrap();
        assert!(key::from_pem(&altered).is_err(), "altered expandedKey");
    }
    // Another seed beside the same expandedKey: the octets of the seed sit before the expandedKey.
    let mut bytes = der(BOTH);
    let seed: Vec<u8> = (0..32).collect();
    let at = bytes
        .windows(32)
        .position(|w| w == seed.as_slice())
        .expect("the seed of the fixture");
    bytes[at] ^= 1;
    let altered = pem::encode("PRIVATE KEY", &bytes).unwrap();
    assert!(matches!(key::from_pem(&altered), Err(Error::Invalid(m)) if m.contains("seed")));

    let pemkit::PrivateKey::Pq(mut p) =
        pemkit::key::parse_pkcs8(&der(SEED), pemkit::Encoding::Der).unwrap()
    else {
        panic!("not a post-quantum key")
    };
    p.public_key = Some(ml(SEED).public_key().as_bytes().to_vec());
    let own = pemkit::write::pkcs8_pem(&pemkit::PrivateKey::Pq(p.clone())).unwrap();
    ml(&own);
    p.public_key = Some(
        MlDsaKey::from_seed(ParameterSet::MlDsa87, &[9; 32])
            .public_key()
            .as_bytes()
            .to_vec(),
    );
    let other = pemkit::write::pkcs8_pem(&pemkit::PrivateKey::Pq(p)).unwrap();
    assert!(matches!(key::from_pem(&other), Err(Error::Invalid(m)) if m.contains("publicKey")));
}

/// `Debug` of a loaded ML-DSA key names the kind only.
#[test]
fn debug_shows_no_key_octets() {
    let k = key::from_pem(SEED).unwrap();
    assert_eq!(format!("{k:?}"), "PrivateKey::MlDsa(..)");
}
