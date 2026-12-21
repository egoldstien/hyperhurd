//! Private key loading: PKCS#8, PKCS#1, SEC1; encrypted keys refused; nothing secret in `Debug` or errors.

// Test code: narrowing casts on small test values and short names from the specifications.
#![allow(clippy::pedantic)]

mod support;

use support::*;
use tlskit::rsa::{HashAlg, RsaPublicKey};
use tlskit_pki::key::Curve;
use tlskit_pki::key::{self, PrivateKey};
use tlskit_pki::{Error, pem};

fn p256_scalar(k: &PrivateKey) -> Vec<u8> {
    match k {
        PrivateKey::P256(s) => s.expose_bytes().to_vec(),
        other => panic!("{other:?}"),
    }
}

fn p384_scalar(k: &PrivateKey) -> Vec<u8> {
    match k {
        PrivateKey::P384(s) => s.expose_bytes().to_vec(),
        other => panic!("{other:?}"),
    }
}

#[test]
fn ec_keys_load_from_pkcs8_and_sec1_with_the_scalar_openssl_printed() {
    assert_eq!(
        p256_scalar(&key::from_pem(P256_PK8).unwrap()),
        unhex(P256_PRIV)
    );
    assert_eq!(
        p256_scalar(&key::from_pem(P256_SEC1).unwrap()),
        unhex(P256_PRIV)
    );
    assert_eq!(
        p384_scalar(&key::from_pem(P384_PK8).unwrap()),
        unhex(P384_PRIV)
    );
    assert_eq!(
        p384_scalar(&key::from_pem(P384_SEC1).unwrap()),
        unhex(P384_PRIV)
    );
    // The derived public point is the one openssl printed.
    let PrivateKey::P256(k) = key::from_pem(P256_PK8).unwrap() else {
        panic!()
    };
    assert_eq!(
        k.public_key().to_sec1_uncompressed().to_vec(),
        unhex(P256_PUB)
    );
    let PrivateKey::P384(k) = key::from_pem(P384_PK8).unwrap() else {
        panic!()
    };
    assert_eq!(
        k.public_key().to_sec1_uncompressed().to_vec(),
        unhex(P384_PUB)
    );
}

#[test]
fn rsa_loads_from_pkcs8_and_pkcs1_and_signs_under_the_openssl_modulus() {
    for pem_text in [RSA_PK8, RSA_PK1] {
        let PrivateKey::Rsa(k) = key::from_pem(pem_text).unwrap() else {
            panic!()
        };
        assert_eq!(k.public_key().modulus_bits(), 2048);
        // Sign, then verify with the public key built from the modulus openssl printed.
        let digest = tlskit::sha2::sha256(b"message");
        let sig = k.sign_pkcs1_v15(HashAlg::Sha256, &digest).unwrap();
        let public = RsaPublicKey::from_be_bytes(&unhex(RSA_N), &[1, 0, 1]).unwrap();
        public
            .verify_pkcs1_v15(HashAlg::Sha256, &digest, &sig)
            .unwrap();
    }
}

#[test]
fn the_labels_select_the_loader_and_other_blocks_are_skipped() {
    // A combined file: certificate first, then the key.
    let combined = format!("{RSA_CRT}{P256_PK8}");
    assert!(matches!(
        key::from_pem(&combined).unwrap(),
        PrivateKey::P256(_)
    ));
    assert_eq!(
        key::from_pem(RSA_CRT).unwrap_err(),
        Error::Invalid("no private key block in the PEM text")
    );
}

#[test]
fn encrypted_keys_are_refused_by_name() {
    assert_eq!(key::from_pem(P256_ENC).unwrap_err(), Error::EncryptedKey);
    assert_eq!(
        key::from_pem(RFC7468_FIG13).unwrap_err(),
        Error::EncryptedKey
    );
    // The DER of an EncryptedPrivateKeyInfo handed to the PKCS#8 loader.
    assert_eq!(
        key::from_pkcs8_der(&der_of(P256_ENC)).unwrap_err(),
        Error::EncryptedKey
    );
    // Legacy PEM with Proc-Type: 4,ENCRYPTED.
    let legacy = "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\nQUJD\n-----END RSA PRIVATE KEY-----\n";
    assert_eq!(key::from_pem(legacy).unwrap_err(), Error::EncryptedKey);
    assert!(Error::EncryptedKey.to_string().contains("encrypted"));
}

#[test]
fn rfc7468_figure_12_is_a_secp256k1_key_and_is_refused_as_such() {
    // 1.3.132.0.10 in the AlgorithmIdentifier: well formed, a curve tlskit does not have.
    assert_eq!(
        key::from_pem(RFC7468_FIG12).unwrap_err(),
        Error::Unsupported("elliptic curve other than secp256r1, secp384r1 and secp521r1")
    );
}

/// Rebuild an EC `PrivateKeyInfo` / ECPrivateKey from parts so single fields can be broken.
fn ec_private(version: u8, secret: &[u8], params: Option<&[u8]>, public: Option<&[u8]>) -> Vec<u8> {
    let mut body = vec![0x02, 0x01, version, 0x04, secret.len() as u8];
    body.extend(secret);
    if let Some(p) = params {
        body.extend([0xa0, p.len() as u8]);
        body.extend(p);
    }
    if let Some(p) = public {
        body.extend([0xa1, (p.len() + 3) as u8, 0x03, (p.len() + 1) as u8, 0x00]);
        body.extend(p);
    }
    let mut out = vec![0x30, body.len() as u8];
    out.extend(body);
    out
}

const P256_NAMED: [u8; 10] = [0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const P384_NAMED: [u8; 7] = [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22];

#[test]
fn ec_conversion_refusals() {
    // What the adapter adds to pemkit's structure walk: the curve mapping, the scalar length, the range check and
    // the public-key comparison. (A missing curve, a bad version and trailing octets are pemkit's.)
    let secret = unhex(P256_PRIV);
    let public = unhex(P256_PUB);
    let good = ec_private(1, &secret, Some(&P256_NAMED), Some(&public));
    assert!(key::from_ec_sec1_der(&good, None).is_ok());
    // The hint supplies the curve (the PKCS#8 case); a conflicting hint is refused.
    assert!(key::from_ec_sec1_der(&ec_private(1, &secret, None, None), Some(Curve::P256)).is_ok());
    assert!(matches!(
        key::from_ec_sec1_der(&good, Some(Curve::P384)),
        Err(Error::Invalid(_))
    ));
    // The scalar must have the order's length: one octet short, one too long.
    assert_eq!(
        key::from_ec_sec1_der(&ec_private(1, &secret[1..], Some(&P256_NAMED), None), None)
            .unwrap_err(),
        Error::Invalid("EC private key has the wrong length")
    );
    let mut long = vec![0u8];
    long.extend(&secret);
    assert_eq!(
        key::from_ec_sec1_der(&ec_private(1, &long, Some(&P256_NAMED), None), None).unwrap_err(),
        Error::Invalid("EC private key has the wrong length")
    );
    // Zero scalar and a scalar equal to the group order are refused by tlskit.
    assert_eq!(
        key::from_ec_sec1_der(&ec_private(1, &[0u8; 32], Some(&P256_NAMED), None), None)
            .unwrap_err(),
        Error::KeyRejected
    );
    let n256 = unhex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
    assert_eq!(
        key::from_ec_sec1_der(&ec_private(1, &n256, Some(&P256_NAMED), None), None).unwrap_err(),
        Error::KeyRejected
    );
    // An embedded public key that is not the key's.
    let mut wrong = public.clone();
    wrong[64] ^= 1;
    assert_eq!(
        key::from_ec_sec1_der(
            &ec_private(1, &secret, Some(&P256_NAMED), Some(&wrong)),
            None
        )
        .unwrap_err(),
        Error::Invalid("ECPrivateKey publicKey does not match the private key")
    );
    // P-384 with a P-256-sized scalar.
    assert_eq!(
        key::from_ec_sec1_der(&ec_private(1, &secret, Some(&P384_NAMED), None), None).unwrap_err(),
        Error::Invalid("EC private key has the wrong length")
    );
    // A curve pemkit knows and tlskit has no arithmetic for (secp224r1, 1.3.132.0.33), and one pemkit does not know.
    let p224 = [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x21];
    let unknown = [0x06, 0x03, 0x2a, 0x03, 0x04];
    for oid in [&p224[..], &unknown[..]] {
        assert_eq!(
            key::from_ec_sec1_der(&ec_private(1, &secret, Some(oid), None), None).unwrap_err(),
            Error::Unsupported("elliptic curve other than secp256r1, secp384r1 and secp521r1")
        );
    }
}

fn set_len(mut der: Vec<u8>) -> Vec<u8> {
    // Short-form fix-up for the small hand-built structures above (all under 128 octets after the header).
    let n = der.len() - 2;
    der[1] = n as u8;
    der
}

/// A well-formed PKCS#8 Ed25519 key (RFC 8410: the private key is an OCTET STRING holding an OCTET STRING of 32).
fn ed25519_pkcs8() -> Vec<u8> {
    let mut der = vec![
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ];
    der.extend([7u8; 32]);
    der
}

#[test]
fn pkcs8_algorithm_mapping() {
    // The PKCS#8 walk is pemkit's; what is tested is the mapping of its answers: an EC key converts, another
    // algorithm is `Unsupported`, and an unsupported version keeps its meaning.
    let secret = unhex(P256_PRIV);
    let inner = ec_private(1, &secret, None, None);
    let build = |version: u8, alg_oid: &[u8], params: Option<&[u8]>| {
        let mut alg = vec![0x06, alg_oid.len() as u8];
        alg.extend(alg_oid);
        if let Some(p) = params {
            alg.extend(p);
        }
        let mut body = vec![0x02, 0x01, version, 0x30, alg.len() as u8];
        body.extend(alg);
        body.extend([0x04, inner.len() as u8]);
        body.extend(&inner);
        set_len([vec![0x30, 0], body].concat())
    };
    let ec = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
    assert!(matches!(
        key::from_pkcs8_der(&build(0, ec, Some(&P256_NAMED))),
        Ok(PrivateKey::P256(_))
    ));
    assert!(matches!(
        key::from_pkcs8_der(&build(2, ec, Some(&P256_NAMED))),
        Err(Error::Unsupported(_))
    ));
    // Ed25519 (1.3.101.112) is another algorithm.
    assert_eq!(
        key::from_pkcs8_der(&ed25519_pkcs8()).unwrap_err(),
        Error::Unsupported("private key kind this adapter does not know")
    );
    // The algorithm's curve decides the scalar length: a P-256 scalar under a P-384 algorithm is refused.
    assert_eq!(
        key::from_pkcs8_der(&build(0, ec, Some(&P384_NAMED))).unwrap_err(),
        Error::Invalid("EC private key has the wrong length")
    );
}

#[test]
fn rsa_conversion_refusals() {
    // What the adapter adds to pemkit's structure walk: `p * q = n`, `(n, e, d)` consistency and the mapping of
    // multi-prime keys. (Field counts, zero or negative integers and truncation are pemkit's.)
    let good = der_of(RSA_PK1);
    assert!(key::from_rsa_pkcs1_der(&good).is_ok());
    // Locate the version INTEGER: 30 82 xx xx 02 01 00.
    let at = good
        .windows(3)
        .position(|w| w == [0x02, 0x01, 0x00])
        .unwrap();
    // Version 1 is multi-prime.
    let mut multi = good.clone();
    multi[at + 2] = 1;
    assert_eq!(
        key::from_rsa_pkcs1_der(&multi).unwrap_err(),
        Error::Unsupported("multi-prime RSA")
    );
    // Flip one bit of the private exponent: p*q = n still holds, the (n, e, d) check fails.
    let d_header = at + 3 + 4 + 256 + 1 + 1 + 3; // n: 02 82 01 01 00 <256>; e: 02 03 010001; then d
    let mut bad_d = good.clone();
    let d_at = (at..bad_d.len() - 4)
        .find(|&i| {
            i >= d_header - 8
                && bad_d[i] == 0x02
                && bad_d[i + 1] == 0x82
                && bad_d[i + 2] == 0x01
                && bad_d[i + 3] == 0x00
        })
        .unwrap();
    bad_d[d_at + 4 + 100] ^= 0x01;
    assert_eq!(
        key::from_rsa_pkcs1_der(&bad_d).unwrap_err(),
        Error::KeyRejected
    );
    // Flip one bit of p: p*q != n.
    let n_len = 4 + 1 + 256;
    let p_at = at + 3 + n_len + 5 + 4 + 256; // after n, e (02 03 01 00 01), d (02 82 01 00 <256>)
    let mut bad_p = good.clone();
    let p_hdr = (p_at - 8..p_at + 8)
        .find(|&i| bad_p[i] == 0x02 && bad_p[i + 1] == 0x81)
        .unwrap();
    bad_p[p_hdr + 3 + 10] ^= 0x01;
    assert_eq!(
        key::from_rsa_pkcs1_der(&bad_p).unwrap_err(),
        Error::KeyRejected
    );
}

#[test]
fn debug_and_errors_show_nothing_secret() {
    for text in [RSA_PK8, P256_PK8, P384_PK8] {
        let k = key::from_pem(text).unwrap();
        let shown = format!("{k:?}");
        assert!(shown.ends_with("(..)"), "{shown}");
        let der = der_of(text);
        let hex: String = der.iter().map(|b| format!("{b:02x}")).collect();
        assert!(!shown.contains(&hex[hex.len() - 40..]));
    }
    // An error from a damaged key carries no octets of it.
    let mut der = der_of(P256_PK8);
    let last = der.len() - 1;
    der[last] ^= 0xff;
    let e = key::from_pkcs8_der(&der);
    if let Err(e) = e {
        let shown = format!("{e} {e:?}");
        assert!(!shown.contains("c90c7f"), "{shown}");
    }
    // A PEM block holding a key shows only its length.
    let b = pem::parse_one(P256_PK8).unwrap();
    assert!(!format!("{b:?}").contains("MIG"));
}

// ---- secp521r1 and id-RSASSA-PSS (branch clikeys, 2026-12-05) -------------------------------------------------

/// A deterministic `Random` for the PSS salt (the tests check the signature, not the salt).
struct Counter(u8);

impl tlskit::tls::Random for Counter {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), tlskit::tls::RandomError> {
        for b in buf {
            self.0 = self.0.wrapping_add(1);
            *b = self.0;
        }
        Ok(())
    }
}

#[test]
fn p521_loads_from_pkcs8_and_sec1_with_the_scalar_and_point_openssl_printed() {
    assert_eq!(unhex(P521_PRIV).len(), 66);
    for pem_text in [P521_PK8, P521_SEC1] {
        let PrivateKey::P521(k) = key::from_pem(pem_text).unwrap() else {
            panic!()
        };
        assert_eq!(k.expose_bytes().to_vec(), unhex(P521_PRIV));
        assert_eq!(
            k.public_key().to_sec1_uncompressed().to_vec(),
            unhex(P521_PUB)
        );
    }
    assert_eq!(
        format!("{:?}", key::from_pem(P521_PK8).unwrap()),
        "PrivateKey::P521(..)"
    );
    // The curve hint of an enclosing PKCS#8 names it for a bare SEC1 structure too.
    let sec1 = der_of(P521_SEC1);
    assert!(matches!(
        key::from_ec_sec1_der(&sec1, Some(Curve::P521)).unwrap(),
        PrivateKey::P521(_)
    ));
    // A hint that disagrees with the key's own parameters is refused, whichever way round.
    assert!(key::from_ec_sec1_der(&sec1, Some(Curve::P384)).is_err());
}

/// A DER element with a definite length of up to 65535 octets.
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    match content.len() {
        n if n < 0x80 => v.push(n as u8),
        n if n < 0x100 => v.extend([0x81, n as u8]),
        n => v.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    v.extend(content);
    v
}

/// An `ECPrivateKey` (RFC 5915 section 3) with the P-521 curve parameters, for any scalar length.
fn p521_private(secret: &[u8], public: Option<&[u8]>) -> Vec<u8> {
    const P521_NAMED: [u8; 7] = [0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23];
    let mut body = tlv(0x02, &[1]);
    body.extend(tlv(0x04, secret));
    body.extend(tlv(0xa0, &P521_NAMED));
    if let Some(p) = public {
        let mut bits = vec![0u8];
        bits.extend(p);
        body.extend(tlv(0xa1, &tlv(0x03, &bits)));
    }
    tlv(0x30, &body)
}

#[test]
fn p521_scalar_checks_are_the_curves_own() {
    let secret = unhex(P521_PRIV);
    let public = unhex(P521_PUB);
    assert!(key::from_ec_sec1_der(&p521_private(&secret, Some(&public)), None).is_ok());
    // Exactly 66 octets (RFC 5915 section 3): a P-256 or P-384 sized scalar and one octet either way are refused.
    for len in [32usize, 48, 65, 67] {
        assert_eq!(
            key::from_ec_sec1_der(&p521_private(&vec![1u8; len], None), None).unwrap_err(),
            Error::Invalid("EC private key has the wrong length"),
            "{len}"
        );
    }
    // Zero, and a 66-octet value above the group order, are refused by tlskit's range check.
    for bad in [[0u8; 66], [0xffu8; 66]] {
        assert_eq!(
            key::from_ec_sec1_der(&p521_private(&bad, None), None).unwrap_err(),
            Error::KeyRejected
        );
    }
    // An embedded public key that is not the scalar's point.
    let mut wrong = public.clone();
    wrong[132] ^= 1;
    assert_eq!(
        key::from_ec_sec1_der(&p521_private(&secret, Some(&wrong)), None).unwrap_err(),
        Error::Invalid("ECPrivateKey publicKey does not match the private key")
    );
}

#[test]
fn p521_key_signs_what_the_point_openssl_printed_verifies() {
    use tlskit::auth::ProtocolVersion;
    use tlskit::signer::EcdsaSigner;
    use tlskit::sigverify::{self, PublicKeyMaterial};
    use tlskit::tls13_server::Signer;
    let PrivateKey::P521(sk) = key::from_pem(P521_PK8).unwrap() else {
        panic!()
    };
    let mut signer = EcdsaSigner::p521(sk);
    let content = b"the content a CertificateVerify would cover";
    let sig = signer.sign(content).unwrap();
    let point = unhex(P521_PUB);
    let public = PublicKeyMaterial::Ec(&point);
    for v in [ProtocolVersion::Tls13, ProtocolVersion::Tls12] {
        sigverify::verify(signer.scheme(), &public, content, &sig, v).unwrap();
    }
    assert!(
        sigverify::verify(
            signer.scheme(),
            &public,
            b"another content",
            &sig,
            ProtocolVersion::Tls13
        )
        .is_err()
    );
}

#[test]
fn rsa_pss_keys_load_with_the_hash_their_parameters_pin() {
    use key::PssHash;
    for (text, modulus, hash) in [
        (PSS_PK8, PSS_N, None),
        (PSS256_PK8, PSS256_N, Some(PssHash::Sha256)),
        (PSS384_PK8, PSS384_N, Some(PssHash::Sha384)),
        // saltLength 0 is shorter than the digest: a signature's longer salt satisfies it (RFC 4055 section 3.3).
        (PSS256_SALT0_PK8, "", Some(PssHash::Sha256)),
    ] {
        let PrivateKey::RsaPss { key: k, hash: h } = key::from_pem(text).unwrap() else {
            panic!("not RsaPss")
        };
        assert_eq!(h, hash);
        assert_eq!(k.public_key().modulus_bits(), 2048);
        if !modulus.is_empty() {
            // Sign and verify under the modulus openssl printed.
            let digest = tlskit::sha2::sha256(b"message");
            let public = RsaPublicKey::from_be_bytes(&unhex(modulus), &[1, 0, 1]).unwrap();
            let salt = [7u8; 32];
            let sig = k
                .sign_pss(&Sha, HashAlg::Sha256, HashAlg::Sha256, &digest, &salt)
                .unwrap();
            public
                .verify_pss(&Sha, HashAlg::Sha256, HashAlg::Sha256, 32, &digest, &sig)
                .unwrap();
        }
    }
    assert_eq!(
        format!("{:?}", key::from_pem(PSS_PK8).unwrap()),
        "PrivateKey::RsaPss(..)"
    );
    assert_eq!(PssHash::Sha384.scheme().0, 0x080a);
    assert_eq!(PssHash::Sha512.scheme().0, 0x080b);
    assert_eq!(PssHash::Sha256.scheme().0, 0x0809);
    assert_eq!(
        [PssHash::Sha256, PssHash::Sha384, PssHash::Sha512].map(PssHash::digest_len),
        [32, 48, 64]
    );
}

/// An `RsaHasher` for the test, over the crate's SHA-2.
struct Sha;

impl tlskit::rsa::RsaHasher for Sha {
    fn digest(&self, alg: HashAlg, parts: &[&[u8]]) -> Vec<u8> {
        let joined: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
        match alg {
            HashAlg::Sha256 => tlskit::sha2::sha256(&joined).to_vec(),
            other => panic!("{other:?}"),
        }
    }
}

#[test]
fn an_rsa_pss_key_signs_with_the_pss_pss_schemes_under_the_modulus_openssl_printed() {
    use tlskit::auth::ProtocolVersion;
    use tlskit::signer::RsaPssSigner;
    use tlskit::sigverify::{self, PublicKeyMaterial};
    use tlskit::tls13_server::Signer;
    for (text, n, hash) in [
        (PSS_PK8, PSS_N, None),
        (PSS256_PK8, PSS256_N, Some(key::PssHash::Sha256)),
        (PSS384_PK8, PSS384_N, Some(key::PssHash::Sha384)),
    ] {
        let PrivateKey::RsaPss { key: k, hash: h } = key::from_pem(text).unwrap() else {
            panic!()
        };
        assert_eq!(h, hash);
        let mut signer = RsaPssSigner::new_pss_pss(k, Box::new(Counter(0)));
        if let Some(h) = h {
            signer = signer.with_schemes(&[h.scheme()]).unwrap();
        }
        let content = b"CertificateVerify content";
        let scheme = signer.scheme();
        let sig = Signer::sign(&mut signer, content).unwrap();
        let modulus = unhex(n);
        let public = PublicKeyMaterial::Rsa {
            modulus: &modulus,
            exponent: &[1, 0, 1],
        };
        for v in [ProtocolVersion::Tls13, ProtocolVersion::Tls12] {
            sigverify::verify(scheme, &public, content, &sig, v).unwrap();
        }
        assert!(
            sigverify::verify(scheme, &public, b"other", &sig, ProtocolVersion::Tls13).is_err()
        );
    }
}

#[test]
fn rsa_pss_parameters_tls_cannot_honour_are_refused_by_name() {
    for (what, text, _) in BAD_PSS {
        let want = match what {
            "sha1" | "sha224" => "RSASSA-PSS key restricted to a hash with no rsa_pss_pss scheme",
            "mgf" => "RSASSA-PSS key whose MGF1 hash differs from its message hash",
            "salt" => "RSASSA-PSS key with a saltLength above the digest length",
            _ => unreachable!(),
        };
        assert_eq!(
            key::from_pem(text).unwrap_err(),
            Error::Unsupported(want),
            "{what}"
        );
    }
}

#[test]
fn an_rsa_pss_key_whose_primes_do_not_multiply_to_the_modulus_is_refused() {
    // The PKCS#8 structure is intact, the RSAPrivateKey inside is not: one octet of the modulus differs.
    let mut der = der_of(PSS_PK8);
    assert!(key::from_pkcs8_der(&der).is_ok());
    let at = der
        .windows(3)
        .position(|w| w == [0x02, 0x82, 0x01])
        .unwrap()
        + 8;
    der[at] ^= 0x40;
    assert_eq!(key::from_pkcs8_der(&der).unwrap_err(), Error::KeyRejected);
}
