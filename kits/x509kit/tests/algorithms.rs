//! The algorithm and key rows of `ROADMAP.md` (`algorithms`): named curves, raw keys, RSASSA-PSS, DSA, legacy hashes and
//! the typed signature view. Object identifiers typed below come from RFC text read through `primarysource`
//! (`docs/sources.md`); the certificates are OpenSSL oracle fixtures (`docs/notes/oracles.md`).
#![allow(
    clippy::cast_possible_truncation,
    clippy::doc_markdown,
    clippy::explicit_iter_loop,
    clippy::items_after_statements,
    clippy::needless_pass_by_value,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::many_single_char_names,
    clippy::type_complexity,
    clippy::cast_sign_loss
)]

mod common;

use std::panic::{AssertUnwindSafe, catch_unwind};

use berkit::Mode;
use berkit::oid::{ObjectIdentifier, encode_object_identifier_u64};
use common::{alg, bits, cat, ctx, fixture, int, null, oid, seq, tlv};
use x509kit::algorithms_more::{self, CURVE_TABLE, TABLE};
use x509kit::{
    AlgorithmIdentifier, Curve, Error, HashAlgorithm, KeyType, MaskGen, MlDsaLevel, Padding,
    PointForm, PssParams, PssViolation, RawKeyKind, SignatureScheme, StructureKind,
    SubjectPublicKeyInfo,
};

/// The RSA row, filled in: the RFC 5280 C.1 certificate's key through the certificate reader. The full set of
/// `RSAPublicKey` rules (parameters, integer forms, bit string) is in `keys::rsa_*`.
#[test]
fn rsa_public_key_decoder() {
    let der = fixture("rfc5280_c1.der");
    let cert = x509kit::read(&der).unwrap();
    let key = cert.tbs.spki.rsa_public_key().unwrap();
    assert_eq!(key.exponent, [0x01, 0x00, 0x01]);
    assert_eq!(key.modulus_magnitude().len(), 128);
    assert_eq!(key.modulus[0], 0, "the top bit of the modulus is set");
    assert_eq!(&key.modulus[1..], key.modulus_magnitude());
}

// ---------------------------------------------------------------------------------------------------------------
// Helpers.

const SHA1: &[u64] = &[1, 3, 14, 3, 2, 26];
const SHA224: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 2, 4];
const SHA256: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 2, 1];
const SHA384: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 2, 2];
const SHA512: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 2, 3];
const SHA512_224: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 2, 5];
const SHA512_256: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 2, 6];
const MD2: &[u64] = &[1, 2, 840, 113_549, 2, 2];
const MD5: &[u64] = &[1, 2, 840, 113_549, 2, 5];
const MGF1: &[u64] = &[1, 2, 840, 113_549, 1, 1, 8];
const PSS: &[u64] = &[1, 2, 840, 113_549, 1, 1, 10];
const RSA: &[u64] = &[1, 2, 840, 113_549, 1, 1, 1];
const EC_KEY: &[u64] = &[1, 2, 840, 10045, 2, 1];
const DSA: &[u64] = &[1, 2, 840, 10040, 4, 1];
const ED25519: &[u64] = &[1, 3, 101, 112];
const ED448: &[u64] = &[1, 3, 101, 113];
const X25519: &[u64] = &[1, 3, 101, 110];
const X448: &[u64] = &[1, 3, 101, 111];
const MLDSA44: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 3, 17];

fn spki(alg_der: &[u8], key: &[u8]) -> Vec<u8> {
    seq(&[alg_der, &bits(0, key)])
}

fn ossl(name: &str) -> String {
    String::from_utf8(fixture(&format!("{name}.txt")))
        .unwrap()
        .replace('\r', "")
}

/// The value after `prefix` on the first line of OpenSSL's text that starts (trimmed) with it.
fn text_field(text: &str, prefix: &str) -> String {
    text.lines()
        .map(str::trim)
        .find_map(|l| l.strip_prefix(prefix))
        .unwrap_or_else(|| panic!("no line {prefix}"))
        .trim()
        .to_string()
}

/// The hex of the block that follows a line starting with `marker` (OpenSSL's `pub:` dump).
fn text_hex_block(text: &str, marker: &str) -> Vec<u8> {
    let mut hexs = String::new();
    let mut on = false;
    for l in text.lines().map(str::trim) {
        if l.starts_with(marker) {
            on = true;
        } else if on && !l.is_empty() && l.chars().all(|c| c.is_ascii_hexdigit() || c == ':') {
            hexs.push_str(&l.replace(':', ""));
        } else if on {
            break;
        }
    }
    common::hex(&hexs)
}

fn sha_params(hash: &[u64], with_null: bool) -> Vec<u8> {
    alg(hash, with_null.then(null).as_deref())
}

fn pss_params(
    hash: Option<Vec<u8>>,
    mgf: Option<Vec<u8>>,
    salt: Option<i64>,
    trailer: Option<i64>,
) -> Vec<u8> {
    let mut parts: Vec<Vec<u8>> = Vec::new();
    if let Some(h) = hash {
        parts.push(ctx(0, true, &h));
    }
    if let Some(m) = mgf {
        parts.push(ctx(1, true, &m));
    }
    if let Some(s) = salt {
        parts.push(ctx(2, true, &int(s)));
    }
    if let Some(t) = trailer {
        parts.push(ctx(3, true, &int(t)));
    }
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    seq(&refs)
}

fn mgf1_of(hash: &[u64]) -> Vec<u8> {
    alg(MGF1, Some(&sha_params(hash, true)))
}

fn kind_of(e: Error) -> StructureKind {
    match e {
        Error::Structure(s) => s.kind,
        Error::Der(d) => panic!("expected a structure error, got {d:?}"),
    }
}

fn enc_oid(arcs: &[u64]) -> Vec<u8> {
    let mut buf = [0u8; 64];
    let n = encode_object_identifier_u64(arcs, &mut buf).unwrap();
    buf[..n].to_vec()
}

const FIXTURES: &[&str] = &[
    "alg_dsa_sha1",
    "alg_dsa_sha224",
    "alg_dsa_sha256",
    "alg_ecdsa_sha1",
    "alg_ecdsa_sha224",
    "alg_ecdsa_sha3",
    "alg_ecdsa_sha384",
    "alg_ecdsa_sha512",
    "alg_ed25519",
    "alg_ed448",
    "alg_mldsa44",
    "alg_pss_plain",
    "alg_pss_sha256",
    "alg_pss_sha384_mgf256",
    "alg_rsa_md5",
    "alg_rsa_pss_sig",
    "alg_rsa_sha1",
    "alg_rsa_sha224",
    "alg_rsa_sha256",
    "alg_rsa_sha384",
    "alg_rsa_sha512",
    "alg_x25519",
    "alg_x448",
];

// ---------------------------------------------------------------------------------------------------------------
// EC: the fifteen named curves of RFC 5480 2.1.1.1 and the ECPoint octets.

/// RFC 5480 2.1.1.1 paragraphs 5 to 18, typed once: name, arcs, field bits (the number in the name).
const CURVES: &[(&str, &[u64], u32)] = &[
    ("secp192r1", &[1, 2, 840, 10045, 3, 1, 1], 192),
    ("sect163k1", &[1, 3, 132, 0, 1], 163),
    ("sect163r2", &[1, 3, 132, 0, 15], 163),
    ("secp224r1", &[1, 3, 132, 0, 33], 224),
    ("sect233k1", &[1, 3, 132, 0, 26], 233),
    ("sect233r1", &[1, 3, 132, 0, 27], 233),
    ("secp256r1", &[1, 2, 840, 10045, 3, 1, 7], 256),
    ("sect283k1", &[1, 3, 132, 0, 16], 283),
    ("sect283r1", &[1, 3, 132, 0, 17], 283),
    ("secp384r1", &[1, 3, 132, 0, 34], 384),
    ("sect409k1", &[1, 3, 132, 0, 36], 409),
    ("sect409r1", &[1, 3, 132, 0, 37], 409),
    ("secp521r1", &[1, 3, 132, 0, 35], 521),
    ("sect571k1", &[1, 3, 132, 0, 38], 571),
    ("sect571r1", &[1, 3, 132, 0, 39], 571),
];

fn ec_spki(curve: &[u64], point: &[u8]) -> Vec<u8> {
    spki(&alg(EC_KEY, Some(&oid(curve))), point)
}

/// OpenSSL's name for the curve in its `ASN1 OID:` line.
fn openssl_curve_name(rfc: &str) -> &str {
    match rfc {
        "secp192r1" => "prime192v1",
        "secp256r1" => "prime256v1",
        other => other,
    }
}

#[test]
fn ec_parameters_and_point() {
    assert_eq!(CURVES.len(), 15);
    assert_eq!(CURVE_TABLE.len(), 15);
    for (name, arcs, bits_n) in CURVES {
        let element = bits_n.div_ceil(8) as usize;
        let mut point = vec![0x04];
        point.extend(vec![0x5A; 2 * element]);
        let der = ec_spki(arcs, &point);
        let key = SubjectPublicKeyInfo::decode(&der)
            .unwrap()
            .ec_public_key()
            .unwrap();
        assert_eq!(key.curve.name(), Some(*name), "{name}");
        assert_eq!(key.curve.field_bits(), Some(*bits_n), "{name}");
        assert_eq!(key.form, PointForm::Uncompressed);
        assert_eq!(key.point_length_matches_curve(), Some(true), "{name}");
        assert!(
            CURVE_TABLE
                .iter()
                .any(|k| k.name == *name && k.arcs == *arcs),
            "{name}"
        );
        // One octet short and one too long.
        for bad in [point.len() - 1, point.len() + 1] {
            let mut p = vec![0x04];
            p.resize(bad, 0x5A);
            let d = ec_spki(arcs, &p);
            let k = SubjectPublicKeyInfo::decode(&d)
                .unwrap()
                .ec_public_key()
                .unwrap();
            assert_eq!(k.point_length_matches_curve(), Some(false), "{name} {bad}");
        }
        // A compressed point: 02 or 03 and one field element.
        let mut c = vec![0x03];
        c.extend(vec![0x11; element]);
        let d = ec_spki(arcs, &c);
        let k = SubjectPublicKeyInfo::decode(&d)
            .unwrap()
            .ec_public_key()
            .unwrap();
        assert_eq!(k.form, PointForm::Compressed);
        assert_eq!(
            k.point_length_matches_curve(),
            Some(true),
            "{name} compressed"
        );
        assert_eq!(
            k.curve.point_octets(PointForm::Compressed),
            Some(1 + element)
        );
        assert_eq!(
            k.curve.point_octets(PointForm::Uncompressed),
            Some(1 + 2 * element)
        );
        // `from_oid` and `name` agree with the key accessor.
        let bytes = enc_oid(arcs);
        let o = ObjectIdentifier::decode(&bytes, Mode::Der).unwrap();
        assert_eq!(Curve::from_oid(o), key.curve);
        assert_eq!(algorithms_more::name(&o), Some(*name));
    }
    // An unnamed curve stays raw and has no length rule.
    let der = ec_spki(&[1, 3, 132, 0, 99], &[4, 1, 2]);
    let key = SubjectPublicKeyInfo::decode(&der)
        .unwrap()
        .ec_public_key()
        .unwrap();
    assert!(matches!(key.curve, Curve::Unknown(_)));
    assert_eq!(key.curve.field_bits(), None);
    assert_eq!(key.curve.point_octets(PointForm::Compressed), None);
    assert_eq!(key.point_length_matches_curve(), None);
    assert_eq!(key.curve.name(), None);
}

#[test]
fn every_named_curve_matches_an_openssl_certificate() {
    for (name, _, bits_n) in CURVES {
        let file = format!("alg_ec_{}", openssl_curve_name(name));
        let der = fixture(&format!("{file}.der"));
        let text = ossl(&file);
        let cert = x509kit::read(&der).unwrap();
        let key = cert.tbs.spki.ec_public_key().unwrap();
        assert_eq!(key.curve.name(), Some(*name), "{file}");
        assert_eq!(
            text_field(&text, "ASN1 OID:"),
            openssl_curve_name(name),
            "{file}"
        );
        // OpenSSL prints the bit length of the group order, which is the field size for the prime curves and up to
        // three bits less for the Koblitz curves (K-233 prints 232).
        let printed: u32 = text_field(&text, "Public-Key:")
            .trim_matches(|c| c == '(' || c == ')' || c == ' ')
            .trim_end_matches(" bit")
            .parse()
            .unwrap();
        assert!(
            (bits_n - 3..=*bits_n).contains(&printed),
            "{file}: {printed}"
        );
        if name.starts_with("secp") {
            assert_eq!(printed, *bits_n, "{file}");
        }
        assert_eq!(key.form, PointForm::Uncompressed, "{file}");
        assert_eq!(key.point_length_matches_curve(), Some(true), "{file}");
        assert_eq!(
            cert.tbs.spki.key_type(),
            Some(KeyType::Ec {
                curve: Some(key.curve)
            })
        );
        // The point as OpenSSL printed it.
        assert_eq!(text_hex_block(&text, "pub:"), key.point, "{file}");
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Edwards, Montgomery and ML-DSA keys.

/// A small base64 decoder for the RFC examples.
fn b64(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut n = 0;
    for c in s.bytes().filter(|c| !c.is_ascii_whitespace() && *c != b'=') {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            _ => 63,
        };
        acc = (acc << 6) | u32::from(v);
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((acc >> n) as u8);
            acc &= (1 << n) - 1;
        }
    }
    out
}

#[test]
fn edwards_and_montgomery_key_rules() {
    // RFC 8410 10.1: an Ed25519 public key.
    let der = b64("MCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=");
    let key = SubjectPublicKeyInfo::decode(&der).unwrap();
    let raw = key.raw_public_key().unwrap();
    assert_eq!(raw.kind, RawKeyKind::Ed25519);
    assert_eq!(raw.key.len(), 32);
    assert_eq!(raw.key[0], 0x19);
    assert_eq!(key.key_type(), Some(KeyType::Ed25519));
    // RFC 8410 10.2: a self-issued certificate with an X25519 key signed by Ed25519.
    let cert_der = b64(
        "MIIBLDCB36ADAgECAghWAUdKKo3DMDAFBgMrZXAwGTEXMBUGA1UEAwwOSUVURiBUZX
         N0IERlbW8wHhcNMTYwODAxMTIxOTI0WhcNNDAxMjMxMjM1OTU5WjAZMRcwFQYDVQQD
         DA5JRVRGIFRlc3QgRGVtbzAqMAUGAytlbgMhAIUg8AmJMKdUdIt93LQ+91oNvzoNJj
         ga9OukqY6qm05qo0UwQzAPBgNVHRMBAf8EBTADAQEAMA4GA1UdDwEBAAQEAwIDCDAg
         BgNVHQ4BAQAEFgQUmx9e7e0EM4Xk97xiPFl1uQvIuzswBQYDK2VwA0EAryMB/t3J5v
         /BzKc9dNZIpDmAgs3babFOTQbs+BolzlDUwsPrdGxO3YNGhW7Ibz3OGhhlxXrCe1Cg
         w1AH9efZBw==",
    );
    let cert = x509kit::read(&cert_der).unwrap();
    let raw = cert.tbs.spki.raw_public_key().unwrap();
    assert_eq!(raw.kind, RawKeyKind::X25519);
    assert_eq!(raw.key[..4], [0x85, 0x20, 0xF0, 0x09]);
    let sig = cert.signature_algorithm.signature_algorithm().unwrap();
    assert_eq!(sig.scheme, SignatureScheme::Ed25519);
    assert_eq!(sig.fixed_curve(), Some("curve25519"));
    assert_eq!(sig.key_type(), Some(KeyType::Ed25519));
    assert_eq!(sig.hash(), None);
    assert_eq!(sig.padding(), None);

    // Lengths per algorithm: RFC 8032 5.1.5 and 5.2.5, RFC 7748 5, RFC 9881 4.
    for (arcs, kind, len) in [
        (ED25519, RawKeyKind::Ed25519, 32),
        (ED448, RawKeyKind::Ed448, 57),
        (X25519, RawKeyKind::X25519, 32),
        (X448, RawKeyKind::X448, 56),
        (MLDSA44, RawKeyKind::MlDsa(MlDsaLevel::L44), 1312),
        (
            &[2, 16, 840, 1, 101, 3, 4, 3, 18],
            RawKeyKind::MlDsa(MlDsaLevel::L65),
            1952,
        ),
        (
            &[2, 16, 840, 1, 101, 3, 4, 3, 19],
            RawKeyKind::MlDsa(MlDsaLevel::L87),
            2592,
        ),
    ] {
        let a = alg(arcs, None);
        let good = spki(&a, &vec![0xC3; len]);
        let k = SubjectPublicKeyInfo::decode(&good)
            .unwrap()
            .raw_public_key()
            .unwrap();
        assert_eq!((k.kind, k.key.len()), (kind, len));
        assert_eq!(kind.key_octets(), len);
        for wrong in [len - 1, len + 1, 0] {
            let d = spki(&a, &vec![0xC3; wrong]);
            let r = SubjectPublicKeyInfo::decode(&d).unwrap().raw_public_key();
            let expect = if wrong == 0 {
                StructureKind::KeyBitString
            } else {
                StructureKind::KeyLength
            };
            assert_eq!(kind_of(r.unwrap_err()), expect, "{arcs:?} {wrong}");
        }
        // Parameters MUST be absent (RFC 8410 3): NULL and a SEQUENCE are both refused.
        for params in [null(), seq(&[])] {
            let d = spki(&alg(arcs, Some(&params)), &vec![0xC3; len]);
            let e = SubjectPublicKeyInfo::decode(&d)
                .unwrap()
                .raw_public_key()
                .unwrap_err();
            assert_eq!(kind_of(e), StructureKind::KeyParameters);
        }
        // Unused bits are refused.
        let d = seq(&[&a, &bits(3, &vec![0xC0; len])]);
        let e = SubjectPublicKeyInfo::decode(&d)
            .unwrap()
            .raw_public_key()
            .unwrap_err();
        assert_eq!(kind_of(e), StructureKind::KeyBitString);
    }
    // RSA is not a raw key; the offset of a wrong-length key is the first key octet.
    let d = spki(&alg(RSA, Some(&null())), &[1]);
    let e = SubjectPublicKeyInfo::decode(&d)
        .unwrap()
        .raw_public_key()
        .unwrap_err();
    assert_eq!(kind_of(e), StructureKind::WrongKeyAlgorithm);
    let d = spki(&alg(ED25519, None), &[7; 31]);
    let Error::Structure(s) = SubjectPublicKeyInfo::decode(&d)
        .unwrap()
        .raw_public_key()
        .unwrap_err()
    else {
        panic!()
    };
    assert_eq!(s.offset, d.len() - 31);

    // OpenSSL certificates, one per algorithm; the key is compared with OpenSSL's `pub:` dump.
    for (file, kind, len) in [
        ("alg_ed25519", RawKeyKind::Ed25519, 32),
        ("alg_ed448", RawKeyKind::Ed448, 57),
        ("alg_x25519", RawKeyKind::X25519, 32),
        ("alg_x448", RawKeyKind::X448, 56),
        ("alg_mldsa44", RawKeyKind::MlDsa(MlDsaLevel::L44), 1312),
    ] {
        let der = fixture(&format!("{file}.der"));
        let cert = x509kit::read(&der).unwrap();
        let raw = cert.tbs.spki.raw_public_key().unwrap();
        assert_eq!((raw.kind, raw.key.len()), (kind, len), "{file}");
        let text = ossl(file);
        assert_eq!(text_hex_block(&text, "pub:"), raw.key, "{file}");
    }
}

// ---------------------------------------------------------------------------------------------------------------
// RSASSA-PSS and the parameter rules of the signature identifiers.

#[test]
fn rsassa_pss_and_signature_parameter_rules() {
    // RFC 4055 3.1 and RFC 8017 A.2.3: every component absent is the DER of the defaults.
    let p = PssParams::decode(common::l(seq(&[]))).unwrap();
    assert_eq!(p.hash, HashAlgorithm::Sha1);
    assert_eq!(p.mask_gen, MaskGen::Mgf1(HashAlgorithm::Sha1));
    assert_eq!((p.salt_length, p.trailer_field), (20, 1));
    assert_eq!(p.check(), Ok(()));
    assert!(p.mgf_hash_matches_hash());
    assert_eq!(p.salt_is_hash_length(), Some(true));
    assert_eq!(p.encoding, [0x30, 0x00]);

    // The seven hashes of RFC 8017 A.2.1, with NULL or absent hash parameters, MGF1 over the same hash.
    for (arcs, hash, len) in [
        (SHA1, HashAlgorithm::Sha1, 20),
        (SHA224, HashAlgorithm::Sha224, 28),
        (SHA256, HashAlgorithm::Sha256, 32),
        (SHA384, HashAlgorithm::Sha384, 48),
        (SHA512, HashAlgorithm::Sha512, 64),
        (SHA512_224, HashAlgorithm::Sha512_224, 28),
        (SHA512_256, HashAlgorithm::Sha512_256, 32),
    ] {
        for with_null in [true, false] {
            let der = pss_params(
                Some(sha_params(arcs, with_null)),
                Some(mgf1_of(arcs)),
                Some(len),
                Some(1),
            );
            let p = PssParams::decode(&der).unwrap();
            assert_eq!(p.hash, hash);
            assert_eq!(p.mask_gen, MaskGen::Mgf1(hash));
            assert_eq!((p.salt_length, p.trailer_field), (len as u64, 1));
            assert_eq!(p.check(), Ok(()));
            assert!(p.mgf_hash_matches_hash());
            assert_eq!(p.salt_is_hash_length(), Some(true), "{hash}");
            assert_eq!(hash.output_octets(), Some(len as usize));
            assert!(hash.allowed_in_pss());
        }
    }

    // Explicit defaults are accepted (RFC 4055 3.1: MUST accept both) and equal the absent form.
    let explicit = pss_params(
        Some(sha_params(SHA1, true)),
        Some(mgf1_of(SHA1)),
        Some(20),
        Some(1),
    );
    let e = PssParams::decode(&explicit).unwrap();
    let d = PssParams::decode(common::l(seq(&[]))).unwrap();
    assert_eq!(
        (e.hash, e.mask_gen, e.salt_length, e.trailer_field),
        (d.hash, d.mask_gen, d.salt_length, d.trailer_field)
    );

    // Mismatched hash and MGF hash: decodes, passes `check`, but is not "the same" (advisory).
    let der = pss_params(
        Some(sha_params(SHA384, true)),
        Some(mgf1_of(SHA256)),
        Some(48),
        None,
    );
    let p = PssParams::decode(&der).unwrap();
    assert_eq!(p.check(), Ok(()));
    assert!(!p.mgf_hash_matches_hash());
    assert_eq!(p.trailer_field, 1);
    // A salt that is not the hash length is allowed (RFC 4055 3.1) but reported.
    let p = PssParams::decode(common::l(pss_params(
        Some(sha_params(SHA256, true)),
        None,
        Some(7),
        None,
    )))
    .unwrap();
    assert_eq!(p.salt_is_hash_length(), Some(false));

    // Rules on top of the structure.
    let md5 = pss_params(Some(sha_params(MD5, true)), None, None, None);
    assert_eq!(
        PssParams::decode(&md5).unwrap().check(),
        Err(PssViolation::UnsupportedHash)
    );
    let trailer2 = pss_params(None, None, None, Some(2));
    let t = PssParams::decode(&trailer2).unwrap();
    assert_eq!(t.trailer_field, 2);
    assert_eq!(t.check(), Err(PssViolation::Trailer));
    let other_mgf = pss_params(None, Some(alg(&[1, 2, 3], Some(&null()))), None, None);
    let o = PssParams::decode(&other_mgf).unwrap();
    assert!(matches!(o.mask_gen, MaskGen::Other(_)));
    assert_eq!(o.check(), Err(PssViolation::UnsupportedMaskGen));
    let mgf_md5 = pss_params(
        None,
        Some(alg(MGF1, Some(&sha_params(MD5, true)))),
        None,
        None,
    );
    assert_eq!(
        PssParams::decode(&mgf_md5).unwrap().check(),
        Err(PssViolation::UnsupportedMaskHash)
    );
    let unknown_hash = pss_params(Some(alg(&[1, 2, 3, 4], None)), None, None, None);
    let u = PssParams::decode(&unknown_hash).unwrap();
    assert!(matches!(u.hash, HashAlgorithm::Unknown(_)));
    assert_eq!(u.check(), Err(PssViolation::UnsupportedHash));
    assert_eq!(u.salt_is_hash_length(), None);

    // Structural refusals.
    let refuse = |der: &[u8], kind: StructureKind| {
        assert_eq!(
            kind_of(PssParams::decode(der).unwrap_err()),
            kind,
            "{der:02x?}"
        );
    };
    // Hash parameters other than NULL.
    refuse(
        &pss_params(Some(alg(SHA256, Some(&int(1)))), None, None, None),
        StructureKind::KeyParameters,
    );
    // MGF1 without a hash, and with a non-algorithm parameter.
    refuse(
        &pss_params(None, Some(alg(MGF1, None)), None, None),
        StructureKind::KeyParameters,
    );
    assert!(
        PssParams::decode(common::l(pss_params(
            None,
            Some(alg(MGF1, Some(&int(1)))),
            None,
            None
        )))
        .is_err()
    );
    // Components out of order, repeated, or foreign.
    let h = ctx(0, true, &sha_params(SHA256, true));
    let m = ctx(1, true, &mgf1_of(SHA256));
    refuse(&seq(&[&m, &h]), StructureKind::UnexpectedTag);
    refuse(&seq(&[&h, &h]), StructureKind::UnexpectedTag);
    refuse(&seq(&[&int(1)]), StructureKind::UnexpectedTag);
    refuse(
        &seq(&[&ctx(4, true, &int(1))]),
        StructureKind::UnexpectedTag,
    );
    // Implicit (primitive) tags are not the module's EXPLICIT TAGS.
    refuse(&seq(&[&ctx(2, false, &[20])]), StructureKind::UnexpectedTag);
    // Not a SEQUENCE; trailing octets.
    refuse(&int(1), StructureKind::UnexpectedTag);
    assert!(PssParams::decode(common::l(cat(&[&seq(&[]), &[0]]))).is_err());
    assert!(PssParams::decode(&[]).is_err());
    // A negative salt length is out of range; zero is fine (an octet length).
    refuse(
        &pss_params(None, None, Some(-1), None),
        StructureKind::IntegerRange,
    );
    assert_eq!(
        PssParams::decode(common::l(pss_params(None, None, Some(0), None)))
            .unwrap()
            .salt_length,
        0
    );
    // Wrong content inside the explicit tags.
    refuse(
        &seq(&[&ctx(2, true, &null())]),
        StructureKind::UnexpectedTag,
    );
    refuse(
        &seq(&[&ctx(0, true, &int(1))]),
        StructureKind::UnexpectedTag,
    );

    // RFC 4055 3.3 case 3: parameters of a signature against those of the key.
    let key = PssParams::decode(common::l(pss_params(
        Some(sha_params(SHA256, true)),
        Some(mgf1_of(SHA256)),
        Some(32),
        None,
    )))
    .unwrap();
    let sig_of = |hash, salt| {
        PssParams::decode(common::l(pss_params(
            Some(sha_params(hash, true)),
            Some(mgf1_of(hash)),
            Some(salt),
            None,
        )))
        .unwrap()
    };
    assert_eq!(sig_of(SHA256, 32).satisfies_key(&key), Ok(()));
    assert_eq!(sig_of(SHA256, 33).satisfies_key(&key), Ok(()));
    assert_eq!(
        sig_of(SHA256, 31).satisfies_key(&key),
        Err(PssViolation::SaltTooShort)
    );
    assert_eq!(
        sig_of(SHA384, 48).satisfies_key(&key),
        Err(PssViolation::KeyMismatch)
    );
    let mut other_trailer = sig_of(SHA256, 32);
    other_trailer.trailer_field = 2;
    assert_eq!(
        other_trailer.satisfies_key(&key),
        Err(PssViolation::KeyMismatch)
    );
    let mut other_mgf = sig_of(SHA256, 32);
    other_mgf.mask_gen = MaskGen::Mgf1(HashAlgorithm::Sha1);
    assert_eq!(
        other_mgf.satisfies_key(&key),
        Err(PssViolation::KeyMismatch)
    );
}

/// (name, arcs, absent accepted, NULL accepted), from the sentences cited in `docs/sources.md`.
#[test]
fn signature_parameter_rules_per_algorithm() {
    let cases: &[(&str, &[u64], bool, bool)] = &[
        // RFC 3279 2.2.1 (SHALL be NULL) and RFC 8017 C.
        (
            "md2WithRSAEncryption",
            &[1, 2, 840, 113_549, 1, 1, 2],
            false,
            true,
        ),
        (
            "md5WithRSAEncryption",
            &[1, 2, 840, 113_549, 1, 1, 4],
            false,
            true,
        ),
        (
            "sha1WithRSAEncryption",
            &[1, 2, 840, 113_549, 1, 1, 5],
            false,
            true,
        ),
        // RFC 4055 5: MUST be NULL; implementations MUST accept absent.
        (
            "sha224WithRSAEncryption",
            &[1, 2, 840, 113_549, 1, 1, 14],
            true,
            true,
        ),
        (
            "sha256WithRSAEncryption",
            &[1, 2, 840, 113_549, 1, 1, 11],
            true,
            true,
        ),
        (
            "sha384WithRSAEncryption",
            &[1, 2, 840, 113_549, 1, 1, 12],
            true,
            true,
        ),
        (
            "sha512WithRSAEncryption",
            &[1, 2, 840, 113_549, 1, 1, 13],
            true,
            true,
        ),
        // RFC 8017 C: present and NULL.
        (
            "sha512-224WithRSAEncryption",
            &[1, 2, 840, 113_549, 1, 1, 15],
            false,
            true,
        ),
        (
            "sha512-256WithRSAEncryption",
            &[1, 2, 840, 113_549, 1, 1, 16],
            false,
            true,
        ),
        // RFC 3279 2.2.2 (dsa, ecdsa SHA-1), RFC 5758 3.1 and 3.2.
        ("id-dsa-with-sha1", &[1, 2, 840, 10040, 4, 3], true, false),
        (
            "id-dsa-with-sha224",
            &[2, 16, 840, 1, 101, 3, 4, 3, 1],
            true,
            false,
        ),
        (
            "id-dsa-with-sha256",
            &[2, 16, 840, 1, 101, 3, 4, 3, 2],
            true,
            false,
        ),
        ("ecdsa-with-SHA1", &[1, 2, 840, 10045, 4, 1], true, false),
        (
            "ecdsa-with-SHA224",
            &[1, 2, 840, 10045, 4, 3, 1],
            true,
            false,
        ),
        (
            "ecdsa-with-SHA256",
            &[1, 2, 840, 10045, 4, 3, 2],
            true,
            false,
        ),
        (
            "ecdsa-with-SHA384",
            &[1, 2, 840, 10045, 4, 3, 3],
            true,
            false,
        ),
        (
            "ecdsa-with-SHA512",
            &[1, 2, 840, 10045, 4, 3, 4],
            true,
            false,
        ),
        // RFC 8692 3.
        (
            "id-RSASSA-PSS-SHAKE128",
            &[1, 3, 6, 1, 5, 5, 7, 6, 30],
            true,
            false,
        ),
        (
            "id-RSASSA-PSS-SHAKE256",
            &[1, 3, 6, 1, 5, 5, 7, 6, 31],
            true,
            false,
        ),
        (
            "id-ecdsa-with-shake128",
            &[1, 3, 6, 1, 5, 5, 7, 6, 32],
            true,
            false,
        ),
        (
            "id-ecdsa-with-shake256",
            &[1, 3, 6, 1, 5, 5, 7, 6, 33],
            true,
            false,
        ),
        // RFC 8410 6, RFC 9881 2.
        ("id-Ed25519", ED25519, true, false),
        ("id-Ed448", ED448, true, false),
        ("id-ml-dsa-44", MLDSA44, true, false),
        (
            "id-ml-dsa-65",
            &[2, 16, 840, 1, 101, 3, 4, 3, 18],
            true,
            false,
        ),
        (
            "id-ml-dsa-87",
            &[2, 16, 840, 1, 101, 3, 4, 3, 19],
            true,
            false,
        ),
    ];
    for (name, arcs, absent_ok, null_ok) in cases {
        for (params, ok, label) in [
            (None, *absent_ok, "absent"),
            (Some(null()), *null_ok, "NULL"),
            (Some(seq(&[])), false, "SEQUENCE"),
            (Some(int(0)), false, "INTEGER"),
        ] {
            let der = alg(arcs, params.as_deref());
            let id = AlgorithmIdentifier::decode(&der).unwrap();
            let r = id.signature_algorithm();
            assert_eq!(r.is_ok(), ok, "{name} with {label}");
            match r {
                Ok(s) => {
                    assert_eq!(s.name(), Some(*name));
                    assert_eq!(s.identifier, id);
                    assert!(!matches!(s.scheme, SignatureScheme::Unknown), "{name}");
                }
                Err(e) => assert_eq!(kind_of(e), StructureKind::KeyParameters),
            }
        }
    }
    // id-RSASSA-PSS needs parameters in a signature (RFC 4055 3.1) and they must be RSASSA-PSS-params.
    let none = AlgorithmIdentifier::decode(common::l(alg(PSS, None))).unwrap();
    assert_eq!(
        kind_of(none.signature_algorithm().unwrap_err()),
        StructureKind::KeyParameters
    );
    let nul = AlgorithmIdentifier::decode(common::l(alg(PSS, Some(&null())))).unwrap();
    assert!(nul.signature_algorithm().is_err());
    let good_params = pss_params(
        Some(sha_params(SHA256, true)),
        Some(mgf1_of(SHA256)),
        Some(32),
        None,
    );
    let der = alg(PSS, Some(&good_params));
    let s = AlgorithmIdentifier::decode(&der)
        .unwrap()
        .signature_algorithm()
        .unwrap();
    let SignatureScheme::RsaPss(p) = s.scheme else {
        panic!()
    };
    assert_eq!((p.hash, p.salt_length), (HashAlgorithm::Sha256, 32));
    assert_eq!(s.padding(), Some(Padding::Pss));
    assert_eq!(s.hash(), Some(HashAlgorithm::Sha256));
    assert_eq!(s.key_type(), Some(KeyType::RsaPss));
    // The error offset inside a nested hash points at the stray parameter.
    let bad = alg(
        PSS,
        Some(&pss_params(
            Some(alg(SHA256, Some(&int(1)))),
            None,
            None,
            None,
        )),
    );
    let e = AlgorithmIdentifier::decode(&bad)
        .unwrap()
        .signature_algorithm()
        .unwrap_err();
    let Error::Structure(st) = e else { panic!() };
    assert_eq!(bad[st.offset..st.offset + 3], int(1)[..]);

    // Unknown algorithms keep their identifier and nothing else is claimed.
    let der = alg(&[1, 2, 840, 113_549, 1, 1, 99], Some(&null()));
    let id = AlgorithmIdentifier::decode(&der).unwrap();
    let s = id.signature_algorithm().unwrap();
    assert_eq!(s.scheme, SignatureScheme::Unknown);
    assert_eq!(
        (s.hash(), s.key_type(), s.padding(), s.fixed_curve()),
        (None, None, None, None)
    );
    assert_eq!(s.identifier.encoding, der);
    assert_eq!(s.to_string(), "1.2.840.113549.1.1.99");
}

#[test]
fn signature_view_gives_hash_key_type_padding() {
    use HashAlgorithm as H;
    let cases: &[(
        &[u64],
        Option<H<'static>>,
        KeyType<'static>,
        Option<Padding>,
    )] = &[
        (
            &[1, 2, 840, 113_549, 1, 1, 5],
            Some(H::Sha1),
            KeyType::Rsa,
            Some(Padding::Pkcs1v15),
        ),
        (
            &[1, 2, 840, 113_549, 1, 1, 11],
            Some(H::Sha256),
            KeyType::Rsa,
            Some(Padding::Pkcs1v15),
        ),
        (
            &[1, 2, 840, 113_549, 1, 1, 15],
            Some(H::Sha512_224),
            KeyType::Rsa,
            Some(Padding::Pkcs1v15),
        ),
        (&[1, 2, 840, 10040, 4, 3], Some(H::Sha1), KeyType::Dsa, None),
        (
            &[2, 16, 840, 1, 101, 3, 4, 3, 2],
            Some(H::Sha256),
            KeyType::Dsa,
            None,
        ),
        (
            &[1, 2, 840, 10045, 4, 3, 3],
            Some(H::Sha384),
            KeyType::Ec { curve: None },
            None,
        ),
        (
            &[1, 3, 6, 1, 5, 5, 7, 6, 32],
            Some(H::Shake128),
            KeyType::Ec { curve: None },
            None,
        ),
        (
            &[1, 3, 6, 1, 5, 5, 7, 6, 33],
            Some(H::Shake256),
            KeyType::Ec { curve: None },
            None,
        ),
        (
            &[1, 3, 6, 1, 5, 5, 7, 6, 30],
            Some(H::Shake128),
            KeyType::RsaPss,
            Some(Padding::Pss),
        ),
        (
            &[1, 3, 6, 1, 5, 5, 7, 6, 31],
            Some(H::Shake256),
            KeyType::RsaPss,
            Some(Padding::Pss),
        ),
        (ED448, None, KeyType::Ed448, None),
        (MLDSA44, None, KeyType::MlDsa(MlDsaLevel::L44), None),
    ];
    for (arcs, hash, key, pad) in cases {
        // The pkcs-1 identifiers take NULL parameters, every other one here has none.
        let pkcs1 = arcs.len() == 7 && arcs[..6] == [1, 2, 840, 113_549, 1, 1];
        let der = alg(arcs, pkcs1.then(null).as_deref());
        let s = AlgorithmIdentifier::decode(&der)
            .unwrap()
            .signature_algorithm()
            .unwrap();
        assert_eq!(s.hash(), *hash, "{arcs:?}");
        assert_eq!(s.key_type(), Some(*key), "{arcs:?}");
        assert_eq!(s.padding(), *pad, "{arcs:?}");
        assert_eq!(
            s.fixed_curve(),
            matches!(key, KeyType::Ed448).then_some("curve448")
        );
    }
}

#[test]
fn openssl_certificates_match_the_signature_view() {
    use HashAlgorithm as H;
    let cases: &[(&str, &str, Option<H<'static>>, Option<Padding>)] = &[
        (
            "alg_rsa_md5",
            "md5WithRSAEncryption",
            Some(H::Md5),
            Some(Padding::Pkcs1v15),
        ),
        (
            "alg_rsa_sha1",
            "sha1WithRSAEncryption",
            Some(H::Sha1),
            Some(Padding::Pkcs1v15),
        ),
        (
            "alg_rsa_sha224",
            "sha224WithRSAEncryption",
            Some(H::Sha224),
            Some(Padding::Pkcs1v15),
        ),
        (
            "alg_rsa_sha256",
            "sha256WithRSAEncryption",
            Some(H::Sha256),
            Some(Padding::Pkcs1v15),
        ),
        (
            "alg_rsa_sha384",
            "sha384WithRSAEncryption",
            Some(H::Sha384),
            Some(Padding::Pkcs1v15),
        ),
        (
            "alg_rsa_sha512",
            "sha512WithRSAEncryption",
            Some(H::Sha512),
            Some(Padding::Pkcs1v15),
        ),
        ("alg_dsa_sha1", "dsaWithSHA1", Some(H::Sha1), None),
        ("alg_dsa_sha224", "dsa_with_SHA224", Some(H::Sha224), None),
        ("alg_dsa_sha256", "dsa_with_SHA256", Some(H::Sha256), None),
        ("alg_ecdsa_sha1", "ecdsa-with-SHA1", Some(H::Sha1), None),
        (
            "alg_ecdsa_sha224",
            "ecdsa-with-SHA224",
            Some(H::Sha224),
            None,
        ),
        (
            "alg_ecdsa_sha384",
            "ecdsa-with-SHA384",
            Some(H::Sha384),
            None,
        ),
        (
            "alg_ecdsa_sha512",
            "ecdsa-with-SHA512",
            Some(H::Sha512),
            None,
        ),
        ("alg_ed25519", "ED25519", None, None),
        ("alg_ed448", "ED448", None, None),
        ("alg_mldsa44", "ML-DSA-44", None, None),
    ];
    for (file, sig_name, hash, pad) in cases {
        let der = fixture(&format!("{file}.der"));
        let text = ossl(file);
        assert_eq!(
            text_field(&text, "Signature Algorithm:"),
            *sig_name,
            "{file}"
        );
        let cert = x509kit::read(&der).unwrap();
        let s = cert.signature_algorithm.signature_algorithm().unwrap();
        assert_eq!(s.hash(), *hash, "{file}");
        assert_eq!(s.padding(), *pad, "{file}");
        assert_eq!(cert.tbs.signature.signature_algorithm().unwrap(), s);
    }
    // ecdsa-with-SHA3-256 is in no RFC read here: the identifier is kept raw.
    let der = fixture("alg_ecdsa_sha3.der");
    assert_eq!(
        text_field(&ossl("alg_ecdsa_sha3"), "Signature Algorithm:"),
        "ecdsa_with_SHA3-256"
    );
    let cert = x509kit::read(&der).unwrap();
    let s = cert.signature_algorithm.signature_algorithm().unwrap();
    assert_eq!(s.scheme, SignatureScheme::Unknown);
    assert_eq!(s.identifier.oid, cert.tbs.signature.oid);

    // RSASSA-PSS: signature parameters against OpenSSL's printed hash, mask, salt and trailer; key parameters against
    // its "PSS parameter restrictions".
    for (file, hash, mgf, salt, key_salt) in [
        ("alg_pss_sha256", H::Sha256, H::Sha256, 32, Some(32)),
        ("alg_pss_plain", H::Sha256, H::Sha256, 32, None),
        ("alg_pss_sha384_mgf256", H::Sha384, H::Sha256, 48, Some(48)),
        ("alg_rsa_pss_sig", H::Sha256, H::Sha256, 32, None),
    ] {
        let der = fixture(&format!("{file}.der"));
        let text = ossl(file);
        let cert = x509kit::read(&der).unwrap();
        let s = cert.signature_algorithm.signature_algorithm().unwrap();
        let SignatureScheme::RsaPss(p) = s.scheme else {
            panic!("{file}")
        };
        assert_eq!(text_field(&text, "Hash Algorithm:"), p.hash.name().unwrap());
        assert_eq!(
            text_field(&text, "Mask Algorithm:"),
            format!("mgf1 with {}", mgf.name().unwrap()),
            "{file}"
        );
        assert_eq!(
            text_field(&text, "Salt Length:"),
            format!("{:#x}", p.salt_length),
            "{file}"
        );
        assert!(text_field(&text, "Trailer Field:").starts_with("0x01"));
        assert_eq!(
            (p.hash, p.mask_gen, p.salt_length),
            (hash, MaskGen::Mgf1(mgf), salt),
            "{file}"
        );
        assert_eq!(p.check(), Ok(()));
        assert_eq!(s.key_type(), Some(KeyType::RsaPss));
        let spki = cert.tbs.spki;
        if file == "alg_rsa_pss_sig" {
            assert_eq!(spki.key_type(), Some(KeyType::Rsa));
            assert_eq!(
                kind_of(spki.rsa_pss_public_key().unwrap_err()),
                StructureKind::WrongKeyAlgorithm
            );
            assert_eq!(
                spki.rsa_public_key().unwrap().modulus_magnitude().len(),
                256
            );
            continue;
        }
        assert_eq!(spki.key_type(), Some(KeyType::RsaPss));
        assert_eq!(
            kind_of(spki.rsa_public_key().unwrap_err()),
            StructureKind::WrongKeyAlgorithm
        );
        let k = spki.rsa_pss_public_key().unwrap();
        assert_eq!(k.key.modulus_magnitude().len(), 256, "{file}");
        assert_eq!(k.key.exponent_magnitude(), [1, 0, 1]);
        match key_salt {
            None => {
                assert!(k.parameters.is_none(), "{file}");
                assert!(text.contains("No PSS parameter restrictions"));
            }
            Some(n) => {
                let kp = k.parameters.unwrap();
                assert_eq!(kp.salt_length, n);
                assert_eq!(text_field(&text, "Minimum Salt Length:"), n.to_string());
                assert_eq!((kp.hash, kp.mask_gen), (hash, MaskGen::Mgf1(mgf)));
                assert_eq!(p.satisfies_key(&kp), Ok(()));
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// DSA and the legacy hash identifiers.

/// The bit length of an INTEGER's contents.
fn bit_length(contents: &[u8]) -> usize {
    let m: &[u8] = match contents {
        [0, rest @ ..] => rest,
        c => c,
    };
    m.len() * 8 - m[0].leading_zeros() as usize
}

#[test]
fn dsa_and_legacy_algorithms() {
    for file in ["alg_dsa_sha1", "alg_dsa_sha224", "alg_dsa_sha256"] {
        let der = fixture(&format!("{file}.der"));
        let text = ossl(file);
        let cert = x509kit::read(&der).unwrap();
        let spki = cert.tbs.spki;
        assert_eq!(spki.key_type(), Some(KeyType::Dsa));
        let k = spki.dsa_public_key().unwrap();
        let params = k.parameters.unwrap();
        // OpenSSL: "Public-Key: (2048 bit)" is the bit length of p; q was generated with 256 bits.
        assert_eq!(text_field(&text, "Public-Key:"), "(2048 bit)");
        assert_eq!(bit_length(params.p), 2048);
        assert_eq!(bit_length(params.q), 256);
        let strip = |b: &[u8]| -> Vec<u8> { b.iter().copied().skip_while(|x| *x == 0).collect() };
        assert_eq!(
            strip(&text_hex_block(&text, "P:")),
            strip(params.p),
            "{file}"
        );
        assert_eq!(
            strip(&text_hex_block(&text, "Q:")),
            strip(params.q),
            "{file}"
        );
        assert_eq!(
            strip(&text_hex_block(&text, "G:")),
            strip(params.g),
            "{file}"
        );
        assert_eq!(strip(&text_hex_block(&text, "pub:")), strip(k.y), "{file}");
        // The DSA accessor refuses other keys.
        let rsa_der = fixture("alg_rsa_sha256.der");
        let rsa = x509kit::read(&rsa_der).unwrap();
        assert_eq!(
            kind_of(rsa.tbs.spki.dsa_public_key().unwrap_err()),
            StructureKind::WrongKeyAlgorithm
        );
        // The other accessors refuse a DSA key.
        assert_eq!(
            kind_of(spki.raw_public_key().unwrap_err()),
            StructureKind::WrongKeyAlgorithm
        );
        assert_eq!(
            kind_of(spki.rsa_public_key().unwrap_err()),
            StructureKind::WrongKeyAlgorithm
        );
        assert_eq!(
            kind_of(spki.ec_public_key().unwrap_err()),
            StructureKind::WrongKeyAlgorithm
        );
    }

    // RFC 3279 2.3.2: parameters omitted entirely, or Dss-Parms. Built with our own encoder.
    let y = int(0x1234);
    let no_params = spki(&alg(DSA, None), &y);
    let k = SubjectPublicKeyInfo::decode(&no_params)
        .unwrap()
        .dsa_public_key()
        .unwrap();
    assert_eq!((k.parameters, k.y), (None, &[0x12, 0x34][..]));
    let dss = seq(&[&int(23), &int(11), &int(4)]);
    let with = spki(&alg(DSA, Some(&dss)), &y);
    let k = SubjectPublicKeyInfo::decode(&with)
        .unwrap()
        .dsa_public_key()
        .unwrap();
    let p = k.parameters.unwrap();
    assert_eq!((p.p, p.q, p.g), (&[23][..], &[11][..], &[4][..]));
    let bad = |params: Vec<u8>, key: Vec<u8>| {
        let der = spki(&alg(DSA, Some(&params)), &key);
        SubjectPublicKeyInfo::decode(&der)
            .unwrap()
            .dsa_public_key()
            .unwrap_err()
    };
    assert_eq!(
        kind_of(bad(null(), y.clone())),
        StructureKind::KeyParameters
    );
    assert_eq!(
        kind_of(bad(seq(&[&int(1), &int(2)]), y.clone())),
        StructureKind::KeyParameters
    );
    assert_eq!(
        kind_of(bad(seq(&[&int(1), &int(2), &int(3), &int(4)]), y.clone())),
        StructureKind::KeyParameters
    );
    assert_eq!(
        kind_of(bad(seq(&[&int(1), &int(0), &int(3)]), y.clone())),
        StructureKind::NotPositive
    );
    assert_eq!(
        kind_of(bad(seq(&[&int(1), &int(2), &int(-3)]), y.clone())),
        StructureKind::NotPositive
    );
    let dsa_key = |key: &[u8]| {
        SubjectPublicKeyInfo::decode(common::l(spki(&alg(DSA, None), key)))
            .unwrap()
            .dsa_public_key()
    };
    assert!(dsa_key(&int(0)).is_err());
    assert!(dsa_key(&cat(&[&y, &[0]])).is_err());
    assert!(dsa_key(&null()).is_err());
    let unused = seq(&[&alg(DSA, None), &bits(1, &y)]);
    assert_eq!(
        kind_of(
            SubjectPublicKeyInfo::decode(&unused)
                .unwrap()
                .dsa_public_key()
                .unwrap_err()
        ),
        StructureKind::KeyBitString
    );

    // Legacy hash identifiers as typed values: RFC 3279 2.2.1 (md2, md5, id-sha1) and RFC 8017 B.1.
    for (arcs, hash, name, octets) in [
        (MD2, HashAlgorithm::Md2, "md2", None),
        (MD5, HashAlgorithm::Md5, "md5", None),
        (SHA1, HashAlgorithm::Sha1, "sha1", Some(20)),
    ] {
        let none = AlgorithmIdentifier::decode(common::l(alg(arcs, None))).unwrap();
        let nul = AlgorithmIdentifier::decode(common::l(alg(arcs, Some(&null())))).unwrap();
        assert_eq!(HashAlgorithm::from_identifier(&nul).unwrap(), hash);
        // md2 and md5 need NULL (RFC 8017 B.1 paragraph 13); the SHA family takes both (paragraph 15).
        let r = HashAlgorithm::from_identifier(&none);
        if hash == HashAlgorithm::Sha1 {
            assert_eq!(r.unwrap(), hash);
        } else {
            assert_eq!(kind_of(r.unwrap_err()), StructureKind::KeyParameters);
        }
        assert_eq!(hash.to_string(), name);
        assert_eq!(hash.output_octets(), octets);
        assert_eq!(hash.allowed_in_pss(), hash == HashAlgorithm::Sha1);
        assert!(algorithms_more::name(&none.oid).unwrap().starts_with("id-"));
    }
    let unknown = AlgorithmIdentifier::decode(common::l(alg(&[1, 2, 3], None))).unwrap();
    let h = HashAlgorithm::from_identifier(&unknown).unwrap();
    assert!(matches!(h, HashAlgorithm::Unknown(_)));
    assert_eq!(h.to_string(), "unknown hash 1.2.3");
    // Digest lengths: RFC 8692 4.1.1 (SHAKE128 32, SHAKE256 64), RFC 5758 2 (SHA-2 bits).
    assert_eq!(HashAlgorithm::Shake128.output_octets(), Some(32));
    assert_eq!(HashAlgorithm::Shake256.output_octets(), Some(64));
    assert_eq!(HashAlgorithm::Sha512.output_octets(), Some(64));
    assert_eq!(HashAlgorithm::Sha384.output_octets(), Some(48));
    assert_eq!(HashAlgorithm::Shake256.to_string(), "shake256");
    // md2, md5 and sha1 with RSA display their registered names.
    for (arcs, name) in [
        (
            &[1u64, 2, 840, 113_549, 1, 1, 2][..],
            "md2WithRSAEncryption",
        ),
        (&[1, 2, 840, 113_549, 1, 1, 4], "md5WithRSAEncryption"),
        (&[1, 2, 840, 113_549, 1, 1, 5], "sha1WithRSAEncryption"),
    ] {
        let der = alg(arcs, Some(&null()));
        let s = AlgorithmIdentifier::decode(&der)
            .unwrap()
            .signature_algorithm()
            .unwrap();
        assert_eq!(s.to_string(), name);
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Tables and sweeps.

#[test]
fn algorithm_object_identifiers_round_trip_through_berkits_encoder() {
    let all: Vec<_> = TABLE.iter().chain(CURVE_TABLE).collect();
    for k in &all {
        let bytes = enc_oid(k.arcs);
        let o = ObjectIdentifier::decode(&bytes, Mode::Der).unwrap();
        assert!(x509kit::oids::is(&o, k.arcs), "{}", k.name);
        assert_eq!(algorithms_more::name(&o), Some(k.name));
        assert_eq!(common::oid_contents(k.arcs), bytes, "{}", k.name);
    }
    for (i, a) in all.iter().enumerate() {
        for b in &all[i + 1..] {
            assert_ne!(a.name, b.name);
            assert_ne!(a.arcs, b.arcs);
        }
    }
    // The independently typed hash arcs equal the table's.
    for (arcs, name) in [
        (MD2, "id-md2"),
        (MD5, "id-md5"),
        (SHA1, "id-sha1"),
        (SHA224, "id-sha224"),
        (SHA256, "id-sha256"),
        (SHA384, "id-sha384"),
        (SHA512, "id-sha512"),
        (SHA512_224, "id-sha512-224"),
        (SHA512_256, "id-sha512-256"),
    ] {
        assert!(
            TABLE.iter().any(|k| k.arcs == arcs && k.name == name),
            "{name}"
        );
    }
    // `name` falls back to the main table.
    let b = enc_oid(&[2, 5, 29, 15]);
    let o = ObjectIdentifier::decode(&b, Mode::Der).unwrap();
    assert_eq!(algorithms_more::name(&o), Some("id-ce-keyUsage"));
}

fn exercise(der: &[u8]) {
    if let Ok(cert) = x509kit::read(der) {
        for a in [cert.signature_algorithm, cert.tbs.signature] {
            if let Ok(s) = a.signature_algorithm() {
                let _ = (
                    s.hash(),
                    s.key_type(),
                    s.padding(),
                    s.fixed_curve(),
                    s.name(),
                    s.to_string(),
                );
                if let SignatureScheme::RsaPss(p) = s.scheme {
                    let _ = (
                        p.check(),
                        p.mgf_hash_matches_hash(),
                        p.salt_is_hash_length(),
                    );
                }
            }
        }
        let k = cert.tbs.spki;
        let _ = (k.key_type(), k.raw_public_key(), k.dsa_public_key());
        if let Ok(p) = k.rsa_pss_public_key() {
            let _ = p.parameters.map(|q| q.check());
        }
        if let Ok(e) = k.ec_public_key() {
            let _ = (
                e.point_length_matches_curve(),
                e.curve.name(),
                e.curve.field_bits(),
            );
        }
    }
    let _ = SubjectPublicKeyInfo::decode(der)
        .map(|k| (k.key_type(), k.raw_public_key(), k.dsa_public_key()));
    let _ = AlgorithmIdentifier::decode(der).map(|a| a.signature_algorithm());
    let _ = PssParams::decode(der).map(|p| p.check());
}

fn no_panic(label: &str, der: &[u8]) {
    catch_unwind(AssertUnwindSafe(|| exercise(der))).unwrap_or_else(|_| panic!("panic: {label}"));
}

#[test]
fn hostile_algorithm_inputs_never_panic() {
    let mut seeds: Vec<(String, Vec<u8>)> = FIXTURES
        .iter()
        .map(|f| ((*f).to_string(), fixture(&format!("{f}.der"))))
        .collect();
    seeds.push((
        "pss params".into(),
        pss_params(
            Some(sha_params(SHA256, true)),
            Some(mgf1_of(SHA256)),
            Some(32),
            Some(1),
        ),
    ));
    seeds.push((
        "pss alg".into(),
        alg(
            PSS,
            Some(&pss_params(
                Some(sha_params(SHA384, false)),
                Some(mgf1_of(SHA384)),
                Some(48),
                None,
            )),
        ),
    ));
    seeds.push((
        "dsa spki".into(),
        spki(
            &alg(DSA, Some(&seq(&[&int(23), &int(11), &int(4)]))),
            &int(9),
        ),
    ));
    seeds.push(("ed spki".into(), spki(&alg(ED25519, None), &[3; 32])));
    for (label, der) in &seeds {
        no_panic(label, der);
        let long = der.len() > 1000;
        for n in (0..der.len()).step_by(if long { 7 } else { 1 }) {
            no_panic(&format!("{label} cut {n}"), &der[..n]);
        }
        for i in (0..der.len()).step_by(if long { 11 } else { 1 }) {
            for v in [0x00u8, 0x7f, 0x80, 0xff, 0x30, 0x05] {
                let mut m = der.clone();
                m[i] = v;
                no_panic(&format!("{label} octet {i}={v:02x}"), &m);
            }
        }
    }
    // A length that claims more than exists, and deep nesting inside the parameter slots.
    no_panic(
        "huge length",
        &[0x30, 0x84, 0xff, 0xff, 0xff, 0xff, 0x06, 0x01],
    );
    let nest = (0..2000).fold(tlv(0x05, &[]), |acc, _| seq(&[&acc]));
    no_panic("nest", &nest);
    no_panic("nest in pss", &seq(&[&ctx(0, true, &nest)]));
    no_panic("nest in alg", &alg(PSS, Some(&nest)));
}
