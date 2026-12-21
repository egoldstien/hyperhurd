//! The post-quantum rows of `ROADMAP.md` (`pq`): ML-DSA (RFC 9881), ML-KEM (RFC 9935), SLH-DSA (RFC 9909) and the
//! stateful hash-based HSS/LMS, XMSS and XMSS^MT (RFC 9802, RFC 8554, RFC 8391, NIST SP 800-208). Identifiers, sizes and
//! rules were read through `primarysource` (`docs/sources.md`); the certificates are OpenSSL 3.5.6 oracle fixtures under
//! `tests/data/pq` (`docs/notes/oracles.md`), the HSS certificate is the one printed in RFC 9802 Appendix A.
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
    clippy::cast_sign_loss,
    clippy::field_reassign_with_default,
    clippy::manual_assert_eq
)]

mod common;

use berkit::Mode;
use berkit::oid::ObjectIdentifier;
use common::{Cert, alg, bits, cat, extension, fixture, null, octets, seq};
use x509kit::extvals::{KeyUsage, KeyUsageBit};
use x509kit::pq::{self, TABLE};
use x509kit::profile::{Finding, lint};
use x509kit::{
    AlgorithmIdentifier, Error, KeyType, MlDsaLevel, MlKemLevel, Policy, PqAlgorithm,
    SignatureScheme, SlhDsaFamily, SlhDsaPreHash, SlhDsaSecurity, SlhDsaSpeed, StructureKind,
    SubjectPublicKeyInfo, oids,
};

fn kind_of(e: Error) -> StructureKind {
    match e {
        Error::Structure(s) => s.kind,
        Error::Der(d) => panic!("a DER error, not a structure error: {d:?}"),
    }
}

fn spki(arcs: &[u64], params: Option<&[u8]>, unused: u8, key: &[u8]) -> Vec<u8> {
    seq(&[&alg(arcs, params), &bits(unused, key)])
}

fn ossl(file: &str) -> String {
    // The working tree may carry CRLF (core.autocrlf); the dumps are compared as LF text.
    String::from_utf8(fixture(&format!("pq/{file}.txt")))
        .unwrap()
        .replace("\r\n", "\n")
}

/// The hex block that follows `marker` in `openssl x509 -text` output.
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

/// Every algorithm of this module with its arcs and the length of its public key, typed from RFC 9881 4 (1312, 1952,
/// 2592), RFC 9935 4 (800, 1184, 1568), RFC 9909 3 and Table 1 (32, 48, 64 for the three categories), not from the
/// crate.
fn fixed_length_algorithms() -> Vec<(Vec<u64>, usize, &'static str)> {
    let nist = [2u64, 16, 840, 1, 101, 3, 4];
    let with = |tail: &[u64]| [&nist[..], tail].concat();
    let mut out = vec![
        (with(&[3, 17]), 1312, "id-ml-dsa-44"),
        (with(&[3, 18]), 1952, "id-ml-dsa-65"),
        (with(&[3, 19]), 2592, "id-ml-dsa-87"),
        (with(&[4, 1]), 800, "id-alg-ml-kem-512"),
        (with(&[4, 2]), 1184, "id-alg-ml-kem-768"),
        (with(&[4, 3]), 1568, "id-alg-ml-kem-1024"),
    ];
    // RFC 9909 3: sigAlgs 20 to 31 in the order sha2 128s 128f 192s 192f 256s 256f, then the same with shake; the
    // HashSLH-DSA identifiers 35 to 46 in the same order.
    let sets = [
        ("sha2-128s", 32),
        ("sha2-128f", 32),
        ("sha2-192s", 48),
        ("sha2-192f", 48),
        ("sha2-256s", 64),
        ("sha2-256f", 64),
        ("shake-128s", 32),
        ("shake-128f", 32),
        ("shake-192s", 48),
        ("shake-192f", 48),
        ("shake-256s", 64),
        ("shake-256f", 64),
    ];
    let hash_names = [
        "sha2-128s-with-sha256",
        "sha2-128f-with-sha256",
        "sha2-192s-with-sha512",
        "sha2-192f-with-sha512",
        "sha2-256s-with-sha512",
        "sha2-256f-with-sha512",
        "shake-128s-with-shake128",
        "shake-128f-with-shake128",
        "shake-192s-with-shake256",
        "shake-192f-with-shake256",
        "shake-256s-with-shake256",
        "shake-256f-with-shake256",
    ];
    for (i, (_, len)) in sets.iter().enumerate() {
        let name: &'static str = Box::leak(format!("id-slh-dsa-{}", sets[i].0).into_boxed_str());
        out.push((with(&[3, 20 + i as u64]), *len, name));
        let hname: &'static str =
            Box::leak(format!("id-hash-slh-dsa-{}", hash_names[i]).into_boxed_str());
        out.push((with(&[3, 35 + i as u64]), *len, hname));
    }
    out
}

fn oid_of(arcs: &[u64]) -> Vec<u8> {
    common::oid_contents(arcs)
}

// ---------------------------------------------------------------------------------------------------------------
// Identifiers.

#[test]
fn identifiers_equal_the_arcs_of_the_rfcs_and_round_trip_through_berkits_encoder() {
    let expected = fixed_length_algorithms();
    for (arcs, _, name) in &expected {
        let der = oid_of(arcs);
        let oid = ObjectIdentifier::decode(&der, Mode::Der).unwrap();
        let alg = PqAlgorithm::from_oid(&oid).unwrap_or_else(|| panic!("{name}"));
        assert_eq!(alg.name(), *name);
        assert_eq!(alg.arcs(), arcs.as_slice(), "{name}");
        assert_eq!(x509kit::algorithms_more::name(&oid), Some(*name));
    }
    // RFC 9802 4: id-alg-hss-lms-hashsig is 1.2.840.113549.1.9.16.3.17, the other two are pkix algorithms 34 and 35.
    for (arcs, name, alg) in [
        (
            &[1u64, 2, 840, 113_549, 1, 9, 16, 3, 17][..],
            "id-alg-hss-lms-hashsig",
            PqAlgorithm::Hss,
        ),
        (
            &[1, 3, 6, 1, 5, 5, 7, 6, 34],
            "id-alg-xmss-hashsig",
            PqAlgorithm::Xmss,
        ),
        (
            &[1, 3, 6, 1, 5, 5, 7, 6, 35],
            "id-alg-xmssmt-hashsig",
            PqAlgorithm::XmssMt,
        ),
    ] {
        let der = oid_of(arcs);
        let oid = ObjectIdentifier::decode(&der, Mode::Der).unwrap();
        assert_eq!(PqAlgorithm::from_oid(&oid), Some(alg));
        assert_eq!(alg.name(), name);
        assert_eq!(alg.arcs(), arcs);
        assert_eq!(x509kit::algorithms_more::name(&oid), Some(name));
    }
    // The table of this module holds every identifier but the three ML-DSA ones, each once.
    assert_eq!(TABLE.len(), expected.len() - 3 + 3);
    for (i, a) in TABLE.iter().enumerate() {
        let der = oid_of(a.arcs);
        let oid = ObjectIdentifier::decode(&der, Mode::Der).unwrap();
        assert!(PqAlgorithm::from_oid(&oid).is_some(), "{}", a.name);
        for b in &TABLE[i + 1..] {
            assert_ne!(a.arcs, b.arcs);
            assert_ne!(a.name, b.name);
        }
    }
    // Not post-quantum: the neighbouring arcs and the classical identifiers.
    for arcs in [
        &[2u64, 16, 840, 1, 101, 3, 4, 3, 16][..],
        &[2, 16, 840, 1, 101, 3, 4, 3, 32],
        &[2, 16, 840, 1, 101, 3, 4, 3, 34],
        &[2, 16, 840, 1, 101, 3, 4, 3, 47],
        &[2, 16, 840, 1, 101, 3, 4, 4, 4],
        &[2, 16, 840, 1, 101, 3, 4, 4, 0],
        &[1, 3, 6, 1, 5, 5, 7, 6, 33],
        &[1, 3, 6, 1, 5, 5, 7, 6, 36],
        &[1, 2, 840, 113_549, 1, 9, 16, 3, 16],
        &[1, 2, 840, 113_549, 1, 9, 16, 3, 18],
        oids::ID_ED25519,
    ] {
        let der = oid_of(arcs);
        let oid = ObjectIdentifier::decode(&der, Mode::Der).unwrap();
        assert_eq!(PqAlgorithm::from_oid(&oid), None, "{arcs:?}");
    }
}

#[test]
fn parameter_set_sizes_are_the_ones_of_the_rfc_tables() {
    // RFC 9881 Appendix B Table 2.
    for (l, sig, seed, expanded) in [
        (MlDsaLevel::L44, 2420, 32, 2560),
        (MlDsaLevel::L65, 3309, 32, 4032),
        (MlDsaLevel::L87, 4627, 32, 4896),
    ] {
        assert_eq!(l.signature_octets(), sig);
        assert_eq!(l.seed_octets(), seed);
        assert_eq!(l.expanded_private_key_octets(), expanded);
    }
    // RFC 9935 Appendix B Table 1 and 6.
    for (l, ek, dk, ct) in [
        (MlKemLevel::L512, 800, 1632, 768),
        (MlKemLevel::L768, 1184, 2400, 1088),
        (MlKemLevel::L1024, 1568, 3168, 1568),
    ] {
        assert_eq!(
            (
                l.public_key_octets(),
                l.expanded_private_key_octets(),
                l.ciphertext_octets(),
                l.seed_octets()
            ),
            (ek, dk, ct, 64)
        );
    }
    // RFC 9909 Appendix B Table 1: signature, public key, private key.
    let n = |s: SlhDsaSecurity| s.n();
    assert_eq!(
        [
            n(SlhDsaSecurity::Bits128),
            n(SlhDsaSecurity::Bits192),
            n(SlhDsaSecurity::Bits256)
        ],
        [16, 24, 32]
    );
    let cases = [
        (SlhDsaSecurity::Bits128, SlhDsaSpeed::Small, 7856, 32, 64),
        (SlhDsaSecurity::Bits128, SlhDsaSpeed::Fast, 17088, 32, 64),
        (SlhDsaSecurity::Bits192, SlhDsaSpeed::Small, 16224, 48, 96),
        (SlhDsaSecurity::Bits192, SlhDsaSpeed::Fast, 35664, 48, 96),
        (SlhDsaSecurity::Bits256, SlhDsaSpeed::Small, 29792, 64, 128),
        (SlhDsaSecurity::Bits256, SlhDsaSpeed::Fast, 49856, 64, 128),
    ];
    for (security, speed, sig, public, private) in cases {
        let p = x509kit::SlhDsaParams {
            family: SlhDsaFamily::Sha2,
            security,
            speed,
            pre_hash: None,
        };
        assert_eq!(
            (
                p.signature_octets(),
                p.public_key_octets(),
                p.private_key_octets()
            ),
            (sig, public, private)
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Keys.

/// `(file, algorithm, OpenSSL's public key label, OpenSSL's algorithm name)`.
fn oracle_certificates() -> Vec<(String, PqAlgorithm, &'static str, String)> {
    let mut out = Vec::new();
    for (l, tag) in [
        (MlDsaLevel::L44, "44"),
        (MlDsaLevel::L65, "65"),
        (MlDsaLevel::L87, "87"),
    ] {
        out.push((
            format!("mldsa{tag}_ca"),
            PqAlgorithm::MlDsa(l),
            "pub:",
            format!("ML-DSA-{tag}"),
        ));
    }
    for (l, tag) in [
        (MlKemLevel::L512, "512"),
        (MlKemLevel::L768, "768"),
        (MlKemLevel::L1024, "1024"),
    ] {
        out.push((
            format!("mlkem{tag}_ee"),
            PqAlgorithm::MlKem(l),
            "ek:",
            format!("ML-KEM-{tag}"),
        ));
    }
    for (family, f) in [(SlhDsaFamily::Sha2, "sha2"), (SlhDsaFamily::Shake, "shake")] {
        for (security, s) in [
            (SlhDsaSecurity::Bits128, "128"),
            (SlhDsaSecurity::Bits192, "192"),
            (SlhDsaSecurity::Bits256, "256"),
        ] {
            for (speed, v) in [(SlhDsaSpeed::Small, "s"), (SlhDsaSpeed::Fast, "f")] {
                let name = format!("{}-{s}{v}", f.to_uppercase());
                out.push((
                    format!("slhdsa_{f}-{s}{v}"),
                    PqAlgorithm::SlhDsa(x509kit::SlhDsaParams {
                        family,
                        security,
                        speed,
                        pre_hash: None,
                    }),
                    "pub:",
                    format!("SLH-DSA-{name}"),
                ));
            }
        }
    }
    out
}

#[test]
fn openssl_certificates_read_as_typed_post_quantum_keys() {
    let all = oracle_certificates();
    assert_eq!(all.len(), 3 + 3 + 12);
    for (file, algorithm, label, openssl_name) in all {
        let der = fixture(&format!("pq/{file}.der"));
        let cert = x509kit::read(&der).unwrap_or_else(|e| panic!("{file}: {e}"));
        let key = cert
            .tbs
            .spki
            .pq_public_key()
            .unwrap_or_else(|e| panic!("{file}: {e}"));
        assert_eq!(key.algorithm, algorithm, "{file}");
        assert_eq!(
            Some(key.bytes.len()),
            algorithm.public_key_octets(),
            "{file}"
        );
        let text = ossl(&file);
        assert!(
            text.contains(&format!("Public Key Algorithm: {openssl_name}\n")),
            "{file}"
        );
        assert_eq!(text_hex_block(&text, label), key.bytes, "{file}");
        // The key bytes are a subslice of the input, not a copy.
        let at = key.bytes.as_ptr() as usize - der.as_ptr() as usize;
        assert!(at + key.bytes.len() <= der.len(), "{file}");
        // The key type view agrees.
        let expected_type = match algorithm {
            PqAlgorithm::MlDsa(l) => KeyType::MlDsa(l),
            PqAlgorithm::MlKem(l) => KeyType::MlKem(l),
            PqAlgorithm::SlhDsa(p) => KeyType::SlhDsa(p),
            _ => unreachable!(),
        };
        assert_eq!(cert.tbs.spki.key_type(), Some(expected_type), "{file}");
        // The signature algorithm is the issuer's: self-signed ML-DSA or SLH-DSA, ML-DSA-65 for the ML-KEM ones.
        let sig = cert.signature_algorithm.signature_algorithm().unwrap();
        assert_eq!(cert.tbs.signature, cert.signature_algorithm);
        match (algorithm, sig.scheme) {
            (PqAlgorithm::MlDsa(l), SignatureScheme::MlDsa(m)) => assert_eq!(l, m),
            (PqAlgorithm::SlhDsa(p), SignatureScheme::SlhDsa(q)) => assert_eq!(p, q),
            (PqAlgorithm::MlKem(_), SignatureScheme::MlDsa(MlDsaLevel::L65)) => {}
            other => panic!("{file}: {other:?}"),
        }
        let want = algorithm_signature_len(&file);
        assert_eq!(cert.signature_value.unused_bits(), 0, "{file}");
        assert_eq!(cert.signature_value.data().len(), want, "{file}");
        assert_eq!(
            PqAlgorithm::from_oid(&cert.signature_algorithm.oid)
                .and_then(PqAlgorithm::signature_octets),
            Some(want),
            "{file}"
        );
        // A well formed certificate of the oracle has none of the post-quantum findings.
        let findings = lint(&cert);
        for f in [
            Finding::PqPublicKeyInvalid,
            Finding::PqKeyUsageNoSignatureBit,
            Finding::PqKeyUsageForbiddenBit,
            Finding::MlKemKeyUsage,
            Finding::PqSignatureLength,
            Finding::SignatureAlgorithmParameters,
        ] {
            assert!(!findings.contains(f), "{file}: {}", f.id());
        }
    }
}

/// The length OpenSSL printed for the signature of the oracle certificate (from `Signature Algorithm` through the
/// decoded structure: the certificate length minus everything but the bit string would be circular, so it is read
/// from the table of the RFC: ML-DSA-65 signs the ML-KEM certificates).
fn algorithm_signature_len(file: &str) -> usize {
    match file {
        "mldsa44_ca" => 2420,
        "mldsa65_ca" | "mlkem512_ee" | "mlkem768_ee" | "mlkem1024_ee" => 3309,
        "mldsa87_ca" => 4627,
        f if f.ends_with("128s") => 7856,
        f if f.ends_with("128f") => 17088,
        f if f.ends_with("192s") => 16224,
        f if f.ends_with("192f") => 35664,
        f if f.ends_with("256s") => 29792,
        f if f.ends_with("256f") => 49856,
        f => panic!("{f}"),
    }
}

#[test]
fn every_parameter_set_has_one_exact_key_length_and_nothing_else_reads() {
    for (arcs, len, name) in fixed_length_algorithms() {
        let key = vec![0x5A; len];
        let der = spki(&arcs, None, 0, &key);
        let s = SubjectPublicKeyInfo::decode(&der).unwrap();
        let k = s.pq_public_key().unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(k.bytes, key.as_slice(), "{name}");
        assert_eq!(k.algorithm.name(), name);
        assert_eq!(k.algorithm.public_key_octets(), Some(len));
        // One octet too many or too few, none, and a doubled key: KeyLength at the first key octet.
        for bad in [len - 1, len + 1, 0, 2 * len] {
            let der = spki(&arcs, None, 0, &vec![0x5A; bad]);
            let s = SubjectPublicKeyInfo::decode(&der).unwrap();
            let e = s.pq_public_key().unwrap_err();
            let want = if bad == 0 {
                // An empty bit string has no octets at all (the key bits are empty).
                StructureKind::KeyBitString
            } else {
                StructureKind::KeyLength
            };
            assert_eq!(kind_of(e), want, "{name} {bad}");
        }
        // Unused bits in the bit string.
        let der = spki(&arcs, None, 3, &vec![0x58; len]);
        let s = SubjectPublicKeyInfo::decode(&der).unwrap();
        assert_eq!(
            kind_of(s.pq_public_key().unwrap_err()),
            StructureKind::KeyBitString,
            "{name}"
        );
        // Error offset of a length failure: the first key octet.
        let der = spki(&arcs, None, 0, &vec![1; len + 1]);
        let Error::Structure(st) = SubjectPublicKeyInfo::decode(&der)
            .unwrap()
            .pq_public_key()
            .unwrap_err()
        else {
            panic!()
        };
        assert_eq!(st.offset, der.len() - (len + 1), "{name}");
    }
}

#[test]
fn parameters_must_be_absent_in_every_post_quantum_key() {
    let mut all: Vec<(Vec<u64>, usize, &str)> = fixed_length_algorithms();
    all.push((vec![1, 2, 840, 113_549, 1, 9, 16, 3, 17], 60, "hss"));
    all.push((vec![1, 3, 6, 1, 5, 5, 7, 6, 34], 68, "xmss"));
    all.push((vec![1, 3, 6, 1, 5, 5, 7, 6, 35], 68, "xmssmt"));
    for (arcs, len, name) in all {
        let key = match name {
            "hss" => hss_key(1, 5, 4, 32),
            "xmss" | "xmssmt" => xmss_key(1, 32),
            _ => vec![0x11; len],
        };
        for params in [null(), seq(&[]), common::oid(&[1, 2, 3])] {
            let der = spki(&arcs, Some(&params), 0, &key);
            let s = SubjectPublicKeyInfo::decode(&der).unwrap();
            let Error::Structure(st) = s.pq_public_key().unwrap_err() else {
                panic!()
            };
            assert_eq!(st.kind, StructureKind::KeyParameters, "{name}");
            // The offset is the parameters element, which follows the object identifier.
            let alg_at = der.len() - bits(0, &key).len() - alg(&arcs, Some(&params)).len();
            assert_eq!(st.offset, alg_at + 2 + common::oid(&arcs).len(), "{name}");
        }
        // And with the parameters absent the same key reads.
        let der = spki(&arcs, None, 0, &key);
        assert!(
            SubjectPublicKeyInfo::decode(&der)
                .unwrap()
                .pq_public_key()
                .is_ok(),
            "{name}"
        );
    }
}

#[test]
fn other_algorithms_are_not_post_quantum_keys() {
    for arcs in [
        oids::ID_ED25519,
        oids::RSA_ENCRYPTION,
        oids::ID_EC_PUBLIC_KEY,
    ] {
        let der = spki(arcs, None, 0, &[1; 32]);
        let s = SubjectPublicKeyInfo::decode(&der).unwrap();
        assert_eq!(
            kind_of(s.pq_public_key().unwrap_err()),
            StructureKind::WrongKeyAlgorithm
        );
    }
    // The raw key view still handles ML-DSA and refuses what it did before.
    let der = fixture("pq/mldsa65_ca.der");
    let cert = x509kit::read(&der).unwrap();
    assert_eq!(
        cert.tbs.spki.raw_public_key().unwrap().key,
        cert.tbs.spki.pq_public_key().unwrap().bytes
    );
}

// ---------------------------------------------------------------------------------------------------------------
// HSS/LMS, XMSS and XMSS^MT.

fn hss_key(levels: u32, lms: u32, ots: u32, m: usize) -> Vec<u8> {
    cat(&[
        &levels.to_be_bytes(),
        &lms.to_be_bytes(),
        &ots.to_be_bytes(),
        &[0xAA; 16],
        &vec![0xBB; m],
    ])
}

fn xmss_key(code: u32, n: usize) -> Vec<u8> {
    cat(&[&code.to_be_bytes(), &vec![0xCC; n], &vec![0xDD; n]])
}

const HSS: &[u64] = &[1, 2, 840, 113_549, 1, 9, 16, 3, 17];
const XMSS: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 6, 34];
const XMSSMT: &[u64] = &[1, 3, 6, 1, 5, 5, 7, 6, 35];

fn reads(arcs: &[u64], key: &[u8]) -> Result<(), StructureKind> {
    let der = spki(arcs, None, 0, key);
    SubjectPublicKeyInfo::decode(&der)
        .unwrap()
        .pq_public_key()
        .map(|_| ())
        .map_err(kind_of)
}

#[test]
fn hss_public_keys_follow_rfc_8554_and_rfc_9858() {
    // LMS type codes: RFC 8554 3.3 (5 to 9, SHA-256, m = 32) and RFC 9858 Table 2 (10 to 14 SHA-256/192 m = 24, 15 to
    // 19 SHAKE256/256 m = 32, 20 to 24 SHAKE256/192 m = 24).
    let m_of = |lms: u32| match lms {
        5..=9 | 15..=19 => Some(32),
        10..=14 | 20..=24 => Some(24),
        _ => None,
    };
    for lms in 0..40u32 {
        for levels in [1u32, 8] {
            match m_of(lms) {
                Some(m) => {
                    assert_eq!(reads(HSS, &hss_key(levels, lms, 4, m)), Ok(()), "{lms}");
                    // One octet too short or too long.
                    assert_eq!(
                        reads(HSS, &hss_key(levels, lms, 4, m - 1)),
                        Err(StructureKind::HashBasedKey)
                    );
                    assert_eq!(
                        reads(HSS, &hss_key(levels, lms, 4, m + 1)),
                        Err(StructureKind::HashBasedKey)
                    );
                    // The other hash length is wrong for this type code.
                    let other = if m == 32 { 24 } else { 32 };
                    assert_eq!(
                        reads(HSS, &hss_key(levels, lms, 4, other)),
                        Err(StructureKind::HashBasedKey)
                    );
                }
                None => {
                    for m in [24, 32] {
                        assert_eq!(
                            reads(HSS, &hss_key(levels, lms, 4, m)),
                            Err(StructureKind::HashBasedKey),
                            "{lms}"
                        );
                    }
                }
            }
        }
    }
    // LM-OTS type codes: RFC 8554 3.3 (1 to 4) and RFC 9858 Table 1 (5 to 16); 0 is reserved, 17 is not defined.
    for ots in 0..24u32 {
        let want = if (1..=16).contains(&ots) {
            Ok(())
        } else {
            Err(StructureKind::HashBasedKey)
        };
        assert_eq!(reads(HSS, &hss_key(1, 5, ots, 32)), want, "{ots}");
    }
    // Levels: 1 to 8 (RFC 8554 3.3: signed_keys<7>); 0 and 9 are not.
    for levels in 0..12u32 {
        let want = if (1..=8).contains(&levels) {
            Ok(())
        } else {
            Err(StructureKind::HashBasedKey)
        };
        assert_eq!(reads(HSS, &hss_key(levels, 5, 4, 32)), want, "{levels}");
    }
    // Too short to hold even the type codes.
    for len in 0..12 {
        assert_eq!(
            reads(HSS, &vec![0; len]),
            if len == 0 {
                Err(StructureKind::KeyBitString)
            } else {
                Err(StructureKind::HashBasedKey)
            }
        );
    }
}

#[test]
fn rfc_9802_appendix_a_certificate_is_an_hss_certificate() {
    let pem = String::from_utf8(fixture("pq/rfc9802_appendix_a_hss.pem")).unwrap();
    let der = base64(&pem);
    let cert = x509kit::read(&der).unwrap();
    assert_eq!(
        cert.tbs.serial_number,
        [0, 0xE8, 0x91, 0xD6, 0x06, 0x91, 0x4F, 0xCE, 0xF3]
    );
    let key = cert.tbs.spki.pq_public_key().unwrap();
    assert_eq!(key.algorithm, PqAlgorithm::Hss);
    // The `PQ key material` the RFC printed: L = 1, LMS type 5 (SHA-256 h5), LM-OTS type 4 (W8), I and K.
    assert_eq!(
        key.bytes,
        common::hex(
            "00000001 00000005 00000004 c096128bea383078ebf6fb43d77f9f9e 8139e27cb9344e6e5319f0ee68758583d32be97b14469e4ec5e35a180b30e513"
        )
        .as_slice()
    );
    assert_eq!(cert.tbs.spki.key_type(), Some(KeyType::Hss));
    let sig = cert.signature_algorithm.signature_algorithm().unwrap();
    assert_eq!(sig.scheme, SignatureScheme::Hss);
    assert_eq!(sig.key_type(), Some(KeyType::Hss));
    assert_eq!(sig.hash(), None);
    // Key usage: a CA with keyCertSign and cRLSign, which RFC 9802 6 allows; no post-quantum finding.
    let findings = lint(&cert);
    for f in [
        Finding::PqPublicKeyInvalid,
        Finding::PqKeyUsageNoSignatureBit,
        Finding::PqKeyUsageForbiddenBit,
        Finding::SignatureAlgorithmParameters,
    ] {
        assert!(!findings.contains(f), "{}", f.id());
    }
}

/// RFC 4648 base64 of the body of a PEM block.
fn base64(pem: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut n = 0;
    for c in pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .flat_map(str::chars)
    {
        let v = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            'a'..='z' => c as u32 - 'a' as u32 + 26,
            '0'..='9' => c as u32 - '0' as u32 + 52,
            '+' => 62,
            '/' => 63,
            _ => continue,
        };
        acc = (acc << 6) | v;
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
fn xmss_and_xmss_mt_public_keys_follow_the_type_code_registries() {
    // RFC 8391 8 Table 7 and NIST SP 800-208 B.2: the names of the registries, and `n` from the last number of each.
    let mut xmss: Vec<(u32, usize)> = Vec::new();
    for (family_n, base) in [(32usize, 1u32), (64, 4), (32, 7), (64, 10)] {
        for (i, _height) in [10, 16, 20].iter().enumerate() {
            xmss.push((base + i as u32, family_n));
        }
    }
    // SP 800-208: 13 to 15 sha2_192, 16 to 18 shake256_256, 19 to 21 shake256_192.
    for (n, base) in [(24usize, 13u32), (32, 16), (24, 19)] {
        for i in 0..3 {
            xmss.push((base + i, n));
        }
    }
    assert_eq!(xmss.len(), 21);
    for code in 0..40u32 {
        match xmss.iter().find(|(c, _)| *c == code) {
            Some(&(_, n)) => {
                assert_eq!(reads(XMSS, &xmss_key(code, n)), Ok(()), "{code}");
                for bad in [n - 1, n + 1, 16, 2 * n] {
                    if bad != n {
                        assert_eq!(
                            reads(XMSS, &xmss_key(code, bad)),
                            Err(StructureKind::HashBasedKey),
                            "{code} {bad}"
                        );
                    }
                }
                // The same code is not an XMSS^MT code unless the registry of that name has it too.
            }
            None => {
                for n in [24, 32, 64] {
                    assert_eq!(
                        reads(XMSS, &xmss_key(code, n)),
                        Err(StructureKind::HashBasedKey),
                        "{code}"
                    );
                }
            }
        }
    }
    // RFC 8391 8 Table 8 (1 to 32: sha2 256, sha2 512, shake 256, shake 512, eight parameter sets each) and SP 800-208 B.3
    // (33 to 56: sha2_192, shake256_256, shake256_192, eight each).
    let mut mt: Vec<(u32, usize)> = Vec::new();
    for (k, n) in [32usize, 64, 32, 64, 24, 32, 24].into_iter().enumerate() {
        for i in 0..8 {
            mt.push((1 + 8 * k as u32 + i, n));
        }
    }
    assert_eq!(mt.len(), 56);
    for code in 0..70u32 {
        match mt.iter().find(|(c, _)| *c == code) {
            Some(&(_, n)) => {
                assert_eq!(reads(XMSSMT, &xmss_key(code, n)), Ok(()), "{code}");
                assert_eq!(
                    reads(XMSSMT, &xmss_key(code, n + 1)),
                    Err(StructureKind::HashBasedKey)
                );
            }
            None => assert_eq!(
                reads(XMSSMT, &xmss_key(code, 32)),
                Err(StructureKind::HashBasedKey),
                "{code}"
            ),
        }
    }
    // The 68 octet key printed in RFC 9802 Appendix B: type 1 (XMSS-SHA2_10_256), root and SEED of 32 octets.
    let rfc = common::hex(
        "00000001 2bebbf6614de6f965b4d2a50007bad5c22b0137972 0214a95ffc96e09b788ed6be8c1c703cd8dd78b21a1447be1f0d74723f3676c2cb19ad29900b82de9b7fdf",
    );
    assert_eq!(rfc.len(), 68);
    assert_eq!(reads(XMSS, &rfc), Ok(()));
    // The same octets are not XMSS^MT type 1 of 68 octets? They are: type 1 of Table 8 has n = 32 as well.
    assert_eq!(reads(XMSSMT, &rfc), Ok(()));
    // Truncated.
    for len in 1..4 {
        assert_eq!(reads(XMSS, &rfc[..len]), Err(StructureKind::HashBasedKey));
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Signature identifiers.

#[test]
fn signature_identifiers_are_typed_with_the_parameters_absent() {
    let nist = [2u64, 16, 840, 1, 101, 3, 4, 3];
    let mut count = 0;
    for (arcs, _, name) in fixed_length_algorithms() {
        if name.contains("kem") {
            continue;
        }
        count += 1;
        let der = alg(&arcs, None);
        let id = AlgorithmIdentifier::decode(&der).unwrap();
        let sig = id.signature_algorithm().unwrap();
        let pq = PqAlgorithm::from_oid(&id.oid).unwrap();
        match (pq, sig.scheme) {
            (PqAlgorithm::MlDsa(l), SignatureScheme::MlDsa(m)) => assert_eq!(l, m),
            (PqAlgorithm::SlhDsa(p), SignatureScheme::SlhDsa(q)) => {
                assert_eq!(p, q, "{name}");
                assert_eq!(sig.key_type(), Some(KeyType::SlhDsa(p)));
                assert_eq!(sig.padding(), None);
                assert_eq!(sig.hash(), None);
                assert_eq!(sig.name(), Some(name));
            }
            other => panic!("{name}: {other:?}"),
        }
        assert!(arcs.starts_with(&nist));
        for params in [null(), seq(&[])] {
            let der = alg(&arcs, Some(&params));
            let id = AlgorithmIdentifier::decode(&der).unwrap();
            let Error::Structure(st) = id.signature_algorithm().unwrap_err() else {
                panic!()
            };
            assert_eq!(st.kind, StructureKind::KeyParameters, "{name}");
        }
    }
    assert_eq!(count, 3 + 24);
    for (arcs, scheme, ty) in [
        (HSS, SignatureScheme::Hss, KeyType::Hss),
        (XMSS, SignatureScheme::Xmss, KeyType::Xmss),
        (XMSSMT, SignatureScheme::XmssMt, KeyType::XmssMt),
    ] {
        let der = alg(arcs, None);
        let sig = AlgorithmIdentifier::decode(&der)
            .unwrap()
            .signature_algorithm()
            .unwrap();
        assert_eq!((sig.scheme, sig.key_type()), (scheme, Some(ty)));
        let der = alg(arcs, Some(&null()));
        assert!(
            AlgorithmIdentifier::decode(&der)
                .unwrap()
                .signature_algorithm()
                .is_err()
        );
    }
    // ML-KEM names a key, not a signature algorithm: the identifier stays unknown as a signature.
    let der = alg(&[2, 16, 840, 1, 101, 3, 4, 4, 3], None);
    let sig = AlgorithmIdentifier::decode(&der)
        .unwrap()
        .signature_algorithm()
        .unwrap();
    assert_eq!(sig.scheme, SignatureScheme::Unknown);
    assert_eq!(sig.key_type(), None);
    assert!(!PqAlgorithm::MlKem(MlKemLevel::L1024).is_signature());
    assert!(PqAlgorithm::Xmss.is_signature() && PqAlgorithm::Xmss.is_stateful());
    assert!(!PqAlgorithm::MlDsa(MlDsaLevel::L87).is_stateful());
}

#[test]
fn hash_slh_dsa_identifiers_carry_the_pre_hash_after_with() {
    // RFC 9909 3: the hash after "-with-" is the pre-hash (SHAKE128 outputs 256 bits, SHAKE256 512, RFC 9909 4 ¶8).
    let nist = [2u64, 16, 840, 1, 101, 3, 4, 3];
    let hashes = [
        SlhDsaPreHash::Sha256,
        SlhDsaPreHash::Sha256,
        SlhDsaPreHash::Sha512,
        SlhDsaPreHash::Sha512,
        SlhDsaPreHash::Sha512,
        SlhDsaPreHash::Sha512,
        SlhDsaPreHash::Shake128,
        SlhDsaPreHash::Shake128,
        SlhDsaPreHash::Shake256,
        SlhDsaPreHash::Shake256,
        SlhDsaPreHash::Shake256,
        SlhDsaPreHash::Shake256,
    ];
    for (i, want) in hashes.into_iter().enumerate() {
        let hash_arcs = [&nist[..], &[35 + i as u64]].concat();
        let pure_arcs = [&nist[..], &[20 + i as u64]].concat();
        let get = |arcs: &[u64]| {
            let der = oid_of(arcs);
            let oid = ObjectIdentifier::decode(&der, Mode::Der).unwrap();
            let Some(PqAlgorithm::SlhDsa(p)) = PqAlgorithm::from_oid(&oid) else {
                panic!()
            };
            p
        };
        let (h, p) = (get(&hash_arcs), get(&pure_arcs));
        assert_eq!(h.pre_hash, Some(want), "{i}");
        assert_eq!(p.pre_hash, None);
        // The same parameter set otherwise, and not equal: a pure key may not sign as HashSLH-DSA (RFC 9909 8 ¶1).
        assert_eq!(
            (h.family, h.security, h.speed),
            (p.family, p.security, p.speed)
        );
        assert_ne!(h, p);
        assert_eq!(h.signature_octets(), p.signature_octets());
    }
    // A HashSLH-DSA key of the right length reads as a key of that identifier.
    let arcs = [&nist[..], &[39]].concat();
    let der = spki(&arcs, None, 0, &[9; 64]);
    let k = SubjectPublicKeyInfo::decode(&der)
        .unwrap()
        .pq_public_key()
        .unwrap();
    assert_eq!(k.algorithm.name(), "id-hash-slh-dsa-sha2-256s-with-sha512");
}

// ---------------------------------------------------------------------------------------------------------------
// Key usage.

fn usage(bits_set: &[KeyUsageBit]) -> KeyUsage<'static> {
    let mut bytes = [0u8; 2];
    for &b in bits_set {
        let i = b as usize;
        bytes[i / 8] |= 0x80 >> (i % 8);
    }
    let len = if bits_set.iter().any(|&b| b as usize >= 8) {
        2
    } else {
        1
    };
    let last = bytes[len - 1];
    let unused = last.trailing_zeros().min(7) as u8;
    let der = common::l(bits(unused, &bytes[..len]));
    KeyUsage::decode(der, &Policy::STRICT).unwrap()
}

const ALL: [KeyUsageBit; 9] = [
    KeyUsageBit::DigitalSignature,
    KeyUsageBit::NonRepudiation,
    KeyUsageBit::KeyEncipherment,
    KeyUsageBit::DataEncipherment,
    KeyUsageBit::KeyAgreement,
    KeyUsageBit::KeyCertSign,
    KeyUsageBit::CrlSign,
    KeyUsageBit::EncipherOnly,
    KeyUsageBit::DecipherOnly,
];

#[test]
fn key_usage_rules_follow_rfc_9881_9909_9935_and_9802() {
    use KeyUsageBit::*;
    // RFC 9881 5 and RFC 9909 6: at least one of dS, nR, kCS, cRLS and none of kE, dE, kA, eO, dO.
    for alg in [
        PqAlgorithm::MlDsa(MlDsaLevel::L87),
        PqAlgorithm::MlDsa(MlDsaLevel::L44),
        PqAlgorithm::SlhDsa(x509kit::SlhDsaParams {
            family: SlhDsaFamily::Shake,
            security: SlhDsaSecurity::Bits256,
            speed: SlhDsaSpeed::Fast,
            pre_hash: None,
        }),
    ] {
        for ca in [false, true] {
            for ok in [DigitalSignature, NonRepudiation, KeyCertSign, CrlSign] {
                assert!(alg.key_usage_verdict(&usage(&[ok]), ca).is_ok(), "{ok:?}");
            }
            assert!(
                alg.key_usage_verdict(
                    &usage(&[DigitalSignature, NonRepudiation, KeyCertSign, CrlSign]),
                    ca
                )
                .is_ok()
            );
            for bad in [
                KeyEncipherment,
                DataEncipherment,
                KeyAgreement,
                EncipherOnly,
                DecipherOnly,
            ] {
                let v = alg.key_usage_verdict(&usage(&[bad]), ca);
                assert_eq!((v.missing_required, v.forbidden), (true, Some(bad)));
                let v = alg.key_usage_verdict(&usage(&[DigitalSignature, bad]), ca);
                assert_eq!((v.missing_required, v.forbidden), (false, Some(bad)));
            }
        }
    }
    // RFC 9935 5: keyEncipherment is the only bit.
    for l in [MlKemLevel::L512, MlKemLevel::L768, MlKemLevel::L1024] {
        let alg = PqAlgorithm::MlKem(l);
        assert!(
            alg.key_usage_verdict(&usage(&[KeyEncipherment]), false)
                .is_ok()
        );
        for other in ALL.into_iter().filter(|&b| b != KeyEncipherment) {
            let v = alg.key_usage_verdict(&usage(&[other]), false);
            assert_eq!((v.missing_required, v.forbidden), (true, Some(other)));
            let v = alg.key_usage_verdict(&usage(&[KeyEncipherment, other]), false);
            assert_eq!((v.missing_required, v.forbidden), (false, Some(other)));
        }
    }
    // RFC 9802 6: a CA has dS, nR, kCS, cRLS and nothing else; an end entity dS, nR, cRLS and nothing else.
    for alg in [PqAlgorithm::Hss, PqAlgorithm::Xmss, PqAlgorithm::XmssMt] {
        for ok in [DigitalSignature, NonRepudiation, KeyCertSign, CrlSign] {
            assert!(alg.key_usage_verdict(&usage(&[ok]), true).is_ok());
        }
        for ok in [DigitalSignature, NonRepudiation, CrlSign] {
            assert!(alg.key_usage_verdict(&usage(&[ok]), false).is_ok());
        }
        // keyCertSign alone in an end entity certificate: nothing required is asserted and the bit is forbidden.
        let v = alg.key_usage_verdict(&usage(&[KeyCertSign]), false);
        assert_eq!((v.missing_required, v.forbidden), (true, Some(KeyCertSign)));
        let v = alg.key_usage_verdict(&usage(&[DigitalSignature, KeyCertSign]), false);
        assert_eq!(
            (v.missing_required, v.forbidden),
            (false, Some(KeyCertSign))
        );
        for bad in [
            KeyEncipherment,
            DataEncipherment,
            KeyAgreement,
            EncipherOnly,
            DecipherOnly,
        ] {
            for ca in [false, true] {
                let v = alg.key_usage_verdict(&usage(&[DigitalSignature, bad]), ca);
                assert_eq!((v.missing_required, v.forbidden), (false, Some(bad)));
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// The profile lint.

fn ids(der: &[u8]) -> Vec<&'static str> {
    lint(&x509kit::read(der).unwrap())
        .iter()
        .map(Finding::id)
        .collect()
}

fn pq_ids(der: &[u8]) -> Vec<&'static str> {
    ids(der)
        .into_iter()
        .filter(|id| id.starts_with("pq-") || id.starts_with("ml-kem"))
        .collect()
}

fn ku_ext(bits_set: &[KeyUsageBit]) -> Vec<u8> {
    let u = usage(bits_set);
    extension(oids::KEY_USAGE, true, &bits_from(&u))
}

fn bits_from(u: &KeyUsage<'_>) -> Vec<u8> {
    let b = u.bits();
    bits(b.unused_bits(), b.data())
}

#[test]
fn the_lint_reports_forbidden_key_usage_on_real_post_quantum_certificates() {
    // OpenSSL signed these without objecting; RFC 9881 5 and RFC 9935 5 do.
    let der = fixture("pq/mldsa65_bad_ku.der");
    assert_eq!(pq_ids(&der), ["pq-key-usage-forbidden-bit"]);
    assert!(ossl("mldsa65_bad_ku").contains("Digital Signature, Key Encipherment"));
    let der = fixture("pq/mldsa44_ku_agreement.der");
    assert_eq!(
        pq_ids(&der),
        [
            "pq-key-usage-no-signature-bit",
            "pq-key-usage-forbidden-bit"
        ]
    );
    assert!(ossl("mldsa44_ku_agreement").contains("Key Agreement"));
    let der = fixture("pq/mlkem768_bad_ku.der");
    assert_eq!(pq_ids(&der), ["ml-kem-key-usage"]);
    assert!(ossl("mlkem768_bad_ku").contains("Digital Signature, Key Encipherment"));
    // The conforming ones.
    for f in [
        "mldsa44_ca",
        "mldsa65_ca",
        "mldsa87_ca",
        "mlkem512_ee",
        "mlkem768_ee",
        "mlkem1024_ee",
        "slhdsa_sha2-128s",
        "slhdsa_shake-256f",
    ] {
        assert_eq!(pq_ids(&fixture(&format!("pq/{f}.der"))), NONE, "{f}");
    }
}

const NONE: [&str; 0] = [];

fn pq_cert(arcs: &[u64], key: &[u8], exts: &[Vec<u8>]) -> Vec<u8> {
    let mut c = Cert::default();
    c.spki = spki(arcs, None, 0, key);
    if !exts.is_empty() {
        c = c.extensions(exts);
    }
    c.build()
}

#[test]
fn the_lint_applies_the_hash_based_key_usage_rule_by_certificate_kind() {
    use KeyUsageBit::*;
    let bc = |ca: bool| {
        let body = if ca {
            seq(&[&common::boolean(true)])
        } else {
            seq(&[])
        };
        extension(oids::BASIC_CONSTRAINTS, true, &body)
    };
    let key = xmss_key(1, 32);
    // A CA may assert keyCertSign (RFC 9802 6 ¶1), an end entity may not (¶2).
    let ca = pq_cert(XMSS, &key, &[bc(true), ku_ext(&[KeyCertSign, CrlSign])]);
    assert_eq!(pq_ids(&ca), NONE);
    let ee = pq_cert(
        XMSS,
        &key,
        &[bc(false), ku_ext(&[DigitalSignature, KeyCertSign])],
    );
    assert_eq!(pq_ids(&ee), ["pq-key-usage-forbidden-bit"]);
    let ee = pq_cert(XMSS, &key, &[ku_ext(&[DigitalSignature])]);
    assert_eq!(pq_ids(&ee), NONE);
    // keyEncipherment on a CA key.
    let ca = pq_cert(
        HSS,
        &hss_key(1, 5, 4, 32),
        &[bc(true), ku_ext(&[KeyCertSign, KeyEncipherment])],
    );
    assert_eq!(pq_ids(&ca), ["pq-key-usage-forbidden-bit"]);
    // Without a keyUsage extension no key usage rule applies.
    let none = pq_cert(XMSSMT, &xmss_key(1, 32), &[]);
    assert_eq!(pq_ids(&none), NONE);
}

#[test]
fn the_lint_reports_a_malformed_post_quantum_subject_key() {
    // Each of the failures of `pq_public_key` is one finding on the certificate.
    let good = pq_cert(&[2, 16, 840, 1, 101, 3, 4, 3, 19], &[7; 2592], &[]);
    assert_eq!(pq_ids(&good), NONE);
    let short = pq_cert(&[2, 16, 840, 1, 101, 3, 4, 3, 19], &[7; 2591], &[]);
    assert_eq!(pq_ids(&short), ["pq-public-key-invalid"]);
    let mut with_params = Cert::default();
    with_params.spki = spki(
        &[2, 16, 840, 1, 101, 3, 4, 4, 3],
        Some(&null()),
        0,
        &[7; 1568],
    );
    assert_eq!(pq_ids(&with_params.build()), ["pq-public-key-invalid"]);
    let bad_hss = pq_cert(HSS, &hss_key(0, 5, 4, 32), &[]);
    assert_eq!(pq_ids(&bad_hss), ["pq-public-key-invalid"]);
    // A key that is not post-quantum raises nothing of the kind.
    assert_eq!(pq_ids(&Cert::default().build()), NONE);
}

/// A certificate whose signature algorithm is `arcs` with a signature value of `len` octets and `unused` unused bits.
fn signed_with(arcs: &[u64], len: usize, unused: u8) -> Vec<u8> {
    let mut c = Cert::default();
    c.sig = alg(arcs, None);
    let mut parts: Vec<&[u8]> = Vec::new();
    if let Some(v) = &c.version {
        parts.push(v);
    }
    parts.extend([
        c.serial.as_slice(),
        &c.sig,
        &c.issuer,
        &c.validity,
        &c.subject,
        &c.spki,
    ]);
    let tbs = seq(&parts);
    seq(&[&tbs, &c.sig, &bits(unused, &vec![0x42; len])])
}

#[test]
fn the_lint_reports_a_signature_of_the_wrong_length() {
    // RFC 9881 Appendix B Table 2 and RFC 9909 Appendix B Table 1.
    let sets: Vec<(Vec<u64>, usize)> = {
        let mut v: Vec<(Vec<u64>, usize)> = vec![
            (vec![2, 16, 840, 1, 101, 3, 4, 3, 17], 2420),
            (vec![2, 16, 840, 1, 101, 3, 4, 3, 18], 3309),
            (vec![2, 16, 840, 1, 101, 3, 4, 3, 19], 4627),
        ];
        for (i, len) in [7856, 17088, 16224, 35664, 29792, 49856]
            .into_iter()
            .enumerate()
        {
            v.push((vec![2, 16, 840, 1, 101, 3, 4, 3, 20 + i as u64], len));
            v.push((vec![2, 16, 840, 1, 101, 3, 4, 3, 26 + i as u64], len));
            v.push((vec![2, 16, 840, 1, 101, 3, 4, 3, 35 + i as u64], len));
            v.push((vec![2, 16, 840, 1, 101, 3, 4, 3, 41 + i as u64], len));
        }
        v
    };
    for (arcs, len) in sets {
        assert_eq!(pq_ids(&signed_with(&arcs, len, 0)), NONE, "{arcs:?}");
        for bad in [len - 1, len + 1, 0, 8] {
            assert_eq!(
                pq_ids(&signed_with(&arcs, bad, 0)),
                ["pq-signature-length"],
                "{arcs:?} {bad}"
            );
        }
        // Unused bits: a whole-octet signature is required.
        assert_eq!(
            pq_ids(&signed_with(&arcs, len, 1)),
            ["pq-signature-length"],
            "{arcs:?}"
        );
    }
    // Variable length schemes and classical ones are not judged by this rule.
    for arcs in [HSS, XMSS, XMSSMT, oids::ID_ED25519] {
        assert_eq!(pq_ids(&signed_with(arcs, 100, 0)), NONE);
    }
    // ML-KEM names no signature: no length rule.
    assert_eq!(
        pq_ids(&signed_with(&[2, 16, 840, 1, 101, 3, 4, 4, 3], 100, 0)),
        NONE
    );
}

#[test]
fn a_signature_identifier_with_parameters_is_the_existing_signature_algorithm_finding() {
    let mut c = Cert::default();
    c.sig = alg(&[2, 16, 840, 1, 101, 3, 4, 3, 24], Some(&null()));
    let der = c.build();
    assert!(ids(&der).contains(&"signature-algorithm-parameters"));
    let mut c = Cert::default();
    c.sig = alg(HSS, Some(&null()));
    assert!(ids(&c.build()).contains(&"signature-algorithm-parameters"));
}

// ---------------------------------------------------------------------------------------------------------------
// Hostile input.

#[test]
fn truncated_and_flipped_post_quantum_certificates_never_panic() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let der = fixture("pq/mlkem512_ee.der");
    let cert = x509kit::read(&der).unwrap();
    let spki_der = cert.tbs.spki.encoding.to_vec();
    for cut in (0..spki_der.len()).step_by(7) {
        let r = catch_unwind(AssertUnwindSafe(|| {
            if let Ok(s) = SubjectPublicKeyInfo::decode(&spki_der[..cut]) {
                let _ = s.pq_public_key();
            }
        }));
        assert!(r.is_ok(), "cut {cut}");
    }
    for at in (0..64).chain(spki_der.len() - 8..spki_der.len()) {
        let mut d = spki_der.clone();
        d[at] ^= 0xFF;
        let r = catch_unwind(AssertUnwindSafe(|| {
            if let Ok(s) = SubjectPublicKeyInfo::decode(&d) {
                let _ = s.pq_public_key();
                let _ = s.key_type();
            }
        }));
        assert!(r.is_ok(), "flip {at}");
    }
    // The octets pass through the lint of a whole certificate too.
    for at in (0..der.len()).step_by(97) {
        let mut d = der.clone();
        d[at] ^= 0x55;
        let r = catch_unwind(AssertUnwindSafe(|| {
            if let Ok(c) = x509kit::read(&d) {
                let _ = lint(&c);
            }
        }));
        assert!(r.is_ok(), "flip {at}");
    }
    let _ = (octets(&[]), pq::ID_ALG_HSS_LMS_HASHSIG);
}
