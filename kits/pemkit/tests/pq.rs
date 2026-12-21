//! The post-quantum private keys (`pemkit::pq`, ROADMAP M10): ML-DSA (RFC 9881 §6), ML-KEM (RFC 9935 §6) and SLH-DSA
//! (RFC 9909 §7) in PKCS #8. The fixtures are throwaway keys from Git's OpenSSL 3.5.6 (`docs/notes/oracles.md`): per key
//! one file for each of the three `CHOICE` variants, made from the same key, and the public key. One vector is the
//! RFC's own: the ML-DSA-44 seed-only key of RFC 9881 Appendix C.1.1.1.

#![allow(clippy::pedantic)]

use pemkit::key::{self, Options};
use pemkit::pq::{PqKind, PqPrivate, PqSecret, SlhDsaSet};
use pemkit::{Encoding, KeyError, PrivateKey, pem, write};

fn data(name: &str) -> String {
    std::fs::read_to_string(format!("{}/tests/data/{name}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

fn load(name: &str) -> PqPrivate {
    match key::parse_pem(&data(name), Options::default()).unwrap() {
        PrivateKey::Pq(k) => k,
        other => panic!("{name}: {other:?}"),
    }
}

fn pk8(name: &str) -> Vec<u8> {
    pem::parse_one(&data(name)).unwrap().data.clone()
}

/// The public key octets inside a `PUBLIC KEY` PEM: the BIT STRING after the algorithm, found by walking the DER.
fn spki_key(name: &str) -> Vec<u8> {
    let d = pem::parse_one(&data(name)).unwrap().data.clone();
    pemkit::spki::parse_der(&d, Encoding::Der).unwrap().key_bits
}

const RFC9881_C111: &str = "-----BEGIN PRIVATE KEY-----
MDQCAQAwCwYJYIZIAWUDBAMRBCKAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZ
GhscHR4f
-----END PRIVATE KEY-----
";

const ML_DSA: [(&str, PqKind, usize, usize, usize); 3] = [
    ("mldsa44", PqKind::MlDsa44, 2560, 1312, 32),
    ("mldsa65", PqKind::MlDsa65, 4032, 1952, 32),
    ("mldsa87", PqKind::MlDsa87, 4896, 2592, 32),
];
const ML_KEM: [(&str, PqKind, usize, usize, usize); 3] = [
    ("mlkem512", PqKind::MlKem512, 1632, 800, 64),
    ("mlkem768", PqKind::MlKem768, 2400, 1184, 64),
    ("mlkem1024", PqKind::MlKem1024, 3168, 1568, 64),
];

#[test]
fn the_rfc_9881_seed_only_vector_reads_and_writes_back_byte_for_byte() {
    let k = match key::parse_pem(RFC9881_C111, Options::default()).unwrap() {
        PrivateKey::Pq(k) => k,
        other => panic!("{other:?}"),
    };
    assert_eq!(k.kind, PqKind::MlDsa44);
    let seed: Vec<u8> = (0u8..32).collect();
    assert_eq!(k.secret, PqSecret::Seed(seed));
    assert!(k.public_key.is_none());
    let back = write::pkcs8_pem(&PrivateKey::Pq(k)).unwrap();
    assert_eq!(back.replace("\r\n", "\n"), RFC9881_C111);
}

#[test]
fn every_variant_of_every_ml_dsa_and_ml_kem_key_reads_and_round_trips() {
    for (name, kind, expanded, public, seed) in ML_DSA.into_iter().chain(ML_KEM) {
        let s = load(&format!("{name}.seed.pk8.pem"));
        let e = load(&format!("{name}.expanded.pk8.pem"));
        let b = load(&format!("{name}.both.pk8.pem"));
        for k in [&s, &e, &b] {
            assert_eq!(k.kind, kind, "{name}");
            assert!(k.public_key.is_none());
        }
        let PqSecret::Seed(seed_only) = &s.secret else {
            panic!("{name}")
        };
        let PqSecret::Expanded(expanded_only) = &e.secret else {
            panic!("{name}")
        };
        let PqSecret::Both {
            seed: both_seed,
            expanded: both_expanded,
        } = &b.secret
        else {
            panic!("{name}")
        };
        assert_eq!(
            (seed_only.len(), expanded_only.len()),
            (seed, expanded),
            "{name}"
        );
        // The three files were made from one key: the seed and the expanded key agree across the variants.
        assert_eq!(seed_only, both_seed, "{name}");
        assert_eq!(expanded_only, both_expanded, "{name}");
        assert_eq!(s.secret.seed(), Some(seed_only.as_slice()));
        assert_eq!(s.secret.expanded(), None);
        assert_eq!(e.secret.seed(), None);
        assert_eq!(b.secret.expanded(), Some(both_expanded.as_slice()));
        assert_eq!(kind.public_len(), public);
        assert_eq!(kind.seed_len(), Some(seed));
        assert_eq!(kind.expanded_len(), expanded);
        // The public key file has the length of the parameter set.
        let pubkey = spki_key(&format!("{name}.pub.pem"));
        assert_eq!(pubkey.len(), public, "{name}");
        let info = pemkit::spki::PublicKeyInfo::from_pq(kind, &pubkey).unwrap();
        assert_eq!(info.algorithm_oid, kind.oid());
        assert_eq!(
            pemkit::spki::write_der(&info).unwrap(),
            pem::parse_one(&data(&format!("{name}.pub.pem")))
                .unwrap()
                .data
                .clone(),
            "{name}"
        );
        assert!(pemkit::spki::PublicKeyInfo::from_pq(kind, &pubkey[1..]).is_err());
        // Written back byte for byte, in the variant it was read in.
        for (file, k) in [("seed", s), ("expanded", e), ("both", b)] {
            let der = write::pkcs8(&PrivateKey::Pq(k)).unwrap();
            assert_eq!(
                der.expose(),
                pk8(&format!("{name}.{file}.pk8.pem")),
                "{name} {file}"
            );
        }
    }
}

#[test]
fn every_slh_dsa_key_is_the_raw_four_n_octets() {
    let names = [
        "sha2-128s",
        "sha2-128f",
        "sha2-192s",
        "sha2-192f",
        "sha2-256s",
        "sha2-256f",
        "shake-128s",
        "shake-128f",
        "shake-192s",
        "shake-192f",
        "shake-256s",
        "shake-256f",
    ];
    for (i, name) in names.into_iter().enumerate() {
        let n = [16, 16, 24, 24, 32, 32][i % 6];
        let k = load(&format!("slhdsa-{name}.pk8.pem"));
        let PqKind::SlhDsa(set) = k.kind else {
            panic!("{name}")
        };
        assert_eq!(
            (set.arc(), set.name(), set.n(), set.is_hash()),
            (20 + i as u8, name, n, false)
        );
        let PqSecret::Raw(raw) = &k.secret else {
            panic!("{name}")
        };
        assert_eq!(raw.len(), 4 * n, "{name}");
        assert_eq!(k.kind.expanded_len(), 4 * n);
        assert_eq!(k.kind.public_len(), 2 * n);
        assert_eq!(spki_key(&format!("slhdsa-{name}.pub.pem")).len(), 2 * n);
        // The last two thirds of the private key are PK.seed || PK.root: the public key (RFC 9909 §7¶4, §5¶10).
        assert_eq!(
            &raw[2 * n..],
            spki_key(&format!("slhdsa-{name}.pub.pem")).as_slice(),
            "{name}"
        );
        let der = write::pkcs8(&PrivateKey::Pq(k)).unwrap();
        assert_eq!(
            der.expose(),
            pk8(&format!("slhdsa-{name}.pk8.pem")),
            "{name}"
        );
    }
    // The HashSLH-DSA identifiers (35 to 46) are accepted with the same layout; other arcs are not an SLH-DSA set.
    assert!(SlhDsaSet::from_arc(35).unwrap().is_hash());
    assert_eq!(SlhDsaSet::from_arc(46).unwrap().name(), "shake-256f");
    for bad in [0, 19, 32, 34, 47, 255] {
        assert!(SlhDsaSet::from_arc(bad).is_none(), "{bad}");
    }
}

#[test]
fn the_oid_of_every_kind_is_the_one_of_the_rfc_and_round_trips() {
    // RFC 9881 §2¶7 and RFC 9935 §3¶7: 2.16.840.1.101.3.4.{3.17, 3.18, 3.19, 4.1, 4.2, 4.3}; RFC 9909 §3¶8 and ¶10.
    let nist = [0x60u8, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04];
    for (kind, group, arc) in [
        (PqKind::MlDsa44, 3, 17),
        (PqKind::MlDsa65, 3, 18),
        (PqKind::MlDsa87, 3, 19),
        (PqKind::MlKem512, 4, 1),
        (PqKind::MlKem768, 4, 2),
        (PqKind::MlKem1024, 4, 3),
    ] {
        let oid = [&nist[..], &[group, arc]].concat();
        assert_eq!(kind.oid(), oid.as_slice());
        assert_eq!(PqKind::from_oid(&oid), Some(kind));
        assert_eq!(kind.is_kem(), group == 4);
    }
    for arc in (20..=31).chain(35..=46) {
        let oid = [&nist[..], &[3, arc]].concat();
        let kind = PqKind::from_oid(&oid).unwrap();
        assert_eq!(kind.oid(), oid.as_slice());
        assert_eq!(kind, PqKind::SlhDsa(SlhDsaSet::from_arc(arc).unwrap()));
    }
    for (group, arc) in [
        (3, 16),
        (3, 15),
        (3, 32),
        (3, 34),
        (3, 47),
        (4, 0),
        (4, 4),
        (5, 1),
    ] {
        assert_eq!(
            PqKind::from_oid(&[&nist[..], &[group, arc]].concat()),
            None,
            "{group} {arc}"
        );
    }
    assert_eq!(PqKind::from_oid(&nist), None);
    assert_eq!(PqKind::from_oid(&[]), None);
}

/// Build a PKCS #8 package by hand: version, `AlgorithmIdentifier` with `params`, `privateKey` with `inner`.
fn package(oid: &[u8], params: &[u8], inner: &[u8], tail: &[u8]) -> Vec<u8> {
    fn tlv(tag: u8, c: &[u8]) -> Vec<u8> {
        let mut v = vec![tag];
        match c.len() {
            n if n < 128 => v.push(n as u8),
            n if n < 256 => v.extend([0x81, n as u8]),
            n => v.extend([0x82, (n >> 8) as u8, n as u8]),
        }
        v.extend_from_slice(c);
        v
    }
    let version = u8::from(!tail.is_empty());
    let alg = tlv(0x30, &[tlv(6, oid), params.to_vec()].concat());
    tlv(
        0x30,
        &[tlv(2, &[version]), alg, tlv(4, inner), tail.to_vec()].concat(),
    )
}

fn octets(c: &[u8]) -> Vec<u8> {
    let mut v = vec![0x04];
    v.extend(len(c.len()));
    v.extend_from_slice(c);
    v
}

fn len(n: usize) -> Vec<u8> {
    match n {
        n if n < 128 => vec![n as u8],
        n if n < 256 => vec![0x81, n as u8],
        n => vec![0x82, (n >> 8) as u8, n as u8],
    }
}

fn implicit_seed(c: &[u8]) -> Vec<u8> {
    let mut v = vec![0x80];
    v.extend(len(c.len()));
    v.extend_from_slice(c);
    v
}

fn parse(der: &[u8]) -> Result<PrivateKey, KeyError> {
    key::parse_pkcs8(der, Encoding::Der)
}

const ML_DSA_44_OID: [u8; 9] = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 3, 17];

#[test]
fn the_choice_is_told_by_the_tag_not_the_length_and_every_length_is_exact() {
    let ok = package(&ML_DSA_44_OID, &[], &implicit_seed(&[7; 32]), &[]);
    assert!(matches!(parse(&ok), Ok(PrivateKey::Pq(_))));
    // A seed of any other length, in the seed tag.
    for n in [0, 31, 33, 64, 2560] {
        let der = package(&ML_DSA_44_OID, &[], &implicit_seed(&vec![7; n]), &[]);
        assert!(matches!(parse(&der), Err(KeyError::Invalid(_))), "{n}");
    }
    // A 32 octet OCTET STRING is an expandedKey of the wrong length, not a seed (RFC 9881 §6¶13: no length heuristic).
    let der = package(&ML_DSA_44_OID, &[], &octets(&[7; 32]), &[]);
    assert!(matches!(parse(&der), Err(KeyError::Invalid(_))));
    // An expandedKey of the right length reads as `Expanded`, wrong lengths do not.
    for (n, good) in [
        (2560, true),
        (2559, false),
        (2561, false),
        (0, false),
        (4032, false),
    ] {
        let der = package(&ML_DSA_44_OID, &[], &octets(&vec![9; n]), &[]);
        assert_eq!(parse(&der).is_ok(), good, "{n}");
    }
    // `both`: seed then expandedKey, each exact; a swapped pair, a missing member and a third member are refused.
    let both = |a: &[u8], b: &[u8]| {
        let body = [octets(a), octets(b)].concat();
        [vec![0x30], len(body.len()), body].concat()
    };
    let good = package(&ML_DSA_44_OID, &[], &both(&[1; 32], &[2; 2560]), &[]);
    assert!(
        matches!(parse(&good), Ok(PrivateKey::Pq(k)) if matches!(k.secret, PqSecret::Both { .. }))
    );
    for (a, b) in [
        (&[1u8; 2560][..], &[2u8; 32][..]),
        (&[1; 31], &[2; 2560]),
        (&[1; 32], &[2; 2561]),
    ] {
        let der = package(&ML_DSA_44_OID, &[], &both(a, b), &[]);
        assert!(matches!(parse(&der), Err(KeyError::Invalid(_))));
    }
    let one = [vec![0x30], len(34), octets(&[1; 32])].concat();
    assert!(parse(&package(&ML_DSA_44_OID, &[], &one, &[])).is_err());
    let three = {
        let body = [octets(&[1; 32]), octets(&[2; 2560]), octets(&[3])].concat();
        [vec![0x30], len(body.len()), body].concat()
    };
    assert!(parse(&package(&ML_DSA_44_OID, &[], &three, &[])).is_err());
    // Any other tag: INTEGER, a constructed [0], [1] and NULL.
    for inner in [
        vec![2, 1, 0],
        vec![0xA0, 0],
        vec![0x81, 1, 0],
        vec![5, 0],
        vec![],
    ] {
        assert!(
            parse(&package(&ML_DSA_44_OID, &[], &inner, &[])).is_err(),
            "{inner:?}"
        );
    }
    // The ML-KEM seed is 64 octets, the ML-DSA one 32: neither fits the other's algorithm.
    let mlkem = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 4, 3];
    assert!(parse(&package(&mlkem, &[], &implicit_seed(&[0; 32]), &[])).is_err());
    assert!(parse(&package(&mlkem, &[], &implicit_seed(&[0; 64]), &[])).is_ok());
    assert!(parse(&package(&ML_DSA_44_OID, &[], &implicit_seed(&[0; 64]), &[])).is_err());
}

#[test]
fn parameters_must_be_absent_and_a_public_key_has_the_exact_length() {
    let seed = implicit_seed(&[7; 32]);
    for params in [vec![5, 0], vec![0x30, 0], vec![6, 1, 0x2a]] {
        let der = package(&ML_DSA_44_OID, &params, &seed, &[]);
        assert!(
            matches!(parse(&der), Err(KeyError::Invalid(_))),
            "{params:?}"
        );
    }
    // A version 1 package with the public key of 1312 octets reads; 1311 and 1313 do not.
    let public = |n: usize| {
        let mut bits = vec![0u8];
        bits.extend(vec![5; n]);
        [vec![0x81], len(bits.len()), bits].concat()
    };
    let k = match parse(&package(&ML_DSA_44_OID, &[], &seed, &public(1312))).unwrap() {
        PrivateKey::Pq(k) => k,
        o => panic!("{o:?}"),
    };
    assert_eq!(k.public_key.as_deref(), Some(&[5u8; 1312][..]));
    let der = write::pkcs8(&PrivateKey::Pq(k)).unwrap();
    assert!(matches!(parse(der.expose()), Ok(PrivateKey::Pq(_))));
    for n in [1311, 1313, 1] {
        assert!(
            parse(&package(&ML_DSA_44_OID, &[], &seed, &public(n))).is_err(),
            "{n}"
        );
    }
    // A public key in a version 0 package is already refused by the container code.
    let mut v0 = package(&ML_DSA_44_OID, &[], &seed, &public(1312));
    v0[4] = 0;
    assert!(parse(&v0).is_err());
    // SLH-DSA: the raw key has exactly 4n octets, and the public key 2n.
    let sha2_128s = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 3, 20];
    assert!(parse(&package(&sha2_128s, &[], &[1; 64], &[])).is_ok());
    for n in [0, 63, 65, 32, 128] {
        assert!(
            parse(&package(&sha2_128s, &[], &vec![1; n], &[])).is_err(),
            "{n}"
        );
    }
    assert!(parse(&package(&sha2_128s, &[5, 0], &[1; 64], &[])).is_err());
}

#[test]
fn the_writer_refuses_the_wrong_variant_or_length() {
    let mk = |kind, secret, public_key| {
        PrivateKey::Pq(PqPrivate {
            kind,
            secret,
            public_key,
        })
    };
    let sha2_128s = PqKind::SlhDsa(SlhDsaSet::from_arc(20).unwrap());
    let bad = [
        mk(PqKind::MlDsa44, PqSecret::Seed(vec![0; 31]), None),
        mk(PqKind::MlDsa44, PqSecret::Seed(vec![0; 64]), None),
        mk(PqKind::MlKem512, PqSecret::Seed(vec![0; 32]), None),
        mk(PqKind::MlDsa44, PqSecret::Expanded(vec![0; 2559]), None),
        mk(
            PqKind::MlDsa44,
            PqSecret::Both {
                seed: vec![0; 32],
                expanded: vec![0; 4032],
            },
            None,
        ),
        mk(PqKind::MlDsa44, PqSecret::Raw(vec![0; 2560]), None),
        mk(sha2_128s, PqSecret::Seed(vec![0; 32]), None),
        mk(sha2_128s, PqSecret::Expanded(vec![0; 64]), None),
        mk(sha2_128s, PqSecret::Raw(vec![0; 63]), None),
        mk(
            PqKind::MlDsa44,
            PqSecret::Seed(vec![0; 32]),
            Some(vec![0; 1311]),
        ),
        mk(sha2_128s, PqSecret::Raw(vec![0; 64]), Some(vec![0; 64])),
    ];
    for (i, k) in bad.iter().enumerate() {
        assert!(matches!(write::pkcs8(k), Err(KeyError::Invalid(_))), "{i}");
    }
    let good = mk(sha2_128s, PqSecret::Raw(vec![3; 64]), Some(vec![4; 32]));
    let der = write::pkcs8(&good).unwrap();
    match parse(der.expose()).unwrap() {
        PrivateKey::Pq(k) => {
            assert_eq!(k.public_key.as_deref(), Some(&[4u8; 32][..]));
            assert_eq!(k.kind, sha2_128s);
        }
        o => panic!("{o:?}"),
    }
}

#[test]
fn debug_shows_no_key_material_and_a_cloned_key_equals_its_source() {
    // A distinctive seed: its hex, decimal and `0x` renderings must not appear.
    let seed: Vec<u8> = (0..32).map(|i| 0xA0 + i).collect();
    let k = PqPrivate {
        kind: PqKind::MlDsa65,
        secret: PqSecret::Both {
            seed: seed.clone(),
            expanded: vec![0xEE; 4032],
        },
        public_key: None,
    };
    for shown in [
        format!("{k:?}"),
        format!("{:?}", PrivateKey::Pq(k.clone())),
        format!("{:#?}", k),
    ] {
        let hex: String = seed.iter().map(|b| format!("{b:02x}")).collect();
        assert!(!shown.to_lowercase().contains(&hex[..16]), "{shown}");
        assert!(!shown.contains("160, 161"), "{shown}");
        assert!(!shown.contains("238"), "{shown}");
        assert!(!shown.to_lowercase().contains("eeee"), "{shown}");
        assert!(
            shown.contains("PqPrivate") && shown.contains("both"),
            "{shown}"
        );
        assert!(shown.contains("2.16.840.1.101.3.4.3.18"), "{shown}");
    }
    assert_eq!(k.clone().secret, k.secret);
    // The secret type carries no `Debug` of the octets either.
    let s = PqSecret::Seed(seed.clone());
    for secret in [
        s.clone(),
        k.secret.clone(),
        PqSecret::Raw(seed.clone()),
        PqSecret::Expanded(seed.clone()),
    ] {
        for shown in [format!("{secret:?}"), format!("{secret:#?}")] {
            assert!(!shown.to_lowercase().contains("a0a1"), "{shown}");
            assert!(!shown.contains("160"), "{shown}");
            assert!(shown.contains("octets"), "{shown}");
        }
    }
    assert_eq!(s.seed(), Some(seed.as_slice()));
}

#[test]
fn the_ber_mode_reads_a_constructed_expanded_key_and_der_does_not() {
    // RFC 5958 §2¶1: receivers MUST accept BER. A constructed OCTET STRING expandedKey is flattened in BER only.
    let half = 1280;
    let seg = |n| octets(&vec![9; n]);
    let body = [seg(half), seg(half)].concat();
    let constructed = [vec![0x24], len(body.len()), body].concat();
    let der = package(&ML_DSA_44_OID, &[], &constructed, &[]);
    assert!(key::parse_pkcs8(&der, Encoding::Der).is_err());
    match key::parse_pkcs8(&der, Encoding::Ber).unwrap() {
        PrivateKey::Pq(k) => assert_eq!(k.secret.expanded().map(<[u8]>::len), Some(2560)),
        o => panic!("{o:?}"),
    }
}

#[test]
fn hostile_post_quantum_packages_never_panic() {
    use std::panic::{AssertUnwindSafe, catch_unwind};
    let all = [
        "mldsa44.both",
        "mlkem512.seed",
        "mlkem512.both",
        "mldsa44.expanded",
    ];
    for f in all {
        let der = pk8(&format!("{f}.pk8.pem"));
        for cut in (0..der.len()).step_by(37) {
            assert!(
                catch_unwind(AssertUnwindSafe(|| {
                    let _ = key::parse_pkcs8(&der[..cut], Encoding::Der);
                    let _ = key::parse_pkcs8(&der[..cut], Encoding::Ber);
                }))
                .is_ok()
            );
        }
        for at in (0..der.len()).step_by(53) {
            let mut d = der.clone();
            d[at] ^= 0xA5;
            assert!(
                catch_unwind(AssertUnwindSafe(|| {
                    let _ = key::parse_pkcs8(&d, Encoding::Der);
                    let _ = key::parse_pkcs8(&d, Encoding::Ber);
                }))
                .is_ok()
            );
        }
    }
}
