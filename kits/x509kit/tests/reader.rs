//! The certificate reader: framing, the fields of `TBSCertificate`, versions, serials, algorithm identifiers,
//! the `SubjectPublicKeyInfo` accessor, the extension list, and the fixtures (RFC 5280 C.1, OpenSSL output, real
//! CA certificates).
#![allow(
    clippy::cast_possible_truncation,
    clippy::doc_markdown,
    clippy::explicit_iter_loop,
    clippy::items_after_statements,
    clippy::needless_pass_by_value,
    clippy::redundant_clone,
    clippy::too_many_lines,
    clippy::cast_sign_loss,
    clippy::similar_names,
    clippy::many_single_char_names
)]

mod common;

use common::*;
use x509kit::{Error, Extension, KeyKind, Policy, StructureKind, Version, oids, read, read_with};

fn kind(err: Error) -> StructureKind {
    match err {
        Error::Structure(s) => s.kind,
        Error::Der(e) => panic!("expected a structure error, got der {e}"),
    }
}

#[test]
fn empty_truncated_trailing_and_indefinite_inputs_are_refused() {
    let good = Cert::default().build();
    assert!(read(&good).is_ok());
    assert!(matches!(read(&[]), Err(Error::Der(_))));
    for n in 0..good.len() {
        assert!(read(&good[..n]).is_err(), "prefix of {n} octets");
    }
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(read(&trailing).is_err());
    // Indefinite length on the outer sequence: DER refuses it.
    let mut indef = vec![0x30, 0x80];
    indef.extend_from_slice(&good[2..]);
    indef.extend([0, 0]);
    assert!(matches!(read(&indef), Err(Error::Der(_))));
    // Not a SEQUENCE.
    assert_eq!(
        kind(read(&[0x04, 0x00]).unwrap_err()),
        StructureKind::UnexpectedTag
    );
}

#[test]
fn every_returned_slice_borrows_from_the_input() {
    let der = Cert::default().build();
    let c = read(&der).unwrap();
    let range = der.as_ptr_range();
    let inside = |s: &[u8]| range.contains(&s.as_ptr()) && s.as_ptr_range().end <= range.end;
    assert!(inside(c.tbs_certificate));
    assert!(inside(c.tbs.serial_number));
    assert!(inside(c.tbs.signature.encoding));
    assert!(inside(c.tbs.issuer.content()));
    assert!(inside(c.tbs.spki.encoding));
    assert!(inside(c.signature_algorithm.encoding));
    assert_eq!(c.tbs_certificate[0], 0x30);
}

#[test]
fn version_absent_is_v1_and_v2_v3_are_read() {
    let v1 = Cert {
        version: None,
        ..Cert::default()
    }
    .build();
    assert_eq!(read(&v1).unwrap().tbs.version, Version::V1);
    let v2 = Cert {
        version: Some(ctx(0, true, &int(1))),
        ..Cert::default()
    }
    .build();
    assert_eq!(read(&v2).unwrap().tbs.version, Version::V2);
    let v3 = Cert::default().build();
    let c = read(&v3).unwrap();
    assert_eq!(c.tbs.version, Version::V3);
    assert_eq!(c.tbs.version.number(), Some(3));
}

#[test]
fn version_encoded_default_and_unknown_are_refused_strict() {
    let with = |v: i64| {
        Cert {
            version: Some(ctx(0, true, &int(v))),
            ..Cert::default()
        }
        .build()
    };
    assert_eq!(
        kind(read(&with(0)).unwrap_err()),
        StructureKind::DefaultEncoded
    );
    assert_eq!(kind(read(&with(3)).unwrap_err()), StructureKind::Version);
    assert_eq!(kind(read(&with(-1)).unwrap_err()), StructureKind::Version);
}

#[test]
fn version_policy_accepts_unknown_and_encoded_v1() {
    let with = |v: i64| {
        Cert {
            version: Some(ctx(0, true, &int(v))),
            ..Cert::default()
        }
        .build()
    };
    let lenient = Policy {
        accept_any_version: true,
        ..Policy::STRICT
    };
    assert_eq!(
        read_with(&with(0), &lenient).unwrap().tbs.version,
        Version::V1
    );
    assert_eq!(
        read_with(&with(7), &lenient).unwrap().tbs.version,
        Version::Other(7)
    );
    assert_eq!(Version::Other(7).number(), None);
    // A negative version is still refused: it is not an unsigned value.
    assert_eq!(
        kind(read_with(&with(-1), &lenient).unwrap_err()),
        StructureKind::Version
    );
    // The option widens nothing else.
    assert!(read_with(&with(3), &Policy::STRICT).is_err());
}

#[test]
fn fields_after_the_version_follow_the_version() {
    let uid = ctx(1, false, &[0, 0xAA]);
    let v3 = Cert::default();
    // Unique identifier in v1 and extensions in v2 are refused; in v3 (and v2 for the identifier) accepted.
    let v1_uid = Cert {
        version: None,
        tail: vec![uid.clone()],
        ..Cert::default()
    }
    .build();
    assert_eq!(
        kind(read(&v1_uid).unwrap_err()),
        StructureKind::NotAllowedInVersion
    );
    let v2_uid = Cert {
        version: Some(ctx(0, true, &int(1))),
        tail: vec![uid.clone()],
        ..Cert::default()
    }
    .build();
    let c = read(&v2_uid).unwrap();
    assert!(c.tbs.issuer_unique_id.is_some() && c.tbs.subject_unique_id.is_none());
    let v2_ext = Cert {
        version: Some(ctx(0, true, &int(1))),
        ..Cert::default()
    }
    .extensions(&[extension(oids::KEY_USAGE, false, &bits(7, &[0x80]))])
    .build();
    assert_eq!(
        kind(read(&v2_ext).unwrap_err()),
        StructureKind::NotAllowedInVersion
    );
    let all = Cert {
        tail: vec![uid, ctx(2, false, &[0, 0xBB])],
        ..v3
    }
    .extensions(&[extension(oids::KEY_USAGE, false, &bits(7, &[0x80]))])
    .build();
    let c = read(&all).unwrap();
    assert!(c.tbs.issuer_unique_id.is_some() && c.tbs.subject_unique_id.is_some());
    assert!(!c.tbs.extensions.is_empty());
    // Out of order: extensions before a unique identifier.
    let swapped =
        Cert::default().extensions(&[extension(oids::KEY_USAGE, false, &bits(7, &[0x80]))]);
    let swapped = Cert {
        tail: vec![swapped.tail[0].clone(), ctx(1, false, &[0, 0xAA])],
        ..Cert::default()
    }
    .build();
    assert_eq!(
        kind(read(&swapped).unwrap_err()),
        StructureKind::UnexpectedTag
    );
}

#[test]
fn serial_number_is_returned_as_encoded_including_zero_and_negative() {
    for (v, expect) in [
        (1i64, vec![1u8]),
        (0, vec![0]),
        (-1, vec![0xff]),
        (255, vec![0, 0xff]),
    ] {
        let der = Cert {
            serial: int(v),
            ..Cert::default()
        }
        .build();
        assert_eq!(read(&der).unwrap().tbs.serial_number, expect.as_slice());
    }
    // 00 00 01 is not a minimal INTEGER.
    let bad = Cert {
        serial: tlv(2, &[0, 0, 1]),
        ..Cert::default()
    }
    .build();
    assert!(read(&bad).is_err());
    // A serial that is not an INTEGER.
    let wrong = Cert {
        serial: tlv(4, &[1]),
        ..Cert::default()
    }
    .build();
    assert_eq!(
        kind(read(&wrong).unwrap_err()),
        StructureKind::UnexpectedTag
    );
}

#[test]
fn signature_algorithm_identifiers_are_typed_and_must_match() {
    let der = Cert {
        sig: alg(oids::SHA256_WITH_RSA_ENCRYPTION, Some(&null())),
        ..Cert::default()
    }
    .build();
    let c = read(&der).unwrap();
    assert!(oids::is(
        &c.tbs.signature.oid,
        oids::SHA256_WITH_RSA_ENCRYPTION
    ));
    assert_eq!(c.tbs.signature.parameters, Some(&[5u8, 0][..]));
    assert_eq!(c.tbs.signature.name(), Some("sha256WithRSAEncryption"));
    assert_eq!(c.tbs.signature, c.signature_algorithm);
    // ECDSA: parameters absent. Absent and NULL are different values.
    let plain = Cert::default().build();
    let ec = read(&plain).unwrap();
    assert_eq!(ec.tbs.signature.parameters, None);
    // The two identifiers differ in the parameters: refused.
    let mismatch = Cert {
        sig: alg(oids::SHA256_WITH_RSA_ENCRYPTION, Some(&null())),
        outer_sig: Some(alg(oids::SHA256_WITH_RSA_ENCRYPTION, None)),
        ..Cert::default()
    }
    .build();
    assert_eq!(
        kind(read(&mismatch).unwrap_err()),
        StructureKind::AlgorithmMismatch
    );
    // More than one parameter element is not an AlgorithmIdentifier.
    let two = Cert {
        sig: seq(&[&oid(ECDSA_SHA256), &null(), &null()]),
        ..Cert::default()
    }
    .build();
    assert_eq!(kind(read(&two).unwrap_err()), StructureKind::ExtraField);
}

#[test]
fn spki_accessor_returns_the_raw_encoding_the_algorithm_and_the_key_bits() {
    let key = [0x42u8; 32];
    let spki = seq(&[&alg(oids::ID_ED25519, None), &bits(0, &key)]);
    let der = Cert {
        spki: spki.clone(),
        ..Cert::default()
    }
    .build();
    let c = read(&der).unwrap();
    let s = c.spki();
    assert_eq!(s.encoding, spki.as_slice());
    assert!(oids::is(&s.algorithm.oid, oids::ID_ED25519));
    assert_eq!(s.public_key.data(), &key);
    assert_eq!(s.public_key.unused_bits(), 0);
    assert_eq!(s.kind(), KeyKind::Ed25519);
    // The encoding is a subslice of the certificate at the position of the field.
    let at = der.windows(spki.len()).position(|w| w == spki).unwrap();
    assert_eq!(s.encoding.as_ptr(), der[at..].as_ptr());
    // Unused bits in the key bit string are carried, not hidden.
    let odd = Cert {
        spki: seq(&[&alg(oids::ID_ED25519, None), &bits(3, &[0xF8])]),
        ..Cert::default()
    }
    .build();
    assert_eq!(read(&odd).unwrap().spki().public_key.unused_bits(), 3);
    // Not a bit string, or padding bits that are set.
    let bad = Cert {
        spki: seq(&[&alg(oids::ID_ED25519, None), &octets(&key)]),
        ..Cert::default()
    }
    .build();
    assert_eq!(kind(read(&bad).unwrap_err()), StructureKind::UnexpectedTag);
    let dirty = Cert {
        spki: seq(&[&alg(oids::ID_ED25519, None), &bits(3, &[0xFF])]),
        ..Cert::default()
    }
    .build();
    assert!(matches!(read(&dirty), Err(Error::Der(_))));
}

#[test]
fn key_kinds_follow_the_algorithm_object_identifier() {
    let with = |alg_der: Vec<u8>| {
        Cert {
            spki: seq(&[&alg_der, &bits(0, &[1, 2, 3])]),
            ..Cert::default()
        }
        .build()
    };
    let rsa = with(alg(oids::RSA_ENCRYPTION, Some(&null())));
    assert_eq!(read(&rsa).unwrap().spki().kind(), KeyKind::Rsa);
    let ed448 = with(alg(oids::ID_ED448, None));
    assert_eq!(read(&ed448).unwrap().spki().kind(), KeyKind::Ed448);
    let x25519 = with(alg(oids::ID_X25519, None));
    assert_eq!(read(&x25519).unwrap().spki().kind(), KeyKind::X25519);
    let x448 = with(alg(oids::ID_X448, None));
    assert_eq!(read(&x448).unwrap().spki().kind(), KeyKind::X448);
    let other = with(alg(&[1, 2, 3, 4], None));
    assert_eq!(read(&other).unwrap().spki().kind(), KeyKind::Other);
    let ec = with(alg(oids::ID_EC_PUBLIC_KEY, Some(&oid(oids::SECP384R1))));
    match read(&ec).unwrap().spki().kind() {
        KeyKind::Ec { curve: Some(c) } => assert!(oids::is(&c, oids::SECP384R1)),
        other => panic!("{other:?}"),
    }
    // EC parameters that are not an object identifier: the key is EC, the curve unknown.
    // A tag that is not OBJECT IDENTIFIER whose contents happen to be a valid arc list is not a curve.
    let disguised = with(alg(
        oids::ID_EC_PUBLIC_KEY,
        Some(&octets(&oid_contents(oids::SECP384R1))),
    ));
    assert_eq!(
        read(&disguised).unwrap().spki().kind(),
        KeyKind::Ec { curve: None }
    );
    let nullparams = with(alg(oids::ID_EC_PUBLIC_KEY, Some(&null())));
    assert_eq!(
        read(&nullparams).unwrap().spki().kind(),
        KeyKind::Ec { curve: None }
    );
}

#[test]
fn extensions_list_critical_unknown_raw_and_unparsed() {
    let unknown = extension(&[1, 2, 3, 99], true, &utf8("hi"));
    let plain = extension(oids::KEY_USAGE, false, &bits(7, &[0x80]));
    let der = Cert::default()
        .extensions(&[unknown.clone(), plain])
        .build();
    let c = read(&der).unwrap();
    let exts: Vec<_> = c.tbs.extensions.iter().collect();
    assert_eq!(exts.len(), 2);
    let Extension::Parsed(first) = exts[0] else {
        panic!()
    };
    assert!(first.critical);
    assert_eq!(first.value, utf8("hi").as_slice());
    assert!(oids::is(&first.oid, &[1, 2, 3, 99]));
    let Extension::Parsed(second) = exts[1] else {
        panic!()
    };
    assert!(!second.critical);
    // find() by arcs.
    assert!(c.tbs.extensions.find(oids::KEY_USAGE).is_some());
    assert!(c.tbs.extensions.find(oids::BASIC_CONSTRAINTS).is_none());
    // An extension whose value is not one DER element is unparsed; the others remain.
    let broken = seq(&[&oid(&[1, 2, 3, 5]), &octets(&[0x30, 0x05, 0x01])]);
    let der = Cert::default()
        .extensions(&[broken.clone(), unknown])
        .build();
    let exts: Vec<_> = read(&der).unwrap().tbs.extensions.iter().collect();
    assert_eq!(exts.len(), 2);
    assert_eq!(
        exts[0],
        Extension::Unparsed {
            encoding: broken.as_slice()
        }
    );
    assert!(matches!(exts[1], Extension::Parsed(_)));
}

#[test]
fn encoded_default_critical_is_unparsed_strict_and_parsed_by_policy() {
    let ext = seq(&[
        &oid(oids::KEY_USAGE),
        &boolean(false),
        &octets(&bits(7, &[0x80])),
    ]);
    // `boolean(false)` writes 00, a DER-valid BOOLEAN value that is the default and must not be encoded.
    let der = Cert::default()
        .extensions(std::slice::from_ref(&ext))
        .build();
    let strict: Vec<_> = read(&der).unwrap().tbs.extensions.iter().collect();
    assert_eq!(
        strict,
        vec![Extension::Unparsed {
            encoding: ext.as_slice()
        }]
    );
    let lenient = Policy {
        accept_encoded_default_critical: true,
        ..Policy::STRICT
    };
    let c = read_with(&der, &lenient).unwrap();
    let Some(Extension::Parsed(p)) = c.tbs.extensions.iter().next() else {
        panic!()
    };
    assert!(!p.critical);
    // The option does not accept a boolean that is not 00 or FF.
    let weird = seq(&[
        &oid(oids::KEY_USAGE),
        &tlv(1, &[0x01]),
        &octets(&bits(7, &[0x80])),
    ]);
    let der = Cert::default()
        .extensions(std::slice::from_ref(&weird))
        .build();
    let c = read_with(&der, &lenient).unwrap();
    assert_eq!(
        c.tbs.extensions.iter().next(),
        Some(Extension::Unparsed {
            encoding: weird.as_slice()
        })
    );
}

#[test]
fn duplicate_empty_and_excess_extensions_are_refused() {
    let a = extension(oids::KEY_USAGE, false, &bits(7, &[0x80]));
    let der = Cert::default().extensions(&[a.clone(), a.clone()]).build();
    assert_eq!(
        kind(read(&der).unwrap_err()),
        StructureKind::DuplicateExtension
    );
    // Duplicate even when one of the two is malformed.
    let broken = seq(&[&oid(oids::KEY_USAGE), &octets(&[0x30, 0x05])]);
    let der = Cert::default().extensions(&[a.clone(), broken]).build();
    assert_eq!(
        kind(read(&der).unwrap_err()),
        StructureKind::DuplicateExtension
    );
    let der = Cert::default().extensions(&[]).build();
    assert_eq!(
        kind(read(&der).unwrap_err()),
        StructureKind::EmptyExtensions
    );
    let few = Policy {
        max_extensions: 2,
        ..Policy::STRICT
    };
    let three: Vec<Vec<u8>> = (0..3u64)
        .map(|i| extension(&[1, 2, 3, 100 + i], false, &null()))
        .collect();
    let der = Cert::default().extensions(&three).build();
    assert!(read(&der).is_ok());
    assert_eq!(
        kind(read_with(&der, &few).unwrap_err()),
        StructureKind::TooManyExtensions
    );
    let der = Cert::default().extensions(&three[..2]).build();
    assert!(read_with(&der, &few).is_ok());
}

#[test]
fn rfc_5280_c1_certificate_is_read_field_by_field() {
    // `tests/data/rfc5280_c1.der` is rebuilt from the annotated dump of RFC 5280 C.1 (docs/notes/oracles.md).
    let der = fixture("rfc5280_c1.der");
    assert_eq!(der.len(), 578);
    let c = read(&der).unwrap();
    assert_eq!(c.tbs.version, Version::V3);
    assert_eq!(c.tbs.serial_number, &[17]);
    assert_eq!(c.tbs.signature.name(), Some("sha1WithRSAEncryption"));
    assert_eq!(c.tbs.signature.parameters, Some(&[5u8, 0][..]));
    // Offsets of the dump: tbsCertificate at 4 (423 octets of content), subjectPublicKeyInfo at 201 (159 octets of content after a three-octet header).
    assert_eq!(c.tbs_certificate, &der[4..4 + 4 + 423]);
    assert_eq!(c.tbs.spki.encoding, &der[201..201 + 3 + 159]);
    assert_eq!(c.tbs.spki.kind(), KeyKind::Rsa);
    assert_eq!(c.tbs.spki.public_key.bit_len(), 8 * 140);
    assert_eq!(c.tbs.validity.not_before.unix, 1_083_335_134);
    assert_eq!(c.tbs.validity.not_after.unix, 1_114_871_134);
    assert_eq!(c.tbs.issuer, c.tbs.subject);
    assert_eq!(c.tbs.issuer.rdns().count(), 3);
    assert_eq!(c.tbs.extensions.iter().count(), 3);
    assert_eq!(c.signature_value.data().len(), 128);
}

struct Expect {
    file: &'static str,
    serial: &'static [u8],
    not_before: i64,
    not_after: i64,
    sig: &'static str,
    key: &'static str,
    extensions: usize,
}

#[test]
fn openssl_fixtures_match_the_captured_openssl_text() {
    // Values come from `tests/data/<name>.txt` and `<name>.names.txt` (OpenSSL 3.5.6 output captured once); the
    // epoch seconds were computed with Python's calendar.timegm, not by this crate.
    let table = [
        Expect {
            file: "ec_full.der",
            serial: &[0x12, 0x34],
            not_before: 1_796_421_312,
            not_after: 2_111_781_312,
            sig: "ecdsa-with-SHA256",
            key: "ec",
            extensions: 15,
        },
        Expect {
            file: "multi.der",
            serial: &[7],
            not_before: 1_796_421_319,
            not_after: 2_111_781_319,
            sig: "ecdsa-with-SHA256",
            key: "ec",
            extensions: 3,
        },
        Expect {
            file: "ed25519.der",
            serial: &[8],
            not_before: 1_796_421_319,
            not_after: 2_111_781_319,
            sig: "id-Ed25519",
            key: "ed25519",
            extensions: 4,
        },
        Expect {
            file: "rsa1024.der",
            serial: &[9],
            not_before: 1_796_421_319,
            not_after: 2_111_781_319,
            sig: "sha256WithRSAEncryption",
            key: "rsa",
            extensions: 3,
        },
        Expect {
            file: "gentime.der",
            serial: &[10],
            not_before: 1_796_421_320,
            not_after: 2_574_021_320,
            sig: "ecdsa-with-SHA384",
            key: "ec",
            extensions: 3,
        },
        Expect {
            file: "utf8.der",
            serial: &[11],
            not_before: 1_796_421_328,
            not_after: 2_111_781_328,
            sig: "ecdsa-with-SHA256",
            key: "ec",
            extensions: 3,
        },
    ];
    for e in table {
        let der = fixture(e.file);
        // multi.der needs the unordered-SET policy (see tests/names.rs); everything else reads strict.
        let c = read_with(&der, &Policy::LENIENT).unwrap_or_else(|err| panic!("{}: {err}", e.file));
        assert_eq!(c.tbs.version, Version::V3, "{}", e.file);
        assert_eq!(c.tbs.serial_number, e.serial, "{}", e.file);
        assert_eq!(c.tbs.validity.not_before.unix, e.not_before, "{}", e.file);
        assert_eq!(c.tbs.validity.not_after.unix, e.not_after, "{}", e.file);
        assert_eq!(c.tbs.signature.name(), Some(e.sig), "{}", e.file);
        assert_eq!(c.tbs.signature, c.signature_algorithm);
        let key = match c.spki().kind() {
            KeyKind::Rsa => "rsa",
            KeyKind::Ec { curve: Some(_) } => "ec",
            KeyKind::Ed25519 => "ed25519",
            other => panic!("{other:?}"),
        };
        assert_eq!(key, e.key, "{}", e.file);
        // The curve of the two EC fixtures, as OpenSSL's text names it (`prime256v1`, `secp384r1`).
        if let KeyKind::Ec { curve: Some(curve) } = c.spki().kind() {
            let want = if e.file == "gentime.der" {
                oids::SECP384R1
            } else {
                oids::SECP256R1
            };
            assert!(oids::is(&curve, want), "{}", e.file);
        }
        assert_eq!(c.tbs.extensions.iter().count(), e.extensions, "{}", e.file);
        assert!(
            c.tbs
                .extensions
                .iter()
                .all(|x| matches!(x, Extension::Parsed(_)))
        );
    }
}

#[test]
fn the_forty_real_certificates_read_strict() {
    let mut count = 0;
    let dir = format!("{}/tests/data/real", env!("CARGO_MANIFEST_DIR"));
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let der = std::fs::read(&path).unwrap();
        let c = read(&der).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert!(
            c.tbs
                .extensions
                .iter()
                .all(|x| matches!(x, Extension::Parsed(_)))
        );
        assert!(c.tbs.validity.not_before.unix < c.tbs.validity.not_after.unix);
        count += 1;
    }
    assert_eq!(count, 40);
    // File 10 is the version 1 certificate: no version field, no extensions.
    let v1 = fixture("real_v1_10.der");
    let c = read(&v1).unwrap();
    assert_eq!(c.tbs.version, Version::V1);
    assert!(c.tbs.extensions.is_empty());
}
