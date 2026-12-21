//! The CRL reader (`ROADMAP.md` M6): `CertificateList`, its extensions, its entry extensions, the RFC 5280 C.4
//! example and OpenSSL-generated CRLs (`docs/notes/oracles.md`), and the hostile sweeps.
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

use std::panic::{AssertUnwindSafe, catch_unwind};

use common::*;
use x509kit::crl::{
    CERTIFICATE_ISSUER, CRL_NUMBER, CertificateList, CrlEntryExtension, CrlExtension, CrlNumber,
    CrlReason, DELTA_CRL_INDICATOR, FRESHEST_CRL, HOLD_INSTRUCTION_CALL_ISSUER,
    HOLD_INSTRUCTION_CODE, HOLD_INSTRUCTION_NONE, HOLD_INSTRUCTION_REJECT, INVALIDITY_DATE,
    ISSUING_DISTRIBUTION_POINT, IssuingDistributionPoint, MAX_ENTRY_EXTENSIONS, REASON_CODE,
    read_crl, read_crl_with,
};
use x509kit::display::{Hex, Iso, Rfc4514};
use x509kit::extvals::DistributionPointName;
use x509kit::{Error, Extension, GeneralName, Policy, StructureKind, TimeKind, Version, oids};

// ---------------------------------------------------------------- builders

struct Crl {
    version: Option<Vec<u8>>,
    sig: Vec<u8>,
    outer: Option<Vec<u8>>,
    issuer: Vec<u8>,
    this: Vec<u8>,
    next: Option<Vec<u8>>,
    revoked: Option<Vec<u8>>,
    exts: Option<Vec<u8>>,
}

impl Default for Crl {
    fn default() -> Self {
        Self {
            version: Some(int(1)),
            sig: alg(ECDSA_SHA256, None),
            outer: None,
            issuer: name(&[cn("CRL Issuer")]),
            this: utc("261201000000Z"),
            next: Some(utc("261231000000Z")),
            revoked: None,
            exts: None,
        }
    }
}

impl Crl {
    fn revoked(mut self, entries: &[Vec<u8>]) -> Self {
        let refs: Vec<&[u8]> = entries.iter().map(Vec::as_slice).collect();
        self.revoked = Some(seq(&refs));
        self
    }

    fn extensions(mut self, exts: &[Vec<u8>]) -> Self {
        let refs: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();
        self.exts = Some(ctx(0, true, &seq(&refs)));
        self
    }

    fn build(&self) -> Vec<u8> {
        let mut parts: Vec<&[u8]> = Vec::new();
        if let Some(v) = &self.version {
            parts.push(v);
        }
        parts.push(&self.sig);
        parts.push(&self.issuer);
        parts.push(&self.this);
        for opt in [&self.next, &self.revoked, &self.exts]
            .into_iter()
            .flatten()
        {
            parts.push(opt);
        }
        let tbs = seq(&parts);
        let outer = self.outer.clone().unwrap_or_else(|| self.sig.clone());
        seq(&[&tbs, &outer, &bits(0, &[0xAB; 8])])
    }
}

fn entry(serial: i64, date: &[u8], exts: &[Vec<u8>]) -> Vec<u8> {
    let mut parts = vec![int(serial), date.to_vec()];
    if !exts.is_empty() {
        let refs: Vec<&[u8]> = exts.iter().map(Vec::as_slice).collect();
        parts.push(seq(&refs));
    }
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    seq(&refs)
}

fn plain_entry(serial: i64) -> Vec<u8> {
    entry(serial, &utc("261101000000Z"), &[])
}

fn enumerated(v: u8) -> Vec<u8> {
    tlv(0x0a, &[v])
}

fn reason_ext(v: u8) -> Vec<u8> {
    extension(REASON_CODE, false, &enumerated(v))
}

fn structure(e: Error) -> StructureKind {
    match e {
        Error::Structure(s) => s.kind,
        Error::Der(d) => panic!("expected a structure error, got {d}"),
    }
}

fn strict(der: &[u8]) -> Result<CertificateList<'_>, Error> {
    read_crl(der)
}

fn lenient(der: &[u8]) -> Result<CertificateList<'_>, Error> {
    read_crl_with(der, &Policy::LENIENT)
}

fn parsed<'a>(der: &'a [u8], arcs: &[u64]) -> x509kit::ParsedExtension<'a> {
    let crl = strict(der).unwrap();
    crl.tbs.extensions.find(arcs).expect("extension present")
}

fn uri_name(uri: &str) -> Vec<u8> {
    // `[0] fullName` (implicit GeneralNames) holding one `[6] uniformResourceIdentifier`.
    ctx(0, true, &ctx(6, false, uri.as_bytes()))
}

fn idp(parts: &[Vec<u8>]) -> Vec<u8> {
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    seq(&refs)
}

fn flag(n: u8, v: bool) -> Vec<u8> {
    ctx(n, false, &[if v { 0xff } else { 0 }])
}

// ---------------------------------------------------------------- row 1: the reader

#[test]
fn tbs_cert_list_reader() {
    // The RFC 5280 C.4 CRL, field by field (rebuilt from the dump, docs/notes/oracles.md).
    let der = fixture("rfc5280_c4.der");
    assert_eq!(der.len(), 356);
    let crl = strict(&der).unwrap();
    // The dump's offsets: tbsCertList at 4, 202 octets of content behind a three-octet header.
    assert_eq!(crl.tbs_cert_list, &der[4..4 + 3 + 202]);
    assert_eq!(crl.tbs.version, Version::V2);
    assert!(oids::is(
        &crl.tbs.signature.oid,
        oids::SHA1_WITH_RSA_ENCRYPTION
    ));
    assert_eq!(crl.tbs.signature.parameters, Some(&[5u8, 0][..]));
    assert_eq!(crl.tbs.signature.encoding, crl.signature_algorithm.encoding);
    assert_eq!(
        Rfc4514(crl.tbs.issuer).to_string(),
        "CN=Example CA,DC=example,DC=com"
    );
    assert_eq!(crl.tbs.this_update.unix, 1_107_604_800);
    assert_eq!(crl.tbs.this_update.kind, TimeKind::Utc);
    assert_eq!(crl.tbs.next_update.unwrap().unix, 1_107_691_200);
    assert_eq!(Iso(crl.tbs.this_update).to_string(), "2005-02-05T12:00:00Z");
    assert_eq!(crl.signature_value.unused_bits(), 0);
    assert_eq!(crl.signature_value.data().len(), 128);
    assert_eq!(&crl.signature_value.data()[..4], &[0x22, 0xDC, 0x18, 0x7D]);
    assert_eq!(crl.tbs.revoked.len(), 1);
    let entries: Vec<_> = crl.tbs.revoked.iter().collect();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].serial_number, &[18]);
    assert_eq!(entries[0].revocation_date.unix, 1_100_879_823);
    assert_eq!(
        entries[0].reason_code(&Policy::STRICT).unwrap(),
        Some(CrlReason::KeyCompromise)
    );
    assert_eq!(crl.tbs.extensions.iter().count(), 2);

    // The version: absent is v1, which forbids every extension; present, it is v2 and nothing else.
    let bare = Crl {
        version: None,
        ..Crl::default()
    }
    .build();
    let r = strict(&bare).unwrap();
    assert_eq!(r.tbs.version, Version::V1);
    assert!(r.tbs.revoked.is_empty() && r.tbs.extensions.is_empty());
    assert!(r.tbs.next_update.is_some());
    let with_ext = Crl {
        version: None,
        ..Crl::default()
    }
    .extensions(&[extension(CRL_NUMBER, false, &int(1))])
    .build();
    assert_eq!(
        structure(strict(&with_ext).unwrap_err()),
        StructureKind::NotAllowedInVersion
    );
    assert_eq!(
        structure(lenient(&with_ext).unwrap_err()),
        StructureKind::NotAllowedInVersion
    );
    let with_entry_ext = Crl {
        version: None,
        ..Crl::default()
    }
    .revoked(&[entry(5, &utc("261101000000Z"), &[reason_ext(1)])])
    .build();
    assert_eq!(
        structure(strict(&with_entry_ext).unwrap_err()),
        StructureKind::NotAllowedInVersion
    );
    for v in [0, 2, 3, -1] {
        let der = Crl {
            version: Some(int(v)),
            ..Crl::default()
        }
        .build();
        assert_eq!(structure(strict(&der).unwrap_err()), StructureKind::Version);
        let l = lenient(&der);
        match v {
            0 => assert_eq!(l.unwrap().tbs.version, Version::V1),
            2 | 3 => assert_eq!(l.unwrap().tbs.version, Version::Other(v as u64)),
            _ => assert_eq!(structure(l.unwrap_err()), StructureKind::Version),
        }
    }
    // A lenient CRL of an unknown version may carry extensions, as certificates of such a version do.
    let other = Crl {
        version: Some(int(2)),
        ..Crl::default()
    }
    .extensions(&[extension(CRL_NUMBER, false, &int(1))])
    .build();
    assert!(
        lenient(&other)
            .unwrap()
            .tbs
            .extensions
            .find(CRL_NUMBER)
            .is_some()
    );
    // The version is a plain INTEGER, not a wrapped one.
    let wrapped = Crl {
        version: Some(ctx(0, true, &int(1))),
        ..Crl::default()
    }
    .build();
    assert!(strict(&wrapped).is_err());

    // nextUpdate is optional at the syntax level.
    let no_next = Crl {
        next: None,
        ..Crl::default()
    }
    .build();
    assert!(strict(&no_next).unwrap().tbs.next_update.is_none());
    // The two Time alternatives for thisUpdate and nextUpdate, and the time rules of the certificate reader.
    let gen_der = Crl {
        this: gen_time("20510101000000Z"),
        next: Some(gen_time("20510201000000Z")),
        ..Crl::default()
    }
    .build();
    let g = strict(&gen_der).unwrap();
    assert_eq!(g.tbs.this_update.kind, TimeKind::Generalized);
    assert_eq!(g.tbs.this_update.unix, 2_556_144_000);
    assert!(g.tbs.this_update.uses_profile_alternative());
    let wrong_alt = Crl {
        this: gen_time("20260101000000Z"),
        ..Crl::default()
    }
    .build();
    assert!(
        !strict(&wrong_alt)
            .unwrap()
            .tbs
            .this_update
            .uses_profile_alternative()
    );
    for bad in [
        utc("261301000000Z"),
        utc("260230000000Z"),
        utc("2612010000Z"),
        gen_time("20261201000000.5Z"),
        int(5),
    ] {
        let der = Crl {
            this: bad,
            ..Crl::default()
        }
        .build();
        assert!(strict(&der).is_err());
    }
    let bad_next = Crl {
        next: Some(utc("261331000000Z")),
        ..Crl::default()
    }
    .build();
    assert!(strict(&bad_next).is_err());

    // The signature algorithm must be the same encoding twice.
    let mismatch = Crl {
        outer: Some(alg(oids::ECDSA_WITH_SHA384, None)),
        ..Crl::default()
    }
    .build();
    assert_eq!(
        structure(strict(&mismatch).unwrap_err()),
        StructureKind::AlgorithmMismatch
    );
    let null_vs_absent = Crl {
        outer: Some(alg(ECDSA_SHA256, Some(&null()))),
        ..Crl::default()
    }
    .build();
    assert_eq!(
        structure(strict(&null_vs_absent).unwrap_err()),
        StructureKind::AlgorithmMismatch
    );
    // An empty issuer is refused.
    let empty_issuer = Crl {
        issuer: name(&[]),
        ..Crl::default()
    }
    .build();
    assert_eq!(
        structure(strict(&empty_issuer).unwrap_err()),
        StructureKind::EmptyIssuer
    );
    // revokedCertificates MUST be absent when empty (RFC 5280 5.1.2.6).
    let empty_list = Crl {
        revoked: Some(seq(&[])),
        ..Crl::default()
    }
    .build();
    assert_eq!(
        structure(strict(&empty_list).unwrap_err()),
        StructureKind::EmptySequence
    );
    // Missing and extra fields, trailing octets, a signature that is not a bit string.
    let good = Crl::default().build();
    assert!(strict(&good).is_ok());
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(strict(&trailing).is_err());
    assert!(strict(&[]).is_err());
    let tbs_only = seq(&[&seq(&[&alg(ECDSA_SHA256, None)]), &alg(ECDSA_SHA256, None)]);
    assert!(strict(&tbs_only).is_err());
    let short_tbs = seq(&[
        &seq(&[
            &alg(ECDSA_SHA256, None),
            &name(&[cn("I")]),
            &utc("261201000000Z"),
        ]),
        &alg(ECDSA_SHA256, None),
        &octets(&[0]),
    ]);
    assert!(strict(&short_tbs).is_err());
    let no_issuer = seq(&[
        &seq(&[&alg(ECDSA_SHA256, None)]),
        &alg(ECDSA_SHA256, None),
        &bits(0, &[0]),
    ]);
    assert_eq!(
        structure(strict(&no_issuer).unwrap_err()),
        StructureKind::MissingField
    );
    let extra_field = seq(&[
        &seq(&[
            &alg(ECDSA_SHA256, None),
            &name(&[cn("I")]),
            &utc("261201000000Z"),
            &int(1),
        ]),
        &alg(ECDSA_SHA256, None),
        &bits(0, &[0]),
    ]);
    assert!(strict(&extra_field).is_err());
    assert!(strict(&set(&[&int(1)])).is_err());
    // A certificate is not a CRL, and a CRL is not a certificate.
    assert!(strict(&fixture("rfc5280_c1.der")).is_err());
    assert!(x509kit::read(&der).is_err());
}

#[test]
fn revoked_entries_iterate_lazily_and_work_is_bounded() {
    let entries: Vec<Vec<u8>> = (1..=50).map(plain_entry).collect();
    let der = Crl::default().revoked(&entries).build();
    let crl = strict(&der).unwrap();
    assert_eq!(crl.tbs.revoked.len(), 50);
    assert!(!crl.tbs.revoked.is_empty());
    let serials: Vec<u8> = crl.tbs.revoked.iter().map(|e| e.serial_number[0]).collect();
    assert_eq!(serials, (1..=50).collect::<Vec<u8>>());
    // IntoIterator for a reference, and a partial walk touches only what it takes.
    let mut it = (&crl.tbs.revoked).into_iter();
    assert_eq!(it.next().unwrap().serial_number, &[1]);
    assert_eq!(it.next().unwrap().serial_number, &[2]);

    // A malformed entry makes the whole CRL unreadable (validated once, at read time), wherever it sits.
    for bad in 0..3 {
        let mut es: Vec<Vec<u8>> = (1..=3).map(plain_entry).collect();
        es[bad] = seq(&[&int(9)]);
        let der = Crl::default().revoked(&es).build();
        assert_eq!(
            structure(strict(&der).unwrap_err()),
            StructureKind::MissingField
        );
    }
    // Entry shape: serial is an INTEGER, the date a Time, and nothing else but the extension list.
    let not_int = seq(&[&utc("261101000000Z"), &utc("261101000000Z")]);
    let extra = seq(&[
        &int(1),
        &utc("261101000000Z"),
        &seq(&[&reason_ext(1)]),
        &int(1),
    ]);
    let not_seq = int(4);
    for bad in [not_int, extra, not_seq] {
        let der = Crl::default().revoked(&[bad]).build();
        assert!(strict(&der).is_err());
    }
    // A negative serial number is returned as encoded, like the certificate reader's.
    let neg = Crl::default().revoked(&[plain_entry(-1)]).build();
    assert_eq!(
        strict(&neg)
            .unwrap()
            .tbs
            .revoked
            .iter()
            .next()
            .unwrap()
            .serial_number,
        &[0xff]
    );
    // A non-minimal serial is a DER error.
    let nonmin = seq(&[&tlv(2, &[0, 1]), &utc("261101000000Z")]);
    assert!(strict(&Crl::default().revoked(&[nonmin]).build()).is_err());

    // Entry extensions: at most MAX_ENTRY_EXTENSIONS per entry, the cap that bounds the duplicate check.
    let many = |n: usize| -> Vec<Vec<u8>> {
        (0..n)
            .map(|i| extension(&[1, 3, 6, 1, 4, 1, 99999, i as u64], false, &int(0)))
            .collect()
    };
    let at_cap = Crl::default()
        .revoked(&[entry(1, &utc("261101000000Z"), &many(MAX_ENTRY_EXTENSIONS))])
        .build();
    assert!(strict(&at_cap).is_ok());
    let over = Crl::default()
        .revoked(&[entry(
            1,
            &utc("261101000000Z"),
            &many(MAX_ENTRY_EXTENSIONS + 1),
        )])
        .build();
    assert_eq!(
        structure(strict(&over).unwrap_err()),
        StructureKind::TooManyExtensions
    );
    // A smaller policy cap wins.
    let small = Policy {
        max_extensions: 2,
        ..Policy::STRICT
    };
    let three = Crl::default()
        .revoked(&[entry(1, &utc("261101000000Z"), &many(3))])
        .build();
    assert_eq!(
        structure(read_crl_with(&three, &small).unwrap_err()),
        StructureKind::TooManyExtensions
    );
    // Duplicates are refused in an entry and in the CRL, and an empty list is refused in both.
    let dup = Crl::default()
        .revoked(&[entry(
            1,
            &utc("261101000000Z"),
            &[reason_ext(1), reason_ext(2)],
        )])
        .build();
    assert_eq!(
        structure(strict(&dup).unwrap_err()),
        StructureKind::DuplicateExtension
    );
    let dup_crl = Crl::default()
        .extensions(&[
            extension(CRL_NUMBER, false, &int(1)),
            extension(CRL_NUMBER, false, &int(2)),
        ])
        .build();
    assert_eq!(
        structure(strict(&dup_crl).unwrap_err()),
        StructureKind::DuplicateExtension
    );
    let empty_entry_ext = seq(&[&int(1), &utc("261101000000Z"), &seq(&[])]);
    assert_eq!(
        structure(strict(&Crl::default().revoked(&[empty_entry_ext]).build()).unwrap_err()),
        StructureKind::EmptyExtensions
    );
    let empty_crl_ext = Crl {
        exts: Some(ctx(0, true, &seq(&[]))),
        ..Crl::default()
    }
    .build();
    assert_eq!(
        structure(strict(&empty_crl_ext).unwrap_err()),
        StructureKind::EmptyExtensions
    );
    // The entry extension list uses the policy's default-critical rule, like certificate extensions.
    let default_false = seq(&[&oid(REASON_CODE), &boolean(false), &octets(&enumerated(1))]);
    let der = Crl::default()
        .revoked(&[entry(1, &utc("261101000000Z"), &[default_false])])
        .build();
    let s = strict(&der).unwrap();
    let e = s.tbs.revoked.iter().next().unwrap();
    assert!(matches!(
        e.extensions.iter().next(),
        Some(Extension::Unparsed { .. })
    ));
    // Not an absent extension: a reason that cannot be read is an error, never "no reason".
    assert!(e.reason_code(&Policy::STRICT).is_err());
    let l = lenient(&der).unwrap();
    let e = l.tbs.revoked.iter().next().unwrap();
    assert_eq!(
        e.reason_code(&Policy::LENIENT).unwrap(),
        Some(CrlReason::KeyCompromise)
    );
}

#[test]
fn the_signed_slices_are_subslices_of_the_input() {
    let der = Crl::default().revoked(&[plain_entry(7)]).build();
    let crl = strict(&der).unwrap();
    let base = der.as_ptr() as usize;
    for slice in [
        crl.tbs_cert_list,
        crl.tbs.signature.encoding,
        crl.tbs.issuer.content(),
        crl.tbs.this_update.content,
        crl.signature_value.data(),
    ] {
        let p = slice.as_ptr() as usize;
        assert!(p >= base && p + slice.len() <= base + der.len());
    }
    // tbsCertList is the first element of the outer sequence, the whole of what the signature covers.
    assert_eq!(crl.tbs_cert_list[0], 0x30);
    assert_eq!(&der[2..2 + crl.tbs_cert_list.len()], crl.tbs_cert_list);
    assert_eq!(crl.signature_value.data(), &[0xAB; 8]);
}

// ---------------------------------------------------------------- row 2: CRL extensions

#[test]
fn crl_extensions() {
    let p = Policy::STRICT;
    // cRLNumber: INTEGER (0..MAX), up to 20 octets for a verifier (RFC 5280 5.2.3 paragraph 4).
    let n = CrlNumber::decode(l(int(12)), &p).unwrap();
    assert_eq!(n.magnitude(), &[12]);
    assert_eq!(n.to_u64(), Some(12));
    assert!(n.within_profile_length());
    assert_eq!(CrlNumber::decode(&int(0), &p).unwrap().magnitude(), &[0]);
    assert_eq!(CrlNumber::decode(&int(0), &p).unwrap().to_u64(), Some(0));
    // 20 octets with the high bit set need a zero pad; the pad is not counted.
    let high_bit_no_pad = tlv(2, &{
        let mut v = vec![0x80];
        v.extend([0x11; 19]);
        v
    });
    assert!(
        CrlNumber::decode(&high_bit_no_pad, &p).is_err(),
        "high bit set means negative"
    );
    let padded = tlv(2, &{
        let mut v = vec![0x00, 0x80];
        v.extend([0x11; 19]);
        v
    });
    let n20 = CrlNumber::decode(&padded, &p).unwrap();
    assert_eq!(n20.magnitude().len(), 20);
    assert!(n20.within_profile_length());
    assert_eq!(n20.to_u64(), None);
    let n21_der = tlv(2, &{
        let mut v = vec![0x01];
        v.extend([0x11; 20]);
        v
    });
    let n21 = CrlNumber::decode(&n21_der, &p).unwrap();
    assert_eq!(n21.magnitude().len(), 21);
    assert!(!n21.within_profile_length());
    assert_eq!(
        CrlNumber::decode(&int(i64::from(u32::MAX)), &p)
            .unwrap()
            .to_u64(),
        Some(u64::from(u32::MAX))
    );
    let nine = tlv(2, &[1, 0, 0, 0, 0, 0, 0, 0, 0]);
    assert_eq!(CrlNumber::decode(&nine, &p).unwrap().to_u64(), None);
    let eight = tlv(2, &[0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
    assert_eq!(
        CrlNumber::decode(&eight, &p).unwrap().to_u64(),
        Some(u64::MAX)
    );
    // Refusals: negative, not an INTEGER, non-minimal, trailing octets, empty.
    for bad in [
        int(-1),
        tlv(0x0a, &[1]),
        tlv(2, &[0, 1]),
        tlv(2, &[]),
        [int(1), int(2)].concat(),
        octets(&[1]),
        vec![],
    ] {
        assert!(CrlNumber::decode(&bad, &p).is_err(), "{bad:02x?}");
    }
    assert_eq!(
        structure(CrlNumber::decode(&int(-5), &p).unwrap_err()),
        StructureKind::IntegerRange
    );

    // The accessors read the extension of the CRL by its identifier, and report a malformed value.
    let der = Crl::default()
        .extensions(&[
            extension(CRL_NUMBER, false, &int(77)),
            extension(DELTA_CRL_INDICATOR, true, &int(70)),
            extension(
                oids::AUTHORITY_KEY_IDENTIFIER,
                false,
                &seq(&[&ctx(0, false, &[1, 2, 3])]),
            ),
        ])
        .build();
    let crl = strict(&der).unwrap();
    assert_eq!(crl.crl_number(&p).unwrap().unwrap().to_u64(), Some(77));
    assert_eq!(
        crl.tbs.delta_crl_indicator(&p).unwrap().unwrap().to_u64(),
        Some(70)
    );
    assert_eq!(
        crl.tbs
            .authority_key_identifier(&p)
            .unwrap()
            .unwrap()
            .key_identifier,
        Some(&[1u8, 2, 3][..])
    );
    assert!(crl.tbs.issuing_distribution_point(&p).unwrap().is_none());
    assert!(parsed(&der, DELTA_CRL_INDICATOR).critical);
    assert!(!parsed(&der, CRL_NUMBER).critical);
    let none = Crl::default().build();
    let s = strict(&none).unwrap();
    assert!(s.crl_number(&p).unwrap().is_none());
    assert!(s.tbs.delta_crl_indicator(&p).unwrap().is_none());
    assert!(s.tbs.authority_key_identifier(&p).unwrap().is_none());
    let broken = Crl::default()
        .extensions(&[
            extension(CRL_NUMBER, false, &octets(&[1])),
            extension(ISSUING_DISTRIBUTION_POINT, true, &int(1)),
        ])
        .build();
    let b = strict(&broken).expect("a malformed extension value does not fail the CRL");
    assert!(b.crl_number(&p).is_err());
    assert!(b.tbs.issuing_distribution_point(&p).is_err());

    // issuingDistributionPoint.
    let full = IssuingDistributionPoint::decode(
        l(idp(&[
            ctx(0, true, &uri_name("http://crl.example.com/a.crl")),
            flag(1, true),
            ctx(3, false, &[6, 0x40]),
        ])),
        &p,
    )
    .unwrap();
    assert!(full.only_contains_user_certs);
    assert!(
        !full.only_contains_ca_certs && !full.indirect_crl && !full.only_contains_attribute_certs
    );
    assert!(!full.is_empty_scope());
    let reasons = full.only_some_reasons.unwrap();
    assert_eq!(reasons.unused_bits(), 6);
    assert_eq!(reasons.data(), &[0x40]);
    match full.distribution_point {
        Some(DistributionPointName::FullName(g)) => {
            assert!(matches!(
                g.iter().next(),
                Some(GeneralName::Uri("http://crl.example.com/a.crl"))
            ));
        }
        other => panic!("{other:?}"),
    }
    let rel = IssuingDistributionPoint::decode(
        l(idp(&[
            ctx(
                0,
                true,
                &ctx(1, true, &atv(&[2, 5, 4, 3], &printable("rel"))),
            ),
            flag(4, true),
        ])),
        &p,
    )
    .unwrap();
    assert!(matches!(
        rel.distribution_point,
        Some(DistributionPointName::NameRelativeToCrlIssuer(_))
    ));
    assert!(rel.indirect_crl);
    let all_but =
        IssuingDistributionPoint::decode(l(idp(&[flag(2, true), flag(4, true)])), &p).unwrap();
    assert!(
        all_but.only_contains_ca_certs && all_but.indirect_crl && !all_but.only_contains_user_certs
    );
    let attr =
        IssuingDistributionPoint::decode(l(idp(&[flag(4, true), flag(5, true)])), &p).unwrap();
    assert!(attr.only_contains_attribute_certs);
    // The at-most-one-TRUE rule over user, CA and attribute (RFC 5280 A.2): each pair and all three.
    for set in [[1u8, 2], [1, 5], [2, 5]] {
        let parts: Vec<Vec<u8>> = set.iter().map(|&n| flag(n, true)).collect();
        assert_eq!(
            structure(IssuingDistributionPoint::decode(&idp(&parts), &p).unwrap_err()),
            StructureKind::ConflictingScope,
            "{set:?}"
        );
    }
    assert_eq!(
        structure(
            IssuingDistributionPoint::decode(
                &idp(&[flag(1, true), flag(2, true), flag(5, true)]),
                &p
            )
            .unwrap_err()
        ),
        StructureKind::ConflictingScope
    );
    // One TRUE with the other two FALSE is allowed (the FALSE is the default, so it is absent).
    for n in [1u8, 2, 5] {
        assert!(IssuingDistributionPoint::decode(&idp(&[flag(n, true)]), &p).is_ok());
    }
    // indirectCRL is not one of the three: it combines with each (tags 1 and 2 come before 4, tag 5 after).
    for parts in [
        [flag(1, true), flag(4, true)],
        [flag(2, true), flag(4, true)],
        [flag(4, true), flag(5, true)],
    ] {
        assert!(IssuingDistributionPoint::decode(l(idp(&parts)), &p).is_ok());
    }
    // Empty scope: read, and flagged (RFC 5280 5.2.5 paragraph 9 is an issuer rule).
    let empty = IssuingDistributionPoint::decode(l(idp(&[])), &p).unwrap();
    assert!(empty.is_empty_scope());
    // Each component alone makes the scope non-empty, indirectCRL included.
    for part in [
        flag(1, true),
        flag(2, true),
        flag(4, true),
        flag(5, true),
        ctx(3, false, &[6, 0x40]),
        ctx(0, true, &uri_name("u")),
    ] {
        let one = IssuingDistributionPoint::decode(l(idp(&[part])), &p).unwrap();
        assert!(!one.is_empty_scope());
    }
    // Encoded defaults: refused strict, accepted with the policy's flag; the value stays FALSE.
    let dflt = idp(&[flag(1, false), flag(4, true)]);
    assert_eq!(
        structure(IssuingDistributionPoint::decode(&dflt, &p).unwrap_err()),
        StructureKind::DefaultEncoded
    );
    let l = IssuingDistributionPoint::decode(&dflt, &Policy::LENIENT).unwrap();
    assert!(!l.only_contains_user_certs && l.indirect_crl);
    // With the default accepted the conflict rule still counts TRUE values only.
    let both = idp(&[flag(1, false), flag(2, true)]);
    assert!(IssuingDistributionPoint::decode(&both, &Policy::LENIENT).is_ok());
    // Order and tags are those of the module; a boolean that is not DER is refused whatever the policy.
    for bad in [
        idp(&[flag(4, true), flag(1, true)]),
        idp(&[flag(1, true), flag(1, true)]),
        idp(&[ctx(1, false, &[0x01])]),
        idp(&[ctx(1, true, &[0xff])]),
        idp(&[ctx(6, false, &[0xff])]),
        idp(&[ctx(0, false, &[])]),
        idp(&[ctx(0, true, &[])]),
        idp(&[ctx(0, true, &ctx(2, true, &[]))]),
        idp(&[ctx(0, true, &[uri_name("a"), uri_name("b")].concat())]),
        idp(&[ctx(3, false, &[])]),
        idp(&[ctx(3, false, &[0, 0x40, 0x00])]),
        idp(&[ctx(1, false, &[])]),
        int(1),
        vec![],
    ] {
        assert!(
            IssuingDistributionPoint::decode(&bad, &Policy::LENIENT).is_err(),
            "{bad:02x?}"
        );
    }
    // A CRL carrying the extension.
    let der = Crl::default()
        .extensions(&[extension(
            ISSUING_DISTRIBUTION_POINT,
            true,
            &idp(&[flag(2, true)]),
        )])
        .build();
    let crl = strict(&der).unwrap();
    let got = crl.tbs.issuing_distribution_point(&p).unwrap().unwrap();
    assert!(got.only_contains_ca_certs);
    assert!(parsed(&der, ISSUING_DISTRIBUTION_POINT).critical);

    // An extension of that identifier that cannot be parsed (an encoded `critical FALSE` under the strict policy)
    // is an error from the accessor, never an absent extension: fail closed.
    let dflt_crit = seq(&[
        &oid(ISSUING_DISTRIBUTION_POINT),
        &boolean(false),
        &octets(&idp(&[flag(1, true)])),
    ]);
    let der = Crl::default().extensions(&[dflt_crit]).build();
    let s = strict(&der).unwrap();
    assert!(s.tbs.extensions.find(ISSUING_DISTRIBUTION_POINT).is_none());
    assert!(s.tbs.issuing_distribution_point(&p).is_err());
    let l = lenient(&der).unwrap();
    assert!(
        l.tbs
            .issuing_distribution_point(&Policy::LENIENT)
            .unwrap()
            .is_some()
    );

    // The dispatch by identifier covers every CRL extension of the matrix; others are Raw.
    let fresh = seq(&[&seq(&[&ctx(
        0,
        true,
        &uri_name("http://crl.example.com/delta.crl"),
    )])]);
    let ian = seq(&[&ctx(1, false, b"ca@example.com")]);
    let aia = seq(&[&seq(&[
        &oid(oids::AD_CA_ISSUERS),
        &ctx(6, false, b"http://ca.example.com/ca.cer"),
    ])]);
    let der = Crl::default()
        .extensions(&[
            extension(CRL_NUMBER, false, &int(5)),
            extension(DELTA_CRL_INDICATOR, true, &int(4)),
            extension(ISSUING_DISTRIBUTION_POINT, true, &idp(&[flag(1, true)])),
            extension(
                oids::AUTHORITY_KEY_IDENTIFIER,
                false,
                &seq(&[&ctx(0, false, &[9; 20])]),
            ),
            extension(FRESHEST_CRL, false, &fresh),
            extension(oids::ISSUER_ALT_NAME, false, &ian),
            extension(oids::AUTHORITY_INFO_ACCESS, false, &aia),
            extension(&[1, 3, 6, 1, 4, 1, 99999, 1], false, &int(1)),
        ])
        .build();
    let crl = strict(&der).unwrap();
    let kinds: Vec<&str> = crl
        .tbs
        .extensions
        .iter()
        .map(|e| match e {
            Extension::Parsed(ext) => match CrlExtension::decode(&ext, &p).unwrap() {
                CrlExtension::CrlNumber(_) => "number",
                CrlExtension::DeltaCrlIndicator(_) => "delta",
                CrlExtension::IssuingDistributionPoint(_) => "idp",
                CrlExtension::AuthorityKeyIdentifier(_) => "aki",
                CrlExtension::FreshestCrl(f) => {
                    assert_eq!(f.iter().count(), 1);
                    "freshest"
                }
                CrlExtension::IssuerAltName(_) => "ian",
                CrlExtension::AuthorityInfoAccess(a) => {
                    assert_eq!(a.iter().count(), 1);
                    "aia"
                }
                CrlExtension::Raw => "raw",
                _ => "other",
            },
            Extension::Unparsed { .. } => "unparsed",
        })
        .collect();
    assert_eq!(
        kinds,
        [
            "number", "delta", "idp", "aki", "freshest", "ian", "aia", "raw"
        ]
    );
    // A freshestCRL that is not a distribution point list, and an empty one, are errors.
    for bad in [int(1), seq(&[])] {
        let der = Crl::default()
            .extensions(&[extension(FRESHEST_CRL, false, &bad)])
            .build();
        let e = parsed(&der, FRESHEST_CRL);
        assert!(CrlExtension::decode(&e, &p).is_err());
    }
    // Object identifiers: the arcs of RFC 5280 A.2.
    assert_eq!(CRL_NUMBER, &[2, 5, 29, 20]);
    assert_eq!(DELTA_CRL_INDICATOR, &[2, 5, 29, 27]);
    assert_eq!(ISSUING_DISTRIBUTION_POINT, &[2, 5, 29, 28]);
    assert_eq!(FRESHEST_CRL, &[2, 5, 29, 46]);
}

// ---------------------------------------------------------------- row 3: entry extensions

#[test]
fn crl_entry_extensions() {
    let p = Policy::STRICT;
    // CRLReason: the ten values of RFC 5280 A.2; 7 is unassigned.
    let names = [
        (0u8, "unspecified"),
        (1, "keyCompromise"),
        (2, "cACompromise"),
        (3, "affiliationChanged"),
        (4, "superseded"),
        (5, "cessationOfOperation"),
        (6, "certificateHold"),
        (8, "removeFromCRL"),
        (9, "privilegeWithdrawn"),
        (10, "aACompromise"),
    ];
    for (v, name) in names {
        let r = CrlReason::decode(&enumerated(v), &p).unwrap();
        assert_eq!(r.value(), v);
        assert_eq!(r.name(), name);
        assert_eq!(CrlReason::from_value(u64::from(v)), Some(r));
    }
    for v in [7u64, 11, 12, 100, 255, 256] {
        assert_eq!(CrlReason::from_value(v), None, "{v}");
    }
    for bad in [7u8, 11, 127] {
        assert_eq!(
            structure(CrlReason::decode(&enumerated(bad), &p).unwrap_err()),
            StructureKind::EnumerationValue
        );
    }
    // 128 and 256 need a longer encoding; negative values are not reasons either.
    for bad in [vec![0x00, 0x80], vec![0x01, 0x00], vec![0xff]] {
        assert_eq!(
            structure(CrlReason::decode(&tlv(0x0a, &bad), &p).unwrap_err()),
            StructureKind::EnumerationValue
        );
    }
    // The type is ENUMERATED: an INTEGER with the same value is not a reason, and neither are non-minimal,
    // empty, constructed or doubled encodings.
    for bad in [
        int(1),
        tlv(0x0a, &[0, 1]),
        tlv(0x0a, &[]),
        tlv(0x2a, &[0x0a, 1, 1]),
        [enumerated(1), enumerated(1)].concat(),
        vec![],
    ] {
        assert!(CrlReason::decode(&bad, &p).is_err(), "{bad:02x?}");
    }

    // invalidityDate is a GeneralizedTime in Zulu without fraction (RFC 5280 5.3.2).
    let der = Crl::default()
        .revoked(&[entry(
            3,
            &utc("261101000000Z"),
            &[
                reason_ext(1),
                extension(INVALIDITY_DATE, false, &gen_time("20241101000000Z")),
                extension(
                    CERTIFICATE_ISSUER,
                    true,
                    &seq(&[&ctx(4, true, &name(&[cn("Other CA")]))]),
                ),
                extension(
                    HOLD_INSTRUCTION_CODE,
                    false,
                    &oid(HOLD_INSTRUCTION_CALL_ISSUER),
                ),
                extension(&[1, 3, 6, 1, 4, 1, 99999, 2], false, &int(1)),
            ],
        )])
        .build();
    let crl = strict(&der).unwrap();
    let e = crl.tbs.revoked.iter().next().unwrap();
    assert_eq!(e.reason_code(&p).unwrap(), Some(CrlReason::KeyCompromise));
    let inv = e.invalidity_date(&p).unwrap().unwrap();
    assert_eq!(inv.kind, TimeKind::Generalized);
    assert_eq!(inv.unix, 1_730_419_200);
    assert_eq!(Iso(inv).to_string(), "2024-11-01T00:00:00Z");
    let issuer = e.certificate_issuer(&p).unwrap().unwrap();
    match issuer.iter().next() {
        Some(GeneralName::DirectoryName(n)) => assert_eq!(Rfc4514(n).to_string(), "CN=Other CA"),
        other => panic!("{other:?}"),
    }
    let kinds: Vec<&str> = e
        .extensions
        .iter()
        .map(|x| match x {
            Extension::Parsed(ext) => match CrlEntryExtension::decode(&ext, &p).unwrap() {
                CrlEntryExtension::ReasonCode(_) => "reason",
                CrlEntryExtension::InvalidityDate(_) => "invalidity",
                CrlEntryExtension::CertificateIssuer(_) => "issuer",
                CrlEntryExtension::HoldInstructionCode(h) => {
                    assert!(oids::is(&h, HOLD_INSTRUCTION_CALL_ISSUER));
                    "hold"
                }
                CrlEntryExtension::Raw => "raw",
                _ => "other",
            },
            Extension::Unparsed { .. } => "unparsed",
        })
        .collect();
    assert_eq!(kinds, ["reason", "invalidity", "issuer", "hold", "raw"]);
    let issuer_ext = e.extensions.find(CERTIFICATE_ISSUER).unwrap();
    assert!(issuer_ext.critical);
    // Entry without those extensions: None, not an error.
    let plain = Crl::default().revoked(&[plain_entry(1)]).build();
    let s = strict(&plain).unwrap();
    let e = s.tbs.revoked.iter().next().unwrap();
    assert!(e.reason_code(&p).unwrap().is_none());
    assert!(e.invalidity_date(&p).unwrap().is_none());
    assert!(e.certificate_issuer(&p).unwrap().is_none());
    // A malformed entry extension does not fail the CRL; decoding it does.
    for (arcs, value) in [
        (REASON_CODE, enumerated(7)),
        (REASON_CODE, int(1)),
        (INVALIDITY_DATE, utc("241101000000Z")),
        (INVALIDITY_DATE, gen_time("20241101000000.5Z")),
        (INVALIDITY_DATE, gen_time("20241301000000Z")),
        (INVALIDITY_DATE, gen_time("20241101000000+0100")),
        (INVALIDITY_DATE, gen_time("202411010000Z")),
        (CERTIFICATE_ISSUER, seq(&[])),
        (CERTIFICATE_ISSUER, int(1)),
        (HOLD_INSTRUCTION_CODE, int(1)),
        (
            HOLD_INSTRUCTION_CODE,
            [oid(HOLD_INSTRUCTION_REJECT), oid(HOLD_INSTRUCTION_NONE)].concat(),
        ),
    ] {
        let der = Crl::default()
            .revoked(&[entry(
                1,
                &utc("261101000000Z"),
                &[extension(arcs, false, &value)],
            )])
            .build();
        let crl = strict(&der).expect("the CRL reads");
        let e = crl.tbs.revoked.iter().next().unwrap();
        match e.extensions.iter().next() {
            Some(Extension::Parsed(ext)) => assert!(
                CrlEntryExtension::decode(&ext, &p).is_err(),
                "{arcs:?} {value:02x?}"
            ),
            // Two encodings in one octet string: not an extension value at all.
            Some(Extension::Unparsed { .. }) => {
                assert_eq!(arcs, HOLD_INSTRUCTION_CODE);
                assert!(e.extensions.find(arcs).is_none());
            }
            None => panic!("no extension"),
        }
    }
    // The three hold instruction identifiers of A.2 (ANSI X9 arc 2.2.840.10040.2).
    assert_eq!(HOLD_INSTRUCTION_NONE, &[2, 2, 840, 10040, 2, 1]);
    assert_eq!(HOLD_INSTRUCTION_CALL_ISSUER, &[2, 2, 840, 10040, 2, 2]);
    assert_eq!(HOLD_INSTRUCTION_REJECT, &[2, 2, 840, 10040, 2, 3]);
    assert_eq!(REASON_CODE, &[2, 5, 29, 21]);
    assert_eq!(CERTIFICATE_ISSUER, &[2, 5, 29, 29]);
    assert_eq!(HOLD_INSTRUCTION_CODE, &[2, 5, 29, 23]);
    assert_eq!(INVALIDITY_DATE, &[2, 5, 29, 24]);
}

// ---------------------------------------------------------------- row 4: fixtures and oracles

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// OpenSSL's `Nov 19 15:57:03 2004 GMT`.
fn openssl_time(t: x509kit::Time<'_>) -> String {
    let c = t.civil();
    format!(
        "{} {:2} {:02}:{:02}:{:02} {} GMT",
        MONTHS[usize::from(c.month) - 1],
        c.day,
        c.hour,
        c.minute,
        c.second,
        c.year
    )
}

fn openssl_reason(r: CrlReason) -> &'static str {
    match r {
        CrlReason::Unspecified => "Unspecified",
        CrlReason::KeyCompromise => "Key Compromise",
        CrlReason::CaCompromise => "CA Compromise",
        CrlReason::AffiliationChanged => "Affiliation Changed",
        CrlReason::Superseded => "Superseded",
        CrlReason::CessationOfOperation => "Cessation Of Operation",
        CrlReason::CertificateHold => "Certificate Hold",
        CrlReason::RemoveFromCrl => "Remove From CRL",
        CrlReason::PrivilegeWithdrawn => "Privilege Withdrawn",
        CrlReason::AaCompromise => "AA Compromise",
    }
}

fn hex_upper(b: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    for x in b {
        write!(s, "{x:02X}").unwrap();
    }
    s
}

fn text(name: &str) -> String {
    String::from_utf8(fixture(name))
        .unwrap()
        .replace("\r\n", "\n")
}

/// What `openssl crl -text` says about one revoked entry, in order of appearance.
struct Printed {
    serial: String,
    date: String,
    reason: Option<String>,
    invalidity: Option<String>,
    hold: Option<String>,
}

fn printed_entries(txt: &str) -> Vec<Printed> {
    let mut out: Vec<Printed> = Vec::new();
    let mut lines = txt.lines().map(str::trim);
    while let Some(line) = lines.next() {
        if let Some(rest) = line.strip_prefix("Serial Number: ") {
            out.push(Printed {
                serial: rest.to_owned(),
                date: String::new(),
                reason: None,
                invalidity: None,
                hold: None,
            });
        } else if let Some(rest) = line.strip_prefix("Revocation Date: ") {
            out.last_mut().unwrap().date = rest.to_owned();
        } else if line == "X509v3 CRL Reason Code:" {
            out.last_mut().unwrap().reason = lines.next().map(str::to_owned);
        } else if line == "Invalidity Date:" {
            out.last_mut().unwrap().invalidity = lines.next().map(str::to_owned);
        } else if line == "Hold Instruction Code:" {
            out.last_mut().unwrap().hold = lines.next().map(str::to_owned);
        }
    }
    out
}

fn dotted(oid: x509kit::ObjectIdentifier<'_>) -> String {
    x509kit::display::Oid(oid).to_string()
}

fn compare_with_openssl(stem: &str) -> usize {
    let der = fixture(&format!("{stem}.der"));
    let txt = text(&format!("{stem}.txt"));
    let crl = strict(&der).unwrap_or_else(|e| panic!("{stem}: {e}"));
    let p = Policy::STRICT;
    assert!(txt.contains("Version 2 (0x1)") && crl.tbs.version == Version::V2);
    assert!(txt.contains("Signature Algorithm: ecdsa-with-SHA256"));
    assert!(oids::is(
        &crl.signature_algorithm.oid,
        oids::ECDSA_WITH_SHA256
    ));
    assert!(txt.contains("Issuer: C=US, O=Oracle CA, CN=CRL Oracle Root"));
    assert_eq!(
        Rfc4514(crl.tbs.issuer).to_string(),
        "CN=CRL Oracle Root,O=Oracle CA,C=US"
    );
    assert!(txt.contains(&format!(
        "Last Update: {}",
        openssl_time(crl.tbs.this_update)
    )));
    assert!(txt.contains(&format!(
        "Next Update: {}",
        openssl_time(crl.tbs.next_update.unwrap())
    )));
    // The CRL number OpenSSL prints in decimal.
    if let Some(n) = crl.crl_number(&p).unwrap() {
        let v = n.to_u64().unwrap();
        assert!(
            txt.contains(&format!("X509v3 CRL Number: \n                {v}")),
            "{stem}: {v}"
        );
    } else {
        assert!(!txt.contains("CRL Number"));
    }
    assert_eq!(
        txt.contains("X509v3 Authority Key Identifier"),
        crl.tbs.authority_key_identifier(&p).unwrap().is_some()
    );
    if let Some(aki) = crl.tbs.authority_key_identifier(&p).unwrap() {
        let id = hex_upper(aki.key_identifier.unwrap());
        let colon: Vec<&str> = (0..id.len() / 2).map(|i| &id[2 * i..2 * i + 2]).collect();
        assert!(txt.contains(&colon.join(":")), "{stem}");
    }
    let printed = printed_entries(&txt);
    assert_eq!(printed.len(), crl.tbs.revoked.len(), "{stem}");
    for (got, want) in crl.tbs.revoked.iter().zip(&printed) {
        let magnitude = match got.serial_number {
            [0, rest @ ..] if !rest.is_empty() => rest,
            all => all,
        };
        assert_eq!(hex_upper(magnitude), want.serial, "{stem}");
        assert_eq!(openssl_time(got.revocation_date), want.date, "{stem}");
        let reason = got.reason_code(&p).unwrap();
        assert_eq!(
            reason.map(openssl_reason),
            want.reason.as_deref(),
            "{stem} {}",
            want.serial
        );
        let inv = got.invalidity_date(&p).unwrap().map(openssl_time);
        assert_eq!(inv, want.invalidity, "{stem} {}", want.serial);
        let hold = got.extensions.find(HOLD_INSTRUCTION_CODE).map(|e| {
            match CrlEntryExtension::decode(&e, &p).unwrap() {
                CrlEntryExtension::HoldInstructionCode(h) => dotted(h),
                other => panic!("{other:?}"),
            }
        });
        assert_eq!(hold, want.hold, "{stem} {}", want.serial);
    }
    printed.len()
}

#[test]
fn crl_fixtures_and_oracles() {
    // Every OpenSSL CRL, entry by entry against `openssl crl -text`.
    let mut entries = 0;
    for stem in [
        "crl_full",
        "crl_gen",
        "crl_delta",
        "crl_empty",
        "crl_idp_ca",
        "crl_noext",
    ] {
        entries += compare_with_openssl(stem);
    }
    assert_eq!(entries, 9 * 3 + 2);

    let p = Policy::STRICT;
    // Extensions specific to each fixture, against OpenSSL's text.
    let full_der = fixture("crl_full.der");
    let full = strict(&full_der).unwrap();
    assert_eq!(full.tbs.extensions.iter().count(), 4);
    assert!(full.tbs.extensions.find(FRESHEST_CRL).is_some());
    assert!(full.tbs.extensions.find(oids::ISSUER_ALT_NAME).is_some());
    assert!(full.tbs.revoked.iter().any(|e| e.serial_number
        == [
            0, 0xFF, 0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99
        ]));
    assert_eq!(full.tbs.this_update.kind, TimeKind::Utc);

    let gen_der = fixture("crl_gen.der");
    let generalized = strict(&gen_der).unwrap();
    assert_eq!(generalized.tbs.this_update.kind, TimeKind::Generalized);
    assert_eq!(generalized.tbs.this_update.unix, 2_556_144_000);
    assert!(generalized.tbs.this_update.uses_profile_alternative());
    assert_eq!(
        generalized.tbs.next_update.unwrap().kind,
        TimeKind::Generalized
    );
    assert_eq!(
        generalized
            .tbs
            .revoked
            .iter()
            .next()
            .unwrap()
            .revocation_date
            .kind,
        TimeKind::Utc
    );

    let delta_der = fixture("crl_delta.der");
    let delta = strict(&delta_der).unwrap();
    assert_eq!(
        delta.tbs.delta_crl_indicator(&p).unwrap().unwrap().to_u64(),
        Some(5)
    );
    assert_eq!(delta.crl_number(&p).unwrap().unwrap().to_u64(), Some(2));
    let d = delta.tbs.issuing_distribution_point(&p).unwrap().unwrap();
    assert!(d.only_contains_user_certs);
    assert!(!d.only_contains_ca_certs && !d.indirect_crl && !d.only_contains_attribute_certs);
    // OpenSSL prints "Only Some Reasons: Key Compromise, CA Compromise": bits 1 and 2 of ReasonFlags.
    let r = d.only_some_reasons.unwrap();
    assert_eq!(r.data(), &[0x60]);
    assert_eq!(r.unused_bits(), 5);
    match d.distribution_point {
        Some(DistributionPointName::FullName(g)) => {
            assert!(matches!(
                g.iter().next(),
                Some(GeneralName::Uri("http://crl.example.com/user.crl"))
            ));
        }
        other => panic!("{other:?}"),
    }
    assert!(parsed(&delta_der, DELTA_CRL_INDICATOR).critical);
    assert!(parsed(&delta_der, ISSUING_DISTRIBUTION_POINT).critical);
    assert!(!parsed(&delta_der, CRL_NUMBER).critical);

    let ca_der = fixture("crl_idp_ca.der");
    let ca = strict(&ca_der).unwrap();
    let d = ca.tbs.issuing_distribution_point(&p).unwrap().unwrap();
    assert!(d.only_contains_ca_certs && d.indirect_crl && !d.only_contains_user_certs);
    assert!(d.distribution_point.is_none() && d.only_some_reasons.is_none());
    assert!(ca.tbs.revoked.is_empty());

    let empty_der = fixture("crl_empty.der");
    let empty = strict(&empty_der).unwrap();
    assert!(empty.tbs.revoked.is_empty());
    assert_eq!(empty.tbs.revoked.iter().count(), 0);

    let noext_der = fixture("crl_noext.der");
    let noext = strict(&noext_der).unwrap();
    assert!(noext.tbs.extensions.is_empty());
    assert_eq!(noext.tbs.revoked.len(), 2);

    // The same fixtures read under the lenient policy give the same fields.
    for stem in [
        "crl_full",
        "crl_gen",
        "crl_delta",
        "crl_empty",
        "crl_idp_ca",
        "crl_noext",
        "rfc5280_c4",
    ] {
        let der = fixture(&format!("{stem}.der"));
        let a = strict(&der).unwrap();
        let b = lenient(&der).unwrap();
        assert_eq!(a.tbs_cert_list, b.tbs_cert_list, "{stem}");
        assert_eq!(a.tbs.this_update, b.tbs.this_update, "{stem}");
        assert_eq!(a.tbs.revoked.len(), b.tbs.revoked.len(), "{stem}");
        for (x, y) in a.tbs.revoked.iter().zip(b.tbs.revoked.iter()) {
            assert_eq!(x.serial_number, y.serial_number);
            assert_eq!(x.revocation_date, y.revocation_date);
        }
    }

    // The C.4 CRL against the text OpenSSL prints for the rebuilt file.
    let der = fixture("rfc5280_c4.der");
    let crl = strict(&der).unwrap();
    assert_eq!(crl.crl_number(&p).unwrap().unwrap().to_u64(), Some(12));
    let aki = crl.tbs.authority_key_identifier(&p).unwrap().unwrap();
    assert_eq!(
        hex_upper(aki.key_identifier.unwrap()),
        "0868AF8533C8394A7AF882938E706A4A20842C32"
    );
    assert!(aki.authority_cert_issuer.is_none() && aki.authority_cert_serial_number.is_none());
    // The rebuilt file has the dump's offsets: crlExtensions `[0]` at 160, the revoked list at 124.
    assert_eq!(der[160], 0xa0);
    assert_eq!(der[124], 0x30);
    assert_eq!(der[94], 0x17);
    assert_eq!(der[209], 0x30);
    assert_eq!(der[224], 0x03);
    // The two extensions are in the dump's order.
    let ids: Vec<String> = crl
        .tbs
        .extensions
        .iter()
        .map(|e| match e {
            Extension::Parsed(x) => dotted(x.oid),
            Extension::Unparsed { .. } => panic!(),
        })
        .collect();
    assert_eq!(ids, ["2.5.29.35", "2.5.29.20"]);
}

// ---------------------------------------------------------------- hostile input

/// Read under both policies and touch everything the CRL reader can produce.
fn exercise(der: &[u8]) -> usize {
    let mut walked = 0;
    for policy in [Policy::STRICT, Policy::LENIENT] {
        let Ok(c) = read_crl_with(der, &policy) else {
            continue;
        };
        walked += 1;
        let _ = Rfc4514(c.tbs.issuer).to_string();
        let _ = Iso(c.tbs.this_update).to_string();
        let _ = c.tbs.next_update.map(|t| Iso(t).to_string());
        let _ = c.tbs.signature.name();
        let _ = c.crl_number(&policy);
        let _ = c.tbs.delta_crl_indicator(&policy);
        let _ = c.tbs.issuing_distribution_point(&policy);
        let _ = c.tbs.authority_key_identifier(&policy);
        for e in &c.tbs.extensions {
            if let Extension::Parsed(p) = e {
                if let Ok(CrlExtension::FreshestCrl(f)) = CrlExtension::decode(&p, &policy) {
                    let _ = f.iter().count();
                }
            }
        }
        let mut seen = 0usize;
        for entry in c.tbs.revoked.iter() {
            seen += 1;
            let _ = Hex(entry.serial_number).to_string();
            let _ = Iso(entry.revocation_date).to_string();
            let _ = entry.reason_code(&policy);
            let _ = entry.invalidity_date(&policy);
            if let Ok(Some(g)) = entry.certificate_issuer(&policy) {
                let _ = g.iter().count();
            }
            for x in &entry.extensions {
                if let Extension::Parsed(p) = x {
                    let _ = CrlEntryExtension::decode(&p, &policy);
                }
            }
        }
        assert_eq!(seen, c.tbs.revoked.len());
    }
    walked
}

fn no_panic(label: &str, der: &[u8]) -> usize {
    catch_unwind(AssertUnwindSafe(|| exercise(der))).unwrap_or_else(|_| panic!("panic: {label}"))
}

fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("c4", fixture("rfc5280_c4.der")),
        ("full", fixture("crl_full.der")),
        ("delta", fixture("crl_delta.der")),
        ("idp_ca", fixture("crl_idp_ca.der")),
        ("empty", fixture("crl_empty.der")),
        (
            "built",
            Crl::default()
                .revoked(&[entry(
                    3,
                    &utc("261101000000Z"),
                    &[
                        reason_ext(1),
                        extension(INVALIDITY_DATE, false, &gen_time("20241101000000Z")),
                        extension(
                            CERTIFICATE_ISSUER,
                            true,
                            &seq(&[&ctx(4, true, &name(&[cn("X")]))]),
                        ),
                    ],
                )])
                .extensions(&[
                    extension(CRL_NUMBER, false, &int(9)),
                    extension(
                        ISSUING_DISTRIBUTION_POINT,
                        true,
                        &idp(&[flag(1, true), flag(4, true)]),
                    ),
                    extension(
                        FRESHEST_CRL,
                        false,
                        &seq(&[&seq(&[&ctx(0, true, &uri_name("http://x/d"))])]),
                    ),
                ])
                .build(),
        ),
    ]
}

#[test]
fn crl_truncating_at_every_length_never_panics_and_never_reads() {
    for (label, der) in seeds() {
        assert!(no_panic(label, &der) > 0, "{label} must read whole");
        for n in 0..der.len() {
            assert_eq!(
                no_panic(label, &der[..n]),
                0,
                "{label}: a prefix of {n} octets was read"
            );
        }
    }
}

#[test]
fn crl_flipping_every_bit_never_panics() {
    let mut accepted = 0usize;
    let mut total = 0usize;
    for (label, der) in seeds() {
        for i in 0..der.len() {
            for bit in 0..8 {
                let mut m = der.clone();
                m[i] ^= 1 << bit;
                accepted += no_panic(label, &m);
                total += 1;
            }
        }
    }
    assert!(
        accepted > 0 && accepted < 2 * total,
        "{accepted} of {total}"
    );
}

#[test]
fn crl_random_mutations_never_panic() {
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        state.wrapping_mul(0x2545_F491_4F6C_DD1D)
    };
    let seeds = seeds();
    for round in 0..30_000u32 {
        let (label, der) = &seeds[(next() % seeds.len() as u64) as usize];
        let mut m = der.clone();
        for _ in 0..=(next() % 4) {
            let at = (next() % m.len() as u64) as usize;
            match next() % 4 {
                0 => m[at] = next() as u8,
                1 => m[at] ^= 1 << (next() % 8),
                2 => {
                    m.remove(at);
                }
                _ => m.insert(at, next() as u8),
            }
            if m.is_empty() {
                break;
            }
        }
        let _ = no_panic(&format!("{label} round {round}"), &m);
    }
}

fn run_on_small_stack(f: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(f)
        .unwrap()
        .join()
        .expect("panicked or overflowed the stack");
}

fn nest(depth: usize, leaf: &[u8]) -> Vec<u8> {
    let mut v = leaf.to_vec();
    for _ in 0..depth {
        v = seq(&[&v]);
    }
    v
}

#[test]
fn crl_nesting_bombs_are_refused_without_overflowing() {
    run_on_small_stack(|| {
        let bomb = nest(20_000, &[]);
        let slots: Vec<Crl> = vec![
            Crl {
                issuer: bomb.clone(),
                ..Crl::default()
            },
            Crl {
                sig: bomb.clone(),
                ..Crl::default()
            },
            Crl {
                revoked: Some(seq(&[&bomb])),
                ..Crl::default()
            },
            Crl {
                exts: Some(ctx(0, true, &bomb)),
                ..Crl::default()
            },
            Crl {
                revoked: Some(seq(&[&seq(&[&int(1), &utc("261101000000Z"), &bomb])])),
                ..Crl::default()
            },
        ];
        for (i, crl) in slots.iter().enumerate() {
            let der = crl.build();
            assert!(strict(&der).is_err(), "slot {i}");
            assert!(lenient(&der).is_err(), "slot {i}");
            let _ = no_panic(&format!("slot {i}"), &der);
        }
        // Nesting inside an extension value: the value is opaque to the list, and fails when decoded.
        let der = Crl::default()
            .extensions(&[
                extension(ISSUING_DISTRIBUTION_POINT, true, &nest(5_000, &[])),
                extension(FRESHEST_CRL, false, &nest(5_000, &[])),
            ])
            .build();
        let _ = no_panic("extension values", &der);
        if let Ok(crl) = read_crl(&der) {
            assert!(crl.tbs.issuing_distribution_point(&Policy::STRICT).is_err());
        }
        // A depth bomb as the whole input, wrapped many times over a real CRL.
        let real = fixture("rfc5280_c4.der");
        let der = nest(10_000, &real);
        assert!(strict(&der).is_err());
        let _ = no_panic("wrapped", &der);
    });
}

#[test]
fn crl_with_a_huge_entry_count_and_huge_declared_lengths() {
    // 200 000 entries (about 2.6 MB) read in one pass, count, and iterate lazily.
    let one = plain_entry(1);
    let n = 200_000usize;
    let mut content = Vec::with_capacity(one.len() * n);
    for _ in 0..n {
        content.extend_from_slice(&one);
    }
    assert!(content.len() < 1 << 24);
    let mut der = Crl {
        revoked: Some(tlv(0x30, &content)),
        ..Crl::default()
    }
    .build();
    let crl = strict(&der).unwrap();
    assert_eq!(crl.tbs.revoked.len(), n);
    assert_eq!(crl.tbs.revoked.iter().take(3).count(), 3);
    assert_eq!(crl.tbs.revoked.iter().count(), n);
    // Past the policy's content cap the whole CRL is refused up front.
    let tight = Policy {
        limits: berkit::tlv::Limits {
            max_depth: 32,
            max_content_length: 1 << 20,
        },
        ..Policy::STRICT
    };
    assert!(read_crl_with(&der, &tight).is_err());
    der.truncate(der.len() - 1);
    assert!(strict(&der).is_err());

    // A declared length of 4 GiB (and of 2^64 - 1, and indefinite) on every sequence of a CRL, in turn: refused,
    // nothing is allocated, nothing is read past the input.
    let good = Crl::default()
        .revoked(&[plain_entry(1)])
        .extensions(&[extension(CRL_NUMBER, false, &int(1))])
        .build();
    let mut hit = 0;
    for tag_at in 0..good.len() {
        let tag = good[tag_at];
        if tag != 0x30 && tag != 0xa0 {
            continue;
        }
        let old_len_octets = if good[tag_at + 1] & 0x80 == 0 {
            1
        } else {
            1 + usize::from(good[tag_at + 1] & 0x7f)
        };
        for len in [
            vec![0x84, 0xff, 0xff, 0xff, 0xff],
            vec![0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            vec![0x80],
            vec![0x7f],
        ] {
            let mut m = good[..=tag_at].to_vec();
            m.extend_from_slice(&len);
            m.extend_from_slice(&good[tag_at + 1 + old_len_octets..]);
            assert_eq!(no_panic("declared length", &m), 0);
            hit += 1;
        }
    }
    assert!(hit >= 16, "{hit}");
}

#[test]
fn crl_error_offsets_stay_inside_the_input() {
    for (label, der) in seeds() {
        for i in 0..der.len() {
            let mut m = der.clone();
            m[i] ^= 0xff;
            if let Err(e) = read_crl(&m) {
                let offset = match e {
                    Error::Structure(s) => s.offset,
                    Error::Der(d) => d.offset,
                };
                assert!(
                    offset <= m.len(),
                    "{label} byte {i}: offset {offset} of {}",
                    m.len()
                );
            }
        }
    }
}
