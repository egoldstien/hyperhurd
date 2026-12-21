//! The CNSA 2.0 certificate lint (`x509kit::cnsa2`), a profile that is an Internet-Draft
//! (`draft-jenkins-cnsa2-pkix-profile-08`, work in progress, not an RFC). Real certificates are the OpenSSL fixtures
//! of `tests/data/pq`; the rest are built with the DER writer of `tests/common`.
#![allow(
    clippy::too_many_lines,
    clippy::doc_markdown,
    clippy::field_reassign_with_default,
    clippy::manual_assert_eq,
    clippy::manual_assert,
    clippy::assert_is_empty
)]

mod common;

use common::{Cert, alg, bits, boolean, extension, fixture, int, octets, seq, tlv};
use x509kit::cnsa2::{Cnsa2Finding, lint_cnsa2};
use x509kit::oids;

const ML_DSA_87: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 3, 19];
const ML_KEM_1024: &[u64] = &[2, 16, 840, 1, 101, 3, 4, 4, 3];

fn ids(der: &[u8]) -> Vec<&'static str> {
    lint_cnsa2(&x509kit::read(der).unwrap())
        .iter()
        .map(Cnsa2Finding::id)
        .collect()
}

fn ku(critical: bool, unused: u8, byte: u8) -> Vec<u8> {
    extension(oids::KEY_USAGE, critical, &bits(unused, &[byte]))
}
fn ski() -> Vec<u8> {
    extension(oids::SUBJECT_KEY_IDENTIFIER, false, &octets(&[1; 20]))
}
fn aki() -> Vec<u8> {
    extension(
        oids::AUTHORITY_KEY_IDENTIFIER,
        false,
        &seq(&[&tlv(0x80, &[2; 20])]),
    )
}
fn bc(critical: bool, path_len: Option<i64>) -> Vec<u8> {
    let mut parts = vec![boolean(true)];
    if let Some(n) = path_len {
        parts.push(int(n));
    }
    let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
    extension(oids::BASIC_CONSTRAINTS, critical, &seq(&refs))
}
fn eku(any: bool) -> Vec<u8> {
    let arcs: &[u64] = if any {
        oids::ANY_EXTENDED_KEY_USAGE
    } else {
        &[1, 3, 6, 1, 5, 5, 7, 3, 1]
    };
    extension(oids::EXT_KEY_USAGE, false, &seq(&[&common::oid(arcs)]))
}

const DS: (u8, u8) = (7, 0x80);
const KEY_CERT_SIGN_CRL_SIGN: (u8, u8) = (1, 0x06);
const KEY_ENC: (u8, u8) = (5, 0x20);

/// A certificate with an ML-DSA-87 signature of the right length, a key of the given algorithm and its subject.
fn cert(key_arcs: &[u64], key_len: usize, self_signed: bool, exts: &[Vec<u8>]) -> Vec<u8> {
    let mut c = Cert::default();
    c.sig = alg(ML_DSA_87, None);
    c.spki = seq(&[&alg(key_arcs, None), &bits(0, &vec![9; key_len])]);
    if self_signed {
        c.issuer = c.subject.clone();
    } else {
        c.issuer = common::name(&[common::cn("Other")]);
    }
    c = c.extensions(exts);
    let mut parts: Vec<&[u8]> = vec![
        c.version.as_ref().unwrap(),
        &c.serial,
        &c.sig,
        &c.issuer,
        &c.validity,
        &c.subject,
        &c.spki,
    ];
    for t in &c.tail {
        parts.push(t);
    }
    let tbs = seq(&parts);
    seq(&[&tbs, &c.sig, &bits(0, &vec![0x42; 4627])])
}

#[test]
fn a_conforming_self_signed_ca_and_end_entities_have_no_finding() {
    // 7.1: SKI, critical keyUsage with keyCertSign and cRLSign, critical basicConstraints without pathLenConstraint.
    let ca = cert(
        ML_DSA_87,
        2592,
        true,
        &[
            ski(),
            ku(true, KEY_CERT_SIGN_CRL_SIGN.0, KEY_CERT_SIGN_CRL_SIGN.1),
            bc(true, None),
        ],
    );
    assert!(ids(&ca).is_empty(), "{:?}", ids(&ca));
    // 7.2: non-self-signed adds the AKI and may carry pathLenConstraint.
    let sub = cert(
        ML_DSA_87,
        2592,
        false,
        &[ski(), aki(), ku(true, 1, 0x06), bc(true, Some(0))],
    );
    assert!(ids(&sub).is_empty(), "{:?}", ids(&sub));
    // 7.3: signature end entity and key establishment end entity.
    let sig = cert(
        ML_DSA_87,
        2592,
        false,
        &[ski(), ku(true, DS.0, DS.1), eku(false)],
    );
    assert!(ids(&sig).is_empty(), "{:?}", ids(&sig));
    let kem = cert(
        ML_KEM_1024,
        1568,
        false,
        &[ski(), ku(true, KEY_ENC.0, KEY_ENC.1), eku(false)],
    );
    assert!(ids(&kem).is_empty(), "{:?}", ids(&kem));
}

#[test]
fn each_rule_fires_on_its_case() {
    let ca_ku = ku(true, 1, 0x06);
    let t = |der: Vec<u8>| ids(&der);
    // 4 and 6.4: the subject key.
    assert_eq!(
        t(cert(
            &[2, 16, 840, 1, 101, 3, 4, 3, 18],
            1952,
            false,
            &[ski(), ku(true, 7, 0x80), eku(false)]
        )),
        ["cnsa2-subject-key"]
    );
    assert_eq!(
        t(cert(
            &[2, 16, 840, 1, 101, 3, 4, 4, 2],
            1184,
            false,
            &[ski(), ku(true, 5, 0x20), eku(false)]
        )),
        ["cnsa2-subject-key"]
    );
    // 6.2 and 4: signature.
    let mut c = Cert::default();
    c.spki = seq(&[&alg(ML_DSA_87, None), &bits(0, &[9; 2592])]);
    c = c.extensions(&[ski(), ku(true, 7, 0x80), eku(false)]);
    assert_eq!(
        ids(&c.build()),
        ["cnsa2-signature-algorithm", "cnsa2-signature-length"]
    );
    // 7.1: CA rules.
    assert_eq!(
        t(cert(
            ML_DSA_87,
            2592,
            true,
            &[ca_ku.clone(), bc(true, None)]
        )),
        ["cnsa2-ca-without-ski"]
    );
    assert_eq!(
        t(cert(ML_DSA_87, 2592, true, &[ski(), bc(true, None)])),
        ["cnsa2-ca-without-key-usage"]
    );
    assert_eq!(
        t(cert(
            ML_DSA_87,
            2592,
            true,
            &[ski(), ca_ku.clone(), bc(false, None)]
        )),
        ["cnsa2-ca-without-basic-constraints"]
    );
    assert_eq!(
        t(cert(
            ML_DSA_87,
            2592,
            true,
            &[ski(), ca_ku.clone(), bc(true, Some(1))]
        )),
        ["cnsa2-self-signed-ca-path-len"]
    );
    assert_eq!(
        t(cert(
            ML_DSA_87,
            2592,
            true,
            &[ski(), ku(false, 1, 0x06), bc(true, None)]
        )),
        ["cnsa2-ca-key-usage-bits"]
    );
    assert_eq!(
        t(cert(
            ML_DSA_87,
            2592,
            true,
            &[ski(), ku(true, 2, 0x04), bc(true, None)]
        )),
        ["cnsa2-ca-key-usage-bits"]
    );
    // keyCertSign, cRLSign and keyEncipherment.
    assert_eq!(
        t(cert(
            ML_DSA_87,
            2592,
            true,
            &[ski(), ku(true, 1, 0x26), bc(true, None)]
        )),
        ["cnsa2-ca-key-usage-bits"]
    );
    // digitalSignature and nonRepudiation are allowed besides.
    assert!(
        t(cert(
            ML_DSA_87,
            2592,
            true,
            &[ski(), ku(true, 1, 0xC6), bc(true, None)]
        ))
        .is_empty()
    );
    // 7.2: no AKI; pathLenConstraint allowed.
    assert_eq!(
        t(cert(
            ML_DSA_87,
            2592,
            false,
            &[ski(), ca_ku.clone(), bc(true, Some(2))]
        )),
        ["cnsa2-ca-without-aki"]
    );
    // 7.3: end entity.
    assert_eq!(
        t(cert(ML_DSA_87, 2592, false, &[ski(), eku(false)])),
        ["cnsa2-ee-without-key-usage"]
    );
    assert_eq!(
        t(cert(
            ML_DSA_87,
            2592,
            false,
            &[ski(), ku(false, 7, 0x80), eku(false)]
        )),
        ["cnsa2-ee-key-usage-bits"]
    );
    assert_eq!(
        t(cert(
            ML_DSA_87,
            2592,
            false,
            &[ski(), ku(true, 5, 0x20), eku(false)]
        )),
        ["cnsa2-ee-key-usage-bits"]
    );
    assert_eq!(
        t(cert(
            ML_DSA_87,
            2592,
            false,
            &[ski(), ku(true, 4, 0x90), eku(false)]
        )),
        ["cnsa2-ee-key-usage-bits"]
    );
    assert_eq!(
        t(cert(
            ML_KEM_1024,
            1568,
            false,
            &[ski(), ku(true, 5, 0xA0), eku(false)]
        )),
        ["cnsa2-ee-key-usage-bits"]
    );
    assert_eq!(
        t(cert(
            ML_KEM_1024,
            1568,
            false,
            &[ski(), ku(true, 7, 0x80), eku(false)]
        )),
        ["cnsa2-ee-key-usage-bits"]
    );
    assert_eq!(
        t(cert(ML_DSA_87, 2592, false, &[ski(), ku(true, 7, 0x80)])),
        ["cnsa2-ee-without-eku"]
    );
    assert_eq!(
        t(cert(
            ML_DSA_87,
            2592,
            false,
            &[ski(), ku(true, 7, 0x80), eku(true)]
        )),
        ["cnsa2-any-extended-key-usage"]
    );
    assert_eq!(
        t(cert(
            ML_DSA_87,
            2592,
            false,
            &[ku(true, 7, 0x80), eku(false)]
        )),
        ["cnsa2-ee-without-ski"]
    );
    let policies = extension(
        oids::CERTIFICATE_POLICIES,
        true,
        &seq(&[&seq(&[&common::oid(&[2, 5, 29, 32, 0])])]),
    );
    assert_eq!(
        t(cert(
            ML_DSA_87,
            2592,
            false,
            &[ski(), ku(true, 7, 0x80), eku(false), policies]
        )),
        ["cnsa2-certificate-policies-critical"]
    );
    // 6.3: version.
    let mut c = Cert::default();
    c.version = None;
    assert!(ids(&c.build()).contains(&"cnsa2-not-v3"));
    let c = Cert {
        version: Some(common::ctx(0, true, &int(1))),
        ..Cert::default()
    };
    assert!(ids(&c.build()).contains(&"cnsa2-not-v3"));
}

#[test]
fn real_certificates_are_judged() {
    // The ML-DSA-87 self-signed CA of the oracle: keyUsage dS, keyCertSign, cRLSign; basicConstraints critical CA.
    let der = fixture("pq/mldsa87_ca.der");
    assert!(ids(&der).is_empty(), "{:?}", ids(&der));
    // ML-DSA-44 and -65 and SLH-DSA are not CNSA 2.0.
    assert_eq!(
        ids(&fixture("pq/mldsa65_ca.der")),
        [
            "cnsa2-subject-key",
            "cnsa2-signature-algorithm",
            "cnsa2-signature-length"
        ]
    );
    assert!(ids(&fixture("pq/slhdsa_sha2-128s.der")).contains(&"cnsa2-subject-key"));
    // An ML-KEM-1024 certificate signed by ML-DSA-65: the key is fine, the signature is not, and OpenSSL left out the EKU.
    assert_eq!(
        ids(&fixture("pq/mlkem1024_ee.der")),
        [
            "cnsa2-signature-algorithm",
            "cnsa2-signature-length",
            "cnsa2-ee-without-eku"
        ]
    );
    assert!(Cnsa2Finding::ALL.iter().all(|f| {
        f.anchor()
            .starts_with("draft-jenkins-cnsa2-pkix-profile-08 ")
    }));
    assert!(Cnsa2Finding::ALL.iter().filter(|f| !f.is_must()).count() == 1);
}
