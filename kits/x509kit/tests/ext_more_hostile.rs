//! Hostile input for the M4 decoders (`extvals_more`): a prefix of every length, every single-bit flip, random
//! mutations, nesting bombs on a 256 KiB stack and long lists, each under `catch_unwind`. Nothing may panic, and
//! everything a decoder returns is walked.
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

use berkit::Mode;
use common::*;
use x509kit::extvals::PolicyQualifierInfo;
use x509kit::extvals_more::{a_labels, smtp_utf8_mailbox};
use x509kit::{
    Decoded, Extension, GeneralName, ObjectIdentifier, ParsedExtension, Policy, oids, read,
};

/// Decode `value` as the extension `arcs` under both policies and walk whatever comes back; also feed the same
/// bytes to the qualifier, mailbox and name decoders.
fn exercise(arcs: &[u64], value: &[u8]) -> usize {
    let mut ok = 0;
    let oid = ObjectIdentifier::decode(l(oid_contents(arcs)), Mode::Der).unwrap();
    for policy in [Policy::STRICT, Policy::LENIENT] {
        let ext = ParsedExtension {
            oid,
            critical: false,
            value,
        };
        if let Ok(d) = ext.decode(&policy) {
            ok += 1;
            walk(d);
        }
        for id in [oids::QT_CPS, oids::QT_UNOTICE, &[1, 2, 3]] {
            let info = PolicyQualifierInfo {
                id: ObjectIdentifier::decode(l(oid_contents(id)), Mode::Der).unwrap(),
                qualifier: value,
            };
            if let Ok(q) = info.typed(&policy) {
                let _ = format!("{q:?}");
                if let x509kit::extvals_more::Qualifier::UserNotice(n) = q {
                    for t in n
                        .explicit_text
                        .into_iter()
                        .chain(n.notice_ref.map(|r| r.organization))
                    {
                        let _ = (t.char_count(), t.within_size_limit());
                    }
                    if let Some(r) = n.notice_ref {
                        let _ = r.notice_numbers().count();
                    }
                }
            }
        }
        if let Ok(s) = smtp_utf8_mailbox(value, &policy) {
            let _ = a_labels(s).count();
        }
        if let Ok(n) = GeneralName::decode(value, &policy) {
            let _ = n.smtp_utf8_mailbox(&policy);
        }
    }
    ok
}

fn walk(d: Decoded<'_>) {
    match d {
        Decoded::PolicyMappings(m) => {
            let _ = m.iter().count();
        }
        Decoded::SubjectInfoAccess(a) => {
            let _ = a.iter().count();
        }
        Decoded::FreshestCrl(c) => {
            let _ = c.iter().count();
        }
        Decoded::SubjectDirectoryAttributes(s) => {
            for a in s.iter() {
                for v in a.values() {
                    let _ = v.typed_value();
                }
            }
        }
        _ => {
            let _ = format!("{d:?}");
        }
    }
}

fn no_panic(label: &str, arcs: &[u64], value: &[u8]) -> usize {
    catch_unwind(AssertUnwindSafe(|| exercise(arcs, value)))
        .unwrap_or_else(|_| panic!("panic: {label}"))
}

fn p(s: &str) -> Vec<u8> {
    printable(s)
}

/// A valid value for every decoder, with its extension identifier.
fn seeds() -> Vec<(&'static str, &'static [u64], Vec<u8>)> {
    let pair = |a: &[u64], b: &[u64]| seq(&[&oid(a), &oid(b)]);
    let qual = |id: &[u64], q: &[u8]| seq(&[&oid(id), q]);
    vec![
        (
            "policyMappings",
            oids::POLICY_MAPPINGS,
            seq(&[&pair(&[1, 2, 3], &[1, 2, 4]), &pair(&[1, 2, 3], &[1, 2, 3])]),
        ),
        (
            "policyConstraints",
            oids::POLICY_CONSTRAINTS,
            hex("30 06 80 01 02 81 01 01"),
        ),
        (
            "inhibitAnyPolicy",
            oids::INHIBIT_ANY_POLICY,
            hex("02 02 01 2c"),
        ),
        (
            "privateKeyUsagePeriod",
            oids::PRIVATE_KEY_USAGE_PERIOD,
            seq(&[
                &ctx(0, false, b"20260101000000Z"),
                &ctx(1, false, b"20261231235959Z"),
            ]),
        ),
        (
            "subjectDirectoryAttributes",
            oids::SUBJECT_DIRECTORY_ATTRIBUTES,
            seq(&[&seq(&[
                &oid(&[1, 2, 3, 78]),
                &set(&[&int(5), &utf8("abc"), &p("ab")]),
            ])]),
        ),
        ("noRevAvail", oids::NO_REV_AVAIL, null()),
        (
            "subjectInfoAccess",
            oids::SUBJECT_INFO_ACCESS,
            seq(&[&seq(&[
                &oid(oids::AD_CA_REPOSITORY),
                &ctx(6, false, b"http://x.example/"),
            ])]),
        ),
        (
            "freshestCRL",
            oids::FRESHEST_CRL,
            seq(&[&seq(&[&ctx(
                0,
                true,
                &ctx(0, true, &ctx(6, false, b"http://x.example/d.crl")),
            )])]),
        ),
        ("cps", oids::QT_CPS, ia5("http://example.com/cps")),
        (
            "userNotice",
            oids::QT_UNOTICE,
            seq(&[
                &seq(&[&utf8("Org"), &seq(&[&int(1), &int(300)])]),
                &tlv(0x1e, &[0, b'h', 0, b'i']),
            ]),
        ),
        (
            "otherName",
            oids::ID_ON_SMTP_UTF8_MAILBOX,
            hex(
                "a02b0608 2b060105 05070809 a01f0c1d e58cbbe7 949f4078 6e2d2d70
                 73733235 632e6578 616d706c 652e636f 6d",
            ),
        ),
        (
            "mailbox",
            oids::ID_ON_SMTP_UTF8_MAILBOX,
            utf8("\u{533b}@xn--pss25c.example.com"),
        ),
        ("unused", &[1, 2, 3], qual(&[1, 2, 3], &null())),
    ]
}

/// The OpenSSL fixtures' extensions, as (identifier, value) pairs, so real encodings are mutated too.
fn fixture_extensions() -> Vec<(Vec<u64>, Vec<u8>)> {
    let mut out = Vec::new();
    for name in ["ec_full.der", "ext_more.der"] {
        let der = fixture(name);
        let c = read(&der).unwrap();
        for e in &c.tbs.extensions {
            if let Extension::Parsed(p) = e {
                let arcs: Vec<u64> = p.oid.arcs().filter_map(|a| a.to_u64()).collect();
                out.push((arcs, p.value.to_vec()));
            }
        }
    }
    out
}

fn all_seeds() -> Vec<(String, Vec<u64>, Vec<u8>)> {
    let mut v: Vec<_> = seeds()
        .into_iter()
        .map(|(n, a, b)| (n.to_owned(), a.to_vec(), b))
        .collect();
    for (i, (a, b)) in fixture_extensions().into_iter().enumerate() {
        v.push((format!("fixture {i}"), a, b));
    }
    v
}

#[test]
fn every_seed_decodes_before_it_is_broken() {
    // The seeds are well formed, so the sweeps below break something real.
    for (label, arcs, value) in seeds() {
        if label == "unused" || label == "cps" || label == "userNotice" || label == "mailbox" {
            continue;
        }
        if label == "otherName" {
            assert!(GeneralName::decode(&value, &Policy::STRICT).is_ok());
            continue;
        }
        assert!(no_panic(label, arcs, &value) > 0, "{label}");
    }
    assert!(smtp_utf8_mailbox(&seeds()[11].2, &Policy::STRICT).is_ok());
}

#[test]
fn truncating_and_flipping_every_bit_never_panics() {
    for (label, arcs, value) in all_seeds() {
        for n in 0..value.len() {
            no_panic(&label, &arcs, &value[..n]);
        }
        for i in 0..value.len() {
            for bit in 0..8 {
                let mut v = value.clone();
                v[i] ^= 1 << bit;
                no_panic(&label, &arcs, &v);
            }
        }
    }
}

#[test]
fn random_mutations_never_panic() {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let seeds = all_seeds();
    for round in 0..40_000usize {
        let (label, arcs, value) = &seeds[round % seeds.len()];
        let mut v = value.clone();
        for _ in 0..=(next() % 4) {
            let i = (next() as usize) % v.len().max(1);
            match next() % 4 {
                0 if !v.is_empty() => v[i] = next() as u8,
                1 if !v.is_empty() => {
                    v.remove(i);
                }
                2 => v.insert(i.min(v.len()), next() as u8),
                _ if !v.is_empty() => v[i] ^= 0xff,
                _ => {}
            }
        }
        no_panic(label, arcs, &v);
    }
}

fn run_on_small_stack(f: impl FnOnce() + Send + 'static) {
    std::thread::Builder::new()
        .stack_size(256 * 1024)
        .spawn(f)
        .unwrap()
        .join()
        .expect("no stack overflow, no panic");
}

fn nest(depth: usize, leaf: &[u8]) -> Vec<u8> {
    let mut v = leaf.to_vec();
    for _ in 0..depth {
        v = seq(&[&v]);
    }
    v
}

#[test]
fn nesting_bombs_are_refused_on_a_small_stack() {
    run_on_small_stack(|| {
        for depth in [10usize, 31, 32, 33, 64, 500, 5_000] {
            let bomb = nest(depth, &null());
            let mut indef = Vec::new();
            for _ in 0..depth {
                indef.extend([0x30, 0x80]);
            }
            indef.extend([0x05, 0x00]);
            for _ in 0..depth {
                indef.extend([0, 0]);
            }
            for (label, arcs, _) in seeds() {
                no_panic(label, arcs, &bomb);
                no_panic(label, arcs, &indef);
                // The bomb as the content of a context tag and as the element of a list.
                no_panic(label, arcs, &seq(&[&seq(&[&oid(&[1, 2, 3]), &bomb])]));
                no_panic(label, arcs, &ctx(0, true, &bomb));
            }
        }
        let mut indef = Vec::new();
        for _ in 0..50_000 {
            indef.extend([0x30, 0x80]);
        }
        for (label, arcs, _) in seeds() {
            no_panic(label, arcs, &indef);
        }
        // Beyond the depth limit of the policy the value is an error, not a decode.
        let deep = nest(40, &null());
        assert!(
            catch_unwind(|| {
                x509kit::extvals_more::PolicyMappings::decode(&deep, &Policy::STRICT).is_err()
            })
            .unwrap()
        );
    });
}

#[test]
fn long_lists_stay_bounded() {
    // 5,000 pairs, 5,000 values in one set, 5,000 notice numbers, 5,000 attributes: each decodes (or is refused)
    // and is walked without a panic and without unbounded work.
    let pair = seq(&[&oid(&[1, 2, 3]), &oid(&[1, 2, 4])]);
    let many: Vec<&[u8]> = (0..5_000).map(|_| pair.as_slice()).collect();
    let big = seq(&many);
    assert_eq!(no_panic("mappings", oids::POLICY_MAPPINGS, &big), 2);

    let v = int(5);
    let vals: Vec<&[u8]> = (0..5_000).map(|_| v.as_slice()).collect();
    let attr = seq(&[&oid(&[1, 2, 3, 78]), &set(&vals)]);
    let sda = seq(&[&attr]);
    assert_eq!(
        no_panic("values", oids::SUBJECT_DIRECTORY_ATTRIBUTES, &sda),
        2
    );
    let attrs: Vec<&[u8]> = (0..5_000).map(|_| attr.as_slice()).collect();
    // 5,000 attributes of 5,000 values would be 25 million elements: use a short set per attribute.
    let short = seq(&[&oid(&[1, 2, 3, 78]), &set(&[&v])]);
    let _ = attrs;
    let shorts: Vec<&[u8]> = (0..5_000).map(|_| short.as_slice()).collect();
    assert_eq!(
        no_panic(
            "attributes",
            oids::SUBJECT_DIRECTORY_ATTRIBUTES,
            &seq(&shorts)
        ),
        2
    );

    let nums: Vec<Vec<u8>> = (0..5_000).map(|_| int(7)).collect();
    let refs: Vec<&[u8]> = nums.iter().map(Vec::as_slice).collect();
    let notice = seq(&[&seq(&[&utf8("Org"), &seq(&refs)])]);
    no_panic("numbers", oids::QT_UNOTICE, &notice);
    let info = PolicyQualifierInfo {
        id: ObjectIdentifier::decode(l(oid_contents(oids::QT_UNOTICE)), Mode::Der).unwrap(),
        qualifier: &notice,
    };
    let x509kit::extvals_more::Qualifier::UserNotice(n) = info.typed(&Policy::STRICT).unwrap()
    else {
        panic!()
    };
    assert_eq!(n.notice_ref.unwrap().notice_numbers().count(), 5_000);
    // A 16 MiB-limit-sized text is bounded by the policy limit and counted once.
    let long = utf8(&"a".repeat(1 << 20));
    let un = seq(&[&long]);
    no_panic("long text", oids::QT_UNOTICE, &un);
    // A dNSName of a million labels is scanned once.
    let dns = "xn--a.".repeat(100_000);
    assert_eq!(a_labels(&dns).count(), 100_000);
}
