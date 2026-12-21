//! Hostile input: truncation at every length, every single-bit flip, random byte mutations, and nesting bombs,
//! each under `catch_unwind`. Nothing may panic; everything the reader returns is walked, decoded and rendered.
//! The library allocates nothing, so memory is the stack: the depth bombs run on a 256 KiB stack.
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
use x509kit::display::{Hex, Iso, Oid, Rfc4514};
use x509kit::{Extension, Policy, oids, read_with};

/// Read under both policies and touch everything the crate can produce from the result.
fn exercise(der: &[u8]) -> usize {
    let mut walked = 0;
    for policy in [Policy::STRICT, Policy::LENIENT] {
        let Ok(c) = read_with(der, &policy) else {
            continue;
        };
        walked += 1;
        let mut sink = String::new();
        for name in [c.tbs.issuer, c.tbs.subject] {
            sink.clear();
            use std::fmt::Write;
            let _ = write!(sink, "{}", Rfc4514(name));
            for rdn in name.rdns() {
                for a in rdn.attributes() {
                    let _ = a.typed_value();
                    let _ = write!(sink, "{}", Oid(a.oid));
                }
            }
        }
        let _ = Iso(c.tbs.validity.not_before).to_string();
        let _ = Iso(c.tbs.validity.not_after).to_string();
        let _ = c.tbs.validity.not_before.civil();
        let _ = c.spki().kind();
        let _ = Hex(c.tbs.serial_number).to_string();
        let _ = c.tbs.signature.name();
        for e in &c.tbs.extensions {
            if let Extension::Parsed(p) = e {
                if let Ok(d) = p.decode(&policy) {
                    walk(d);
                }
            }
        }
    }
    walked
}

fn walk(d: x509kit::Decoded<'_>) {
    use x509kit::Decoded::*;
    match d {
        ExtendedKeyUsage(e) => {
            let _ = e.iter().count();
        }
        SubjectAltName(g) | IssuerAltName(g) => names(g),
        AuthorityKeyIdentifier(a) => {
            if let Some(g) = a.authority_cert_issuer {
                names(g);
            }
        }
        NameConstraints(n) => {
            for s in n.permitted.iter().chain(n.excluded.iter()) {
                for t in s.iter() {
                    let _ = format!("{:?}", t.base);
                }
            }
        }
        CertificatePolicies(c) => {
            for p in c.iter() {
                let _ = p.qualifiers().count();
            }
        }
        CrlDistributionPoints(c) => {
            for p in c.iter() {
                if let Some(x509kit::extvals::DistributionPointName::FullName(g)) =
                    p.distribution_point
                {
                    names(g);
                }
            }
        }
        AuthorityInfoAccess(a) => {
            let _ = a.iter().count();
        }
        _ => {}
    }
}

fn names(g: x509kit::GeneralNames<'_>) {
    for n in g.iter() {
        if let x509kit::GeneralName::DirectoryName(d) = n {
            let _ = Rfc4514(d).to_string();
        }
    }
}

fn no_panic(label: &str, der: &[u8]) -> usize {
    catch_unwind(AssertUnwindSafe(|| exercise(der))).unwrap_or_else(|_| panic!("panic: {label}"))
}

fn seeds() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        ("ec_full", fixture("ec_full.der")),
        ("rfc5280_c1", fixture("rfc5280_c1.der")),
        ("ed25519", fixture("ed25519.der")),
        ("rsa1024", fixture("rsa1024.der")),
        ("multi", fixture("multi2.der")),
        ("utf8", fixture("utf8.der")),
        (
            "built",
            Cert::default()
                .extensions(&[extension(
                    oids::BASIC_CONSTRAINTS,
                    true,
                    &seq(&[&boolean(true)]),
                )])
                .build(),
        ),
    ]
}

#[test]
fn truncating_at_every_length_never_panics_and_never_reads() {
    for (label, der) in seeds() {
        assert!(no_panic(label, &der) > 0, "{label} must read whole");
        for n in 0..der.len() {
            let walked = no_panic(label, &der[..n]);
            assert_eq!(walked, 0, "{label}: a prefix of {n} octets was read");
        }
    }
}

#[test]
fn flipping_every_bit_never_panics() {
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
    // Some flips land in the signature or a free-form value and the certificate still reads; most do not.
    assert!(
        accepted > 0 && accepted < 2 * total,
        "{accepted} of {total}"
    );
}

#[test]
fn random_mutations_never_panic() {
    // xorshift64*, fixed seed: the same mutants on every run.
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = move || {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        state.wrapping_mul(0x2545_F491_4F6C_DD1D)
    };
    let seeds = seeds();
    for round in 0..40_000u32 {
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
fn depth_bombs_in_the_certificate_are_refused_on_a_small_stack() {
    run_on_small_stack(|| {
        for depth in [10usize, 31, 32, 33, 64, 500, 5_000] {
            // Nested in the issuer, in the subject public key parameters, in an extension value, in the
            // outermost position, and with indefinite lengths.
            let bomb = nest(depth, &null());
            let cases = [
                Cert {
                    issuer: bomb.clone(),
                    ..Cert::default()
                }
                .build(),
                Cert {
                    spki: seq(&[&seq(&[&oid(oids::ID_EC_PUBLIC_KEY), &bomb]), &bits(0, &[1])]),
                    ..Cert::default()
                }
                .build(),
                Cert::default()
                    .extensions(&[extension(&[1, 2, 3, 4], false, &bomb)])
                    .build(),
                bomb.clone(),
            ];
            for der in cases {
                no_panic("depth bomb", &der);
            }
            let mut indef = Vec::new();
            for _ in 0..depth {
                indef.extend([0x30, 0x80]);
            }
            indef.extend([0x05, 0x00]);
            for _ in 0..depth {
                indef.extend([0, 0]);
            }
            no_panic("indefinite bomb", &indef);
        }
        // Past the depth limit (32 for the whole input, and for an extension value on its own) the extension is
        // unparsed and the certificate is still read; within it the extension is parsed.
        let first = |depth| {
            let der = Cert::default()
                .extensions(&[extension(&[1, 2, 3, 4], false, &nest(depth, &null()))])
                .build();
            let c = read_with(&der, &Policy::STRICT).unwrap();
            matches!(c.tbs.extensions.iter().next(), Some(Extension::Parsed(_)))
        };
        assert!(first(5));
        assert!(first(31));
        assert!(!first(40));
        // The outermost bomb: a certificate nested past the limit is an error.
        assert!(read_with(&nest(40, &null()), &Policy::STRICT).is_err());
        let mut indef = Vec::new();
        for _ in 0..50_000 {
            indef.extend([0x30, 0x80]);
        }
        no_panic("indefinite 50000", &indef);
    });
}

#[test]
fn a_certificate_with_a_huge_declared_length_does_not_allocate() {
    // The header claims 4 GiB of contents; berkit refuses it against the input length without reading.
    let mut der = vec![0x30, 0x84, 0xff, 0xff, 0xff, 0xff];
    der.extend([0u8; 16]);
    assert_eq!(no_panic("huge length", &der), 0);
    let mut der = vec![0x30, 0x88, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff];
    der.extend([0u8; 16]);
    assert_eq!(no_panic("huge length 2", &der), 0);
}

#[test]
fn many_names_and_many_extensions_stay_bounded() {
    // 5000 RDNs: the renderer prints 256 of them and says so; nothing is quadratic or allocated.
    let rdns: Vec<Vec<u8>> = (0..5000).map(|_| cn("x")).collect();
    let der = Cert {
        subject: name(&rdns),
        ..Cert::default()
    }
    .build();
    let c = read_with(&der, &Policy::STRICT).unwrap();
    let text = Rfc4514(c.tbs.subject).to_string();
    assert!(
        text.ends_with("<4744 more elided>"),
        "{}",
        &text[text.len() - 30..]
    );
    // 5000 extensions are over the default cap of 1024.
    let exts: Vec<Vec<u8>> = (0..5000u64)
        .map(|i| extension(&[1, 2, 3, 1000 + i], false, &null()))
        .collect();
    let der = Cert::default().extensions(&exts).build();
    assert!(read_with(&der, &Policy::STRICT).is_err());
}
