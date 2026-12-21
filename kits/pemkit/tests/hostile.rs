//! Hostile input: truncation, bit flips, damaged PEM, depth bombs and crafted lengths, all under `catch_unwind`.
//! Nothing may panic or hang, and a strict prefix of a key is never accepted as one.

// Test code: narrowing casts on small test values and format arguments kept readable.
#![allow(clippy::pedantic)]

mod support;

use pemkit::key::{self, Options};
use pemkit::pem::{self, Mode};
use pemkit::spki;
use pemkit::{Encoding, PemError};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, Instant};
use support::*;

const ENCODINGS: [Encoding; 2] = [Encoding::Der, Encoding::Ber];

fn quiet<R>(what: &str, f: impl FnOnce() -> R) -> R {
    let start = Instant::now();
    let r = catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| panic!("panic on {what}"));
    assert!(
        start.elapsed() < Duration::from_secs(10),
        "{what} took {:?}",
        start.elapsed()
    );
    r
}

/// Run every loader on `data`; returns true if any accepted it.
fn all_loaders(what: &str, data: &[u8]) -> bool {
    let mut accepted = false;
    for enc in ENCODINGS {
        quiet(what, || {
            accepted |= key::parse_pkcs8(data, enc).is_ok();
            accepted |= key::parse_rsa_pkcs1(data, enc).is_ok();
            accepted |= key::parse_ec_sec1(data, enc, None).is_ok();
            accepted |= key::parse_ec_sec1(data, enc, Some(OID_P256)).is_ok();
            accepted |= spki::parse_der(data, enc).is_ok();
            accepted |= spki::parse_rsa_public(data, enc).is_ok();
        });
    }
    accepted
}

fn key_files() -> Vec<(&'static str, &'static str)> {
    vec![
        ("rsa pk8", RSA_PK8),
        ("rsa pk1", RSA_PK1),
        ("p256 pk8", P256_PK8),
        ("p256 sec1", P256_SEC1),
        ("p384 pk8", P384_PK8),
        ("p384 sec1", P384_SEC1),
        ("p521 pk8", P521_PK8),
        ("p521 sec1", P521_SEC1),
        ("fig 12", RFC7468_FIG12),
        ("ed25519 pk8", ED25519_PK8),
        ("x25519 pk8", X25519_PK8),
        ("ed448 pk8", ED448_PK8),
        ("x448 pk8", X448_PK8),
        ("rfc 8410 ed25519", RFC8410_ED25519),
        ("rfc 8410 ed25519 with public", RFC8410_ED25519_WITH_PUBLIC),
    ]
}

/// The public key files: every one is a block `spki::parse_pem` reads.
fn public_files() -> Vec<(&'static str, &'static str)> {
    vec![
        ("rsa spki", RSA_SPKI),
        ("rsa bare", RSA_PK1_PUB),
        ("p256 spki", P256_SPKI),
        ("p384 spki", P384_SPKI),
        ("p521 spki", P521_SPKI),
        ("ed25519 spki", ED25519_SPKI),
        ("x25519 spki", X25519_SPKI),
        ("ed448 spki", ED448_SPKI),
        ("x448 spki", X448_SPKI),
        ("fig 15", RFC7468_FIG15),
        ("rfc 8410 ed25519 public", RFC8410_ED25519_PUBLIC),
    ]
}

#[test]
fn every_prefix_of_every_key_is_refused_without_a_panic() {
    for (name, text) in key_files() {
        let der = data_of(text);
        for cut in 0..der.len() {
            assert!(
                !all_loaders(&format!("{name} der[..{cut}]"), &der[..cut]),
                "{name} prefix {cut} accepted"
            );
        }
        let body_end = text.trim_end().len();
        for cut in 0..body_end {
            let prefix = &text[..cut];
            let r = quiet("pem prefix", || key::parse_pem(prefix, Options::default()));
            assert!(r.is_err(), "{name}: text prefix {cut} accepted");
            quiet("pem prefix lenient", || {
                pem::parse_all_with(prefix, Mode::Lenient).is_ok()
            });
        }
    }
}

#[test]
fn every_single_bit_flip_of_every_key_is_survived() {
    for (name, text) in key_files() {
        let der = data_of(text);
        for byte in 0..der.len() {
            for bit in 0..8 {
                let mut d = der.clone();
                d[byte] ^= 1 << bit;
                all_loaders(&format!("{name} flip {byte}.{bit}"), &d);
            }
        }
    }
}

#[test]
fn damaged_pem_text_is_survived() {
    for (name, text) in key_files() {
        let bytes = text.as_bytes();
        // Every byte replaced by a handful of troublesome values; the text stays valid UTF-8 only if ASCII.
        for at in 0..bytes.len() {
            for rep in [b' ', b'\n', b'\r', b'-', b'=', b':', b'A', 0x7f_u8] {
                let mut b = bytes.to_vec();
                b[at] = rep;
                let damaged = String::from_utf8(b).unwrap();
                quiet(&format!("{name} at {at}"), || {
                    let _ = key::parse_pem(&damaged, Options::default());
                    let _ = pem::parse_all_with(&damaged, Mode::Lenient);
                });
            }
        }
    }
}

fn nest(tag: u8, depth: usize, inner: &[u8]) -> Vec<u8> {
    let mut d = inner.to_vec();
    for _ in 0..depth {
        d = tlv(tag, &d);
    }
    d
}

#[test]
fn depth_bombs_from_one_to_five_thousand_levels() {
    for depth in (1..=40).chain([64, 100, 200, 511, 512, 513, 1000, 3000, 5000]) {
        // Definite nesting, as the whole input and as a field inside a plausible key.
        let bomb = nest(0x30, depth, &[]);
        assert!(!all_loaders(&format!("definite {depth}"), &bomb));
        let inside = seq(&[&int(&[0]), &alg_rsa(), &octets(&bomb)]);
        assert!(!all_loaders(&format!("inside {depth}"), &inside));
        let in_ec = seq(&[&int(&[1]), &octets(&[1; 32]), &tlv(0xa0, &bomb)]);
        assert!(!all_loaders(&format!("in ec {depth}"), &in_ec));
        // Indefinite nesting: 30 80 30 80 ...
        let mut ind = Vec::new();
        for _ in 0..depth {
            ind.extend_from_slice(&[0x30, 0x80]);
        }
        for _ in 0..depth {
            ind.extend_from_slice(&[0, 0]);
        }
        assert!(!all_loaders(&format!("indefinite {depth}"), &ind));
        // Never closed.
        let open: Vec<u8> = (0..depth).flat_map(|_| [0x30, 0x80]).collect();
        assert!(!all_loaders(&format!("open {depth}"), &open));
        // Constructed OCTET STRING bombs (BER flattening).
        let oct = nest(0x24, depth, &octets(&[1]));
        let k = seq(&[&int(&[0]), &alg_rsa(), &oct]);
        assert!(!all_loaders(&format!("octet bomb {depth}"), &k));
    }
}

#[test]
fn crafted_length_fields() {
    let cases: Vec<Vec<u8>> = vec![
        vec![0x30, 0x84, 0xff, 0xff, 0xff, 0xff],
        vec![0x30, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        vec![0x30, 0x89, 1, 0, 0, 0, 0, 0, 0, 0, 0],
        vec![0x30, 0xff],
        vec![0x30, 0x80],
        vec![0x30, 0x80, 0x00],
        vec![0x30, 0x05, 0x02],
        vec![0x30, 0x7f],
        vec![0x04, 0x80, 0x00, 0x00],
        vec![
            0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f, 0x00,
        ],
        vec![0x30, 0x03, 0x02, 0x01],
        vec![0x30, 0x82, 0xff, 0xff, 0x00],
        vec![],
        vec![0x00],
        vec![0x00, 0x00],
    ];
    for c in cases {
        assert!(!all_loaders(&format!("{c:02x?}"), &c));
    }
}

#[test]
fn well_framed_inputs_of_every_shape_are_refused_without_a_panic() {
    let pool: Vec<Vec<u8>> = vec![
        int(&[0]),
        int(&[1]),
        int(&[2]),
        int(&[0xff, 0xff]),
        tlv(0x02, &[0x80]),
        octets(&[]),
        octets(&[1; 32]),
        oid(OID_RSA),
        oid(OID_EC),
        oid(OID_P256),
        null(),
        bits(&[4; 65]),
        bits(&[]),
        tlv(0x03, &[]),
        tlv(0xa0, &[]),
        tlv(0xa0, &oid(OID_P256)),
        tlv(0xa1, &bits(&[4; 65])),
        tlv(0x81, &[0, 1]),
        seq(&[]),
        seq(&[&oid(OID_RSA), &null()]),
        seq(&[&oid(OID_EC), &oid(OID_P256)]),
        tlv(0x31, &[]),
        tlv(0x24, &octets(&[1])),
        tlv(0x23, &[]),
    ];
    let mut tried = 0usize;
    let mut check = |parts: &[&Vec<u8>]| {
        let refs: Vec<&[u8]> = parts.iter().map(|p| p.as_slice()).collect();
        let d = seq(&refs);
        all_loaders("shape", &d);
        // The same wrapped as the private key inside a PKCS #8 shell.
        let k = pkcs8_der(0, &alg_ec(OID_P256), &d, &[]);
        all_loaders("shape in pkcs8", &k);
        tried += 1;
    };
    for a in &pool {
        check(&[a]);
        for b in &pool {
            check(&[a, b]);
            for c in &pool {
                check(&[a, b, c]);
            }
        }
    }
    check(&[]);
    assert!(tried > 14_000);
}

#[test]
fn pathological_pem_shapes() {
    let shapes: Vec<(&str, String)> = vec![
        ("a million line ends", "\n".repeat(1_000_000)),
        ("a million CRs", "\r".repeat(1_000_000)),
        ("a million CRLF", "\r\n".repeat(500_000)),
        (
            "ten thousand BEGIN lines",
            "-----BEGIN X-----\n".repeat(10_000),
        ),
        (
            "ten thousand blocks",
            "-----BEGIN X-----\nQUJD\n-----END X-----\n".repeat(4_096),
        ),
        (
            "a megabyte line",
            format!(
                "-----BEGIN X-----\n{}\n-----END X-----\n",
                "A".repeat(1 << 20)
            ),
        ),
        (
            "a hundred thousand short lines",
            format!(
                "-----BEGIN X-----\n{}-----END X-----\n",
                "QUJD\n".repeat(100_000)
            ),
        ),
        (
            "a very long label",
            format!(
                "-----BEGIN {}-----\nQUJD\n-----END {}-----\n",
                "A".repeat(100_000),
                "A".repeat(100_000)
            ),
        ),
        ("many END lines", "-----END X-----\n".repeat(100_000)),
        (
            "only boundaries",
            "-----BEGIN -----\n-----END -----\n".repeat(1000),
        ),
        ("colons everywhere", ":".repeat(100_000)),
        (
            "non-ASCII",
            "-----BEGIN \u{e9}-----\nQUJD\n-----END \u{e9}-----\n".to_owned(),
        ),
        (
            "NUL bytes",
            "-----BEGIN X-----\nQU\0JD\n-----END X-----\n".to_owned(),
        ),
    ];
    for (name, text) in shapes {
        quiet(name, || {
            let _ = pem::parse_all(&text);
            let _ = pem::parse_all_with(&text, Mode::Lenient);
            let _ = key::parse_pem(&text, Options::default());
        });
    }
    // Specific refusals among them.
    assert_eq!(
        pem::parse_all(&"\n".repeat(1_000_000)),
        Err(PemError::NoBlock)
    );
    assert!(matches!(
        pem::parse_all(&"-----BEGIN X-----\n".repeat(10_000)),
        Err(PemError::BadBase64)
    ));
    assert_eq!(
        pem::parse_all("-----BEGIN \u{e9}-----\nQUJD\n-----END \u{e9}-----\n"),
        Err(PemError::BadLabel)
    );
    assert_eq!(
        pem::parse_all(&"-----BEGIN X-----\nQUJD\n-----END X-----\n".repeat(4_096))
            .map(|v| v.len()),
        Ok(4_096)
    );
}

#[test]
fn random_ascii_text_is_survived() {
    // A xorshift stream of mostly PEM-ish characters.
    let mut x = 0x9e37_79b9_7f4a_7c15_u64;
    let alphabet: Vec<char> = "-----BEGIN END A=\n\r\t:+/QUJD".chars().collect();
    for round in 0..2000 {
        let len = (x % 300) as usize;
        let mut s = String::new();
        for _ in 0..len {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            s.push(alphabet[(x % alphabet.len() as u64) as usize]);
        }
        quiet(&format!("random {round}"), || {
            let _ = pem::parse_all(&s);
            let _ = pem::parse_all_with(&s, Mode::Lenient);
            let _ = key::parse_pem(&s, Options::default());
        });
    }
}

#[test]
fn every_prefix_and_bit_flip_and_damaged_text_of_every_public_key_is_survived() {
    for (name, text) in public_files() {
        let der = data_of(text);
        for cut in 0..der.len() {
            assert!(
                !all_loaders(&format!("{name} der[..{cut}]"), &der[..cut]),
                "{name} prefix {cut} accepted"
            );
        }
        // The whole DER is accepted by one of the two loaders, in both encodings.
        assert!(all_loaders(name, &der), "{name}");
        let body_end = text.trim_end().len();
        for cut in 0..body_end {
            let prefix = &text[..cut];
            let r = quiet("public pem prefix", || {
                spki::parse_pem(prefix, Options::default())
            });
            assert!(r.is_err(), "{name}: text prefix {cut} accepted");
        }
        for byte in 0..der.len() {
            for bit in 0..8 {
                let mut d = der.clone();
                d[byte] ^= 1 << bit;
                all_loaders(&format!("{name} flip {byte}.{bit}"), &d);
            }
        }
        let bytes = text.as_bytes();
        for at in 0..bytes.len() {
            for rep in [b' ', b'\n', b'\r', b'-', b'=', b':', b'A', 0x7f_u8] {
                let mut b = bytes.to_vec();
                b[at] = rep;
                let damaged = String::from_utf8(b).unwrap();
                quiet(&format!("{name} at {at}"), || {
                    for enc in ENCODINGS {
                        let opts = Options {
                            encoding: enc,
                            ..Options::default()
                        };
                        let _ = spki::parse_pem(&damaged, opts);
                        let _ = spki::parse_pem_all(&damaged, opts);
                    }
                });
            }
        }
    }
}

#[test]
fn curve_and_public_key_parsers_survive_depth_bombs_shapes_and_lengths() {
    let ed = seq(&[&oid(pemkit::oids::ID_ED25519)]);
    let x448 = seq(&[&oid(pemkit::oids::ID_X448)]);
    // Depth bombs inside the privateKey of an RFC 8410 package, inside its publicKey position and as an SPKI.
    for depth in (1..=40).chain([100, 511, 512, 513, 1000, 5000]) {
        let bomb = nest(0x30, depth, &[]);
        let obomb = nest(0x24, depth, &octets(&[1; 32]));
        let abomb = nest(0xa0, depth, &octets(&[1; 32]));
        for d in [&bomb, &obomb, &abomb] {
            for alg in [&ed, &x448] {
                // The bomb as the privateKey contents (never a 32 or 56 octet CurvePrivateKey), as the bytes of a
                // primitive OCTET STRING in it, and as the publicKey.
                for inner in [octets(d), d.clone()] {
                    if std::ptr::eq(d, &obomb) && inner == *d {
                        continue; // checked exactly below
                    }
                    let k = seq(&[&int(&[0]), alg, &octets(&inner)]);
                    let accepted = all_loaders(&format!("curve bomb {depth}"), &k);
                    // `octets(d)` is a plain key, and for some depths exactly as long as the algorithm's key
                    // (32 octets of nesting at depth 16 for Ed25519, 56 at depth 11 for X448).
                    let key_len = if std::ptr::eq(alg, &ed) { 32 } else { 56 };
                    let a_plain_key_of_the_right_length = inner != *d && d.len() == key_len;
                    assert!(!accepted || a_plain_key_of_the_right_length, "bomb {depth}");
                }
                let k2 = seq(&[&int(&[1]), alg, &octets(&octets(&[1; 32])), &tlv(0x81, d)]);
                assert!(!all_loaders(&format!("curve public bomb {depth}"), &k2));
            }
            // As the parameters of an SPKI any element is allowed, so a shallow bomb is accepted; the nesting
            // bound refuses a deep one. As the key it is never a BIT STRING.
            let s = seq(&[&seq(&[&oid(OID_RSA), d]), &bits(&[1])]);
            let accepted = all_loaders(&format!("spki params bomb {depth}"), &s);
            if depth > 40 {
                assert!(!accepted, "spki params bomb {depth}");
            }
            let s = seq(&[&seq(&[&oid(OID_RSA), &null()]), d]);
            assert!(!all_loaders(&format!("spki key bomb {depth}"), &s));
        }
        // A constructed CurvePrivateKey (BER only) nests at most 8 constructed levels: here `depth` levels around 32 octets.
        let k = seq(&[&int(&[0]), &ed, &octets(&obomb)]);
        let ber = quiet("obomb", || key::parse_pkcs8(&k, Encoding::Ber)).is_ok();
        assert_eq!(
            ber,
            depth <= 8,
            "constructed CurvePrivateKey, depth {depth}"
        );
        assert!(quiet("obomb der", || key::parse_pkcs8(&k, Encoding::Der)).is_err());
        // Indefinite nesting in place of the SPKI and of the algorithm.
        let ind: Vec<u8> = (0..depth).flat_map(|_| [0x30, 0x80]).collect();
        assert!(!all_loaders(&format!("open {depth}"), &ind));
    }
    // Crafted length fields as the key of an SPKI and of a package.
    let lens: [&[u8]; 6] = [
        &[0x03, 0x84, 0xff, 0xff, 0xff, 0xff],
        &[0x03, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        &[0x04, 0x80],
        &[0x03, 0x82, 0xff, 0xff, 0x00],
        &[0x03, 0xff],
        &[0x03, 0x05, 0x00],
    ];
    for l in lens {
        let s = [seq(&[&oid(OID_RSA), &null()]), l.to_vec()].concat();
        let s = tlv(0x30, &s);
        assert!(!all_loaders("spki crafted", &s));
        let k = [int(&[0]), ed.clone(), l.to_vec()].concat();
        assert!(!all_loaders("curve crafted", &tlv(0x30, &k)));
    }
    // Well framed pieces in every position of an RFC 8410 package (versions 0 and 1, with and without a tail).
    let pool: Vec<Vec<u8>> = vec![
        octets(&[]),
        octets(&[1; 31]),
        octets(&[1; 32]),
        octets(&[1; 33]),
        octets(&octets(&[1; 32])),
        octets(&octets(&[1; 56])),
        octets(&octets(&[1; 57])),
        octets(&[octets(&[1; 32]), vec![0]].concat()),
        tlv(0x24, &octets(&octets(&[1; 32]))),
        int(&[0]),
        null(),
        bits(&[1; 32]),
        bits(&[]),
        tlv(0x81, &[0; 33]),
        tlv(0x81, &[1; 33]),
        tlv(0x81, &[0; 32]),
        tlv(0x81, &[]),
        tlv(0xa0, &[]),
        tlv(0xa0, &seq(&[])),
        tlv(0xa1, &bits(&[1; 32])),
        seq(&[]),
        seq(&[&oid(pemkit::oids::ID_ED25519)]),
        seq(&[&oid(pemkit::oids::ID_ED448), &null()]),
    ];
    let mut tried = 0usize;
    for version in [0u8, 1, 2] {
        for alg in [&ed, &x448, &seq(&[&oid(pemkit::oids::ID_ED25519), &null()])] {
            for a in &pool {
                for b in std::iter::once(&Vec::new()).chain(pool.iter()) {
                    let k = seq(&[&int(&[version]), alg, a, b]);
                    all_loaders("curve shape", &k);
                    tried += 1;
                }
            }
        }
    }
    assert!(tried > 3_000);
    // SPKI-shaped combinations of the pool.
    for a in &pool {
        for b in &pool {
            all_loaders("spki shape", &seq(&[a, b]));
            all_loaders("spki shape 3", &seq(&[a, b, b]));
        }
    }
}
