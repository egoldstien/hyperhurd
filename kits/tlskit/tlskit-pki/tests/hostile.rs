//! Hostile input through the adapter's entry points: truncation at every length, bit flips, depth bombs, huge
//! lengths, damaged key PEM. Every entry point must return (an error or a value) without a panic, and without
//! work or memory beyond a bound. (The readers underneath have their own sweeps in pemkit and x509kit; this
//! file covers the adapter's code and the join.)

// Test code: narrowing casts on small test values and short names from the specifications.
#![allow(clippy::pedantic)]

mod support;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::time::{Duration, Instant};
use support::*;
use tlskit_pki::{key, spki, summary};

/// Run `f`; a panic fails the test with `what`, and so does taking two seconds.
fn quiet(what: &str, f: impl FnOnce()) {
    let t = Instant::now();
    if catch_unwind(AssertUnwindSafe(f)).is_err() {
        panic!("panic on {what}");
    }
    assert!(t.elapsed() < Duration::from_secs(2), "slow on {what}");
}

/// Every adapter entry point that takes a certificate.
fn certificate_readers(der: &[u8]) {
    let _ = summary::summarize(der);
    let _ = spki::spki_of_certificate(der);
    let _ = spki::spki_fingerprint_of_certificate(der);
    let _ = spki::public_key_of_certificate(der);
}

/// Every adapter entry point that takes a private key encoding (EC and cheap RSA failures only: see
/// `rsa_bit_flips_sampled`).
fn key_readers(der: &[u8]) {
    let _ = key::from_pkcs8_der(der);
    let _ = key::from_ec_sec1_der(der, None);
    let _ = key::from_ec_sec1_der(der, Some(tlskit_pki::key::Curve::P256));
}

#[test]
fn every_truncation_of_every_fixture_is_an_error_not_a_panic() {
    for pem_text in [
        RSA_CRT,
        P256_CRT,
        P384_CRT,
        P521_CRT,
        PSS256_CRT,
        RFC7468_FIG16,
    ] {
        let der = der_of(pem_text);
        for n in 0..der.len() {
            quiet(&format!("cert truncated to {n}"), || {
                certificate_readers(&der[..n])
            });
        }
        // Only the whole encoding can be a certificate: a strict prefix never is.
        for n in 0..der.len() {
            assert!(
                summary::summarize(&der[..n]).is_err(),
                "prefix {n} of {} accepted",
                der.len()
            );
        }
    }
    for pem_text in [
        RSA_PK8, RSA_PK1, P256_PK8, P256_SEC1, P384_PK8, P384_SEC1, P521_PK8, P521_SEC1,
        PSS256_PK8, P256_ENC,
    ] {
        let der = der_of(pem_text);
        for n in 0..der.len() {
            quiet(&format!("key truncated to {n}"), || {
                key_readers(&der[..n]);
                let _ = key::from_rsa_pkcs1_der(&der[..n]);
            });
            assert!(key::from_pkcs8_der(&der[..n]).is_err());
        }
    }
}

#[test]
fn every_single_bit_flip_in_the_certificates_and_ec_keys_is_survived() {
    let mut accepted_changed = 0usize;
    for pem_text in [P256_CRT, P384_CRT, RFC7468_FIG16] {
        let der = der_of(pem_text);
        for i in 0..der.len() {
            for bit in 0..8 {
                let mut m = der.clone();
                m[i] ^= 1 << bit;
                quiet(&format!("cert byte {i} bit {bit}"), || {
                    certificate_readers(&m)
                });
                if summary::summarize(&m).is_ok() {
                    accepted_changed += 1;
                }
            }
        }
    }
    // Most flips in the signature or key bytes still parse (nothing is verified): that is the point of a
    // display reader. The count only shows that the sweep ran over accepted inputs too.
    assert!(accepted_changed > 1000, "{accepted_changed}");
    for pem_text in [P256_PK8, P256_SEC1, P384_PK8, P384_SEC1] {
        let der = der_of(pem_text);
        for i in 0..der.len() {
            for bit in 0..8 {
                let mut m = der.clone();
                m[i] ^= 1 << bit;
                quiet(&format!("key byte {i} bit {bit}"), || key_readers(&m));
            }
        }
    }
}

#[test]
fn p521_and_rsa_pss_bit_flips_sampled() {
    // A P-521 point check or key derivation costs far more than P-256's in a debug build, so sample every 5th octet
    // with all eight bits instead of every octet.
    for pem_text in [P521_CRT, PSS256_CRT] {
        let der = der_of(pem_text);
        for i in (0..der.len()).step_by(5) {
            for bit in 0..8 {
                let mut m = der.clone();
                m[i] ^= 1 << bit;
                quiet(&format!("cert byte {i} bit {bit}"), || {
                    certificate_readers(&m)
                });
            }
        }
    }
    for pem_text in [P521_PK8, P521_SEC1] {
        let der = der_of(pem_text);
        for i in (0..der.len()).step_by(5) {
            for bit in 0..8 {
                let mut m = der.clone();
                m[i] ^= 1 << bit;
                quiet(&format!("key byte {i} bit {bit}"), || key_readers(&m));
            }
        }
    }
}

#[test]
fn rsa_bit_flips_sampled() {
    // A flipped RSA key that still parses costs a modular exponentiation in `check_pair`, so sample.
    for pem_text in [RSA_PK8, RSA_PK1, PSS256_PK8] {
        let der = der_of(pem_text);
        for i in (0..der.len()).step_by(13) {
            let mut m = der.clone();
            m[i] ^= 1 << (i % 8);
            let t = Instant::now();
            let r = catch_unwind(AssertUnwindSafe(|| {
                let _ = key::from_pkcs8_der(&m);
                let _ = key::from_rsa_pkcs1_der(&m);
            }));
            assert!(r.is_ok(), "panic at byte {i}");
            assert!(t.elapsed() < Duration::from_secs(10));
        }
    }
    let der = der_of(RSA_CRT);
    for i in (0..der.len()).step_by(3) {
        let mut m = der.clone();
        m[i] ^= 0x40;
        quiet(&format!("rsa cert byte {i}"), || certificate_readers(&m));
    }
}

/// `n` nested SEQUENCEs around an empty one, with long-form lengths computed from the inside out.
fn nested(n: usize) -> Vec<u8> {
    let mut cur = vec![0x30, 0x00];
    for _ in 0..n {
        let mut next = vec![0x30];
        let len = cur.len();
        if len < 128 {
            next.push(len as u8);
        } else {
            let be = len.to_be_bytes();
            let skip = be.iter().take_while(|&&b| b == 0).count();
            next.push(0x80 | (be.len() - skip) as u8);
            next.extend(&be[skip..]);
        }
        next.extend(cur);
        cur = next;
    }
    cur
}

#[test]
fn depth_bombs_are_refused_quickly_and_in_bounded_memory() {
    for n in [1, 8, 31, 32, 33, 100, 1000, 5000] {
        let der = nested(n);
        quiet(&format!("nesting {n}"), || {
            certificate_readers(&der);
            key_readers(&der);
            let _ = key::from_rsa_pkcs1_der(&der);
        });
    }
    // A certificate-shaped outer SEQUENCE around a deep tree.
    let bomb = nested(5000);
    let mut cert_like = vec![0x30, 0x82];
    let inner_len = 2 + bomb.len();
    cert_like.extend((inner_len as u16).to_be_bytes());
    cert_like.extend([0x30, 0x00]);
    cert_like.extend(&bomb);
    quiet("deep field", || {
        let _ = summary::summarize(&cert_like);
    });
    // Indefinite-length nesting (berkit's DER mode refuses the form outright).
    let indefinite: Vec<u8> = std::iter::repeat_n([0x30, 0x80], 5000).flatten().collect();
    quiet("indefinite nesting", || {
        certificate_readers(&indefinite);
        key_readers(&indefinite);
    });
}

#[test]
fn huge_and_malformed_lengths_are_refused() {
    let cases: Vec<Vec<u8>> = vec![
        vec![0x30, 0x84, 0xff, 0xff, 0xff, 0xff],
        vec![
            0x30, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00,
        ],
        vec![0x30, 0x89, 1, 0, 0, 0, 0, 0, 0, 0, 0],
        vec![0x30, 0xff],
        vec![0x30, 0x80],
        vec![0x30, 0x81, 0x05, 0x00],
        vec![0x30, 0x82, 0x00, 0x05, 0x00],
        vec![0x30, 0x7f],
        vec![
            0x1f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00,
        ],
        vec![0x30],
        vec![],
    ];
    for c in &cases {
        quiet(&format!("{c:02x?}"), || {
            certificate_readers(c);
            key_readers(c);
            let _ = key::from_rsa_pkcs1_der(c);
        });
        assert!(summary::summarize(c).is_err());
        assert!(key::from_pkcs8_der(c).is_err());
    }
    // A length that is valid only if the buffer were larger: SEQUENCE of 2^24 octets in 6 bytes.
    let mut big = vec![0x30, 0x83, 0x01, 0x00, 0x00];
    big.extend([0u8; 16]);
    quiet("big length", || certificate_readers(&big));
}

#[test]
fn damaged_key_pem_never_panics() {
    // The PEM and structure walks are pemkit's; this is the join `from_pem` makes (cheap EC keys only).
    for text in [P256_PK8, RFC7468_FIG12, RFC7468_FIG13, P256_ENC] {
        let bytes = text.as_bytes();
        for n in 0..bytes.len() {
            let t = String::from_utf8_lossy(&bytes[..n]).into_owned();
            quiet(&format!("pem truncated {n}"), || {
                let _ = key::from_pem(&t);
            });
        }
        for i in (0..bytes.len()).step_by(3) {
            for flip in [0x01u8, 0x20, 0x80] {
                let mut m = bytes.to_vec();
                m[i] ^= flip;
                let t = String::from_utf8_lossy(&m).into_owned();
                quiet(&format!("pem byte {i} ^ {flip:#x}"), || {
                    let _ = key::from_pem(&t);
                });
            }
        }
    }
}

#[test]
fn a_clean_certificate_survives_the_same_paths() {
    // Guards against the sweeps passing only because every input failed early.
    let der = der_of(P256_CRT);
    assert!(summary::summarize(&der).is_ok());
    assert!(spki::public_key_of_certificate(&der).is_ok());
    assert!(key::from_pkcs8_der(&der_of(P256_PK8)).is_ok());
    assert!(key::from_ec_sec1_der(&der_of(P256_SEC1), None).is_ok());
}

#[test]
fn spki_encodings_survive_truncation_and_flips() {
    // The SPKI is carried in a freshly framed certificate, so every damaged SPKI reaches the key code.
    for pem_text in [RSA_CRT, P256_CRT, P384_CRT] {
        let der = der_of(pem_text);
        let spki_der = spki::spki_of_certificate(&der).unwrap().to_vec();
        for n in 0..spki_der.len() {
            let carrier = cert_around(&spki_der[..n]);
            quiet("spki prefix", || certificate_readers(&carrier));
            assert!(spki::public_key_of_certificate(&carrier).is_err());
        }
        for i in 0..spki_der.len() {
            for bit in 0..8 {
                let mut m = spki_der.clone();
                m[i] ^= 1 << bit;
                let carrier = cert_around(&m);
                quiet("spki flip", || certificate_readers(&carrier));
            }
        }
    }
    // The undamaged carrier is accepted, so the sweep above is not all early failures.
    let der = der_of(RSA_CRT);
    let carrier = cert_around(spki::spki_of_certificate(&der).unwrap());
    assert!(spki::public_key_of_certificate(&carrier).is_ok());
}
