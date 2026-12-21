//! Round 12 second-reader probes. Each test here was written to fail on a real defect found in review (see
//! `docs/notes/review-round12.md`); a test that passes is kept only when it closes a gap the review found.

#![allow(clippy::pedantic)]

/// The reader's position is a `u64`; a seek to the end of the 2^64-octet output and a read must not panic.
#[cfg(feature = "blake3")]
#[test]
fn blake3_reader_at_the_end_of_the_output_does_not_overflow() {
    let h = cryptokit::blake3::Blake3::new();
    let mut r = h.finalize_xof();
    r.seek(u64::MAX);
    let mut out = [0u8; 1];
    r.fill(&mut out);
    // a second octet is past 2^64 - 1: the output is defined only for 2^64 octets, so the call must at least not abort
    let mut two = [0u8; 2];
    r.seek(u64::MAX);
    r.fill(&mut two);
}

// ---- crafted inputs to public APIs: nothing may panic ---------------------------------------------------------

#[cfg(all(feature = "ecc-binary", feature = "ecc"))]
macro_rules! probe_binary_curve {
    ($name:ident, $curve:ident) => {
        #[test]
        fn $name() {
            use cryptokit::$curve::{COMPRESSED_LEN, POINT_LEN, PublicKey, XY_LEN};
            // lengths around every parser, every first octet, all-zero and all-one bodies
            for len in 0..=(POINT_LEN + 2) {
                for first in [0u8, 1, 2, 3, 4, 5, 6, 7, 0x80, 0xff] {
                    for fill in [0u8, 1, 0xff, 0xaa] {
                        let mut v = vec![fill; len];
                        if !v.is_empty() {
                            v[0] = first;
                        }
                        let _ = PublicKey::from_sec1(&v);
                        let _ = PublicKey::from_sec1_compressed(&v);
                        let _ = PublicKey::from_sec1_uncompressed(&v);
                        let _ = PublicKey::from_xy(&v);
                    }
                }
            }
            // x = 0, both tilde octets: the point (0, sqrt b) has order 2 and is not a public key
            for tag in [2u8, 3] {
                let mut v = vec![0u8; COMPRESSED_LEN];
                v[0] = tag;
                assert!(PublicKey::from_sec1_compressed(&v).is_err());
            }
            let _ = XY_LEN;
            // ECDSA with the identity of a signature
            let g = cryptokit::$curve::SecretKey::from_bytes(&{
                let mut d = vec![0u8; cryptokit::$curve::SCALAR_LEN];
                *d.last_mut().unwrap() = 7;
                d
            })
            .unwrap()
            .public_key();
            for len in 0..(2 * cryptokit::$curve::SCALAR_LEN + 3) {
                for fill in [0u8, 1, 0xff] {
                    let sig = vec![fill; len];
                    assert!(cryptokit::ecdsa::$curve::verify(&g, &[0x42; 32], &sig).is_err());
                    assert!(cryptokit::ecdsa::$curve::verify_der(&g, &[0x42; 32], &sig).is_err());
                    let _ = cryptokit::ecdsa::$curve::encode_der(&sig);
                }
            }
            // crafted DER
            for der in [
                &[0x30u8][..],
                &[0x30, 0x81],
                &[0x30, 0x81, 0x80],
                &[0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x00],
                &[0x30, 0x06, 0x02, 0xff, 0x00, 0x02, 0x01, 0x00],
                &[0x30, 0x04, 0x02, 0x00, 0x02, 0x00],
                &[0x30, 0x80, 0x02, 0x80],
                &[0x30, 0x05, 0x02, 0x01, 0x01, 0x02, 0x80],
            ] {
                assert!(cryptokit::ecdsa::$curve::verify_der(&g, &[1; 32], der).is_err());
            }
            // digests of every length
            let sig = cryptokit::ecdsa::$curve::sign_with_nonce(
                &cryptokit::$curve::SecretKey::from_bytes(&{
                    let mut d = vec![0u8; cryptokit::$curve::SCALAR_LEN];
                    *d.last_mut().unwrap() = 7;
                    d
                })
                .unwrap(),
                &[0u8; 20],
                &{
                    let mut k = vec![0u8; cryptokit::$curve::SCALAR_LEN];
                    *k.last_mut().unwrap() = 9;
                    k
                },
            )
            .unwrap();
            for dl in [0usize, 1, 20, 31, 32, 33, 64, 65, 200] {
                let _ = cryptokit::ecdsa::$curve::verify(&g, &vec![0xee; dl], &sig);
            }
        }
    };
}
#[cfg(all(feature = "ecc-binary", feature = "ecc"))]
probe_binary_curve!(binary_k233_crafted, sectk233);
#[cfg(all(feature = "ecc-binary", feature = "ecc"))]
probe_binary_curve!(binary_k283_crafted, sectk283);
#[cfg(all(feature = "ecc-binary", feature = "ecc"))]
probe_binary_curve!(binary_k409_crafted, sectk409);
#[cfg(all(feature = "ecc-binary", feature = "ecc"))]
probe_binary_curve!(binary_k571_crafted, sectk571);
#[cfg(all(feature = "ecc-binary", feature = "ecc"))]
probe_binary_curve!(binary_b233_crafted, sectb233);
#[cfg(all(feature = "ecc-binary", feature = "ecc"))]
probe_binary_curve!(binary_b283_crafted, sectb283);
#[cfg(all(feature = "ecc-binary", feature = "ecc"))]
probe_binary_curve!(binary_b409_crafted, sectb409);
#[cfg(all(feature = "ecc-binary", feature = "ecc"))]
probe_binary_curve!(binary_b571_crafted, sectb571);
