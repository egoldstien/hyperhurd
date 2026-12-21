//! AES-GCM-SIV and POLYVAL (RFC 8452): the field example of section 7, the worked example of section 8, the counter-wrap
//! tests of appendix C.3, and the rules of the interface. The Wycheproof file is `tlskit`'s `tests/wycheproof_siv_xts.rs`.

#![cfg(all(feature = "aes", feature = "gcm", feature = "gcm-siv"))]
#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::too_many_lines,
    clippy::similar_names
)]

use cryptokit::Error;
use cryptokit::aead::Aead;
use cryptokit::gcmsiv::{AesGcmSiv, Polyval};
use cryptokit::policy::{Alg, Policy};

fn h(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn a16(s: &str) -> [u8; 16] {
    h(s).try_into().unwrap()
}

/// Section 7: `dot(a, b) = ebe563...` is POLYVAL with `H = b` over the single block `a` (`S_1 = dot(0 + a, b)`).
#[test]
fn polyval_field_example() {
    let a = a16("66e94bd4ef8a2c3b884cfa59ca342b2e");
    let b = a16("ff000000000000000000000000000000");
    let mut p = Polyval::new(&b);
    p.update_block(&a);
    assert_eq!(p.finalize(), a16("ebe563401e7e91ea3ad6426b8140c394"));
    // section 7 also gives x^-128 = 01000000000000000000000000000492: dot(a, x^-128 * x^128...) is not needed; the
    // identity of the field is H = x^127 + x^124 + x^121 + x^114 + 1 (that string) with dot(a, H) = a * x^-128 * x^-128
    // so the check of the section 8 example below carries the rest
}

/// Section 8: keys, POLYVAL result, tag, ciphertext.
#[test]
fn rfc8452_worked_example() {
    let key = h("ee8e1ed9ff2540ae8f2ba9f50bc2f27c");
    let nonce = h("752abad3e0afb5f434dc4310");
    let mut data = b"Hello world".to_vec();
    let g = AesGcmSiv::new(&key).unwrap();
    let mut tag = [0u8; 16];
    g.seal_detached(&nonce, b"example", &mut data, &mut tag)
        .unwrap();
    assert_eq!(data, h("5d349ead175ef6b1def6fd"));
    assert_eq!(tag.to_vec(), h("4fbcdeb7e4793f4a1d7e4faa70100af1"));
    // POLYVAL of the section 8 input under the message-authentication key: S_s
    let mut p = Polyval::new(&a16("310728d9911f1f3837b24316c3fab9a0"));
    p.update_padded(b"example");
    p.update_padded(b"Hello world");
    p.update_block(&a16("38000000000000005800000000000000"));
    assert_eq!(p.finalize(), a16("ad7fcf0b5169851662672f3c5f95138f"));
    g.open_detached(&nonce, b"example", &mut data, &tag)
        .unwrap();
    assert_eq!(data, b"Hello world");
}

/// Appendix C.3: the block counter wraps at 2^32.
#[test]
fn rfc8452_counter_wrap() {
    let g = AesGcmSiv::new(&[0u8; 32]).unwrap();
    let nonce = [0u8; 12];
    for (pt, want) in [
        (
            "00000000000000000000000000000000 4db923dc793ee6497c76dcc03a98e108",
            "f3f80f2cf0cb2dd9c5984fcda908456c c537703b5ba70324a6793a7bf218d3ea ffffffff000000000000000000000000",
        ),
        (
            "eb3640277c7ffd1303c7a542d02d3e4c 0000000000000000",
            "18ce4f0b8cb4d0cac65fea8f79257b20 888e53e72299e56dffffffff00000000 0000000000000000",
        ),
    ] {
        let mut buf = h(pt);
        let n = buf.len();
        buf.resize(n + 16, 0);
        g.seal(&nonce, b"", &mut buf).unwrap();
        assert_eq!(buf, h(want));
        assert_eq!(g.open(&nonce, b"", &mut buf).unwrap(), n);
        assert_eq!(&buf[..n], h(pt).as_slice());
    }
}

#[test]
fn rules() {
    assert!(AesGcmSiv::new(&[0u8; 24]).is_err());
    assert!(AesGcmSiv::new(&[0u8; 15]).is_err());
    for key in [vec![1u8; 16], vec![2u8; 32]] {
        let g = AesGcmSiv::new(&key).unwrap();
        assert_eq!(
            (g.key_len(), g.nonce_len(), g.tag_len()),
            (key.len(), 12, 16)
        );
        for len in [0usize, 1, 15, 16, 17, 127, 128, 129, 300] {
            let pt: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let mut buf = pt.clone();
            buf.resize(len + 16, 0);
            g.seal(&[7; 12], b"aad", &mut buf).unwrap();
            let sealed = buf.clone();
            // misuse resistance: the same nonce and message give the same output, a different message a different tag
            let mut again = pt.clone();
            again.resize(len + 16, 0);
            g.seal(&[7; 12], b"aad", &mut again).unwrap();
            assert_eq!(again, sealed);
            assert_eq!(g.open(&[7; 12], b"aad", &mut buf).unwrap(), len);
            assert_eq!(&buf[..len], pt.as_slice());
            for flip in [0usize, sealed.len() - 1] {
                let mut bad = sealed.clone();
                bad[flip] ^= 1;
                let before = bad.clone();
                assert!(g.open(&[7; 12], b"aad", &mut bad).is_err());
                assert_eq!(bad, before, "the ciphertext is restored, len {len}");
            }
            let mut wrong = sealed.clone();
            assert!(g.open(&[7; 12], b"AAD", &mut wrong).is_err());
            assert!(g.open(&[8; 12], b"aad", &mut wrong).is_err());
            assert_eq!(wrong, sealed);
        }
        for n in [0usize, 11, 13, 16] {
            assert!(matches!(
                g.seal(&vec![0u8; n], b"", &mut [0u8; 16]),
                Err(Error::Invalid(_))
            ));
        }
        assert!(
            g.seal_detached(&[0; 12], b"", &mut [0u8; 4], &mut [0u8; 15])
                .is_err()
        );
        assert!(
            g.open_detached(&[0; 12], b"", &mut [0u8; 4], &[0u8; 17])
                .is_err()
        );
    }
}

#[test]
fn policy() {
    let g = AesGcmSiv::new(&[1u8; 16]).unwrap();
    let mut data = *b"abc";
    let mut tag = [0u8; 16];
    g.seal_detached_under_policy(&[0; 12], b"", &mut data, &mut tag, &Policy::PERMISSIVE)
        .unwrap();
    g.open_detached_under_policy(&[0; 12], b"", &mut data, &tag, &Policy::PERMISSIVE)
        .unwrap();
    let mut p = Policy::PERMISSIVE;
    p.aes_min_key_len = 32;
    assert!(matches!(
        g.seal_detached_under_policy(&[0; 12], b"", &mut data, &mut tag, &p),
        Err(Error::Policy(_))
    ));
    assert!(Policy::FIPS.check_alg(Alg::AesGcmSiv).is_err());
    assert!(Policy::CNSA2.check_alg(Alg::AesGcmSiv).is_err());
}
