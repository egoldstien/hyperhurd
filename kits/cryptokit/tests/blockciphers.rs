//! The block ciphers added on the `BlockCipher` trait in round 8 (Camellia, ARIA, SEED, RC2, CAST-128, RC5, Kuznyechik,
//! Magma) and MGM: the published vectors of each specification, both directions, and the generic modes over them.
//! Sources are cited in `docs/sources.md` and `docs/vectors.md`.
#![allow(
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    clippy::items_after_statements,
    clippy::format_collect,
    clippy::useless_vec,
    clippy::unreadable_literal
)]

fn h(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// Encrypts `pt` and checks `ct`, decrypts `ct` and checks `pt`, for any 16-octet-block cipher.
#[allow(dead_code)]
fn check16<C: cryptokit::blockcipher::BlockCipher<Block = [u8; 16]>>(c: &C, pt: &str, ct: &str) {
    let (pt, ct) = (h(pt), h(ct));
    let mut b: [u8; 16] = pt.clone().try_into().unwrap();
    c.encrypt_block(&mut b);
    assert_eq!(b.to_vec(), ct, "encrypt");
    c.decrypt_block(&mut b);
    assert_eq!(b.to_vec(), pt, "decrypt");
}

#[allow(dead_code)]
fn check8<C: cryptokit::blockcipher::BlockCipher<Block = [u8; 8]>>(c: &C, pt: &str, ct: &str) {
    let (pt, ct) = (h(pt), h(ct));
    let mut b: [u8; 8] = pt.clone().try_into().unwrap();
    c.encrypt_block(&mut b);
    assert_eq!(b.to_vec(), ct, "encrypt");
    c.decrypt_block(&mut b);
    assert_eq!(b.to_vec(), pt, "decrypt");
}

#[cfg(feature = "camellia")]
mod camellia {
    use super::*;
    use cryptokit::camellia::Camellia;

    /// RFC 3713 appendix A: one plaintext under the 128-, 192- and 256-bit keys.
    #[test]
    fn rfc3713_appendix_a() {
        let pt = "0123456789abcdeffedcba9876543210";
        let k128 = "0123456789abcdeffedcba9876543210";
        let k192 = "0123456789abcdeffedcba98765432100011223344556677";
        let k256 = "0123456789abcdeffedcba987654321000112233445566778899aabbccddeeff";
        check16(
            &Camellia::new(&h(k128)).unwrap(),
            pt,
            "67673138549669730857065648eabe43",
        );
        check16(
            &Camellia::new(&h(k192)).unwrap(),
            pt,
            "b4993401b3e996f84ee5cee7d79b09b9",
        );
        check16(
            &Camellia::new(&h(k256)).unwrap(),
            pt,
            "9acc237dff16d76c20ef7c919e3a7509",
        );
    }

    #[test]
    fn key_lengths() {
        for n in 0..40 {
            assert_eq!(
                Camellia::new(&vec![1u8; n]).is_ok(),
                matches!(n, 16 | 24 | 32),
                "{n}"
            );
        }
    }
}

#[cfg(feature = "aria")]
mod aria {
    use super::*;
    use cryptokit::aria::Aria;

    /// RFC 5794 appendix A: one plaintext under the three key sizes.
    #[test]
    fn rfc5794_appendix_a() {
        let pt = "00112233445566778899aabbccddeeff";
        let k = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
        check16(
            &Aria::new(&h(&k[..32])).unwrap(),
            pt,
            "d718fbd6ab644c739da95f3be6451778",
        );
        check16(
            &Aria::new(&h(&k[..48])).unwrap(),
            pt,
            "26449c1805dbe7aa25a468ce263a9e79",
        );
        check16(
            &Aria::new(&h(k)).unwrap(),
            pt,
            "f92bd7c79fb72e2f2b8f80c1972d24fc",
        );
    }

    #[test]
    fn key_lengths() {
        for n in 0..40 {
            assert_eq!(Aria::new(&vec![1u8; n]).is_ok(), matches!(n, 16 | 24 | 32));
        }
    }
}

#[cfg(feature = "seed")]
mod seed {
    use super::*;
    use cryptokit::seed::Seed;

    /// RFC 4269 appendix B.1 to B.4: key, plaintext, ciphertext, both directions.
    #[test]
    fn rfc4269_appendix_b() {
        let v = [
            (
                "00000000000000000000000000000000",
                "000102030405060708090a0b0c0d0e0f",
                "5EBAC6E0054E166819AFF1CC6D346CDB",
            ),
            (
                "000102030405060708090a0b0c0d0e0f",
                "00000000000000000000000000000000",
                "C11F22F20140505084483597E4370F43",
            ),
            (
                "4706480851E61BE85D74BFB3FD956185",
                "83A2F8A288641FB9A4E9A5CC2F131C7D",
                "EE54D13EBCAE706D226BC3142CD40D4A",
            ),
            (
                "28DBC3BC49FFD87DCFA509B11D422BE7",
                "B41E6BE2EBA84A148E2EED84593C5EC7",
                "9B9B7BFCD1813CB95D0B3618F40F5122",
            ),
        ];
        for (k, p, c) in v {
            check16(&Seed::new(&h(k)).unwrap(), p, c);
        }
    }

    #[test]
    fn key_lengths() {
        for n in 0..40 {
            assert_eq!(Seed::new(&vec![1u8; n]).is_ok(), n == 16);
        }
        assert_eq!(cryptokit::seed::KEY_LEN, 16);
    }
}

#[cfg(feature = "kuznyechik")]
mod kuznyechik {
    use super::*;
    use cryptokit::kuznyechik::Kuznyechik;

    /// RFC 7801 sections 5.5 and 5.6: the test encryption and decryption.
    #[test]
    fn rfc7801_section_5_5() {
        let key = h("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef");
        check16(
            &Kuznyechik::new(&key).unwrap(),
            "1122334455667700ffeeddccbbaa9988",
            "7f679d90bebc24305a468d42b9d4edcd",
        );
    }

    #[test]
    fn key_lengths() {
        for n in 0..40 {
            assert_eq!(Kuznyechik::new(&vec![1u8; n]).is_ok(), n == 32);
        }
        assert_eq!(cryptokit::kuznyechik::KEY_LEN, 32);
    }
}

#[cfg(feature = "magma")]
mod magma {
    use super::*;
    use cryptokit::magma::Magma;

    /// RFC 8891 appendices A.4 and A.5: the test encryption and decryption.
    #[test]
    fn rfc8891_appendix_a() {
        let key = h("ffeeddccbbaa99887766554433221100f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff");
        check8(
            &Magma::new(&key).unwrap(),
            "fedcba9876543210",
            "4ee901e5c2d8ca3d",
        );
    }

    #[test]
    fn key_lengths() {
        for n in 0..40 {
            assert_eq!(Magma::new(&vec![1u8; n]).is_ok(), n == 32);
        }
        assert_eq!(cryptokit::magma::KEY_LEN, 32);
    }
}

#[cfg(all(feature = "mgm", feature = "kuznyechik", feature = "magma"))]
mod mgm {
    use super::*;
    use cryptokit::kuznyechik::Kuznyechik;
    use cryptokit::magma::Magma;
    use cryptokit::mgm::Mgm;

    /// RFC 9058 appendix A: the Kuznyechik examples (A.1.1, A.1.2) then the Magma ones (A.2.1, A.2.2).
    const VECTORS: [(&str, &str, &str, &str, &str, &str); 4] = [
        // RFC 9058 A.1.1. (Example 1)
        (
            "8899AABBCCDDEEFF0011223344556677FEDCBA98765432100123456789ABCDEF",
            "1122334455667700FFEEDDCCBBAA9988",
            "0202020202020202010101010101010104040404040404040303030303030303EA0505050505050505",
            "1122334455667700FFEEDDCCBBAA998800112233445566778899AABBCCEEFF0A112233445566778899AABBCCEEFF0A002233445566778899AABBCCEEFF0A0011AABBCC",
            "A9757B8147956E9055B8A33DE89F42FC8075D2212BF9FD5BD3F7069AADC16B39497AB15915A6BA85936B5D0EA9F6851CC60C14D4D3F883D0AB94420695C76DEB2C7552",
            "CF5D656F40C34F5C46E8BB0E29FCDB4C",
        ),
        // RFC 9058 A.1.2. (Example 2)
        (
            "99AABBCCDDEEFF0011223344556677FEDCBA98765432100123456789ABCDEF88",
            "1122334455667700FFEEDDCCBBAA9988",
            "01010101010101010101010101010101",
            "",
            "",
            "7901E9EA2085CD247ED249695F9F8A85",
        ),
        // RFC 9058 A.2.1. (Example 1)
        (
            "FFEEDDCCBBAA99887766554433221100F0F1F2F3F4F5F6F7F8F9FAFBFCFDFEFF",
            "12DEF06B3C130A59",
            "01010101010101010202020202020202030303030303030304040404040404040505050505050505EA",
            "FFEEDDCCBBAA998811223344556677008899AABBCCEEFF0A001122334455667799AABBCCEEFF0A001122334455667788AABBCCEEFF0A00112233445566778899AABBCC",
            "C795066C5F9EA03B85113342459185AE1F2E00D6BF2B785D940470B8BB9C8E7D9A5DD3731F7DDC70EC27CB0ACE6FA57670F65C646ABB75D547AA37C3BCB5C34E03BB9C",
            "A7928069AA10FD10",
        ),
        // RFC 9058 A.2.2. (Example 2)
        (
            "99AABBCCDDEEFF0011223344556677FEDCBA98765432100123456789ABCDEF88",
            "0077665544332211",
            "",
            "22334455667700FF",
            "6A95E1426B259D4E",
            "334EE270450BEC9E",
        ),
    ];

    fn run<C: cryptokit::blockcipher::BlockCipher>(
        m: &Mgm<C>,
        v: &(&str, &str, &str, &str, &str, &str),
    ) {
        let (_, icn, a, p, c, t) = (v.0, h(v.1), h(v.2), h(v.3), h(v.4), h(v.5));
        let mut buf = p.clone();
        let mut tag = vec![0u8; t.len()];
        m.seal_detached(&icn, &a, &mut buf, &mut tag).unwrap();
        assert_eq!(buf, c, "ciphertext");
        assert_eq!(tag, t, "tag");
        m.open_detached(&icn, &a, &mut buf, &tag).unwrap();
        assert_eq!(buf, p, "plaintext");
    }

    #[test]
    fn rfc9058_appendix_a() {
        for v in &VECTORS[..2] {
            run(&Mgm::new(Kuznyechik::new(&h(v.0)).unwrap()).unwrap(), v);
        }
        for v in &VECTORS[2..] {
            run(&Mgm::new(Magma::new(&h(v.0)).unwrap()).unwrap(), v);
        }
    }

    /// What the construction refuses, and that a refusal or a failed verification leaves the buffer as it was.
    #[test]
    fn rejections_and_tamper_detection() {
        use cryptokit::error::Error;
        let k = Kuznyechik::new(&[9u8; 32]).unwrap();
        let m = Mgm::new(&k).unwrap();
        let nonce = [1u8; 16];
        let (aad, pt) = ([2u8; 21], [3u8; 40]);
        let mut ct = pt;
        let mut tag = [0u8; 16];
        m.seal_detached(&nonce, &aad, &mut ct, &mut tag).unwrap();
        // every single-bit change of the nonce, the associated data, the ciphertext and the tag is refused, data untouched
        let try_open = |nonce: &[u8], aad: &[u8], data: &[u8], tag: &[u8]| {
            let mut d = data.to_vec();
            let r = m.open_detached(nonce, aad, &mut d, tag);
            if r.is_err() {
                assert_eq!(d, data, "a refusal must not touch the buffer");
            }
            r.is_ok()
        };
        assert!(try_open(&nonce, &aad, &ct, &tag));
        for i in 0..16 {
            let mut n = nonce;
            n[i] ^= 1 << (i % 7); // never the top bit: that is refused for another reason
            assert!(!try_open(&n, &aad, &ct, &tag), "nonce {i}");
            let mut t = tag;
            t[i] ^= 1 << (i % 8);
            assert!(!try_open(&nonce, &aad, &ct, &t), "tag {i}");
        }
        for i in 0..aad.len() {
            let mut a = aad;
            a[i] ^= 0x10;
            assert!(!try_open(&nonce, &a, &ct, &tag), "aad {i}");
        }
        for i in 0..ct.len() {
            let mut c = ct;
            c[i] ^= 0x01;
            assert!(!try_open(&nonce, &aad, &c, &tag), "ciphertext {i}");
        }
        // a truncated tag is the leading octets of the full tag, and is checked against exactly those
        for len in 4..=16 {
            let mut c = pt;
            let mut t = vec![0u8; len];
            m.seal_detached(&nonce, &aad, &mut c, &mut t).unwrap();
            assert_eq!(t, tag[..len]);
            assert!(try_open(&nonce, &aad, &c, &t));
            t[len - 1] ^= 1;
            assert!(!try_open(&nonce, &aad, &c, &t));
        }
        // the nonce: one block, top bit clear
        let mut buf = pt;
        let mut t = [0u8; 16];
        let mut bad = nonce;
        bad[0] = 0x80;
        assert!(matches!(
            m.seal_detached(&bad, &aad, &mut buf, &mut t),
            Err(Error::Invalid(_))
        ));
        bad[0] = 0x7f;
        assert!(m.seal_detached(&bad, &aad, &mut buf, &mut t).is_ok());
        buf = pt;
        for n in [0usize, 8, 15, 17] {
            assert!(
                m.seal_detached(&vec![1u8; n], &aad, &mut buf, &mut t)
                    .is_err()
            );
            assert_eq!(buf, pt, "a refusal must not touch the buffer");
        }
        // the tag: 4 octets to a block
        for n in [0usize, 3, 17] {
            assert!(
                m.seal_detached(&nonce, &aad, &mut buf, &mut vec![0u8; n])
                    .is_err()
            );
            assert_eq!(buf, pt);
        }
        // associated data and message both empty is refused (RFC 9058 4.1, 0 < |A| + |P|), either alone is not
        assert!(m.seal_detached(&nonce, &[], &mut [], &mut t).is_err());
        assert!(m.seal_detached(&nonce, &aad, &mut [], &mut t).is_ok());
        assert!(m.seal_detached(&nonce, &[], &mut [0u8; 5], &mut t).is_ok());
        // a 64-bit block: nonce of 8 octets, tag of 4 to 8
        let mg = Mgm::new(Magma::new(&[5u8; 32]).unwrap()).unwrap();
        let mut b8 = [7u8; 13];
        let mut t8 = [0u8; 8];
        assert!(
            mg.seal_detached(&[0u8; 16], &[1], &mut b8, &mut t8)
                .is_err()
        );
        assert!(
            mg.seal_detached(&[0u8; 8], &[1], &mut b8, &mut [0u8; 9])
                .is_err()
        );
        assert!(mg.seal_detached(&[0u8; 8], &[1], &mut b8, &mut t8).is_ok());
        assert!(mg.open_detached(&[0u8; 8], &[1], &mut b8, &t8).is_ok());
        assert_eq!(b8, [7u8; 13]);
    }
}

/// `GcmWith` over AES is the typed AES-GCM: the generic path agrees with the established one for every length around a
/// block boundary, and a changed bit anywhere is refused with the buffer untouched.
#[cfg(all(feature = "gcm", feature = "aes"))]
#[test]
fn gcm_with_aes_equals_the_typed_aes_gcm() {
    use cryptokit::aead::Aead;
    use cryptokit::gcm::{Aes128Gcm, GcmWith};
    let key = [0x42u8; 16];
    let typed = Aes128Gcm::new(&key).unwrap();
    let aes = cryptokit::aes::Aes::new(&key).unwrap();
    let generic = GcmWith::new(&aes).unwrap();
    for len in [0usize, 1, 15, 16, 17, 31, 32, 33, 100] {
        for alen in [0usize, 1, 16, 19] {
            let nonce = [len as u8; 12];
            let aad = vec![alen as u8; alen];
            let pt: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let (mut a, mut b) = (pt.clone(), pt.clone());
            let (mut ta, mut tb) = ([0u8; 16], [0u8; 16]);
            typed.seal_detached(&nonce, &aad, &mut a, &mut ta).unwrap();
            generic
                .seal_detached(&nonce, &aad, &mut b, &mut tb)
                .unwrap();
            assert_eq!((&a, ta), (&b, tb), "len {len} aad {alen}");
            let mut bad = tb;
            bad[15] ^= 1;
            let mut c = b.clone();
            assert!(generic.open_detached(&nonce, &aad, &mut c, &bad).is_err());
            assert_eq!(c, b, "a refusal must not touch the buffer");
            generic.open_detached(&nonce, &aad, &mut b, &tb).unwrap();
            assert_eq!(b, pt);
        }
    }
}

#[cfg(feature = "rc2")]
mod rc2 {
    use super::*;
    use cryptokit::rc2::Rc2;

    /// RFC 2268 section 5: the eight test vectors, covering key lengths 1 to 33 octets and effective lengths 63 to 129.
    #[test]
    fn rfc2268_section_5() {
        let v = [
            (
                "0000000000000000",
                63,
                "0000000000000000",
                "ebb773f993278eff",
            ),
            (
                "ffffffffffffffff",
                64,
                "ffffffffffffffff",
                "278b27e42e2f0d49",
            ),
            (
                "3000000000000000",
                64,
                "1000000000000001",
                "30649edf9be7d2c2",
            ),
            ("88", 64, "0000000000000000", "61a8a244adacccf0"),
            ("88bca90e90875a", 64, "0000000000000000", "6ccf4308974c267f"),
            (
                "88bca90e90875a7f0f79c384627bafb2",
                64,
                "0000000000000000",
                "1a807d272bbe5db1",
            ),
            (
                "88bca90e90875a7f0f79c384627bafb2",
                128,
                "0000000000000000",
                "2269552ab0f85ca6",
            ),
            (
                "88bca90e90875a7f0f79c384627bafb216f80a6f85920584c42fceb0be255daf1e",
                129,
                "0000000000000000",
                "5b78d3a43dfff1f1",
            ),
        ];
        for (k, bits, p, c) in v {
            check8(&Rc2::new(&h(k), bits).unwrap(), p, c);
        }
    }

    #[test]
    fn parameter_ranges() {
        assert!(Rc2::new(&[], 64).is_err());
        assert!(Rc2::new(&[1; 129], 64).is_err());
        assert!(Rc2::new(&[1; 128], 1024).is_ok());
        assert!(Rc2::new(&[1], 1).is_ok());
        assert!(Rc2::new(&[1], 0).is_err());
        assert!(Rc2::new(&[1], 1025).is_err());
    }
}

#[cfg(feature = "cast128")]
mod cast128 {
    use super::*;
    use cryptokit::blockcipher::BlockCipher;
    use cryptokit::cast128::Cast128;

    /// RFC 2144 appendix B.1: the 128-, 80- and 40-bit key vectors.
    #[test]
    fn rfc2144_appendix_b1() {
        let pt = "0123456789abcdef";
        let k = "0123456712345678234567893456789a";
        check8(&Cast128::new(&h(k)).unwrap(), pt, "238b4fe5847e44b2");
        check8(&Cast128::new(&h(&k[..20])).unwrap(), pt, "eb6a711a2c02271b");
        check8(&Cast128::new(&h(&k[..10])).unwrap(), pt, "7ac816d16e9b302e");
        // The round count follows the length of the key given (12 up to 80 bits, else 16), not the padded length: the same
        // key zero-padded to 11 octets runs 16 rounds. The two values below are oracle data (OpenSSL through python
        // `cryptography`, CAST5 in ECB), not from the RFC.
        check8(
            &Cast128::new(&h("0123456712345678234500")).unwrap(),
            pt,
            "753de29f5d167d03",
        );
        check8(
            &Cast128::new(&h("012345671234567823456789")).unwrap(),
            pt,
            "e37ebe711cb66038",
        );
    }

    /// RFC 2144 appendix B.2, the full maintenance test: a million rounds of four block encryptions and two key
    /// schedules. Slow here because every table lookup scans its whole table (the constant-time form), so it is run
    /// on request: `cargo test --release --features cast128 -- --ignored cast128::maintenance`.
    #[test]
    #[ignore = "slow: a million iterations with whole-table lookups; run on request (measured in docs/notes/blockciphers-round8.md)"]
    fn rfc2144_appendix_b2_maintenance() {
        let mut a: [u8; 16] = h("0123456712345678234567893456789a").try_into().unwrap();
        let mut b = a;
        let enc = |d: &mut [u8], k: &[u8; 16]| {
            let c = Cast128::new(k).unwrap();
            let mut blk: [u8; 8] = (*d).try_into().unwrap();
            c.encrypt_block(&mut blk);
            d.copy_from_slice(&blk);
        };
        for _ in 0..1_000_000 {
            let kb = b;
            enc(&mut a[..8], &kb);
            enc(&mut a[8..], &kb);
            let ka = a;
            enc(&mut b[..8], &ka);
            enc(&mut b[8..], &ka);
        }
        assert_eq!(a.to_vec(), h("eea9d0a249fd3ba6b3436fb89d6dca92"));
        assert_eq!(b.to_vec(), h("b2c95eb00c31ad7180ac05b8e83d696e"));
    }

    #[test]
    fn key_lengths_and_round_counts() {
        for n in 0..20 {
            assert_eq!(
                Cast128::new(&vec![1u8; n]).is_ok(),
                (5..=16).contains(&n),
                "{n}"
            );
        }
    }
}

#[cfg(feature = "rc5")]
mod rc5 {
    use super::*;
    use cryptokit::rc5::Rc5;

    /// RFC 2040 section 9.2 and 9.3: the single-block RC5-CBC vectors (`C = E(P xor IV)`) over 0 to 16 rounds and keys of
    /// 1 to 16 octets.
    #[test]
    fn rfc2040_section_9() {
        let v: [(usize, &str, &str, &str, &str); 27] = [
            (
                0,
                "00",
                "0000000000000000",
                "0000000000000000",
                "7a7bba4d79111d1e",
            ),
            (
                0,
                "00",
                "0000000000000000",
                "ffffffffffffffff",
                "797bba4d78111d1e",
            ),
            (
                0,
                "00",
                "0000000000000001",
                "0000000000000000",
                "7a7bba4d79111d1f",
            ),
            (
                0,
                "00",
                "0000000000000000",
                "0000000000000001",
                "7a7bba4d79111d1f",
            ),
            (
                0,
                "00",
                "0102030405060708",
                "1020304050607080",
                "8b9ded91ce7794a6",
            ),
            (
                1,
                "11",
                "0000000000000000",
                "0000000000000000",
                "2f759fe7ad86a378",
            ),
            (
                2,
                "00",
                "0000000000000000",
                "0000000000000000",
                "dca2694bf40e0788",
            ),
            (
                2,
                "00000000",
                "0000000000000000",
                "0000000000000000",
                "dca2694bf40e0788",
            ),
            (
                8,
                "00",
                "0000000000000000",
                "0000000000000000",
                "dcfe098577eca5ff",
            ),
            (
                8,
                "00",
                "0102030405060708",
                "1020304050607080",
                "9646fb77638f9ca8",
            ),
            (
                12,
                "00",
                "0102030405060708",
                "1020304050607080",
                "b2b3209db6594da4",
            ),
            (
                16,
                "00",
                "0102030405060708",
                "1020304050607080",
                "545f7f32a5fc3836",
            ),
            (
                8,
                "01020304",
                "0000000000000000",
                "ffffffffffffffff",
                "8285e7c1b5bc7402",
            ),
            (
                12,
                "01020304",
                "0000000000000000",
                "ffffffffffffffff",
                "fc586f92f7080934",
            ),
            (
                16,
                "01020304",
                "0000000000000000",
                "ffffffffffffffff",
                "cf270ef9717ff7c4",
            ),
            (
                12,
                "0102030405060708",
                "0000000000000000",
                "ffffffffffffffff",
                "e493f1c1bb4d6e8c",
            ),
            (
                8,
                "0102030405060708",
                "0102030405060708",
                "1020304050607080",
                "5c4c041e0f217ac3",
            ),
            (
                12,
                "0102030405060708",
                "0102030405060708",
                "1020304050607080",
                "921f12485373b4f7",
            ),
            (
                16,
                "0102030405060708",
                "0102030405060708",
                "1020304050607080",
                "5ba0ca6bbe7f5fad",
            ),
            (
                8,
                "01020304050607081020304050607080",
                "0102030405060708",
                "1020304050607080",
                "c533771cd0110e63",
            ),
            (
                12,
                "01020304050607081020304050607080",
                "0102030405060708",
                "1020304050607080",
                "294ddb46b3278d60",
            ),
            (
                16,
                "01020304050607081020304050607080",
                "0102030405060708",
                "1020304050607080",
                "dad6bda9dfe8f7e8",
            ),
            (
                12,
                "0102030405",
                "0000000000000000",
                "ffffffffffffffff",
                "97e0787837ed317f",
            ),
            (
                8,
                "0102030405",
                "0000000000000000",
                "ffffffffffffffff",
                "7875dbf6738c6478",
            ),
            (
                8,
                "0102030405",
                "7875dbf6738c6478",
                "0808080808080808",
                "8f34c3c681c99695",
            ),
            (
                8,
                "0102030405",
                "0000000000000000",
                "0000000000000000",
                "7cb3f1df34f94811",
            ),
            (
                8,
                "0102030405",
                "7cb3f1df34f94811",
                "1122334455667701",
                "7fd1a023a5bba217",
            ),
        ];
        for (r, k, iv, p, c) in v {
            let x: Vec<u8> = h(p).iter().zip(h(iv)).map(|(a, b)| a ^ b).collect();
            let hexs: String = x.iter().map(|b| format!("{b:02x}")).collect();
            check8(&Rc5::new(&h(k), r).unwrap(), &hexs, c);
        }
    }

    /// The RC5-CBC-Pad example of RFC 2040 section 9.3 as CBC over two blocks (the pad block `08 * 8` is the
    /// RFC's own: the 8-octet plaintext fills a block, so a whole block of padding follows).
    #[test]
    fn rfc2040_two_block_cbc() {
        let rc5 = Rc5::new(&h("0102030405"), 8).unwrap();
        let mut buf = h("ffffffffffffffff0808080808080808");
        cryptokit::cbc::encrypt_in_place(&rc5, &[0u8; 8], &mut buf).unwrap();
        assert_eq!(buf, h("7875dbf6738c64788f34c3c681c99695"));
        cryptokit::cbc::decrypt_in_place(&rc5, &[0u8; 8], &mut buf).unwrap();
        assert_eq!(buf, h("ffffffffffffffff0808080808080808"));
    }

    #[test]
    fn parameter_ranges() {
        assert!(Rc5::new(&[], 12).is_err());
        assert!(Rc5::new(&[1; 256], 12).is_err());
        assert!(Rc5::new(&[1; 255], 255).is_ok());
        assert!(Rc5::new(&[1], 256).is_err());
        assert!(Rc5::new(&[1], 0).is_ok());
    }
}

/// The generic modes over the new ciphers against `tests/data/oracle_blockciphers_modes.tsv` (oracle data, not published
/// vectors: see the header of that file).
#[cfg(all(feature = "camellia", feature = "seed", feature = "cast128"))]
mod modes_oracle {
    use super::*;
    use cryptokit::blockcipher::BlockCipher;

    fn rows() -> Vec<Vec<Vec<u8>>> {
        include_str!("data/oracle_blockciphers_modes.tsv")
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
            .map(|l| {
                l.split('|')
                    .enumerate()
                    .map(|(i, f)| if i < 2 { f.as_bytes().to_vec() } else { h(f) })
                    .collect()
            })
            .collect()
    }

    fn name(r: &[Vec<u8>]) -> (&str, &str) {
        (
            std::str::from_utf8(&r[0]).unwrap(),
            std::str::from_utf8(&r[1]).unwrap(),
        )
    }

    /// Runs `f` with the cipher of the row, for each block size.
    fn with16<R>(cipher: &str, key: &[u8], f: impl FnOnce(&dyn Fn16) -> R) -> R {
        match cipher {
            "camellia" => f(&cryptokit::camellia::Camellia::new(key).unwrap()),
            "seed" => f(&cryptokit::seed::Seed::new(key).unwrap()),
            _ => unreachable!(),
        }
    }

    /// A 16-octet-block cipher with the modes exercised, object safe for the table loop.
    trait Fn16 {
        fn ecb(&self, enc: bool, data: &mut [u8]);
        fn cbc(&self, enc: bool, iv: &[u8], data: &mut [u8]);
        fn ctr(&self, iv: &[u8], data: &mut [u8]);
        fn cmac(&self, m: &[u8]) -> Vec<u8>;
        fn gcm(&self, nonce: &[u8], aad: &[u8], data: &mut [u8], tag: &mut [u8]);
        fn gcm_open(&self, nonce: &[u8], aad: &[u8], data: &mut [u8], tag: &[u8]) -> bool;
        fn ccm(&self, nonce: &[u8], aad: &[u8], data: &mut [u8], tag: &mut [u8]);
        fn ccm_open(&self, nonce: &[u8], aad: &[u8], data: &mut [u8], tag: &[u8]) -> bool;
    }

    impl<C: BlockCipher<Block = [u8; 16]>> Fn16 for C {
        fn ecb(&self, enc: bool, data: &mut [u8]) {
            for c in data.chunks_exact_mut(16) {
                let mut b: [u8; 16] = (&*c).try_into().unwrap();
                if enc {
                    self.encrypt_block(&mut b);
                } else {
                    self.decrypt_block(&mut b);
                }
                c.copy_from_slice(&b);
            }
        }
        fn cbc(&self, enc: bool, iv: &[u8], data: &mut [u8]) {
            let iv: [u8; 16] = iv.try_into().unwrap();
            if enc {
                cryptokit::cbc::encrypt_in_place(self, &iv, data).unwrap();
            } else {
                cryptokit::cbc::decrypt_in_place(self, &iv, data).unwrap();
            }
        }
        fn ctr(&self, iv: &[u8], data: &mut [u8]) {
            let iv: [u8; 16] = iv.try_into().unwrap();
            cryptokit::ctr::Ctr::new(self, &iv, 128)
                .unwrap()
                .apply(data)
                .unwrap();
        }
        fn cmac(&self, m: &[u8]) -> Vec<u8> {
            cryptokit::cmac::Cmac::new(self).unwrap().mac(m).to_vec()
        }
        fn gcm(&self, nonce: &[u8], aad: &[u8], data: &mut [u8], tag: &mut [u8]) {
            cryptokit::gcm::GcmWith::new(self)
                .unwrap()
                .seal_detached(nonce, aad, data, tag)
                .unwrap();
        }
        fn gcm_open(&self, nonce: &[u8], aad: &[u8], data: &mut [u8], tag: &[u8]) -> bool {
            cryptokit::gcm::GcmWith::new(self)
                .unwrap()
                .open_detached(nonce, aad, data, tag)
                .is_ok()
        }
        fn ccm(&self, nonce: &[u8], aad: &[u8], data: &mut [u8], tag: &mut [u8]) {
            cryptokit::ccm::Ccm::new(self)
                .seal_detached(nonce, aad, data, tag)
                .unwrap();
        }
        fn ccm_open(&self, nonce: &[u8], aad: &[u8], data: &mut [u8], tag: &[u8]) -> bool {
            cryptokit::ccm::Ccm::new(self)
                .open_detached(nonce, aad, data, tag)
                .is_ok()
        }
    }

    #[test]
    fn camellia_and_seed_modes_match_the_oracle() {
        let mut n = std::collections::BTreeMap::new();
        for r in rows() {
            let (cipher, mode) = name(&r);
            if cipher == "cast5" {
                continue;
            }
            let (key, iv, aad, input, output, tag) = (&r[2], &r[3], &r[4], &r[5], &r[6], &r[7]);
            with16(cipher, key, |c| {
                let mut buf = input.clone();
                match mode {
                    "ecb" => {
                        c.ecb(true, &mut buf);
                        assert_eq!(&buf, output);
                        c.ecb(false, &mut buf);
                    }
                    "cbc" => {
                        c.cbc(true, iv, &mut buf);
                        assert_eq!(&buf, output);
                        c.cbc(false, iv, &mut buf);
                    }
                    "ctr" => {
                        c.ctr(iv, &mut buf);
                        assert_eq!(&buf, output);
                        c.ctr(iv, &mut buf);
                    }
                    "cmac" => assert_eq!(&c.cmac(input), output),
                    "gcm" => {
                        let mut t = vec![0u8; tag.len()];
                        c.gcm(iv, aad, &mut buf, &mut t);
                        assert_eq!((&buf, &t), (output, tag));
                        assert!(c.gcm_open(iv, aad, &mut buf, &t));
                        let mut bad = t.clone();
                        bad[0] ^= 1;
                        let before = output.clone();
                        let mut again = before.clone();
                        assert!(!c.gcm_open(iv, aad, &mut again, &bad));
                        assert_eq!(again, before, "no plaintext on a bad tag");
                    }
                    "ccm" => {
                        let mut t = vec![0u8; tag.len()];
                        c.ccm(iv, aad, &mut buf, &mut t);
                        assert_eq!((&buf, &t), (output, tag));
                        assert!(c.ccm_open(iv, aad, &mut buf, &t));
                        let mut bad = t.clone();
                        bad[0] ^= 1;
                        let mut again = output.clone();
                        assert!(!c.ccm_open(iv, aad, &mut again, &bad));
                        assert_eq!(&again, output);
                    }
                    other => panic!("{other}"),
                }
                if !matches!(mode, "cmac") {
                    assert_eq!(&buf, input, "{cipher} {mode} round trip");
                }
            });
            *n.entry((cipher.to_owned(), mode.to_owned()))
                .or_insert(0usize) += 1;
        }
        // every mode ran for both ciphers
        assert_eq!(n.len(), 12);
        assert_eq!(n.values().sum::<usize>(), 100, "{n:?}");
    }

    /// CAST-128 (8-octet blocks): ECB, CBC, CTR and CMAC over 5-, 10- and 16-octet keys.
    #[test]
    fn cast128_modes_match_the_oracle() {
        use cryptokit::cast128::Cast128;
        let mut n = 0;
        for r in rows() {
            let (cipher, mode) = name(&r);
            if cipher != "cast5" {
                continue;
            }
            let (key, iv, input, output) = (&r[2], &r[3], &r[5], &r[6]);
            let c = Cast128::new(key).unwrap();
            let mut buf = input.clone();
            match mode {
                "ecb" => {
                    for b in buf.chunks_exact_mut(8) {
                        let mut x: [u8; 8] = (&*b).try_into().unwrap();
                        c.encrypt_block(&mut x);
                        b.copy_from_slice(&x);
                    }
                    assert_eq!(&buf, output);
                }
                "cbc" => {
                    let iv: [u8; 8] = iv.as_slice().try_into().unwrap();
                    cryptokit::cbc::encrypt_in_place(&c, &iv, &mut buf).unwrap();
                    assert_eq!(&buf, output);
                    cryptokit::cbc::decrypt_in_place(&c, &iv, &mut buf).unwrap();
                    assert_eq!(&buf, input);
                }
                "ctr" => {
                    let iv: [u8; 8] = iv.as_slice().try_into().unwrap();
                    cryptokit::ctr::Ctr::new(&c, &iv, 64)
                        .unwrap()
                        .apply(&mut buf)
                        .unwrap();
                    assert_eq!(&buf, output);
                }
                "cmac" => {
                    assert_eq!(
                        &cryptokit::cmac::Cmac::new(&c).unwrap().mac(input).to_vec(),
                        output
                    );
                }
                other => panic!("{other}"),
            }
            n += 1;
        }
        assert_eq!(n, 3 * (3 + 3 + 6 + 5));
    }
}

/// The policy refuses what the primitive implements: none of these is approved, so `Policy::FIPS` refuses each and
/// `Policy::PERMISSIVE` allows it; the `new_under_policy` constructors carry the same answer.
#[test]
fn policy_refuses_the_new_algorithms_under_fips_only() {
    use cryptokit::policy::{Alg, Policy};
    for alg in [
        Alg::Camellia,
        Alg::Aria,
        Alg::Seed,
        Alg::Rc2,
        Alg::Cast128,
        Alg::Rc5,
        Alg::Kuznyechik,
        Alg::Magma,
        Alg::Mgm,
    ] {
        assert!(Policy::FIPS.check_alg(alg).is_err(), "{alg:?}");
        assert!(Policy::PERMISSIVE.check_alg(alg).is_ok(), "{alg:?}");
    }
    // the bitset still holds every older variant after the widening to 64 bits
    assert!(Policy::FIPS.check_alg(Alg::TripleDes).is_err());
    assert!(Policy::FIPS.check_alg(Alg::AesGcm).is_ok());
    #[cfg(feature = "camellia")]
    {
        let key = [3u8; 16];
        assert!(cryptokit::camellia::Camellia::new_under_policy(&key, &Policy::FIPS).is_err());
        assert!(cryptokit::camellia::Camellia::new_under_policy(&key, &Policy::PERMISSIVE).is_ok());
    }
    #[cfg(feature = "rc5")]
    {
        assert!(cryptokit::rc5::Rc5::new_under_policy(&[3u8; 16], 12, &Policy::FIPS).is_err());
        assert!(cryptokit::rc5::Rc5::new_under_policy(&[3u8; 16], 12, &Policy::PERMISSIVE).is_ok());
    }
}
