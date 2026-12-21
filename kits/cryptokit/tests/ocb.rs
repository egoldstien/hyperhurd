//! AES-OCB3 (RFC 7253): every sample result of appendix A, the 128-iteration test of A for all nine parameter sets, the
//! 96-bit-tag example with the second key, and the properties of the interface (tag length, nonce length, tamper,
//! restoration of the buffer on failure, partial and multi-batch lengths).

#![cfg(all(feature = "aes", feature = "ocb"))]
#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::too_many_lines,
    clippy::similar_names
)]

use cryptokit::Error;
use cryptokit::aead::Aead;
use cryptokit::ocb::AesOcb;
use cryptokit::policy::{Alg, Policy};

fn h(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn ocb_encrypt(o: &AesOcb, n: &[u8], a: &[u8], p: &[u8]) -> Vec<u8> {
    let mut buf = p.to_vec();
    buf.resize(p.len() + o.tag_len(), 0);
    o.seal(n, a, &mut buf).unwrap();
    buf
}

/// RFC 7253 appendix A, the sixteen `(N, A, P, C)` tuples under `K = 000102...0F`, tag 128 bits.
#[test]
fn rfc7253_appendix_a_samples() {
    let o = AesOcb::new(&h("000102030405060708090A0B0C0D0E0F"), 16).unwrap();
    let a8 = "0001020304050607";
    let a16 = "000102030405060708090A0B0C0D0E0F";
    let a24 = "000102030405060708090A0B0C0D0E0F1011121314151617";
    let a32 = "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F";
    let a40 = "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F2021222324252627";
    let rows: [(&str, &str, &str, &str); 16] = [
        (
            "BBAA99887766554433221100",
            "",
            "",
            "785407BFFFC8AD9EDCC5520AC9111EE6",
        ),
        (
            "BBAA99887766554433221101",
            a8,
            a8,
            "6820B3657B6F615A5725BDA0D3B4EB3A257C9AF1F8F03009",
        ),
        (
            "BBAA99887766554433221102",
            a8,
            "",
            "81017F8203F081277152FADE694A0A00",
        ),
        (
            "BBAA99887766554433221103",
            "",
            a8,
            "45DD69F8F5AAE72414054CD1F35D82760B2CD00D2F99BFA9",
        ),
        (
            "BBAA99887766554433221104",
            a16,
            a16,
            "571D535B60B277188BE5147170A9A22C3AD7A4FF3835B8C5701C1CCEC8FC3358",
        ),
        (
            "BBAA99887766554433221105",
            a16,
            "",
            "8CF761B6902EF764462AD86498CA6B97",
        ),
        (
            "BBAA99887766554433221106",
            "",
            a16,
            "5CE88EC2E0692706A915C00AEB8B2396F40E1C743F52436BDF06D8FA1ECA343D",
        ),
        (
            "BBAA99887766554433221107",
            a24,
            a24,
            "1CA2207308C87C010756104D8840CE1952F09673A448A122C92C62241051F57356D7F3C90BB0E07F",
        ),
        (
            "BBAA99887766554433221108",
            a24,
            "",
            "6DC225A071FC1B9F7C69F93B0F1E10DE",
        ),
        (
            "BBAA99887766554433221109",
            "",
            a24,
            "221BD0DE7FA6FE993ECCD769460A0AF2D6CDED0C395B1C3CE725F32494B9F914D85C0B1EB38357FF",
        ),
        (
            "BBAA9988776655443322110A",
            a32,
            a32,
            "BD6F6C496201C69296C11EFD138A467ABD3C707924B964DEAFFC40319AF5A48540FBBA186C5553C68AD9F592A79A4240",
        ),
        (
            "BBAA9988776655443322110B",
            a32,
            "",
            "FE80690BEE8A485D11F32965BC9D2A32",
        ),
        (
            "BBAA9988776655443322110C",
            "",
            a32,
            "2942BFC773BDA23CABC6ACFD9BFD5835BD300F0973792EF46040C53F1432BCDFB5E1DDE3BC18A5F840B52E653444D5DF",
        ),
        (
            "BBAA9988776655443322110D",
            a40,
            a40,
            "D5CA91748410C1751FF8A2F618255B68A0A12E093FF454606E59F9C1D0DDC54B65E8628E568BAD7AED07BA06A4A69483A7035490C5769E60",
        ),
        (
            "BBAA9988776655443322110E",
            a40,
            "",
            "C5CD9D1850C141E358649994EE701B68",
        ),
        (
            "BBAA9988776655443322110F",
            "",
            a40,
            "4412923493C57D5DE0D700F753CCE0D1D2D95060122E9F15A5DDBFC5787E50B5CC55EE507BCB084E479AD363AC366B95A98CA5F3000B1479",
        ),
    ];
    for (n, a, p, c) in rows {
        let (n, a, p, c) = (h(n), h(a), h(p), h(c));
        assert_eq!(ocb_encrypt(&o, &n, &a, &p), c, "nonce {n:02x?}");
        let mut buf = c.clone();
        let len = o.open(&n, &a, &mut buf).unwrap();
        assert_eq!(&buf[..len], p.as_slice());
    }
}

/// The 96-bit-tag tuple under the second key.
#[test]
fn rfc7253_taglen96_example() {
    let o = AesOcb::new(&h("0F0E0D0C0B0A09080706050403020100"), 12).unwrap();
    let a = h("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F2021222324252627");
    let want = h(
        "1792A4E31E0755FB03E31B22116E6C2DDF9EFD6E33D536F1A0124B0A55BAE884ED93481529C76B6AD0C515F4D1CDD4FDAC4F02AA",
    );
    assert_eq!(
        ocb_encrypt(&o, &h("BBAA9988776655443322110D"), &a, &a),
        want
    );
}

/// The wider test of appendix A for each parameter set. (The RFC text writes "TAGLEN == 192" for the 96-bit set, and the
/// lengths it gives for that set are those of 96; the key byte `num2str(TAGLEN, 8)` is 0x60 for it.)
#[test]
fn rfc7253_appendix_a_all_parameter_sets() {
    let sets: [(usize, usize, &str); 9] = [
        (16, 16, "67E944D23256C5E0B6C61FA22FDF1EA2"),
        (24, 16, "F673F2C3E7174AAE7BAE986CA9F29E17"),
        (32, 16, "D90EB8E9C977C88B79DD793D7FFA161C"),
        (16, 12, "77A3D8E73589158D25D01209"),
        (24, 12, "05D56EAD2752C86BE6932C5E"),
        (32, 12, "5458359AC23B0CBA9E6330DD"),
        (16, 8, "192C9B7BD90BA06A"),
        (24, 8, "0066BC6E0EF34E24"),
        (32, 8, "7D4EA5D445501CBE"),
    ];
    let nonce = |i: u128| i.to_be_bytes()[4..].to_vec();
    for (key_len, tag_len, want) in sets {
        let mut key = vec![0u8; key_len];
        key[key_len - 1] = u8::try_from(tag_len * 8).unwrap();
        let o = AesOcb::new(&key, tag_len).unwrap();
        let mut c = Vec::new();
        for i in 0..128u128 {
            let s = vec![0u8; usize::try_from(i).unwrap()];
            c.extend(ocb_encrypt(&o, &nonce(3 * i + 1), &s, &s));
            c.extend(ocb_encrypt(&o, &nonce(3 * i + 2), &[], &s));
            c.extend(ocb_encrypt(&o, &nonce(3 * i + 3), &s, &[]));
        }
        let out = ocb_encrypt(&o, &nonce(385), &c, &[]);
        assert_eq!(out, h(want), "AES-{} tag {}", key_len * 8, tag_len * 8);
    }
}

#[test]
fn interface_rules() {
    let key = [3u8; 16];
    let o = AesOcb::new(&key, 16).unwrap();
    assert_eq!((o.key_len(), o.nonce_len(), o.tag_len()), (16, 12, 16));
    assert!(AesOcb::new(&key, 0).is_err());
    assert!(AesOcb::new(&key, 17).is_err());
    assert!(AesOcb::new(&key[..15], 16).is_err());
    // nonce lengths 1 to 15 only; each nonce gives its own result
    let mut seen = Vec::new();
    for n in 1..=15usize {
        let nonce = vec![9u8; n];
        let ct = ocb_encrypt(
            &o,
            &nonce,
            b"aad",
            b"some text to protect, 40 bytes long...",
        );
        assert!(!seen.contains(&ct));
        seen.push(ct);
    }
    for n in [0usize, 16, 20] {
        let mut buf = [0u8; 20];
        assert!(matches!(
            o.seal(&vec![0u8; n], b"", &mut buf),
            Err(Error::Invalid(_))
        ));
    }
    // every length around the block and the batch sizes: round trip, tamper, buffer restored on failure
    for len in (0..70usize).chain([511, 512, 513, 527, 1024]) {
        let p: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
        let aad: Vec<u8> = (0..len % 41).map(|i| i as u8).collect();
        let ct = ocb_encrypt(&o, &[1, 2, 3], &aad, &p);
        let mut buf = ct.clone();
        let n = o.open(&[1, 2, 3], &aad, &mut buf).unwrap();
        assert_eq!(&buf[..n], p.as_slice(), "len {len}");
        for flip in [0usize, ct.len() / 2, ct.len() - 1] {
            let mut bad = ct.clone();
            bad[flip] ^= 1;
            let before = bad.clone();
            assert!(
                o.open(&[1, 2, 3], &aad, &mut bad).is_err(),
                "len {len} flip {flip}"
            );
            assert_eq!(bad, before, "buffer restored, len {len}");
        }
        let mut wrong_aad = ct.clone();
        assert!(o.open(&[1, 2, 3], b"other", &mut wrong_aad).is_err());
        assert_eq!(wrong_aad, ct);
    }
    // AAD of more than one batch (32 blocks): equals the whole-message round trip above for the tag
    let long_aad = vec![0x42u8; 16 * 33 + 5];
    let ct = ocb_encrypt(&o, &[7], &long_aad, b"x");
    let mut buf = ct.clone();
    o.open(&[7], &long_aad, &mut buf).unwrap();
    // a short buffer and a wrong tag length
    assert!(matches!(
        o.seal(&[1], b"", &mut [0u8; 3]),
        Err(Error::Truncated)
    ));
    assert!(
        o.seal_detached(&[1], b"", &mut [0u8; 4], &mut [0u8; 15])
            .is_err()
    );
    assert!(
        o.open_detached(&[1], b"", &mut [0u8; 4], &[0u8; 8])
            .is_err()
    );
}

#[test]
fn policy() {
    let o = AesOcb::new(&[1u8; 16], 8).unwrap();
    let mut data = *b"hello";
    let mut tag = [0u8; 8];
    o.seal_detached_under_policy(&[1], b"", &mut data, &mut tag, &Policy::PERMISSIVE)
        .unwrap();
    o.open_detached_under_policy(&[1], b"", &mut data, &tag, &Policy::PERMISSIVE)
        .unwrap();
    assert_eq!(&data, b"hello");
    let mut p = Policy::PERMISSIVE;
    p.aead_min_tag_len = 12;
    assert!(matches!(
        o.seal_detached_under_policy(&[1], b"", &mut data, &mut tag, &p),
        Err(Error::Policy(_))
    ));
    assert!(matches!(
        o.open_detached_under_policy(&[1], b"", &mut data, &tag, &Policy::FIPS),
        Err(Error::Policy(_))
    ));
    assert!(Policy::FIPS.check_alg(Alg::AesOcb).is_err());
    assert!(Policy::CNSA2.check_alg(Alg::AesOcb).is_err());
}
