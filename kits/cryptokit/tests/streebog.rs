//! GOST R 34.11-2012 "Streebog" (feature `streebog`): the vectors of RFC 6986 section 10, and, through the generic
//! HMAC, TLS PRF and `IKEv2` `prf+` of this crate, the vectors of RFC 7836 appendix B (`HMAC_GOSTR3411_2012_256`,
//! `_512`, `PRF_TLS_GOSTR3411_2012_*`, `PRF_IPSEC_PRFPLUS_GOSTR3411_2012_*`).
#![cfg(feature = "streebog")]
#![allow(clippy::pedantic, clippy::too_many_lines)]

use cryptokit::hash::Hash;
use cryptokit::streebog::{Streebog256, Streebog512, streebog256, streebog512};

fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    assert!(s.len() % 2 == 0);
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// RFC 6986 prints a vector with its high-order octet first and numbers octets from the right; a message is the
/// printed octets reversed, and a digest is read the same way.
fn rfc6986(s: &str) -> Vec<u8> {
    let mut v = unhex(s);
    v.reverse();
    v
}

/// `M1` of section 10.1, as printed (63 octets).
const M1: &str = "323130393837363534333231303938373635343332313039383736353433323130393837363534333231303938373635343332313039383736353433323130";
/// `M2` of section 10.2 (72 octets).
const M2: &str = "fbe2e5f0eee3c820fbeafaebef20fffbf0e1e0f0f520e0ed20e8ece0ebe5f0f2f120fff0eeec20f120faf2fee5e2202ce8f6f3ede220e8e6eee1e8f0f2d1202ce8f0f2e5e220e5d1";
const H512_M1: &str = "486f64c1917879417fef082b3381a4e211c324f074654c38823a7b76f830ad00fa1fbae42b1285c0352f227524bc9ab16254288dd6863dccd5b9f54a1ad0541b";
const H256_M1: &str = "00557be5e584fd52a449b16b0251d05d27f94ab76cbaa6da890b59d8ef1e159d";
const H512_M2: &str = "28fbc9bada033b1460642bdcddb90c3fb3e56c497ccd0f62b8a2ad4935e85f037613966de4ee00531ae60f3b5a47f8dae06915d5f2f194996fcabf2622e6881e";
const H256_M2: &str = "508f7e553c06501d749a66fc28c6cac0b005746d97537fa85d9e40904efed29d";

/// RFC 6986 section 10: both messages, both output sizes. The digest of the string `0123...012` that implementations
/// print is the reverse of the value printed in the RFC.
#[test]
fn rfc_6986_section_10_examples() {
    let (m1, m2) = (rfc6986(M1), rfc6986(M2));
    assert_eq!(
        m1,
        b"012345678901234567890123456789012345678901234567890123456789012"
    );
    assert_eq!(m1.len(), 63);
    assert_eq!(m2.len(), 72);
    assert_eq!(streebog512(&m1).to_vec(), rfc6986(H512_M1), "H512(M1)");
    // MSB_256 of the final value: the printed H(M) is the upper half, the digest the printed half reversed
    assert_eq!(streebog256(&m1).to_vec(), rfc6986(H256_M1), "H256(M1)");
    assert_eq!(streebog512(&m2).to_vec(), rfc6986(H512_M2), "H512(M2)");
    assert_eq!(streebog256(&m2).to_vec(), rfc6986(H256_M2), "H256(M2)");
    // through the trait too
    assert_eq!(Streebog512::digest(&m1).as_bytes(), &rfc6986(H512_M1)[..]);
    assert_eq!(Streebog256::digest(&m2).as_bytes(), &rfc6986(H256_M2)[..]);
}

/// The sizes of the trait constants: the 512-bit block of section 6 and the two outputs of section 5.
#[test]
fn block_and_output_sizes() {
    assert_eq!(Streebog256::BLOCK_LEN, 64);
    assert_eq!(Streebog512::BLOCK_LEN, 64);
    assert_eq!(Streebog256::OUTPUT_LEN, 32);
    assert_eq!(Streebog512::OUTPUT_LEN, 64);
    assert_eq!(Streebog256::digest(b"").len(), 32);
    assert_eq!(Streebog512::digest(b"").len(), 64);
}

/// The two hashes differ in more than the length: the initial value of section 6.1 differs, so the 256-bit output is
/// not a prefix of the 512-bit one (a mutation that used one `IV` for both is caught here and by the vectors).
#[test]
fn the_256_bit_digest_is_not_a_cut_of_the_512_bit_one() {
    for len in [0usize, 1, 63, 64, 65, 200] {
        let data = vec![0x5au8; len];
        let a = streebog256(&data);
        let b = streebog512(&data);
        assert_ne!(a[..], b[..32], "{len}");
        assert_ne!(a[..], b[32..], "{len}");
    }
}

/// Every length around the blocks: the padding rule of section 9 (a one bit after the message, `|M| < 512` for the
/// last block, an empty last block after a whole one) gives the same digest whatever the update sizes.
#[test]
fn lengths_around_the_block_boundary_are_chunk_independent() {
    let data: Vec<u8> = (0..300u32).map(|i| (i * 31 + 7) as u8).collect();
    for len in [
        0usize, 1, 2, 31, 32, 33, 62, 63, 64, 65, 66, 127, 128, 129, 191, 192, 193, 255, 256, 257,
    ] {
        let whole = streebog512(&data[..len]);
        for step in [1usize, 3, 63, 64, 65] {
            let mut h = Streebog512::new();
            for c in data[..len].chunks(step) {
                h.update(c);
            }
            assert_eq!(h.finalize().as_bytes(), &whole[..], "{len} by {step}");
        }
    }
    // a message that is a whole number of blocks is followed by a padded empty block: it differs from the same
    // message with one more octet and from the shorter one
    let a = streebog512(&data[..64]);
    assert_ne!(a, streebog512(&data[..63]));
    assert_ne!(a, streebog512(&data[..65]));
}

#[cfg(feature = "hmac")]
mod hmac_cases {
    use super::*;
    use cryptokit::hmac::Hmac;

    const K: &str = "00 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f 10 11 12 13 14 15 16 17 18 19 1a 1b 1c 1d 1e 1f";

    /// RFC 7836 appendix B examples 1 and 2: `HMAC_GOSTR3411_2012_256` and `_512` (B = 64, L = 32 and 64).
    #[test]
    fn rfc_7836_appendix_b_hmac() {
        let key = unhex(K);
        let t = unhex("01 26 bd b8 78 00 af 21 43 41 45 65 63 78 01 00");
        let want256 = unhex(
            "a1 aa 5f 7d e4 02 d7 b3 d3 23 f2 99 1c 8d 45 34 01 31 37 01 0a 83 75 4f d0 af 6d 7c d4 92 2e d9",
        );
        let want512 = unhex(
            "a5 9b ab 22 ec ae 19 c6 5f bd e6 e5 f4 e9 f5 d8 54 9d 31 f0 37 f9 df 9b 90 55 00 e1 71 92 3a 77
             3d 5f 15 30 f2 ed 7e 96 4c b2 ee dc 29 e9 ad 2f 3a fe 93 b2 81 4f 79 f5 00 0f fc 03 66 c2 51 e6",
        );
        assert_eq!(Hmac::<Streebog256>::mac(&key, &t).as_bytes(), &want256[..]);
        assert_eq!(Hmac::<Streebog512>::mac(&key, &t).as_bytes(), &want512[..]);
        let mut m = Hmac::<Streebog256>::new(&key);
        m.update(&t);
        assert!(m.clone().verify(&want256));
        assert!(!m.verify(&want512[..32]));
        let mut m = Hmac::<Streebog512>::new(&key);
        m.update(&t[..5]);
        m.update(&t[5..]);
        assert!(m.verify(&want512));
        // a key longer than the 64-octet block is hashed first (RFC 2104 section 2)
        let long = vec![0x42u8; 100];
        let hashed = streebog512(&long);
        assert_eq!(
            Hmac::<Streebog512>::mac(&long, &t).as_bytes(),
            Hmac::<Streebog512>::mac(&hashed, &t).as_bytes()
        );
    }

    /// The generic HMAC keeps the two Streebog sizes apart for a policy: both are 64-octet-block hashes whose lengths
    /// are SHA-256's and SHA-512's.
    #[test]
    fn a_policy_that_allows_sha_256_does_not_allow_streebog_256() {
        use cryptokit::policy::{HashId, HashSet, Policy};
        let mut p = Policy::PERMISSIVE;
        p.mac_hashes = HashSet::of(&[HashId::Sha256, HashId::Sha512]);
        assert!(Hmac::<Streebog256>::new_under_policy(b"k", &p).is_err());
        assert!(Hmac::<Streebog512>::new_under_policy(b"k", &p).is_err());
        p.mac_hashes = HashSet::of(&[HashId::Streebog256]);
        assert!(Hmac::<Streebog256>::new_under_policy(b"k", &p).is_ok());
        assert!(Hmac::<Streebog512>::new_under_policy(b"k", &p).is_err());
    }

    /// RFC 7836 appendix B examples 3 and 4: `PRF_TLS_GOSTR3411_2012_*` is the TLS `P_hash` over the HMAC (section
    /// 4.2.1); `T1` and `T2` are the first two output blocks.
    #[cfg(feature = "tlsprf")]
    #[test]
    fn rfc_7836_appendix_b_tls_prf() {
        use cryptokit::tlsprf::prf_tls12;
        let key = unhex(K);
        let seed = unhex(
            "18 47 1d 62 2d c6 55 c4 d2 d2 26 96 91 ca 4a 56 0b 50 ab a6 63 55 3a f2 41 f1 ad a8 82 c9 f2 9a",
        );
        let label = unhex("11 22 33 44 55");
        let t1_256 = unhex(
            "ff 09 66 4a 44 74 58 65 94 4f 83 9e bb 48 96 5f 15 44 ff 1c c8 e8 f1 6f 24 7e e5 f8 a9 eb e9 7f",
        );
        let t2_256 = unhex(
            "c4 e3 c7 90 0e 46 ca d3 db 6a 01 64 30 63 04 0e c6 7f c0 fd 5c d9 f9 04 65 23 52 37 bd ff 2c 02",
        );
        let mut out = [0u8; 64];
        prf_tls12::<Streebog256>(&key, &label, &[&seed], &mut out).unwrap();
        assert_eq!(&out[..32], &t1_256[..]);
        assert_eq!(&out[32..], &t2_256[..]);
        let t1_512 = unhex(
            "f3 51 87 a3 dc 96 55 11 3a 0e 84 d0 6f d7 52 6c 5f c1 fb de c1 a0 e4 67 3d d6 d7 9d 0b 92 0e 65
             ad 1b c4 7b b0 83 b3 85 1c b7 cd 8e 7e 6a 91 1a 62 6c f0 2b 29 e9 e4 a5 8e d7 66 a4 49 a7 29 6d",
        );
        let t2_512 = unhex(
            "e6 1a 7a 26 c4 d1 ca ee cf d8 0c ca 65 c7 1f 0f 88 c1 f8 22 c0 e8 c0 ad 94 9d 03 fe e1 39 57 9f
             72 ba 0c 3d 32 c5 f9 54 f1 cc cd 54 08 1f c7 44 02 78 cb a1 fe 7b 7a 17 a9 86 fd ff 5b d1 5d 1f",
        );
        let mut out = [0u8; 128];
        prf_tls12::<Streebog512>(&key, &label, &[&seed], &mut out).unwrap();
        assert_eq!(&out[..64], &t1_512[..]);
        assert_eq!(&out[64..], &t2_512[..]);
    }

    /// RFC 7836 appendix B examples 5 and 6: `PRF_IPSEC_PRFPLUS_GOSTR3411_2012_*` is IKEv2 `prf+` (RFC 7296 section
    /// 2.13) with the HMAC as the `prf` (section 4.2.2); RFC 9385 uses the same functions.
    #[cfg(feature = "ikeprf")]
    #[test]
    fn rfc_7836_appendix_b_ikev2_prf_plus() {
        use cryptokit::ikeprf::prf_plus;
        use cryptokit::prf::HmacPrf;
        let key = unhex(
            "c9 a9 a7 73 20 e2 cc 55 9e d7 2d ce 6f 47 e2 19 2c ce a9 5f a6 48 67 05 82 c0 54 c0 ef 36 c2 21",
        );
        let s = unhex("01 26 bd b8 78 00 1d 80 60 3c 85 44 c7 27 01 00");
        let t1_256 = unhex(
            "2d e5 ee 84 e1 3d 7b e5 36 16 67 39 13 37 0a b0 54 c0 74 b7 9b 69 a8 a8 46 82 a9 f0 4f ec d5 87",
        );
        let t2_256 = unhex(
            "29 f6 0d da 45 7b f2 19 aa 2e f9 5d 7a 59 be 95 4d e0 08 f4 a5 0d 50 4d bd b6 90 be 68 06 01 53",
        );
        let mut out = [0u8; 64];
        prf_plus(&HmacPrf::<Streebog256>::new(&key), &s, &mut out).unwrap();
        assert_eq!(&out[..32], &t1_256[..]);
        assert_eq!(&out[32..], &t2_256[..]);
        let t1_512 = unhex(
            "5d a6 71 43 a5 f1 2a 6d 6e 47 42 59 6f 39 24 3f cc 61 57 45 91 5b 32 59 10 06 ff 78 a2 08 63 d5
             f8 8e 4a fc 17 fb be 70 b9 50 95 73 db 00 5e 96 26 36 98 46 cb 86 19 99 71 6c 16 5d d0 6a 15 85",
        );
        let t2_512 = unhex(
            "48 34 49 5a 43 74 6c b5 3f 0a ba 3b c4 6e bc f8 77 3c a6 4a d3 43 c1 22 ee 2a 57 75 57 03 81 57
             ee 9c 38 8d 96 ef 71 d5 8b e5 c1 ef a1 af a9 5e be 83 e3 9d 00 e1 9a 5d 03 dc d6 0a 01 bc a8 e3",
        );
        let mut out = [0u8; 128];
        prf_plus(&HmacPrf::<Streebog512>::new(&key), &s, &mut out).unwrap();
        assert_eq!(&out[..64], &t1_512[..]);
        assert_eq!(&out[64..], &t2_512[..]);
    }
}
