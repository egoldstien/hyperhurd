//! Named modes and MACs over AES: ECB, CFB (1, 8 and 128 bits), OFB (SP 800-38A), GMAC (SP 800-38D section 5.2, RFC 4543)
//! and AES-XCBC (RFC 3566, RFC 4434).
//!
//! Sources: the CFB128 and OFB AES-128 vectors and the first six CFB8 segments and eleven CFB1 bits are read from SP 800-38A
//! appendix F (the CFB1 text of the later segments extracts garbled). The other key sizes and the full CFB8 and CFB1 runs
//! are ORACLE data from the `cryptography` package and `openssl enc` (labelled; they are not the source of any constant),
//! and agree with every SP 800-38A value that could be read. The XCBC vectors are RFC 3566 section 4.6 and RFC 4434
//! section 2.1.

#![cfg(all(
    feature = "aes",
    feature = "ecb",
    feature = "cfb",
    feature = "ofb",
    feature = "gcm",
    feature = "xcbc"
))]
#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::too_many_lines,
    clippy::similar_names
)]

use cryptokit::aes::Aes;
use cryptokit::cfb::{self, Segment};
use cryptokit::gcm::{Aes128Gcm, Gmac, gmac_nonce};
use cryptokit::policy::Policy;
use cryptokit::xcbc::{self, Xcbc};
use cryptokit::{Error, aead::Aead, ecb, ofb};

fn h(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

const PT: &str = "6bc1bee22e409f96e93d7e117393172a ae2d8a571e03ac9c9eb76fac45af8e51
    30c81c46a35ce411e5fbc1191a0a52ef f69f2445df4f9b17ad2b417be66c3710";
const IV: &str = "000102030405060708090a0b0c0d0e0f";
const K128: &str = "2b7e151628aed2a6abf7158809cf4f3c";
const K192: &str = "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b";
const K256: &str = "603deb1015ca71be2b73aef0857d7781 1f352c073b6108d72d9810a30914dff4";

fn iv() -> [u8; 16] {
    h(IV).try_into().unwrap()
}

/// SP 800-38A F.1.1, F.1.3 and F.1.5.
#[test]
fn ecb_sp800_38a() {
    let cases = [
        (
            K128,
            "3ad77bb40d7a3660a89ecaf32466ef97 f5d3d58503b9699de785895a96fdbaaf 43b1cd7f598ece23881b00e3ed030688 7b0c785e27e8ad3f8223207104725dd4",
        ),
        (
            K192,
            "bd334f1d6e45f25ff712a214571fa5cc 974104846d0ad3ad7734ecb3ecee4eef ef7afd2270e2e60adce0ba2face6444e 9a4b41ba738d6c72fb16691603c18e0e",
        ),
        (
            K256,
            "f3eed1bdb5d2a03c064b5a7e3db181f8 591ccb10d410ed26dc5ba74a31362870 b6ed21b99ca6f4f9f153e7b1beafed1d 23304b7a39f9f3ff067d8d8f9e24ecc7",
        ),
    ];
    for (k, ct) in cases {
        let aes = Aes::new(&h(k)).unwrap();
        let mut buf = h(PT);
        ecb::encrypt_in_place(&aes, &mut buf).unwrap();
        assert_eq!(buf, h(ct), "key {k}");
        ecb::decrypt_in_place(&aes, &mut buf).unwrap();
        assert_eq!(buf, h(PT));
        assert!(matches!(
            ecb::encrypt_in_place(&aes, &mut buf[..17]),
            Err(Error::Invalid(_))
        ));
    }
    // more than one batch: 70 blocks, equal blocks give equal ciphertext
    let aes = Aes::new(&h(K128)).unwrap();
    let mut big = vec![0x5au8; 16 * 70];
    ecb::encrypt_in_place(&aes, &mut big).unwrap();
    assert!(big.chunks(16).all(|b| b == &big[..16]));
    ecb::decrypt_in_place(&aes, &mut big).unwrap();
    assert!(big.iter().all(|&b| b == 0x5a));
}

/// (key, mode, ciphertext of the four SP blocks). F.3.13 and F.4.1 are read; the rest is oracle data.
const STREAM: &[(&str, &str, &str)] = &[
    (
        "128",
        "cfb128",
        "3b3fd92eb72dad20333449f8e83cfb4ac8a64537a0b3a93fcde3cdad9f1ce58b26751f67a3cbb140b1808cf187a4f4dfc04b05357c5d1c0eeac4c66f9ff7f2e6",
    ),
    (
        "128",
        "cfb8",
        "3b79424c9c0dd436bace9e0ed4586a4f32b9ded50ae3ba69d472e88267fb505270cbad1e257691f7c47c5038297edda32ff26d0ed19174096161ecc14086dd62",
    ),
    (
        "128",
        "ofb",
        "3b3fd92eb72dad20333449f8e83cfb4a7789508d16918f03f53c52dac54ed8259740051e9c5fecf64344f7a82260edcc304c6528f659c77866a510d9c1d6ae5e",
    ),
    (
        "192",
        "cfb128",
        "cdc80d6fddf18cab34c25909c99a417467ce7f7f81173621961a2b70171d3d7a2e1e8a1dd59b88b1c8e60fed1efac4c9c05f9f9ca9834fa042ae8fba584b09ff",
    ),
    (
        "192",
        "cfb8",
        "cda2521ef0a905ca44cd057cbf0d47a0678a7bcfb6aeaa3047b38936021f48bbb63cefdac02b2e840904efce6f4326be228683739063dc30e937ffedd63e3c94",
    ),
    (
        "192",
        "ofb",
        "cdc80d6fddf18cab34c25909c99a4174fcc28b8d4c63837c09e81700c11004018d9a9aeac0f6596f559c6d4daf59a5f26d9f200857ca6c3e9cac524bd9acc92a",
    ),
    (
        "256",
        "cfb128",
        "dc7e84bfda79164b7ecd8486985d386039ffed143b28b1c832113c6331e5407bdf10132415e54b92a13ed0a8267ae2f975a385741ab9cef82031623d55b1e471",
    ),
    (
        "256",
        "cfb8",
        "dc1f1a8520a64db55fcc8ac554844e889700adc6e10c63cf2d8cd2d8ce668f3eb9191719c47444fb43bff9b9883c2cd051120402009f974998c89d195722a75b",
    ),
    (
        "256",
        "ofb",
        "dc7e84bfda79164b7ecd8486985d38604febdc6740d20b3ac88f6ad82a4fb08d71ab47a086e86eedf39d1c5bba97c4080126141d67f37be8538f5a8be740e484",
    ),
];

#[test]
fn cfb_and_ofb_sp800_38a() {
    for &(bits, mode, ct) in STREAM {
        let key = match bits {
            "128" => K128,
            "192" => K192,
            _ => K256,
        };
        let aes = Aes::new(&h(key)).unwrap();
        let want = h(ct);
        let mut buf = h(PT);
        match mode {
            "cfb128" => cfb::encrypt_in_place(&aes, &iv(), &mut buf, Segment::Block).unwrap(),
            "cfb8" => cfb::encrypt_in_place(&aes, &iv(), &mut buf, Segment::Octet).unwrap(),
            _ => ofb::apply_in_place(&aes, &iv(), &mut buf).unwrap(),
        }
        assert_eq!(buf, want, "{mode} AES-{bits}");
        match mode {
            "cfb128" => cfb::decrypt_in_place(&aes, &iv(), &mut buf, Segment::Block).unwrap(),
            "cfb8" => cfb::decrypt_in_place(&aes, &iv(), &mut buf, Segment::Octet).unwrap(),
            _ => ofb::apply_in_place(&aes, &iv(), &mut buf).unwrap(),
        }
        assert_eq!(buf, h(PT), "{mode} AES-{bits} decrypt");
        // a short last segment (CFB-b, OFB) is a prefix of the full-block result
        if mode != "cfb8" {
            let mut part = h(PT)[..37].to_vec();
            if mode == "cfb128" {
                cfb::encrypt_in_place(&aes, &iv(), &mut part, Segment::Block).unwrap();
            } else {
                ofb::apply_in_place(&aes, &iv(), &mut part).unwrap();
            }
            assert_eq!(part, want[..37], "{mode} partial");
        }
    }
}

/// CFB1: SP 800-38A F.3.1 gives the first 16 plaintext bits `6bc1` and, for the first 11, the ciphertext bits
/// `01101000101`; the 16-bit results are oracle data (`openssl enc -aes-*-cfb1`) and begin with those 11 bits.
#[test]
fn cfb1() {
    for (k, ct) in [(K128, "68b3"), (K192, "9359"), (K256, "9029")] {
        let aes = Aes::new(&h(k)).unwrap();
        let mut buf = h("6bc1");
        cfb::encrypt_in_place(&aes, &iv(), &mut buf, Segment::Bit).unwrap();
        assert_eq!(buf, h(ct));
        cfb::decrypt_in_place(&aes, &iv(), &mut buf, Segment::Bit).unwrap();
        assert_eq!(buf, h("6bc1"));
    }
    // the 11 read bits: 01101000101 = 0x68 then 101 -> 0xa0 under the top three bits
    let aes = Aes::new(&h(K128)).unwrap();
    let mut buf = h("6bc1");
    cfb::encrypt_bits_in_place(&aes, &iv(), &mut buf, 11).unwrap();
    assert_eq!(buf[0], 0x68);
    assert_eq!(buf[1] >> 5, 0b101);
    assert_eq!(buf[1] & 0x1f, 0xc1 & 0x1f, "bits past the count are left");
    assert!(matches!(
        cfb::encrypt_bits_in_place(&aes, &iv(), &mut buf, 17),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn stream_modes_under_policy() {
    let aes = Aes::new(&h(K128)).unwrap();
    let mut p = Policy::PERMISSIVE;
    let mut buf = h(PT);
    ecb::encrypt_in_place_under_policy(&aes, &mut buf, &p).unwrap();
    cfb::encrypt_in_place_under_policy(&aes, &iv(), &mut buf, Segment::Octet, &p).unwrap();
    ofb::apply_in_place_under_policy(&aes, &iv(), &mut buf, &p).unwrap();
    p.aes_min_key_len = 32;
    assert!(matches!(
        ecb::encrypt_in_place_under_policy(&aes, &mut buf, &p),
        Err(Error::Policy(_))
    ));
    assert!(matches!(
        ofb::apply_in_place_under_policy(&aes, &iv(), &mut buf, &p),
        Err(Error::Policy(_))
    ));
    let fips = Policy::FIPS;
    ecb::decrypt_in_place_under_policy(&aes, &mut buf, &fips).unwrap();
    cfb::decrypt_in_place_under_policy(&aes, &iv(), &mut buf, Segment::Bit, &fips).unwrap();
    for alg in [
        cryptokit::policy::Alg::AesEcb,
        cryptokit::policy::Alg::AesCfb,
        cryptokit::policy::Alg::AesOfb,
    ] {
        let mut q = Policy::PERMISSIVE;
        q.algs = q.algs.without(alg);
        assert!(q.check_alg(alg).is_err());
    }
    let mut q = Policy::PERMISSIVE;
    q.algs = q.algs.without(cryptokit::policy::Alg::AesCfb);
    assert!(matches!(
        cfb::decrypt_in_place_under_policy(&aes, &iv(), &mut buf, Segment::Bit, &q),
        Err(Error::Policy(_))
    ));
}

/// GMAC is GCM with an empty plaintext (SP 800-38D section 5.2); the named API gives exactly the GCM tag, accepts the
/// IKE and ESP nonce layout of RFC 4543 section 3.2 and every tag length of GCM.
#[test]
fn gmac_is_gcm_without_plaintext() {
    for key in [vec![7u8; 16], vec![8u8; 24], vec![9u8; 32]] {
        let g = Gmac::new(&key).unwrap();
        let nonce = gmac_nonce(&[1, 2, 3, 4], &[5, 6, 7, 8, 9, 10, 11, 12]);
        assert_eq!(nonce, [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
        for aad_len in [0usize, 1, 15, 16, 17, 100] {
            let aad: Vec<u8> = (0..aad_len).map(|i| i as u8).collect();
            let mut tag = [0u8; 16];
            g.compute(&nonce, &aad, &mut tag).unwrap();
            if key.len() != 24 {
                let gcm = Aes128Gcm::new(&key[..16]);
                if key.len() == 16 {
                    let mut t2 = [0u8; 16];
                    gcm.unwrap()
                        .seal_detached(&nonce, &aad, &mut [], &mut t2)
                        .unwrap();
                    assert_eq!(tag, t2);
                }
            }
            g.verify(&nonce, &aad, &tag).unwrap();
            for cut in [4usize, 8, 12, 13, 14, 15] {
                let mut t = vec![0u8; cut];
                g.compute(&nonce, &aad, &mut t).unwrap();
                assert_eq!(t, tag[..cut]);
                g.verify(&nonce, &aad, &t).unwrap();
            }
            let mut bad = tag;
            bad[3] ^= 1;
            assert!(g.verify(&nonce, &aad, &bad).is_err());
            // a different nonce length (IKE uses 12; GMAC takes any)
            let mut t = [0u8; 16];
            g.compute(&nonce[..8], &aad, &mut t).unwrap();
            assert_ne!(t, tag);
            g.verify(&nonce[..8], &aad, &t).unwrap();
        }
        assert!(g.compute(&[], b"x", &mut [0u8; 16]).is_err());
        assert!(g.compute(&nonce, b"x", &mut [0u8; 3]).is_err());
        let mut p = Policy::PERMISSIVE;
        p.aead_min_tag_len = 12;
        assert!(matches!(
            g.compute_under_policy(&nonce, b"x", &mut [0u8; 8], &p),
            Err(Error::Policy(_))
        ));
        g.compute_under_policy(&nonce, b"x", &mut [0u8; 12], &p)
            .unwrap();
        g.verify_under_policy(
            &nonce,
            b"x",
            &{
                let mut t = [0u8; 12];
                g.compute(&nonce, b"x", &mut t).unwrap();
                t
            },
            &p,
        )
        .unwrap();
        let mut q = Policy::PERMISSIVE;
        q.algs = q.algs.without(cryptokit::policy::Alg::AesGmac);
        assert!(matches!(
            g.compute_under_policy(&nonce, b"x", &mut [0u8; 16], &q),
            Err(Error::Policy(_))
        ));
    }
    assert!(Gmac::new(&[0u8; 20]).is_err());
}

/// RFC 3566 section 4.6 test cases 1 to 7.
#[test]
fn xcbc_mac_96_rfc3566() {
    let x = Xcbc::new(&h("000102030405060708090a0b0c0d0e0f")).unwrap();
    let msg: Vec<u8> = (0u8..34).collect();
    let cases: [(usize, &str); 6] = [
        (0, "75f0251d528ac01c4573dfd584d79f29"),
        (3, "5b376580ae2f19afe7219ceef172756f"),
        (16, "d2a246fa349b68a79998a4394ff7a263"),
        (20, "47f51b4564966215b8985c63055ed308"),
        (32, "f54f0ec8d2b9f3d36807734bd5283fd4"),
        (34, "becbb3bccdb518a30677d5481fb6b4d8"),
    ];
    for (n, full) in cases {
        assert_eq!(x.mac(&msg[..n]).to_vec(), h(full), "{n} bytes");
        assert_eq!(x.mac96(&msg[..n]).to_vec(), h(full)[..12], "{n} bytes, 96");
        x.verify(&msg[..n], &h(full)[..12]).unwrap();
        // in pieces of every split
        for split in 0..=n {
            let mut s = x.stream();
            s.update(&msg[..split]);
            s.update(&msg[split..n]);
            assert_eq!(s.finalize().to_vec(), h(full), "{n} bytes split at {split}");
        }
    }
    let zeros = [0u8; 1000];
    assert_eq!(
        x.mac(&zeros).to_vec(),
        h("f0dafee895db30253761103b5d84528f")
    );
    assert_eq!(x.mac96(&zeros).to_vec(), h("f0dafee895db30253761103b"));
    let mut bad = h("47f51b4564966215b8985c63");
    bad[11] ^= 0x80;
    assert!(x.verify(&msg[..20], &bad).is_err());
    assert!(x.verify(&msg[..20], &[]).is_err());
    assert!(x.verify(&msg[..20], &[0u8; 17]).is_err());
    assert!(Xcbc::new(&[0u8; 15]).is_err());
    assert!(
        Xcbc::new(&[0u8; 24]).is_err(),
        "RFC 3566 section 4.1: 128-bit keys only"
    );
    let mut p = Policy::PERMISSIVE;
    p.mac_min_tag_len = 13;
    assert!(matches!(
        x.verify_under_policy(&msg[..20], &h("47f51b4564966215b8985c63"), &p),
        Err(Error::Policy(_))
    ));
    assert!(matches!(
        x.verify_under_policy(&msg[..20], &h("47f51b4564966215b8985c63"), &Policy::FIPS),
        Err(Error::Policy(_))
    ));
}

/// RFC 4434 section 2.1.
#[test]
fn xcbc_prf_128_rfc4434() {
    let msg = h("000102030405060708090a0b0c0d0e0f10111213");
    for (key, out) in [
        (
            "000102030405060708090a0b0c0d0e0f",
            "47f51b4564966215b8985c63055ed308",
        ),
        ("00010203040506070809", "0fa087af7d866e7653434e602fdde835"),
        (
            "000102030405060708090a0b0c0d0e0fedcb",
            "8cd3c93ae598a9803006ffb67c40e9e4",
        ),
    ] {
        assert_eq!(
            xcbc::prf128(&h(key), &msg).unwrap().to_vec(),
            h(out),
            "key {key}"
        );
    }
}

/// Lengths that straddle a block, which RFC 3566's cases do not (0, 3, 16, 20, 32, 34, 1000). **Oracle**: a ten-line
/// XCBC written over `cryptography`'s AES-ECB from the RFC 3566 section 4 steps; the same script reproduces RFC 3566 case 4.
#[test]
fn xcbc_lengths_around_a_block_oracle() {
    let key: Vec<u8> = (0..16).collect();
    let x = cryptokit::xcbc::Xcbc::new(&key).unwrap();
    for (n, want) in [
        (15usize, "aa27a28f1f318baab39383912627ee2c"),
        (17, "e1fc6783406f0d5dcaeec82b3b3b5d20"),
        (31, "84648dac8983964496db37f7f76aab92"),
        (33, "14a8e9f48e56c14096fe39ce55ec9921"),
    ] {
        let msg: Vec<u8> = (0..n).map(|i| ((i * 5 + 1) & 255) as u8).collect();
        assert_eq!(x.mac(&msg).to_vec(), h(want), "length {n}");
    }
}
