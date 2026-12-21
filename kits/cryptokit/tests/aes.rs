//! AES (FIPS 197, SP 800-38A) and CBC.

#![cfg(feature = "aes")]

use cryptokit::aes::Aes;
use cryptokit::cbc;

fn h(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn arr<const N: usize>(s: &str) -> [u8; N] {
    h(s).try_into().unwrap()
}

// ---------------------------------------------------------------- AES

const SP38A_PT: [&str; 4] = [
    "6bc1bee22e409f96e93d7e117393172a",
    "ae2d8a571e03ac9c9eb76fac45af8e51",
    "30c81c46a35ce411e5fbc1191a0a52ef",
    "f69f2445df4f9b17ad2b417be66c3710",
];
const K128: &str = "2b7e151628aed2a6abf7158809cf4f3c";
const K192: &str = "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b";
const K256: &str = "603deb1015ca71be2b73aef0857d7781 1f352c073b6108d72d9810a30914dff4";

/// SP 800-38A F.1.1 to F.1.6: ECB encrypt and decrypt, 128, 192 and 256-bit keys.
#[test]
fn aes_sp800_38a_f1_ecb() {
    let cases: [(&str, [&str; 4]); 3] = [
        (
            K128,
            [
                "3ad77bb40d7a3660a89ecaf32466ef97",
                "f5d3d58503b9699de785895a96fdbaaf",
                "43b1cd7f598ece23881b00e3ed030688",
                "7b0c785e27e8ad3f8223207104725dd4",
            ],
        ),
        (
            K192,
            [
                "bd334f1d6e45f25ff712a214571fa5cc",
                "974104846d0ad3ad7734ecb3ecee4eef",
                "ef7afd2270e2e60adce0ba2face6444e",
                "9a4b41ba738d6c72fb16691603c18e0e",
            ],
        ),
        (
            K256,
            [
                "f3eed1bdb5d2a03c064b5a7e3db181f8",
                "591ccb10d410ed26dc5ba74a31362870",
                "b6ed21b99ca6f4f9f153e7b1beafed1d",
                "23304b7a39f9f3ff067d8d8f9e24ecc7",
            ],
        ),
    ];
    for (key, cts) in cases {
        let aes = Aes::new(&h(key)).unwrap();
        for (pt, ct) in SP38A_PT.iter().zip(cts) {
            let mut b: [u8; 16] = arr(pt);
            aes.encrypt_block(&mut b);
            assert_eq!(b.to_vec(), h(ct), "encrypt, key {key}");
            aes.decrypt_block(&mut b);
            assert_eq!(b.to_vec(), h(pt), "decrypt, key {key}");
        }
    }
}

/// FIPS 197 appendix B: the AES-128 cipher example.
#[test]
fn aes_fips197_appendix_b() {
    let aes = Aes::new(&h(K128)).unwrap();
    let mut b: [u8; 16] = arr("3243f6a8885a308d313198a2e0370734");
    aes.encrypt_block(&mut b);
    assert_eq!(b.to_vec(), h("3925841d02dc09fbdc118597196a0b32"));
    aes.decrypt_block(&mut b);
    assert_eq!(b.to_vec(), h("3243f6a8885a308d313198a2e0370734"));
}

/// The appendix C vectors of the 2001 edition of FIPS 197 (key 00..0f, 00..17, 00..1f; plaintext 0011..ff). The
/// current edition replaces them with a pointer to a website, so these are NOT read from the pinned text: they are
/// cross-checked only against an independent implementation (see docs/notes/cipher.md, unverified source).
#[test]
fn aes_fips197_appendix_c_2001_edition_unverified_source() {
    let pt = "00112233445566778899aabbccddeeff";
    let cases = [
        (16u8, "69c4e0d86a7b0430d8cdb78070b4c55a"),
        (24, "dda97ca4864cdfe06eaf70a0ec0d7191"),
        (32, "8ea2b7ca516745bfeafc49904b496089"),
    ];
    for (n, ct) in cases {
        let key: Vec<u8> = (0..n).collect();
        let aes = Aes::new(&key).unwrap();
        assert_eq!(aes.key_len(), usize::from(n));
        let mut b: [u8; 16] = arr(pt);
        aes.encrypt_block(&mut b);
        assert_eq!(b.to_vec(), h(ct));
        aes.decrypt_block(&mut b);
        assert_eq!(b.to_vec(), h(pt));
    }
}

#[test]
fn aes_debug_does_not_show_key() {
    let aes = Aes::new(&h(K128)).unwrap();
    let s = format!("{aes:?}");
    assert!(s.contains("redacted"));
    assert!(!s.contains("2b7e"));
}

// ---------------------------------------------------------------- CBC

/// SP 800-38A F.2.1 to F.2.6: CBC encrypt and decrypt, 128, 192 and 256-bit keys.
#[test]
fn cbc_sp800_38a_f2() {
    let iv: [u8; 16] = arr("000102030405060708090a0b0c0d0e0f");
    let cases: [(&str, [&str; 4]); 3] = [
        (
            K128,
            [
                "7649abac8119b246cee98e9b12e9197d",
                "5086cb9b507219ee95db113a917678b2",
                "73bed6b8e3c1743b7116e69e22229516",
                "3ff1caa1681fac09120eca307586e1a7",
            ],
        ),
        (
            K192,
            [
                "4f021db243bc633d7178183a9fa071e8",
                "b4d9ada9ad7dedf4e5e738763f69145a",
                "571b242012fb7ae07fa9baac3df102e0",
                "08b0e27988598881d920a9e64f5615cd",
            ],
        ),
        (
            K256,
            [
                "f58c4c04d6e5f1ba779eabfb5f7bfbd6",
                "9cfc4e967edb808d679f777bc6702c7d",
                "39f23369a9d9bacfa530e26304231461",
                "b2eb05e2c39be9fcda6c19078c6a9d1b",
            ],
        ),
    ];
    for (key, cts) in cases {
        let aes = Aes::new(&h(key)).unwrap();
        let pt = h(&SP38A_PT.concat());
        let ct = h(&cts.concat());
        let mut buf = pt.clone();
        cbc::encrypt_in_place(&aes, &iv, &mut buf).unwrap();
        assert_eq!(buf, ct, "encrypt, key {key}");
        cbc::decrypt_in_place(&aes, &iv, &mut buf).unwrap();
        assert_eq!(buf, pt, "decrypt, key {key}");
    }
}

#[test]
fn cbc_rejects_partial_blocks_and_accepts_empty() {
    let aes = Aes::new(&h(K128)).unwrap();
    let iv = [0u8; 16];
    for n in [1usize, 15, 17, 31] {
        let mut buf = vec![0u8; n];
        assert!(
            cbc::encrypt_in_place(&aes, &iv, &mut buf).is_err(),
            "enc {n}"
        );
        assert!(
            cbc::decrypt_in_place(&aes, &iv, &mut buf).is_err(),
            "dec {n}"
        );
        assert_eq!(buf, vec![0u8; n], "buffer untouched on error");
    }
    cbc::encrypt_in_place(&aes, &iv, &mut []).unwrap();
}
