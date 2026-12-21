//! AES-GCM seal and open.

#![cfg(feature = "gcm")]

use cryptokit::Error;
use cryptokit::aead::Aead;
use cryptokit::gcm::{Aes128Gcm, Aes256Gcm};

fn h(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

// ---------------------------------------------------------------- GCM

type GcmCase = (
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
);

/// UNVERIFIED SOURCE, kept as extra cases next to the published vectors below. (name, key, iv, aad, plaintext, ciphertext, tag). The McGrew-Viega GCM specification test cases 1-4 (128-bit
/// key) and 13-16 (256-bit key), which have 96-bit IVs. The GCM specification is not in the pinned corpus
/// (SP 800-38D holds no vectors), so the inputs are transcribed from memory and the outputs were produced and
/// cross-checked with an independent implementation (OpenSSL via Python); see docs/notes/cipher.md, unverified source.
const GCM_CASES: &[GcmCase] = &[
    (
        "tc1",
        "00000000000000000000000000000000",
        "000000000000000000000000",
        "",
        "",
        "",
        "58e2fccefa7e3061367f1d57a4e7455a",
    ),
    (
        "tc2",
        "00000000000000000000000000000000",
        "000000000000000000000000",
        "",
        "00000000000000000000000000000000",
        "0388dace60b6a392f328c2b971b2fe78",
        "ab6e47d42cec13bdf53a67b21257bddf",
    ),
    (
        "tc3",
        "feffe9928665731c6d6a8f9467308308",
        "cafebabefacedbaddecaf888",
        "",
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
        "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091473f5985",
        "4d5c2af327cd64a62cf35abd2ba6fab4",
    ),
    (
        "tc4",
        "feffe9928665731c6d6a8f9467308308",
        "cafebabefacedbaddecaf888",
        "feedfacedeadbeeffeedfacedeadbeefabaddad2",
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
        "5bc94fbc3221a5db94fae95ae7121a47",
    ),
    (
        "tc13",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "000000000000000000000000",
        "",
        "",
        "",
        "530f8afbc74536b9a963b4f1c4cb738b",
    ),
    (
        "tc14",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "000000000000000000000000",
        "",
        "00000000000000000000000000000000",
        "cea7403d4d606b6e074ec5d3baf39d18",
        "d0d1c8a799996bf0265b98b5d48ab919",
    ),
    (
        "tc15",
        "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
        "cafebabefacedbaddecaf888",
        "",
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255",
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662898015ad",
        "b094dac5d93471bdec1a502270e3cc6c",
    ),
    (
        "tc16",
        "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
        "cafebabefacedbaddecaf888",
        "feedfacedeadbeeffeedfacedeadbeefabaddad2",
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
        "76fc6ece0f4e1768cddf8853bb2d551b",
    ),
];

fn gcm_for(key: &[u8]) -> Box<dyn Aead> {
    if key.len() == 16 {
        Box::new(Aes128Gcm::new(key).unwrap())
    } else {
        Box::new(Aes256Gcm::new(key).unwrap())
    }
}

#[test]
fn gcm_spec_cases_seal_and_open() {
    for (name, key, iv, aad, pt, ct, tag) in GCM_CASES {
        let g = gcm_for(&h(key));
        let (iv, aad) = (h(iv), h(aad));
        let mut buf = h(pt);
        let mut t = [0u8; 16];
        g.seal_detached(&iv, &aad, &mut buf, &mut t).unwrap();
        assert_eq!(buf, h(ct), "{name} ciphertext");
        assert_eq!(t.to_vec(), h(tag), "{name} tag");
        g.open_detached(&iv, &aad, &mut buf, &t).unwrap();
        assert_eq!(buf, h(pt), "{name} plaintext");
        let mut joined = h(pt);
        joined.extend([0u8; 16]);
        g.seal(&iv, &aad, &mut joined).unwrap();
        assert_eq!(joined, h(&format!("{ct}{tag}")), "{name} joined");
        let n = g.open(&iv, &aad, &mut joined).unwrap();
        assert_eq!(&joined[..n], &h(pt)[..], "{name} joined open");
    }
}

#[test]
fn gcm_rejects_an_empty_iv_and_bad_tag_lengths() {
    let g = Aes128Gcm::new(&[0u8; 16]).unwrap();
    let mut t = [0u8; 16];
    // Every IV of one octet or more is a GCM IV (SP 800-38D section 5.2.1.1; test cases 5 and 6 use 64-bit and 480-bit
    // IVs, the Wycheproof files `tests/wycheproof_cipher.rs` run the rest); only the empty one is not.
    let iv = [];
    assert!(g.seal_detached(&iv, &[], &mut [], &mut t).is_err());
    assert!(g.open_detached(&iv, &[], &mut [], &t).is_err());
    let iv = [0u8; 12];
    // A tag is 4, 8 or 12 to 16 octets (SP 800-38D section 5.2.1.2); nothing else.
    for n in [0usize, 1, 2, 3, 5, 6, 7, 9, 10, 11, 17, 32] {
        let mut tag = vec![0u8; n];
        assert!(
            g.seal_detached(&iv, &[], &mut [], &mut tag).is_err(),
            "tag {n}"
        );
        assert!(g.open_detached(&iv, &[], &mut [], &tag).is_err(), "tag {n}");
    }
    assert_eq!(g.seal(&iv, &[], &mut [0u8; 15]), Err(Error::Truncated));
    assert_eq!(g.open(&iv, &[], &mut [0u8; 15]), Err(Error::Truncated));
    for n in [0usize, 15, 17, 24, 32] {
        assert!(Aes128Gcm::new(&vec![0u8; n]).is_err());
    }
    for n in [0usize, 16, 24, 31, 33] {
        assert!(Aes256Gcm::new(&vec![0u8; n]).is_err());
    }
}

/// RFC 7714 section 16 (RTP) and section 17 (RTCP) `AEAD_AES_128_GCM` and `AEAD_AES_256_GCM` known answers, read from
/// `tests/data/rfc7714_gcm.txt`, carried byte for byte from `tlskit` 3e0632a (its header names the RFC text it was
/// transcribed from, with that file's SHA-256). Rows: name|key|iv|aad|plaintext|ciphertext|tag|H.
const RFC7714: &str = include_str!("data/rfc7714_gcm.txt");

fn rfc7714_rows() -> Vec<Vec<&'static str>> {
    let rows: Vec<Vec<&str>> = RFC7714
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| l.split('|').collect())
        .collect();
    assert_eq!(rows.len(), 6, "the data file must carry all six cases");
    for r in &rows {
        assert_eq!(r.len(), 8, "{}", r[0]);
    }
    rows
}

#[test]
fn gcm_published_vectors() {
    for r in rfc7714_rows() {
        let (name, key, iv, aad, pt, ct, tag, hh) =
            (r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7]);
        let g = gcm_for(&h(key));
        let (iv, aad) = (h(iv), h(aad));
        let mut buf = h(pt);
        let mut t = [0u8; 16];
        g.seal_detached(&iv, &aad, &mut buf, &mut t).unwrap();
        assert_eq!(buf, h(ct), "{name} ciphertext");
        assert_eq!(t.to_vec(), h(tag), "{name} tag");
        g.open_detached(&iv, &aad, &mut buf, &t).unwrap();
        assert_eq!(buf, h(pt), "{name} plaintext");
        // The RFC prints the hash subkey H = AES_K(0^128): an AES-128 and AES-256 block answer.
        let mut zero = [0u8; 16];
        cryptokit::aes::Aes::new(&h(key))
            .unwrap()
            .encrypt_block(&mut zero);
        assert_eq!(zero.to_vec(), h(hh), "{name} H");
    }
}
