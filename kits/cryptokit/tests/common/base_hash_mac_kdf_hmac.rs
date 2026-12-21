//! HMAC cases, ported from `tlskit` 3e0632a `tests/hmac.rs` (RFC 4231 section 4 and RFC 6234 section 8.5), with the
//! HMAC-MD5 cases of RFC 2202 section 2 added.

use crate::util::hex;
use cryptokit::hash::Hash;
use cryptokit::hmac::Hmac;
use cryptokit::sha1::Sha1;
use cryptokit::sha2::{Sha224, Sha256, Sha384, Sha512};

/// Every case.
pub fn all() {
    rfc4231_hmac_sha2();
    rfc6234_hmac_sha1();
    hmac_streaming_and_verify();
    hmac_key_length_boundaries_differ();
    #[cfg(feature = "md5")]
    rfc2202_hmac_md5();
}

fn mac<H: Hash>(key: &[u8], data: &[u8]) -> String {
    hex(Hmac::<H>::mac(key, data).as_bytes())
}

struct Case {
    key: Vec<u8>,
    data: Vec<u8>,
    // SHA-224, SHA-256, SHA-384, SHA-512
    tags: [&'static str; 4],
}

fn rfc4231_cases() -> Vec<Case> {
    vec![
        Case {
            key: vec![0x0b; 20],
            data: b"Hi There".to_vec(),
            tags: [
                "896fb1128abbdf196832107cd49df33f47b4b1169912ba4f53684b22",
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
                "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6",
                "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854",
            ],
        },
        Case {
            key: b"Jefe".to_vec(),
            data: b"what do ya want for nothing?".to_vec(),
            tags: [
                "a30e01098bc6dbbf45690f3a7e9e6d0f8bbea2a39e6148008fd05e44",
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
                "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649",
                "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
            ],
        },
        Case {
            key: vec![0xaa; 20],
            data: vec![0xdd; 50],
            tags: [
                "7fb3cb3588c6c1f6ffa9694d7d6ad2649365b0c1f65d69d1ec8333ea",
                "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
                "88062608d3e6ad8a0aa2ace014c8a86f0aa635d947ac9febe83ef4e55966144b2a5ab39dc13814b94e3ab6e101a34f27",
                "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb",
            ],
        },
        Case {
            key: (1..=25).collect(),
            data: vec![0xcd; 50],
            tags: [
                "6c11506874013cac6a2abc1bb382627cec6a90d86efc012de7afec5a",
                "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
                "3e8a69b7783c25851933ab6290af6ca77a9981480850009cc5577c6e1f573b4e6801dd23c4a7d679ccf8a386c674cffb",
                "b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3dba91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd",
            ],
        },
        // Case 5 is a truncation test: tags are the leading 16 octets and are checked as prefixes.
        Case {
            key: vec![0x0c; 20],
            data: b"Test With Truncation".to_vec(),
            tags: [
                "0e2aea68a90c8d37c988bcdb9fca6fa8",
                "a3b6167473100ee06e0c796c2955552b",
                "3abf34c3503b2a23a46efc619baef897",
                "415fad6271580a531d4179bc891d87a6",
            ],
        },
        Case {
            key: vec![0xaa; 131],
            data: b"Test Using Larger Than Block-Size Key - Hash Key First".to_vec(),
            tags: [
                "95e9a0db962095adaebe9b2d6f0dbce2d499f112f2d2b7273fa6870e",
                "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
                "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952",
                "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598",
            ],
        },
        Case {
            key: vec![0xaa; 131],
            data: b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.".to_vec(),
            tags: [
                "3a854166ac5d9f023f54d517d0b39dbd946770db9c2b95c9f6f565d1",
                "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
                "6617178e941f020d351e2f254e8fd32c602420feb0b8fb9adccebb82461e99c5a678cc31e799176d3860e6110c46523e",
                "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58",
            ],
        },
    ]
}

fn rfc4231_hmac_sha2() {
    for (n, c) in rfc4231_cases().iter().enumerate() {
        let got = [
            mac::<Sha224>(&c.key, &c.data),
            mac::<Sha256>(&c.key, &c.data),
            mac::<Sha384>(&c.key, &c.data),
            mac::<Sha512>(&c.key, &c.data),
        ];
        for (g, want) in got.iter().zip(c.tags) {
            if n == 4 {
                assert!(g.starts_with(want), "case 5 prefix {want}");
            } else {
                assert_eq!(g, want, "case {}", n + 1);
            }
        }
    }
}

/// RFC 6234 section 8.5, HMAC tests 1 and 2 (HMAC-SHA-1).
fn rfc6234_hmac_sha1() {
    assert_eq!(
        mac::<Sha1>(&[0x0b; 20], b"Hi There"),
        "b617318655057264e28bc0b6fb378c8ef146be00"
    );
    assert_eq!(
        mac::<Sha1>(b"Jefe", b"what do ya want for nothing?"),
        "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"
    );
}

fn hmac_streaming_and_verify() {
    let key = [0x0b; 20];
    let mut h = Hmac::<Sha256>::new(&key);
    h.update(b"Hi ");
    h.update(b"There");
    let tag = h.clone().finalize();
    assert_eq!(tag, Hmac::<Sha256>::mac(&key, b"Hi There"));
    assert!(h.clone().verify(tag.as_bytes()));
    let mut bad = tag.as_bytes().to_vec();
    for i in 0..bad.len() {
        bad[i] ^= 1;
        assert!(!h.clone().verify(&bad), "flip at {i} accepted");
        bad[i] ^= 1;
    }
    assert!(!h.clone().verify(&bad[..31]));
    assert!(!h.verify(&[]));
}

/// An HMAC key of exactly the block size is used as is; one octet more is hashed first.
fn hmac_key_length_boundaries_differ() {
    let a = Hmac::<Sha256>::mac(&[7; 64], b"m");
    let b = Hmac::<Sha256>::mac(&[7; 65], b"m");
    let hashed = Hmac::<Sha256>::mac(Sha256::digest(&[7; 65]).as_bytes(), b"m");
    assert_ne!(a, b);
    assert_eq!(b, hashed);
    let wrongly_hashed = Hmac::<Sha256>::mac(Sha256::digest(&[7; 64]).as_bytes(), b"m");
    assert_ne!(a, wrongly_hashed, "a block-sized key was hashed first");
}

/// RFC 2202 section 2: the seven HMAC-MD5 test cases.
#[cfg(feature = "md5")]
fn rfc2202_hmac_md5() {
    let key25: Vec<u8> = (1..=25).collect();
    let cases: [(&[u8], &[u8], &str); 7] = [
        (&[0x0b; 16], b"Hi There", "9294727a3638bb1c13f48ef8158bfc9d"),
        (
            b"Jefe",
            b"what do ya want for nothing?",
            "750c783e6ab0b503eaa86e310a5db738",
        ),
        (&[0xaa; 16], &[0xdd; 50], "56be34521d144c88dbb8c733f0e8b3f6"),
        (&key25, &[0xcd; 50], "697eaf0aca3a3aea3a75164746ffaa79"),
        (
            &[0x0c; 16],
            b"Test With Truncation",
            "56461ef2342edc00f9bab995690efd4c",
        ),
        (
            &[0xaa; 80],
            b"Test Using Larger Than Block-Size Key - Hash Key First",
            "6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd",
        ),
        (
            &[0xaa; 80],
            b"Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data",
            "6f630fad67cda0ee1fb1f562db3aa53e",
        ),
    ];
    for (n, (key, data, want)) in cases.into_iter().enumerate() {
        assert_eq!(
            mac::<cryptokit::md5::Md5>(key, data),
            want,
            "case {}",
            n + 1
        );
    }
}
