//! The PKCS #12 derivation of RFC 7292 appendix B (and the password encoding of B.1).
//!
//! RFC 7292 prints no test vector for appendix B, so the evidence is **oracle data**, labelled as such:
//! * **Real files.** A PKCS #12 file was made with the `cryptography` package 46.0.7 (OpenSSL) with the password
//!   "Beavis-" followed by e-acute and "x"; the MAC key derived by an independent Python implementation of appendix B.2
//!   (written from the RFC text) verified the HMAC of the file's `authSafe` for SHA-1, SHA-256 and SHA-512, and the key and
//!   IV it derived with ID 1 and 2 decrypted the pbeWithSHAAnd3-KeyTripleDES-CBC bags to well-formed PKCS #7 padding and a
//!   DER SEQUENCE. The salts, iteration counts and derived values of those files are the first vectors here.
//! * **A table** from that same Python implementation (so it is as independent of this crate as the files made it) over
//!   other hashes, ID bytes, empty and long salts and passwords and several output lengths.
//!
//! No constant of this crate comes from any of it.
#![allow(clippy::doc_markdown, clippy::too_many_lines, clippy::type_complexity)]
#![cfg(feature = "pkcs12")]

use cryptokit::Error;
use cryptokit::pkcs12::{BmpPassword, ID_IV, ID_KEY, ID_MAC};

fn h(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// RFC 7292 B.1: the 14 octets of "Beavis".
#[test]
fn bmp_password_beavis() {
    assert_eq!(
        BmpPassword::new("Beavis").as_bytes(),
        h("00 42 00 65 00 61 00 76 00 69 00 73 00 00")
    );
    assert_eq!(BmpPassword::new("").as_bytes(), [0, 0]);
    assert_eq!(BmpPassword::empty_without_terminator().as_bytes(), [0u8; 0]);
    // a character above U+FFFF is a surrogate pair
    assert_eq!(
        BmpPassword::new("\u{1F600}").as_bytes(),
        h("d8 3d de 00 00 00")
    );
    assert_eq!(
        format!("{:?}", BmpPassword::new("secret")),
        "BmpPassword { .. }"
    );
}

/// The files of the header: the password is "Beavis-" e-acute "x", as BMPString with the terminator.
#[cfg(all(feature = "sha1", feature = "sha2"))]
#[test]
fn openssl_made_files() {
    use cryptokit::pkcs12;
    use cryptokit::sha1::Sha1;
    use cryptokit::sha2::{Sha256, Sha512};
    let pw = BmpPassword::new("Beavis-\u{e9}x");
    assert_eq!(pw.as_bytes(), h("004200650061007600690073002d00e900780000"));
    // password integrity mode: ID 3, the hash output length
    let mut key = vec![0u8; 20];
    pkcs12::derive::<Sha1>(
        ID_MAC,
        pw.as_bytes(),
        &h("1c80cff3934a98f0"),
        2048,
        &mut key,
    )
    .unwrap();
    assert_eq!(key, h("157e7d0d001bf01760d0c142b57225627750f510"));
    assert_eq!(
        pkcs12::mac_key::<Sha1>(pw.as_bytes(), &h("1c80cff3934a98f0"), 2048)
            .unwrap()
            .as_bytes(),
        &key[..]
    );
    let mut key = vec![0u8; 32];
    pkcs12::derive::<Sha256>(
        ID_MAC,
        pw.as_bytes(),
        &h("a2d720455f92f031"),
        2048,
        &mut key,
    )
    .unwrap();
    assert_eq!(
        key,
        h("a1f1439df630bbabf5096ebc9bf04ef61faad6ef202cc96e094c7821bf5a5166")
    );
    // SHA-512: v = 1024 bits
    let mut key = vec![0u8; 64];
    pkcs12::derive::<Sha512>(
        ID_MAC,
        pw.as_bytes(),
        &h("697089d79044f622"),
        2048,
        &mut key,
    )
    .unwrap();
    assert_eq!(
        key,
        h(
            "2f97010d758d616282535ea3bd32476be834a4de962d243c65d04757cc4eb4b9f2785856984e33de3265ce13b0497ab6d504238c83d78bddb81460b2e2540bac"
        )
    );
    // password privacy mode, pbeWithSHAAnd3-KeyTripleDES-CBC: a 24-octet key (ID 1) and an 8-octet IV (ID 2), 555 rounds
    for (salt, k, iv) in [
        (
            "09e6539cf39e90cb",
            "3425f86414b2891fe01d4cf230870cde9d46a05566bddaa4",
            "f0e7ffb8b6ef14d4",
        ),
        (
            "552073390c17c762",
            "565f4446d4b9213bb9232315cb09e7a9495656cf0fed3f48",
            "b79b48e76004dc47",
        ),
    ] {
        let mut key = vec![0u8; 24];
        pkcs12::derive::<Sha1>(ID_KEY, pw.as_bytes(), &h(salt), 555, &mut key).unwrap();
        assert_eq!(key, h(k));
        let mut ivb = vec![0u8; 8];
        pkcs12::derive::<Sha1>(ID_IV, pw.as_bytes(), &h(salt), 555, &mut ivb).unwrap();
        assert_eq!(ivb, h(iv));
    }
}

/// The table of the header: (hash, ID, BMP password octets, salt, iterations, octets, derived).
#[cfg(all(feature = "sha1", feature = "sha2", feature = "md5"))]
const TABLE: &[(&str, u8, &str, &str, u64, usize, &str)] = &[
    (
        "sha1",
        1,
        "0042006500610076006900730000",
        "0a58cf64530d823b",
        1,
        24,
        "577b229cf0948ec575d2341130a4db371e73b3829b702f75",
    ),
    (
        "sha1",
        2,
        "0042006500610076006900730000",
        "0a58cf64530d823b",
        1,
        8,
        "3ca2fb349dcdb117",
    ),
    (
        "sha1",
        3,
        "0042006500610076006900730000",
        "0a58cf64530d823b",
        2,
        20,
        "b264ae73ba724172db48dcdf80dbacb44dec3ec8",
    ),
    (
        "sha256",
        3,
        "00780000",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7",
        5,
        32,
        "4f563866a3c828848fbd0c38c32b064e08f2cd28ba64a7b628a366b434fbfca1",
    ),
    (
        "sha384",
        1,
        "00610020006c006f006e006700650072002000700061007300730077006f00720064002000e94e2d0000",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f8081",
        3,
        100,
        "7d84725ffb8f0bf77e1dd9dbf25a4d764ddd0e2a8f3f27f170e6d6b9b27267f5c34b6c3d8dd83c933fea676d9b16fef6c28f013c65a7b53184d7cfb7904d00b7c2c517ad2a6515dd02bb5759c053737f117178908a5922365a6d1ecaf55c99ee0b18b0fd",
    ),
    (
        "sha512",
        3,
        "007000770000",
        "",
        4,
        64,
        "c9a7d43a0fc2800b3022bf82b74052cf2813cf64a4a8628726c04c3ce599291dc198ac7bdd90db16370599d56d38e5083b9c88210d143fb59da7a52284b34d0a",
    ),
    (
        "md5",
        1,
        "",
        "73616c74",
        2,
        24,
        "0a0e05bdee7b5b4729cd00f1dc3399a76f0a1914223f3ffb",
    ),
    (
        "sha224",
        2,
        "00700070007000700070007000700070007000700070007000700070007000700070007000700070007000700070007000700070007000700070007000700070007000700070007000700070007000700070007000700070007000700070007000700070007000700070007000700070007000700070007000700070007000700070007000700070007000700000",
        "737373737373737373",
        1,
        1,
        "c9",
    ),
    (
        "sha512",
        1,
        "00710071007100710071007100710071007100710071007100710071007100710071007100710071007100710071007100710071007100710071007100710071007100710071007100710071007100710071007100710071007100710071007100710071007100710071007100710071007100710071007100710071007100710071007100710071007100710000",
        "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f80",
        2,
        150,
        "248413e52c6c19847818cccec3ebec309d6a12bea9b33d00c3616f6f25a5aa95622b71eb542ae5bfd7e4dfb43406993ff7686dea5e88851704acffc4502f9d46c121822f21b705ab24745e29f7dd2fc7c9f4c985a48e5193f677672386d259d48c9cd8219edd7e12492badf7aca1a2059a02663de0b951524d6e99a59fd1ff78fabde9f94183da14e6050f43882955c0eec883b18c01",
    ),
    (
        "sha1",
        1,
        "0061006200630000",
        "01",
        7,
        41,
        "6c61b6ae712718e88b8c82ed1acf3cbb58a397e06cff229f71d43e91b9e2bd95a0ab470a5e4741443e",
    ),
];

#[cfg(all(feature = "sha1", feature = "sha2", feature = "md5"))]
#[test]
fn oracle_table() {
    use cryptokit::md5::Md5;
    use cryptokit::pkcs12::derive;
    use cryptokit::sha1::Sha1;
    use cryptokit::sha2::{Sha224, Sha256, Sha384, Sha512};
    for &(hash, id, pw, salt, r, n, want) in TABLE {
        let (pw, salt) = (h(pw), h(salt));
        let mut out = vec![0u8; n];
        match hash {
            "sha1" => derive::<Sha1>(id, &pw, &salt, r, &mut out),
            "sha224" => derive::<Sha224>(id, &pw, &salt, r, &mut out),
            "sha256" => derive::<Sha256>(id, &pw, &salt, r, &mut out),
            "sha384" => derive::<Sha384>(id, &pw, &salt, r, &mut out),
            "sha512" => derive::<Sha512>(id, &pw, &salt, r, &mut out),
            "md5" => derive::<Md5>(id, &pw, &salt, r, &mut out),
            other => panic!("{other}"),
        }
        .unwrap();
        assert_eq!(out, h(want), "{hash} id={id} r={r} n={n}");
    }
}

#[cfg(feature = "sha2")]
#[test]
fn refusals_and_policy() {
    use cryptokit::pkcs12::{derive, derive_under_policy};
    use cryptokit::policy::{Alg, AlgSet, Policy};
    use cryptokit::sha2::Sha256;
    let mut out = [0u8; 16];
    assert!(matches!(
        derive::<Sha256>(ID_KEY, b"p", b"s", 0, &mut out),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        derive::<Sha256>(ID_KEY, b"p", b"s", 1, &mut []),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        cryptokit::pkcs12::derive_with_block_len::<Sha256>(0, ID_KEY, b"p", b"s", 1, &mut out),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        cryptokit::pkcs12::derive_with_block_len::<Sha256>(145, ID_KEY, b"p", b"s", 1, &mut out),
        Err(Error::Invalid(_))
    ));
    let mut plain = [0u8; 16];
    derive::<Sha256>(ID_KEY, b"p", b"saltsalt", 3, &mut plain).unwrap();
    derive_under_policy::<Sha256>(ID_KEY, b"p", b"saltsalt", 3, &mut out, &Policy::PERMISSIVE)
        .unwrap();
    assert_eq!(out, plain);
    let mut off = Policy::PERMISSIVE;
    off.algs = AlgSet::ALL.without(Alg::Pkcs12Kdf);
    assert!(matches!(
        derive_under_policy::<Sha256>(ID_KEY, b"p", b"saltsalt", 3, &mut out, &off),
        Err(Error::Policy(_))
    ));
    let mut floor = Policy::PERMISSIVE;
    floor.kdf_min_iterations = 4;
    assert!(matches!(
        derive_under_policy::<Sha256>(ID_KEY, b"p", b"saltsalt", 3, &mut out, &floor),
        Err(Error::Policy(_))
    ));
    assert!(matches!(
        derive_under_policy::<Sha256>(ID_KEY, b"p", b"saltsalt", 3, &mut out, &Policy::FIPS),
        Err(Error::Policy(_))
    ));
}

/// The three purposes give three different values from the same inputs, and the MAC key is the `ID = 3` derivation
/// of the hash's output length.
#[cfg(feature = "sha2")]
#[test]
fn purposes_differ_and_the_mac_is_hmac() {
    use cryptokit::hmac::Hmac;
    use cryptokit::pkcs12::{derive, mac, mac_key};
    use cryptokit::sha2::Sha256;
    let (mut a, mut b, mut c) = ([0u8; 32], [0u8; 32], [0u8; 32]);
    derive::<Sha256>(ID_KEY, b"p", b"s", 2, &mut a).unwrap();
    derive::<Sha256>(ID_IV, b"p", b"s", 2, &mut b).unwrap();
    derive::<Sha256>(ID_MAC, b"p", b"s", 2, &mut c).unwrap();
    assert!(a != b && b != c && a != c);
    assert_eq!(mac_key::<Sha256>(b"p", b"s", 2).unwrap().as_bytes(), &c);
    assert_eq!(
        mac::<Sha256>(b"p", b"s", 2, b"data").unwrap(),
        Hmac::<Sha256>::mac(&c, b"data")
    );
}
