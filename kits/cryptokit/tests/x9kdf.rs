//! The ANSI X9.63 KDF (`src/x963kdf.rs`, RFC 8418 section 2.1) and the ASN.1 KDF of ANSI X9.42 (`src/x942kdf.rs`, RFC 2631
//! section 2.1.2). No RFC prints a vector for either, so the evidence is: the DER of `OtherInfo` and `ECC-CMS-SharedInfo`
//! written out byte by byte below from the ASN.1 of the RFCs; 262 rows of OpenSSL 3.5.6 (`tests/data/ossl_x9kdf.tsv`, oracle
//! data, every row also equal to Python `hashlib` over the same bytes); the counter, the leftmost-octets rule and the limits;
//! and the policy.
#![allow(clippy::too_many_lines, clippy::doc_markdown)]
#![cfg(all(any(feature = "x963kdf", feature = "x942kdf"), feature = "sha2"))]

use cryptokit::error::Error;
use cryptokit::policy::{Alg, Policy};
use cryptokit::sha2::{Sha256, Sha384};

fn h(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// The shared input expansion (`pat` in `tests/data/ossl_sym_oracle.py`).
#[allow(clippy::cast_possible_truncation)]
fn pat(seed: u32, n: usize) -> Vec<u8> {
    let mut x = if seed == 0 { 1 } else { seed };
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 24) as u8
        })
        .collect()
}

/// Runs `$body` with `$T` the hash of the table name; `false` when the feature of that hash is off.
macro_rules! with_hash {
    ($name:expr, $T:ident => $body:block) => {
        match $name {
            #[cfg(feature = "md5")]
            "md5" => {
                type $T = cryptokit::md5::Md5;
                $body
                true
            }
            #[cfg(feature = "sha1")]
            "sha1" => {
                type $T = cryptokit::sha1::Sha1;
                $body
                true
            }
            "sha224" => {
                type $T = cryptokit::sha2::Sha224;
                $body
                true
            }
            "sha256" => {
                type $T = cryptokit::sha2::Sha256;
                $body
                true
            }
            "sha384" => {
                type $T = cryptokit::sha2::Sha384;
                $body
                true
            }
            "sha512" => {
                type $T = cryptokit::sha2::Sha512;
                $body
                true
            }
            "sha512-224" => {
                type $T = cryptokit::sha2::Sha512_224;
                $body
                true
            }
            "sha512-256" => {
                type $T = cryptokit::sha2::Sha512_256;
                $body
                true
            }
            #[cfg(feature = "sha3")]
            "sha3-224" => {
                type $T = cryptokit::sha3::Sha3_224;
                $body
                true
            }
            #[cfg(feature = "sha3")]
            "sha3-256" => {
                type $T = cryptokit::sha3::Sha3_256;
                $body
                true
            }
            #[cfg(feature = "sha3")]
            "sha3-384" => {
                type $T = cryptokit::sha3::Sha3_384;
                $body
                true
            }
            #[cfg(feature = "sha3")]
            "sha3-512" => {
                type $T = cryptokit::sha3::Sha3_512;
                $body
                true
            }
            _ => false,
        }
    };
}

/// A table length that is present: more than zero.
fn positive(n: i64) -> Option<usize> {
    usize::try_from(n).ok().filter(|&n| n > 0)
}

fn rows() -> impl Iterator<Item = Vec<&'static str>> {
    include_str!("data/ossl_x9kdf.tsv")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| l.split('|').collect())
}

/// 262 rows: the X9.63 rows (all twelve hashes), the `X942KDF-CONCAT` rows (the same bytes), and the ASN.1 rows over eight
/// hashes, four key-wrap OIDs, `partyAInfo` of 1 to 65536 octets (DER lengths of one, two and three octets), the optional
/// fields `[1]` and `[3]`, and `suppPubInfo` present, absent and not a length.
#[test]
fn the_x9_kdfs_match_openssl() {
    let (mut x963, mut concat, mut asn1, mut skipped) = (0, 0, 0, 0);
    for f in rows() {
        let hash = f[1];
        match f[0] {
            "x963" | "x942concat" => {
                let (zl, il, ol, seed): (usize, usize, usize, u32) = (
                    f[2].parse().unwrap(),
                    f[3].parse().unwrap(),
                    f[4].parse().unwrap(),
                    f[5].parse().unwrap(),
                );
                let (z, info, want) = (pat(seed, zl), pat(seed + 1, il), h(f[6]));
                let done = with_hash!(hash, T => {
                    let mut out = vec![0u8; ol];
                    #[cfg(feature = "x963kdf")]
                    {
                        cryptokit::x963kdf::derive::<T>(&z, &info, &mut out).unwrap();
                        assert_eq!(out, want, "{} {hash} z {zl} info {il} out {ol}", f[0]);
                    }
                    #[cfg(not(feature = "x963kdf"))]
                    let _ = (&z, &info, &want, &mut out);
                });
                if done {
                    if f[0] == "x963" {
                        x963 += 1;
                    } else {
                        concat += 1;
                    }
                } else {
                    skipped += 1;
                }
            }
            "x942asn1" => {
                let (zzl, oi, ol, seed): (usize, usize, usize, u32) = (
                    f[2].parse().unwrap(),
                    f[3].parse().unwrap(),
                    f[5].parse().unwrap(),
                    f[6].parse().unwrap(),
                );
                let _ = oi;
                let lens: Vec<i64> = f[4].split(',').map(|x| x.parse().unwrap()).collect();
                let (oid, want) = (h(f[7]), h(f[8]));
                let zz = pat(seed, zzl);
                let a = positive(lens[0]).map(|n| pat(seed + 1, n));
                let b = positive(lens[1]).map(|n| pat(seed + 2, n));
                let v = positive(lens[3]).map(|n| pat(seed + 3, n));
                let pubi = if lens[2] == 0 {
                    Some((u32::try_from(ol).unwrap() * 8).to_be_bytes().to_vec())
                } else {
                    positive(lens[2]).map(|n| pat(seed + 4, n))
                };
                let done = with_hash!(hash, T => {
                    let mut out = vec![0u8; ol];
                    #[cfg(feature = "x942kdf")]
                    {
                        let mut info = cryptokit::x942kdf::OtherInfo::new(&oid).unwrap();
                        if let Some(a) = &a { info = info.party_a_info(a); }
                        if let Some(b) = &b { info = info.party_b_info(b); }
                        if let Some(p) = &pubi { info = info.supp_pub_info(p); }
                        if let Some(v) = &v { info = info.supp_priv_info(v); }
                        cryptokit::x942kdf::derive_asn1::<T>(&zz, &info, &mut out).unwrap();
                        assert_eq!(out, want, "x942asn1 {hash} {} out {ol}", f[4]);
                    }
                    #[cfg(not(feature = "x942kdf"))]
                    let _ = (&oid, &zz, &a, &b, &v, &pubi, &want, &mut out);
                });
                if done { asn1 += 1 } else { skipped += 1 }
            }
            other => panic!("unknown row kind {other}"),
        }
    }
    println!("x963 {x963}, x942concat {concat}, x942asn1 {asn1}, skipped {skipped}");
    #[cfg(all(
        feature = "x963kdf",
        feature = "x942kdf",
        feature = "sha3",
        feature = "sha1",
        feature = "md5"
    ))]
    {
        assert_eq!((x963, concat, asn1, skipped), (84, 60, 118, 0));
    }
}

/// X9.63 puts the counter after `Z`; the counter of SP 800-56A and RFC 7518 (`sp80056c::concat_kdf`) is in front of it. OpenSSL's
/// `X942KDF-CONCAT` is the X9.63 order, so the two are different functions of the same inputs.
#[cfg(all(feature = "x963kdf", feature = "sp80056c"))]
#[test]
fn the_x963_counter_follows_z_and_the_sp80056a_counter_precedes_it() {
    use cryptokit::{sp80056c, x963kdf};
    let (z, info) = (pat(1, 32), pat(2, 11));
    let (mut a, mut b) = ([0u8; 40], [0u8; 40]);
    x963kdf::derive::<Sha256>(&z, &info, &mut a).unwrap();
    sp80056c::concat_kdf::<Sha256>(&z, &info, &mut b).unwrap();
    assert_ne!(a, b);
    // by hand: the first block is SHA-256 (Z || 00 00 00 01 || info), the second the same with 00 00 00 02
    let mut m = z.clone();
    m.extend_from_slice(&[0, 0, 0, 1]);
    m.extend_from_slice(&info);
    assert_eq!(a[..32], cryptokit::sha2::sha256(&m));
    m[32 + 3] = 2;
    assert_eq!(a[32..], cryptokit::sha2::sha256(&m)[..8]);
}

/// The derivation takes the leftmost octets of the concatenation, so a shorter output is a prefix of a longer one.
#[cfg(feature = "x963kdf")]
#[test]
fn x963_outputs_are_prefixes_and_the_limits_hold() {
    use cryptokit::x963kdf::derive;
    let (z, info) = (pat(3, 20), pat(4, 7));
    let mut long = [0u8; 100];
    derive::<Sha256>(&z, &info, &mut long).unwrap();
    for n in [1, 2, 31, 32, 33, 64, 65, 99] {
        let mut part = vec![0u8; n];
        derive::<Sha256>(&z, &info, &mut part).unwrap();
        assert_eq!(part, long[..n], "{n}");
    }
    assert!(matches!(
        derive::<Sha256>(&z, &info, &mut []),
        Err(Error::Invalid(_))
    ));
    // empty Z and empty SharedInfo are inputs, not errors
    let mut out = [0u8; 8];
    derive::<Sha256>(&[], &[], &mut out).unwrap();
    assert_eq!(out, cryptokit::sha2::sha256(&[0, 0, 0, 1])[..8]);
    // another hash is another function
    let mut other = [0u8; 8];
    derive::<Sha384>(&[], &[], &mut other).unwrap();
    assert_ne!(out, other);
}

/// RFC 5753 section 7.2: `ECC-CMS-SharedInfo`, written out. AES-256 wrap (`id-aes256-wrap`, absent parameters), no `ukm`, a
/// 256-bit key: `suppPubInfo` is "00 00 01 00" (the RFC's own example for AES-256).
#[cfg(feature = "x963kdf")]
#[test]
fn ecc_cms_shared_info_is_the_der_of_rfc_5753_section_7_2() {
    use cryptokit::x963kdf::ecc_cms_shared_info;
    let aes256_wrap = h("300b 0609 608648016503040 12d");
    assert_eq!(
        ecc_cms_shared_info(&aes256_wrap, None, 256).unwrap(),
        h("3015 300b 0609 608648016503040 12d a206 0404 00000100")
    );
    // with a ukm of 64 octets: [0] EXPLICIT OCTET STRING, between keyInfo and suppPubInfo
    let ukm: Vec<u8> = (0..64).collect();
    let mut want = h("3059 300b 0609 608648016503040 12d a042 0440");
    want.extend_from_slice(&ukm);
    want.extend_from_slice(&h("a206 0404 00000100"));
    assert_eq!(
        ecc_cms_shared_info(&aes256_wrap, Some(&ukm), 256).unwrap(),
        want
    );
    // 3DES wrap carries NULL parameters (RFC 5753: "3DES wrap has NULL parameters"); 192 key bits is 00 00 00 C0
    let des3 = h("300f 060b 2a864886f70d0109100306 0500");
    assert_eq!(
        ecc_cms_shared_info(&des3, None, 192).unwrap(),
        h("3019 300f 060b 2a864886f70d0109100306 0500 a206 0404 000000c0")
    );
    // the empty ukm is present (a zero-length OCTET STRING), not absent
    assert_eq!(
        ecc_cms_shared_info(&aes256_wrap, Some(&[]), 256).unwrap(),
        h("3019 300b 0609 608648016503040 12d a002 0400 a206 0404 00000100")
    );
    // a ukm of 200 octets: a two-octet DER length for the OCTET STRING and for the [0] and the outer SEQUENCE
    let ukm = vec![7u8; 200];
    let got = ecc_cms_shared_info(&aes256_wrap, Some(&ukm), 128).unwrap();
    assert_eq!(&got[..3], [0x30, 0x81, 0xe3]);
    assert_eq!(&got[16..23], [0xa0, 0x81, 0xcb, 0x04, 0x81, 0xc8, 7]);
    assert_eq!(got.len(), 3 + 0xe3);
    // keyInfo must be exactly one SEQUENCE
    for bad in [
        &[][..],
        &[0x30],
        &[0x31, 0x00],
        &[0x30, 0x01],
        &[0x30, 0x00, 0x00],
        &[0x30, 0x81],
        &[0x30, 0x80, 0x00, 0x00],
        &[0x30, 0x89, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    ] {
        assert!(
            matches!(ecc_cms_shared_info(bad, None, 128), Err(Error::Invalid(_))),
            "{bad:?}"
        );
    }
    assert!(ecc_cms_shared_info(&[0x30, 0x00], None, 128).is_ok());
    assert!(ecc_cms_shared_info(&[0x30, 0x81, 0x01, 0x05], None, 128).is_ok());
}

/// A definite length of `usize::MAX` octets in the long form must be refused, not added to the header length: `header + len`
/// overflowed and panicked in a build with overflow checks (review round 13).
#[cfg(feature = "x963kdf")]
#[test]
fn ecc_cms_shared_info_refuses_a_length_that_overflows_the_header_sum() {
    use cryptokit::x963kdf::ecc_cms_shared_info;
    for n in 1..=core::mem::size_of::<usize>() {
        let mut der = vec![0x30, 0x80 | u8::try_from(n).unwrap()];
        der.extend(core::iter::repeat_n(0xff, n));
        der.extend_from_slice(&[0; 4]);
        assert!(
            matches!(ecc_cms_shared_info(&der, None, 128), Err(Error::Invalid(_))),
            "{n} length octets"
        );
    }
}

/// RFC 2631 section 2.1.2: `OtherInfo` with `id-aes128-wrap` (RFC 3565 section 2.3.2), counter 1, `suppPubInfo` 128 bits, written
/// out; then with `partyAInfo` of 512 bits; then the counter of the second block.
#[cfg(feature = "x942kdf")]
#[test]
fn other_info_is_the_der_of_rfc_2631_section_2_1_2() {
    use cryptokit::x942kdf::{OtherInfo, key_bits};
    let oid = h("608648016503040105");
    let pub128 = key_bits(16).unwrap();
    assert_eq!(pub128, [0, 0, 0, 0x80]);
    // RFC 2631: "for 3DES it would be the byte sequence 00 00 00 C0"
    assert_eq!(key_bits(24).unwrap(), [0, 0, 0, 0xc0]);
    let info = OtherInfo::new(&oid).unwrap().supp_pub_info(&pub128);
    assert_eq!(
        info.der(1),
        h("301b 3011 0609 608648016503040105 0404 00000001 a206 0404 00000080")
    );
    assert_eq!(
        info.der(2),
        h("301b 3011 0609 608648016503040105 0404 00000002 a206 0404 00000080")
    );
    assert_eq!(info.der(0x0102_0304)[15..21], h("0404 01020304"));
    let a: Vec<u8> = (0..64).collect();
    let info = info.party_a_info(&a);
    let mut want = h("305f 3011 0609 608648016503040105 0404 00000001 a042 0440");
    want.extend_from_slice(&a);
    want.extend_from_slice(&h("a206 0404 00000080"));
    assert_eq!(info.der(1), want);
    // the tag order is [0], [1], [2], [3]; present-but-empty is encoded (OpenSSL cannot express it)
    let (b, p) = ([1u8, 2], [9u8]);
    let full = OtherInfo::new(&oid)
        .unwrap()
        .supp_priv_info(&p)
        .supp_pub_info(&pub128)
        .party_b_info(&b)
        .party_a_info(&[]);
    assert_eq!(
        full.der(1),
        h(
            "302a 3011 0609 608648016503040105 0404 00000001 a002 0400 a104 0402 0102 a206 0404 00000080 a303 0401 09"
        )
    );
    // no suppPubInfo at all (RFC 2631 requires it, X9.42 does not): the field is left out
    assert_eq!(
        OtherInfo::new(&oid).unwrap().der(1),
        h("3013 3011 0609 608648016503040105 0404 00000001")
    );
    // a long OID: subidentifiers over 127 are multi-octet, and the value octets are written as they are
    let long = h("2b 06 01 04 01 86 8d 1f 01 02");
    assert!(OtherInfo::new(&long).is_ok());
    assert_eq!(
        OtherInfo::new(&long).unwrap().der(1)[..6],
        h("3014 3012 060a")
    );
    // Debug names no octets
    let shown = format!(
        "{:?}",
        OtherInfo::new(&oid)
            .unwrap()
            .supp_priv_info(&[0xa7, 0xb3, 0xc5])
    );
    assert!(
        !shown.to_lowercase().contains("a7") && !shown.contains("167"),
        "{shown}"
    );
}

/// Object identifier value octets that cannot be one are refused; the key bit count has to fit 32 bits.
#[cfg(feature = "x942kdf")]
#[test]
fn bad_object_identifiers_and_lengths_are_refused() {
    use cryptokit::x942kdf::{OtherInfo, key_bits};
    for bad in [
        &[][..],
        &[0x86],
        &[0x2b, 0x86],
        &[0x80, 0x01],
        &[0x2b, 0x80, 0x81, 0x01],
        &[0x2b, 0x01, 0x80],
    ] {
        assert!(
            matches!(OtherInfo::new(bad), Err(Error::Invalid(_))),
            "{bad:02x?}"
        );
    }
    for good in [
        &[0x2b][..],
        &[0x2a, 0x86, 0x48],
        &[0x60, 0x86, 0x48, 0x01, 0x65, 3, 4, 1, 0x2d],
        &[0x2b, 0x00, 0x7f],
    ] {
        assert!(OtherInfo::new(good).is_ok(), "{good:02x?}");
    }
    assert_eq!(key_bits(0).unwrap(), [0; 4]);
    assert_eq!(key_bits(0x1fff_ffff).unwrap(), [0xff, 0xff, 0xff, 0xf8]);
    assert!(matches!(key_bits(0x2000_0000), Err(Error::TooLong(_))));
    assert!(matches!(key_bits(usize::MAX), Err(Error::TooLong(_))));
}

/// The ASN.1 KDF: counter inside `keyInfo` and per block, prefix property, leading zeros of `ZZ` kept (a shorter `ZZ` is another
/// input), and the refusals.
#[cfg(feature = "x942kdf")]
#[test]
fn x942_asn1_outputs_are_prefixes_and_zz_keeps_its_leading_zeros() {
    use cryptokit::x942kdf::{OtherInfo, derive_asn1, key_bits};
    let oid = h("608648016503040105");
    let bits = key_bits(100).unwrap();
    let info = OtherInfo::new(&oid).unwrap().supp_pub_info(&bits);
    let zz = [0u8, 0, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18];
    let mut long = [0u8; 100];
    derive_asn1::<Sha256>(&zz, &info, &mut long).unwrap();
    // block i is SHA-256 (ZZ || DER (OtherInfo (i)))
    for i in 0..4u32 {
        let mut m = zz.to_vec();
        m.extend(info.der(i + 1));
        let d = cryptokit::sha2::sha256(&m);
        let at = 32 * i as usize;
        let n = (100 - at).min(32);
        assert_eq!(long[at..at + n], d[..n], "block {i}");
    }
    for n in [1, 31, 32, 33, 64, 99] {
        let mut part = vec![0u8; n];
        derive_asn1::<Sha256>(&zz, &info, &mut part).unwrap();
        assert_eq!(part, long[..n]);
    }
    let mut stripped = [0u8; 100];
    derive_asn1::<Sha256>(&zz[2..], &info, &mut stripped).unwrap();
    assert_ne!(
        stripped, long,
        "the leading zero octets of ZZ are part of the input"
    );
    assert!(matches!(
        derive_asn1::<Sha256>(&zz, &info, &mut []),
        Err(Error::Invalid(_))
    ));
}

/// The policy: both are allowed by the permissive and the FIPS profiles (SP 800-135 Rev. 1 section 5.1 approves them with a
/// FIPS 180 hash), refused by CNSA 2.0 (not listed), and the output floor of the profile applies.
#[test]
fn the_policy_switches_and_floors_apply() {
    let _ = Alg::Hkdf;
    #[cfg(feature = "x963kdf")]
    {
        use cryptokit::x963kdf::derive_under_policy;
        let (z, info) = ([1u8; 32], b"info");
        let mut out = [0u8; 16];
        derive_under_policy::<Sha256>(&z, info, &mut out, &Policy::PERMISSIVE).unwrap();
        derive_under_policy::<Sha256>(&z, info, &mut out, &Policy::FIPS).unwrap();
        assert!(matches!(
            derive_under_policy::<Sha256>(&z, info, &mut out, &Policy::CNSA2),
            Err(Error::Policy(_))
        ));
        // the FIPS floor on derived keys is 14 octets
        assert!(matches!(
            derive_under_policy::<Sha256>(&z, info, &mut [0u8; 13], &Policy::FIPS),
            Err(Error::Policy(_))
        ));
        derive_under_policy::<Sha256>(&z, info, &mut [0u8; 14], &Policy::FIPS).unwrap();
        // the algorithm switch alone
        let mut p = Policy::PERMISSIVE;
        p.algs = p.algs.without(Alg::X963Kdf);
        assert!(matches!(
            derive_under_policy::<Sha256>(&z, info, &mut out, &p),
            Err(Error::Policy(_))
        ));
        assert!(Policy::FIPS.check_alg(Alg::X963Kdf).is_ok());
        // a hash the policy does not name
        let mut p = Policy::PERMISSIVE;
        p.mac_hashes = p.mac_hashes.without(cryptokit::policy::HashId::Sha256);
        assert!(matches!(
            derive_under_policy::<Sha256>(&z, info, &mut out, &p),
            Err(Error::Policy(_))
        ));
        derive_under_policy::<Sha384>(&z, info, &mut out, &p).unwrap();
    }
    #[cfg(feature = "x942kdf")]
    {
        use cryptokit::x942kdf::{OtherInfo, derive_asn1_under_policy};
        let oid = h("608648016503040105");
        let info = OtherInfo::new(&oid).unwrap();
        let zz = [1u8; 32];
        let mut out = [0u8; 16];
        derive_asn1_under_policy::<Sha256>(&zz, &info, &mut out, &Policy::PERMISSIVE).unwrap();
        derive_asn1_under_policy::<Sha256>(&zz, &info, &mut out, &Policy::FIPS).unwrap();
        assert!(matches!(
            derive_asn1_under_policy::<Sha256>(&zz, &info, &mut out, &Policy::CNSA2),
            Err(Error::Policy(_))
        ));
        assert!(matches!(
            derive_asn1_under_policy::<Sha256>(&zz, &info, &mut [0u8; 13], &Policy::FIPS),
            Err(Error::Policy(_))
        ));
        let mut p = Policy::PERMISSIVE;
        p.algs = p.algs.without(Alg::X942Kdf);
        assert!(matches!(
            derive_asn1_under_policy::<Sha256>(&zz, &info, &mut out, &p),
            Err(Error::Policy(_))
        ));
        assert!(Policy::FIPS.check_alg(Alg::X942Kdf).is_ok());
    }
}

/// The self-tests of the two functions run, and agree with the public functions on their own vectors.
#[cfg(all(feature = "selftest", feature = "x963kdf", feature = "x942kdf"))]
#[test]
fn the_self_tests_pass() {
    assert_eq!(cryptokit::selftest::kdf_x963(), Ok(()));
    assert_eq!(cryptokit::selftest::kdf_x942(), Ok(()));
}
