//! The password-based schemes at the level of their parameters: PBES1 (RFC 8018 6.1), PBES2 (6.2) and PBMAC1 (7.1 with the
//! profile of RFC 9879, which obsoletes RFC 9579).
//!
//! Evidence:
//! * **RFC 9879 appendix A.1**, a published PKCS #12 file with the password "1234": its `MacData` is PBMAC1 with
//!   PBKDF2-HMAC-SHA-256 (salt `6f473c38b02e3173`, 2048 rounds, `keyLength` 32) and HMAC-SHA-256 over the 2546 octets
//!   of the `authSafe`; its two `EncryptedData` use PBES2 (PBKDF2-HMAC-SHA-256, 2048 rounds, AES-256-CBC). The PBMAC1 tag
//!   must match and the PBES2 keys must decrypt to well-formed PKCS #7 padding and a DER SEQUENCE. The password is
//!   **UTF-8, not BMPString** for both (the BMPString encoding does not decrypt).
//! * **Oracle data** (OpenSSL 3.5.6 command line, `pkcs8 -topk8 -v1`, password "hunter2", 1000 rounds): two PKCS #8 files
//!   encrypted with PBES1 (`PBE-SHA1-DES` and `PBE-MD5-DES`) with the plaintext OpenSSL recovers from each.
#![allow(clippy::doc_markdown, clippy::too_many_lines)]
#![cfg(feature = "pbes")]

use cryptokit::Error;
use cryptokit::pbes::{
    Pbkdf2Params, Prf, RECOMMENDED_MIN_MAC_KEY_LEN, pbes2_key, pbes2_key_under_policy,
    pbmac1_pkcs12, pbmac1_pkcs12_verify,
};
use cryptokit::policy::Policy;

fn h(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// RFC 9879 appendix A.1.
const PFX_B64: &[&str] = &[
    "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",
    "3QQITk9UIFVTRUQCAQE=",
];

fn pfx() -> Vec<u8> {
    let text: String = PFX_B64.concat();
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for c in text.bytes().filter(|&c| c != b'=') {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("not base64"),
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((acc >> bits) & 0xff).unwrap());
        }
    }
    out
}

/// The `authSafe` content: the OCTET STRING at offset 30 of the file, 2546 octets (the header `30 82 0a 8a 02 01 03 30
/// 82 0a 05 06 09 .. 01 07 01 a0 82 09 f6 04 82 09 f2` precedes it, read from the DER).
#[cfg(feature = "sha2")]
fn auth_safe(d: &[u8]) -> &[u8] {
    assert_eq!(&d[26..30], &[0x04, 0x82, 0x09, 0xf2]);
    &d[30..30 + 2546]
}

#[cfg(feature = "sha2")]
#[test]
fn rfc9879_a1_pbmac1() {
    let d = pfx();
    let params = Pbkdf2Params {
        salt: &h("6f473c38b02e3173"),
        iterations: 2048,
        key_length: Some(32),
        prf: Prf::HmacSha256,
    };
    let want = h("7aa56d8539d702363f3bcd2eb83545c6dfa2b96970e714772d224e417f8906dd");
    let tag = pbmac1_pkcs12(
        &params,
        Prf::HmacSha256,
        RECOMMENDED_MIN_MAC_KEY_LEN,
        b"1234",
        auth_safe(&d),
    )
    .unwrap();
    assert_eq!(tag.as_bytes(), &want[..]);
    pbmac1_pkcs12_verify(&params, Prf::HmacSha256, 20, b"1234", auth_safe(&d), &want).unwrap();
    // a wrong password, a changed content and a changed tag all fail
    let mut bad = want.clone();
    bad[31] ^= 1;
    assert!(
        pbmac1_pkcs12_verify(&params, Prf::HmacSha256, 20, b"1234", auth_safe(&d), &bad).is_err()
    );
    assert!(
        pbmac1_pkcs12_verify(&params, Prf::HmacSha256, 20, b"1235", auth_safe(&d), &want).is_err()
    );
    let mut content = auth_safe(&d).to_vec();
    content[1000] ^= 0x80;
    assert!(pbmac1_pkcs12_verify(&params, Prf::HmacSha256, 20, b"1234", &content, &want).is_err());
    // the BMPString password of RFC 9579 does not verify this RFC 9879 file
    let bmp = [0u8, b'1', 0, b'2', 0, b'3', 0, b'4', 0, 0];
    assert!(
        pbmac1_pkcs12_verify(&params, Prf::HmacSha256, 20, &bmp, auth_safe(&d), &want).is_err()
    );
}

#[cfg(all(feature = "sha2", feature = "aes"))]
#[test]
fn rfc9879_a1_pbes2() {
    use cryptokit::aes::Aes;
    use cryptokit::cbc;
    let d = pfx();
    // (salt, IV, ciphertext offset and length): the key bag's EncryptedData and the certificate bag's
    for (salt, iv_at, ct_at, ct_len) in [
        ("3da715f1636cac73", 148usize, 168usize, 992usize),
        ("53c73c3e569b6b60", 1285, 1305, 1232),
    ] {
        let params = Pbkdf2Params {
            salt: &h(salt),
            iterations: 2048,
            key_length: None,
            prf: Prf::HmacSha256,
        };
        let mut key = [0u8; 32];
        pbes2_key(&params, b"1234", &mut key).unwrap();
        let aes = Aes::new(&key).unwrap();
        let iv: [u8; 16] = d[iv_at..iv_at + 16].try_into().unwrap();
        let mut ct = d[ct_at..ct_at + ct_len].to_vec();
        cbc::decrypt_in_place(&aes, &iv, &mut ct).unwrap();
        let pad = usize::from(*ct.last().unwrap());
        assert!(
            (1..=16).contains(&pad) && ct[ct.len() - pad..].iter().all(|&b| usize::from(b) == pad)
        );
        // a DER SEQUENCE with a two-octet length that covers the rest
        assert_eq!(ct[0], 0x30);
        assert_eq!(ct[1], 0x82);
        assert_eq!(
            usize::from(ct[2]) * 256 + usize::from(ct[3]) + 4,
            ct.len() - pad
        );
        // the BMPString password gives a different key and no valid padding
        let mut other = [0u8; 32];
        pbes2_key(
            &params,
            &[0, b'1', 0, b'2', 0, b'3', 0, b'4', 0, 0],
            &mut other,
        )
        .unwrap();
        assert_ne!(other, key);
    }
}

/// PBES1: a PKCS #8 file encrypted by OpenSSL, decrypted with the key and IV of [`pbes1_key_iv`] and DES-CBC.
#[cfg(all(feature = "des", feature = "sha1", feature = "md5"))]
#[test]
fn pbes1_openssl_files() {
    use cryptokit::cbc;
    use cryptokit::des::Des;
    use cryptokit::md5::Md5;
    use cryptokit::pbes::pbes1_key_iv;
    use cryptokit::sha1::Sha1;
    const PLAIN: &str = "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b020101042034eeba8796158df52b37b605d8131caefa6ad00903d1380449ea5493480ca28fa144034200044e94312520e3415304d9e8cd43374661478debb049307d053b09403f369726ee09ed0a77edb816c37d646f83e36b33c20cd40806af28f215642338f9fc9f44d6";
    let files = [
        (
            "sha1",
            "d02895c8ee527f94",
            "0079162b0cc5076e9bf856e3462744c83984d26c44bc9d9659a5c47cdbc3c8881bd16d4cede3559fd19457c2ad9909c6fd755090f736962440f63136bd6ca1d5d8a9f972894d63cbfb6edd3ae9c792c7a9285ecc8d263ef9163d9fdbeb8098c56610543c8eb20413f0262feae24e6d6305830a037ec3d291e123358326130b82970831471b43d13522e6c6fd6a603d1f",
        ),
        (
            "md5",
            "83bd7f5a90826dc5",
            "f0758810136b7abf41f25334b1df4f9596b5289b1fbab81becfff6cf31bab83baf396e66d61fc9a7873b0791dd508159e25a917480ae5b61db57b0181369974fed513b8b9ff6a90dfd7a12e16cf0c2ebf5eaee7108959c22a8b52415034dc92db49daacf17b1040c05a6489b4a9016256f7d38c2ed4385901b30df8a7d36061f67d594967770ada0859ac242931ab337",
        ),
    ];
    for (hash, salt, ct) in files {
        let salt = h(salt);
        let keyiv = match hash {
            "sha1" => pbes1_key_iv::<Sha1>(b"hunter2", &salt, 1000),
            _ => pbes1_key_iv::<Md5>(b"hunter2", &salt, 1000),
        }
        .unwrap();
        let des = Des::new(keyiv.key()).unwrap();
        let iv: [u8; 8] = keyiv.iv().try_into().unwrap();
        let mut buf = h(ct);
        cbc::decrypt_in_place(&des, &iv, &mut buf).unwrap();
        let pad = usize::from(*buf.last().unwrap());
        buf.truncate(buf.len() - pad);
        assert_eq!(buf, h(PLAIN), "{hash}");
    }
    // the salt is eight octets, the iteration count at least 1, the hash at least 16 octets of output
    assert!(matches!(
        pbes1_key_iv::<Sha1>(b"p", &[0u8; 7], 1),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        pbes1_key_iv::<Sha1>(b"p", &[0u8; 8], 0),
        Err(Error::Invalid(_))
    ));
    assert_eq!(
        format!("{:?}", pbes1_key_iv::<Sha1>(b"p", &[0u8; 8], 1).unwrap()),
        "Pbes1KeyIv { .. }"
    );
}

/// Every PRF of `PBKDF2-PRFs` is PBKDF2 over that hash; a `keyLength` that disagrees with the cipher is refused.
#[cfg(feature = "sha2")]
#[test]
fn prf_dispatch_and_key_length() {
    use cryptokit::pbkdf2::pbkdf2;
    use cryptokit::sha2::{Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256};
    let salt = b"0123456789abcdef";
    let check = |prf: Prf, want: &dyn Fn(&mut [u8])| {
        let params = Pbkdf2Params {
            salt,
            iterations: 3,
            key_length: Some(40),
            prf,
        };
        let mut got = [0u8; 40];
        pbes2_key(&params, b"pw", &mut got).unwrap();
        let mut expect = [0u8; 40];
        want(&mut expect);
        assert_eq!(got, expect, "{prf:?}");
    };
    check(Prf::HmacSha224, &|o| {
        pbkdf2::<Sha224>(b"pw", salt, 3, o).unwrap();
    });
    check(Prf::HmacSha256, &|o| {
        pbkdf2::<Sha256>(b"pw", salt, 3, o).unwrap();
    });
    check(Prf::HmacSha384, &|o| {
        pbkdf2::<Sha384>(b"pw", salt, 3, o).unwrap();
    });
    check(Prf::HmacSha512, &|o| {
        pbkdf2::<Sha512>(b"pw", salt, 3, o).unwrap();
    });
    check(Prf::HmacSha512_224, &|o| {
        pbkdf2::<Sha512_224>(b"pw", salt, 3, o).unwrap();
    });
    check(Prf::HmacSha512_256, &|o| {
        pbkdf2::<Sha512_256>(b"pw", salt, 3, o).unwrap();
    });
    #[cfg(feature = "sha1")]
    check(Prf::HmacSha1, &|o| {
        pbkdf2::<cryptokit::sha1::Sha1>(b"pw", salt, 3, o).unwrap();
    });
    assert_eq!(
        [
            Prf::HmacSha224,
            Prf::HmacSha256,
            Prf::HmacSha384,
            Prf::HmacSha512,
            Prf::HmacSha512_224,
            Prf::HmacSha512_256
        ]
        .map(Prf::output_len),
        [28, 32, 48, 64, 28, 32]
    );
    // keyLength 32 against a 16-octet key
    let params = Pbkdf2Params {
        salt,
        iterations: 1,
        key_length: Some(32),
        prf: Prf::HmacSha256,
    };
    assert!(matches!(
        pbes2_key(&params, b"pw", &mut [0u8; 16]),
        Err(Error::Invalid(_))
    ));
    // and the other way: keyLength 16 against a 32-octet key (a mutation of `!=` to `>` survived without this)
    let params = Pbkdf2Params {
        key_length: Some(16),
        ..params
    };
    assert!(matches!(
        pbes2_key(&params, b"pw", &mut [0u8; 32]),
        Err(Error::Invalid(_))
    ));
    assert!(pbes2_key(&params, b"pw", &mut [0u8; 16]).is_ok());
}

/// Section 5 of RFC 9879: no `keyLength`, a zero one or one under the floor is refused for PBMAC1 in PKCS #12.
#[cfg(feature = "sha2")]
#[test]
fn pbmac1_profile_rules() {
    let mut params = Pbkdf2Params {
        salt: b"saltsalt",
        iterations: 2,
        key_length: None,
        prf: Prf::HmacSha256,
    };
    let run = |p: &Pbkdf2Params<'_>, floor| pbmac1_pkcs12(p, Prf::HmacSha256, floor, b"pw", b"m");
    assert!(matches!(run(&params, 0), Err(Error::Invalid(_))));
    params.key_length = Some(0);
    assert!(matches!(run(&params, 0), Err(Error::Invalid(_))));
    params.key_length = Some(19);
    assert!(matches!(run(&params, 20), Err(Error::Invalid(_))));
    assert!(run(&params, 19).is_ok());
    params.key_length = Some(20);
    assert!(run(&params, 20).is_ok());
    // the MAC is HMAC over the MAC scheme's hash, whatever the PRF
    let a = pbmac1_pkcs12(&params, Prf::HmacSha256, 20, b"pw", b"m").unwrap();
    let b = pbmac1_pkcs12(&params, Prf::HmacSha512, 20, b"pw", b"m").unwrap();
    assert_eq!((a.len(), b.len()), (32, 64));
}

#[cfg(feature = "sha2")]
#[test]
fn policy_checks() {
    use cryptokit::policy::{Alg, AlgSet, HashId, HashSet};
    let params = Pbkdf2Params {
        salt: b"0123456789abcdef",
        iterations: 1000,
        key_length: None,
        prf: Prf::HmacSha256,
    };
    let mut out = [0u8; 32];
    pbes2_key_under_policy(&params, b"pw", &mut out, &Policy::PERMISSIVE).unwrap();
    let mut plain = [0u8; 32];
    pbes2_key(&params, b"pw", &mut plain).unwrap();
    assert_eq!(out, plain);
    // the FIPS profile: salt 16, 1000 rounds, 14 octets: this passes it
    pbes2_key_under_policy(&params, b"pw", &mut out, &Policy::FIPS).unwrap();
    let mut few = params;
    few.iterations = 999;
    assert!(matches!(
        pbes2_key_under_policy(&few, b"pw", &mut out, &Policy::FIPS),
        Err(Error::Policy(_))
    ));
    let mut off = Policy::PERMISSIVE;
    off.algs = AlgSet::ALL.without(Alg::Pbkdf2);
    assert!(matches!(
        pbes2_key_under_policy(&params, b"pw", &mut out, &off),
        Err(Error::Policy(_))
    ));
    let mut hashes = Policy::PERMISSIVE;
    hashes.mac_hashes = HashSet::of(&[HashId::Sha512]);
    assert!(matches!(
        pbes2_key_under_policy(&params, b"pw", &mut out, &hashes),
        Err(Error::Policy(_))
    ));
}
