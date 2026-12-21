//! The OID constants equal the arcs RFC 8018 Appendix C prints (lines 1888-2131), encoded with berkit.

// Test code: narrowing casts on small test values and format arguments kept readable.
#![allow(clippy::pedantic)]

use berkit::oid::encode_object_identifier_u64;
use pemkit_crypt::oids;

fn enc(arcs: &[u64]) -> Vec<u8> {
    let mut buf = [0u8; 32];
    let n = encode_object_identifier_u64(arcs, &mut buf).unwrap();
    buf[..n].to_vec()
}

// rsadsi = 1.2.840.113549, pkcs = rsadsi.1, pkcs-5 = pkcs.5, digestAlgorithm = rsadsi.2, encryptionAlgorithm = rsadsi.3,
// oiw = 1.3.14, nistAlgorithms = 2.16.840.1.101.3.4, aes = nistAlgorithms.1 (Appendix C paragraphs 8, 34, 42).
const RSADSI: [u64; 4] = [1, 2, 840, 113_549];

fn under(base: &[u64], tail: &[u64]) -> Vec<u64> {
    [base, tail].concat()
}

#[test]
fn rfc_8018_arcs_encode_to_the_constants() {
    let pkcs5 = under(&RSADSI, &[1, 5]);
    assert_eq!(enc(&under(&pkcs5, &[13])), oids::ID_PBES2);
    assert_eq!(enc(&under(&pkcs5, &[12])), oids::ID_PBKDF2);
    assert_eq!(enc(&pkcs5), oids::PKCS5_PREFIX);
    for arc in oids::PBES1_ARCS {
        assert_eq!(
            enc(&under(&pkcs5, &[u64::from(arc)])),
            [oids::PKCS5_PREFIX, &[arc]].concat()
        );
    }
    assert_eq!(oids::PBES1_ARCS, [1, 3, 4, 6, 10, 11]);
    let digest = under(&RSADSI, &[2]);
    for (arc, c) in [
        (7, oids::HMAC_SHA1),
        (8, oids::HMAC_SHA224),
        (9, oids::HMAC_SHA256),
        (10, oids::HMAC_SHA384),
        (11, oids::HMAC_SHA512),
    ] {
        assert_eq!(enc(&under(&digest, &[arc])), c, "id-hmacWithSHA arc {arc}");
    }
    let aes = [2, 16, 840, 1, 101, 3, 4, 1];
    assert_eq!(enc(&under(&aes, &[2])), oids::AES128_CBC);
    assert_eq!(enc(&under(&aes, &[22])), oids::AES192_CBC);
    assert_eq!(enc(&under(&aes, &[42])), oids::AES256_CBC);
    let encryption = under(&RSADSI, &[3]);
    assert_eq!(enc(&under(&encryption, &[7])), oids::DES_EDE3_CBC);
    assert_eq!(enc(&under(&encryption, &[2])), oids::RC2_CBC);
    assert_eq!(enc(&under(&encryption, &[9])), oids::RC5_CBC_PAD);
    assert_eq!(enc(&[1, 3, 14, 3, 2, 7]), oids::DES_CBC);
}

#[test]
fn the_constants_are_distinct() {
    let all = [
        oids::ID_PBES2,
        oids::ID_PBKDF2,
        oids::HMAC_SHA1,
        oids::HMAC_SHA224,
        oids::HMAC_SHA256,
        oids::HMAC_SHA384,
        oids::HMAC_SHA512,
        oids::AES128_CBC,
        oids::AES192_CBC,
        oids::AES256_CBC,
        oids::DES_EDE3_CBC,
        oids::RC2_CBC,
        oids::RC5_CBC_PAD,
        oids::DES_CBC,
    ];
    for (i, a) in all.iter().enumerate() {
        for b in &all[i + 1..] {
            assert_ne!(a, b);
        }
    }
}
