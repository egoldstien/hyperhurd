//! RFC 9367 (TLS 1.3 GOST) appendix A: the record protection of both examples (TLSTREE with the constants of section 4.1.2
//! table 1, MGM with the nonce of section 4.1.1) and, from example 1, the `CertificateVerify` signature of section 5.3, whose
//! value is `r` then `s`, each little-endian: verified with the public key of the example's certificate.
#![cfg(all(feature = "gostsym", feature = "gost3410"))]
#![allow(clippy::pedantic, clippy::too_many_lines)]

use cryptokit::gost3410::{ParamSet, PublicKey, Signature};
use cryptokit::gostsym::{
    TLSTREE13_KUZNYECHIK_S, TLSTREE13_MAGMA_L, tls13_open, tls13_seal, tlstree,
};
use cryptokit::hash::Hash;
use cryptokit::kuznyechik::Kuznyechik;
use cryptokit::magma::Magma;
use cryptokit::streebog::Streebog256;

fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    assert!(s.len() % 2 == 0);
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn key32(s: &str) -> [u8; 32] {
    unhex(s).try_into().unwrap()
}

/// Example 1, `TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S`: the handshake records with the server handshake key.
#[test]
fn rfc_9367_a1_kuznyechik_mgm_s_records() {
    let root = key32(
        "E1 37 64 B5 4B 9E 1B 47 D4 33 98 D6 D2 16 DF 24 C2 89 A3 96 AB 6C 5B 52 4B BB 9C 06 F3 9F EF 01",
    );
    let iv = unhex("69 69 FF AA A4 52 52 81 EE BB EB 4C BD 0B 64 0E");
    let leaf = tlstree(&root, 0, TLSTREE13_KUZNYECHIK_S).unwrap();
    assert_eq!(
        leaf.as_bytes(),
        &unhex(
            "56 EE 18 13 72 72 49 C9 DC DF 35 13 78 7E DB 93 DF 62 C6 1E E7 B1 26 C5 0F 26 C0 AA AF AE 00 E1"
        )[..]
    );
    // the same leaf for 0 to 7 (C_3 ends in 0xF8), a new one at 8
    for i in 1..8 {
        assert_eq!(tlstree(&root, i, TLSTREE13_KUZNYECHIK_S).unwrap(), leaf);
    }
    assert_ne!(tlstree(&root, 8, TLSTREE13_KUZNYECHIK_S).unwrap(), leaf);

    // seqnum 0: EncryptedExtensions
    let aad = unhex("17 03 03 00 17");
    let plain = unhex("08 00 00 02 00 00 16");
    let want = unhex("94 0E 5D 2C 75 3A E5 FE BD 20 01 2C C9 E3 EB 24 A3 79 84 1E 02 AB BE");
    let got =
        tls13_seal::<Kuznyechik>(&root, &iv, 0, TLSTREE13_KUZNYECHIK_S, &aad, &plain).unwrap();
    assert_eq!(got, want);
    assert_eq!(
        tls13_open::<Kuznyechik>(&root, &iv, 0, TLSTREE13_KUZNYECHIK_S, &aad, &got).unwrap(),
        plain
    );

    // seqnum 2: the CertificateVerify record, nonce ending ...0C
    let aad = unhex("17 03 03 00 59");
    let plain = unhex(
        "0F 00 00 44 07 0A 00 40 A0 AA 13 91 5C 5B 80 C6 02 E2 FD 85 80 4F 99 2C 77 15 97 AD 37 85 7A D6 \
         BC 2A 9D 7B C5 FE BE C3 7C 72 94 BA A2 3C F6 9D 03 E4 71 0B D7 08 13 FD AC 59 6B C1 58 E7 56 BD \
         37 1C 44 2E 95 22 DE 87 16",
    );
    let want = unhex(
        "52631D5BFDF48254BDFB5F9E02A6A527 0163BCE1E0D818E8D74176535C6CDD25 2DE065AE77984A65ADBA036D59CF45B9 \
         A0047BABCCD0B28044D34BCFD09E6E46 27044B26FE5CA734FCB08607146F41A8 71C3F95384B48ADABC",
    );
    let got =
        tls13_seal::<Kuznyechik>(&root, &iv, 2, TLSTREE13_KUZNYECHIK_S, &aad, &plain).unwrap();
    assert_eq!(got, want);
    // a flipped bit, a wrong sequence number or a wrong header is refused
    for i in [0, 40, got.len() - 1] {
        let mut bad = got.clone();
        bad[i] ^= 1;
        assert!(
            tls13_open::<Kuznyechik>(&root, &iv, 2, TLSTREE13_KUZNYECHIK_S, &aad, &bad).is_err()
        );
    }
    assert!(tls13_open::<Kuznyechik>(&root, &iv, 3, TLSTREE13_KUZNYECHIK_S, &aad, &got).is_err());
    assert!(
        tls13_open::<Kuznyechik>(
            &root,
            &iv,
            2,
            TLSTREE13_KUZNYECHIK_S,
            &unhex("17 03 03 00 58"),
            &got
        )
        .is_err()
    );
}

/// Example 2, `TLS_GOSTR341112_256_WITH_MAGMA_MGM_L`: application records with the server application key; the tree changes
/// its second level between sequence numbers 127 and 128.
#[test]
fn rfc_9367_a2_magma_mgm_l_records() {
    let root = key32(
        "15 D9 2C 51 47 B2 13 10 ED ED F5 5B 3D 7A B7 76 81 7D 6F E2 FC F2 30 D7 E3 F2 92 75 F6 E2 41 EC",
    );
    let iv = unhex("71 2E 2F 11 CD 50 6E B9");
    let k0 = unhex(
        "7B B8 81 55 35 98 DE F5 34 FC AF 9B 77 A3 35 5B C3 BC A3 87 4D 67 40 F6 CB F5 C1 B6 D3 5C 65 ED",
    );
    let k128 = unhex(
        "93 D5 D6 E1 03 6F DF B3 EF BF 31 E6 DA 5E EC E6 85 17 1C 97 7F F9 CD 6C 3A 3F 67 C0 22 4A B6 EB",
    );
    for (i, k) in [
        (0u64, &k0),
        (1, &k0),
        (127, &k0),
        (128, &k128),
        (129, &k128),
        (130, &k128),
    ] {
        assert_eq!(
            tlstree(&root, i, TLSTREE13_MAGMA_L).unwrap().as_bytes(),
            &k[..],
            "seqnum {i}"
        );
    }

    // seqnum 130: the alert record, complete
    let got = tls13_seal::<Magma>(
        &root,
        &iv,
        130,
        TLSTREE13_MAGMA_L,
        &unhex("17 03 03 00 0B"),
        &unhex("01 00 15"),
    )
    .unwrap();
    assert_eq!(got, unhex("44 7A 3F AE 8F 86 C1 35 18 9B 10"));

    // seqnum 0 and 1: 1024 zeros and the content type 0x17, then the 8-octet tag; the RFC prints the first 155 and the last 158
    // octets of each 1033-octet record
    let aad = unhex("17 03 03 04 09");
    let mut plain = vec![0u8; 1024];
    plain.push(0x17);
    let rec0 = tls13_seal::<Magma>(&root, &iv, 0, TLSTREE13_MAGMA_L, &aad, &plain).unwrap();
    assert_eq!(rec0.len(), 0x409);
    assert_eq!(
        rec0[..155],
        unhex(
            "7CAA82039F67326C2D735EE809B57750 945F5CE2B0C47B8EF1ECADA3D3F1AD9E 3FBA5926FDB2B61197D08B8B1399167B \
             6C249C90C0A3101452FD72078FBFB057 31E06215019395DDCF44AA763DCB1ACA 8B3F47D033FBA12E7C0FBB4DFBDABD8B \
             97E996E8E36231BE8015412B90CCCFBB E2BC967E597FC2E7B251A9BBEBAA245B 63139387203DB90BD1BF5300A5B577BF \
             46793DB1AA30FEDFD1E6A5"
        )[..]
    );
    assert_eq!(
        rec0[0x409 - 158..],
        unhex(
            "E1D55816BFD6BFFBF6E6FB23D86117D2 47441BC211D078199C1F8340BE808BA6 E5BE092B9E081E95D4A57672A07970A6 \
             1FEF2F4B12A0F401FA30B813FE7CD1BF 881485157381B8489EC36296C6EE7538 0FB1DAA1B1473358FD87AA41D5DBA089 \
             F528BD5F3B41B34002D945D7E0C49EFA 54A4EFB0DA4049F5F248B3F7D46FEC05 A25BBE0A5120106BC21C1EA25EFF3125 \
             E079CA0F7FFA56FD89C1A80DA0A3"
        )[..]
    );
    let rec1 = tls13_seal::<Magma>(&root, &iv, 1, TLSTREE13_MAGMA_L, &aad, &plain).unwrap();
    assert_eq!(
        rec1[..155],
        unhex(
            "DC593FC6FAFC5191242B632E144504A2 61AEF332970FF8316FA4DE507BFB471E A83C713FF950791078FD9A3178D02682 \
             66E12BC970FFB1EE4A56600DF32ABF9F A318FF45C91CDEF42E1C1D450059729B 1BB6925F773A1E8F304E7AB143F0FC16 \
             EF16BC4E0DF60D76DE43390F9CD257DE D256209B1675378FE6822CBB19A53620 BD5B240282CF4977F1C572AB3B1DD6CF \
             497F2757286B7E49CF80C7"
        )[..]
    );
    assert_eq!(
        rec1[0x409 - 158..],
        unhex(
            "EE2E29D3F79640D9CA3C35181B9CE939 CA16A862AC460424B6AEF6B89D533406 7724CCF2466A804F09FAB3EBE737F99C \
             6498EFF2379CAD6596C3C352F4426876 95ACBC4FB44B5D069FB66605E47945FE 2F11509FF7B5961BE8AB43EC2060D822 \
             A994D97C59C8058C951708029AE0BEDA 8045ECA025FE02E6D2EFAF13202012E9 E34358DE79E561CCEC8F549E70073EE6 \
             938F4A1AAE97465970D65260604C"
        )[..]
    );
    assert_eq!(
        tls13_open::<Magma>(&root, &iv, 1, TLSTREE13_MAGMA_L, &aad, &rec1).unwrap(),
        plain
    );
}

/// RFC 9367 example 1: the signature of the `CertificateVerify` (`gostr34102012_256b`, the curve `id-GostR3410-2001-CryptoPro-
/// A-ParamSet`) over the content of RFC 8446 section 4.4.3, verified with the key of the example's certificate; `r` and `s`
/// are each little-endian (section 5.3), the key `x` then `y` little-endian.
#[test]
fn rfc_9367_a1_certificate_verify_signature() {
    let q = unhex(
        "F3 83 CE E8 30 48 B4 EB 14 C7 1A 7F 6D E4 4A 37 CE 11 A6 AC 17 50 F1 CF B8 DA D8 A3 8C CD D8 FD \
         06 65 6F 7C FC 07 5F 40 83 C3 71 62 21 47 8F 1E E2 4C 6B 1B 70 CC E3 C7 2A FD 2A CE 65 C7 75 BC",
    );
    assert_eq!(q.len(), 64);
    let key = PublicKey::from_xy_le(ParamSet::Gc256B, &q).unwrap();
    let sgn = unhex(
        "A0 AA 13 91 5C 5B 80 C6 02 E2 FD 85 80 4F 99 2C 77 15 97 AD 37 85 7A D6 BC 2A 9D 7B C5 FE BE C3 \
         7C 72 94 BA A2 3C F6 9D 03 E4 71 0B D7 08 13 FD AC 59 6B C1 58 E7 56 BD 37 1C 44 2E 95 22 DE 87",
    );
    let th = unhex(
        "E0 CC 4B C1 4B EC 5D 13 19 2C DC 66 22 B4 FD A9 67 6A 1B 50 E4 56 83 0B B5 F0 7E 01 21 22 73 06",
    );
    let mut m = vec![0x20u8; 64];
    m.extend_from_slice(b"TLS 1.3, server CertificateVerify");
    m.push(0);
    m.extend_from_slice(&th);
    let digest = Streebog256::digest(&m);
    let sig = Signature::from_r_s_le(ParamSet::Gc256B, &sgn).unwrap();
    assert!(key.verify(digest.as_bytes(), &sig).unwrap());
    // the big-endian reading of the same octets is not the signature, and a changed message is refused
    assert!(
        Signature::from_r_s_be(ParamSet::Gc256B, &sgn)
            .map_or(true, |s| !key.verify(digest.as_bytes(), &s).unwrap())
    );
    m[70] ^= 1;
    assert!(
        !key.verify(Streebog256::digest(&m).as_bytes(), &sig)
            .unwrap()
    );
}

/// RFC 9367 section 4.1.2 table 1, read from the served text: the three constants of each cipher suite. Two of the four
/// suites (`KUZNYECHIK_MGM_L` and `MAGMA_MGM_S`) have no record example in the RFC, so these literals are their only check.
#[test]
fn rfc_9367_table_1_constants() {
    use cryptokit::gostsym::{TLSTREE13_KUZNYECHIK_L, TLSTREE13_MAGMA_S};
    assert_eq!(
        TLSTREE13_KUZNYECHIK_L.0,
        [
            0xf800_0000_0000_0000,
            0xffff_fff0_0000_0000,
            0xffff_ffff_ffff_e000
        ]
    );
    assert_eq!(
        TLSTREE13_MAGMA_L.0,
        [
            0xffe0_0000_0000_0000,
            0xffff_ffff_c000_0000,
            0xffff_ffff_ffff_ff80
        ]
    );
    assert_eq!(
        TLSTREE13_KUZNYECHIK_S.0,
        [
            0xffff_ffff_e000_0000,
            0xffff_ffff_ffff_0000,
            0xffff_ffff_ffff_fff8
        ]
    );
    assert_eq!(
        TLSTREE13_MAGMA_S.0,
        [
            0xffff_ffff_fc00_0000,
            0xffff_ffff_ffff_e000,
            0xffff_ffff_ffff_ffff
        ]
    );
}

/// RFC 9367 section 4.1.1: the first bit of the nonce is cleared, whatever the first bit of the per-record IV is (MGM
/// takes a nonce whose first bit is 0).
#[test]
fn the_nonce_clears_its_first_bit() {
    let root = key32(
        "E1 37 64 B5 4B 9E 1B 47 D4 33 98 D6 D2 16 DF 24 C2 89 A3 96 AB 6C 5B 52 4B BB 9C 06 F3 9F EF 01",
    );
    let low = unhex("69 69 FF AA A4 52 52 81 EE BB EB 4C BD 0B 64 0E");
    let mut high = low.clone();
    high[0] |= 0x80;
    let a = tls13_seal::<Kuznyechik>(&root, &low, 3, TLSTREE13_KUZNYECHIK_S, b"aad", b"payload")
        .unwrap();
    let b = tls13_seal::<Kuznyechik>(&root, &high, 3, TLSTREE13_KUZNYECHIK_S, b"aad", b"payload")
        .unwrap();
    assert_eq!(a, b);
}
