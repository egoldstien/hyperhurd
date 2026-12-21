//! The GOST symmetric protocol pieces (feature `gostsym`): `CTR-ACPKM` against RFC 8645 appendix A.2.1 (its AES-256 vector,
//! the only one that RFC prints) and, over Kuznyechik and Magma, inside the `CTR_OMAC` records of RFC 9189 appendix A.1.2
//! (which cross one and two section boundaries); `TLSTREE` against RFC 9189 appendix A.1.1; `KExp15` and `KImp15` against
//! its appendix A.1.3; and the eight `KTREE` examples of RFC 9227 appendix A.
#![cfg(feature = "gostsym")]
#![allow(clippy::pedantic, clippy::too_many_lines)]

use cryptokit::aes::Aes;
use cryptokit::cmac::Cmac;
use cryptokit::gostsym::{
    CtrAcpkm, KtreeCipher, KtreeIndex, KtreeSa, RekeyCipher, TLSTREE_KUZNYECHIK, TLSTREE_MAGMA,
    TlsTreeConstants, acpkm, acpkm_master, kexp15, kimp15, omac_acpkm_master, tlstree,
};
use cryptokit::kuznyechik::Kuznyechik;
use cryptokit::magma::Magma;

fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    assert!(s.len() % 2 == 0);
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// RFC 8645 appendix A.2.1, `CTR-ACPKM` with AES-256: `k = 256, n = 128, c = 64, N = 256`. The RFC prints a 32-octet ICN of
/// which the first `(n - c) / 8 = 8` octets are the nonce of the counter block.
#[test]
fn rfc_8645_a2_1_ctr_acpkm_aes_256() {
    let key = unhex(
        "88 99 AA BB CC DD EE FF 00 11 22 33 44 55 66 77 FE DC BA 98 76 54 32 10 01 23 45 67 89 AB CD EF",
    );
    let p = unhex(
        "11 22 33 44 55 66 77 00 FF EE DD CC BB AA 99 88 00 11 22 33 44 55 66 77 88 99 AA BB CC EE FF 0A \
         11 22 33 44 55 66 77 88 99 AA BB CC EE FF 0A 00 22 33 44 55 66 77 88 99 AA BB CC EE FF 0A 00 11 \
         33 44 55 66 77 88 99 AA BB CC EE FF 0A 00 11 22 44 55 66 77 88 99 AA BB CC EE FF 0A 00 11 22 33 \
         55 66 77 88 99 AA BB CC EE FF 0A 00 11 22 33 44",
    );
    let want = unhex(
        "EC 5C CB DE 8C 18 D3 B8 72 56 68 D0 A7 37 F4 58 19 89 E7 42 32 62 9D 60 99 7D E2 4B C0 E3 9F B8 \
         F5 AA BA 0B E3 64 F0 53 EE F0 BC 15 C2 76 4C EA 9E 7C C3 76 BD 87 19 C9 77 0F CA 2D E2 A3 7C B5 \
         5B 2B 77 1B F8 3A 05 17 BE 04 2D 82 28 FE 2A 95 84 4E 9F 08 FD F7 B8 94 4C B7 AA B7 DE 3C 67 B4 \
         56 B8 43 FC 32 31 DE 46 D5 AB 14 F8 AC 09 C7 39",
    );
    let icn = unhex("12 34 56 78 90 AB CE F0");
    let mut s = CtrAcpkm::<Aes>::new(&key, &icn, 8, Some(32)).unwrap();
    let mut c = p.clone();
    s.apply(&mut c).unwrap();
    assert_eq!(c, want);
    // the section keys the RFC prints
    let k2 = acpkm::<Aes>(&key).unwrap();
    assert_eq!(
        k2.as_bytes(),
        &unhex(
            "F6 80 D1 21 2F A4 3D F4 EC 3A 91 DE 2A B1 6F 1B 36 B0 48 8A 4F C1 2E 09 98 D2 E4 A8 88 E8 4F 3D"
        )[..]
    );
    let k3 = acpkm::<Aes>(k2.as_bytes()).unwrap();
    assert_eq!(
        k3.as_bytes(),
        &unhex(
            "8E B9 7E 43 27 1A 42 F1 CA 8E E2 5F 5C C7 C8 3B 1A CE 9E 5E D0 6A A5 3B 57 B9 6A CF 36 5D 24 B8"
        )[..]
    );
    let k4 = acpkm::<Aes>(k3.as_bytes()).unwrap();
    assert_eq!(
        k4.as_bytes(),
        &unhex(
            "C5 71 6C C9 67 98 BC 2D 4A 17 87 B7 8A DF 94 AC E8 16 F8 0B DB BC AD 7D 60 78 12 9C 0C B4 02 F5"
        )[..]
    );
    // a stream in pieces is the same stream
    let mut s = CtrAcpkm::<Aes>::new(&key, &icn, 8, Some(32)).unwrap();
    let mut c = p.clone();
    for ch in c.chunks_mut(7) {
        s.apply(ch).unwrap();
    }
    assert_eq!(c, want);
}

#[test]
fn ctr_acpkm_argument_checks() {
    let key = [7u8; 32];
    assert!(
        CtrAcpkm::<Aes>::new(&key, &[0; 8], 8, Some(33)).is_err(),
        "section is whole blocks"
    );
    assert!(CtrAcpkm::<Aes>::new(&key, &[0; 8], 8, Some(0)).is_err());
    assert!(
        CtrAcpkm::<Aes>::new(&key, &[0; 7], 8, None).is_err(),
        "icn length"
    );
    assert!(CtrAcpkm::<Aes>::new(&key, &[0; 16], 0, None).is_err());
    assert!(CtrAcpkm::<Aes>::new(&key[..31], &[0; 8], 8, None).is_err());
    // a 1-octet counter ends the stream after 256 blocks
    let mut s = CtrAcpkm::<Aes>::new(&key, &[0; 15], 1, None).unwrap();
    assert!(s.apply(&mut vec![0u8; 16 * 256]).is_ok());
    assert!(s.apply(&mut [0u8; 1]).is_err());
    let mut s = CtrAcpkm::<Aes>::new(&key, &[0; 15], 1, None).unwrap();
    assert!(s.apply(&mut vec![0u8; 16 * 256 + 1]).is_err());
}

fn tlstree_key(c: TlsTreeConstants, i: u64) -> Vec<u8> {
    let root: [u8; 32] = unhex("00 11 22 33 44 55 66 77 88 99 AA BB CC EE FF 0A 11 22 33 44 55 66 77 88 99 AA BB CC EE FF 0A 00")
        .try_into()
        .unwrap();
    tlstree(&root, i, c).unwrap().as_bytes().to_vec()
}

/// RFC 9189 appendix A.1.1: the resulting key `Divers_3` for each sequence number.
#[test]
fn rfc_9189_a1_1_tlstree() {
    let k0 = "19 A7 6E D3 0F 4D 6D 1F 5B 72 63 EC 49 1A D8 38 17 C0 B5 7D 8A 03 56 12 71 40 FB 4F 74 25 49 4D";
    let magma: [(u64, &str); 7] = [
        (0, k0),
        (4095, k0),
        (
            4096,
            "FB 30 EE 53 CF CF 89 D7 48 FC 0C 72 EF 16 0B 8B 53 CB BB FD 03 12 82 B0 26 21 4A B2 E0 77 58 FF",
        ),
        (
            33_554_431,
            "B8 5B 36 DC 22 82 32 6B C0 35 C5 72 DC 93 F1 8D 83 AA 01 74 F3 94 20 9A 51 3B B3 74 DC 09 35 AE",
        ),
        (
            33_554_432,
            "0F D7 C0 9E FD F8 E8 15 73 EE CC F8 6E 4B 95 E3 AF 7F 34 DA B1 17 7C FD 7D B9 7B 6D A9 06 40 8A",
        ),
        (
            274_877_906_943,
            "48 0F 99 72 BA F2 5D 4C 36 9A 96 AF 91 BC A4 55 3F 79 D8 F0 C5 61 8B 19 FD 44 CF DC 57 FA 37 33",
        ),
        (
            274_877_906_944,
            "25 28 C1 C6 A8 F0 92 7B F2 BE 27 BB 78 D2 7F 21 46 D6 55 93 B0 C7 17 3A 06 CB 9D 88 DF 92 32 65",
        ),
    ];
    for (i, k) in magma {
        assert_eq!(tlstree_key(TLSTREE_MAGMA, i), unhex(k), "Magma {i}");
    }
    let kuz: [(u64, &str); 7] = [
        (0, k0),
        (63, k0),
        (
            64,
            "AE BE 1E F4 18 71 3B F0 44 B9 FC D9 E5 72 D4 37 FB 38 B5 D8 29 56 7A 6F 79 18 39 6D 9F 4E 09 6B",
        ),
        (
            524_287,
            "6F 18 D4 00 3E A2 CB 30 F5 FE C1 93 A2 34 F0 7D 7C 43 94 98 7F 50 75 8D E2 2B 22 0D 8A 10 51 06",
        ),
        (
            524_288,
            "E5 4B 16 41 5B 3B 66 3E 78 0B 06 2D 24 F7 36 C4 49 54 63 C3 A8 91 E1 FA 46 F7 AE 99 FF F9 F3 78",
        ),
        (
            4_294_967_295,
            "CF 60 09 04 C7 1E 7B 88 A4 9A C8 E2 45 77 4B 3D BE ED FB 81 DE 9A 0E 2F 4E 46 C3 56 07 BC 2F 04",
        ),
        (
            4_294_967_296,
            "16 18 0B 24 64 54 00 B8 36 14 38 37 D8 6A AC 93 95 2A E3 EB 82 44 D5 EC 2A B0 2C FF 30 78 11 38",
        ),
    ];
    for (i, k) in kuz {
        assert_eq!(
            tlstree_key(TLSTREE_KUZNYECHIK, i),
            unhex(k),
            "Kuznyechik {i}"
        );
    }
}

const MAC_KEY: &str = "00 11 22 33 44 55 66 77 88 99 AA BB CC EE FF 0A 11 22 33 44 55 66 77 88 99 AA BB CC EE FF 0A 00";
const ENC_KEY: &str = "22 33 44 55 66 77 88 99 AA BB CC EE FF 0A 00 11 33 44 55 66 77 88 99 AA BB CC EE FF 0A 00 11 22";

/// One `CTR_OMAC` record of RFC 9189 section 4.1.1 with zero application data: the TLSCiphertext.
fn ctr_omac_record<C: RekeyCipher>(
    c: TlsTreeConstants,
    section: usize,
    seqnum: u64,
    len: usize,
) -> (Vec<u8>, Vec<u8>) {
    let n = C::BLOCK_LEN;
    let root = |hex: &str| -> [u8; 32] { unhex(hex).try_into().unwrap() };
    let k_mac = tlstree(&root(MAC_KEY), seqnum, c).unwrap();
    let k_enc = tlstree(&root(ENC_KEY), seqnum, c).unwrap();
    let header = [0x17, 0x03, 0x03, (len >> 8) as u8, len as u8];
    let frag = vec![0u8; len];
    let omac = Cmac::new(C::from_key(k_mac.as_bytes()).unwrap()).unwrap();
    let mac = omac.mac_parts(&[&seqnum.to_be_bytes(), &header, &frag]);
    // IV_seqnum = STR_{n/2} ((INT (IV) + seqnum) mod 2^(n/2 8)); the IV of the examples is zero
    let iv_full = seqnum.to_be_bytes();
    let iv = &iv_full[8 - n / 2..];
    let mut data = frag;
    data.extend_from_slice(mac.as_ref());
    let mut s = CtrAcpkm::<C>::new(k_enc.as_bytes(), iv, n / 2, Some(section)).unwrap();
    s.apply(&mut data).unwrap();
    // the record on the wire carries the length of the fragment and the MAC (RFC 9189 section 4.1.1, item 3)
    let mut out = header.to_vec();
    let wire_len = len + n;
    out[3] = (wire_len >> 8) as u8;
    out[4] = wire_len as u8;
    out.extend_from_slice(&data);
    (out, mac.as_ref().to_vec())
}

/// RFC 9189 appendix A.1.2.1: Magma, section size 1 KB.
#[test]
fn rfc_9189_a1_2_1_magma_records() {
    let (rec, mac) = ctr_omac_record::<Magma>(TLSTREE_MAGMA, 1024, 0, 7);
    assert_eq!(mac, unhex("F3 3E B6 89 6F EC E2 86"));
    assert_eq!(
        rec,
        unhex("17 03 03 00 0F 9B 42 0D A8 6F AF 36 7F 05 14 43 CE 9C 10 72")
    );

    // seqnum 4095: the last 5 + 1024 + 8 = 1037 octets cross the first section boundary (octet 1024)
    let (rec, mac) = ctr_omac_record::<Magma>(TLSTREE_MAGMA, 1024, 4095, 1024);
    assert_eq!(mac, unhex("58 D3 BB 60 8F BC 98 B8"));
    assert_eq!(rec.len(), 0x40D);
    assert_eq!(
        rec[..0x20],
        unhex(
            "17 03 03 04 08 B7 11 43 8B 16 20 1F 3C 49 33 95 21 C9 C8 CA 75 66 D4 C2 0F D3 3E 58 1F 80 07 DC"
        )[..]
    );
    assert_eq!(
        rec[0x3D0..],
        unhex(
            "E7 77 70 BF 45 17 E1 F8 DD 1B 2C 05 64 AD 68 FC 4A 88 9A 48 B8 B1 FF 0E A4 E1 BB 70 4D 56 A4 75 \
             2F 51 A5 82 CC 54 1A 80 8F 8C 8B 62 97 68 88 C8 10 59 DE 41 27 63 A3 E0 99 9A CD DA 77"
        )[..]
    );

    // seqnum 4096: a new leaf key (the second tree level changes at 4096 for Magma's C_3) and two sections
    let (rec, mac) = ctr_omac_record::<Magma>(TLSTREE_MAGMA, 1024, 4096, 2048);
    assert_eq!(mac, unhex("50 55 A2 6A BE 19 63 81"));
    assert_eq!(
        rec[..0x20],
        unhex(
            "17 03 03 08 08 99 95 26 07 03 47 1D ED A2 E6 55 B6 B3 93 83 5E 33 8B 1E D0 0E DD 22 47 A2 FB 88"
        )[..]
    );
    assert_eq!(
        rec[0x7D0..],
        unhex(
            "7F 0B 24 61 E7 5F E1 06 34 B8 4D C5 70 35 72 5A CA 4F 0C BC A9 B0 6C B9 F7 6F BD 2F 80 46 2B 8D \
             77 5E BD 41 6F 63 41 39 AC 89 C2 ED 3D F1 9F E2 4E F8 C0 5A A8 90 93 1B 01 86 FD 7D DF"
        )[..]
    );
}

/// RFC 9189 appendix A.1.2.2: Kuznyechik, section size 4 KB.
#[test]
fn rfc_9189_a1_2_2_kuznyechik_records() {
    let (rec, mac) = ctr_omac_record::<Kuznyechik>(TLSTREE_KUZNYECHIK, 4096, 0, 15);
    assert_eq!(
        mac,
        unhex("FD 17 19 DD 95 08 37 EB 7C 7B B8 F5 00 37 99 81")
    );
    assert_eq!(
        rec,
        unhex(
            "17 03 03 00 1F 4D 1A 30 52 36 57 3B FF C1 4E 46 DC BE 74 6D B6 C9 9A 17 5A 81 C4 71 1E 2F 84 C3 92 C5 40 7C"
        )
    );

    // seqnum 63: 5 + 4096 + 16 octets, one section boundary
    let (rec, mac) = ctr_omac_record::<Kuznyechik>(TLSTREE_KUZNYECHIK, 4096, 63, 4096);
    assert_eq!(
        mac,
        unhex("98 46 27 61 D0 26 24 4A 2C 0B 7D 1B CC CB E7 B0")
    );
    assert_eq!(
        rec[..0x30],
        unhex(
            "17 03 03 10 10 12 93 51 D2 6E 14 07 13 A2 1B 37 68 24 A2 23 17 CD C0 D8 8E 01 CF A3 FE 21 41 5F 5C 5E 05 86 9C CF 38 A5 1B C2 E0 ED 68 94 46 A8"
        )[..]
    );
    assert_eq!(
        rec[0xFE0..],
        unhex(
            "19 AD 99 8C 06 25 21 E6 7B 63 59 A4 F5 C8 16 F9 47 6B A7 13 26 82 BB A8 CE 0B ED AD 65 E4 20 A2 \
             97 B6 E2 C6 1F A4 06 D9 B8 CA 36 FD 9F CD 3A EE 24 78 F4 D1 96"
        )[..]
    );

    // seqnum 64: 5 + 8192 + 16 octets, two section boundaries
    let (rec, mac) = ctr_omac_record::<Kuznyechik>(TLSTREE_KUZNYECHIK, 4096, 64, 8192);
    assert_eq!(
        mac,
        unhex("EA C3 97 87 84 2B 1D BD 60 80 CC 3F BF AE 5C 2F")
    );
    assert_eq!(rec[..5], unhex("17 03 03 20 10")[..]);
    assert_eq!(
        rec[0x1FE0..],
        unhex(
            "B3 02 67 2C CB 02 86 CD 40 48 FB D5 38 1A 65 55 26 11 25 51 01 4F A8 ED F5 C2 1B 7D 1D B3 9D 6B \
             AD EC 0D 7C 07 05 34 8B 5C 55 6C 4D 50 81 69 1A A9 EC 36 F8 B5"
        )[..]
    );
}

/// RFC 9189 appendix A.1.3: `KExp15` of the pre-master secret with the printed export keys.
#[test]
fn rfc_9189_a1_3_kexp15() {
    let pms = unhex(
        "A5 57 6C E7 92 4A 24 F5 81 13 80 8D BD 9E F8 56 F5 BD C3 B1 83 CE 5D AD CA 36 A5 3A A0 77 65 1D",
    );
    // Magma: K_Exp_MAC | K_Exp_ENC, IV of 4 octets
    let keys = unhex(
        "2D 8B A8 C8 4C B2 32 FF 41 F1 0C 3A D9 24 13 42 23 25 4F 71 E5 69 6D 3D 29 C3 E4 C9 DA A6 B2 93 \
         84 9E B6 34 0B FF AE 69 28 A3 C3 E4 FF 92 EC CB 1E 8F 0C F7 A1 88 36 8E 6B 74 8E 52 EA 37 8B 0C",
    );
    let iv = unhex("21 4A 6A 29");
    let want = unhex(
        "D7 F0 F0 42 23 67 86 7B 25 FA 42 33 A9 54 F5 8B DE 92 E9 C9 BB FB 88 16 C9 9F 15 E6 39 87 22 A0 \
         B2 B7 BF E8 49 3E 9A 5C",
    );
    let got = kexp15::<Magma>(&pms, &keys[..32], &keys[32..], &iv).unwrap();
    assert_eq!(got, want);
    assert_eq!(
        kimp15::<Magma>(&got, &keys[..32], &keys[32..], &iv)
            .unwrap()
            .as_bytes(),
        &pms[..]
    );

    // Kuznyechik, IV of 8 octets
    let keys = unhex(
        "7D AC 56 E4 8A 4D C1 70 FA A8 FC BA E2 0D B8 45 45 0C CC C4 C6 32 8B DC 8D 01 15 7C EF A2 A5 F1 \
         1F 1C BA D8 86 61 66 F0 1F FA AB 01 52 E2 4B F4 60 9D 5F 46 A5 C8 99 C7 87 90 0D 08 B9 FC AD 24",
    );
    let iv = unhex("21 4A 6A 29 8E 99 E3 25");
    let want = unhex(
        "25 0D 1B 67 A2 70 AB 04 D3 F6 54 18 E1 D3 80 B4 CB 94 5F 0A 3D CA 51 50 0C F3 A1 BE F3 7F 76 C0 \
         73 41 A9 83 9C CF 6C BA 71 89 DA 61 EB 67 17 6C",
    );
    let got = kexp15::<Kuznyechik>(&pms, &keys[..32], &keys[32..], &iv).unwrap();
    assert_eq!(got, want);
    assert_eq!(
        kimp15::<Kuznyechik>(&got, &keys[..32], &keys[32..], &iv)
            .unwrap()
            .as_bytes(),
        &pms[..]
    );
    // a flipped octet anywhere is a FAIL; so are the wrong key or IV
    for i in 0..got.len() {
        let mut bad = got.clone();
        bad[i] ^= 1;
        assert!(
            kimp15::<Kuznyechik>(&bad, &keys[..32], &keys[32..], &iv).is_err(),
            "octet {i}"
        );
    }
    assert!(kimp15::<Kuznyechik>(&got, &keys[32..], &keys[..32], &iv).is_err());
    assert!(kimp15::<Kuznyechik>(&got, &keys[..32], &keys[32..], &iv[..4]).is_err());
}

struct Ktree {
    cipher: KtreeCipher,
    key: &'static str,
    i: (u8, u16, u16),
    k_msg: &'static str,
    nonce: &'static str,
    iv: &'static str,
    aad: &'static str,
    plain: &'static str,
    cipher_text: &'static str,
    icv: &'static str,
}

const PACKET_PLAIN: &str = "45 00 00 3c 23 35 00 00 7f 01 ee cc 0a 6f 0a c5 0a 6f 0a 1d 08 00 f3 5b 02 00 58 00 61 62 63 64 \
    65 66 67 68 69 6a 6b 6c 6d 6e 6f 70 71 72 73 74 75 76 77 61 62 63 64 65 66 67 68 69 01 02 02 04";

/// RFC 9227 appendix A, the eight examples.
#[test]
fn rfc_9227_appendix_a() {
    let kuz1 = "b6 18 0c 14 5c 51 2d bd 69 d9 ce a9 2c ac 1b 5c e1 bc fa 73 79 2d 61 af 0b 44 0d 84 b5 22 cc 38 7b 67 e6 f2 44 f9 7f 06 78 95 2e 45";
    let mag1 = "5b 50 bf 33 78 87 02 38 f3 ca 74 0f d1 24 ba 6c 22 83 ef 58 9b e6 f4 6a 89 4a a3 5d 5f 06 b2 03 cf 36 63 12";
    let kuzm = "98 bd 34 ce 3b e1 9a 34 65 e4 87 c0 06 48 83 f4 88 cc 23 92 63 dc 32 04 91 9b 64 3f e7 57 b2 be 6c 51 cb ac 93 c4 5b ea 99 62 79 1d";
    let magm = "d0 65 b5 30 fa 20 b8 24 c7 57 0c 1d 86 2a e3 39 2c 1c 07 6d fa da 69 75 74 4a 07 a8 85 7d bd 30 88 79 8f 29";
    let tests = [
        Ktree {
            cipher: KtreeCipher::Kuznyechik,
            key: kuz1,
            i: (0, 0, 0),
            k_msg: "2f f1 c9 0e de 78 6e 06 1e 17 b3 74 d7 82 af 7b d8 80 bd 52 7c 66 a2 ba dc 3e 56 9a ab 27 1d a4",
            nonce: "00 00 00 00 7b 67 e6 f2 44 f9 7f 06 78 95 2e 45",
            iv: "00 00 00 00 00 00 00 00",
            aad: "51 46 53 6b 00 00 00 01",
            plain: PACKET_PLAIN,
            cipher_text: "18 9d 12 88 b7 18 f9 ea be 55 4b 23 9b ee 65 96 c6 d4 ea fd 31 64 96 ef 90 1c ac 31 60 05 aa 07 \
                62 97 b2 24 bf 6d 2b e3 5f d6 f6 7e 7b 9d eb 31 85 ff e9 17 9c a9 bf 0b db af c2 3e ae 4d a5 6f",
            icv: "50 b0 70 a1 5a 2b d9 73 86 89 f8 ed",
        },
        Ktree {
            cipher: KtreeCipher::Kuznyechik,
            key: kuz1,
            i: (0, 1, 1),
            k_msg: "9a ba c6 57 78 18 0e 6f 2a f6 1f b8 d5 71 62 36 66 c2 f5 13 0d 54 e2 11 6c 7d 53 0e 6e 7d 48 bc",
            nonce: "00 00 00 00 7b 67 e6 f2 44 f9 7f 06 78 95 2e 45",
            iv: "00 00 01 00 01 00 00 00",
            aad: "51 46 53 6b 00 00 00 10",
            plain: "45 00 00 3c 23 48 00 00 7f 01 ee b9 0a 6f 0a c5 0a 6f 0a 1d 08 00 e4 5b 02 00 67 00 61 62 63 64 \
                65 66 67 68 69 6a 6b 6c 6d 6e 6f 70 71 72 73 74 75 76 77 61 62 63 64 65 66 67 68 69 01 02 02 04",
            cipher_text: "78 0a 2c 62 62 32 15 7b fe 01 76 32 f3 2d b4 d0 a4 fa 61 2f 66 c2 bf 79 d5 e2 14 9b ac 1d fc 4b \
                15 4b 69 03 4d c2 1d ef 20 90 6d 59 62 81 12 7c ff 72 56 ab f0 0b a1 22 bb 5e 6c 71 a4 d4 9a 4d",
            icv: "c2 2f 87 40 83 8e 3d fa ce 91 cc b8",
        },
        Ktree {
            cipher: KtreeCipher::Magma,
            key: mag1,
            i: (0, 0, 0),
            k_msg: "25 65 21 e2 70 b7 4a 16 4d fc 26 e6 bf 0c ca 76 5e 9d 41 02 7d 4b 7b 19 76 2b 1c c9 01 dc de 7f",
            nonce: "00 00 00 00 cf 36 63 12",
            iv: "00 00 00 00 00 00 00 00",
            aad: "c8 c2 b2 8d 00 00 00 01",
            plain: "45 00 00 3c 24 2d 00 00 7f 01 ed d4 0a 6f 0a c5 0a 6f 0a 1d 08 00 de 5b 02 00 6d 00 61 62 63 64 \
                65 66 67 68 69 6a 6b 6c 6d 6e 6f 70 71 72 73 74 75 76 77 61 62 63 64 65 66 67 68 69 01 02 02 04",
            cipher_text: "fa 08 40 33 2c 4f 3f c9 64 4d 8c 2c 4a 91 7e 0c d8 6f 8e 61 04 03 87 64 6b b9 df bd 91 50 3f 4a \
                f5 d2 42 69 49 d3 5a 22 9e 1e 0e fc 99 ac ee 9e 32 43 e2 3b a4 d1 1e 84 5c 91 a7 19 15 52 cc e8",
            icv: "5f 4a fa 8b 02 94 0f 5c",
        },
        Ktree {
            cipher: KtreeCipher::Magma,
            key: mag1,
            i: (0, 1, 1),
            k_msg: "20 e0 46 d4 09 83 9b 23 f0 66 a5 0a 7a 06 5b 4a 39 24 4f 0e 29 ef 1e 6f 2e 5d 2e 13 55 f5 da 08",
            nonce: "00 00 00 00 cf 36 63 12",
            iv: "00 00 01 00 01 00 00 00",
            aad: "c8 c2 b2 8d 00 00 00 10",
            plain: "45 00 00 3c 24 40 00 00 7f 01 ed c1 0a 6f 0a c5 0a 6f 0a 1d 08 00 cf 5b 02 00 7c 00 61 62 63 64 \
                65 66 67 68 69 6a 6b 6c 6d 6e 6f 70 71 72 73 74 75 76 77 61 62 63 64 65 66 67 68 69 01 02 02 04",
            cipher_text: "7a 71 48 41 a5 34 b7 58 93 6a 8e ab 26 91 40 a8 25 a7 f3 5d b9 e4 37 1f e7 6c 99 9c 9b 88 db 72 \
                1d c7 59 f6 56 b5 b3 ea b6 b1 4d 6b d7 7a 07 1d 4b 93 78 bd 08 97 6c 33 ed 9a 01 91 bf fe a1 dd",
            icv: "dd 5d 50 9a fd b8 09 98",
        },
        Ktree {
            cipher: KtreeCipher::Kuznyechik,
            key: kuzm,
            i: (0, 0, 0),
            k_msg: "98 f1 03 01 81 0a 04 1c da dd e1 bd 85 a0 8f 21 8b ac b5 7e 00 35 e2 22 c8 31 e3 e4 f0 a2 0c 8f",
            nonce: "00 00 00 00 6c 51 cb ac 93 c4 5b ea 99 62 79 1d",
            iv: "00 00 00 00 00 00 00 00",
            aad: "3d ac 92 6a 00 00 00 01 00 00 00 00 00 00 00 00 45 00 00 3c 0c f1 00 00 7f 01 05 11 0a 6f 0a c5 \
                0a 6f 0a 1d 08 00 48 5c 02 00 03 00 61 62 63 64 65 66 67 68 69 6a 6b 6c 6d 6e 6f 70 71 72 73 74 \
                75 76 77 61 62 63 64 65 66 67 68 69 01 02 02 04",
            plain: "",
            cipher_text: "",
            icv: "ca c5 8c e5 e8 8b 4b f3 2d 6c f0 4d",
        },
        Ktree {
            cipher: KtreeCipher::Kuznyechik,
            key: kuzm,
            i: (0, 0, 1),
            k_msg: "02 c5 41 87 7c c6 23 f3 f1 35 91 9a 75 13 b6 f8 a8 a1 8c b2 63 99 86 2f 50 81 4f 52 91 01 67 84",
            nonce: "00 00 00 00 6c 51 cb ac 93 c4 5b ea 99 62 79 1d",
            iv: "00 00 00 00 01 00 00 00",
            aad: "3d ac 92 6a 00 00 00 06 00 00 00 00 01 00 00 00 45 00 00 3c 0c fb 00 00 7f 01 05 07 0a 6f 0a c5 \
                0a 6f 0a 1d 08 00 43 5c 02 00 08 00 61 62 63 64 65 66 67 68 69 6a 6b 6c 6d 6e 6f 70 71 72 73 74 \
                75 76 77 61 62 63 64 65 66 67 68 69 01 02 02 04",
            plain: "",
            cipher_text: "",
            icv: "ba bc 67 ec 72 a8 c3 1a 89 b4 0e 91",
        },
        Ktree {
            cipher: KtreeCipher::Magma,
            key: magm,
            i: (0, 0, 0),
            k_msg: "4c 61 45 99 a0 a0 67 f1 94 87 24 0a e1 00 e1 b7 ea f2 3e da f8 7e 38 73 50 86 1c 68 3b a4 04 46",
            nonce: "00 00 00 00 88 79 8f 29",
            iv: "00 00 00 00 00 00 00 00",
            aad: "3e 40 69 9c 00 00 00 01 00 00 00 00 00 00 00 00 45 00 00 3c 0e 08 00 00 7f 01 03 fa 0a 6f 0a c5 \
                0a 6f 0a 1d 08 00 36 5c 02 00 15 00 61 62 63 64 65 66 67 68 69 6a 6b 6c 6d 6e 6f 70 71 72 73 74 \
                75 76 77 61 62 63 64 65 66 67 68 69 01 02 02 04",
            plain: "",
            cipher_text: "",
            icv: "4d d4 25 8a 25 35 95 df",
        },
        Ktree {
            cipher: KtreeCipher::Magma,
            key: magm,
            i: (0, 0, 1),
            k_msg: "b4 f3 f9 0d c4 87 fa b8 c4 af d0 eb 45 49 f2 f0 e4 36 32 b6 79 19 37 2e 1e 96 09 ea f0 b8 e2 28",
            nonce: "00 00 00 00 88 79 8f 29",
            iv: "00 00 00 00 01 00 00 00",
            aad: "3e 40 69 9c 00 00 00 06 00 00 00 00 01 00 00 00 45 00 00 3c 0e 13 00 00 7f 01 03 ef 0a 6f 0a c5 \
                0a 6f 0a 1d 08 00 31 5c 02 00 1a 00 61 62 63 64 65 66 67 68 69 6a 6b 6c 6d 6e 6f 70 71 72 73 74 \
                75 76 77 61 62 63 64 65 66 67 68 69 01 02 02 04",
            plain: "",
            cipher_text: "",
            icv: "84 84 a9 23 30 a0 b1 96",
        },
    ];
    for (n, t) in tests.iter().enumerate() {
        let sa = KtreeSa::new(t.cipher, &unhex(t.key)).unwrap();
        let idx = KtreeIndex {
            i1: t.i.0,
            i2: t.i.1,
            i3: t.i.2,
            pnum: 0,
        };
        assert_eq!(
            sa.leaf_key(&idx).unwrap().as_bytes(),
            &unhex(t.k_msg)[..],
            "K_msg {}",
            n + 1
        );
        assert_eq!(sa.nonce(&idx), unhex(t.nonce), "nonce {}", n + 1);
        assert_eq!(idx.iv().to_vec(), unhex(t.iv), "IV {}", n + 1);
        let mut data = unhex(t.plain);
        let icv = sa.seal(&idx, &unhex(t.aad), &mut data).unwrap();
        assert_eq!(data, unhex(t.cipher_text), "ciphertext {}", n + 1);
        assert_eq!(icv, unhex(t.icv), "ICV {}", n + 1);
        sa.open(&idx, &unhex(t.aad), &mut data, &icv).unwrap();
        assert_eq!(data, unhex(t.plain));
        // any change of the AAD, the ICV or the index is refused
        let mut bad_aad = unhex(t.aad);
        bad_aad[0] ^= 1;
        let mut d = unhex(t.cipher_text);
        assert!(sa.open(&idx, &bad_aad, &mut d, &icv).is_err());
        let mut bad_icv = icv.clone();
        bad_icv[0] ^= 1;
        assert!(sa.open(&idx, &unhex(t.aad), &mut d, &bad_icv).is_err());
        let other = KtreeIndex { pnum: 1, ..idx };
        assert!(sa.open(&idx, &unhex(t.aad), &mut d, &icv).is_ok());
        let mut d = unhex(t.cipher_text);
        assert!(sa.open(&other, &unhex(t.aad), &mut d, &icv).is_err());
    }
}

#[test]
fn ktree_checks_its_arguments() {
    assert!(KtreeSa::new(KtreeCipher::Kuznyechik, &[0; 36]).is_err());
    assert!(KtreeSa::new(KtreeCipher::Magma, &[0; 44]).is_err());
    let sa = KtreeSa::new(KtreeCipher::Magma, &[1; 36]).unwrap();
    let idx = KtreeIndex {
        i1: 0,
        i2: 0,
        i3: 0,
        pnum: 1 << 24,
    };
    assert!(sa.seal(&idx, b"aad", &mut [0u8; 4]).is_err());
    assert_eq!(format!("{sa:?}"), "KtreeSa{ Magma, <redacted> }");
}

/// RFC 8645 appendix A.2.2, `OMAC-ACPKM-Master` with AES-256: `k = 256, n = 128, N = 256, T* = 768` (bits), a 5-block message
/// over three sections, the section key material and the tag.
#[test]
fn rfc_8645_a2_2_omac_acpkm_master_aes_256() {
    let key = unhex(
        "88 99 AA BB CC DD EE FF 00 11 22 33 44 55 66 77 FE DC BA 98 76 54 32 10 01 23 45 67 89 AB CD EF",
    );
    let m = unhex(
        "11 22 33 44 55 66 77 00 FF EE DD CC BB AA 99 88 00 11 22 33 44 55 66 77 88 99 AA BB CC EE FF 0A \
         11 22 33 44 55 66 77 88 99 AA BB CC EE FF 0A 00 22 33 44 55 66 77 88 99 AA BB CC EE FF 0A 00 11 \
         33 44 55 66 77 88 99 AA BB CC EE FF 0A 00 11 22",
    );
    // d = k + n = 48 octets, T* = 96 octets, l = ceil (80 / 32) = 3 sections
    let keys = acpkm_master::<Aes>(&key, 96, 48, 3).unwrap();
    assert_eq!(
        keys.as_bytes(),
        &unhex(
            "9F 10 BB F1 3A 79 FB BD 4A 4C A8 64 C4 90 74 64 39 FE 50 6D 4B 86 9B 21 03 A3 B6 A4 79 28 3C 60 \
             77 91 17 50 E0 D1 77 E5 9A 13 78 2B F1 89 08 D0 AB 6B 59 EE 92 49 05 B3 AB C7 A4 E3 69 65 76 C3 \
             9D CC 66 42 0D FF 45 5B 21 F3 93 F0 D4 D6 6E 67 BB 1B 06 0B 87 66 6D 08 7A 9D A7 49 55 C3 5B 48 \
             F2 EE 91 45 6B DC 3D E4 91 2C 87 C3 29 CF 31 A9 2F 20 2E 5A C4 9A 2A 65 31 33 D6 74 8C 4F F9 12 \
             78 21 C7 C7 6C BD 79 63 56 AC F8 8E 69 6A 00 07"
        )[..]
    );
    let t = omac_acpkm_master::<Aes>(&key, 32, 96, &m).unwrap();
    assert_eq!(t, unhex("B3 AD B8 92 18 32 05 4C 09 21 E7 B8 08 CF A0 B8"));
    // arguments
    assert!(omac_acpkm_master::<Aes>(&key, 32, 96, &[]).is_err());
    assert!(omac_acpkm_master::<Aes>(&key, 33, 96, &m).is_err());
    assert!(
        omac_acpkm_master::<Aes>(&key, 32, 100, &m).is_err(),
        "T* is a multiple of d"
    );
    // a partial final block gives a tag of its own, different from the padded complete one, and is repeatable
    let a = omac_acpkm_master::<Aes>(&key, 32, 96, &m[..75]).unwrap();
    assert_eq!(a, omac_acpkm_master::<Aes>(&key, 32, 96, &m[..75]).unwrap());
    assert_ne!(a, omac_acpkm_master::<Aes>(&key, 32, 96, &m[..74]).unwrap());
    assert_ne!(a, t);
}

/// `OMAC-ACPKM-Master` over a partial final block, which RFC 8645 prints no vector for: the tag against a model written
/// from section 6.3.6 and the CMAC rule of SP 800-38B with the generic `R_n` (`0x87` for a 128-bit block, `0x1b` for 64
/// bits), over the section keys of [`acpkm_master`] (itself checked against the RFC's key material). The model is a
/// plain CBC-MAC with the section's key and the final block XORed with the extra `n` bits of key material, doubled when the
/// block was padded.
#[test]
fn omac_acpkm_master_partial_final_block_follows_the_cmac_rule() {
    use cryptokit::blockcipher::BlockCipher;
    fn model<C: RekeyCipher + BlockCipher>(
        key: &[u8],
        section: usize,
        tstar: usize,
        data: &[u8],
    ) -> Vec<u8> {
        let n = C::BLOCK_LEN;
        let k = key.len();
        let d = k + n;
        let l = data.len().div_ceil(section);
        let km = acpkm_master::<C>(key, tstar, d, l).unwrap();
        let km = km.as_bytes();
        let b = data.len().div_ceil(n);
        let mut c = vec![0u8; n];
        for j in 1..b {
            let i = (j * n).div_ceil(section);
            let e = C::from_key(&km[(i - 1) * d..(i - 1) * d + k]).unwrap();
            for (x, y) in c.iter_mut().zip(&data[(j - 1) * n..j * n]) {
                *x ^= y;
            }
            let mut blk = C::Block::default();
            blk.as_mut().copy_from_slice(&c);
            e.encrypt_block(&mut blk);
            c.copy_from_slice(blk.as_ref());
        }
        let last = &data[(b - 1) * n..];
        let mut sk = km[(l - 1) * d + k..l * d].to_vec();
        let mut m = last.to_vec();
        if last.len() < n {
            // double in GF(2^n): shift left one bit, xor R_n into the low octet when the top bit fell off
            let top = sk[0] >> 7;
            for x in 0..n {
                let carry = if x + 1 < n { sk[x + 1] >> 7 } else { 0 };
                sk[x] = (sk[x] << 1) | carry;
            }
            sk[n - 1] ^= if n == 8 { 0x1b } else { 0x87 } * top;
            m.push(0x80);
            m.resize(n, 0);
        }
        for i in 0..n {
            c[i] ^= m[i] ^ sk[i];
        }
        let e = C::from_key(&km[(l - 1) * d..(l - 1) * d + k]).unwrap();
        let mut blk = C::Block::default();
        blk.as_mut().copy_from_slice(&c);
        e.encrypt_block(&mut blk);
        blk.as_ref().to_vec()
    }
    let data: Vec<u8> = (0..200u32).map(|i| (i * 7 + 3) as u8).collect();
    let key32: Vec<u8> = (0..32u8).map(|i| i ^ 0x5a).collect();
    let mut tops = [0usize; 2];
    // partial and complete final blocks, one and several sections; the lengths are chosen so that the extra key bits of at
    // least one case have the top bit set and one clear (counted below, so the carry of the doubling is exercised)
    for len in [1usize, 15, 16, 17, 31, 33, 47, 48, 75, 100, 129, 199, 200] {
        let m = &data[..len];
        assert_eq!(
            omac_acpkm_master::<Kuznyechik>(&key32, 32, 96, m).unwrap(),
            model::<Kuznyechik>(&key32, 32, 96, m),
            "Kuznyechik {len}"
        );
        assert_eq!(
            omac_acpkm_master::<Aes>(&key32, 32, 96, m).unwrap(),
            model::<Aes>(&key32, 32, 96, m),
            "AES {len}"
        );
        assert_eq!(
            omac_acpkm_master::<Magma>(&key32, 16, 80, m).unwrap(),
            model::<Magma>(&key32, 16, 80, m),
            "Magma {len}"
        );
        let l = m.len().div_ceil(32);
        let km = acpkm_master::<Aes>(&key32, 96, 48, l).unwrap();
        tops[usize::from(km.as_bytes()[(l - 1) * 48 + 32] >> 7)] += 1;
        let km = acpkm_master::<Magma>(&key32, 80, 40, m.len().div_ceil(16)).unwrap();
        tops[usize::from(km.as_bytes()[(m.len().div_ceil(16) - 1) * 40 + 32] >> 7)] += 1;
    }
    assert!(
        tops[0] > 0 && tops[1] > 0,
        "both values of the doubled bit are exercised: {tops:?}"
    );
}
