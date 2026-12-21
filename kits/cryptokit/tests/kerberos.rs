//! Kerberos 5 encryption types: RFC 3961 (n-fold, DR, DK, des3 string-to-key), RFC 3962 (AES-SHA1 string-to-key), RFC 8009
//! (AES-SHA2 key derivation, string-to-key, encryption, checksum, PRF) and RFC 4757 (rc4-hmac).
//!
//! Published vectors: RFC 3961 A.1 (n-fold), A.3 (DES3 DR and DK), A.4 (DES3 string-to-key); RFC 3962 appendix B (the AES key
//! of each PBKDF2 string-to-key case); RFC 8009 appendix A (string-to-key, key derivation, nine encryptions, two checksums
//! and two PRF values); RFC 4757 section 2 (`String2Key ("foo")`).
//!
//! Oracle data (labelled, from an independent Python implementation of the RFC text, which itself reproduces the RFC 3961
//! A.1 and A.3 values before it is used for anything else): the encryption of des3 and AES-SHA1 and the three checksums, whose
//! simplified-profile composition has no published vector, and the RFC 4757 checksum and encryptions. RC4 is test scaffolding
//! (the crate has none), checked by those oracle values.
#![allow(clippy::doc_markdown, clippy::too_many_lines, clippy::type_complexity)]
#![cfg(feature = "kerberos")]

use cryptokit::Error;
use cryptokit::des::TripleDes;
use cryptokit::kerberos::{
    AesSha2, Enctype, Key, StreamCipher, aes_dk, aes_sha1_string_to_key, aes_sha2_prf,
    aes_sha2_string_to_key, check_policy, checksum, decrypt, des3_dk, des3_random_to_key,
    des3_string_to_key, dr, encrypt, kdf_hmac_sha2, next_cipher_state, nfold, rc4_hmac_checksum,
    rc4_hmac_decrypt, rc4_hmac_encrypt, rc4_hmac_string_to_key, usage_keys,
};
use cryptokit::policy::{Alg, AlgSet, Policy};

fn h(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

#[test]
fn rfc3961_a1_nfold() {
    let cases: &[(&[u8], usize, &str)] = &[
        (b"012345", 8, "be072631276b1955"),
        (b"password", 7, "78a07b6caf85fa"),
        (b"Rough Consensus, and Running Code", 8, "bb6ed30870b7f0e0"),
        (
            b"password",
            21,
            "59e4a8ca7c0385c3c37b3f6d2000247cb6e6bd5b3e",
        ),
        (
            b"MASSACHVSETTS INSTITVTE OF TECHNOLOGY",
            24,
            "db3b0d8f0b061e603282b308a50841229ad798fab9540c1b",
        ),
        (b"Q", 21, "518a54a215a8452a518a54a215a8452a518a54a215"),
        (b"ba", 21, "fb25d531ae8974499f52fd92ea9857c4ba24cf297e"),
        (b"kerberos", 8, "6b657262 65726f73"),
        (b"kerberos", 16, "6b657262 65726f73 7b9b5b2b 93132b93"),
        (
            b"kerberos",
            21,
            "8372c236344e5f1550cd0747e15d62ca7a5a3bcea4",
        ),
        (
            b"kerberos",
            32,
            "6b657262 65726f73 7b9b5b2b 93132b93 5c9bdcda d95c9899 c4cae4de e6d6cae4",
        ),
    ];
    for &(input, n, want) in cases {
        let mut out = vec![0u8; n];
        nfold(input, &mut out).unwrap();
        assert_eq!(out, h(want), "{}-fold of {input:?}", 8 * n);
    }
    assert!(nfold(b"", &mut [0u8; 8]).is_err());
    assert!(nfold(b"x", &mut []).is_err());
}

/// RFC 3961 A.3.
#[test]
fn rfc3961_a3_dr_dk() {
    let cases = [
        (
            "dce06b1f64c857a11c3db57c51899b2cc1791008ce973b92",
            "0000000155",
            "935079d14490a75c3093c4a6e8c3b049c71e6ee705",
            "925179d04591a79b5d3192c4a7e9c289b049c71f6ee604cd",
        ),
        (
            "5e13d31c70ef765746578531cb51c15bf11ca82c97cee9f2",
            "00000001aa",
            "9f58e5a047d894101c469845d67ae3c5249ed812f2",
            "9e58e5a146d9942a101c469845d67a20e3c4259ed913f207",
        ),
        (
            "98e6fd8a04a4b6859b75a176540b9752bad3ecd610a252bc",
            "0000000155",
            "12fff90c773f956d13fc2ca0d0840349dbd39908eb",
            "13fef80d763e94ec6d13fd2ca1d085070249dad39808eabf",
        ),
        (
            "622aec25a2fe2cad7094680b7c64940280084c1a7cec92b5",
            "00000001aa",
            "f8debf05b097e7dc0603686aca35d91fd9a5516a70",
            "f8dfbf04b097e6d9dc0702686bcb3489d91fd9a4516b703e",
        ),
        (
            "d3f8298ccb166438dcb9b93ee5a7629286a491f838f802fb",
            "6b65726265726f73",
            "2270db565d2a3d64cfbfdc5305d4f778a6de42d9da",
            "2370da575d2a3da864cebfdc5204d56df779a7df43d9da43",
        ),
        (
            "c1081649ada74362e6a1459d01dfd30d67c2234c940704da",
            "0000000155",
            "348056ec98fcc517171d2b4d7a9493af482d999175",
            "348057ec98fdc48016161c2a4c7a943e92ae492c989175f7",
        ),
        (
            "5d154af238f46713155719d55e2f1f790dd661f279a7917c",
            "00000001aa",
            "a8818bc367dadacbe9a6c84627fb60c294b01215e5",
            "a8808ac267dada3dcbe9a7c84626fbc761c294b01315e5c1",
        ),
        (
            "798562e049852f57dc8c343ba17f2ca1d97394efc8adc443",
            "0000000155",
            "c813f88b3be2b2f75424ce9175fbc8483b88c8713a",
            "c813f88a3be3b334f75425ce9175fbe3c8493b89c8703b49",
        ),
        (
            "26dce334b545292f2feab9a8701a89a4b99eb9942cecd016",
            "00000001aa",
            "f58efc6f83f93e55e695fd252cf8fe59f7d5ba37ec",
            "f48ffd6e83f83e7354e694fd252cf83bfe58f7d5ba37ec5d",
        ),
    ];
    for (key, usage, want_dr, want_dk) in cases {
        let tdes = TripleDes::new(&h(key)).unwrap();
        let mut out = [0u8; 21];
        dr(&tdes, &h(usage), &mut out).unwrap();
        assert_eq!(out.to_vec(), h(want_dr), "DR {key}");
        let dk = des3_dk(&Key::new(&h(key)), &h(usage)).unwrap();
        assert_eq!(dk.as_bytes(), h(want_dk), "DK {key}");
        // DK is random-to-key of DR
        assert_eq!(des3_random_to_key(&out).as_bytes(), h(want_dk));
    }
    assert!(
        dr(
            &TripleDes::new(&[0u8; 24]).unwrap(),
            &[0u8; 9],
            &mut [0u8; 8]
        )
        .is_err()
    );
}

/// RFC 3961 A.4.
#[test]
fn rfc3961_a4_des3_string_to_key() {
    let cases: &[(&str, &str, &str)] = &[
        (
            "ATHENA.MIT.EDUraeburn",
            "password",
            "850bb51358548cd05e86768c313e3bfef7511937dcf72c3e",
        ),
        (
            "WHITEHOUSE.GOVdanny",
            "potatoe",
            "dfcd233dd0a43204ea6dc437fb15e061b02979c1f74f377a",
        ),
        (
            "EXAMPLE.COMbuckaroo",
            "penny",
            "6d2fcdf2d6fbbc3ddcadb5da5710a23489b0d3b69d5d9d4a",
        ),
        (
            "ATHENA.MIT.EDUJuri\u{161}i\u{107}",
            "\u{df}",
            "16d5a40e1ce3bacb61b9dce00470324c831973a7b952feb0",
        ),
        // the RFC writes the g-clef as U+1011E; the character of the RFC 3962 vectors, U+1D11E (UTF-8 f0 9d 84 9e), is the one that\n        // reproduces the printed key, so U+1011E is a typographical slip of the RFC (no verified erratum on A.4 says so)\n        ("EXAMPLE.COMpianist", "\u{1d11e}", "85763726585dbc1cce6ec43e1f751f07f1c4cbb098f40b19"),
    ];
    for &(salt, pw, want) in cases {
        let k = des3_string_to_key(pw.as_bytes(), salt.as_bytes()).unwrap();
        assert_eq!(k.as_bytes(), h(want), "{salt} {pw}");
    }
}

/// RFC 3962 appendix B: the AES keys of the string-to-key vectors.
#[test]
fn rfc3962_string_to_key() {
    let x64 = "X".repeat(64);
    let x65 = "X".repeat(65);
    let cases: Vec<(u32, String, Vec<u8>, &str, &str)> = vec![
        (
            1,
            "password".into(),
            b"ATHENA.MIT.EDUraeburn".to_vec(),
            "42263c6e89f4fc28b8df68ee09799f15",
            "fe697b52bc0d3ce14432ba036a92e65bbb52280990a2fa27883998d72af30161",
        ),
        (
            2,
            "password".into(),
            b"ATHENA.MIT.EDUraeburn".to_vec(),
            "c651bf29e2300ac27fa469d693bdda13",
            "a2e16d16b36069c135d5e9d2e25f896102685618b95914b467c67622225824ff",
        ),
        (
            1200,
            "password".into(),
            b"ATHENA.MIT.EDUraeburn".to_vec(),
            "4c01cd46d632d01e6dbe230a01ed642a",
            "55a6ac740ad17b4846941051e1e8b0a7548d93b0ab30a8bc3ff16280382b8c2a",
        ),
        (
            5,
            "password".into(),
            h("1234567878563412"),
            "e9b23d52273747dd5c35cb55be619d8e",
            "97a4e786be20d81a382d5ebc96d5909cabcdadc87ca48f574504159f16c36e31",
        ),
        (
            1200,
            x64,
            b"pass phrase equals block size".to_vec(),
            "59d1bb789a828b1aa54ef9c2883f69ed",
            "89adee3608db8bc71f1bfbfe459486b05618b70cbae22092534e56c553ba4b34",
        ),
        (
            1200,
            x65,
            b"pass phrase exceeds block size".to_vec(),
            "cb8005dc5f90179a7f02104c0018751d",
            "d78c5c9cb872a8c9dad4697f0bb5b2d21496c82beb2caeda2112fceea057401b",
        ),
        (
            50,
            "\u{1d11e}".into(),
            b"EXAMPLE.COMpianist".to_vec(),
            "f149c1f2e154a73452d43e7fe62a56e5",
            "4b6d9839f84406df1f09cc166db4b83c571848b784a3d6bdc346589a3e393f9e",
        ),
    ];
    for (iter, pw, salt, k128, k256) in cases {
        let p = Some(iter.to_be_bytes());
        let a = aes_sha1_string_to_key(pw.as_bytes(), &salt, p, 16).unwrap();
        assert_eq!(a.as_bytes(), h(k128), "128 iter {iter}");
        let b = aes_sha1_string_to_key(pw.as_bytes(), &salt, p, 32).unwrap();
        assert_eq!(b.as_bytes(), h(k256), "256 iter {iter}");
    }
    // the default is 4096 iterations
    let d = aes_sha1_string_to_key(b"password", b"ATHENA.MIT.EDUraeburn", None, 16).unwrap();
    let e = aes_sha1_string_to_key(
        b"password",
        b"ATHENA.MIT.EDUraeburn",
        Some([0, 0, 0x10, 0]),
        16,
    )
    .unwrap();
    assert_eq!(d.as_bytes(), e.as_bytes());
    assert!(aes_sha1_string_to_key(b"p", b"s", None, 24).is_err());
}

const B128_8009: &str = "3705D96080C17728A0E800EAB6E0D23C";
const B256_8009: &str = "6D404D37FAF79F9DF0D33568D320669800EB4836472EA8A026D16B7182460C52";

#[test]
fn rfc8009_string_to_key_and_derivation() {
    // saltp = name | 00 | 16 octets | "ATHENA.MIT.EDUraeburn"; the salt passed is what follows the 00
    let mut salt = h("10DF9DD783E5BC8ACEA1730E74355F61");
    salt.extend_from_slice(b"ATHENA.MIT.EDUraeburn");
    let k = aes_sha2_string_to_key(
        AesSha2::Aes128Sha256,
        b"password",
        &salt,
        Some(32768u32.to_be_bytes()),
    )
    .unwrap();
    assert_eq!(k.as_bytes(), h("089BCA48B105EA6EA77CA5D2F39DC5E7"));
    let k = aes_sha2_string_to_key(AesSha2::Aes256Sha384, b"password", &salt, None).unwrap();
    assert_eq!(
        k.as_bytes(),
        h("45BD806DBF6A833A9CFFC1C94589A222367A79BC21C413718906E9F578A78467")
    );
    // Kc, Ke, Ki for usage 2
    let k128 = Key::new(&h(B128_8009));
    let u = usage_keys(Enctype::Aes128CtsSha256, &k128, 2).unwrap();
    assert_eq!(u.kc.as_bytes(), h("B31A018A48F54776F403E9A396325DC3"));
    assert_eq!(u.ke.as_bytes(), h("9B197DD1E8C5609D6E67C3E37C62C72E"));
    assert_eq!(u.ki.as_bytes(), h("9FDA0E56AB2D85E1569A688696C26A6C"));
    let k256 = Key::new(&h(B256_8009));
    let u = usage_keys(Enctype::Aes256CtsSha384, &k256, 2).unwrap();
    assert_eq!(
        u.kc.as_bytes(),
        h("EF5718BE86CC84963D8BBB5031E9F5C4BA41F28FAF69E73D")
    );
    assert_eq!(
        u.ke.as_bytes(),
        h("56AB22BEE63D82D7BC5227F6773F8EA7A5EB1C825160C38312980C442E5C7E49")
    );
    assert_eq!(
        u.ki.as_bytes(),
        h("69B16514E3CD8E56B82010D5C73012B622C4D00FFC23ED1F")
    );
    // the KDF refuses a length over the hash and a partial octet
    assert!(kdf_hmac_sha2(AesSha2::Aes128Sha256, &[0; 16], b"l", None, 264).is_err());
    assert!(kdf_hmac_sha2(AesSha2::Aes128Sha256, &[0; 16], b"l", None, 12).is_err());
    assert!(kdf_hmac_sha2(AesSha2::Aes128Sha256, &[0; 16], b"l", None, 0).is_err());
}

#[test]
fn rfc8009_encryption_checksum_prf() {
    let plain = [
        h(""),
        h("000102030405"),
        h("000102030405060708090A0B0C0D0E0F"),
        h("000102030405060708090A0B0C0D0E0F1011121314"),
    ];
    let k128 = Key::new(&h(B128_8009));
    let c128 = [
        (
            "7E5895EAF2672435BAD817F545A37148",
            "EF85FB890BB8472F4DAB20394DCA781DAD877EDA39D50C870C0D5A0A8E48C718",
        ),
        (
            "7BCA285E2FD4130FB55B1A5C83BC5B24",
            "84D7F30754ED987BAB0BF3506BEB09CFB55402CEF7E6877CE99E247E52D16ED4421DFDF8976C",
        ),
        (
            "56AB21713FF62C0A1457200F6FA9948F",
            "3517D640F50DDC8AD3628722B3569D2AE07493FA8263254080EA65C1008E8FC295FB4852E7D83E1E7C48C37EEBE6B0D3",
        ),
        (
            "A7A4E29A4728CE10664FB64E49AD3FAC",
            "720F73B18D9859CD6CCB4346115CD336C70F58EDC0C4437C5573544C31C813BCE1E6D072C186B39A413C2F92CA9B8334A287FFCBFC",
        ),
    ];
    // the first row of the table is the empty plaintext, then 6, 16 and 21 octets
    for (i, (conf, ct)) in c128.iter().enumerate() {
        let out = encrypt(
            Enctype::Aes128CtsSha256,
            &k128,
            2,
            &h(conf),
            &plain[i],
            &[0u8; 16],
        )
        .unwrap();
        assert_eq!(out, h(ct), "aes128 {i}");
        let back = decrypt(Enctype::Aes128CtsSha256, &k128, 2, &out, &[0u8; 16]).unwrap();
        assert_eq!(back, plain[i]);
    }
    let k256 = Key::new(&h(B256_8009));
    let c256 = [
        (
            "F764E9FA15C276478B2C7D0C4E5F58E4",
            "41F53FA5BFE7026D91FAF9BE959195A0587072 73A96A40F0A01960621AC612748B9BBFBE7EB4CE3C",
        ),
        (
            "B80D3251C1F6471494256FFE712D0B9A",
            "4ED7B37C2BCAC8F74F23C1CF07E62BC7B75FB3F637B9F559C7F664F69EAB7B6092237526EA0D1F61CB20D69D10F2",
        ),
        (
            "53BF8A0D105265D4E276428624CE5E63",
            "BC47FFEC7998EB91E8115CF8D19DAC4BBBE2E163E87DD37F49BECA92027764F68CF51F14D798C2273F35DF574D1F932E40C4FF255B36A266",
        ),
        (
            "763E65367E864F02F55153C7E3B58AF1",
            "40013E2DF58E8751957D2878BCD2D6FE101CCFD556CB1EAE79DB3C3EE86429F2B2A602AC86FEF6ECB647D6295FAE077A1FEB517508D2C16B4192E01F62",
        ),
    ];
    for (i, (conf, ct)) in c256.iter().enumerate() {
        let out = encrypt(
            Enctype::Aes256CtsSha384,
            &k256,
            2,
            &h(conf),
            &plain[i],
            &[0u8; 16],
        )
        .unwrap();
        assert_eq!(out, h(ct), "aes256 {i}");
        assert_eq!(
            decrypt(Enctype::Aes256CtsSha384, &k256, 2, &out, &[0u8; 16]).unwrap(),
            plain[i]
        );
    }
    // checksums: usage 2, the 21-octet plaintext
    assert_eq!(
        checksum(Enctype::Aes128CtsSha256, &k128, 2, &plain[3]).unwrap(),
        h("D78367186643D67B411CBA9139FC1DEE")
    );
    assert_eq!(
        checksum(Enctype::Aes256CtsSha384, &k256, 2, &plain[3]).unwrap(),
        h("45EE791567EEFCA37F4AC1E0222DE80D43C3BFA06699672A")
    );
    // PRF of "test"
    assert_eq!(
        aes_sha2_prf(AesSha2::Aes128Sha256, &k128, b"test")
            .unwrap()
            .as_bytes(),
        h("9D188616F63852FE86915BB840B4A886FF3E6BB0F819B49B893393D393854295")
    );
    assert_eq!(
        aes_sha2_prf(AesSha2::Aes256Sha384, &k256, b"test")
            .unwrap()
            .as_bytes(),
        h(
            "9801F69A368C2BF675E59521E177D9A07F67EFE1CFDE8D3C8D6F6A0256E3B17DB3C1B62AD1B8553360D17367EB1514D2"
        )
    );
}

#[test]
fn tampering_and_lengths() {
    let k = Key::new(&h(B128_8009));
    let ct = encrypt(
        Enctype::Aes128CtsSha256,
        &k,
        5,
        &[1; 16],
        b"attack at dawn",
        &[0; 16],
    )
    .unwrap();
    for i in [0, 5, 16, ct.len() - 1] {
        let mut bad = ct.clone();
        bad[i] ^= 1;
        assert!(matches!(
            decrypt(Enctype::Aes128CtsSha256, &k, 5, &bad, &[0; 16]),
            Err(Error::Invalid(_))
        ));
    }
    // a different usage, a different cipher state, a short message
    assert!(decrypt(Enctype::Aes128CtsSha256, &k, 6, &ct, &[0; 16]).is_err());
    assert!(decrypt(Enctype::Aes128CtsSha256, &k, 5, &ct, &[1; 16]).is_err());
    assert!(decrypt(Enctype::Aes128CtsSha256, &k, 5, &ct[..31], &[0; 16]).is_err());
    assert!(encrypt(Enctype::Aes128CtsSha256, &k, 5, &[1; 15], b"x", &[0; 16]).is_err());
    assert!(encrypt(Enctype::Aes128CtsSha256, &k, 5, &[1; 16], b"x", &[0; 8]).is_err());
    assert!(usage_keys(Enctype::Aes256CtsSha384, &k, 5).is_err());
    // chaining the cipher state
    let c1 = encrypt(
        Enctype::Aes128CtsSha256,
        &k,
        5,
        &[1; 16],
        b"first",
        &[0; 16],
    )
    .unwrap();
    let state = next_cipher_state(Enctype::Aes128CtsSha256, &c1[..c1.len() - 16]).unwrap();
    let c2 = encrypt(Enctype::Aes128CtsSha256, &k, 5, &[2; 16], b"second", &state).unwrap();
    assert_eq!(
        decrypt(Enctype::Aes128CtsSha256, &k, 5, &c2, &state).unwrap(),
        b"second"
    );
    assert!(next_cipher_state(Enctype::Des3CbcSha1Kd, &[0u8; 7]).is_err());
    assert_eq!(
        next_cipher_state(Enctype::Des3CbcSha1Kd, &[7u8; 24]).unwrap(),
        [7u8; 8]
    );
}

/// Oracle data: des3-cbc-hmac-sha1-kd and aes-cts-hmac-sha1-96, usage 3, confounder `00 01 02 ..`, plaintext octets
/// `(7 i + 3) mod 256`, base keys of RFC 3961 A.4 (des3) and RFC 3962 B (AES).
#[test]
fn oracle_simplified_profile() {
    let table: &[(Enctype, &str, usize, &str)] = &[
        (
            Enctype::Aes128CtsSha1,
            "42263c6e89f4fc28b8df68ee09799f15",
            0,
            "04326cc5e837a11c2fce6170dd4b23f70594b359a6ee71a61f518994",
        ),
        (
            Enctype::Aes128CtsSha1,
            "42263c6e89f4fc28b8df68ee09799f15",
            5,
            "6c7969f99456586a32053780f2bbb81204326cc5e81c35c669a30db7d0ff6b3c22",
        ),
        (
            Enctype::Aes128CtsSha1,
            "42263c6e89f4fc28b8df68ee09799f15",
            16,
            "4c4fa827897ce1328a05116a3de2e2af04326cc5e837a11c2fce6170dd4b23f775de5271249bdb29fa2b5e89",
        ),
        (
            Enctype::Aes128CtsSha1,
            "42263c6e89f4fc28b8df68ee09799f15",
            21,
            "04326cc5e837a11c2fce6170dd4b23f7a1f25e72b4229d6ce26dbdaf7eaae50b4c4fa82789decc204de8ec84eff7e7d4d0",
        ),
        (
            Enctype::Aes128CtsSha1,
            "42263c6e89f4fc28b8df68ee09799f15",
            32,
            "04326cc5e837a11c2fce6170dd4b23f7b2cac3b27c4679daff47e477ed7fcf464c4fa827897ce1328a05116a3de2e2af258b3a2fb3e1ddfc32abf464",
        ),
        (
            Enctype::Aes128CtsSha1,
            "42263c6e89f4fc28b8df68ee09799f15",
            47,
            "04326cc5e837a11c2fce6170dd4b23f74c4fa827897ce1328a05116a3de2e2afaf62822bad0d5ac9c31ea87226c40079b2cac3b27c4679daff47e477ed7fcf00ed4897b44520cef8ed7dde",
        ),
        (
            Enctype::Aes256CtsSha1,
            "fe697b52bc0d3ce14432ba036a92e65bbb52280990a2fa27883998d72af30161",
            0,
            "56faa8fd216243d411dea8cb3c925fb5018e6d6473281da5ede98d13",
        ),
        (
            Enctype::Aes256CtsSha1,
            "fe697b52bc0d3ce14432ba036a92e65bbb52280990a2fa27883998d72af30161",
            21,
            "56faa8fd216243d411dea8cb3c925fb53c661d3d9acc0277faf0911abcc81bc824bf3aff7804e98bbb612016868de00f9e",
        ),
        (
            Enctype::Aes256CtsSha1,
            "fe697b52bc0d3ce14432ba036a92e65bbb52280990a2fa27883998d72af30161",
            47,
            "56faa8fd216243d411dea8cb3c925fb524bf3aff7805a3d739693b711dd634bd5c647bd450e32244c117dcf0c0c934ca9a22b2d21c15b7ca1106b4bfdf22958d8be7f93b8b9ae5ad0d86c2",
        ),
        (
            Enctype::Des3CbcSha1Kd,
            "850bb51358548cd05e86768c313e3bfef7511937dcf72c3e",
            0,
            "768eb896e048bb97565ff3ec68c901c2555886e0380e0bdc315fee4e",
        ),
        (
            Enctype::Des3CbcSha1Kd,
            "850bb51358548cd05e86768c313e3bfef7511937dcf72c3e",
            5,
            "768eb896e048bb976c64c1694604aa2fcc04702f2c38976e4e277569c43c0e2f0b256654",
        ),
        (
            Enctype::Des3CbcSha1Kd,
            "850bb51358548cd05e86768c313e3bfef7511937dcf72c3e",
            21,
            "768eb896e048bb976f1f04c8dedbf50b54d489a4a3a16548c74799145d57fc4c53c53785ac15923930351da9bef10f48f0a3edeb",
        ),
        (
            Enctype::Des3CbcSha1Kd,
            "850bb51358548cd05e86768c313e3bfef7511937dcf72c3e",
            47,
            "768eb896e048bb976f1f04c8dedbf50b54d489a4a3a16548678e67feaaced22cefd1b0e097c5620f5151cd48ff1340b7e4f2a9e22f9c421a0015be20dd40689412ebda54a9b171ef0099020e",
        ),
    ];
    for &(et, key, len, want) in table {
        let k = Key::new(&h(key));
        let conf: Vec<u8> = (0..et.block_len())
            .map(|i| u8::try_from(i).unwrap())
            .collect();
        let pt: Vec<u8> = (0..len)
            .map(|i| u8::try_from((7 * i + 3) % 256).unwrap())
            .collect();
        let out = encrypt(et, &k, 3, &conf, &pt, &vec![0u8; et.block_len()]).unwrap();
        assert_eq!(out, h(want), "{et:?} {len}");
        let back = decrypt(et, &k, 3, &out, &vec![0u8; et.block_len()]).unwrap();
        // des3 returns the zero pad as well
        assert_eq!(&back[..len], &pt[..], "{et:?} {len}");
        assert!(back.len() == len || et == Enctype::Des3CbcSha1Kd);
    }
    assert_eq!(
        checksum(
            Enctype::Aes128CtsSha1,
            &Key::new(&h("42263c6e89f4fc28b8df68ee09799f15")),
            7,
            b"checksummed data"
        )
        .unwrap(),
        h("f02f7f5b241d2bcf5929861e")
    );
    assert_eq!(
        checksum(
            Enctype::Aes256CtsSha1,
            &Key::new(&h(
                "fe697b52bc0d3ce14432ba036a92e65bbb52280990a2fa27883998d72af30161"
            )),
            7,
            b"checksummed data"
        )
        .unwrap(),
        h("2bd5617f958ec8956fd0f69c")
    );
    assert_eq!(
        checksum(
            Enctype::Des3CbcSha1Kd,
            &Key::new(&h("850bb51358548cd05e86768c313e3bfef7511937dcf72c3e")),
            7,
            b"checksummed data"
        )
        .unwrap(),
        h("0895b1602ef7bf6036f914f7b79546e1c30d68d2")
    );
}

struct Rc4 {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    fn new(key: &[u8]) -> Self {
        let mut s = [0u8; 256];
        for (i, x) in s.iter_mut().enumerate() {
            *x = u8::try_from(i).unwrap();
        }
        let mut j = 0u8;
        for i in 0..256 {
            j = j.wrapping_add(s[i]).wrapping_add(key[i % key.len()]);
            s.swap(i, usize::from(j));
        }
        Self { s, i: 0, j: 0 }
    }
}

impl StreamCipher for Rc4 {
    fn apply_keystream(&mut self, data: &mut [u8]) {
        for b in data {
            self.i = self.i.wrapping_add(1);
            self.j = self.j.wrapping_add(self.s[usize::from(self.i)]);
            self.s.swap(usize::from(self.i), usize::from(self.j));
            let k = self.s[usize::from(
                self.s[usize::from(self.i)].wrapping_add(self.s[usize::from(self.j)]),
            )];
            *b ^= k;
        }
    }
}

#[test]
fn rc4_hmac() {
    // RFC 4757 section 2
    let k = rc4_hmac_string_to_key("foo").unwrap();
    assert_eq!(k.as_bytes(), h("ac8e657f83df82beea5d43bdaf7800cc"));
    let conf: [u8; 8] = core::array::from_fn(|i| u8::try_from(i).unwrap());
    // oracle data
    let e = rc4_hmac_encrypt(&k, false, 1, &conf, b"timestamp data", Rc4::new).unwrap();
    assert_eq!(
        e,
        h("bcafe526f4c093ad94a475781870d8e6547b909652f347bb152e13e5691cefc7dd940d8af647")
    );
    assert_eq!(
        rc4_hmac_decrypt(&k, false, 1, &e, Rc4::new).unwrap(),
        b"timestamp data"
    );
    let x = rc4_hmac_encrypt(&k, true, 8, &conf, b"exportable data", Rc4::new).unwrap();
    assert_eq!(
        x,
        h("f82b1f471f0ae4c034b60733793d4f910aaf672a62a66a7d65c09b299375b54300cd1b45466d23")
    );
    assert_eq!(
        rc4_hmac_decrypt(&k, true, 8, &x, Rc4::new).unwrap(),
        b"exportable data"
    );
    assert_eq!(
        rc4_hmac_checksum(&k, 15, b"message to sign").unwrap(),
        h("184ebbeb813b92c4cddd64f98c34d950")[..]
    );
    // the type number, the export flag and every octet are bound
    assert!(rc4_hmac_decrypt(&k, false, 2, &e, Rc4::new).is_err());
    assert!(rc4_hmac_decrypt(&k, true, 1, &e, Rc4::new).is_err());
    for i in [0, 15, 16, 23, e.len() - 1] {
        let mut bad = e.clone();
        bad[i] ^= 1;
        assert!(
            rc4_hmac_decrypt(&k, false, 1, &bad, Rc4::new).is_err(),
            "{i}"
        );
    }
    assert!(rc4_hmac_decrypt(&k, false, 1, &e[..23], Rc4::new).is_err());
}

#[test]
fn aes_dk_lengths_and_policy() {
    assert!(aes_dk(&Key::new(&[0u8; 24]), b"x").is_err());
    assert!(des3_dk(&Key::new(&[0u8; 16]), b"x").is_err());
    check_policy(&Policy::PERMISSIVE).unwrap();
    let mut off = Policy::PERMISSIVE;
    off.algs = AlgSet::ALL.without(Alg::Kerberos);
    assert!(check_policy(&off).is_err());
    assert!(check_policy(&Policy::FIPS).is_err());
    assert_eq!(format!("{:?}", Key::new(&[1])), "Key { .. }");
    let u = usage_keys(Enctype::Aes128CtsSha1, &Key::new(&[0u8; 16]), 1).unwrap();
    assert_eq!(format!("{u:?}"), "UsageKeys { .. }");
}

/// Weak keys are corrected: a seed of zeros makes the DES weak key `01 01 ...`, whose last octet is XORed with `0xF0`.
#[test]
fn weak_key_correction() {
    let k = des3_random_to_key(&[0u8; 21]);
    assert_eq!(
        k.as_bytes(),
        h("01010101010101f1 01010101010101f1 01010101010101f1")
    );
}

/// Every enctype refuses a changed octet anywhere in the ciphertext or the checksum, a wrong usage and a short message,
/// and checksums verify only under the key and usage that made them (the mutation table in `docs/notes/kdf-round8.md`
/// found the SHA-1 types unprotected by the test above).
#[test]
fn every_enctype_binds_every_octet() {
    let types = [
        (Enctype::Des3CbcSha1Kd, 24usize),
        (Enctype::Aes128CtsSha1, 16),
        (Enctype::Aes256CtsSha1, 32),
        (Enctype::Aes128CtsSha256, 16),
        (Enctype::Aes256CtsSha384, 32),
    ];
    for (et, kl) in types {
        let key = Key::new(
            &(0..kl)
                .map(|i| u8::try_from(i * 5 + 1).unwrap())
                .collect::<Vec<u8>>(),
        );
        let bl = et.block_len();
        let iv = vec![0u8; bl];
        let conf = vec![9u8; bl];
        let ct = encrypt(et, &key, 4, &conf, b"some plaintext to protect", &iv).unwrap();
        assert!(decrypt(et, &key, 4, &ct, &iv).is_ok(), "{et:?}");
        for i in 0..ct.len() {
            let mut bad = ct.clone();
            bad[i] ^= 0x80;
            assert!(decrypt(et, &key, 4, &bad, &iv).is_err(), "{et:?} octet {i}");
        }
        assert!(decrypt(et, &key, 5, &ct, &iv).is_err(), "{et:?} usage");
        assert!(
            decrypt(et, &key, 4, &ct[..ct.len() - 1], &iv).is_err(),
            "{et:?} short"
        );
        // the checksum
        let sum = checksum(et, &key, 4, b"data").unwrap();
        assert_ne!(sum, checksum(et, &key, 5, b"data").unwrap(), "{et:?}");
        assert_ne!(sum, checksum(et, &key, 4, b"datb").unwrap(), "{et:?}");
    }
}

fn gcd(x: usize, y: usize) -> usize {
    if y == 0 { x } else { gcd(y, x % y) }
}

/// RFC 3961 section 5.1, written out again here with the exit-on-zero carry loop.
fn nfold_reference(input: &[u8], width: usize) -> Vec<u8> {
    let len = input.len();
    let lcm = len / gcd(len, width) * width;
    let mut acc = vec![0u64; width];
    for pos in 0..lcm {
        let (copy, off) = (pos / len, pos % len);
        let rot = (13 * copy) % (8 * len);
        let (shift_bytes, shift_bits) = (rot / 8, rot % 8);
        let wide = (u16::from(input[(off + 2 * len - shift_bytes - 1) % len]) << 8)
            | u16::from(input[(off + len - shift_bytes) % len]);
        acc[pos % width] += u64::from((wide >> shift_bits).to_le_bytes()[0]);
    }
    loop {
        let mut carry = 0u64;
        for limb in acc.iter_mut().rev() {
            let sum = *limb + carry;
            *limb = sum & 0xff;
            carry = sum >> 8;
        }
        if carry == 0 {
            break;
        }
        acc[width - 1] += carry;
    }
    acc.iter().map(|limb| limb.to_le_bytes()[0]).collect()
}

/// `n-fold` of a password (`des3_string_to_key`) must not take a number of steps that depends on the password: the
/// end-around carry is a fixed number of passes, not a `loop` that exits when the carry happens to be zero. The source
/// scan fails if the data-dependent loop comes back; the reference below is that loop, and the fixed passes must give
/// its value for inputs that make long carry chains (all `0xff`, runs of `0xff`, one-bit differences).
#[test]
fn nfold_has_a_fixed_number_of_carry_passes_and_equals_the_looping_reference() {
    let src = include_str!("../src/kerberos.rs");
    let code = src
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .take_while(|l| !l.contains("#[cfg(test)]"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !code.contains("loop {"),
        "an unbounded, data-dependent loop"
    );

    let mut inputs: Vec<Vec<u8>> = Vec::new();
    for m in [1usize, 2, 3, 7, 8, 13, 16, 21, 64, 200, 1000] {
        inputs.push(vec![0xff; m]);
        inputs.push(vec![0x00; m]);
        inputs.push(
            (0..m)
                .map(|i| if i % 5 == 4 { 0x7f } else { 0xff })
                .collect(),
        );
        inputs.push(
            (0..m)
                .map(|i| {
                    u32::try_from(i)
                        .unwrap()
                        .wrapping_mul(2_654_435_761)
                        .to_le_bytes()[0]
                })
                .collect(),
        );
    }
    for input in &inputs {
        for n in [1usize, 2, 5, 8, 16, 21, 24, 32] {
            let mut out = vec![0u8; n];
            nfold(input, &mut out).unwrap();
            assert_eq!(out, nfold_reference(input, n), "m {} n {n}", input.len());
        }
    }
}
