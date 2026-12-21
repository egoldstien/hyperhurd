//! Known-answer tests for the primitives of this package: MD5 (RFC 1321), PBKDF2 (RFC 6070, RFC 7914, and values
//! `openssl kdf` printed for the SHA-2 hashes the RFCs have no vector for), AES-CBC (NIST SP 800-38A F.2) and
//! `EVP_BytesToKey` (values `openssl enc -P` printed). `docs/notes/oracles.md` has the provenance.

// Test code: narrowing casts on small test values and format arguments kept readable.
#![allow(clippy::pedantic, clippy::type_complexity)]

mod common;
use common::{hex, pw, to_hex};
use pemkit_crypt::md5::md5;
use pemkit_crypt::{Prf, aes_cbc_decrypt, bytes_to_key, pbkdf2};

#[test]
fn md5_matches_the_rfc_1321_test_suite() {
    // RFC 1321 Appendix A.5, "MD5 test suite" (lines 1155-1168 of the RFC text).
    let cases: [(&str, &str); 7] = [
        ("", "d41d8cd98f00b204e9800998ecf8427e"),
        ("a", "0cc175b9c0f1b6a831c399e269772661"),
        ("abc", "900150983cd24fb0d6963f7d28e17f72"),
        ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
        (
            "abcdefghijklmnopqrstuvwxyz",
            "c3fcd3d76192e4007dfb496cca67e13b",
        ),
        (
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            "d174ab98d277d9f5a5611c2c9f419d9f",
        ),
        (
            "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
            "57edf4a22be3c955ac49da2e2107b67a",
        ),
    ];
    for (input, want) in cases {
        assert_eq!(to_hex(&md5(input.as_bytes())), want, "MD5({input:?})");
    }
}

#[test]
fn md5_padding_boundaries_are_consistent() {
    // Lengths around the 55, 56 and 64 octet padding boundaries (RFC 1321 section 3.1: 448 mod 512 bits). The
    // expected values are what `openssl md5` printed for `printf 'a%.0s' {1..n}` (docs/notes/oracles.md).
    let want = [
        (55, "ef1772b6dff9a122358552954ad0df65"),
        (56, "3b0c8ac703f828b04c6c197006d17218"),
        (57, "652b906d60af96844ebd21b674f35e93"),
        (63, "b06521f39153d618550606be297466d5"),
        (64, "014842d480b571495a4a0363793f7367"),
        (65, "c743a45e0d2e6a95cb859adae0248435"),
        (119, "8a7bd0732ed6a28ce75f6dabc90e1613"),
        (120, "5f61c0ccad4cac44c75ff505e1f1e537"),
        (128, "e510683b3f5ffe4093d021808bc6ff70"),
    ];
    for (n, h) in want {
        assert_eq!(to_hex(&md5(&vec![b'a'; n])), h, "length {n}");
    }
}

#[test]
fn pbkdf2_hmac_sha1_matches_rfc_6070() {
    // RFC 6070 section 2 (lines 90-187), every vector but the 16 777 216 iteration one (the ignored test below).
    let cases: [(&[u8], &[u8], u32, usize, &str); 5] = [
        (
            b"password",
            b"salt",
            1,
            20,
            "0c60c80f961f0e71f3a9b524af6012062fe037a6",
        ),
        (
            b"password",
            b"salt",
            2,
            20,
            "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957",
        ),
        (
            b"password",
            b"salt",
            4096,
            20,
            "4b007901b765489abead49d926f721d065a429c1",
        ),
        (
            b"passwordPASSWORDpassword",
            b"saltSALTsaltSALTsaltSALTsaltSALTsalt",
            4096,
            25,
            "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038",
        ),
        (
            b"pass\0word",
            b"sa\0lt",
            4096,
            16,
            "56fa6aa75548099dcc37d7f03425e0c3",
        ),
    ];
    for (p, s, c, n, want) in cases {
        let dk = pbkdf2(Prf::HmacSha1, &pemkit_crypt::Password::new(p), s, c, n).unwrap();
        assert_eq!(to_hex(dk.expose()), want, "c={c}");
    }
}

#[test]
#[ignore = "slow: 16 777 216 iterations; run with --release --ignored (docs/notes/oracles.md records one run)"]
fn pbkdf2_hmac_sha1_rfc_6070_sixteen_million_iterations() {
    let dk = pbkdf2(Prf::HmacSha1, &pw("password"), b"salt", 16_777_216, 20).unwrap();
    assert_eq!(
        to_hex(dk.expose()),
        "eefe3d61cd4da4e4e9945b3d6ba2158c2634e984"
    );
}

#[test]
fn pbkdf2_hmac_sha256_matches_rfc_7914() {
    // RFC 7914 section 11 (lines 636-690).
    let a = pbkdf2(Prf::HmacSha256, &pw("passwd"), b"salt", 1, 64).unwrap();
    assert_eq!(
        to_hex(a.expose()),
        "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"
    );
    let b = pbkdf2(Prf::HmacSha256, &pw("Password"), b"NaCl", 80000, 64).unwrap();
    assert_eq!(
        to_hex(b.expose()),
        "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d"
    );
}

#[test]
fn pbkdf2_other_hashes_match_what_openssl_printed() {
    // `openssl kdf -keylen 70 -kdfopt digest:<H> -kdfopt pass:password -kdfopt salt:salt -kdfopt iter:2 PBKDF2`:
    // an oracle, not an RFC vector. 70 octets span two blocks of SHA-1, three of SHA-224 and two of SHA-384 and
    // SHA-512, so the block counter is exercised.
    let want = [
        (
            Prf::HmacSha1,
            "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957cae93136266537a8d7bf4b76c51094cc1ae010b19923ddc4395cd064acb023ffd1edd5ef4be8ffe61426c28efa158b83ac87",
        ),
        (
            Prf::HmacSha224,
            "93200ffa96c5776d38fa10abdf8f5bfc0054b9718513df472d2331d2d1e66a3f97b510224f700ce72581ffb10a1c99ec99a8cc1b951851a71f30d9265fccf912bc4e906cef4a",
        ),
        (
            Prf::HmacSha384,
            "54f775c6d790f21930459162fc535dbf04a939185127016a04176a0730c6f1f4fb48832ad1261baadd2cedd50814b1c806ad1bbf43ebdc9d047904bf7ceafe1ebeeba01a91d1",
        ),
        (
            Prf::HmacSha512,
            "e1d9c16aa681708a45f5c7c4e215ceb66e011a2e9f0040713f18aefdb866d53cf76cab2868a39b9f7840edce4fef5a82be67335c77a6068e04112754f27ccf4e473e311ad827",
        ),
    ];
    for (prf, h) in want {
        let dk = pbkdf2(prf, &pw("password"), b"salt", 2, 70).unwrap();
        assert_eq!(to_hex(dk.expose()), h, "{prf:?}");
    }
    // The first 32 octets of a longer derivation are the 32 octets derived alone (the cut is at dkLen).
    let long = pbkdf2(Prf::HmacSha256, &pw("p"), b"s", 3, 100).unwrap();
    let short = pbkdf2(Prf::HmacSha256, &pw("p"), b"s", 3, 32).unwrap();
    assert_eq!(&long.expose()[..32], short.expose());
    assert_eq!(long.expose().len(), 100);
    assert_eq!(Prf::HmacSha384.output_len(), 48);
}

#[test]
fn pbkdf2_refuses_degenerate_parameters() {
    use pemkit_crypt::CryptError;
    let p = pw("x");
    assert!(matches!(
        pbkdf2(Prf::HmacSha1, &p, b"s", 0, 16),
        Err(CryptError::Malformed(_))
    ));
    assert!(matches!(
        pbkdf2(Prf::HmacSha1, &p, b"s", 1, 0),
        Err(CryptError::Malformed(_))
    ));
    assert!(matches!(
        pbkdf2(
            Prf::HmacSha1,
            &p,
            b"s",
            1,
            pemkit_crypt::pbkdf2::MAX_DK_LEN + 1
        ),
        Err(CryptError::Malformed(_))
    ));
    // The bound itself is allowed, and one octet is the shortest derivation.
    let max = pbkdf2(Prf::HmacSha1, &p, b"s", 1, pemkit_crypt::pbkdf2::MAX_DK_LEN).unwrap();
    assert_eq!(max.expose().len(), pemkit_crypt::pbkdf2::MAX_DK_LEN);
    assert_eq!(
        pbkdf2(Prf::HmacSha1, &p, b"s", 1, 1)
            .unwrap()
            .expose()
            .len(),
        1
    );
}

#[test]
fn aes_cbc_matches_nist_sp_800_38a_f2() {
    // NIST SP 800-38A F.2.2, F.2.4 and F.2.6 (CBC-AES128/192/256.Decrypt), the same plaintext under three keys.
    let iv: [u8; 16] = hex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
    let plain = hex(
        "6bc1bee22e409f96e93d7e117393172a ae2d8a571e03ac9c9eb76fac45af8e51 30c81c46a35ce411e5fbc1191a0a52ef f69f2445df4f9b17ad2b417be66c3710",
    );
    let cases = [
        (
            "2b7e151628aed2a6abf7158809cf4f3c",
            "7649abac8119b246cee98e9b12e9197d 5086cb9b507219ee95db113a917678b2 73bed6b8e3c1743b7116e69e22229516 3ff1caa1681fac09120eca307586e1a7",
        ),
        (
            "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b",
            "4f021db243bc633d7178183a9fa071e8 b4d9ada9ad7dedf4e5e738763f69145a 571b242012fb7ae07fa9baac3df102e0 08b0e27988598881d920a9e64f5615cd",
        ),
        (
            "603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
            "f58c4c04d6e5f1ba779eabfb5f7bfbd6 9cfc4e967edb808d679f777bc6702c7d 39f23369a9d9bacfa530e26304231461 b2eb05e2c39be9fcda6c19078c6a9d1b",
        ),
    ];
    for (key, ct) in cases {
        let out = aes_cbc_decrypt(&hex(key), &iv, &hex(ct)).unwrap();
        assert_eq!(
            out.expose(),
            plain.as_slice(),
            "key length {}",
            key.len() / 2
        );
    }
    assert!(aes_cbc_decrypt(&hex(cases[0].0), &iv, &hex("00")).is_err());
    assert!(aes_cbc_decrypt(&hex(cases[0].0), &iv, &[]).is_err());
    assert!(aes_cbc_decrypt(&[0; 15], &iv, &[0; 16]).is_err());
}

#[test]
fn evp_bytes_to_key_matches_what_openssl_printed() {
    // `openssl enc -aes-<n>-cbc -md md5 -k <password> -S <salt> -P` (OpenSSL 3.5.6): the key lines. The 32 octet key
    // needs D_1 and D_2, the 24 octet key D_1 and half of D_2.
    let s1: [u8; 8] = hex("4B71466B979DC8E1").try_into().unwrap();
    let s2: [u8; 8] = hex("0123456789ABCDEF").try_into().unwrap();
    assert_eq!(
        to_hex(bytes_to_key(&pw("pemkit"), &s1, 16).expose()),
        "3854804dfe5bfba806abf1c7d475b98b"
    );
    assert_eq!(
        to_hex(bytes_to_key(&pw("pemkit"), &s2, 32).expose()),
        "dd64b2f80eed0b4ffcbab04d3e6dbc9628dedf43fdce370de35fa5da16d27764"
    );
    assert_eq!(
        to_hex(bytes_to_key(&pw(""), &s2, 24).expose()),
        "a1cd1d1fc6491068d91007283ed84489c1c8456d1e1809c7"
    );
}
