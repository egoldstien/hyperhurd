//! `ChaCha20`, `Poly1305` and `ChaCha20Poly1305` against RFC 8439.

#![cfg(feature = "chacha")]

use cryptokit::Error;
use cryptokit::aead::Aead;
use cryptokit::chacha::{
    self, ChaCha20Poly1305, Poly1305, chacha20_block, chacha20_xor, poly1305, poly1305_key_gen,
};

fn h(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn arr<const N: usize>(s: &str) -> [u8; N] {
    h(s).try_into().unwrap()
}

// ---------------------------------------------------------------- ChaCha20 / Poly1305 (RFC 8439)

/// RFC 8439 2.1.1 and 2.2.1.
#[test]
fn chacha_quarter_round_vectors() {
    assert_eq!(
        chacha::quarter_round_words(0x1111_1111, 0x0102_0304, 0x9b8d_6f43, 0x0123_4567),
        (0xea2a_92f4, 0xcb1c_f8ce, 0x4581_472e, 0x5881_c4bb)
    );
    // 2.2.1: QUARTERROUND(2, 7, 8, 13) on the sample state touches words 2, 7, 8 and 13.
    assert_eq!(
        chacha::quarter_round_words(0x5164_61b1, 0x2a5f_714c, 0x5337_2767, 0x3d63_1689),
        (0xbdb8_86dc, 0xcfac_afd2, 0xe46b_ea80, 0xccc0_7c79)
    );
}

fn seq_key() -> [u8; 32] {
    std::array::from_fn(|i| u8::try_from(i).unwrap())
}

/// RFC 8439 2.3.2.
#[test]
fn chacha20_block_2_3_2() {
    let nonce: [u8; 12] = arr("000000090000004a00000000");
    let out = chacha20_block(&seq_key(), 1, &nonce);
    assert_eq!(
        out.to_vec(),
        h(
            "10f1e7e4d13b5915500fdd1fa32071c4 c7d1f4c733c068030422aa9ac3d46c4e d2826446079faa0914c2d705d98b02a2 b5129cd1de164eb9cbd083e8a2503c4e"
        )
    );
}

/// RFC 8439 A.1, test vectors 1 to 5 (first 64 bytes of keystream).
#[test]
fn chacha20_block_a1() {
    let zero_key = [0u8; 32];
    let mut key3 = [0u8; 32];
    key3[31] = 1;
    let mut key4 = [0u8; 32];
    key4[1] = 0xff;
    let z12 = [0u8; 12];
    let mut n5 = [0u8; 12];
    n5[11] = 2;
    let cases: [(&[u8; 32], u32, &[u8; 12], &str); 5] = [
        (
            &zero_key,
            0,
            &z12,
            "76b8e0ada0f13d90405d6ae55386bd28 bdd219b8a08ded1aa836efcc8b770dc7 da41597c5157488d7724e03fb8d84a37 6a43b8f41518a11cc387b669b2ee6586",
        ),
        (
            &zero_key,
            1,
            &z12,
            "9f07e7be5551387a98ba977c732d080d cb0f29a048e3656912c6533e32ee7aed 29b721769ce64e43d57133b074d839d5 31ed1f28510afb45ace10a1f4b794d6f",
        ),
        (
            &key3,
            1,
            &z12,
            "3aeb5224ecf849929b9d828db1ced4dd 832025e8018b8160b82284f3c949aa5a 8eca00bbb4a73bdad192b5c42f73f2fd 4e273644c8b36125a64addeb006c13a0",
        ),
        (
            &key4,
            2,
            &z12,
            "72d54dfbf12ec44b362692df94137f32 8fea8da73990265ec1bbbea1ae9af0ca 13b25aa26cb4a648cb9b9d1be65b2c09 24a66c54d545ec1b7374f4872e99f096",
        ),
        (
            &zero_key,
            0,
            &n5,
            "c2c64d378cd536374ae204b9ef933fcd 1a8b2288b3dfa49672ab765b54ee27c7 8a970e0e955c14f3a88e741b97c286f7 5f8fc299e8148362fa198a39531bed6d",
        ),
    ];
    for (i, (key, ctr, nonce, ks)) in cases.iter().enumerate() {
        assert_eq!(
            chacha20_block(key, *ctr, nonce).to_vec(),
            h(ks),
            "A.1 vector {}",
            i + 1
        );
    }
}

const SUNSCREEN: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

/// RFC 8439 2.4.2: `ChaCha20` encryption spanning two blocks, initial counter 1.
#[test]
fn chacha20_encrypt_2_4_2() {
    let nonce: [u8; 12] = arr("000000000000004a00000000");
    let mut buf = SUNSCREEN.to_vec();
    assert_eq!(buf.len(), 114);
    chacha20_xor(&seq_key(), 1, &nonce, &mut buf).unwrap();
    assert_eq!(
        buf,
        h(
            "6e2e359a2568f98041ba0728dd0d6981 e97e7aec1d4360c20a27afccfd9fae0b f91b65c5524733ab8f593dabcd62b357 1639d624e65152ab8f530c359f0861d8 07ca0dbf500d6a6156a38e088a22b65e 52bc514d16ccf806818ce91ab7793736 5af90bbf74a35be6b40b8eedf2785e42 874d"
        )
    );
    chacha20_xor(&seq_key(), 1, &nonce, &mut buf).unwrap();
    assert_eq!(buf, SUNSCREEN);
}

#[test]
fn chacha20_counter_wrap_is_refused() {
    let key = [1u8; 32];
    let nonce = [2u8; 12];
    let mut ok = vec![0u8; 64];
    chacha20_xor(&key, u32::MAX, &nonce, &mut ok).unwrap(); // one block, counter 2^32-1
    let mut bad = vec![0u8; 65];
    assert!(matches!(
        chacha20_xor(&key, u32::MAX, &nonce, &mut bad),
        Err(Error::TooLong(_))
    ));
    assert_eq!(bad, vec![0u8; 65], "untouched on error");
    chacha20_xor(&key, 0, &nonce, &mut []).unwrap();
}

/// RFC 8439 2.5.2.
#[test]
fn poly1305_2_5_2() {
    let key: [u8; 32] = arr("85d6be7857556d337f4452fe42d506a8 0103808afb0db2fd4abff6af4149f51b");
    let tag = poly1305(&key, b"Cryptographic Forum Research Group");
    assert_eq!(tag.to_vec(), h("a8061dc1305136c6c22b8baf0c0127a9"));
}

const IETF_TEXT: &[u8] = b"Any submission to the IETF intended by the Contributor for publication as all or part of an IETF Internet-Draft or RFC and any statement made within the context of an IETF activity is considered an \"IETF Contribution\". Such statements include oral statements in IETF sessions, as well as written and electronic communications made at any time or place, which are addressed to";

/// RFC 8439 A.3 test vectors 1 to 4 (messages as text) and 5 to 11 (edge cases of the reduction).
#[test]
fn poly1305_a3() {
    assert_eq!(IETF_TEXT.len(), 375);
    assert_eq!(poly1305(&[0u8; 32], &[0u8; 64]), [0u8; 16], "#1");
    let k2: [u8; 32] = arr("0000000000000000000000000000000036e5f6b5c5e06070f0efca96227a863e");
    assert_eq!(
        poly1305(&k2, IETF_TEXT).to_vec(),
        h("36e5f6b5c5e06070f0efca96227a863e"),
        "#2"
    );
    let k3: [u8; 32] = arr("36e5f6b5c5e06070f0efca96227a863e00000000000000000000000000000000");
    assert_eq!(
        poly1305(&k3, IETF_TEXT).to_vec(),
        h("f3477e7cd95417af89a6b8794c310cf0"),
        "#3"
    );
    let k4: [u8; 32] = arr("1c9240a5eb55d38af333888604f6b5f0 473917c1402b80099dca5cbc207075c0");
    let m4 = b"'Twas brillig, and the slithy toves\nDid gyre and gimble in the wabe:\nAll mimsy were the borogoves,\nAnd the mome raths outgrabe.";
    assert_eq!(
        poly1305(&k4, m4).to_vec(),
        h("4541669a7eaaee61e708dc7cbcc5eb62"),
        "#4"
    );

    let z = "00000000000000000000000000000000";
    let f = "ffffffffffffffffffffffffffffffff";
    let r2 = "02000000000000000000000000000000";
    let r1 = "01000000000000000000000000000000";
    let r14 = "01000000000000000400000000000000";
    // (name, r, s, data, tag)
    let cases: [(&str, &str, &str, String, &str); 7] = [
        ("#5", r2, z, f.into(), "03000000000000000000000000000000"),
        ("#6", r2, f, r2.into(), "03000000000000000000000000000000"),
        (
            "#7",
            r1,
            z,
            format!("{f}f0ffffffffffffffffffffffffffffff11000000000000000000000000000000"),
            "05000000000000000000000000000000",
        ),
        (
            "#8",
            r1,
            z,
            format!("{f}fbfefefefefefefefefefefefefefefe01010101010101010101010101010101"),
            z,
        ),
        (
            "#9",
            r2,
            z,
            "fdffffffffffffffffffffffffffffff".into(),
            "faffffffffffffffffffffffffffffff",
        ),
        (
            "#10",
            r14,
            z,
            format!(
                "e33594d7505e43b900000000000000003394d7505e4379cd0100000000000000{z}01000000000000000000000000000000"
            ),
            "14000000000000005500000000000000",
        ),
        (
            "#11",
            r14,
            z,
            format!("e33594d7505e43b900000000000000003394d7505e4379cd0100000000000000{z}"),
            "13000000000000000000000000000000",
        ),
    ];
    for (name, r, s, data, tag) in cases {
        let k: [u8; 32] = arr(&format!("{r}{s}"));
        assert_eq!(poly1305(&k, &h(&data)).to_vec(), h(tag), "{name}");
    }
}

/// Splitting the input across `update` calls at every offset gives the same tag.
#[test]
fn poly1305_incremental_matches_one_shot() {
    let key: [u8; 32] = arr("85d6be7857556d337f4452fe42d506a8 0103808afb0db2fd4abff6af4149f51b");
    let want = poly1305(&key, IETF_TEXT);
    for cut in 0..IETF_TEXT.len() {
        let mut p = Poly1305::new(&key);
        p.update(&IETF_TEXT[..cut]);
        p.update(&IETF_TEXT[cut..]);
        assert_eq!(p.finalize(), want, "cut {cut}");
    }
}

/// RFC 8439 2.6.2 and A.4 (Poly1305 key generation).
#[test]
fn poly1305_key_generation() {
    let key: [u8; 32] = std::array::from_fn(|i| 0x80 + u8::try_from(i).unwrap());
    let nonce: [u8; 12] = arr("000000000001020304050607");
    assert_eq!(
        poly1305_key_gen(&key, &nonce).to_vec(),
        h("8ad5a08b905f81cc815040274ab29471 a833b637e3fd0da508dbb8e2fdd1a646")
    );
    // A.4 vectors 1 to 3.
    assert_eq!(
        poly1305_key_gen(&[0u8; 32], &[0u8; 12]).to_vec(),
        h("76b8e0ada0f13d90405d6ae55386bd28 bdd219b8a08ded1aa836efcc8b770dc7")
    );
    let k2: [u8; 32] = arr("0000000000000000000000000000000000000000000000000000000000000001");
    assert_eq!(
        poly1305_key_gen(&k2, &arr("000000000000000000000002")).to_vec(),
        h("ecfa254f845f647473d3cb140da9e876 06cb33066c447b87bc2666dde3fbb739")
    );
    let k3: [u8; 32] = arr("1c9240a5eb55d38af333888604f6b5f0 473917c1402b80099dca5cbc207075c0");
    assert_eq!(
        poly1305_key_gen(&k3, &arr("000000000000000000000002")).to_vec(),
        h("965e3bc6f9ec7ed9560808f4d229f94b 137ff275ca9b3fcbdd59deaad23310ae")
    );
}

/// RFC 8439 2.8.2.
#[test]
fn chacha20_poly1305_2_8_2() {
    let key: [u8; 32] = std::array::from_fn(|i| 0x80 + u8::try_from(i).unwrap());
    let nonce = h("070000004041424344454647");
    let aad = h("50515253c0c1c2c3c4c5c6c7");
    let cipher = ChaCha20Poly1305::new(&key).unwrap();
    let mut buf = SUNSCREEN.to_vec();
    let mut tag = [0u8; 16];
    cipher
        .seal_detached(&nonce, &aad, &mut buf, &mut tag)
        .unwrap();
    assert_eq!(
        buf,
        h(
            "d31a8d34648e60db7b86afbc53ef7ec2 a4aded51296e08fea9e2b5a736ee62d6 3dbea45e8ca9671282fafb69da92728b 1a71de0a9e060b2905d6a5b67ecd3b36 92ddbd7f2d778b8c9803aee328091b58 fab324e4fad675945585808b4831d7bc 3ff4def08e4b7a9de576d26586cec64b 6116"
        )
    );
    assert_eq!(tag.to_vec(), h("1ae10b594f09e26a7e902ecbd0600691"));
    cipher.open_detached(&nonce, &aad, &mut buf, &tag).unwrap();
    assert_eq!(buf, SUNSCREEN);
}

/// RFC 8439 A.5: decrypt a received message and check the received tag.
#[test]
fn chacha20_poly1305_a5_decrypt() {
    let key = h("1c9240a5eb55d38af333888604f6b5f0 473917c1402b80099dca5cbc207075c0");
    let ct = "64a0861575861af460f062c79be643bd 5e805cfd345cf389f108670ac76c8cb2 4c6cfc18755d43eea09ee94e382d26b0 bdb7b73c321b0100d4f03b7f355894cf 332f830e710b97ce98c8a84abd0b9481 14ad176e008d33bd60f982b1ff37c855 9797a06ef4f0ef61c186324e2b350638 3606907b6a7c02b0f9f6157b53c867e4 b9166c767b804d46a59b5216cde7a4e9 9040c5a40433225ee282a1b0a06c523e af4534d7f83fa1155b0047718cbc546a 0d072b04b3564eea1b422273f548271a 0bb2316053fa76991955ebd63159434e cebb4e466dae5a1073a6727627097a10 49e617d91d361094fa68f0ff77987130 305beaba2eda04df997b714d6c6f2c29 a6ad5cb4022b02709b";
    let nonce = h("000000000102030405060708");
    let aad = h("f33388860000000000004e91");
    let tag = h("eead9d67890cbb22392336fea1851f38");
    let want = "Internet-Drafts are draft documents valid for a maximum of six months and may be updated, replaced, or obsoleted by other documents at any time. It is inappropriate to use Internet-Drafts as reference material or to cite them other than as /\u{201c}work in progress./\u{201d}";
    let cipher = ChaCha20Poly1305::new(&key).unwrap();
    let mut buf = h(ct);
    assert_eq!(buf.len(), 265);
    cipher.open_detached(&nonce, &aad, &mut buf, &tag).unwrap();
    assert_eq!(buf, want.as_bytes());
}

#[test]
fn chacha20_poly1305_length_and_key_checks() {
    assert!(ChaCha20Poly1305::new(&[0u8; 31]).is_err());
    assert!(ChaCha20Poly1305::new(&[0u8; 33]).is_err());
    let a = ChaCha20Poly1305::new(&[0u8; 32]).unwrap();
    let mut t = [0u8; 16];
    for n in [0usize, 8, 11, 13, 24] {
        assert!(
            a.seal_detached(&vec![0u8; n], &[], &mut [], &mut t)
                .is_err(),
            "nonce {n}"
        );
    }
    for n in [0usize, 15, 17] {
        let mut tag = vec![0u8; n];
        assert!(
            a.seal_detached(&[0u8; 12], &[], &mut [], &mut tag).is_err(),
            "tag {n}"
        );
    }
    assert_eq!(
        a.seal(&[0u8; 12], &[], &mut [0u8; 3]),
        Err(Error::Truncated)
    );
    assert_eq!(
        a.open(&[0u8; 12], &[], &mut [0u8; 15]),
        Err(Error::Truncated)
    );
}
