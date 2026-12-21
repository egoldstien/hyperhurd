//! RFC 9385 appendix A.1.1 (scenario 1, sub-scenario 1): the first exchange of an `IKEv2` SA with `GOST3410_2012_512`,
//! `PRF_HMAC_STREEBOG_512` and `ENCR_KUZNYECHIK_MGM_KTREE`, from the ephemeral keys to the protected `IKE_AUTH` message:
//! public keys, the shared key (section 6), `SKEYSEED`, `prf+`, the transform keys, the key tree and the MGM encryption
//! with the nonce and AAD of RFC 9227. The private keys are printed in the same byte order as the public key, little-endian.
#![cfg(all(feature = "gostsym", feature = "gost3410", feature = "ikeprf"))]
#![allow(clippy::pedantic, clippy::too_many_lines)]

use cryptokit::gost3410::{ParamSet, PublicKey, SecretKey};
use cryptokit::gostsym::{KtreeCipher, KtreeIndex, KtreeSa};
use cryptokit::ikeprf::prf_plus;
use cryptokit::prf::{HmacPrf, Prf};
use cryptokit::streebog::Streebog512;

fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    assert!(s.len() % 2 == 0);
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

#[test]
fn rfc_9385_a1_1_ike_sa_init_and_protected_ike_auth() {
    let set = ParamSet::Gc512C;
    let d_i = SecretKey::from_le_bytes(
        set,
        &unhex(
            "95 07 3a 04 dc db ce 77 f5 5e 4f fe 97 0c cd 6f 0a e0 b5 c6 53 bd a0 da 47 fc 03 b5 8a e1 d5 1d \
             89 e6 c0 db dc b1 ea 74 59 1f 1d 0c 9f 3f 4f dc 10 d5 c9 cc a4 34 9c 3d 3e 6b dd 57 c5 d6 c9 01",
        ),
    )
    .unwrap();
    let q_i = unhex(
        "96 1b 9b 21 4f 7e e9 83 ec 27 a0 64 0c 77 4f be 78 31 be fd 1e 63 7d 6e 76 eb 2f 81 23 80 62 87 \
         ba 2c f7 31 a2 70 b7 3e 8a 1d 91 93 72 cf 61 c8 d3 18 f6 bc f7 a0 44 c8 11 a7 fe d2 99 ea 8b 4d \
         59 fa a7 38 ae 03 48 d2 aa f7 ff 11 e0 60 29 dd 16 59 58 78 8e 3b e2 b5 48 36 3c ca 07 1a 5d be \
         a7 42 79 81 74 22 6f 53 15 d2 c2 f6 06 d4 0f ed 70 f0 1c cf 89 2e ac 3c fe 01 02 91 85 06 7b d4",
    );
    let d_r = SecretKey::from_le_bytes(
        set,
        &unhex(
            "7f 49 e3 77 39 db 03 cc fe fe c9 63 17 71 e9 f1 50 4b 98 79 b3 df 3b 48 bd f3 89 72 52 07 47 4f \
             70 29 f8 39 63 2c 89 b6 92 39 18 27 9c fb 80 f5 43 af 8b 9c 68 bb 93 22 1e 18 7d c2 1b dc e1 22",
        ),
    )
    .unwrap();
    let q_r = unhex(
        "ad b4 e4 db b9 af 28 59 ab 76 4d 30 fd d4 7a f3 5f 8c cb 85 8c cc ca 30 5e 4a 9d 20 52 32 48 88 \
         69 81 48 5e ae db 1e 8c 0d 8d db 12 3e f5 ef 1d 7f e8 83 39 7f e6 5d 6e 51 ca 9e ee f5 b6 ba 02 \
         db 10 87 47 ba 38 b3 17 95 60 6d a3 81 15 5c 3d 6b 86 d3 59 2f 5f 74 14 17 a9 64 20 3d 05 12 08 \
         02 75 15 ac ff 08 7c aa 82 1d f6 89 6c f4 33 e0 01 4e 11 68 73 7e e3 e9 c6 88 ce 90 9b 39 05 48",
    );
    // the key exchange data is x then y, each little-endian
    let q_i_key = PublicKey::from_xy_le(set, &q_i).unwrap();
    let q_r_key = PublicKey::from_xy_le(set, &q_r).unwrap();
    assert_eq!(d_i.public_key(), q_i_key);
    assert_eq!(d_r.public_key(), q_r_key);

    // (15) the shared key, from both sides
    let shared_want = unhex(
        "a2 43 6c bd 2d c1 0f 81 0d f7 6f 24 ae 78 70 f2 27 5d 1b dc c5 52 0e d8 53 e5 c5 43 98 f7 35 ce \
         32 70 89 2b 8e 89 0b 7d b3 98 77 cd bd 31 5d 18 10 5d 8b ac 16 f0 aa fd bc dc 7c 69 75 14 48 a8",
    );
    let shared = d_i.agree_x_le(&q_r_key).unwrap();
    assert_eq!(shared.as_bytes(), &shared_want[..]);
    assert_eq!(
        d_r.agree_x_le(&q_i_key).unwrap().as_bytes(),
        &shared_want[..]
    );

    // (16) SKEYSEED = prf (Ni | Nr, g^ir)
    let ni = unhex(
        "48 b6 d3 b3 ab 56 f2 c8 f0 42 d5 16 e7 21 d9 31 f9 ac 10 f9 7f 80 8c 51 2b d6 f4 59 93 a7 4d 13",
    );
    let nr = unhex(
        "fb 81 c8 80 e5 f0 35 60 99 ef 46 b2 72 44 95 0f 03 85 f4 73 92 67 b7 68 43 8f 90 69 16 fe 63 f0",
    );
    let spi_i = unhex("e9 d3 f3 78 19 1c 38 40");
    let spi_r = unhex("8d df f4 01 fb fb 0b 14");
    let nin: Vec<u8> = [ni.as_slice(), nr.as_slice()].concat();
    let mut skeyseed = [0u8; 64];
    HmacPrf::<Streebog512>::new(&nin).compute(&[shared.as_bytes()], &mut skeyseed);
    assert_eq!(
        skeyseed.to_vec(),
        unhex(
            "fc 7b d9 80 4b 15 00 60 d2 08 17 3a 08 4b a9 2a 0f 01 cb c3 ef e9 b5 aa 15 5b 0e 80 24 68 3c 4c \
             6c fb e9 c8 16 7d 54 2d 48 ee 61 71 01 68 ca 68 4f 7c b0 1b 61 29 20 9a 68 88 5b 3f d7 19 0b d0"
        )
    );

    // (17) to (21): prf+ (SKEYSEED, Ni | Nr | SPIi | SPIr) = SK_d | SK_ai | SK_ar | SK_ei | SK_er | SK_pi | SK_pr, with
    // SK_ai and SK_ar of zero length (RFC 9227 section 4.4)
    let seed: Vec<u8> = [nin.as_slice(), spi_i.as_slice(), spi_r.as_slice()].concat();
    let mut keys = vec![0u8; 64 + 44 + 44 + 64 + 64];
    prf_plus(&HmacPrf::<Streebog512>::new(&skeyseed), &seed, &mut keys).unwrap();
    let (sk_d, rest) = keys.split_at(64);
    let (sk_ei, rest) = rest.split_at(44);
    let (sk_er, rest) = rest.split_at(44);
    let (sk_pi, sk_pr) = rest.split_at(64);
    assert_eq!(
        sk_d,
        &unhex(
            "6b 2b 83 d7 a9 10 5f f4 27 e8 05 86 b7 f0 09 31 16 43 81 ae 88 7a 3f c9 65 30 73 00 e5 82 81 52 \
             68 07 ba e5 39 ef 6e a7 75 db 2c c9 1c d3 4b 70 e0 be 97 14 81 bb 0c 80 ef b3 6e 12 2a 08 74 36"
        )[..]
    );
    assert_eq!(
        sk_ei,
        &unhex(
            "8c 6d f1 8f 6a ff 9f 1b 3e be 40 ef e2 64 c2 bf 8e 6e d7 4c b5 8b 0a 74 a7 30 0c 21 7e 66 c7 d4 \
             83 00 37 c3 08 01 7e c3 0a 71 62 01"
        )[..]
    );
    assert_eq!(
        sk_er,
        &unhex(
            "df e8 7d 5f 9c da 5e 45 b8 b9 11 02 63 6c 08 47 f6 4f c5 5d 6a 7b 4b 91 52 32 0a a2 5e c0 31 34 \
             65 20 72 e7 0a 1e ff 7d da ba 17 31"
        )[..]
    );
    assert_eq!(
        sk_pi,
        &unhex(
            "93 11 c6 4c d7 12 b5 40 f9 e8 7e 73 c5 28 a7 d8 89 48 1c f1 bf a3 ad 67 cf b4 d9 6a 9b fe 3c ea \
             2f cc 2a 5e d4 e4 0b 27 7f be c9 9d c3 8d b7 68 03 c1 f3 f8 94 af 47 8b d8 35 b8 6b c2 ca 38 16"
        )[..]
    );
    assert_eq!(
        sk_pr,
        &unhex(
            "7b b0 4b 24 74 9c 73 68 7f 34 a3 b8 17 6b 9e 30 f2 eb 33 73 23 ff 49 1e e3 07 e7 9f 77 b6 2a ef \
             5a 5e a9 02 8e 90 5c 83 49 ec 1e aa a4 05 bc e1 fb c4 5b f0 27 d6 9b 41 77 6f e1 48 f3 37 99 e5"
        )[..]
    );

    // (22) to (25): the PSK authentication of the initiator (prf (SK_pi, IDi) and the key pad) is a plain HMAC of the above
    let id_i = unhex("02 00 00 00 49 4b 45 2d 49 6e 69 74 69 61 74 6f 72");
    let mut out = [0u8; 64];
    HmacPrf::<Streebog512>::new(sk_pi).compute(&[&id_i], &mut out);
    assert_eq!(
        out.to_vec(),
        unhex(
            "06 d3 d4 36 ab 5b 4f 41 d4 3d fc 79 1f 13 a3 89 e9 a6 6e d7 87 7d 72 d1 9d 71 78 2d 05 ee 47 fb \
             82 c8 8f 86 cd b5 05 1d 25 7c 1e 79 18 ef 4e 4e 8d ca f4 47 12 c6 7f 6a 32 7d d8 e8 f2 8e f8 33"
        )
    );
    let psk = unhex(
        "e2 69 24 cf 15 32 93 47 3a 11 a4 97 a8 a4 5c b3 4e 28 31 ef 0e 28 bb 77 69 69 c6 3c 68 bf e1 0d",
    );
    HmacPrf::<Streebog512>::new(&psk).compute(&[b"Key Pad for IKEv2"], &mut out);
    assert_eq!(
        out.to_vec(),
        unhex(
            "01 3c a5 24 59 4e bc 78 99 20 61 6c 3f 03 e5 2e 7a 75 2a 0b 78 36 bd 0a 89 ce 1d e7 8b 23 32 ae \
             08 9a a0 03 1d da f6 14 8c 38 c6 bd 7c 03 13 24 bd af c8 ad 88 18 8f 41 d0 12 b9 e1 5a 66 8f 10"
        )
    );

    // (26) to (28): the key tree of the initiator, i1 = i2 = i3 = 0
    let sa = KtreeSa::new(KtreeCipher::Kuznyechik, sk_ei).unwrap();
    let idx = KtreeIndex {
        i1: 0,
        i2: 0,
        i3: 0,
        pnum: 0,
    };
    assert_eq!(
        sa.leaf_key(&idx).unwrap().as_bytes(),
        &unhex(
            "36 ff fa db 84 a9 f1 21 d5 84 16 db eb af 21 a2 12 6d 5c 35 95 fe 89 cf 27 47 52 8a b7 36 92 d4"
        )[..]
    );

    // (31) to (36): the nonce, the AAD, the plaintext of the IKE_AUTH message, the ciphertext and the ICV
    assert_eq!(
        sa.nonce(&idx),
        unhex("00 00 00 00 83 00 37 c3 08 01 7e c3 0a 71 62 01")
    );
    let aad = unhex(
        "e9 d3 f3 78 19 1c 38 40 8d df f4 01 fb fb 0b 14 2e 20 23 08 00 00 00 01 00 00 01 4e 23 00 01 32",
    );
    let mut data = unhex(
        "27 00 00 15 02 00 00 00 49 4b 45 2d 49 6e 69 74 69 61 74 6f 72 29 00 00 48 02 00 00 00 c9 9b 01 \
         9a 89 ee 56 53 ab 28 25 a1 d7 51 54 ac 01 42 fb d6 2e bc 1e f3 65 73 63 5b 16 81 4b 97 38 b4 20 \
         5d 09 d9 b4 21 b4 0c f4 55 27 80 e7 4c cf 66 d0 14 25 87 7c 20 84 68 d5 79 3a 74 1e e3 29 00 00 \
         08 00 00 40 00 2f 00 00 0c 00 00 40 01 00 00 00 04 21 00 00 10 01 00 00 00 00 01 00 00 00 03 00 \
         00 2c 00 00 38 00 00 00 34 01 03 04 05 0a de 5f cd 03 00 00 08 01 00 00 20 03 00 00 08 01 00 00 \
         21 03 00 00 08 01 00 00 22 03 00 00 08 01 00 00 23 00 00 00 08 05 00 00 00 2d 00 00 28 02 00 00 \
         00 07 01 00 10 08 00 08 00 0a 6f 0a ab 0a 6f 0a ab 07 00 00 10 00 00 ff ff 00 00 00 00 ff ff ff \
         ff 29 00 00 28 02 00 00 00 07 01 00 10 08 00 08 00 0a 00 00 02 0a 00 00 02 07 00 00 10 00 00 ff \
         ff 0a 00 00 00 0a 00 00 ff 29 00 00 08 00 00 40 0a 00 00 00 08 00 00 40 0b 00",
    );
    assert_eq!(data.len(), 0x11a);
    let plain = data.clone();
    let icv = sa.seal(&idx, &aad, &mut data).unwrap();
    let want = unhex(
        "a5 7d 65 70 aa c3 ef f7 df d6 5c 58 f6 2e ea 80 82 15 dc 9d ae 42 1c f0 4c e4 cd 2a 45 f0 22 96 \
         ea d2 06 cc 9b 59 97 9e 45 5d 27 5f b4 fd 55 6a 90 bb 14 da df 9f 56 b0 e8 4c 89 a5 d8 f1 f6 55 \
         a9 f0 82 90 57 28 86 a5 bd 12 85 2f 2e 51 54 29 fe 04 45 a4 90 f0 f8 0e 8b e9 c7 37 05 8f 6b bb \
         36 b0 24 8a 5f a3 ca f3 7e 7d f9 8e 73 4b b0 14 ce b0 af 63 4c 4f ea 60 f6 46 4c 61 76 7c 9f 18 \
         0c 61 73 fa 30 9f 91 c4 22 c9 ab 61 80 5a de 8e 06 40 36 7a 71 59 a5 ad 1c 67 25 03 9b af 2b 04 \
         9f c1 de 51 11 7b f1 16 20 81 78 3f a8 01 d6 c8 79 89 d9 65 3e ea 58 6d ac 48 fc 4a 9a b9 48 02 \
         d7 2b 01 5d 6a 2d cb 65 bb ad 99 86 e2 03 08 76 1b dd 7c 56 3c 49 a4 2c da 24 1f ad 54 79 f5 d8 \
         0e 52 8a 49 92 90 66 80 85 00 b7 d8 89 5f b7 f4 92 c1 5b ed 8a 16 00 f3 9a f8 90 4b fa 6a b2 de \
         2a 89 74 9f 99 c7 c3 57 88 5b 88 95 5c ec 46 52 04 c4 49 08 05 ab ee 1c 80 f6",
    );
    assert_eq!(data, want);
    assert_eq!(icv, unhex("7a 4f 14 38 e6 5f 6b 8c f5 5d 55 f5"));
    sa.open(&idx, &aad, &mut data, &icv).unwrap();
    assert_eq!(data, plain);
}
