//! The `cipher.*` rows of `ROADMAP.md`: a test for each built one, a stub for each unbuilt one (fill those in; never
//! delete them). The wider suites are `aes`, `gcm`, `chacha`, `audit_aead`, `wycheproof_cipher` and `wycheproof_modes`.

// the tests are long lists of vectors and loops over every length; the casts are of small loop counters
#![allow(
    clippy::too_many_lines,
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    clippy::items_after_statements,
    clippy::format_collect,
    clippy::useless_vec
)]

#[cfg(any(feature = "aes", feature = "chacha", feature = "des"))]
fn h(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

/// The SP 800-38A appendix F plaintext, four blocks.
#[cfg(feature = "aes")]
const SP38A_PT: &str = "6bc1bee22e409f96e93d7e117393172a ae2d8a571e03ac9c9eb76fac45af8e51
    30c81c46a35ce411e5fbc1191a0a52ef f69f2445df4f9b17ad2b417be66c3710";
#[cfg(feature = "aes")]
const K128: &str = "2b7e151628aed2a6abf7158809cf4f3c";
#[cfg(feature = "aes")]
const K192: &str = "8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b";
#[cfg(feature = "aes")]
const K256: &str = "603deb1015ca71be2b73aef0857d7781 1f352c073b6108d72d9810a30914dff4";

/// FIPS 197 appendix B and SP 800-38A F.1 (ECB, all three key sizes), both directions. "Without secret-indexed
/// tables" is held only as far as a test can: the declared backend, and no 256-entry array outside the unit tests of
/// `src/aes.rs`. It is not a timing measurement.
#[cfg(feature = "aes")]
#[test]
fn aes() {
    use cryptokit::aes::{Aes, BACKEND, Backend};

    let one = |key: &str, pt: &[u8], ct: &[u8]| {
        let aes = Aes::new(&h(key)).unwrap();
        let mut b: [u8; 16] = pt.try_into().unwrap();
        aes.encrypt_block(&mut b);
        assert_eq!(b.to_vec(), ct, "encrypt, key {key}");
        aes.decrypt_block(&mut b);
        assert_eq!(b.to_vec(), pt, "decrypt, key {key}");
    };
    one(
        K128,
        &h("3243f6a8885a308d313198a2e0370734"),
        &h("3925841d02dc09fbdc118597196a0b32"),
    );
    let ecb = [
        (
            K128,
            "3ad77bb40d7a3660a89ecaf32466ef97 f5d3d58503b9699de785895a96fdbaaf
             43b1cd7f598ece23881b00e3ed030688 7b0c785e27e8ad3f8223207104725dd4",
        ),
        (
            K192,
            "bd334f1d6e45f25ff712a214571fa5cc 974104846d0ad3ad7734ecb3ecee4eef
             ef7afd2270e2e60adce0ba2face6444e 9a4b41ba738d6c72fb16691603c18e0e",
        ),
        (
            K256,
            "f3eed1bdb5d2a03c064b5a7e3db181f8 591ccb10d410ed26dc5ba74a31362870
             b6ed21b99ca6f4f9f153e7b1beafed1d 23304b7a39f9f3ff067d8d8f9e24ecc7",
        ),
    ];
    for (key, ct) in ecb {
        for (p, c) in h(SP38A_PT).chunks(16).zip(h(ct).chunks(16)) {
            one(key, p, c);
        }
    }

    assert_eq!(BACKEND, Backend::BitslicedConstantTime);
    let source = include_str!("../src/aes.rs");
    let (code, _) = source.split_once("\nmod tests {").expect("unit tests");
    assert!(
        !code.contains("; 256]"),
        "a 256-entry array in the cipher: an S-box table?"
    );
}

/// SP 800-38A F.2 (CBC, all three key sizes), both directions; a partial block is refused and left alone.
#[cfg(feature = "aes")]
#[test]
fn cbc() {
    use cryptokit::{aes::Aes, cbc};

    let iv: [u8; 16] = h("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
    let cases = [
        (
            K128,
            "7649abac8119b246cee98e9b12e9197d 5086cb9b507219ee95db113a917678b2
             73bed6b8e3c1743b7116e69e22229516 3ff1caa1681fac09120eca307586e1a7",
        ),
        (
            K192,
            "4f021db243bc633d7178183a9fa071e8 b4d9ada9ad7dedf4e5e738763f69145a
             571b242012fb7ae07fa9baac3df102e0 08b0e27988598881d920a9e64f5615cd",
        ),
        (
            K256,
            "f58c4c04d6e5f1ba779eabfb5f7bfbd6 9cfc4e967edb808d679f777bc6702c7d
             39f23369a9d9bacfa530e26304231461 b2eb05e2c39be9fcda6c19078c6a9d1b",
        ),
    ];
    for (key, ct) in cases {
        let aes = Aes::new(&h(key)).unwrap();
        let mut buf = h(SP38A_PT);
        cbc::encrypt_in_place(&aes, &iv, &mut buf).unwrap();
        assert_eq!(buf, h(ct), "encrypt, key {key}");
        cbc::decrypt_in_place(&aes, &iv, &mut buf).unwrap();
        assert_eq!(buf, h(SP38A_PT), "decrypt, key {key}");
    }
    let aes = Aes::new(&h(K128)).unwrap();
    let mut partial = [7u8; 17];
    assert!(cbc::encrypt_in_place(&aes, &iv, &mut partial).is_err());
    assert!(cbc::decrypt_in_place(&aes, &iv, &mut partial).is_err());
    assert_eq!(partial, [7u8; 17]);
}

/// The RFC 7714 `AEAD_AES_128_GCM` and `AEAD_AES_256_GCM` known answers; then, on each of them, every single-bit
/// change of the tag, the ciphertext or the additional data is refused and the buffer stays ciphertext.
#[cfg(feature = "gcm")]
#[test]
fn gcm() {
    use cryptokit::aead::Aead;
    use cryptokit::gcm::{Aes128Gcm, Aes256Gcm};

    let mut rows = 0;
    for line in include_str!("data/rfc7714_gcm.txt")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let r: Vec<&str> = line.split('|').collect();
        let (name, key, nonce, aad) = (r[0], h(r[1]), h(r[2]), h(r[3]));
        let (pt, ct, tag) = (h(r[4]), h(r[5]), h(r[6]));
        let g: Box<dyn Aead> = if key.len() == 16 {
            Box::new(Aes128Gcm::new(&key).unwrap())
        } else {
            Box::new(Aes256Gcm::new(&key).unwrap())
        };
        let mut buf = pt.clone();
        let mut out = [0u8; 16];
        g.seal_detached(&nonce, &aad, &mut buf, &mut out).unwrap();
        assert_eq!((&buf, out.to_vec()), (&ct, tag.clone()), "{name} seal");
        g.open_detached(&nonce, &aad, &mut buf, &tag).unwrap();
        assert_eq!(buf, pt, "{name} open");

        let all = [tag.clone(), ct.clone(), aad.clone()];
        for (which, original) in all.iter().enumerate() {
            for bit in 0..original.len() * 8 {
                let mut changed = all.clone();
                changed[which][bit / 8] ^= 1 << (bit % 8);
                let [tag, ct, aad] = changed;
                let mut buf = ct.clone();
                assert!(
                    g.open_detached(&nonce, &aad, &mut buf, &tag).is_err(),
                    "{name} input {which} bit {bit} accepted"
                );
                assert_eq!(
                    buf, ct,
                    "{name} input {which} bit {bit}: plaintext released"
                );
            }
        }
        rows += 1;
    }
    assert_eq!(rows, 6);
}

/// RFC 8439 sections 2.3.2 (`ChaCha20` block), 2.5.2 (Poly1305) and 2.8.2 (the AEAD); then every single-bit change
/// of the tag or the ciphertext is refused and the buffer stays ciphertext.
#[cfg(feature = "chacha")]
#[test]
fn chacha20poly1305() {
    use cryptokit::aead::Aead;
    use cryptokit::chacha::{ChaCha20Poly1305, chacha20_block, poly1305};

    let seq: [u8; 32] = std::array::from_fn(|i| u8::try_from(i).unwrap());
    let nonce: [u8; 12] = h("000000090000004a00000000").try_into().unwrap();
    assert_eq!(
        chacha20_block(&seq, 1, &nonce).to_vec(),
        h(
            "10f1e7e4d13b5915500fdd1fa32071c4 c7d1f4c733c068030422aa9ac3d46c4e
           d2826446079faa0914c2d705d98b02a2 b5129cd1de164eb9cbd083e8a2503c4e"
        )
    );
    let key: [u8; 32] = h("85d6be7857556d337f4452fe42d506a8 0103808afb0db2fd4abff6af4149f51b")
        .try_into()
        .unwrap();
    assert_eq!(
        poly1305(&key, b"Cryptographic Forum Research Group").to_vec(),
        h("a8061dc1305136c6c22b8baf0c0127a9")
    );

    let key: [u8; 32] = std::array::from_fn(|i| 0x80 + u8::try_from(i).unwrap());
    let cipher = ChaCha20Poly1305::new(&key).unwrap();
    let nonce = h("070000004041424344454647");
    let aad = h("50515253c0c1c2c3c4c5c6c7");
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
    let ct = h(
        "d31a8d34648e60db7b86afbc53ef7ec2 a4aded51296e08fea9e2b5a736ee62d6
        3dbea45e8ca9671282fafb69da92728b 1a71de0a9e060b2905d6a5b67ecd3b36
        92ddbd7f2d778b8c9803aee328091b58 fab324e4fad675945585808b4831d7bc
        3ff4def08e4b7a9de576d26586cec64b 6116",
    );
    let tag = h("1ae10b594f09e26a7e902ecbd0600691");
    let mut buf = pt.to_vec();
    let mut out = [0u8; 16];
    cipher
        .seal_detached(&nonce, &aad, &mut buf, &mut out)
        .unwrap();
    assert_eq!((&buf, out.to_vec()), (&ct, tag.clone()));
    cipher.open_detached(&nonce, &aad, &mut buf, &tag).unwrap();
    assert_eq!(buf, pt);

    for bit in 0..(tag.len() + ct.len()) * 8 {
        let mut joined = [ct.clone(), tag.clone()].concat();
        joined[bit / 8] ^= 1 << (bit % 8);
        let before = joined.clone();
        assert!(cipher.open(&nonce, &aad, &mut joined).is_err(), "bit {bit}");
        assert_eq!(joined, before, "bit {bit}: plaintext released");
    }
}

/// RFC 6229 section 2: all 14 keys (40, 56, 64, 80, 128, 192 and 256 bits, for the key `01 02 03 ..` and for the SHA-256 key)
/// at the 18 offsets from 0 to 4096, 252 blocks of 16 octets (`tests/data/rfc6229_rc4.tsv`, copied from the RFC text). Each
/// block is reached twice: by streaming from the start and by discarding to the offset (`RC4-drop[n]`). The rest of the RC4
/// tests (OpenSSL, key lengths, the trait, the policy) are in `tests/rc4.rs`.
#[cfg(feature = "rc4")]
#[test]
fn rc4() {
    use cryptokit::rc4::Rc4;
    use cryptokit::streamcipher::StreamCipher;

    let rows: Vec<Vec<&str>> = include_str!("data/rfc6229_rc4.tsv")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| l.split('|').collect())
        .collect();
    assert_eq!(rows.len(), 14 * 18);
    let hex = |s: &str| {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect::<Vec<u8>>()
    };
    let mut keys = std::collections::BTreeSet::new();
    for r in &rows {
        let (bits, key, offset, want): (usize, Vec<u8>, usize, Vec<u8>) = (
            r[0].parse().unwrap(),
            hex(r[1]),
            r[2].parse().unwrap(),
            hex(r[3]),
        );
        assert_eq!(key.len() * 8, bits);
        keys.insert(key.clone());
        // by discarding
        let mut block = [0u8; 16];
        let mut rc4 = Rc4::with_discard(&key, offset).unwrap();
        rc4.apply_keystream(&mut block);
        assert_eq!(
            block.to_vec(),
            want,
            "{bits} bits, offset {offset}, discarded"
        );
        // by streaming the whole prefix
        let mut stream = vec![0u8; offset + 16];
        Rc4::new(&key).unwrap().apply_keystream(&mut stream);
        assert_eq!(
            stream[offset..],
            want[..],
            "{bits} bits, offset {offset}, streamed"
        );
    }
    assert_eq!(keys.len(), 14);
}

// ------------------------------------------------------------------------------------ the BlockCipher trait

/// `cipher.blockcipher`: `Aes` (and `&Aes`) is a `BlockCipher` of 16-octet blocks, the batch and single-block entry
/// points agree, the generic code gives FIPS 197 appendix B, and a cipher of another block length (DES, 8 octets) goes
/// through the same functions.
#[cfg(feature = "aes")]
#[test]
fn blockcipher() {
    use cryptokit::aes::Aes;
    use cryptokit::blockcipher::BlockCipher;

    fn one<C: BlockCipher>(c: &C, plain: &[u8], want: &[u8]) {
        assert_eq!(plain.len(), C::BLOCK_LEN);
        let mut b = C::Block::default();
        b.as_mut().copy_from_slice(plain);
        c.encrypt_block(&mut b);
        assert_eq!(b.as_ref(), want);
        c.decrypt_block(&mut b);
        assert_eq!(b.as_ref(), plain);
    }
    let aes = Aes::new(&h(K128)).unwrap();
    let (pt, ct) = (
        h("3243f6a8885a308d313198a2e0370734"),
        h("3925841d02dc09fbdc118597196a0b32"),
    );
    one(&aes, &pt, &ct);
    // a borrowed cipher is a cipher
    one(&&aes, &pt, &ct);
    assert_eq!(<Aes as BlockCipher>::BLOCK_LEN, 16);
    // the batch entry point equals a block at a time, over more blocks than one bitsliced pass holds
    let mut blocks: Vec<[u8; 16]> = (0..37u8).map(|i| [i.wrapping_mul(7); 16]).collect();
    let mut each = blocks.clone();
    BlockCipher::encrypt_blocks(&aes, &mut blocks);
    for b in &mut each {
        BlockCipher::encrypt_block(&aes, b);
    }
    assert_eq!(blocks, each);
    #[cfg(feature = "des")]
    {
        use cryptokit::des::{Des, TripleDes};
        // SP 800-20 table A.1 row 0, and the same key three times as Triple DES
        let key = h("0101010101010101");
        let (p, c) = (h("8000000000000000"), h("95f8a5e5dd31d900"));
        one(&Des::new(&key).unwrap(), &p, &c);
        one(
            &TripleDes::new(&[key.clone(), key.clone(), key].concat()).unwrap(),
            &p,
            &c,
        );
        assert_eq!(<Des as BlockCipher>::BLOCK_LEN, 8);
        assert_eq!(<TripleDes as BlockCipher>::BLOCK_LEN, 8);
    }
}

// --------------------------------------------------------------------------------------------- CTR

/// `cipher.ctr`: SP 800-38A F.5 (the whole 128-bit block incremented, all three key sizes), the nine vectors of RFC 3686
/// section 6 (nonce, IV and a 32-bit counter from 1), the same stream in pieces of every length, a counter that would
/// wrap (refused, nothing touched), a counter narrower than the block, and bad widths.
#[cfg(feature = "ctr")]
#[test]
fn ctr() {
    use cryptokit::Error;
    use cryptokit::aes::Aes;
    use cryptokit::ctr::{self, Ctr, rfc3686_counter_block};

    let counter: [u8; 16] = h("f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff").try_into().unwrap();
    let cases = [
        (
            K128,
            "874d6191b620e3261bef6864990db6ce 9806f66b7970fdff8617187bb9fffdff
             5ae4df3edbd5d35e5b4f09020db03eab 1e031dda2fbe03d1792170a0f3009cee",
        ),
        (
            K192,
            "1abc932417521ca24f2b0459fe7e6e0b 090339ec0aa6faefd5ccc2c6f4ce8e94
             1e36b26bd1ebc670d1bd1d665620abf7 4f78a7f6d29809585a97daec58c6b050",
        ),
        (
            K256,
            "601ec313775789a5b7a7f504bbf3d228 f443e3ca4d62b59aca84e990cacaf5c5
             2b0930daa23de94ce87017ba2d84988d dfc9c58db67aada613c2dd08457941a6",
        ),
    ];
    for (key, want) in cases {
        let aes = Aes::new(&h(key)).unwrap();
        let mut buf = h(SP38A_PT);
        ctr::apply_in_place(&aes, &counter, 128, &mut buf).unwrap();
        assert_eq!(buf, h(want), "encrypt, key {key}");
        ctr::apply_in_place(&aes, &counter, 128, &mut buf).unwrap();
        assert_eq!(buf, h(SP38A_PT), "decrypt, key {key}");
        // the stream in pieces of every length gives the same octets, including a piece that ends inside a block
        let whole = h(want);
        for piece in 1..=40 {
            let mut buf = h(SP38A_PT);
            let mut stream = Ctr::new(&aes, &counter, 128).unwrap();
            for chunk in buf.chunks_mut(piece) {
                stream.apply(chunk).unwrap();
            }
            assert_eq!(buf, whole, "pieces of {piece}");
        }
        // a message that is not a whole number of blocks: the first octets of the stream
        let mut part = h(SP38A_PT)[..37].to_vec();
        ctr::apply_in_place(&aes, &counter, 128, &mut part).unwrap();
        assert_eq!(part, whole[..37]);
    }

    let mut rows = 0;
    for line in include_str!("data/rfc3686_ctr.txt")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let r: Vec<&str> = line.split('|').collect();
        let aes = Aes::new(&h(r[1])).unwrap();
        let block =
            rfc3686_counter_block(&h(r[2]).try_into().unwrap(), &h(r[3]).try_into().unwrap());
        assert_eq!(&block[..4], h(r[2]).as_slice());
        assert_eq!(block[15], 1, "the block counter begins with one");
        let mut buf = h(r[4]);
        ctr::apply_in_place(&aes, &block, 32, &mut buf).unwrap();
        assert_eq!(buf, h(r[5]), "{}", r[0]);
        rows += 1;
    }
    assert_eq!(rows, 9);

    // a counter of m bits is incremented modulo 2^m and the rest of the block is never touched: the stream equals the
    // one of the wider counter while it does not wrap, and a message of more than 2^m blocks is refused untouched
    let aes = Aes::new(&h(K128)).unwrap();
    let mut a = vec![0u8; 16 * 5];
    let mut b = a.clone();
    ctr::apply_in_place(&aes, &counter, 128, &mut a).unwrap();
    ctr::apply_in_place(&aes, &counter, 16, &mut b).unwrap();
    assert_eq!(a, b);
    // an 8-bit counter that starts at ff takes 256 blocks and then would repeat ff: the 257th block is refused
    let mut c = vec![0u8; 16 * 257];
    let before = c.clone();
    assert!(matches!(
        ctr::apply_in_place(&aes, &counter, 8, &mut c),
        Err(Error::TooLong(_))
    ));
    assert_eq!(c, before, "a refused call leaves the buffer alone");
    let mut c = vec![0u8; 16 * 256];
    ctr::apply_in_place(&aes, &counter, 8, &mut c).unwrap();
    // the second block is under the counter 00 with the other fifteen octets as they were
    let mut one = [0u8; 16];
    let mut wrapped = counter;
    wrapped[15] = 0;
    ctr::apply_in_place(&aes, &wrapped, 8, &mut one).unwrap();
    assert_eq!(&c[16..32], one);
    for bad in [0u32, 129, 1000] {
        assert!(Ctr::new(&aes, &counter, bad).is_err(), "width {bad}");
    }
    // a stream that has run out reports it and stays where it was
    let mut stream = Ctr::new(&aes, &counter, 1).unwrap();
    stream.apply(&mut vec![0u8; 32]).unwrap();
    assert!(matches!(
        stream.apply(&mut [0u8; 1]),
        Err(Error::TooLong(_))
    ));
}

// --------------------------------------------------------------------------------------------- CMAC

/// `cipher.cmac`: RFC 4493 section 4 (four messages, so both subkeys), AES-CMAC-PRF-128 of RFC 4615 section 4 (three key
/// lengths), the streaming and one-shot forms for every split of every length, truncated tags and the refusal of a bad
/// one, and (with `des`) Triple DES against the oracle data.
#[cfg(feature = "cmac")]
#[test]
fn cmac() {
    use cryptokit::aes::Aes;
    use cryptokit::cmac::{Cmac, aes_cmac_prf_128};

    let aes = Aes::new(&h("2b7e151628aed2a6abf7158809cf4f3c")).unwrap();
    let cmac = Cmac::new(&aes).unwrap();
    let msg = h(
        "6bc1bee22e409f96e93d7e117393172a ae2d8a571e03ac9c9eb76fac45af8e51
                 30c81c46a35ce411e5fbc1191a0a52ef f69f2445df4f9b17ad2b417be66c3710",
    );
    for (len, want) in [
        (0, "bb1d6929e95937287fa37d129b756746"),
        (16, "070a16b46b4d4144f79bdd9dd04a287c"),
        (40, "dfa66747de9ae63030ca32611497c827"),
        (64, "51f0bebf7e3b9d92fc49741779363cfe"),
    ] {
        assert_eq!(
            cmac.mac(&msg[..len]).to_vec(),
            h(want),
            "RFC 4493 len {len}"
        );
        cmac.verify(&msg[..len], &h(want)).unwrap();
        // every split of the message into two parts, and a byte at a time
        for at in 0..=len {
            assert_eq!(
                cmac.mac_parts(&[&msg[..at], &msg[at..len]]).to_vec(),
                h(want),
                "split {at}"
            );
        }
        let mut stream = cmac.stream();
        for byte in &msg[..len] {
            stream.update(std::slice::from_ref(byte));
        }
        assert_eq!(stream.finalize().to_vec(), h(want));
        // a truncated tag (RFC 4494 uses 96 bits): any leftmost prefix verifies, a wrong one or a bad length does not
        for t in 1..=16 {
            cmac.verify(&msg[..len], &h(want)[..t]).unwrap();
        }
        let mut bad = h(want);
        bad[15] ^= 1;
        assert!(cmac.verify(&msg[..len], &bad).is_err());
        assert!(
            cmac.verify(&msg[..len], &bad[..15]).is_ok(),
            "the first 15 octets are still right"
        );
        assert!(
            cmac.verify(&msg[..len], &[]).is_err(),
            "an empty tag matches nothing"
        );
        assert!(cmac.verify(&msg[..len], &[0u8; 17]).is_err());
    }
    // AES-CMAC-PRF-128, RFC 4615 section 4
    let vk18 = h("000102030405060708090a0b0c0d0e0f edcb");
    let m20 = h("000102030405060708090a0b0c0d0e0f 10111213");
    assert_eq!(
        aes_cmac_prf_128(&vk18, &m20).unwrap().to_vec(),
        h("84a348a4a45d235babfffc0d2b4da09a")
    );
    assert_eq!(
        aes_cmac_prf_128(&vk18[..16], &m20).unwrap().to_vec(),
        h("980ae87b5f4c9c5214f5b6a8455e4c2d")
    );
    assert_eq!(
        aes_cmac_prf_128(&vk18[..10], &m20).unwrap().to_vec(),
        h("290d9e112edb09ee141fcf64c0b72f3d")
    );

    #[cfg(feature = "des")]
    {
        use cryptokit::des::TripleDes;
        let mut n = 0;
        for line in include_str!("data/oracle_des_modes.tsv")
            .lines()
            .filter(|l| l.starts_with("cmac|"))
        {
            let r: Vec<&str> = line.split('|').collect();
            let tdes = TripleDes::new(&h(r[1])).unwrap();
            let c = Cmac::new(&tdes).unwrap();
            assert_eq!(c.mac(&h(r[3])).to_vec(), h(r[4]), "{line}");
            assert_eq!(c.tag_len(), 8);
            n += 1;
        }
        assert_eq!(n, 16);
    }
}

// ---------------------------------------------------------------------------------------------- CCM

#[cfg(feature = "ccm")]
fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// `cipher.ccm`: the four examples of SP 800-38C appendix C (tags of 4, 6, 8 and 14 octets, nonces of 7, 8, 12 and 13,
/// the last with 65 536 octets of additional data, which takes the six-octet length encoding), packet vectors 1 to 4 of
/// RFC 3610 section 8, every nonce length and every tag length, a changed bit of tag, ciphertext, additional data or
/// nonce refused with the buffer left as the ciphertext it was, and the `Aead` forms of RFC 5116 and RFC 6655.
#[cfg(feature = "ccm")]
#[test]
fn ccm() {
    use cryptokit::aead::Aead;
    use cryptokit::aes::Aes;
    use cryptokit::ccm::{AeadCcm, AesCcm, AesCcm8, Ccm};

    let kat = |key: &str,
               nonce: &str,
               aad: &[u8],
               pt: &str,
               ct_and_tag: &str,
               tag_len: usize,
               what: &str| {
        let ccm = Ccm::new(Aes::new(&h(key)).unwrap());
        let (nonce, pt, full) = (h(nonce), h(pt), h(ct_and_tag));
        let mut buf = pt.clone();
        let mut tag = vec![0u8; tag_len];
        ccm.seal_detached(&nonce, aad, &mut buf, &mut tag).unwrap();
        assert_eq!([buf.clone(), tag.clone()].concat(), full, "{what} seal");
        ccm.open_detached(&nonce, aad, &mut buf, &tag).unwrap();
        assert_eq!(buf, pt, "{what} open");
        // every single-bit change of the tag, the ciphertext, the nonce or the additional data fails; the buffer is the
        // ciphertext again
        let ct = full[..full.len() - tag_len].to_vec();
        for bit in 0..(tag_len + ct.len()) * 8 {
            let mut joined = full.clone();
            joined[bit / 8] ^= 1 << (bit % 8);
            let (c, t) = joined.split_at(ct.len());
            let mut buf = c.to_vec();
            assert!(
                ccm.open_detached(&nonce, aad, &mut buf, t).is_err(),
                "{what} bit {bit}"
            );
            assert_eq!(buf, c, "{what} bit {bit}: not the ciphertext");
        }
        for bit in 0..nonce.len() * 8 {
            let mut n = nonce.clone();
            n[bit / 8] ^= 1 << (bit % 8);
            let mut buf = ct.clone();
            assert!(
                ccm.open_detached(&n, aad, &mut buf, &full[ct.len()..])
                    .is_err(),
                "{what} nonce bit {bit}"
            );
        }
        for bit in 0..aad.len().min(300) * 8 {
            let mut a = aad.to_vec();
            a[bit / 8] ^= 1 << (bit % 8);
            let mut buf = ct.clone();
            assert!(
                ccm.open_detached(&nonce, &a, &mut buf, &full[ct.len()..])
                    .is_err(),
                "{what} aad bit {bit}"
            );
        }
    };
    let k = "404142434445464748494a4b4c4d4e4f";
    kat(
        k,
        "10111213141516",
        &h("0001020304050607"),
        "20212223",
        "7162015b4dac255d",
        4,
        "38C C.1",
    );
    kat(
        k,
        "1011121314151617",
        &h("000102030405060708090a0b0c0d0e0f"),
        "202122232425262728292a2b2c2d2e2f",
        "d2a1f0e051ea5f62081a7792073d593d1fc64fbfaccd",
        6,
        "38C C.2",
    );
    kat(
        k,
        "101112131415161718191a1b",
        &h("000102030405060708090a0b0c0d0e0f10111213"),
        "202122232425262728292a2b2c2d2e2f3031323334353637",
        "e3b201a9f5b71a7a9b1ceaeccd97e70b6176aad9a4428aa5484392fbc1b09951",
        8,
        "38C C.3",
    );
    // C.4: 65 536 octets of additional data, the 256 octets 00..ff repeated
    let aad: Vec<u8> = (0..65536u32).map(|i| (i % 256) as u8).collect();
    let ccm = Ccm::new(Aes::new(&h(k)).unwrap());
    let nonce = h("101112131415161718191a1b1c");
    let mut buf = h("202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f");
    let mut tag = [0u8; 14];
    ccm.seal_detached(&nonce, &aad, &mut buf, &mut tag).unwrap();
    assert_eq!(
        [buf.clone(), tag.to_vec()].concat(),
        h(
            "69915dad1e84c6376a68c2967e4dab615ae0fd1faec44cc484828529463ccf72b4ac6bec93e8598e7f0dadbcea5b"
        ),
        "38C C.4"
    );
    ccm.open_detached(&nonce, &aad, &mut buf, &tag).unwrap();
    // RFC 3610 section 8, packet vectors 1 to 4: M = 8, L = 2, a 13-octet nonce, the first 8 or 12 octets in the clear
    let key = "c0c1c2c3c4c5c6c7c8c9cacbcccdcecf";
    let pkt: Vec<u8> = (0u8..32).collect();
    kat(
        key,
        "00000003020100a0a1a2a3a4a5",
        &pkt[..8],
        &hex(&pkt[8..31]),
        "588c979a61c663d2f066d0c2c0f989806d5f6b61dac38417e8d12cfdf926e0",
        8,
        "3610 #1",
    );
    kat(
        key,
        "00000004030201a0a1a2a3a4a5",
        &pkt[..8],
        &hex(&pkt[8..32]),
        "72c91a36e135f8cf291ca894085c87e3cc15c439c9e43a3ba091d56e10400916",
        8,
        "3610 #2",
    );
    kat(
        key,
        "00000005040302a0a1a2a3a4a5",
        &pkt[..8],
        &hex(&[&pkt[8..32], &[0x20]].concat()),
        "51b1e5f44a197d1da46b0f8e2d282ae871e838bb64da8596574adaa76fbd9fb0c5",
        8,
        "3610 #3",
    );
    kat(
        key,
        "00000006050403a0a1a2a3a4a5",
        &pkt[..12],
        &hex(&pkt[12..31]),
        "a28c6865939a9a79faaa5c4c2a9d4a91cdac8c96c861b9c9e61ef1",
        8,
        "3610 #4",
    );

    // every nonce length (7 to 13) and tag length (4 to 16, even) round trips, and the other lengths are refused
    let ccm = Ccm::new(Aes::new(&h(K256)).unwrap());
    for n in 0..=16 {
        for t in 0..=18 {
            let nonce = vec![0x5au8; n];
            let mut data = *b"sixteen byte msg and a bit more";
            let want = data;
            let mut tag = vec![0u8; t];
            let sealed = ccm.seal_detached(&nonce, b"hdr", &mut data, &mut tag);
            if (7..=13).contains(&n) && (4..=16).contains(&t) && t % 2 == 0 {
                sealed.unwrap();
                ccm.open_detached(&nonce, b"hdr", &mut data, &tag).unwrap();
                assert_eq!(data, want, "nonce {n} tag {t}");
            } else {
                assert!(sealed.is_err(), "nonce {n} tag {t}");
                assert_eq!(data, want);
            }
        }
    }
    // a message too long for the length field of a 13-octet nonce (L = 2: under 65 536 octets)
    let mut big = vec![0u8; 65536];
    assert!(
        ccm.seal_detached(&[0u8; 13], b"", &mut big, &mut [0u8; 8])
            .is_err()
    );
    assert!(
        ccm.seal_detached(&[0u8; 12], b"", &mut big, &mut [0u8; 8])
            .is_ok()
    );
    // an empty message and empty additional data
    let mut tag = [0u8; 16];
    ccm.seal_detached(&[1u8; 12], b"", &mut [], &mut tag)
        .unwrap();
    ccm.open_detached(&[1u8; 12], b"", &mut [], &tag).unwrap();

    // the Aead forms: the profile of RFC 5116 section 5.3 (nonce 12, tag 16) and the `_8` of RFC 6655 (tag 8)
    let a = AesCcm::new(&h(K128)).unwrap();
    let a8 = AesCcm8::new(&h(K128)).unwrap();
    assert_eq!((a.nonce_len(), a.tag_len(), a.key_len()), (12, 16, 16));
    assert_eq!((a8.nonce_len(), a8.tag_len()), (12, 8));
    let buf = *b"a short record";
    let n = [9u8; 12];
    let mut sealed = [buf.to_vec(), vec![0u8; 16]].concat();
    a.seal(&n, b"aad", &mut sealed).unwrap();
    let mut sealed8 = [buf.to_vec(), vec![0u8; 8]].concat();
    a8.seal(&n, b"aad", &mut sealed8).unwrap();
    assert_eq!(
        sealed[..buf.len()],
        sealed8[..buf.len()],
        "the ciphertext does not depend on the tag length"
    );
    assert_ne!(
        sealed[buf.len()..buf.len() + 8],
        sealed8[buf.len()..],
        "but the tag does (M is in B_0)"
    );
    assert_eq!(a.open(&n, b"aad", &mut sealed).unwrap(), buf.len());
    assert_eq!(&sealed[..buf.len()], &buf);
    assert!(a.open(&[9u8; 11], b"aad", &mut sealed).is_err());
    // a type with a nonce or tag length CCM does not have cannot be made
    assert!(AeadCcm::<6, 16>::new(&[0u8; 16]).is_err());
    assert!(AeadCcm::<12, 5>::new(&[0u8; 16]).is_err());
    assert!(AeadCcm::<14, 16>::new(&[0u8; 16]).is_err());
    assert!(AeadCcm::<13, 4>::new(&[0u8; 16]).is_ok());
}

// ------------------------------------------------------------------------------------------ key wrap

/// `cipher.keywrap`: the six vectors of RFC 3394 section 4, the two of RFC 5649 section 6, a changed bit anywhere in a
/// wrapped key refused, a bad length refused, an alternative initial value, and the lengths of KWP.
#[cfg(feature = "kw")]
#[test]
fn keywrap() {
    use cryptokit::Error;
    use cryptokit::aes::Aes;
    use cryptokit::keywrap::{
        unwrap, unwrap_with_iv, unwrap_with_padding, wrap, wrap_with_iv, wrap_with_padding,
    };

    let kek = |n: usize| {
        h("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")[..n].to_vec()
    };
    let k16 = h("00112233445566778899aabbccddeeff");
    let k24 = h("00112233445566778899aabbccddeeff0001020304050607");
    let k32 = h("00112233445566778899aabbccddeeff000102030405060708090a0b0c0d0e0f");
    let cases: [(usize, &[u8], &str); 6] = [
        (16, &k16, "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5"),
        (24, &k16, "96778b25ae6ca435f92b5b97c050aed2468ab8a17ad84e5d"),
        (32, &k16, "64e8c3f9ce0f5ba263e9777905818a2a93c8191e7d6e8ae7"),
        (
            24,
            &k24,
            "031d33264e15d33268f24ec260743edce1c6c7ddee725a936ba814915c6762d2",
        ),
        (
            32,
            &k24,
            "a8f9bc1612c68b3ff6e6f4fbe30e71e4769c8b80a32cb8958cd5d17d6b254da1",
        ),
        (
            32,
            &k32,
            "28c9f404c4b810f4cbccb35cfb87f8263f5786e2d80ed326cbc7f0e71a99f43bfb988b9b7a02dd21",
        ),
    ];
    for (n, key, want) in cases {
        let aes = Aes::new(&kek(n)).unwrap();
        let c = wrap(&aes, key).unwrap();
        assert_eq!(c, h(want), "RFC 3394 KEK {n} data {}", key.len());
        assert_eq!(unwrap(&aes, &c).unwrap(), key);
        // any single-bit change of the wrapped key is refused, with the one error
        for bit in 0..c.len() * 8 {
            let mut bad = c.clone();
            bad[bit / 8] ^= 1 << (bit % 8);
            assert!(
                matches!(unwrap(&aes, &bad), Err(Error::Invalid(_))),
                "bit {bit}"
            );
        }
        // the integrity value is all of its 64 bits: a ciphertext wrapped under the default value does not unwrap under any
        // value that differs from it in one bit
        for bit in 0..64 {
            let mut iv = cryptokit::keywrap::DEFAULT_IV;
            iv[bit / 8] ^= 1 << (bit % 8);
            assert!(unwrap_with_iv(&aes, &iv, &c).is_err(), "iv bit {bit}");
        }
        // the same key under another initial value does not unwrap under the default, and does under its own
        let iv = [0x5au8; 8];
        let c2 = wrap_with_iv(&aes, &iv, key).unwrap();
        assert_ne!(c2, c);
        assert!(unwrap(&aes, &c2).is_err());
        assert_eq!(unwrap_with_iv(&aes, &iv, &c2).unwrap(), key);
    }
    let aes = Aes::new(&kek(16)).unwrap();
    for len in [0, 1, 7, 8, 15, 17, 20, 23] {
        assert!(wrap(&aes, &vec![0u8; len]).is_err(), "wrap {len}");
    }
    for len in [0, 8, 16, 23, 25, 31] {
        assert!(unwrap(&aes, &vec![0u8; len]).is_err(), "unwrap {len}");
    }

    // RFC 5649 section 6
    let kek192 = Aes::new(&h("5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8")).unwrap();
    for (key, want) in [
        (
            "c37b7e6492584340bed12207808941155068f738",
            "138bdeaa9b8fa7fc61f97742e72248ee5ae6ae5360d1ae6a5f54f373fa543b6a",
        ),
        ("466f7250617369", "afbeb0f07dfbf5419200f2ccb50bb24f"),
    ] {
        let c = wrap_with_padding(&kek192, &h(key)).unwrap();
        assert_eq!(c, h(want), "RFC 5649 {key}");
        assert_eq!(unwrap_with_padding(&kek192, &c).unwrap(), h(key));
        for bit in 0..c.len() * 8 {
            let mut bad = c.clone();
            bad[bit / 8] ^= 1 << (bit % 8);
            assert!(
                matches!(unwrap_with_padding(&kek192, &bad), Err(Error::Invalid(_))),
                "{key} bit {bit}"
            );
        }
    }
    // every length from 1 to 70 octets round trips; the ciphertext is the next multiple of 8, plus 8
    for len in 1..=70usize {
        let key: Vec<u8> = (0..len).map(|i| (i * 7 + 1) as u8).collect();
        let c = wrap_with_padding(&kek192, &key).unwrap();
        assert_eq!(c.len(), len.div_ceil(8) * 8 + 8);
        assert_eq!(unwrap_with_padding(&kek192, &c).unwrap(), key, "len {len}");
    }
    assert!(wrap_with_padding(&kek192, &[]).is_err());
    for len in [0, 8, 9, 17] {
        assert!(
            unwrap_with_padding(&kek192, &vec![0u8; len]).is_err(),
            "unwrap {len}"
        );
    }
}

// ----------------------------------------------------------------------------------------- CTS

/// `cipher.cts`: the vectors of RFC 3962 appendix B (CBC-CS3 under a zero IV, lengths 17, 31, 32, 47, 48 and 64, with the
/// IV to carry on), and the three variants of the addendum to SP 800-38A against a direct construction from plain CBC, for
/// every length from one block to five and a bit, with a non-zero IV, both directions.
#[cfg(feature = "cts")]
#[test]
fn cts() {
    use cryptokit::aes::Aes;
    use cryptokit::cbc;
    use cryptokit::cts::{self, Variant, cs3_next_iv};

    let aes = Aes::new(b"chicken teriyaki").unwrap();
    let text = b"I would like the General Gau's Chicken, please, and wonton soup.";
    let zero = [0u8; 16];
    let vectors = [
        (
            17,
            "c6353568f2bf8cb4d8a580362da7ff7f97",
            "c6353568f2bf8cb4d8a580362da7ff7f",
        ),
        (
            31,
            "fc00783e0efdb2c1d445d4c8eff7ed2297687268d6ecccc0c07b25e25ecfe5",
            "fc00783e0efdb2c1d445d4c8eff7ed22",
        ),
        (
            32,
            "39312523a78662d5be7fcbcc98ebf5a897687268d6ecccc0c07b25e25ecfe584",
            "39312523a78662d5be7fcbcc98ebf5a8",
        ),
        (
            47,
            "97687268d6ecccc0c07b25e25ecfe584b3fffd940c16a18c1b5549d2f838029e39312523a78662d5be7fcbcc98ebf5",
            "b3fffd940c16a18c1b5549d2f838029e",
        ),
        (
            48,
            "97687268d6ecccc0c07b25e25ecfe5849dad8bbb96c4cdc03bc103e1a194bbd839312523a78662d5be7fcbcc98ebf5a8",
            "9dad8bbb96c4cdc03bc103e1a194bbd8",
        ),
        (
            64,
            "97687268d6ecccc0c07b25e25ecfe58439312523a78662d5be7fcbcc98ebf5a84807efe836ee89a526730dbc2f7bc8409dad8bbb96c4cdc03bc103e1a194bbd8",
            "4807efe836ee89a526730dbc2f7bc840",
        ),
    ];
    for (len, want, next) in vectors {
        let mut buf = text[..len].to_vec();
        cts::encrypt_in_place(&aes, &zero, Variant::Cs3, &mut buf).unwrap();
        assert_eq!(buf, h(want), "RFC 3962 length {len}");
        assert_eq!(
            cs3_next_iv::<Aes>(&buf).unwrap().to_vec(),
            h(next),
            "next IV, length {len}"
        );
        cts::decrypt_in_place(&aes, &zero, Variant::Cs3, &mut buf).unwrap();
        assert_eq!(buf, &text[..len]);
    }

    // a direct construction of the three variants from CBC over the zero-padded message (addendum, sections 2 to 4)
    let b = 16usize;
    let iv: [u8; 16] = std::array::from_fn(|i| 0x30 + i as u8);
    for len in b..=5 * b + 5 {
        let plain: Vec<u8> = (0..len).map(|i| (i * 13 + 5) as u8).collect();
        let n = len.div_ceil(b);
        let d = len - (n - 1) * b;
        let mut padded = plain.clone();
        padded.resize(n * b, 0);
        cbc::encrypt_in_place(&aes, &iv, &mut padded).unwrap();
        let blocks: Vec<&[u8]> = padded.chunks(b).collect();
        for variant in [Variant::Cs1, Variant::Cs2, Variant::Cs3] {
            let cs1_order =
                matches!(variant, Variant::Cs1) || (matches!(variant, Variant::Cs2) && d == b);
            let want: Vec<u8> = if n == 1 {
                blocks[0].to_vec()
            } else if cs1_order {
                [
                    &blocks[..n - 2].concat()[..],
                    &blocks[n - 2][..d],
                    blocks[n - 1],
                ]
                .concat()
            } else {
                [
                    &blocks[..n - 2].concat()[..],
                    blocks[n - 1],
                    &blocks[n - 2][..d],
                ]
                .concat()
            };
            assert_eq!(want.len(), len);
            let mut buf = plain.clone();
            cts::encrypt_in_place(&aes, &iv, variant, &mut buf).unwrap();
            assert_eq!(buf, want, "{variant:?} encrypt, length {len}");
            cts::decrypt_in_place(&aes, &iv, variant, &mut buf).unwrap();
            assert_eq!(buf, plain, "{variant:?} decrypt, length {len}");
        }
    }
    // a multiple of the block length: CS1 and CS2 are plain CBC, CS3 is CBC with the last two blocks swapped
    let plain = vec![7u8; 3 * b];
    let mut cbc_out = plain.clone();
    cbc::encrypt_in_place(&aes, &iv, &mut cbc_out).unwrap();
    for variant in [Variant::Cs1, Variant::Cs2] {
        let mut buf = plain.clone();
        cts::encrypt_in_place(&aes, &iv, variant, &mut buf).unwrap();
        assert_eq!(buf, cbc_out);
    }
    let mut buf = plain.clone();
    cts::encrypt_in_place(&aes, &iv, Variant::Cs3, &mut buf).unwrap();
    assert_eq!(
        [&cbc_out[..b], &cbc_out[2 * b..], &cbc_out[b..2 * b]].concat(),
        buf
    );
    // under a block is refused
    for len in 0..b {
        assert!(cts::encrypt_in_place(&aes, &iv, Variant::Cs3, &mut vec![0u8; len]).is_err());
        assert!(cts::decrypt_in_place(&aes, &iv, Variant::Cs3, &mut vec![0u8; len]).is_err());
    }
    assert!(cs3_next_iv::<Aes>(&[0u8; 15]).is_err());
}

// --------------------------------------------------------------------------------------- DES, 3DES

/// `cipher.des`: DES and Triple DES. SP 800-20 appendix A tables A.1 to A.4 (171 single-DES known answers: every plaintext
/// bit, every key bit, the permutation and substitution tests), both directions; RFC 3961 appendix A.3 (nine
/// derived-random values, which are three-key Triple DES in CBC under independent keys); keys of 16 and 24 octets; and
/// ECB, CBC, CTR and CMAC over Triple DES against the oracle data of `tests/data/oracle_des_modes.tsv`.
#[cfg(feature = "des")]
#[test]
fn des() {
    use cryptokit::blockcipher::BlockCipher;
    use cryptokit::des::{Des, TripleDes};

    let mut by_table = std::collections::BTreeMap::new();
    for line in include_str!("data/sp800_20_des.tsv")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let r: Vec<&str> = line.split('|').collect();
        let (key, p, c) = (h(r[1]), h(r[2]), h(r[3]));
        let des = Des::new(&key).unwrap();
        let mut b = [<[u8; 8]>::try_from(p.as_slice()).unwrap()];
        des.encrypt_blocks(&mut b);
        assert_eq!(b[0].to_vec(), c, "{line}");
        des.decrypt_blocks(&mut b);
        assert_eq!(b[0].to_vec(), p, "{line}");
        // the same under Triple DES with the key three times, which the standard says is single DES
        let tdes = TripleDes::new(&[key.clone(), key.clone(), key.clone()].concat()).unwrap();
        let mut b = [<[u8; 8]>::try_from(p.as_slice()).unwrap()];
        tdes.encrypt_blocks(&mut b);
        assert_eq!(b[0].to_vec(), c, "3DES {line}");
        *by_table.entry(r[0].to_owned()).or_insert(0usize) += 1;
    }
    assert_eq!(
        by_table.values().copied().collect::<Vec<_>>(),
        [64, 56, 32, 19]
    );
    assert_eq!(
        by_table.keys().cloned().collect::<Vec<_>>(),
        ["A.1", "A.2", "A.3", "A.4"]
    );

    // RFC 3961 appendix A.3: DR = k-truncate(K1 | K2 | K3) with K1 = E(key, n-fold(constant)), K2 = E(key, K1),
    // K3 = E(key, K2) (section 5.1), 21 octets; the first block is not recomputed here (n-fold is not built), the two
    // chained blocks are, under three independent keys
    let dr = [
        (
            "dce06b1f64c857a11c3db57c51899b2cc1791008ce973b92",
            "935079d14490a75c3093c4a6e8c3b049c71e6ee705",
        ),
        (
            "5e13d31c70ef765746578531cb51c15bf11ca82c97cee9f2",
            "9f58e5a047d894101c469845d67ae3c5249ed812f2",
        ),
        (
            "98e6fd8a04a4b6859b75a176540b9752bad3ecd610a252bc",
            "12fff90c773f956d13fc2ca0d0840349dbd39908eb",
        ),
        (
            "622aec25a2fe2cad7094680b7c64940280084c1a7cec92b5",
            "f8debf05b097e7dc0603686aca35d91fd9a5516a70",
        ),
        (
            "d3f8298ccb166438dcb9b93ee5a7629286a491f838f802fb",
            "2270db565d2a3d64cfbfdc5305d4f778a6de42d9da",
        ),
        (
            "c1081649ada74362e6a1459d01dfd30d67c2234c940704da",
            "348056ec98fcc517171d2b4d7a9493af482d999175",
        ),
        (
            "5d154af238f46713155719d55e2f1f790dd661f279a7917c",
            "a8818bc367dadacbe9a6c84627fb60c294b01215e5",
        ),
        (
            "798562e049852f57dc8c343ba17f2ca1d97394efc8adc443",
            "c813f88b3be2b2f75424ce9175fbc8483b88c8713a",
        ),
        (
            "26dce334b545292f2feab9a8701a89a4b99eb9942cecd016",
            "f58efc6f83f93e55e695fd252cf8fe59f7d5ba37ec",
        ),
    ];
    for (key, dr) in dr {
        let tdes = TripleDes::new(&h(key)).unwrap();
        let dr = h(dr);
        let mut k2 = [<[u8; 8]>::try_from(&dr[..8]).unwrap()];
        tdes.encrypt_blocks(&mut k2);
        assert_eq!(k2[0], dr[8..16], "RFC 3961 A.3 {key}: K2");
        tdes.encrypt_blocks(&mut k2);
        assert_eq!(k2[0][..5], dr[16..21], "RFC 3961 A.3 {key}: K3");
    }

    // a two-key bundle is K1 K2 K1, and the three keys of a bundle are not interchangeable
    let (k1, k2, k3) = (
        h("0123456789abcdef"),
        h("23456789abcdef01"),
        h("456789abcdef0123"),
    );
    let a = TripleDes::new(&[k1.clone(), k2.clone()].concat()).unwrap();
    let b = TripleDes::new(&[k1.clone(), k2.clone(), k1.clone()].concat()).unwrap();
    let c = TripleDes::new(&[k1.clone(), k2.clone(), k3.clone()].concat()).unwrap();
    let d = TripleDes::new(&[k3, k2, k1].concat()).unwrap();
    let p = [[0x11u8; 8]];
    let enc = |x: &TripleDes| {
        let mut b = p;
        x.encrypt_blocks(&mut b);
        b[0]
    };
    assert_eq!(enc(&a), enc(&b));
    assert_ne!(enc(&b), enc(&c));
    assert_ne!(enc(&c), enc(&d));

    // ECB, CBC and CTR over Triple DES against the oracle data (Python cryptography over OpenSSL); CMAC is in `cmac`
    use cryptokit::cbc;
    #[cfg(feature = "ctr")]
    use cryptokit::ctr;
    let mut seen = std::collections::BTreeMap::new();
    for line in include_str!("data/oracle_des_modes.tsv")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let r: Vec<&str> = line.split('|').collect();
        let tdes = TripleDes::new(&h(r[1])).unwrap();
        let (iv, input, output) = (h(r[2]), h(r[3]), h(r[4]));
        match r[0] {
            "ecb" => {
                let mut blocks: Vec<[u8; 8]> =
                    input.chunks(8).map(|c| c.try_into().unwrap()).collect();
                tdes.encrypt_blocks(&mut blocks);
                assert_eq!(blocks.concat(), output, "{line}");
            }
            "cbc" => {
                let iv: [u8; 8] = iv.try_into().unwrap();
                let mut buf = input.clone();
                cbc::encrypt_in_place(&tdes, &iv, &mut buf).unwrap();
                assert_eq!(buf, output, "{line}");
                cbc::decrypt_in_place(&tdes, &iv, &mut buf).unwrap();
                assert_eq!(buf, input);
                assert!(
                    cbc::encrypt_in_place(&tdes, &iv, &mut vec![0u8; input.len() + 1]).is_err()
                );
            }
            #[cfg(feature = "ctr")]
            "ctr" => {
                let iv: [u8; 8] = iv.try_into().unwrap();
                let mut buf = input.clone();
                ctr::apply_in_place(&tdes, &iv, 64, &mut buf).unwrap();
                assert_eq!(buf, output, "{line}");
            }
            #[cfg(not(feature = "ctr"))]
            "ctr" => continue,
            "cmac" => continue,
            other => panic!("{other}"),
        }
        *seen.entry(r[0].to_owned()).or_insert(0usize) += 1;
    }
    #[cfg(feature = "ctr")]
    assert_eq!(seen.get("ctr"), Some(&17));
    assert_eq!(seen.get("cbc"), Some(&8));
    assert_eq!(seen.get("ecb"), Some(&8));
    assert!(Des::new(&[0u8; 7]).is_err() && TripleDes::new(&[0u8; 8]).is_err());
}

// ------------------------------------------------------------------------------------------- policy

/// The `*_under_policy` forms of CCM, CMAC and key wrap: the permissive profile changes nothing, the FIPS profile keeps
/// AES and refuses by tag length through its own floor, and a profile without the algorithm refuses.
#[cfg(all(feature = "ccm", feature = "cmac", feature = "kw"))]
#[test]
fn modes_under_policy() {
    use cryptokit::Error;
    use cryptokit::aes::Aes;
    use cryptokit::ccm::Ccm;
    use cryptokit::cmac::{Cmac, new_aes_under_policy};
    use cryptokit::keywrap::{unwrap_under_policy, wrap_under_policy};
    use cryptokit::policy::{Alg, Policy};

    let aes = Aes::new(&h(K128)).unwrap();
    let permissive = Policy::PERMISSIVE;
    let mut strict = Policy::PERMISSIVE;
    strict.aead_min_tag_len = 12;
    strict.mac_min_tag_len = 12;
    strict.aes_min_key_len = 32;
    let mut no_ccm = Policy::PERMISSIVE;
    no_ccm.algs = no_ccm.algs.without(Alg::AesCcm);

    let ccm = Ccm::from_aes_key(&h(K128)).unwrap();
    let (nonce, mut data, mut tag) = ([1u8; 12], *b"payload", [0u8; 8]);
    ccm.seal_detached_under_policy(&nonce, b"", &mut data, &mut tag, &permissive)
        .unwrap();
    let sealed = data;
    for refusing in [&strict, &no_ccm] {
        let mut d = *b"payload";
        assert!(matches!(
            ccm.seal_detached_under_policy(&nonce, b"", &mut d, &mut tag, refusing),
            Err(Error::Policy(_))
        ));
        assert_eq!(&d, b"payload", "a refused call leaves the data alone");
        let mut d = sealed;
        assert!(matches!(
            ccm.open_detached_under_policy(&nonce, b"", &mut d, &tag, refusing),
            Err(Error::Policy(_))
        ));
    }
    ccm.open_detached_under_policy(&nonce, b"", &mut data, &tag, &permissive)
        .unwrap();
    assert_eq!(&data, b"payload");

    let cmac = new_aes_under_policy(&aes, &permissive).unwrap();
    let t = cmac.mac(b"message");
    cmac.verify_under_policy(b"message", &t[..4], &permissive)
        .unwrap();
    assert!(matches!(
        cmac.verify_under_policy(b"message", &t[..4], &strict),
        Err(Error::Policy(_))
    ));
    cmac.verify_under_policy(b"message", &t[..12], &strict)
        .unwrap();
    assert!(
        new_aes_under_policy(&aes, &strict).is_err(),
        "a 128-bit key under a 256-bit floor"
    );
    let _: Cmac<&Aes> = cmac;

    let w = wrap_under_policy(&aes, &[7u8; 16], &permissive).unwrap();
    assert_eq!(
        unwrap_under_policy(&aes, &w, &permissive).unwrap(),
        [7u8; 16]
    );
    assert!(matches!(
        wrap_under_policy(&aes, &[7u8; 16], &strict),
        Err(Error::Policy(_))
    ));
    assert!(matches!(
        unwrap_under_policy(&aes, &w, &strict),
        Err(Error::Policy(_))
    ));
    // the FIPS profile refuses DES and Triple DES by name and keeps the AES modes
    assert!(
        Policy::FIPS.check_alg(Alg::Des).is_err()
            && Policy::FIPS.check_alg(Alg::TripleDes).is_err()
    );
    assert!(
        Policy::FIPS.check_alg(Alg::AesCcm).is_ok()
            && Policy::FIPS.check_alg(Alg::AesKeyWrap).is_ok()
    );
    assert!(Policy::PERMISSIVE.check_alg(Alg::Des).is_ok());
}
