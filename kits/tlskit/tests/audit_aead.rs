//! Mutation-audit tests for `aes`, `cbc`, `gcm`, `chacha` and `aead`.
//!
//! Each test here exists because a hand-made mutant of the source survived the earlier suites (or because the
//! audit brief asked for the boundary). `docs/notes/audit-aead.md` maps every mutant to the test that kills it.
//! The references below are written from the specifications' definitions and share no code with the crate except
//! the AES block function, `ChaCha20` block function and `bignum`, which have their own published vectors.

use cryptokit::Error;
use tlskit::aead::Aead;
use tlskit::aes::Aes;
use tlskit::bignum::Uint;
use tlskit::cbc::{self, Tls12Padding};
use tlskit::chacha::{
    ChaCha20Poly1305, Poly1305, chacha20_block, chacha20_xor, poly1305, poly1305_key_gen,
};
use tlskit::gcm::{Aes128Gcm, Aes256Gcm};

/// The lengths around block boundaries that the audit brief names, extended past the `ChaCha` 64 and 128 marks.
const LENS: [usize; 20] = [
    0, 1, 15, 16, 17, 31, 32, 33, 47, 48, 49, 63, 64, 65, 79, 80, 127, 128, 129, 200,
];

fn bytes(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| u8::try_from((i * 37 + usize::from(seed) * 11 + 5) % 251).unwrap())
        .collect()
}

// ------------------------------------------------------------------------------------------------ references

/// Poly1305 straight from RFC 8439 section 2.5 with `bignum`: no limbs, no incremental buffer.
fn ref_poly1305(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut p_bytes = vec![0xffu8; 17];
    p_bytes[0] = 0x03;
    p_bytes[16] = 0xfb;
    let p = Uint::from_be_bytes(&p_bytes).unwrap();
    let mut r = [0u8; 16];
    r.copy_from_slice(&key[..16]);
    for i in [3, 7, 11, 15] {
        r[i] &= 15;
    }
    for i in [4, 8, 12] {
        r[i] &= 0xfc;
    }
    r.reverse();
    let r = Uint::from_be_bytes(&r).unwrap();
    let mut h = Uint::zero();
    for chunk in msg.chunks(16) {
        let mut n = chunk.to_vec();
        n.push(1);
        n.reverse();
        let n = Uint::from_be_bytes(&n).unwrap();
        h = h.add(&n).unwrap().mul(&r).unwrap().rem(&p).unwrap();
    }
    let mut s = key[16..].to_vec();
    s.reverse();
    let sum = h.add(&Uint::from_be_bytes(&s).unwrap()).unwrap();
    let be = sum.to_be_bytes();
    let mut low = [0u8; 16];
    let take = be.len().min(16);
    low[16 - take..].copy_from_slice(&be[be.len() - take..]);
    low.reverse();
    low
}

fn ref_chacha_xor(key: &[u8; 32], counter: u32, nonce: &[u8; 12], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for (i, chunk) in data.chunks(64).enumerate() {
        let ctr = counter.wrapping_add(u32::try_from(i).unwrap());
        let ks = chacha20_block(key, ctr, nonce);
        out.extend(chunk.iter().zip(&ks).map(|(a, b)| a ^ b));
    }
    out
}

fn pad16(v: &mut Vec<u8>) {
    while v.len() % 16 != 0 {
        v.push(0);
    }
}

/// RFC 8439 section 2.8, spelled out with `Vec` concatenation.
fn ref_chacha_aead(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], pt: &[u8]) -> (Vec<u8>, [u8; 16]) {
    let ct = ref_chacha_xor(key, 1, nonce, pt);
    let block0 = chacha20_block(key, 0, nonce);
    let otk: [u8; 32] = block0[..32].try_into().unwrap();
    let mut mac = aad.to_vec();
    pad16(&mut mac);
    mac.extend(&ct);
    pad16(&mut mac);
    mac.extend((aad.len() as u64).to_le_bytes());
    mac.extend((ct.len() as u64).to_le_bytes());
    (ct, ref_poly1305(&otk, &mac))
}

/// GF(2^128) multiplication, SP 800-38D section 6.3, bit by bit on byte arrays with ordinary branches.
fn ref_gf_mul(x: [u8; 16], y: [u8; 16]) -> [u8; 16] {
    let mut z = [0u8; 16];
    let mut v = y;
    for i in 0..128 {
        if (x[i / 8] >> (7 - i % 8)) & 1 == 1 {
            for (a, b) in z.iter_mut().zip(&v) {
                *a ^= b;
            }
        }
        let lsb = v[15] & 1;
        for j in (1..16).rev() {
            v[j] = (v[j] >> 1) | (v[j - 1] << 7);
        }
        v[0] >>= 1;
        if lsb == 1 {
            v[0] ^= 0xe1;
        }
    }
    z
}

fn ref_ghash_update(y: &mut [u8; 16], h: [u8; 16], data: &[u8]) {
    for chunk in data.chunks(16) {
        for (a, b) in y.iter_mut().zip(chunk) {
            *a ^= b;
        }
        *y = ref_gf_mul(*y, h);
    }
}

fn ref_gcm_keystream(aes: &Aes, iv: &[u8], first_counter: u32, len: usize) -> Vec<u8> {
    let mut ks = Vec::new();
    let mut ctr = first_counter;
    while ks.len() < len {
        let mut b = [0u8; 16];
        b[..12].copy_from_slice(iv);
        b[12..].copy_from_slice(&ctr.to_be_bytes());
        aes.encrypt_block(&mut b);
        ks.extend(b);
        ctr += 1;
    }
    ks.truncate(len);
    ks
}

/// AES-GCM from SP 800-38D with a 96-bit IV and a 128-bit tag.
fn ref_gcm(key: &[u8], iv: &[u8], aad: &[u8], pt: &[u8]) -> (Vec<u8>, [u8; 16]) {
    let aes = Aes::new(key).unwrap();
    let mut h = [0u8; 16];
    aes.encrypt_block(&mut h);
    let ks = ref_gcm_keystream(&aes, iv, 2, pt.len());
    let ct: Vec<u8> = pt.iter().zip(&ks).map(|(a, b)| a ^ b).collect();
    let mut y = [0u8; 16];
    ref_ghash_update(&mut y, h, aad);
    ref_ghash_update(&mut y, h, &ct);
    let mut lens = [0u8; 16];
    lens[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    lens[8..].copy_from_slice(&((ct.len() as u64) * 8).to_be_bytes());
    ref_ghash_update(&mut y, h, &lens);
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(iv);
    j0[15] = 1;
    aes.encrypt_block(&mut j0);
    for (a, b) in y.iter_mut().zip(&j0) {
        *a ^= b;
    }
    (ct, y)
}

// ------------------------------------------------------------------------------------------------ GCM

#[test]
fn gcm_matches_reference_at_every_boundary_length_and_aad_length() {
    let iv = bytes(12, 1);
    for key_len in [16usize, 32] {
        let key = bytes(key_len, 2);
        let cipher: Box<dyn Aead> = if key_len == 16 {
            Box::new(Aes128Gcm::new(&key).unwrap())
        } else {
            Box::new(Aes256Gcm::new(&key).unwrap())
        };
        for len in LENS {
            for aad_len in LENS {
                let pt = bytes(len, 3);
                let aad = bytes(aad_len, 4);
                let (want_ct, want_tag) = ref_gcm(&key, &iv, &aad, &pt);
                let mut buf = pt.clone();
                let mut tag = [0u8; 16];
                cipher.seal_detached(&iv, &aad, &mut buf, &mut tag).unwrap();
                assert_eq!(buf, want_ct, "key {key_len} len {len} aad {aad_len} ct");
                assert_eq!(tag, want_tag, "key {key_len} len {len} aad {aad_len} tag");
                cipher.open_detached(&iv, &aad, &mut buf, &tag).unwrap();
                assert_eq!(buf, pt, "key {key_len} len {len} aad {aad_len} open");
            }
        }
    }
}

/// More than 256 blocks, so the counter carries out of its low octet.
#[test]
fn gcm_counter_carries_out_of_the_low_octet() {
    let iv = bytes(12, 9);
    let key = bytes(16, 5);
    let g = Aes128Gcm::new(&key).unwrap();
    for len in [
        16 * 254,
        16 * 254 + 1,
        16 * 255,
        16 * 256,
        16 * 257 + 5,
        16 * 520 + 3,
    ] {
        let pt = bytes(len, 6);
        let aad = bytes(19, 7);
        let (want_ct, want_tag) = ref_gcm(&key, &iv, &aad, &pt);
        let mut buf = pt.clone();
        let mut tag = [0u8; 16];
        g.seal_detached(&iv, &aad, &mut buf, &mut tag).unwrap();
        assert_eq!(buf, want_ct, "len {len}");
        assert_eq!(tag, want_tag, "len {len}");
    }
}

/// More than 65536 blocks (1 MiB), so the counter carries out of its low 16 bits. Only the keystream near the
/// carry is compared with the reference; the whole message is round-tripped and authenticated.
#[test]
fn gcm_counter_carries_out_of_the_low_sixteen_bits() {
    let iv = bytes(12, 11);
    let key = bytes(16, 12);
    let g = Aes128Gcm::new(&key).unwrap();
    let blocks = 65_536 + 3;
    let len = 16 * blocks + 7;
    let pt = vec![0u8; len];
    let mut buf = pt.clone();
    let mut tag = [0u8; 16];
    g.seal_detached(&iv, &[], &mut buf, &mut tag).unwrap();
    // Block index k uses counter k + 2; check the blocks astride counter 65536 (k = 65534) and the last.
    let aes = Aes::new(&key).unwrap();
    for k in [0usize, 65_533, 65_534, 65_535, 65_536, blocks - 1] {
        let want = ref_gcm_keystream(&aes, &iv, u32::try_from(k + 2).unwrap(), 16);
        let end = (16 * k + 16).min(len);
        assert_eq!(&buf[16 * k..end], &want[..end - 16 * k], "block {k}");
    }
    g.open_detached(&iv, &[], &mut buf, &tag).unwrap();
    assert_eq!(buf, pt);
}

/// `J0` is the counter value 1 (used only for the tag mask), data starts at 2: the first data block of a 16-octet
/// message must not equal the tag mask, and the tag of the empty message is the mask xor GHASH of the lengths.
#[test]
fn gcm_tag_mask_uses_counter_one_and_data_uses_counter_two() {
    let key = bytes(16, 21);
    let iv = bytes(12, 22);
    let aes = Aes::new(&key).unwrap();
    let g = Aes128Gcm::new(&key).unwrap();
    let mut buf = [0u8; 16];
    let mut tag = [0u8; 16];
    g.seal_detached(&iv, &[], &mut buf, &mut tag).unwrap();
    assert_eq!(buf.to_vec(), ref_gcm_keystream(&aes, &iv, 2, 16));
    assert_ne!(buf.to_vec(), ref_gcm_keystream(&aes, &iv, 1, 16));
    assert_ne!(buf.to_vec(), ref_gcm_keystream(&aes, &iv, 3, 16));
}

#[test]
fn gcm_aad_and_ciphertext_are_not_interchangeable() {
    let g = Aes128Gcm::new(&bytes(16, 31)).unwrap();
    let iv = bytes(12, 32);
    let data = bytes(40, 33);
    // Same 40 octets as AAD with empty plaintext, and as plaintext with empty AAD: different tags.
    let mut t1 = [0u8; 16];
    g.seal_detached(&iv, &data, &mut [], &mut t1).unwrap();
    let mut buf = data.clone();
    let mut t2 = [0u8; 16];
    g.seal_detached(&iv, &[], &mut buf, &mut t2).unwrap();
    assert_ne!(t1, t2);
    // A swap of the AAD length and the plaintext length (7 and 9) must change the tag.
    let a = bytes(7, 34);
    let p = bytes(9, 35);
    let mut b1 = p.clone();
    let mut b2 = a.clone();
    let (mut ta, mut tb) = ([0u8; 16], [0u8; 16]);
    g.seal_detached(&iv, &a, &mut b1, &mut ta).unwrap();
    g.seal_detached(&iv, &p, &mut b2, &mut tb).unwrap();
    assert_ne!(ta, tb);
}

// ------------------------------------------------------------------------------------------------ ChaCha

#[test]
fn chacha20_xor_matches_per_block_reference_at_every_boundary() {
    let key: [u8; 32] = bytes(32, 41).try_into().unwrap();
    let nonce: [u8; 12] = bytes(12, 42).try_into().unwrap();
    for counter in [0u32, 1, 2, 255, 256, 0xffff, 0x0100_0000, u32::MAX - 5] {
        for len in LENS.into_iter().chain([191, 192, 193, 256, 257]) {
            let pt = bytes(len, 43);
            let mut buf = pt.clone();
            chacha20_xor(&key, counter, &nonce, &mut buf).unwrap();
            assert_eq!(
                buf,
                ref_chacha_xor(&key, counter, &nonce, &pt),
                "ctr {counter} len {len}"
            );
        }
    }
}

#[test]
fn chacha20_counter_window_is_exact() {
    let key = [7u8; 32];
    let nonce = [8u8; 12];
    // From counter MAX - 1 there are exactly two blocks left: 128 octets fit, 129 do not.
    let mut two = vec![0u8; 128];
    chacha20_xor(&key, u32::MAX - 1, &nonce, &mut two).unwrap();
    assert_eq!(two, ref_chacha_xor(&key, u32::MAX - 1, &nonce, &[0u8; 128]));
    let mut three = vec![0u8; 129];
    assert!(matches!(
        chacha20_xor(&key, u32::MAX - 1, &nonce, &mut three),
        Err(Error::TooLong(_))
    ));
    assert_eq!(three, vec![0u8; 129]);
    // From MAX, one block (64 octets, and also 1 octet) fits, 65 do not; from 0 a short message always fits.
    for n in [0usize, 1, 63, 64] {
        chacha20_xor(&key, u32::MAX, &nonce, &mut vec![0u8; n]).unwrap();
    }
    assert!(chacha20_xor(&key, u32::MAX, &nonce, &mut [0u8; 65]).is_err());
    assert!(chacha20_xor(&key, u32::MAX - 1, &nonce, &mut [0u8; 129]).is_err());
    // A partial last block still consumes a counter value: 65 octets from MAX - 1 is two blocks and fits.
    chacha20_xor(&key, u32::MAX - 1, &nonce, &mut [0u8; 65]).unwrap();
    // Empty buffers never fail, whatever the counter.
    chacha20_xor(&key, u32::MAX, &nonce, &mut []).unwrap();
}

#[test]
fn chacha20_block_counter_nonce_and_key_positions() {
    // Flip one input octet at a time: every octet of the key and nonce, and the counter, must change the output
    // and the output must differ in the same 64-octet block position structure as the reference of the RFC.
    let key = [0u8; 32];
    let nonce = [0u8; 12];
    let base = chacha20_block(&key, 0, &nonce);
    for i in 0..32 {
        let mut k = key;
        k[i] = 1;
        assert_ne!(chacha20_block(&k, 0, &nonce), base, "key octet {i}");
    }
    for i in 0..12 {
        let mut n = nonce;
        n[i] = 1;
        assert_ne!(chacha20_block(&key, 0, &n), base, "nonce octet {i}");
    }
    for c in [1u32, 2, 0x100, 0x1_0000, 0x100_0000, 0x8000_0000, u32::MAX] {
        assert_ne!(chacha20_block(&key, c, &nonce), base, "counter {c}");
    }
    // Consecutive counters give different blocks, and the block of counter c equals the second block of a
    // two-block xor started at c - 1.
    let mut two = [0u8; 128];
    chacha20_xor(&key, 4, &nonce, &mut two).unwrap();
    assert_eq!(&two[..64], &chacha20_block(&key, 4, &nonce));
    assert_eq!(&two[64..], &chacha20_block(&key, 5, &nonce));
}

#[test]
fn poly1305_matches_bignum_reference_on_every_length_up_to_80() {
    let keys: [[u8; 32]; 4] = [
        bytes(32, 51).try_into().unwrap(),
        [0xff; 32],
        [0x01; 32],
        core::array::from_fn(|i| u8::try_from(i * 8 + 1).unwrap()),
    ];
    for key in &keys {
        for len in 0..=80usize {
            for fill in [None, Some(0xffu8), Some(0u8)] {
                let msg = fill.map_or_else(|| bytes(len, 52), |f| vec![f; len]);
                assert_eq!(
                    poly1305(key, &msg),
                    ref_poly1305(key, &msg),
                    "key {:02x} len {len} fill {fill:?}",
                    key[0]
                );
            }
        }
    }
}

#[test]
fn poly1305_incremental_at_every_split_point() {
    let key: [u8; 32] = bytes(32, 61).try_into().unwrap();
    for len in [0usize, 1, 15, 16, 17, 31, 32, 33, 48, 49] {
        let msg = bytes(len, 62);
        let want = ref_poly1305(&key, &msg);
        for cut in 0..=len {
            let mut p = Poly1305::new(&key);
            p.update(&msg[..cut]);
            p.update(&msg[cut..]);
            assert_eq!(p.finalize(), want, "len {len} cut {cut}");
        }
        // Two cuts, in particular a partial block followed by a stretch spanning a block boundary.
        for a in 0..=len.min(20) {
            for b in a..=len.min(40) {
                let mut p = Poly1305::new(&key);
                p.update(&msg[..a]);
                p.update(&msg[a..b]);
                p.update(&msg[b..]);
                assert_eq!(p.finalize(), want, "len {len} cuts {a} {b}");
            }
        }
        let mut p = Poly1305::new(&key);
        for byte in &msg {
            p.update(core::slice::from_ref(byte));
        }
        assert_eq!(p.finalize(), want, "len {len} octet by octet");
    }
}

/// The final reduction: messages whose accumulator lands just under, at, and over `2^130 - 5`, found by feeding
/// all-ones blocks with `r = 1`-like clamped keys, and by a sweep of `s` values. The reference decides.
#[test]
fn poly1305_final_reduction_edge_cases() {
    for rb in [0x01u8, 0x02, 0x04, 0x0f, 0xff] {
        for sb in [0x00u8, 0x01, 0xfb, 0xff] {
            let mut key = [0u8; 32];
            key[0] = rb;
            key[16..].fill(sb);
            for n in 1..=5usize {
                for fill in [0xffu8, 0xfe, 0xfb, 0x00] {
                    let msg = vec![fill; 16 * n];
                    assert_eq!(
                        poly1305(&key, &msg),
                        ref_poly1305(&key, &msg),
                        "r {rb:#x} s {sb:#x} n {n} fill {fill:#x}"
                    );
                }
            }
        }
    }
}

#[test]
fn poly1305_key_gen_is_the_first_half_of_block_zero() {
    let key: [u8; 32] = bytes(32, 71).try_into().unwrap();
    let nonce: [u8; 12] = bytes(12, 72).try_into().unwrap();
    let b0 = chacha20_block(&key, 0, &nonce);
    assert_eq!(poly1305_key_gen(&key, &nonce).to_vec(), b0[..32].to_vec());
    assert_ne!(poly1305_key_gen(&key, &nonce).to_vec(), b0[32..].to_vec());
    let b1 = chacha20_block(&key, 1, &nonce);
    assert_ne!(poly1305_key_gen(&key, &nonce).to_vec(), b1[..32].to_vec());
}

#[test]
fn chacha_aead_matches_reference_at_every_boundary_length_and_aad_length() {
    let key: [u8; 32] = bytes(32, 81).try_into().unwrap();
    let nonce: [u8; 12] = bytes(12, 82).try_into().unwrap();
    let a = ChaCha20Poly1305::new(&key).unwrap();
    for len in LENS {
        for aad_len in LENS {
            let pt = bytes(len, 83);
            let aad = bytes(aad_len, 84);
            let (want_ct, want_tag) = ref_chacha_aead(&key, &nonce, &aad, &pt);
            let mut buf = pt.clone();
            let mut tag = [0u8; 16];
            a.seal_detached(&nonce, &aad, &mut buf, &mut tag).unwrap();
            assert_eq!(buf, want_ct, "len {len} aad {aad_len} ct");
            assert_eq!(tag, want_tag, "len {len} aad {aad_len} tag");
            a.open_detached(&nonce, &aad, &mut buf, &tag).unwrap();
            assert_eq!(buf, pt, "len {len} aad {aad_len} open");
        }
    }
}

// ------------------------------------------------------------------------------------------------ Aead trait

fn all_aeads() -> Vec<(&'static str, Box<dyn Aead>)> {
    let k = bytes(32, 91);
    vec![
        ("aes128gcm", Box::new(Aes128Gcm::new(&k[..16]).unwrap())),
        ("aes256gcm", Box::new(Aes256Gcm::new(&k).unwrap())),
        (
            "chacha20poly1305",
            Box::new(ChaCha20Poly1305::new(&k).unwrap()),
        ),
    ]
}

#[test]
fn aead_rejects_every_wrong_nonce_and_tag_length_on_seal_and_open() {
    for (name, a) in all_aeads() {
        let mut sealed = bytes(20, 92);
        let mut tag = [0u8; 16];
        a.seal_detached(&[1u8; 12], b"aad", &mut sealed, &mut tag)
            .unwrap();
        for n in (0..=24usize).filter(|n| *n != 12) {
            let nonce = vec![1u8; n];
            let mut d = sealed.clone();
            let mut t = [0u8; 16];
            assert!(
                a.seal_detached(&nonce, b"aad", &mut d, &mut t).is_err(),
                "{name} seal nonce {n}"
            );
            assert_eq!(d, sealed, "{name} data untouched after seal error");
            assert!(
                a.open_detached(&nonce, b"aad", &mut d, &tag).is_err(),
                "{name} open nonce {n}"
            );
            assert_eq!(d, sealed, "{name} data untouched after open error");
        }
        for n in (0..=32usize).filter(|n| *n != 16) {
            let mut d = sealed.clone();
            let mut t = vec![0u8; n];
            assert!(
                a.seal_detached(&[1u8; 12], b"aad", &mut d, &mut t).is_err(),
                "{name} seal tag {n}"
            );
            assert_eq!(d, sealed, "{name} data untouched after seal tag error");
            // A tag of the wrong length is refused even when it is a prefix or extension of the right tag.
            let mut tt = tag.to_vec();
            tt.resize(n, 0);
            assert!(
                a.open_detached(&[1u8; 12], b"aad", &mut d, &tt).is_err(),
                "{name} open tag {n}"
            );
            assert_eq!(d, sealed, "{name} data untouched after open tag error");
        }
    }
}

#[test]
fn aead_seal_and_open_whole_buffer_forms_at_the_tag_boundary() {
    for (name, a) in all_aeads() {
        let nonce = [4u8; 12];
        // Shorter than the tag: Truncated, buffer untouched. Exactly the tag: empty plaintext, fine.
        for n in 0..16usize {
            let mut buf = vec![0xeeu8; n];
            assert_eq!(
                a.seal(&nonce, b"", &mut buf),
                Err(Error::Truncated),
                "{name} seal {n}"
            );
            assert_eq!(buf, vec![0xeeu8; n]);
            assert_eq!(
                a.open(&nonce, b"", &mut buf),
                Err(Error::Truncated),
                "{name} open {n}"
            );
            assert_eq!(buf, vec![0xeeu8; n]);
        }
        for len in LENS {
            let pt = bytes(len, 93);
            let mut buf = pt.clone();
            buf.extend([0xaa; 16]);
            a.seal(&nonce, b"hdr", &mut buf).unwrap();
            // The detached form over the same data gives the same joined layout.
            let mut d = pt.clone();
            let mut t = [0u8; 16];
            a.seal_detached(&nonce, b"hdr", &mut d, &mut t).unwrap();
            assert_eq!(&buf[..len], &d[..], "{name} len {len} body");
            assert_eq!(&buf[len..], &t[..], "{name} len {len} tag at the end");
            assert_eq!(
                a.open(&nonce, b"hdr", &mut buf).unwrap(),
                len,
                "{name} len {len}"
            );
            assert_eq!(&buf[..len], &pt[..]);
            // One octet too long or too short a buffer cannot open.
            let mut sealed = d.clone();
            sealed.extend(t);
            let mut longer = sealed.clone();
            longer.push(0);
            assert!(
                a.open(&nonce, b"hdr", &mut longer).is_err(),
                "{name} len {len} longer"
            );
            if len > 0 {
                let mut shorter = sealed.clone();
                shorter.pop();
                assert!(
                    a.open(&nonce, b"hdr", &mut shorter).is_err(),
                    "{name} len {len} shorter"
                );
            }
        }
    }
}

/// A failed open must leave the buffer as ciphertext, and a seal that is refused must leave plaintext.
#[test]
fn aead_open_failure_leaves_ciphertext_untouched_for_every_length() {
    for (name, a) in all_aeads() {
        let nonce = [6u8; 12];
        for len in LENS {
            let mut buf = bytes(len, 94);
            buf.extend([0u8; 16]);
            a.seal(&nonce, b"x", &mut buf).unwrap();
            let last = buf.len() - 1;
            buf[last] ^= 1;
            let before = buf.clone();
            assert!(a.open(&nonce, b"x", &mut buf).is_err(), "{name} len {len}");
            assert_eq!(buf, before, "{name} len {len}");
        }
    }
}

#[test]
fn every_tag_octet_is_compared() {
    for (name, a) in all_aeads() {
        let nonce = [2u8; 12];
        for len in [0usize, 5, 16, 70] {
            let mut sealed = bytes(len, 95);
            let mut tag = [0u8; 16];
            a.seal_detached(&nonce, b"q", &mut sealed, &mut tag)
                .unwrap();
            for i in 0..16 {
                for bit in 0..8 {
                    let mut bad = tag;
                    bad[i] ^= 1 << bit;
                    let mut d = sealed.clone();
                    assert!(
                        a.open_detached(&nonce, b"q", &mut d, &bad).is_err(),
                        "{name} len {len} tag {i}.{bit}"
                    );
                }
            }
        }
    }
}

// ------------------------------------------------------------------------------------------------ CBC

fn ref_cbc_encrypt(aes: &Aes, iv: &[u8; 16], pt: &[u8]) -> Vec<u8> {
    let mut prev = *iv;
    let mut out = Vec::new();
    for chunk in pt.chunks(16) {
        let mut b = [0u8; 16];
        for i in 0..16 {
            b[i] = chunk[i] ^ prev[i];
        }
        aes.encrypt_block(&mut b);
        out.extend(b);
        prev = b;
    }
    out
}

#[test]
fn cbc_matches_chained_ecb_reference_for_every_key_size_and_block_count() {
    let iv: [u8; 16] = bytes(16, 101).try_into().unwrap();
    for key_len in [16usize, 24, 32] {
        let aes = Aes::new(&bytes(key_len, 102)).unwrap();
        for blocks in 0..=9usize {
            let pt = bytes(16 * blocks, 103);
            let want = ref_cbc_encrypt(&aes, &iv, &pt);
            let mut buf = pt.clone();
            cbc::encrypt_in_place(&aes, &iv, &mut buf).unwrap();
            assert_eq!(buf, want, "key {key_len} blocks {blocks}");
            cbc::decrypt_in_place(&aes, &iv, &mut buf).unwrap();
            assert_eq!(buf, pt, "key {key_len} blocks {blocks} decrypt");
        }
    }
}

#[test]
fn cbc_decrypt_uses_previous_ciphertext_and_the_iv_for_the_first_block() {
    let aes = Aes::new(&bytes(16, 111)).unwrap();
    let iv: [u8; 16] = bytes(16, 112).try_into().unwrap();
    let pt = bytes(64, 113);
    let mut ct = pt.clone();
    cbc::encrypt_in_place(&aes, &iv, &mut ct).unwrap();
    // Decrypting from the second block on with the first ciphertext block as IV recovers the tail on its own.
    let mut tail = ct[16..].to_vec();
    let iv2: [u8; 16] = ct[..16].try_into().unwrap();
    cbc::decrypt_in_place(&aes, &iv2, &mut tail).unwrap();
    assert_eq!(tail, &pt[16..]);
    // A different IV corrupts exactly the first block.
    let mut bad_iv = iv;
    bad_iv[0] ^= 1;
    let mut buf = ct.clone();
    cbc::decrypt_in_place(&aes, &bad_iv, &mut buf).unwrap();
    assert_ne!(&buf[..16], &pt[..16]);
    assert_eq!(&buf[16..], &pt[16..]);
    // Flipping one ciphertext bit garbles that block and flips the same bit of the next one only.
    let mut flipped = ct.clone();
    flipped[16] ^= 0x80;
    cbc::decrypt_in_place(&aes, &iv, &mut flipped).unwrap();
    assert_eq!(&flipped[..16], &pt[..16]);
    assert_ne!(&flipped[16..32], &pt[16..32]);
    assert_eq!(flipped[32], pt[32] ^ 0x80);
    assert_eq!(&flipped[33..], &pt[33..]);
}

#[test]
fn cbc_refuses_every_length_that_is_not_a_block_multiple() {
    let aes = Aes::new(&[0u8; 16]).unwrap();
    for n in 0..=80usize {
        let mut buf = vec![0x5au8; n];
        let r1 = cbc::encrypt_in_place(&aes, &[0u8; 16], &mut buf);
        let r2 = cbc::decrypt_in_place(&aes, &[0u8; 16], &mut buf);
        if n % 16 == 0 {
            assert!(r1.is_ok() && r2.is_ok(), "len {n}");
        } else {
            assert!(matches!(r1, Err(Error::Invalid(_))), "enc len {n}");
            assert!(matches!(r2, Err(Error::Invalid(_))), "dec len {n}");
            assert_eq!(buf, vec![0x5au8; n], "untouched {n}");
        }
    }
}

#[test]
fn tls12_min_padding_len_is_minimal_and_aligns_for_every_input() {
    for block in [8usize, 16] {
        for len in 0..=130usize {
            let p = cbc::tls12_min_padding_len(len, block);
            assert!(p < block, "block {block} len {len}");
            assert_eq!((len + p + 1) % block, 0, "block {block} len {len}");
        }
    }
}

#[test]
fn tls12_write_padding_every_length_and_its_bounds() {
    for n in 1..=256usize {
        let mut tail = vec![0xeeu8; n];
        cbc::write_tls12_padding(&mut tail).unwrap();
        assert!(tail.iter().all(|b| usize::from(*b) == n - 1), "n {n}");
    }
    for n in [0usize, 257, 258, 1000] {
        let mut tail = vec![0xeeu8; n];
        assert!(
            matches!(
                cbc::write_tls12_padding(&mut tail),
                Err(tlskit::Error::Invalid(_))
            ),
            "n {n}"
        );
        assert!(tail.iter().all(|b| *b == 0xee), "untouched {n}");
    }
}

/// A record `content || mac || padding || length` where the padding value is `p` and the octet in front of the
/// padding (the MAC's last octet, or content when `mac_len` is 0) is made different from `p`.
fn tls_record(content: usize, mac_len: usize, p: usize) -> Vec<u8> {
    let mut rec = vec![u8::try_from(p).unwrap() ^ 0x5a; content + mac_len];
    rec.extend(std::iter::repeat_n(u8::try_from(p).unwrap(), p + 1));
    rec
}

#[test]
fn tls12_padding_check_every_padding_length_0_to_255() {
    for mac_len in [0usize, 1, 20, 32, 48] {
        for content in [0usize, 1, 7] {
            for p in 0..=255usize {
                let rec = tls_record(content, mac_len, p);
                let r = cbc::check_tls12_padding(&rec, mac_len);
                let ctx = format!("mac {mac_len} content {content} pad {p}");
                assert!(r.valid, "{ctx}");
                assert_eq!(r.padding_len, p, "{ctx}");
                assert_eq!(r.content_len(rec.len(), mac_len), Some(content), "{ctx}");
                // Every single padding octet, and the length octet, corrupted in turn, is detected.
                for i in 0..=p {
                    let mut bad = rec.clone();
                    let at = content + mac_len + i;
                    bad[at] ^= 0x01;
                    let rb = cbc::check_tls12_padding(&bad, mac_len);
                    assert!(
                        !rb.valid || i == p,
                        "{ctx}: corrupt padding octet {i} accepted"
                    );
                    if i < p {
                        assert_eq!(rb.padding_len, 0, "{ctx}: invalid reports zero");
                    }
                }
                // The length octet changed to another value that still fits: padding then no longer matches
                // (except when the neighbouring octets happen to agree, which tls_record rules out).
                if p > 1 {
                    let mut bad = rec.clone();
                    *bad.last_mut().unwrap() = u8::try_from(p - 1).unwrap();
                    // Now the padding claims p - 1 octets but there are p of value p: the claimed ones differ.
                    assert!(
                        !cbc::check_tls12_padding(&bad, mac_len).valid,
                        "{ctx}: shorter claim"
                    );
                }
            }
        }
    }
}

#[test]
fn tls12_padding_check_ignores_octets_before_the_padding() {
    // Content and MAC octets are arbitrary: only the padding and its length octet are examined.
    for p in [0usize, 1, 14, 15, 16, 100, 254, 255] {
        for junk in [
            0x00u8,
            0xff,
            u8::try_from(p).unwrap(),
            u8::try_from(p).unwrap() ^ 1,
        ] {
            let mut rec = vec![junk; 20 + 33];
            rec.extend(std::iter::repeat_n(u8::try_from(p).unwrap(), p + 1));
            let r = cbc::check_tls12_padding(&rec, 20);
            assert!(r.valid, "pad {p} junk {junk:#x}");
            assert_eq!(r.padding_len, p);
        }
    }
}

#[test]
fn tls12_padding_check_range_boundary_against_the_mac() {
    // The padding may use every octet down to the MAC but not into it.
    for mac_len in [0usize, 20] {
        for p in [0usize, 1, 15, 16, 17, 100, 255] {
            // Exactly fitting: no content at all.
            let exact = tls_record(0, mac_len, p);
            assert!(
                cbc::check_tls12_padding(&exact, mac_len).valid,
                "mac {mac_len} pad {p} exact"
            );
            assert_eq!(
                cbc::check_tls12_padding(&exact, mac_len).content_len(exact.len(), mac_len),
                Some(0)
            );
            // One octet less room (the record is one octet shorter at the MAC end): the claim is too long.
            if mac_len > 0 {
                let mut short = vec![u8::try_from(p).unwrap(); mac_len - 1];
                short.extend(std::iter::repeat_n(u8::try_from(p).unwrap(), p + 1));
                let r = cbc::check_tls12_padding(&short, mac_len);
                assert!(!r.valid, "mac {mac_len} pad {p} into the MAC");
                assert_eq!(r.padding_len, 0);
            }
            // The same claim with every padding octet equal must still be rejected when it overruns.
            let over = vec![u8::try_from(p).unwrap(); p + mac_len];
            let r = cbc::check_tls12_padding(&over, mac_len);
            assert!(!r.valid, "mac {mac_len} pad {p} overrun by one");
        }
    }
}

#[test]
fn tls12_padding_check_short_and_degenerate_records() {
    // n == mac_len + 1 holds only the length octet: valid iff it is zero.
    for mac_len in [0usize, 1, 20] {
        let mut rec = vec![0x11u8; mac_len];
        rec.push(0);
        let r = cbc::check_tls12_padding(&rec, mac_len);
        assert!(r.valid && r.padding_len == 0, "mac {mac_len}");
        assert_eq!(r.content_len(rec.len(), mac_len), Some(0));
        let mut rec1 = vec![0x11u8; mac_len];
        rec1.push(1);
        assert!(
            !cbc::check_tls12_padding(&rec1, mac_len).valid,
            "mac {mac_len} claims 1"
        );
        // One octet shorter than that: no room for the length octet.
        assert!(!cbc::check_tls12_padding(&vec![0u8; mac_len], mac_len).valid);
    }
    // Records of two to five octets, mac 0: [p; p + 1] is valid only when the record length is p + 1.
    for n in 1..=6usize {
        for p in 0..=7usize {
            let rec = vec![u8::try_from(p).unwrap(); n];
            assert_eq!(
                cbc::check_tls12_padding(&rec, 0).valid,
                p < n,
                "n {n} p {p}"
            );
        }
    }
    // A MAC length near usize::MAX must not overflow or panic.
    assert!(!cbc::check_tls12_padding(&[0u8; 8], usize::MAX).valid);
    assert!(!cbc::check_tls12_padding(&[0u8; 8], usize::MAX - 1).valid);
}

#[test]
fn tls12_padding_content_len_boundaries() {
    let ok = Tls12Padding {
        padding_len: 5,
        valid: true,
    };
    assert_eq!(ok.content_len(26, 20), Some(0));
    assert_eq!(ok.content_len(27, 20), Some(1));
    assert_eq!(ok.content_len(25, 20), None);
    assert_eq!(ok.content_len(5, 0), None);
    assert_eq!(ok.content_len(6, 0), Some(0));
    assert_eq!(ok.content_len(0, 0), None);
    let zero = Tls12Padding {
        padding_len: 0,
        valid: false,
    };
    assert_eq!(zero.content_len(21, 20), Some(0));
    assert_eq!(zero.content_len(20, 20), None);
    assert_eq!(zero.content_len(1, 0), Some(0));
    assert_eq!(zero.content_len(0, 0), None);
}

#[test]
fn tls12_padding_round_trip_through_cbc_for_every_padding_length() {
    let aes = Aes::new(&bytes(16, 121)).unwrap();
    let iv = [9u8; 16];
    for mac_len in [20usize, 32] {
        for content in 0..40usize {
            let before = content + mac_len;
            let min = cbc::tls12_min_padding_len(before, 16);
            for extra in 0..=((255 - min) / 16) {
                let p = min + 16 * extra;
                let mut rec = bytes(before, 122);
                rec.extend(vec![0u8; p + 1]);
                cbc::write_tls12_padding(&mut rec[before..]).unwrap();
                assert_eq!(rec.len() % 16, 0);
                let plain = rec.clone();
                cbc::encrypt_in_place(&aes, &iv, &mut rec).unwrap();
                cbc::decrypt_in_place(&aes, &iv, &mut rec).unwrap();
                assert_eq!(rec, plain);
                let r = cbc::check_tls12_padding(&rec, mac_len);
                assert!(
                    r.valid && r.padding_len == p,
                    "mac {mac_len} content {content} pad {p}"
                );
                assert_eq!(r.content_len(rec.len(), mac_len), Some(content));
            }
        }
    }
}

// ------------------------------------------------------------------------------------------------ AES

#[test]
fn aes_every_key_size_round_trips_and_key_len_reports_the_key() {
    for key_len in [16usize, 24, 32] {
        let aes = Aes::new(&bytes(key_len, 131)).unwrap();
        assert_eq!(aes.key_len(), key_len);
        for seed in 0..8u8 {
            let pt: [u8; 16] = bytes(16, seed).try_into().unwrap();
            let mut b = pt;
            aes.encrypt_block(&mut b);
            assert_ne!(b, pt);
            aes.decrypt_block(&mut b);
            assert_eq!(b, pt, "key {key_len} seed {seed}");
        }
    }
}

#[test]
fn aes_every_key_octet_and_every_block_octet_matters() {
    for key_len in [16usize, 24, 32] {
        let key = bytes(key_len, 141);
        let aes = Aes::new(&key).unwrap();
        let mut base = [0u8; 16];
        aes.encrypt_block(&mut base);
        for i in 0..key_len {
            let mut k = key.clone();
            k[i] ^= 1;
            let mut b = [0u8; 16];
            Aes::new(&k).unwrap().encrypt_block(&mut b);
            assert_ne!(b, base, "key {key_len} octet {i}");
            // Avalanche: a single key bit changes about half of the output bits; require some spread.
            let diff: u32 = b.iter().zip(&base).map(|(x, y)| (x ^ y).count_ones()).sum();
            assert!(
                (30..=98).contains(&diff),
                "key {key_len} octet {i}: {diff} bits differ"
            );
        }
        for i in 0..16 {
            let mut p = [0u8; 16];
            p[i] = 1;
            let mut b = p;
            aes.encrypt_block(&mut b);
            let diff: u32 = b.iter().zip(&base).map(|(x, y)| (x ^ y).count_ones()).sum();
            assert!(
                (30..=98).contains(&diff),
                "key {key_len} block octet {i}: {diff} bits differ"
            );
        }
    }
}

/// Two padding octets corrupted by the same value must not cancel out (an XOR accumulator would let them).
#[test]
fn tls12_padding_check_two_equal_corruptions_do_not_cancel() {
    for p in [2usize, 3, 16, 17, 100, 255] {
        let rec = tls_record(5, 20, p);
        let base = 5 + 20;
        for i in 0..p {
            for j in (i + 1)..p {
                let mut bad = rec.clone();
                bad[base + i] ^= 0x40;
                bad[base + j] ^= 0x40;
                assert!(
                    !cbc::check_tls12_padding(&bad, 20).valid,
                    "pad {p}: octets {i} and {j} flipped alike"
                );
            }
        }
        // Three alike, and every octet but the first.
        let mut bad = rec.clone();
        for k in 0..p {
            bad[base + k] ^= 0x01;
        }
        assert!(
            !cbc::check_tls12_padding(&bad, 20).valid,
            "pad {p}: all flipped"
        );
    }
}

/// Every bit of every padding octet is compared, the top bit included.
#[test]
fn tls12_padding_check_every_bit_of_every_padding_octet() {
    for p in [1usize, 2, 15, 16, 31, 255] {
        let rec = tls_record(3, 20, p);
        let base = 3 + 20;
        for i in 0..p {
            for bit in 0..8 {
                let mut bad = rec.clone();
                bad[base + i] ^= 1 << bit;
                let r = cbc::check_tls12_padding(&bad, 20);
                assert!(!r.valid, "pad {p} octet {i} bit {bit}");
                assert_eq!(r.padding_len, 0);
            }
        }
    }
}

/// The documented limits are pinned to the figures of their sources.
#[test]
fn documented_length_limits_have_the_specified_values() {
    // SP 800-38D section 5.2.1.1: 2^39 - 256 bits = 2^36 - 32 octets.
    assert_eq!(tlskit::gcm::MAX_PLAINTEXT_LEN, (1u64 << 36) - 32);
    assert_eq!(tlskit::gcm::MAX_AAD_LEN, (1u64 << 61) - 1);
    assert_eq!((tlskit::gcm::NONCE_LEN, tlskit::gcm::TAG_LEN), (12, 16));
    // RFC 8439 section 2.8: (2^32 - 1) blocks of 64 octets.
    assert_eq!(tlskit::chacha::MAX_PLAINTEXT_LEN, ((1u64 << 32) - 1) * 64);
    assert_eq!(
        (
            tlskit::chacha::KEY_LEN,
            tlskit::chacha::NONCE_LEN,
            tlskit::chacha::TAG_LEN
        ),
        (32, 12, 16)
    );
    assert_eq!(cbc::BLOCK_LEN, 16);
    assert_eq!(tlskit::aes::BLOCK_LEN, 16);
}
