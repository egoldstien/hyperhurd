//! Ported from `tlskit` 3e0632a `tests/hash_speed.rs`.
//!
//! Differential tests for the fast hash, HMAC and CBC paths against the straightforward implementations
//! they replaced. The reference compression functions below are copies of the original code (full
//! 64/80-word schedule array, one round per loop turn with `h = g; g = f; ...` register shuffling).

#![cfg(all(feature = "sha1", feature = "sha2", feature = "hmac"))]
#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing,
    reason = "reference code copied from the original, FIPS names, and test arithmetic"
)]

#[cfg(feature = "aes")]
use cryptokit::aes::Aes;
#[cfg(feature = "aes")]
use cryptokit::cbc;
use cryptokit::hash::Hash;
use cryptokit::hmac::Hmac;
use cryptokit::sha1::Sha1;
use cryptokit::sha2::{Sha224, Sha256, Sha384, Sha512, Sha512_224, Sha512_256};

const K256: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

const K512: [u64; 80] = [
    0x428a_2f98_d728_ae22,
    0x7137_4491_23ef_65cd,
    0xb5c0_fbcf_ec4d_3b2f,
    0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538,
    0x59f1_11f1_b605_d019,
    0x923f_82a4_af19_4f9b,
    0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242,
    0x1283_5b01_4570_6fbe,
    0x2431_85be_4ee4_b28c,
    0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f,
    0x80de_b1fe_3b16_96b1,
    0x9bdc_06a7_25c7_1235,
    0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2,
    0xefbe_4786_384f_25e3,
    0x0fc1_9dc6_8b8c_d5b5,
    0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275,
    0x4a74_84aa_6ea6_e483,
    0x5cb0_a9dc_bd41_fbd4,
    0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab,
    0xa831_c66d_2db4_3210,
    0xb003_27c8_98fb_213f,
    0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2,
    0xd5a7_9147_930a_a725,
    0x06ca_6351_e003_826f,
    0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc,
    0x2e1b_2138_5c26_c926,
    0x4d2c_6dfc_5ac4_2aed,
    0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de,
    0x766a_0abb_3c77_b2a8,
    0x81c2_c92e_47ed_aee6,
    0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364,
    0xa81a_664b_bc42_3001,
    0xc24b_8b70_d0f8_9791,
    0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218,
    0xd699_0624_5565_a910,
    0xf40e_3585_5771_202a,
    0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8,
    0x1e37_6c08_5141_ab53,
    0x2748_774c_df8e_eb99,
    0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63,
    0x4ed8_aa4a_e341_8acb,
    0x5b9c_ca4f_7763_e373,
    0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc,
    0x78a5_636f_4317_2f60,
    0x84c8_7814_a1f0_ab72,
    0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28,
    0xa450_6ceb_de82_bde9,
    0xbef9_a3f7_b2c6_7915,
    0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c,
    0xd186_b8c7_21c0_c207,
    0xeada_7dd6_cde0_eb1e,
    0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba,
    0x0a63_7dc5_a2c8_98a6,
    0x113f_9804_bef9_0dae,
    0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84,
    0x32ca_ab7b_40c7_2493,
    0x3c9e_be0a_15c9_bebc,
    0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6,
    0x597f_299c_fc65_7e2a,
    0x5fcb_6fab_3ad6_faec,
    0x6c44_198c_4a47_5817,
];

const IV256: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const IV224: [u32; 8] = [
    0xc105_9ed8,
    0x367c_d507,
    0x3070_dd17,
    0xf70e_5939,
    0xffc0_0b31,
    0x6858_1511,
    0x64f9_8fa7,
    0xbefa_4fa4,
];

const IV512: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

const IV384: [u64; 8] = [
    0xcbbb_9d5d_c105_9ed8,
    0x629a_292a_367c_d507,
    0x9159_015a_3070_dd17,
    0x152f_ecd8_f70e_5939,
    0x6733_2667_ffc0_0b31,
    0x8eb4_4a87_6858_1511,
    0xdb0c_2e0d_64f9_8fa7,
    0x47b5_481d_befa_4fa4,
];

const IV1: [u32; 5] = [
    0x6745_2301,
    0xefcd_ab89,
    0x98ba_dcfe,
    0x1032_5476,
    0xc3d2_e1f0,
];

fn ref_compress1(state: &mut [u32; 5], block: &[u8]) {
    let mut w = [0u32; 80];
    for (wi, chunk) in w.iter_mut().zip(block.chunks_exact(4)) {
        *wi = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    for t in 16..80 {
        w[t] = (w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16]).rotate_left(1);
    }
    let [mut a, mut b, mut c, mut d, mut e] = *state;
    for (t, wt) in w.iter().enumerate() {
        let (f, k) = match t / 20 {
            0 => ((b & c) | (!b & d), 0x5a82_7999u32),
            1 => (b ^ c ^ d, 0x6ed9_eba1),
            2 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc),
            _ => (b ^ c ^ d, 0xca62_c1d6),
        };
        let tmp = a
            .rotate_left(5)
            .wrapping_add(f)
            .wrapping_add(e)
            .wrapping_add(k)
            .wrapping_add(*wt);
        e = d;
        d = c;
        c = b.rotate_left(30);
        b = a;
        a = tmp;
    }
    for (s, v) in state.iter_mut().zip([a, b, c, d, e]) {
        *s = s.wrapping_add(v);
    }
}

fn ref_compress256(state: &mut [u32; 8], block: &[u8]) {
    let mut w = [0u32; 64];
    for (wi, chunk) in w.iter_mut().zip(block.chunks_exact(4)) {
        *wi = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    for t in 16..64 {
        let s0 = w[t - 15].rotate_right(7) ^ w[t - 15].rotate_right(18) ^ (w[t - 15] >> 3);
        let s1 = w[t - 2].rotate_right(17) ^ w[t - 2].rotate_right(19) ^ (w[t - 2] >> 10);
        w[t] = w[t - 16]
            .wrapping_add(s0)
            .wrapping_add(w[t - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for (k, wt) in K256.iter().zip(&w) {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ (!e & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(*k)
            .wrapping_add(*wt);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *s = s.wrapping_add(v);
    }
}

fn ref_compress512(state: &mut [u64; 8], block: &[u8]) {
    let mut w = [0u64; 80];
    for (wi, chunk) in w.iter_mut().zip(block.chunks_exact(8)) {
        let mut b = [0u8; 8];
        b.copy_from_slice(chunk);
        *wi = u64::from_be_bytes(b);
    }
    for t in 16..80 {
        let s0 = w[t - 15].rotate_right(1) ^ w[t - 15].rotate_right(8) ^ (w[t - 15] >> 7);
        let s1 = w[t - 2].rotate_right(19) ^ w[t - 2].rotate_right(61) ^ (w[t - 2] >> 6);
        w[t] = w[t - 16]
            .wrapping_add(s0)
            .wrapping_add(w[t - 7])
            .wrapping_add(s1);
    }
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for (k, wt) in K512.iter().zip(&w) {
        let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let ch = (e & f) ^ (!e & g);
        let t1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(*k)
            .wrapping_add(*wt);
        let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
        *s = s.wrapping_add(v);
    }
}

/// Merkle-Damgard padding of `msg` for blocks of `n` octets and a length field of `len_bytes`.
fn pad(msg: &[u8], n: usize, len_bytes: usize) -> Vec<u8> {
    let mut v = msg.to_vec();
    v.push(0x80);
    while v.len() % n != n - len_bytes {
        v.push(0);
    }
    let bits = (msg.len() as u128) * 8;
    v.extend_from_slice(&bits.to_be_bytes()[16 - len_bytes..]);
    v
}

fn ref_sha1(msg: &[u8]) -> Vec<u8> {
    let mut s = IV1;
    for b in pad(msg, 64, 8).chunks_exact(64) {
        ref_compress1(&mut s, b);
    }
    s.iter().flat_map(|w| w.to_be_bytes()).collect()
}

fn ref_32(iv: [u32; 8], n: usize, msg: &[u8]) -> Vec<u8> {
    let mut s = iv;
    for b in pad(msg, 64, 8).chunks_exact(64) {
        ref_compress256(&mut s, b);
    }
    s.iter().flat_map(|w| w.to_be_bytes()).take(n).collect()
}

fn ref_64(iv: [u64; 8], n: usize, msg: &[u8]) -> Vec<u8> {
    let mut s = iv;
    for b in pad(msg, 128, 16).chunks_exact(128) {
        ref_compress512(&mut s, b);
    }
    s.iter().flat_map(|w| w.to_be_bytes()).take(n).collect()
}

/// SHA-512/t IV generation function (FIPS 180-4, section 5.3.6), run on the reference compression.
fn iv_t(t: &str) -> [u64; 8] {
    let d = ref_64(
        IV512.map(|w| w ^ 0xa5a5_a5a5_a5a5_a5a5),
        64,
        format!("SHA-512/{t}").as_bytes(),
    );
    let mut iv = [0u64; 8];
    for (w, c) in iv.iter_mut().zip(d.chunks_exact(8)) {
        *w = u64::from_be_bytes(c.try_into().unwrap());
    }
    iv
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| (self.next() >> 24) as u8).collect()
    }
}

/// Feed `msg` to `h` in random pieces (including empty ones).
fn split_update<H: Hash>(h: &mut H, msg: &[u8], rng: &mut Rng) {
    let mut rest = msg;
    while !rest.is_empty() {
        let take = rng.below(rest.len() + 1).min(rest.len());
        let take = if rng.below(4) == 0 { take.min(3) } else { take };
        h.update(&rest[..take]);
        rest = &rest[take..];
    }
}

fn check_hash<H: Hash>(name: &str, reference: &dyn Fn(&[u8]) -> Vec<u8>, seed: u64) {
    let mut rng = Rng(seed);
    for len in 0..600usize {
        let msg = rng.bytes(len);
        let want = reference(&msg);
        assert_eq!(
            H::digest(&msg).as_bytes(),
            &want[..],
            "{name} one-shot len {len}"
        );
        let mut h = H::new();
        split_update(&mut h, &msg, &mut rng);
        assert_eq!(h.finalize().as_bytes(), &want[..], "{name} split len {len}");
    }
    // A few long inputs, to run many blocks in one compress call.
    for len in [4096usize, 16384, 65_537] {
        let msg = rng.bytes(len);
        assert_eq!(
            H::digest(&msg).as_bytes(),
            &reference(&msg)[..],
            "{name} len {len}"
        );
    }
}

#[test]
fn sha1_matches_the_reference() {
    check_hash::<Sha1>("sha1", &ref_sha1, 1);
}

#[test]
fn sha224_and_sha256_match_the_reference() {
    check_hash::<Sha224>("sha224", &|m| ref_32(IV224, 28, m), 2);
    check_hash::<Sha256>("sha256", &|m| ref_32(IV256, 32, m), 3);
}

#[test]
fn sha384_and_sha512_match_the_reference() {
    check_hash::<Sha384>("sha384", &|m| ref_64(IV384, 48, m), 4);
    check_hash::<Sha512>("sha512", &|m| ref_64(IV512, 64, m), 5);
}

#[test]
fn sha512_t_matches_the_reference() {
    let (iv224, iv256) = (iv_t("224"), iv_t("256"));
    check_hash::<Sha512_224>("sha512/224", &|m| ref_64(iv224, 28, m), 6);
    check_hash::<Sha512_256>("sha512/256", &|m| ref_64(iv256, 32, m), 7);
}

/// SHA-512/t for any t (`Sha512T`) against the reference compression and the reference IV generation function, for
/// values that are not 224 or 256, byte-aligned or not, and for message lengths around the 128-octet block.
#[test]
fn sha512_t_for_any_t_matches_the_reference() {
    for t in [
        1usize, 8, 9, 64, 100, 128, 160, 200, 255, 383, 385, 480, 511,
    ] {
        let iv = iv_t(&t.to_string());
        for len in [0usize, 1, 111, 112, 127, 128, 129, 300] {
            let msg: Vec<u8> = (0..len).map(|i| (i * 31 + t) as u8).collect();
            let n = t.div_ceil(8);
            let mut want = ref_64(iv, n, &msg);
            if t % 8 != 0 {
                want[n - 1] &= 0xffu8 << (8 - t % 8);
            }
            let mut h = cryptokit::sha2::Sha512T::new(t).unwrap();
            h.update(&msg[..len / 2]);
            h.update(&msg[len / 2..]);
            assert_eq!(h.finalize().as_bytes(), &want[..], "t = {t}, {len} octets");
        }
    }
}

fn ref_hmac(block: usize, h: &dyn Fn(&[u8]) -> Vec<u8>, key: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut k = if key.len() > block {
        h(key)
    } else {
        key.to_vec()
    };
    k.resize(block, 0);
    let mut inner: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    inner.extend_from_slice(msg);
    let mut outer: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    outer.extend_from_slice(&h(&inner));
    h(&outer)
}

fn check_hmac<H: Hash>(name: &str, reference: &dyn Fn(&[u8]) -> Vec<u8>, seed: u64) {
    let mut rng = Rng(seed);
    for round in 0..300usize {
        let key_len = rng.below(2 * H::BLOCK_LEN + 3);
        let key = rng.bytes(key_len);
        let msg = rng.bytes(round * 2);
        let want = ref_hmac(H::BLOCK_LEN, reference, &key, &msg);
        assert_eq!(
            Hmac::<H>::mac(&key, &msg).as_bytes(),
            &want[..],
            "{name} mac round {round}"
        );
        let keyed = Hmac::<H>::new(&key);
        // The keyed state is reused: two messages from clones must not disturb each other.
        let mut a = keyed.clone();
        let mut rest = &msg[..];
        while !rest.is_empty() {
            let take = rng.below(rest.len() + 1);
            a.update(&rest[..take]);
            rest = &rest[take..];
        }
        let other = rng.bytes(40);
        let mut b = keyed.clone();
        b.update(&other);
        assert_eq!(
            a.finalize().as_bytes(),
            &want[..],
            "{name} clone round {round}"
        );
        assert_eq!(
            b.finalize().as_bytes(),
            &ref_hmac(H::BLOCK_LEN, reference, &key, &other)[..],
            "{name} second clone round {round}"
        );
    }
}

#[test]
fn hmac_matches_the_reference() {
    check_hmac::<Sha1>("hmac-sha1", &ref_sha1, 11);
    check_hmac::<Sha256>("hmac-sha256", &|m| ref_32(IV256, 32, m), 12);
    check_hmac::<Sha384>("hmac-sha384", &|m| ref_64(IV384, 48, m), 13);
    check_hmac::<Sha512>("hmac-sha512", &|m| ref_64(IV512, 64, m), 14);
}

#[cfg(feature = "aes")]
#[test]
fn cbc_decrypt_matches_the_per_block_path() {
    let mut rng = Rng(21);
    for round in 0..120usize {
        let key = rng.bytes(if round % 2 == 0 { 16 } else { 32 });
        let aes = Aes::new(&key).unwrap();
        let iv: [u8; 16] = rng.bytes(16).try_into().unwrap();
        let blocks = round % 90 + rng.below(3);
        let ct = rng.bytes(blocks * 16);
        // The old path: one block at a time, chained through the previous ciphertext block.
        let mut want = Vec::new();
        let mut prev = iv;
        for c in ct.chunks_exact(16) {
            let mut b: [u8; 16] = c.try_into().unwrap();
            aes.decrypt_block(&mut b);
            for (x, p) in b.iter_mut().zip(&prev) {
                *x ^= p;
            }
            want.extend_from_slice(&b);
            prev = c.try_into().unwrap();
        }
        let mut got = ct.clone();
        cbc::decrypt_in_place(&aes, &iv, &mut got).unwrap();
        assert_eq!(got, want, "decrypt, {blocks} blocks");
        // And encryption still inverts it.
        cbc::encrypt_in_place(&aes, &iv, &mut got).unwrap();
        assert_eq!(got, ct, "round trip, {blocks} blocks");
    }
}

#[cfg(feature = "aes")]
#[test]
fn cbc_rejects_a_partial_block() {
    let aes = Aes::new(&[0u8; 16]).unwrap();
    assert!(cbc::decrypt_in_place(&aes, &[0; 16], &mut [0u8; 17]).is_err());
    assert!(cbc::encrypt_in_place(&aes, &[0; 16], &mut [0u8; 15]).is_err());
}
