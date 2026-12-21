//! Randomised differential test of the bitsliced AES and the carry-less-multiplication GHASH against the original
//! implementation, kept here as the slow reference: a per-byte computed S-box (`x^254`) and a bit-serial GHASH.
//! The reference code below is a verbatim copy of `src/aes.rs` and `src/gcm.rs` as they were before the speed-up
//! (renamed `RefAes`; error type simplified), so a disagreement means the new backend changed behaviour.

#![cfg(feature = "gcm")]

use cryptokit::aead::Aead;
use cryptokit::aes::Aes;
use cryptokit::gcm::{Aes128Gcm, Aes256Gcm};

fn zeroize(b: &mut [u8]) {
    b.fill(0);
}

/// xorshift64* (std only; the test needs reproducible pseudo-random bytes, not secrecy).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next().to_le_bytes()[4]).collect()
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() >> 20) as usize % n
    }
}

// ------------------------------------------------------------------ the old implementation (slow reference)

/// Doubling in GF(2^8), branch free.
const fn xtime(x: u8) -> u8 {
    (x << 1) ^ (0x1b & 0u8.wrapping_sub(x >> 7))
}

/// Multiplication in GF(2^8), branch free.
const fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0u8;
    let mut i = 0;
    while i < 8 {
        r ^= a & 0u8.wrapping_sub(b & 1);
        a = xtime(a);
        b >>= 1;
        i += 1;
    }
    r
}

/// Multiplicative inverse as `x^254`; maps `0` to `0`.
const fn ginv(x: u8) -> u8 {
    let x2 = gmul(x, x);
    let mut r = x2;
    let mut s = x2;
    let mut i = 0;
    while i < 6 {
        s = gmul(s, s);
        r = gmul(r, s);
        i += 1;
    }
    r
}

/// The AES S-box of one byte, computed.
const fn sub_byte(x: u8) -> u8 {
    let i = ginv(x);
    i ^ i.rotate_left(1) ^ i.rotate_left(2) ^ i.rotate_left(3) ^ i.rotate_left(4) ^ 0x63
}

/// The inverse S-box of one byte, computed.
const fn inv_sub_byte(s: u8) -> u8 {
    ginv(s.rotate_left(1) ^ s.rotate_left(3) ^ s.rotate_left(6) ^ 0x05)
}

fn sub_bytes(state: &mut [u8; 16]) {
    for b in state.iter_mut() {
        *b = sub_byte(*b);
    }
}

fn inv_sub_bytes(state: &mut [u8; 16]) {
    for b in state.iter_mut() {
        *b = inv_sub_byte(*b);
    }
}

// State layout: byte `r + 4*c` is row `r`, column `c`, which is the input byte order of FIPS 197 section 3.4.
fn shift_rows(s: &mut [u8; 16]) {
    let t = *s;
    for c in 0..4 {
        for r in 0..4 {
            s[r + 4 * c] = t[r + 4 * ((c + r) % 4)];
        }
    }
}

fn inv_shift_rows(s: &mut [u8; 16]) {
    let t = *s;
    for c in 0..4 {
        for r in 0..4 {
            s[r + 4 * ((c + r) % 4)] = t[r + 4 * c];
        }
    }
}

fn mix_columns(s: &mut [u8; 16]) {
    for col in s.chunks_exact_mut(4) {
        let (a0, a1, a2, a3) = (col[0], col[1], col[2], col[3]);
        col[0] = xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3;
        col[1] = a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3;
        col[2] = a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3);
        col[3] = (xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3);
    }
}

/// Multiples of `a` by 9, 11, 13 and 14 (the `InvMixColumns` coefficients).
fn inv_coeffs(a: u8) -> (u8, u8, u8, u8) {
    let x2 = xtime(a);
    let x4 = xtime(x2);
    let x8 = xtime(x4);
    (x8 ^ a, x8 ^ x2 ^ a, x8 ^ x4 ^ a, x8 ^ x4 ^ x2)
}

fn inv_mix_columns(s: &mut [u8; 16]) {
    for col in s.chunks_exact_mut(4) {
        let (n0, n1, n2, n3) = (
            inv_coeffs(col[0]),
            inv_coeffs(col[1]),
            inv_coeffs(col[2]),
            inv_coeffs(col[3]),
        );
        col[0] = n0.3 ^ n1.1 ^ n2.2 ^ n3.0;
        col[1] = n0.0 ^ n1.3 ^ n2.1 ^ n3.2;
        col[2] = n0.2 ^ n1.0 ^ n2.3 ^ n3.1;
        col[3] = n0.1 ^ n1.2 ^ n2.0 ^ n3.3;
    }
}

fn add_round_key(s: &mut [u8; 16], rk: &[u8; 16]) {
    for (a, b) in s.iter_mut().zip(rk) {
        *a ^= b;
    }
}

/// (old) An expanded AES key. The key schedule is wiped on drop (best effort, see `ct::zeroize`).
struct RefAes {
    round_keys: [[u8; 16]; 15],
    rounds: usize,
}

impl core::fmt::Debug for RefAes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Aes{{ rounds: {}, key: <redacted> }}", self.rounds)
    }
}

impl Drop for RefAes {
    fn drop(&mut self) {
        for rk in &mut self.round_keys {
            zeroize(rk);
        }
    }
}

impl RefAes {
    /// Expands `key`, which must be 16, 24 or 32 bytes (FIPS 197 section 5.2).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for any other key length.
    fn new(key: &[u8]) -> Result<Self, &'static str> {
        let nk = match key.len() {
            16 => 4,
            24 => 6,
            32 => 8,
            _ => return Err("AES key length"),
        };
        let rounds = nk + 6;
        let words = 4 * (rounds + 1);
        let mut w = [[0u8; 4]; 60];
        for (i, chunk) in key.chunks_exact(4).enumerate() {
            w[i].copy_from_slice(chunk);
        }
        let mut rcon = 1u8;
        for i in nk..words {
            let mut t = w[i - 1];
            if i % nk == 0 {
                t.rotate_left(1);
                for b in &mut t {
                    *b = sub_byte(*b);
                }
                t[0] ^= rcon;
                rcon = xtime(rcon);
            } else if nk > 6 && i % nk == 4 {
                for b in &mut t {
                    *b = sub_byte(*b);
                }
            }
            let prev = w[i - nk];
            for j in 0..4 {
                w[i][j] = prev[j] ^ t[j];
            }
        }
        let mut round_keys = [[0u8; 16]; 15];
        for (r, rk) in round_keys.iter_mut().enumerate().take(rounds + 1) {
            for c in 0..4 {
                rk[4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
            }
        }
        for word in &mut w {
            zeroize(word);
        }
        Ok(Self { round_keys, rounds })
    }

    /// Encrypts one block in place.
    fn encrypt_block(&self, block: &mut [u8; 16]) {
        add_round_key(block, &self.round_keys[0]);
        for rk in &self.round_keys[1..self.rounds] {
            sub_bytes(block);
            shift_rows(block);
            mix_columns(block);
            add_round_key(block, rk);
        }
        sub_bytes(block);
        shift_rows(block);
        add_round_key(block, &self.round_keys[self.rounds]);
    }

    /// Decrypts one block in place.
    fn decrypt_block(&self, block: &mut [u8; 16]) {
        add_round_key(block, &self.round_keys[self.rounds]);
        for r in (1..self.rounds).rev() {
            inv_shift_rows(block);
            inv_sub_bytes(block);
            add_round_key(block, &self.round_keys[r]);
            inv_mix_columns(block);
        }
        inv_shift_rows(block);
        inv_sub_bytes(block);
        add_round_key(block, &self.round_keys[0]);
    }
}

const R: u128 = 0xe1 << 120;

/// Multiplication in GF(2^128) with the GCM bit order (SP 800-38D section 6.3), branch free.
fn gf_mul(x: u128, y: u128) -> u128 {
    let mut z = 0u128;
    let mut v = y;
    for i in 0..128 {
        let bit = (x >> (127 - i)) & 1;
        z ^= v & 0u128.wrapping_sub(bit);
        let lsb = v & 1;
        v = (v >> 1) ^ (R & 0u128.wrapping_sub(lsb));
    }
    z
}

fn ref_ghash(h: u128, aad: &[u8], ct: &[u8]) -> u128 {
    let mut y = 0u128;
    for data in [aad, ct] {
        for chunk in data.chunks(16) {
            let mut block = [0u8; 16];
            block[..chunk.len()].copy_from_slice(chunk);
            y = gf_mul(y ^ u128::from_be_bytes(block), h);
        }
    }
    let lens = (u128::from(aad.len() as u64) * 8) << 64 | (u128::from(ct.len() as u64) * 8);
    gf_mul(y ^ lens, h)
}

/// The old GCM seal: returns (ciphertext, tag).
fn ref_seal(key: &[u8], nonce: &[u8; 12], aad: &[u8], pt: &[u8]) -> (Vec<u8>, [u8; 16]) {
    let aes = RefAes::new(key).unwrap();
    let mut zero = [0u8; 16];
    aes.encrypt_block(&mut zero);
    let h = u128::from_be_bytes(zero);
    let mut out = pt.to_vec();
    let mut ctr = 2u32;
    for chunk in out.chunks_mut(16) {
        let mut block = [0u8; 16];
        block[..12].copy_from_slice(nonce);
        block[12..].copy_from_slice(&ctr.to_be_bytes());
        aes.encrypt_block(&mut block);
        for (d, k) in chunk.iter_mut().zip(&block) {
            *d ^= k;
        }
        ctr = ctr.wrapping_add(1);
    }
    let s = ref_ghash(h, aad, &out);
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    aes.encrypt_block(&mut j0);
    (out, (s ^ u128::from_be_bytes(j0)).to_be_bytes())
}

// ------------------------------------------------------------------------------------------------- tests

#[test]
fn aes_blocks_match_the_old_implementation_all_key_sizes() {
    let mut rng = Rng(0x1234_5678_9abc_def1);
    for key_len in [16usize, 24, 32] {
        for _ in 0..6 {
            let key = rng.bytes(key_len);
            let new = Aes::new(&key).unwrap();
            let old = RefAes::new(&key).unwrap();
            assert_eq!(new.key_len(), key_len);
            // Block counts 0..=9 cover empty, partial and full four-block groups.
            for count in 0..=9usize {
                let mut blocks: Vec<[u8; 16]> = (0..count)
                    .map(|_| rng.bytes(16).try_into().unwrap())
                    .collect();
                let mut want = blocks.clone();
                for b in &mut want {
                    old.encrypt_block(b);
                }
                let plain = blocks.clone();
                new.encrypt_blocks(&mut blocks);
                assert_eq!(blocks, want, "encrypt, key {key_len}, count {count}");
                let mut one = plain.clone();
                for b in &mut one {
                    new.encrypt_block(b);
                }
                assert_eq!(one, want, "single-block encrypt");
                new.decrypt_blocks(&mut blocks);
                assert_eq!(blocks, plain, "decrypt batch, key {key_len}");
                let mut want_d = plain.clone();
                for b in &mut want_d {
                    old.decrypt_block(b);
                }
                let mut got_d = plain.clone();
                new.decrypt_blocks(&mut got_d);
                assert_eq!(got_d, want_d, "decrypt of arbitrary input, key {key_len}");
            }
        }
    }
}

#[test]
fn gcm_matches_the_old_implementation_for_lengths_0_to_300() {
    let mut rng = Rng(0x0fed_cba9_8765_4321);
    for key_len in [16usize, 32] {
        for len in 0..=300usize {
            let key = rng.bytes(key_len);
            let nonce: [u8; 12] = rng.bytes(12).try_into().unwrap();
            let aad_len = rng.below(45);
            let aad = rng.bytes(aad_len);
            let pt = rng.bytes(len);
            let (want_ct, want_tag) = ref_seal(&key, &nonce, &aad, &pt);

            let mut buf = pt.clone();
            let mut tag = [0u8; 16];
            if key_len == 16 {
                let g = Aes128Gcm::new(&key).unwrap();
                g.seal_detached(&nonce, &aad, &mut buf, &mut tag).unwrap();
                assert_eq!(buf, want_ct, "ciphertext, key {key_len}, len {len}");
                assert_eq!(tag, want_tag, "tag, key {key_len}, len {len}");
                g.open_detached(&nonce, &aad, &mut buf, &tag).unwrap();
            } else {
                let g = Aes256Gcm::new(&key).unwrap();
                g.seal_detached(&nonce, &aad, &mut buf, &mut tag).unwrap();
                assert_eq!(buf, want_ct, "ciphertext, key {key_len}, len {len}");
                assert_eq!(tag, want_tag, "tag, key {key_len}, len {len}");
                g.open_detached(&nonce, &aad, &mut buf, &tag).unwrap();
            }
            assert_eq!(buf, pt, "open round trip");
        }
    }
}

#[test]
fn long_message_matches_the_old_implementation() {
    // 4101 bytes: many four-block groups and a partial last block.
    let mut rng = Rng(77);
    let key = rng.bytes(16);
    let nonce: [u8; 12] = rng.bytes(12).try_into().unwrap();
    let pt = rng.bytes(4096 + 5);
    let (want_ct, want_tag) = ref_seal(&key, &nonce, b"hdr", &pt);
    let g = Aes128Gcm::new(&key).unwrap();
    let mut buf = pt;
    let mut tag = [0u8; 16];
    g.seal_detached(&nonce, b"hdr", &mut buf, &mut tag).unwrap();
    assert_eq!(buf, want_ct);
    assert_eq!(tag, want_tag);
}
