//! Differential tests for the speed work on `aes`, `gcm` and `chacha` (`tlskit`'s `docs/notes/perf.md`): each rewritten
//! function against the implementation it replaced, kept here as the slow reference.
//!
//! * AES: a byte-wise cipher whose S-box is computed as `x^254` plus the affine map (the method of the previous
//!   bitsliced code), against the Boyar-Peralta eight-lane cipher, encrypt and decrypt.
//! * GHASH and GCM: the previous 64-bit carry-less product (four-way masked integer multiplications, bit reversal
//!   for the high half) and the previous four-block CTR loop with a separate pass for `E(K, J0)`.
//! * `ChaCha20`: the XOR built from the unchanged single-block function `chacha20_block`.

#![cfg(all(feature = "gcm", feature = "chacha"))]
#![allow(clippy::pedantic, clippy::needless_range_loop)]

use cryptokit::aead::Aead;
use cryptokit::aes::Aes;
use cryptokit::chacha::{chacha20_block, chacha20_xor};
use cryptokit::gcm::{Aes128Gcm, Aes256Gcm};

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
}

// ------------------------------------------------------------------------------------------------ AES

fn xtime(x: u8) -> u8 {
    (x << 1) ^ (0x1b & 0u8.wrapping_sub(x >> 7))
}
fn gmul(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0;
    for _ in 0..8 {
        r ^= a & 0u8.wrapping_sub(b & 1);
        a = xtime(a);
        b >>= 1;
    }
    r
}
fn sbox_calc(x: u8) -> u8 {
    let mut inv = 1;
    for _ in 0..254 {
        inv = gmul(inv, x);
    }
    if x == 0 {
        inv = 0;
    }
    inv ^ inv.rotate_left(1) ^ inv.rotate_left(2) ^ inv.rotate_left(3) ^ inv.rotate_left(4) ^ 0x63
}
fn tables() -> &'static ([u8; 256], [u8; 256]) {
    static T: std::sync::OnceLock<([u8; 256], [u8; 256])> = std::sync::OnceLock::new();
    T.get_or_init(|| {
        let mut f = [0u8; 256];
        let mut b = [0u8; 256];
        for x in 0..=255u8 {
            f[usize::from(x)] = sbox_calc(x);
            b[usize::from(sbox_calc(x))] = x;
        }
        (f, b)
    })
}
fn sbox(x: u8) -> u8 {
    tables().0[usize::from(x)]
}
fn inv_sbox(y: u8) -> u8 {
    tables().1[usize::from(y)]
}

struct RefAes {
    rk: Vec<[u8; 16]>,
}
impl RefAes {
    fn new(key: &[u8]) -> Self {
        let nk = key.len() / 4;
        let rounds = nk + 6;
        let mut w: Vec<[u8; 4]> = key.chunks(4).map(|c| c.try_into().unwrap()).collect();
        let mut rcon = 1u8;
        for i in nk..4 * (rounds + 1) {
            let mut t = w[i - 1];
            if i % nk == 0 {
                t.rotate_left(1);
                t = t.map(sbox);
                t[0] ^= rcon;
                rcon = xtime(rcon);
            } else if nk > 6 && i % nk == 4 {
                t = t.map(sbox);
            }
            let p = w[i - nk];
            w.push([p[0] ^ t[0], p[1] ^ t[1], p[2] ^ t[2], p[3] ^ t[3]]);
        }
        let rk = w
            .chunks(4)
            .map(|c| {
                let mut r = [0u8; 16];
                for (i, word) in c.iter().enumerate() {
                    r[4 * i..4 * i + 4].copy_from_slice(word);
                }
                r
            })
            .collect();
        Self { rk }
    }
    fn add(s: &mut [u8; 16], k: &[u8; 16]) {
        for i in 0..16 {
            s[i] ^= k[i];
        }
    }
    fn shift(s: &mut [u8; 16], inverse: bool) {
        let o = *s;
        for c in 0..4 {
            for r in 0..4 {
                let from = if inverse {
                    (c + 4 - r) % 4
                } else {
                    (c + r) % 4
                };
                s[r + 4 * c] = o[r + 4 * from];
            }
        }
    }
    fn mix(s: &mut [u8; 16], inverse: bool) {
        let m: [u8; 4] = if inverse {
            [14, 11, 13, 9]
        } else {
            [2, 3, 1, 1]
        };
        for c in 0..4 {
            let a: [u8; 4] = s[4 * c..4 * c + 4].try_into().unwrap();
            for r in 0..4 {
                s[4 * c + r] = (0..4).fold(0, |acc, i| acc ^ gmul(m[(4 + i - r) % 4], a[i]));
            }
        }
    }
    fn encrypt(&self, b: &mut [u8; 16]) {
        let n = self.rk.len() - 1;
        Self::add(b, &self.rk[0]);
        for r in 1..=n {
            *b = b.map(sbox);
            Self::shift(b, false);
            if r != n {
                Self::mix(b, false);
            }
            Self::add(b, &self.rk[r]);
        }
    }
    fn decrypt(&self, b: &mut [u8; 16]) {
        let n = self.rk.len() - 1;
        Self::add(b, &self.rk[n]);
        for r in (0..n).rev() {
            Self::shift(b, true);
            *b = b.map(inv_sbox);
            Self::add(b, &self.rk[r]);
            if r != 0 {
                Self::mix(b, true);
            }
        }
    }
}

#[test]
fn aes_matches_the_bytewise_reference() {
    let mut rng = Rng(0x1234_5678_9abc_def1);
    for klen in [16, 24, 32] {
        for round in 0..6 {
            let key = rng.bytes(klen);
            let (new, old) = (Aes::new(&key).unwrap(), RefAes::new(&key));
            for count in [1usize, 2, 7, 8, 9, 15, 16, 17, 33] {
                let blocks: Vec<[u8; 16]> = (0..count)
                    .map(|_| rng.bytes(16).try_into().unwrap())
                    .collect();
                let mut e = blocks.clone();
                new.encrypt_blocks(&mut e);
                let mut d = blocks.clone();
                new.decrypt_blocks(&mut d);
                for (i, b) in blocks.iter().enumerate() {
                    let mut x = *b;
                    old.encrypt(&mut x);
                    assert_eq!(
                        e[i], x,
                        "encrypt klen {klen} round {round} count {count} block {i}"
                    );
                    let mut y = *b;
                    old.decrypt(&mut y);
                    assert_eq!(
                        d[i], y,
                        "decrypt klen {klen} round {round} count {count} block {i}"
                    );
                }
            }
        }
    }
}

// ------------------------------------------------------------------------------------------------ GCM

fn clmul_low(x: u64, y: u64) -> u64 {
    const M: [u64; 4] = [
        0x1111_1111_1111_1111,
        0x2222_2222_2222_2222,
        0x4444_4444_4444_4444,
        0x8888_8888_8888_8888,
    ];
    let xs = [x & M[0], x & M[1], x & M[2], x & M[3]];
    let ys = [y & M[0], y & M[1], y & M[2], y & M[3]];
    let mut out = 0u64;
    for k in 0..4 {
        let mut z = 0u64;
        for i in 0..4 {
            z ^= xs[i].wrapping_mul(ys[(k + 4 - i) % 4]);
        }
        out |= z & M[k];
    }
    out
}
fn clmul(x: u64, y: u64) -> u128 {
    let lo = clmul_low(x, y);
    let hi = clmul_low(x.reverse_bits(), y.reverse_bits()).reverse_bits() >> 1;
    (u128::from(hi) << 64) | u128::from(lo)
}
fn halves(x: u128) -> (u64, u64) {
    (x as u64, (x >> 64) as u64)
}
fn gf_mul(a: u128, b: u128) -> u128 {
    let (a0, a1) = halves(a);
    let (b0, b1) = halves(b);
    let lo = clmul(a0, b0);
    let hi = clmul(a1, b1);
    let mid = clmul(a0 ^ a1, b0 ^ b1) ^ lo ^ hi;
    let p_lo = lo ^ (mid << 64);
    let p_hi = hi ^ (mid >> 64);
    let fold = p_hi ^ (p_hi << 1) ^ (p_hi << 2) ^ (p_hi << 7);
    let over = (p_hi >> 127) ^ (p_hi >> 126) ^ (p_hi >> 121);
    p_lo ^ fold ^ over ^ (over << 1) ^ (over << 2) ^ (over << 7)
}
fn field(b: [u8; 16]) -> u128 {
    u128::from_be_bytes(b).reverse_bits()
}

/// The previous construction: CTR from inc32(J0) in groups of four blocks, GHASH, a separate `E(K, J0)`.
fn ref_gcm_seal(aes: &RefAes, nonce: &[u8; 12], aad: &[u8], data: &mut [u8]) -> [u8; 16] {
    let mut zero = [0u8; 16];
    aes.encrypt(&mut zero);
    let h = field(zero);
    let block = |ctr: u32| {
        let mut b = [0u8; 16];
        b[..12].copy_from_slice(nonce);
        b[12..].copy_from_slice(&ctr.to_be_bytes());
        b
    };
    for (i, chunk) in data.chunks_mut(16).enumerate() {
        let mut ks = block(2 + i as u32);
        aes.encrypt(&mut ks);
        for (d, k) in chunk.iter_mut().zip(ks) {
            *d ^= k;
        }
    }
    let mut y = 0u128;
    for part in [aad, &*data] {
        for c in part.chunks(16) {
            let mut b = [0u8; 16];
            b[..c.len()].copy_from_slice(c);
            y = gf_mul(y ^ field(b), h);
        }
    }
    let lens = (u128::from(aad.len() as u64) * 8) << 64 | (u128::from(data.len() as u64) * 8);
    y = gf_mul(y ^ lens.reverse_bits(), h);
    let mut j0 = block(1);
    aes.encrypt(&mut j0);
    (y.reverse_bits() ^ u128::from_be_bytes(j0)).to_be_bytes()
}

fn gcm_case<G: Aead>(g: &G, key: &[u8], rng: &mut Rng) {
    let aes = RefAes::new(key);
    let mut lens: Vec<usize> = (0..=40).collect();
    lens.extend([
        95, 96, 111, 112, 113, 127, 128, 129, 143, 144, 239, 240, 241, 255, 256, 257, 400, 1000,
    ]);
    for len in lens {
        for alen in [0usize, 5, 13, 16, 17, 33] {
            let nonce: [u8; 12] = rng.bytes(12).try_into().unwrap();
            let aad = rng.bytes(alen);
            let plain = rng.bytes(len);
            let mut want = plain.clone();
            let want_tag = ref_gcm_seal(&aes, &nonce, &aad, &mut want);
            let mut got = plain.clone();
            let mut tag = [0u8; 16];
            g.seal_detached(&nonce, &aad, &mut got, &mut tag).unwrap();
            assert_eq!(got, want, "ciphertext len {len} aad {alen}");
            assert_eq!(tag, want_tag, "tag len {len} aad {alen}");
            g.open_detached(&nonce, &aad, &mut got, &tag).unwrap();
            assert_eq!(got, plain, "open len {len}");
            let mut bad = want.clone();
            let mut btag = want_tag;
            btag[15] ^= 1;
            assert!(g.open_detached(&nonce, &aad, &mut bad, &btag).is_err());
            assert_eq!(bad, want, "data untouched on failure");
        }
    }
}

#[test]
fn gcm_matches_the_previous_construction() {
    let mut rng = Rng(0xfeed_f00d_dead_beef);
    for _ in 0..2 {
        let k = rng.bytes(16);
        gcm_case(&Aes128Gcm::new(&k).unwrap(), &k, &mut rng);
        let k = rng.bytes(32);
        gcm_case(&Aes256Gcm::new(&k).unwrap(), &k, &mut rng);
    }
}

// ------------------------------------------------------------------------------------------------ ChaCha20

#[test]
fn chacha20_xor_matches_the_single_block_function() {
    let mut rng = Rng(0x0bad_cafe_1234_5678);
    let mut lens: Vec<usize> = (0..=140).collect();
    lens.extend([
        191, 192, 193, 255, 256, 257, 319, 320, 321, 511, 512, 513, 1000, 4096,
    ]);
    for len in lens {
        for counter in [0u32, 1, 7, 0xffff_fff0] {
            let blocks = len.div_ceil(64) as u64;
            if blocks > u64::from(u32::MAX) - u64::from(counter) + 1 {
                continue;
            }
            let key: [u8; 32] = rng.bytes(32).try_into().unwrap();
            let nonce: [u8; 12] = rng.bytes(12).try_into().unwrap();
            let data = rng.bytes(len);
            let mut want = data.clone();
            for (i, chunk) in want.chunks_mut(64).enumerate() {
                let ks = chacha20_block(&key, counter.wrapping_add(i as u32), &nonce);
                for (b, k) in chunk.iter_mut().zip(ks) {
                    *b ^= k;
                }
            }
            let mut got = data;
            chacha20_xor(&key, counter, &nonce, &mut got).unwrap();
            assert_eq!(got, want, "len {len} counter {counter:#x}");
        }
    }
}
