//! Second reader of the derived constants (ROADMAP M8). Every constant table the crate carries is recomputed here from
//! its definition with std integer code written in this file (a small big-integer for the roots, the field and curve
//! formulas, GF(2^8) brute force, ASCII strings, DER encoding), and the crate is compared against the recomputation
//! through its public behaviour: reference hashes, a reference AES, GHASH, ChaCha20 and Poly1305 are built from the
//! recomputed tables, and the crate must agree with them on every input tried. Sources read are in
//! docs/notes/second-reader.md. Nothing here copies a table out of `src`.
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::needless_range_loop,
    clippy::many_single_char_names
)]

mod ec_support;

use ec_support::{
    B, Ec, Rng, add, addmod, b_from_be, b_to_be, cmp, invmod, mulmod, powmod, sub, submod,
};
use std::cmp::Ordering;
use tlskit::aead::Aead;
use tlskit::hash::Hash;

// ------------------------------------------------------------------------------------ a small big integer

/// Little-endian base-2^32 natural number, normalised (no high zero limbs).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Big(Vec<u32>);

impl Big {
    fn norm(mut v: Vec<u32>) -> Big {
        while v.last() == Some(&0) {
            v.pop();
        }
        Big(v)
    }
    fn from_u64(x: u64) -> Big {
        Big::norm(vec![x as u32, (x >> 32) as u32])
    }
    fn pow2(k: usize) -> Big {
        let mut v = vec![0u32; k / 32 + 1];
        v[k / 32] = 1 << (k % 32);
        Big(v)
    }
    /// Hex digits, whitespace ignored.
    fn hex(s: &str) -> Big {
        let d: Vec<u32> = s
            .chars()
            .filter(|c| !c.is_whitespace())
            .map(|c| c.to_digit(16).unwrap())
            .collect();
        let mut v = vec![0u32; d.len() / 8 + 1];
        for (i, dig) in d.iter().rev().enumerate() {
            v[i / 8] |= dig << (4 * (i % 8));
        }
        Big::norm(v)
    }
    fn le_bytes(b: &[u8]) -> Big {
        let mut v = vec![0u32; b.len() / 4 + 1];
        for (i, x) in b.iter().enumerate() {
            v[i / 4] |= u32::from(*x) << (8 * (i % 4));
        }
        Big::norm(v)
    }
    fn bit_len(&self) -> usize {
        match self.0.last() {
            None => 0,
            Some(t) => 32 * self.0.len() - t.leading_zeros() as usize,
        }
    }
    fn cmp(&self, o: &Big) -> Ordering {
        if self.0.len() != o.0.len() {
            return self.0.len().cmp(&o.0.len());
        }
        for i in (0..self.0.len()).rev() {
            if self.0[i] != o.0[i] {
                return self.0[i].cmp(&o.0[i]);
            }
        }
        Ordering::Equal
    }
    fn add(&self, o: &Big) -> Big {
        let n = self.0.len().max(o.0.len()) + 1;
        let mut v = vec![0u32; n];
        let mut c = 0u64;
        for i in 0..n {
            let s =
                u64::from(*self.0.get(i).unwrap_or(&0)) + u64::from(*o.0.get(i).unwrap_or(&0)) + c;
            v[i] = s as u32;
            c = s >> 32;
        }
        Big::norm(v)
    }
    /// `self - o`, which must not be negative.
    fn sub(&self, o: &Big) -> Big {
        assert!(self.cmp(o) != Ordering::Less, "negative");
        let mut v = self.0.clone();
        let mut borrow = 0i64;
        for i in 0..v.len() {
            let d = i64::from(v[i]) - i64::from(*o.0.get(i).unwrap_or(&0)) - borrow;
            v[i] = d as u32;
            borrow = i64::from(d < 0);
        }
        Big::norm(v)
    }
    fn mul(&self, o: &Big) -> Big {
        let mut v = vec![0u32; self.0.len() + o.0.len() + 1];
        for (i, a) in self.0.iter().enumerate() {
            let mut c = 0u64;
            for (j, b) in o.0.iter().enumerate() {
                let t = u64::from(*a) * u64::from(*b) + u64::from(v[i + j]) + c;
                v[i + j] = t as u32;
                c = t >> 32;
            }
            v[i + o.0.len()] = c as u32;
        }
        Big::norm(v)
    }
    fn shl(&self, k: usize) -> Big {
        self.mul(&Big::pow2(k))
    }
    fn shr(&self, k: usize) -> Big {
        let mut v = vec![0u32; self.0.len()];
        for i in 0..self.bit_len().saturating_sub(k) {
            let src = i + k;
            if (self.0[src / 32] >> (src % 32)) & 1 == 1 {
                v[i / 32] |= 1 << (i % 32);
            }
        }
        Big::norm(v)
    }
    fn low_bits(&self, k: usize) -> Big {
        let mut v = self.0.clone();
        v.resize(k / 32 + 1, 0);
        v.truncate(k / 32 + 1);
        v[k / 32] &= (1u32 << (k % 32)).wrapping_sub(1);
        Big::norm(v)
    }
    fn low_u64(&self) -> u64 {
        u64::from(*self.0.first().unwrap_or(&0)) | (u64::from(*self.0.get(1).unwrap_or(&0)) << 32)
    }
    fn to_be(&self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        for i in 0..len {
            let l = *self.0.get(i / 4).unwrap_or(&0);
            out[len - 1 - i] = (l >> (8 * (i % 4))) as u8;
        }
        assert!(self.bit_len() <= 8 * len, "does not fit");
        out
    }
    fn to_b(&self) -> B {
        b_from_be(&self.to_be(56))
    }
    fn pow(&self, k: u32) -> Big {
        let mut r = Big::from_u64(1);
        for _ in 0..k {
            r = r.mul(self);
        }
        r
    }
    /// `floor(n^(1/k))` by building the root one bit at a time from the top.
    fn iroot(&self, k: u32) -> Big {
        let mut x = Big(vec![]);
        for b in (0..self.bit_len() / k as usize + 1).rev() {
            let t = x.add(&Big::pow2(b));
            if t.pow(k).cmp(self) != Ordering::Greater {
                x = t;
            }
        }
        x
    }
}

fn first_primes(n: usize) -> Vec<u64> {
    let mut v: Vec<u64> = vec![];
    let mut c = 2u64;
    while v.len() < n {
        if v.iter().all(|p| c % p != 0) {
            v.push(c);
        }
        c += 1;
    }
    v
}

/// The first `bits` bits of the fractional part of the `k`-th root of `p`: `floor(2^bits * p^(1/k)) mod 2^bits`.
fn frac_root(p: u64, k: u32, bits: usize) -> u64 {
    Big::from_u64(p)
        .shl(bits * k as usize)
        .iroot(k)
        .low_bits(bits)
        .low_u64()
}

// ------------------------------------------------------------------------------------ reference hashes

/// SHA-1 per FIPS 180-4 6.1, constants recomputed.
fn sha1_ref(msg: &[u8]) -> [u8; 20] {
    // K_t = floor(2^30 * sqrt(n)) for n = 2, 3, 5, 10, each used for twenty rounds.
    let k: Vec<u32> = [2u64, 3, 5, 10]
        .iter()
        .map(|n| Big::from_u64(*n).shl(60).iroot(2).low_u64() as u32)
        .collect();
    // The initial value is the byte string 01 23 45 67 89 ab cd ef fe dc ba 98 76 54 32 10 read as little-endian
    // words, then the nibble run c3 d2 e1 f0.
    let seq: Vec<u8> = (0..8u8).map(|i| (i * 2) << 4 | (i * 2 + 1)).collect();
    let mut stream = seq.clone();
    stream.extend(seq.iter().map(|b| !b));
    let mut h: Vec<u32> = stream
        .chunks(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    h.push(u32::from_be_bytes([0xc3, 0xd2, 0xe1, 0xf0]));
    let mut data = msg.to_vec();
    data.push(0x80);
    while data.len() % 64 != 56 {
        data.push(0);
    }
    data.extend((msg.len() as u64 * 8).to_be_bytes());
    for blk in data.chunks(64) {
        let mut w = [0u32; 80];
        for t in 0..16 {
            w[t] = u32::from_be_bytes(blk[4 * t..4 * t + 4].try_into().unwrap());
        }
        for t in 16..80 {
            w[t] = (w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for t in 0..80 {
            let f = match t / 20 {
                0 => (b & c) ^ (!b & d),
                2 => (b & c) ^ (b & d) ^ (c & d),
                _ => b ^ c ^ d,
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k[t / 20])
                .wrapping_add(w[t]);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        for (x, y) in h.iter_mut().zip([a, b, c, d, e]) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out = [0u8; 20];
    for (i, x) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&x.to_be_bytes());
    }
    out
}

fn k256() -> Vec<u32> {
    first_primes(64)
        .iter()
        .map(|p| frac_root(*p, 3, 32) as u32)
        .collect()
}
fn k512() -> Vec<u64> {
    first_primes(80)
        .iter()
        .map(|p| frac_root(*p, 3, 64))
        .collect()
}
/// Square roots of the first eight primes (SHA-256, SHA-512) or the ninth to sixteenth (SHA-384, SHA-224).
fn iv64(second_eight: bool) -> Vec<u64> {
    let primes = first_primes(16);
    let slice = if second_eight {
        &primes[8..]
    } else {
        &primes[..8]
    };
    slice.iter().map(|p| frac_root(*p, 2, 64)).collect()
}
fn iv32_256() -> Vec<u32> {
    first_primes(8)
        .iter()
        .map(|p| frac_root(*p, 2, 32) as u32)
        .collect()
}
/// SHA-224: the second 32 bits of the fractional parts for the ninth to sixteenth primes.
fn iv32_224() -> Vec<u32> {
    iv64(true).iter().map(|w| *w as u32).collect()
}

fn sha256_ref(msg: &[u8], iv: &[u32], out_words: usize) -> Vec<u8> {
    let k = k256();
    let mut h = iv.to_vec();
    let mut data = msg.to_vec();
    data.push(0x80);
    while data.len() % 64 != 56 {
        data.push(0);
    }
    data.extend((msg.len() as u64 * 8).to_be_bytes());
    for blk in data.chunks(64) {
        let mut w = [0u32; 64];
        for t in 0..16 {
            w[t] = u32::from_be_bytes(blk[4 * t..4 * t + 4].try_into().unwrap());
        }
        for t in 16..64 {
            let s0 = w[t - 15].rotate_right(7) ^ w[t - 15].rotate_right(18) ^ (w[t - 15] >> 3);
            let s1 = w[t - 2].rotate_right(17) ^ w[t - 2].rotate_right(19) ^ (w[t - 2] >> 10);
            w[t] = s1
                .wrapping_add(w[t - 7])
                .wrapping_add(s0)
                .wrapping_add(w[t - 16]);
        }
        let mut v = [0u32; 8];
        v.copy_from_slice(&h);
        for t in 0..64 {
            let [a, b, c, d, e, f, g, hh] = v;
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k[t])
                .wrapping_add(w[t]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            v = [t1.wrapping_add(t2), a, b, c, d.wrapping_add(t1), e, f, g];
        }
        for (x, y) in h.iter_mut().zip(v) {
            *x = x.wrapping_add(y);
        }
    }
    h.iter()
        .take(out_words)
        .flat_map(|x| x.to_be_bytes())
        .collect()
}

fn sha512_ref(msg: &[u8], iv: &[u64], out_bytes: usize) -> Vec<u8> {
    let k = k512();
    let mut h = iv.to_vec();
    let mut data = msg.to_vec();
    data.push(0x80);
    while data.len() % 128 != 112 {
        data.push(0);
    }
    data.extend((msg.len() as u128 * 8).to_be_bytes());
    for blk in data.chunks(128) {
        let mut w = [0u64; 80];
        for t in 0..16 {
            w[t] = u64::from_be_bytes(blk[8 * t..8 * t + 8].try_into().unwrap());
        }
        for t in 16..80 {
            let s0 = w[t - 15].rotate_right(1) ^ w[t - 15].rotate_right(8) ^ (w[t - 15] >> 7);
            let s1 = w[t - 2].rotate_right(19) ^ w[t - 2].rotate_right(61) ^ (w[t - 2] >> 6);
            w[t] = s1
                .wrapping_add(w[t - 7])
                .wrapping_add(s0)
                .wrapping_add(w[t - 16]);
        }
        let mut v = [0u64; 8];
        v.copy_from_slice(&h);
        for t in 0..80 {
            let [a, b, c, d, e, f, g, hh] = v;
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k[t])
                .wrapping_add(w[t]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            v = [t1.wrapping_add(t2), a, b, c, d.wrapping_add(t1), e, f, g];
        }
        for (x, y) in h.iter_mut().zip(v) {
            *x = x.wrapping_add(y);
        }
    }
    let mut out: Vec<u8> = h.iter().flat_map(|x| x.to_be_bytes()).collect();
    out.truncate(out_bytes);
    out
}

/// FIPS 180-4 5.3.6: the SHA-512/t initial value is SHA-512 of "SHA-512/t" under the SHA-512 IV xor a5a5...a5.
fn iv_512_t(t: &str) -> Vec<u64> {
    let iv: Vec<u64> = iv64(false)
        .iter()
        .map(|w| w ^ 0xa5a5_a5a5_a5a5_a5a5)
        .collect();
    let d = sha512_ref(format!("SHA-512/{t}").as_bytes(), &iv, 64);
    d.chunks(8)
        .map(|c| u64::from_be_bytes(c.try_into().unwrap()))
        .collect()
}

fn messages() -> Vec<Vec<u8>> {
    let mut rng = ec_support::Rng(0x5eed_1234_abcd_0001);
    [
        0usize, 1, 3, 55, 56, 63, 64, 65, 111, 112, 119, 127, 128, 129, 255, 300,
    ]
    .iter()
    .map(|n| rng.bytes(*n))
    .collect()
}

/// The reference itself against the published "abc" answers of the hash tests (so it is not merely consistent with
/// the crate by accident).
#[test]
fn reference_hashes_match_published_abc() {
    let hex = |s: &str| -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    };
    assert_eq!(
        sha1_ref(b"abc").to_vec(),
        hex("a9993e364706816aba3e25717850c26c9cd0d89d")
    );
    assert_eq!(
        sha256_ref(b"abc", &iv32_256(), 8),
        hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
    );
    assert_eq!(
        sha512_ref(b"abc", &iv64(false), 64),
        hex(
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
        )
    );
}

#[test]
fn sha_tables_second_computation_matches_crate() {
    // Spot values every reader knows by sight, as a check of the root extraction itself.
    assert_eq!(k256()[0], 0x428a_2f98);
    assert_eq!(k256()[63], 0xc671_78f2);
    assert_eq!(k512()[0], 0x428a_2f98_d728_ae22);
    assert_eq!(k512()[79], 0x6c44_198c_4a47_5817);
    assert_eq!(iv32_256()[0], 0x6a09_e667);
    assert_eq!(iv64(false)[0], 0x6a09_e667_f3bc_c908);
    for m in messages() {
        assert_eq!(
            tlskit::sha1::sha1(&m).to_vec(),
            sha1_ref(&m).to_vec(),
            "sha1 len {}",
            m.len()
        );
        assert_eq!(
            tlskit::sha2::Sha256::digest(&m).as_bytes(),
            sha256_ref(&m, &iv32_256(), 8),
            "sha256 len {}",
            m.len()
        );
        assert_eq!(
            tlskit::sha2::Sha224::digest(&m).as_bytes(),
            sha256_ref(&m, &iv32_224(), 7),
            "sha224 len {}",
            m.len()
        );
        assert_eq!(
            tlskit::sha2::Sha512::digest(&m).as_bytes(),
            sha512_ref(&m, &iv64(false), 64),
            "sha512 len {}",
            m.len()
        );
        assert_eq!(
            tlskit::sha2::Sha384::digest(&m).as_bytes(),
            sha512_ref(&m, &iv64(true), 48),
            "sha384 len {}",
            m.len()
        );
        assert_eq!(
            tlskit::sha2::Sha512_224::digest(&m).as_bytes(),
            sha512_ref(&m, &iv_512_t("224"), 28),
            "sha512/224 len {}",
            m.len()
        );
        assert_eq!(
            tlskit::sha2::Sha512_256::digest(&m).as_bytes(),
            sha512_ref(&m, &iv_512_t("256"), 32),
            "sha512/256 len {}",
            m.len()
        );
    }
}

// ------------------------------------------------------------------------------------ AES

fn gmul(mut a: u8, mut b: u8) -> u8 {
    // FIPS 197 4.2: multiplication modulo m(x) = x^8 + x^4 + x^3 + x + 1.
    let mut r = 0u8;
    while b != 0 {
        if b & 1 == 1 {
            r ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    r
}

/// S-box by brute-force inverse search then the affine map of FIPS 197 5.1.1.
fn sbox() -> [u8; 256] {
    let mut s = [0u8; 256];
    for x in 0..=255u8 {
        let inv = if x == 0 {
            0
        } else {
            (1..=255u8).find(|y| gmul(x, *y) == 1).unwrap()
        };
        s[x as usize] = inv
            ^ inv.rotate_left(1)
            ^ inv.rotate_left(2)
            ^ inv.rotate_left(3)
            ^ inv.rotate_left(4)
            ^ 0x63;
    }
    s
}

fn inv_sbox() -> [u8; 256] {
    let s = sbox();
    let mut t = [0u8; 256];
    for x in 0..256 {
        t[s[x] as usize] = x as u8;
    }
    t
}

fn rcon(i: usize) -> u8 {
    let mut r = 1u8;
    for _ in 1..i {
        r = gmul(r, 2);
    }
    r
}

fn expand_key(key: &[u8]) -> Vec<[u8; 16]> {
    let s = sbox();
    let nk = key.len() / 4;
    let nr = nk + 6;
    let mut w: Vec<[u8; 4]> = key.chunks(4).map(|c| [c[0], c[1], c[2], c[3]]).collect();
    for i in nk..4 * (nr + 1) {
        let mut t = w[i - 1];
        if i % nk == 0 {
            t = [
                s[t[1] as usize] ^ rcon(i / nk),
                s[t[2] as usize],
                s[t[3] as usize],
                s[t[0] as usize],
            ];
        } else if nk > 6 && i % nk == 4 {
            t = t.map(|b| s[b as usize]);
        }
        let p = w[i - nk];
        w.push([p[0] ^ t[0], p[1] ^ t[1], p[2] ^ t[2], p[3] ^ t[3]]);
    }
    w.chunks(4)
        .map(|c| {
            let mut rk = [0u8; 16];
            for (j, word) in c.iter().enumerate() {
                rk[4 * j..4 * j + 4].copy_from_slice(word);
            }
            rk
        })
        .collect()
}

fn xor16(a: &mut [u8; 16], b: &[u8; 16]) {
    for i in 0..16 {
        a[i] ^= b[i];
    }
}

fn aes_enc_ref(key: &[u8], block: [u8; 16]) -> [u8; 16] {
    let s = sbox();
    let rks = expand_key(key);
    let nr = rks.len() - 1;
    let mut st = block;
    xor16(&mut st, &rks[0]);
    for r in 1..=nr {
        st = st.map(|b| s[b as usize]);
        let mut sh = [0u8; 16];
        for c in 0..4 {
            for row in 0..4 {
                sh[row + 4 * c] = st[row + 4 * ((c + row) % 4)];
            }
        }
        st = sh;
        if r != nr {
            for c in 0..4 {
                let col = [st[4 * c], st[4 * c + 1], st[4 * c + 2], st[4 * c + 3]];
                for row in 0..4 {
                    st[4 * c + row] = gmul(col[row], 2)
                        ^ gmul(col[(row + 1) % 4], 3)
                        ^ col[(row + 2) % 4]
                        ^ col[(row + 3) % 4];
                }
            }
        }
        xor16(&mut st, &rks[r]);
    }
    st
}

fn aes_dec_ref(key: &[u8], block: [u8; 16]) -> [u8; 16] {
    let si = inv_sbox();
    let rks = expand_key(key);
    let nr = rks.len() - 1;
    let mut st = block;
    xor16(&mut st, &rks[nr]);
    for r in (0..nr).rev() {
        let mut sh = [0u8; 16];
        for c in 0..4 {
            for row in 0..4 {
                sh[row + 4 * ((c + row) % 4)] = st[row + 4 * c];
            }
        }
        st = sh.map(|b| si[b as usize]);
        xor16(&mut st, &rks[r]);
        if r != 0 {
            for c in 0..4 {
                let col = [st[4 * c], st[4 * c + 1], st[4 * c + 2], st[4 * c + 3]];
                for row in 0..4 {
                    st[4 * c + row] = gmul(col[row], 14)
                        ^ gmul(col[(row + 1) % 4], 11)
                        ^ gmul(col[(row + 2) % 4], 13)
                        ^ gmul(col[(row + 3) % 4], 9);
                }
            }
        }
    }
    st
}

#[test]
fn aes_tables_second_computation_matches_crate() {
    let s = sbox();
    // The two worked values FIPS 197 5.1.1 prints, as a check of the brute-force construction.
    assert_eq!(s[0x00], 0x63);
    assert_eq!(s[0x53], 0xed);
    assert_eq!(inv_sbox()[0xed], 0x53);
    assert_eq!(
        (1..=10).map(rcon).collect::<Vec<_>>(),
        [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]
    );
    let mut rng = Rng(0xae5_0000_0000_0001);
    for klen in [16usize, 24, 32] {
        for _ in 0..12 {
            let key = rng.bytes(klen);
            let pt: [u8; 16] = rng.bytes(16).try_into().unwrap();
            let aes = tlskit::aes::Aes::new(&key).unwrap();
            let mut b = pt;
            aes.encrypt_block(&mut b);
            assert_eq!(b, aes_enc_ref(&key, pt), "encrypt, key length {klen}");
            let mut d = pt;
            aes.decrypt_block(&mut d);
            assert_eq!(d, aes_dec_ref(&key, pt), "decrypt, key length {klen}");
        }
    }
    // Every S-box input is reached: all 256 byte values in the first round of one block each, both directions.
    let key = [7u8; 16];
    let aes = tlskit::aes::Aes::new(&key).unwrap();
    for x in 0..=255u8 {
        let pt = [x; 16];
        let mut b = pt;
        aes.encrypt_block(&mut b);
        assert_eq!(b, aes_enc_ref(&key, pt), "sbox input {x}");
        let mut d = pt;
        aes.decrypt_block(&mut d);
        assert_eq!(d, aes_dec_ref(&key, pt), "inverse sbox input {x}");
    }
}

// ------------------------------------------------------------------------------------ GHASH / GCM

/// The reduction constant from the field polynomial x^128 + x^7 + x^2 + x + 1: the bit string of its low terms, with
/// x^0 as the leftmost bit (SP 800-38D 6.3).
fn ghash_r() -> u128 {
    [0u32, 1, 2, 7].iter().map(|e| 1u128 << (127 - e)).sum()
}

fn gf128_mul(x: u128, y: u128) -> u128 {
    let (mut z, mut v) = (0u128, y);
    for i in 0..128 {
        if (x >> (127 - i)) & 1 == 1 {
            z ^= v;
        }
        let lsb = v & 1;
        v >>= 1;
        if lsb == 1 {
            v ^= ghash_r();
        }
    }
    z
}

fn gcm_ref(key: &[u8], nonce: &[u8; 12], aad: &[u8], pt: &[u8]) -> (Vec<u8>, [u8; 16]) {
    let h = u128::from_be_bytes(aes_enc_ref(key, [0; 16]));
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;
    let mut ct = vec![];
    for (i, chunk) in pt.chunks(16).enumerate() {
        let mut ctr = j0;
        let n = u32::from_be_bytes(ctr[12..].try_into().unwrap()).wrapping_add(1 + i as u32);
        ctr[12..].copy_from_slice(&n.to_be_bytes());
        let ks = aes_enc_ref(key, ctr);
        ct.extend(chunk.iter().zip(ks).map(|(a, b)| a ^ b));
    }
    let mut x = 0u128;
    let pad = |d: &[u8]| -> Vec<[u8; 16]> {
        d.chunks(16)
            .map(|c| {
                let mut b = [0u8; 16];
                b[..c.len()].copy_from_slice(c);
                b
            })
            .collect()
    };
    for b in pad(aad).into_iter().chain(pad(&ct)) {
        x = gf128_mul(x ^ u128::from_be_bytes(b), h);
    }
    x = gf128_mul(
        x ^ (((aad.len() as u128 * 8) << 64) | (ct.len() as u128 * 8)),
        h,
    );
    let ej = u128::from_be_bytes(aes_enc_ref(key, j0));
    (ct, (ej ^ x).to_be_bytes())
}

#[test]
fn ghash_polynomial_second_computation_matches_crate() {
    assert_eq!(ghash_r(), 0xe1 << 120);
    let mut rng = Rng(0x6c3_0000_0000_0001);
    for klen in [16usize, 32] {
        for (alen, plen) in [(0, 0), (0, 16), (13, 5), (16, 33), (40, 64), (7, 129)] {
            let key = rng.bytes(klen);
            let nonce: [u8; 12] = rng.bytes(12).try_into().unwrap();
            let aad = rng.bytes(alen);
            let pt = rng.bytes(plen);
            let (ct, tag) = gcm_ref(&key, &nonce, &aad, &pt);
            let mut data = pt.clone();
            let mut t = [0u8; 16];
            if klen == 16 {
                tlskit::gcm::Aes128Gcm::new(&key)
                    .unwrap()
                    .seal_detached(&nonce, &aad, &mut data, &mut t)
                    .unwrap();
            } else {
                tlskit::gcm::Aes256Gcm::new(&key)
                    .unwrap()
                    .seal_detached(&nonce, &aad, &mut data, &mut t)
                    .unwrap();
            }
            assert_eq!(data, ct, "ciphertext key {klen} aad {alen} pt {plen}");
            assert_eq!(t, tag, "tag key {klen} aad {alen} pt {plen}");
        }
    }
}

// ------------------------------------------------------------------------------------ ChaCha20 and Poly1305

fn chacha_block_ref(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let sigma = b"expand 32-byte k";
    let mut init = [0u32; 16];
    for i in 0..4 {
        init[i] = u32::from_le_bytes(sigma[4 * i..4 * i + 4].try_into().unwrap());
    }
    for i in 0..8 {
        init[4 + i] = u32::from_le_bytes(key[4 * i..4 * i + 4].try_into().unwrap());
    }
    init[12] = counter;
    for i in 0..3 {
        init[13 + i] = u32::from_le_bytes(nonce[4 * i..4 * i + 4].try_into().unwrap());
    }
    let mut s = init;
    let qr = |s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize| {
        s[a] = s[a].wrapping_add(s[b]);
        s[d] = (s[d] ^ s[a]).rotate_left(16);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] = (s[b] ^ s[c]).rotate_left(12);
        s[a] = s[a].wrapping_add(s[b]);
        s[d] = (s[d] ^ s[a]).rotate_left(8);
        s[c] = s[c].wrapping_add(s[d]);
        s[b] = (s[b] ^ s[c]).rotate_left(7);
    };
    for _ in 0..10 {
        for (a, b, c, d) in [
            (0, 4, 8, 12),
            (1, 5, 9, 13),
            (2, 6, 10, 14),
            (3, 7, 11, 15),
            (0, 5, 10, 15),
            (1, 6, 11, 12),
            (2, 7, 8, 13),
            (3, 4, 9, 14),
        ] {
            qr(&mut s, a, b, c, d);
        }
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[4 * i..4 * i + 4].copy_from_slice(&s[i].wrapping_add(init[i]).to_le_bytes());
    }
    out
}

fn poly1305_ref(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let p = Big::pow2(130).sub(&Big::from_u64(5));
    let mut rb: [u8; 16] = key[..16].try_into().unwrap();
    // RFC 8439 2.5: r[3], r[7], r[11], r[15] top four bits clear; r[4], r[8], r[12] bottom two bits clear.
    for i in [3, 7, 11, 15] {
        rb[i] &= 15;
    }
    for i in [4, 8, 12] {
        rb[i] &= 252;
    }
    let r = Big::le_bytes(&rb);
    let s = Big::le_bytes(&key[16..]);
    let mut acc = Big(vec![]);
    for chunk in msg.chunks(16) {
        let mut blk = chunk.to_vec();
        blk.push(1);
        acc = acc.add(&Big::le_bytes(&blk)).mul(&r);
        // reduce modulo 2^130 - 5 by folding, then one conditional subtraction
        while acc.bit_len() > 130 {
            acc = acc.low_bits(130).add(&acc.shr(130).mul(&Big::from_u64(5)));
        }
        if acc.cmp(&p) != Ordering::Less {
            acc = acc.sub(&p);
        }
    }
    acc.add(&s)
        .low_bits(128)
        .to_be(16)
        .into_iter()
        .rev()
        .collect::<Vec<u8>>()
        .try_into()
        .unwrap()
}

#[test]
fn chacha_and_poly1305_constants_second_computation_match_crate() {
    // The four constant words printed in RFC 8439 2.3 are the little-endian reading of the ASCII string.
    let words: Vec<u32> = b"expand 32-byte k"
        .chunks(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
        .collect();
    assert_eq!(words, [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]);
    assert_eq!(
        Big::pow2(130).sub(&Big::from_u64(5)),
        Big::hex("3fffffffffffffffffffffffffffffffb")
    );
    let mut rng = Rng(0xc4a_0000_0000_0001);
    for _ in 0..16 {
        let key: [u8; 32] = rng.bytes(32).try_into().unwrap();
        let nonce: [u8; 12] = rng.bytes(12).try_into().unwrap();
        let counter = rng.next() as u32;
        assert_eq!(
            tlskit::chacha::chacha20_block(&key, counter, &nonce),
            chacha_block_ref(&key, counter, &nonce)
        );
    }
    for len in [0usize, 1, 15, 16, 17, 33, 64, 100, 257] {
        for _ in 0..3 {
            let key: [u8; 32] = rng.bytes(32).try_into().unwrap();
            let msg = rng.bytes(len);
            assert_eq!(
                tlskit::chacha::poly1305(&key, &msg),
                poly1305_ref(&key, &msg),
                "poly1305 len {len}"
            );
        }
    }
    // Extreme limbs: all 0xff key and message drive the carries and the clamp.
    let key = [0xffu8; 32];
    for len in [16usize, 48, 160] {
        let msg = vec![0xffu8; len];
        assert_eq!(
            tlskit::chacha::poly1305(&key, &msg),
            poly1305_ref(&key, &msg),
            "poly1305 ff len {len}"
        );
    }
}

// ------------------------------------------------------------------------------------ RSA DigestInfo

fn der_len(n: usize) -> Vec<u8> {
    assert!(n < 128);
    vec![n as u8]
}

fn der_oid(arcs: &[u64]) -> Vec<u8> {
    let mut body = vec![];
    let mut vals = vec![arcs[0] * 40 + arcs[1]];
    vals.extend_from_slice(&arcs[2..]);
    for v in vals {
        let mut groups = vec![(v & 0x7f) as u8];
        let mut v = v >> 7;
        while v > 0 {
            groups.push((v & 0x7f) as u8 | 0x80);
            v >>= 7;
        }
        groups.reverse();
        body.extend(groups);
    }
    let mut out = vec![0x06];
    out.extend(der_len(body.len()));
    out.extend(body);
    out
}

/// DigestInfo with a zero digest, then the digest cut off.
fn digest_info_prefix_ref(oid: &[u64], hlen: usize) -> Vec<u8> {
    let mut alg = der_oid(oid);
    alg.extend([0x05, 0x00]);
    let mut alg_seq = vec![0x30];
    alg_seq.extend(der_len(alg.len()));
    alg_seq.extend(alg);
    let mut inner = alg_seq;
    inner.push(0x04);
    inner.extend(der_len(hlen));
    inner.extend(vec![0u8; hlen]);
    let mut t = vec![0x30];
    t.extend(der_len(inner.len()));
    t.extend(inner);
    t.truncate(t.len() - hlen);
    t
}

#[test]
fn rsa_digest_info_prefixes_second_computation_match_crate() {
    use tlskit::rsa::HashAlg;
    let cases: [(HashAlg, &[u64], usize); 4] = [
        (HashAlg::Sha1, &[1, 3, 14, 3, 2, 26], 20),
        (HashAlg::Sha256, &[2, 16, 840, 1, 101, 3, 4, 2, 1], 32),
        (HashAlg::Sha384, &[2, 16, 840, 1, 101, 3, 4, 2, 2], 48),
        (HashAlg::Sha512, &[2, 16, 840, 1, 101, 3, 4, 2, 3], 64),
    ];
    for (alg, oid, hlen) in cases {
        assert_eq!(alg.digest_len(), hlen);
        assert_eq!(
            alg.digest_info_prefix(),
            digest_info_prefix_ref(oid, hlen).as_slice(),
            "{alg:?}"
        );
    }
}

// ------------------------------------------------------------------------------------ DOWNGRD marker

#[test]
fn downgrade_markers_are_the_ascii_string() {
    let mut a = b"DOWNGRD".to_vec();
    a.push(1);
    assert_eq!(tlskit::tls12::DOWNGRADE_TLS12.to_vec(), a);
    a[7] = 0;
    assert_eq!(tlskit::tls12::DOWNGRADE_TLS11.to_vec(), a);
}

// ------------------------------------------------------------------------------------ curves

/// Prime by Fermat base 2 and 3 over the slow arithmetic (a sanity check, not a proof).
fn probably_prime(n: &Big) -> bool {
    let nb = n.to_b();
    let e = n.sub(&Big::from_u64(1)).to_b();
    [2u64, 3, 5].iter().all(|a| {
        let ab = Big::from_u64(*a).to_b();
        powmod(&ab, &e, &nb) == Big::from_u64(1).to_b()
    })
}

struct Curve {
    name: &'static str,
    len: usize,
    p: Big,
    tr: Big,
    n: Big,
    b: Big,
    gx: Big,
    gy: Big,
}

fn p256_params() -> Curve {
    // Formula for p from SP 800-186 3.2.1.3; the remaining hex values are typed from that section.
    let p = Big::pow2(256)
        .sub(&Big::pow2(224))
        .add(&Big::pow2(192))
        .add(&Big::pow2(96))
        .sub(&Big::from_u64(1));
    Curve {
        name: "P-256",
        len: 32,
        p,
        tr: Big::hex("43190553 58e8617b 0c46353d 039cdaaf"),
        n: Big::hex("ffffffff 00000000 ffffffff ffffffff bce6faad a7179e84 f3b9cac2 fc632551"),
        b: Big::hex("5ac635d8 aa3a93e7 b3ebbd55 769886bc 651d06b0 cc53b0f6 3bce3c3e 27d2604b"),
        gx: Big::hex("6b17d1f2 e12c4247 f8bce6e5 63a440f2 77037d81 2deb33a0 f4a13945 d898c296"),
        gy: Big::hex("4fe342e2 fe1a7f9b 8ee7eb4a 7c0f9e16 2bce3357 6b315ece cbb64068 37bf51f5"),
    }
}

fn p384_params() -> Curve {
    // SP 800-186 3.2.1.4.
    let p = Big::pow2(384)
        .sub(&Big::pow2(128))
        .sub(&Big::pow2(96))
        .add(&Big::pow2(32))
        .sub(&Big::from_u64(1));
    Curve {
        name: "P-384",
        len: 48,
        p,
        tr: Big::hex("389cb27e 0bc8d21f a7e5f24c b74f5885 1313e696 333ad68d"),
        n: Big::hex(
            "ffffffff ffffffff ffffffff ffffffff ffffffff ffffffff c7634d81 f4372ddf 581a0db2 48b0a77a ecec196a ccc52973",
        ),
        b: Big::hex(
            "b3312fa7 e23ee7e4 988e056b e3f82d19 181d9c6e fe814112 0314088f 5013875a c656398d 8a2ed19d 2a85c8ed d3ec2aef",
        ),
        gx: Big::hex(
            "aa87ca22 be8b0537 8eb1c71e f320ad74 6e1d3b62 8ba79b98 59f741e0 82542a38 5502f25d bf55296c 3a545e38 72760ab7",
        ),
        gy: Big::hex(
            "3617de4a 96262c6f 5d9e98bf 9292dc29 f8f41dbd 289a147c e9da3113 b5f0b8c0 0a60b1ce 1d7e819d 7a431d7c 90ea0e5f",
        ),
    }
}

impl Curve {
    fn ec(&self) -> Ec {
        Ec {
            p: self.p.to_b(),
            n: self.n.to_b(),
            b: self.b.to_b(),
            g: (self.gx.to_b(), self.gy.to_b()),
            len: self.len,
        }
    }

    /// Relations among the parameters that need no outside table: n = p + 1 - tr (cofactor 1), the Hasse bound
    /// tr^2 <= 4p, p and n probable primes, G on the curve y^2 = x^3 - 3x + b, and n*G the identity.
    fn check_internal(&self) {
        let one = Big::from_u64(1);
        assert_eq!(
            self.p.add(&one).sub(&self.tr),
            self.n,
            "{}: n = p + 1 - tr",
            self.name
        );
        assert!(
            self.tr.mul(&self.tr).cmp(&self.p.shl(2)) != Ordering::Greater,
            "{}: Hasse",
            self.name
        );
        assert_eq!(self.p.bit_len(), 8 * self.len);
        assert!(probably_prime(&self.p), "{}: p prime", self.name);
        assert!(probably_prime(&self.n), "{}: n prime", self.name);
        let ec = self.ec();
        // a = p - 3: the slow reference computes x^3 - 3x + b, so check it against p - 3 spelled out.
        let (x, y) = &ec.g;
        let a = self.p.sub(&Big::from_u64(3)).to_b();
        let rhs = addmod(
            &addmod(
                &mulmod(&mulmod(x, x, &ec.p), x, &ec.p),
                &mulmod(&a, x, &ec.p),
                &ec.p,
            ),
            &ec.b,
            &ec.p,
        );
        assert_eq!(
            mulmod(y, y, &ec.p),
            rhs,
            "{}: G on y^2 = x^3 + (p-3)x + b",
            self.name
        );
        assert!(ec.on_curve(x, y));
        assert_eq!(
            ec.mul_pt(&ec.n, &ec.g()),
            None,
            "{}: n*G is the identity",
            self.name
        );
        let nm1 = self.n.sub(&one).to_b();
        let last = ec.mul_pt(&nm1, &ec.g()).expect("(n-1)G");
        assert_eq!(last.0, *x, "{}: (n-1)G = -G", self.name);
        assert_ne!(last.1, *y);
    }
}

macro_rules! curve_vs_crate {
    ($fn_name:ident, $params:ident, $lib:ident, $ecdsa:ident, $seed:expr) => {
        #[test]
        fn $fn_name() {
            use tlskit::$lib as lib;
            let cv = $params();
            cv.check_internal();
            let ec = cv.ec();
            let len = cv.len;
            let mut rng = Rng($seed);
            let scalar = |rng: &mut Rng| {
                let mut s = rng.bytes(len);
                s[0] &= 0x7f; // below n, whose top byte is 0xff
                s[len - 1] |= 1;
                s
            };
            let (d1, d2) = (scalar(&mut rng), scalar(&mut rng));
            let (d1b, d2b) = (b_from_be(&d1), b_from_be(&d2));
            // public keys: crate d*G equals the slow reference
            let q1 = ec.mul_pt(&d1b, &ec.g());
            let q2 = ec.mul_pt(&d2b, &ec.g());
            let sk1 = lib::SecretKey::from_bytes(&d1).unwrap();
            assert_eq!(
                sk1.public_key().to_sec1_uncompressed().to_vec(),
                ec.encode(&q1),
                "{} public key",
                cv.name
            );
            // ECDH: crate d1 * (d2 G) equals the slow x coordinate
            let shared = ec.mul_pt(&d1b, &q2).unwrap().0;
            let pk2 = lib::PublicKey::from_sec1_uncompressed(&ec.encode(&q2))
                .expect("crate accepts a point on my curve");
            assert_eq!(
                lib::ecdh(&sk1, &pk2).unwrap().as_bytes().to_vec(),
                b_to_be(&shared, len),
                "{} ecdh",
                cv.name
            );
            // ECDSA with nonce d2: r = x(d2 G) mod n, s = d2^-1 (e + r d1) mod n, with my n
            let digest = rng.bytes(len);
            let e = {
                let e = b_from_be(&digest);
                if cmp(&e, &ec.n) != Ordering::Less {
                    sub(&e, &ec.n)
                } else {
                    e
                }
            };
            let r = {
                let x = q2.clone().unwrap().0;
                if cmp(&x, &ec.n) != Ordering::Less {
                    sub(&x, &ec.n)
                } else {
                    x
                }
            };
            let s = mulmod(
                &invmod(&d2b, &ec.n),
                &addmod(&e, &mulmod(&r, &d1b, &ec.n), &ec.n),
                &ec.n,
            );
            let mut sig = b_to_be(&r, len);
            sig.extend(b_to_be(&s, len));
            let got = tlskit::ecdsa::$ecdsa::sign_with_nonce(&sk1, &digest, &d2).unwrap();
            assert_eq!(got.to_vec(), sig, "{} ecdsa signature (order n)", cv.name);
            // boundaries of the scalar range follow my n
            assert!(
                lib::SecretKey::from_bytes(&cv.n.to_be(len)).is_err(),
                "{}: n is not a key",
                cv.name
            );
            assert!(
                lib::SecretKey::from_bytes(&cv.n.sub(&Big::from_u64(1)).to_be(len)).is_ok(),
                "{}: n-1 is a key",
                cv.name
            );
            // b: a point on y^2 = x^3 - 3x + (b+1) is not on the crate's curve. Both primes are 3 mod 4,
            // so a square root is rhs^((p+1)/4).
            let b1 = cv.b.add(&Big::from_u64(1)).to_b();
            let expo = cv.p.add(&Big::from_u64(1)).shr(2).to_b();
            let mut x = Big::from_u64(1).to_b();
            let wrong = loop {
                let x3 = mulmod(&mulmod(&x, &x, &ec.p), &x, &ec.p);
                let three_x = mulmod(&Big::from_u64(3).to_b(), &x, &ec.p);
                let rhs = addmod(&submod(&x3, &three_x, &ec.p), &b1, &ec.p);
                let y = powmod(&rhs, &expo, &ec.p);
                if mulmod(&y, &y, &ec.p) == rhs {
                    break (x, y);
                }
                x = add(&x, &Big::from_u64(1).to_b());
            };
            assert!(!ec.on_curve(&wrong.0, &wrong.1));
            let mut enc = vec![4u8];
            enc.extend(b_to_be(&wrong.0, len));
            enc.extend(b_to_be(&wrong.1, len));
            assert!(
                lib::PublicKey::from_sec1_uncompressed(&enc).is_err(),
                "{}: b+1 point rejected",
                cv.name
            );
            // and the genuine point with y changed is rejected too
            let mut bad = ec.encode(&q2);
            bad[1 + 2 * len - 1] ^= 1;
            assert!(
                lib::PublicKey::from_sec1_uncompressed(&bad).is_err(),
                "{}: off-curve rejected",
                cv.name
            );
        }
    };
}

curve_vs_crate!(p256_check, p256_params, p256, p256, 0x256_0000_0000_0001);
curve_vs_crate!(p384_check, p384_params, p384, p384, 0x384_0000_0000_0001);

// ------------------------------------------------------------------------------------ curve25519

fn to_b_le(k: &[u8; 32]) -> B {
    let mut r = *k;
    r.reverse();
    b_from_be(&r)
}

/// RFC 7748 5 ladder over the slow arithmetic, with p = 2^255 - 19 and a24 = (486662 - 2) / 4 computed here.
fn x25519_ref(k: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    let p = Big::pow2(255).sub(&Big::from_u64(19)).to_b();
    let a24 = Big::from_u64((486_662 - 2) / 4).to_b();
    assert_eq!(a24, Big::from_u64(121_665).to_b());
    let mut kc = *k;
    kc[0] &= 248;
    kc[31] &= 127;
    kc[31] |= 64;
    let mut ub = *u;
    ub[31] &= 127;
    let mut x1 = to_b_le(&ub);
    if cmp(&x1, &p) != Ordering::Less {
        x1 = sub(&x1, &p);
    }
    let one = Big::from_u64(1).to_b();
    let (mut x2, mut z2, mut x3, mut z3) = (one, [0u32; 14], x1, one);
    let mut swap = false;
    for t in (0..255).rev() {
        let kt = (kc[t / 8] >> (t % 8)) & 1 == 1;
        if swap != kt {
            std::mem::swap(&mut x2, &mut x3);
            std::mem::swap(&mut z2, &mut z3);
        }
        swap = kt;
        let a = addmod(&x2, &z2, &p);
        let aa = mulmod(&a, &a, &p);
        let bb_ = submod(&x2, &z2, &p);
        let bb = mulmod(&bb_, &bb_, &p);
        let e = submod(&aa, &bb, &p);
        let c = addmod(&x3, &z3, &p);
        let d = submod(&x3, &z3, &p);
        let da = mulmod(&d, &a, &p);
        let cb = mulmod(&c, &bb_, &p);
        let s = addmod(&da, &cb, &p);
        x3 = mulmod(&s, &s, &p);
        let df = submod(&da, &cb, &p);
        z3 = mulmod(&x1, &mulmod(&df, &df, &p), &p);
        x2 = mulmod(&aa, &bb, &p);
        z2 = mulmod(&e, &addmod(&aa, &mulmod(&a24, &e, &p), &p), &p);
    }
    if swap {
        std::mem::swap(&mut x2, &mut x3);
        std::mem::swap(&mut z2, &mut z3);
    }
    let pm2 = Big::pow2(255).sub(&Big::from_u64(21)).to_b();
    let out = mulmod(&x2, &powmod(&z2, &pm2, &p), &p);
    let mut be = b_to_be(&out, 32);
    be.reverse();
    be.try_into().unwrap()
}

#[test]
fn curve25519_parameters_second_computation_match_crate() {
    let p = Big::pow2(255).sub(&Big::from_u64(19));
    assert_eq!(
        p,
        Big::hex("7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffed")
    );
    assert!(probably_prime(&p));
    let mut rng = Rng(0x2551_9000_0000_0001);
    let mut nine = [0u8; 32];
    nine[0] = 9;
    assert_eq!(tlskit::x25519::BASEPOINT, nine);
    for round in 0..3 {
        let k: [u8; 32] = rng.bytes(32).try_into().unwrap();
        let mut u: [u8; 32] = rng.bytes(32).try_into().unwrap();
        if round == 0 {
            u = nine;
        }
        if round == 2 {
            // non-canonical u (>= p): 2^255 - 1 reduces to 18
            u = [0xff; 32];
        }
        assert_eq!(
            tlskit::x25519::x25519(&k, &u),
            x25519_ref(&k, &u),
            "x25519 round {round}"
        );
    }
}

// ------------------------------------------------------------------------------------ HelloRetryRequest random

/// The HelloRetryRequest `Random` is SHA-256 of the ASCII string "HelloRetryRequest". The crate's constant is
/// `pub(crate)`, so it is reached through the engine: `traces` drives the TLS 1.3 client with the RFC 8448 HRR flight,
/// whose ServerHello carries exactly this random, and the engine must take it as a retry request. Here the recomputed
/// value is pinned to the bytes in that published flight.
#[test]
fn hello_retry_request_random_second_computation() {
    let published = "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c";
    let got: String = sha256_ref(b"HelloRetryRequest", &iv32_256(), 8)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(got, published);
}

#[test]
fn p256_parameters_second_computation_match_crate() {
    p256_check();
}

#[test]
fn p384_parameters_second_computation_match_crate() {
    p384_check();
}
