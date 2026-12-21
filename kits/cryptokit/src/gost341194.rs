//! GOST R 34.11-94 (RFC 5831) with the parameter sets of RFC 4357 section 11.2: the 256-bit hash of DNSSEC algorithm 12
//! and DS digest type 3 (RFC 5933), of `HMAC_GOSTR3411` and `PRF_GOSTR3411` (RFC 4357 sections 3 and 4) and of the first
//! generation of the GOST certificates. It is built on GOST 28147-89 (`crate::gost28147`), whose eight substitutions are
//! the parameter of the hash.
//!
//! # Octet order
//!
//! RFC 5831 writes a 256-bit value as one big-endian number and numbers its bits from the right; a message and a digest
//! are octet strings, and the octet order that makes the RFC's examples come out is little-endian: the first octet of a
//! message is the least significant of the first block, and the digest is the printed `H` with its octets reversed
//! (the well-known `b1c466d3...` digest of the 32 octets `This is message, length=32 bytes` is the RFC's
//! `FAFF37A6 ... D366C4B1`, reversed). The vectors of section 7.3 are the evidence (`tests/gost341194.rs`).
//!
//! # Constant time
//!
//! The only table lookups are the cipher's, which scan their 16-entry tables (`crate::sbox`). The hash is slow: each
//! 256-bit block runs four 32-round encryptions and the 61-step shift-register mixing.
//!
//! # FIPS mode
//!
//! GOST R 34.11-94 is not approved: `finalize` panics in the FIPS mode, as Streebog's does.

#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::doc_markdown,
    clippy::similar_names,
    clippy::too_many_lines,
    reason = "the specification's own names (H, M, S, K, A, P, PSI, chi) and its 64-, 256-bit word splits"
)]

use crate::blockcipher::BlockCipher;
use crate::ct;
use crate::gost28147::{Gost28147, ParamSet};
use crate::hash::{Digest, Hash};
use crate::policy::{HashId, HashIdentity};

/// The block and the output size in octets: 256 bits.
const N: usize = 32;

type Word = [u8; N];

/// `C[3]` of RFC 5831 section 5.1 (`C[2]` and `C[4]` are zero) as the RFC writes it, most significant octet first:
/// `1^8||0^8||1^16||0^24||1^16||0^8||(0^8||1^8)^2||1^8||0^8||(0^8||1^8)^4||(1^8||0^8)^4`.
const C3_MSB_FIRST: Word = [
    0xFF, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0xFF, 0x00, 0xFF, 0xFF, 0x00,
    0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00, 0xFF, 0x00,
];

/// The same in the octet order of a message (least significant first).
const C3: Word = {
    let mut o = [0u8; N];
    let mut i = 0;
    while i < N {
        o[i] = C3_MSB_FIRST[N - 1 - i];
        i += 1;
    }
    o
};

fn xor(a: &Word, b: &Word) -> Word {
    let mut o = *a;
    for (x, y) in o.iter_mut().zip(b) {
        *x ^= y;
    }
    o
}

/// `A (X) = (x1 xor x2) || x4 || x3 || x2` (RFC 5831 section 5.1): `x1` is the least significant 64 bits.
fn a_fn(x: &Word) -> Word {
    let mut o = [0u8; N];
    o[..8].copy_from_slice(&x[8..16]);
    o[8..16].copy_from_slice(&x[16..24]);
    o[16..24].copy_from_slice(&x[24..32]);
    for i in 0..8 {
        o[24 + i] = x[i] ^ x[8 + i];
    }
    o
}

/// `P`: octet `xi[phi (j)]` of the input is octet `j` of the output, `phi (i + 1 + 4 (k - 1)) = 8 i + k`.
fn p_fn(x: &Word) -> Word {
    let mut o = [0u8; N];
    for i in 0..4 {
        for k in 1..=8 {
            o[i + 4 * (k - 1)] = x[8 * i + k - 1];
        }
    }
    o
}

/// `PSI`: shift the 16-bit words down one place and put `eta1 xor eta2 xor eta3 xor eta4 xor eta13 xor eta16` on top.
fn psi(x: &Word) -> Word {
    let w = |j: usize| u16::from_le_bytes([x[2 * j], x[2 * j + 1]]);
    let top = w(0) ^ w(1) ^ w(2) ^ w(3) ^ w(12) ^ w(15);
    let mut o = [0u8; N];
    o[..30].copy_from_slice(&x[2..]);
    o[30..].copy_from_slice(&top.to_le_bytes());
    o
}

fn psi_n(mut x: Word, n: usize) -> Word {
    for _ in 0..n {
        x = psi(&x);
    }
    x
}

/// `chi (M, H) = PSI^61 (H xor PSI (M xor PSI^12 (S)))` with the keys and the encryption of RFC 5831 sections 5.1 to 5.3.
fn chi(set: ParamSet, m: &Word, h: &Word) -> Word {
    // keys K[1]..K[4]
    let mut keys = [[0u8; N]; 4];
    let mut u = *h;
    let mut v = *m;
    keys[0] = p_fn(&xor(&u, &v));
    for (i, key) in keys.iter_mut().enumerate().skip(1) {
        u = a_fn(&u);
        if i == 2 {
            u = xor(&u, &C3);
        }
        v = a_fn(&a_fn(&v));
        *key = p_fn(&xor(&u, &v));
    }
    // s[i] = E (K[i], h[i]); S = s4 || s3 || s2 || s1
    let mut s = [0u8; N];
    for i in 0..4 {
        let c = Gost28147::from_octets(&keys[i], set);
        let mut b = [0u8; 8];
        b.copy_from_slice(&h[8 * i..8 * i + 8]);
        c.encrypt_block(&mut b);
        s[8 * i..8 * i + 8].copy_from_slice(&b);
        ct::zeroize(&mut b);
    }
    let out = psi_n(xor(h, &psi(&xor(m, &psi_n(s, 12)))), 61);
    ct::zeroize(&mut s);
    for k in &mut keys {
        ct::zeroize(k);
    }
    ct::zeroize(&mut u);
    ct::zeroize(&mut v);
    out
}

/// `a + b` modulo `2^256`, both little-endian.
fn add256(a: &mut Word, b: &Word) {
    let mut carry = 0u16;
    for (x, y) in a.iter_mut().zip(b) {
        let s = u16::from(*x) + u16::from(*y) + carry;
        *x = s as u8;
        carry = s >> 8;
    }
}

/// A streaming GOST R 34.11-94 state. `CRYPTO_PRO` selects the substitution: `false` the test set of RFC 5831 section 7
/// (RFC 4357 `id-GostR3411-94-TestParamSet`), `true` `id-GostR3411-94-CryptoProParamSet`. The initial value `H` is zero
/// for both (RFC 4357 section 11.2).
#[derive(Clone)]
pub struct Gost341194<const CRYPTO_PRO: bool> {
    h: Word,
    sigma: Word,
    /// `L` in bits, below `2^128` (the counter of octets times eight).
    len: u128,
    buf: Word,
    used: usize,
}

/// GOST R 34.11-94 with the test parameter set.
pub type Gost341194Test = Gost341194<false>;
/// GOST R 34.11-94 with the CryptoPro parameter set.
pub type Gost341194CryptoPro = Gost341194<true>;

impl<const CP: bool> Gost341194<CP> {
    const SET: ParamSet = if CP {
        ParamSet::Hash94CryptoPro
    } else {
        ParamSet::Hash94Test
    };

    fn compress(&mut self, m: &Word) {
        self.h = chi(Self::SET, m, &self.h);
        self.len += 256;
        add256(&mut self.sigma, m);
    }

    fn finish(&mut self) -> Digest {
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid("FIPS mode: GOST R 34.11-94 is not an approved hash");
        let used = self.used;
        let mut m = [0u8; N];
        m[..used].copy_from_slice(&self.buf[..used]);
        // step 2: the last block, padded with zeros on the high side (octets after the data)
        self.len += (used as u128) * 8;
        add256(&mut self.sigma, &m);
        self.h = chi(Self::SET, &m, &self.h);
        let mut l = [0u8; N];
        l[..16].copy_from_slice(&self.len.to_le_bytes());
        self.h = chi(Self::SET, &l, &self.h);
        let sigma = self.sigma;
        self.h = chi(Self::SET, &sigma, &self.h);
        let d = Digest::from_bytes(&self.h);
        ct::zeroize(&mut m);
        self.reset();
        d
    }

    fn reset(&mut self) {
        ct::zeroize(&mut self.h);
        ct::zeroize(&mut self.sigma);
        ct::zeroize(&mut self.buf);
        self.len = 0;
        self.used = 0;
    }
}

impl<const CP: bool> Hash for Gost341194<CP> {
    const BLOCK_LEN: usize = N;
    const OUTPUT_LEN: usize = N;
    const IDENTITY: HashIdentity = HashIdentity::Is(HashId::Gost341194);

    fn new() -> Self {
        Self {
            h: [0; N],
            sigma: [0; N],
            len: 0,
            buf: [0; N],
            used: 0,
        }
    }

    fn update(&mut self, data: &[u8]) {
        // A full buffer is compressed only when more data follows: the last block takes the padding path.
        for &b in data {
            if self.used == N {
                let m = self.buf;
                self.compress(&m);
                self.used = 0;
            }
            self.buf[self.used] = b;
            self.used += 1;
        }
    }

    fn finalize(mut self) -> Digest {
        self.finish()
    }

    fn finalize_reset(&mut self) -> Digest {
        self.finish()
    }
}

impl<const CP: bool> Drop for Gost341194<CP> {
    fn drop(&mut self) {
        ct::zeroize(&mut self.h);
        ct::zeroize(&mut self.sigma);
        ct::zeroize(&mut self.buf);
    }
}

/// GOST R 34.11-94 with the CryptoPro parameter set of `data`.
#[must_use]
pub fn gost341194_cryptopro(data: &[u8]) -> [u8; 32] {
    let d = Gost341194CryptoPro::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_bytes());
    out
}

/// GOST R 34.11-94 with the test parameter set of `data`.
#[must_use]
pub fn gost341194_test(data: &[u8]) -> [u8; 32] {
    let d = Gost341194Test::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_bytes());
    out
}
