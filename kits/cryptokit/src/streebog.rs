//! GOST R 34.11-2012 "Streebog" (RFC 6986), 256-bit and 512-bit: the hash of the GOST signatures, the VKO key
//! agreement, `HMAC_GOSTR3411_2012_*` (RFC 7836 section 4.1) and the GOST `IKEv2` and TLS suites.
//!
//! Read from RFC 6986 sections 5 to 9: the initial values (section 6.1), the substitution `Pi`, the byte permutation
//! `Tau`, the matrix of `L`, the twelve iteration constants (sections 6.2 to 6.5, generated from the served text by
//! `tools/gen_gost_constants.py` into `streebog_tables`), the transformations `S`, `P`, `L` (section 7), the round
//! function `g_N` and the cipher `E` (section 8) and the procedure of section 9 with the counter `N` and the checksum
//! `Sigma` (the RFC calls it EPSILON). The RFC writes a vector with its high-order octet first and numbers its octets
//! from the right; this code keeps a block as 64 octets with the low-order octet first, so a message is absorbed in
//! the order it is written and a digest is written out in the same order: the printed `H(M)` of RFC 6986 section 10 is
//! the digest reversed (the value `1b54d01a...` of the usual 512-bit test is that example read the other way).
//! The 256-bit digest is the upper half of the final 512-bit value (`MSB_256`, section 9 step 3.6).
//!
//! # Side channels
//!
//! The substitution is a table of 256 octets, and a table indexed by the data would be a cache channel when the data
//! is a key (HMAC absorbs the key block first). There is no secret-indexed table here: each of the 64 octets of a block
//! passes through the S-box by comparing it with every index and selecting with a mask, so the memory addresses and the
//! branches depend on the lengths only. `L` is 64 masked XORs of the rows of the matrix per 64-bit word. This is
//! slow (a few hundred cycles per input octet: see `docs/notes/gost.md`) and is the price of a hash that is safe to key.
//! Whether the compiler keeps that shape cannot be guaranteed from safe Rust (see [`crate::ct`]).
//!
//! Streebog is not approved by FIPS 140-3: the mode of this crate refuses it, as it refuses BLAKE2, and an
//! `hmac::Hmac` over it.

use crate::ct;
use crate::hash::{Digest, Hash};
use crate::policy::{HashId, HashIdentity};
use crate::streebog_tables::{A, C, PI, TAU};

/// The block size in octets.
const BLOCK: usize = 64;

/// A streaming Streebog state: `OUT` is the digest length in octets, 32 or 64.
#[derive(Clone)]
pub struct Streebog<const OUT: usize> {
    /// The chaining value `h`, as 64-bit words, low-order word first.
    h: [u64; 8],
    /// The counter `N` of bits absorbed.
    n: [u64; 8],
    /// The checksum `Sigma` of the blocks absorbed.
    sigma: [u64; 8],
    buf: [u8; BLOCK],
    used: usize,
}

/// GOST R 34.11-2012 with a 256-bit output.
pub type Streebog256 = Streebog<32>;
/// GOST R 34.11-2012 with a 512-bit output.
pub type Streebog512 = Streebog<64>;

/// `IV` of section 6.1: `0^512` for the 512-bit function and `(00000001)^64` for the 256-bit one.
const fn iv<const OUT: usize>() -> [u64; 8] {
    if OUT == 32 {
        [0x0101_0101_0101_0101; 8]
    } else {
        [0; 8]
    }
}

/// `x ^= y`, byte by byte.
fn xor64(x: &mut [u8; BLOCK], y: &[u8; BLOCK]) {
    for (a, b) in x.iter_mut().zip(y) {
        *a ^= b;
    }
}

/// The transformation `S` of section 7: every octet through `Pi`, with no index or branch on the octet.
fn s_layer(x: &mut [u8; BLOCK]) {
    let input = *x;
    let mut out = [0u8; BLOCK];
    for (i, &v) in PI.iter().enumerate() {
        let idx = u8::try_from(i).unwrap_or(0);
        for (o, &b) in out.iter_mut().zip(&input) {
            // 0xff when b == idx, else 0
            let eq = u8::try_from((u16::from(b ^ idx).wrapping_sub(1)) >> 8).unwrap_or(0);
            *o |= v & eq;
        }
    }
    *x = out;
    ct::zeroize(&mut out);
}

/// The transformation `P` of section 7: output octet `j` is input octet `Tau(j)`. The indices are constants.
fn p_layer(x: &mut [u8; BLOCK]) {
    let input = *x;
    for (o, &t) in x.iter_mut().zip(&TAU) {
        *o = input[t];
    }
    let mut input = input;
    ct::zeroize(&mut input);
}

/// The linear map `l` of section 6.4 on one 64-bit word: the XOR of the rows `A[63 - i]` for the set bits `i`.
fn l_word(w: u64) -> u64 {
    let mut c = 0u64;
    for (i, row) in A.iter().rev().enumerate() {
        let bit = (w >> i) & 1;
        c ^= row & bit.wrapping_neg();
    }
    c
}

/// The transformation `L` of section 7: `l` on each of the eight 64-bit words.
fn l_layer(x: &mut [u8; BLOCK]) {
    for chunk in x.chunks_exact_mut(8) {
        let mut w = [0u8; 8];
        w.copy_from_slice(chunk);
        let r = l_word(u64::from_le_bytes(w));
        chunk.copy_from_slice(&r.to_le_bytes());
        ct::zeroize(&mut w);
    }
}

/// `LPS`: `S`, then `P`, then `L` (the RFC's product of mappings applies the leftmost first).
fn lps(x: &mut [u8; BLOCK]) {
    s_layer(x);
    p_layer(x);
    l_layer(x);
}

fn to_bytes(w: &[u64; 8]) -> [u8; BLOCK] {
    let mut out = [0u8; BLOCK];
    for (o, w) in out.chunks_exact_mut(8).zip(w) {
        o.copy_from_slice(&w.to_le_bytes());
    }
    out
}

fn from_bytes(b: &[u8]) -> [u64; 8] {
    let mut out = [0u64; 8];
    for (w, c) in out.iter_mut().zip(b.chunks_exact(8)) {
        let mut a = [0u8; 8];
        a.copy_from_slice(c);
        *w = u64::from_le_bytes(a);
    }
    out
}

/// `E(K, m)` of section 8: twelve rounds of `X`, `LPS` with the key schedule `K[i] = LPS(K[i-1] xor C[i-1])`, and a
/// last `X[K[13]]`. The result replaces `m`.
fn e(k: &[u8; BLOCK], m: &mut [u8; BLOCK]) {
    let mut key = *k;
    for c in &C {
        xor64(m, &key);
        lps(m);
        xor64(&mut key, c);
        lps(&mut key);
    }
    xor64(m, &key);
    ct::zeroize(&mut key);
}

/// The round function `g_N(h, m) = E(LPS(h xor N), m) xor h xor m` of section 8, in place on `h`.
fn g(n: &[u64; 8], h: &mut [u64; 8], m: &[u64; 8]) {
    let mut hb = to_bytes(h);
    let mut k = to_bytes(&[
        h[0] ^ n[0],
        h[1] ^ n[1],
        h[2] ^ n[2],
        h[3] ^ n[3],
        h[4] ^ n[4],
        h[5] ^ n[5],
        h[6] ^ n[6],
        h[7] ^ n[7],
    ]);
    lps(&mut k);
    let mb = to_bytes(m);
    let mut st = mb;
    e(&k, &mut st);
    xor64(&mut st, &hb);
    xor64(&mut st, &mb);
    *h = from_bytes(&st);
    ct::zeroize(&mut hb);
    ct::zeroize(&mut k);
    ct::zeroize(&mut st);
}

/// `a + b` modulo `2^512`, in place on `a`.
fn add512(a: &mut [u64; 8], b: &[u64; 8]) {
    let mut carry = false;
    for (x, y) in a.iter_mut().zip(b) {
        let (s1, c1) = x.overflowing_add(*y);
        let (s2, c2) = s1.overflowing_add(u64::from(carry));
        *x = s2;
        carry = c1 | c2;
    }
}

impl<const OUT: usize> Streebog<OUT> {
    /// Absorb whole blocks (steps 2.1 to 2.7 of section 9).
    fn compress(&mut self, blocks: &[u8]) {
        for block in blocks.chunks_exact(BLOCK) {
            let mut m = from_bytes(block);
            g(&self.n, &mut self.h, &m);
            let mut bits = [0u64; 8];
            bits[0] = 512;
            add512(&mut self.n, &bits);
            add512(&mut self.sigma, &m);
            crate::ct::zeroize_u64(&mut m);
        }
    }

    /// Step 3 of section 9: pad the last block with a one bit after the message, compress, then fold in `N` and
    /// `Sigma`. Leaves the state wiped and fresh.
    fn finish(&mut self) -> Digest {
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid("FIPS mode: GOST R 34.11-2012 is not an approved hash");
        let used = self.used;
        let mut block = [0u8; BLOCK];
        block[..used].copy_from_slice(&self.buf[..used]);
        block[used] = 1;
        let mut m = from_bytes(&block);
        g(&self.n, &mut self.h, &m);
        let mut bits = [0u64; 8];
        bits[0] = (used as u64) * 8;
        add512(&mut self.n, &bits);
        add512(&mut self.sigma, &m);
        let zero = [0u64; 8];
        // copies of the chaining state: secret when Streebog keys an HMAC, so each is in a guard that wipes it
        let n = ct::Secret::new(self.n);
        g(&zero, &mut self.h, &n);
        let sigma = ct::Secret::new(self.sigma);
        g(&zero, &mut self.h, &sigma);
        let hb = ct::Secret::new(to_bytes(&self.h));
        let d = Digest::from_bytes(&hb[BLOCK - OUT..]);
        ct::zeroize(&mut block);
        crate::ct::zeroize_u64(&mut m);
        self.reset();
        d
    }

    /// Wipe the state and the buffer and put the initial value back.
    fn reset(&mut self) {
        crate::ct::zeroize_u64(&mut self.h);
        crate::ct::zeroize_u64(&mut self.n);
        crate::ct::zeroize_u64(&mut self.sigma);
        ct::zeroize(&mut self.buf);
        self.h = iv::<OUT>();
        self.used = 0;
    }
}

impl<const OUT: usize> Hash for Streebog<OUT> {
    const BLOCK_LEN: usize = BLOCK;
    const OUTPUT_LEN: usize = {
        assert!(
            OUT == 32 || OUT == 64,
            "GOST R 34.11-2012 has outputs of 256 and 512 bits"
        );
        OUT
    };
    const IDENTITY: HashIdentity = if OUT == 32 {
        HashIdentity::Is(HashId::Streebog256)
    } else {
        HashIdentity::Is(HashId::Streebog512)
    };

    fn new() -> Self {
        Self {
            h: iv::<OUT>(),
            n: [0; 8],
            sigma: [0; 8],
            buf: [0; BLOCK],
            used: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        if self.used > 0 {
            let take = (BLOCK - self.used).min(data.len());
            self.buf[self.used..self.used + take].copy_from_slice(&data[..take]);
            self.used += take;
            data = &data[take..];
            if self.used == BLOCK {
                let mut b = self.buf;
                self.compress(&b);
                ct::zeroize(&mut b);
                self.used = 0;
            }
        }
        let whole = data.len() - data.len() % BLOCK;
        if whole > 0 {
            self.compress(&data[..whole]);
            data = &data[whole..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.used = data.len();
        }
    }

    fn finalize(mut self) -> Digest {
        self.finish()
    }

    fn finalize_reset(&mut self) -> Digest {
        self.finish()
    }
}

impl<const OUT: usize> Drop for Streebog<OUT> {
    fn drop(&mut self) {
        crate::ct::zeroize_u64(&mut self.h);
        crate::ct::zeroize_u64(&mut self.n);
        crate::ct::zeroize_u64(&mut self.sigma);
        ct::zeroize(&mut self.buf);
    }
}

/// GOST R 34.11-2012 with a 256-bit output of `data`.
#[must_use]
pub fn streebog256(data: &[u8]) -> [u8; 32] {
    let d = Streebog256::digest(data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_bytes());
    out
}

/// GOST R 34.11-2012 with a 512-bit output of `data`.
#[must_use]
pub fn streebog512(data: &[u8]) -> [u8; 64] {
    let d = Streebog512::digest(data);
    let mut out = [0u8; 64];
    out.copy_from_slice(d.as_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The state a fresh hasher has and a finished one is put back to.
    fn is_fresh<const OUT: usize>(h: &Streebog<OUT>) -> bool {
        h.h == iv::<OUT>()
            && h.n == [0; 8]
            && h.sigma == [0; 8]
            && h.used == 0
            && h.buf.iter().all(|&b| b == 0)
    }

    /// The copies of the chaining state that `finish` makes (`N`, `Sigma` and the output bytes of `h`) are in guards that
    /// wipe them: three guards that held a non-zero value when they dropped. (They are secret when Streebog keys an
    /// HMAC.) A copy kept in a plain local would not count.
    #[test]
    fn finish_wipes_its_copies_of_the_state() {
        for out in [32usize, 64] {
            let before = ct::observe::nonzero_drops();
            if out == 32 {
                let mut h = Streebog256::new();
                h.update(b"abc");
                let _ = h.finalize();
            } else {
                let mut h = Streebog512::new();
                h.update(b"abc");
                let _ = h.finalize();
            }
            assert_eq!(ct::observe::nonzero_drops() - before, 3, "{out}");
        }
    }

    /// `finalize_reset` gives what `finalize` gives at lengths around the block boundary and leaves a fresh state.
    #[test]
    fn finalize_reset_wipes_the_hasher_in_place() {
        for len in [0usize, 1, 55, 63, 64, 65, 127, 128, 129, 200] {
            let data: alloc::vec::Vec<u8> = (0..len).map(|i| i.to_le_bytes()[0] ^ 0x3c).collect();
            let mut h = Streebog512::new();
            h.update(&data);
            let want = h.clone().finalize();
            assert_eq!(h.finalize_reset(), want, "{len}");
            assert!(is_fresh(&h), "{len}: state");
            assert_eq!(h.finalize_reset(), Streebog512::digest(b""), "{len}: reuse");
        }
    }

    /// Splitting the input any way gives the digest of the whole, at every length around a block.
    #[test]
    fn update_in_pieces_equals_one_update() {
        for len in [0usize, 1, 63, 64, 65, 127, 128, 129, 191, 192, 193] {
            let data: alloc::vec::Vec<u8> =
                (0..len).map(|i| (i * 7 + 3).to_le_bytes()[0]).collect();
            let whole = Streebog256::digest(&data);
            for cut in [0, 1, 7, 63, 64, 65, 100, 128] {
                let cut = cut.min(len);
                let mut h = Streebog256::new();
                h.update(&data[..cut]);
                h.update(&data[cut..]);
                assert_eq!(h.finalize(), whole, "{len} cut at {cut}");
            }
            let mut h = Streebog256::new();
            for b in &data {
                h.update(core::slice::from_ref(b));
            }
            assert_eq!(h.finalize(), whole, "{len} octet by octet");
        }
    }

    /// The S-box scan is the table.
    #[test]
    fn the_masked_s_layer_is_the_table() {
        let mut x = [0u8; BLOCK];
        for round in 0..4usize {
            for (i, b) in x.iter_mut().enumerate() {
                *b = u8::try_from((round * 64 + i) % 256).unwrap();
            }
            let want: alloc::vec::Vec<u8> = x.iter().map(|&b| PI[usize::from(b)]).collect();
            s_layer(&mut x);
            assert_eq!(&x[..], &want[..], "round {round}");
        }
    }

    /// The matrix product `l` is linear and maps the single bit `i` to the row `A[63 - i]`.
    #[test]
    fn l_is_the_matrix_product() {
        for i in 0..64usize {
            assert_eq!(l_word(1u64 << i), A[63 - i], "bit {i}");
        }
        let (a, b) = (0x0123_4567_89ab_cdef_u64, 0xfedc_ba98_7654_3210_u64);
        assert_eq!(l_word(a ^ b), l_word(a) ^ l_word(b));
        assert_eq!(l_word(0), 0);
    }
}
