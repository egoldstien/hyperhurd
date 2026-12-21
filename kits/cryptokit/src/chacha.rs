//! `ChaCha20`, Poly1305 and the `AEAD_CHACHA20_POLY1305` construction (RFC 8439).
//!
//! The nonce is 96 bits and the block counter 32 bits, as in RFC 8439 section 2.3. How TLS derives the per-record
//! nonce is the record layer's business; this module takes the finished 12 bytes.
//!
//! # Side channels
//!
//! `ChaCha20` uses only 32-bit add, rotate and XOR. Poly1305 uses 26-bit limbs with 64-bit products and a
//! masked final reduction. Neither has a secret-dependent branch or table index. The tag comparison is constant
//! time. The one-time Poly1305 key must never be reused, which the AEAD below guarantees by deriving it per nonce;
//! the nonce must not repeat under one key (RFC 8439 section 4).
//!
//! <!-- example: chacha rfc8439 2.8.2 -->
//! # Example
//!
//! ChaCha20-Poly1305 with the AEAD test vector of RFC 8439 section 2.8.2. The nonce is the 4-octet fixed part and the 8-octet
//! IV together. [`seal`](crate::aead::Aead::seal) appends the tag to the ciphertext, as a TLS record does.
//!
//! ```
//! use cryptokit::aead::Aead;
//! use cryptokit::chacha::ChaCha20Poly1305;
//! # fn hex(s: &str) -> Vec<u8> {
//! #     let digits: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
//! #     digits
//! #         .chunks(2)
//! #         .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
//! #         .collect()
//! # }
//!
//! let key = hex("808182838485868788898a8b8c8d8e8f 909192939495969798999a9b9c9d9e9f");
//! let nonce = hex("070000004041424344454647");
//! let aad = hex("50515253c0c1c2c3c4c5c6c7");
//! let plaintext = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
//! let sealed = hex("d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69\
//! da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad67594\
//! 5585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b61161ae10b594f09e26a7e902ecbd0600691");
//!
//! let aead = ChaCha20Poly1305::new(&key).unwrap();
//! let mut buf = plaintext.to_vec();
//! buf.extend_from_slice(&[0u8; 16]); // room for the tag
//! aead.seal(&nonce, &aad, &mut buf).unwrap();
//! assert_eq!(buf, sealed);
//!
//! let n = aead.open(&nonce, &aad, &mut buf).unwrap();
//! assert_eq!(&buf[..n], &plaintext[..]);
//! ```

use crate::ct::{self, Secret, Wipe};
use crate::{aead::Aead, error::Error};
use alloc::boxed::Box;

/// Key length of `ChaCha20` and of the AEAD.
pub const KEY_LEN: usize = 32;
/// Nonce length.
pub const NONCE_LEN: usize = 12;
/// Poly1305 tag length.
pub const TAG_LEN: usize = 16;
/// Maximum AEAD plaintext length: `(2^32 - 1) * 64` bytes (RFC 8439 section 2.8).
pub const MAX_PLAINTEXT_LEN: u64 = 274_877_906_880;

#[allow(clippy::many_single_char_names)] // a, b, c, d are the names RFC 8439 section 2.1 uses
pub(crate) fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

/// The `ChaCha` quarter round on four words (RFC 8439 section 2.1).
#[must_use]
#[allow(clippy::many_single_char_names)] // a, b, c, d are the names RFC 8439 section 2.1 uses
pub fn quarter_round_words(a: u32, b: u32, c: u32, d: u32) -> (u32, u32, u32, u32) {
    let mut s = [0u32; 16];
    s[0] = a;
    s[1] = b;
    s[2] = c;
    s[3] = d;
    quarter_round(&mut s, 0, 1, 2, 3);
    (s[0], s[1], s[2], s[3])
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

/// Writes the state into `s`, the caller's wiped buffer: a returned array would leave a copy of the key behind.
fn initial_state(key: &[u8; 32], counter: u32, nonce: &[u8; 12], s: &mut [u32; 16]) {
    s[0] = 0x6170_7865;
    s[1] = 0x3320_646e;
    s[2] = 0x7962_2d32;
    s[3] = 0x6b20_6574;
    for i in 0..8 {
        s[4 + i] = le32(&key[4 * i..]);
    }
    s[12] = counter;
    for i in 0..3 {
        s[13 + i] = le32(&nonce[4 * i..]);
    }
}

/// The 20-round `ChaCha` block function (RFC 8439 section 2.3): 64 bytes of keystream.
#[must_use]
pub fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    #[cfg(feature = "fips-mode")]
    crate::fips::forbid("FIPS mode: ChaCha20 and Poly1305 are not approved");
    let mut init = Secret::new([0u32; 16]);
    initial_state(key, counter, nonce, &mut init);
    let mut s = Secret::new([0u32; 16]);
    s.copy_from_slice(&*init);
    for _ in 0..10 {
        quarter_round(&mut s, 0, 4, 8, 12);
        quarter_round(&mut s, 1, 5, 9, 13);
        quarter_round(&mut s, 2, 6, 10, 14);
        quarter_round(&mut s, 3, 7, 11, 15);
        quarter_round(&mut s, 0, 5, 10, 15);
        quarter_round(&mut s, 1, 6, 11, 12);
        quarter_round(&mut s, 2, 7, 8, 13);
        quarter_round(&mut s, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        out[4 * i..4 * i + 4].copy_from_slice(&s[i].wrapping_add(init[i]).to_le_bytes());
    }
    out
}

/// Four independent 32-bit words, operated on together: each operation is four independent word operations, which
/// the compiler can issue as one 128-bit vector instruction. Plain safe integer code, constant time like the scalar
/// form.
#[derive(Clone, Copy)]
struct W4([u32; 4]);

impl Wipe for [W4; 16] {
    fn wipe(&mut self) {
        for w in self.iter_mut() {
            ct::zeroize_u32(&mut w.0);
        }
    }
    #[cfg(test)]
    fn is_zero(&self) -> bool {
        self.iter().all(|w| w.0 == [0; 4])
    }
}

impl W4 {
    #[inline]
    const fn splat(x: u32) -> Self {
        Self([x; 4])
    }
    #[inline]
    fn add(self, o: Self) -> Self {
        Self(core::array::from_fn(|i| self.0[i].wrapping_add(o.0[i])))
    }
    #[inline]
    fn xor_rotl(self, o: Self, n: u32) -> Self {
        Self(core::array::from_fn(|i| {
            (self.0[i] ^ o.0[i]).rotate_left(n)
        }))
    }
}

#[inline]
#[allow(clippy::many_single_char_names)] // a, b, c, d are the names RFC 8439 section 2.1 uses
fn quarter_round4(s: &mut [W4; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].add(s[b]);
    s[d] = s[d].xor_rotl(s[a], 16);
    s[c] = s[c].add(s[d]);
    s[b] = s[b].xor_rotl(s[c], 12);
    s[a] = s[a].add(s[b]);
    s[d] = s[d].xor_rotl(s[a], 8);
    s[c] = s[c].add(s[d]);
    s[b] = s[b].xor_rotl(s[c], 7);
}

/// Four consecutive keystream blocks (counters `counter` to `counter + 3`, wrapping) in 256 bytes: the block
/// function of [`chacha20_block`] with each state word held for the four blocks at once.
fn keystream4(init: &[u32; 16], counter: u32, out: &mut [u8; 256]) {
    let lanes = W4([
        counter,
        counter.wrapping_add(1),
        counter.wrapping_add(2),
        counter.wrapping_add(3),
    ]);
    let mut start = Secret::new([W4::splat(0); 16]);
    for (w, &x) in start.iter_mut().zip(init) {
        *w = W4::splat(x);
    }
    start[12] = lanes;
    let mut s = Secret::new([W4::splat(0); 16]);
    s.copy_from_slice(&*start);
    for _ in 0..10 {
        quarter_round4(&mut s, 0, 4, 8, 12);
        quarter_round4(&mut s, 1, 5, 9, 13);
        quarter_round4(&mut s, 2, 6, 10, 14);
        quarter_round4(&mut s, 3, 7, 11, 15);
        quarter_round4(&mut s, 0, 5, 10, 15);
        quarter_round4(&mut s, 1, 6, 11, 12);
        quarter_round4(&mut s, 2, 7, 8, 13);
        quarter_round4(&mut s, 3, 4, 9, 14);
    }
    for (i, (word, first)) in s.iter().zip(start.iter()).enumerate() {
        let sum = word.add(*first);
        for (j, v) in sum.0.iter().enumerate() {
            out[64 * j + 4 * i..64 * j + 4 * i + 4].copy_from_slice(&v.to_le_bytes());
        }
    }
}

/// XORs the `ChaCha20` keystream starting at block `counter` into `buf` (RFC 8439 section 2.4): encryption and
/// decryption are the same operation.
///
/// # Errors
///
/// [`Error::TooLong`] if the keystream would need a block counter beyond `2^32 - 1`; `buf` is then unchanged.
pub fn chacha20_xor(
    key: &[u8; 32],
    counter: u32,
    nonce: &[u8; 12],
    buf: &mut [u8],
) -> Result<(), Error> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(false, "FIPS mode: ChaCha20 and Poly1305 are not approved")?;
    let blocks = buf.len().div_ceil(64) as u64;
    if blocks > u64::from(u32::MAX) - u64::from(counter) + 1 {
        return Err(Error::TooLong("ChaCha20 block counter would wrap"));
    }
    let mut init = Secret::new([0u32; 16]);
    initial_state(key, counter, nonce, &mut init);
    let mut ctr = counter;
    let mut rest = buf;
    // Four blocks per call while more than two blocks remain, then single blocks.
    while rest.len() > 128 {
        let take = rest.len().min(256);
        let (chunk, tail) = rest.split_at_mut(take);
        let mut ks = [0u8; 256];
        keystream4(&init, ctr, &mut ks);
        for (b, k) in chunk.iter_mut().zip(&ks) {
            *b ^= k;
        }
        ct::zeroize(&mut ks);
        ctr = ctr.wrapping_add(4);
        rest = tail;
    }
    for chunk in rest.chunks_mut(64) {
        let mut ks = chacha20_block(key, ctr, nonce);
        for (b, k) in chunk.iter_mut().zip(&ks) {
            *b ^= k;
        }
        ct::zeroize(&mut ks);
        ctr = ctr.wrapping_add(1);
    }
    Ok(())
}

/// Incremental Poly1305 (RFC 8439 section 2.5), 26-bit limbs.
pub struct Poly1305 {
    r: [u32; 5],
    h: [u32; 5],
    pad: [u32; 4],
    buf: [u8; 16],
    fill: usize,
}

impl core::fmt::Debug for Poly1305 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Poly1305{ key: <redacted> }")
    }
}

impl Drop for Poly1305 {
    fn drop(&mut self) {
        self.r = [0; 5];
        self.h = [0; 5];
        self.pad = [0; 4];
        ct::zeroize(&mut self.buf);
        core::hint::black_box((&self.r, &self.h, &self.pad));
    }
}

impl Poly1305 {
    /// Starts a MAC under the 32-byte one-time `key` (`r` then `s`).
    #[must_use]
    pub fn new(key: &[u8; 32]) -> Self {
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid("FIPS mode: ChaCha20 and Poly1305 are not approved");
        let r = [
            le32(&key[0..]) & 0x03ff_ffff,
            (le32(&key[3..]) >> 2) & 0x03ff_ff03,
            (le32(&key[6..]) >> 4) & 0x03ff_c0ff,
            (le32(&key[9..]) >> 6) & 0x03f0_3fff,
            (le32(&key[12..]) >> 8) & 0x000f_ffff,
        ];
        let pad = [
            le32(&key[16..]),
            le32(&key[20..]),
            le32(&key[24..]),
            le32(&key[28..]),
        ];
        Self {
            r,
            h: [0; 5],
            pad,
            buf: [0; 16],
            fill: 0,
        }
    }

    fn block(&mut self, m: &[u8; 16], hibit: u32) {
        let [r0, r1, r2, r3, r4] = self.r.map(u64::from);
        let (s1, s2, s3, s4) = (r1 * 5, r2 * 5, r3 * 5, r4 * 5);
        let mask = 0x03ff_ffff;
        let h0 = self.h[0] + (le32(&m[0..]) & mask);
        let h1 = self.h[1] + ((le32(&m[3..]) >> 2) & mask);
        let h2 = self.h[2] + ((le32(&m[6..]) >> 4) & mask);
        let h3 = self.h[3] + ((le32(&m[9..]) >> 6) & mask);
        let h4 = self.h[4] + ((le32(&m[12..]) >> 8) | hibit);
        let [h0, h1, h2, h3, h4] = [h0, h1, h2, h3, h4].map(u64::from);

        let mut d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;
        let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;
        let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;
        let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;
        let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;

        let m26 = u64::from(mask);
        let mut c = d0 >> 26;
        d0 &= m26;
        d1 += c;
        c = d1 >> 26;
        d1 &= m26;
        d2 += c;
        c = d2 >> 26;
        d2 &= m26;
        d3 += c;
        c = d3 >> 26;
        d3 &= m26;
        d4 += c;
        c = d4 >> 26;
        d4 &= m26;
        d0 += c * 5;
        c = d0 >> 26;
        d0 &= m26;
        d1 += c;
        // Every limb is now below 2^27, so the narrowing below is exact.
        self.h = [d0, d1, d2, d3, d4].map(|v| u32::try_from(v).unwrap_or(0));
    }

    /// Absorbs `data`.
    pub fn update(&mut self, mut data: &[u8]) {
        if self.fill > 0 {
            let take = (16 - self.fill).min(data.len());
            self.buf[self.fill..self.fill + take].copy_from_slice(&data[..take]);
            self.fill += take;
            data = &data[take..];
            if self.fill < 16 {
                return;
            }
            let b = self.buf;
            self.block(&b, 1 << 24);
            self.fill = 0;
        }
        let mut chunks = data.chunks_exact(16);
        for c in &mut chunks {
            let mut b = [0u8; 16];
            b.copy_from_slice(c);
            self.block(&b, 1 << 24);
        }
        let rest = chunks.remainder();
        self.buf[..rest.len()].copy_from_slice(rest);
        self.fill = rest.len();
    }

    /// Absorbs `data` followed by zero bytes up to a multiple of 16 (the AEAD padding).
    fn update_padded(&mut self, data: &[u8]) {
        self.update(data);
        if self.fill > 0 {
            let zeros = [0u8; 16];
            let n = 16 - self.fill;
            self.update(&zeros[..n]);
        }
    }

    /// Finishes and returns the 16-byte tag.
    #[must_use]
    pub fn finalize(mut self) -> [u8; 16] {
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid("FIPS mode: ChaCha20 and Poly1305 are not approved");
        if self.fill > 0 {
            let mut b = [0u8; 16];
            b[..self.fill].copy_from_slice(&self.buf[..self.fill]);
            b[self.fill] = 1;
            self.block(&b, 0);
        }
        // The tag is public and is `h + s`, so `h`, its reduction and its words give away `s`: all are wiped.
        let mut acc = Secret::new(self.h);
        let m26 = 0x03ff_ffffu32;
        let mut c = acc[1] >> 26;
        acc[1] &= m26;
        acc[2] += c;
        c = acc[2] >> 26;
        acc[2] &= m26;
        acc[3] += c;
        c = acc[3] >> 26;
        acc[3] &= m26;
        acc[4] += c;
        c = acc[4] >> 26;
        acc[4] &= m26;
        acc[0] += c * 5;
        c = acc[0] >> 26;
        acc[0] &= m26;
        acc[1] += c;

        // sub = h + 5 - 2^130; keep sub if h >= 2^130 - 5, in constant time.
        let mut sub = Secret::new([0u32; 5]);
        c = 5;
        for i in 0..4 {
            sub[i] = acc[i] + c;
            c = sub[i] >> 26;
            sub[i] &= m26;
        }
        sub[4] = acc[4].wrapping_add(c).wrapping_sub(1 << 26);
        let keep_g = core::hint::black_box((sub[4] >> 31).wrapping_sub(1)); // all ones when no borrow
        let keep_h = !keep_g;
        for i in 0..5 {
            acc[i] = (acc[i] & keep_h) | (sub[i] & keep_g);
        }

        // Repack to four 32-bit words (truncation intended) and add s modulo 2^128.
        let mut words = Secret::new([0u32; 4]);
        words[0] = acc[0] | (acc[1] << 26);
        words[1] = (acc[1] >> 6) | (acc[2] << 20);
        words[2] = (acc[2] >> 12) | (acc[3] << 14);
        words[3] = (acc[3] >> 18) | (acc[4] << 8);
        let mut f = 0u64;
        let mut out = [0u8; 16];
        for ((o, &word), &pad) in out.chunks_exact_mut(4).zip(words.iter()).zip(&self.pad) {
            f = u64::from(word) + u64::from(pad) + (f >> 32);
            o.copy_from_slice(&f.to_le_bytes()[..4]);
        }
        out
    }
}

/// One-shot Poly1305.
#[must_use]
pub fn poly1305(key: &[u8; 32], msg: &[u8]) -> [u8; 16] {
    let mut p = Poly1305::new(key);
    p.update(msg);
    p.finalize()
}

/// The Poly1305 one-time key for a `ChaCha20` key and nonce: the first 32 bytes of block 0
/// (RFC 8439 section 2.6).
#[must_use]
pub fn poly1305_key_gen(key: &[u8; 32], nonce: &[u8; 12]) -> [u8; 32] {
    #[cfg(feature = "fips-mode")]
    crate::fips::forbid("FIPS mode: ChaCha20 and Poly1305 are not approved");
    let mut block = chacha20_block(key, 0, nonce);
    let mut out = [0u8; 32];
    out.copy_from_slice(&block[..32]);
    ct::zeroize(&mut block);
    out
}

/// `AEAD_CHACHA20_POLY1305` (RFC 8439 section 2.8), 12-byte nonce, 16-byte tag.
pub struct ChaCha20Poly1305 {
    /// Boxed so that moving the cipher moves a pointer and leaves no copy of the key behind.
    key: Box<[u8; 32]>,
}

impl core::fmt::Debug for ChaCha20Poly1305 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ChaCha20Poly1305{ key: <redacted> }")
    }
}

impl Drop for ChaCha20Poly1305 {
    fn drop(&mut self) {
        ct::zeroize(&mut *self.key);
    }
}

impl ChaCha20Poly1305 {
    /// The key length in bytes.
    pub const KEY_LEN: usize = KEY_LEN;

    /// Builds the AEAD from a 32-byte key.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] unless `key` has exactly 32 bytes.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, "FIPS mode: ChaCha20 and Poly1305 are not approved")?;
        let key: &[u8; 32] = key
            .try_into()
            .map_err(|_| Error::Invalid("AEAD key length"))?;
        // Copied straight to the heap.
        let mut boxed = Box::new([0u8; 32]);
        boxed.copy_from_slice(key);
        Ok(Self { key: boxed })
    }

    fn tag(&self, nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> [u8; 16] {
        let mut otk = poly1305_key_gen(&self.key, nonce);
        let mut mac = Poly1305::new(&otk);
        ct::zeroize(&mut otk);
        mac.update_padded(aad);
        mac.update_padded(ct);
        mac.update(&(aad.len() as u64).to_le_bytes());
        mac.update(&(ct.len() as u64).to_le_bytes());
        mac.finalize()
    }

    fn check<'a>(nonce: &'a [u8], data: &[u8], tag_len: usize) -> Result<&'a [u8; 12], Error> {
        let nonce: &[u8; 12] = nonce
            .try_into()
            .map_err(|_| Error::Invalid("ChaCha20-Poly1305 nonce must be 12 bytes"))?;
        if tag_len != TAG_LEN {
            return Err(Error::Invalid("ChaCha20-Poly1305 tag must be 16 bytes"));
        }
        if u64::try_from(data.len()).unwrap_or(u64::MAX) > MAX_PLAINTEXT_LEN {
            return Err(Error::TooLong("ChaCha20-Poly1305 plaintext"));
        }
        Ok(nonce)
    }
}

impl Aead for ChaCha20Poly1305 {
    fn key_len(&self) -> usize {
        KEY_LEN
    }
    fn nonce_len(&self) -> usize {
        NONCE_LEN
    }
    fn tag_len(&self) -> usize {
        TAG_LEN
    }

    fn seal_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &mut [u8],
    ) -> Result<(), Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, "FIPS mode: ChaCha20 and Poly1305 are not approved")?;
        let nonce = Self::check(nonce, data, tag.len())?;
        chacha20_xor(&self.key, 1, nonce, data)?;
        tag.copy_from_slice(&self.tag(nonce, aad, data));
        Ok(())
    }

    fn open_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, "FIPS mode: ChaCha20 and Poly1305 are not approved")?;
        let nonce = Self::check(nonce, data, tag.len())?;
        let expected = ct::Secret::new(self.tag(nonce, aad, data));
        if !ct::eq(&*expected, tag) {
            return Err(Error::Invalid("authentication failed"));
        }
        drop(expected);
        chacha20_xor(&self.key, 1, nonce, data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The recomputed tag (valid for the supplied data) is wiped after the comparison, on both outcomes, as are
    /// the states of the block function that hold the key.
    /// The four-block path wipes its two states of splatted key words.
    #[test]
    fn the_four_block_path_wipes_its_states() {
        let mut buf = [0u8; 256];
        let before = ct::observe::nonzero_drops();
        chacha20_xor(&[9u8; 32], 1, &[2u8; 12], &mut buf).unwrap();
        // The initial state, then the starting and working states of `keystream4`.
        assert_eq!(ct::observe::nonzero_drops() - before, 3);
    }

    /// The last accumulator `h` is the tag minus the second half of the one-time key, so it, the reduction of it and
    /// its repacking into words are wiped.
    #[test]
    fn finalize_wipes_the_final_accumulator() {
        let mut p = Poly1305::new(&[0x42; 32]);
        p.update(b"a message of some length");
        let before = ct::observe::nonzero_drops();
        let _ = p.finalize();
        assert_eq!(ct::observe::nonzero_drops() - before, 3);
    }

    #[test]
    fn open_wipes_the_expected_tag() {
        let c = ChaCha20Poly1305::new(&[9u8; 32]).unwrap();
        let (nonce, mut data, mut tag) = ([2u8; 12], *b"some plaintext!!", [0u8; 16]);
        c.seal_detached(&nonce, b"aad", &mut data, &mut tag)
            .unwrap();
        let mut bad = tag;
        bad[15] ^= 0x80;
        let before = ct::observe::nonzero_drops();
        assert!(
            c.open_detached(&nonce, b"aad", &mut data.clone(), &bad)
                .is_err()
        );
        // The one-time key's block (initial and working state), Poly1305's three final buffers and the expected tag.
        assert_eq!(ct::observe::nonzero_drops() - before, 6);
        c.open_detached(&nonce, b"aad", &mut data, &tag).unwrap();
        // The same six again, then decryption: the initial state and one block's two states.
        assert_eq!(ct::observe::nonzero_drops() - before, 15);
        assert_eq!(&data, b"some plaintext!!");
    }
}
