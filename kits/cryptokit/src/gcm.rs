//! AES-GCM authenticated encryption (NIST SP 800-38D), as TLS uses it (the `AEAD_AES_128_GCM` and `AEAD_AES_256_GCM` of
//! RFC 5116 sections 5.1 and 5.2) and as `IPsec` and SRTP use it: any IV length and a tag of 4, 8 or 12 to 16 octets.
//!
//! # Limits enforced
//!
//! SP 800-38D section 5.2.1.1 bounds the plaintext at `2^39 - 256` bits, that is `2^36 - 32` bytes, and the AAD at
//! `2^64 - 1` bits. RFC 5116 section 5.1 states `P_MAX = 2^36 - 31`; this crate applies the tighter NIST figure.
//! The IV is any length from 1 byte (SP 800-38D section 5.2.1.1; 12 bytes, the length it recommends and the one all
//! the profiles above use, avoids a GHASH over the IV) and the tag any of [`TAG_LENS`]; a floor on either is a
//! [`crate::policy::Policy`], applied by `seal_detached_under_policy` and `open_detached_under_policy`. A shorter tag
//! is the leftmost octets of the full one, and a forger's chance per attempt is `2^-(8 * len)`: the caller chose it.
//! The specification contains no "all-zero" rejection rule that applies to this profile; the only failure
//! outcome of decryption is `FAIL` on a tag mismatch, here [`Error::Invalid`].
//!
//! # Side channels
//!
//! The AES layer is the bitsliced constant-time implementation of [`crate::aes`], run four counter blocks at a
//! time. GHASH multiplies in GF(2^128) with 64-bit carry-less products built from integer multiplications over
//! operands masked to every fourth bit (so the partial sums cannot carry into each other), as in `BearSSL`'s
//! `ghash_ctmul64`: Karatsuba over 64-bit halves, bit reversal for the high half, a fixed shift-and-xor reduction.
//! Multiplication instructions are assumed to take operand-independent time (true of the 64-bit multipliers of
//! current x86-64 and `AArch64` cores; not guaranteed by Rust). There is no table indexed by the hash subkey `H`,
//! no branch on key, data or tag bits. The tag comparison is constant time.
//! The nonce must never repeat under one key; this type cannot enforce it (SP 800-38D section 8).
//!
//! <!-- example: gcm rfc7714 16.1.1 -->
//! # Example
//!
//! AES-128-GCM sealing and opening in place, with the vector of RFC 7714 section 16.1.1 (an SRTP packet: the header is the
//! additional data). The tag is checked before any octet is decrypted, and a failure leaves the buffer as it was.
//!
//! ```
//! use cryptokit::aead::Aead;
//! use cryptokit::gcm::Aes128Gcm;
//! # fn hex(s: &str) -> Vec<u8> {
//! #     let digits: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
//! #     digits
//! #         .chunks(2)
//! #         .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
//! #         .collect()
//! # }
//!
//! let key = hex("000102030405060708090a0b0c0d0e0f");
//! let nonce = hex("51753c6580c2726f20718414");
//! let aad = hex("8040f17b8041f8d35501a0b2");
//! let plaintext = hex("47616c6c696120657374206f6d6e69732064697669736120696e207061727465732074726573");
//! let ciphertext = hex("f24de3a3fb34de6cacba861c9d7e4bcabe633bd50d294e6f42a5f47a51c7d19b36de3adf8833");
//! let tag = hex("899d7f27beb16a9152cf765ee4390cce");
//!
//! let gcm = Aes128Gcm::new(&key).unwrap();
//! let mut buf = plaintext.clone();
//! let mut got_tag = [0u8; 16];
//! gcm.seal_detached(&nonce, &aad, &mut buf, &mut got_tag).unwrap();
//! assert_eq!(buf, ciphertext);
//! assert_eq!(got_tag.to_vec(), tag);
//!
//! gcm.open_detached(&nonce, &aad, &mut buf, &tag).unwrap();
//! assert_eq!(buf, plaintext);
//!
//! // Any change to the data, the additional data or the tag is one error.
//! let mut forged = ciphertext.clone();
//! forged[0] ^= 1;
//! assert!(gcm.open_detached(&nonce, &aad, &mut forged, &tag).is_err());
//! ```
//!
//! The nonce must never repeat under one key; the type cannot enforce that (SP 800-38D section 8).

use crate::{aead::Aead, aes::Aes, blockcipher::BlockCipher, ct, error::Error};
use alloc::boxed::Box;

/// The GCM tag length used here.
pub const TAG_LEN: usize = 16;

/// The authentication tag lengths accepted, in bytes: SP 800-38D section 5.2.1.2 lists 128, 120, 112, 104 and 96 bits and,
/// "for certain applications", 64 and 32 (`IPsec` uses 8, 12 and 16 octets, RFC 4106 section 12; SRTP uses 4). A caller
/// that wants a floor sets [`crate::policy::Policy::aead_min_tag_len`] and uses [`Aes128Gcm::seal_detached_under_policy`].
pub const TAG_LENS: [usize; 7] = [4, 8, 12, 13, 14, 15, 16];

/// The longest IV, in bytes: SP 800-38D section 5.2.1.1 bounds it by `2^64 - 1` bits.
pub const MAX_IV_LEN: u64 = (1 << 61) - 1;
/// The GCM nonce (IV) length used here.
pub const NONCE_LEN: usize = 12;
/// Maximum plaintext length in bytes: `2^36 - 32` (SP 800-38D section 5.2.1.1).
pub const MAX_PLAINTEXT_LEN: u64 = (1 << 36) - 32;
/// Maximum AAD length in bytes (`2^64 - 1` bits, rounded down to whole bytes, never reachable by a slice).
pub const MAX_AAD_LEN: u64 = (1 << 61) - 1;

/// Bit classes `k, k + 4, ...` of a 128-bit value (the columns of a 4-way split product).
const CLASS: [u128; 4] = [
    0x1111_1111_1111_1111_1111_1111_1111_1111,
    0x2222_2222_2222_2222_2222_2222_2222_2222,
    0x4444_4444_4444_4444_4444_4444_4444_4444,
    0x8888_8888_8888_8888_8888_8888_8888_8888,
];

/// The same classes of a 64-bit value.
const CLASS64: [u64; 4] = [
    0x1111_1111_1111_1111,
    0x2222_2222_2222_2222,
    0x4444_4444_4444_4444,
    0x8888_8888_8888_8888,
];

/// The right operand of a carry-less product, prepared once. Its bits are split into the four classes `k mod 4`,
/// and the top bit of each class (bits 60 to 63) is set aside, so that every class has 15 bits and a column of the
/// integer product of two classes sums at most 15 terms: it fits its 4-bit field and cannot carry into the next
/// kept bit. The four set-aside bits are applied by masked shifts instead.
#[derive(Clone, Copy, Default)]
struct Operand {
    classes: [u64; 4],
    top: [u128; 4],
}

impl Operand {
    /// Prepares `y` in place: a returned value would leave a copy of the hash subkey behind.
    fn set(&mut self, y: u64) {
        for k in 0..4 {
            self.classes[k] = y & CLASS64[k] & !(0xf << 60);
            self.top[k] = 0u128.wrapping_sub(u128::from((y >> (60 + k)) & 1));
        }
    }

    fn wipe(&mut self) {
        self.classes = [0; 4];
        self.top = [0; 4];
        core::hint::black_box(&*self);
    }
}

/// The full 128-bit carry-less product of `x` and the prepared `y`: sixteen widening integer multiplications of
/// bit classes (a class of `x` times a class of `y` lands in the class that is the sum of the two, modulo 4), then
/// the four top bits of `y` by masked shifts. No branch and no index depends on the operands.
fn clmul(x: u64, y: &Operand) -> u128 {
    let xs = [
        x & CLASS64[0],
        x & CLASS64[1],
        x & CLASS64[2],
        x & CLASS64[3],
    ];
    let mut out = 0u128;
    for k in 0..4 {
        let mut z = 0u128;
        for i in 0..4 {
            z ^= u128::from(xs[i]) * u128::from(y.classes[(k + 4 - i) % 4]);
        }
        out |= z & CLASS[k];
    }
    for (t, mask) in (0u32..).zip(&y.top) {
        out ^= (u128::from(x) << (60 + t)) & mask;
    }
    out
}

/// The hash subkey prepared as the three right operands of the Karatsuba split.
#[derive(Clone, Copy, Default)]
pub(crate) struct HKey {
    b0: Operand,
    b1: Operand,
    bm: Operand,
}

/// Low and high 64-bit halves.
#[allow(clippy::cast_possible_truncation)] // the halves are the point
const fn halves(x: u128) -> (u64, u64) {
    (x as u64, (x >> 64) as u64)
}

impl HKey {
    /// Boxed, and filled in place, so that moving the cipher moves a pointer and leaves no copy of the hash
    /// subkey behind.
    pub(crate) fn new(h: u128) -> Box<Self> {
        let (b0, b1) = halves(h);
        let mut key = Box::<Self>::default();
        key.b0.set(b0);
        key.b1.set(b1);
        key.bm.set(b0 ^ b1);
        key
    }

    pub(crate) fn wipe(&mut self) {
        self.b0.wipe();
        self.b1.wipe();
        self.bm.wipe();
    }
}

/// Multiplication in GF(2^128) of a block `a` in the *reflected* representation (`u128::from_be_bytes` of the block,
/// then `reverse_bits`, so that the coefficient of `x^i` is bit `i`) by the prepared hash subkey: a carry-less
/// product, Karatsuba over 64-bit halves, and reduction modulo `x^128 + x^7 + x^2 + x + 1` (SP 800-38D section 6.3).
pub(crate) fn gf_mul(a: u128, h: &HKey) -> u128 {
    let (a0, a1) = halves(a);
    let lo = clmul(a0, &h.b0);
    let hi = clmul(a1, &h.b1);
    let mid = clmul(a0 ^ a1, &h.bm) ^ lo ^ hi;
    let p_lo = lo ^ (mid << 64);
    let p_hi = hi ^ (mid >> 64);
    // x^128 = x^7 + x^2 + x + 1: fold the high half in, then the few bits that overflowed.
    let fold = p_hi ^ (p_hi << 1) ^ (p_hi << 2) ^ (p_hi << 7);
    let over = (p_hi >> 127) ^ (p_hi >> 126) ^ (p_hi >> 121);
    p_lo ^ fold ^ over ^ (over << 1) ^ (over << 2) ^ (over << 7)
}

/// A block as the reflected field element.
fn to_field(block: u128) -> u128 {
    block.reverse_bits()
}

struct Ghash<'a> {
    h: &'a HKey,
    y: u128,
}

impl<'a> Ghash<'a> {
    const fn new(h: &'a HKey) -> Self {
        Self { h, y: 0 }
    }

    /// Absorbs `data`, zero-padded to a whole block at its end.
    fn update_padded(&mut self, data: &[u8]) {
        let mut blocks = data.chunks_exact(16);
        for chunk in &mut blocks {
            let mut block = [0u8; 16];
            block.copy_from_slice(chunk);
            self.y = gf_mul(self.y ^ to_field(u128::from_be_bytes(block)), self.h);
        }
        let rest = blocks.remainder();
        if !rest.is_empty() {
            let mut block = [0u8; 16];
            block[..rest.len()].copy_from_slice(rest);
            self.y = gf_mul(self.y ^ to_field(u128::from_be_bytes(block)), self.h);
        }
    }

    fn finish(mut self, aad_len: u64, ct_len: u64) -> u128 {
        let lens = (u128::from(aad_len) * 8) << 64 | (u128::from(ct_len) * 8);
        self.y = gf_mul(self.y ^ to_field(lens), self.h);
        let out = to_field(self.y);
        self.y = 0;
        core::hint::black_box(&self.y);
        out
    }
}

/// GCM over a block cipher of 16-octet blocks (AES, for the typed wrappers), shared by them and by [`GcmWith`].
struct Gcm<C: BlockCipher<Block = [u8; 16]> = Aes> {
    aes: C,
    h: Box<HKey>,
}

fn len_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

impl Gcm<Aes> {
    fn new(key: &[u8]) -> Result<Self, Error> {
        Ok(Self::from_cipher(Aes::new(key)?))
    }
}

impl<C: BlockCipher<Block = [u8; 16]>> Gcm<C> {
    fn from_cipher(aes: C) -> Self {
        let mut zero = [0u8; 16];
        aes.encrypt_block(&mut zero);
        let mut h = to_field(u128::from_be_bytes(zero));
        ct::zeroize(&mut zero);
        let key = HKey::new(h);
        h = 0;
        core::hint::black_box(&h);
        Self { aes, h: key }
    }

    fn check(nonce: &[u8], aad: &[u8], data: &[u8], tag_len: usize) -> Result<(), Error> {
        if nonce.is_empty() || len_u64(nonce.len()) > MAX_IV_LEN {
            return Err(Error::Invalid("GCM nonce must be 1 byte to 2^61 - 1 bytes"));
        }
        if !TAG_LENS.contains(&tag_len) {
            return Err(Error::Invalid("GCM tag must be 4, 8 or 12 to 16 bytes"));
        }
        if len_u64(data.len()) > MAX_PLAINTEXT_LEN {
            return Err(Error::TooLong("GCM plaintext"));
        }
        if len_u64(aad.len()) > MAX_AAD_LEN {
            return Err(Error::TooLong("GCM additional data"));
        }
        Ok(())
    }

    /// `GCTR` from the counter block after J0, i.e. starting at inc32(J0); eight blocks per AES pass. With
    /// `with_mask`, the block `E(K, J0)` that masks the tag rides in the first pass (the first group then carries
    /// seven data blocks), saving a pass; it is written to `mask`, which is otherwise untouched.
    fn ctr_xor(&self, j0: &[u8; 16], data: &mut [u8], with_mask: bool, mask: &mut [u8; 16]) {
        const GROUP: usize = 8;
        // `inc32` of `J0` is the first counter block of the data (SP 800-38D section 6.5); `J0` itself is the mask's.
        let base = u32::from_be_bytes([j0[12], j0[13], j0[14], j0[15]]);
        let mut ctr = if with_mask {
            base
        } else {
            base.wrapping_add(1)
        };
        let mut rest = data;
        let mut lead = usize::from(with_mask);
        loop {
            let take = rest.len().min((GROUP - lead) * 16);
            let (group, tail) = rest.split_at_mut(take);
            let mut blocks = [[0u8; 16]; GROUP];
            let n = lead + take.div_ceil(16);
            for block in &mut blocks[..n] {
                block[..12].copy_from_slice(&j0[..12]);
                block[12..].copy_from_slice(&ctr.to_be_bytes());
                ctr = ctr.wrapping_add(1);
            }
            self.aes.encrypt_blocks(&mut blocks[..n]);
            if lead == 1 {
                *mask = blocks[0];
            }
            for (d, k) in group.iter_mut().zip(blocks[lead..].iter().flatten()) {
                *d ^= k;
            }
            for block in &mut blocks {
                ct::zeroize(block);
            }
            rest = tail;
            lead = 0;
            if rest.is_empty() {
                return;
            }
        }
    }

    /// The tag over `aad` and `ct`, masked with `E(K, J0)`.
    fn tag_with(&self, mask: &[u8; 16], aad: &[u8], ct: &[u8]) -> [u8; 16] {
        let mut gh = Ghash::new(&self.h);
        gh.update_padded(aad);
        gh.update_padded(ct);
        let mut s = gh.finish(len_u64(aad.len()), len_u64(ct.len()));
        // XORed octet by octet, so that the mask is read where it is and never copied out as an integer.
        let mut tag = s.to_be_bytes();
        for (t, m) in tag.iter_mut().zip(mask) {
            *t ^= m;
        }
        s = 0;
        core::hint::black_box(&s);
        tag
    }

    /// `E(K, J0)` into `mask`, for a caller that verifies before it decrypts.
    fn j0_mask(&self, j0: &[u8; 16], mask: &mut [u8; 16]) {
        *mask = *j0;
        self.aes.encrypt_block(mask);
    }

    /// The pre-counter block `J0` (SP 800-38D section 7.1 step 2): `IV || 0^31 || 1` for the 96-bit IV, else
    /// `GHASH(IV || 0^(s+64) || [len(IV)]_64)`. It depends on the public IV and the secret hash subkey, so a caller
    /// wipes it when the IV is not 96 bits (for 96 bits it is the IV and a constant).
    fn j0(&self, nonce: &[u8]) -> [u8; 16] {
        if nonce.len() == NONCE_LEN {
            let mut j0 = [0u8; 16];
            j0[..12].copy_from_slice(nonce);
            j0[15] = 1;
            return j0;
        }
        let mut gh = Ghash::new(&self.h);
        gh.update_padded(nonce);
        gh.finish(0, len_u64(nonce.len())).to_be_bytes()
    }

    fn seal(&self, nonce: &[u8], aad: &[u8], data: &mut [u8], tag: &mut [u8]) -> Result<(), Error> {
        Self::check(nonce, aad, data, tag.len())?;
        let mut j0 = self.j0(nonce);
        // `E(K, J0)` with a published tag gives the GHASH output, and two of those give `H`.
        let mut mask = ct::Secret::new([0u8; 16]);
        self.ctr_xor(&j0, data, true, &mut mask);
        ct::zeroize(&mut j0);
        let full = self.tag_with(&mask, aad, data);
        // A shorter tag is the leftmost octets of the full one (SP 800-38D section 5.2.1.2).
        tag.copy_from_slice(&full[..tag.len()]);
        Ok(())
    }

    fn open(&self, nonce: &[u8], aad: &[u8], data: &mut [u8], tag: &[u8]) -> Result<(), Error> {
        Self::check(nonce, aad, data, tag.len())?;
        let mut j0 = self.j0(nonce);
        let mut mask = ct::Secret::new([0u8; 16]);
        self.j0_mask(&j0, &mut mask);
        let expected = ct::Secret::new(self.tag_with(&mask, aad, data));
        if !ct::eq(&expected[..tag.len()], tag) {
            ct::zeroize(&mut j0);
            return Err(Error::Invalid("authentication failed"));
        }
        drop(expected);
        self.ctr_xor(&j0, data, false, &mut mask);
        ct::zeroize(&mut j0);
        Ok(())
    }
}

impl<C: BlockCipher<Block = [u8; 16]>> Drop for Gcm<C> {
    fn drop(&mut self) {
        self.h.wipe();
    }
}

/// GCM over any block cipher with 16-octet blocks (Camellia, ARIA, SEED, Kuznyechik).
/// The cipher holds the key; the nonce and tag rules are those of the AES types (SP 800-38D section 5.2.1). The FIPS mode
/// refuses it unless the cipher is one it accepts (the check of [`BlockCipher::mode_gate`]) and then only decryption, as
/// for `Aes128Gcm`.
pub struct GcmWith<C: BlockCipher<Block = [u8; 16]>>(Gcm<C>);

impl<C: BlockCipher<Block = [u8; 16]>> core::fmt::Debug for GcmWith<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("GcmWith{ key: <redacted> }")
    }
}

impl<C: BlockCipher<Block = [u8; 16]>> GcmWith<C> {
    /// GCM over `cipher`, which holds the key. The hash subkey `H = E(K, 0^128)` is computed here.
    ///
    /// # Errors
    ///
    /// [`Error::Fips`] in the FIPS mode when the cipher is refused there.
    pub fn new(cipher: C) -> Result<Self, Error> {
        cipher.mode_gate(false)?;
        Ok(Self(Gcm::from_cipher(cipher)))
    }

    /// Encrypts `data` in place and writes the tag (any of [`TAG_LENS`] octets) to `tag`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a nonce or tag length GCM does not allow, [`Error::TooLong`] for an over-long input,
    /// [`Error::Fips`] when the FIPS mode refuses the cipher.
    pub fn seal_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &mut [u8],
    ) -> Result<(), Error> {
        self.0.aes.mode_gate(false)?;
        self.0.seal(nonce, aad, data, tag)
    }

    /// Verifies `tag` and only then decrypts `data` in place.
    ///
    /// # Errors
    ///
    /// As [`GcmWith::seal_detached`], and [`Error::Invalid`] for a tag that does not verify, with `data` unchanged.
    pub fn open_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        // GCM decrypts with the forward cipher only (`E(K, counter)`), so the direction gated is the encrypting one
        self.0.aes.mode_gate(false)?;
        self.0.open(nonce, aad, data, tag)
    }
}

macro_rules! gcm_type {
    ($(#[$doc:meta])* $name:ident, $key_len:expr) => {
        $(#[$doc])*
        pub struct $name(Gcm);

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!(stringify!($name), "{ key: <redacted> }"))
            }
        }

        impl $name {
            /// The key length in bytes.
            pub const KEY_LEN: usize = $key_len;

            /// Builds the cipher from `key`.
            ///
            /// # Errors
            ///
            /// [`Error::Invalid`] unless `key` has exactly [`Self::KEY_LEN`] bytes.
            pub fn new(key: &[u8]) -> Result<Self, Error> {
                #[cfg(feature = "fips-mode")]
                crate::fips::require(crate::fips::needs::AES_ENCRYPT)?;
                if key.len() != Self::KEY_LEN {
                    return Err(Error::Invalid("AEAD key length"));
                }
                Gcm::new(key).map(Self)
            }
        }

        impl $name {
            /// [`Aead::seal_detached`] after the rules of `policy`: AES-GCM allowed, the key length at least
            /// `aes_min_key_len` and the tag at least `aead_min_tag_len`. `tag` is any of [`TAG_LENS`] long.
            ///
            /// # Errors
            ///
            /// [`Error::Policy`] for a refusal; otherwise as [`Aead::seal_detached`].
            pub fn seal_detached_under_policy(
                &self,
                nonce: &[u8],
                aad: &[u8],
                data: &mut [u8],
                tag: &mut [u8],
                policy: &crate::policy::Policy,
            ) -> Result<(), Error> {
                self.check_policy(tag.len(), policy)?;
                self.seal_detached(nonce, aad, data, tag)
            }

            /// [`Aead::open_detached`] after the rules of `policy`; see [`Self::seal_detached_under_policy`].
            ///
            /// # Errors
            ///
            /// [`Error::Policy`] for a refusal; otherwise as [`Aead::open_detached`].
            pub fn open_detached_under_policy(
                &self,
                nonce: &[u8],
                aad: &[u8],
                data: &mut [u8],
                tag: &[u8],
                policy: &crate::policy::Policy,
            ) -> Result<(), Error> {
                self.check_policy(tag.len(), policy)?;
                self.open_detached(nonce, aad, data, tag)
            }

            fn check_policy(&self, tag_len: usize, policy: &crate::policy::Policy) -> Result<(), Error> {
                policy.check_alg(crate::policy::Alg::AesGcm)?;
                policy.check_aes_key(Self::KEY_LEN)?;
                policy.check_aead_tag(tag_len)
            }

            /// `seal_detached` without the gate of the FIPS mode, for that mode's own self-tests.
            pub(crate) fn seal_unchecked(
                &self,
                nonce: &[u8],
                aad: &[u8],
                data: &mut [u8],
                tag: &mut [u8],
            ) -> Result<(), Error> {
                self.0.seal(nonce, aad, data, tag)
            }

            /// `open_detached` without the gate of the FIPS mode, for that mode's own self-tests.
            pub(crate) fn open_unchecked(
                &self,
                nonce: &[u8],
                aad: &[u8],
                data: &mut [u8],
                tag: &[u8],
            ) -> Result<(), Error> {
                self.0.open(nonce, aad, data, tag)
            }
        }

        impl Aead for $name {
            fn key_len(&self) -> usize {
                Self::KEY_LEN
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
                crate::fips::restrict(false, "FIPS mode: AES-GCM encryption with a caller's nonce is not approved (IG C.H)")?;
                self.seal_unchecked(nonce, aad, data, tag)
            }
            fn open_detached(
                &self,
                nonce: &[u8],
                aad: &[u8],
                data: &mut [u8],
                tag: &[u8],
            ) -> Result<(), Error> {
                #[cfg(feature = "fips-mode")]
                crate::fips::require(crate::fips::needs::GCM_DECRYPT)?;
                #[cfg(feature = "fips-mode")]
                crate::fips::restrict(tag.len() == TAG_LEN, "FIPS mode: an AES-GCM tag is 128 bits here")?;
                self.open_unchecked(nonce, aad, data, tag)
            }
        }
    };
}

gcm_type!(
    /// AES-128-GCM (`AEAD_AES_128_GCM`).
    Aes128Gcm,
    16
);
gcm_type!(
    /// AES-192-GCM: the key size of RFC 4106 section 7 (ESP) and SP 800-38D that TLS does not register.
    Aes192Gcm,
    24
);
gcm_type!(
    /// AES-256-GCM (`AEAD_AES_256_GCM`).
    Aes256Gcm,
    32
);

/// GMAC (SP 800-38D section 5.2: "the resulting variant of GCM is called GMAC"; RFC 4543 section 2): GCM with a plaintext
/// of zero length, so that the only output is the tag over the additional data. It is the `AUTH_AES_GMAC` of `IKEv2`
/// and the `ENCR_NULL_AUTH_AES_GMAC` of ESP and AH (RFC 4543). The key is 16, 24 or 32 octets; the IV is any length from
/// 1 octet (`IPsec` uses the 12 octets of [`gmac_nonce`]); the tag is any of [`TAG_LENS`].
///
/// The nonce must never repeat under one key (RFC 4543 section 2); this type cannot enforce it.
pub struct Gmac(Gcm);

impl core::fmt::Debug for Gmac {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Gmac{ key: <redacted> }")
    }
}

/// The 12-octet nonce of RFC 4543 section 3.2: the 4-octet salt of the security association and the 8-octet IV of the
/// packet.
#[must_use]
pub fn gmac_nonce(salt: &[u8; 4], iv: &[u8; 8]) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..4].copy_from_slice(salt);
    nonce[4..].copy_from_slice(iv);
    nonce
}

impl Gmac {
    /// Builds the MAC from `key`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] unless `key` is 16, 24 or 32 octets.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::require(crate::fips::needs::AES_ENCRYPT)?;
        Gcm::new(key).map(Self)
    }

    /// Writes the tag over `aad` under `iv` to `tag`, which is any of [`TAG_LENS`] octets long.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for an empty IV or a tag length not in [`TAG_LENS`]; [`Error::TooLong`] for an over-long
    /// `aad`; [`Error::Fips`] in the FIPS mode, which does not let a caller choose the IV.
    pub fn compute(&self, iv: &[u8], aad: &[u8], tag: &mut [u8]) -> Result<(), Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            false,
            "FIPS mode: GMAC generation with a caller's IV is not approved (IG C.H)",
        )?;
        self.0.seal(iv, aad, &mut [], tag)
    }

    /// Checks `tag` over `aad` under `iv`, in constant time.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the tag does not match (or the lengths are wrong); [`Error::Fips`] in the FIPS mode when
    /// the self-test fails or the tag is not 128 bits.
    pub fn verify(&self, iv: &[u8], aad: &[u8], tag: &[u8]) -> Result<(), Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::require(crate::fips::needs::GCM_DECRYPT)?;
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            tag.len() == TAG_LEN,
            "FIPS mode: a GMAC tag is 128 bits here",
        )?;
        self.0.open(iv, aad, &mut [], tag)
    }

    /// [`Gmac::compute`] after the rules of `policy`: GMAC allowed, the key at least `aes_min_key_len` and the tag at
    /// least `aead_min_tag_len`.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`Gmac::compute`].
    pub fn compute_under_policy(
        &self,
        iv: &[u8],
        aad: &[u8],
        tag: &mut [u8],
        policy: &crate::policy::Policy,
    ) -> Result<(), Error> {
        self.check_policy(tag.len(), policy)?;
        self.compute(iv, aad, tag)
    }

    /// [`Gmac::verify`] after the rules of `policy`; see [`Gmac::compute_under_policy`].
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`Gmac::verify`].
    pub fn verify_under_policy(
        &self,
        iv: &[u8],
        aad: &[u8],
        tag: &[u8],
        policy: &crate::policy::Policy,
    ) -> Result<(), Error> {
        self.check_policy(tag.len(), policy)?;
        self.verify(iv, aad, tag)
    }

    fn check_policy(&self, tag_len: usize, policy: &crate::policy::Policy) -> Result<(), Error> {
        policy.check_alg(crate::policy::Alg::AesGmac)?;
        policy.check_aes_key(self.0.aes.key_len())?;
        policy.check_aead_tag(tag_len)
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    /// The recomputed tag (valid for the supplied data) is wiped after the comparison, on both outcomes, and the
    /// tag mask `E(K, J0)` on sealing and opening.
    #[test]
    fn open_wipes_the_expected_tag() {
        let g = Aes128Gcm::new(&[3u8; 16]).unwrap();
        let (nonce, mut data, mut tag) = ([1u8; 12], *b"some plaintext!!", [0u8; 16]);
        let before = ct::observe::nonzero_drops();
        g.seal_detached(&nonce, b"aad", &mut data, &mut tag)
            .unwrap();
        assert_eq!(ct::observe::nonzero_drops() - before, 1, "the mask");
        let mut bad = tag;
        bad[0] ^= 1;
        let before = ct::observe::nonzero_drops();
        assert!(
            g.open_detached(&nonce, b"aad", &mut data.clone(), &bad)
                .is_err()
        );
        assert_eq!(ct::observe::nonzero_drops() - before, 2);
        g.open_detached(&nonce, b"aad", &mut data, &tag).unwrap();
        assert_eq!(ct::observe::nonzero_drops() - before, 4);
        assert_eq!(&data, b"some plaintext!!");
    }

    #[test]
    fn gf_mul_identity_and_zero() {
        // The multiplicative identity (the polynomial 1) is the lowest bit of the reflected representation.
        let one = 1u128;
        let x = 0x0123_4567_89ab_cdef_fedc_ba98_7654_3210u128;
        assert_eq!(gf_mul(x, &HKey::new(one)), x);
        assert_eq!(gf_mul(one, &HKey::new(x)), x);
        assert_eq!(gf_mul(x, &HKey::new(0)), 0);
    }

    #[test]
    fn clmul_matches_shift_and_xor() {
        let vals = [
            0u64,
            1,
            u64::MAX,
            0x8000_0000_0000_0001,
            0xf000_0000_0000_0000,
            0x0123_4567_89ab_cdef,
            0xdead_beef_f00d_cafe,
        ];
        for &x in &vals {
            for &y in &vals {
                let mut want = 0u128;
                for i in 0..64 {
                    if (y >> i) & 1 == 1 {
                        want ^= u128::from(x) << i;
                    }
                }
                let mut operand = Operand::default();
                operand.set(y);
                assert_eq!(clmul(x, &operand), want, "{x:#x} * {y:#x}");
            }
        }
    }

    #[test]
    fn hash_key_wipe_zeroes() {
        let mut h = HKey::new(u128::MAX);
        h.wipe();
        for o in [&h.b0, &h.b1, &h.bm] {
            assert_eq!(o.classes, [0; 4]);
            assert_eq!(o.top, [0; 4]);
        }
    }
}
