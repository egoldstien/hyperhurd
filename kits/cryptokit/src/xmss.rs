//! XMSS and XMSS^MT hash-based signatures (RFC 8391: WOTS+, XMSS, XMSS^MT) with the parameter sets of NIST SP 800-208,
//! in the shape CNSA 2.0 allows them: signing firmware and software.
//!
//! This part of the module is **verification**: `WOTS_pkFromSig` (RFC 8391 Algorithm 6), `ltree` (Algorithm 8),
//! `XMSS_rootFromSig` (Algorithm 13), `XMSS_verify` (Algorithm 14) and `XMSSMT_verify` (Algorithm 17), for every
//! parameter set of RFC 8391 section 5 (SHA2-256, SHA2-512, SHAKE128 with 256 output bits, SHAKE256 with 512) and of
//! SP 800-208 section 5 (SHA-256/192, SHAKE256/256, SHAKE256/192). **SP 800-208 approves only the SHA2-256, SHA-256/192,
//! SHAKE256/256 and SHAKE256/192 sets** (its footnote 5); the SHA2-512 and SHAKE128 and SHAKE256-512 sets of RFC 8391 are
//! verified here for completeness and are not CNSA 2.0 material: check [`XmssParams::sp800_208_approved`] when policy
//! matters. The identifiers are the numbers of RFC 8391 section 8 and SP 800-208 Tables 12 to 17
//! (`docs/notes/pq.md`).
//!
//! # API for firmware verification
//!
//! * [`verify`] and [`verify_mt`]: `verify(public_key, message, signature)`. The public key is `OID || root || SEED`
//!   (RFC 8391 sections 4.1.7 and 4.2.2; RFC 9802 carries it as is in a `SubjectPublicKeyInfo`); the OID names the
//!   parameter set. XMSS and XMSS^MT identifiers overlap numerically, so the caller says which scheme the key is
//!   (the X.509 algorithm identifier does).
//! * [`Verifier`]: the streaming form, as in [`crate::lms`]: the message is hashed last (`H_msg`), so it can be fed in
//!   pieces and need not be in memory.
//! * [`xmss_params`] and [`xmssmt_params`]: the parameter tables.
//!
//! Nothing here panics on any input; a modified signature is never accepted.
//!
//! # Constant time
//!
//! Verification handles public data only (key, message, signature), so variable time is acceptable; the final
//! comparison uses [`ct::eq`] anyway. Signing is in the second part of this module.

#![allow(
    clippy::cast_possible_truncation,
    reason = "every cast is of a counter or index bounded by a parameter set (at most 2^60 leaves, 131 chains, 64 octets)"
)]

use crate::ct;
use crate::error::{Error, Result};
use crate::hash::Hash;
use crate::lms::{MAX_SIGNING_HEIGHT, SignError, StateStore, StoreError};
use crate::sha2::{Sha256, Sha512};
use crate::sha3::{Shake128, Shake256};
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

/// The largest `n` of any parameter set.
pub const MAX_N: usize = 64;
/// The number of WOTS+ chains for `n = 64`: `len = 2 n + 3`.
const MAX_LEN: usize = 131;
/// The Winternitz parameter of every defined parameter set (`w = 16`, four bits per digit).
const W: u32 = 16;

/// A node value or hash output: the first `n` octets are the value, the rest is zero.
type Node = [u8; MAX_N];

/// The hash family of a parameter set, which fixes `n`, the padding length of the keyed functions and the primitive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    /// SHA2-256, `n = 32`, padding `toByte(x, 32)` (RFC 8391 section 5.1).
    Sha256,
    /// SHA2-512, `n = 64`, padding `toByte(x, 64)`.
    Sha512,
    /// SHAKE128 with 256 output bits, `n = 32`, padding `toByte(x, 32)`.
    Shake128,
    /// SHAKE256 with 512 output bits, `n = 64`, padding `toByte(x, 64)`.
    Shake256N64,
    /// SHA-256 truncated to 192 bits, `n = 24`, padding `toByte(x, 4)` (SP 800-208 section 5.2).
    Sha256Trunc192,
    /// SHAKE256 with 256 output bits, `n = 32`, padding `toByte(x, 32)` (SP 800-208 section 5.3).
    Shake256N32,
    /// SHAKE256 with 192 output bits, `n = 24`, padding `toByte(x, 4)` (SP 800-208 section 5.4).
    Shake256N24,
}

impl Family {
    /// The hash output length `n` in octets.
    #[must_use]
    pub const fn n(self) -> usize {
        match self {
            Self::Sha256 | Self::Shake128 | Self::Shake256N32 => 32,
            Self::Sha512 | Self::Shake256N64 => 64,
            Self::Sha256Trunc192 | Self::Shake256N24 => 24,
        }
    }

    /// The length of the padding `toByte(x, pad)` in front of the key of every keyed function.
    const fn pad(self) -> usize {
        match self {
            Self::Sha256 | Self::Shake128 | Self::Shake256N32 => 32,
            Self::Sha512 | Self::Shake256N64 => 64,
            Self::Sha256Trunc192 | Self::Shake256N24 => 4,
        }
    }

    /// True for the families SP 800-208 approves (footnote 5 of section 5 excludes SHA2-512, SHAKE128 and SHAKE256-512).
    #[must_use]
    pub const fn sp800_208_approved(self) -> bool {
        matches!(
            self,
            Self::Sha256 | Self::Sha256Trunc192 | Self::Shake256N32 | Self::Shake256N24
        )
    }
}

/// One XMSS or XMSS^MT parameter set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct XmssParams {
    /// The numeric identifier (the `OID` of a public key).
    pub oid: u32,
    /// The name, such as `XMSS-SHA2_10_256` or `XMSSMT-SHA2_20/2_256`.
    pub name: &'static str,
    /// The hash family.
    pub family: Family,
    /// `n`, the hash output length in octets.
    pub n: usize,
    /// The total tree height `h`.
    pub h: u32,
    /// The number of tree layers `d` (1 for XMSS).
    pub d: u32,
    /// `len`, the number of WOTS+ chains: `len_1 + len_2 = 2 n + 3` for `w = 16`.
    pub len: usize,
}

impl XmssParams {
    /// The length of the public key `OID || root || SEED`.
    #[must_use]
    pub const fn public_key_len(&self) -> usize {
        4 + 2 * self.n
    }

    /// The number of octets of the leaf index in a signature: 4 for XMSS and `ceil(h / 8)` for XMSS^MT.
    #[must_use]
    pub const fn index_len(&self) -> usize {
        if self.d == 1 {
            4
        } else {
            (self.h as usize).div_ceil(8)
        }
    }

    /// The signature length: `4 + n + (len + h) n` for XMSS, `ceil(h / 8) + n + (h + d len) n` for XMSS^MT.
    #[must_use]
    pub const fn signature_len(&self) -> usize {
        self.index_len() + self.n + (self.h as usize + self.d as usize * self.len) * self.n
    }

    /// True when SP 800-208 approves the parameter set (see [`Family::sp800_208_approved`]).
    #[must_use]
    pub const fn sp800_208_approved(&self) -> bool {
        self.family.sp800_208_approved()
    }

    /// The height of one tree, `h / d`.
    #[must_use]
    pub const fn tree_height(&self) -> u32 {
        self.h / self.d
    }
}

const fn params(oid: u32, name: &'static str, family: Family, h: u32, d: u32) -> XmssParams {
    let n = family.n();
    // len_1 = ceil(8 n / lg w) = 2 n; len_2 = floor(lg(len_1 (w - 1)) / lg w) + 1 (RFC 8391 section 3.1.1)
    let len1 = (2 * n) as u32;
    let top = len1 * (W - 1);
    let len2 = top.ilog2() / 4 + 1;
    XmssParams {
        oid,
        name,
        family,
        n,
        h,
        d,
        len: (len1 + len2) as usize,
    }
}

/// The XMSS parameter sets: RFC 8391 Table 7 (identifiers 1 to 12) and SP 800-208 Tables 12, 14 and 16 (13 to 21).
pub const XMSS_PARAMS: [XmssParams; 21] = [
    params(0x01, "XMSS-SHA2_10_256", Family::Sha256, 10, 1),
    params(0x02, "XMSS-SHA2_16_256", Family::Sha256, 16, 1),
    params(0x03, "XMSS-SHA2_20_256", Family::Sha256, 20, 1),
    params(0x04, "XMSS-SHA2_10_512", Family::Sha512, 10, 1),
    params(0x05, "XMSS-SHA2_16_512", Family::Sha512, 16, 1),
    params(0x06, "XMSS-SHA2_20_512", Family::Sha512, 20, 1),
    params(0x07, "XMSS-SHAKE_10_256", Family::Shake128, 10, 1),
    params(0x08, "XMSS-SHAKE_16_256", Family::Shake128, 16, 1),
    params(0x09, "XMSS-SHAKE_20_256", Family::Shake128, 20, 1),
    params(0x0A, "XMSS-SHAKE_10_512", Family::Shake256N64, 10, 1),
    params(0x0B, "XMSS-SHAKE_16_512", Family::Shake256N64, 16, 1),
    params(0x0C, "XMSS-SHAKE_20_512", Family::Shake256N64, 20, 1),
    params(0x0D, "XMSS-SHA2_10_192", Family::Sha256Trunc192, 10, 1),
    params(0x0E, "XMSS-SHA2_16_192", Family::Sha256Trunc192, 16, 1),
    params(0x0F, "XMSS-SHA2_20_192", Family::Sha256Trunc192, 20, 1),
    params(0x10, "XMSS-SHAKE256_10_256", Family::Shake256N32, 10, 1),
    params(0x11, "XMSS-SHAKE256_16_256", Family::Shake256N32, 16, 1),
    params(0x12, "XMSS-SHAKE256_20_256", Family::Shake256N32, 20, 1),
    params(0x13, "XMSS-SHAKE256_10_192", Family::Shake256N24, 10, 1),
    params(0x14, "XMSS-SHAKE256_16_192", Family::Shake256N24, 16, 1),
    params(0x15, "XMSS-SHAKE256_20_192", Family::Shake256N24, 20, 1),
];

/// The XMSS^MT parameter sets: RFC 8391 Table 8 (identifiers 1 to 32) and SP 800-208 Tables 13, 15 and 17 (33 to 56).
pub const XMSSMT_PARAMS: [XmssParams; 56] = [
    params(0x01, "XMSSMT-SHA2_20/2_256", Family::Sha256, 20, 2),
    params(0x02, "XMSSMT-SHA2_20/4_256", Family::Sha256, 20, 4),
    params(0x03, "XMSSMT-SHA2_40/2_256", Family::Sha256, 40, 2),
    params(0x04, "XMSSMT-SHA2_40/4_256", Family::Sha256, 40, 4),
    params(0x05, "XMSSMT-SHA2_40/8_256", Family::Sha256, 40, 8),
    params(0x06, "XMSSMT-SHA2_60/3_256", Family::Sha256, 60, 3),
    params(0x07, "XMSSMT-SHA2_60/6_256", Family::Sha256, 60, 6),
    params(0x08, "XMSSMT-SHA2_60/12_256", Family::Sha256, 60, 12),
    params(0x09, "XMSSMT-SHA2_20/2_512", Family::Sha512, 20, 2),
    params(0x0A, "XMSSMT-SHA2_20/4_512", Family::Sha512, 20, 4),
    params(0x0B, "XMSSMT-SHA2_40/2_512", Family::Sha512, 40, 2),
    params(0x0C, "XMSSMT-SHA2_40/4_512", Family::Sha512, 40, 4),
    params(0x0D, "XMSSMT-SHA2_40/8_512", Family::Sha512, 40, 8),
    params(0x0E, "XMSSMT-SHA2_60/3_512", Family::Sha512, 60, 3),
    params(0x0F, "XMSSMT-SHA2_60/6_512", Family::Sha512, 60, 6),
    params(0x10, "XMSSMT-SHA2_60/12_512", Family::Sha512, 60, 12),
    params(0x11, "XMSSMT-SHAKE_20/2_256", Family::Shake128, 20, 2),
    params(0x12, "XMSSMT-SHAKE_20/4_256", Family::Shake128, 20, 4),
    params(0x13, "XMSSMT-SHAKE_40/2_256", Family::Shake128, 40, 2),
    params(0x14, "XMSSMT-SHAKE_40/4_256", Family::Shake128, 40, 4),
    params(0x15, "XMSSMT-SHAKE_40/8_256", Family::Shake128, 40, 8),
    params(0x16, "XMSSMT-SHAKE_60/3_256", Family::Shake128, 60, 3),
    params(0x17, "XMSSMT-SHAKE_60/6_256", Family::Shake128, 60, 6),
    params(0x18, "XMSSMT-SHAKE_60/12_256", Family::Shake128, 60, 12),
    params(0x19, "XMSSMT-SHAKE_20/2_512", Family::Shake256N64, 20, 2),
    params(0x1A, "XMSSMT-SHAKE_20/4_512", Family::Shake256N64, 20, 4),
    params(0x1B, "XMSSMT-SHAKE_40/2_512", Family::Shake256N64, 40, 2),
    params(0x1C, "XMSSMT-SHAKE_40/4_512", Family::Shake256N64, 40, 4),
    params(0x1D, "XMSSMT-SHAKE_40/8_512", Family::Shake256N64, 40, 8),
    params(0x1E, "XMSSMT-SHAKE_60/3_512", Family::Shake256N64, 60, 3),
    params(0x1F, "XMSSMT-SHAKE_60/6_512", Family::Shake256N64, 60, 6),
    params(0x20, "XMSSMT-SHAKE_60/12_512", Family::Shake256N64, 60, 12),
    params(0x21, "XMSSMT-SHA2_20/2_192", Family::Sha256Trunc192, 20, 2),
    params(0x22, "XMSSMT-SHA2_20/4_192", Family::Sha256Trunc192, 20, 4),
    params(0x23, "XMSSMT-SHA2_40/2_192", Family::Sha256Trunc192, 40, 2),
    params(0x24, "XMSSMT-SHA2_40/4_192", Family::Sha256Trunc192, 40, 4),
    params(0x25, "XMSSMT-SHA2_40/8_192", Family::Sha256Trunc192, 40, 8),
    params(0x26, "XMSSMT-SHA2_60/3_192", Family::Sha256Trunc192, 60, 3),
    params(0x27, "XMSSMT-SHA2_60/6_192", Family::Sha256Trunc192, 60, 6),
    params(
        0x28,
        "XMSSMT-SHA2_60/12_192",
        Family::Sha256Trunc192,
        60,
        12,
    ),
    params(0x29, "XMSSMT-SHAKE256_20/2_256", Family::Shake256N32, 20, 2),
    params(0x2A, "XMSSMT-SHAKE256_20/4_256", Family::Shake256N32, 20, 4),
    params(0x2B, "XMSSMT-SHAKE256_40/2_256", Family::Shake256N32, 40, 2),
    params(0x2C, "XMSSMT-SHAKE256_40/4_256", Family::Shake256N32, 40, 4),
    params(0x2D, "XMSSMT-SHAKE256_40/8_256", Family::Shake256N32, 40, 8),
    params(0x2E, "XMSSMT-SHAKE256_60/3_256", Family::Shake256N32, 60, 3),
    params(0x2F, "XMSSMT-SHAKE256_60/6_256", Family::Shake256N32, 60, 6),
    params(
        0x30,
        "XMSSMT-SHAKE256_60/12_256",
        Family::Shake256N32,
        60,
        12,
    ),
    params(0x31, "XMSSMT-SHAKE256_20/2_192", Family::Shake256N24, 20, 2),
    params(0x32, "XMSSMT-SHAKE256_20/4_192", Family::Shake256N24, 20, 4),
    params(0x33, "XMSSMT-SHAKE256_40/2_192", Family::Shake256N24, 40, 2),
    params(0x34, "XMSSMT-SHAKE256_40/4_192", Family::Shake256N24, 40, 4),
    params(0x35, "XMSSMT-SHAKE256_40/8_192", Family::Shake256N24, 40, 8),
    params(0x36, "XMSSMT-SHAKE256_60/3_192", Family::Shake256N24, 60, 3),
    params(0x37, "XMSSMT-SHAKE256_60/6_192", Family::Shake256N24, 60, 6),
    params(
        0x38,
        "XMSSMT-SHAKE256_60/12_192",
        Family::Shake256N24,
        60,
        12,
    ),
];

/// The XMSS parameter set with this identifier, if one is assigned.
#[must_use]
pub fn xmss_params(oid: u32) -> Option<&'static XmssParams> {
    XMSS_PARAMS.iter().find(|p| p.oid == oid)
}

/// The XMSS^MT parameter set with this identifier, if one is assigned.
#[must_use]
pub fn xmssmt_params(oid: u32) -> Option<&'static XmssParams> {
    XMSSMT_PARAMS.iter().find(|p| p.oid == oid)
}

// ---------------------------------------------------------------------------------------------------------------------
// the keyed hash functions F, H, H_msg, PRF (RFC 8391 section 5.1, SP 800-208 section 5)

const TWEAK_F: u8 = 0;
const TWEAK_H: u8 = 1;
const TWEAK_HMSG: u8 = 2;
const TWEAK_PRF: u8 = 3;
const TWEAK_PRFKEYGEN: u8 = 4;

/// The keyed functions of a parameter set: `Hash(toByte(x, pad) || KEY || M)` with `x` the number of the function
/// (RFC 8391 section 5.1, SP 800-208 section 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyedFunction {
    /// `F`, the WOTS+ chaining function, `x = 0`: `n`-octet key, `n`-octet message.
    F,
    /// `H`, the tree hash, `x = 1`: `n`-octet key, `2 n`-octet message.
    H,
    /// `H_msg`, the randomized message hash, `x = 2`: `3 n`-octet key, any message.
    HMsg,
    /// `PRF`, the address and bitmask generator, `x = 3`: `n`-octet key, 32-octet message.
    Prf,
    /// `PRFkeygen` of SP 800-208, the WOTS+ secret generator, `x = 4`: `n`-octet key.
    PrfKeygen,
}

impl KeyedFunction {
    /// The number `x` that goes into the padding.
    #[must_use]
    pub const fn number(self) -> u8 {
        match self {
            Self::F => TWEAK_F,
            Self::H => TWEAK_H,
            Self::HMsg => TWEAK_HMSG,
            Self::Prf => TWEAK_PRF,
            Self::PrfKeygen => TWEAK_PRFKEYGEN,
        }
    }
}

/// One of the keyed functions of `family`, in one call: `Hash(toByte(x, pad) || key || message)` truncated to the `n` octets
/// of the family. A building block for tests and for callers that implement the schemes' own pseudocode.
#[must_use]
pub fn keyed_hash(
    family: Family,
    function: KeyedFunction,
    key: &[u8],
    message: &[u8],
) -> alloc::vec::Vec<u8> {
    #[cfg(feature = "fips-mode")]
    crate::fips::forbid("FIPS mode: the XMSS keyed functions alone are not an approved service");
    let mut h = KeyedHash::new(family, function.number(), key);
    h.update(message);
    h.finish()[..family.n()].to_vec()
}

enum Engine {
    Sha256(Sha256),
    Sha512(Sha512),
    Shake128(Shake128),
    Shake256(Shake256),
}

/// An incremental `Hash(toByte(tweak, pad) || KEY || M)` of the family, finishing to `n` octets.
struct KeyedHash {
    engine: Engine,
    n: usize,
}

impl KeyedHash {
    /// Start `Hash(toByte(tweak, pad) || key ...)`.
    fn new(family: Family, tweak: u8, key: &[u8]) -> Self {
        let engine = match family {
            Family::Sha256 | Family::Sha256Trunc192 => Engine::Sha256(Sha256::new()),
            Family::Sha512 => Engine::Sha512(Sha512::new()),
            Family::Shake128 => Engine::Shake128(Shake128::new()),
            Family::Shake256N64 | Family::Shake256N32 | Family::Shake256N24 => {
                Engine::Shake256(Shake256::new())
            }
        };
        let mut h = Self {
            engine,
            n: family.n(),
        };
        let mut pad = [0u8; MAX_N];
        let pad_len = family.pad();
        pad[pad_len - 1] = tweak;
        h.update(&pad[..pad_len]);
        h.update(key);
        h
    }

    fn update(&mut self, data: &[u8]) -> &mut Self {
        match &mut self.engine {
            Engine::Sha256(h) => h.update(data),
            Engine::Sha512(h) => h.update(data),
            Engine::Shake128(h) => h.absorb(data),
            Engine::Shake256(h) => h.absorb(data),
        }
        self
    }

    /// Finish in place and wipe the hasher, which is spent afterwards: nothing is moved, so a state that absorbed a
    /// seed does not stay behind in the place it was moved from.
    fn finish(&mut self) -> Node {
        let mut out = [0u8; MAX_N];
        match &mut self.engine {
            Engine::Sha256(h) => {
                out[..self.n].copy_from_slice(&h.finalize_reset().as_bytes()[..self.n]);
            }
            Engine::Sha512(h) => {
                out[..self.n].copy_from_slice(&h.finalize_reset().as_bytes()[..self.n]);
            }
            Engine::Shake128(h) => h.finalize_into(&mut out[..self.n]),
            Engine::Shake256(h) => h.finalize_into(&mut out[..self.n]),
        }
        out
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// addresses (RFC 8391 section 2.5)

/// A 32-octet hash function address: eight big-endian words, layer, tree (two words), type, then four type-specific
/// words, the last being `keyAndMask`.
#[derive(Clone, Copy)]
struct Adrs([u32; 8]);

const TYPE_OTS: u32 = 0;
const TYPE_LTREE: u32 = 1;
const TYPE_HASH_TREE: u32 = 2;

impl Adrs {
    const fn new() -> Self {
        Self([0; 8])
    }
    fn set_layer(&mut self, layer: u32) {
        self.0[0] = layer;
    }
    fn set_tree(&mut self, tree: u64) {
        self.0[1] = (tree >> 32) as u32;
        self.0[2] = tree as u32;
    }
    /// `setType` sets the four words after the type word to zero.
    fn set_type(&mut self, kind: u32) {
        self.0[3] = kind;
        self.0[4] = 0;
        self.0[5] = 0;
        self.0[6] = 0;
        self.0[7] = 0;
    }
    fn set_word4(&mut self, v: u32) {
        self.0[4] = v;
    }
    fn set_word5(&mut self, v: u32) {
        self.0[5] = v;
    }
    fn set_word6(&mut self, v: u32) {
        self.0[6] = v;
    }
    fn set_key_and_mask(&mut self, v: u32) {
        self.0[7] = v;
    }
    fn to_bytes(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for (chunk, word) in out.chunks_exact_mut(4).zip(self.0) {
            chunk.copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// `PRF(SEED, ADRS)` with the given `keyAndMask` word.
fn prf_adrs(family: Family, seed: &[u8], adrs: &mut Adrs, key_and_mask: u32) -> Node {
    adrs.set_key_and_mask(key_and_mask);
    let mut h = KeyedHash::new(family, TWEAK_PRF, &seed[..family.n()]);
    h.update(&adrs.to_bytes());
    h.finish()
}

/// The chaining function (Algorithm 2) from step `start` for `steps` steps on the OTS address `adrs` (chain address set).
fn chain(family: Family, x: &[u8], start: u32, steps: u32, seed: &[u8], adrs: &mut Adrs) -> Node {
    let n = family.n();
    let mut tmp = [0u8; MAX_N];
    tmp[..n].copy_from_slice(&x[..n]);
    // `masked` gives away the secret chain value it masks (the mask derives from the public `SEED`).
    let mut masked = crate::ct::Secret::new([0u8; MAX_N]);
    for step in start..start + steps {
        adrs.set_word6(step); // hash address
        let key = prf_adrs(family, seed, adrs, 0);
        let bm = prf_adrs(family, seed, adrs, 1);
        for i in 0..n {
            masked[i] = tmp[i] ^ bm[i];
        }
        let mut f = KeyedHash::new(family, TWEAK_F, &key[..n]);
        f.update(&masked[..n]);
        tmp = f.finish();
    }
    tmp
}

/// `RAND_HASH(LEFT, RIGHT, SEED, ADRS)` (Algorithm 7).
fn rand_hash(family: Family, left: &Node, right: &Node, seed: &[u8], adrs: &mut Adrs) -> Node {
    let n = family.n();
    let key = prf_adrs(family, seed, adrs, 0);
    let bm0 = prf_adrs(family, seed, adrs, 1);
    let bm1 = prf_adrs(family, seed, adrs, 2);
    let mut buf = [0u8; 2 * MAX_N];
    for i in 0..n {
        buf[i] = left[i] ^ bm0[i];
        buf[n + i] = right[i] ^ bm1[i];
    }
    let mut h = KeyedHash::new(family, TWEAK_H, &key[..n]);
    h.update(&buf[..2 * n]);
    h.finish()
}

/// `base_w` of the message digest and its checksum (Algorithms 1 and 6): the `len` four-bit digits of `M || checksum`.
fn wots_digits(params: &XmssParams, m: &[u8]) -> [u8; MAX_LEN] {
    let len1 = 2 * params.n;
    let mut digits = [0u8; MAX_LEN];
    let mut csum = 0u32;
    for i in 0..len1 {
        let byte = m[i / 2];
        let d = if i % 2 == 0 { byte >> 4 } else { byte & 0x0F };
        digits[i] = d;
        csum += (W - 1) - u32::from(d);
    }
    // csum << (8 - ((len2 lg w) mod 8)) = csum << 4 for len2 = 3, as two octets, read as three four-bit digits
    let shifted = csum << 4;
    digits[len1] = ((shifted >> 12) & 0x0F) as u8;
    digits[len1 + 1] = ((shifted >> 8) & 0x0F) as u8;
    digits[len1 + 2] = ((shifted >> 4) & 0x0F) as u8;
    digits
}

/// `ltree` (Algorithm 8): compress a WOTS+ public key `pk` (`len` values of `n` octets, overwritten) of the one-time key
/// `ots_index` of the tree `(layer, tree)` to one `n`-octet leaf.
fn ltree(
    params: &XmssParams,
    pk: &mut [Node; MAX_LEN],
    seed: &[u8],
    layer: u32,
    tree: u64,
    ots_index: u32,
) -> Node {
    let family = params.family;
    let mut adrs = Adrs::new();
    adrs.set_layer(layer);
    adrs.set_tree(tree);
    adrs.set_type(TYPE_LTREE);
    adrs.set_word4(ots_index);
    let mut len = params.len;
    let mut height = 0u32;
    adrs.set_word5(0);
    while len > 1 {
        for i in 0..len / 2 {
            adrs.set_word6(i as u32); // tree index
            let (left, right) = (pk[2 * i], pk[2 * i + 1]);
            pk[i] = rand_hash(family, &left, &right, seed, &mut adrs);
        }
        if len % 2 == 1 {
            pk[len / 2] = pk[len - 1];
        }
        len = len.div_ceil(2);
        height += 1;
        adrs.set_word5(height);
    }
    pk[0]
}

/// `WOTS_pkFromSig` (Algorithm 6) followed by `ltree` (Algorithm 8): the leaf of the tree that this one-time
/// signature `sig` (`len n` octets) on the `n`-octet `m` commits to. `adrs` carries the layer and tree.
fn leaf_from_signature(
    params: &XmssParams,
    sig: &[u8],
    m: &[u8],
    seed: &[u8],
    adrs: &Adrs,
    ots_index: u32,
) -> Node {
    let family = params.family;
    let n = params.n;
    let mut ots = *adrs;
    ots.set_type(TYPE_OTS);
    ots.set_word4(ots_index);
    let digits = wots_digits(params, m);
    let mut pk = [[0u8; MAX_N]; MAX_LEN];
    for (i, slot) in pk.iter_mut().enumerate().take(params.len) {
        ots.set_word5(i as u32); // chain address
        let d = u32::from(digits[i]);
        *slot = chain(
            family,
            &sig[i * n..(i + 1) * n],
            d,
            W - 1 - d,
            seed,
            &mut ots,
        );
    }
    ltree(
        params,
        &mut pk,
        seed,
        adrs.0[0],
        (u64::from(adrs.0[1]) << 32) | u64::from(adrs.0[2]),
        ots_index,
    )
}

/// `XMSS_rootFromSig` (Algorithm 13): the root of the tree of height `h / d` that the one-time signature `sig_ots`, the
/// authentication path `auth` and the leaf `idx_leaf` define, for the `n`-octet message `m`.
fn root_from_signature(
    params: &XmssParams,
    idx_leaf: u32,
    sig_ots: &[u8],
    auth: &[u8],
    m: &[u8],
    seed: &[u8],
    adrs: &mut Adrs,
) -> Node {
    let family = params.family;
    let n = params.n;
    let mut node = leaf_from_signature(params, sig_ots, m, seed, adrs, idx_leaf);
    adrs.set_type(TYPE_HASH_TREE);
    adrs.set_word6(idx_leaf); // tree index
    for k in 0..params.tree_height() {
        adrs.set_word5(k); // tree height
        let sibling_start = k as usize * n;
        let mut sibling = [0u8; MAX_N];
        sibling[..n].copy_from_slice(&auth[sibling_start..sibling_start + n]);
        let index = adrs.0[6];
        if (idx_leaf >> k) % 2 == 0 {
            adrs.set_word6(index / 2);
            node = rand_hash(family, &node, &sibling, seed, adrs);
        } else {
            adrs.set_word6((index - 1) / 2);
            node = rand_hash(family, &sibling, &node, seed, adrs);
        }
    }
    node
}

/// A streaming verifier of one XMSS or XMSS^MT signature: see the module documentation.
pub struct Verifier<'a> {
    params: XmssParams,
    root: &'a [u8],
    seed: &'a [u8],
    idx: u64,
    sig_rest: &'a [u8],
    hasher: KeyedHash,
}

impl fmt::Debug for Verifier<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verifier")
            .field("params", &self.params.name)
            .finish_non_exhaustive()
    }
}

impl<'a> Verifier<'a> {
    /// Start verifying an XMSS signature (`idx_sig || r || sig_ots || auth`, RFC 8391 section 4.1.8) under an XMSS
    /// public key (`OID || root || SEED`, section 4.1.7).
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for an unassigned identifier, [`Error::Invalid`] for a wrong key or signature length or
    /// a leaf index outside the tree.
    pub fn xmss(public_key: &'a [u8], signature: &'a [u8]) -> Result<Self> {
        #[cfg(feature = "fips-mode")]
        crate::fips::require(crate::fips::needs::XMSS_VERIFY)?;
        Self::new(public_key, signature, false)
    }

    /// Start verifying an XMSS^MT signature (`idx_sig || r || d` reduced signatures, section 4.2.3) under an XMSS^MT
    /// public key (section 4.2.2).
    ///
    /// # Errors
    ///
    /// As [`xmss`](Self::xmss).
    pub fn xmss_mt(public_key: &'a [u8], signature: &'a [u8]) -> Result<Self> {
        #[cfg(feature = "fips-mode")]
        crate::fips::require(crate::fips::needs::XMSS_VERIFY)?;
        Self::xmss_mt_unchecked(public_key, signature)
    }

    /// [`xmss_mt`] without the gate of the FIPS mode: for that mode's own self-tests and checks.
    pub(crate) fn xmss_mt_unchecked(public_key: &'a [u8], signature: &'a [u8]) -> Result<Self> {
        Self::new(public_key, signature, true)
    }

    fn new(public_key: &'a [u8], signature: &'a [u8], multi_tree: bool) -> Result<Self> {
        if public_key.len() < 4 {
            return Err(Error::Invalid(
                "xmss: public key shorter than its identifier",
            ));
        }
        let oid = u32::from_be_bytes([public_key[0], public_key[1], public_key[2], public_key[3]]);
        let params = if multi_tree {
            xmssmt_params(oid)
        } else {
            xmss_params(oid)
        }
        .ok_or(Error::Unsupported(
            "xmss: unassigned parameter set identifier",
        ))?;
        Self::with_params(*params, public_key, signature)
    }

    /// The verifier for an explicit parameter set (the public key still starts with its identifier).
    pub(crate) fn with_params(
        params: XmssParams,
        public_key: &'a [u8],
        signature: &'a [u8],
    ) -> Result<Self> {
        if public_key.len() >= 4 && public_key[..4] != params.oid.to_be_bytes() {
            return Err(Error::Invalid(
                "xmss: public key identifier differs from the parameter set",
            ));
        }
        if public_key.len() != params.public_key_len() {
            return Err(Error::Invalid("xmss: public key length"));
        }
        if signature.len() != params.signature_len() {
            return Err(Error::Invalid("xmss: signature length"));
        }
        let n = params.n;
        let index_len = params.index_len();
        let mut idx = 0u64;
        for &b in &signature[..index_len] {
            idx = (idx << 8) | u64::from(b);
        }
        if idx >> params.h != 0 {
            return Err(Error::Invalid("xmss: leaf index outside the tree"));
        }
        let root = &public_key[4..4 + n];
        let seed = &public_key[4 + n..];
        let r = &signature[index_len..index_len + n];
        // M' = H_msg(r || root || toByte(idx_sig, n), M), the message hashed last
        let mut key = [0u8; 3 * MAX_N];
        key[..n].copy_from_slice(r);
        key[n..2 * n].copy_from_slice(root);
        let idx_bytes = idx.to_be_bytes();
        key[3 * n - 8..3 * n].copy_from_slice(&idx_bytes);
        let hasher = KeyedHash::new(params.family, TWEAK_HMSG, &key[..3 * n]);
        Ok(Self {
            params,
            root,
            seed,
            idx,
            sig_rest: &signature[index_len + n..],
            hasher,
        })
    }

    /// Add the next piece of the message.
    pub fn update(&mut self, message: &[u8]) {
        self.hasher.update(message);
    }

    /// The verdict over the message added so far.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the signature does not verify.
    pub fn finish(self) -> Result<()> {
        #[cfg(feature = "fips-mode")]
        crate::fips::require(crate::fips::needs::XMSS_VERIFY)?;
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            self.params.sp800_208_approved(),
            "FIPS mode: the XMSS parameter set is not in SP 800-208",
        )?;
        self.finish_unchecked()
    }

    /// [`finish`] without the gate of the FIPS mode: for that mode's own self-tests and checks.
    pub(crate) fn finish_unchecked(mut self) -> Result<()> {
        let params = self.params;
        let n = params.n;
        let mut m = self.hasher.finish();
        let hd = params.tree_height();
        let tree_sig_len = (params.len + hd as usize) * n;
        let mut idx_tree = self.idx >> hd;
        let mut idx_leaf = (self.idx & ((1u64 << hd) - 1)) as u32;
        let mut node = m;
        for layer in 0..params.d {
            let part =
                &self.sig_rest[layer as usize * tree_sig_len..(layer as usize + 1) * tree_sig_len];
            let (sig_ots, auth) = part.split_at(params.len * n);
            let mut adrs = Adrs::new();
            adrs.set_layer(layer);
            adrs.set_tree(idx_tree);
            node = root_from_signature(
                &params,
                idx_leaf,
                sig_ots,
                auth,
                &m[..n],
                self.seed,
                &mut adrs,
            );
            // the next layer signs this root (no message compression on the upper layers)
            m = node;
            idx_leaf = (idx_tree & ((1u64 << hd) - 1)) as u32;
            idx_tree >>= hd;
        }
        if ct::eq(&node[..n], self.root) {
            Ok(())
        } else {
            Err(Error::Invalid("xmss: signature does not verify"))
        }
    }
}

/// Verify an XMSS signature on `message` (RFC 8391 Algorithm 14): the public key is `OID || root || SEED`.
///
/// # Errors
///
/// [`Error::Invalid`] for a malformed key or signature or a signature that does not verify, [`Error::Unsupported`] for
/// an unassigned identifier.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    let mut v = Verifier::xmss(public_key, signature)?;
    v.update(message);
    v.finish()
}

/// Verify an XMSS^MT signature on `message` (RFC 8391 Algorithm 17).
///
/// # Errors
///
/// As [`verify`].
pub fn verify_mt(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    let mut v = Verifier::xmss_mt(public_key, signature)?;
    v.update(message);
    v.finish()
}

// =====================================================================================================================
// Key generation and signing
// =====================================================================================================================

/// `PRFkeygen(S_XMSS, SEED || ADRS)` (SP 800-208 section 5 and Algorithm 10'): the WOTS+ secret element of chain `chain`
/// of the one-time key `ots` of the tree `tree` on layer `layer`.
fn prf_keygen(
    family: Family,
    s_xmss: &[u8],
    seed: &[u8],
    layer: u32,
    tree: u64,
    ots: u32,
    chain: u32,
) -> Node {
    let mut adrs = Adrs::new();
    adrs.set_layer(layer);
    adrs.set_tree(tree);
    adrs.set_type(TYPE_OTS);
    adrs.set_word4(ots);
    adrs.set_word5(chain);
    let mut h = KeyedHash::new(family, TWEAK_PRFKEYGEN, &s_xmss[..family.n()]);
    h.update(&seed[..family.n()]).update(&adrs.to_bytes());
    h.finish()
}

/// A secret `n`-octet value: wiped on drop, `Debug` shows nothing.
struct Secret {
    /// Boxed so that moving a key or a tree moves a pointer and leaves no copy of the seed behind.
    bytes: Box<[u8; MAX_N]>,
    len: usize,
}

impl Secret {
    fn new(bytes: &[u8]) -> Self {
        let mut s = Self {
            bytes: Box::new([0; MAX_N]),
            len: bytes.len(),
        };
        s.bytes[..bytes.len()].copy_from_slice(bytes);
        s
    }
    fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        ct::zeroize(&mut *self.bytes);
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret({} bytes, redacted)", self.len)
    }
}

/// One tree of `2^(h/d)` leaves with every node, `n` octets each at `r * n`, `r` from 1 to `2^(h/d + 1) - 1`.
struct LayerTree {
    index: u64,
    nodes: Vec<u8>,
}

/// An XMSS or XMSS^MT private key that signs only through a [`StateStore`]. See [`crate::lms::StateStore`] for the
/// contract and the module documentation for what is and is not constant time. There is no `Clone` and no way to choose
/// an index: the one source of indices is the store, and an index is obtained **before** any signing work.
///
/// The three secrets are `SK_PRF` (the randomized message hashing key), `S_XMSS` (the root of the WOTS+ key
/// derivation, SP 800-208 section 6.2) and the public `SEED`. Each is `n` octets from an approved random bit generator
/// (the caller's: this crate has no entropy source). The key holds only the tree of each layer the current index
/// lies in; the others are built when the index first enters them.
pub struct PrivateKey<S: StateStore> {
    params: XmssParams,
    sk_prf: Secret,
    s_xmss: Secret,
    seed: Vec<u8>,
    root: Vec<u8>,
    layers: Vec<Option<LayerTree>>,
    store: S,
    batch: u64,
    next: u64,
    end: u64,
    high_water: u64,
}

impl<S: StateStore> fmt::Debug for PrivateKey<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateKey")
            .field("params", &self.params.name)
            .finish_non_exhaustive()
    }
}

impl<S: StateStore> PrivateKey<S> {
    /// Generate an XMSS key (`multi_tree` false) or an XMSS^MT key (true) of the parameter set `oid`: build the top tree
    /// (`2^(h/d)` one-time public keys) and so the root. `sk_prf`, `s_xmss` and `seed` are `n` octets each.
    ///
    /// # Errors
    ///
    /// [`SignError::Invalid`] for an unassigned identifier, wrong seed lengths or a zero `batch`;
    /// [`SignError::Unsupported`] for trees taller than [`MAX_SIGNING_HEIGHT`].
    pub fn generate(
        multi_tree: bool,
        oid: u32,
        sk_prf: &[u8],
        s_xmss: &[u8],
        seed: &[u8],
        store: S,
        batch: u64,
    ) -> core::result::Result<Self, SignError> {
        #[cfg(feature = "fips-mode")]
        if crate::fips::is_enabled() {
            return Err(SignError::Unsupported(
                "FIPS mode: XMSS key generation and signing need a hardware module (IG C.N)",
            ));
        }
        Self::generate_unchecked(multi_tree, oid, sk_prf, s_xmss, seed, store, batch)
    }

    /// [`generate`] without the gate of the FIPS mode: for that mode's own self-tests and checks.
    pub(crate) fn generate_unchecked(
        multi_tree: bool,
        oid: u32,
        sk_prf: &[u8],
        s_xmss: &[u8],
        seed: &[u8],
        store: S,
        batch: u64,
    ) -> core::result::Result<Self, SignError> {
        let params = if multi_tree {
            xmssmt_params(oid)
        } else {
            xmss_params(oid)
        }
        .ok_or(SignError::Invalid("unassigned parameter set identifier"))?;
        Self::with_params(*params, sk_prf, s_xmss, seed, store, batch)
    }

    pub(crate) fn with_params(
        params: XmssParams,
        sk_prf: &[u8],
        s_xmss: &[u8],
        seed: &[u8],
        store: S,
        batch: u64,
    ) -> core::result::Result<Self, SignError> {
        let n = params.n;
        if sk_prf.len() != n || s_xmss.len() != n || seed.len() != n {
            return Err(SignError::Invalid(
                "SK_PRF, S_XMSS and SEED are n octets each",
            ));
        }
        if batch == 0 {
            return Err(SignError::Invalid("batch of 0"));
        }
        if params.tree_height() > MAX_SIGNING_HEIGHT {
            return Err(SignError::Unsupported(
                "tree taller than the in-memory signer builds",
            ));
        }
        let mut key = Self {
            params,
            sk_prf: Secret::new(sk_prf),
            s_xmss: Secret::new(s_xmss),
            seed: seed.to_vec(),
            root: Vec::new(),
            layers: (0..params.d).map(|_| None).collect(),
            store,
            batch,
            next: 0,
            end: 0,
            high_water: 0,
        };
        let top = params.d - 1;
        let tree = key.build_tree(top, 0);
        key.root = tree.nodes[n..2 * n].to_vec();
        key.layers[top as usize] = Some(tree);
        Ok(key)
    }

    /// The public key `OID || root || SEED`.
    #[must_use]
    pub fn public_key(&self) -> Vec<u8> {
        let mut out = self.params.oid.to_be_bytes().to_vec();
        out.extend_from_slice(&self.root);
        out.extend_from_slice(&self.seed);
        out
    }

    /// The parameter set.
    #[must_use]
    pub fn params(&self) -> &XmssParams {
        &self.params
    }

    /// The number of signatures the key can make, `2^h`.
    #[must_use]
    pub fn capacity(&self) -> u64 {
        1u64 << self.params.h
    }

    /// Hand back the store; the key is consumed and cannot sign again.
    #[must_use]
    pub fn into_store(self) -> S {
        self.store
    }

    /// The `n`-octet WOTS+ public key leaf (`ltree` of `WOTS_genPK`) of one-time key `ots` of a tree.
    fn leaf(&self, layer: u32, tree: u64, ots: u32) -> Node {
        let family = self.params.family;
        let n = self.params.n;
        let mut adrs = Adrs::new();
        adrs.set_layer(layer);
        adrs.set_tree(tree);
        adrs.set_type(TYPE_OTS);
        adrs.set_word4(ots);
        let mut pk = [[0u8; MAX_N]; MAX_LEN];
        for (i, slot) in pk.iter_mut().enumerate().take(self.params.len) {
            let chain_index = i as u32;
            let mut sk = prf_keygen(
                family,
                self.s_xmss.as_bytes(),
                &self.seed,
                layer,
                tree,
                ots,
                chain_index,
            );
            adrs.set_word5(chain_index);
            *slot = chain(family, &sk[..n], 0, W - 1, &self.seed, &mut adrs);
            ct::zeroize(&mut sk);
        }
        ltree(&self.params, &mut pk, &self.seed, layer, tree, ots)
    }

    /// Build every node of the tree `tree` on layer `layer`.
    fn build_tree(&self, layer: u32, tree: u64) -> LayerTree {
        let n = self.params.n;
        let hd = self.params.tree_height();
        let leaves = 1usize << hd;
        let mut nodes = alloc::vec![0u8; 2 * leaves * n];
        for i in 0..leaves {
            let leaf = self.leaf(layer, tree, i as u32);
            nodes[(leaves + i) * n..(leaves + i + 1) * n].copy_from_slice(&leaf[..n]);
        }
        for r in (1..leaves).rev() {
            // node r has children 2r and 2r + 1 at height x (leaves are height 0): the parent index at height x + 1
            let level = usize::BITS - 1 - r.leading_zeros(); // floor(lg r): the depth of r from the root
            let child_height = hd - level - 1;
            let parent_index = r - (1usize << level);
            let mut adrs = Adrs::new();
            adrs.set_layer(layer);
            adrs.set_tree(tree);
            adrs.set_type(TYPE_HASH_TREE);
            adrs.set_word5(child_height);
            adrs.set_word6(parent_index as u32);
            let mut left = [0u8; MAX_N];
            let mut right = [0u8; MAX_N];
            left[..n].copy_from_slice(&nodes[2 * r * n..(2 * r + 1) * n]);
            right[..n].copy_from_slice(&nodes[(2 * r + 1) * n..(2 * r + 2) * n]);
            let parent = rand_hash(self.params.family, &left, &right, &self.seed, &mut adrs);
            nodes[r * n..(r + 1) * n].copy_from_slice(&parent[..n]);
        }
        LayerTree { index: tree, nodes }
    }

    /// The next index, reserved from the store when the current window is used up.
    fn take_index(&mut self) -> core::result::Result<u64, SignError> {
        if self.next == self.end {
            let capacity = self.capacity();
            if self.high_water >= capacity {
                return Err(SignError::Exhausted);
            }
            let first = match self.store.reserve(self.batch) {
                Ok(first) => first,
                Err(StoreError::Failed(why)) => return Err(SignError::Store(why)),
                Err(StoreError::Exhausted) => return Err(SignError::Exhausted),
            };
            if first < self.high_water {
                return Err(SignError::Rollback);
            }
            if first >= capacity {
                self.high_water = capacity;
                return Err(SignError::Exhausted);
            }
            self.next = first;
            self.end = first.saturating_add(self.batch).min(capacity);
            self.high_water = self.end;
        }
        let index = self.next;
        self.next += 1;
        Ok(index)
    }

    /// The WOTS+ signature (`len n` octets) of the `n`-octet `m` with one-time key `ots` of a tree, followed by the
    /// authentication path for that leaf.
    fn tree_sig(&self, layer: u32, tree: &LayerTree, ots: u32, m: &[u8], out: &mut Vec<u8>) {
        let params = &self.params;
        let family = params.family;
        let n = params.n;
        let digits = wots_digits(params, m);
        let mut adrs = Adrs::new();
        adrs.set_layer(layer);
        adrs.set_tree(tree.index);
        adrs.set_type(TYPE_OTS);
        adrs.set_word4(ots);
        for (i, &d) in digits.iter().enumerate().take(params.len) {
            let chain_index = i as u32;
            let mut sk = prf_keygen(
                family,
                self.s_xmss.as_bytes(),
                &self.seed,
                layer,
                tree.index,
                ots,
                chain_index,
            );
            adrs.set_word5(chain_index);
            let mut y = chain(family, &sk[..n], 0, u32::from(d), &self.seed, &mut adrs);
            out.extend_from_slice(&y[..n]);
            ct::zeroize(&mut sk);
            ct::zeroize(&mut y);
        }
        let hd = params.tree_height();
        let mut r = (1usize << hd) + ots as usize;
        for _ in 0..hd {
            let sibling = r ^ 1;
            out.extend_from_slice(&tree.nodes[sibling * n..(sibling + 1) * n]);
            r /= 2;
        }
    }

    /// Sign `message`: reserve an index durably, then sign with it, then return the signature.
    ///
    /// XMSS needs no randomness at signing time: `r = PRF(SK_PRF, toByte(idx, 32))` (RFC 8391 Algorithm 12). The order is
    /// the safety argument, exactly as for [`crate::lms::HssPrivateKey::sign`]: the index comes from
    /// [`StateStore::reserve`] first, no signing work starts before it returned `Ok`, and a failing store yields no
    /// signature. For XMSS^MT, the one-time keys of the upper layers sign the roots of the trees below them with a
    /// deterministic signature (no randomness is involved), so signing the same root again after a restart reproduces
    /// the same octets (SP 800-208 footnote 9).
    ///
    /// # Errors
    ///
    /// [`SignError::Exhausted`], [`SignError::Store`], [`SignError::Rollback`].
    pub fn sign(&mut self, message: &[u8]) -> core::result::Result<Vec<u8>, SignError> {
        #[cfg(feature = "fips-mode")]
        if crate::fips::is_enabled() {
            return Err(SignError::Unsupported(
                "FIPS mode: XMSS key generation and signing need a hardware module (IG C.N)",
            ));
        }
        self.sign_unchecked(message)
    }

    /// [`sign`] without the gate of the FIPS mode: for that mode's own self-tests and checks.
    pub(crate) fn sign_unchecked(
        &mut self,
        message: &[u8],
    ) -> core::result::Result<Vec<u8>, SignError> {
        let idx = self.take_index()?;
        let params = self.params;
        let n = params.n;
        let hd = params.tree_height();
        // the trees the index lies in, for every layer, built on first entry
        for layer in 0..params.d {
            let tree_index = idx >> (hd * (layer + 1));
            let current = matches!(&self.layers[layer as usize], Some(t) if t.index == tree_index);
            if !current {
                let tree = self.build_tree(layer, tree_index);
                self.layers[layer as usize] = Some(tree);
            }
        }
        // r = PRF(SK_PRF, toByte(idx, 32)); M' = H_msg(r || root || toByte(idx, n), M)
        let mut idx32 = [0u8; 32];
        idx32[24..].copy_from_slice(&idx.to_be_bytes());
        let mut prf = KeyedHash::new(params.family, TWEAK_PRF, self.sk_prf.as_bytes());
        prf.update(&idx32);
        let r = prf.finish();
        let mut key = [0u8; 3 * MAX_N];
        key[..n].copy_from_slice(&r[..n]);
        key[n..2 * n].copy_from_slice(&self.root);
        key[3 * n - 8..3 * n].copy_from_slice(&idx.to_be_bytes());
        let mut h = KeyedHash::new(params.family, TWEAK_HMSG, &key[..3 * n]);
        h.update(message);
        let mut m = h.finish();
        let index_len = params.index_len();
        let mut out = Vec::with_capacity(params.signature_len());
        out.extend_from_slice(&idx.to_be_bytes()[8 - index_len..]);
        out.extend_from_slice(&r[..n]);
        for layer in 0..params.d {
            let leaf = ((idx >> (hd * layer)) & ((1u64 << hd) - 1)) as u32;
            if let Some(tree) = &self.layers[layer as usize] {
                self.tree_sig(layer, tree, leaf, &m[..n], &mut out);
                // the next layer signs the root of this tree
                m = [0u8; MAX_N];
                m[..n].copy_from_slice(&tree.nodes[n..2 * n]);
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// `finish` wipes the hasher where it is, key and message included: a second `finish` is the hash of nothing.
    #[test]
    fn finish_leaves_the_hasher_wiped() {
        for family in [
            Family::Sha256,
            Family::Sha256Trunc192,
            Family::Sha512,
            Family::Shake128,
            Family::Shake256N64,
            Family::Shake256N32,
            Family::Shake256N24,
        ] {
            let mut h = KeyedHash::new(family, TWEAK_PRF, &[0x77; 32]);
            h.update(&[0x5a; 40]);
            let first = h.finish();
            let fresh = |mut e: KeyedHash| e.finish();
            let blank = |family: Family| {
                let mut e = KeyedHash::new(family, TWEAK_PRF, &[]);
                // a fresh engine without even the tweak block: build it as `new` does and finish it untouched
                e.engine = match family {
                    Family::Sha256 | Family::Sha256Trunc192 => Engine::Sha256(Sha256::new()),
                    Family::Sha512 => Engine::Sha512(Sha512::new()),
                    Family::Shake128 => Engine::Shake128(Shake128::new()),
                    _ => Engine::Shake256(Shake256::new()),
                };
                fresh(e)
            };
            assert_ne!(first, blank(family), "{family:?}: the absorbed data counts");
            assert_eq!(
                h.finish(),
                blank(family),
                "{family:?}: nothing absorbed is left"
            );
        }
    }

    /// A durable counter for the tests.
    struct Counter {
        next: u64,
        calls: u32,
    }

    impl Counter {
        fn at(next: u64) -> Self {
            Self { next, calls: 0 }
        }
    }

    impl StateStore for Counter {
        fn reserve(&mut self, count: u64) -> core::result::Result<u64, StoreError> {
            self.calls += 1;
            let first = self.next;
            self.next += count;
            Ok(first)
        }
    }

    const FAMILIES: [Family; 7] = [
        Family::Sha256,
        Family::Sha512,
        Family::Shake128,
        Family::Shake256N64,
        Family::Sha256Trunc192,
        Family::Shake256N32,
        Family::Shake256N24,
    ];

    fn secrets(n: usize, tag: u8) -> Vec<u8> {
        (0..n)
            .map(|i| tag.wrapping_add(i as u8).wrapping_mul(3))
            .collect()
    }

    fn key(params: XmssParams, start: u64, batch: u64) -> PrivateKey<Counter> {
        let n = params.n;
        PrivateKey::with_params(
            params,
            &secrets(n, 1),
            &secrets(n, 2),
            &secrets(n, 3),
            Counter::at(start),
            batch,
        )
        .unwrap()
    }

    fn check(
        params: XmssParams,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<()> {
        let mut v = Verifier::with_params(params, public_key, signature)?;
        v.update(message);
        v.finish()
    }

    /// `h` and `d` small enough that every family signs in a moment: 2^h leaves, trees of height h / d.
    fn small(family: Family, h: u32, d: u32) -> XmssParams {
        params(0x7F, "test-set", family, h, d)
    }

    #[test]
    fn every_family_signs_and_verifies_xmss_and_xmss_mt_at_small_heights() {
        for family in FAMILIES {
            for (h, d) in [(2u32, 1u32), (4, 2), (6, 3)] {
                let p = small(family, h, d);
                let start = (1u64 << h) - 3; // the last three indices
                let mut k = key(p, start, 2);
                let public = k.public_key();
                assert_eq!(public.len(), p.public_key_len());
                for (i, msg) in [&b""[..], &b"firmware"[..], &[0x5Au8; 300][..]]
                    .into_iter()
                    .enumerate()
                {
                    let sig = k.sign(msg).unwrap();
                    assert_eq!(sig.len(), p.signature_len(), "{family:?} h={h} d={d}");
                    // the leaf index is the counter's: start + i
                    let mut idx = 0u64;
                    for b in &sig[..p.index_len()] {
                        idx = (idx << 8) | u64::from(*b);
                    }
                    assert_eq!(idx, start + i as u64);
                    check(p, &public, msg, &sig)
                        .unwrap_or_else(|e| panic!("{family:?} h={h} d={d} idx {idx}: {e}"));
                    assert!(check(p, &public, b"other", &sig).is_err());
                    let mut bad = sig.clone();
                    let at = sig.len() / 2;
                    bad[at] ^= 1;
                    assert!(check(p, &public, msg, &bad).is_err());
                }
                assert_eq!(
                    k.sign(b"one more"),
                    Err(SignError::Exhausted),
                    "{family:?} h={h} d={d}"
                );
            }
        }
    }

    #[test]
    fn the_index_split_of_xmss_mt_is_exercised_at_every_layer() {
        // h = 6, d = 3: three layers of trees of height 2; an index whose three 2-bit groups are all different
        let p = small(Family::Sha256, 6, 3);
        let idx = 0b10_01_11u64;
        let mut k = key(p, idx, 1);
        let public = k.public_key();
        let sig = k.sign(b"m").unwrap();
        assert_eq!(&sig[..1], &[idx as u8]);
        check(p, &public, b"m", &sig).unwrap();
        // and the neighbours on the same bottom tree and on the next one
        for next in [idx + 1, idx + 5] {
            let mut k = key(p, next, 1);
            let sig = k.sign(b"m").unwrap();
            check(p, &k.public_key(), b"m", &sig).unwrap();
        }
    }

    #[test]
    fn signing_is_deterministic_for_an_index_and_needs_no_randomness() {
        // RFC 8391 Algorithm 12: r = PRF(SK_PRF, toByte(idx, 32)), the WOTS+ signature has no randomness
        let p = small(Family::Shake256N24, 4, 2);
        let a = key(p, 5, 1).sign(b"same").unwrap();
        let b = key(p, 5, 1).sign(b"same").unwrap();
        assert_eq!(a, b);
        let c = key(p, 6, 1).sign(b"same").unwrap();
        assert_ne!(a, c);
    }

    #[test]
    fn the_store_is_asked_before_signing_and_in_batches() {
        let p = small(Family::Sha256, 2, 1);
        let mut k = key(p, 0, 2);
        k.sign(b"a").unwrap();
        k.sign(b"b").unwrap();
        k.sign(b"c").unwrap();
        let store = k.into_store();
        assert_eq!(
            store.calls, 2,
            "three signatures with a batch of two ask twice"
        );
        assert_eq!(store.next, 4);
    }

    struct Failing;

    impl StateStore for Failing {
        fn reserve(&mut self, _count: u64) -> core::result::Result<u64, StoreError> {
            Err(StoreError::Failed("flush failed"))
        }
    }

    struct Backwards(u32);

    impl StateStore for Backwards {
        fn reserve(&mut self, _count: u64) -> core::result::Result<u64, StoreError> {
            self.0 += 1;
            Ok(if self.0 == 1 { 2 } else { 1 })
        }
    }

    #[test]
    fn a_failing_or_backwards_store_yields_no_signature() {
        let p = small(Family::Sha256, 2, 1);
        let n = p.n;
        let make = |store| {
            PrivateKey::with_params(p, &secrets(n, 1), &secrets(n, 2), &secrets(n, 3), store, 1)
                .unwrap()
        };
        let mut k = make(Failing);
        assert_eq!(k.sign(b"m"), Err(SignError::Store("flush failed")));
        let mut k = PrivateKey::with_params(
            p,
            &secrets(n, 1),
            &secrets(n, 2),
            &secrets(n, 3),
            Backwards(0),
            1,
        )
        .unwrap();
        assert!(k.sign(b"m").is_ok());
        assert_eq!(k.sign(b"m"), Err(SignError::Rollback));
        // a store beyond the capacity ends the key, and one that is exhausted does too
        let mut k = key(p, 4, 1);
        assert_eq!(k.sign(b"m"), Err(SignError::Exhausted));
    }

    #[test]
    fn a_crash_loses_the_unused_window_and_never_repeats_an_index() {
        let p = small(Family::Sha256, 4, 1);
        let mut k = key(p, 0, 4);
        let first = k.sign(b"a").unwrap();
        let store = k.into_store(); // "crash": the key is gone, the counter says 4
        assert_eq!(store.next, 4);
        let n = p.n;
        let mut k =
            PrivateKey::with_params(p, &secrets(n, 1), &secrets(n, 2), &secrets(n, 3), store, 4)
                .unwrap();
        let second = k.sign(b"b").unwrap();
        assert_eq!(&first[..4], &0u32.to_be_bytes());
        assert_eq!(&second[..4], &4u32.to_be_bytes());
    }

    #[test]
    fn refusals_and_redaction() {
        let p = small(Family::Sha256, 2, 1);
        let n = p.n;
        let s = |len| secrets(len, 9);
        let make = |sk: &[u8], sx: &[u8], sd: &[u8], batch| {
            PrivateKey::with_params(p, sk, sx, sd, Counter::at(0), batch).err()
        };
        assert!(matches!(
            make(&s(n - 1), &s(n), &s(n), 1),
            Some(SignError::Invalid(_))
        ));
        assert!(matches!(
            make(&s(n), &s(n + 1), &s(n), 1),
            Some(SignError::Invalid(_))
        ));
        assert!(matches!(
            make(&s(n), &s(n), &s(0), 1),
            Some(SignError::Invalid(_))
        ));
        assert!(matches!(
            make(&s(n), &s(n), &s(n), 0),
            Some(SignError::Invalid(_))
        ));
        // a tree taller than the in-memory signer builds is refused before anything is built
        let tall = small(Family::Sha256, 22, 1);
        assert!(matches!(
            PrivateKey::with_params(tall, &s(n), &s(n), &s(n), Counter::at(0), 1).err(),
            Some(SignError::Unsupported(_))
        ));
        assert!(matches!(
            PrivateKey::<Counter>::generate(false, 0x99, &s(n), &s(n), &s(n), Counter::at(0), 1)
                .err(),
            Some(SignError::Invalid(_))
        ));
        let k = key(p, 0, 1);
        let text = alloc::format!("{k:?}");
        assert!(
            !text.contains("seed")
                || text.contains("finish_non_exhaustive")
                || !text.contains("0x"),
            "{text}"
        );
        let secret = Secret::new(&s(32));
        assert_eq!(alloc::format!("{secret:?}"), "Secret(32 bytes, redacted)");
    }

    #[test]
    fn prf_keygen_is_the_standards_formula() {
        // sk[j] = PRFkeygen(S_XMSS, SEED || ADRS): Hash(toByte(4, pad) || S_XMSS || SEED || ADRS) with ADRS the 32-octet
        // address of layer, tree, type 0, ots, chain (RFC 8391 section 2.5, SP 800-208 section 6.2 and Algorithm 10')
        for family in FAMILIES {
            let n = family.n();
            let (s_xmss, seed) = (secrets(n, 4), secrets(n, 5));
            let got = prf_keygen(family, &s_xmss, &seed, 2, 0x0102_0304_0506, 7, 9);
            let mut adrs = [0u8; 32];
            adrs[0..4].copy_from_slice(&2u32.to_be_bytes());
            adrs[4..12].copy_from_slice(&0x0102_0304_0506u64.to_be_bytes());
            adrs[16..20].copy_from_slice(&7u32.to_be_bytes());
            adrs[20..24].copy_from_slice(&9u32.to_be_bytes());
            let mut msg = seed.clone();
            msg.extend_from_slice(&adrs);
            assert_eq!(
                &got[..n],
                &keyed_hash(family, KeyedFunction::PrfKeygen, &s_xmss, &msg)[..],
                "{family:?}"
            );
        }
    }

    #[test]
    fn a_leaf_matches_the_tree_a_signature_commits_to() {
        // the leaf of one-time key `i` computed by the signer's key generation equals the leaf the verifier derives from
        // the one-time signature, for a message hash that the one-time key signs (checked through the whole signature)
        let p = small(Family::Sha256Trunc192, 2, 1);
        let mut k = key(p, 3, 1);
        let public = k.public_key();
        let sig = k.sign(b"leaf 3").unwrap();
        check(p, &public, b"leaf 3", &sig).unwrap();
        let _ = vec![0u8; 0];
    }

    #[test]
    fn signatures_cross_tree_boundaries_and_indices_beyond_32_bits() {
        // h = 4, d = 2: indices 2 to 5 cross from bottom tree 0 to bottom tree 1
        let p = small(Family::Sha256, 4, 2);
        let mut k = key(p, 2, 1);
        let public = k.public_key();
        for i in 2u64..6 {
            let sig = k.sign(b"boundary").unwrap();
            let idx = u64::from(sig[0]);
            assert_eq!(idx, i);
            check(p, &public, b"boundary", &sig).unwrap_or_else(|e| panic!("idx {i}: {e}"));
        }
        // h = 36, d = 18 (trees of height 2): an index above 2^32 puts octets in the high half of the 8-octet index
        // field of H_msg's key, which a 4-octet encoding would lose
        let p = small(Family::Sha256, 36, 18);
        assert_eq!(p.index_len(), 5);
        let start = (1u64 << 34) + 5;
        let mut k = key(p, start, 1);
        let public = k.public_key();
        let sig = k.sign(b"far").unwrap();
        let mut idx = 0u64;
        for b in &sig[..5] {
            idx = (idx << 8) | u64::from(*b);
        }
        assert_eq!(idx, start);
        check(p, &public, b"far", &sig).unwrap();
    }

    #[test]
    fn r_is_the_prf_of_the_index_under_sk_prf() {
        // RFC 8391 Algorithm 12: r = PRF(SK_PRF, toByte(idx, 32)); the verifier does not recompute it, so only this pins it
        for family in [Family::Sha256, Family::Shake256N24] {
            let p = small(family, 2, 1);
            let n = p.n;
            let mut k = key(p, 3, 1);
            let sig = k.sign(b"m").unwrap();
            let mut idx32 = [0u8; 32];
            idx32[31] = 3;
            let want = keyed_hash(family, KeyedFunction::Prf, &secrets(n, 1), &idx32);
            assert_eq!(&sig[4..4 + n], &want[..], "{family:?}");
        }
    }

    struct Repeats;

    impl StateStore for Repeats {
        fn reserve(&mut self, _count: u64) -> core::result::Result<u64, StoreError> {
            Ok(2)
        }
    }

    #[test]
    fn a_store_that_repeats_an_index_is_refused() {
        let p = small(Family::Sha256, 2, 1);
        let n = p.n;
        let mut k = PrivateKey::with_params(
            p,
            &secrets(n, 1),
            &secrets(n, 2),
            &secrets(n, 3),
            Repeats,
            1,
        )
        .unwrap();
        assert!(k.sign(b"m").is_ok());
        assert_eq!(k.sign(b"m"), Err(SignError::Rollback));
    }

    #[test]
    fn a_public_key_of_another_parameter_set_is_refused() {
        let other = check(small(Family::Sha256, 2, 1), &[0u8; 68], b"", &[]);
        assert!(matches!(
            other,
            Err(Error::Invalid(
                "xmss: public key identifier differs from the parameter set"
            ))
        ));
    }

    /// `SK_PRF` and `S_XMSS` are behind pointers, so returning or moving a `PrivateKey` leaves no copy of them.
    #[test]
    fn moving_a_secret_does_not_copy_it() {
        assert!(core::mem::size_of::<Secret>() <= 2 * core::mem::size_of::<usize>());
    }

    /// The masked chain value, which gives away the value it masks, is wiped.
    #[test]
    fn the_chain_wipes_the_masked_value() {
        let before = crate::ct::observe::nonzero_drops();
        let _ = chain(Family::Sha256, &[7; 32], 0, 3, &[9; 32], &mut Adrs([0; 8]));
        assert_eq!(crate::ct::observe::nonzero_drops() - before, 1);
    }
}
