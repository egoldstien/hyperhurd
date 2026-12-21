//! GOST 28147-89 (RFC 5830) with the parameter sets of RFC 4357 section 11.1 and RFC 7836 appendix C, and what RFC 4357
//! builds on it: the counter and cipher-feedback modes, the MAC `gost28147IMIT`, the CryptoPro key meshing, the CryptoPro
//! KEK diversification, and the 28147-89 key wrap.
//!
//! The block is 64 bits, the key 256 bits. The cipher is [`Gost28147`], a [`BlockCipher`] (so the generic ECB, CBC and
//! CMAC of this crate run over it); a cipher is built for one [`ParamSet`], which names the eight 4-bit substitutions
//! `K1` to `K8` and whether RFC 4357 pairs the set with the CryptoPro key meshing. The standard defines no substitution
//! (RFC 5830 section 4), so no set is "the" one.
//!
//! # Octet order
//!
//! RFC 5830 numbers bits from 1 at the least significant end and writes a 256-bit key `W1..W256` into `X0..X7` with `W1`
//! in bit 1 of `X0`: a key is eight **little-endian** words, and a block is two little-endian words `N1` (first) and `N2`.
//! The test vectors of RFC 5831 section 7 and RFC 9189 appendix A.2 are the evidence for that reading. Magma is this
//! cipher with the set `id-tc26-gost-28147-param-Z` and every integer read big-endian (RFC 8891 appendix B); a test
//! here derives Magma from this module.
//!
//! # Constant time
//!
//! Each substitution is a 16-entry table read through `crate::sbox::lookup_small`: all 16 entries are visited and the
//! one wanted is selected by mask. The additions, the rotation by 11 and the counter arithmetic are word operations.
//!
//! # FIPS mode
//!
//! GOST 28147-89 is not an approved algorithm: in the `fips-mode` feature a key is refused.

#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::doc_markdown,
    clippy::similar_names,
    clippy::too_many_lines,
    reason = "the specifications' own names (N1, N2, K, S, C1, C2, IV) and 8-, 32- and 64-bit word splits"
)]

use crate::{blockcipher::BlockCipher, ct, error::Error, sbox};
use alloc::boxed::Box;

/// The block length in octets.
pub const BLOCK_LEN: usize = 8;

/// The key length in octets.
pub const KEY_LEN: usize = 32;

/// The length of a `gost28147IMIT` value in octets (RFC 9189 section 8.4; RFC 5830 section 8 allows other lengths).
pub const IMIT_LEN: usize = 4;

/// Octets after which the CryptoPro key meshing changes the key (RFC 4357 section 2.3.2).
pub const MESHING_PERIOD: usize = 1024;

/// The constant `C1` of RFC 5830 appendix A (with erratum 2692): added modulo `2^32 - 1` to `N4`.
const C1: u32 = 0x0101_0104;

/// The constant `C2` of RFC 5830 appendix A: added modulo `2^32` to `N3`.
const C2: u32 = 0x0101_0101;

/// The 32 octets `C` of RFC 4357 section 2.3.2: the key meshing decrypts them under the current key.
const MESH_C: [u8; 32] = [
    0x69, 0x00, 0x72, 0x22, 0x64, 0xC9, 0x04, 0x23, 0x8D, 0x3A, 0xDB, 0x96, 0x46, 0xE9, 0x2A, 0xC4,
    0x18, 0xFE, 0xAC, 0x94, 0x00, 0xED, 0x07, 0x12, 0xC0, 0x86, 0xDC, 0xC2, 0xEF, 0x4C, 0xA9, 0x2B,
];

/// The substitution of RFC 4357 section 11.1 as the 64 octets of its `OCTET STRING`: row `x` (0 to 15) is four octets,
/// the high nibble of the first octet `K1(x)`, its low nibble `K2(x)`, and so on to `K8(x)`.
type Packed = [u8; 64];

/// `id-Gost28147-89-TestParamSet` (RFC 4357 section 11.1).
const TEST: Packed = [
    0x4C, 0xDE, 0x38, 0x9C, 0x29, 0x89, 0xEF, 0xB6, 0xFF, 0xEB, 0x56, 0xC5, 0x5E, 0xC2, 0x9B, 0x02,
    0x98, 0x75, 0x61, 0x3B, 0x11, 0x3F, 0x89, 0x60, 0x03, 0x97, 0x0C, 0x79, 0x8A, 0xA1, 0xD5, 0x5D,
    0xE2, 0x10, 0xAD, 0x43, 0x37, 0x5D, 0xB3, 0x8E, 0xB4, 0x2C, 0x77, 0xE7, 0xCD, 0x46, 0xCA, 0xFA,
    0xD6, 0x6A, 0x20, 0x1F, 0x70, 0xF4, 0x1E, 0xA4, 0xAB, 0x03, 0xF2, 0x21, 0x65, 0xB8, 0x44, 0xD8,
];

/// `id-Gost28147-89-CryptoPro-A-ParamSet`.
const CRYPTO_PRO_A: Packed = [
    0x93, 0xEE, 0xB3, 0x1B, 0x67, 0x47, 0x5A, 0xDA, 0x3E, 0x6A, 0x1D, 0x2F, 0x29, 0x2C, 0x9C, 0x95,
    0x88, 0xBD, 0x81, 0x70, 0xBA, 0x31, 0xD2, 0xAC, 0x1F, 0xD3, 0xF0, 0x6E, 0x70, 0x89, 0x0B, 0x08,
    0xA5, 0xC0, 0xE7, 0x86, 0x42, 0xF2, 0x45, 0xC2, 0xE6, 0x5B, 0x29, 0x43, 0xFC, 0xA4, 0x34, 0x59,
    0xCB, 0x0F, 0xC8, 0xF1, 0x04, 0x78, 0x7F, 0x37, 0xDD, 0x15, 0xAE, 0xBD, 0x51, 0x96, 0x66, 0xE4,
];

/// `id-Gost28147-89-CryptoPro-B-ParamSet`.
const CRYPTO_PRO_B: Packed = [
    0x80, 0xE7, 0x28, 0x50, 0x41, 0xC5, 0x73, 0x24, 0xB2, 0x00, 0xC2, 0xAB, 0x1A, 0xAD, 0xF6, 0xBE,
    0x34, 0x9B, 0x94, 0x98, 0x5D, 0x26, 0x5D, 0x13, 0x05, 0xD1, 0xAE, 0xC7, 0x9C, 0xB2, 0xBB, 0x31,
    0x29, 0x73, 0x1C, 0x7A, 0xE7, 0x5A, 0x41, 0x42, 0xA3, 0x8C, 0x07, 0xD9, 0xCF, 0xFF, 0xDF, 0x06,
    0xDB, 0x34, 0x6A, 0x6F, 0x68, 0x6E, 0x80, 0xFD, 0x76, 0x19, 0xE9, 0x85, 0xFE, 0x48, 0x35, 0xEC,
];

/// `id-Gost28147-89-CryptoPro-C-ParamSet`.
const CRYPTO_PRO_C: Packed = [
    0x10, 0x83, 0x8C, 0xA7, 0xB1, 0x26, 0xD9, 0x94, 0xC7, 0x50, 0xBB, 0x60, 0x2D, 0x01, 0x01, 0x85,
    0x9B, 0x45, 0x48, 0xDA, 0xD4, 0x9D, 0x5E, 0xE2, 0x05, 0xFA, 0x12, 0x2F, 0xF2, 0xA8, 0x24, 0x0E,
    0x48, 0x3B, 0x97, 0xFC, 0x5E, 0x72, 0x33, 0x36, 0x8F, 0xC9, 0xC6, 0x51, 0xEC, 0xD7, 0xE5, 0xBB,
    0xA9, 0x6E, 0x6A, 0x4D, 0x7A, 0xEF, 0xF0, 0x19, 0x66, 0x1C, 0xAF, 0xC3, 0x33, 0xB4, 0x7D, 0x78,
];

/// `id-Gost28147-89-CryptoPro-D-ParamSet`.
const CRYPTO_PRO_D: Packed = [
    0xFB, 0x11, 0x08, 0x31, 0xC6, 0xC5, 0xC0, 0x0A, 0x23, 0xBE, 0x8F, 0x66, 0xA4, 0x0C, 0x93, 0xF8,
    0x6C, 0xFA, 0xD2, 0x1F, 0x4F, 0xE7, 0x25, 0xEB, 0x5E, 0x60, 0xAE, 0x90, 0x02, 0x5D, 0xBB, 0x24,
    0x77, 0xA6, 0x71, 0xDC, 0x9D, 0xD2, 0x3A, 0x83, 0xE8, 0x4B, 0x64, 0xC5, 0xD0, 0x84, 0x57, 0x49,
    0x15, 0x99, 0x4C, 0xB7, 0xBA, 0x33, 0xE9, 0xAD, 0x89, 0x7F, 0xFD, 0x52, 0x31, 0x28, 0x16, 0x7E,
];

/// `id-tc26-gost-28147-param-Z` (RFC 7836 appendix C), in the same packing.
const TC26_Z: Packed = [
    0xC6, 0xBC, 0x75, 0x81, 0x48, 0x38, 0xFD, 0xE7, 0x62, 0x52, 0x5F, 0x2E, 0x23, 0x81, 0xA6, 0x5D,
    0xA9, 0x2D, 0x89, 0x60, 0x5A, 0xF4, 0x12, 0x95, 0xB5, 0xAF, 0x6C, 0x18, 0x9C, 0xD6, 0xDA, 0xC3,
    0xE1, 0xE7, 0x0B, 0xF4, 0x8E, 0x10, 0x97, 0x4F, 0xD4, 0x7A, 0x38, 0xBA, 0x77, 0x45, 0xE1, 0x06,
    0x0B, 0xC3, 0xB4, 0xD9, 0x3D, 0x9E, 0x43, 0xAC, 0xF0, 0x69, 0x2E, 0x3B, 0x1F, 0x0B, 0xC0, 0x72,
];

/// `id-GostR3411-94-TestParamSet` (RFC 4357 section 11.2): the substitution of the GOST R 34.11-94 test examples
/// (RFC 5831 section 7.1).
const HASH94_TEST: Packed = [
    0x4E, 0x57, 0x64, 0xD1, 0xAB, 0x8D, 0xCB, 0xBF, 0x94, 0x1A, 0x7A, 0x4D, 0x2C, 0xD1, 0x10, 0x10,
    0xD6, 0xA0, 0x57, 0x35, 0x8D, 0x38, 0xF2, 0xF7, 0x0F, 0x49, 0xD1, 0x5A, 0xEA, 0x2F, 0x8D, 0x94,
    0x62, 0xEE, 0x43, 0x09, 0xB3, 0xF4, 0xA6, 0xA2, 0x18, 0xC6, 0x98, 0xE3, 0xC1, 0x7C, 0xE5, 0x7E,
    0x70, 0x6B, 0x09, 0x66, 0xF7, 0x02, 0x3C, 0x8B, 0x55, 0x95, 0xBF, 0x28, 0x39, 0xB3, 0x2E, 0xCC,
];

/// `id-GostR3411-94-CryptoProParamSet` (RFC 4357 section 11.2).
const HASH94_CRYPTO_PRO: Packed = [
    0xA5, 0x74, 0x77, 0xD1, 0x4F, 0xFA, 0x66, 0xE3, 0x54, 0xC7, 0x42, 0x4A, 0x60, 0xEC, 0xB4, 0x19,
    0x82, 0x90, 0x9D, 0x75, 0x1D, 0x4F, 0xC9, 0x0B, 0x3B, 0x12, 0x2F, 0x54, 0x79, 0x08, 0xA0, 0xAF,
    0xD1, 0x3E, 0x1A, 0x38, 0xC7, 0xB1, 0x81, 0xC6, 0xE6, 0x56, 0x05, 0x87, 0x03, 0x25, 0xEB, 0xFE,
    0x9C, 0x6D, 0xF8, 0x6D, 0x2E, 0xAB, 0xDE, 0x20, 0xBA, 0x89, 0x3C, 0x92, 0xF8, 0xD3, 0x53, 0xBC,
];

/// The substitution as `K1..K8`, each a 16-entry table.
type Boxes = [[u8; 16]; 8];

const fn unpack(p: &Packed) -> Boxes {
    let mut out = [[0u8; 16]; 8];
    let mut row = 0;
    while row < 16 {
        let mut b = 0;
        while b < 4 {
            let v = p[4 * row + b];
            out[2 * b][row] = v >> 4;
            out[2 * b + 1][row] = v & 0x0f;
            b += 1;
        }
        row += 1;
    }
    out
}

static BOXES: [Boxes; 8] = [
    unpack(&TEST),
    unpack(&CRYPTO_PRO_A),
    unpack(&CRYPTO_PRO_B),
    unpack(&CRYPTO_PRO_C),
    unpack(&CRYPTO_PRO_D),
    unpack(&TC26_Z),
    unpack(&HASH94_TEST),
    unpack(&HASH94_CRYPTO_PRO),
];

/// The substitution box set of a [`Gost28147`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ParamSet {
    /// `id-Gost28147-89-TestParamSet` (RFC 4357 section 11.1): for tests; no key meshing.
    Test,
    /// `id-Gost28147-89-CryptoPro-A-ParamSet`.
    CryptoProA,
    /// `id-Gost28147-89-CryptoPro-B-ParamSet`.
    CryptoProB,
    /// `id-Gost28147-89-CryptoPro-C-ParamSet`.
    CryptoProC,
    /// `id-Gost28147-89-CryptoPro-D-ParamSet`.
    CryptoProD,
    /// `id-tc26-gost-28147-param-Z` (RFC 7836 appendix C): the set of Magma and of the TLS suite
    /// `TLS_GOSTR341112_256_WITH_28147_CNT_IMIT` (RFC 9189 section 4.3.1).
    Tc26Z,
    /// `id-GostR3411-94-TestParamSet` (RFC 4357 section 11.2): the substitution inside the test hash of RFC 5831
    /// section 7. Not a cipher parameter set of any protocol; it is here because the hash is built on this cipher.
    Hash94Test,
    /// `id-GostR3411-94-CryptoProParamSet` (RFC 4357 section 11.2): the substitution inside GOST R 34.11-94 of DNSSEC
    /// (RFC 5933) and the CryptoPro suites.
    Hash94CryptoPro,
}

impl ParamSet {
    /// Every set.
    pub const ALL: [Self; 8] = [
        Self::Test,
        Self::CryptoProA,
        Self::CryptoProB,
        Self::CryptoProC,
        Self::CryptoProD,
        Self::Tc26Z,
        Self::Hash94Test,
        Self::Hash94CryptoPro,
    ];

    fn boxes(self) -> &'static Boxes {
        &BOXES[self as usize]
    }

    /// The 64 octets of the set as RFC 4357 section 11.1 packs them (row `x`: `K1(x)K2(x)` in the first octet, and so on).
    #[must_use]
    pub const fn packed(self) -> [u8; 64] {
        match self {
            Self::Test => TEST,
            Self::CryptoProA => CRYPTO_PRO_A,
            Self::CryptoProB => CRYPTO_PRO_B,
            Self::CryptoProC => CRYPTO_PRO_C,
            Self::CryptoProD => CRYPTO_PRO_D,
            Self::Tc26Z => TC26_Z,
            Self::Hash94Test => HASH94_TEST,
            Self::Hash94CryptoPro => HASH94_CRYPTO_PRO,
        }
    }

    /// Whether RFC 4357 section 2.3 pairs the set with the CryptoPro key meshing: every set of that RFC but the test set
    /// does. [`ParamSet::Tc26Z`] says `true` because RFC 9189 section 4.3.2 and section 4.3.3 use it with that meshing;
    /// a caller that wants another pairing passes the flag itself.
    #[must_use]
    pub const fn default_key_meshing(self) -> bool {
        !matches!(self, Self::Test | Self::Hash94Test | Self::Hash94CryptoPro)
    }
}

/// A 32-octet key this module derived or unwrapped: secret, redacted in `Debug`, wiped on drop, compared in constant time.
pub struct DerivedKey(ct::Secret<[u8; 32]>);

impl DerivedKey {
    /// The key octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl core::fmt::Debug for DerivedKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DerivedKey{ <redacted> }")
    }
}

impl PartialEq for DerivedKey {
    fn eq(&self, other: &Self) -> bool {
        ct::eq(&*self.0, &*other.0)
    }
}

impl Eq for DerivedKey {}

/// Which rounds a pass runs.
#[derive(Clone, Copy)]
enum Pass {
    /// 32 rounds, keys `X0..X7` three times then `X7..X0`.
    Encrypt,
    /// 32 rounds, the reverse order.
    Decrypt,
    /// The first `n` rounds of the encryption order, every round swapping the halves (the MAC passes use 16; the
    /// diversification of RFC 4357 section 7 uses 8).
    First(usize),
}

/// GOST 28147-89 with a key and a parameter set.
pub struct Gost28147 {
    /// `X0..X7`, boxed and wiped on drop.
    keys: ct::Secret<Box<[u32; 8]>>,
    set: ParamSet,
}

impl core::fmt::Debug for Gost28147 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Gost28147{{ set: {:?}, key: <redacted> }}", self.set)
    }
}

impl Clone for Gost28147 {
    fn clone(&self) -> Self {
        Self {
            keys: ct::Secret::new(Box::new(**self.keys)),
            set: self.set,
        }
    }
}

#[cfg(feature = "fips-mode")]
const NOT_APPROVED: &str =
    "FIPS mode: GOST 28147-89 is not an approved algorithm (SP 800-131A Rev. 2)";

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

impl Gost28147 {
    /// Sets the key from 32 octets (`X0` is the first four, little-endian).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] unless `key` is 32 octets; [`Error::Fips`] in the FIPS mode.
    pub fn new(key: &[u8], set: ParamSet) -> Result<Self, Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, NOT_APPROVED)?;
        let key: &[u8; 32] = key
            .try_into()
            .map_err(|_| Error::Invalid("GOST 28147-89 key length"))?;
        let mut keys = ct::Secret::new(Box::new([0u32; 8]));
        for (k, w) in keys.iter_mut().zip(key.chunks_exact(4)) {
            *k = le32(w);
        }
        Ok(Self { keys, set })
    }

    /// A cipher for the hash and the derivations of this crate: no FIPS-mode check, because their own entry points make it.
    pub(crate) fn from_octets(key: &[u8; 32], set: ParamSet) -> Self {
        let mut c = Self {
            keys: ct::Secret::new(Box::new([0u32; 8])),
            set,
        };
        c.set_key(key);
        c
    }

    /// [`Gost28147::new`] after the rules of `policy`: the algorithm must be allowed (`Alg::Gost28147`).
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`Gost28147::new`].
    pub fn new_under_policy(
        key: &[u8],
        set: ParamSet,
        policy: &crate::policy::Policy,
    ) -> Result<Self, Error> {
        policy.check_alg(crate::policy::Alg::Gost28147)?;
        Self::new(key, set)
    }

    /// The parameter set.
    #[must_use]
    pub const fn param_set(&self) -> ParamSet {
        self.set
    }

    /// The round function `f`: substitution of the eight nibbles of `x`, then rotation by 11 towards the high end.
    fn f(&self, x: u32) -> u32 {
        let mut out = 0u32;
        for (i, k) in self.set.boxes().iter().enumerate() {
            let nib = ((x >> (4 * i)) & 0xf) as u8;
            out |= u32::from(sbox::lookup_small(k, nib)) << (4 * i);
        }
        out.rotate_left(11)
    }

    fn key_index(pass: Pass, r: usize) -> usize {
        match pass {
            Pass::Encrypt if r >= 24 => 31 - r,
            Pass::Decrypt if r >= 8 => 7 - r % 8,
            Pass::Decrypt => r,
            Pass::Encrypt | Pass::First(_) => r % 8,
        }
    }

    /// Runs `pass` on the two halves.
    fn run(&self, mut n1: u32, mut n2: u32, pass: Pass) -> (u32, u32) {
        let total = match pass {
            Pass::First(n) => n,
            Pass::Encrypt | Pass::Decrypt => 32,
        };
        let full = matches!(pass, Pass::Encrypt | Pass::Decrypt);
        for r in 0..total {
            let k = self.keys[Self::key_index(pass, r)];
            let t = self.f(n1.wrapping_add(k)) ^ n2;
            if full && r == 31 {
                // the last round writes N2 and leaves N1 (RFC 5830 section 5.1)
                n2 = t;
            } else {
                n2 = n1;
                n1 = t;
            }
        }
        (n1, n2)
    }

    fn crypt(&self, block: &mut [u8; 8], pass: Pass) {
        let (n1, n2) = self.run(le32(&block[..4]), le32(&block[4..]), pass);
        block[..4].copy_from_slice(&n1.to_le_bytes());
        block[4..].copy_from_slice(&n2.to_le_bytes());
    }

    fn set_key(&mut self, key: &[u8; 32]) {
        for (k, w) in self.keys.iter_mut().zip(key.chunks_exact(4)) {
            *k = le32(w);
        }
    }

    /// The CryptoPro key meshing of RFC 4357 section 2.3.2: `K := decryptECB (K, C)`. The caller transforms the
    /// initialisation vector or state it holds, if its mode has one (`E_{K'} (IVn)`).
    pub fn mesh_key(&mut self) {
        let mut next = ct::Secret::new([0u8; 32]);
        next.copy_from_slice(&MESH_C);
        for chunk in next.chunks_exact_mut(8) {
            let mut b = [0u8; 8];
            b.copy_from_slice(chunk);
            self.crypt(&mut b, Pass::Decrypt);
            chunk.copy_from_slice(&b);
            ct::zeroize(&mut b);
        }
        self.set_key(&next);
    }

    /// Encrypts one block with the first `rounds` rounds only (RFC 5830 section 8 uses 16, RFC 4357 section 7 uses 8).
    fn first_rounds(&self, block: &mut [u8; 8], rounds: usize) {
        self.crypt(block, Pass::First(rounds));
    }
}

impl BlockCipher for Gost28147 {
    const BLOCK_LEN: usize = BLOCK_LEN;
    type Block = [u8; 8];

    fn encrypt_blocks(&self, blocks: &mut [[u8; 8]]) {
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid(NOT_APPROVED);
        for b in blocks {
            self.crypt(b, Pass::Encrypt);
        }
    }

    fn decrypt_blocks(&self, blocks: &mut [[u8; 8]]) {
        #[cfg(feature = "fips-mode")]
        crate::fips::forbid(NOT_APPROVED);
        for b in blocks {
            self.crypt(b, Pass::Decrypt);
        }
    }

    fn mode_gate(&self, decrypt: bool) -> Result<(), Error> {
        let _ = decrypt;
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, NOT_APPROVED)?;
        Ok(())
    }
}

/// `a + b` modulo `2^32 - 1` with the end-around carry of the adder `CM4` (RFC 5830 section 6.1): a sum of `2^32 - 1`
/// stays and is not folded to zero.
fn add_mod_2_32_minus_1(a: u32, b: u32) -> u32 {
    let (s, carry) = a.overflowing_add(b);
    s.wrapping_add(u32::from(carry))
}

/// The counter mode of RFC 5830 section 6, as a stream: the gamma blocks are `A (N3, N4)` after each step of the
/// counter registers, and the data is XORed with them. With key meshing the key is replaced after every 1024 octets
/// (RFC 4357 section 2.3.2); a stream has to be used in order and in one piece.
pub struct Cnt {
    cipher: Gost28147,
    n3: u32,
    n4: u32,
    gamma: ct::Secret<[u8; 8]>,
    used: usize,
    count: usize,
    meshing: bool,
}

impl core::fmt::Debug for Cnt {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Cnt{ <redacted> }")
    }
}

impl Cnt {
    /// Starts a stream: the cipher (consumed, because the meshing changes its key), the 8 octet synchro message `S`, and
    /// whether the CryptoPro key meshing is used.
    #[must_use]
    pub fn new(cipher: Gost28147, iv: &[u8; 8], meshing: bool) -> Self {
        let mut y = *iv;
        cipher.crypt(&mut y, Pass::Encrypt);
        let s = Self {
            cipher,
            n3: le32(&y[..4]),
            n4: le32(&y[4..]),
            gamma: ct::Secret::new([0u8; 8]),
            used: 8,
            count: 0,
            meshing,
        };
        ct::zeroize(&mut y);
        s
    }

    fn next_gamma(&mut self) {
        self.n4 = add_mod_2_32_minus_1(self.n4, C1);
        self.n3 = self.n3.wrapping_add(C2);
        let mut b = [0u8; 8];
        b[..4].copy_from_slice(&self.n3.to_le_bytes());
        b[4..].copy_from_slice(&self.n4.to_le_bytes());
        self.cipher.crypt(&mut b, Pass::Encrypt);
        self.gamma.copy_from_slice(&b);
        ct::zeroize(&mut b);
        self.used = 0;
    }

    /// XORs the next `buf.len()` octets of gamma into `buf`.
    pub fn apply(&mut self, buf: &mut [u8]) {
        for b in buf {
            if self.used == 8 {
                if self.meshing && self.count == MESHING_PERIOD {
                    self.cipher.mesh_key();
                    // IV0[i+1] = encryptECB (K[i+1], IVn[i]) with the counter registers as the IV
                    let mut b = [0u8; 8];
                    b[..4].copy_from_slice(&self.n3.to_le_bytes());
                    b[4..].copy_from_slice(&self.n4.to_le_bytes());
                    self.cipher.crypt(&mut b, Pass::Encrypt);
                    self.n3 = le32(&b[..4]);
                    self.n4 = le32(&b[4..]);
                    ct::zeroize(&mut b);
                    self.count = 0;
                }
                self.next_gamma();
            }
            *b ^= self.gamma[self.used];
            self.used += 1;
            self.count += 1;
        }
    }
}

impl Drop for Cnt {
    fn drop(&mut self) {
        self.n3 = 0;
        self.n4 = 0;
        core::hint::black_box((&self.n3, &self.n4));
    }
}

/// `encryptCFB (IV, K, data)` of GOST 28147-89 (RFC 5830 section 7), whole 64-bit blocks, in place: the feedback is
/// the ciphertext block. No key meshing: this is the function RFC 4357 sections 6.5 and 7 call.
///
/// # Errors
///
/// [`Error::Invalid`] unless the length is a multiple of 8.
pub fn cfb_encrypt_in_place(
    cipher: &Gost28147,
    iv: &[u8; 8],
    data: &mut [u8],
) -> Result<(), Error> {
    if data.len() % 8 != 0 {
        return Err(Error::Invalid(
            "GOST 28147-89 CFB length not a multiple of 8",
        ));
    }
    let mut fb = ct::Secret::new(*iv);
    for chunk in data.chunks_exact_mut(8) {
        let mut g = *fb;
        cipher.crypt(&mut g, Pass::Encrypt);
        for (c, k) in chunk.iter_mut().zip(g) {
            *c ^= k;
        }
        fb.copy_from_slice(chunk);
        ct::zeroize(&mut g);
    }
    Ok(())
}

/// The reverse of [`cfb_encrypt_in_place`].
///
/// # Errors
///
/// [`Error::Invalid`] unless the length is a multiple of 8.
pub fn cfb_decrypt_in_place(
    cipher: &Gost28147,
    iv: &[u8; 8],
    data: &mut [u8],
) -> Result<(), Error> {
    if data.len() % 8 != 0 {
        return Err(Error::Invalid(
            "GOST 28147-89 CFB length not a multiple of 8",
        ));
    }
    let mut fb = ct::Secret::new(*iv);
    for chunk in data.chunks_exact_mut(8) {
        let mut g = *fb;
        cipher.crypt(&mut g, Pass::Encrypt);
        fb.copy_from_slice(chunk);
        for (c, k) in chunk.iter_mut().zip(g) {
            *c ^= k;
        }
        ct::zeroize(&mut g);
    }
    Ok(())
}

/// The MAC `gost28147IMIT` (RFC 9189 section 8.4, RFC 5830 section 8) as a stream: the message is zero-padded to a
/// multiple of 8 octets, the first block is XORed with the 8-octet `IV`, and each block goes through the first 16
/// rounds of the cipher added into the running value; the MAC is the first four octets of the final value (the
/// 32 most significant bits of `N1`). With key meshing the key is replaced after every 1024 octets absorbed.
///
/// [`Imit::value`] does not consume the state: TLS (RFC 9189 section 4.1.2) takes the MAC after every record of one
/// running computation.
pub struct Imit {
    cipher: Gost28147,
    state: ct::Secret<[u8; 8]>,
    buf: [u8; 8],
    used: usize,
    total: u64,
    count: usize,
    meshing: bool,
}

impl core::fmt::Debug for Imit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Imit{ <redacted> }")
    }
}

impl Clone for Imit {
    fn clone(&self) -> Self {
        Self {
            cipher: self.cipher.clone(),
            state: ct::Secret::new(*self.state),
            buf: self.buf,
            used: self.used,
            total: self.total,
            count: self.count,
            meshing: self.meshing,
        }
    }
}

impl Imit {
    /// Starts a MAC with the cipher, the initial value and whether the CryptoPro key meshing is used.
    #[must_use]
    pub fn new(cipher: Gost28147, iv: &[u8; 8], meshing: bool) -> Self {
        Self {
            cipher,
            state: ct::Secret::new(*iv),
            buf: [0; 8],
            used: 0,
            total: 0,
            count: 0,
            meshing,
        }
    }

    fn absorb(&mut self, block: [u8; 8]) {
        if self.meshing && self.count == MESHING_PERIOD {
            self.cipher.mesh_key();
            self.count = 0;
        }
        for (s, b) in self.state.iter_mut().zip(block) {
            *s ^= b;
        }
        let mut st = *self.state;
        self.cipher.first_rounds(&mut st, 16);
        self.state.copy_from_slice(&st);
        ct::zeroize(&mut st);
        self.count += 8;
    }

    /// Absorbs message octets.
    pub fn update(&mut self, data: &[u8]) {
        self.total += data.len() as u64;
        for &b in data {
            self.buf[self.used] = b;
            self.used += 1;
            if self.used == 8 {
                let blk = self.buf;
                self.absorb(blk);
                self.used = 0;
            }
        }
    }

    /// The MAC of everything absorbed so far, zero-padded to a block; the state is not changed.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when nothing was absorbed (the standard has a message of at least one block).
    pub fn value(&self) -> Result<[u8; IMIT_LEN], Error> {
        if self.total == 0 {
            return Err(Error::Invalid("GOST 28147-89 IMIT of an empty message"));
        }
        let mut tmp = self.clone();
        if tmp.used > 0 {
            for b in &mut tmp.buf[tmp.used..] {
                *b = 0;
            }
            let blk = tmp.buf;
            tmp.absorb(blk);
        }
        let mut out = [0u8; IMIT_LEN];
        out.copy_from_slice(&tmp.state[..IMIT_LEN]);
        Ok(out)
    }
}

impl Drop for Imit {
    fn drop(&mut self) {
        ct::zeroize(&mut self.buf);
    }
}

/// `gost28147IMIT (IV, K, M)` in one call, no key meshing (RFC 9189 section 8.4, RFC 4357 section 6.1).
///
/// # Errors
///
/// [`Error::Invalid`] for an empty message.
pub fn imit(cipher: &Gost28147, iv: &[u8; 8], message: &[u8]) -> Result<[u8; IMIT_LEN], Error> {
    let mut m = Imit::new(cipher.clone(), iv, false);
    m.update(message);
    m.value()
}

/// The CryptoPro KEK diversification of RFC 4357 section 6.5, `K (UKM)`: eight rounds of
/// `K[i+1] = encryptCFB (S[i], K[i], K[i])` with `S[i]` the two 32-bit sums of the key words selected by the bits of
/// octet `i` of `ukm` and by their complements (bit 0 of an octet is its least significant bit, the words
/// little-endian). The set is the cipher's; RFC 9189 section 8.3.2 names this `CPDivers` for the 28147 suite.
#[must_use]
pub fn cryptopro_kek_diversify(key: &[u8; 32], ukm: &[u8; 8], set: ParamSet) -> DerivedKey {
    #[cfg(feature = "fips-mode")]
    crate::fips::forbid(NOT_APPROVED);
    DerivedKey(kek_diversify_raw(key, *ukm, set))
}

fn kek_diversify_raw(key: &[u8; 32], ukm: [u8; 8], set: ParamSet) -> ct::Secret<[u8; 32]> {
    let mut k = ct::Secret::new(*key);
    for a in ukm {
        let mut s1 = 0u32;
        let mut s2 = 0u32;
        for (j, w) in k.chunks_exact(4).enumerate() {
            let w = le32(w);
            // bit j of the octet, branch-free: all ones when set
            let m = 0u32.wrapping_sub(u32::from((a >> j) & 1));
            s1 = s1.wrapping_add(w & m);
            s2 = s2.wrapping_add(w & !m);
        }
        let mut s = ct::Secret::new([0u8; 8]);
        s[..4].copy_from_slice(&s1.to_le_bytes());
        s[4..].copy_from_slice(&s2.to_le_bytes());
        // the new key is the CFB encryption of the old key under the old key
        let mut next = ct::Secret::new(*k);
        let c = Gost28147::from_octets(&k, set);
        let _ = cfb_encrypt_in_place(&c, &s, &mut *next);
        *k = *next;
    }
    k
}

/// The secret key diversification of RFC 4357 section 7: `D` (4 to 40 octets) is cloned to a 40 octet blob `UKM | SRCKEY`
/// and the result is `Kd = encryptCFB (UKM, K (UKM), SRCKEY)`, where `K (UKM)` is the section 6.5 construction with
/// `S[i] = (0, 0, 0, UKM[i], ff, ff, ff, ff xor UKM[i])` and only eight rounds in each encryption step of it.
///
/// No test vector of this construction is published in the RFC series read here; it follows the text only (see
/// `docs/notes/gost-symmetric.md`).
///
/// # Errors
///
/// [`Error::Invalid`] unless `d` is 4 to 40 octets.
pub fn cryptopro_diversify(key: &[u8; 32], d: &[u8], set: ParamSet) -> Result<DerivedKey, Error> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(false, NOT_APPROVED)?;
    if !(4..=40).contains(&d.len()) {
        return Err(Error::Invalid("diversification data is 4 to 40 octets"));
    }
    let mut blob = ct::Secret::new([0u8; 40]);
    for (i, b) in blob.iter_mut().enumerate() {
        *b = d[i % d.len()];
    }
    let mut ukm = [0u8; 8];
    ukm.copy_from_slice(&blob[..8]);
    let mut k = ct::Secret::new(*key);
    for &u in &ukm {
        let s = [0, 0, 0, u, 0xff, 0xff, 0xff, 0xff ^ u];
        let c = Gost28147::from_octets(&k, set);
        let mut next = ct::Secret::new(*k);
        let mut fb = s;
        for chunk in next.chunks_exact_mut(8) {
            let mut g = fb;
            c.first_rounds(&mut g, 8);
            for (x, y) in chunk.iter_mut().zip(g) {
                *x ^= y;
            }
            fb.copy_from_slice(chunk);
            ct::zeroize(&mut g);
        }
        *k = *next;
    }
    let c = Gost28147::from_octets(&k, set);
    let mut out = ct::Secret::new([0u8; 32]);
    out.copy_from_slice(&blob[8..]);
    cfb_encrypt_in_place(&c, &ukm, &mut *out)?;
    Ok(DerivedKey(out))
}

/// The key export of RFC 4357 section 6.1 and RFC 9189 section 8.2.2 (`KExp28147`): `UKM | ECB-Encrypt (K, CEK) |
/// gost28147IMIT (UKM, K, CEK)`, 44 octets.
#[must_use]
pub fn kexp28147(cipher: &Gost28147, ukm: &[u8; 8], cek: &[u8; 32]) -> [u8; 44] {
    let mut out = [0u8; 44];
    out[..8].copy_from_slice(ukm);
    let mut enc = ct::Secret::new(*cek);
    for chunk in enc.chunks_exact_mut(8) {
        let mut b = [0u8; 8];
        b.copy_from_slice(chunk);
        cipher.crypt(&mut b, Pass::Encrypt);
        chunk.copy_from_slice(&b);
    }
    out[8..40].copy_from_slice(&*enc);
    let mac = imit(cipher, ukm, cek).unwrap_or([0; IMIT_LEN]);
    out[40..].copy_from_slice(&mac);
    out
}

/// The key import (`KImp28147`, RFC 4357 section 6.2): the 44 octets are `UKM | CEK_ENC | CEK_MAC`; the CEK is
/// decrypted and its MAC checked.
///
/// # Errors
///
/// [`Error::Invalid`] for a wrong length or a MAC mismatch.
pub fn kimp28147(cipher: &Gost28147, wrapped: &[u8]) -> Result<DerivedKey, Error> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(false, NOT_APPROVED)?;
    if wrapped.len() != 44 {
        return Err(Error::Invalid("a wrapped GOST 28147-89 key is 44 octets"));
    }
    let mut ukm = [0u8; 8];
    ukm.copy_from_slice(&wrapped[..8]);
    let mut cek = ct::Secret::new([0u8; 32]);
    cek.copy_from_slice(&wrapped[8..40]);
    for chunk in cek.chunks_exact_mut(8) {
        let mut b = [0u8; 8];
        b.copy_from_slice(chunk);
        cipher.crypt(&mut b, Pass::Decrypt);
        chunk.copy_from_slice(&b);
    }
    let mac = imit(cipher, &ukm, &*cek)?;
    if ct::eq(&mac, &wrapped[40..]) {
        Ok(DerivedKey(cek))
    } else {
        Err(Error::Invalid("GOST 28147-89 key wrap MAC mismatch"))
    }
}

/// The CryptoPro key wrap of RFC 4357 section 6.3: the KEK is diversified with `ukm` (section 6.5), then the wrap is
/// that of section 6.1 under the diversified key. 44 octets.
#[must_use]
pub fn cryptopro_wrap(kek: &[u8; 32], ukm: &[u8; 8], cek: &[u8; 32], set: ParamSet) -> [u8; 44] {
    #[cfg(feature = "fips-mode")]
    crate::fips::forbid(NOT_APPROVED);
    let dk = kek_diversify_raw(kek, *ukm, set);
    kexp28147(&Gost28147::from_octets(&dk, set), ukm, cek)
}

/// The CryptoPro key unwrap of RFC 4357 section 6.4.
///
/// # Errors
///
/// As [`kimp28147`].
pub fn cryptopro_unwrap(
    kek: &[u8; 32],
    wrapped: &[u8],
    set: ParamSet,
) -> Result<DerivedKey, Error> {
    if wrapped.len() != 44 {
        return Err(Error::Invalid("a wrapped GOST 28147-89 key is 44 octets"));
    }
    let mut ukm = [0u8; 8];
    ukm.copy_from_slice(&wrapped[..8]);
    let dk = kek_diversify_raw(kek, ukm, set);
    kimp28147(&Gost28147::from_octets(&dk, set), wrapped)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 5830 section 6.1: the adder `CM4` adds modulo `2^32 - 1` with the carry added back, and `2^32 - 1` itself stays.
    #[test]
    fn the_adder_is_modulo_2_32_minus_1_with_end_around_carry() {
        assert_eq!(add_mod_2_32_minus_1(0xffff_ffff, 0), 0xffff_ffff);
        assert_eq!(add_mod_2_32_minus_1(0xffff_fffe, 1), 0xffff_ffff);
        assert_eq!(add_mod_2_32_minus_1(0xffff_fffe, 2), 1);
        assert_eq!(add_mod_2_32_minus_1(0xffff_ffff, 1), 1);
        assert_eq!(add_mod_2_32_minus_1(0x8000_0000, 0x8000_0000), 1);
        assert_eq!(add_mod_2_32_minus_1(3, 4), 7);
    }

    #[test]
    fn packed_tables_unpack_to_the_printed_columns() {
        // RFC 4357 section 11.1 prints CryptoPro-A as K1 = 9 6 3 2 8 B 1 7 A 4 E F C 0 D 5
        let b = unpack(&CRYPTO_PRO_A);
        assert_eq!(
            b[0],
            [9, 6, 3, 2, 8, 0xB, 1, 7, 0xA, 4, 0xE, 0xF, 0xC, 0, 0xD, 5]
        );
        // RFC 7836 appendix C: K1 = c 4 6 2 a 5 b 9 e 8 d 7 0 3 f 1
        let z = unpack(&TC26_Z);
        assert_eq!(
            z[0],
            [0xc, 4, 6, 2, 0xa, 5, 0xb, 9, 0xe, 8, 0xd, 7, 0, 3, 0xf, 1]
        );
        assert_eq!(
            z[7],
            [1, 7, 0xe, 0xd, 0, 5, 8, 3, 4, 0xf, 0xa, 6, 9, 0xc, 0xb, 2]
        );
    }

    #[test]
    fn every_box_is_a_permutation() {
        for b in &BOXES {
            for k in b {
                let mut seen = 0u32;
                for &v in k {
                    seen |= 1 << v;
                }
                assert_eq!(seen, 0xffff);
            }
        }
    }

    #[test]
    fn keys_and_stream_state_are_wiped_on_drop() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8 + 1);
        let before = ct::observe::nonzero_drops();
        drop(Gost28147::new(&key, ParamSet::Tc26Z).unwrap());
        assert!(ct::observe::nonzero_drops() > before, "the key words");

        let c = Gost28147::new(&key, ParamSet::Tc26Z).unwrap();
        let before = ct::observe::nonzero_drops();
        let mut s = Cnt::new(c.clone(), &[7; 8], true);
        s.apply(&mut [0u8; 20]);
        drop(s);
        // the cipher inside and the gamma block
        assert!(ct::observe::nonzero_drops() >= before + 2, "Cnt");

        let before = ct::observe::nonzero_drops();
        let mut m = Imit::new(c.clone(), &[7; 8], false);
        m.update(&[1u8; 20]);
        let _ = m.value().unwrap();
        drop(m);
        assert!(ct::observe::nonzero_drops() >= before + 2, "Imit");

        let before = ct::observe::nonzero_drops();
        drop(cryptopro_kek_diversify(&key, &[3; 8], ParamSet::CryptoProA));
        assert!(
            ct::observe::nonzero_drops() >= before + 3,
            "diversification"
        );
    }
}
