//! SLH-DSA (FIPS 205, the Stateless Hash-Based Digital Signature Standard), all twelve parameter sets: SLH-DSA-SHA2 and
//! SLH-DSA-SHAKE at 128, 192 and 256 bits, each in the small (`s`) and the fast (`f`) shape. First-party, `no_std` with
//! `alloc`.
//!
//! Everything is read from FIPS 205 (`docs/notes/slhdsa.md`): the addresses and member functions of section 4.2 and 4.3
//! (Tables 1 and 3), `base_2b` (Algorithm 4), WOTS+ (Algorithms 5 to 8), XMSS (9 to 11), the hypertree (12 and 13), FORS
//! (14 to 17), the internal functions of section 9 (18 to 20), the external functions of section 10 (21 to 25), the
//! parameter sets of Table 2 and the hash instantiations of section 11 (SHAKE256 in 11.1, SHA-256 and SHA-512 with MGF1 and
//! HMAC in 11.2 with the compressed address of Figure 18). Nothing is typed from memory: the sizes are computed from the
//! parameters and a test compares them with the figures of Table 2.
//!
//! # API
//!
//! * [`ParameterSet`] names the set and gives the sizes of Table 2 and the OIDs of RFC 9909.
//! * [`SlhDsaKey`] is a key pair: [`SlhDsaKey::generate`] (`slh_keygen`, Algorithm 21, the caller supplies the randomness),
//!   [`SlhDsaKey::from_seeds`] (`slh_keygen_internal`, Algorithm 18) and [`SlhDsaKey::from_private_key_bytes`] (the key
//!   check of section 3.1: `PK.root` is recomputed). Its signing methods are [`SlhDsaKey::sign`] (hedged, Algorithm 22),
//!   [`SlhDsaKey::sign_deterministic`] (`opt_rand = PK.seed`), [`SlhDsaKey::sign_with_rand`], [`SlhDsaKey::sign_prehash`]
//!   (`HashSLH-DSA`, Algorithm 23) and [`SlhDsaKey::sign_internal`] (Algorithm 19, for known-answer tests).
//! * [`PublicKey`] and [`verify`] are verification (Algorithms 20, 24 and 25) with the length check of Algorithm 20.
//! * [`PreHash`] names the pre-hash functions of `HashSLH-DSA` with their DER-encoded OIDs.
//!
//! The encodings are the ones of the standard: a public key is `PK.seed || PK.root` (Figure 16, `2n` octets), a private key
//! is `SK.seed || SK.prf || PK.seed || PK.root` (Figure 15, `4n` octets) and a signature is `R || SIG_FORS || SIG_HT`
//! (Figures 14, 13 and 17). The key types are by parameter set: a public key of one set is no valid key of another with
//! the same length, so the set is always named.
//!
//! The pure interface is the one a protocol should use ("In general, the pure version is preferred", section 10.2).
//! `HashSLH-DSA` is **not** on the CNSA 2.0 profile, which lists no SLH-DSA at all (`docs/notes/slhdsa.md`).
//!
//! # Constant time and secrets
//!
//! The only secrets are `SK.seed` and `SK.prf`. They are input to the hash functions (`PRF` and `PRF_msg`) and nothing
//! else: there is no branch and no memory index on a secret, because every index of the algorithm (the digits of the
//! WOTS+ message, the FORS leaf indices, the tree and leaf addresses) is derived from the message digest `H_msg(R, PK.seed,
//! PK.root, M)` or from a public key, and `R` is released in the signature. Those indices are public once a signature is
//! released, which `docs/notes/secret-flow.md` records. The private key, the seeds copied into hash states and the WOTS+
//! and FORS secret values are wiped (best effort, `ct`) and `Debug` prints no octet. Verification works on public data.
//!
//! # Speed
//!
//! The `s` sets sign slowly by design (a hypertree of height 63 or 64 and FORS trees of height 12 or 14); `docs/notes/
//! slhdsa.md` has the timings.
//!
//! # Example
//!
//! ```
//! use cryptokit::slhdsa::{ParameterSet, PublicKey, SlhDsaKey};
//!
//! let set = ParameterSet::Shake128f;
//! // the caller's random octets: SK.seed, SK.prf and PK.seed
//! let key = SlhDsaKey::from_seeds(set, &[1; 16], &[2; 16], &[3; 16]).unwrap();
//! let sig = key.sign_deterministic(b"message", b"").unwrap();
//! assert_eq!(sig.len(), set.signature_len());
//! let public = PublicKey::from_bytes(set, key.public_key().as_bytes()).unwrap();
//! public.verify(b"message", b"", &sig).unwrap();
//! assert!(public.verify(b"other", b"", &sig).is_err());
//! ```
#![allow(
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    clippy::similar_names,
    clippy::too_many_arguments
)]

use alloc::vec::Vec;
use core::fmt;

use crate::ct::{self, Secret};
use crate::error::{Error, Result};
use crate::hash::Hash;
use crate::hmac::Hmac;
use crate::sha2::{Sha256, Sha512};
use crate::sha3::Shake256;

// ---------------------------------------------------------------------------------------------------------------------
// Constants and parameter sets (section 5, Table 2)
// ---------------------------------------------------------------------------------------------------------------------

/// The largest `n` (security parameter, in octets) of any set.
const MAX_N: usize = 32;
/// An `n`-octet value held in a buffer of the largest size; the first `n` octets are the value and the rest are zero.
type Node = [u8; MAX_N];
/// `lg_w`: bits per hash chain, 4 for every parameter set (section 5).
const LG_W: u32 = 4;
/// `w = 2^lg_w` (Equation 5.1).
const W: u32 = 1 << LG_W;
/// `len2` (Equation 5.3, Algorithm 1): 3 for every set.
const LEN2: usize = 3;
/// The largest `len = 2n + len2`.
const MAX_LEN: usize = 2 * MAX_N + LEN2;
/// The largest `h'` of any set (9).
const MAX_HP: usize = 9;
/// The longest context (Algorithms 22 to 25).
const MAX_CTX: usize = 255;

/// `len2` as Algorithm 1 (`gen_len2`) computes it, in integer arithmetic.
const fn gen_len2(n: usize, lg_w: u32) -> usize {
    let w = 1u64 << lg_w;
    let len1 = (8 * n).div_ceil(lg_w as usize);
    let max_checksum = len1 as u64 * (w - 1);
    let mut len2 = 1;
    let mut capacity = w;
    while capacity <= max_checksum {
        len2 += 1;
        capacity *= w;
    }
    len2
}

const _: () = {
    // Equation 5.2 to 5.4 for the three values of n: len1 = 2n, len2 = 3, len = 2n + 3
    assert!(gen_len2(16, LG_W) == LEN2 && gen_len2(24, LG_W) == LEN2 && gen_len2(32, LG_W) == LEN2);
    assert!(W == 16);
};

/// The twelve parameter sets of FIPS 205 (Table 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ParameterSet {
    /// SLH-DSA-SHA2-128s, security category 1.
    Sha2_128s,
    /// SLH-DSA-SHA2-128f, security category 1.
    Sha2_128f,
    /// SLH-DSA-SHA2-192s, security category 3.
    Sha2_192s,
    /// SLH-DSA-SHA2-192f, security category 3.
    Sha2_192f,
    /// SLH-DSA-SHA2-256s, security category 5.
    Sha2_256s,
    /// SLH-DSA-SHA2-256f, security category 5.
    Sha2_256f,
    /// SLH-DSA-SHAKE-128s, security category 1.
    Shake128s,
    /// SLH-DSA-SHAKE-128f, security category 1.
    Shake128f,
    /// SLH-DSA-SHAKE-192s, security category 3.
    Shake192s,
    /// SLH-DSA-SHAKE-192f, security category 3.
    Shake192f,
    /// SLH-DSA-SHAKE-256s, security category 5.
    Shake256s,
    /// SLH-DSA-SHAKE-256f, security category 5.
    Shake256f,
}

/// Table 2, one row, with the hash family of section 11.
struct Params {
    name: &'static str,
    /// SHAKE (section 11.1) rather than SHA-2 (section 11.2).
    shake: bool,
    /// The security parameter, in octets.
    n: usize,
    /// The total tree height.
    h: usize,
    /// The number of hypertree layers.
    d: usize,
    /// The height of a FORS tree.
    a: usize,
    /// The number of FORS trees.
    k: usize,
    /// The length of the message digest, in octets.
    m: usize,
    /// The security category.
    category: u8,
    /// The last arc of the OID `2.16.840.1.101.3.4.3.x` of the pure algorithm (RFC 9909, section 3).
    oid_arc: u8,
    /// The last arc of the OID of the pre-hash algorithm with the hash RFC 9909 names for the set.
    hash_oid_arc: u8,
}

/// The length `m` of the message digest (section 9): `ceil((h - h/d) / 8) + ceil(h/(8d)) + ceil(k*a / 8)`.
const fn digest_len(h: usize, d: usize, a: usize, k: usize) -> usize {
    (h - h / d).div_ceil(8) + (h / d).div_ceil(8) + (k * a).div_ceil(8)
}

const fn row(
    name: &'static str,
    shake: bool,
    (n, h, d, a, k, m): (usize, usize, usize, usize, usize, usize),
    category: u8,
    oid_arc: u8,
    hash_oid_arc: u8,
) -> Params {
    assert!(
        m == digest_len(h, d, a, k),
        "m of Table 2 disagrees with the formula of section 9"
    );
    assert!(h % d == 0 && h / d <= MAX_HP && n <= MAX_N);
    Params {
        name,
        shake,
        n,
        h,
        d,
        a,
        k,
        m,
        category,
        oid_arc,
        hash_oid_arc,
    }
}

// Table 2 gives n, h, d, h', a, k, lg_w, m; the OIDs are those of RFC 9909, section 3
static P_SHA2_128S: Params = row(
    "SLH-DSA-SHA2-128s",
    false,
    (16, 63, 7, 12, 14, 30),
    1,
    20,
    35,
);
static P_SHA2_128F: Params = row(
    "SLH-DSA-SHA2-128f",
    false,
    (16, 66, 22, 6, 33, 34),
    1,
    21,
    36,
);
static P_SHA2_192S: Params = row(
    "SLH-DSA-SHA2-192s",
    false,
    (24, 63, 7, 14, 17, 39),
    3,
    22,
    37,
);
static P_SHA2_192F: Params = row(
    "SLH-DSA-SHA2-192f",
    false,
    (24, 66, 22, 8, 33, 42),
    3,
    23,
    38,
);
static P_SHA2_256S: Params = row(
    "SLH-DSA-SHA2-256s",
    false,
    (32, 64, 8, 14, 22, 47),
    5,
    24,
    39,
);
static P_SHA2_256F: Params = row(
    "SLH-DSA-SHA2-256f",
    false,
    (32, 68, 17, 9, 35, 49),
    5,
    25,
    40,
);
static P_SHAKE_128S: Params = row(
    "SLH-DSA-SHAKE-128s",
    true,
    (16, 63, 7, 12, 14, 30),
    1,
    26,
    41,
);
static P_SHAKE_128F: Params = row(
    "SLH-DSA-SHAKE-128f",
    true,
    (16, 66, 22, 6, 33, 34),
    1,
    27,
    42,
);
static P_SHAKE_192S: Params = row(
    "SLH-DSA-SHAKE-192s",
    true,
    (24, 63, 7, 14, 17, 39),
    3,
    28,
    43,
);
static P_SHAKE_192F: Params = row(
    "SLH-DSA-SHAKE-192f",
    true,
    (24, 66, 22, 8, 33, 42),
    3,
    29,
    44,
);
static P_SHAKE_256S: Params = row(
    "SLH-DSA-SHAKE-256s",
    true,
    (32, 64, 8, 14, 22, 47),
    5,
    30,
    45,
);
static P_SHAKE_256F: Params = row(
    "SLH-DSA-SHAKE-256f",
    true,
    (32, 68, 17, 9, 35, 49),
    5,
    31,
    46,
);

impl Params {
    /// `h'`, the height of an XMSS tree.
    const fn hp(&self) -> usize {
        self.h / self.d
    }
    /// `len = 2n + len2` (Equation 5.4).
    const fn len(&self) -> usize {
        2 * self.n + LEN2
    }
    /// The length of a signature (Figure 17): `(1 + k(1 + a) + h + d * len) * n`.
    const fn sig_len(&self) -> usize {
        (1 + self.k * (1 + self.a) + self.h + self.d * self.len()) * self.n
    }
}

impl ParameterSet {
    /// Every set, SHA-2 first, in the order of Table 2.
    pub const ALL: [Self; 12] = [
        Self::Sha2_128s,
        Self::Sha2_128f,
        Self::Sha2_192s,
        Self::Sha2_192f,
        Self::Sha2_256s,
        Self::Sha2_256f,
        Self::Shake128s,
        Self::Shake128f,
        Self::Shake192s,
        Self::Shake192f,
        Self::Shake256s,
        Self::Shake256f,
    ];

    fn params(self) -> &'static Params {
        match self {
            Self::Sha2_128s => &P_SHA2_128S,
            Self::Sha2_128f => &P_SHA2_128F,
            Self::Sha2_192s => &P_SHA2_192S,
            Self::Sha2_192f => &P_SHA2_192F,
            Self::Sha2_256s => &P_SHA2_256S,
            Self::Sha2_256f => &P_SHA2_256F,
            Self::Shake128s => &P_SHAKE_128S,
            Self::Shake128f => &P_SHAKE_128F,
            Self::Shake192s => &P_SHAKE_192S,
            Self::Shake192f => &P_SHAKE_192F,
            Self::Shake256s => &P_SHAKE_256S,
            Self::Shake256f => &P_SHAKE_256F,
        }
    }

    /// The name of the set, such as `SLH-DSA-SHAKE-256f`.
    #[must_use]
    pub fn name(self) -> &'static str {
        self.params().name
    }

    /// Whether the set uses SHAKE256 (section 11.1) rather than SHA-2 (section 11.2).
    #[must_use]
    pub fn is_shake(self) -> bool {
        self.params().shake
    }

    /// The security parameter `n` in octets: 16, 24 or 32. A seed, a hash node and `PK.root` have this length.
    #[must_use]
    pub fn n(self) -> usize {
        self.params().n
    }

    /// The security category of Table 2: 1, 3 or 5.
    #[must_use]
    pub fn security_category(self) -> u8 {
        self.params().category
    }

    /// The length of an encoded public key (Table 2, `pk bytes`): `2n`, 32, 48 or 64 octets.
    #[must_use]
    pub fn public_key_len(self) -> usize {
        2 * self.params().n
    }

    /// The length of an encoded private key (section 3.1: "the private key is 4n bytes"): 64, 96 or 128 octets.
    #[must_use]
    pub fn private_key_len(self) -> usize {
        4 * self.params().n
    }

    /// The length of a signature (Table 2, `sig bytes`): 7856, 17088, 16224, 35664, 29792 or 49856 octets.
    #[must_use]
    pub fn signature_len(self) -> usize {
        self.params().sig_len()
    }

    /// The last arc of the OID `2.16.840.1.101.3.4.3.x` of the pure algorithm (RFC 9909, section 3): 20 to 31.
    #[must_use]
    pub fn oid_arc(self) -> u8 {
        self.params().oid_arc
    }

    /// The last arc of the OID `2.16.840.1.101.3.4.3.x` of the pre-hash algorithm with the hash that RFC 9909 names for
    /// the set (SHA-256, SHA-512, SHAKE128 or SHAKE256): 35 to 46.
    #[must_use]
    pub fn hash_oid_arc(self) -> u8 {
        self.params().hash_oid_arc
    }

    /// The set whose pure OID ends in `arc` (20 to 31), if any.
    #[must_use]
    pub fn from_oid_arc(arc: u8) -> Option<Self> {
        Self::ALL.into_iter().find(|set| set.oid_arc() == arc)
    }

    /// Whether `policy` lets this parameter set be used: [`crate::policy::Alg::SlhDsa`] allowed. Call it before
    /// generating, importing or verifying with a key; the functions themselves refuse nothing.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`].
    pub const fn check_under_policy(self, policy: &crate::policy::Policy) -> Result<()> {
        policy.check_alg(crate::policy::Alg::SlhDsa)
    }

    /// The tests the FIPS mode runs before a signature of this set.
    #[cfg(feature = "fips-mode")]
    fn sign_needs(self) -> &'static [crate::selftest::Test] {
        if self.is_shake() {
            crate::fips::needs::SLHDSA_SIGN_SHAKE
        } else {
            crate::fips::needs::SLHDSA_SIGN_SHA2
        }
    }

    /// The tests the FIPS mode runs before a verification of this set.
    #[cfg(feature = "fips-mode")]
    fn verify_needs(self) -> &'static [crate::selftest::Test] {
        if self.is_shake() {
            crate::fips::needs::SLHDSA_VERIFY_SHAKE
        } else {
            crate::fips::needs::SLHDSA_VERIFY_SHA2
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Addresses (section 4.2, Table 1)
// ---------------------------------------------------------------------------------------------------------------------

/// The address types of section 4.2.
const WOTS_HASH: u32 = 0;
const WOTS_PK: u32 = 1;
const TREE: u32 = 2;
const FORS_TREE: u32 = 3;
const FORS_ROOTS: u32 = 4;
const WOTS_PRF: u32 = 5;
const FORS_PRF: u32 = 6;

/// A 32-byte ADRS in the layout of Figure 2, with the member functions of Table 1. The tree address is 12 octets in the
/// standard; no set has a tree index over 64 bits, so the first four octets of it are always zero.
#[derive(Clone, Copy)]
struct Adrs([u8; 32]);

impl Adrs {
    const fn new() -> Self {
        Self([0; 32])
    }
    /// `ADRS.setLayerAddress`: `ADRS[0:4]`.
    fn set_layer(&mut self, layer: u32) {
        self.0[0..4].copy_from_slice(&layer.to_be_bytes());
    }
    /// `ADRS.setTreeAddress`: `ADRS[4:16]`.
    fn set_tree(&mut self, tree: u64) {
        self.0[4..8].fill(0);
        self.0[8..16].copy_from_slice(&tree.to_be_bytes());
    }
    /// `ADRS.setTypeAndClear`: `ADRS[16:20]`, and the final 12 octets to zero.
    fn set_type_and_clear(&mut self, ty: u32) {
        self.0[16..20].copy_from_slice(&ty.to_be_bytes());
        self.0[20..32].fill(0);
    }
    /// `ADRS.setKeyPairAddress`: `ADRS[20:24]`.
    fn set_key_pair(&mut self, v: u32) {
        self.0[20..24].copy_from_slice(&v.to_be_bytes());
    }
    /// `ADRS.setChainAddress` and `ADRS.setTreeHeight`: `ADRS[24:28]`.
    fn set_chain(&mut self, v: u32) {
        self.0[24..28].copy_from_slice(&v.to_be_bytes());
    }
    /// `ADRS.setHashAddress` and `ADRS.setTreeIndex`: `ADRS[28:32]`.
    fn set_hash(&mut self, v: u32) {
        self.0[28..32].copy_from_slice(&v.to_be_bytes());
    }
    fn get_key_pair(&self) -> u32 {
        u32::from_be_bytes([self.0[20], self.0[21], self.0[22], self.0[23]])
    }
    fn get_tree_index(&self) -> u32 {
        u32::from_be_bytes([self.0[28], self.0[29], self.0[30], self.0[31]])
    }
    /// The compressed address of Figure 18: `ADRS[3] || ADRS[8:16] || ADRS[19] || ADRS[20:32]`, 22 octets.
    fn compressed(&self) -> [u8; 22] {
        let a = &self.0;
        let mut c = [0u8; 22];
        c[0] = a[3];
        c[1..9].copy_from_slice(&a[8..16]);
        c[9] = a[19];
        c[10..22].copy_from_slice(&a[20..32]);
        c
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// The hash functions (section 11)
// ---------------------------------------------------------------------------------------------------------------------

/// The six functions of section 4.1 for one set and one `PK.seed`, over SHAKE256 or SHA-2.
///
/// For SHA-2 the block `PK.seed || toByte(0, 64 - n)` (or 128 - n) that opens `PRF`, `F`, `H` and `T_l` is absorbed once
/// and each call clones the state: the output is the same as hashing the whole string.
struct Hasher<'a> {
    p: &'static Params,
    pk_seed: &'a [u8],
    /// SHA-256 after `PK.seed || toByte(0, 64 - n)`: `PRF`, `F`, and `H` and `T_l` for `n = 16`.
    s256: Sha256,
    /// SHA-512 after `PK.seed || toByte(0, 128 - n)`: `H` and `T_l` for `n = 24` and `n = 32`.
    s512: Sha512,
}

impl<'a> Hasher<'a> {
    fn new(p: &'static Params, pk_seed: &'a [u8]) -> Self {
        let mut s256 = Sha256::new();
        let mut s512 = Sha512::new();
        if !p.shake {
            s256.update(pk_seed);
            s256.update(&[0u8; 64][..64 - p.n]);
            if p.n > 16 {
                s512.update(pk_seed);
                s512.update(&[0u8; 128][..128 - p.n]);
            }
        }
        Self {
            p,
            pk_seed,
            s256,
            s512,
        }
    }

    /// `F`, `H` and `T_l` (the three differ only in the length of the message and, for SHA-2 with `n > 16`, in the hash):
    /// `wide` selects `H` and `T_l`.
    fn thash(&self, adrs: &Adrs, m: &[u8], wide: bool) -> Node {
        let n = self.p.n;
        let mut out = [0u8; MAX_N];
        if self.p.shake {
            let mut x = Shake256::new();
            x.absorb(self.pk_seed);
            x.absorb(&adrs.0);
            x.absorb(m);
            x.finalize_into(&mut out[..n]);
        } else if wide && n > 16 {
            let mut x = self.s512.clone();
            x.update(&adrs.compressed());
            x.update(m);
            out[..n].copy_from_slice(&x.finalize_reset().as_bytes()[..n]);
        } else {
            let mut x = self.s256.clone();
            x.update(&adrs.compressed());
            x.update(m);
            out[..n].copy_from_slice(&x.finalize_reset().as_bytes()[..n]);
        }
        out
    }

    /// `F(PK.seed, ADRS, M1)`.
    fn f(&self, adrs: &Adrs, m1: &[u8]) -> Node {
        self.thash(adrs, m1, false)
    }

    /// `H(PK.seed, ADRS, M2)` over two nodes.
    fn h(&self, adrs: &Adrs, left: &Node, right: &Node) -> Node {
        let n = self.p.n;
        let mut m2 = [0u8; 2 * MAX_N];
        m2[..n].copy_from_slice(&left[..n]);
        m2[n..2 * n].copy_from_slice(&right[..n]);
        self.thash(adrs, &m2[..2 * n], true)
    }

    /// `T_l(PK.seed, ADRS, M_l)`.
    fn t_l(&self, adrs: &Adrs, m: &[u8]) -> Node {
        self.thash(adrs, m, true)
    }

    /// `PRF(PK.seed, SK.seed, ADRS)`: a secret value.
    fn prf(&self, sk_seed: &[u8], adrs: &Adrs) -> Secret<Node> {
        let n = self.p.n;
        let mut out = Secret::new([0u8; MAX_N]);
        if self.p.shake {
            let mut x = Shake256::new();
            x.absorb(self.pk_seed);
            x.absorb(&adrs.0);
            x.absorb(sk_seed);
            x.finalize_into(&mut out[..n]);
        } else {
            let mut x = self.s256.clone();
            x.update(&adrs.compressed());
            x.update(sk_seed);
            out[..n].copy_from_slice(&x.finalize_reset().as_bytes()[..n]);
        }
        out
    }

    /// `PRF_msg(SK.prf, opt_rand, M)` over `M = parts[0] || parts[1] || ...`: the randomizer `R`.
    fn prf_msg(&self, sk_prf: &[u8], opt_rand: &[u8], parts: &[&[u8]]) -> Node {
        let n = self.p.n;
        let mut out = [0u8; MAX_N];
        if self.p.shake {
            let mut x = Shake256::new();
            x.absorb(sk_prf);
            x.absorb(opt_rand);
            for part in parts {
                x.absorb(part);
            }
            x.finalize_into(&mut out[..n]);
        } else if n == 16 {
            let mut x = Hmac::<Sha256>::new(sk_prf);
            x.update(opt_rand);
            for part in parts {
                x.update(part);
            }
            out[..n].copy_from_slice(&x.finalize_wiping().as_bytes()[..n]);
        } else {
            let mut x = Hmac::<Sha512>::new(sk_prf);
            x.update(opt_rand);
            for part in parts {
                x.update(part);
            }
            out[..n].copy_from_slice(&x.finalize_wiping().as_bytes()[..n]);
        }
        out
    }

    /// `H_msg(R, PK.seed, PK.root, M)`, `m` octets, written to the front of the returned buffer.
    fn h_msg(&self, r: &[u8], pk_root: &[u8], parts: &[&[u8]]) -> [u8; MAX_M] {
        let m = self.p.m;
        let mut out = [0u8; MAX_M];
        if self.p.shake {
            let mut x = Shake256::new();
            x.absorb(r);
            x.absorb(self.pk_seed);
            x.absorb(pk_root);
            for part in parts {
                x.absorb(part);
            }
            x.finalize_into(&mut out[..m]);
        } else if self.p.n == 16 {
            let mut x = Sha256::new();
            x.update(r);
            x.update(self.pk_seed);
            x.update(pk_root);
            for part in parts {
                x.update(part);
            }
            let inner = x.finalize_reset();
            mgf1::<Sha256>(r, self.pk_seed, inner.as_bytes(), &mut out[..m]);
        } else {
            let mut x = Sha512::new();
            x.update(r);
            x.update(self.pk_seed);
            x.update(pk_root);
            for part in parts {
                x.update(part);
            }
            let inner = x.finalize_reset();
            mgf1::<Sha512>(r, self.pk_seed, inner.as_bytes(), &mut out[..m]);
        }
        out
    }
}

/// The largest `m` of any set (49).
const MAX_M: usize = 49;

/// MGF1 (RFC 8017, B.2.1) over `H` with the seed `r || pk_seed || inner`: `T = H(seed || I2OSP(0, 4)) || H(seed ||
/// I2OSP(1, 4)) || ...`, the leading `out.len()` octets.
fn mgf1<H: Hash>(r: &[u8], pk_seed: &[u8], inner: &[u8], out: &mut [u8]) {
    for (counter, chunk) in out.chunks_mut(H::OUTPUT_LEN).enumerate() {
        let mut x = H::new();
        x.update(r);
        x.update(pk_seed);
        x.update(inner);
        x.update(&(counter as u32).to_be_bytes());
        let block = x.finalize_reset();
        chunk.copy_from_slice(&block.as_bytes()[..chunk.len()]);
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// base_2b, WOTS+, XMSS, the hypertree and FORS (sections 4.4 to 8)
// ---------------------------------------------------------------------------------------------------------------------

/// `base_2b(X, b, out_len)` (Algorithm 4): the first `out.len() * b` bits of `x` as integers of `b` bits each.
fn base_2b(x: &[u8], b: u32, out: &mut [u32]) {
    let mut at = 0;
    let mut bits = 0u32;
    let mut total = 0u32;
    for slot in out {
        while bits < b {
            total = (total << 8) + u32::from(x[at]);
            at += 1;
            bits += 8;
        }
        bits -= b;
        *slot = (total >> bits) & ((1 << b) - 1);
        // the bits already used are no longer needed; keeping them would overflow `total` for long inputs
        total &= (1 << bits) - 1;
    }
}

/// The `len` base-`w` digits of a WOTS+ message and its checksum (Algorithm 7, lines 1 to 7; the same in Algorithm 8).
fn wots_digits(n: usize, m: &[u8]) -> [u32; MAX_LEN] {
    let len1 = 2 * n;
    let mut digits = [0u32; MAX_LEN];
    base_2b(m, LG_W, &mut digits[..len1]);
    let mut csum = 0u32;
    for &d in &digits[..len1] {
        csum += W - 1 - d;
    }
    // `csum << ((8 - ((len2 * lg_w) mod 8)) mod 8)`, which is 4 for len2 = 3 and lg_w = 4, as two octets
    csum <<= (8 - ((LEN2 as u32 * LG_W) % 8)) % 8;
    let bytes = (csum as u16).to_be_bytes();
    base_2b(&bytes, LG_W, &mut digits[len1..len1 + LEN2]);
    digits
}

impl Hasher<'_> {
    /// `chain(X, i, s, PK.seed, ADRS)` (Algorithm 5), in place on `x`.
    fn chain(&self, x: &mut Node, start: u32, steps: u32, adrs: &mut Adrs) {
        let n = self.p.n;
        for j in start..start + steps {
            adrs.set_hash(j);
            let mut next = self.f(adrs, &x[..n]);
            x[..n].copy_from_slice(&next[..n]);
            ct::zeroize(&mut next);
        }
    }

    /// `wots_pkGen(SK.seed, PK.seed, ADRS)` (Algorithm 6).
    fn wots_pk_gen(&self, sk_seed: &[u8], adrs: &mut Adrs) -> Node {
        let n = self.p.n;
        let len = self.p.len();
        let mut sk_adrs = *adrs;
        sk_adrs.set_type_and_clear(WOTS_PRF);
        sk_adrs.set_key_pair(adrs.get_key_pair());
        let mut tmp = [0u8; MAX_LEN * MAX_N];
        for i in 0..len {
            sk_adrs.set_chain(i as u32);
            let mut sk = self.prf(sk_seed, &sk_adrs);
            adrs.set_chain(i as u32);
            self.chain(&mut sk, 0, W - 1, adrs);
            tmp[i * n..(i + 1) * n].copy_from_slice(&sk[..n]);
        }
        let mut wotspk_adrs = *adrs;
        wotspk_adrs.set_type_and_clear(WOTS_PK);
        wotspk_adrs.set_key_pair(adrs.get_key_pair());
        self.t_l(&wotspk_adrs, &tmp[..len * n])
    }

    /// `wots_sign(M, SK.seed, PK.seed, ADRS)` (Algorithm 7), appended to `sig`.
    fn wots_sign(&self, m: &[u8], sk_seed: &[u8], adrs: &mut Adrs, sig: &mut Vec<u8>) {
        let n = self.p.n;
        let digits = wots_digits(n, m);
        let mut sk_adrs = *adrs;
        sk_adrs.set_type_and_clear(WOTS_PRF);
        sk_adrs.set_key_pair(adrs.get_key_pair());
        for (i, &digit) in digits.iter().enumerate().take(self.p.len()) {
            sk_adrs.set_chain(i as u32);
            let mut sk = self.prf(sk_seed, &sk_adrs);
            adrs.set_chain(i as u32);
            self.chain(&mut sk, 0, digit, adrs);
            sig.extend_from_slice(&sk[..n]);
        }
    }

    /// `wots_pkFromSig(sig, M, PK.seed, ADRS)` (Algorithm 8). `sig` is `len * n` octets.
    fn wots_pk_from_sig(&self, sig: &[u8], m: &[u8], adrs: &mut Adrs) -> Node {
        let n = self.p.n;
        let len = self.p.len();
        let digits = wots_digits(n, m);
        let mut tmp = [0u8; MAX_LEN * MAX_N];
        for i in 0..len {
            adrs.set_chain(i as u32);
            let mut x = [0u8; MAX_N];
            x[..n].copy_from_slice(&sig[i * n..(i + 1) * n]);
            self.chain(&mut x, digits[i], W - 1 - digits[i], adrs);
            tmp[i * n..(i + 1) * n].copy_from_slice(&x[..n]);
        }
        let mut wotspk_adrs = *adrs;
        wotspk_adrs.set_type_and_clear(WOTS_PK);
        wotspk_adrs.set_key_pair(adrs.get_key_pair());
        self.t_l(&wotspk_adrs, &tmp[..len * n])
    }

    /// `xmss_node(SK.seed, i, z, PK.seed, ADRS)` (Algorithm 9).
    fn xmss_node(&self, sk_seed: &[u8], i: u32, z: u32, adrs: &mut Adrs) -> Node {
        if z == 0 {
            adrs.set_type_and_clear(WOTS_HASH);
            adrs.set_key_pair(i);
            return self.wots_pk_gen(sk_seed, adrs);
        }
        let left = self.xmss_node(sk_seed, 2 * i, z - 1, adrs);
        let right = self.xmss_node(sk_seed, 2 * i + 1, z - 1, adrs);
        adrs.set_type_and_clear(TREE);
        adrs.set_chain(z);
        adrs.set_hash(i);
        self.h(adrs, &left, &right)
    }

    /// `xmss_sign(M, SK.seed, idx, PK.seed, ADRS)` (Algorithm 10), appended to `sig`.
    fn xmss_sign(&self, m: &[u8], sk_seed: &[u8], idx: u32, adrs: &mut Adrs, sig: &mut Vec<u8>) {
        let n = self.p.n;
        let hp = self.p.hp();
        let mut auth = [[0u8; MAX_N]; MAX_HP];
        for (j, slot) in auth.iter_mut().enumerate().take(hp) {
            let k = (idx >> j) ^ 1;
            *slot = self.xmss_node(sk_seed, k, j as u32, adrs);
        }
        adrs.set_type_and_clear(WOTS_HASH);
        adrs.set_key_pair(idx);
        self.wots_sign(m, sk_seed, adrs, sig);
        for node in auth.iter().take(hp) {
            sig.extend_from_slice(&node[..n]);
        }
    }

    /// The root from a leaf and its authentication path, the loop of Algorithm 11 (lines 8 to 18) and of Algorithm 17 (lines
    /// 8 to 18). `adrs` has the type and (for Algorithm 11) the index of the leaf set; `idx` selects left or right.
    fn climb(&self, mut node: Node, idx: u32, auth: &[u8], height: usize, adrs: &mut Adrs) -> Node {
        let n = self.p.n;
        for k in 0..height {
            adrs.set_chain(k as u32 + 1);
            let mut sibling = [0u8; MAX_N];
            sibling[..n].copy_from_slice(&auth[k * n..(k + 1) * n]);
            if (idx >> k) % 2 == 0 {
                adrs.set_hash(adrs.get_tree_index() / 2);
                node = self.h(adrs, &node, &sibling);
            } else {
                adrs.set_hash((adrs.get_tree_index() - 1) / 2);
                node = self.h(adrs, &sibling, &node);
            }
        }
        node
    }

    /// `xmss_pkFromSig(idx, SIG_XMSS, M, PK.seed, ADRS)` (Algorithm 11). `sig` is `(len + h') * n` octets.
    fn xmss_pk_from_sig(&self, idx: u32, sig: &[u8], m: &[u8], adrs: &mut Adrs) -> Node {
        let n = self.p.n;
        adrs.set_type_and_clear(WOTS_HASH);
        adrs.set_key_pair(idx);
        let (wots, auth) = sig.split_at(self.p.len() * n);
        let node = self.wots_pk_from_sig(wots, m, adrs);
        adrs.set_type_and_clear(TREE);
        adrs.set_hash(idx);
        self.climb(node, idx, auth, self.p.hp(), adrs)
    }

    /// `ht_sign(M, SK.seed, PK.seed, idx_tree, idx_leaf)` (Algorithm 12), appended to `sig`.
    fn ht_sign(
        &self,
        m: &[u8],
        sk_seed: &[u8],
        mut idx_tree: u64,
        mut idx_leaf: u32,
        sig: &mut Vec<u8>,
    ) {
        let n = self.p.n;
        let hp = self.p.hp();
        let xmss_len = (self.p.len() + hp) * n;
        let mut adrs = Adrs::new();
        adrs.set_tree(idx_tree);
        let mut at = sig.len();
        self.xmss_sign(m, sk_seed, idx_leaf, &mut adrs, sig);
        let mut root = self.xmss_pk_from_sig(idx_leaf, &sig[at..at + xmss_len], m, &mut adrs);
        for j in 1..self.p.d {
            idx_leaf = (idx_tree & ((1 << hp) - 1)) as u32;
            idx_tree >>= hp;
            adrs.set_layer(j as u32);
            adrs.set_tree(idx_tree);
            at = sig.len();
            self.xmss_sign(&root[..n], sk_seed, idx_leaf, &mut adrs, sig);
            if j < self.p.d - 1 {
                root =
                    self.xmss_pk_from_sig(idx_leaf, &sig[at..at + xmss_len], &root[..n], &mut adrs);
            }
        }
    }

    /// `ht_verify(M, SIG_HT, PK.seed, idx_tree, idx_leaf, PK.root)` (Algorithm 13). `sig` is `(h + d * len) * n` octets.
    fn ht_verify(
        &self,
        m: &[u8],
        sig: &[u8],
        mut idx_tree: u64,
        mut idx_leaf: u32,
        pk_root: &[u8],
    ) -> bool {
        let n = self.p.n;
        let hp = self.p.hp();
        let xmss_len = (self.p.len() + hp) * n;
        let mut adrs = Adrs::new();
        adrs.set_tree(idx_tree);
        let mut node = self.xmss_pk_from_sig(idx_leaf, &sig[..xmss_len], m, &mut adrs);
        for j in 1..self.p.d {
            idx_leaf = (idx_tree & ((1 << hp) - 1)) as u32;
            idx_tree >>= hp;
            adrs.set_layer(j as u32);
            adrs.set_tree(idx_tree);
            let part = &sig[j * xmss_len..(j + 1) * xmss_len];
            node = self.xmss_pk_from_sig(idx_leaf, part, &node[..n], &mut adrs);
        }
        ct::eq(&node[..n], pk_root)
    }

    /// `fors_skGen(SK.seed, PK.seed, ADRS, idx)` (Algorithm 14): a secret value.
    fn fors_sk_gen(&self, sk_seed: &[u8], adrs: &Adrs, idx: u32) -> Secret<Node> {
        let mut sk_adrs = *adrs;
        sk_adrs.set_type_and_clear(FORS_PRF);
        sk_adrs.set_key_pair(adrs.get_key_pair());
        sk_adrs.set_hash(idx);
        self.prf(sk_seed, &sk_adrs)
    }

    /// `fors_node(SK.seed, i, z, PK.seed, ADRS)` (Algorithm 15).
    fn fors_node(&self, sk_seed: &[u8], i: u32, z: u32, adrs: &mut Adrs) -> Node {
        let n = self.p.n;
        if z == 0 {
            let sk = self.fors_sk_gen(sk_seed, adrs, i);
            adrs.set_chain(0);
            adrs.set_hash(i);
            return self.f(adrs, &sk[..n]);
        }
        let left = self.fors_node(sk_seed, 2 * i, z - 1, adrs);
        let right = self.fors_node(sk_seed, 2 * i + 1, z - 1, adrs);
        adrs.set_chain(z);
        adrs.set_hash(i);
        self.h(adrs, &left, &right)
    }

    /// `fors_sign(md, SK.seed, PK.seed, ADRS)` (Algorithm 16), appended to `sig`.
    fn fors_sign(&self, md: &[u8], sk_seed: &[u8], adrs: &mut Adrs, sig: &mut Vec<u8>) {
        let (n, a, k) = (self.p.n, self.p.a, self.p.k);
        let mut indices = [0u32; 35];
        base_2b(md, a as u32, &mut indices[..k]);
        for (i, &leaf) in indices.iter().enumerate().take(k) {
            let sk = self.fors_sk_gen(sk_seed, adrs, ((i as u32) << a) + leaf);
            sig.extend_from_slice(&sk[..n]);
            for j in 0..a {
                let s = (leaf >> j) ^ 1;
                let node = self.fors_node(sk_seed, ((i as u32) << (a - j)) + s, j as u32, adrs);
                sig.extend_from_slice(&node[..n]);
            }
        }
    }

    /// `fors_pkFromSig(SIG_FORS, md, PK.seed, ADRS)` (Algorithm 17). `sig` is `k * (a + 1) * n` octets.
    fn fors_pk_from_sig(&self, sig: &[u8], md: &[u8], adrs: &mut Adrs) -> Node {
        let (n, a, k) = (self.p.n, self.p.a, self.p.k);
        let mut indices = [0u32; 35];
        base_2b(md, a as u32, &mut indices[..k]);
        let mut roots = [0u8; 35 * MAX_N];
        for (i, &leaf) in indices.iter().enumerate().take(k) {
            let at = i * (a + 1) * n;
            adrs.set_chain(0);
            adrs.set_hash(((i as u32) << a) + leaf);
            let node = self.f(adrs, &sig[at..at + n]);
            let node = self.climb(node, leaf, &sig[at + n..at + (a + 1) * n], a, adrs);
            roots[i * n..(i + 1) * n].copy_from_slice(&node[..n]);
        }
        let mut forspk_adrs = *adrs;
        forspk_adrs.set_type_and_clear(FORS_ROOTS);
        forspk_adrs.set_key_pair(adrs.get_key_pair());
        self.t_l(&forspk_adrs, &roots[..k * n])
    }

    /// The root of the top-layer XMSS tree: lines 1 to 3 of Algorithm 18.
    fn top_root(&self, sk_seed: &[u8]) -> Node {
        let mut adrs = Adrs::new();
        adrs.set_layer(self.p.d as u32 - 1);
        self.xmss_node(sk_seed, 0, self.p.hp() as u32, &mut adrs)
    }

    /// Lines 6 to 10 of Algorithm 19 and 9 to 13 of Algorithm 20: `md`, `idx_tree` and `idx_leaf` from the digest.
    fn split_digest<'d>(&self, digest: &'d [u8; MAX_M]) -> (&'d [u8], u64, u32) {
        let p = self.p;
        let ka = (p.k * p.a).div_ceil(8);
        let tree_bits = p.h - p.h / p.d;
        let tree_len = tree_bits.div_ceil(8);
        let leaf_bits = p.h / p.d;
        let leaf_len = leaf_bits.div_ceil(8);
        let tree = digest[ka..ka + tree_len]
            .iter()
            .fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
        let leaf = digest[ka + tree_len..ka + tree_len + leaf_len]
            .iter()
            .fold(0u64, |acc, &b| (acc << 8) | u64::from(b));
        let tree_mask = if tree_bits == 64 {
            u64::MAX
        } else {
            (1u64 << tree_bits) - 1
        };
        (
            &digest[..ka],
            tree & tree_mask,
            (leaf & ((1u64 << leaf_bits) - 1)) as u32,
        )
    }
}

// ---------------------------------------------------------------------------------------------------------------------
// Message formatting (Algorithms 22 to 25)
// ---------------------------------------------------------------------------------------------------------------------

const CTX_TOO_LONG: Error = Error::TooLong("SLH-DSA context over 255 octets");
const BAD_SIGNATURE: Error = Error::Invalid("SLH-DSA signature");
const BAD_PK_LEN: Error = Error::Invalid("SLH-DSA public key length");

/// The pre-hash functions `HashSLH-DSA` accepts (Algorithms 23 and 25).
///
/// The algorithms print SHA-256, SHA-512, SHAKE128 and SHAKE256 and say they "may be used with other hash functions or
/// XOFs"; the others are the approved functions of FIPS 180-4 and FIPS 202 whose OIDs are `2.16.840.1.101.3.4.2.n`. A XOF
/// is used with its standard output length: 256 bits for SHAKE128 (Algorithm 23, line 17) and 512 bits for SHAKE256.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PreHash {
    /// SHA-224, OID `2.16.840.1.101.3.4.2.4`.
    Sha224,
    /// SHA-256, OID `2.16.840.1.101.3.4.2.1`.
    Sha256,
    /// SHA-384, OID `2.16.840.1.101.3.4.2.2`.
    Sha384,
    /// SHA-512, OID `2.16.840.1.101.3.4.2.3`.
    Sha512,
    /// SHA-512/224, OID `2.16.840.1.101.3.4.2.5`.
    Sha512_224,
    /// SHA-512/256, OID `2.16.840.1.101.3.4.2.6`.
    Sha512_256,
    /// SHA3-224, OID `2.16.840.1.101.3.4.2.7`.
    Sha3_224,
    /// SHA3-256, OID `2.16.840.1.101.3.4.2.8`.
    Sha3_256,
    /// SHA3-384, OID `2.16.840.1.101.3.4.2.9`.
    Sha3_384,
    /// SHA3-512, OID `2.16.840.1.101.3.4.2.10`.
    Sha3_512,
    /// SHAKE128 with a 256-bit output, OID `2.16.840.1.101.3.4.2.11`.
    Shake128,
    /// SHAKE256 with a 512-bit output, OID `2.16.840.1.101.3.4.2.12`.
    Shake256,
}

impl PreHash {
    /// The DER encoding of the OID, tag and length included (Algorithm 23, lines 10, 13, 16 and 19).
    #[must_use]
    pub fn der_oid(self) -> [u8; 11] {
        let last = match self {
            Self::Sha256 => 0x01,
            Self::Sha384 => 0x02,
            Self::Sha512 => 0x03,
            Self::Sha224 => 0x04,
            Self::Sha512_224 => 0x05,
            Self::Sha512_256 => 0x06,
            Self::Sha3_224 => 0x07,
            Self::Sha3_256 => 0x08,
            Self::Sha3_384 => 0x09,
            Self::Sha3_512 => 0x0a,
            Self::Shake128 => 0x0b,
            Self::Shake256 => 0x0c,
        };
        [
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, last,
        ]
    }

    /// The length in bits of `PH(M)`.
    #[must_use]
    pub fn digest_bits(self) -> usize {
        match self {
            Self::Sha224 | Self::Sha512_224 | Self::Sha3_224 => 224,
            Self::Sha256 | Self::Sha512_256 | Self::Sha3_256 | Self::Shake128 => 256,
            Self::Sha384 | Self::Sha3_384 => 384,
            Self::Sha512 | Self::Sha3_512 | Self::Shake256 => 512,
        }
    }

    /// Whether the digest is at least `2n` octets, the length section 10.2 (footnote 18) asks for so that the pre-hash keeps
    /// the collision strength of the parameter set. The signing and verifying functions do not enforce it outside the FIPS
    /// mode: the standard says "needs to be" and the check belongs to the caller's policy.
    #[must_use]
    pub fn is_strong_enough_for(self, set: ParameterSet) -> bool {
        self.digest_bits() >= 16 * set.n()
    }

    fn digest(self, msg: &[u8]) -> Vec<u8> {
        use crate::sha2::{Sha224, Sha384, Sha512_224, Sha512_256};
        use crate::sha3::{Sha3_224, Sha3_256, Sha3_384, Sha3_512};
        match self {
            Self::Sha224 => Sha224::digest(msg).as_bytes().to_vec(),
            Self::Sha256 => Sha256::digest(msg).as_bytes().to_vec(),
            Self::Sha384 => Sha384::digest(msg).as_bytes().to_vec(),
            Self::Sha512 => Sha512::digest(msg).as_bytes().to_vec(),
            Self::Sha512_224 => Sha512_224::digest(msg).as_bytes().to_vec(),
            Self::Sha512_256 => Sha512_256::digest(msg).as_bytes().to_vec(),
            Self::Sha3_224 => Sha3_224::digest(msg).as_bytes().to_vec(),
            Self::Sha3_256 => Sha3_256::digest(msg).as_bytes().to_vec(),
            Self::Sha3_384 => Sha3_384::digest(msg).as_bytes().to_vec(),
            Self::Sha3_512 => Sha3_512::digest(msg).as_bytes().to_vec(),
            Self::Shake128 => {
                let mut out = alloc::vec![0u8; 32];
                crate::sha3::shake128(msg, &mut out);
                out
            }
            Self::Shake256 => {
                let mut out = alloc::vec![0u8; 64];
                crate::sha3::shake256(msg, &mut out);
                out
            }
        }
    }
}

/// The header of `M'` for the pure interface: `toByte(0, 1) || toByte(|ctx|, 1)` (Algorithm 22, line 8).
fn pure_header(ctx: &[u8]) -> Result<[u8; 2]> {
    if ctx.len() > MAX_CTX {
        return Err(CTX_TOO_LONG);
    }
    Ok([0, ctx.len() as u8])
}

/// The header and the OID of `M'` for the pre-hash interface (Algorithm 23, line 24).
fn prehash_header(ctx: &[u8]) -> Result<[u8; 2]> {
    if ctx.len() > MAX_CTX {
        return Err(CTX_TOO_LONG);
    }
    Ok([1, ctx.len() as u8])
}

// ---------------------------------------------------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------------------------------------------------

/// An SLH-DSA public key (Figure 16): `PK.seed || PK.root`, `2n` octets.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    set: ParameterSet,
    bytes: Vec<u8>,
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "PublicKey({}, {} octets)",
            self.set.name(),
            self.bytes.len()
        )
    }
}

impl PublicKey {
    /// Takes an encoded public key of `set`. Section 3.1: "implementations shall verify that the public key is 2n bytes in
    /// length"; every byte string of that length is a valid encoding.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the length is not `2n`.
    pub fn from_bytes(set: ParameterSet, bytes: &[u8]) -> Result<Self> {
        if bytes.len() != set.public_key_len() {
            return Err(BAD_PK_LEN);
        }
        Ok(Self {
            set,
            bytes: bytes.to_vec(),
        })
    }

    /// The encoded key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// The parameter set.
    #[must_use]
    pub fn parameter_set(&self) -> ParameterSet {
        self.set
    }

    /// `PK.seed`.
    #[must_use]
    pub fn pk_seed(&self) -> &[u8] {
        &self.bytes[..self.set.n()]
    }

    /// `PK.root`, the root of the top-layer XMSS tree.
    #[must_use]
    pub fn pk_root(&self) -> &[u8] {
        &self.bytes[self.set.n()..]
    }

    /// `slh_verify` (Algorithm 24): the pure interface with a context of 0 to 255 octets.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] for a context over 255 octets (Algorithm 24, line 2 returns false), [`Error::Invalid`] for a
    /// signature of the wrong length or one that does not verify.
    pub fn verify(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<()> {
        #[cfg(feature = "fips-mode")]
        crate::fips::require(self.set.verify_needs())?;
        self.verify_unchecked(msg, ctx, sig)
    }

    /// [`verify`](Self::verify) without the gate of the FIPS mode: for that mode's own self-tests and checks.
    pub(crate) fn verify_unchecked(&self, msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<()> {
        let header = pure_header(ctx)?;
        self.verify_parts(&[&header, ctx, msg], sig)
    }

    /// `hash_slh_verify` (Algorithm 25).
    ///
    /// # Errors
    ///
    /// As [`verify`](Self::verify).
    pub fn verify_prehash(&self, msg: &[u8], ctx: &[u8], ph: PreHash, sig: &[u8]) -> Result<()> {
        #[cfg(feature = "fips-mode")]
        {
            crate::fips::require(self.set.verify_needs())?;
            crate::fips::restrict(
                ph.is_strong_enough_for(self.set),
                "FIPS mode: the pre-hash is weaker than the parameter set (FIPS 205 section 10.2)",
            )?;
        }
        let header = prehash_header(ctx)?;
        let digest = Secret::new(ph.digest(msg));
        self.verify_parts(&[&header, ctx, &ph.der_oid(), &digest], sig)
    }

    /// `slh_verify_internal` (Algorithm 20) over a formatted message `M'`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] as for [`verify`](Self::verify).
    pub fn verify_internal(&self, m_prime: &[u8], sig: &[u8]) -> Result<()> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            false,
            "FIPS mode: SLH-DSA internal interfaces are not for applications (FIPS 205 section 9)",
        )?;
        self.verify_parts(&[m_prime], sig)
    }

    /// Algorithm 20 over `M' = parts[0] || parts[1] || ...`.
    fn verify_parts(&self, parts: &[&[u8]], sig: &[u8]) -> Result<()> {
        let p = self.set.params();
        let n = p.n;
        if sig.len() != p.sig_len() {
            return Err(BAD_SIGNATURE);
        }
        let hs = Hasher::new(p, self.pk_seed());
        let (r, rest) = sig.split_at(n);
        let (sig_fors, sig_ht) = rest.split_at(p.k * (1 + p.a) * n);
        let digest = hs.h_msg(r, self.pk_root(), parts);
        let (md, idx_tree, idx_leaf) = hs.split_digest(&digest);
        let mut adrs = Adrs::new();
        adrs.set_tree(idx_tree);
        adrs.set_type_and_clear(FORS_TREE);
        adrs.set_key_pair(idx_leaf);
        let pk_fors = hs.fors_pk_from_sig(sig_fors, md, &mut adrs);
        if hs.ht_verify(&pk_fors[..n], sig_ht, idx_tree, idx_leaf, self.pk_root()) {
            Ok(())
        } else {
            Err(BAD_SIGNATURE)
        }
    }
}

/// `slh_verify` over an encoded public key of `set`.
///
/// # Errors
///
/// [`Error::Invalid`] for a public key of the wrong length or a signature that does not verify; [`Error::TooLong`] for a
/// context over 255 octets.
pub fn verify(set: ParameterSet, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<()> {
    PublicKey::from_bytes(set, pk)?.verify(msg, ctx, sig)
}

/// An SLH-DSA key pair: the private key `SK.seed || SK.prf || PK.seed || PK.root` (Figure 15, `4n` octets) and its public
/// key.
///
/// The private octets are wiped on drop (best effort) and `Debug` prints none of them.
pub struct SlhDsaKey {
    set: ParameterSet,
    sk: Secret<Vec<u8>>,
    public: PublicKey,
}

impl fmt::Debug for SlhDsaKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SlhDsaKey({}, ..)", self.set.name())
    }
}

impl SlhDsaKey {
    /// `slh_keygen` (Algorithm 21): draws `SK.seed`, `SK.prf` and `PK.seed`, `n` octets each and in that order, from `rng`
    /// and runs `slh_keygen_internal`. Each "shall be a fresh random value generated using an approved random bit
    /// generator" with a security strength of at least `8n` bits (section 3.1); that is the caller's source.
    ///
    /// `rng` fills the slice it is given completely or returns an error, which is returned unchanged (Algorithm 21, lines 4
    /// to 6).
    ///
    /// # Errors
    ///
    /// The error of `rng`.
    pub fn generate(
        set: ParameterSet,
        rng: &mut impl FnMut(&mut [u8]) -> Result<()>,
    ) -> Result<Self> {
        #[cfg(feature = "fips-mode")]
        crate::fips::require(set.sign_needs())?;
        let n = set.n();
        let mut seeds = Secret::new([0u8; 3 * MAX_N]);
        for chunk in seeds[..3 * n].chunks_exact_mut(n) {
            rng(chunk)?;
        }
        let key =
            Self::from_seeds_unchecked(set, &seeds[..n], &seeds[n..2 * n], &seeds[2 * n..3 * n])?;
        #[cfg(feature = "fips-mode")]
        key.check_new_key()?;
        Ok(key)
    }

    /// In the mode, the pair-wise consistency test of a new key (IG 10.3.A Additional Comment 1): it signs, and its public
    /// key verifies.
    #[cfg(feature = "fips-mode")]
    fn check_new_key(&self) -> Result<()> {
        if !crate::fips::is_enabled() {
            return Ok(());
        }
        let test = if self.set.is_shake() {
            crate::selftest::Test::SlhDsaShakeSign
        } else {
            crate::selftest::Test::SlhDsaSign
        };
        crate::fips::pairwise(test, self.signs_for(&self.public))
    }

    /// Whether `public` verifies a signature of this key.
    #[cfg(feature = "fips-mode")]
    pub(crate) fn signs_for(&self, public: &PublicKey) -> bool {
        const MESSAGE: &[u8] = b"pair-wise consistency test";
        self.sign_unchecked(MESSAGE, &[], None)
            .is_ok_and(|signature| public.verify_unchecked(MESSAGE, &[], &signature).is_ok())
    }

    /// `slh_keygen_internal` (Algorithm 18) from the three seeds, `n` octets each.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when a seed is not `n` octets.
    pub fn from_seeds(
        set: ParameterSet,
        sk_seed: &[u8],
        sk_prf: &[u8],
        pk_seed: &[u8],
    ) -> Result<Self> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            false,
            "FIPS mode: slh_keygen_internal is not for applications (FIPS 205 section 9); use generate",
        )?;
        Self::from_seeds_unchecked(set, sk_seed, sk_prf, pk_seed)
    }

    /// [`from_seeds`](Self::from_seeds) without the gate of the FIPS mode: for that mode's own self-tests and checks.
    pub(crate) fn from_seeds_unchecked(
        set: ParameterSet,
        sk_seed: &[u8],
        sk_prf: &[u8],
        pk_seed: &[u8],
    ) -> Result<Self> {
        let p = set.params();
        if sk_seed.len() != p.n || sk_prf.len() != p.n || pk_seed.len() != p.n {
            return Err(Error::Invalid("SLH-DSA seed length"));
        }
        let root = Hasher::new(p, pk_seed).top_root(sk_seed);
        Ok(Self::assemble(set, sk_seed, sk_prf, pk_seed, &root[..p.n]))
    }

    fn assemble(
        set: ParameterSet,
        sk_seed: &[u8],
        sk_prf: &[u8],
        pk_seed: &[u8],
        root: &[u8],
    ) -> Self {
        let mut sk = Secret::new(Vec::with_capacity(4 * set.n()));
        sk.extend_from_slice(sk_seed);
        sk.extend_from_slice(sk_prf);
        sk.extend_from_slice(pk_seed);
        sk.extend_from_slice(root);
        let mut pk = Vec::with_capacity(2 * set.n());
        pk.extend_from_slice(pk_seed);
        pk.extend_from_slice(root);
        Self {
            set,
            sk,
            public: PublicKey { set, bytes: pk },
        }
    }

    /// Takes a private key in the encoding of Figure 15 and checks it as section 3.1 asks for the assurance of private key
    /// possession by regeneration: the length is `4n`, and `PK.root` is recomputed from `SK.seed` and `PK.seed` and
    /// compared with the one in the key. The public key is derived.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a wrong length or an inconsistent key.
    pub fn from_private_key_bytes(set: ParameterSet, sk: &[u8]) -> Result<Self> {
        let p = set.params();
        let n = p.n;
        if sk.len() != 4 * n {
            return Err(Error::Invalid("SLH-DSA private key length"));
        }
        #[cfg(feature = "fips-mode")]
        crate::fips::require(set.sign_needs())?;
        let root = Hasher::new(p, &sk[2 * n..3 * n]).top_root(&sk[..n]);
        if !ct::eq(&root[..n], &sk[3 * n..]) {
            return Err(Error::Invalid("SLH-DSA private key is inconsistent"));
        }
        Ok(Self::assemble(
            set,
            &sk[..n],
            &sk[n..2 * n],
            &sk[2 * n..3 * n],
            &sk[3 * n..],
        ))
    }

    /// The parameter set.
    #[must_use]
    pub fn parameter_set(&self) -> ParameterSet {
        self.set
    }

    /// The public key.
    #[must_use]
    pub fn public_key(&self) -> &PublicKey {
        &self.public
    }

    /// The private key `SK.seed || SK.prf || PK.seed || PK.root`: **secret**.
    #[must_use]
    pub fn private_key_bytes(&self) -> &[u8] {
        &self.sk
    }

    /// `slh_sign` (Algorithm 22), the default **hedged** variant: draws the `n` octets `opt_rand` from `rng`.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] for a context over 255 octets; the error of `rng`.
    pub fn sign(
        &self,
        msg: &[u8],
        ctx: &[u8],
        rng: &mut impl FnMut(&mut [u8]) -> Result<()>,
    ) -> Result<Vec<u8>> {
        #[cfg(feature = "fips-mode")]
        crate::fips::require(self.set.sign_needs())?;
        let header = pure_header(ctx)?;
        let n = self.set.n();
        let mut rnd = Secret::new([0u8; MAX_N]);
        rng(&mut rnd[..n])?;
        self.sign_parts(&[&header, ctx, msg], Some(&rnd[..n]))
    }

    /// `slh_sign` with the deterministic variant: `opt_rand` is `PK.seed` (Algorithm 19, line 2).
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] for a context over 255 octets.
    pub fn sign_deterministic(&self, msg: &[u8], ctx: &[u8]) -> Result<Vec<u8>> {
        #[cfg(feature = "fips-mode")]
        crate::fips::require(self.set.sign_needs())?;
        self.sign_unchecked(msg, ctx, None)
    }

    /// [`sign_deterministic`](Self::sign_deterministic) or, with `addrnd`, the hedged variant, without the gate of the FIPS
    /// mode: for that mode's own self-tests and checks.
    pub(crate) fn sign_unchecked(
        &self,
        msg: &[u8],
        ctx: &[u8],
        addrnd: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        let header = pure_header(ctx)?;
        self.sign_parts(&[&header, ctx, msg], addrnd)
    }

    /// `slh_sign` with a given `opt_rand` of `n` octets (for known-answer tests and for callers with their own
    /// randomness). Section 9.2: "When using the hedged version, addrnd shall be an n-byte random value".
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] for a context over 255 octets; [`Error::Invalid`] when `opt_rand` is not `n` octets.
    pub fn sign_with_rand(&self, msg: &[u8], ctx: &[u8], opt_rand: &[u8]) -> Result<Vec<u8>> {
        #[cfg(feature = "fips-mode")]
        {
            crate::fips::require(self.set.sign_needs())?;
            crate::fips::restrict(
                false,
                "FIPS mode: SLH-DSA takes no signing randomness from the caller; use sign or sign_deterministic",
            )?;
        }
        self.sign_unchecked(msg, ctx, Some(opt_rand))
    }

    /// `hash_slh_sign` (Algorithm 23): the hedged variant when `opt_rand` is given (`n` octets), the deterministic one when
    /// it is `None`.
    ///
    /// # Errors
    ///
    /// As [`sign_with_rand`](Self::sign_with_rand).
    pub fn sign_prehash(
        &self,
        msg: &[u8],
        ctx: &[u8],
        ph: PreHash,
        opt_rand: Option<&[u8]>,
    ) -> Result<Vec<u8>> {
        #[cfg(feature = "fips-mode")]
        {
            crate::fips::require(self.set.sign_needs())?;
            crate::fips::restrict(
                opt_rand.is_none(),
                "FIPS mode: SLH-DSA takes no signing randomness from the caller; use sign or sign_deterministic",
            )?;
            crate::fips::restrict(
                ph.is_strong_enough_for(self.set),
                "FIPS mode: the pre-hash is weaker than the parameter set (FIPS 205 section 10.2)",
            )?;
        }
        let header = prehash_header(ctx)?;
        let digest = Secret::new(ph.digest(msg));
        self.sign_parts(&[&header, ctx, &ph.der_oid(), &digest], opt_rand)
    }

    /// `slh_sign_internal` (Algorithm 19) over a formatted message `M'`, with `opt_rand` (hedged) or `None` (deterministic).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `opt_rand` is not `n` octets.
    pub fn sign_internal(&self, m_prime: &[u8], opt_rand: Option<&[u8]>) -> Result<Vec<u8>> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            false,
            "FIPS mode: SLH-DSA internal interfaces are not for applications (FIPS 205 section 9)",
        )?;
        self.sign_parts(&[m_prime], opt_rand)
    }

    /// Algorithm 19 over `M' = parts[0] || parts[1] || ...`.
    fn sign_parts(&self, parts: &[&[u8]], addrnd: Option<&[u8]>) -> Result<Vec<u8>> {
        let p = self.set.params();
        let n = p.n;
        let sk = &self.sk[..];
        let (sk_seed, sk_prf, pk_seed, pk_root) =
            (&sk[..n], &sk[n..2 * n], &sk[2 * n..3 * n], &sk[3 * n..]);
        let opt_rand = match addrnd {
            Some(r) if r.len() == n => r,
            Some(_) => return Err(Error::Invalid("SLH-DSA randomness length")),
            None => pk_seed,
        };
        let hs = Hasher::new(p, pk_seed);
        let r = hs.prf_msg(sk_prf, opt_rand, parts);
        let mut sig = Vec::with_capacity(p.sig_len());
        sig.extend_from_slice(&r[..n]);
        let digest = hs.h_msg(&r[..n], pk_root, parts);
        let (md, idx_tree, idx_leaf) = hs.split_digest(&digest);
        let mut adrs = Adrs::new();
        adrs.set_tree(idx_tree);
        adrs.set_type_and_clear(FORS_TREE);
        adrs.set_key_pair(idx_leaf);
        let fors_at = sig.len();
        hs.fors_sign(md, sk_seed, &mut adrs, &mut sig);
        let pk_fors = hs.fors_pk_from_sig(&sig[fors_at..], md, &mut adrs);
        hs.ht_sign(&pk_fors[..n], sk_seed, idx_tree, idx_leaf, &mut sig);
        debug_assert_eq!(sig.len(), p.sig_len());
        Ok(sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// `base_2b` against a bit-string reading of the input.
    fn base_2b_reference(x: &[u8], b: u32, out_len: usize) -> Vec<u32> {
        let bits: Vec<u8> = x
            .iter()
            .flat_map(|byte| (0..8).rev().map(move |i| (byte >> i) & 1))
            .collect();
        (0..out_len)
            .map(|i| {
                bits[i * b as usize..(i + 1) * b as usize]
                    .iter()
                    .fold(0u32, |acc, &bit| (acc << 1) | u32::from(bit))
            })
            .collect()
    }

    #[test]
    fn base_2b_reads_the_leading_bits_big_endian() {
        let mut out = [0u32; 6];
        base_2b(&[0x12, 0x34, 0xab], 4, &mut out);
        assert_eq!(out, [1, 2, 3, 4, 0xa, 0xb]);
        let mut out = [0u32; 2];
        base_2b(&[0x12, 0x34, 0xab], 12, &mut out);
        assert_eq!(out, [0x123, 0x4ab]);
        // the widths of FORS: 6, 8, 9, 12 and 14 bits, over a pattern that is not periodic in them
        let x: Vec<u8> = (0..64u32).map(|i| (i * 37 + 11) as u8).collect();
        for (b, count) in [
            (6u32, 33usize),
            (8, 33),
            (9, 35),
            (12, 14),
            (14, 22),
            (4, 67),
        ] {
            let mut out = vec![0u32; count];
            base_2b(&x, b, &mut out);
            assert_eq!(out, base_2b_reference(&x, b, count), "b = {b}");
        }
    }

    #[test]
    fn the_wots_checksum_is_the_sum_of_the_distances_to_the_top_of_the_chains() {
        for n in [16usize, 24, 32] {
            // all zero digits: checksum 2n * 15 = 30n; in three hexadecimal digits
            let digits = wots_digits(n, &vec![0u8; n]);
            let csum = 30 * n as u32;
            assert!(digits[..2 * n].iter().all(|&d| d == 0));
            assert_eq!(
                digits[2 * n..2 * n + 3],
                [csum >> 8, (csum >> 4) & 15, csum & 15]
            );
            // all 0xff: digits 15, checksum 0
            let digits = wots_digits(n, &vec![0xff; n]);
            assert!(digits[..2 * n].iter().all(|&d| d == 15));
            assert_eq!(digits[2 * n..2 * n + 3], [0, 0, 0]);
            // a message of mixed digits: the checksum digits read back as the sum, and no digit leaves [0, 16)
            let m: Vec<u8> = (0..n).map(|i| (i * 53 + 7) as u8).collect();
            let digits = wots_digits(n, &m);
            let sum: u32 = digits[..2 * n].iter().map(|&d| 15 - d).sum();
            let tail = &digits[2 * n..2 * n + 3];
            assert_eq!((tail[0] << 8) | (tail[1] << 4) | tail[2], sum);
            assert!(digits[..2 * n + 3].iter().all(|&d| d < W));
            // the tail past len is untouched
            assert!(digits[2 * n + 3..].iter().all(|&d| d == 0));
        }
    }

    #[test]
    fn the_address_has_the_layout_of_figure_2_and_compresses_as_figure_18() {
        let mut a = Adrs::new();
        a.set_layer(5);
        a.set_tree(0x0102_0304_0506_0708);
        a.set_type_and_clear(FORS_TREE);
        a.set_key_pair(9);
        a.set_chain(10);
        a.set_hash(11);
        assert_eq!(
            a.0,
            [
                0, 0, 0, 5, // layer
                0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8, // tree, 12 octets
                0, 0, 0, 3, // type
                0, 0, 0, 9, 0, 0, 0, 10, 0, 0, 0, 11
            ]
        );
        assert_eq!(a.get_key_pair(), 9);
        assert_eq!(a.get_tree_index(), 11);
        // ADRS[3] || ADRS[8:16] || ADRS[19] || ADRS[20:32]
        assert_eq!(
            a.compressed(),
            [
                5, 1, 2, 3, 4, 5, 6, 7, 8, 3, 0, 0, 0, 9, 0, 0, 0, 10, 0, 0, 0, 11
            ]
        );
        // setTypeAndClear zeroes the final 12 octets and nothing before them
        a.set_type_and_clear(TREE);
        assert_eq!(a.0[16..20], [0, 0, 0, 2]);
        assert!(a.0[20..].iter().all(|&b| b == 0));
        assert_eq!(a.0[3], 5);
        assert_eq!(a.0[15], 8);
        // a tree address replaces all of its 12 octets
        a.set_tree(1);
        assert_eq!(a.0[4..16], [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    }

    #[test]
    fn the_message_digest_is_split_as_algorithm_19_says() {
        // 128s: m = 30 = 21 (k*a) + 7 (h - h/d = 54 bits) + 2 (h/d = 9 bits)
        let p = &P_SHA2_128S;
        let hs = Hasher::new(p, &[0; 16]);
        let mut digest = [0u8; MAX_M];
        for (i, b) in digest.iter_mut().enumerate() {
            *b = i as u8 + 1;
        }
        let (md, tree, leaf) = hs.split_digest(&digest);
        assert_eq!(md, &digest[..21]);
        // octets 21..28 as a big-endian integer, reduced mod 2^54
        let want = digest[21..28]
            .iter()
            .fold(0u64, |a, &b| (a << 8) | u64::from(b))
            & ((1 << 54) - 1);
        assert_eq!(tree, want);
        assert_eq!(
            leaf,
            ((u32::from(digest[28]) << 8) | u32::from(digest[29])) & 0x1ff
        );
        // 256f: h - h/d = 64 bits take eight octets whole
        let p = &P_SHA2_256F;
        let hs = Hasher::new(p, &[0; 32]);
        let (md, tree, leaf) = hs.split_digest(&digest);
        assert_eq!(md.len(), 40);
        assert_eq!(
            tree,
            digest[40..48]
                .iter()
                .fold(0u64, |a, &b| (a << 8) | u64::from(b))
        );
        assert_eq!(leaf, u32::from(digest[48]) & 0xf);
    }

    /// The hash of every `F` and `H` call is of the whole string of section 11, whichever midstate the code starts from:
    /// the SHA-2 sets against a plain concatenation.
    #[test]
    fn the_sha2_functions_are_the_hashes_of_section_11_2() {
        let adrs = {
            let mut a = Adrs::new();
            a.set_layer(2);
            a.set_tree(77);
            a.set_type_and_clear(TREE);
            a.set_chain(3);
            a.set_hash(5);
            a
        };
        for (p, wide_is_512) in [
            (&P_SHA2_128S, false),
            (&P_SHA2_192F, true),
            (&P_SHA2_256S, true),
        ] {
            let n = p.n;
            let seed: Vec<u8> = (0..n as u8).map(|i| i + 1).collect();
            let hs = Hasher::new(p, &seed);
            let m1: Vec<u8> = (0..n as u8).map(|i| i + 50).collect();
            let m2: Vec<u8> = (0..2 * n as u8).map(|i| i + 90).collect();
            let mut pad256 = seed.clone();
            pad256.extend(vec![0u8; 64 - n]);
            pad256.extend_from_slice(&adrs.compressed());
            let mut f_in = pad256.clone();
            f_in.extend_from_slice(&m1);
            assert_eq!(hs.f(&adrs, &m1)[..n], Sha256::digest(&f_in).as_bytes()[..n]);
            let mut prf_in = pad256.clone();
            prf_in.extend_from_slice(&m1);
            assert_eq!(
                hs.prf(&m1, &adrs)[..n],
                Sha256::digest(&prf_in).as_bytes()[..n]
            );
            let mut h_in = seed.clone();
            if wide_is_512 {
                h_in.extend(vec![0u8; 128 - n]);
                h_in.extend_from_slice(&adrs.compressed());
                h_in.extend_from_slice(&m2);
                assert_eq!(
                    hs.thash(&adrs, &m2, true)[..n],
                    Sha512::digest(&h_in).as_bytes()[..n]
                );
            } else {
                h_in.extend(vec![0u8; 64 - n]);
                h_in.extend_from_slice(&adrs.compressed());
                h_in.extend_from_slice(&m2);
                assert_eq!(
                    hs.thash(&adrs, &m2, true)[..n],
                    Sha256::digest(&h_in).as_bytes()[..n]
                );
            }
        }
    }

    #[test]
    fn mgf1_counts_in_four_octets_and_truncates() {
        // MGF1 over SHA-256 of the seed r || pk_seed || inner; compare with a direct loop
        let mut out = [0u8; 70];
        mgf1::<Sha256>(b"ab", b"cd", b"ef", &mut out);
        let mut want = Vec::new();
        for counter in 0u32..3 {
            let mut input = b"abcdef".to_vec();
            input.extend_from_slice(&counter.to_be_bytes());
            want.extend_from_slice(Sha256::digest(&input).as_bytes());
        }
        assert_eq!(out[..], want[..70]);
    }

    /// WOTS+, XMSS, the hypertree and FORS are each checked against their own public-key computation, by the structure of
    /// the scheme: a signature leads back to the key it was made under, for every leaf, and a chain split anywhere is the
    /// whole chain.
    #[test]
    fn wots_xmss_hypertree_and_fors_lead_back_to_their_public_keys() {
        let p = &P_SHAKE_128F;
        let n = p.n;
        let (sk_seed, pk_seed) = ([7u8; 16], [9u8; 16]);
        let hs = Hasher::new(p, &pk_seed);

        // a chain of 15 steps from x is the chain of a steps and then of 15 - a steps, for every a
        let mut adrs = Adrs::new();
        adrs.set_type_and_clear(WOTS_HASH);
        let start = [3u8; MAX_N];
        let mut whole = start;
        hs.chain(&mut whole, 0, 15, &mut adrs);
        for a in 0..=15 {
            let mut x = start;
            hs.chain(&mut x, 0, a, &mut adrs);
            hs.chain(&mut x, a, 15 - a, &mut adrs);
            assert_eq!(x, whole, "split at {a}");
        }

        // XMSS at layer 0, tree 5: every leaf's signature on a message gives the root of the tree
        let mut a = Adrs::new();
        a.set_tree(5);
        let root = hs.xmss_node(&sk_seed, 0, p.hp() as u32, &mut a);
        let msg = [0xc3u8; 16];
        for leaf in 0..(1u32 << p.hp()) {
            let mut a = Adrs::new();
            a.set_tree(5);
            let mut sig = Vec::new();
            hs.xmss_sign(&msg, &sk_seed, leaf, &mut a, &mut sig);
            assert_eq!(sig.len(), (p.len() + p.hp()) * n);
            // WOTS+: the public key from the signature is the leaf
            let mut a = Adrs::new();
            a.set_tree(5);
            assert_eq!(
                hs.xmss_pk_from_sig(leaf, &sig, &msg, &mut a)[..n],
                root[..n],
                "leaf {leaf}"
            );
            // and a different message does not lead to the root
            let mut a = Adrs::new();
            a.set_tree(5);
            assert_ne!(
                hs.xmss_pk_from_sig(leaf, &sig, &[0xc4; 16], &mut a)[..n],
                root[..n]
            );
        }

        // the hypertree: sign a 16-octet message at a tree and a leaf; ht_verify needs the root of the top layer, which is
        // what the key generation computes
        let top = hs.top_root(&sk_seed);
        let mut sig = Vec::new();
        hs.ht_sign(&msg, &sk_seed, 0x2a5, 6, &mut sig);
        assert_eq!(sig.len(), (p.h + p.d * p.len()) * n);
        assert!(hs.ht_verify(&msg, &sig, 0x2a5, 6, &top[..n]));
        assert!(!hs.ht_verify(&msg, &sig, 0x2a4, 6, &top[..n]));
        assert!(!hs.ht_verify(&msg, &sig, 0x2a5, 5, &top[..n]));
        assert!(!hs.ht_verify(&[0; 16], &sig, 0x2a5, 6, &top[..n]));

        // FORS: the public key from a signature is the hash of the roots of the k trees, which fors_node computes directly
        let mut digest = [0u8; 64];
        for (i, b) in digest.iter_mut().enumerate() {
            *b = (i * 29 + 3) as u8;
        }
        let md = &digest[..(p.k * p.a).div_ceil(8)];
        let mut adrs = Adrs::new();
        adrs.set_tree(3);
        adrs.set_type_and_clear(FORS_TREE);
        adrs.set_key_pair(4);
        let mut sig = Vec::new();
        hs.fors_sign(md, &sk_seed, &mut adrs, &mut sig);
        assert_eq!(sig.len(), p.k * (p.a + 1) * n);
        let pk = hs.fors_pk_from_sig(&sig, md, &mut adrs);
        let mut roots = Vec::new();
        for i in 0..p.k {
            let root = hs.fors_node(&sk_seed, i as u32, p.a as u32, &mut adrs);
            roots.extend_from_slice(&root[..n]);
        }
        // the root of tree i is node i at height a only after the heights are offset: fors_node(i * 2^(a - z) .. ) with
        // z = a, so index i is tree i
        let mut forspk = adrs;
        forspk.set_type_and_clear(FORS_ROOTS);
        forspk.set_key_pair(4);
        assert_eq!(pk[..n], hs.t_l(&forspk, &roots)[..n]);
        // a changed digest gives another key
        let mut md2 = md.to_vec();
        md2[0] ^= 0x80;
        assert_ne!(hs.fors_pk_from_sig(&sig, &md2, &mut adrs)[..n], pk[..n]);
    }

    #[test]
    fn the_parameters_satisfy_the_relations_of_section_5_and_9() {
        for set in ParameterSet::ALL {
            let p = set.params();
            assert_eq!(p.m, digest_len(p.h, p.d, p.a, p.k), "{}", p.name);
            assert_eq!(p.len(), 2 * p.n + 3);
            assert_eq!(p.h % p.d, 0);
            assert_eq!(
                p.sig_len(),
                (1 + p.k * (1 + p.a) + p.h + p.d * p.len()) * p.n
            );
            assert_eq!(set.is_shake(), p.shake);
            assert!(p.hp() <= MAX_HP && p.k <= 35 && p.m <= MAX_M && p.n <= MAX_N);
            // the tree and leaf indices fit their integers
            assert!(p.h - p.hp() <= 64 && p.hp() <= 32 && p.a <= 14);
        }
    }

    #[test]
    fn wiped_secrets_are_zero_when_the_guard_drops() {
        // The Secret guard asserts in test builds that the wipe left zeros; exercising the paths that make secrets is the
        // test: key generation, signing with a hedged random value, and a key import.
        let set = ParameterSet::Shake128f;
        let key = SlhDsaKey::from_seeds(set, &[1; 16], &[2; 16], &[3; 16]).unwrap();
        let sig = key.sign(b"m", b"", &mut |out: &mut [u8]| {
            out.fill(5);
            Ok(())
        });
        assert!(sig.is_ok());
        assert!(SlhDsaKey::from_private_key_bytes(set, key.private_key_bytes()).is_ok());
    }
}
