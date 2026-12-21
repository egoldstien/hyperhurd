//! Leighton-Micali hash-based signatures (RFC 8554: LM-OTS, LMS and HSS) with the additional parameter sets of RFC 9858
//! and NIST SP 800-208, in the shape CNSA 2.0 allows them: signing firmware and software.
//!
//! This part of the module is **verification**: the public key candidate of a one-time signature (RFC 8554 Algorithms
//! 4a and 4b), LMS verification (Algorithms 6 and 6a) and HSS verification (section 6.3), for every parameter set of
//! RFC 8554 Tables 1 and 2 and RFC 9858 Tables 1 and 2: the hash functions SHA-256, SHA-256/192 (SHA-256 truncated to
//! 24 octets), SHAKE256/256 and SHAKE256/192. The typecodes are the ones in those tables (`docs/notes/pq.md`);
//! the derived parameters `p` and `ls` are computed from `n` and `w` by the formulas of RFC 8554 Appendix B and a test
//! compares them with the tables of the RFCs.
//!
//! # API for firmware verification
//!
//! * [`verify`]: `verify(public_key, message, signature)` with an **HSS** public key, `u32str(L) || lms_public_key`
//!   (RFC 8554 section 3.3, `hss_public_key`; this is the `subjectPublicKey` of an RFC 9802 `SubjectPublicKeyInfo`)
//!   and an HSS signature. An LMS key on its own is the HSS key with one level.
//! * [`verify_lms`]: the same for a bare LMS public key and a bare LMS signature (the form NIST ACVP uses).
//! * [`Verifier`]: the streaming form. The structure and every level above the message are checked in
//!   [`Verifier::hss`]; the message is then fed in pieces with [`Verifier::update`] and [`Verifier::finish`] gives the
//!   verdict. A firmware image never has to be in memory at once.
//! * [`HssPublicKey`] and [`LmsPublicKey`]: parsing and re-encoding of the public keys.
//! * [`lmots_public_key_candidate`] and [`verify_lmots`]: the one-time signature on its own (`q` is then 0).
//!
//! Every function returns an [`Error`] for a malformed, unsupported or wrong signature, whatever the input: no length
//! is trusted before it is checked against the parameter set, nothing indexes past a checked length and nothing
//! panics. A modified signature is never accepted.
//!
//! # Strictness beyond the RFC pseudocode
//!
//! RFC 8554 Algorithm 6 does not compare the hash function of the LMS tree with that of the one-time signatures, nor
//! the hash function of the levels of an HSS key with each other. NIST SP 800-208 section 4 requires one hash function
//! for the LM-OTS and the LMS parameter set of a key and for every level of an HSS key. This verifier refuses a key or
//! a signature chain that mixes hash functions (a signer that follows SP 800-208 never makes one). Different tree
//! heights and Winternitz parameters at different levels are accepted, as RFC 8554 section 6 allows.
//!
//! # Constant time
//!
//! Verification handles public data only (the public key, the message and the signature), so its running time may
//! depend on all of them; the only comparison, of the recomputed root with the key, is nevertheless made with
//! [`ct::eq`]. Signing is in the second part of this module and says what is and is not constant time there.

#![allow(
    clippy::cast_possible_truncation,
    reason = "the casts are of tree and leaf numbers below 2^25, chain indices below 266 and checked parameter sizes"
)]

use crate::ct;
use crate::error::{Error, Result};
use crate::hash::Hash;
use crate::random::Random;
use crate::sha2::Sha256;
use crate::sha3::Shake256;
use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;

/// `D_PBLC`, the two octets that mark the last hash of an LM-OTS public key (RFC 8554 section 4.3).
const D_PBLC: [u8; 2] = [0x80, 0x80];
/// `D_MESG`, the two octets in front of the randomizer in the message hash (section 4.5).
const D_MESG: [u8; 2] = [0x81, 0x81];
/// `D_LEAF`, the two octets of a leaf node hash (section 5.3).
const D_LEAF: [u8; 2] = [0x82, 0x82];
/// `D_INTR`, the two octets of an interior node hash (section 5.3).
const D_INTR: [u8; 2] = [0x83, 0x83];

/// The length of the identifier `I` of an LMS key pair.
pub const ID_LEN: usize = 16;
/// The largest `n` or `m` of any parameter set.
pub const MAX_N: usize = 32;
/// The largest number of levels of an HSS key (RFC 8554 section 6).
pub const MAX_LEVELS: u32 = 8;

/// A node value or digest: the first `n` octets are the value, the rest is zero.
type Node = [u8; MAX_N];

/// The hash function of a parameter set: SHA-256, SHA-256 truncated to 192 bits (RFC 9858 section 2.1), SHAKE256 with
/// 256 output bits (section 2.2) or SHAKE256 with 192 output bits (section 2.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashFunction {
    /// SHA-256, `n = m = 32`.
    Sha256,
    /// SHA-256/192, the first 24 octets of SHA-256, `n = m = 24`.
    Sha256Trunc192,
    /// SHAKE256/256, the first 32 octets of SHAKE256, `n = m = 32`.
    Shake256N32,
    /// SHAKE256/192, the first 24 octets of SHAKE256, `n = m = 24`.
    Shake256N24,
}

impl HashFunction {
    /// The output length in octets (`n` for LM-OTS, `m` for LMS).
    #[must_use]
    pub const fn output_len(self) -> usize {
        match self {
            Self::Sha256 | Self::Shake256N32 => 32,
            Self::Sha256Trunc192 | Self::Shake256N24 => 24,
        }
    }
}

enum Engine {
    Sha(Sha256),
    Shake(Shake256),
}

/// An incremental hash of one of the four kinds, finishing to a [`Node`].
struct LmHash {
    engine: Engine,
    n: usize,
}

impl LmHash {
    fn new(function: HashFunction) -> Self {
        let engine = match function {
            HashFunction::Sha256 | HashFunction::Sha256Trunc192 => Engine::Sha(Sha256::new()),
            HashFunction::Shake256N32 | HashFunction::Shake256N24 => Engine::Shake(Shake256::new()),
        };
        Self {
            engine,
            n: function.output_len(),
        }
    }

    fn update(&mut self, data: &[u8]) -> &mut Self {
        match &mut self.engine {
            Engine::Sha(h) => h.update(data),
            Engine::Shake(h) => h.absorb(data),
        }
        self
    }

    /// Finish in place and wipe the hasher, which is spent afterwards: nothing is moved, so a state that absorbed a
    /// seed does not stay behind in the place it was moved from.
    fn finish(&mut self) -> Node {
        let mut out = [0u8; MAX_N];
        match &mut self.engine {
            Engine::Sha(h) => {
                let digest = h.finalize_reset();
                out[..self.n].copy_from_slice(&digest.as_bytes()[..self.n]);
            }
            Engine::Shake(h) => h.finalize_into(&mut out[..self.n]),
        }
        out
    }
}

/// One LM-OTS parameter set (RFC 8554 Table 1, RFC 9858 Table 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LmotsParams {
    /// The IANA typecode that appears in public keys and signatures.
    pub typecode: u32,
    /// The name, such as `LMOTS_SHA256_N32_W8`.
    pub name: &'static str,
    /// The hash function.
    pub hash: HashFunction,
    /// The hash output length in octets.
    pub n: usize,
    /// The Winternitz width in bits: 1, 2, 4 or 8.
    pub w: u32,
    /// The number of `n`-octet elements of a signature (Appendix B: `u + v`).
    pub p: usize,
    /// The checksum left shift (Appendix B: `16 - v w`).
    pub ls: u32,
}

impl LmotsParams {
    /// The length of an LM-OTS signature, `4 + n (p + 1)`.
    #[must_use]
    pub const fn signature_len(&self) -> usize {
        4 + self.n * (self.p + 1)
    }
}

/// One LMS parameter set (RFC 8554 Table 2, RFC 9858 Table 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LmsParams {
    /// The IANA typecode that appears in public keys and signatures.
    pub typecode: u32,
    /// The name, such as `LMS_SHA256_M32_H10`.
    pub name: &'static str,
    /// The hash function.
    pub hash: HashFunction,
    /// The node length in octets.
    pub m: usize,
    /// The height of the tree: it has `2^h` leaves.
    pub h: u32,
}

const fn ceil_div(a: u32, b: u32) -> u32 {
    a.div_ceil(b)
}

/// A table entry whose `p` and `ls` are computed from `n` and `w` as RFC 8554 Appendix B does:
/// `u = ceil(8n/w)`, `v = ceil((floor(lg((2^w - 1) u)) + 1) / w)`, `ls = 16 - v w`, `p = u + v`.
const fn lmots(typecode: u32, name: &'static str, hash: HashFunction, w: u32) -> LmotsParams {
    #[allow(clippy::cast_possible_truncation)] // 24 or 32
    let n = hash.output_len() as u32;
    let u = ceil_div(8 * n, w);
    let top = ((1u32 << w) - 1) * u;
    let floor_lg = top.ilog2();
    let v = ceil_div(floor_lg + 1, w);
    LmotsParams {
        typecode,
        name,
        hash,
        n: n as usize,
        w,
        p: (u + v) as usize,
        ls: 16 - v * w,
    }
}

const fn lms(typecode: u32, name: &'static str, hash: HashFunction, h: u32) -> LmsParams {
    LmsParams {
        typecode,
        name,
        hash,
        m: hash.output_len(),
        h,
    }
}

/// Every LM-OTS parameter set: RFC 8554 Table 1 (typecodes 1 to 4) and RFC 9858 Table 1 (5 to 16).
pub const LMOTS_PARAMS: [LmotsParams; 16] = [
    lmots(0x01, "LMOTS_SHA256_N32_W1", HashFunction::Sha256, 1),
    lmots(0x02, "LMOTS_SHA256_N32_W2", HashFunction::Sha256, 2),
    lmots(0x03, "LMOTS_SHA256_N32_W4", HashFunction::Sha256, 4),
    lmots(0x04, "LMOTS_SHA256_N32_W8", HashFunction::Sha256, 8),
    lmots(0x05, "LMOTS_SHA256_N24_W1", HashFunction::Sha256Trunc192, 1),
    lmots(0x06, "LMOTS_SHA256_N24_W2", HashFunction::Sha256Trunc192, 2),
    lmots(0x07, "LMOTS_SHA256_N24_W4", HashFunction::Sha256Trunc192, 4),
    lmots(0x08, "LMOTS_SHA256_N24_W8", HashFunction::Sha256Trunc192, 8),
    lmots(0x09, "LMOTS_SHAKE_N32_W1", HashFunction::Shake256N32, 1),
    lmots(0x0A, "LMOTS_SHAKE_N32_W2", HashFunction::Shake256N32, 2),
    lmots(0x0B, "LMOTS_SHAKE_N32_W4", HashFunction::Shake256N32, 4),
    lmots(0x0C, "LMOTS_SHAKE_N32_W8", HashFunction::Shake256N32, 8),
    lmots(0x0D, "LMOTS_SHAKE_N24_W1", HashFunction::Shake256N24, 1),
    lmots(0x0E, "LMOTS_SHAKE_N24_W2", HashFunction::Shake256N24, 2),
    lmots(0x0F, "LMOTS_SHAKE_N24_W4", HashFunction::Shake256N24, 4),
    lmots(0x10, "LMOTS_SHAKE_N24_W8", HashFunction::Shake256N24, 8),
];

/// Every LMS parameter set: RFC 8554 Table 2 (typecodes 5 to 9) and RFC 9858 Table 2 (10 to 24).
pub const LMS_PARAMS: [LmsParams; 20] = [
    lms(0x05, "LMS_SHA256_M32_H5", HashFunction::Sha256, 5),
    lms(0x06, "LMS_SHA256_M32_H10", HashFunction::Sha256, 10),
    lms(0x07, "LMS_SHA256_M32_H15", HashFunction::Sha256, 15),
    lms(0x08, "LMS_SHA256_M32_H20", HashFunction::Sha256, 20),
    lms(0x09, "LMS_SHA256_M32_H25", HashFunction::Sha256, 25),
    lms(0x0A, "LMS_SHA256_M24_H5", HashFunction::Sha256Trunc192, 5),
    lms(0x0B, "LMS_SHA256_M24_H10", HashFunction::Sha256Trunc192, 10),
    lms(0x0C, "LMS_SHA256_M24_H15", HashFunction::Sha256Trunc192, 15),
    lms(0x0D, "LMS_SHA256_M24_H20", HashFunction::Sha256Trunc192, 20),
    lms(0x0E, "LMS_SHA256_M24_H25", HashFunction::Sha256Trunc192, 25),
    lms(0x0F, "LMS_SHAKE_M32_H5", HashFunction::Shake256N32, 5),
    lms(0x10, "LMS_SHAKE_M32_H10", HashFunction::Shake256N32, 10),
    lms(0x11, "LMS_SHAKE_M32_H15", HashFunction::Shake256N32, 15),
    lms(0x12, "LMS_SHAKE_M32_H20", HashFunction::Shake256N32, 20),
    lms(0x13, "LMS_SHAKE_M32_H25", HashFunction::Shake256N32, 25),
    lms(0x14, "LMS_SHAKE_M24_H5", HashFunction::Shake256N24, 5),
    lms(0x15, "LMS_SHAKE_M24_H10", HashFunction::Shake256N24, 10),
    lms(0x16, "LMS_SHAKE_M24_H15", HashFunction::Shake256N24, 15),
    lms(0x17, "LMS_SHAKE_M24_H20", HashFunction::Shake256N24, 20),
    lms(0x18, "LMS_SHAKE_M24_H25", HashFunction::Shake256N24, 25),
];

/// The LM-OTS parameter set with this typecode, if one is assigned.
#[must_use]
pub fn lmots_params(typecode: u32) -> Option<&'static LmotsParams> {
    LMOTS_PARAMS.iter().find(|p| p.typecode == typecode)
}

/// The LMS parameter set with this typecode, if one is assigned.
#[must_use]
pub fn lms_params(typecode: u32) -> Option<&'static LmsParams> {
    LMS_PARAMS.iter().find(|p| p.typecode == typecode)
}

fn unsupported_lmots() -> Error {
    Error::Unsupported("lms: unassigned LM-OTS typecode")
}

fn unsupported_lms() -> Error {
    Error::Unsupported("lms: unassigned LMS typecode")
}

/// `coef(S, i, w)` of RFC 8554 section 3.1.3: the `i`-th `w`-bit value of `s`. The caller keeps `i * w / 8` inside `s`.
fn coef(s: &[u8], i: usize, w: u32) -> u32 {
    let w = w as usize;
    let byte = u32::from(s[i * w / 8]);
    let shift = 8 - (w * (i % (8 / w)) + w);
    (byte >> shift) & ((1u32 << w) - 1)
}

/// `Cksm(S)` of Algorithm 2: the sum of `2^w - 1 - coef(S, i, w)` over the `8n/w` digits, shifted left by `ls`, as
/// the 16-bit value the signature encodes.
fn checksum(ots: &LmotsParams, digest: &[u8]) -> u16 {
    let max = (1u32 << ots.w) - 1;
    let mut sum = 0u32;
    for i in 0..(ots.n * 8 / ots.w as usize) {
        sum += max - coef(digest, i, ots.w);
    }
    // The sum is at most 8160 for the defined sets and the shift keeps it inside 16 bits (Appendix B).
    u16::try_from((sum << ots.ls) & 0xFFFF).unwrap_or(0)
}

/// `Q || Cksm(Q)`: the `n`-octet message hash followed by its checksum, whose `w`-bit digits drive the chains.
fn digits_with_checksum(ots: &LmotsParams, q_hash: &Node) -> [u8; MAX_N + 2] {
    let mut out = [0u8; MAX_N + 2];
    out[..ots.n].copy_from_slice(&q_hash[..ots.n]);
    out[ots.n..ots.n + 2].copy_from_slice(&checksum(ots, &q_hash[..ots.n]).to_be_bytes());
    out
}

/// One step of a Winternitz chain, `H(I || u32str(q) || u16str(i) || u8str(j) || tmp)`.
fn chain_step(
    function: HashFunction,
    id: &[u8; ID_LEN],
    leaf: u32,
    chain: u16,
    step: u8,
    tmp: &Node,
) -> Node {
    let n = function.output_len();
    let mut h = LmHash::new(function);
    h.update(id)
        .update(&leaf.to_be_bytes())
        .update(&chain.to_be_bytes())
        .update(&[step])
        .update(&tmp[..n]);
    h.finish()
}

/// The message hash `Q = H(I || u32str(q) || u16str(D_MESG) || C || message)`, started: the message is added with
/// `update`.
fn message_hash_start(function: HashFunction, id: &[u8; ID_LEN], q: u32, c: &[u8]) -> LmHash {
    let mut h = LmHash::new(function);
    h.update(id)
        .update(&q.to_be_bytes())
        .update(&D_MESG)
        .update(c);
    h
}

/// Algorithm 4b step 3 given `Q`: the public key candidate `Kc` from the signature elements `y`.
fn lmots_candidate_from_hash(
    ots: &LmotsParams,
    id: &[u8; ID_LEN],
    q: u32,
    y: &[u8],
    q_hash: &Node,
) -> Node {
    let digits = digits_with_checksum(ots, q_hash);
    let max = (1u32 << ots.w) - 1;
    let mut acc = LmHash::new(ots.hash);
    acc.update(id).update(&q.to_be_bytes()).update(&D_PBLC);
    for i in 0..ots.p {
        let a = coef(&digits, i, ots.w);
        let mut tmp = [0u8; MAX_N];
        tmp[..ots.n].copy_from_slice(&y[i * ots.n..(i + 1) * ots.n]);
        // p is at most 265 and j at most 254 for every defined set, so both fit their fields.
        let index = u16::try_from(i).unwrap_or(u16::MAX);
        for j in a..max {
            tmp = chain_step(
                ots.hash,
                id,
                q,
                index,
                u8::try_from(j).unwrap_or(u8::MAX),
                &tmp,
            );
        }
        acc.update(&tmp[..ots.n]);
    }
    acc.finish()
}

fn be32(b: &[u8]) -> u32 {
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}

/// RFC 8554 Algorithm 4b: the public key candidate `Kc` (`n` octets) from an LM-OTS signature, the message, the
/// typecode of the public key and the identifiers `I` and `q` of the key.
///
/// `signature` is `u32str(type) || C || y[0] || ... || y[p-1]` and must be exactly `4 + n (p + 1)` octets with the
/// typecode of the public key.
///
/// # Errors
///
/// [`Error::Unsupported`] for an unassigned `public_key_type`; [`Error::Invalid`] for a signature type that differs
/// from it or a wrong length.
pub fn lmots_public_key_candidate(
    public_key_type: u32,
    id: &[u8; ID_LEN],
    q: u32,
    message: &[u8],
    signature: &[u8],
) -> Result<Vec<u8>> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(
        false,
        "FIPS mode: LM-OTS alone is a component, not an approved signature (SP 800-208)",
    )?;
    let ots = lmots_params(public_key_type).ok_or_else(unsupported_lmots)?;
    if signature.len() < 4 {
        return Err(Error::Invalid(
            "lm-ots: signature shorter than its typecode",
        ));
    }
    if be32(signature) != public_key_type {
        return Err(Error::Invalid(
            "lm-ots: signature typecode differs from the key",
        ));
    }
    if signature.len() != ots.signature_len() {
        return Err(Error::Invalid("lm-ots: signature length"));
    }
    let c = &signature[4..4 + ots.n];
    let y = &signature[4 + ots.n..];
    let mut h = message_hash_start(ots.hash, id, q, c);
    h.update(message);
    let q_hash = h.finish();
    let kc = lmots_candidate_from_hash(ots, id, q, y, &q_hash);
    Ok(kc[..ots.n].to_vec())
}

/// RFC 8554 Algorithm 4a: verify an LM-OTS signature with an LM-OTS public key
/// `u32str(type) || I || u32str(q) || K` (`24 + n` octets).
///
/// # Errors
///
/// [`Error::Unsupported`] for an unassigned typecode, [`Error::Invalid`] for a wrong length, a mismatched typecode or
/// a signature that does not verify.
pub fn verify_lmots(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(
        false,
        "FIPS mode: LM-OTS alone is a component, not an approved signature (SP 800-208)",
    )?;
    if public_key.len() < 4 {
        return Err(Error::Invalid(
            "lm-ots: public key shorter than its typecode",
        ));
    }
    let ots = lmots_params(be32(public_key)).ok_or_else(unsupported_lmots)?;
    if public_key.len() != 24 + ots.n {
        return Err(Error::Invalid("lm-ots: public key length"));
    }
    let mut id = [0u8; ID_LEN];
    id.copy_from_slice(&public_key[4..4 + ID_LEN]);
    let q = be32(&public_key[4 + ID_LEN..]);
    let k = &public_key[8 + ID_LEN..];
    let kc = lmots_public_key_candidate(ots.typecode, &id, q, message, signature)?;
    if ct::eq(&kc, k) {
        Ok(())
    } else {
        Err(Error::Invalid("lm-ots: signature does not verify"))
    }
}

/// An LMS public key (RFC 8554 section 5.3): `u32str(type) || u32str(otstype) || I || T[1]`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LmsPublicKey {
    lms: &'static LmsParams,
    ots: &'static LmotsParams,
    id: [u8; ID_LEN],
    root: Node,
}

impl fmt::Debug for LmsPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LmsPublicKey")
            .field("lms", &self.lms.name)
            .field("ots", &self.ots.name)
            .finish_non_exhaustive()
    }
}

impl LmsPublicKey {
    /// Parse a public key from the start of `bytes` and return it with the octets that follow it.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when it is too short or when the LMS and LM-OTS parameter sets use different hash
    /// functions; [`Error::Unsupported`] for an unassigned typecode.
    pub fn parse_prefix(bytes: &[u8]) -> Result<(Self, &[u8])> {
        if bytes.len() < 8 {
            return Err(Error::Invalid("lms: public key shorter than its typecodes"));
        }
        let lms = lms_params(be32(bytes)).ok_or_else(unsupported_lms)?;
        let ots = lmots_params(be32(&bytes[4..])).ok_or_else(unsupported_lmots)?;
        if lms.hash != ots.hash {
            return Err(Error::Invalid(
                "lms: LMS and LM-OTS parameter sets use different hash functions",
            ));
        }
        let total = 24 + lms.m;
        if bytes.len() < total {
            return Err(Error::Invalid("lms: public key length"));
        }
        let mut id = [0u8; ID_LEN];
        id.copy_from_slice(&bytes[8..8 + ID_LEN]);
        let mut root = [0u8; MAX_N];
        root[..lms.m].copy_from_slice(&bytes[8 + ID_LEN..total]);
        Ok((Self { lms, ots, id, root }, &bytes[total..]))
    }

    /// Parse a public key that must be exactly `bytes` (Algorithm 6 step 2: `24 + m` octets).
    ///
    /// # Errors
    ///
    /// As [`parse_prefix`](Self::parse_prefix), and [`Error::Invalid`] for octets after the key.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let (key, rest) = Self::parse_prefix(bytes)?;
        if rest.is_empty() {
            Ok(key)
        } else {
            Err(Error::Invalid("lms: public key length"))
        }
    }

    /// The encoding `u32str(type) || u32str(otstype) || I || T[1]`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(24 + self.lms.m);
        out.extend_from_slice(&self.lms.typecode.to_be_bytes());
        out.extend_from_slice(&self.ots.typecode.to_be_bytes());
        out.extend_from_slice(&self.id);
        out.extend_from_slice(&self.root[..self.lms.m]);
        out
    }

    /// The LMS parameter set.
    #[must_use]
    pub fn lms_params(&self) -> &'static LmsParams {
        self.lms
    }

    /// The LM-OTS parameter set.
    #[must_use]
    pub fn lmots_params(&self) -> &'static LmotsParams {
        self.ots
    }

    /// The identifier `I`.
    #[must_use]
    pub fn id(&self) -> &[u8; ID_LEN] {
        &self.id
    }

    /// The root `T[1]`.
    #[must_use]
    pub fn root(&self) -> &[u8] {
        &self.root[..self.lms.m]
    }
}

/// An HSS public key (RFC 8554 section 6.1): `u32str(L) || lms_public_key`, `L` from 1 to 8. This is the octet string
/// RFC 9802 carries in the `subjectPublicKey` of an `id-alg-hss-lms-hashsig` key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HssPublicKey {
    levels: u32,
    top: LmsPublicKey,
}

impl HssPublicKey {
    /// Parse an HSS public key that must be exactly `bytes`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a wrong length, `L` of 0 or above 8, or mismatched hash functions;
    /// [`Error::Unsupported`] for an unassigned typecode.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 4 {
            return Err(Error::Invalid(
                "hss: public key shorter than its level count",
            ));
        }
        let levels = be32(bytes);
        if levels == 0 || levels > MAX_LEVELS {
            return Err(Error::Invalid("hss: level count outside 1 to 8"));
        }
        Ok(Self {
            levels,
            top: LmsPublicKey::parse(&bytes[4..])?,
        })
    }

    /// The encoding `u32str(L) || lms_public_key`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = self.levels.to_be_bytes().to_vec();
        out.extend_from_slice(&self.top.to_bytes());
        out
    }

    /// The number of levels `L`.
    #[must_use]
    pub fn levels(&self) -> u32 {
        self.levels
    }

    /// The public key of the top LMS tree.
    #[must_use]
    pub fn top(&self) -> &LmsPublicKey {
        &self.top
    }

    /// Verify an HSS signature on `message`: see [`verify`].
    ///
    /// # Errors
    ///
    /// See [`verify`].
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<()> {
        #[cfg(feature = "fips-mode")]
        crate::fips::require(crate::fips::needs::LMS_VERIFY)?;
        let mut v = Verifier::hss_with_key(self, signature)?;
        v.update(message);
        v.finish()
    }
}

/// The parsed elements of one LMS signature (Algorithm 6a), borrowed from the input.
struct LmsSignature<'a> {
    q: u32,
    c: &'a [u8],
    y: &'a [u8],
    path: &'a [u8],
}

/// Algorithm 6a steps 1 and 2: split the LMS signature at the start of `bytes` against the parameter sets of `key`
/// and return it with the octets that follow it. The typecodes must be those of the key; `q` must be below `2^h`.
fn parse_lms_signature<'a>(
    bytes: &'a [u8],
    key: &LmsPublicKey,
) -> Result<(LmsSignature<'a>, &'a [u8])> {
    let ots = key.ots;
    let lms = key.lms;
    if bytes.len() < 8 {
        return Err(Error::Invalid("lms: signature shorter than its header"));
    }
    let q = be32(bytes);
    if be32(&bytes[4..]) != ots.typecode {
        return Err(Error::Invalid(
            "lms: LM-OTS typecode of the signature differs from the key",
        ));
    }
    let ots_len = ots.signature_len();
    if bytes.len() < 8 + ots_len {
        return Err(Error::Invalid(
            "lms: signature shorter than its LM-OTS signature",
        ));
    }
    if be32(&bytes[4 + ots_len..]) != lms.typecode {
        return Err(Error::Invalid(
            "lms: LMS typecode of the signature differs from the key",
        ));
    }
    if u64::from(q) >= 1u64 << lms.h {
        return Err(Error::Invalid("lms: leaf number outside the tree"));
    }
    let total = 8 + ots_len + lms.m * lms.h as usize;
    if bytes.len() < total {
        return Err(Error::Invalid(
            "lms: signature shorter than its authentication path",
        ));
    }
    let c = &bytes[8..8 + ots.n];
    let y = &bytes[8 + ots.n..4 + ots_len];
    let path = &bytes[8 + ots_len..total];
    Ok((LmsSignature { q, c, y, path }, &bytes[total..]))
}

/// Algorithm 6a step 4: the root `Tc` from the candidate `Kc`, the leaf number and the authentication path.
fn lms_root_candidate(key: &LmsPublicKey, sig: &LmsSignature<'_>, kc: &Node) -> Node {
    let lms = key.lms;
    let m = lms.m;
    let mut node_num = (1u32 << lms.h) + sig.q;
    let mut leaf = LmHash::new(lms.hash);
    leaf.update(&key.id)
        .update(&node_num.to_be_bytes())
        .update(&D_LEAF)
        .update(&kc[..m]);
    let mut tmp = leaf.finish();
    for sibling in sig.path.chunks_exact(m) {
        let parent = node_num / 2;
        let mut h = LmHash::new(lms.hash);
        h.update(&key.id)
            .update(&parent.to_be_bytes())
            .update(&D_INTR);
        if node_num % 2 == 1 {
            h.update(sibling).update(&tmp[..m]);
        } else {
            h.update(&tmp[..m]).update(sibling);
        }
        tmp = h.finish();
        node_num = parent;
    }
    tmp
}

/// Steps 3 to 4 of Algorithm 6 given the finished message hash: compare the recomputed root with the key.
fn check_root(key: &LmsPublicKey, sig: &LmsSignature<'_>, q_hash: &Node) -> Result<()> {
    let kc = lmots_candidate_from_hash(key.ots, &key.id, sig.q, sig.y, q_hash);
    let tc = lms_root_candidate(key, sig, &kc);
    if ct::eq(&tc[..key.lms.m], &key.root[..key.lms.m]) {
        Ok(())
    } else {
        Err(Error::Invalid("lms: signature does not verify"))
    }
}

/// One whole LMS verification of `message` (used for the signed public keys of an HSS signature).
fn verify_level(key: &LmsPublicKey, sig: &LmsSignature<'_>, message: &[u8]) -> Result<()> {
    let mut h = message_hash_start(key.ots.hash, &key.id, sig.q, sig.c);
    h.update(message);
    check_root(key, sig, &h.finish())
}

/// A streaming verifier of one LMS or HSS signature.
///
/// Build it with [`Verifier::hss`] or [`Verifier::lms`]: that checks the structure of the whole signature and, for an
/// HSS signature, every signed public key above the message. Then feed the message with [`update`](Self::update) in
/// as many pieces as convenient and call [`finish`](Self::finish) for the verdict. The verdict is only meaningful
/// from `finish`.
pub struct Verifier<'a> {
    key: LmsPublicKey,
    sig: LmsSignature<'a>,
    hasher: LmHash,
}

impl fmt::Debug for Verifier<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Verifier")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

impl<'a> Verifier<'a> {
    /// Start verifying an HSS `signature` (`u32str(Nspk) || signed_pub_key[0] || ... || sig[Nspk]`, RFC 8554 section
    /// 6.2) under an HSS public key: the structure is checked, and each LMS signature of a signed public key.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for anything malformed, a level count that is not `L`, trailing octets, mixed hash functions
    /// or a signed public key that does not verify; [`Error::Unsupported`] for an unassigned typecode.
    pub fn hss(public_key: &[u8], signature: &'a [u8]) -> Result<Self> {
        #[cfg(feature = "fips-mode")]
        crate::fips::require(crate::fips::needs::LMS_VERIFY)?;
        Self::hss_unchecked(public_key, signature)
    }

    /// [`hss`] without the gate of the FIPS mode: for that mode's own self-tests and checks.
    pub(crate) fn hss_unchecked(public_key: &[u8], signature: &'a [u8]) -> Result<Self> {
        let key = HssPublicKey::parse(public_key)?;
        Self::hss_with_key(&key, signature)
    }

    fn hss_with_key(public_key: &HssPublicKey, signature: &'a [u8]) -> Result<Self> {
        if signature.len() < 4 {
            return Err(Error::Invalid(
                "hss: signature shorter than its level count",
            ));
        }
        let nspk = be32(signature);
        if nspk.checked_add(1) != Some(public_key.levels) {
            return Err(Error::Invalid(
                "hss: signature level count differs from the key",
            ));
        }
        let mut key = public_key.top;
        let mut rest = &signature[4..];
        for _ in 0..nspk {
            let (sig, after_sig) = parse_lms_signature(rest, &key)?;
            let (next, after_key) = LmsPublicKey::parse_prefix(after_sig)?;
            if next.lms.hash != public_key.top.lms.hash {
                return Err(Error::Invalid("hss: levels use different hash functions"));
            }
            let signed = &after_sig[..after_sig.len() - after_key.len()];
            verify_level(&key, &sig, signed)?;
            key = next;
            rest = after_key;
        }
        Self::lms_from_rest(&key, rest)
    }

    /// Start verifying a bare LMS `signature` (`u32str(q) || lmots_signature || u32str(type) || path[0..h]`, RFC 8554
    /// section 5.4) under a bare LMS public key (section 5.3).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for anything malformed or a length that is not exact; [`Error::Unsupported`] for an
    /// unassigned typecode.
    pub fn lms(public_key: &[u8], signature: &'a [u8]) -> Result<Self> {
        #[cfg(feature = "fips-mode")]
        crate::fips::require(crate::fips::needs::LMS_VERIFY)?;
        let key = LmsPublicKey::parse(public_key)?;
        Self::lms_from_rest(&key, signature)
    }

    fn lms_from_rest(key: &LmsPublicKey, bytes: &'a [u8]) -> Result<Self> {
        let (sig, rest) = parse_lms_signature(bytes, key)?;
        if !rest.is_empty() {
            return Err(Error::Invalid("lms: octets after the signature"));
        }
        let hasher = message_hash_start(key.ots.hash, &key.id, sig.q, sig.c);
        Ok(Self {
            key: *key,
            sig,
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
        crate::fips::require(crate::fips::needs::LMS_VERIFY)?;
        self.finish_unchecked()
    }

    /// [`finish`] without the gate of the FIPS mode: for that mode's own self-tests and checks.
    pub(crate) fn finish_unchecked(mut self) -> Result<()> {
        let q_hash = self.hasher.finish();
        check_root(&self.key, &self.sig, &q_hash)
    }
}

/// Verify an **HSS** signature on `message` with an HSS public key (RFC 8554 sections 6.3, 5.4.2, 4.6): the key is
/// `u32str(L) || lms_public_key`, the signature `u32str(L - 1) || signed_pub_key[0] || ... || lms_signature`. A key
/// with `L = 1` verifies what [`verify_lms`] does, behind a four-octet count.
///
/// # Errors
///
/// [`Error::Invalid`] for a malformed key or signature or a signature that does not verify, [`Error::Unsupported`] for
/// an unassigned parameter set typecode.
pub fn verify(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    let mut v = Verifier::hss(public_key, signature)?;
    v.update(message);
    v.finish()
}

/// Verify a bare LMS signature on `message` with a bare LMS public key (RFC 8554 Algorithm 6, the form NIST ACVP
/// uses).
///
/// # Errors
///
/// As [`verify`].
pub fn verify_lms(public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    let mut v = Verifier::lms(public_key, signature)?;
    v.update(message);
    v.finish()
}

// =====================================================================================================================
// Key generation and signing
// =====================================================================================================================

/// Why a durable counter could not hand out indices: see [`StateStore::reserve`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreError {
    /// The store could not make the reservation durable (a write or flush failed, the device is gone). No index was
    /// handed out; the signer produces no signature.
    Failed(&'static str),
    /// The store has no unused indices left.
    Exhausted,
}

/// The durable counter behind a stateful signing key: the one thing the caller must get right.
///
/// A hash-based one-time key must never sign two messages (RFC 8554 section 5.4.1, RFC 8391 section 4.1.9, NIST
/// SP 800-208 sections 8.1 and 9.1, RFC 10033). The signer therefore never uses an index it did not first obtain from
/// [`reserve`](Self::reserve), and never produces a signature before that call has returned `Ok`: **advance, then sign**.
///
/// # Contract
///
/// * `reserve(count)` hands out `count` consecutive indices `first .. first + count` and **durably records** that they
///   are used up before it returns: after any crash, power loss or restart a later call must start at or after
///   `first + count`. Durable means on non-volatile storage and flushed, not merely written to a cache (SP 800-208
///   section 9.1). A store that cannot guarantee this must return an error.
/// * The indices returned over the life of the key never repeat and never go backwards. (The signer refuses a store that
///   goes backwards within one run, [`SignError::Rollback`]; it cannot detect a rollback across a restart, which is why
///   the store, not the signer, owns the durability.)
/// * On `Err` the store may or may not have advanced; indices are only ever lost, never reused.
/// * Copying the store, or two stores for one key, defeats the scheme: one counter per key, exclusive.
///
/// Indices are *positions in the key's whole index space*: the leaf number `q` of an LMS key, the global leaf number of
/// an HSS key (the bottom leaf in the low bits, the number of the bottom tree above it), `idx` of an XMSS key and
/// `idx_MT` of an XMSS^MT key. The signer asks for several at once (the `batch` it is configured with) to keep writes
/// rare; the unused ones of a batch are lost on a crash, which is safe.
pub trait StateStore {
    /// Durably reserve the next `count` (at least 1) indices and return the first.
    ///
    /// # Errors
    ///
    /// [`StoreError::Failed`] when the reservation could not be made durable, [`StoreError::Exhausted`] when the store
    /// has no more indices.
    fn reserve(&mut self, count: u64) -> core::result::Result<u64, StoreError>;
}

/// Why a signing operation produced no signature. None of these carries key material or input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignError {
    /// Every one-time key of the key has been used (or reserved): it can sign no more, ever. RFC 8554 section 6.2:
    /// "MUST NOT generate any more signatures".
    Exhausted,
    /// The [`StateStore`] failed to reserve an index durably; nothing was signed.
    Store(&'static str),
    /// The [`StateStore`] returned an index below one it had already handed out in this run (its state went backwards):
    /// nothing was signed, and the key should be treated as suspect.
    Rollback,
    /// The random source failed (the reserved index is lost, which is safe).
    Random,
    /// A parameter combination this implementation does not build.
    Unsupported(&'static str),
    /// An argument that is wrong (lengths, typecodes, mixed hash functions).
    Invalid(&'static str),
}

impl fmt::Display for SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exhausted => f.write_str("every one-time key has been used"),
            Self::Store(why) => write!(f, "state store: {why}"),
            Self::Rollback => f.write_str("state store went backwards"),
            Self::Random => f.write_str("the random source failed"),
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
            Self::Invalid(what) => write!(f, "invalid: {what}"),
        }
    }
}

impl core::error::Error for SignError {}

/// The tallest tree the in-memory signer builds: it keeps all `2^(h+1)` nodes (`m` octets each, 64 MB for `h = 20`
/// and `m = 32`). Larger trees (`h = 25`) verify but are not signed here.
pub const MAX_SIGNING_HEIGHT: u32 = 20;
/// The most index bits of an HSS key the signer supports (the global index is a `u64`).
const MAX_INDEX_BITS: u32 = 62;

/// A secret `n`-octet value (a seed): wiped on drop, `Debug` shows nothing.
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

/// The seed and identifier of one LMS tree, the root of its pseudorandom key derivation (RFC 8554 Appendix A, SP 800-208
/// section 6.1): `SEED` is `m` secret octets from an approved random bit generator, `I` 16 octets from one.
pub struct LevelSeed {
    seed: Secret,
    id: [u8; ID_LEN],
    /// The number, within its level, of the tree these belong to (0 unless set by [`at_tree`](Self::at_tree)).
    tree: u64,
}

impl LevelSeed {
    /// A seed of `n` octets (24 or 32, the hash output length of the parameter set) and an identifier, for the first
    /// tree of a level.
    #[must_use]
    pub fn new(seed: &[u8], id: [u8; ID_LEN]) -> Self {
        Self {
            seed: Secret::new(seed),
            id,
            tree: 0,
        }
    }

    /// Say that these are the seed and identifier of tree number `tree` of the level, not of the first one (the form
    /// of RFC 8554 Appendix F test case 2, whose second-level tree is the one the top tree's leaf 3 signed). The other
    /// trees of the level are derived from the seed. A top level has one tree: only 0 is accepted there.
    #[must_use]
    pub fn at_tree(mut self, tree: u64) -> Self {
        self.tree = tree;
        self
    }
}

impl fmt::Debug for LevelSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LevelSeed")
            .field("seed", &self.seed)
            .finish_non_exhaustive()
    }
}

/// `H(parts...)` for the parameter set's hash, returning a [`Node`].
fn hash_parts(function: HashFunction, parts: &[&[u8]]) -> Node {
    let mut h = LmHash::new(function);
    for p in parts {
        h.update(p);
    }
    h.finish()
}

/// One LMS tree with all its nodes (RFC 8554 section 5): the secret is only `seed`; `nodes` is public.
struct Tree {
    lms: &'static LmsParams,
    ots: &'static LmotsParams,
    id: [u8; ID_LEN],
    seed: Secret,
    /// `T[r]` at `r * m ..`, `r` from 1 to `2^(h+1) - 1`; slot 0 is unused.
    nodes: Vec<u8>,
}

impl Tree {
    fn build(
        lms: &'static LmsParams,
        ots: &'static LmotsParams,
        id: [u8; ID_LEN],
        seed: Secret,
    ) -> Self {
        let m = lms.m;
        let leaves = 1usize << lms.h;
        let mut tree = Self {
            lms,
            ots,
            id,
            seed,
            nodes: alloc::vec![0u8; 2 * leaves * m],
        };
        for q in 0..leaves {
            let k = tree.ots_public_hash(q as u32);
            let r = (leaves + q) as u32;
            let leaf = hash_parts(lms.hash, &[&id, &r.to_be_bytes(), &D_LEAF, &k[..m]]);
            tree.nodes[(leaves + q) * m..(leaves + q + 1) * m].copy_from_slice(&leaf[..m]);
        }
        for r in (1..leaves).rev() {
            let parent = hash_parts(
                lms.hash,
                &[
                    &id,
                    &(r as u32).to_be_bytes(),
                    &D_INTR,
                    &tree.nodes[2 * r * m..(2 * r + 1) * m],
                    &tree.nodes[(2 * r + 1) * m..(2 * r + 2) * m],
                ],
            );
            tree.nodes[r * m..(r + 1) * m].copy_from_slice(&parent[..m]);
        }
        tree
    }

    /// `x_q[i] = H(I || u32str(q) || u16str(i) || u8str(0xff) || SEED)` (RFC 8554 Appendix A).
    fn x(&self, q: u32, i: u16) -> Node {
        hash_parts(
            self.ots.hash,
            &[
                &self.id,
                &q.to_be_bytes(),
                &i.to_be_bytes(),
                &[0xFF],
                self.seed.as_bytes(),
            ],
        )
    }

    /// The LM-OTS public key hash `K` of leaf `q` (Algorithm 1).
    fn ots_public_hash(&self, q: u32) -> Node {
        let ots = self.ots;
        let max = (1u32 << ots.w) - 1;
        let mut acc = LmHash::new(ots.hash);
        acc.update(&self.id)
            .update(&q.to_be_bytes())
            .update(&D_PBLC);
        for i in 0..ots.p {
            let index = u16::try_from(i).unwrap_or(u16::MAX);
            let mut tmp = self.x(q, index);
            for j in 0..max {
                tmp = chain_step(
                    ots.hash,
                    &self.id,
                    q,
                    index,
                    u8::try_from(j).unwrap_or(u8::MAX),
                    &tmp,
                );
            }
            acc.update(&tmp[..ots.n]);
            ct::zeroize(&mut tmp);
        }
        acc.finish()
    }

    fn root(&self) -> Node {
        let m = self.lms.m;
        let mut out = [0u8; MAX_N];
        out[..m].copy_from_slice(&self.nodes[m..2 * m]);
        out
    }

    fn public_key(&self) -> LmsPublicKey {
        LmsPublicKey {
            lms: self.lms,
            ots: self.ots,
            id: self.id,
            root: self.root(),
        }
    }

    /// The randomizer for a signature on a public key: deterministic (a function of the tree seed and the leaf), so a
    /// leaf that signs the root of its child tree again after a restart produces the same signature, never a second
    /// one on the same leaf for different input. It lies outside the `x_q[i]` inputs (`i = 0xFFFF`).
    fn derived_randomizer(&self, q: u32) -> Node {
        hash_parts(
            self.ots.hash,
            &[
                &self.id,
                &q.to_be_bytes(),
                &0xFFFFu16.to_be_bytes(),
                &[0xFF],
                self.seed.as_bytes(),
            ],
        )
    }

    /// The LMS signature of `message` with leaf `q` and randomizer `c` (`n` octets): Algorithm 3 inside the framing of
    /// section 5.4. The caller owns the one-time use of `q`.
    fn sign(&self, q: u32, message: &[u8], c: &[u8]) -> Vec<u8> {
        let ots = self.ots;
        let lms = self.lms;
        let mut out = Vec::with_capacity(8 + ots.signature_len() + lms.m * lms.h as usize);
        out.extend_from_slice(&q.to_be_bytes());
        out.extend_from_slice(&ots.typecode.to_be_bytes());
        out.extend_from_slice(c);
        let mut h = message_hash_start(ots.hash, &self.id, q, c);
        h.update(message);
        let q_hash = h.finish();
        let digits = digits_with_checksum(ots, &q_hash);
        for i in 0..ots.p {
            let index = u16::try_from(i).unwrap_or(u16::MAX);
            let a = coef(&digits, i, ots.w);
            let mut tmp = self.x(q, index);
            for j in 0..a {
                tmp = chain_step(
                    ots.hash,
                    &self.id,
                    q,
                    index,
                    u8::try_from(j).unwrap_or(u8::MAX),
                    &tmp,
                );
            }
            out.extend_from_slice(&tmp[..ots.n]);
            ct::zeroize(&mut tmp);
        }
        out.extend_from_slice(&lms.typecode.to_be_bytes());
        let m = lms.m;
        let mut node = (1usize << lms.h) + q as usize;
        while node > 1 {
            let sibling = node ^ 1;
            out.extend_from_slice(&self.nodes[sibling * m..(sibling + 1) * m]);
            node /= 2;
        }
        out
    }
}

/// The parameter sets of one level of an HSS key: typecodes from RFC 8554 Table 2 and RFC 9858 Table 2 (LMS) and
/// RFC 8554 Table 1 and RFC 9858 Table 1 (LM-OTS).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LevelParams {
    /// The LMS typecode.
    pub lms_type: u32,
    /// The LM-OTS typecode.
    pub lmots_type: u32,
}

/// An HSS private key (RFC 8554 section 6) that signs only through a [`StateStore`]: see the module documentation for the
/// state discipline. There is deliberately no `Clone`, no accessor for the seeds and no way to set an index: the one
/// source of indices is the store.
///
/// The **global index** of a signature numbers the bottom-level leaves of the whole hypertree: its low `h_{L-1}` bits are
/// the leaf in the bottom tree, the bits above them the leaf of the tree above that, and so on up to level 0. Trees below
/// level 0 are derived from the level's seed, built when the index first enters them, and their roots signed by the leaf
/// of the parent that the index selects, once per tree and run; the randomizer of that signature is deterministic
/// so a restart that re-signs the same root reproduces the same signature (SP 800-208 footnote 9).
pub struct HssPrivateKey<S: StateStore> {
    specs: Vec<(&'static LmsParams, &'static LmotsParams)>,
    seeds: Vec<LevelSeed>,
    /// The tree at each level and its number within the level (`None` until the index enters it).
    trees: Vec<Option<(Tree, u64)>>,
    /// `signed[l]` is the LMS signature of the public key of the current tree at level `l + 1` by the tree at level `l`.
    signed: Vec<Vec<u8>>,
    store: S,
    batch: u64,
    next: u64,
    end: u64,
    high_water: u64,
    index_bits: u32,
    public: HssPublicKey,
}

impl<S: StateStore> fmt::Debug for HssPrivateKey<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HssPrivateKey")
            .field("levels", &self.specs.len())
            .field("index_bits", &self.index_bits)
            .finish_non_exhaustive()
    }
}

/// Derive `H(level_seed || tag || u8 level || u64 tree)` for the child trees of a level and the per-level seeds of
/// [`HssPrivateKey::generate`].
fn derive(function: HashFunction, secret: &[u8], tag: u8, level: u8, tree: u64) -> Node {
    hash_parts(function, &[secret, &[tag], &[level], &tree.to_be_bytes()])
}

const TAG_TREE_SEED: u8 = 1;
const TAG_TREE_ID: u8 = 2;
const TAG_LEVEL_SEED: u8 = 3;
const TAG_LEVEL_ID: u8 = 4;

impl<S: StateStore> HssPrivateKey<S> {
    /// Build a key from a master secret of `n` octets (24 or 32, from an approved random bit generator): the seed
    /// and identifier of each level are derived from it by hashing with distinct tags. `levels` lists the parameter sets
    /// from the top (level 0) down; all must use one hash function (SP 800-208 section 4). Only the level 0 tree is
    /// built here, which costs `2^h` one-time public keys.
    ///
    /// `batch` (at least 1) is how many indices to reserve per call of the store.
    ///
    /// # Errors
    ///
    /// [`SignError::Invalid`] for 0 or more than 8 levels, unassigned typecodes, mixed hash functions or a master secret
    /// of the wrong length, [`SignError::Unsupported`] for a tree above [`MAX_SIGNING_HEIGHT`] or more than 62 index bits.
    pub fn generate(
        levels: &[LevelParams],
        master: &[u8],
        store: S,
        batch: u64,
    ) -> core::result::Result<Self, SignError> {
        let first = levels.first().ok_or(SignError::Invalid("no levels"))?;
        let lms =
            lms_params(first.lms_type).ok_or(SignError::Invalid("unassigned LMS typecode"))?;
        if master.len() != lms.m {
            return Err(SignError::Invalid("master secret length is not n"));
        }
        // At its final size: growing would free an earlier allocation with seeds in it, which nothing wipes.
        let mut seeds = Vec::with_capacity(levels.len());
        for l in 0..levels.len() {
            let level = u8::try_from(l).unwrap_or(u8::MAX);
            let mut seed = derive(lms.hash, master, TAG_LEVEL_SEED, level, 0);
            let id = derive(lms.hash, master, TAG_LEVEL_ID, level, 0);
            let mut id16 = [0u8; ID_LEN];
            id16.copy_from_slice(&id[..ID_LEN]);
            seeds.push(LevelSeed::new(&seed[..lms.m], id16));
            ct::zeroize(&mut seed);
        }
        Self::from_level_seeds(levels, seeds, store, batch)
    }

    /// Build a key from the explicit seed and identifier of the first tree of each level (the form the RFC 8554 and
    /// NIST test vectors give). Later trees of a level are derived from its seed.
    ///
    /// # Errors
    ///
    /// As [`generate`](Self::generate).
    pub fn from_level_seeds(
        levels: &[LevelParams],
        seeds: Vec<LevelSeed>,
        store: S,
        batch: u64,
    ) -> core::result::Result<Self, SignError> {
        #[cfg(feature = "fips-mode")]
        if crate::fips::is_enabled() {
            return Err(SignError::Unsupported(
                "FIPS mode: LMS key generation and signing need a hardware module (IG C.N)",
            ));
        }
        Self::from_level_seeds_unchecked(levels, seeds, store, batch)
    }

    /// [`from_level_seeds`] without the gate of the FIPS mode: for that mode's own self-tests and checks.
    pub(crate) fn from_level_seeds_unchecked(
        levels: &[LevelParams],
        seeds: Vec<LevelSeed>,
        store: S,
        batch: u64,
    ) -> core::result::Result<Self, SignError> {
        if levels.is_empty() || levels.len() > MAX_LEVELS as usize {
            return Err(SignError::Invalid("level count outside 1 to 8"));
        }
        if seeds.len() != levels.len() {
            return Err(SignError::Invalid("one seed per level"));
        }
        if batch == 0 {
            return Err(SignError::Invalid("batch of 0"));
        }
        let mut specs = Vec::new();
        let mut index_bits = 0u32;
        for (l, p) in levels.iter().enumerate() {
            let lms =
                lms_params(p.lms_type).ok_or(SignError::Invalid("unassigned LMS typecode"))?;
            let ots = lmots_params(p.lmots_type)
                .ok_or(SignError::Invalid("unassigned LM-OTS typecode"))?;
            let first_hash = specs
                .first()
                .map_or(lms.hash, |s: &(&LmsParams, &LmotsParams)| s.0.hash);
            if lms.hash != ots.hash || lms.hash != first_hash {
                return Err(SignError::Invalid(
                    "one hash function for every parameter set",
                ));
            }
            if lms.h > MAX_SIGNING_HEIGHT {
                return Err(SignError::Unsupported(
                    "tree taller than the in-memory signer builds",
                ));
            }
            if seeds[l].seed.len != lms.m {
                return Err(SignError::Invalid("seed length is not n"));
            }
            index_bits += lms.h;
            specs.push((lms, ots));
        }
        if index_bits > MAX_INDEX_BITS {
            return Err(SignError::Unsupported("more than 62 index bits"));
        }
        if seeds[0].tree != 0 {
            return Err(SignError::Invalid("the top level has one tree, number 0"));
        }
        let top = Tree::build(
            specs[0].0,
            specs[0].1,
            seeds[0].id,
            Secret::new(seeds[0].seed.as_bytes()),
        );
        let public = HssPublicKey {
            levels: u32::try_from(levels.len()).unwrap_or(u32::MAX),
            top: top.public_key(),
        };
        let mut trees: Vec<Option<(Tree, u64)>> = (0..levels.len()).map(|_| None).collect();
        trees[0] = Some((top, 0));
        Ok(Self {
            signed: (1..levels.len()).map(|_| Vec::new()).collect(),
            specs,
            seeds,
            trees,
            store,
            batch,
            next: 0,
            end: 0,
            high_water: 0,
            index_bits,
            public,
        })
    }

    /// The HSS public key `u32str(L) || lms_public_key`.
    #[must_use]
    pub fn public_key(&self) -> &HssPublicKey {
        &self.public
    }

    /// The number of signatures the whole key can make, `2^(sum of heights)`.
    #[must_use]
    pub fn capacity(&self) -> u64 {
        1u64 << self.index_bits
    }

    /// Hand back the store, for a caller that wants to inspect or close it. The key is consumed: it cannot sign again.
    #[must_use]
    pub fn into_store(self) -> S {
        self.store
    }

    /// The next global index, reserved from the store when the current window is used up.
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

    /// The bits of the global index at and above level `l`'s leaves: `H_l`, the sum of the heights from level `l` down.
    fn bits_below(&self, level: usize) -> u32 {
        self.specs[level..].iter().map(|s| s.0.h).sum()
    }

    /// Make the trees at every level the ones the global index `g` lies in, building and signing as needed.
    fn enter(&mut self, g: u64) {
        for l in 1..self.specs.len() {
            let tree_number = g >> self.bits_below(l);
            let current = matches!(&self.trees[l], Some((_, t)) if *t == tree_number);
            if current {
                continue;
            }
            let (lms, ots) = self.specs[l];
            let level = u8::try_from(l).unwrap_or(u8::MAX);
            let tree = if tree_number == self.seeds[l].tree {
                Tree::build(
                    lms,
                    ots,
                    self.seeds[l].id,
                    Secret::new(self.seeds[l].seed.as_bytes()),
                )
            } else {
                let mut seed = derive(
                    lms.hash,
                    self.seeds[l].seed.as_bytes(),
                    TAG_TREE_SEED,
                    level,
                    tree_number,
                );
                let id = derive(
                    lms.hash,
                    self.seeds[l].seed.as_bytes(),
                    TAG_TREE_ID,
                    level,
                    tree_number,
                );
                let mut id16 = [0u8; ID_LEN];
                id16.copy_from_slice(&id[..ID_LEN]);
                let built = Tree::build(lms, ots, id16, Secret::new(&seed[..lms.m]));
                ct::zeroize(&mut seed);
                built
            };
            // the parent leaf that signs this tree's public key
            let parent_leaf = (tree_number & ((1u64 << self.specs[l - 1].0.h) - 1)) as u32;
            let public_bytes = tree.public_key().to_bytes();
            let signature = match &self.trees[l - 1] {
                Some((parent, _)) => {
                    let c = parent.derived_randomizer(parent_leaf);
                    parent.sign(parent_leaf, &public_bytes, &c[..parent.ots.n])
                }
                None => Vec::new(),
            };
            self.signed[l - 1] = signature;
            self.trees[l] = Some((tree, tree_number));
        }
    }

    /// Sign `message`: reserve an index durably, then sign with it, then return the signature.
    ///
    /// The order is the safety argument. The index comes from [`StateStore::reserve`], whose `Ok` means the reservation is
    /// on non-volatile storage; only after that does any signing work start, and the signature is returned only after it
    /// is complete. If the store fails, nothing is computed and nothing is returned. If the process dies at any point,
    /// the index is already spent. The randomizer `C` is drawn from `random` after the reservation (a failure of the
    /// source burns an index, which is safe).
    ///
    /// # Errors
    ///
    /// [`SignError::Exhausted`] when the key is used up, [`SignError::Store`] and [`SignError::Rollback`] from the store,
    /// [`SignError::Random`] from the source.
    pub fn sign(
        &mut self,
        message: &[u8],
        random: &mut dyn Random,
    ) -> core::result::Result<Vec<u8>, SignError> {
        #[cfg(feature = "fips-mode")]
        if crate::fips::is_enabled() {
            return Err(SignError::Unsupported(
                "FIPS mode: LMS key generation and signing need a hardware module (IG C.N)",
            ));
        }
        let g = self.take_index()?;
        let n = self.specs[0].0.m;
        let mut c = [0u8; MAX_N];
        random.fill(&mut c[..n]).map_err(|_| SignError::Random)?;
        Ok(self.sign_with(g, message, &c[..n]))
    }

    /// Sign with an explicit randomizer, **for known-answer tests only**: the index still comes from the store, but `c`
    /// is the caller's. A fixed `c` costs nothing in security of the one-time key (each index is used once) but defeats the
    /// randomized hashing of SP 800-208 section 9.2.
    ///
    /// # Errors
    ///
    /// As [`sign`](Self::sign), and [`SignError::Invalid`] when `c` is not `n` octets.
    #[doc(hidden)]
    pub fn sign_with_randomizer(
        &mut self,
        message: &[u8],
        c: &[u8],
    ) -> core::result::Result<Vec<u8>, SignError> {
        #[cfg(feature = "fips-mode")]
        if crate::fips::is_enabled() {
            return Err(SignError::Unsupported(
                "FIPS mode: LMS key generation and signing need a hardware module (IG C.N)",
            ));
        }
        self.sign_with_randomizer_unchecked(message, c)
    }

    /// [`sign_with_randomizer`] without the gate of the FIPS mode: for that mode's own self-tests and checks.
    pub(crate) fn sign_with_randomizer_unchecked(
        &mut self,
        message: &[u8],
        c: &[u8],
    ) -> core::result::Result<Vec<u8>, SignError> {
        if c.len() != self.specs[0].0.m {
            return Err(SignError::Invalid("randomizer length is not n"));
        }
        let g = self.take_index()?;
        Ok(self.sign_with(g, message, c))
    }

    fn sign_with(&mut self, g: u64, message: &[u8], c: &[u8]) -> Vec<u8> {
        self.enter(g);
        let levels = self.specs.len();
        let mut out = Vec::new();
        out.extend_from_slice(&u32::try_from(levels - 1).unwrap_or(0).to_be_bytes());
        for l in 0..levels - 1 {
            out.extend_from_slice(&self.signed[l]);
            if let Some((tree, _)) = &self.trees[l + 1] {
                out.extend_from_slice(&tree.public_key().to_bytes());
            }
        }
        let bottom = levels - 1;
        let leaf = (g & ((1u64 << self.specs[bottom].0.h) - 1)) as u32;
        if let Some((tree, _)) = &self.trees[bottom] {
            out.extend_from_slice(&tree.sign(leaf, message, c));
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `finish` wipes the hasher where it is: whichever engine, a second `finish` is the hash of nothing.
    #[test]
    fn finish_leaves_the_hasher_wiped() {
        for f in [
            HashFunction::Sha256,
            HashFunction::Sha256Trunc192,
            HashFunction::Shake256N32,
            HashFunction::Shake256N24,
        ] {
            let mut h = LmHash::new(f);
            h.update(&[0x5a; 61]);
            let first = h.finish();
            assert_ne!(
                first,
                LmHash::new(f).finish(),
                "{f:?}: the absorbed data counts"
            );
            assert_eq!(
                h.finish(),
                LmHash::new(f).finish(),
                "{f:?}: nothing absorbed is left"
            );
        }
    }

    struct Zero;

    impl StateStore for Zero {
        fn reserve(&mut self, _: u64) -> core::result::Result<u64, StoreError> {
            Ok(0)
        }
    }

    /// A `Vec` that grows frees its earlier allocation unwiped. Five levels is the first count at which pushing
    /// onto an empty vector reallocates, and leaves a capacity above five.
    #[test]
    fn generate_allocates_the_level_seeds_once() {
        // LMS_SHA256_M32_H5 with LMOTS_SHA256_N32_W1, the cheapest set.
        let levels: [LevelParams; 5] = core::array::from_fn(|_| LevelParams {
            lms_type: 5,
            lmots_type: 1,
        });
        let key = HssPrivateKey::generate(&levels, &[7; 32], Zero, 1).unwrap();
        assert_eq!(key.seeds.capacity(), 5);
    }
}
