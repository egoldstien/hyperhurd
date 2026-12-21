//! The symmetric pieces of the GOST protocols that sit on Kuznyechik and Magma (feature `gostsym`).
//!
//! * [`acpkm`] and [`CtrAcpkm`], the key transformation and the counter mode with internal re-keying of RFC 8645 section
//!   6.2, generic over [`RekeyCipher`] (Kuznyechik, Magma, and AES for the RFC's own vector);
//! * [`tlstree`], the key tree of RFC 9189 section 8.1 (TLS 1.2, `CTR_OMAC`), with the constants of both ciphers;
//! * [`kexp15`] and [`kimp15`], RFC 9189 section 8.2.1, over either cipher;
//! * [`KtreeSa`], the tree-based external re-keying of RFC 9227 section 4.1 with the IV and nonce formats of its
//!   sections 4.2 and 4.3 and MGM as the AEAD (ESP and IKEv2).
//!
//! The KDF of the trees is `KDF_GOSTR3411_2012_256` of RFC 7836 section 4.5 over Streebog-256. Nothing here is approved by
//! FIPS: in the `fips-mode` feature every entry point refuses. A deployment's refusal of the ciphers is `Alg::Kuznyechik`
//! and `Alg::Magma` of [`crate::policy`].
//!
//! # Secrets
//!
//! Every derived key is returned as [`KeyBytes`] (redacted `Debug`, wiped on drop, compared in constant time). Section
//! keys, tree keys and keystream blocks are wiped before the functions return.

#![allow(
    clippy::doc_markdown,
    clippy::many_single_char_names,
    reason = "the names of the RFCs (K, S, IV, N, c, n, k, i1)"
)]

use crate::blockcipher::{BlockCipher, Buf};
use crate::cmac::Cmac;
use crate::ct;
use crate::error::Error;
use crate::hmac::Hmac;
use crate::kuznyechik::Kuznyechik;
use crate::magma::Magma;
use crate::mgm::Mgm;
use crate::streebog::Streebog256;
use alloc::vec::Vec;

#[cfg(feature = "fips-mode")]
const NOT_APPROVED: &str = "FIPS mode: the GOST symmetric protocols are not approved";

#[allow(
    clippy::unnecessary_wraps,
    reason = "without the `fips-mode` feature there is nothing to refuse"
)]
fn gate() -> Result<(), Error> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(false, NOT_APPROVED)?;
    Ok(())
}

/// A derived or unwrapped key: secret, redacted in `Debug`, wiped on drop, compared in constant time.
pub struct KeyBytes(ct::Secret<Vec<u8>>);

impl KeyBytes {
    fn new(v: Vec<u8>) -> Self {
        Self(ct::Secret::new(v))
    }

    /// The key octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl core::fmt::Debug for KeyBytes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("KeyBytes{ <redacted> }")
    }
}

impl PartialEq for KeyBytes {
    fn eq(&self, other: &Self) -> bool {
        ct::eq(&self.0, &other.0)
    }
}

impl Eq for KeyBytes {}

/// A block cipher that can be rebuilt from a key of the length the caller holds: what the re-keying modes need.
pub trait RekeyCipher: BlockCipher + Sized {
    /// Keys the cipher.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a key length the cipher does not take.
    fn from_key(key: &[u8]) -> Result<Self, Error>;
}

impl RekeyCipher for Kuznyechik {
    fn from_key(key: &[u8]) -> Result<Self, Error> {
        Self::new(key)
    }
}

impl RekeyCipher for Magma {
    fn from_key(key: &[u8]) -> Result<Self, Error> {
        Self::new(key)
    }
}

#[cfg(feature = "aes")]
impl RekeyCipher for crate::aes::Aes {
    fn from_key(key: &[u8]) -> Result<Self, Error> {
        Self::new(key)
    }
}

/// `ACPKM (K)` of RFC 8645 section 6.2.1: the first `k` bits of `E_K (D_1) | ... | E_K (D_J)`, `D` the 128 octets
/// `80 81 ... FF`, `J = ceil (k / n)`; the next section key of the same length as `key`.
///
/// # Errors
///
/// [`Error::Invalid`] when the key length is not one the cipher takes or needs more than 128 octets of `D`.
pub fn acpkm<C: RekeyCipher>(key: &[u8]) -> Result<KeyBytes, Error> {
    gate()?;
    let cipher = C::from_key(key)?;
    let n = C::BLOCK_LEN;
    let blocks = key.len().div_ceil(n);
    if blocks * n > 128 {
        return Err(Error::Invalid(
            "ACPKM: the key needs more than 128 octets of D",
        ));
    }
    let mut out = ct::Secret::new(Vec::with_capacity(blocks * n));
    for j in 0..blocks {
        let mut b = Buf::<C>::zero();
        for (i, o) in b.block.as_mut().iter_mut().enumerate() {
            *o = 0x80 + u8::try_from(j * n + i).unwrap_or(0);
        }
        cipher.encrypt_block(&mut b.block);
        out.extend_from_slice(b.block.as_ref());
    }
    out.truncate(key.len());
    Ok(KeyBytes(out))
}

/// The counter mode with internal re-keying `CTR-ACPKM` of RFC 8645 section 6.2.2, as a stream.
///
/// The counter block is `ICN | 0^c`; its low `c` bits count blocks from zero, continuing across sections, and the key
/// becomes [`acpkm`] of itself after every `section` octets (`N` of the RFC). `section` is a multiple of the block
/// length; `None` is plain CTR (no re-keying), the `CTR-Encrypt` of RFC 9189 section 8.2.1.
pub struct CtrAcpkm<C: RekeyCipher> {
    cipher: C,
    key: KeyBytes,
    counter: ct::Secret<Buf<C>>,
    keystream: ct::Secret<Buf<C>>,
    used: usize,
    c_octets: usize,
    section_blocks: Option<u64>,
    in_section: u64,
    /// The `c`-bit counter has wrapped: no block is left.
    exhausted: bool,
}

impl<C: RekeyCipher> core::fmt::Debug for CtrAcpkm<C> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CtrAcpkm{ <redacted> }")
    }
}

impl<C: RekeyCipher> CtrAcpkm<C> {
    /// Starts a stream. `icn` is the `n - c` bits (whole octets) of the initial counter nonce, `counter_octets` is `c / 8`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a wrong `icn` length, a counter width of 0 or the whole block, a section that is not a
    /// whole number of blocks, or a key the cipher refuses.
    pub fn new(
        key: &[u8],
        icn: &[u8],
        counter_octets: usize,
        section: Option<usize>,
    ) -> Result<Self, Error> {
        gate()?;
        let n = C::BLOCK_LEN;
        if counter_octets == 0 || counter_octets >= n || icn.len() != n - counter_octets {
            return Err(Error::Invalid("CTR-ACPKM: ICN and counter widths"));
        }
        let section_blocks = match section {
            None => None,
            Some(s) if s != 0 && s % n == 0 => Some((s / n) as u64),
            Some(_) => return Err(Error::Invalid("CTR-ACPKM: the section is whole blocks")),
        };
        let cipher = C::from_key(key)?;
        let mut counter = Buf::<C>::zero();
        counter.block.as_mut()[..icn.len()].copy_from_slice(icn);
        Ok(Self {
            cipher,
            key: KeyBytes::new(key.to_vec()),
            counter,
            keystream: Buf::<C>::zero(),
            used: n,
            c_octets: counter_octets,
            section_blocks,
            in_section: 0,
            exhausted: false,
        })
    }

    /// XORs the next `buf.len()` octets of the stream into `buf`.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] when the `c`-bit counter would wrap; `buf` may then be partly processed.
    pub fn apply(&mut self, buf: &mut [u8]) -> Result<(), Error> {
        let n = C::BLOCK_LEN;
        for byte in buf {
            if self.used == n {
                self.next_block()?;
            }
            *byte ^= self.keystream.block.as_ref()[self.used];
            self.used += 1;
        }
        Ok(())
    }

    fn next_block(&mut self) -> Result<(), Error> {
        if self.exhausted {
            return Err(Error::TooLong("CTR-ACPKM counter exhausted"));
        }
        if self.section_blocks == Some(self.in_section) {
            let next = acpkm::<C>(self.key.as_bytes())?;
            self.cipher = C::from_key(next.as_bytes())?;
            self.key = next;
            self.in_section = 0;
        }
        self.keystream.block = self.counter.block;
        self.cipher.encrypt_block(&mut self.keystream.block);
        self.used = 0;
        self.in_section += 1;
        // increment the low c octets, big-endian; a carry out of them means the next block would repeat the first
        let n = C::BLOCK_LEN;
        let c = self.counter.block.as_mut();
        for b in c[n - self.c_octets..].iter_mut().rev() {
            *b = b.wrapping_add(1);
            if *b != 0 {
                return Ok(());
            }
        }
        self.exhausted = true;
        Ok(())
    }
}

/// `ACPKM-Master (T*, K, d, l)` of RFC 8645 section 6.3.1: the `l` section keys of `d` octets each,
/// `CTR-ACPKM-Encrypt (T*, K, 1^{n/2}, 0^{d l})`, with `master_freq` (`T*`) in octets.
///
/// # Errors
///
/// [`Error::Invalid`] unless `master_freq` is a multiple of both `d` and the block length; [`Error::TooLong`] when the
/// `n/2`-bit counter cannot supply `d l` octets.
pub fn acpkm_master<C: RekeyCipher>(
    key: &[u8],
    master_freq: usize,
    d: usize,
    l: usize,
) -> Result<KeyBytes, Error> {
    gate()?;
    let n = C::BLOCK_LEN;
    if d == 0 || master_freq % d != 0 || master_freq % n != 0 {
        return Err(Error::Invalid("ACPKM-Master: T* divides by d and n"));
    }
    let total = d
        .checked_mul(l)
        .ok_or(Error::TooLong("ACPKM-Master key material"))?;
    let mut out = ct::Secret::new(alloc::vec![0u8; total]);
    let mut s = CtrAcpkm::<C>::new(key, &alloc::vec![0xffu8; n / 2], n / 2, Some(master_freq))?;
    s.apply(&mut out)?;
    Ok(KeyBytes(out))
}

/// `OMAC-ACPKM-Master (K, N, T*, M)` of RFC 8645 section 6.3.6: CMAC whose key changes every `section` (`N`) octets, the
/// section keys coming from [`acpkm_master`] with `d = k + n`; the final-block subkey is the `n` extra bits of the last
/// section's key material (`Generate_Subkey`), doubled for a partial block. Returns the `n`-octet tag.
///
/// The RFC's own vector (AES-256, a complete final block) is the test of the complete-block path; the path for a partial
/// final block follows the text of section 6.3.6 and has no vector in the RFC.
///
/// # Errors
///
/// [`Error::Invalid`] for an empty message, a section or `master_freq` that is not whole blocks, or a `master_freq` that
/// `d = key.len() + n` does not divide.
pub fn omac_acpkm_master<C: RekeyCipher>(
    key: &[u8],
    section: usize,
    master_freq: usize,
    data: &[u8],
) -> Result<Vec<u8>, Error> {
    gate()?;
    let n = C::BLOCK_LEN;
    if data.is_empty() || section == 0 || section % n != 0 {
        return Err(Error::Invalid("OMAC-ACPKM-Master: message and section"));
    }
    let k = key.len();
    let d = k + n;
    let l = data.len().div_ceil(section);
    let keys = acpkm_master::<C>(key, master_freq, d, l)?;
    let b = data.len().div_ceil(n);
    let section_key = |i: usize| &keys.as_bytes()[(i - 1) * d..(i - 1) * d + k];
    let mut c = Buf::<C>::zero();
    let mut cur = 0usize;
    let mut cipher: Option<C> = None;
    for j in 1..b {
        let i = (j * n).div_ceil(section);
        if cur != i {
            cipher = Some(C::from_key(section_key(i))?);
            cur = i;
        }
        let m = &data[(j - 1) * n..j * n];
        crate::blockcipher::xor_into(c.block.as_mut(), m);
        if let Some(e) = &cipher {
            e.encrypt_block(&mut c.block);
        }
    }
    // the last block, under the key of the last section
    let last = &data[(b - 1) * n..];
    let mut sk = Buf::<C>::zero();
    sk.block
        .as_mut()
        .copy_from_slice(&keys.as_bytes()[(l - 1) * d + k..l * d]);
    let mut mb = Buf::<C>::zero();
    mb.block.as_mut()[..last.len()].copy_from_slice(last);
    if last.len() < n {
        // SK = K1 << 1, xor R_n when the top bit was set; M* = M | 1 | 0...
        let rn: u8 = if n == 8 { 0x1b } else { 0x87 };
        let bytes = sk.block.as_mut();
        let top = bytes[0] >> 7;
        for x in 0..n {
            let carry = if x + 1 < n { bytes[x + 1] >> 7 } else { 0 };
            bytes[x] = (bytes[x] << 1) | carry;
        }
        bytes[n - 1] ^= rn & 0u8.wrapping_sub(top);
        mb.block.as_mut()[last.len()] = 0x80;
    }
    crate::blockcipher::xor_into(mb.block.as_mut(), c.block.as_ref());
    crate::blockcipher::xor_into(mb.block.as_mut(), sk.block.as_ref());
    let e = C::from_key(section_key(l))?;
    e.encrypt_block(&mut mb.block);
    Ok(mb.block.as_ref().to_vec())
}

/// `KDF_GOSTR3411_2012_256 (K, label, seed)` (RFC 7836 section 4.5).
fn kdf_256(key: &[u8], label: &[u8], seed: &[u8]) -> KeyBytes {
    let mut m = Hmac::<Streebog256>::new_unchecked(key);
    m.update(&[0x01]);
    m.update(label);
    m.update(&[0x00]);
    m.update(seed);
    m.update(&[0x01, 0x00]);
    let d = m.finalize_wiping_unchecked();
    KeyBytes::new(d.as_bytes().to_vec())
}

/// The constants `C_1, C_2, C_3` of [`tlstree`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TlsTreeConstants(pub [u64; 3]);

/// RFC 9189 section 8.1.1, `TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC`.
pub const TLSTREE_KUZNYECHIK: TlsTreeConstants = TlsTreeConstants([
    0xFFFF_FFFF_0000_0000,
    0xFFFF_FFFF_FFF8_0000,
    0xFFFF_FFFF_FFFF_FFC0,
]);

/// RFC 9189 section 8.1.1, `TLS_GOSTR341112_256_WITH_MAGMA_CTR_OMAC`.
pub const TLSTREE_MAGMA: TlsTreeConstants = TlsTreeConstants([
    0xFFFF_FFC0_0000_0000,
    0xFFFF_FFFF_FE00_0000,
    0xFFFF_FFFF_FFFF_F000,
]);

/// RFC 9367 section 4.1.2 table 1, `TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_L`.
pub const TLSTREE13_KUZNYECHIK_L: TlsTreeConstants = TlsTreeConstants([
    0xF800_0000_0000_0000,
    0xFFFF_FFF0_0000_0000,
    0xFFFF_FFFF_FFFF_E000,
]);

/// RFC 9367 section 4.1.2 table 1, `TLS_GOSTR341112_256_WITH_MAGMA_MGM_L`.
pub const TLSTREE13_MAGMA_L: TlsTreeConstants = TlsTreeConstants([
    0xFFE0_0000_0000_0000,
    0xFFFF_FFFF_C000_0000,
    0xFFFF_FFFF_FFFF_FF80,
]);

/// RFC 9367 section 4.1.2 table 1, `TLS_GOSTR341112_256_WITH_KUZNYECHIK_MGM_S`.
pub const TLSTREE13_KUZNYECHIK_S: TlsTreeConstants = TlsTreeConstants([
    0xFFFF_FFFF_E000_0000,
    0xFFFF_FFFF_FFFF_0000,
    0xFFFF_FFFF_FFFF_FFF8,
]);

/// RFC 9367 section 4.1.2 table 1, `TLS_GOSTR341112_256_WITH_MAGMA_MGM_S`.
pub const TLSTREE13_MAGMA_S: TlsTreeConstants = TlsTreeConstants([
    0xFFFF_FFFF_FC00_0000,
    0xFFFF_FFFF_FFFF_E000,
    0xFFFF_FFFF_FFFF_FFFF,
]);

/// The record protection of RFC 9367 section 4.1 for one record: `AEAD-Encrypt (TLSTREE (K, seqnum), nonce, A, P)` with MGM
/// over `C`, the nonce being `iv` xor the sequence number (RFC 8446 section 5.3) with its first bit cleared, and a tag of
/// one block. Returns the ciphertext followed by the tag, which is the `encrypted_record`.
///
/// # Errors
///
/// [`Error::Invalid`] when `iv` is not one block; the errors of MGM.
pub fn tls13_seal<C: RekeyCipher>(
    traffic_key: &[u8; 32],
    iv: &[u8],
    seqnum: u64,
    constants: TlsTreeConstants,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, Error> {
    let (key, nonce) = tls13_key_nonce::<C>(traffic_key, iv, seqnum, constants)?;
    let mut out = plaintext.to_vec();
    out.resize(plaintext.len() + C::BLOCK_LEN, 0);
    let (data, tag) = out.split_at_mut(plaintext.len());
    Mgm::new(C::from_key(key.as_bytes())?)?.seal_detached(&nonce, aad, data, tag)?;
    Ok(out)
}

/// The inverse of [`tls13_seal`]: checks the tag and returns the plaintext.
///
/// # Errors
///
/// [`Error::Invalid`] when the record is shorter than a tag or the tag is wrong; the errors of MGM.
pub fn tls13_open<C: RekeyCipher>(
    traffic_key: &[u8; 32],
    iv: &[u8],
    seqnum: u64,
    constants: TlsTreeConstants,
    aad: &[u8],
    record: &[u8],
) -> Result<Vec<u8>, Error> {
    let n = C::BLOCK_LEN;
    if record.len() < n {
        return Err(Error::Invalid("record shorter than the tag"));
    }
    let (key, nonce) = tls13_key_nonce::<C>(traffic_key, iv, seqnum, constants)?;
    let (ct_part, tag) = record.split_at(record.len() - n);
    let mut data = ct_part.to_vec();
    Mgm::new(C::from_key(key.as_bytes())?)?.open_detached(&nonce, aad, &mut data, tag)?;
    Ok(data)
}

fn tls13_key_nonce<C: RekeyCipher>(
    traffic_key: &[u8; 32],
    iv: &[u8],
    seqnum: u64,
    constants: TlsTreeConstants,
) -> Result<(KeyBytes, Vec<u8>), Error> {
    let n = C::BLOCK_LEN;
    if iv.len() != n {
        return Err(Error::Invalid("TLS 1.3 GOST: the IV is one block"));
    }
    let key = tlstree(traffic_key, seqnum, constants)?;
    let mut nonce = iv.to_vec();
    for (d, s) in nonce[n - 8..].iter_mut().zip(seqnum.to_be_bytes()) {
        *d ^= s;
    }
    nonce[0] &= 0x7f;
    Ok((key, nonce))
}

/// `TLSTREE (K_root, i)` of RFC 9189 section 8.1: three levels of `KDF_GOSTR3411_2012_256` with the labels `level1` to
/// `level3` and the seeds `STR_8 (i & C_j)`.
///
/// # Errors
///
/// [`Error::Fips`] in the FIPS mode.
pub fn tlstree(root: &[u8; 32], i: u64, c: TlsTreeConstants) -> Result<KeyBytes, Error> {
    gate()?;
    let k1 = kdf_256(root, b"level1", &(i & c.0[0]).to_be_bytes());
    let k2 = kdf_256(k1.as_bytes(), b"level2", &(i & c.0[1]).to_be_bytes());
    Ok(kdf_256(
        k2.as_bytes(),
        b"level3",
        &(i & c.0[2]).to_be_bytes(),
    ))
}

/// `KExp15 (S, K_Exp_MAC, K_Exp_ENC, IV)` of RFC 9189 section 8.2.1: `CTR-Encrypt (K_Exp_ENC, IV, S | OMAC (K_Exp_MAC, IV
/// | S))`. `iv` is half a block; the result is `S` and one block longer.
///
/// # Errors
///
/// [`Error::Invalid`] for a wrong IV or key length.
pub fn kexp15<C: RekeyCipher>(
    s: &[u8],
    k_mac: &[u8],
    k_enc: &[u8],
    iv: &[u8],
) -> Result<Vec<u8>, Error> {
    gate()?;
    let n = C::BLOCK_LEN;
    if iv.len() != n / 2 {
        return Err(Error::Invalid("KExp15: the IV is half a block"));
    }
    let omac = Cmac::new(C::from_key(k_mac)?)?;
    let tag = omac.mac_parts(&[iv, s]);
    let mut out = Vec::with_capacity(s.len() + n);
    out.extend_from_slice(s);
    out.extend_from_slice(tag.as_ref());
    let mut ctr = CtrAcpkm::<C>::new(k_enc, iv, n / 2, None)?;
    ctr.apply(&mut out)?;
    Ok(out)
}

/// `KImp15 (SExp, K_Exp_MAC, K_Exp_ENC, IV)` of RFC 9189 section 8.2.1.
///
/// # Errors
///
/// [`Error::Invalid`] for a wrong length, [`Error::Invalid`] (the `FAIL` of the RFC) when the check block differs.
pub fn kimp15<C: RekeyCipher>(
    s_exp: &[u8],
    k_mac: &[u8],
    k_enc: &[u8],
    iv: &[u8],
) -> Result<KeyBytes, Error> {
    gate()?;
    let n = C::BLOCK_LEN;
    if iv.len() != n / 2 || s_exp.len() < n {
        return Err(Error::Invalid("KImp15: lengths"));
    }
    let mut plain = ct::Secret::new(s_exp.to_vec());
    let mut ctr = CtrAcpkm::<C>::new(k_enc, iv, n / 2, None)?;
    ctr.apply(&mut plain)?;
    let (s, check) = plain.split_at(plain.len() - n);
    let omac = Cmac::new(C::from_key(k_mac)?)?;
    let tag = omac.mac_parts(&[iv, s]);
    if ct::eq(tag.as_ref(), check) {
        Ok(KeyBytes::new(s.to_vec()))
    } else {
        Err(Error::Invalid("authentication failed"))
    }
}

/// The cipher of a [`KtreeSa`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KtreeCipher {
    /// `ENCR_KUZNYECHIK_MGM_KTREE` and `ENCR_KUZNYECHIK_MGM_MAC_KTREE`: a 44-octet transform key, a 12-octet ICV.
    Kuznyechik,
    /// `ENCR_MAGMA_MGM_KTREE` and `ENCR_MAGMA_MGM_MAC_KTREE`: a 36-octet transform key, an 8-octet ICV.
    Magma,
}

impl KtreeCipher {
    const fn salt_len(self) -> usize {
        match self {
            Self::Kuznyechik => 12,
            Self::Magma => 4,
        }
    }

    /// The ICV length of RFC 9227 section 4.5.
    #[must_use]
    pub const fn icv_len(self) -> usize {
        match self {
            Self::Kuznyechik => 12,
            Self::Magma => 8,
        }
    }
}

/// A leaf of the key tree: the three indices of RFC 9227 section 4.1 and the message counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KtreeIndex {
    /// Level one, one octet.
    pub i1: u8,
    /// Level two.
    pub i2: u16,
    /// Level three.
    pub i3: u16,
    /// The message counter of this leaf key, 24 bits.
    pub pnum: u32,
}

impl KtreeIndex {
    /// The 8-octet IV of RFC 9227 section 4.2: `i1 | i2 | i3 | pnum`.
    #[must_use]
    pub fn iv(&self) -> [u8; 8] {
        let mut iv = [0u8; 8];
        iv[0] = self.i1;
        iv[1..3].copy_from_slice(&self.i2.to_be_bytes());
        iv[3..5].copy_from_slice(&self.i3.to_be_bytes());
        iv[5..8].copy_from_slice(&self.pnum.to_be_bytes()[1..]);
        iv
    }
}

/// A security association of the `*_MGM_KTREE` transforms of RFC 9227: the root key and the salt of its transform key.
pub struct KtreeSa {
    cipher: KtreeCipher,
    root: KeyBytes,
    salt: KeyBytes,
}

impl core::fmt::Debug for KtreeSa {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "KtreeSa{{ {:?}, <redacted> }}", self.cipher)
    }
}

impl KtreeSa {
    /// From the transform key of RFC 9227 section 4.4 (root key, then salt).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] unless `transform_key` is 44 (Kuznyechik) or 36 (Magma) octets.
    pub fn new(cipher: KtreeCipher, transform_key: &[u8]) -> Result<Self, Error> {
        gate()?;
        if transform_key.len() != 32 + cipher.salt_len() {
            return Err(Error::Invalid("KTREE transform key length"));
        }
        let (root, salt) = transform_key.split_at(32);
        Ok(Self {
            cipher,
            root: KeyBytes::new(root.to_vec()),
            salt: KeyBytes::new(salt.to_vec()),
        })
    }

    /// `K_msg = KDF (KDF (KDF (K, "level1", 0x00 | i1), "level2", i2), "level3", i3)` (RFC 9227 section 4.1).
    ///
    /// # Errors
    ///
    /// [`Error::Fips`] in the FIPS mode.
    pub fn leaf_key(&self, i: &KtreeIndex) -> Result<KeyBytes, Error> {
        gate()?;
        let k1 = kdf_256(self.root.as_bytes(), b"level1", &[0x00, i.i1]);
        let k2 = kdf_256(k1.as_bytes(), b"level2", &i.i2.to_be_bytes());
        Ok(kdf_256(k2.as_bytes(), b"level3", &i.i3.to_be_bytes()))
    }

    /// The MGM nonce of RFC 9227 section 4.3: `0x00 | pnum | salt`, one block.
    #[must_use]
    pub fn nonce(&self, i: &KtreeIndex) -> Vec<u8> {
        let mut n = Vec::with_capacity(4 + self.salt.as_bytes().len());
        n.push(0);
        n.extend_from_slice(&i.pnum.to_be_bytes()[1..]);
        n.extend_from_slice(self.salt.as_bytes());
        n
    }

    /// Protects `data` (empty for the MAC-only transforms, whose `aad` then carries the packet) with the leaf key of `i`
    /// and returns the ICV.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for `pnum` of 24 bits or more; the errors of MGM.
    pub fn seal(&self, i: &KtreeIndex, aad: &[u8], data: &mut [u8]) -> Result<Vec<u8>, Error> {
        let mut icv = alloc::vec![0u8; self.cipher.icv_len()];
        let nonce = self.nonce_checked(i)?;
        let k = self.leaf_key(i)?;
        match self.cipher {
            KtreeCipher::Kuznyechik => {
                Mgm::new(Kuznyechik::new(k.as_bytes())?)?
                    .seal_detached(&nonce, aad, data, &mut icv)?;
            }
            KtreeCipher::Magma => {
                Mgm::new(Magma::new(k.as_bytes())?)?.seal_detached(&nonce, aad, data, &mut icv)?;
            }
        }
        Ok(icv)
    }

    /// Checks `icv` and decrypts `data` in place.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the ICV is wrong or is not [`KtreeCipher::icv_len`] octets; the errors of MGM.
    pub fn open(
        &self,
        i: &KtreeIndex,
        aad: &[u8],
        data: &mut [u8],
        icv: &[u8],
    ) -> Result<(), Error> {
        // The ICV length is fixed by the SA (`KtreeCipher::icv_len`); MGM alone would take any tag of 4 octets up to a
        // block, and a 4-octet prefix of the right ICV is a 2^32 forgery. The length is public: same error as a bad ICV.
        if icv.len() != self.cipher.icv_len() {
            return Err(Error::Invalid("authentication failed"));
        }
        let nonce = self.nonce_checked(i)?;
        let k = self.leaf_key(i)?;
        match self.cipher {
            KtreeCipher::Kuznyechik => {
                Mgm::new(Kuznyechik::new(k.as_bytes())?)?.open_detached(&nonce, aad, data, icv)
            }
            KtreeCipher::Magma => {
                Mgm::new(Magma::new(k.as_bytes())?)?.open_detached(&nonce, aad, data, icv)
            }
        }
    }

    fn nonce_checked(&self, i: &KtreeIndex) -> Result<Vec<u8>, Error> {
        if i.pnum >> 24 != 0 {
            return Err(Error::Invalid("KTREE pnum is 24 bits"));
        }
        Ok(self.nonce(i))
    }
}
