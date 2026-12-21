//! AES-SIV (RFC 5297): synthetic-IV authenticated encryption built on CMAC ([`crate::cmac`]) and counter mode
//! ([`crate::ctr`]), and its pseudorandom function S2V ([`S2v`], "AES-SIV-PRF").
//!
//! * [`Siv`] is SIV-ENCRYPT and SIV-DECRYPT of RFC 5297 sections 2.6 and 2.7: a key of 256, 384 or 512 bits (split into the
//!   S2V key and the CTR key), a vector of up to 126 associated-data strings and the plaintext. The output is the
//!   16-octet synthetic IV `V` and a ciphertext of the plaintext's length. It is deterministic when the vector holds no
//!   nonce (section 4) and nonce-based when the last associated-data string is a nonce (section 3).
//! * [`AesSivAead`] is the RFC 5116 view of the IANA entries `AEAD_AES_SIV_CMAC_256`, `_384` and `_512` (section 6): one
//!   associated-data string, then the nonce as the next string of the vector, then the plaintext; the tag is `V`.
//! * [`S2v`] is the string-to-vector construction on its own (section 2.4), which RFC 5297 section 1.3.3 describes as a
//!   PRF over a vector of strings; at most 127 strings (section 7).
//!
//! SIV is not an approved algorithm: it is refused in the `fips-mode` and by [`crate::policy::Policy::FIPS`].
//!
//! # Side channels
//!
//! The CMAC and CTR keys, the S2V accumulator `D` and the synthetic IV (it is the tag, but also the counter) are held in
//! wiping guards; decryption compares `V` in constant time. A failed decryption restores the ciphertext (CTR is its own
//! inverse). The only branches are on lengths and on the number of strings.

use crate::aead::Aead;
use crate::aes::Aes;
use crate::blockcipher::xor_into;
use crate::cmac::Cmac;
use crate::ct;
use crate::ctr::Ctr;
use crate::error::Error;
use alloc::vec::Vec;

/// Most associated-data strings SIV takes: the plaintext is also a component, and S2V "must not be passed more than 127
/// components" (RFC 5297 section 7).
pub const MAX_AD: usize = 126;
/// The length of the synthetic IV.
pub const SIV_LEN: usize = 16;

/// `dbl` of RFC 5297 section 2.3, branch free.
fn dbl(b: &mut [u8; 16]) {
    let msb = b[0] >> 7;
    let mut carry = 0u8;
    for x in b.iter_mut().rev() {
        let next = *x >> 7;
        *x = (*x << 1) | carry;
        carry = next;
    }
    b[15] ^= 0x87 & 0u8.wrapping_sub(msb);
}

/// S2V of RFC 5297 section 2.4 under a CMAC key: the AES-SIV-PRF.
pub struct S2v {
    cmac: Cmac<Aes>,
}

impl core::fmt::Debug for S2v {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("S2v{ key: <redacted> }")
    }
}

impl S2v {
    /// Keys S2V with a 16-, 24- or 32-octet AES key.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for another key length; [`Error::Fips`] in the FIPS mode, which does not approve SIV.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            false,
            "FIPS mode: AES-SIV is not approved (not in SP 800-38)",
        )?;
        Ok(Self {
            cmac: Cmac::new(Aes::new(key)?)?,
        })
    }

    /// `S2V(K, S1, ..., Sn)`: 16 octets.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] for more than 127 strings.
    pub fn s2v(&self, strings: &[&[u8]]) -> Result<[u8; 16], Error> {
        if strings.len() > MAX_AD + 1 {
            return Err(Error::TooLong("S2V takes at most 127 strings"));
        }
        let Some((last, init)) = strings.split_last() else {
            // n = 0: V = AES-CMAC(K, <one>)
            let mut one = [0u8; 16];
            one[15] = 1;
            return Ok(self.cmac.mac(&one));
        };
        let mut d = ct::Secret::new(self.cmac.mac(&[0u8; 16]));
        for s in init {
            dbl(&mut d);
            let m = ct::Secret::new(self.cmac.mac(s));
            xor_into(&mut *d, &*m);
        }
        if last.len() >= 16 {
            // T = Sn xorend D
            let split = last.len() - 16;
            let mut tail = ct::Secret::new([0u8; 16]);
            tail.copy_from_slice(&last[split..]);
            xor_into(&mut *tail, &*d);
            Ok(self.cmac.mac_parts(&[&last[..split], &*tail]))
        } else {
            // T = dbl(D) xor pad(Sn)
            dbl(&mut d);
            let mut padded = ct::Secret::new([0u8; 16]);
            padded[..last.len()].copy_from_slice(last);
            padded[last.len()] = 0x80;
            xor_into(&mut *d, &*padded);
            Ok(self.cmac.mac(&*d))
        }
    }
}

/// AES-SIV with a key of 32, 48 or 64 octets.
pub struct Siv {
    s2v: S2v,
    ctr_key: Aes,
}

impl core::fmt::Debug for Siv {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Siv{ key: <redacted> }")
    }
}

impl Siv {
    /// Splits `key` into the S2V key (left half) and the CTR key (right half) (RFC 5297 section 2.6).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] unless `key` is 32, 48 or 64 octets; [`Error::Fips`] in the FIPS mode.
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        if !matches!(key.len(), 32 | 48 | 64) {
            return Err(Error::Invalid("AES-SIV key must be 32, 48 or 64 octets"));
        }
        let (k1, k2) = key.split_at(key.len() / 2);
        Ok(Self {
            s2v: S2v::new(k1)?,
            ctr_key: Aes::new(k2)?,
        })
    }

    /// CTR from the synthetic IV with the two reserved counter bits cleared (RFC 5297 section 2.6).
    fn ctr(&self, v: &[u8; 16], data: &mut [u8]) -> Result<(), Error> {
        let mut q = ct::Secret::new(*v);
        q[8] &= 0x7f;
        q[12] &= 0x7f;
        Ctr::new(&self.ctr_key, &q, 128)?.apply(data)
    }

    fn vector<'a>(ad: &[&'a [u8]], data: &'a [u8]) -> Result<Vec<&'a [u8]>, Error> {
        if ad.len() > MAX_AD {
            return Err(Error::TooLong(
                "AES-SIV takes at most 126 associated-data strings",
            ));
        }
        let mut all = Vec::with_capacity(ad.len() + 1);
        all.extend_from_slice(ad);
        all.push(data);
        Ok(all)
    }

    /// SIV-ENCRYPT: encrypts `data` in place and returns the synthetic IV `V`.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] for more than 126 strings of associated data. On error `data` is unchanged.
    pub fn encrypt_detached(&self, ad: &[&[u8]], data: &mut [u8]) -> Result<[u8; 16], Error> {
        let v = self.s2v.s2v(&Self::vector(ad, data)?)?;
        self.ctr(&v, data)?;
        Ok(v)
    }

    /// SIV-DECRYPT: decrypts `data` in place if `v` is the synthetic IV of the plaintext.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] as for [`Siv::encrypt_detached`]; [`Error::Invalid`] when `v` does not match (the buffer is
    /// then the ciphertext it was).
    pub fn decrypt_detached(
        &self,
        ad: &[&[u8]],
        data: &mut [u8],
        v: &[u8; 16],
    ) -> Result<(), Error> {
        if ad.len() > MAX_AD {
            return Err(Error::TooLong(
                "AES-SIV takes at most 126 associated-data strings",
            ));
        }
        self.ctr(v, data)?;
        let t = ct::Secret::new(self.s2v.s2v(&Self::vector(ad, data)?)?);
        if ct::eq(&*t, v) {
            Ok(())
        } else {
            // restore the ciphertext: CTR is its own inverse
            self.ctr(v, data)?;
            Err(Error::Invalid("authentication failed"))
        }
    }

    /// `V || C` for `plaintext`.
    ///
    /// # Errors
    ///
    /// As [`Siv::encrypt_detached`].
    pub fn seal(&self, ad: &[&[u8]], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        let mut out = alloc::vec![0u8; SIV_LEN + plaintext.len()];
        out[SIV_LEN..].copy_from_slice(plaintext);
        let v = self.encrypt_detached(ad, &mut out[SIV_LEN..])?;
        out[..SIV_LEN].copy_from_slice(&v);
        Ok(out)
    }

    /// The plaintext of `V || C`.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] for fewer than 16 octets; otherwise as [`Siv::decrypt_detached`].
    pub fn open(&self, ad: &[&[u8]], sealed: &[u8]) -> Result<Vec<u8>, Error> {
        let (v, c) = sealed.split_at_checked(SIV_LEN).ok_or(Error::Truncated)?;
        let v: [u8; 16] = v.try_into().map_err(|_| Error::Truncated)?;
        let mut data = ct::Secret::new(c.to_vec());
        self.decrypt_detached(ad, &mut data, &v)?;
        Ok(core::mem::take(&mut *data))
    }

    /// [`Siv::seal`] after the rules of `policy`: AES-SIV allowed and the half key at least `aes_min_key_len`.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`Siv::seal`].
    pub fn seal_under_policy(
        &self,
        ad: &[&[u8]],
        plaintext: &[u8],
        policy: &crate::policy::Policy,
    ) -> Result<Vec<u8>, Error> {
        self.check_policy(policy)?;
        self.seal(ad, plaintext)
    }

    /// [`Siv::open`] after the rules of `policy`; see [`Siv::seal_under_policy`].
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`Siv::open`].
    pub fn open_under_policy(
        &self,
        ad: &[&[u8]],
        sealed: &[u8],
        policy: &crate::policy::Policy,
    ) -> Result<Vec<u8>, Error> {
        self.check_policy(policy)?;
        self.open(ad, sealed)
    }

    fn check_policy(&self, policy: &crate::policy::Policy) -> Result<(), Error> {
        policy.check_alg(crate::policy::Alg::AesSiv)?;
        policy.check_aes_key(self.ctr_key.key_len())
    }
}

/// The RFC 5116 form of AES-SIV (the registry entries of RFC 5297 section 6): the nonce is the final component, the string
/// immediately preceding the plaintext in the S2V vector (section 3), and the single associated-data string comes before
/// it; the tag is the synthetic IV. That the associated data is one component even when empty is this crate's reading of
/// section 6, which only requires multiple inputs to be marshalled into one string; it is checked against the Wycheproof
/// AEAD-AES-SIV-CMAC vectors, not stated by the RFC.
pub struct AesSivAead {
    siv: Siv,
    key_len: usize,
}

impl core::fmt::Debug for AesSivAead {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AesSivAead{ key: <redacted> }")
    }
}

impl AesSivAead {
    /// Keys the AEAD with 32, 48 or 64 octets (`AEAD_AES_SIV_CMAC_256`, `_384`, `_512`).
    ///
    /// # Errors
    ///
    /// As [`Siv::new`].
    pub fn new(key: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            siv: Siv::new(key)?,
            key_len: key.len(),
        })
    }
}

impl Aead for AesSivAead {
    fn key_len(&self) -> usize {
        self.key_len
    }
    /// 12 octets is what the Wycheproof set and most users take; any nonce of 1 or more octets is accepted.
    fn nonce_len(&self) -> usize {
        12
    }
    fn tag_len(&self) -> usize {
        SIV_LEN
    }
    fn seal_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &mut [u8],
    ) -> Result<(), Error> {
        if nonce.is_empty() {
            return Err(Error::Invalid("AES-SIV nonce must not be empty"));
        }
        if tag.len() != SIV_LEN {
            return Err(Error::Invalid("AES-SIV tag is 16 octets"));
        }
        let v = self.siv.encrypt_detached(&[aad, nonce], data)?;
        tag.copy_from_slice(&v);
        Ok(())
    }
    fn open_detached(
        &self,
        nonce: &[u8],
        aad: &[u8],
        data: &mut [u8],
        tag: &[u8],
    ) -> Result<(), Error> {
        if nonce.is_empty() {
            return Err(Error::Invalid("AES-SIV nonce must not be empty"));
        }
        let v: [u8; 16] = tag
            .try_into()
            .map_err(|_| Error::Invalid("AES-SIV tag is 16 octets"))?;
        self.siv.decrypt_detached(&[aad, nonce], data, &v)
    }
}
