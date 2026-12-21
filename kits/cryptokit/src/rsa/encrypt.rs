//! RSAES-OAEP (RFC 8017 section 7.1) and the bare RSA primitives RSAEP and RSADP (section 5.1).
//!
//! OAEP takes any [`HashAlg`] that is a hash (not a SHAKE: no specification defines OAEP over an XOF) for the label hash
//! and, separately, for MGF1; the label may be any octet string. The seed is `hLen` octets from the caller, as the PKCS
//! #1 v1.5 padding string is.
//!
//! # Decryption and the Manger attack
//!
//! Section 7.1.2 step 3.g warns that an opponent who can tell the failures of the decoding apart, by an error value
//! or by timing, can recover a plaintext with a chosen-ciphertext attack. [`RsaPrivateKey::decrypt_oaep`] therefore
//! returns **one** error value for every failure after the length and range checks of the ciphertext (which depend on
//! public data only), computes the unmasking and every check for every input (no early return on the first octet `Y`,
//! on `lHash`, or on where the separator is) and folds the verdicts into one masked boolean that is read once, at the
//! end. The private operation underneath is the constant-time, fault-checked one of this module's private keys. What
//! the success path still reveals is the length of the message, which is the length of the returned vector.

use super::{Alg, HashAlg, Policy, RsaHasher, RsaPrivateKey, RsaPublicKey, Secret, Uint, ct, mgf1};
use crate::error::{Error, Result};
use alloc::vec::Vec;

const BAD: Error = Error::Invalid("rsa decryption error");

fn check_oaep_hashes(alg: HashAlg, mgf_alg: HashAlg) -> Result<()> {
    if alg.is_shake() || mgf_alg.is_shake() {
        return Err(Error::Unsupported(
            "RSAES-OAEP is defined over hash functions, not over SHAKE",
        ));
    }
    Ok(())
}

fn label_hash<H: RsaHasher>(hasher: &H, alg: HashAlg, label: &[u8]) -> Result<Vec<u8>> {
    let out = hasher.digest(alg, &[label]);
    if out.len() == alg.digest_len() {
        Ok(out)
    } else {
        Err(Error::Invalid("hasher returned the wrong digest length"))
    }
}

/// The FIPS mode's rules for RSAES-OAEP (SP 800-56B Rev. 2 sections 6.3, 7.2.2.1 and 5.1; IG D.G, IG 10.3.A `GeneralNote3`
/// and IG D.G "SP 800-56Brev2 Self-Tests"): the hashes of this crate for `H` and for the MGF, both approved ones, a modulus
/// of an even number of bits, 2048 or more, and the self-test of the RSA primitive that the operation uses: the public one
/// (RSA signature verification) to encrypt, the private one (RSA signature generation) to decrypt. IG D.G lets the
/// signature tests stand for the key transport tests where the same code does the exponentiation, as it does here
/// (`public_op` and `private_block`), provided they run before the first use of either.
#[cfg(feature = "fips-mode")]
fn gate_oaep<H: RsaHasher>(
    hasher: &H,
    alg: HashAlg,
    mgf_alg: HashAlg,
    modulus_bits: usize,
    decrypt: bool,
) -> Result<()> {
    use crate::fips;
    fips::restrict(
        hasher.module_hash().is_some(),
        "FIPS mode: RSAES-OAEP needs the hashes of this crate (fips::ModuleHasher)",
    )?;
    let approved = |alg: HashAlg| {
        matches!(
            alg,
            HashAlg::Sha1 | HashAlg::Sha224 | HashAlg::Sha256 | HashAlg::Sha384 | HashAlg::Sha512
        )
    };
    fips::restrict(
        approved(alg) && approved(mgf_alg),
        "FIPS mode: RSAES-OAEP takes SHA-1, SHA-224, SHA-256, SHA-384 or SHA-512 (the hashes of this crate's module hasher)",
    )?;
    fips::restrict(
        modulus_bits >= 2048 && modulus_bits % 2 == 0,
        "FIPS mode: RSAES-OAEP needs a modulus of an even number of bits, 2048 or more (SP 800-56B Rev. 2 section 6.3)",
    )?;
    fips::require(hasher.module_hash().map_or(&[], |hash| hash.0))?;
    #[cfg(feature = "rsa")]
    fips::require(if decrypt {
        fips::needs::RSA_SIGN
    } else {
        fips::needs::RSA_VERIFY
    })?;
    Ok(())
}

impl RsaPublicKey {
    /// The longest message [`RsaPublicKey::encrypt_oaep`] takes with the hash `alg`: `k - 2 hLen - 2` (RFC 8017 section
    /// 7.1.1), or `None` when the modulus is too short for that hash.
    #[must_use]
    pub const fn oaep_max_message_len(&self, alg: HashAlg) -> Option<usize> {
        self.k.checked_sub(2 * alg.digest_len() + 2)
    }

    /// RSAES-OAEP-ENCRYPT (RFC 8017 section 7.1.1): `alg` hashes the label, `mgf_alg` is the hash inside MGF1, `label`
    /// is the optional label (empty if none) and `seed` is exactly `hLen` random octets from the caller.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] for a message over `k - 2 hLen - 2` octets ("message too long"); [`Error::Invalid`] for a seed
    /// of the wrong length or a hasher that misreports its output; [`Error::Unsupported`] for a SHAKE.
    pub fn encrypt_oaep<H: RsaHasher>(
        &self,
        hasher: &H,
        alg: HashAlg,
        mgf_alg: HashAlg,
        label: &[u8],
        msg: &[u8],
        seed: &[u8],
    ) -> Result<Vec<u8>> {
        check_oaep_hashes(alg, mgf_alg)?;
        #[cfg(feature = "fips-mode")]
        gate_oaep(hasher, alg, mgf_alg, self.n.bits(), false)?;
        let hlen = alg.digest_len();
        let Some(max) = self.oaep_max_message_len(alg) else {
            return Err(Error::TooLong(
                "rsa modulus too short for oaep with this hash",
            ));
        };
        if msg.len() > max {
            return Err(Error::TooLong("message for rsa oaep"));
        }
        if seed.len() != hlen {
            return Err(Error::Invalid("oaep seed length is not the hash length"));
        }
        let db_len = self.k - hlen - 1;
        // DB = lHash || PS || 0x01 || M, at its final size, in a guard
        let mut db = Secret::new(Vec::with_capacity(db_len));
        db.extend_from_slice(&label_hash(hasher, alg, label)?);
        db.resize(db_len - msg.len() - 1, 0);
        db.push(1);
        db.extend_from_slice(msg);
        let db_mask = Secret::new(mgf1(hasher, mgf_alg, seed, db_len)?);
        for (d, m) in db.iter_mut().zip(db_mask.iter()) {
            *d ^= m;
        }
        let seed_mask = Secret::new(mgf1(hasher, mgf_alg, &db, hlen)?);
        let mut em = Secret::new(Vec::with_capacity(self.k));
        em.push(0);
        em.extend(seed.iter().zip(seed_mask.iter()).map(|(s, m)| s ^ m));
        em.extend_from_slice(&db);
        let c = self.public_op(&Uint::from_be_bytes(&em)?)?;
        c.to_be_bytes_padded(self.k)
    }

    /// [`RsaPublicKey::encrypt_oaep`] after the rules of `policy`: [`Alg::RsaOaep`], the key rules, and `alg` and `mgf_alg`
    /// in `verify_hashes` (the policy has no set for hashes used in encryption; the verification set is the one that
    /// names the hashes a deployment still accepts).
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`RsaPublicKey::encrypt_oaep`].
    #[allow(clippy::too_many_arguments, reason = "`encrypt_oaep` and a policy")]
    pub fn encrypt_oaep_under_policy<H: RsaHasher>(
        &self,
        hasher: &H,
        alg: HashAlg,
        mgf_alg: HashAlg,
        label: &[u8],
        msg: &[u8],
        seed: &[u8],
        policy: &Policy,
    ) -> Result<Vec<u8>> {
        policy.check_alg(Alg::RsaOaep)?;
        self.check_under_policy(policy)?;
        policy.check_verify_hash(alg.hash_id())?;
        policy.check_verify_hash(mgf_alg.hash_id())?;
        self.encrypt_oaep(hasher, alg, mgf_alg, label, msg, seed)
    }

    /// RSAEP (RFC 8017 section 5.1.1) with no padding: `m ^ e mod n` for an integer `m` (big-endian octets, at most `k`
    /// of them, value below `n`), as exactly `k` octets. No padding means no semantic security and no integrity: this
    /// is the primitive of protocols that pad elsewhere (the RDP proprietary certificate encryption, textbook
    /// exchanges); a caller that has a choice uses OAEP.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `m` is not below `n`; [`Error::TooLong`] for oversized input.
    pub fn encrypt_raw(&self, m: &[u8]) -> Result<Vec<u8>> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, "FIPS mode: unpadded RSA is not approved")?;
        let m = Secret::new(m.to_vec());
        let c = self.public_op(&Uint::from_be_bytes(&m)?)?;
        c.to_be_bytes_padded(self.k)
    }

    /// [`RsaPublicKey::encrypt_raw`] after the rules of `policy`: [`Alg::RsaNoPadding`] and the key rules.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`RsaPublicKey::encrypt_raw`].
    pub fn encrypt_raw_under_policy(&self, m: &[u8], policy: &Policy) -> Result<Vec<u8>> {
        policy.check_alg(Alg::RsaNoPadding)?;
        self.check_under_policy(policy)?;
        self.encrypt_raw(m)
    }
}

impl RsaPrivateKey {
    /// RSAES-OAEP-DECRYPT (RFC 8017 section 7.1.2), with one error value for every failure of the decoding and no
    /// early exit on any of them (module documentation). `label` must equal the label the sender used.
    ///
    /// # Errors
    ///
    /// One [`Error::Invalid`] ("decryption error") for a ciphertext of the wrong length or not below `n`, a modulus
    /// shorter than `2 hLen + 2`, a failed private operation, and every malformed or mismatched block alike;
    /// [`Error::Unsupported`] for a SHAKE (a property of the arguments, not of the ciphertext).
    #[allow(clippy::needless_bitwise_bool, clippy::many_single_char_names)]
    pub fn decrypt_oaep<H: RsaHasher>(
        &self,
        hasher: &H,
        alg: HashAlg,
        mgf_alg: HashAlg,
        label: &[u8],
        ct_octets: &[u8],
    ) -> Result<Vec<u8>> {
        check_oaep_hashes(alg, mgf_alg)?;
        #[cfg(feature = "fips-mode")]
        gate_oaep(hasher, alg, mgf_alg, self.public.n.bits(), true)?;
        let k = self.public.k;
        let hlen = alg.digest_len();
        if ct_octets.len() != k || k < 2 * hlen + 2 {
            return Err(BAD);
        }
        let c = Uint::from_be_bytes(ct_octets).map_err(|_| BAD)?;
        let em = self.private_block(&c).map_err(|_| BAD)?;
        let db_len = k - hlen - 1;
        let (y, rest) = (em[0], &em[1..]);
        let (masked_seed, masked_db) = rest.split_at(hlen);
        let seed_mask = Secret::new(mgf1(hasher, mgf_alg, masked_db, hlen).map_err(|_| BAD)?);
        let seed: Secret<Vec<u8>> = Secret::new(
            masked_seed
                .iter()
                .zip(seed_mask.iter())
                .map(|(s, m)| s ^ m)
                .collect(),
        );
        let db_mask = Secret::new(mgf1(hasher, mgf_alg, &seed, db_len).map_err(|_| BAD)?);
        let db: Secret<Vec<u8>> = Secret::new(
            masked_db
                .iter()
                .zip(db_mask.iter())
                .map(|(s, m)| s ^ m)
                .collect(),
        );
        let l_hash = label_hash(hasher, alg, label).map_err(|_| BAD)?;
        // Every term is computed: `&`, never `&&`.
        let hash_ok = ct::eq(&db[..hlen], &l_hash);
        // The first non-zero octet after `lHash` must exist and be 0x01.
        let mut looking = true;
        let mut sep = 0u64;
        let mut one = false;
        for (i, &b) in (0u64..).zip(&db[hlen..]) {
            let zero = ct::is_zero_u8(b);
            let is_one = ct::is_zero_u8(b ^ 1);
            let first = looking & !zero;
            sep = ct::select_u64(first, i, sep);
            one |= first & is_one;
            looking &= zero;
        }
        let y_ok = ct::is_zero_u8(y);
        if !(hash_ok & one & y_ok) {
            return Err(BAD);
        }
        let start = hlen + usize::try_from(sep).map_err(|_| BAD)? + 1;
        Ok(db[start..].to_vec())
    }

    /// [`RsaPrivateKey::decrypt_oaep`] after the rules of `policy`: [`Alg::RsaOaep`], the private-key rules for the key,
    /// and `alg` and `mgf_alg` in `verify_hashes`. The refusal is returned before the ciphertext is looked at.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`RsaPrivateKey::decrypt_oaep`].
    pub fn decrypt_oaep_under_policy<H: RsaHasher>(
        &self,
        hasher: &H,
        alg: HashAlg,
        mgf_alg: HashAlg,
        label: &[u8],
        ct_octets: &[u8],
        policy: &Policy,
    ) -> Result<Vec<u8>> {
        policy.check_alg(Alg::RsaOaep)?;
        self.check_under_policy(policy)?;
        policy.check_verify_hash(alg.hash_id())?;
        policy.check_verify_hash(mgf_alg.hash_id())?;
        self.decrypt_oaep(hasher, alg, mgf_alg, label, ct_octets)
    }

    /// RSADP (RFC 8017 section 5.1.2) with no padding: `c ^ d mod n` for `c` below `n`, as exactly `k` octets, through
    /// the fault-checked private operation. The result is whatever the sender put there; it is returned in a vector the
    /// caller must wipe. See [`RsaPublicKey::encrypt_raw`] for what no padding means.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when `c` is not below `n` or the private operation fails its self-check.
    pub fn decrypt_raw(&self, c: &[u8]) -> Result<Vec<u8>> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(false, "FIPS mode: unpadded RSA is not approved")?;
        let c = Uint::from_be_bytes(c)?;
        let block = self.private_block(&c)?;
        Ok(block.to_vec())
    }

    /// [`RsaPrivateKey::decrypt_raw`] after the rules of `policy`: [`Alg::RsaNoPadding`] and the private-key rules.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`RsaPrivateKey::decrypt_raw`].
    pub fn decrypt_raw_under_policy(&self, c: &[u8], policy: &Policy) -> Result<Vec<u8>> {
        policy.check_alg(Alg::RsaNoPadding)?;
        self.check_under_policy(policy)?;
        self.decrypt_raw(c)
    }
}
