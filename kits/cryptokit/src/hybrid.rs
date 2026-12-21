//! Hybrid key establishment: ML-KEM combined with X25519, X448, P-256 or P-384.
//!
//! Three families, each exactly as its specification lays the octets out. They differ in **which part comes first**, so
//! read each section before reusing a helper from another:
//!
//! * **TLS 1.3** (RFC 10024, section 4): the groups `X25519MLKEM768` (4588), `SecP256r1MLKEM768` (4587) and
//!   `SecP384r1MLKEM1024` (4589). The client share of `X25519MLKEM768` is the ML-KEM encapsulation key and then the X25519
//!   share, and its shared secret is the ML-KEM secret and then the X25519 secret; the two NIST groups put the elliptic
//!   curve part first in both. The caller feeds the shared secret to the TLS key schedule: this module does no key
//!   derivation of its own for TLS.
//! * **SSH** (RFC 10042): `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384` and `mlkem768x25519-sha256`. `C_INIT` is the
//!   ML-KEM encapsulation key and then the classical share, `S_REPLY` is the ML-KEM ciphertext and then the classical
//!   share, and `K = HASH(K_PQ || K_CL)`. [`ssh_exchange_hash`] computes `H` with `K` encoded as a string.
//! * **OpenPGP** (RFC 9980, section 4): `ML-KEM-768 + X25519` (algorithm 35) and `ML-KEM-1024 + X448` (algorithm 36), with
//!   the key combiner `SHA3-256(mlkemKeyShare || ecdhKeyShare || ecdhCipherText || ecdhPublicKey || algId || domSep ||
//!   len(domSep))` that yields the key-encryption key for the AES key wrap of the session key ([`crate::keywrap`]). Packet
//!   framing, the `len(C)` octet and the wrap itself belong to the caller.
//!
//! Not built, because no text was available to read: X-Wing, `sntrup761x25519-sha512`, `MLKEM512X25519`,
//! `SecP256r1MLKEM512`, `MLKEM1024X448`, `curveSM2MLKEM768` and the IKEv2 ML-KEM transforms (`docs/notes/hybrid.md`).
//!
//! The components are this crate's own [`crate::mlkem`], [`crate::x25519`], [`crate::x448`], [`crate::p256`] and
//! [`crate::p384`], used through their public functions, so each carries its own validity checks (the ML-KEM
//! encapsulation-key check of FIPS 203 section 7.2, the all-zero X25519 and X448 check, the point validation of the NIST
//! curves) and its own `fips-mode` gate: a hybrid with X25519 or X448 is refused in the mode, a hybrid of ML-KEM and an
//! NIST curve is not. The SSH combiner is refused in the mode outright (RFC 10042 appendix B only says it "appears" approved
//! and this crate has no self-test for it). **This crate is not FIPS validated.**
//!
//! The `*_under_policy` functions need [`crate::policy::Alg::HybridKem`], [`crate::policy::Alg::MlKem`] with the parameter
//! floor, and the member of the classical component. [`crate::policy::Policy::CNSA2`] allows none of it.
//!
//! <!-- example: hybrid tls shares -->
//! # Example
//!
//! The TLS 1.3 hybrid group `X25519MLKEM768` (RFC 10024): the client's `key_exchange` value, the server's reply, and the
//! shared secret each side feeds to its key schedule. The randomness is the caller's; the `Counter` is a demonstration
//! source and **not** secure. There is no published vector for the TLS hybrids (only for the OpenPGP ones), so this
//! example checks the code point, sizes and that the two sides agree; `docs/notes/hybrid.md` says what the tests cover.
//!
//! ```
//! use cryptokit::hybrid::{TlsClientKey, TlsGroup, tls_encapsulate};
//! use cryptokit::random::{Random, RandomError};
//!
//! struct Counter(u8);
//!
//! impl Random for Counter {
//!     fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
//!         for b in out.iter_mut() {
//!             self.0 = self.0.wrapping_mul(37).wrapping_add(11);
//!             *b = self.0; // a demonstration only: NOT a random source
//!         }
//!         Ok(())
//!     }
//! }
//!
//! let group = TlsGroup::X25519MlKem768;
//! assert_eq!(group.code_point(), 4588);
//!
//! let (client, client_share) = TlsClientKey::generate(group, &mut Counter(1)).unwrap();
//! assert_eq!(client_share.len(), group.client_share_len());
//!
//! let (server_share, server_secret) = tls_encapsulate(group, &client_share, &mut Counter(2)).unwrap();
//! let client_secret = client.decapsulate(&server_share).unwrap();
//! assert_eq!(client_secret.as_bytes(), server_secret.as_bytes());
//! assert_eq!(client_secret.len(), 64); // the ML-KEM secret, then the X25519 secret
//!
//! // A share of the wrong length is refused (the `illegal_parameter` alert of RFC 10024 section 4.2).
//! assert!(client.decapsulate(&server_share[1..]).is_err());
//! ```

#![allow(
    clippy::doc_markdown,
    reason = "algorithm and standard names (OpenPGP, EdDSA, ML-KEM, ML-DSA) are prose, not code"
)]

use alloc::vec::Vec;

use crate::ct::{self, Secret};
use crate::error::{Error, Result};
use crate::mlkem::{self, DecapsulationKey, EncapsulationKey, ParameterSet as MlKemSet};
use crate::policy::{Alg, Curve, Policy};
use crate::random::Random;
use crate::{p256, p384, x448, x25519};

/// How many fresh draws an elliptic-curve key generation makes before giving up (a draw fails with probability `2^-32` for
/// P-256 and less for P-384).
const KEYGEN_ATTEMPTS: usize = 8;

fn draw(rng: &mut dyn Random, out: &mut [u8]) -> Result<()> {
    rng.fill(out)
        .map_err(|_| Error::Invalid("the random source failed"))
}

/// A shared secret or derived key of a hybrid exchange. Redacted from `Debug`, overwritten on drop.
pub struct HybridSecret(Secret<Vec<u8>>);

impl HybridSecret {
    fn from_secret(bytes: Secret<Vec<u8>>) -> Self {
        Self(bytes)
    }

    fn from_slice(bytes: &[u8]) -> Self {
        Self(Secret::new(bytes.to_vec()))
    }

    /// The secret octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The length in octets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether there are no octets (never the case for a value this module returns).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The octets as an SSH `string` (RFC 4251 section 5): a four-octet big-endian length and the octets. This is how
    /// RFC 10042 section 2.5 feeds `K` to the exchange hash, and what `crate::sshkdf::derive` takes as `k` for a hybrid
    /// method.
    #[must_use]
    pub fn to_ssh_string(&self) -> Self {
        let mut out = Secret::new(Vec::with_capacity(4 + self.0.len()));
        out.extend_from_slice(&u32_be(self.0.len()));
        out.extend_from_slice(&self.0);
        Self(out)
    }
}

impl core::fmt::Debug for HybridSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("HybridSecret(..)")
    }
}

fn u32_be(n: usize) -> [u8; 4] {
    u32::try_from(n).unwrap_or(u32::MAX).to_be_bytes()
}

/// Concatenates `parts` into a buffer allocated at its final size, wiped when it drops.
fn concat(parts: &[&[u8]]) -> Secret<Vec<u8>> {
    let mut out = Secret::new(Vec::with_capacity(parts.iter().map(|p| p.len()).sum()));
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

// ---- the classical component ----------------------------------------------------------------------------------

/// The traditional half of a hybrid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Classical {
    X25519,
    X448,
    P256,
    P384,
}

impl Classical {
    /// The length of the shared secret.
    const fn secret_len(self) -> usize {
        match self {
            Self::X25519 => x25519::KEY_LEN,
            Self::X448 => x448::KEY_LEN,
            Self::P256 => p256::SCALAR_LEN,
            Self::P384 => p384::SCALAR_LEN,
        }
    }

    /// The length of the public share this crate writes (uncompressed for the NIST curves).
    const fn public_len(self) -> usize {
        match self {
            Self::X25519 => x25519::KEY_LEN,
            Self::X448 => x448::KEY_LEN,
            Self::P256 => p256::POINT_LEN,
            Self::P384 => p384::POINT_LEN,
        }
    }

    fn check_under_policy(self, policy: &Policy) -> Result<()> {
        match self {
            Self::X25519 => policy.check_alg(Alg::X25519),
            Self::X448 => policy.check_alg(Alg::X448),
            Self::P256 => {
                policy.check_alg(Alg::Ecdh)?;
                policy.check_curve(Curve::P256)
            }
            Self::P384 => {
                policy.check_alg(Alg::Ecdh)?;
                policy.check_curve(Curve::P384)
            }
        }
    }
}

/// An ephemeral or static private key of the traditional half.
enum ClassicalSecret {
    X25519(x25519::SecretKey),
    X448(x448::SecretKey),
    P256(p256::SecretKey),
    P384(p384::SecretKey),
}

impl ClassicalSecret {
    fn kind(&self) -> Classical {
        match self {
            Self::X25519(_) => Classical::X25519,
            Self::X448(_) => Classical::X448,
            Self::P256(_) => Classical::P256,
            Self::P384(_) => Classical::P384,
        }
    }

    /// The mode refuses an unapproved traditional half before any key is made (the public-key functions of X25519 and
    /// X448 would panic).
    #[cfg_attr(not(feature = "fips-mode"), allow(clippy::unnecessary_wraps))]
    fn gate(kind: Classical) -> Result<()> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            !matches!(kind, Classical::X25519 | Classical::X448),
            "FIPS mode: X25519 and X448 are not approved (SP 800-56A), so a hybrid with either is refused",
        )?;
        let _ = kind;
        Ok(())
    }

    /// A key from `rng`: 32 octets for X25519, 56 for X448, rejection sampling for the NIST curves.
    fn generate(kind: Classical, rng: &mut dyn Random) -> Result<Self> {
        Self::gate(kind)?;
        match kind {
            Classical::X25519 => {
                let mut octets = Secret::new([0u8; x25519::KEY_LEN]);
                draw(rng, &mut *octets)?;
                Ok(Self::X25519(x25519::SecretKey::from_random_octets(*octets)))
            }
            Classical::X448 => {
                let mut octets = Secret::new([0u8; x448::KEY_LEN]);
                draw(rng, &mut *octets)?;
                Ok(Self::X448(x448::SecretKey::from_random_octets(*octets)))
            }
            Classical::P256 => {
                let mut octets = Secret::new([0u8; p256::SCALAR_LEN]);
                for _ in 0..KEYGEN_ATTEMPTS {
                    draw(rng, &mut *octets)?;
                    if let Ok(key) = p256::SecretKey::from_random_octets(&*octets) {
                        return Ok(Self::P256(key));
                    }
                }
                Err(Error::Invalid("no P-256 private scalar in range"))
            }
            Classical::P384 => {
                let mut octets = Secret::new([0u8; p384::SCALAR_LEN]);
                for _ in 0..KEYGEN_ATTEMPTS {
                    draw(rng, &mut *octets)?;
                    if let Ok(key) = p384::SecretKey::from_random_octets(&*octets) {
                        return Ok(Self::P384(key));
                    }
                }
                Err(Error::Invalid("no P-384 private scalar in range"))
            }
        }
    }

    /// A key from its stored octets (the OpenPGP secret-key encoding of the ECDH part: 32 octets for X25519, 56 for X448).
    fn from_octets(kind: Classical, octets: &[u8]) -> Result<Self> {
        Self::gate(kind)?;
        match kind {
            Classical::X25519 => {
                let mut o = Secret::new([0u8; x25519::KEY_LEN]);
                if octets.len() != o.len() {
                    return Err(Error::Invalid("X25519 secret key length"));
                }
                o.copy_from_slice(octets);
                Ok(Self::X25519(x25519::SecretKey::from_random_octets(*o)))
            }
            Classical::X448 => {
                let mut o = Secret::new([0u8; x448::KEY_LEN]);
                if octets.len() != o.len() {
                    return Err(Error::Invalid("X448 secret key length"));
                }
                o.copy_from_slice(octets);
                Ok(Self::X448(x448::SecretKey::from_random_octets(*o)))
            }
            Classical::P256 => Ok(Self::P256(p256::SecretKey::from_bytes(octets)?)),
            Classical::P384 => Ok(Self::P384(p384::SecretKey::from_bytes(octets)?)),
        }
    }

    /// The public share: the u-coordinate, or the uncompressed SEC1 point.
    fn public(&self) -> Vec<u8> {
        match self {
            Self::X25519(k) => k.public_key().to_vec(),
            Self::X448(k) => k.public_key().to_vec(),
            Self::P256(k) => k.public_key().to_sec1_uncompressed().to_vec(),
            Self::P384(k) => k.public_key().to_sec1_uncompressed().to_vec(),
        }
    }

    /// The shared secret with `peer`'s share. The NIST curves accept a compressed point only when `compressed` is set.
    fn agree(&self, peer: &[u8], compressed: bool) -> Result<Secret<Vec<u8>>> {
        match self {
            Self::X25519(k) => {
                let peer: &[u8; x25519::KEY_LEN] = peer
                    .try_into()
                    .map_err(|_| Error::Invalid("X25519 share length"))?;
                let shared = x25519::diffie_hellman(k, peer)?;
                Ok(Secret::new(shared.as_bytes().to_vec()))
            }
            Self::X448(k) => {
                let peer: &[u8; x448::KEY_LEN] = peer
                    .try_into()
                    .map_err(|_| Error::Invalid("X448 share length"))?;
                let shared = x448::diffie_hellman(k, peer)?;
                Ok(Secret::new(shared.as_bytes().to_vec()))
            }
            Self::P256(k) => {
                let point = if compressed {
                    p256::PublicKey::from_sec1(peer)?
                } else {
                    p256::PublicKey::from_sec1_uncompressed(peer)?
                };
                Ok(Secret::new(p256::ecdh(k, &point)?.as_bytes().to_vec()))
            }
            Self::P384(k) => {
                let point = if compressed {
                    p384::PublicKey::from_sec1(peer)?
                } else {
                    p384::PublicKey::from_sec1_uncompressed(peer)?
                };
                Ok(Secret::new(p384::ecdh(k, &point)?.as_bytes().to_vec()))
            }
        }
    }
}

/// The classical half as an ephemeral exchange: a new key and the secret shared with `peer`.
fn classical_respond(
    kind: Classical,
    peer: &[u8],
    compressed: bool,
    rng: &mut dyn Random,
) -> Result<(Vec<u8>, Secret<Vec<u8>>)> {
    let ours = ClassicalSecret::generate(kind, rng)?;
    let shared = ours.agree(peer, compressed)?;
    Ok((ours.public(), shared))
}

// ---- TLS 1.3 (RFC 10024) --------------------------------------------------------------------------------------

/// A TLS 1.3 hybrid group of RFC 10024.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TlsGroup {
    /// `X25519MLKEM768`, code point 4588 (0x11EC): ML-KEM first.
    X25519MlKem768,
    /// `SecP256r1MLKEM768`, code point 4587 (0x11EB): the curve first.
    SecP256r1MlKem768,
    /// `SecP384r1MLKEM1024`, code point 4589 (0x11ED): the curve first.
    SecP384r1MlKem1024,
}

impl TlsGroup {
    /// Every group.
    pub const ALL: [Self; 3] = [
        Self::X25519MlKem768,
        Self::SecP256r1MlKem768,
        Self::SecP384r1MlKem1024,
    ];

    /// The `NamedGroup` code point (RFC 10024 section 7).
    #[must_use]
    pub const fn code_point(self) -> u16 {
        match self {
            Self::SecP256r1MlKem768 => 4587,
            Self::X25519MlKem768 => 4588,
            Self::SecP384r1MlKem1024 => 4589,
        }
    }

    /// The group for a code point.
    #[must_use]
    pub const fn from_code_point(code: u16) -> Option<Self> {
        match code {
            4587 => Some(Self::SecP256r1MlKem768),
            4588 => Some(Self::X25519MlKem768),
            4589 => Some(Self::SecP384r1MlKem1024),
            _ => None,
        }
    }

    /// The registered name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::X25519MlKem768 => "X25519MLKEM768",
            Self::SecP256r1MlKem768 => "SecP256r1MLKEM768",
            Self::SecP384r1MlKem1024 => "SecP384r1MLKEM1024",
        }
    }

    /// The ML-KEM parameter set.
    #[must_use]
    pub const fn mlkem(self) -> MlKemSet {
        match self {
            Self::X25519MlKem768 | Self::SecP256r1MlKem768 => MlKemSet::MlKem768,
            Self::SecP384r1MlKem1024 => MlKemSet::MlKem1024,
        }
    }

    const fn classical(self) -> Classical {
        match self {
            Self::X25519MlKem768 => Classical::X25519,
            Self::SecP256r1MlKem768 => Classical::P256,
            Self::SecP384r1MlKem1024 => Classical::P384,
        }
    }

    /// Whether the ML-KEM part comes first in the shares and the shared secret (only `X25519MLKEM768`; RFC 10024 section
    /// 4.1, "the order of shares in the concatenation has been reversed").
    const fn mlkem_first(self) -> bool {
        matches!(self, Self::X25519MlKem768)
    }

    /// The length of the client's `key_exchange` value: 1216, 1249 or 1665 octets.
    #[must_use]
    pub const fn client_share_len(self) -> usize {
        self.mlkem().encapsulation_key_len() + self.classical().public_len()
    }

    /// The length of the server's `key_exchange` value: 1120, 1153 or 1665 octets.
    #[must_use]
    pub const fn server_share_len(self) -> usize {
        self.mlkem().ciphertext_len() + self.classical().public_len()
    }

    /// The length of the shared secret: 64, 64 or 80 octets.
    #[must_use]
    pub const fn shared_secret_len(self) -> usize {
        mlkem::SHARED_SECRET_LEN + self.classical().secret_len()
    }

    /// Whether `policy` allows the group: [`Alg::HybridKem`], ML-KEM with its floor, and the traditional half's own member
    /// (so [`Policy::FIPS`] refuses `X25519MLKEM768` as it refuses X25519).
    ///
    /// # Errors
    ///
    /// [`Error::Policy`].
    pub fn check_under_policy(self, policy: &Policy) -> Result<()> {
        policy.check_alg(Alg::HybridKem)?;
        self.mlkem().check_under_policy(policy)?;
        self.classical().check_under_policy(policy)
    }

    /// Joins the two halves in this group's order.
    fn join<'a>(self, mlkem_part: &'a [u8], classical_part: &'a [u8]) -> [&'a [u8]; 2] {
        if self.mlkem_first() {
            [mlkem_part, classical_part]
        } else {
            [classical_part, mlkem_part]
        }
    }

    /// Splits a share into `(ML-KEM part, classical part)` given the length of the ML-KEM part.
    fn split(self, share: &[u8], mlkem_len: usize) -> (&[u8], &[u8]) {
        if self.mlkem_first() {
            let (a, b) = share.split_at(mlkem_len);
            (a, b)
        } else {
            let (c, m) = share.split_at(share.len() - mlkem_len);
            (m, c)
        }
    }
}

/// The client's private half of a TLS hybrid key exchange: made by [`TlsClientKey::generate`], consumed by
/// [`TlsClientKey::decapsulate`]. A new one per handshake (RFC 10024 section 6 and RFC 9954).
pub struct TlsClientKey {
    group: TlsGroup,
    classical: ClassicalSecret,
    dk: DecapsulationKey,
}

impl core::fmt::Debug for TlsClientKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "TlsClientKey({}, ..)", self.group.name())
    }
}

impl TlsClientKey {
    /// A fresh key pair for `group` from `rng`, and the client's `key_exchange` value (RFC 10024 section 4.1).
    ///
    /// # Errors
    ///
    /// The error of `rng`; [`Error::Fips`] in the mode for a group with X25519; the ML-KEM errors as [`Error::Invalid`].
    pub fn generate(group: TlsGroup, rng: &mut dyn Random) -> Result<(Self, Vec<u8>)> {
        let classical = ClassicalSecret::generate(group.classical(), rng)?;
        let (ek, dk) = mlkem::generate(group.mlkem(), rng)?;
        let share = concat(&group.join(ek.as_bytes(), &classical.public()));
        let share = share.to_vec();
        Ok((
            Self {
                group,
                classical,
                dk,
            },
            share,
        ))
    }

    /// [`generate`](Self::generate) after [`TlsGroup::check_under_policy`].
    ///
    /// # Errors
    ///
    /// [`Error::Policy`]; otherwise as [`generate`](Self::generate).
    pub fn generate_under_policy(
        group: TlsGroup,
        rng: &mut dyn Random,
        policy: &Policy,
    ) -> Result<(Self, Vec<u8>)> {
        group.check_under_policy(policy)?;
        Self::generate(group, rng)
    }

    /// The group.
    #[must_use]
    pub const fn group(&self) -> TlsGroup {
        self.group
    }

    /// The shared secret from the server's `key_exchange` value (RFC 10024 sections 4.2 and 4.3).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a share of the wrong length (the `illegal_parameter` alert of section 4.2) and for a classical
    /// share that is not valid or gives an all-zero secret (section 4.3).
    pub fn decapsulate(&self, server_share: &[u8]) -> Result<HybridSecret> {
        let group = self.group;
        if server_share.len() != group.server_share_len() {
            return Err(Error::Invalid("hybrid server share length"));
        }
        let (ct_bytes, classical_share) = group.split(server_share, group.mlkem().ciphertext_len());
        let classical = self.classical.agree(classical_share, false)?;
        let pq = mlkem::decapsulate(&self.dk, ct_bytes)?;
        Ok(HybridSecret::from_secret(secret_in_order(
            group,
            pq.as_bytes(),
            &classical,
        )))
    }
}

fn secret_in_order(group: TlsGroup, pq: &[u8], classical: &[u8]) -> Secret<Vec<u8>> {
    concat(&group.join(pq, classical))
}

/// The server's side: checks the client's `key_exchange` value and returns the server's value and the shared secret
/// (RFC 10024 sections 4.2 and 4.3).
///
/// # Errors
///
/// [`Error::Invalid`] for a share of the wrong length, an ML-KEM encapsulation key that fails the check of FIPS 203 section
/// 7.2, or a classical share that is not valid or gives an all-zero secret; the error of `rng`.
pub fn tls_encapsulate(
    group: TlsGroup,
    client_share: &[u8],
    rng: &mut dyn Random,
) -> Result<(Vec<u8>, HybridSecret)> {
    if client_share.len() != group.client_share_len() {
        return Err(Error::Invalid("hybrid client share length"));
    }
    let (ek_bytes, classical_peer) =
        group.split(client_share, group.mlkem().encapsulation_key_len());
    let ek = EncapsulationKey::from_bytes(group.mlkem(), ek_bytes)?;
    let (classical_public, classical) =
        classical_respond(group.classical(), classical_peer, false, rng)?;
    let (ciphertext, pq) = mlkem::encapsulate(&ek, rng)?;
    let share = concat(&group.join(&ciphertext, &classical_public)).to_vec();
    Ok((
        share,
        HybridSecret::from_secret(secret_in_order(group, pq.as_bytes(), &classical)),
    ))
}

/// [`tls_encapsulate`] after [`TlsGroup::check_under_policy`].
///
/// # Errors
///
/// [`Error::Policy`]; otherwise as [`tls_encapsulate`].
pub fn tls_encapsulate_under_policy(
    group: TlsGroup,
    client_share: &[u8],
    rng: &mut dyn Random,
    policy: &Policy,
) -> Result<(Vec<u8>, HybridSecret)> {
    group.check_under_policy(policy)?;
    tls_encapsulate(group, client_share, rng)
}

// ---- SSH (RFC 10042) ------------------------------------------------------------------------------------------

/// An SSH hybrid key exchange method of RFC 10042.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SshMethod {
    /// `mlkem768nistp256-sha256`.
    Mlkem768Nistp256Sha256,
    /// `mlkem1024nistp384-sha384`.
    Mlkem1024Nistp384Sha384,
    /// `mlkem768x25519-sha256`.
    Mlkem768X25519Sha256,
}

/// `SSH_MSG_KEX_HYBRID_INIT` (RFC 10042 section 2.2).
pub const SSH_MSG_KEX_HYBRID_INIT: u8 = 30;
/// `SSH_MSG_KEX_HYBRID_REPLY` (RFC 10042 section 2.2).
pub const SSH_MSG_KEX_HYBRID_REPLY: u8 = 31;

impl SshMethod {
    /// Every method.
    pub const ALL: [Self; 3] = [
        Self::Mlkem768Nistp256Sha256,
        Self::Mlkem1024Nistp384Sha384,
        Self::Mlkem768X25519Sha256,
    ];

    /// The method name of `SSH_MSG_KEXINIT`.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Mlkem768Nistp256Sha256 => "mlkem768nistp256-sha256",
            Self::Mlkem1024Nistp384Sha384 => "mlkem1024nistp384-sha384",
            Self::Mlkem768X25519Sha256 => "mlkem768x25519-sha256",
        }
    }

    /// The method for a name.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|m| m.name() == name)
    }

    /// The ML-KEM parameter set.
    #[must_use]
    pub const fn mlkem(self) -> MlKemSet {
        match self {
            Self::Mlkem768Nistp256Sha256 | Self::Mlkem768X25519Sha256 => MlKemSet::MlKem768,
            Self::Mlkem1024Nistp384Sha384 => MlKemSet::MlKem1024,
        }
    }

    const fn classical(self) -> Classical {
        match self {
            Self::Mlkem768Nistp256Sha256 => Classical::P256,
            Self::Mlkem1024Nistp384Sha384 => Classical::P384,
            Self::Mlkem768X25519Sha256 => Classical::X25519,
        }
    }

    /// The output length of the method's `HASH` (SHA-256 or SHA-384), which is also the length of `K` and of `H`.
    #[must_use]
    pub const fn hash_len(self) -> usize {
        match self {
            Self::Mlkem768Nistp256Sha256 | Self::Mlkem768X25519Sha256 => 32,
            Self::Mlkem1024Nistp384Sha384 => 48,
        }
    }

    /// The `HASH` of the method over `data`.
    fn hash(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Mlkem768Nistp256Sha256 | Self::Mlkem768X25519Sha256 => {
                crate::sha2::sha256(data).to_vec()
            }
            Self::Mlkem1024Nistp384Sha384 => crate::sha2::sha384(data).to_vec(),
        }
    }

    /// The length of `C_INIT` this crate writes: the ML-KEM key and the uncompressed or 32-octet share.
    #[must_use]
    pub const fn client_init_len(self) -> usize {
        self.mlkem().encapsulation_key_len() + self.classical().public_len()
    }

    /// The length of `S_REPLY` this crate writes.
    #[must_use]
    pub const fn server_reply_len(self) -> usize {
        self.mlkem().ciphertext_len() + self.classical().public_len()
    }

    /// Whether `policy` allows the method (as [`TlsGroup::check_under_policy`]), and the hash for the key exchange.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`].
    pub fn check_under_policy(self, policy: &Policy) -> Result<()> {
        policy.check_alg(Alg::HybridKem)?;
        self.mlkem().check_under_policy(policy)?;
        self.classical().check_under_policy(policy)
    }

    /// `K = HASH(K_PQ || K_CL)` (RFC 10042 section 2.4): both secrets as fixed-length octet strings.
    #[cfg_attr(not(feature = "fips-mode"), allow(clippy::unnecessary_wraps))]
    fn combine(self, pq: &[u8], classical: &[u8]) -> Result<HybridSecret> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            false,
            "FIPS mode: the SSH hybrid combiner is not called out in SP 800-227 (RFC 10042 appendix B) and has no self-test here",
        )?;
        let joined = concat(&[pq, classical]);
        Ok(HybridSecret::from_slice(&self.hash(&joined)))
    }

    /// Splits `C_INIT` or `S_REPLY` after its ML-KEM part (RFC 10042 section 2.1: that part comes first), checking that
    /// the remainder is exactly the classical share.
    fn split(self, message: &[u8], mlkem_len: usize) -> Result<(&[u8], &[u8])> {
        if message.len() < mlkem_len {
            return Err(Error::Truncated);
        }
        let (pq, classical) = message.split_at(mlkem_len);
        let ok = match self.classical() {
            Classical::X25519 => classical.len() == x25519::KEY_LEN,
            Classical::P256 => {
                classical.len() == p256::POINT_LEN || classical.len() == p256::COMPRESSED_LEN
            }
            Classical::P384 => {
                classical.len() == p384::POINT_LEN || classical.len() == p384::COMPRESSED_LEN
            }
            Classical::X448 => false,
        };
        if !ok {
            return Err(Error::Invalid("hybrid key exchange message length"));
        }
        Ok((pq, classical))
    }
}

/// The client's private half of an SSH hybrid exchange.
pub struct SshClientKey {
    method: SshMethod,
    classical: ClassicalSecret,
    dk: DecapsulationKey,
}

impl core::fmt::Debug for SshClientKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SshClientKey({}, ..)", self.method.name())
    }
}

impl SshClientKey {
    /// A fresh key pair and `C_INIT = C_PK2 || C_PK1` (RFC 10042 section 2.1): the ML-KEM encapsulation key and then the
    /// classical share.
    ///
    /// # Errors
    ///
    /// As [`TlsClientKey::generate`].
    pub fn generate(method: SshMethod, rng: &mut dyn Random) -> Result<(Self, Vec<u8>)> {
        let classical = ClassicalSecret::generate(method.classical(), rng)?;
        let (ek, dk) = mlkem::generate(method.mlkem(), rng)?;
        let init = concat(&[ek.as_bytes(), &classical.public()]).to_vec();
        Ok((
            Self {
                method,
                classical,
                dk,
            },
            init,
        ))
    }

    /// [`generate`](Self::generate) after [`SshMethod::check_under_policy`].
    ///
    /// # Errors
    ///
    /// [`Error::Policy`]; otherwise as [`generate`](Self::generate).
    pub fn generate_under_policy(
        method: SshMethod,
        rng: &mut dyn Random,
        policy: &Policy,
    ) -> Result<(Self, Vec<u8>)> {
        method.check_under_policy(policy)?;
        Self::generate(method, rng)
    }

    /// `K` from the server's `S_REPLY = S_CT2 || S_PK1`. The length of `S_REPLY` is checked before anything is decapsulated
    /// (the length-extension rule of section 2.1).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a wrong length, an invalid classical share or an all-zero classical secret.
    pub fn finish(&self, server_reply: &[u8]) -> Result<HybridSecret> {
        let method = self.method;
        let (ciphertext, classical_share) =
            method.split(server_reply, method.mlkem().ciphertext_len())?;
        let classical = self.classical.agree(classical_share, true)?;
        let pq = mlkem::decapsulate(&self.dk, ciphertext)?;
        method.combine(pq.as_bytes(), &classical)
    }
}

/// The server's side of an SSH hybrid exchange: from `C_INIT` the reply `S_REPLY = S_CT2 || S_PK1` and `K` (RFC 10042
/// section 2.1). The length of `C_INIT` and the ML-KEM encapsulation-key check are done first.
///
/// # Errors
///
/// [`Error::Invalid`] for a wrong length, a failed key check, an invalid classical share or an all-zero classical secret;
/// the error of `rng`.
pub fn ssh_server_reply(
    method: SshMethod,
    client_init: &[u8],
    rng: &mut dyn Random,
) -> Result<(Vec<u8>, HybridSecret)> {
    let (ek_bytes, classical_peer) =
        method.split(client_init, method.mlkem().encapsulation_key_len())?;
    let ek = EncapsulationKey::from_bytes(method.mlkem(), ek_bytes)?;
    let (classical_public, classical) =
        classical_respond(method.classical(), classical_peer, true, rng)?;
    let (ciphertext, pq) = mlkem::encapsulate(&ek, rng)?;
    let reply = concat(&[&ciphertext, &classical_public]).to_vec();
    Ok((reply, method.combine(pq.as_bytes(), &classical)?))
}

/// [`ssh_server_reply`] after [`SshMethod::check_under_policy`].
///
/// # Errors
///
/// [`Error::Policy`]; otherwise as [`ssh_server_reply`].
pub fn ssh_server_reply_under_policy(
    method: SshMethod,
    client_init: &[u8],
    rng: &mut dyn Random,
    policy: &Policy,
) -> Result<(Vec<u8>, HybridSecret)> {
    method.check_under_policy(policy)?;
    ssh_server_reply(method, client_init, rng)
}

/// The exchange hash `H` of RFC 10042 section 2.5: `HASH` over the strings `V_C`, `V_S`, `I_C`, `I_S`, `K_S`, `C_INIT`,
/// `S_REPLY` and `K`, each as an SSH `string` and `K` as the string of its octets (section 2.5 last paragraph), with the
/// `HASH` of the method.
#[must_use]
#[allow(
    clippy::too_many_arguments,
    reason = "the eight fields of the specification, in its order"
)]
pub fn ssh_exchange_hash(
    method: SshMethod,
    v_c: &[u8],
    v_s: &[u8],
    i_c: &[u8],
    i_s: &[u8],
    k_s: &[u8],
    c_init: &[u8],
    s_reply: &[u8],
    k: &HybridSecret,
) -> Vec<u8> {
    let mut data = Secret::new(Vec::new());
    for field in [v_c, v_s, i_c, i_s, k_s, c_init, s_reply, k.as_bytes()] {
        data.extend_from_slice(&u32_be(field.len()));
        data.extend_from_slice(field);
    }
    method.hash(&data)
}

// ---- OpenPGP (RFC 9980 section 4) -----------------------------------------------------------------------------

/// The domain separator of the OpenPGP key combiner (RFC 9980 section 4.2.1): `"OpenPGPCompositeKDFv1"`.
pub const OPENPGP_DOMAIN_SEPARATOR: &[u8; 21] = b"OpenPGPCompositeKDFv1";

/// `len(domSep)`, the single octet that ends the combiner input: decimal 21 (RFC 9980 section 4.2.1).
const DOMAIN_SEPARATOR_LEN: u8 = 21;
const _: () = assert!(OPENPGP_DOMAIN_SEPARATOR.len() == DOMAIN_SEPARATOR_LEN as usize);

/// An OpenPGP composite KEM of RFC 9980 (Table 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OpenPgpKem {
    /// ML-KEM-768 + X25519, algorithm ID 35.
    MlKem768X25519,
    /// ML-KEM-1024 + X448, algorithm ID 36.
    MlKem1024X448,
}

impl OpenPgpKem {
    /// The OpenPGP public-key algorithm ID (Table 5).
    #[must_use]
    pub const fn algorithm_id(self) -> u8 {
        match self {
            Self::MlKem768X25519 => 35,
            Self::MlKem1024X448 => 36,
        }
    }

    /// The scheme for an algorithm ID.
    #[must_use]
    pub const fn from_algorithm_id(id: u8) -> Option<Self> {
        match id {
            35 => Some(Self::MlKem768X25519),
            36 => Some(Self::MlKem1024X448),
            _ => None,
        }
    }

    /// The ML-KEM parameter set.
    #[must_use]
    pub const fn mlkem(self) -> MlKemSet {
        match self {
            Self::MlKem768X25519 => MlKemSet::MlKem768,
            Self::MlKem1024X448 => MlKemSet::MlKem1024,
        }
    }

    const fn classical(self) -> Classical {
        match self {
            Self::MlKem768X25519 => Classical::X25519,
            Self::MlKem1024X448 => Classical::X448,
        }
    }

    /// The length of the ECDH octet strings: 32 (X25519) or 56 (X448), for key, share and ciphertext alike (Table 3).
    #[must_use]
    pub const fn ecdh_len(self) -> usize {
        self.classical().public_len()
    }

    /// The public key packet material: ECDH public key then ML-KEM public key (section 4.3.2.1), 1216 or 1624 octets.
    #[must_use]
    pub const fn public_key_len(self) -> usize {
        self.ecdh_len() + self.mlkem().encapsulation_key_len()
    }

    /// The secret key packet material: ECDH secret key then the 64-octet ML-KEM seed `d || z` (section 4.3.2.2).
    #[must_use]
    pub const fn secret_key_len(self) -> usize {
        self.ecdh_len() + mlkem::SEED_LEN
    }

    /// The ciphertext this module produces: `ecdhCipherText || mlkemCipherText` (section 4.2.3 step 9, before `len(C)`).
    #[must_use]
    pub const fn ciphertext_len(self) -> usize {
        self.ecdh_len() + self.mlkem().ciphertext_len()
    }

    /// Whether `policy` allows the scheme (as [`TlsGroup::check_under_policy`]).
    ///
    /// # Errors
    ///
    /// [`Error::Policy`].
    pub fn check_under_policy(self, policy: &Policy) -> Result<()> {
        policy.check_alg(Alg::HybridKem)?;
        self.mlkem().check_under_policy(policy)?;
        self.classical().check_under_policy(policy)
    }
}

/// `multiKeyCombine` (RFC 9980 section 4.2.1): the 32-octet key-encryption key
/// `SHA3-256(mlkemKeyShare || ecdhKeyShare || ecdhCipherText || ecdhPublicKey || algId || domSep || len(domSep))`.
///
/// # Errors
///
/// [`Error::Invalid`] when a length is not the one of `scheme` (32 or 56 octets for the ECDH parts, 32 for the ML-KEM share).
pub fn openpgp_multi_key_combine(
    scheme: OpenPgpKem,
    mlkem_key_share: &[u8],
    ecdh_key_share: &[u8],
    ecdh_cipher_text: &[u8],
    ecdh_public_key: &[u8],
) -> Result<HybridSecret> {
    let n = scheme.ecdh_len();
    if mlkem_key_share.len() != mlkem::SHARED_SECRET_LEN
        || ecdh_key_share.len() != n
        || ecdh_cipher_text.len() != n
        || ecdh_public_key.len() != n
    {
        return Err(Error::Invalid("OpenPGP composite KEM component length"));
    }
    let joined = concat(&[
        mlkem_key_share,
        ecdh_key_share,
        ecdh_cipher_text,
        ecdh_public_key,
        &[scheme.algorithm_id()],
        OPENPGP_DOMAIN_SEPARATOR,
        &[DOMAIN_SEPARATOR_LEN],
    ]);
    Ok(HybridSecret::from_slice(&crate::sha3::sha3_256(&joined)))
}

/// An OpenPGP composite KEM public key: the ECDH public key and the ML-KEM encapsulation key (checked).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OpenPgpKemPublicKey {
    scheme: OpenPgpKem,
    bytes: Vec<u8>,
    ek: EncapsulationKey,
}

impl OpenPgpKemPublicKey {
    /// Parses the algorithm-specific public key material (RFC 9980 section 4.3.2.1): the ECDH public key and then the ML-KEM
    /// public key, which is given the check of FIPS 203 section 7.2.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a wrong length or an encapsulation key that fails the check.
    pub fn from_bytes(scheme: OpenPgpKem, bytes: &[u8]) -> Result<Self> {
        if bytes.len() != scheme.public_key_len() {
            return Err(Error::Invalid("OpenPGP composite KEM public key length"));
        }
        let ek = EncapsulationKey::from_bytes(scheme.mlkem(), &bytes[scheme.ecdh_len()..])?;
        Ok(Self {
            scheme,
            bytes: bytes.to_vec(),
            ek,
        })
    }

    /// The scheme.
    #[must_use]
    pub const fn scheme(&self) -> OpenPgpKem {
        self.scheme
    }

    /// The material as a public key packet carries it.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    fn ecdh_public(&self) -> &[u8] {
        &self.bytes[..self.scheme.ecdh_len()]
    }

    /// The composite encapsulation (section 4.2.3 steps 5 to 7): `(ecdhCipherText || mlkemCipherText, KEK)`.
    ///
    /// # Errors
    ///
    /// The error of `rng`; [`Error::Invalid`] for an all-zero ECDH secret (a peer key of small order); [`Error::Fips`] in the
    /// mode.
    pub fn encapsulate(&self, rng: &mut dyn Random) -> Result<(Vec<u8>, HybridSecret)> {
        let (ecdh_ct, ecdh_share) =
            classical_respond(self.scheme.classical(), self.ecdh_public(), false, rng)?;
        let (mlkem_ct, mlkem_share) = mlkem::encapsulate(&self.ek, rng)?;
        let kek = openpgp_multi_key_combine(
            self.scheme,
            mlkem_share.as_bytes(),
            &ecdh_share,
            &ecdh_ct,
            self.ecdh_public(),
        )?;
        Ok((concat(&[&ecdh_ct, &mlkem_ct]).to_vec(), kek))
    }

    /// [`encapsulate`](Self::encapsulate) after [`OpenPgpKem::check_under_policy`].
    ///
    /// # Errors
    ///
    /// [`Error::Policy`]; otherwise as [`encapsulate`](Self::encapsulate).
    pub fn encapsulate_under_policy(
        &self,
        rng: &mut dyn Random,
        policy: &Policy,
    ) -> Result<(Vec<u8>, HybridSecret)> {
        self.scheme.check_under_policy(policy)?;
        self.encapsulate(rng)
    }
}

/// An OpenPGP composite KEM secret key: the ECDH secret key and the 64-octet ML-KEM seed `d || z` (RFC 9980 section
/// 4.3.2.2). Redacted from `Debug`, overwritten on drop.
pub struct OpenPgpKemSecretKey {
    scheme: OpenPgpKem,
    material: Secret<Vec<u8>>,
    classical: ClassicalSecret,
    dk: DecapsulationKey,
    public: OpenPgpKemPublicKey,
}

impl core::fmt::Debug for OpenPgpKemSecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "OpenPgpKemSecretKey({:?}, ..)", self.scheme)
    }
}

impl OpenPgpKemSecretKey {
    /// Parses the algorithm-specific secret key material (section 4.3.2.2) and expands the seed with `ML-KEM.KeyGen_internal`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a wrong length; [`Error::Fips`] in the mode (the key is the stored seed, which the mode does
    /// not expand, and the ECDH part is X25519 or X448).
    pub fn from_bytes(scheme: OpenPgpKem, bytes: &[u8]) -> Result<Self> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            false,
            "FIPS mode: an ML-KEM key expanded from a stored seed is refused (FIPS 203 section 3.3), and X25519 and X448 are not approved",
        )?;
        if bytes.len() != scheme.secret_key_len() {
            return Err(Error::Invalid("OpenPGP composite KEM secret key length"));
        }
        let n = scheme.ecdh_len();
        let classical = ClassicalSecret::from_octets(scheme.classical(), &bytes[..n])?;
        let mut d = Secret::new([0u8; 32]);
        let mut z = Secret::new([0u8; 32]);
        d.copy_from_slice(&bytes[n..n + 32]);
        z.copy_from_slice(&bytes[n + 32..]);
        let (ek, dk) = mlkem::generate_from_seed_unchecked(scheme.mlkem(), &d, &z);
        let public_bytes = concat(&[&classical.public(), ek.as_bytes()]).to_vec();
        let public = OpenPgpKemPublicKey::from_bytes(scheme, &public_bytes)?;
        Ok(Self {
            scheme,
            material: Secret::new(bytes.to_vec()),
            classical,
            dk,
            public,
        })
    }

    /// A fresh key from `rng`: the ECDH secret and the seed `d || z`, drawn independently (section 4.2.2).
    ///
    /// # Errors
    ///
    /// The error of `rng`; [`Error::Fips`] in the mode.
    pub fn generate(scheme: OpenPgpKem, rng: &mut dyn Random) -> Result<Self> {
        let mut material = Secret::new(alloc::vec![0u8; scheme.secret_key_len()]);
        draw(rng, &mut material)?;
        Self::from_bytes(scheme, &material)
    }

    /// The matching public key.
    #[must_use]
    pub const fn public_key(&self) -> &OpenPgpKemPublicKey {
        &self.public
    }

    /// The secret key material as a secret key packet carries it (ECDH secret, then the seed). Handle with the care owed to
    /// the key itself.
    #[must_use]
    pub fn to_bytes(&self) -> HybridSecret {
        HybridSecret::from_slice(&self.material)
    }

    /// The decapsulation of section 4.2.4 steps 7 to 9: the key-encryption key for `ecdhCipherText || mlkemCipherText`. An
    /// ML-KEM ciphertext of the right length that was not made for this key gives an unrelated KEK (implicit rejection),
    /// and the AES key unwrap then fails its integrity check.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a wrong length or an all-zero ECDH secret.
    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<HybridSecret> {
        if ciphertext.len() != self.scheme.ciphertext_len() {
            return Err(Error::Invalid("OpenPGP composite KEM ciphertext length"));
        }
        let n = self.scheme.ecdh_len();
        let (ecdh_ct, mlkem_ct) = ciphertext.split_at(n);
        let ecdh_share = self.classical.agree(ecdh_ct, false)?;
        let mlkem_share = mlkem::decapsulate(&self.dk, mlkem_ct)?;
        debug_assert_eq!(self.classical.kind(), self.scheme.classical());
        openpgp_multi_key_combine(
            self.scheme,
            mlkem_share.as_bytes(),
            &ecdh_share,
            ecdh_ct,
            self.public.ecdh_public(),
        )
    }

    /// [`decapsulate`](Self::decapsulate) after [`OpenPgpKem::check_under_policy`].
    ///
    /// # Errors
    ///
    /// [`Error::Policy`]; otherwise as [`decapsulate`](Self::decapsulate).
    pub fn decapsulate_under_policy(
        &self,
        ciphertext: &[u8],
        policy: &Policy,
    ) -> Result<HybridSecret> {
        self.scheme.check_under_policy(policy)?;
        self.decapsulate(ciphertext)
    }
}

/// Constant-time comparison of two hybrid secrets.
#[must_use]
pub fn secrets_equal(a: &HybridSecret, b: &HybridSecret) -> bool {
    ct::eq(a.as_bytes(), b.as_bytes())
}
