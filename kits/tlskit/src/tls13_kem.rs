//! ML-KEM key exchange for the TLS 1.3 engines: the pure groups and the hybrids (private module, `docs/notes/tls-mlkem.md`).
//!
//! Sources: `draft-ietf-tls-mlkem-11` (an Internet-Draft, work in progress) for `MLKEM512`, `MLKEM768` and `MLKEM1024`;
//! RFC 10024 section 4 for `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`, with RFC 9954 section 3 for
//! the framework. The client's `key_exchange` is the encapsulation key (hybrid: concatenated with the ECDHE share), the
//! server's is the ciphertext (hybrid: concatenated with its ECDHE share), the shared secret is the KEM output (hybrid:
//! concatenated with the ECDHE secret) and takes the place of the (EC)DHE secret in the key schedule.
//!
//! The order inside a hybrid is the group's, not a convention: `X25519MLKEM768` puts the ML-KEM part first, the two
//! `secp` groups put the ECDHE part first (RFC 10024 4.1, 4.2, 4.3, section 5 gives the reason).

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::error::{Alert, Error, Result};
use crate::mlkem::{self, DecapsulationKey, EncapsulationKey, ParameterSet};
use crate::tls13::Ephemeral;
use crate::tls13_keys::Secret;
use crate::{ct, p256, p384, x25519};

/// Octets of seed an ML-KEM key pair is generated from (`d` then `z`, FIPS 203 Algorithm 16).
const SEED_LEN: usize = mlkem::SEED_LEN;

/// An ML-KEM group of the TLS 1.3 registry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KemGroup {
    MlKem512,
    MlKem768,
    MlKem1024,
    X25519MlKem768,
    SecP256r1MlKem768,
    SecP384r1MlKem1024,
}

/// The traditional half of a hybrid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Classical {
    X25519,
    P256,
    P384,
}

impl Classical {
    /// Length of the key share (RFC 9846 4.3.8.2: the uncompressed point, or the X25519 value).
    const fn share_len(self) -> usize {
        match self {
            Self::X25519 => 32,
            Self::P256 => 65,
            Self::P384 => 97,
        }
    }

    /// Length of the random octets a private key is made from.
    const fn secret_len(self) -> usize {
        match self {
            Self::X25519 | Self::P256 => 32,
            Self::P384 => 48,
        }
    }
}

impl KemGroup {
    pub(crate) const fn from_code_point(g: u16) -> Option<Self> {
        Some(match g {
            0x0200 => Self::MlKem512,
            0x0201 => Self::MlKem768,
            0x0202 => Self::MlKem1024,
            0x11EC => Self::X25519MlKem768,
            0x11EB => Self::SecP256r1MlKem768,
            0x11ED => Self::SecP384r1MlKem1024,
            _ => return None,
        })
    }

    const fn params(self) -> ParameterSet {
        match self {
            Self::MlKem512 => ParameterSet::MlKem512,
            Self::MlKem768 | Self::X25519MlKem768 | Self::SecP256r1MlKem768 => {
                ParameterSet::MlKem768
            }
            Self::MlKem1024 | Self::SecP384r1MlKem1024 => ParameterSet::MlKem1024,
        }
    }

    const fn classical(self) -> Option<Classical> {
        match self {
            Self::MlKem512 | Self::MlKem768 | Self::MlKem1024 => None,
            Self::X25519MlKem768 => Some(Classical::X25519),
            Self::SecP256r1MlKem768 => Some(Classical::P256),
            Self::SecP384r1MlKem1024 => Some(Classical::P384),
        }
    }

    /// Whether the traditional part comes first in a share and in the shared secret (RFC 10024 4.1 to 4.3).
    const fn classical_first(self) -> bool {
        matches!(self, Self::SecP256r1MlKem768 | Self::SecP384r1MlKem1024)
    }

    const fn classical_share_len(self) -> usize {
        match self.classical() {
            Some(c) => c.share_len(),
            None => 0,
        }
    }

    const fn classical_secret_len(self) -> usize {
        match self.classical() {
            Some(c) => c.secret_len(),
            None => 0,
        }
    }

    /// Length of the random octets one connection needs for this group: the traditional private key (if any), then
    /// the 64-octet ML-KEM seed `d || z`. A server uses the first 32 octets of the seed as the encapsulation message
    /// `m` and ignores the rest.
    pub(crate) const fn secret_len(self) -> usize {
        self.classical_secret_len() + SEED_LEN
    }

    /// Splits a `key_exchange` whose ML-KEM part has `kem_len` octets into (traditional part, ML-KEM part); `None`
    /// when the length is not exactly the group's.
    fn split(self, share: &[u8], kem_len: usize) -> Option<(Option<&[u8]>, &[u8])> {
        let c = self.classical_share_len();
        if share.len() != c + kem_len {
            return None;
        }
        Some(if c == 0 {
            (None, share)
        } else if self.classical_first() {
            (Some(&share[..c]), &share[c..])
        } else {
            (Some(&share[kem_len..]), &share[..kem_len])
        })
    }

    /// The group's concatenation of a traditional part and an ML-KEM part (shares and shared secrets alike).
    fn join(self, classical: Option<&[u8]>, kem: &[u8]) -> Vec<u8> {
        let mut v = Vec::with_capacity(classical.map_or(0, <[u8]>::len) + kem.len());
        match (classical, self.classical_first()) {
            (None, _) => v.extend_from_slice(kem),
            (Some(c), true) => {
                v.extend_from_slice(c);
                v.extend_from_slice(kem);
            }
            (Some(c), false) => {
                v.extend_from_slice(kem);
                v.extend_from_slice(c);
            }
        }
        v
    }
}

/// The [`Ephemeral`] of an ML-KEM group made from its drawn secret (which is wiped), for the engines that draw one
/// group at a time (DTLS 1.3).
pub(crate) fn ephemeral(group: u16, secret: Vec<u8>, server: bool) -> Result<Ephemeral> {
    let mut extra = crate::tls13::ExtraSecrets::default();
    extra.kem_secrets.push((group, secret));
    extra
        .into_ephemerals(server)?
        .pop()
        .map(|(_, e)| e)
        .ok_or(Error::Alert(Alert::InternalError))
}

/// Draws the random octets of [`KemGroup::secret_len`]: a valid traditional private key, then the ML-KEM seed.
pub(crate) fn draw_secret(rng: &mut dyn crate::tls::Random, group: KemGroup) -> Result<Vec<u8>> {
    use crate::tls::{RandomError, draw, draw_scalar};
    let mut v = alloc::vec![0u8; group.secret_len()];
    let c = group.classical_secret_len();
    let r = (|| -> Result<()> {
        match group.classical() {
            None => {}
            Some(Classical::X25519) => {
                let mut k = draw::<32>(rng)?;
                v[..c].copy_from_slice(&k);
                ct::zeroize(&mut k);
            }
            Some(Classical::P256) => {
                let mut k =
                    draw_scalar::<32>(rng, |b| p256::SecretKey::from_random_octets(b).is_ok())?;
                v[..c].copy_from_slice(&k);
                ct::zeroize(&mut k);
            }
            Some(Classical::P384) => {
                let mut k =
                    draw_scalar::<48>(rng, |b| p384::SecretKey::from_random_octets(b).is_ok())?;
                v[..c].copy_from_slice(&k);
                ct::zeroize(&mut k);
            }
        }
        rng.fill(&mut v[c..])
            .map_err(|RandomError| Error::Invalid("random source failed"))
    })();
    if let Err(e) = r {
        ct::zeroize(&mut v);
        return Err(e);
    }
    Ok(v)
}

/// The traditional private key of a hybrid, as an [`Ephemeral`] (never an ML-KEM variant).
fn classical_key(group: KemGroup, secret: &[u8]) -> Result<Option<Box<Ephemeral>>> {
    Ok(match group.classical() {
        None => None,
        Some(Classical::X25519) => {
            let s: [u8; 32] = secret
                .try_into()
                .map_err(|_| Error::Invalid("secret length"))?;
            Some(Box::new(Ephemeral::X25519(
                x25519::SecretKey::from_random_octets(s),
            )))
        }
        Some(Classical::P256) => {
            let s: [u8; 32] = secret
                .try_into()
                .map_err(|_| Error::Invalid("secret length"))?;
            Some(Box::new(Ephemeral::P256(
                p256::SecretKey::from_random_octets(&s)?,
            )))
        }
        Some(Classical::P384) => {
            let s: [u8; 48] = secret
                .try_into()
                .map_err(|_| Error::Invalid("secret length"))?;
            Some(Box::new(Ephemeral::P384(
                p384::SecretKey::from_random_octets(&s)?,
            )))
        }
    })
}

const fn illegal() -> Error {
    Error::Alert(Alert::IllegalParameter)
}

/// The client half: the decapsulation key (wiped when dropped) and, for a hybrid, the traditional private key.
pub(crate) struct KemClient {
    group: KemGroup,
    dk: DecapsulationKey,
    ek: Vec<u8>,
    classical: Option<Box<Ephemeral>>,
}

impl KemClient {
    /// Builds the key pair from [`KemGroup::secret_len`] octets.
    pub(crate) fn new(group: KemGroup, secret: &[u8]) -> Result<Self> {
        if secret.len() != group.secret_len() {
            return Err(Error::Invalid("ML-KEM group secret length"));
        }
        let c = group.classical_secret_len();
        let classical = classical_key(group, &secret[..c])?;
        let d: [u8; 32] = secret[c..c + 32].try_into().map_err(|_| illegal())?;
        let z: [u8; 32] = secret[c + 32..].try_into().map_err(|_| illegal())?;
        let (ek, dk) = mlkem::generate_from_seed(group.params(), &d, &z);
        Ok(Self {
            group,
            dk,
            ek: ek.as_bytes().to_vec(),
            classical,
        })
    }

    /// The client's `key_exchange`.
    pub(crate) fn public(&self) -> Vec<u8> {
        let c = self.classical.as_ref().map(|e| e.public());
        self.group.join(c.as_deref(), &self.ek)
    }

    /// The shared secret from the server's `key_exchange`. A share of the wrong length, and an invalid traditional
    /// part, are `illegal_parameter`; a decapsulation failure that is not a length error is `internal_error`
    /// (draft-ietf-tls-mlkem-11 section 4.2, RFC 10024 4.2).
    pub(crate) fn agree(&self, share: &[u8]) -> Result<Secret> {
        let (cl, kem) = self
            .group
            .split(share, self.group.params().ciphertext_len())
            .ok_or_else(illegal)?;
        let ss =
            mlkem::decapsulate(&self.dk, kem).map_err(|_| Error::Alert(Alert::InternalError))?;
        let cs = match (&self.classical, cl) {
            (Some(k), Some(peer)) => Some(k.agree(peer)?),
            _ => None,
        };
        Ok(combine(self.group, cs.as_ref(), ss.as_bytes()))
    }
}

/// The server half: the encapsulation message `m` (wiped when dropped) and, for a hybrid, the traditional private key.
pub(crate) struct KemServer {
    group: KemGroup,
    m: [u8; 32],
    classical: Option<Box<Ephemeral>>,
}

impl KemServer {
    /// Builds the server half from [`KemGroup::secret_len`] octets (the first 32 of the seed are `m`).
    pub(crate) fn new(group: KemGroup, secret: &[u8]) -> Result<Self> {
        if secret.len() != group.secret_len() {
            return Err(Error::Invalid("ML-KEM group secret length"));
        }
        let c = group.classical_secret_len();
        let classical = classical_key(group, &secret[..c])?;
        let m: [u8; 32] = secret[c..c + 32].try_into().map_err(|_| illegal())?;
        Ok(Self {
            group,
            m,
            classical,
        })
    }

    /// Answers the client's `key_exchange`: the server's `key_exchange` and the shared secret. The encapsulation key
    /// goes through the FIPS 203 section 7.2 check (`illegal_parameter` when it fails), the traditional part through
    /// the validation of RFC 9846 4.3.8.2 and 7.4.2 (RFC 10024 4.2).
    pub(crate) fn respond(&self, client_share: &[u8]) -> Result<(Vec<u8>, Secret)> {
        let (cl, ek) = self
            .group
            .split(client_share, self.group.params().encapsulation_key_len())
            .ok_or_else(illegal)?;
        let ek = EncapsulationKey::from_bytes(self.group.params(), ek).map_err(|_| illegal())?;
        let classical = match (&self.classical, cl) {
            (Some(k), Some(peer)) => Some((k.public(), k.agree(peer)?)),
            _ => None,
        };
        let (ct, ss) = mlkem::encapsulate_with_message(&ek, &self.m);
        let share = self
            .group
            .join(classical.as_ref().map(|(p, _)| p.as_slice()), &ct);
        let secret = combine(
            self.group,
            classical.as_ref().map(|(_, s)| s),
            ss.as_bytes(),
        );
        Ok((share, secret))
    }
}

impl Drop for KemServer {
    fn drop(&mut self) {
        ct::zeroize(&mut self.m);
    }
}

/// The shared secret of the group: the KEM output alone, or joined with the traditional secret in the group's order.
fn combine(group: KemGroup, classical: Option<&Secret>, kem: &[u8]) -> Secret {
    let mut v = group.join(classical.map(Secret::as_bytes), kem);
    let s = Secret::from_slice(&v);
    ct::zeroize(&mut v);
    s
}
