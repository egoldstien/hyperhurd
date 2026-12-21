//! Finite-field Diffie-Hellman over an arbitrary group `(p, g, q)`: the group type behind the named groups of
//! [`crate::modp`], the RFC 7919 groups of [`crate::ffdhe`] (via `From`) and the groups an SSH server sends in group
//! exchange (RFC 4419).
//!
//! The owner's rule (2026-12-16) is that this crate implements what protocols use and leaves refusals to the policy
//! layer, so a [`Group`] accepts any odd `p`, any `g` in `[2, p - 2]` and, when given, any `q` that divides `p - 1`.
//! What it checks is structure, and what it offers is the stronger checks a caller may want:
//!
//! * [`Group::validate`]: `g` has order `q` (`g^q = 1 mod p`, RFC 6955 5, SP 800-56A 5.5.1.1).
//! * [`Group::validate_strong`]: `p` and `q` are probably prime by Miller-Rabin and `q` divides `p - 1` (RFC 6955
//!   5.3 steps 1 to 3), which is what a client does with a group a server has just sent it (RFC 4419 3).
//!
//! # Peer values
//!
//! [`PublicKey::from_bytes`] applies [`Group::default_peer_check`]: the value is the length of `p` and in the open
//! interval `1 < y < p - 1` (RFC 9846 4.3.8.1, RFC 8268 4, RFC 6989 2.1, SP 800-56A 5.6.2.3.2 with `2 <= y <= p - 2`),
//! and, for a group whose `q` is known and is **not** `(p - 1) / 2` (the RFC 5114 groups), also in the subgroup,
//! `y^q = 1 mod p` (RFC 6989 2.2, SP 800-56A 5.6.2.3.1). [`PeerCheck`] changes each part: a value of any length (an
//! SSH `mpint` or a TLS 1.2 `dh_Ys` drops leading zeros), the closed interval `[1, p - 1]` that RFC 4419 3 prints (RFC
//! 8268 4 says it was a mistake), and the subgroup check on or off.
//!
//! [`agree_confined`] adds the check RFC 4419 3 asks of the shared secret, `1 < K < p - 1`.
//!
//! # Private keys and timing
//!
//! A private exponent of `N` bits is built from caller-supplied random octets by testing candidates (SP 800-56A
//! 5.6.1.1.4): the octets are masked to `N` bits, a candidate `c` above `min(2^N, q) - 2` is refused (draw again), and
//! `x = c + 1`, so `x` is in `[1, min(2^N, q) - 1]`. `N` is the width of `q` unless [`Group::with_exponent_bits`]
//! sets a shorter one (RFC 7919 5.2 and RFC 3526 8 give sizes); for a group without `q` the bound is `p - 1`. The
//! comparison with the bound is a fixed-width compare without early exit; only whether a candidate was refused is
//! visible. The exponentiation is `Uint::mod_exp_secret_octets` of [`crate::bignum`]: the same fixed windows and masked
//! table selects as RSA, with the ladder length set by `N` (public). The shared secret is produced as a fixed-width
//! block and never becomes a trimmed integer; [`SharedSecret::trimmed`] is the one place that drops leading zeros,
//! because SSH and TLS 1.2 require it, and it is documented as such.
//!
//! `docs/notes/secret-flow.md` has the review of what is secret here and what is public.
//!
//! <!-- example: dh rfc5114 1024 -->
//! # Example
//!
//! Diffie-Hellman in the group of RFC 5114 section 2.1 (1024-bit prime, 160-bit subgroup), with the test data of RFC 5114
//! appendix A.1: both sides' public values and the shared secret `Z`, whose leading zeros are kept. The library takes a
//! candidate `c` and uses `x = c + 1` (SP 800-56A section 5.6.1.1.4), so the RFC's `x` is passed as `x - 1`.
//!
//! ```
//! use cryptokit::dh::{PublicKey, SecretKey, agree};
//! use cryptokit::modp::NamedGroup;
//! # fn hex(s: &str) -> Vec<u8> {
//! #     let digits: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
//! #     digits
//! #         .chunks(2)
//! #         .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
//! #         .collect()
//! # }
//!
//! let group = NamedGroup::Rfc5114_1024_160.group();
//! let candidate = |x: &str| {
//!     let mut c = hex(x);
//!     *c.last_mut().unwrap() -= 1; // the RFC's x ends in a non-zero octet here
//!     c
//! };
//!
//! let alice = SecretKey::from_random_octets(&group, &candidate("B9A3B3AE8FEFC1A2930496507086F8455D48943E")).unwrap();
//! let bob = SecretKey::from_random_octets(&group, &candidate("9392C9F9EB6A7A6A9022F7D83E7223C6835BBDDA")).unwrap();
//! let alice_public = hex("2a853b3d92197501b9015b2deb3ed84f5e021dcc3e52f109d3273d2b7521281cbabe0e76ff5727fa8acce269\
//! 56ba9a1fca26f20228d8693feb10841d84a7360054ece5a7f5b7a61ad3dfb3c60d2e43106d8727da37df9cce\
//! 95b478755d06bcea8f9d45965f75a5f3d1df3701165fc9e50c4279ceb07f989540ae96d5d88ed776");
//! let bob_public = hex("717a6cb053371ff4a3b932941c1e5663f861a1d6ad34ae66576dfb98f6c6cbf9ddd5a56c7833f6bcfdff0955\
//! 82ad868e440e8d09fd769e3ceccdc3d3b1e4cfa057776caaf9739b6a9fee8e7411f8d6dac09d6a4edb46cc2b\
//! 5d5203090eae6126311e53fd2c14b574e6a3109a3da1be41bdceaa186f5ce06716a2b6a07b3c33fe");
//! assert_eq!(alice.public_key().as_bytes(), &alice_public[..]);
//! assert_eq!(bob.public_key().as_bytes(), &bob_public[..]);
//!
//! // A peer value is validated when it is parsed: range, and for this group the subgroup check of RFC 6989.
//! let shared_a = agree(&alice, &PublicKey::from_bytes(&group, &bob_public).unwrap()).unwrap();
//! let shared_b = agree(&bob, &PublicKey::from_bytes(&group, &alice_public).unwrap()).unwrap();
//! let z = hex("5c804f454d30d9c4df85271f93528c91df6b48ab5f80b3b59caac1b28f8acba9cd3e39f3cb614525d9521d2e\
//! 644c53b807b810f340062f257d7d6fbfe8d5e8f072e9b6e9afda9413eafb2e8b0699b1fb5a0caceddeaead7e\
//! 9cfbb36ae2b420835bd83a19fb0b5e96bf8fa4d09e345525167ecd9155416f46f408ed31b63c6e6d");
//! assert_eq!(shared_a.as_bytes(), &z[..]);
//! assert_eq!(shared_b.as_bytes(), &z[..]);
//! ```

use crate::bignum::{Uint, private_candidate};
use crate::ct::{self, Secret};
use crate::error::{Error, Result};
use alloc::vec::Vec;

/// A finite-field Diffie-Hellman group: a prime `p`, a generator `g` and, when known, the prime order `q` of the
/// subgroup `g` generates. Public data; cloning it copies the three numbers.
#[derive(Clone, PartialEq, Eq)]
pub struct Group {
    p: Uint,
    g: Uint,
    q: Option<Uint>,
    p_len: usize,
    exp_bits: usize,
}

impl core::fmt::Debug for Group {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("dh::Group")
            .field("p_bits", &self.p.bits())
            .field("q_bits", &self.q.as_ref().map(Uint::bits))
            .field("exponent_bits", &self.exp_bits)
            .finish_non_exhaustive()
    }
}

impl Group {
    /// A group from big-endian `p`, `g` and, when known, `q`. Structure only: `p` odd and above 4, `2 <= g <= p - 2`,
    /// and `q` (if given) at least 2 and a divisor of `p - 1`. Whether `p` and `q` are prime and `g` has order `q` are
    /// [`Group::validate_strong`] and [`Group::validate`].
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a rule above that is broken, [`Error::TooLong`] for a number beyond the working size of
    /// [`crate::bignum`].
    pub fn new(p: &[u8], g: &[u8], q: Option<&[u8]>) -> Result<Self> {
        let q = q.map(Uint::from_be_bytes).transpose()?;
        Self::from_uints(Uint::from_be_bytes(p)?, Uint::from_be_bytes(g)?, q)
    }

    /// A group whose `p` is declared a safe prime: `q = (p - 1) / 2` (RFC 4419 3). The declaration is not checked
    /// here; [`Group::validate_strong`] tests it.
    ///
    /// # Errors
    ///
    /// As [`Group::new`].
    pub fn safe_prime(p: &[u8], g: &[u8]) -> Result<Self> {
        let p = Uint::from_be_bytes(p)?;
        if p.bits() < 3 {
            return Err(Error::Invalid("dh modulus below 5"));
        }
        let q = p.sub(&Uint::one())?.shr(1);
        Self::from_uints(p, Uint::from_be_bytes(g)?, Some(q))
    }

    pub(crate) fn from_uints(p: Uint, g: Uint, q: Option<Uint>) -> Result<Self> {
        if p.bits() < 3 || !p.is_odd() {
            return Err(Error::Invalid("dh modulus is even or below 5"));
        }
        let p_minus_1 = p.sub(&Uint::one())?;
        if g < Uint::from_u64(2) || g >= p_minus_1 {
            return Err(Error::Invalid("dh generator outside [2, p - 2]"));
        }
        if let Some(q) = &q {
            if q < &Uint::from_u64(2) || q > &p_minus_1 || !p_minus_1.rem(q)?.is_zero() {
                return Err(Error::Invalid("dh subgroup order does not divide p - 1"));
            }
        }
        let p_len = p.bits().div_ceil(8);
        let exp_bits = q.as_ref().map_or(p.bits() - 1, Uint::bits);
        Ok(Self {
            p,
            g,
            q,
            p_len,
            exp_bits,
        })
    }

    /// This group with a private exponent of `bits` bits (see the module documentation): at least 1 and at most the
    /// width of `q`, or `bits(p) - 1` without `q`.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] outside that range.
    pub fn with_exponent_bits(mut self, bits: usize) -> Result<Self> {
        if bits == 0 || bits > self.max_exponent_bits() {
            return Err(Error::Invalid("dh exponent width outside [1, bits(q)]"));
        }
        self.exp_bits = bits;
        Ok(self)
    }

    fn max_exponent_bits(&self) -> usize {
        self.q.as_ref().map_or(self.p.bits() - 1, Uint::bits)
    }

    /// The upper bound `x` stays below: `q`, or `p - 1` when `q` is unknown.
    fn bound(&self) -> Uint {
        self.q
            .clone()
            .unwrap_or_else(|| self.p.sub(&Uint::one()).expect("p exceeds one"))
    }

    /// The width of `p` in octets: the length of every public value and of the shared secret.
    #[must_use]
    pub const fn prime_len(&self) -> usize {
        self.p_len
    }

    /// The width of `p` in bits.
    #[must_use]
    pub fn prime_bits(&self) -> usize {
        self.p.bits()
    }

    /// The width of `q` in bits, when `q` is known.
    #[must_use]
    pub fn subgroup_bits(&self) -> Option<usize> {
        self.q.as_ref().map(Uint::bits)
    }

    /// The private exponent width in bits.
    #[must_use]
    pub const fn exponent_bits(&self) -> usize {
        self.exp_bits
    }

    /// The octets of random input [`SecretKey::from_random_octets`] takes.
    #[must_use]
    pub const fn exponent_len(&self) -> usize {
        self.exp_bits.div_ceil(8)
    }

    /// `p` as big-endian octets of [`Group::prime_len`].
    ///
    /// # Panics
    ///
    /// Never: `p` fits its own length.
    #[must_use]
    pub fn p_be(&self) -> Vec<u8> {
        self.p
            .to_be_bytes_padded(self.p_len)
            .expect("p fits its own length")
    }

    /// `g` as big-endian octets, without leading zeros.
    #[must_use]
    pub fn g_be(&self) -> Vec<u8> {
        self.g.to_be_bytes()
    }

    /// `q` as big-endian octets, without leading zeros, when known.
    #[must_use]
    pub fn q_be(&self) -> Option<Vec<u8>> {
        self.q.as_ref().map(Uint::to_be_bytes)
    }

    /// Whether `q` is known and `p = 2q + 1`: the safe-prime shape, where `y^q = 1` is the same as `y` being a
    /// quadratic residue and where a range check alone leaves one bit of the exponent exposed (RFC 6989 2.1).
    #[must_use]
    pub fn is_safe_prime_shape(&self) -> bool {
        self.q.as_ref().is_some_and(|q| {
            q.shl(1)
                .and_then(|d| d.add(&Uint::one()))
                .is_ok_and(|v| v == self.p)
        })
    }

    /// Whether `q` is known and `(p - 1) / q` is not 2: the groups of RFC 5114, where a public value outside the
    /// subgroup leaks the exponent modulo a small factor when a private value is reused (RFC 6989 2.2).
    #[must_use]
    pub fn has_small_subgroup(&self) -> bool {
        self.q.is_some() && !self.is_safe_prime_shape()
    }

    /// The check [`PublicKey::from_bytes`] applies to this group: the exact length of `p`, the open interval, and the
    /// subgroup check exactly when [`Group::has_small_subgroup`].
    #[must_use]
    pub fn default_peer_check(&self) -> PeerCheck {
        PeerCheck {
            exact_length: true,
            range: PeerRange::Open,
            subgroup: self.has_small_subgroup(),
        }
    }

    /// `g` has order `q`: `g^q = 1 mod p` (and `g` is neither 1 nor `p - 1`, which [`Group::new`] enforced). Without
    /// `q` there is nothing to check and this succeeds.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the order of `g` is not `q`.
    pub fn validate(&self) -> Result<()> {
        if let Some(q) = &self.q {
            if !self.g.mod_exp(q, &self.p)?.is_one() {
                return Err(Error::Invalid("dh generator does not have order q"));
            }
        }
        Ok(())
    }

    /// [`Group::validate`] plus a Miller-Rabin test of `p` and, if known, `q` with `rounds` rounds each
    /// ([`Uint::is_probable_prime`]). **The bases are a fixed public sequence** (the primes 2, 3, 5, ... and then a stream
    /// seeded by the number), so this proves nothing against a group *built* to pass them: a composite strong
    /// pseudoprime to those bases is accepted, and more rounds do not help (see [`Uint::is_probable_prime`] for the
    /// worked example). Use it for a published group or one you made. For a group a stranger sent, use
    /// [`Group::validate_strong_random`], whose bases come from your randomness source. Variable time and slow for large
    /// `p` (seconds at 8192 bits): this is what RFC 6955 5.3 steps 1 to 3 ask a verifier to do with unknown parameters.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] naming the first failed test.
    pub fn validate_strong(&self, rounds: usize) -> Result<()> {
        if !self.p.is_probable_prime(rounds) {
            return Err(Error::Invalid("dh p is not prime"));
        }
        if let Some(q) = &self.q {
            if !q.is_probable_prime(rounds) {
                return Err(Error::Invalid("dh q is not prime"));
            }
        }
        self.validate()
    }

    /// [`Group::validate_strong`] with Miller-Rabin bases drawn from `rng` ([`Uint::is_probable_prime_random`], FIPS 186-5
    /// B.3.1): the form for a group a stranger sent. The deterministic [`Group::validate_strong`] uses a fixed public
    /// sequence of bases, which a composite can be built to pass; here the sender cannot predict the bases, so a
    /// composite passes with probability at most `4^-rounds`. Variable time.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] naming the first failed test, or `"random source failed"`.
    pub fn validate_strong_random(
        &self,
        rounds: usize,
        rng: &mut dyn crate::random::Random,
    ) -> Result<()> {
        let prime = |n: &Uint, what: &'static str, rng: &mut dyn crate::random::Random| match n
            .is_probable_prime_random(rounds, rng)
        {
            Ok(true) => Ok(()),
            Ok(false) => Err(Error::Invalid(what)),
            Err(_) => Err(Error::Invalid("random source failed")),
        };
        prime(&self.p, "dh p is not prime", rng)?;
        if let Some(q) = &self.q {
            prime(q, "dh q is not prime", rng)?;
        }
        self.validate()
    }

    /// Whether `policy` lets this group be used: [`crate::policy::Alg::Ffdh`] allowed and the prime at least
    /// `ffdh_min_prime_bits`.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`].
    pub fn check_under_policy(&self, policy: &crate::policy::Policy) -> Result<()> {
        policy.check_alg(crate::policy::Alg::Ffdh)?;
        policy.check_ffdh_prime(self.p.bits())
    }

    fn same_as(&self, other: &Self) -> bool {
        self.p == other.p && self.g == other.g
    }

    /// Whether the FIPS mode may use this group: the safe-prime groups of SP 800-56A appendix D (the RFC 7919 groups
    /// and MODP-2048 to MODP-8192 of RFC 3526), with `g = 2`.
    #[cfg(feature = "fips-mode")]
    fn is_fips_approved(&self) -> bool {
        use crate::modp::NamedGroup;
        if self.g != Uint::from_u64(2) {
            return false;
        }
        let p = self.p_be();
        crate::ffdhe::Group::ALL.iter().any(|f| f.prime_be() == p)
            || [
                NamedGroup::Modp2048,
                NamedGroup::Modp3072,
                NamedGroup::Modp4096,
                NamedGroup::Modp6144,
                NamedGroup::Modp8192,
            ]
            .iter()
            .any(|n| n.prime_be() == p)
    }
}

impl From<crate::ffdhe::Group> for Group {
    /// An RFC 7919 group as a generic one: `g = 2`, `q = (p - 1) / 2`, the private exponent width of RFC 7919 5.2
    /// ([`crate::ffdhe::Group::min_exponent_bits`]).
    fn from(group: crate::ffdhe::Group) -> Self {
        let mut out =
            Self::safe_prime(&group.prime_be(), &[2]).expect("the RFC 7919 primes are valid");
        out.exp_bits = group.min_exponent_bits();
        out
    }
}

/// How the interval of a peer's value is bounded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerRange {
    /// `1 < y < p - 1`: RFC 9846 4.3.8.1, RFC 8268 4, RFC 6989 2.1; SP 800-56A 5.6.2.3.2 (`2 <= y <= p - 2`).
    Open,
    /// `1 <= y <= p - 1`: the interval RFC 4419 3 prints, which RFC 8268 4 calls an error in the same text of RFC 4253
    /// (it lets a peer force the two-element subgroup).
    Closed,
}

/// What [`PublicKey::from_bytes_with`] checks about a peer's value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct PeerCheck {
    /// The value is exactly [`Group::prime_len`] octets (TLS 1.3, IKE). Off: any length up to the working size, leading
    /// zeros allowed (an SSH `mpint`, a TLS 1.2 `dh_Ys`).
    pub exact_length: bool,
    /// The interval.
    pub range: PeerRange,
    /// Also `y^q = 1 mod p`. Ignored when the group has no `q`.
    pub subgroup: bool,
}

impl PeerCheck {
    /// Exact length, open interval, subgroup check as given.
    #[must_use]
    pub const fn new(range: PeerRange, exact_length: bool, subgroup: bool) -> Self {
        Self {
            exact_length,
            range,
            subgroup,
        }
    }
}

/// An ephemeral private exponent. Redacted by `Debug` and overwritten when dropped.
pub struct SecretKey {
    group: Group,
    x: Secret<Vec<u8>>,
}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DH SecretKey(..)")
    }
}

impl SecretKey {
    /// Takes the exponent from `octets` supplied by the caller (this crate has no randomness source): exactly
    /// [`Group::exponent_len`] octets from a cryptographically secure source. The bits above
    /// [`Group::exponent_bits`] are cleared and the candidate is tested as in the module documentation.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] or [`Error::TooLong`] when `octets` is not [`Group::exponent_len`] long;
    /// [`Error::Invalid`] when the candidate is above `min(2^N, q) - 2`: **draw fresh octets and call again** (the
    /// refusal probability is under one half). Never retry with the same octets.
    pub fn from_random_octets(group: &Group, octets: &[u8]) -> Result<Self> {
        #[cfg(feature = "fips-mode")]
        {
            crate::fips::restrict(
                group.is_fips_approved(),
                "FIPS mode: finite-field DH only in the safe-prime groups of SP 800-56A appendix D",
            )?;
            crate::fips::require(crate::fips::needs::FFDH)?;
        }
        let key = Self::from_random_octets_unchecked(group, octets)?;
        #[cfg(feature = "fips-mode")]
        if crate::fips::is_enabled() {
            crate::fips::pairwise(crate::selftest::Test::Ffdh, key.pairwise_consistent())?;
        }
        Ok(key)
    }

    /// [`SecretKey::from_random_octets`] without the gate of the FIPS mode.
    pub(crate) fn from_random_octets_unchecked(group: &Group, octets: &[u8]) -> Result<Self> {
        let len = group.exponent_len();
        if octets.len() < len {
            return Err(Error::Truncated);
        }
        if octets.len() > len {
            return Err(Error::TooLong("dh exponent"));
        }
        let mut c = Secret::new(octets.to_vec());
        private_candidate(&mut c, group.exp_bits, &group.bound())?;
        Ok(Self {
            group: group.clone(),
            x: c,
        })
    }

    /// [`SecretKey::from_random_octets`] after the rules of `policy`: [`crate::policy::Alg::Ffdh`] allowed and the
    /// prime of `group` at least `ffdh_min_prime_bits`.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`SecretKey::from_random_octets`].
    pub fn from_random_octets_under_policy(
        group: &Group,
        octets: &[u8],
        policy: &crate::policy::Policy,
    ) -> Result<Self> {
        group.check_under_policy(policy)?;
        Self::from_random_octets(group, octets)
    }

    /// The group this key belongs to.
    #[must_use]
    pub const fn group(&self) -> &Group {
        &self.group
    }

    /// The public value `g^x mod p`, left-padded with zeros to [`Group::prime_len`] octets.
    ///
    /// # Panics
    ///
    /// Never for a key made by [`SecretKey::from_random_octets`]: `g` is below `p` and the exponent width is below
    /// the modulus width.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        #[cfg(feature = "fips-mode")]
        crate::fips::assert(crate::fips::needs::FFDH);
        self.public_key_unchecked()
    }

    /// The pair-wise consistency test of a new key: it and a fixed key agree on the same secret.
    #[cfg(feature = "fips-mode")]
    fn pairwise_consistent(&self) -> bool {
        let fixed = alloc::vec![0x5a; self.group.exponent_len()];
        Self::from_random_octets_unchecked(&self.group, &fixed).is_ok_and(|other| {
            match (
                agree_unchecked(self, &other.public_key_unchecked()),
                agree_unchecked(&other, &self.public_key_unchecked()),
            ) {
                (Ok(x), Ok(y)) => ct::eq(x.as_bytes(), y.as_bytes()),
                _ => false,
            }
        })
    }

    /// [`SecretKey::public_key`] without the gate of the FIPS mode.
    pub(crate) fn public_key_unchecked(&self) -> PublicKey {
        let y = self
            .group
            .g
            .mod_exp_secret_octets(&self.x, self.group.exp_bits, &self.group.p)
            .expect("g < p and the exponent width is below the modulus width");
        let bytes = y
            .to_be_bytes_padded(self.group.p_len)
            .expect("a residue fits the prime length");
        PublicKey {
            group: self.group.clone(),
            y: bytes,
        }
    }
}

/// A validated public value, stored at [`Group::prime_len`] octets.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PublicKey {
    group: Group,
    y: Vec<u8>,
}

impl PublicKey {
    /// Parses and validates a peer's value with [`Group::default_peer_check`].
    ///
    /// # Errors
    ///
    /// As [`PublicKey::from_bytes_with`].
    pub fn from_bytes(group: &Group, bytes: &[u8]) -> Result<Self> {
        Self::from_bytes_with(group, bytes, &group.default_peer_check())
    }

    /// Parses and validates a peer's value as `check` says.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] or [`Error::TooLong`] for a wrong length under `exact_length`; [`Error::Invalid`] for a
    /// value outside the interval or, when asked, outside the subgroup.
    pub fn from_bytes_with(group: &Group, bytes: &[u8], check: &PeerCheck) -> Result<Self> {
        if check.exact_length {
            if bytes.len() < group.p_len {
                return Err(Error::Truncated);
            }
            if bytes.len() > group.p_len {
                return Err(Error::TooLong("dh public value"));
            }
        }
        let y = Uint::from_be_bytes(bytes)?;
        let p_minus_1 = group.p.sub(&Uint::one())?;
        match check.range {
            PeerRange::Open => {
                if y.is_zero() || y.is_one() {
                    return Err(Error::Invalid("dh public value is 0 or 1"));
                }
                if y >= p_minus_1 {
                    return Err(Error::Invalid("dh public value is p - 1 or larger"));
                }
            }
            PeerRange::Closed => {
                if y.is_zero() {
                    return Err(Error::Invalid("dh public value is 0"));
                }
                if y > p_minus_1 {
                    return Err(Error::Invalid("dh public value is above p - 1"));
                }
            }
        }
        if check.subgroup {
            if let Some(q) = &group.q {
                if !y.mod_exp(q, &group.p)?.is_one() {
                    return Err(Error::Invalid(
                        "dh public value is not in the subgroup of order q",
                    ));
                }
            }
        }
        Ok(Self {
            group: group.clone(),
            y: y.to_be_bytes_padded(group.p_len)?,
        })
    }

    /// [`PublicKey::from_bytes`] after the rules of `policy`; see [`SecretKey::from_random_octets_under_policy`].
    ///
    /// # Errors
    ///
    /// [`Error::Policy`] for a refusal; otherwise as [`PublicKey::from_bytes`].
    pub fn from_bytes_under_policy(
        group: &Group,
        bytes: &[u8],
        policy: &crate::policy::Policy,
    ) -> Result<Self> {
        group.check_under_policy(policy)?;
        Self::from_bytes(group, bytes)
    }

    /// The group this value is in.
    #[must_use]
    pub const fn group(&self) -> &Group {
        &self.group
    }

    /// The value, big-endian and left-padded with zeros to [`Group::prime_len`] octets (TLS 1.3, IKE).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.y
    }

    /// The value without leading zero octets (SSH `mpint` before its sign octet, TLS 1.2 `dh_Ys`). Public data.
    #[must_use]
    pub fn trimmed(&self) -> &[u8] {
        let first = self.y.iter().position(|b| *b != 0).unwrap_or(self.y.len());
        &self.y[first..]
    }
}

/// The shared secret `Z`: [`Group::prime_len`] octets, leading zeros kept. Redacted by `Debug` and overwritten when
/// dropped.
pub struct SharedSecret(Secret<Vec<u8>>);

impl SharedSecret {
    /// The secret octets at the length of `p`, leading zeros kept (TLS 1.3, IKE).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// The secret without its leading zero octets, as SSH (as an `mpint`, RFC 4251 5) and TLS 1.2 (RFC 5246 8.1.2)
    /// need it. The number of octets dropped depends on the secret: this is the one place the length of `Z` is
    /// revealed, and a protocol that cannot keep it from a timing observer should use [`SharedSecret::as_bytes`].
    #[must_use]
    pub fn trimmed(&self) -> &[u8] {
        let first = self.0.iter().position(|b| *b != 0).unwrap_or(self.0.len());
        &self.0[first..]
    }
}

impl core::fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DH SharedSecret(..)")
    }
}

/// `Z = Y^x mod p` for a validated peer value.
///
/// # Errors
///
/// [`Error::Invalid`] when the key and the peer value are in different groups.
pub fn agree(secret: &SecretKey, peer: &PublicKey) -> Result<SharedSecret> {
    #[cfg(feature = "fips-mode")]
    crate::fips::require(crate::fips::needs::FFDH)?;
    agree_unchecked(secret, peer)
}

/// [`agree`] without the gate of the FIPS mode.
pub(crate) fn agree_unchecked(secret: &SecretKey, peer: &PublicKey) -> Result<SharedSecret> {
    if !secret.group.same_as(&peer.group) {
        return Err(Error::Invalid("dh groups differ"));
    }
    let g = &secret.group;
    let y = Uint::from_be_bytes(&peer.y)?;
    let z = y.mod_exp_secret_block_octets(&secret.x, g.exp_bits, &g.p)?;
    Ok(SharedSecret(z))
}

/// [`agree`], then the confinement check of RFC 4419 3: the secret is refused when it is 1 or `p - 1`. Both
/// comparisons run whatever the first gives; only the refusal is visible.
///
/// # Errors
///
/// [`Error::Invalid`] for a degenerate secret or for different groups.
pub fn agree_confined(secret: &SecretKey, peer: &PublicKey) -> Result<SharedSecret> {
    let z = agree(secret, peer)?;
    let len = secret.group.p_len;
    let one = Uint::one().to_be_bytes_padded(len)?;
    let minus_one = secret.group.p.sub(&Uint::one())?.to_be_bytes_padded(len)?;
    if ct::eq(z.as_bytes(), &one) | ct::eq(z.as_bytes(), &minus_one) {
        return Err(Error::Invalid("dh shared secret is 1 or p - 1"));
    }
    Ok(z)
}

/// The SSH group-exchange size rules of RFC 4419 3 as they apply to a group, without any wire format.
pub mod gex {
    use super::Group;
    use crate::error::{Error, Result};

    /// RFC 8270 3: the smallest `min` a client should send and the group size it should at least ask for.
    pub const RECOMMENDED_MIN_BITS: usize = 2048;
    /// RFC 4419 3 paragraph 9: the recommended `max`.
    pub const RECOMMENDED_MAX_BITS: usize = 8192;

    /// The three sizes of `SSH_MSG_KEX_DH_GEX_REQUEST` are consistent: `min <= n <= max` (RFC 4419 3 step 1).
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when they are not.
    pub const fn check_request(min: u32, n: u32, max: u32) -> Result<()> {
        if min <= n && n <= max {
            Ok(())
        } else {
            Err(Error::Invalid("dh group exchange needs min <= n <= max"))
        }
    }

    /// Whether `group`, as the server sent it, is acceptable for a request `min`, `max`: the prime has between `min`
    /// and `max` bits (RFC 4419 3 "min is the minimal size of p in bits that is acceptable to the client ... max is the
    /// maximal"). Whether it is a safe prime is [`Group::validate_strong`]; this is only the size rule.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when the size is out of the range.
    pub fn check_reply(group: &Group, min: u32, max: u32) -> Result<()> {
        let bits = group.prime_bits();
        if bits < min as usize || bits > max as usize {
            return Err(Error::Invalid(
                "dh group exchange reply outside the requested size range",
            ));
        }
        Ok(())
    }

    /// Which of a server's groups (by prime width in bits, in any order) answers a request for `n` bits (RFC 4419 3,
    /// "the smallest group it knows that is larger than the size the client requested ... otherwise the largest"),
    /// limited to the `min` to `max` range the client gave. Returns an index into `sizes`.
    #[must_use]
    pub fn select(sizes: &[usize], min: u32, n: u32, max: u32) -> Option<usize> {
        let in_range = |s: &usize| *s >= min as usize && *s <= max as usize;
        sizes
            .iter()
            .enumerate()
            .filter(|(_, s)| in_range(s) && **s >= n as usize)
            .min_by_key(|(_, s)| **s)
            .or_else(|| {
                sizes
                    .iter()
                    .enumerate()
                    .filter(|(_, s)| in_range(s))
                    .max_by_key(|(_, s)| **s)
            })
            .map(|(i, _)| i)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ct::observe;
    use crate::modp::NamedGroup;
    use crate::mont::trace;
    use alloc::vec;

    fn shapes(n: usize) -> Vec<Vec<u8>> {
        let mut out = vec![
            vec![0u8; n],
            vec![0xffu8; n],
            vec![0xaau8; n],
            vec![0x55u8; n],
        ];
        let mut one = vec![0u8; n];
        one[n - 1] = 1;
        out.push(one);
        let mut scatter = vec![0u8; n];
        for (i, b) in scatter.iter_mut().enumerate() {
            *b = u8::try_from(i * 37 % 251).unwrap();
        }
        out.push(scatter);
        out
    }

    /// The group of RFC 5114 2.1: a 160-bit exponent against a 1024-bit prime.
    fn group() -> Group {
        NamedGroup::Rfc5114_1024_160.group()
    }

    /// A key from octets that the candidate test accepts: the masked, bounded value of each shape (all ones is refused,
    /// so its top octet is cleared first).
    fn keys(group: &Group) -> Vec<SecretKey> {
        shapes(group.exponent_len())
            .into_iter()
            .map(|mut o| {
                if SecretKey::from_random_octets_unchecked(group, &o).is_err() {
                    o[0] = 0;
                }
                SecretKey::from_random_octets_unchecked(group, &o).unwrap()
            })
            .collect()
    }

    /// The exponentiation of the secret exponent performs the same sequence of Montgomery products and table selects for
    /// every exponent and every peer value: the public value and the shared secret, over exponents of every shape (zero,
    /// one, all ones, alternating bits, a scatter) against peers `2`, `p - 2` and a scatter, with the subgroup check off
    /// because only the work done with the exponent matters. The control is the public-exponent `mod_exp`.
    #[test]
    fn secret_exponentiation_performs_the_same_operations_for_every_exponent_and_peer() {
        let g = group();
        let p = g.p.clone();
        let enc = |u: &Uint| u.to_be_bytes_padded(g.p_len).unwrap();
        let off = PeerCheck::new(PeerRange::Open, true, false);
        let peers: Vec<PublicKey> = [
            Uint::from_u64(2),
            p.sub(&Uint::from_u64(2)).unwrap(),
            Uint::from_u64(0xdead_beef_0bad_cafe).shl(900).unwrap(),
        ]
        .iter()
        .map(|u| PublicKey::from_bytes_with(&g, &enc(u), &off).unwrap())
        .collect();
        let keys = keys(&g);
        let (ref_pub, _) = trace::of(|| keys[0].public_key_unchecked());
        let (ref_agree, _) = trace::of(|| agree_unchecked(&keys[0], &peers[0]).unwrap());
        assert!(
            ref_pub.0 > 100 && ref_agree.0 > 100,
            "the trace must see the ladder"
        );
        // the ladder walks the exponent width (160 bits), not the width of p (1024)
        let (full, _) = trace::of(|| {
            Uint::from_u64(2)
                .mod_exp_secret(&Uint::from_u64(3), &p)
                .unwrap()
        });
        assert!(ref_pub.0 * 2 < full.0, "{ref_pub:?} against {full:?}");
        for k in &keys {
            let (t, _) = trace::of(|| k.public_key_unchecked());
            assert_eq!(t, ref_pub, "public_key");
            for q in &peers {
                let (t, _) = trace::of(|| agree_unchecked(k, q).unwrap());
                assert_eq!(t, ref_agree, "agree");
            }
        }
        let b = Uint::from_u64(3);
        let (lo, _) = trace::of(|| b.mod_exp(&Uint::from_u64(0x1_0001), &p).unwrap());
        let (hi, _) = trace::of(|| b.mod_exp(&Uint::from_u64(0xffff_ffff), &p).unwrap());
        assert_ne!(lo, hi, "control");
        // a shorter exponent width is shorter work, and equal for every key of that width
        let short = g.clone().with_exponent_bits(64).unwrap();
        let k8 = SecretKey::from_random_octets_unchecked(&short, &[0x12; 8]).unwrap();
        let (t8, _) = trace::of(|| k8.public_key_unchecked());
        assert!(t8.0 < ref_pub.0);
    }

    /// Every copy of the exponent and every intermediate is in a guard: the octets of a refused candidate, the key's own
    /// buffer, the ladder's guards in `public_key` and `agree` (the same ten as `Uint::mod_exp_secret`) and the shared
    /// secret.
    #[test]
    fn the_exponent_and_every_intermediate_are_wiped() {
        let g = group();
        // a refused candidate: its copy is wiped on the early return
        let before = observe::nonzero_drops();
        assert!(SecretKey::from_random_octets_unchecked(&g, &[0xff; 20]).is_err());
        assert_eq!(observe::nonzero_drops() - before, 1, "the candidate");
        // an accepted one keeps its buffer in the key, and wipes it when the key drops
        let before = observe::nonzero_drops();
        let key = SecretKey::from_random_octets_unchecked(&g, &[0x12; 20]).unwrap();
        assert_eq!(observe::nonzero_drops() - before, 0);
        let before = observe::nonzero_drops();
        let public = key.public_key_unchecked();
        // e, scratch, base, table, sel, acc, tmp, result, `to_mont`'s padded base, `window_table`'s product
        assert_eq!(observe::nonzero_drops() - before, 10, "public_key");
        let before = observe::nonzero_drops();
        let z = agree_unchecked(&key, &public).unwrap();
        assert_eq!(observe::nonzero_drops() - before, 10, "agree");
        let before = observe::nonzero_drops();
        drop(z);
        assert_eq!(observe::nonzero_drops() - before, 1, "the shared secret");
        let before = observe::nonzero_drops();
        drop(key);
        assert_eq!(observe::nonzero_drops() - before, 1, "the key");
    }
}
