//! The Digital Signature Algorithm over any `(p, q, g)`: signing with a caller-chosen nonce or deterministically
//! (RFC 6979), verification, raw and DER signatures, and the DNSSEC layouts of RFC 2536.
//!
//! **DSA is legacy and not a default feature** (`dsa`, in `full` only). FIPS 186-5 4 says it "may only be used to
//! verify previously generated digital signatures" and sends the specification to FIPS 186-4, which the `primarysource`
//! tools do not serve. So the algorithm here is built from the texts that were read: RFC 6979 2.4 (signature
//! generation), RFC 6955 5.2 and 5.3 (generation and the full verification algorithm for arbitrary parameters), RFC
//! 2536 3 and SP 800-131A Rev. 2 table 2 for the sizes. **Not built, because the text is not served:** DSA domain
//! parameter generation (FIPS 186-4 A.1) and its validation by the seed. Parameters are supplied by the caller,
//! checked as [`Parameters::new`] and [`Parameters::validate_strong`] say, and never generated here. A key pair is
//! made from caller-supplied random octets by the candidate-testing method of SP 800-56A 5.6.1.1.4 (the finite-field
//! key generation that FIPS 186-4 B.1.2 shares; B.1.2 itself was not read).
//!
//! # What is accepted
//!
//! The owner's rule (2026-12-16) is that parameter sizes are a policy matter. [`Parameters`] takes any `p` and `q`
//! that are odd, with `q | p - 1` and `g` of order `q`: 512-bit `p` with 160-bit `q` (RFC 2536 2: 512 to 1024 bits in
//! 64-bit steps), 1024/160, 2048/224, 2048/256, 3072/256 (SP 800-131A table 2), and the 1024/256 example of RFC 6955
//! appendix C. [`Parameters::validate_strong`] adds the Miller-Rabin tests RFC 6955 5.3 asks a verifier to make of
//! parameters it does not know. [`Policy`](crate::policy::Policy) says what a deployment accepts
//! ([`crate::policy::Policy::check_dsa_sign`], [`crate::policy::Policy::check_dsa_verify`]); `Policy::FIPS` refuses
//! signing outright and verifies from `(512, 160)`.
//!
//! # The digest
//!
//! Like `ecdsa`, the functions take the digest `H(M)`. The integer signed is `bits2int(H(M)) mod q`: the
//! leftmost `qlen` bits of the digest, or the digest zero-extended when it is shorter (RFC 6979 2.3.2, 2.4 step 1),
//! which is the rule of FIPS 186 for a digest longer than `q`. RFC 6955 5.1 expands a short digest differently
//! (and prints the width of `q` in two ways: its prose says `2^L <= q < 2^(L+1)`, its worked example appendix C uses
//! `L - 1 = 255` bits for a 256-bit `q`); that expansion is not built, but [`sign_integer_with_nonce`] and
//! [`verify_integer`] take the integer `m < q` directly, and appendix C's verification runs through
//! [`verify_integer`] in `tests/dsa.rs`.
//!
//! # Signatures
//!
//! Raw: `r || s`, each `ceil(qlen / 8)` octets, big-endian (IEEE P1363, SSH `ssh-dss` for a 160-bit `q`, Wycheproof's
//! `_p1363_` files). DER: `SEQUENCE { INTEGER r, INTEGER s }` (RFC 3279 2.2.2) under strict DER; a signature with
//! the leading zero of an INTEGER missing is refused, like Wycheproof's `MissingZero` ("acceptable") case.
//!
//! # Timing and secrets
//!
//! The nonce `k` and the private key `x` are secret. `r = (g^k mod p) mod q` runs the fixed-window
//! `Uint::mod_exp_secret_octets` of [`crate::bignum`] with the ladder length set by `qlen`; `g^k mod p` is the nonce's
//! public value (a signature does not hide it from the discrete-logarithm problem), so that product is a trimmed
//! integer and the reduction mod `q` is the variable-time `rem`. The scalar `s = k^-1 (h + x r) mod q` is computed
//! by `Uint::dsa_sign_s` in Montgomery arithmetic modulo `q` on fixed-width limbs: no divide, no trim, the inverse by
//! Fermat's little theorem with the public exponent `q - 2`, and a final `s * k == h + x r` check. Range checks on
//! `k` and `x` are fixed-width compares. Verification handles public values only and is variable time.
//! `docs/notes/secret-flow.md` has the review.
//!
//! <!-- example: dsa rfc6979 a21 verify -->
//! # Example
//!
//! Verifying a DSA signature: RFC 6979 appendix A.2.1 (1024-bit `p`, 160-bit `q`), the message `sample` hashed with SHA-256.
//! The signature is `r || s`, each as wide as `q`. DSA is legacy and FIPS 186-5 allows verification only; the example needs
//! the `sha2` feature as well.
//!
//! ```
//! # #[cfg(feature = "sha2")]
//! # {
//! use cryptokit::dsa::{Parameters, PublicKey, verify};
//! use cryptokit::sha2::sha256;
//! # fn hex(s: &str) -> Vec<u8> {
//! #     let digits: Vec<u8> = s.bytes().filter(u8::is_ascii_hexdigit).collect();
//! #     digits
//! #         .chunks(2)
//! #         .map(|p| u8::from_str_radix(core::str::from_utf8(p).unwrap(), 16).unwrap())
//! #         .collect()
//! # }
//!
//! let params = Parameters::new(
//!     &hex("86f5ca03dcfeb225063ff830a0c769b9dd9d6153ad91d7ce27f787c43278b447e6533b86b18bed6e8a48b784\
//! a14c252c5be0dbf60b86d6385bd2f12fb763ed8873abfd3f5ba2e0a8c0a59082eac056935e529daf7c610467\
//! 899c77adedfc846c881870b7b19b2b58f9be0521a17002e3bdd6b86685ee90b3d9a1b02b782b1779"),
//!     &hex("996f967f6c8e388d9e28d01e205fba957a5698b1"),
//!     &hex("07b0f92546150b62514bb771e2a0c0ce387f03bda6c56b505209ff25fd3c133d89bbcd97e904e09114d9a7de\
//! fdeadfc9078ea544d2e401aeecc40bb9fbbf78fd87995a10a1c27cb7789b594ba7efb5c4326a9fe59a070e13\
//! 6db77175464adca417be5dce2f40d10a46a3a3943f26ab7fd9c0398ff8c76ee0a56826a8a88f1dbd"),
//! )
//! .unwrap();
//! let public = PublicKey::from_bytes(&params, &hex("5df5e01ded31d0297e274e1691c192fe5868fef9e19a84776454b100cf16f65392195a38b90523e2542ee618\
//! 71c0440cb87c322fc4b4d2ec5e1e7ec766e1be8d4ce935437dc11c3c8fd426338933ebfe739cb3465f4d3668\
//! c5e473508253b1e682f65cbdc4fae93c2ea212390e54905a86e2223170b44eaa7da5dd9ffcfb7f3b")).unwrap();
//!
//! let signature = hex("81f2f5850be5bc123c43f71a3033e9384611c5454cdd914b65eb6c66a8aaad27299bee6b035f5e89");
//! let digest = sha256(b"sample");
//! verify(&public, &digest, &signature).unwrap();
//! assert!(verify(&public, &sha256(b"test"), &signature).is_err());
//! # }
//! ```

use crate::bignum::{Uint, ct_is_zero_be, ct_lt_be, private_candidate};
use crate::ct::Secret;
use crate::error::{Error, Result};
use alloc::vec::Vec;

/// A keyed MAC supplied by the caller for RFC 6979 deterministic signing. It must be HMAC over the same hash that
/// produced the digest being signed (RFC 6979 3.2 uses one hash for everything). Same contract as
/// `ecdsa::Hmac`, which needs the `ecc` feature; `HmacOf` (feature `hmac`) makes one from any [`crate::hash::Hash`].
///
/// The `key` and `parts` include the private key and the RFC 6979 state `K` and `V`; this crate wipes its own copies,
/// but what an implementation keeps is out of this crate's hands.
pub trait Hmac {
    /// Output length in octets, the hash length.
    fn output_len(&self) -> usize;
    /// HMAC of the concatenation of `parts` under `key`.
    fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Vec<u8>;
}

/// HMAC over the hash `H` of this crate, as a [`Hmac`] for deterministic signing.
#[cfg(feature = "hmac")]
#[derive(Clone, Copy, Debug)]
pub struct HmacOf<H>(core::marker::PhantomData<H>);

#[cfg(feature = "hmac")]
impl<H> Default for HmacOf<H> {
    fn default() -> Self {
        Self(core::marker::PhantomData)
    }
}

#[cfg(feature = "hmac")]
impl<H: crate::hash::Hash> Hmac for HmacOf<H> {
    fn output_len(&self) -> usize {
        H::OUTPUT_LEN
    }

    fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        let mut mac = crate::hmac::Hmac::<H>::new(key);
        for part in parts {
            mac.update(part);
        }
        mac.finalize_wiping().as_bytes().to_vec()
    }
}

/// DSA domain parameters `(p, q, g)`. Public data.
#[derive(Clone, PartialEq, Eq)]
pub struct Parameters {
    p: Uint,
    q: Uint,
    g: Uint,
    p_len: usize,
    q_len: usize,
}

impl core::fmt::Debug for Parameters {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("dsa::Parameters")
            .field("L", &self.p.bits())
            .field("N", &self.q.bits())
            .finish_non_exhaustive()
    }
}

impl Parameters {
    /// Parameters from big-endian `p`, `q` and `g`. Checked: `p` and `q` odd with `q >= 3`, `q < p`, `q` divides
    /// `p - 1`, `1 < g < p` and `g^q = 1 mod p` (so `g` has order `q` when `q` is prime). Primality is
    /// [`Parameters::validate_strong`].
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] naming the rule, [`Error::TooLong`] for a number beyond the working size of
    /// [`crate::bignum`].
    pub fn new(p: &[u8], q: &[u8], g: &[u8]) -> Result<Self> {
        let (p, q, g) = (
            Uint::from_be_bytes(p)?,
            Uint::from_be_bytes(q)?,
            Uint::from_be_bytes(g)?,
        );
        if !p.is_odd() || !q.is_odd() || q.bits() < 2 || p.bits() < 3 {
            return Err(Error::Invalid("dsa p or q is even or too small"));
        }
        let one = Uint::one();
        let p_minus_1 = p.sub(&one)?;
        if q >= p || !p_minus_1.rem(&q)?.is_zero() {
            return Err(Error::Invalid("dsa q does not divide p - 1"));
        }
        if g <= one || g >= p {
            return Err(Error::Invalid("dsa generator outside (1, p)"));
        }
        if !g.mod_exp(&q, &p)?.is_one() {
            return Err(Error::Invalid("dsa generator does not have order q"));
        }
        Ok(Self {
            p_len: p.bits().div_ceil(8),
            q_len: q.bits().div_ceil(8),
            p,
            q,
            g,
        })
    }

    /// Miller-Rabin tests of `p` and `q` with `rounds` rounds each (RFC 6955 5.3 steps 1 and 2). The bases are a fixed
    /// public sequence, so a composite built against them passes whatever `rounds` is (see [`Uint::is_probable_prime`]);
    /// for parameters a stranger sent use [`Parameters::validate_strong_random`]. Variable time.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a number that is composite.
    pub fn validate_strong(&self, rounds: usize) -> Result<()> {
        if !self.p.is_probable_prime(rounds) {
            return Err(Error::Invalid("dsa p is not prime"));
        }
        if !self.q.is_probable_prime(rounds) {
            return Err(Error::Invalid("dsa q is not prime"));
        }
        Ok(())
    }

    /// [`Parameters::validate_strong`] with Miller-Rabin bases drawn from `rng` ([`Uint::is_probable_prime_random`], FIPS
    /// 186-5 B.3.1): the form for parameters a stranger sent, since the bases of the deterministic form are a fixed
    /// public sequence a composite can be built to pass. Variable time.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a composite number, or `"random source failed"`.
    pub fn validate_strong_random(
        &self,
        rounds: usize,
        rng: &mut dyn crate::random::Random,
    ) -> Result<()> {
        for (n, what) in [
            (&self.p, "dsa p is not prime"),
            (&self.q, "dsa q is not prime"),
        ] {
            match n.is_probable_prime_random(rounds, rng) {
                Ok(true) => {}
                Ok(false) => return Err(Error::Invalid(what)),
                Err(_) => return Err(Error::Invalid("random source failed")),
            }
        }
        Ok(())
    }

    /// `L`, the width of `p` in bits.
    #[must_use]
    pub fn l(&self) -> usize {
        self.p.bits()
    }

    /// `N`, the width of `q` in bits.
    #[must_use]
    pub fn n(&self) -> usize {
        self.q.bits()
    }

    /// Octets of `r`, of `s` and of a private key: `ceil(N / 8)`.
    #[must_use]
    pub const fn scalar_len(&self) -> usize {
        self.q_len
    }

    /// Octets of `p`, of `g` and `y` at full width: `ceil(L / 8)`.
    #[must_use]
    pub const fn prime_len(&self) -> usize {
        self.p_len
    }

    /// `p` as big-endian octets of [`Parameters::prime_len`].
    ///
    /// # Panics
    ///
    /// Never: the numbers fit their own lengths.
    #[must_use]
    pub fn p_be(&self) -> Vec<u8> {
        self.p.to_be_bytes_padded(self.p_len).expect("fits")
    }

    /// `q` as big-endian octets of [`Parameters::scalar_len`].
    ///
    /// # Panics
    ///
    /// Never: the numbers fit their own lengths.
    #[must_use]
    pub fn q_be(&self) -> Vec<u8> {
        self.q.to_be_bytes_padded(self.q_len).expect("fits")
    }

    /// `g` as big-endian octets of [`Parameters::prime_len`].
    ///
    /// # Panics
    ///
    /// Never: the numbers fit their own lengths.
    #[must_use]
    pub fn g_be(&self) -> Vec<u8> {
        self.g.to_be_bytes_padded(self.p_len).expect("fits")
    }

    /// Whether `(L, N)` is one of the four pairs of FIPS 186-4 (1024/160, 2048/224, 2048/256, 3072/256), the sizes SP
    /// 800-131A Rev. 2 table 2 lists. A fact about the numbers, not a refusal.
    #[must_use]
    pub fn is_fips_186_4_size(&self) -> bool {
        matches!(
            (self.l(), self.n()),
            (1024, 160) | (2048, 224 | 256) | (3072, 256)
        )
    }

    /// Whether `policy` allows these parameters to **verify**: DSA allowed and `(L, N)` at least the verification floors.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`].
    pub fn check_verify_under_policy(&self, policy: &crate::policy::Policy) -> Result<()> {
        policy.check_alg(crate::policy::Alg::Dsa)?;
        policy.check_dsa_verify(self.l(), self.n())
    }

    /// Whether `policy` allows these parameters to **sign**.
    ///
    /// # Errors
    ///
    /// [`Error::Policy`].
    pub fn check_sign_under_policy(&self, policy: &crate::policy::Policy) -> Result<()> {
        policy.check_alg(crate::policy::Alg::Dsa)?;
        policy.check_dsa_sign(self.l(), self.n())
    }

    /// `bits2int(digest) mod q` (RFC 6979 2.3.2, 2.4 step 1).
    fn digest_to_scalar(&self, digest: &[u8]) -> Result<Uint> {
        let z = Uint::from_be_bytes(digest)?;
        let blen = 8 * digest.len();
        let qlen = self.q.bits();
        let z = if blen > qlen { z.shr(blen - qlen) } else { z };
        // z < 2^qlen < 2q: at most one subtraction, done by the general reduction
        z.rem(&self.q)
    }
}

/// A private key `x` in `[1, q - 1]`, with its parameters. Redacted by `Debug` and overwritten when dropped.
pub struct SecretKey {
    params: Parameters,
    x: Secret<Vec<u8>>,
}

impl core::fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DSA SecretKey(..)")
    }
}

impl SecretKey {
    /// A key from its big-endian octets: at most [`Parameters::scalar_len`] of them, left-padded with zeros, with
    /// `1 <= x <= q - 1` (RFC 6979 2.2).
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] or [`Error::Invalid`] for a value outside the range.
    pub fn from_bytes(params: &Parameters, x: &[u8]) -> Result<Self> {
        if x.len() > params.q_len {
            return Err(Error::TooLong("dsa private key"));
        }
        let mut padded = Secret::new(alloc::vec![0u8; params.q_len]);
        padded[params.q_len - x.len()..].copy_from_slice(x);
        let q = params.q_be();
        if ct_is_zero_be(&padded) | !ct_lt_be(&padded, &q) {
            return Err(Error::Invalid("dsa private key outside [1, q - 1]"));
        }
        Ok(Self {
            params: params.clone(),
            x: padded,
        })
    }

    /// A key pair from `octets` supplied by the caller (this crate has no randomness source): exactly
    /// [`Parameters::scalar_len`] octets, with the bits above `N` cleared and `x = c + 1` for a candidate `c` of at most
    /// `q - 2` (SP 800-56A 5.6.1.1.4).
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] or [`Error::TooLong`] for a wrong length; [`Error::Invalid`] when the candidate is above
    /// `q - 2`: **draw fresh octets and call again**. The FIPS mode refuses: FIPS 186-5 4 no longer approves DSA key
    /// generation.
    pub fn from_random_octets(params: &Parameters, octets: &[u8]) -> Result<Self> {
        #[cfg(feature = "fips-mode")]
        crate::fips::restrict(
            false,
            "FIPS mode: DSA is verify-only (FIPS 186-5 section 4), so no key is generated",
        )?;
        if octets.len() < params.q_len {
            return Err(Error::Truncated);
        }
        if octets.len() > params.q_len {
            return Err(Error::TooLong("dsa random octets"));
        }
        let mut c = Secret::new(octets.to_vec());
        private_candidate(&mut c, params.q.bits(), &params.q)?;
        Ok(Self {
            params: params.clone(),
            x: c,
        })
    }

    /// The parameters.
    #[must_use]
    pub const fn parameters(&self) -> &Parameters {
        &self.params
    }

    /// The public key `y = g^x mod p` (RFC 6979 2.2).
    ///
    /// # Panics
    ///
    /// Never for a key made by this module: `g < p` and the exponent is below `q`.
    #[must_use]
    pub fn public_key(&self) -> PublicKey {
        let y = self
            .params
            .g
            .mod_exp_secret_octets(&self.x, self.params.q.bits(), &self.params.p)
            .expect("g < p and the exponent width is below the modulus width");
        PublicKey {
            params: self.params.clone(),
            y,
        }
    }

    /// Key pair consistency: `y = g^x mod p` for this key and `public`, and the same parameters.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] when they do not match.
    pub fn check_pair(&self, public: &PublicKey) -> Result<()> {
        if self.params != public.params || self.public_key().y != public.y {
            return Err(Error::Invalid("dsa private and public key do not match"));
        }
        Ok(())
    }
}

/// A public key `y` with its parameters: `1 < y < p - 1` and `y^q = 1 mod p`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PublicKey {
    params: Parameters,
    y: Uint,
}

impl PublicKey {
    /// Validates and takes `y` as big-endian octets. The subgroup test `y^q = 1 mod p` is made because a `y` outside
    /// the subgroup of order `q` (1, `p - 1`, an element of small order) lets a verifier accept forgeries.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for a `y` outside `(1, p - 1)` or outside the subgroup.
    pub fn from_bytes(params: &Parameters, y: &[u8]) -> Result<Self> {
        let y = Uint::from_be_bytes(y)?;
        let p_minus_1 = params.p.sub(&Uint::one())?;
        if y.is_zero() || y.is_one() || y >= p_minus_1 {
            return Err(Error::Invalid("dsa public key outside (1, p - 1)"));
        }
        if !y.mod_exp(&params.q, &params.p)?.is_one() {
            return Err(Error::Invalid("dsa public key is not in the subgroup"));
        }
        Ok(Self {
            params: params.clone(),
            y,
        })
    }

    /// The parameters.
    #[must_use]
    pub const fn parameters(&self) -> &Parameters {
        &self.params
    }

    /// `y` as big-endian octets of [`Parameters::prime_len`].
    ///
    /// # Panics
    ///
    /// Never: `y` is below `p`.
    #[must_use]
    pub fn y_be(&self) -> Vec<u8> {
        self.y
            .to_be_bytes_padded(self.params.p_len)
            .expect("y is below p")
    }
}

/// A signature `(r, s)`, each `ceil(N / 8)` octets. Public data.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Signature {
    r: Vec<u8>,
    s: Vec<u8>,
}

impl Signature {
    /// `r`, big-endian, [`Parameters::scalar_len`] octets.
    #[must_use]
    pub fn r(&self) -> &[u8] {
        &self.r
    }

    /// `s`, big-endian, [`Parameters::scalar_len`] octets.
    #[must_use]
    pub fn s(&self) -> &[u8] {
        &self.s
    }

    /// The raw form `r || s`.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.r.len() + self.s.len());
        out.extend_from_slice(&self.r);
        out.extend_from_slice(&self.s);
        out
    }

    /// The DER form `SEQUENCE { INTEGER r, INTEGER s }`.
    ///
    /// # Panics
    ///
    /// Never: a signature has two halves of the same length.
    #[must_use]
    pub fn to_der(&self) -> Vec<u8> {
        encode_der(&self.to_bytes()).expect("a signature has an even length")
    }
}

/// `r || s` of `signature` (raw, `2 * scalar_len` octets) as DER.
///
/// # Errors
///
/// [`Error::Invalid`] for an odd or zero length.
pub fn encode_der(signature: &[u8]) -> Result<Vec<u8>> {
    if signature.is_empty() || signature.len() % 2 != 0 {
        return Err(Error::Invalid("dsa raw signature has an odd length"));
    }
    let mut body = Vec::new();
    for part in signature.chunks(signature.len() / 2) {
        let first = part.iter().position(|b| *b != 0).unwrap_or(part.len() - 1);
        let mag = &part[first..];
        let pad = mag[0] & 0x80 != 0;
        body.push(0x02);
        push_length(&mut body, mag.len() + usize::from(pad));
        if pad {
            body.push(0);
        }
        body.extend_from_slice(mag);
    }
    let mut out = alloc::vec![0x30];
    push_length(&mut out, body.len());
    out.extend_from_slice(&body);
    Ok(out)
}

fn push_length(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(u8::try_from(len).expect("short form"));
    } else {
        let bytes = len.to_be_bytes();
        let first = bytes
            .iter()
            .position(|b| *b != 0)
            .unwrap_or(bytes.len() - 1);
        out.push(0x80 | u8::try_from(bytes.len() - first).expect("few octets"));
        out.extend_from_slice(&bytes[first..]);
    }
}

/// A DER length at the start of `input`: the value and the octets it took. Minimal form only.
fn take_length(input: &[u8]) -> Result<(usize, usize)> {
    let first = *input.first().ok_or(Error::Truncated)?;
    if first & 0x80 == 0 {
        return Ok((usize::from(first), 1));
    }
    let count = usize::from(first & 0x7f);
    if count == 0 || count > 3 {
        return Err(Error::Invalid("non-minimal or oversized DER length"));
    }
    if input.len() < 1 + count {
        return Err(Error::Truncated);
    }
    if input[1] == 0 {
        return Err(Error::Invalid("non-minimal or oversized DER length"));
    }
    let len = input[1..=count]
        .iter()
        .fold(0usize, |acc, b| (acc << 8) | usize::from(*b));
    if len < 0x80 {
        return Err(Error::Invalid("non-minimal or oversized DER length"));
    }
    Ok((len, 1 + count))
}

/// One DER INTEGER at the start of `input`: its magnitude without the pad octet, and the rest.
fn take_integer(input: &[u8]) -> Result<(&[u8], &[u8])> {
    if input.is_empty() {
        return Err(Error::Truncated);
    }
    if input[0] != 0x02 {
        return Err(Error::Invalid("expected INTEGER"));
    }
    let (len, used) = take_length(&input[1..])?;
    let rest = &input[1 + used..];
    if rest.len() < len {
        return Err(Error::Truncated);
    }
    if len == 0 {
        return Err(Error::Invalid("empty INTEGER"));
    }
    let (content, rest) = rest.split_at(len);
    if content[0] & 0x80 != 0 {
        return Err(Error::Invalid("negative INTEGER"));
    }
    if content[0] == 0 && len > 1 {
        if content[1] & 0x80 == 0 {
            return Err(Error::Invalid("non-minimal INTEGER"));
        }
        return Ok((&content[1..], rest));
    }
    Ok((content, rest))
}

/// Decodes `SEQUENCE { INTEGER r, INTEGER s }` under strict DER into the raw `r || s` of `scalar_len` octets each.
/// Refused: another tag, a non-minimal length, a length that does not match, trailing octets, an empty or negative or
/// non-minimal INTEGER, and an INTEGER wider than `scalar_len`. The range `[1, q - 1]` is checked by verification.
///
/// # Errors
///
/// [`Error::Truncated`] or [`Error::Invalid`].
pub fn parse_der(der: &[u8], scalar_len: usize) -> Result<Vec<u8>> {
    if der.is_empty() {
        return Err(Error::Truncated);
    }
    if der[0] != 0x30 {
        return Err(Error::Invalid("signature is not a SEQUENCE"));
    }
    let (body_len, used) = take_length(&der[1..])?;
    let body = &der[1 + used..];
    if body.len() < body_len {
        return Err(Error::Truncated);
    }
    if body.len() > body_len {
        return Err(Error::Invalid("trailing octets after signature"));
    }
    let (r, rest) = take_integer(body)?;
    let (s, rest) = take_integer(rest)?;
    if !rest.is_empty() {
        return Err(Error::Invalid("trailing octets inside signature"));
    }
    if r.len() > scalar_len || s.len() > scalar_len {
        return Err(Error::Invalid("INTEGER wider than the group order"));
    }
    let mut out = alloc::vec![0u8; 2 * scalar_len];
    out[scalar_len - r.len()..scalar_len].copy_from_slice(r);
    out[2 * scalar_len - s.len()..].copy_from_slice(s);
    Ok(out)
}

/// `r` and `s` from the nonce `k` and the integer `h < q`, or `None` when `r` or `s` is zero (the caller chooses
/// another nonce, RFC 6979 2.4 steps 3 and 4 with erratum 3812). `k` is `scalar_len` octets in `[1, q - 1]`.
#[allow(clippy::many_single_char_names)] // DSA notation
fn sign_scalar(key: &SecretKey, h: &Uint, k: &[u8]) -> Result<Option<Signature>> {
    let params = &key.params;
    // g^k mod p is a function of the nonce; r is its reduction mod q. The reduction is the fixed-width Montgomery
    // one (no long division), and g^k mod p never becomes a trimmed `Uint`.
    let r = params
        .g
        .mod_exp_secret_octets_rem(k, params.q.bits(), &params.p, &params.q)?;
    if r.is_zero() {
        return Ok(None);
    }
    let s = Uint::dsa_sign_s(k, &key.x, &r, h, &params.q)?;
    if ct_is_zero_be(&s) {
        return Ok(None);
    }
    #[cfg(test)]
    let mut s = s;
    #[cfg(test)]
    if crate::fault::armed() {
        let last = s.len() - 1;
        s[last] ^= 1;
    }
    let signature = Signature {
        r: r.to_be_bytes_padded(params.q_len)?,
        s: s.to_vec(),
    };
    self_check(key, h, &signature)?;
    Ok(Some(signature))
}

/// The `sign-verify` check: the signature just made verifies under the public key of `key` (`g^x mod p` is one more
/// modular exponentiation, and the check two more). A fault in the signing computation makes it fail, and a faulty DSA
/// signature leaks the private key, so the signature is not released. Without the feature it does nothing.
#[cfg_attr(
    not(feature = "sign-verify"),
    allow(clippy::unnecessary_wraps, unused_variables)
)]
fn self_check(key: &SecretKey, h: &Uint, signature: &Signature) -> Result<()> {
    #[cfg(test)]
    #[allow(
        clippy::needless_return,
        reason = "nothing follows without `sign-verify`"
    )]
    if crate::fault::check_skipped() {
        return Ok(());
    }
    #[cfg(feature = "sign-verify")]
    {
        let mut both = Vec::with_capacity(signature.r.len() + signature.s.len());
        both.extend_from_slice(&signature.r);
        both.extend_from_slice(&signature.s);
        if verify_scalar(&key.public_key(), h, &both).is_err() {
            return Err(Error::Invalid("signature failed its self-check"));
        }
    }
    Ok(())
}

/// `k` as exactly `scalar_len` octets in `[1, q - 1]`, by a fixed-width compare.
fn check_nonce(params: &Parameters, k: &[u8]) -> Result<()> {
    if k.len() < params.q_len {
        return Err(Error::Truncated);
    }
    if k.len() > params.q_len {
        return Err(Error::TooLong("nonce"));
    }
    if ct_is_zero_be(k) | !ct_lt_be(k, &params.q_be()) {
        return Err(Error::Invalid("nonce outside [1, q - 1]"));
    }
    Ok(())
}

/// Signs `digest` with the caller's nonce `k`.
///
/// The nonce must be uniformly random in `[1, q - 1]` and secret, or derived by RFC 6979; reusing it, or biasing it,
/// reveals the private key. Prefer [`sign_deterministic`]. The FIPS mode refuses every DSA signature.
///
/// # Errors
///
/// [`Error::Truncated`]/[`Error::TooLong`] for the wrong nonce width, [`Error::Invalid`] when `k` is outside
/// `[1, q - 1]` or yields `r = 0` or `s = 0` (choose another nonce).
pub fn sign_with_nonce(key: &SecretKey, digest: &[u8], k: &[u8]) -> Result<Signature> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(
        false,
        "FIPS mode: DSA is verify-only (FIPS 186-5 section 4)",
    )?;
    let h = key.params.digest_to_scalar(digest)?;
    sign_integer_unchecked(key, &h, k)
}

/// [`sign_with_nonce`] for the integer `m < q` itself (`m` is at most `scalar_len` octets, left-padded), as in RFC 6955
/// 5.2 where the value signed is not `bits2int` of a digest.
///
/// # Errors
///
/// As [`sign_with_nonce`]; [`Error::Invalid`] also for `m >= q`.
pub fn sign_integer_with_nonce(key: &SecretKey, m: &[u8], k: &[u8]) -> Result<Signature> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(
        false,
        "FIPS mode: DSA is verify-only (FIPS 186-5 section 4)",
    )?;
    let h = Uint::from_be_bytes(m)?;
    if h >= key.params.q {
        return Err(Error::Invalid("dsa message integer is not below q"));
    }
    sign_integer_unchecked(key, &h, k)
}

fn sign_integer_unchecked(key: &SecretKey, h: &Uint, k: &[u8]) -> Result<Signature> {
    check_nonce(&key.params, k)?;
    let k = Secret::new(k.to_vec());
    sign_scalar(key, h, &k)?.ok_or(Error::Invalid("nonce gives r or s equal to zero"))
}

/// Deterministic DSA (RFC 6979 3.2) using the caller's HMAC. `digest` is `H(m)` and `hmac` must be HMAC with the same
/// `H`. It loops on `r = 0` (RFC 6979 3.4) and on `s = 0` (erratum 3812 on RFC 6979 2.4). The FIPS mode refuses every
/// DSA signature.
///
/// # Errors
///
/// [`Error::Unsupported`] when the HMAC output length is zero.
#[allow(clippy::many_single_char_names)] // RFC 6979 notation: `h`, `x`, `v`, `k`, `t`
pub fn sign_deterministic<H: Hmac>(key: &SecretKey, digest: &[u8], hmac: &H) -> Result<Signature> {
    #[cfg(feature = "fips-mode")]
    crate::fips::restrict(
        false,
        "FIPS mode: DSA is verify-only (FIPS 186-5 section 4)",
    )?;
    let params = &key.params;
    let hlen = hmac.output_len();
    if hlen == 0 {
        return Err(Error::Unsupported("zero-length HMAC"));
    }
    let q_len = params.q_len;
    let qlen_bits = params.q.bits();
    let h = params.digest_to_scalar(digest)?;
    // bits2octets(h1) is `h` (bits2int mod q) as int2octets
    let h_oct = h.to_be_bytes_padded(q_len)?;
    // int2octets(x): the private key at `q_len` octets (a copy, wiped on every exit)
    let x = Secret::new(key.x.to_vec());

    // `K` and `V` of RFC 6979: each is wiped when it is replaced and on every exit.
    let mut v = Secret::new(alloc::vec![1u8; hlen]);
    let mut kk = Secret::new(alloc::vec![0u8; hlen]);
    for tag in [0u8, 1u8] {
        kk = Secret::new(hmac.mac(&kk, &[&v, &[tag], &x[..], &h_oct]));
        v = Secret::new(hmac.mac(&kk, &[&v]));
    }
    let q_oct = params.q_be();
    loop {
        let mut t = Secret::new(Vec::with_capacity(q_len + hlen));
        while 8 * t.len() < qlen_bits {
            v = Secret::new(hmac.mac(&kk, &[&v]));
            t.extend_from_slice(&v);
        }
        // step h.3: `k = bits2int(T)`, the leftmost `qlen` bits of `T`, which lie in its first `q_len` octets
        let mut k = Secret::new(t[..q_len].to_vec());
        drop(t);
        let excess = 8 * q_len - qlen_bits;
        if excess > 0 {
            let mut carry = 0u8;
            for b in k.iter_mut() {
                let next = *b << (8 - excess);
                *b = (*b >> excess) | carry;
                carry = next;
            }
        }
        if !ct_is_zero_be(&k) && ct_lt_be(&k, &q_oct) {
            if let Some(sig) = sign_scalar(key, &h, &k)? {
                return Ok(sig);
            }
        }
        kk = Secret::new(hmac.mac(&kk, &[&v, &[0u8]]));
        v = Secret::new(hmac.mac(&kk, &[&v]));
    }
}

/// [`sign_deterministic`] after the rules of `policy`: DSA allowed and `(L, N)` at least the signing floors.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`sign_deterministic`].
pub fn sign_deterministic_under_policy<H: Hmac>(
    key: &SecretKey,
    digest: &[u8],
    hmac: &H,
    policy: &crate::policy::Policy,
) -> Result<Signature> {
    key.params.check_sign_under_policy(policy)?;
    sign_deterministic(key, digest, hmac)
}

/// [`sign_with_nonce`] after the rules of `policy`.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`sign_with_nonce`].
pub fn sign_with_nonce_under_policy(
    key: &SecretKey,
    digest: &[u8],
    k: &[u8],
    policy: &crate::policy::Policy,
) -> Result<Signature> {
    key.params.check_sign_under_policy(policy)?;
    sign_with_nonce(key, digest, k)
}

/// Verifies a raw `r || s` signature over `digest` (RFC 6955 5.3 steps 4 to 9, which is FIPS 186 verification).
///
/// In the FIPS mode this verifies (FIPS 186-5 4 allows it for earlier signatures) after the DSA verification self-test
/// (`selftest::Test::DsaVerify`, RFC 6979 appendix A.2.2), and only for the four `(L, N)` pairs of FIPS 186-4 (SP 800-131A
/// Rev. 2 table 2: 1024/160 is legacy use).
///
/// # Errors
///
/// [`Error::Truncated`]/[`Error::TooLong`] for a wrong signature width and [`Error::Invalid`] when `r` or `s` is
/// outside `[1, q - 1]` or the signature does not verify.
pub fn verify(key: &PublicKey, digest: &[u8], signature: &[u8]) -> Result<()> {
    #[cfg(feature = "fips-mode")]
    gate(&key.params)?;
    verify_unchecked(key, digest, signature)
}

/// [`verify`] without the gate of the FIPS mode: for that mode's own self-test.
pub(crate) fn verify_unchecked(key: &PublicKey, digest: &[u8], signature: &[u8]) -> Result<()> {
    let h = key.params.digest_to_scalar(digest)?;
    verify_scalar(key, &h, signature)
}

/// The FIPS mode's checks of a verification: the self-test, and the parameter sizes of FIPS 186-4.
#[cfg(feature = "fips-mode")]
fn gate(params: &Parameters) -> Result<()> {
    crate::fips::restrict(
        params.is_fips_186_4_size(),
        "FIPS mode: DSA verifies only the (L, N) pairs of FIPS 186-4 (SP 800-131A Rev. 2 table 2)",
    )?;
    crate::fips::require(crate::fips::needs::DSA_VERIFY)
}

/// [`verify`] for the integer `m < q` itself; see [`sign_integer_with_nonce`].
///
/// # Errors
///
/// As [`verify`]; [`Error::Invalid`] also for `m >= q`.
pub fn verify_integer(key: &PublicKey, m: &[u8], signature: &[u8]) -> Result<()> {
    #[cfg(feature = "fips-mode")]
    gate(&key.params)?;
    let h = Uint::from_be_bytes(m)?;
    if h >= key.params.q {
        return Err(Error::Invalid("dsa message integer is not below q"));
    }
    verify_scalar(key, &h, signature)
}

/// Verifies a DER signature; see [`parse_der`] for the strictness applied.
///
/// # Errors
///
/// Everything [`parse_der`] and [`verify`] return.
pub fn verify_der(key: &PublicKey, digest: &[u8], der: &[u8]) -> Result<()> {
    verify(key, digest, &parse_der(der, key.params.q_len)?)
}

/// [`verify`] after the rules of `policy`: DSA allowed and `(L, N)` at least the verification floors.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`verify`].
pub fn verify_under_policy(
    key: &PublicKey,
    digest: &[u8],
    signature: &[u8],
    policy: &crate::policy::Policy,
) -> Result<()> {
    key.params.check_verify_under_policy(policy)?;
    verify(key, digest, signature)
}

/// [`verify_der`] after the rules of `policy`.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`verify_der`].
pub fn verify_der_under_policy(
    key: &PublicKey,
    digest: &[u8],
    der: &[u8],
    policy: &crate::policy::Policy,
) -> Result<()> {
    key.params.check_verify_under_policy(policy)?;
    verify_der(key, digest, der)
}

#[allow(clippy::many_single_char_names)] // DSA notation
fn verify_scalar(key: &PublicKey, h: &Uint, signature: &[u8]) -> Result<()> {
    let params = &key.params;
    if signature.len() < 2 * params.q_len {
        return Err(Error::Truncated);
    }
    if signature.len() > 2 * params.q_len {
        return Err(Error::TooLong("signature"));
    }
    let r = Uint::from_be_bytes(&signature[..params.q_len])?;
    let s = Uint::from_be_bytes(&signature[params.q_len..])?;
    if r.is_zero() || r >= params.q || s.is_zero() || s >= params.q {
        return Err(Error::Invalid("r or s outside [1, q - 1]"));
    }
    let w = s
        .mod_inverse(&params.q)
        .map_err(|_| Error::Invalid("signature rejected"))?;
    let u1 = h.mod_mul(&w, &params.q)?;
    let u2 = r.mod_mul(&w, &params.q)?;
    let v = params
        .g
        .mod_exp(&u1, &params.p)?
        .mod_mul(&key.y.mod_exp(&u2, &params.p)?, &params.p)?
        .rem(&params.q)?;
    if v == r {
        Ok(())
    } else {
        Err(Error::Invalid("signature rejected"))
    }
}

/// The DNSSEC layouts of RFC 2536: the DSA KEY and SIG record data, as helpers. The data signed (the hash) and the
/// record header are the caller's; `T` is the key size parameter, `p` having `64 + 8 T` octets.
pub mod dns {
    use super::{Error, Parameters, PublicKey, Result, Signature};
    use alloc::vec::Vec;

    /// The octets of `Q` and of `R` and `S`: 20, because `2^159 < Q < 2^160` (RFC 2536 2, 3).
    pub const Q_LEN: usize = 20;

    /// The KEY RDATA `T || Q || P || G || Y` (RFC 2536 2) for a key whose `q` is 160 bits and whose `p` is
    /// `64 + 8 T` octets (`T` from 0 to 8, so 512 to 1024 bits) with its top bit set.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for parameters outside what the layout can hold.
    pub fn encode_key(key: &PublicKey) -> Result<Vec<u8>> {
        let params = key.parameters();
        let t = key_size_parameter(params)?;
        let mut out = Vec::with_capacity(1 + Q_LEN + 3 * params.prime_len());
        out.push(t);
        out.extend_from_slice(&params.q_be());
        out.extend_from_slice(&params.p_be());
        out.extend_from_slice(&params.g_be());
        out.extend_from_slice(&key.y_be());
        Ok(out)
    }

    fn key_size_parameter(params: &Parameters) -> Result<u8> {
        if params.n() != 160 {
            return Err(Error::Unsupported("RFC 2536 needs a 160-bit q"));
        }
        let len = params.prime_len();
        if params.l() != 8 * len || !(64..=128).contains(&len) || (len - 64) % 8 != 0 {
            return Err(Error::Unsupported(
                "RFC 2536 needs p of 64 + 8 T octets with the top bit set",
            ));
        }
        Ok(u8::try_from((len - 64) / 8).expect("T is at most 8"))
    }

    /// Parses KEY RDATA into a validated key ([`PublicKey::from_bytes`] and [`Parameters::new`] run).
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for `T > 8` ("reserved", RFC 2536 2), [`Error::Truncated`] or [`Error::TooLong`] for a wrong
    /// length, and the errors of the parameter and key checks.
    #[allow(clippy::many_single_char_names)] // RFC 2536 field names: `T`, `Q`, `P`, `G`, `Y`
    pub fn decode_key(rdata: &[u8]) -> Result<PublicKey> {
        let t = *rdata.first().ok_or(Error::Truncated)?;
        if t > 8 {
            return Err(Error::Unsupported("RFC 2536 T above 8 is reserved"));
        }
        let plen = 64 + 8 * usize::from(t);
        let want = 1 + Q_LEN + 3 * plen;
        if rdata.len() < want {
            return Err(Error::Truncated);
        }
        if rdata.len() > want {
            return Err(Error::TooLong("DSA KEY RDATA"));
        }
        let q = &rdata[1..=Q_LEN];
        if q[0] & 0x80 == 0 {
            return Err(Error::Invalid("RFC 2536 Q is not above 2^159"));
        }
        let p = &rdata[1 + Q_LEN..1 + Q_LEN + plen];
        if p[0] & 0x80 == 0 {
            return Err(Error::Invalid("RFC 2536 P is not above 2^(511 + 64 T)"));
        }
        let g = &rdata[1 + Q_LEN + plen..1 + Q_LEN + 2 * plen];
        let y = &rdata[1 + Q_LEN + 2 * plen..];
        let params = Parameters::new(p, q, g)?;
        PublicKey::from_bytes(&params, y)
    }

    /// The SIG RDATA signature part `T || R || S` (RFC 2536 3), 41 octets, for a 160-bit `q`.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a signature whose halves are not 20 octets, [`Error::Invalid`] for `T > 8`.
    pub fn encode_signature(t: u8, signature: &Signature) -> Result<Vec<u8>> {
        if t > 8 {
            return Err(Error::Invalid("RFC 2536 T is at most 8"));
        }
        if signature.r().len() != Q_LEN || signature.s().len() != Q_LEN {
            return Err(Error::Unsupported(
                "RFC 2536 signatures have 20-octet halves",
            ));
        }
        let mut out = Vec::with_capacity(1 + 2 * Q_LEN);
        out.push(t);
        out.extend_from_slice(signature.r());
        out.extend_from_slice(signature.s());
        Ok(out)
    }

    /// Parses the SIG RDATA signature part: `T` and the raw `r || s` that [`super::verify`] takes.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`], [`Error::TooLong`], or [`Error::Unsupported`] for `T > 8`.
    pub fn decode_signature(rdata: &[u8]) -> Result<(u8, Vec<u8>)> {
        if rdata.len() < 1 + 2 * Q_LEN {
            return Err(Error::Truncated);
        }
        if rdata.len() > 1 + 2 * Q_LEN {
            return Err(Error::TooLong("DSA SIG RDATA"));
        }
        if rdata[0] > 8 {
            return Err(Error::Unsupported("RFC 2536 T above 8 is reserved"));
        }
        Ok((rdata[0], rdata[1..].to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ct::observe;
    use crate::mont::trace;
    use alloc::vec;

    /// The key pair and parameters of RFC 6979 A.2.1 (1024/160), from the vector file of `tests/data`.
    fn rfc6979() -> (Parameters, SecretKey) {
        let text = include_str!("../tests/data/rfc6979_dsa.tsv");
        let get = |name: &str| -> Vec<u8> {
            let hex = text
                .lines()
                .find_map(|l| {
                    let f: Vec<&str> = l.split('\t').collect();
                    (f.len() == 4 && f[1] == "dsa1024_160" && f[2] == name).then(|| f[3])
                })
                .unwrap();
            (0..hex.len() / 2)
                .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
                .collect()
        };
        let params = Parameters::new(&get("p"), &get("q"), &get("g")).unwrap();
        let key = SecretKey::from_bytes(&params, &get("x")).unwrap();
        (params, key)
    }

    /// A deterministic keyed function of 32 octets standing in for HMAC (this module's tests need no hash feature): what
    /// matters to them is that the output depends on the key and the parts, not that it is a MAC.
    struct TestMac;

    impl Hmac for TestMac {
        fn output_len(&self) -> usize {
            32
        }

        fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
            let mut state = [0x9e37_79b9_7f4a_7c15_u64; 4];
            let mut mix = |b: u8, at: usize| {
                let lane = at % 4;
                state[lane] = (state[lane] ^ u64::from(b))
                    .wrapping_mul(0x0100_0000_01b3)
                    .rotate_left(23);
                state[(lane + 1) % 4] ^= state[lane] >> 7;
            };
            for (at, byte) in key
                .iter()
                .chain(parts.iter().flat_map(|p| p.iter()))
                .enumerate()
            {
                mix(*byte, at);
            }
            state.iter().flat_map(|w| w.to_be_bytes()).collect()
        }
    }

    /// A key with the private scalar `x` (left-padded) and the nonce shapes of the traces.
    fn key_with(params: &Parameters, x: &[u8]) -> SecretKey {
        SecretKey::from_bytes(params, x).unwrap()
    }

    fn shapes(params: &Parameters) -> Vec<Vec<u8>> {
        let n = params.scalar_len();
        let mut q_minus_1 = params.q_be();
        *q_minus_1.last_mut().unwrap() -= 1;
        let mut one = vec![0u8; n];
        one[n - 1] = 1;
        let mut two = one.clone();
        two[n - 1] = 2;
        let mut scatter = vec![0u8; n];
        for (i, b) in scatter.iter_mut().enumerate() {
            *b = u8::try_from(i * 37 % 251).unwrap().max(1);
        }
        scatter[0] &= 0x7f;
        let mut alt = vec![0xaa; n];
        alt[0] = 0x55;
        vec![one, two, q_minus_1, scatter, alt]
    }

    /// Signing performs the same Montgomery products, squarings, modular additions and table selects for every private
    /// key, every nonce and every digest: the ladder of `g^k` (length from `N`), the scalar `k^-1 (h + x r)` with its
    /// Fermat inverse. The control is the public-exponent `mod_exp`, whose work depends on its exponent.
    #[test]
    fn signing_performs_the_same_operations_for_every_secret() {
        let (params, key) = rfc6979();
        let digests = [
            vec![0u8; 20],
            vec![0xffu8; 20],
            vec![0x5au8; 32],
            vec![0x01u8; 4],
        ];
        let nonce = shapes(&params);
        let (reference, _) =
            trace::of(|| sign_with_nonce_unchecked_for_test(&key, &digests[0], &nonce[3]));
        assert!(
            reference.0 > 400,
            "the trace must see the ladders: {reference:?}"
        );
        for x in shapes(&params) {
            let key = key_with(&params, &x);
            for d in &digests {
                for k in &nonce {
                    let (t, sig) = trace::of(|| sign_with_nonce_unchecked_for_test(&key, d, k));
                    assert_eq!(t, reference, "x {x:02x?} k {k:02x?}");
                    assert!(sig.is_ok());
                }
            }
        }
        let b = Uint::from_u64(3);
        let (lo, _) = trace::of(|| b.mod_exp(&Uint::from_u64(0x1_0001), &params.p).unwrap());
        let (hi, _) = trace::of(|| b.mod_exp(&Uint::from_u64(0xffff_ffff), &params.p).unwrap());
        assert_ne!(lo, hi, "control");
        // deterministic signing: the same sequence once a candidate is accepted (the first is, here); the HMAC calls are
        // the caller's and are not in the trace
        let h = TestMac;
        let (t1, _) = trace::of(|| {
            crate::fault::without_check(|| sign_deterministic(&key, &digests[0], &h).unwrap())
        });
        let (t2, _) = trace::of(|| {
            crate::fault::without_check(|| {
                sign_deterministic(&key_with(&params, &shapes(&params)[3]), &digests[1], &h)
                    .unwrap()
            })
        });
        assert_eq!(t1, t2);
        assert_eq!(t1, reference);
    }

    fn sign_with_nonce_unchecked_for_test(
        key: &SecretKey,
        digest: &[u8],
        k: &[u8],
    ) -> Result<Signature> {
        let h = key.params.digest_to_scalar(digest)?;
        // the wipe and trace tests measure the signing core; the `sign-verify` check has its own test
        crate::fault::without_check(|| sign_integer_unchecked(key, &h, k))
    }

    /// The nonce, the key copy of deterministic signing, `K`, `V` and `T`, and every intermediate of the exponentiation and
    /// of the scalar are in guards that wipe them. The counts are what the code allocates in guards: a guard removed lowers
    /// them.
    #[test]
    fn signing_wipes_the_nonce_the_key_and_every_intermediate() {
        let (params, key) = rfc6979();
        let k = shapes(&params)[3].clone();
        let before = observe::nonzero_drops();
        let sig = sign_with_nonce_unchecked_for_test(&key, &[0x42; 20], &k).unwrap();
        let all = observe::nonzero_drops() - before;
        // the nonce copy (1); the ladder of g^k: ten; the reduction of g^k mod q (16 limbs of p in 6 chunks of the 3
        // limbs of q): scratch, padded dividend, accumulator, spare, 5 chunk copies and 2 temporaries in each of the 5
        // modular additions (1 + 1 + 1 + 1 + 5 + 10), and the guard of the residue (1);
        // the scalar: 13 + 4 + 2 (see `bignum`); the scalar's result (1)
        assert_eq!(all, 1 + 10 + 20 + 19 + 1);
        drop(sig);
        // a refused nonce wipes its copy and nothing else was made
        let before = observe::nonzero_drops();
        assert!(sign_with_nonce_unchecked_for_test(&key, &[0x42; 20], &[0; 20]).is_err());
        assert_eq!(
            observe::nonzero_drops() - before,
            0,
            "range check happens before any copy"
        );
        // a key: its buffer is wiped on drop; a refused key wipes its padded copy
        let before = observe::nonzero_drops();
        assert!(SecretKey::from_bytes(&params, &[0; 20]).is_err());
        assert_eq!(
            observe::nonzero_drops() - before,
            0,
            "the zero key has nothing to wipe"
        );
        let before = observe::nonzero_drops();
        assert!(SecretKey::from_bytes(&params, &params.q_be()).is_err());
        assert_eq!(observe::nonzero_drops() - before, 1);
        let before = observe::nonzero_drops();
        let k2 = SecretKey::from_bytes(&params, &[5]).unwrap();
        assert_eq!(observe::nonzero_drops() - before, 0);
        drop(k2);
        assert_eq!(observe::nonzero_drops() - before, 1);
        // deterministic signing wipes its key copy, `K`, `V` (each when replaced and at the end) and `T` and `k`
        let h = TestMac;
        let before = observe::nonzero_drops();
        let _ = crate::fault::without_check(|| sign_deterministic(&key, &[0x42; 20], &h).unwrap());
        let det = observe::nonzero_drops() - before;
        // x copy (1); K, V replaced: 2 initial values of 0x01/0x00 (V is nonzero, K zero) + the HMAC outputs; T and k
        assert!(det >= 1 + 10 + 20 + 19 + 1 + 6, "{det}");
    }

    /// A fault in the signing computation (the injected flip of one bit of `s`) is not released under `sign-verify`;
    /// without the feature the faulty signature comes out and does not verify.
    #[test]
    fn a_faulty_signature_is_not_released() {
        let (params, key) = rfc6979();
        let k = shapes(&params)[3].clone();
        let digest = [0x42u8; 20];
        let by_nonce =
            crate::fault::inject(|| sign_with_nonce_unchecked_for_test_checked(&key, &digest, &k));
        let by_rfc6979 = crate::fault::inject(|| sign_deterministic(&key, &digest, &TestMac));
        #[cfg(feature = "sign-verify")]
        {
            assert_eq!(
                by_nonce.unwrap_err(),
                Error::Invalid("signature failed its self-check")
            );
            assert_eq!(
                by_rfc6979.unwrap_err(),
                Error::Invalid("signature failed its self-check")
            );
        }
        #[cfg(not(feature = "sign-verify"))]
        for sig in [by_nonce.unwrap(), by_rfc6979.unwrap()] {
            assert!(verify(&key.public_key(), &digest, &[sig.r(), sig.s()].concat()).is_err());
        }
        let sig = sign_with_nonce_unchecked_for_test_checked(&key, &digest, &k).unwrap();
        assert!(verify(&key.public_key(), &digest, &[sig.r(), sig.s()].concat()).is_ok());
    }

    fn sign_with_nonce_unchecked_for_test_checked(
        key: &SecretKey,
        digest: &[u8],
        k: &[u8],
    ) -> Result<Signature> {
        let h = key.params.digest_to_scalar(digest)?;
        sign_integer_unchecked(key, &h, k)
    }
}
