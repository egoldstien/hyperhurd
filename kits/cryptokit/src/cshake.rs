//! cSHAKE, KMAC and TupleHash (NIST SP 800-185) on the SHA-3 sponge of `sha3`: cSHAKE128 and cSHAKE256
//! (section 3), KMAC128 and KMAC256 with their XOF forms (section 4), TupleHash128 and TupleHash256 with their XOF forms
//! (section 5), and the KDF of SP 800-108 Rev. 1 section 4.4 on KMAC ([`kmac_kdf128`], [`kmac_kdf256`]).
//!
//! Read from the standard: `left_encode`, `right_encode`, `encode_string` and `bytepad` (sections 2.3.1 to 2.3.3),
//! cSHAKE (3.3: `KECCAK[256](bytepad (encode_string (N) || encode_string (S), 168) || X || 00, L)`, the two zero bits
//! then the first `1` of `pad10*1` being the domain octet `0x04`, as `0x1F` is for SHAKE's `1111`; with `N` and `S` both
//! empty it **is** SHAKE), KMAC (4.3, key padded to the rate, `right_encode (L)` at the end, name `"KMAC"`) and
//! TupleHash (5.3, name `"TupleHash"`). The vectors are the NIST examples of the standard's companion document
//! (`docs/vectors.md`), and the Wycheproof KMAC files.
//!
//! **Byte-oriented only**: every string and every output length is a whole number of octets, the case the standard says
//! an implementation may reasonably support (3.2). Lengths of 2^2040 bits or more cannot be given. **KMAC changes its
//! output with the requested length** (`right_encode (L)`), so the length is the length of the `out` given to
//! `finalize_into`; the XOF forms encode 0 and give a prefix-consistent output. A zero-length output is the empty string.
//!
//! The key goes into the sponge and is wiped with it: the state is overwritten when dropped (best effort, see
//! [`crate::ct`]) and `finalize_into` wipes it where it is. SP 800-185 section 8.4.1 asks for a KMAC key of at least the
//! security strength; **the primitive accepts any length** and [`Kmac128::new_under_policy`] applies a policy's
//! `mac_min_key_len`. In the FIPS mode these types need no self-test of their own: IG 10.3.A item 3 takes one function of
//! FIPS 202 or SP 800-185 on the shared Keccak-p permutation as the test of all of them, and that is the SHAKE256 test,
//! run before the first use and again checked (the error state) when an output is made. KMAC refuses a key under 112 bits
//! (panics: SP 800-185 section 8.4.1 asks for the security strength; SP 800-131A Rev. 2 section 10 for HMAC).

#![allow(
    clippy::doc_markdown,
    reason = "algorithm and standard names (BLAKE2b, KMAC128, prf+, PBKDF2) are prose, not code"
)]

use crate::ct;
use crate::error::Error;
use crate::sha3::{Sponge, Xof};

/// The domain octet of cSHAKE with a name or a customization string: the bits `00` and the first `1` of `pad10*1`.
const SUFFIX_CSHAKE: u8 = 0x04;
/// SHAKE's, for cSHAKE with `N` and `S` empty (`1111` and the first `1`, FIPS 202 table 6).
const SUFFIX_SHAKE: u8 = 0x1F;

/// The bytes of `left_encode (x)` (section 2.3.1) in a buffer and their number.
fn left_encode(x: u128) -> ([u8; 17], usize) {
    let be = x.to_be_bytes();
    let n = (be.len() - be.iter().take_while(|&&b| b == 0).count()).max(1);
    let mut out = [0u8; 17];
    out[0] = u8::try_from(n).unwrap_or(16);
    out[1..=n].copy_from_slice(&be[16 - n..]);
    (out, n + 1)
}

/// The bytes of `right_encode (x)` (section 2.3.1).
fn right_encode(x: u128) -> ([u8; 17], usize) {
    let be = x.to_be_bytes();
    let n = (be.len() - be.iter().take_while(|&&b| b == 0).count()).max(1);
    let mut out = [0u8; 17];
    out[..n].copy_from_slice(&be[16 - n..]);
    out[n] = u8::try_from(n).unwrap_or(16);
    (out, n + 1)
}

/// `encode_string (s)` absorbed into `sponge`: `left_encode (len (s)) || s`; returns the octets absorbed.
fn absorb_string(sponge: &mut Sponge, s: &[u8]) -> usize {
    let (l, n) = left_encode(s.len() as u128 * 8);
    sponge.absorb(&l[..n]);
    sponge.absorb(s);
    n + s.len()
}

/// Zero octets until `absorbed` is a multiple of `rate` (the end of `bytepad`).
fn pad_to_rate(sponge: &mut Sponge, absorbed: usize, rate: usize) {
    let zeros = [0u8; 8];
    let mut missing = (rate - absorbed % rate) % rate;
    while missing > 0 {
        let n = missing.min(zeros.len());
        sponge.absorb(&zeros[..n]);
        missing -= n;
    }
}

/// A sponge started as cSHAKE: the prefix `bytepad (encode_string (N) || encode_string (S), rate)` absorbed.
fn start(rate: usize, name: &[u8], custom: &[u8]) -> (Sponge, u8) {
    // IG 10.3.A item 3: one function of FIPS 202 or SP 800-185 on the shared Keccak-p is the self-test of all of them
    #[cfg(feature = "fips-mode")]
    crate::fips::assert(crate::fips::needs::SHA3);
    let mut sponge = Sponge::new(rate);
    if name.is_empty() && custom.is_empty() {
        return (sponge, SUFFIX_SHAKE);
    }
    let (w, wn) = left_encode(rate as u128);
    sponge.absorb(&w[..wn]);
    let mut absorbed = wn;
    absorbed += absorb_string(&mut sponge, name);
    absorbed += absorb_string(&mut sponge, custom);
    pad_to_rate(&mut sponge, absorbed, rate);
    (sponge, SUFFIX_CSHAKE)
}

/// Pad, permute and fill `out` from `sponge`, then wipe it.
fn finish_into(sponge: &mut Sponge, suffix: u8, out: &mut [u8]) {
    #[cfg(feature = "fips-mode")]
    crate::fips::assert(crate::fips::needs::SHA3);
    sponge.finish(suffix);
    sponge.squeeze(out);
    sponge.wipe();
}

macro_rules! cshake_family {
    (
        $cshake:ident, $kmac:ident, $tuple:ident, $rate:expr, $strength:literal,
        $cshake_fn:ident, $kmac_fn:ident, $kdf_fn:ident, $tuple_fn:ident
    ) => {
        #[doc = concat!("cSHAKE", $strength, " (section 3): SHAKE with a function name `N` and a customization string `S`.")]
        #[derive(Clone)]
        pub struct $cshake {
            sponge: Sponge,
            suffix: u8,
        }

        impl $cshake {
            /// The rate (block size) in octets.
            pub const RATE: usize = $rate;

            /// A state for `cSHAKE (X, L, name, custom)`. `name` is for functions NIST defines; a user customizes with
            /// `custom`. Both empty is SHAKE exactly.
            #[must_use]
            pub fn new(name: &[u8], custom: &[u8]) -> Self {
                let (sponge, suffix) = start($rate, name, custom);
                Self { sponge, suffix }
            }

            /// Absorb `data`.
            pub fn absorb(&mut self, data: &[u8]) {
                self.sponge.absorb(data);
            }

            /// Pad, permute, fill `out` (any length: the outputs of different lengths are prefixes of one another, as
            /// for SHAKE) and wipe the state in place.
            pub fn finalize_into(&mut self, out: &mut [u8]) {
                finish_into(&mut self.sponge, self.suffix, out);
            }

            /// Pad and permute, and return the output side for repeated squeezing.
            #[must_use]
            pub fn finalize_xof(mut self) -> Xof {
                self.sponge.finish(self.suffix);
                let sponge = core::mem::replace(&mut self.sponge, Sponge::new($rate));
                Xof { sponge }
            }
        }

        #[doc = concat!("`cSHAKE", $strength, " (data, out.len() octets, name, custom)` in one call.")]
        pub fn $cshake_fn(data: &[u8], name: &[u8], custom: &[u8], out: &mut [u8]) {
            let mut h = $cshake::new(name, custom);
            h.absorb(data);
            h.finalize_into(out);
        }

        #[doc = concat!("KMAC", $strength, " (section 4): a keyed hash and PRF on cSHAKE", $strength, " with the name `\"KMAC\"`.")]
        #[derive(Clone)]
        pub struct $kmac {
            sponge: Sponge,
        }

        impl $kmac {
            /// Key a KMAC with `key` (any length, see the module documentation) and the customization string `custom`.
            #[must_use]
            pub fn new(key: &[u8], custom: &[u8]) -> Self {
                #[cfg(feature = "fips-mode")]
                crate::fips::forbid_unless(
                    key.len() >= 14,
                    "FIPS mode: a KMAC key is at least 112 bits",
                );
                let (mut sponge, suffix) = start($rate, b"KMAC", custom);
                // KMAC always has a name, so it is cSHAKE proper
                debug_assert_eq!(suffix, SUFFIX_CSHAKE);
                // newX = bytepad (encode_string (K), rate) || X || right_encode (L)
                let (w, wn) = left_encode($rate as u128);
                sponge.absorb(&w[..wn]);
                let absorbed = wn + absorb_string(&mut sponge, key);
                pad_to_rate(&mut sponge, absorbed, $rate);
                Self { sponge }
            }

            /// [`Self::new`] after the rules of `policy`: [`crate::policy::Alg::Kmac`] allowed and the key at least
            /// `mac_min_key_len` octets.
            ///
            /// # Errors
            ///
            /// [`Error::Policy`] for a refusal.
            pub fn new_under_policy(
                key: &[u8],
                custom: &[u8],
                policy: &crate::policy::Policy,
            ) -> Result<Self, Error> {
                policy.check_alg(crate::policy::Alg::Kmac)?;
                policy.check_mac_key(key.len())?;
                Ok(Self::new(key, custom))
            }

            /// Absorb message data `X`.
            pub fn update(&mut self, data: &[u8]) {
                self.sponge.absorb(data);
            }

            /// `KMAC (K, X, L, S)` with `L = 8 * out.len()` bits into `out`, wiping the state in place. An empty `out`
            /// is the empty string.
            pub fn finalize_into(&mut self, out: &mut [u8]) {
                let (r, rn) = right_encode(out.len() as u128 * 8);
                self.sponge.absorb(&r[..rn]);
                finish_into(&mut self.sponge, SUFFIX_CSHAKE, out);
            }

            /// `KMACXOF (K, X, L, S)` into `out`, `right_encode (0)` in place of the length, wiping the state.
            pub fn finalize_xof_into(&mut self, out: &mut [u8]) {
                let (r, rn) = right_encode(0);
                self.sponge.absorb(&r[..rn]);
                finish_into(&mut self.sponge, SUFFIX_CSHAKE, out);
            }

            /// Finish and compare the tag of `expected.len()` octets with `expected` in constant time. An empty
            /// `expected` is false.
            #[must_use]
            pub fn verify(mut self, expected: &[u8]) -> bool {
                if expected.is_empty() {
                    return false;
                }
                let mut tag = ct::Secret::new(alloc::vec![0u8; expected.len()]);
                self.finalize_into(&mut tag);
                ct::eq(&tag, expected)
            }
        }

        #[doc = concat!("`KMAC", $strength, " (key, data, 8 * out.len(), custom)` in one call.")]
        pub fn $kmac_fn(key: &[u8], data: &[u8], custom: &[u8], out: &mut [u8]) {
            let mut m = $kmac::new(key, custom);
            m.update(data);
            m.finalize_into(out);
        }

        #[doc = concat!("The key derivation of SP 800-108 Rev. 1 section 4.4 on KMAC", $strength, ": `KOUT = KMAC", $strength, " (KIN, Context, L, Label)`, `L = 8 * out.len()`. The `Label` is an optional customization string.")]
        pub fn $kdf_fn(kin: &[u8], context: &[u8], label: &[u8], out: &mut [u8]) {
            $kmac_fn(kin, context, label, out);
        }

        #[doc = concat!("TupleHash", $strength, " (section 5): a hash of a tuple of strings that cannot be confused with another tuple of the same bytes. `TupleHash (X, L, S)` is `cSHAKE", $strength, " (encode_string (X[1]) || ... || right_encode (L), L, \"TupleHash\", S)`.")]
        #[derive(Clone)]
        pub struct $tuple {
            sponge: Sponge,
        }

        impl $tuple {
            /// A state with the customization string `custom` and an empty tuple.
            #[must_use]
            pub fn new(custom: &[u8]) -> Self {
                let (sponge, suffix) = start($rate, b"TupleHash", custom);
                debug_assert_eq!(suffix, SUFFIX_CSHAKE);
                Self { sponge }
            }

            /// Append one string to the tuple (whole: its length is part of what is absorbed).
            pub fn push(&mut self, element: &[u8]) {
                absorb_string(&mut self.sponge, element);
            }

            /// `TupleHash` with `L = 8 * out.len()` bits into `out`, wiping the state in place.
            pub fn finalize_into(&mut self, out: &mut [u8]) {
                let (r, rn) = right_encode(out.len() as u128 * 8);
                self.sponge.absorb(&r[..rn]);
                finish_into(&mut self.sponge, SUFFIX_CSHAKE, out);
            }

            /// `TupleHashXOF` into `out`, `right_encode (0)` in place of the length, wiping the state.
            pub fn finalize_xof_into(&mut self, out: &mut [u8]) {
                let (r, rn) = right_encode(0);
                self.sponge.absorb(&r[..rn]);
                finish_into(&mut self.sponge, SUFFIX_CSHAKE, out);
            }
        }

        #[doc = concat!("`TupleHash", $strength, " (tuple, 8 * out.len(), custom)` in one call.")]
        pub fn $tuple_fn(tuple: &[&[u8]], custom: &[u8], out: &mut [u8]) {
            let mut h = $tuple::new(custom);
            for e in tuple {
                h.push(e);
            }
            h.finalize_into(out);
        }
    };
}

cshake_family!(
    CShake128,
    Kmac128,
    TupleHash128,
    168,
    "128",
    cshake128,
    kmac128,
    kmac_kdf128,
    tuple_hash128
);
cshake_family!(
    CShake256,
    Kmac256,
    TupleHash256,
    136,
    "256",
    cshake256,
    kmac256,
    kmac_kdf256,
    tuple_hash256
);

impl core::fmt::Debug for CShake128 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CShake128 { .. }")
    }
}
impl core::fmt::Debug for CShake256 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CShake256 { .. }")
    }
}
impl core::fmt::Debug for Kmac128 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Kmac128 { .. }")
    }
}
impl core::fmt::Debug for Kmac256 {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Kmac256 { .. }")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The encodings of section 2.3.1: the examples the standard prints, and the width changes.
    #[test]
    fn encodings_match_the_standard() {
        let (b, n) = right_encode(0);
        assert_eq!(&b[..n], &[0x00, 0x01]);
        let (b, n) = left_encode(0);
        assert_eq!(&b[..n], &[0x01, 0x00]);
        let (b, n) = left_encode(255);
        assert_eq!(&b[..n], &[0x01, 0xff]);
        let (b, n) = left_encode(256);
        assert_eq!(&b[..n], &[0x02, 0x01, 0x00]);
        let (b, n) = right_encode(65536);
        assert_eq!(&b[..n], &[0x01, 0x00, 0x00, 0x03]);
    }

    /// What the sponge gives after a fresh state is padded with `suffix` and squeezed 32 octets.
    fn fresh_output(rate: usize, suffix: u8) -> [u8; 32] {
        let mut s = Sponge::new(rate);
        s.finish(suffix);
        let mut out = [0u8; 32];
        s.squeeze(&mut out);
        out
    }

    fn output_of(mut s: Sponge, suffix: u8) -> [u8; 32] {
        s.finish(suffix);
        let mut out = [0u8; 32];
        s.squeeze(&mut out);
        out
    }

    /// After `finalize_into` the state that absorbed the key is wiped where it is: it is a fresh sponge again.
    #[test]
    fn finalize_into_wipes_the_keyed_state_in_place() {
        let mut k = Kmac128::new(b"a secret key of some length", b"S");
        k.update(b"message");
        k.finalize_into(&mut [0u8; 16]);
        assert_eq!(output_of(k.sponge.clone(), 0x04), fresh_output(168, 0x04));
        let mut k = Kmac256::new(b"a secret key", b"");
        k.update(b"message");
        k.finalize_xof_into(&mut [0u8; 16]);
        assert_eq!(output_of(k.sponge.clone(), 0x04), fresh_output(136, 0x04));
        let mut t = TupleHash128::new(b"S");
        t.push(b"element");
        t.finalize_into(&mut [0u8; 16]);
        assert_eq!(output_of(t.sponge.clone(), 0x04), fresh_output(168, 0x04));
        let mut c = CShake256::new(b"N", b"S");
        c.absorb(b"message");
        c.finalize_into(&mut [0u8; 16]);
        assert_eq!(output_of(c.sponge.clone(), 0x04), fresh_output(136, 0x04));
        // the verify path holds the recomputed tag in a guard
        let before = ct::observe::nonzero_drops();
        assert!(!Kmac128::new(b"k", b"").verify(&[0u8; 16]));
        assert_eq!(ct::observe::nonzero_drops() - before, 1);
    }
}
