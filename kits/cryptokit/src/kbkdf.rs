//! Key derivation using pseudorandom functions, NIST SP 800-108 Rev. 1: the counter mode (section 4.1), the feedback
//! mode (4.2) and the double-pipeline iteration mode (4.3), over any [`Prf`] (HMAC through [`crate::prf::HmacPrf`]; CMAC
//! when that primitive implements [`Prf`]). The KMAC form (4.4) is `cshake::kmac_kdf128` and `kmac_kdf256`.
//!
//! The fixed input data is `Label || 0x00 || Context || [L]2` and each iteration's input is as the pseudocode of
//! sections 4.1 to 4.3 gives it. A [`Layout`] says what a protocol makes of the parts the standard leaves open (it says
//! "one or more of these fixed input data fields may be omitted", the width of `[i]2` is `r`, and the footnote makes the
//! `0x00` optional): [`Layout::SP800_108`] is the 32-bit counter and 32-bit `[L]2` that the examples of the
//! standard use. `r` and the width of `[L]2` are whole octets here, and so is the output (`L` is a multiple of 8): a
//! derivation of a number of bits that is not a multiple of 8 is not offered.
//!
//! Not done, because the standard calls them optional extras of the caller: the alternative orders of the input fields
//! ("Alternative orders for the input data fields may be used"), and the CMAC key-control guard of the notes under each
//! mode (`K(0)`, `IV = PRF(...)`), which a caller builds from [`Prf`] itself.
//!
//! In the FIPS mode these run the self-test of SP 800-108 (counter mode, HMAC-SHA-256) first, and take only a PRF of this crate
//! ([`crate::prf::HmacPrf`] over an approved hash, AES-CMAC): a [`Prf`] from outside is refused (IG 10.3.A item 8 asks for
//! one mode with one PRF to be tested).

#![allow(
    clippy::doc_markdown,
    reason = "algorithm and standard names (BLAKE2b, KMAC128, prf+, PBKDF2) are prose, not code"
)]

use crate::ct;
use crate::error::Error;
use crate::hash::MAX_OUTPUT_LEN;
use crate::prf::{Prf, block};
use alloc::vec::Vec;

/// The widths and separators of the input data of one KDF family.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    /// The width of the counter `[i]2` in octets, 1 to 4 (so `r` is 8 to 32 bits); 0 for none, which only the feedback
    /// and double-pipeline modes allow.
    pub counter_len: usize,
    /// The width of `[L]2`, the output length in **bits**, in octets, 1 to 4; 0 omits it.
    pub length_len: usize,
    /// Whether the `0x00` between `Label` and `Context` is there.
    pub separator: bool,
}

impl Layout {
    /// A 32-bit counter, a 32-bit `[L]2` and the `0x00`.
    pub const SP800_108: Self = Self {
        counter_len: 4,
        length_len: 4,
        separator: true,
    };
}

/// In the FIPS mode: only a PRF of this crate (HMAC over an approved hash, AES-CMAC), after its self-tests and that of
/// the derivation (IG 10.3.A item 8: one mode with one PRF covers the KBKDF).
#[allow(
    clippy::unnecessary_wraps,
    unused_variables,
    reason = "without the `fips-mode` feature there is nothing to refuse"
)]
pub(crate) fn gate(prf: &impl Prf) -> Result<(), Error> {
    #[cfg(feature = "fips-mode")]
    {
        crate::fips::restrict(
            prf.module_prf().is_some(),
            "FIPS mode: the SP 800-108 KDFs need a PRF of this crate (prf::HmacPrf over an approved hash, or AES-CMAC)",
        )?;
        crate::fips::require(prf.module_prf().map_or(&[], |prf| prf.0))?;
        #[cfg(feature = "sha2")]
        crate::fips::require(crate::fips::needs::KBKDF)?;
        #[cfg(not(feature = "sha2"))]
        crate::fips::restrict(
            false,
            "FIPS mode: this build has no self-test of the SP 800-108 KDFs (they need `sha2`)",
        )?;
    }
    Ok(())
}

/// The fixed input data `Label || 0x00 || Context || [L]2`.
fn fixed_input(
    layout: &Layout,
    label: &[u8],
    context: &[u8],
    out_len: usize,
) -> Result<Vec<u8>, Error> {
    if layout.counter_len > 4 || layout.length_len > 4 {
        return Err(Error::Invalid("KDF counter and length are 0 to 4 octets"));
    }
    let mut fixed = Vec::with_capacity(label.len() + context.len() + 5);
    fixed.extend_from_slice(label);
    if layout.separator {
        fixed.push(0);
    }
    fixed.extend_from_slice(context);
    if layout.length_len > 0 {
        let bits = (out_len as u64)
            .checked_mul(8)
            .ok_or(Error::TooLong("KDF output length"))?;
        if bits >> (8 * layout.length_len) != 0 {
            return Err(Error::TooLong("KDF output length does not fit [L]2"));
        }
        fixed.extend_from_slice(&bits.to_be_bytes()[8 - layout.length_len..]);
    }
    Ok(fixed)
}

/// The counter `[i]2` as `len` octets, the low-order ones of `i`.
fn counter(i: u64, len: usize) -> ([u8; 4], usize) {
    let be = i.to_be_bytes();
    let mut c = [0u8; 4];
    c[..len].copy_from_slice(&be[8 - len..]);
    (c, len)
}

fn check(prf: &impl Prf) -> usize {
    let h = prf.output_len();
    assert!(
        h > 0 && h <= MAX_OUTPUT_LEN,
        "a PRF output of 1 to 64 octets"
    );
    h
}

/// KDF in counter mode (section 4.1): `K(i) = PRF(KIN, [i]2 || Label || 0x00 || Context || [L]2)`, `out` the leftmost
/// `L` bits of `K(1) || K(2) || ...`.
///
/// # Errors
///
/// [`Error::Invalid`] for a [`Layout`] with no counter, [`Error::TooLong`] when `n = ceil(L / h)` exceeds `2^r - 1`
/// (step 2) or `L` does not fit the width of `[L]2`, [`Error::Fips`] in the FIPS mode.
pub fn counter_mode(
    prf: &impl Prf,
    layout: &Layout,
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    gate(prf)?;
    counter_mode_unchecked(prf, layout, label, context, out)
}

/// [`counter_mode`] without the gate of the FIPS mode.
pub(crate) fn counter_mode_unchecked(
    prf: &impl Prf,
    layout: &Layout,
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    if layout.counter_len == 0 {
        return Err(Error::Invalid("counter mode needs a counter"));
    }
    let h = check(prf);
    let n = out.len().div_ceil(h) as u64;
    if layout.counter_len < 4 && n > (1u64 << (8 * layout.counter_len)) - 1 {
        return Err(Error::TooLong("KDF counter would repeat"));
    }
    if n > u64::from(u32::MAX) {
        return Err(Error::TooLong("KDF output exceeds 2^32 - 1 blocks"));
    }
    let fixed = fixed_input(layout, label, context, out.len())?;
    let mut k = block();
    for (i, chunk) in (1u64..).zip(out.chunks_mut(h)) {
        let (c, cl) = counter(i, layout.counter_len);
        prf.compute(&[&c[..cl], &fixed], &mut k[..h]);
        chunk.copy_from_slice(&k[..chunk.len()]);
    }
    Ok(())
}

/// KDF in feedback mode (section 4.2): `K(0) = IV`, `K(i) = PRF(KIN, K(i-1) {|| [i]2} || Label || 0x00 || Context ||
/// [L]2)`; the counter is there when `layout.counter_len` is not 0, and wraps modulo `2^r`.
///
/// # Errors
///
/// [`Error::TooLong`] for more than `2^32 - 1` blocks or an `L` that does not fit `[L]2`, [`Error::Fips`] in the FIPS
/// mode.
pub fn feedback_mode(
    prf: &impl Prf,
    layout: &Layout,
    iv: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    gate(prf)?;
    feedback_mode_unchecked(prf, layout, iv, label, context, out)
}

/// [`feedback_mode`] without the gate of the FIPS mode.
pub(crate) fn feedback_mode_unchecked(
    prf: &impl Prf,
    layout: &Layout,
    iv: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    let h = check(prf);
    if out.len().div_ceil(h) as u64 > u64::from(u32::MAX) {
        return Err(Error::TooLong("KDF output exceeds 2^32 - 1 blocks"));
    }
    let fixed = fixed_input(layout, label, context, out.len())?;
    let mut prev = block();
    let mut prev_len = iv.len().min(MAX_OUTPUT_LEN);
    // the IV may be any length; keep it whole when it is longer than a block
    let mut long_iv: Option<crate::ct::Secret<Vec<u8>>> = None;
    if iv.len() > MAX_OUTPUT_LEN {
        long_iv = Some(ct::Secret::new(iv.to_vec()));
    } else {
        prev[..iv.len()].copy_from_slice(iv);
    }
    let mut k = block();
    for (i, chunk) in (1u64..).zip(out.chunks_mut(h)) {
        let (c, cl) = counter(i, layout.counter_len);
        let feedback: &[u8] = match &long_iv {
            Some(v) if i == 1 => v,
            _ => &prev[..prev_len],
        };
        prf.compute(&[feedback, &c[..cl], &fixed], &mut k[..h]);
        chunk.copy_from_slice(&k[..chunk.len()]);
        prev[..h].copy_from_slice(&k[..h]);
        prev_len = h;
    }
    Ok(())
}

/// KDF in double-pipeline iteration mode (section 4.3): `A(0) = Label || 0x00 || Context || [L]2`, `A(i) = PRF(KIN,
/// A(i-1))`, `K(i) = PRF(KIN, A(i) {|| [i]2} || Label || 0x00 || Context || [L]2)`; the counter is there when
/// `layout.counter_len` is not 0, and wraps modulo `2^r`.
///
/// # Errors
///
/// As [`feedback_mode`].
pub fn double_pipeline_mode(
    prf: &impl Prf,
    layout: &Layout,
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    gate(prf)?;
    double_pipeline_mode_unchecked(prf, layout, label, context, out)
}

/// [`double_pipeline_mode`] without the gate of the FIPS mode.
pub(crate) fn double_pipeline_mode_unchecked(
    prf: &impl Prf,
    layout: &Layout,
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    let h = check(prf);
    if out.len().div_ceil(h) as u64 > u64::from(u32::MAX) {
        return Err(Error::TooLong("KDF output exceeds 2^32 - 1 blocks"));
    }
    let fixed = fixed_input(layout, label, context, out.len())?;
    let mut a = block();
    let mut k = block();
    for (i, chunk) in (1u64..).zip(out.chunks_mut(h)) {
        if i == 1 {
            prf.compute(&[&fixed], &mut a[..h]);
        } else {
            // through `k`, so that no copy of `A(i-1)` is made outside a guard
            prf.compute(&[&a[..h]], &mut k[..h]);
            a[..h].copy_from_slice(&k[..h]);
        }
        let (c, cl) = counter(i, layout.counter_len);
        prf.compute(&[&a[..h], &c[..cl], &fixed], &mut k[..h]);
        chunk.copy_from_slice(&k[..chunk.len()]);
    }
    Ok(())
}

/// [`counter_mode`] after the rules of `policy`: [`crate::policy::Alg::Kbkdf`] allowed.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`counter_mode`].
pub fn counter_mode_under_policy(
    prf: &impl Prf,
    layout: &Layout,
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
    policy: &crate::policy::Policy,
) -> Result<(), Error> {
    policy.check_alg(crate::policy::Alg::Kbkdf)?;
    counter_mode(prf, layout, label, context, out)
}

/// [`feedback_mode`] after the rules of `policy`: [`crate::policy::Alg::Kbkdf`] allowed.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`feedback_mode`].
pub fn feedback_mode_under_policy(
    prf: &impl Prf,
    layout: &Layout,
    iv: &[u8],
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
    policy: &crate::policy::Policy,
) -> Result<(), Error> {
    policy.check_alg(crate::policy::Alg::Kbkdf)?;
    feedback_mode(prf, layout, iv, label, context, out)
}

/// [`double_pipeline_mode`] after the rules of `policy`: [`crate::policy::Alg::Kbkdf`] allowed.
///
/// # Errors
///
/// [`Error::Policy`] for a refusal; otherwise as [`double_pipeline_mode`].
pub fn double_pipeline_mode_under_policy(
    prf: &impl Prf,
    layout: &Layout,
    label: &[u8],
    context: &[u8],
    out: &mut [u8],
    policy: &crate::policy::Policy,
) -> Result<(), Error> {
    policy.check_alg(crate::policy::Alg::Kbkdf)?;
    double_pipeline_mode(prf, layout, label, context, out)
}

#[cfg(all(test, feature = "sha2"))]
mod tests {
    use super::*;
    use crate::prf::HmacPrf;
    use crate::sha2::Sha256;

    /// Guards that hold a non-zero value when wiped: the PRF output block in each mode, plus the feedback value in
    /// feedback mode, the pipeline value `A(i)` in the double-pipeline mode and the copy of an IV longer than a block.
    /// Removing one makes the count short.
    #[test]
    fn every_secret_intermediate_is_in_a_wiped_guard() {
        let prf = HmacPrf::<Sha256>::new(b"a key derivation key");
        let l = Layout::SP800_108;
        let mut out = [0u8; 70];
        let before = ct::observe::nonzero_drops();
        counter_mode(&prf, &l, b"label", b"context", &mut out).unwrap();
        assert_eq!(
            ct::observe::nonzero_drops() - before,
            1,
            "counter mode: K(i)"
        );
        let before = ct::observe::nonzero_drops();
        feedback_mode(&prf, &l, b"iv", b"label", b"context", &mut out).unwrap();
        assert_eq!(
            ct::observe::nonzero_drops() - before,
            2,
            "feedback mode: K(i-1) and K(i)"
        );
        let before = ct::observe::nonzero_drops();
        feedback_mode(&prf, &l, &[7u8; 90], b"label", b"context", &mut out).unwrap();
        assert_eq!(ct::observe::nonzero_drops() - before, 3, "and the long IV");
        let before = ct::observe::nonzero_drops();
        double_pipeline_mode(&prf, &l, b"label", b"context", &mut out).unwrap();
        assert_eq!(
            ct::observe::nonzero_drops() - before,
            2,
            "double pipeline: A(i) and K(i)"
        );
    }
}
