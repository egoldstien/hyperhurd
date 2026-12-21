//! The RSA private operation by the Chinese remainder theorem (RFC 8017 section 5.1.2, second form), on the Montgomery
//! arithmetic of the parent module and with the same discipline as `rsa_private_block`: fixed-width limbs from the
//! two half-size ladders to the encoding, guards that wipe, no `Uint` for anything secret.
//!
//! What is secret here is the two primes, the two reduced exponents, the coefficient and every intermediate. The
//! ciphertext (or the encoded message to sign) is public, but it is reduced modulo a secret prime, so the reduction
//! is Montgomery arithmetic too (a Horner pass over `k`-limb chunks of the input), never a division.
//!
//! The result is released only after the public-exponent re-check `m ^ e == c (mod n)`, the countermeasure against a
//! fault in one of the half-size exponentiations (which, unchecked, hands out a factor of `n`).

use super::{Mont, Secret, Uint, ct, encode_limbs_be, vec};
use crate::error::{Error, Result};
use alloc::vec::Vec;

impl Mont {
    /// `(a - b) mod n` for reduced `a` and `b` of `k` limbs, with the correction masked.
    fn sub(&self, a: &[u64], b: &[u64], out: &mut [u64]) {
        let k = self.k;
        let mut borrow = 0u64;
        let mut diff = Secret::new(vec![0u64; k]);
        for j in 0..k {
            let (d1, b1) = a[j].overflowing_sub(b[j]);
            let (d2, b2) = d1.overflowing_sub(borrow);
            diff[j] = d2;
            borrow = u64::from(b1 | b2);
        }
        // add `n` back when the subtraction borrowed
        let mask = core::hint::black_box(borrow.wrapping_neg());
        let mut carry = 0u64;
        for j in 0..k {
            let v = u128::from(diff[j]) + u128::from(self.n[j] & mask) + u128::from(carry);
            out[j] = super::lo(v);
            carry = super::hi(v);
        }
    }

    /// `x mod n` in the Montgomery domain for a value of any number of limbs: Horner over `k`-limb chunks, from the
    /// top, `acc <- acc * R + chunk`. A chunk is below `R` and `rr` is below `n`, so one Montgomery product with `rr`
    /// reduces it (`chunk * R^2 / R`); the whole thing is public in shape and secret only in the modulus.
    pub(super) fn reduce_wide(&self, x: &[u64], scratch: &mut [u64]) -> Secret<Vec<u64>> {
        let k = self.k;
        let chunks = x.len().div_ceil(k).max(1);
        let mut padded = Secret::new(vec![0u64; chunks * k]);
        padded[..x.len()].copy_from_slice(x);
        let mut acc = Secret::new(self.to_mont_limbs(&padded[(chunks - 1) * k..], scratch));
        let mut tmp = Secret::new(vec![0u64; k]);
        for c in (0..chunks - 1).rev() {
            // acc * R: the Montgomery form of `R` is `rr`
            self.mul(&acc, &self.rr, &mut tmp, scratch);
            core::mem::swap(&mut acc, &mut tmp);
            let chunk = Secret::new(self.to_mont_limbs(&padded[c * k..(c + 1) * k], scratch));
            self.add(&acc, &chunk, &mut tmp);
            core::mem::swap(&mut acc, &mut tmp);
        }
        acc
    }
}

/// `limbs` as a fixed-width limb vector of exactly `k` limbs (`x.limbs.len() <= k`), in a guard.
fn fixed(x: &Uint, k: usize) -> Secret<Vec<u64>> {
    let mut v = Secret::new(vec![0u64; k]);
    v[..x.limbs.len()].copy_from_slice(&x.limbs);
    v
}

impl Uint {
    /// The RSA private operation `self ^ d mod n` through the factors, `d` given as `dp = d mod (p - 1)`, `dq = d mod
    /// (q - 1)` and `qinv = q ^ -1 mod p`, followed by the public re-check `m ^ e == self (mod n)`; the result is
    /// exactly `ceil(bits(n) / 8)` big-endian octets in a guard, as for `rsa_private_block`.
    ///
    /// The shape of the work (limb counts, window counts, the number of Montgomery products) depends on the widths of
    /// `p`, `q` and `n`, which are public; the exponents `dp` and `dq` need at most as many bits as their primes.
    /// The inputs are checked structurally and the re-check is the only secret-dependent branch: it reports a fault
    /// and nothing about the plaintext.
    ///
    /// # Errors
    ///
    /// [`Error::Invalid`] for `self >= n`, a malformed key (an even or tiny prime, an exponent or coefficient not
    /// below its modulus, `p * q != n` in width) or a failed re-check.
    #[allow(
        clippy::many_single_char_names,
        clippy::too_many_arguments,
        clippy::needless_bitwise_bool
    )] // RSA notation; every term of the verdict is computed, `&` and never `&&`
    pub(crate) fn rsa_crt_block(
        &self,
        p: &Self,
        q: &Self,
        dp: &Self,
        dq: &Self,
        qinv: &Self,
        e: &Self,
        n: &Self,
    ) -> Result<Secret<Vec<u8>>> {
        const BAD: Error = Error::Invalid("rsa crt key is malformed");
        if self >= n {
            return Err(Error::Invalid("base is not reduced"));
        }
        if p.bits() < 2
            || q.bits() < 2
            || dp >= p
            || dq >= q
            || qinv >= p
            || dp.is_zero()
            || dq.is_zero()
        {
            return Err(BAD);
        }
        let mp = Mont::new(p)?;
        let mq = Mont::new(q)?;
        let mn = Mont::new(n)?;
        let (kp, kq, kn) = (mp.k, mq.k, mn.k);
        let width = kp + kq;
        if width < kn {
            return Err(BAD);
        }
        let c = fixed(self, kn);
        // m1 = c ^ dp mod p, kept in the Montgomery domain of p
        let mut scratch_p = Secret::new(vec![0u64; 3 * kp + 2]);
        let base_p = mp.reduce_wide(&c, &mut scratch_p);
        let ep = fixed(dp, kp);
        let m1 = Self::ladder(&mp, &base_p, &ep, p.bits(), &mut scratch_p);
        // m2 = c ^ dq mod q, in the Montgomery domain of q and then plain
        let mut scratch_q = Secret::new(vec![0u64; 3 * kq + 2]);
        let base_q = mq.reduce_wide(&c, &mut scratch_q);
        let eq = fixed(dq, kq);
        let m2_mont = Self::ladder(&mq, &base_q, &eq, q.bits(), &mut scratch_q);
        let m2 = Secret::new(mq.finish_fixed(&m2_mont, &mut scratch_q));
        // h = qinv * (m1 - m2 mod p) mod p
        let m2_p = mp.reduce_wide(&m2, &mut scratch_p);
        let mut diff = Secret::new(vec![0u64; kp]);
        mp.sub(&m1, &m2_p, &mut diff);
        let qinv_p = fixed(qinv, kp);
        let qinv_m = Secret::new(mp.to_mont_limbs(&qinv_p, &mut scratch_p));
        let mut h_m = Secret::new(vec![0u64; kp]);
        mp.mul(&diff, &qinv_m, &mut h_m, &mut scratch_p);
        let h = Secret::new(mp.finish_fixed(&h_m, &mut scratch_p));
        // m = m2 + h * q, on `kp + kq` limbs
        let mut m = Secret::new(vec![0u64; width + 1]);
        for (i, &hi_limb) in h.iter().enumerate() {
            let mut carry = 0u64;
            for (j, &qj) in q
                .limbs
                .iter()
                .chain(core::iter::repeat(&0))
                .take(kq)
                .enumerate()
            {
                let v =
                    u128::from(m[i + j]) + u128::from(hi_limb) * u128::from(qj) + u128::from(carry);
                m[i + j] = super::lo(v);
                carry = super::hi(v);
            }
            m[i + kq] = carry; // the slot above the row is still zero
        }
        let mut carry = 0u64;
        for j in 0..width {
            let add = m2.get(j).copied().unwrap_or(0);
            let v = u128::from(m[j]) + u128::from(add) + u128::from(carry);
            m[j] = super::lo(v);
            carry = super::hi(v);
        }
        // the limbs above those of `n` must be zero for a result below `n`: fold them into the verdict
        let mut high = m[kn..].iter().fold(0u64, |acc, &x| acc | x) | carry;
        high = core::hint::black_box(high);
        // re-check with the public exponent over `n`
        let mut scratch = Secret::new(vec![0u64; 3 * kn + 2]);
        let base = Secret::new(mn.to_mont_limbs(&m[..kn], &mut scratch));
        let mut acc = Secret::new(mn.one.clone());
        let mut tmp = Secret::new(vec![0u64; kn]);
        for i in (0..e.bits()).rev() {
            mn.sqr(&acc, &mut tmp, &mut scratch);
            core::mem::swap(&mut acc, &mut tmp);
            if e.bit(i) {
                mn.mul(&acc, &base, &mut tmp, &mut scratch);
                core::mem::swap(&mut acc, &mut tmp);
            }
        }
        let back = Secret::new(mn.finish_fixed(&acc, &mut scratch));
        let len = n.bits().div_ceil(8);
        let back_bytes = Secret::new(encode_limbs_be(&back, len));
        let want = encode_limbs_be(&c, len);
        let ok = ct::eq(&back_bytes, &want) & (high == 0);
        if !ok {
            return Err(Error::Invalid(
                "rsa private operation failed its self-check",
            ));
        }
        Ok(Secret::new(encode_limbs_be(&m[..kn], len)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ct;
    use crate::mont::trace;

    fn hex(s: &str) -> Uint {
        let s = if s.len() % 2 == 1 {
            alloc::format!("0{s}")
        } else {
            s.into()
        };
        let bytes: Vec<u8> = (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect();
        Uint::from_be_bytes(&bytes).unwrap()
    }

    /// `p = 2^61 - 1`, `q = 2^89 - 1`, `e = 65537` (the numbers were made with python's `pow(e, -1, lcm)`; the
    /// tests below check them against the plain exponentiation, so a wrong constant fails).
    struct K {
        p: Uint,
        q: Uint,
        dp: Uint,
        dq: Uint,
        qinv: Uint,
        e: Uint,
        n: Uint,
        d: Uint,
    }

    fn key(swapped: bool) -> K {
        let n = hex("3ffffffffffffffdffffffe000000000000001");
        let d = hex("87ff780087ff77f80807f770088ff770089");
        let e = Uint::from_u64(65537);
        if swapped {
            K {
                p: hex("1ffffffffffffffffffffff"),
                q: hex("1fffffffffffffff"),
                dp: hex("17f80807f7f80807f7f807f"),
                dq: hex("1777888877778887"),
                qinv: hex("16b5ad6b6b5ad6b6b5ad6b5"),
                e,
                n,
                d,
            }
        } else {
            K {
                p: hex("1fffffffffffffff"),
                q: hex("1ffffffffffffffffffffff"),
                dp: hex("1777888877778887"),
                dq: hex("17f80807f7f80807f7f807f"),
                qinv: hex("94a529494a52949"),
                e,
                n,
                d,
            }
        }
    }

    fn block(k: &K, c: &Uint) -> Result<Secret<Vec<u8>>> {
        c.rsa_crt_block(&k.p, &k.q, &k.dp, &k.dq, &k.qinv, &k.e, &k.n)
    }

    #[test]
    fn the_crt_block_equals_the_plain_exponentiation_for_either_order_of_primes() {
        for swapped in [false, true] {
            let k = key(swapped);
            let inputs = [
                Uint::zero(),
                Uint::one(),
                Uint::from_u64(2),
                k.p.clone(),
                k.q.clone(),
                k.p.mul(&Uint::from_u64(3)).unwrap(),
                k.q.mul(&Uint::from_u64(3)).unwrap(),
                k.n.sub(&Uint::one()).unwrap(),
                hex("123456789abcdef0123456789abcdef012345"),
            ];
            for c in &inputs {
                let want = c.mod_exp(&k.d, &k.n).unwrap();
                let got = block(&k, c).unwrap();
                assert_eq!(got.len(), k.n.bits().div_ceil(8));
                assert_eq!(
                    Uint::from_be_bytes(&got).unwrap(),
                    want,
                    "swapped {swapped} c {c:?}"
                );
            }
            assert!(block(&k, &k.n).is_err(), "c = n is not reduced");
        }
    }

    /// A fault in one half (a wrong exponent stands for a flipped bit in a half-result) must give an error and no
    /// output, which is what keeps a faulty signature from revealing a factor (the Boneh-DeMillo-Lipton attack).
    #[test]
    fn a_fault_in_either_half_is_an_error_and_releases_nothing() {
        for swapped in [false, true] {
            let c = hex("123456789abcdef0123456789abcdef012345");
            for which in 0..3 {
                let mut k = key(swapped);
                match which {
                    0 => k.dp = k.dp.sub(&Uint::one()).unwrap(),
                    1 => k.dq = k.dq.sub(&Uint::one()).unwrap(),
                    _ => k.qinv = k.qinv.sub(&Uint::one()).unwrap(),
                }
                assert_eq!(
                    block(&k, &c).err(),
                    Some(Error::Invalid(
                        "rsa private operation failed its self-check"
                    )),
                    "swapped {swapped} fault {which}"
                );
            }
        }
    }

    #[test]
    fn malformed_keys_are_refused() {
        // each is refused by its own check (and not only by the re-check at the end): the message names the cause
        const MALFORMED: Error = Error::Invalid("rsa crt key is malformed");
        let c = hex("1234");
        let k = key(false);
        let refused = |bad: &K, c: &Uint, want: Error, what: &str| {
            assert_eq!(block(bad, c).err(), Some(want), "{what}");
        };
        let mut bad = key(false);
        bad.dp = k.p.clone();
        refused(&bad, &c, MALFORMED, "dp equal to p");
        let mut bad = key(false);
        bad.dp = k.p.add(&Uint::one()).unwrap();
        refused(&bad, &c, MALFORMED, "dp above p");
        let mut bad = key(false);
        bad.dq = k.q.clone();
        refused(&bad, &c, MALFORMED, "dq equal to q");
        let mut bad = key(false);
        bad.qinv = k.p.clone();
        refused(&bad, &c, MALFORMED, "qinv equal to p");
        let mut bad = key(false);
        bad.dq = Uint::zero();
        refused(&bad, &c, MALFORMED, "dq zero");
        let mut bad = key(false);
        bad.dp = Uint::zero();
        refused(&bad, &c, MALFORMED, "dp zero");
        let mut bad = key(false);
        bad.p = Uint::one();
        refused(&bad, &c, MALFORMED, "p of one bit");
        let mut bad = key(false);
        bad.q = Uint::one();
        refused(&bad, &c, MALFORMED, "q of one bit");
        let mut bad = key(false);
        bad.p = hex("1ffffffffffffffe");
        assert!(block(&bad, &c).is_err(), "even p");
        // c must be below n: n itself and above
        let not_reduced = Error::Invalid("base is not reduced");
        refused(&k, &k.n, not_reduced, "c = n");
        refused(
            &k,
            &k.n.add(&Uint::one()).unwrap(),
            not_reduced,
            "c above n",
        );
        // a modulus wider than the two primes can fill
        let mut bad = key(false);
        bad.n = Uint::one().shl(400).unwrap().add(&Uint::one()).unwrap();
        refused(&bad, &Uint::one(), MALFORMED, "n wider than p q");
    }

    /// The same sequence of Montgomery operations for every input and for both orders of the primes (the work depends
    /// on the widths, which are public, and not on the value).
    #[test]
    fn the_crt_block_performs_the_same_operations_for_every_input() {
        let k = key(false);
        let inputs = [
            Uint::zero(),
            Uint::one(),
            Uint::from_u64(2),
            k.p.clone(),
            k.q.clone(),
            k.q.mul(&Uint::from_u64(2)).unwrap(),
            k.n.sub(&Uint::one()).unwrap(),
            hex("123456789abcdef0123456789abcdef012345"),
        ];
        let (reference, _) = trace::of(|| block(&k, &inputs[2]).unwrap());
        assert!(
            reference.0 > 200,
            "the trace must see both ladders: {reference:?}"
        );
        for c in &inputs {
            let (t, _) = trace::of(|| block(&k, c).unwrap());
            assert_eq!(t, reference, "input {c:?}");
        }
        // and the failing check runs to the same end as a success
        let mut bad = key(false);
        bad.dq = bad.dq.sub(&Uint::one()).unwrap();
        let (t, r) = trace::of(|| block(&bad, &inputs[2]));
        assert!(r.is_err());
        assert_eq!(t, reference);
    }

    /// Every temporary of the CRT block is in a guard that wipes it. A guard removed lowers the count (the number is
    /// recorded in `docs/notes/secret-flow.md`).
    #[test]
    fn the_crt_block_wipes_every_intermediate() {
        let k = key(false);
        let c = hex("123456789abcdef0123456789abcdef012345");
        let before = ct::observe::nonzero_drops();
        let out = block(&k, &c).unwrap();
        let all = ct::observe::nonzero_drops() - before;
        drop(out);
        assert_eq!(all, EXPECTED_GUARDS);
    }

    /// Guards that held a non-zero value when dropped, in one CRT block: the two ladders, the scratch of each prime,
    /// the reduced bases, the half results, the Garner step, the product, the re-check and the output. The total is
    /// measured, not derived by hand: a guard removed from any step lowers it.
    const EXPECTED_GUARDS: usize = 50;
}
