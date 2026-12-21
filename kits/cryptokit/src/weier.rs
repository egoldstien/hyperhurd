//! Short Weierstrass curves `y^2 = x^3 + a x + b` of prime order (the NIST curves, the Brainpool curves) over
//! [`crate::mont::Field`].
//!
//! Points are projective `(X : Y : Z)` and use the complete addition and doubling formulas of Renes, Costello and
//! Batina (EUROCRYPT 2016): algorithms 4 and 6 for `a = -3` (every NIST curve; two multiplications fewer) and
//! algorithms 1 and 3 for any `a` (Brainpool). Complete means one formula covers every pair of inputs, including
//! doubling, the identity and inverses, so no input needs a special case and none can steer control flow. The
//! identity is `(0 : 1 : 0)`. Which of the two sets runs is a property of the curve constant, public, and fixed at
//! compile time for every curve of this crate.
//!
//! Secret-scalar multiplication ([`Curve::mul`]) is a fixed 4-bit window over all `64 N` bits with a constant-time
//! table select, so the sequence of field operations and memory accesses does not depend on the scalar.
//! [`Curve::mul_add_vartime`] is the separate, variable-time double-scalar path for signature verification.

// Justified allows for this module: names such as `a`, `b`, `x2` mirror the published formulas so the code can
// be read against them line by line; the `as` casts split a wide product into limbs or take one octet of a limb
// and are lossless by construction (the discarded bits are handled by the paired high half); `from_mont` and
// `to_mont` are field operations taking `&self` (the modulus), not conversions of `self`.
#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::wrong_self_convention
)]

use crate::ct::Secret;
use crate::mont::{
    Field, add_mod_const, eq_const, hex_limbs, is_zero_bit, mask, sub_n, to_mont_const,
};

/// A projective point with coordinates in Montgomery form.
#[derive(Clone, Copy)]
pub(crate) struct Proj<const N: usize> {
    pub(crate) x: [u64; N],
    pub(crate) y: [u64; N],
    pub(crate) z: [u64; N],
}

impl<const N: usize> crate::ct::Wipe for Proj<N> {
    fn wipe(&mut self) {
        crate::ct::zeroize_u64(&mut self.x);
        crate::ct::zeroize_u64(&mut self.y);
        crate::ct::zeroize_u64(&mut self.z);
    }
    #[cfg(test)]
    fn is_zero(&self) -> bool {
        [&self.x, &self.y, &self.z]
            .iter()
            .all(|l| l.iter().all(|&w| w == 0))
    }
}

/// Curve constants. `fp` is the base field, `fnn` the field of scalars modulo the group order `n`.
pub(crate) struct Curve<const N: usize> {
    pub(crate) fp: Field<N>,
    pub(crate) fnn: Field<N>,
    /// `a`, Montgomery form.
    a: [u64; N],
    /// `b`, Montgomery form.
    b: [u64; N],
    /// `3 b`, Montgomery form: the constant of the general-`a` formulas.
    b3: [u64; N],
    /// Whether `a = p - 3`, which selects the cheaper formulas.
    a_is_minus_3: bool,
    /// Base point, Montgomery form.
    gx: [u64; N],
    gy: [u64; N],
}

impl<const N: usize> Curve<N> {
    /// A curve with `a = -3`. All arguments are big-endian hex of exactly `16 N` digits, as printed in SP 800-186.
    pub(crate) const fn new(p: &str, n: &str, b: &str, gx: &str, gy: &str) -> Self {
        let pl = hex_limbs::<N>(p);
        let (a, _) = sub_n(&pl, &three::<N>());
        Self::from_limbs(pl, hex_limbs::<N>(n), a, hex_limbs::<N>(b), gx, gy)
    }

    /// A curve with any `a` in `[0, p)`, in the same hex form (RFC 5639 section 3 prints `A`, `B`, `x`, `y`, `q`).
    pub(crate) const fn with_a(p: &str, n: &str, a: &str, b: &str, gx: &str, gy: &str) -> Self {
        Self::from_limbs(
            hex_limbs::<N>(p),
            hex_limbs::<N>(n),
            hex_limbs::<N>(a),
            hex_limbs::<N>(b),
            gx,
            gy,
        )
    }

    const fn from_limbs(
        pl: [u64; N],
        nl: [u64; N],
        a: [u64; N],
        b: [u64; N],
        gx: &str,
        gy: &str,
    ) -> Self {
        let bm = to_mont_const(&b, &pl);
        let b2 = add_mod_const(&bm, &bm, &pl);
        let (a_minus_3, _) = sub_n(&pl, &three::<N>());
        Self {
            fp: Field::new(pl),
            fnn: Field::new(nl),
            a: to_mont_const(&a, &pl),
            b: bm,
            b3: add_mod_const(&b2, &bm, &pl),
            a_is_minus_3: eq_const(&a, &a_minus_3),
            gx: to_mont_const(&hex_limbs::<N>(gx), &pl),
            gy: to_mont_const(&hex_limbs::<N>(gy), &pl),
        }
    }

    /// The group order `n`.
    pub(crate) const fn order(&self) -> &[u64; N] {
        &self.fnn.m
    }

    pub(crate) fn infinity(&self) -> Proj<N> {
        Proj {
            x: [0; N],
            y: self.fp.one(),
            z: [0; N],
        }
    }

    pub(crate) fn generator(&self) -> Proj<N> {
        Proj {
            x: self.gx,
            y: self.gy,
            z: self.fp.one(),
        }
    }

    /// Lifts affine coordinates (Montgomery form) to a projective point.
    pub(crate) fn from_affine(&self, x: &[u64; N], y: &[u64; N]) -> Proj<N> {
        Proj {
            x: *x,
            y: *y,
            z: self.fp.one(),
        }
    }

    /// `x^3 + a x + b` for `x` in Montgomery form.
    fn rhs(&self, x: &[u64; N]) -> [u64; N] {
        let f = &self.fp;
        let x2 = f.sqr(x);
        let x3 = f.mul(&x2, x);
        f.add(&f.add(&x3, &f.mul(&self.a, x)), &self.b)
    }

    /// `y^2 == x^3 + a x + b` for affine coordinates in Montgomery form.
    pub(crate) fn on_curve(&self, x: &[u64; N], y: &[u64; N]) -> bool {
        let diff = self.fp.sub(&self.fp.sqr(y), &self.rhs(x));
        is_zero_bit(&diff) == 1
    }

    /// The `y` of the point with this `x` whose plain `y` has the parity `odd`, all in Montgomery form (SP 800-186
    /// D.2.1 point decompression, steps 2.1 to 2.4). `None` when `x^3 + a x + b` is not a square, or when it is
    /// zero and `odd` is set. **Public data only**: the root search branches on the value.
    pub(crate) fn decompress_vartime(&self, x: &[u64; N], odd: bool) -> Option<[u64; N]> {
        let f = &self.fp;
        let w = self.rhs(x);
        let mut y = sqrt_vartime(f, &w)?;
        if (f.from_mont(&y)[0] & 1 == 1) != odd {
            y = f.sub(&[0; N], &y);
        }
        ((f.from_mont(&y)[0] & 1 == 1) == odd).then_some(y)
    }

    /// Complete addition: algorithm 4 of RCB 2016 for `a = -3`, algorithm 1 for any other `a`.
    pub(crate) fn add(&self, p: &Proj<N>, q: &Proj<N>) -> Proj<N> {
        if self.a_is_minus_3 {
            self.add_a_minus_3(p, q)
        } else {
            self.add_any_a(p, q)
        }
    }

    /// Complete doubling: algorithm 6 of RCB 2016 for `a = -3`, algorithm 3 for any other `a`.
    pub(crate) fn double(&self, p: &Proj<N>) -> Proj<N> {
        if self.a_is_minus_3 {
            self.double_a_minus_3(p)
        } else {
            self.double_any_a(p)
        }
    }

    /// Complete addition (RCB 2016, algorithm 1, any `a`; `b3 = 3 b`).
    pub(crate) fn add_any_a(&self, p: &Proj<N>, q: &Proj<N>) -> Proj<N> {
        let f = &self.fp;
        let (a, b3) = (&self.a, &self.b3);
        let (x1, y1, z1) = (&p.x, &p.y, &p.z);
        let (x2, y2, z2) = (&q.x, &q.y, &q.z);
        let mut t0 = f.mul(x1, x2);
        let mut t1 = f.mul(y1, y2);
        let mut t2 = f.mul(z1, z2);
        let mut t3 = f.add(x1, y1);
        let mut t4 = f.add(x2, y2);
        t3 = f.mul(&t3, &t4);
        t4 = f.add(&t0, &t1);
        t3 = f.sub(&t3, &t4);
        t4 = f.add(x1, z1);
        let mut t5 = f.add(x2, z2);
        t4 = f.mul(&t4, &t5);
        t5 = f.add(&t0, &t2);
        t4 = f.sub(&t4, &t5);
        t5 = f.add(y1, z1);
        let mut x3 = f.add(y2, z2);
        t5 = f.mul(&t5, &x3);
        x3 = f.add(&t1, &t2);
        t5 = f.sub(&t5, &x3);
        let mut z3 = f.mul(a, &t4);
        x3 = f.mul(b3, &t2);
        z3 = f.add(&x3, &z3);
        x3 = f.sub(&t1, &z3);
        z3 = f.add(&t1, &z3);
        let mut y3 = f.mul(&x3, &z3);
        t1 = f.add(&t0, &t0);
        t1 = f.add(&t1, &t0);
        t2 = f.mul(a, &t2);
        t4 = f.mul(b3, &t4);
        t1 = f.add(&t1, &t2);
        t2 = f.sub(&t0, &t2);
        t2 = f.mul(a, &t2);
        t4 = f.add(&t4, &t2);
        t0 = f.mul(&t1, &t4);
        y3 = f.add(&y3, &t0);
        t0 = f.mul(&t5, &t4);
        x3 = f.mul(&t3, &x3);
        x3 = f.sub(&x3, &t0);
        t0 = f.mul(&t3, &t1);
        z3 = f.mul(&t5, &z3);
        z3 = f.add(&z3, &t0);
        Proj {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Complete doubling (RCB 2016, algorithm 3, any `a`; `b3 = 3 b`).
    pub(crate) fn double_any_a(&self, p: &Proj<N>) -> Proj<N> {
        let f = &self.fp;
        let (a, b3) = (&self.a, &self.b3);
        let (x, y, z) = (&p.x, &p.y, &p.z);
        let mut t0 = f.sqr(x);
        let t1 = f.sqr(y);
        let mut t2 = f.sqr(z);
        let mut t3 = f.mul(x, y);
        t3 = f.add(&t3, &t3);
        let mut z3 = f.mul(x, z);
        z3 = f.add(&z3, &z3);
        let mut x3 = f.mul(a, &z3);
        let mut y3 = f.mul(b3, &t2);
        y3 = f.add(&x3, &y3);
        x3 = f.sub(&t1, &y3);
        y3 = f.add(&t1, &y3);
        y3 = f.mul(&x3, &y3);
        x3 = f.mul(&t3, &x3);
        z3 = f.mul(b3, &z3);
        t2 = f.mul(a, &t2);
        t3 = f.sub(&t0, &t2);
        t3 = f.mul(a, &t3);
        t3 = f.add(&t3, &z3);
        z3 = f.add(&t0, &t0);
        t0 = f.add(&z3, &t0);
        t0 = f.add(&t0, &t2);
        t0 = f.mul(&t0, &t3);
        y3 = f.add(&y3, &t0);
        t2 = f.mul(y, z);
        t2 = f.add(&t2, &t2);
        t0 = f.mul(&t2, &t3);
        x3 = f.sub(&x3, &t0);
        z3 = f.mul(&t2, &t1);
        z3 = f.add(&z3, &z3);
        z3 = f.add(&z3, &z3);
        Proj {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Complete addition (RCB 2016, algorithm 4, `a = -3`).
    pub(crate) fn add_a_minus_3(&self, p: &Proj<N>, q: &Proj<N>) -> Proj<N> {
        let f = &self.fp;
        let b = &self.b;
        let (x1, y1, z1) = (&p.x, &p.y, &p.z);
        let (x2, y2, z2) = (&q.x, &q.y, &q.z);
        let mut t0 = f.mul(x1, x2);
        let mut t1 = f.mul(y1, y2);
        let mut t2 = f.mul(z1, z2);
        let mut t3 = f.add(x1, y1);
        let mut t4 = f.add(x2, y2);
        t3 = f.mul(&t3, &t4);
        t4 = f.add(&t0, &t1);
        t3 = f.sub(&t3, &t4);
        t4 = f.add(y1, z1);
        let mut x3 = f.add(y2, z2);
        t4 = f.mul(&t4, &x3);
        x3 = f.add(&t1, &t2);
        t4 = f.sub(&t4, &x3);
        x3 = f.add(x1, z1);
        let mut y3 = f.add(x2, z2);
        x3 = f.mul(&x3, &y3);
        y3 = f.add(&t0, &t2);
        y3 = f.sub(&x3, &y3);
        let mut z3 = f.mul(b, &t2);
        x3 = f.sub(&y3, &z3);
        z3 = f.add(&x3, &x3);
        x3 = f.add(&x3, &z3);
        z3 = f.sub(&t1, &x3);
        x3 = f.add(&t1, &x3);
        y3 = f.mul(b, &y3);
        t1 = f.add(&t2, &t2);
        t2 = f.add(&t1, &t2);
        y3 = f.sub(&y3, &t2);
        y3 = f.sub(&y3, &t0);
        t1 = f.add(&y3, &y3);
        y3 = f.add(&t1, &y3);
        t1 = f.add(&t0, &t0);
        t0 = f.add(&t1, &t0);
        t0 = f.sub(&t0, &t2);
        t1 = f.mul(&t4, &y3);
        t2 = f.mul(&t0, &y3);
        y3 = f.mul(&x3, &z3);
        y3 = f.add(&y3, &t2);
        x3 = f.mul(&t3, &x3);
        x3 = f.sub(&x3, &t1);
        z3 = f.mul(&t4, &z3);
        t1 = f.mul(&t3, &t0);
        z3 = f.add(&z3, &t1);
        Proj {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// Complete doubling (RCB 2016, algorithm 6, `a = -3`).
    pub(crate) fn double_a_minus_3(&self, p: &Proj<N>) -> Proj<N> {
        let f = &self.fp;
        let b = &self.b;
        let (x, y, z) = (&p.x, &p.y, &p.z);
        let mut t0 = f.sqr(x);
        let t1 = f.sqr(y);
        let mut t2 = f.sqr(z);
        let mut t3 = f.mul(x, y);
        t3 = f.add(&t3, &t3);
        let mut z3 = f.mul(x, z);
        z3 = f.add(&z3, &z3);
        let mut y3 = f.mul(b, &t2);
        y3 = f.sub(&y3, &z3);
        let mut x3 = f.add(&y3, &y3);
        y3 = f.add(&x3, &y3);
        x3 = f.sub(&t1, &y3);
        y3 = f.add(&t1, &y3);
        y3 = f.mul(&x3, &y3);
        x3 = f.mul(&x3, &t3);
        t3 = f.add(&t2, &t2);
        t2 = f.add(&t2, &t3);
        z3 = f.mul(b, &z3);
        z3 = f.sub(&z3, &t2);
        z3 = f.sub(&z3, &t0);
        t3 = f.add(&z3, &z3);
        z3 = f.add(&z3, &t3);
        t3 = f.add(&t0, &t0);
        t0 = f.add(&t3, &t0);
        t0 = f.sub(&t0, &t2);
        t0 = f.mul(&t0, &z3);
        y3 = f.add(&y3, &t0);
        t0 = f.mul(y, z);
        t0 = f.add(&t0, &t0);
        z3 = f.mul(&t0, &z3);
        x3 = f.sub(&x3, &z3);
        z3 = f.mul(&t0, &t1);
        z3 = f.add(&z3, &z3);
        z3 = f.add(&z3, &z3);
        Proj {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// `[0 * p, 1 * p, ..., 15 * p]`. The sequence of operations does not depend on `p`.
    fn window_table(&self, p: &Proj<N>) -> [Proj<N>; 16] {
        let mut t = [self.infinity(); 16];
        t[1] = *p;
        for i in 2..16 {
            t[i] = if i % 2 == 0 {
                self.double(&t[i / 2])
            } else {
                self.add(&t[i - 1], p)
            };
        }
        t
    }

    /// `t[digit]` for `digit < 16`, reading every entry and combining them with masks, so the memory
    /// access pattern does not depend on `digit`.
    fn select_entry(t: &[Proj<N>; 16], digit: u64, out: &mut Proj<N>) {
        #[cfg(test)]
        crate::mont::trace::event(6);
        *out = Proj {
            x: [0; N],
            y: [0; N],
            z: [0; N],
        };
        for (i, e) in (0u64..).zip(t.iter()) {
            // 1 when `digit == i`; both are below 16, so `(digit ^ i) - 1` only wraps when they are equal.
            let m = mask((digit ^ i).wrapping_sub(1) >> 63);
            for j in 0..N {
                out.x[j] |= e.x[j] & m;
                out.y[j] |= e.y[j] & m;
                out.z[j] |= e.z[j] & m;
            }
        }
    }

    /// `k * p` for a plain-integer scalar `k` (little-endian limbs), which may be **secret**.
    ///
    /// Fixed 4-bit windows over all `64 N` bits, most significant first: every window is four doublings, one
    /// constant-time table select over all 16 entries and one complete addition (digit zero selects the
    /// identity, which the complete formula absorbs). The sequence of field operations, the branches and the
    /// memory addresses depend only on `N`, never on `k` or `p`.
    pub(crate) fn mul(&self, k: &[u64; N], p: &Proj<N>) -> Proj<N> {
        let table = self.window_table(p);
        let digit = |w: usize| (k[w / 16] >> (4 * (w % 16))) & 15;
        let top = 16 * N - 1;
        // Which entry was selected, and every partial product, are functions of `k`.
        let mut acc = Secret::new(self.infinity());
        let mut sel = Secret::new(self.infinity());
        Self::select_entry(&table, digit(top), &mut acc);
        for w in (0..top).rev() {
            for _ in 0..4 {
                *acc = self.double(&acc);
            }
            Self::select_entry(&table, digit(w), &mut sel);
            *acc = self.add(&acc, &sel);
        }
        *acc
    }

    /// `u * p + v * q` for **public** scalars (Shamir's trick: one shared chain of doublings, 4-bit windows
    /// of both scalars interleaved).
    ///
    /// Variable time on purpose: it skips zero windows and starts at the first non-zero one, and indexes the
    /// tables by the digits. Only signature verification uses it, where `u`, `v`, `p` and `q` are all derived
    /// from public values. Never call it with a secret scalar; [`Curve::mul`] is the secret path.
    pub(crate) fn mul_add_vartime(
        &self,
        u: &[u64; N],
        p: &Proj<N>,
        v: &[u64; N],
        q: &Proj<N>,
    ) -> Proj<N> {
        let tp = self.window_table(p);
        let tq = self.window_table(q);
        let digit = |k: &[u64; N], w: usize| ((k[w / 16] >> (4 * (w % 16))) & 15) as usize;
        let mut acc = self.infinity();
        let mut started = false;
        for w in (0..16 * N).rev() {
            if started {
                for _ in 0..4 {
                    acc = self.double(&acc);
                }
            }
            for (k, t) in [(u, &tp), (v, &tq)] {
                let d = digit(k, w);
                if d != 0 {
                    acc = if started { self.add(&acc, &t[d]) } else { t[d] };
                    started = true;
                }
            }
        }
        acc
    }

    /// Affine coordinates in Montgomery form, or `None` for the identity.
    pub(crate) fn to_affine(&self, p: &Proj<N>) -> Option<([u64; N], [u64; N])> {
        let (mut x, mut y) = ([0; N], [0; N]);
        self.to_affine_into(p, &mut x, &mut y).map(|()| (x, y))
    }

    /// [`Curve::to_affine`] written into the caller's limbs, for coordinates that are secret: `[u64; N]` is
    /// `Copy`, so a returned pair would leave originals behind the caller's guards. `None` for the identity,
    /// with `x` and `y` untouched.
    pub(crate) fn to_affine_into(
        &self,
        p: &Proj<N>,
        x: &mut [u64; N],
        y: &mut [u64; N],
    ) -> Option<()> {
        if is_zero_bit(&p.z) == 1 {
            return None;
        }
        let zi = Secret::new(self.fp.inv(&p.z));
        *x = self.fp.mul(&p.x, &zi);
        *y = self.fp.mul(&p.y, &zi);
        Some(())
    }
}

/// The integer 3 as limbs.
const fn three<const N: usize>() -> [u64; N] {
    let mut t = [0u64; N];
    t[0] = 3;
    t
}

/// `x >> k` for `k < 64` (a limb-wise shift), with `carry_in` shifted into the top bit.
fn shr_small<const N: usize>(x: &[u64; N], k: u32, carry_in: u64) -> [u64; N] {
    let mut out = [0u64; N];
    for i in 0..N {
        let hi = if i + 1 < N { x[i + 1] } else { carry_in };
        out[i] = if k == 0 {
            x[i]
        } else {
            (x[i] >> k) | (hi << (64 - k))
        };
    }
    out
}

/// A square root of `w` (Montgomery form) modulo the prime of `f`, or `None` for a non-residue. Tonelli-Shanks as
/// in SP 800-186 E.3; for `p = 3 (mod 4)` (every curve here but P-224) it is the single exponentiation
/// `w^((p+1)/4)`. **Variable time**: it branches on `w` and the exponents are derived from the public prime. Used
/// to decompress public points only.
pub(crate) fn sqrt_vartime<const N: usize>(f: &Field<N>, w: &[u64; N]) -> Option<[u64; N]> {
    if is_zero_bit(w) == 1 {
        return Some([0; N]);
    }
    // p - 1 = q 2^s with q odd
    let mut one_plain = [0u64; N];
    one_plain[0] = 1;
    let (pm1, _) = sub_n(&f.m, &one_plain);
    let mut s = 0u32;
    let mut q = pm1;
    while q[0] & 1 == 0 {
        q = shr_small(&q, 1, 0);
        s += 1;
    }
    // (q + 1) / 2, with the carry of q + 1 shifted in
    let (q1, carry) = crate::mont::add_n(&q, &one_plain);
    let half = shr_small(&q1, 1, carry);
    let mut r = f.pow(w, &half);
    if s == 1 {
        // p = 3 (mod 4): r = w^((p+1)/4) and the exponent is (q+1)/2 with q = (p-1)/2: the same value
        return (f.sqr(&r) == *w).then_some(r);
    }
    let mut t = f.pow(w, &q);
    if t == f.one() {
        return Some(r);
    }
    // a quadratic non-residue z: Euler's criterion z^((p-1)/2) == -1
    let half_pm1 = shr_small(&pm1, 1, 0);
    let minus_one = f.sub(&[0; N], &f.one());
    let mut z = f.one();
    let mut tried = 0u32;
    loop {
        z = f.add(&z, &f.one());
        if f.pow(&z, &half_pm1) == minus_one {
            break;
        }
        tried += 1;
        assert!(tried < 1000, "no non-residue found: not a prime");
    }
    let mut c = f.pow(&z, &q);
    let mut m = s;
    while t != f.one() {
        // the least i in 1..m with t^(2^i) == 1
        let mut i = 0u32;
        let mut e = t;
        while e != f.one() {
            e = f.sqr(&e);
            i += 1;
            if i == m {
                return None;
            }
        }
        let mut b = c;
        for _ in 0..(m - i - 1) {
            b = f.sqr(&b);
        }
        r = f.mul(&r, &b);
        c = f.sqr(&b);
        t = f.mul(&t, &c);
        m = i;
    }
    Some(r)
}

/// Generates the key and ECDH API of one prime-field Weierstrass curve in the module that invokes it. The module must define
/// `CURVE: Curve<$n>` and use the lengths given here.
macro_rules! nist_curve_api {
    ($n:literal, $scalar_len:literal, $point_len:literal, $name:literal, $top_mask:literal, $id:ident,
     fips_ecdh: $fips_ecdh:expr, fips_needs: $fips_needs:expr) => {
        use crate::ct::Secret;
        use crate::error::Error;
        use crate::mont::{SecretLimbs, limbs_from_be, limbs_to_be, lt, wipe};

        /// The name of this curve for a [`crate::policy::Policy`].
        pub const CURVE_ID: crate::policy::Curve = crate::policy::Curve::$id;

        /// Length in octets of a private scalar, a coordinate and the ECDH shared secret.
        pub const SCALAR_LEN: usize = $scalar_len;
        /// Length in octets of an uncompressed SEC1 point: `0x04 || X || Y`.
        pub const POINT_LEN: usize = $point_len;
        /// Length in octets of a compressed SEC1 point: `0x02 or 0x03 || X`.
        pub const COMPRESSED_LEN: usize = $scalar_len + 1;
        /// Length in octets of the bare `X || Y` form that DNSSEC's ECDSA keys use (RFC 6605 section 4).
        pub const XY_LEN: usize = $point_len - 1;

        /// Whether the FIPS mode approves this curve for key agreement and key generation, and the
        /// curve-specific self-tests it needs on top of the shared ones.
        #[cfg(feature = "fips-mode")]
        fn fips_ecdh_gate() -> Result<(), Error> {
            crate::fips::restrict(
                $fips_ecdh,
                concat!(
                    "FIPS mode: ",
                    $name,
                    " is not approved for key agreement or key generation (SP 800-56A rev. 3 appendix D, SP 800-186)"
                ),
            )?;
            crate::fips::require($fips_needs)?;
            crate::fips::require(crate::fips::needs::ECDH)
        }

        /// [`fips_ecdh_gate`] for a function that cannot return an error.
        #[cfg(feature = "fips-mode")]
        fn fips_ecdh_assert() {
            crate::fips::forbid_unless(
                $fips_ecdh,
                concat!("FIPS mode: ", $name, " is not approved for key generation"),
            );
            crate::fips::assert($fips_needs);
            crate::fips::assert(crate::fips::needs::ECDH);
        }

        /// A private key: an integer `d` with `1 <= d <= n - 1`, held as big-endian octets.
        ///
        /// The value is never printed by `Debug` and is overwritten when dropped (best effort: see the crate's
        /// side-channel notes in `docs/notes/ec-curves.md`).
        pub struct SecretKey([u8; SCALAR_LEN]);

        impl core::fmt::Debug for SecretKey {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!($name, " SecretKey(..)"))
            }
        }

        impl Drop for SecretKey {
            fn drop(&mut self) {
                wipe(&mut self.0);
            }
        }

        impl SecretKey {
            /// Accepts `bytes` as a private key when it is exactly [`SCALAR_LEN`] octets and in `[1, n - 1]`.
            ///
            /// # Errors
            ///
            /// [`Error::Truncated`] or [`Error::TooLong`] for a wrong length, [`Error::Invalid`] when the
            /// integer is zero or not below the group order.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                if bytes.len() < SCALAR_LEN {
                    return Err(Error::Truncated);
                }
                if bytes.len() > SCALAR_LEN {
                    return Err(Error::TooLong("private scalar"));
                }
                let d = SecretLimbs::<$n>::new(limbs_from_be::<$n>(bytes));
                if is_zero_bit(&d) == 1 || !lt(&d, CURVE.order()) {
                    return Err(Error::Invalid("private scalar outside [1, n-1]"));
                }
                // Copied straight into the key, which wipes itself: no second local holds `d`.
                let mut key = Self([0u8; SCALAR_LEN]);
                key.0.copy_from_slice(bytes);
                Ok(key)
            }

            /// Key generation by rejection sampling (FIPS 186-5 A.2.2, which converts by the discard method of A.4.2 so
            /// that `d = x + 1` for `x` in `[0, n-2]`; this code instead takes the octets as `d` and accepts `[1, n-1]`,
            /// an equivalent-distribution process with a different mapping): the caller supplies
            /// [`SCALAR_LEN`] octets from a cryptographically secure source, and this crate has no source of
            /// its own. The octets are used as the key when they fall in `[1, n - 1]`. For P-521 the order has 521 bits
            /// and the octets 528, so the seven high bits of the first octet are discarded before the range check
            /// (rejection sampling on 521 bits); for the other curves nothing is discarded.
            ///
            /// # Errors
            ///
            /// [`Error::Invalid`] when the octets are out of range: about 2^-32 for P-256, about 2^-194 for P-384, about
            /// 2^-260 for P-521, about 2^-96 for P-224 and 2^-64 for P-192, and for a Brainpool curve, whose order is
            /// well below a power of two, a third or more of the draws (so call again, as for any rejection). The
            /// caller draws fresh octets and calls again. Never reuse rejected octets.
            pub fn from_random_octets(octets: &[u8]) -> Result<Self, Error> {
                #[cfg(feature = "fips-mode")]
                fips_ecdh_gate()?;
                let key = Self::from_random_octets_unchecked(octets)?;
                #[cfg(feature = "fips-mode")]
                if crate::fips::is_enabled() {
                    crate::fips::pairwise(crate::selftest::Test::Ecdh, key.pairwise_consistent())?;
                }
                Ok(key)
            }

            /// [`from_random_octets`] without the gate of the FIPS mode: for that mode's own self-tests and checks.
            pub(crate) fn from_random_octets_unchecked(octets: &[u8]) -> Result<Self, Error> {
                if octets.len() != SCALAR_LEN {
                    return Self::from_bytes(octets);
                }
                let mut masked = [0u8; SCALAR_LEN];
                masked.copy_from_slice(octets);
                masked[0] &= $top_mask;
                let key = Self::from_bytes(&masked);
                wipe(&mut masked);
                key
            }

            /// The private scalar as big-endian octets. Handle with the care owed to the key itself.
            #[must_use]
            pub fn expose_bytes(&self) -> [u8; SCALAR_LEN] {
                self.0
            }

            /// The scalar as limbs, wiped when the returned guard drops.
            pub(crate) fn limbs(&self) -> SecretLimbs<$n> {
                Secret::new(limbs_from_be::<$n>(&self.0))
            }

            /// The matching public key `d * G`.
            #[must_use]
            pub fn public_key(&self) -> PublicKey {
                #[cfg(feature = "fips-mode")]
                fips_ecdh_assert();
                self.public_key_unchecked()
            }

            /// The pair-wise consistency test of a new key: it and a fixed key (the scalar 2) agree on the same point.
            #[cfg(feature = "fips-mode")]
            fn pairwise_consistent(&self) -> bool {
                let mut two = [0u8; SCALAR_LEN];
                two[SCALAR_LEN - 1] = 2;
                Self::from_bytes(&two).is_ok_and(|other| {
                    agree_on_one_point(
                        self,
                        &self.public_key_unchecked(),
                        &other,
                        &other.public_key_unchecked(),
                    )
                })
            }

            /// [`public_key`] without the gate of the FIPS mode: for that mode's own self-tests and checks.
            pub(crate) fn public_key_unchecked(&self) -> PublicKey {
                // The projective `Z` of `d * G` says more about `d` than the affine point does.
                let q = Secret::new(CURVE.mul(&self.limbs(), &CURVE.generator()));
                let (x, y) = CURVE
                    .to_affine(&q)
                    .expect("d in [1, n-1] cannot give the identity");
                PublicKey::from_affine_mont(&x, &y)
            }
        }

        /// A validated public key: an uncompressed point that is on the curve and is not the identity.
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub struct PublicKey([u8; POINT_LEN]);

        impl PublicKey {
            fn from_affine_mont(x: &[u64; $n], y: &[u64; $n]) -> Self {
                let mut out = [0u8; POINT_LEN];
                out[0] = 4;
                let (xb, yb) = out[1..].split_at_mut(SCALAR_LEN);
                limbs_to_be(&CURVE.fp.from_mont(x), xb);
                limbs_to_be(&CURVE.fp.from_mont(y), yb);
                Self(out)
            }

            /// Parses and validates a SEC1 uncompressed point, the only form TLS 1.3 carries for this curve
            /// (RFC 8446 4.2.8.2).
            ///
            /// Checks, in order: exact length, the `0x04` form octet, both coordinates below `p`, and that
            /// `(x, y)` satisfies the curve equation. The identity has no uncompressed encoding and is
            /// refused by the form octet and length checks. Subgroup membership needs no check: the
            /// cofactor is 1.
            ///
            /// # Errors
            ///
            /// [`Error::Truncated`], [`Error::TooLong`] or [`Error::Invalid`].
            pub fn from_sec1_uncompressed(bytes: &[u8]) -> Result<Self, Error> {
                if bytes.len() < POINT_LEN {
                    return Err(Error::Truncated);
                }
                if bytes.len() > POINT_LEN {
                    return Err(Error::TooLong("uncompressed point"));
                }
                if bytes[0] != 4 {
                    return Err(Error::Invalid("not an uncompressed point"));
                }
                let x = limbs_from_be::<$n>(&bytes[1..=SCALAR_LEN]);
                let y = limbs_from_be::<$n>(&bytes[1 + SCALAR_LEN..]);
                if !lt(&x, &CURVE.fp.m) || !lt(&y, &CURVE.fp.m) {
                    return Err(Error::Invalid("coordinate not below p"));
                }
                if !CURVE.on_curve(&CURVE.fp.to_mont(&x), &CURVE.fp.to_mont(&y)) {
                    return Err(Error::Invalid("point not on the curve"));
                }
                let mut out = [0u8; POINT_LEN];
                out.copy_from_slice(bytes);
                Ok(Self(out))
            }

            /// The SEC1 uncompressed encoding `0x04 || X || Y`.
            #[must_use]
            pub fn to_sec1_uncompressed(&self) -> [u8; POINT_LEN] {
                self.0
            }

            /// Parses and validates a SEC1 compressed point `0x02 || X` or `0x03 || X` (the octet is `2 + (Y mod 2)`),
            /// by point decompression (SP 800-186 D.2.1): `x` below `p`, `x^3 + a x + b` a square, the root chosen by
            /// the parity of `Y`. The result is on the curve by construction. Variable time, which is fine: the
            /// point is public.
            ///
            /// # Errors
            ///
            /// [`Error::Truncated`], [`Error::TooLong`] or [`Error::Invalid`].
            pub fn from_sec1_compressed(bytes: &[u8]) -> Result<Self, Error> {
                if bytes.len() < COMPRESSED_LEN {
                    return Err(Error::Truncated);
                }
                if bytes.len() > COMPRESSED_LEN {
                    return Err(Error::TooLong("compressed point"));
                }
                if bytes[0] != 2 && bytes[0] != 3 {
                    return Err(Error::Invalid("not a compressed point"));
                }
                let x = limbs_from_be::<$n>(&bytes[1..]);
                if !lt(&x, &CURVE.fp.m) {
                    return Err(Error::Invalid("coordinate not below p"));
                }
                let xm = CURVE.fp.to_mont(&x);
                let Some(ym) = CURVE.decompress_vartime(&xm, bytes[0] == 3) else {
                    return Err(Error::Invalid("x is not the abscissa of a point"));
                };
                Ok(Self::from_affine_mont(&xm, &ym))
            }

            /// Parses a SEC1 point in either of the forms a public key travels in: `0x04` (uncompressed) or `0x02`
            /// and `0x03` (compressed). The single octet `0x00` (the identity) and the hybrid forms `0x06` and
            /// `0x07` are refused.
            ///
            /// # Errors
            ///
            /// [`Error::Truncated`], [`Error::TooLong`] or [`Error::Invalid`].
            pub fn from_sec1(bytes: &[u8]) -> Result<Self, Error> {
                match bytes.first() {
                    None => Err(Error::Truncated),
                    Some(2 | 3) => Self::from_sec1_compressed(bytes),
                    Some(4) => Self::from_sec1_uncompressed(bytes),
                    Some(0) => Err(Error::Invalid("the identity is not a public key")),
                    Some(_) => Err(Error::Invalid("unknown or hybrid point form")),
                }
            }

            /// The SEC1 compressed encoding `(2 + Y mod 2) || X`.
            #[must_use]
            pub fn to_sec1_compressed(&self) -> [u8; COMPRESSED_LEN] {
                let mut out = [0u8; COMPRESSED_LEN];
                out[0] = 2 | (self.0[POINT_LEN - 1] & 1);
                out[1..].copy_from_slice(&self.0[1..=SCALAR_LEN]);
                out
            }

            /// Parses the bare `X || Y` form, [`XY_LEN`] octets with no leading form octet, that DNSSEC puts in a
            /// DNSKEY for ECDSA (RFC 6605 section 4) and that some other protocols use; validated as
            /// [`PublicKey::from_sec1_uncompressed`] is.
            ///
            /// # Errors
            ///
            /// [`Error::Truncated`], [`Error::TooLong`] or [`Error::Invalid`].
            pub fn from_xy(bytes: &[u8]) -> Result<Self, Error> {
                if bytes.len() < XY_LEN {
                    return Err(Error::Truncated);
                }
                if bytes.len() > XY_LEN {
                    return Err(Error::TooLong("X || Y"));
                }
                let mut full = [0u8; POINT_LEN];
                full[0] = 4;
                full[1..].copy_from_slice(bytes);
                Self::from_sec1_uncompressed(&full)
            }

            /// The bare `X || Y` form, [`XY_LEN`] octets.
            #[must_use]
            pub fn to_xy(&self) -> [u8; XY_LEN] {
                let mut out = [0u8; XY_LEN];
                out.copy_from_slice(&self.0[1..]);
                out
            }

            /// Affine coordinates in Montgomery form.
            pub(crate) fn affine_mont(&self) -> ([u64; $n], [u64; $n]) {
                let x = limbs_from_be::<$n>(&self.0[1..=SCALAR_LEN]);
                let y = limbs_from_be::<$n>(&self.0[1 + SCALAR_LEN..]);
                (CURVE.fp.to_mont(&x), CURVE.fp.to_mont(&y))
            }
        }

        /// The ECDH shared secret `Z`: the x-coordinate of the shared point, always [`SCALAR_LEN`] octets with
        /// leading zeros kept (RFC 8446 7.4.2). It is redacted from `Debug` and overwritten when dropped.
        pub struct SharedSecret([u8; SCALAR_LEN]);

        impl SharedSecret {
            /// The secret octets.
            #[must_use]
            pub fn as_bytes(&self) -> &[u8; SCALAR_LEN] {
                &self.0
            }
        }

        impl core::fmt::Debug for SharedSecret {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(concat!($name, " SharedSecret(..)"))
            }
        }

        impl Drop for SharedSecret {
            fn drop(&mut self) {
                wipe(&mut self.0);
            }
        }

        /// Whether two key pairs compute the same shared secret; for the pair-wise consistency test.
        #[cfg(feature = "fips-mode")]
        fn agree_on_one_point(
            a: &SecretKey,
            a_public: &PublicKey,
            b: &SecretKey,
            b_public: &PublicKey,
        ) -> bool {
            match (ecdh_unchecked(a, b_public), ecdh_unchecked(b, a_public)) {
                (Ok(x), Ok(y)) => crate::ct::eq(x.as_bytes(), y.as_bytes()),
                _ => false,
            }
        }

        /// ECDH (ECKAS-DH1 with the identity KDF, as TLS 1.3 uses it): the x-coordinate of `d * Q`.
        ///
        /// The peer key is already validated by [`PublicKey`]. Because `n` is prime and the cofactor is 1, a
        /// valid `Q` and `d` in `[1, n - 1]` never produce the identity; that case is still checked.
        ///
        /// # Errors
        ///
        /// [`Error::Invalid`] if the product is the identity (unreachable for validated inputs).
        pub fn ecdh(secret: &SecretKey, peer: &PublicKey) -> Result<SharedSecret, Error> {
            #[cfg(feature = "fips-mode")]
            fips_ecdh_gate()?;
            ecdh_unchecked(secret, peer)
        }

        /// [`ecdh`] after the rules of `policy`: ECDH allowed and this curve allowed.
        ///
        /// # Errors
        ///
        /// [`Error::Policy`] for a refusal; otherwise as [`ecdh`].
        pub fn ecdh_under_policy(
            secret: &SecretKey,
            peer: &PublicKey,
            policy: &crate::policy::Policy,
        ) -> Result<SharedSecret, Error> {
            policy.check_alg(crate::policy::Alg::Ecdh)?;
            policy.check_curve(CURVE_ID)?;
            ecdh(secret, peer)
        }

        /// [`ecdh`] without the gate of the FIPS mode: for that mode's own self-tests and checks.
        pub(crate) fn ecdh_unchecked(
            secret: &SecretKey,
            peer: &PublicKey,
        ) -> Result<SharedSecret, Error> {
            let (x, y) = peer.affine_mont();
            let shared = Secret::new(CURVE.mul(&secret.limbs(), &CURVE.from_affine(&x, &y)));
            let mut sx = SecretLimbs::<$n>::new([0; $n]);
            let mut sy = SecretLimbs::<$n>::new([0; $n]);
            let Some(()) = CURVE.to_affine_into(&shared, &mut sx, &mut sy) else {
                return Err(Error::Invalid("shared point is the identity"));
            };
            let plain = SecretLimbs::<$n>::new(CURVE.fp.from_mont(&sx));
            let mut out = [0u8; SCALAR_LEN];
            limbs_to_be(&plain, &mut out);
            let shared_secret = SharedSecret(out);
            wipe(&mut out);
            Ok(shared_secret)
        }
    };
}

pub(crate) use nist_curve_api;

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// Affine coordinates of a projective point, or `None` for the identity.
    fn affine<const N: usize>(c: &Curve<N>, p: &Proj<N>) -> Option<([u64; N], [u64; N])> {
        c.to_affine(p)
    }

    /// The general-`a` formulas (algorithms 1 and 3 of RCB 2016) and the `a = -3` ones (algorithms 4 and 6) are
    /// different programs for the same group law: on P-256 and P-384, where both apply, they agree on every pair
    /// of inputs, including the cases a complete formula must not special-case: doubling through the addition
    /// formula, `P + (-P)`, and the identity as either operand.
    fn general_agrees_with_minus_3<const N: usize>(c: &Curve<N>) {
        let g = c.generator();
        let inf = c.infinity();
        let neg = |p: &Proj<N>| Proj {
            x: p.x,
            y: c.fp.sub(&[0; N], &p.y),
            z: p.z,
        };
        let mut pts = vec![inf, g, neg(&g)];
        let mut cur = g;
        for _ in 0..6 {
            cur = c.double_a_minus_3(&cur);
            pts.push(cur);
            cur = c.add_a_minus_3(&cur, &g);
            pts.push(cur);
        }
        // the same point in a different projective representative: (X l : Y l : Z l)
        let l = c.fp.to_mont(&{
            let mut v = [0u64; N];
            v[0] = 0x1234_5678_9abc_def1;
            v
        });
        let scaled = Proj {
            x: c.fp.mul(&g.x, &l),
            y: c.fp.mul(&g.y, &l),
            z: l,
        };
        pts.push(scaled);
        for p in &pts {
            let d1 = affine(c, &c.double_a_minus_3(p));
            let d2 = affine(c, &c.double_any_a(p));
            assert_eq!(d1, d2, "doubling");
            for q in &pts {
                let s1 = affine(c, &c.add_a_minus_3(p, q));
                let s2 = affine(c, &c.add_any_a(p, q));
                assert_eq!(s1, s2, "addition");
            }
        }
        // P + P through the addition formula is 2 P
        assert_eq!(
            affine(c, &c.add_any_a(&g, &g)),
            affine(c, &c.double_any_a(&g))
        );
        // P + (-P) is the identity
        assert!(affine(c, &c.add_any_a(&g, &neg(&g))).is_none());
    }

    #[test]
    fn general_a_formulas_agree_with_the_a_minus_3_formulas() {
        general_agrees_with_minus_3(&crate::p256::CURVE);
        general_agrees_with_minus_3(&crate::p384::CURVE);
    }

    /// On a curve with `a != -3` only the general formulas run: the group law holds for them. Addition is
    /// commutative and associative, doubling is addition of a point to itself (through the addition formula, which
    /// has no special case), `P + (-P)` and `P + O` behave, `[k] P` by the windowed multiplier equals repeated
    /// addition, and `[n] G` is the identity. A wrong coefficient position in either formula breaks one of these.
    fn group_law_on<const N: usize>(c: &Curve<N>) {
        let g = c.generator();
        let neg = |p: &Proj<N>| Proj {
            x: p.x,
            y: c.fp.sub(&[0; N], &p.y),
            z: p.z,
        };
        let same = |p: &Proj<N>, q: &Proj<N>| affine(c, p) == affine(c, q);
        let k = |n: u64| {
            let mut v = [0u64; N];
            v[0] = n;
            v
        };
        let (p, q, r) = (
            c.mul(&k(1_000_003), &g),
            c.mul(&k(77), &g),
            c.mul(&k(9_999_999_967), &g),
        );
        assert!(same(&c.add(&p, &q), &c.add(&q, &p)), "commutative");
        assert!(
            same(&c.add(&c.add(&p, &q), &r), &c.add(&p, &c.add(&q, &r))),
            "associative"
        );
        assert!(same(&c.add(&p, &p), &c.double(&p)), "P + P = 2 P");
        assert!(affine(c, &c.add(&p, &neg(&p))).is_none(), "P + (-P)");
        assert!(same(&c.add(&p, &c.infinity()), &p), "P + O");
        assert!(
            same(&c.add(&c.infinity(), &c.infinity()), &c.infinity()),
            "O + O"
        );
        // [k] G by the windowed multiplier against repeated addition
        let mut acc = c.infinity();
        for i in 1..=40u64 {
            acc = c.add(&acc, &g);
            assert!(same(&acc, &c.mul(&k(i), &g)), "[{i}] G");
        }
        // the order is the one the curve says: [n - 1] G = -G
        let mut nm1 = *c.order();
        nm1[0] -= 1;
        assert!(same(&c.mul(&nm1, &g), &neg(&g)), "[n - 1] G = -G");
        assert!(
            affine(c, &c.add(&c.mul(&nm1, &g), &g)).is_none(),
            "[n] G = O"
        );
        // a point on the curve stays on it
        let (x, y) = affine(c, &c.mul(&k(31337), &g)).unwrap();
        assert!(c.on_curve(&x, &y));
        assert!(!c.on_curve(&x, &c.fp.add(&y, &c.fp.one())));
    }

    #[cfg(feature = "brainpool")]
    #[test]
    fn the_group_law_holds_on_the_brainpool_curves_where_a_is_not_minus_3() {
        const {
            assert!(!crate::bp256r1::CURVE.a_is_minus_3 && !crate::bp512r1::CURVE.a_is_minus_3);
        }
        group_law_on(&crate::bp224r1::CURVE);
        group_law_on(&crate::bp256r1::CURVE);
        group_law_on(&crate::bp320r1::CURVE);
        group_law_on(&crate::bp384r1::CURVE);
        group_law_on(&crate::bp512r1::CURVE);
    }

    #[test]
    fn the_group_law_holds_on_the_curves_with_a_equal_to_minus_3() {
        const {
            assert!(crate::p224::CURVE.a_is_minus_3 && crate::p256::CURVE.a_is_minus_3);
        }
        group_law_on(&crate::p224::CURVE);
        group_law_on(&crate::p256::CURVE);
        group_law_on(&crate::p384::CURVE);
        group_law_on(&crate::p521::CURVE);
    }

    /// Every ordered pair of points, exhaustively, on tiny curves of odd order (where the formulas of RCB 2016 are
    /// complete): the identity, every affine point and every point again under a second projective representative,
    /// added by the complete formulas, compared with the textbook chord-and-tangent law computed in plain integers.
    /// This covers `P + P`, `P + (-P)`, `P + O`, `O + O` and every doubling, for `a = 0`, for `a = -3`, for an `a`
    /// below `-3` and for generic `a`, through algorithms 1 and 3 (any `a`) and, where `a = -3`, algorithms 4 and 6.
    #[test]
    #[allow(clippy::too_many_lines)] // one exhaustive enumeration, clearer undivided
    fn the_complete_formulas_are_exact_for_every_pair_on_tiny_curves() {
        fn is_prime(n: u64) -> bool {
            n >= 2 && (2..n).take_while(|d| d * d <= n).all(|d| n % d != 0)
        }
        // Textbook affine group law on `y^2 = x^3 + a x + b` over `F_p`; `None` is the identity.
        fn law(p: u64, a: u64, l: Option<(u64, u64)>, r: Option<(u64, u64)>) -> Option<(u64, u64)> {
            let inv = |v: u64| (1..p).find(|w| (v * w) % p == 1).unwrap();
            let (Some((x1, y1)), Some((x2, y2))) = (l, r) else {
                return l.or(r);
            };
            let lam = if x1 == x2 {
                if (y1 + y2) % p == 0 {
                    return None;
                }
                ((3 * x1 % p * x1 + a) % p) * inv(2 * y1 % p) % p
            } else {
                ((y2 + p - y1) % p) * inv((x2 + p - x1) % p) % p
            };
            let x3 = (lam * lam % p + 2 * p - x1 - x2) % p;
            let y3 = (lam * ((x1 + p - x3) % p) % p + p - y1) % p;
            Some((x3, y3))
        }
        let hex = |v: u64| alloc::format!("{v:016x}");
        let mut curves = 0;
        for p in [101u64, 103, 107, 109, 127] {
            for a in [0, p - 3, p - 7, p - 1, 1, 5, p - 20] {
                let mut kept = 0;
                for b in 1..p {
                    if (4 * a * a % p * a + 27 * b % p * b) % p == 0 {
                        continue; // singular
                    }
                    let pts: vec::Vec<(u64, u64)> = (0..p)
                        .flat_map(|x| (0..p).map(move |y| (x, y)))
                        .filter(|&(x, y)| y * y % p == (x * x % p * x + a * x + b) % p)
                        .collect();
                    if (pts.len() + 1) % 2 == 0 {
                        continue; // even order: a point of order 2 exists, the formulas are not complete
                    }
                    let (gx, gy) = pts[0];
                    let order = pts.len() as u64 + 1;
                    let c = Curve::<1>::with_a(
                        &hex(p),
                        &hex(order),
                        &hex(a),
                        &hex(b),
                        &hex(gx),
                        &hex(gy),
                    );
                    assert_eq!(c.a_is_minus_3, a == p - 3, "a = {a}, p = {p}");
                    let m = |v: u64| c.fp.to_mont(&[v]);
                    let back = |p: &Proj<1>| {
                        affine(&c, p).map(|(x, y)| (c.fp.from_mont(&x)[0], c.fp.from_mont(&y)[0]))
                    };
                    // every point as `Option`, with two representatives each
                    let mut all: vec::Vec<(Option<(u64, u64)>, Proj<1>)> =
                        vec![(None, c.infinity())];
                    all.push((
                        None,
                        Proj {
                            x: [0; 1],
                            y: m(7),
                            z: [0; 1],
                        },
                    ));
                    for &(x, y) in &pts {
                        all.push((Some((x, y)), c.from_affine(&m(x), &m(y))));
                        let l = m(3);
                        all.push((
                            Some((x, y)),
                            Proj {
                                x: c.fp.mul(&m(x), &l),
                                y: c.fp.mul(&m(y), &l),
                                z: l,
                            },
                        ));
                    }
                    for (lp, pp) in &all {
                        let two = law(p, a, *lp, *lp);
                        assert_eq!(
                            back(&c.double(pp)),
                            two,
                            "double, p = {p}, a = {a}, b = {b}, {lp:?}"
                        );
                        assert_eq!(
                            back(&c.double_any_a(pp)),
                            two,
                            "double any a, p = {p}, a = {a}, b = {b}, {lp:?}"
                        );
                        if c.a_is_minus_3 {
                            assert_eq!(
                                back(&c.double_a_minus_3(pp)),
                                two,
                                "double -3, p = {p}, b = {b}, {lp:?}"
                            );
                        }
                        for (lq, qq) in &all {
                            let want = law(p, a, *lp, *lq);
                            assert_eq!(
                                back(&c.add_any_a(pp, qq)),
                                want,
                                "add any a, p = {p}, a = {a}, b = {b}, {lp:?} + {lq:?}"
                            );
                            if c.a_is_minus_3 {
                                assert_eq!(
                                    back(&c.add_a_minus_3(pp, qq)),
                                    want,
                                    "add -3, p = {p}, b = {b}, {lp:?} + {lq:?}"
                                );
                            }
                        }
                    }
                    curves += 1;
                    kept += 1;
                    if kept == 2 {
                        break;
                    }
                }
            }
        }
        assert!(curves >= 30, "{curves} curves exercised");
        assert!(is_prime(101) && is_prime(127));
    }

    /// The square root of `rhs(x)` for the P-224 prime (`p = 1 mod 4`, so Tonelli-Shanks proper runs) and for
    /// a prime with `p = 3 mod 4`: the result squares back, every residue has a root and every non-residue none.
    #[test]
    fn square_roots_exist_exactly_for_residues_for_both_kinds_of_prime() {
        fn check<const N: usize>(f: &Field<N>) {
            let (mut roots, mut none) = (0, 0);
            for n in 1u64..200 {
                let mut v = [0u64; N];
                v[0] = n;
                let m = f.to_mont(&v);
                if let Some(r) = sqrt_vartime(f, &m) {
                    assert_eq!(f.sqr(&r), m, "{n}");
                    roots += 1;
                } else {
                    none += 1;
                    // Euler: a non-residue to the power (p - 1) / 2 is -1
                    let mut one = [0u64; N];
                    one[0] = 1;
                    let (pm1, _) = sub_n(&f.m, &one);
                    let half = shr_small(&pm1, 1, 0);
                    assert_eq!(f.pow(&m, &half), f.sub(&[0; N], &f.one()), "{n}");
                }
            }
            assert!(
                roots > 60 && none > 60,
                "{roots} residues, {none} non-residues"
            );
            assert_eq!(sqrt_vartime(f, &[0; N]), Some([0; N]));
        }
        check(&crate::p224::CURVE.fp);
        check(&crate::p256::CURVE.fp);
        check(&crate::p521::CURVE.fp);
    }
}
