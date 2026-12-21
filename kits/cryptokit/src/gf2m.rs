//! The binary-field Weierstrass curves `y^2 + x y = x^3 + a x^2 + b` over GF(2^m) of NIST SP 800-186 section 3.3 (K-233,
//! K-283, K-409, K-571, B-233, B-283, B-409, B-571), in polynomial basis.
//!
//! # Field
//!
//! An element is `[u64; N]`, little-endian limbs, bit `i` the coefficient of `z^i`, with every bit from `m` up zero. The
//! reduction polynomial `f(z)` is the trinomial or pentanomial SP 800-186 prints for the curve; its exponents are public
//! constants of the curve. Addition is XOR. Multiplication is the schoolbook carry-less product with the reduction folded
//! into the shift: `result ^= (bit i of b) & (a * z^i mod f)`, for every `i < m`, where `a z mod f` is a one-bit left
//! shift and a masked XOR of `f`. The loop count is `m`, a constant of the curve, every bit of `b` is applied through a
//! full-width mask, and no index or branch depends on a value: multiplication, squaring (the same code) and inversion
//! (the fixed-structure power `a^(2^m - 2)`, as an addition chain on the public exponent `m - 1`) are constant time in
//! the Rust sense of [`crate::ct`]. Trace and half-trace, square roots and point decompression branch on values and are for
//! public data only (a public key being parsed).
//!
//! # Points
//!
//! Points are in the projective coordinates `(X : Y : Z)` with `x = X / Z` and `y = Y / Z^2` (the coordinates of Lopez and
//! Dahab). **The formulas below were derived here from the affine group law of SP 800-186 appendix A.2.1**, not copied from
//! a paper: with `lambda = (y1 + y2) / (x1 + x2)`, `x3 = lambda^2 + lambda + a + x1 + x2`, `y3 = lambda (x1 + x3) + x3 + y1`
//! for addition and `x3 = x1^2 + b / x1^2`, `y3 = x1^2 + (lambda + 1) x3` with `lambda = x1 + y1 / x1` for doubling, clearing
//! denominators:
//!
//! * doubling: `S = X Z`, `Z3 = S^2`, `X3 = X^4 + b Z^4`, `Y3 = X^4 Z3 + S (X^2 + Y + S) X3`;
//! * addition: `A = Y1 Z2^2 + Y2 Z1^2`, `B = X1 Z2 + X2 Z1`, `C = Z1 Z2`, `Z3 = (B C)^2`,
//!   `X3 = A^2 + A B C + a (B C)^2 + B^3 C`,
//!   `Y3 = A B C (X1 Z1 Z2^2 B^2 + X3) + X3 (B C)^2 + Y1 Z2^2 B^4 C^2`.
//!
//! The identity is any point with `Z = 0`. The addition is *complete* by selection: [`BinCurve::add`] always computes the
//! raw addition and the doubling of the first operand, then picks the result with masks (`P = Q`, `P = -Q`, either operand
//! the identity), so no input steers control flow. Correctness is held by tests, not by a reading of a paper: the unit
//! tests compare every formula with the affine law of the specification on every curve, and `tests/binary_curves.rs`
//! compares scalar multiples, ECDH and ECDSA with an independent big-integer implementation.
//!
//! Secret-scalar multiplication ([`BinCurve::mul`]) is a fixed 4-bit window over all `64 N` bits with a constant-time table
//! select, like the prime curves of [`crate::weier`].

#![allow(
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::too_many_lines
)]

use crate::ct::Secret;
use crate::mont::{Field, hex_limbs, is_zero_bit, mask};

/// A projective point `(X : Y : Z)`, `x = X / Z`, `y = Y / Z^2`.
#[derive(Clone, Copy)]
pub(crate) struct Ld<const N: usize> {
    pub(crate) x: [u64; N],
    pub(crate) y: [u64; N],
    pub(crate) z: [u64; N],
}

impl<const N: usize> crate::ct::Wipe for Ld<N> {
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

/// The constants of one binary curve and the arithmetic over its field.
pub(crate) struct BinCurve<const N: usize> {
    /// The field degree `m`.
    m: usize,
    /// `f(z)` with its leading term, as a bit mask.
    poly: [u64; N],
    /// The scalars modulo the group order `n`.
    pub(crate) fnn: Field<N>,
    /// `a`, which is 0 or 1 for every curve here: an all-ones mask or zero.
    a_mask: u64,
    b: [u64; N],
    gx: [u64; N],
    gy: [u64; N],
}

impl<const N: usize> BinCurve<N> {
    /// `taps` are the exponents strictly between 0 and `m` of the reduction polynomial; `a` is 0 or 1; `n`, `b`, `gx` and
    /// `gy` are big-endian hex of exactly `16 N` digits.
    pub(crate) const fn new(
        m: usize,
        taps: &[usize],
        a: u64,
        b: &str,
        n: &str,
        gx: &str,
        gy: &str,
    ) -> Self {
        assert!(a <= 1);
        assert!(m < 64 * N && m > 64 * (N - 1));
        let mut poly = [0u64; N];
        poly[m / 64] |= 1 << (m % 64);
        poly[0] |= 1;
        let mut i = 0;
        while i < taps.len() {
            poly[taps[i] / 64] |= 1 << (taps[i] % 64);
            i += 1;
        }
        Self {
            m,
            poly,
            fnn: Field::new(hex_limbs::<N>(n)),
            a_mask: 0u64.wrapping_sub(a),
            b: hex_limbs::<N>(b),
            gx: hex_limbs::<N>(gx),
            gy: hex_limbs::<N>(gy),
        }
    }

    /// The group order `n`.
    pub(crate) const fn order(&self) -> &[u64; N] {
        &self.fnn.m
    }

    /// `a` as a field element.
    fn a(&self) -> [u64; N] {
        let mut out = [0u64; N];
        out[0] = self.a_mask & 1;
        out
    }

    // ---------------------------------------------------------------------------------------------- the field

    pub(crate) fn fadd(x: &[u64; N], y: &[u64; N]) -> [u64; N] {
        let mut out = [0u64; N];
        for i in 0..N {
            out[i] = x[i] ^ y[i];
        }
        out
    }

    /// `x * z mod f`.
    fn mul_z(&self, x: &[u64; N]) -> [u64; N] {
        let carry = (x[(self.m - 1) / 64] >> ((self.m - 1) % 64)) & 1;
        let m = mask(carry);
        let mut out = [0u64; N];
        let mut low = 0u64;
        for i in 0..N {
            out[i] = ((x[i] << 1) | low) ^ (self.poly[i] & m);
            low = x[i] >> 63;
        }
        out
    }

    /// `x * y mod f`.
    pub(crate) fn fmul(&self, x: &[u64; N], y: &[u64; N]) -> [u64; N] {
        #[cfg(test)]
        crate::mont::trace::event(1);
        let mut acc = [0u64; N];
        let mut t = *x;
        for i in 0..self.m {
            let m = mask(y[i / 64] >> (i % 64));
            for j in 0..N {
                acc[j] ^= t[j] & m;
            }
            t = self.mul_z(&t);
        }
        acc
    }

    pub(crate) fn fsqr(&self, x: &[u64; N]) -> [u64; N] {
        self.fmul(x, x)
    }

    /// `x^(2^k)`.
    fn fsqr_n(&self, x: &[u64; N], k: usize) -> [u64; N] {
        let mut t = *x;
        for _ in 0..k {
            t = self.fsqr(&t);
        }
        t
    }

    /// `x^-1 = x^(2^m - 2)`, and 0 for 0. The chain `x^(2^k - 1)` for `k` up to `m - 1` follows the bits of the public
    /// number `m - 1`, then one squaring.
    pub(crate) fn finv(&self, x: &[u64; N]) -> [u64; N] {
        let e = self.m - 1;
        let top = usize::BITS - 1 - e.leading_zeros();
        let mut r = *x;
        let mut k = 1usize;
        for i in (0..top).rev() {
            let t = self.fsqr_n(&r, k);
            r = self.fmul(&t, &r);
            k *= 2;
            if (e >> i) & 1 == 1 {
                r = self.fmul(&self.fsqr(&r), x);
                k += 1;
            }
        }
        self.fsqr(&r)
    }

    /// A square root, `x^(2^(m - 1))` (SP 800-186 E.1).
    pub(crate) fn fsqrt(&self, x: &[u64; N]) -> [u64; N] {
        self.fsqr_n(x, self.m - 1)
    }

    /// Whether `x` has no bit at or above `m`.
    pub(crate) fn in_field(&self, x: &[u64; N]) -> bool {
        let mut over = [0u64; N];
        for i in 0..N {
            over[i] = x[i] & !self.mask_below_m()[i];
        }
        is_zero_bit(&over) == 1
    }

    /// A mask of the bits `0..m`.
    fn mask_below_m(&self) -> [u64; N] {
        let mut out = [u64::MAX; N];
        let top = self.m / 64;
        out[top] = (1u64 << (self.m % 64)) - 1;
        for limb in out.iter_mut().skip(top + 1) {
            *limb = 0;
        }
        out
    }

    /// Solves `alpha^2 + alpha = w` (SP 800-186 E.2, `m` odd): `None` when the trace of `w` is 1. **Public data only.**
    fn solve_quadratic_vartime(&self, w: &[u64; N]) -> Option<[u64; N]> {
        let mut t = *w;
        let mut tr = *w;
        for _ in 1..self.m {
            t = self.fsqr(&t);
            tr = Self::fadd(&tr, &t);
        }
        // the trace is 0 or 1 (an element of GF(2))
        if tr.iter().skip(1).any(|&l| l != 0) || tr[0] > 1 {
            return None; // not reachable for a field element; defensive
        }
        if tr[0] == 1 {
            return None;
        }
        let mut h = *w;
        let mut t = *w;
        for _ in 1..=(self.m - 1) / 2 {
            t = self.fsqr(&self.fsqr(&t));
            h = Self::fadd(&h, &t);
        }
        Some(h)
    }

    // ---------------------------------------------------------------------------------------------- the group

    #[allow(
        clippy::unused_self,
        reason = "a method like the other constructors of points of this curve"
    )]
    pub(crate) fn infinity(&self) -> Ld<N> {
        let mut x = [0u64; N];
        x[0] = 1;
        Ld {
            x,
            y: [0; N],
            z: [0; N],
        }
    }

    pub(crate) fn generator(&self) -> Ld<N> {
        let mut z = [0u64; N];
        z[0] = 1;
        Ld {
            x: self.gx,
            y: self.gy,
            z,
        }
    }

    pub(crate) fn from_affine(x: &[u64; N], y: &[u64; N]) -> Ld<N> {
        let mut z = [0u64; N];
        z[0] = 1;
        Ld { x: *x, y: *y, z }
    }

    /// `y^2 + x y == x^3 + a x^2 + b` for affine coordinates below `2^m`.
    pub(crate) fn on_curve(&self, x: &[u64; N], y: &[u64; N]) -> bool {
        let x2 = self.fsqr(x);
        let lhs = Self::fadd(&self.fsqr(y), &self.fmul(x, y));
        let ax2 = {
            let mut t = x2;
            for l in &mut t {
                *l &= self.a_mask;
            }
            t
        };
        let rhs = Self::fadd(&Self::fadd(&self.fmul(&x2, x), &ax2), &self.b);
        is_zero_bit(&Self::fadd(&lhs, &rhs)) == 1
    }

    /// The `y` of the compressed point `(x, t)` (SP 800-186 D.2.2 decompression). `None` when `x` is not the abscissa of a
    /// point. **Public data only.**
    pub(crate) fn decompress_vartime(&self, x: &[u64; N], t: u64) -> Option<[u64; N]> {
        if is_zero_bit(x) == 1 {
            if t == 1 {
                return None;
            }
            return Some(self.fsqrt(&self.b));
        }
        // w = x + a + b / x^2
        let xi = self.finv(x);
        let w = Self::fadd(
            &Self::fadd(x, &self.a()),
            &self.fmul(&self.b, &self.fsqr(&xi)),
        );
        let mut alpha = self.solve_quadratic_vartime(&w)?;
        if alpha[0] & 1 != t {
            alpha[0] ^= 1;
        }
        Some(self.fmul(&alpha, x))
    }

    /// `2 P`.
    pub(crate) fn double(&self, p: &Ld<N>) -> Ld<N> {
        #[cfg(test)]
        crate::mont::trace::event(2);
        let a = self.fsqr(&p.x);
        let s = self.fmul(&p.x, &p.z);
        let z3 = self.fsqr(&s);
        let x4 = self.fsqr(&a);
        let z4 = self.fsqr(&self.fsqr(&p.z));
        let x3 = Self::fadd(&x4, &self.fmul(&self.b, &z4));
        let t = Self::fadd(&Self::fadd(&a, &p.y), &s);
        let y3 = Self::fadd(&self.fmul(&x4, &z3), &self.fmul(&self.fmul(&s, &t), &x3));
        Ld {
            x: x3,
            y: y3,
            z: z3,
        }
    }

    /// The addition formula alone: right for `P != +-Q` with neither the identity; `Z3 = 0` for `P = -Q`.
    fn add_raw(&self, p: &Ld<N>, q: &Ld<N>) -> (Ld<N>, [u64; N], [u64; N]) {
        let z1s = self.fsqr(&p.z);
        let z2s = self.fsqr(&q.z);
        let a = Self::fadd(&self.fmul(&p.y, &z2s), &self.fmul(&q.y, &z1s));
        let b = Self::fadd(&self.fmul(&p.x, &q.z), &self.fmul(&q.x, &p.z));
        let c = self.fmul(&p.z, &q.z);
        let bc = self.fmul(&b, &c);
        let bc2 = self.fsqr(&bc);
        let b2 = self.fsqr(&b);
        let abc = self.fmul(&a, &bc);
        let mut abc2 = bc2;
        for l in &mut abc2 {
            *l &= self.a_mask;
        }
        let x3 = Self::fadd(
            &Self::fadd(&self.fsqr(&a), &abc),
            &Self::fadd(&abc2, &self.fmul(&bc, &b2)),
        );
        let t1 = self.fmul(&self.fmul(&self.fmul(&p.x, &p.z), &z2s), &b2);
        let t2 = self.fmul(&abc, &Self::fadd(&t1, &x3));
        let t3 = self.fmul(&x3, &bc2);
        let t4 = self.fmul(
            &self.fmul(&self.fmul(&p.y, &z2s), &self.fsqr(&b2)),
            &self.fsqr(&c),
        );
        let y3 = Self::fadd(&Self::fadd(&t2, &t3), &t4);
        (
            Ld {
                x: x3,
                y: y3,
                z: bc2,
            },
            a,
            b,
        )
    }

    /// `P + Q` for every pair, the identity and equal points included, by selection among the raw sum, the doubling of
    /// `P`, `P` and `Q`.
    pub(crate) fn add(&self, p: &Ld<N>, q: &Ld<N>) -> Ld<N> {
        #[cfg(test)]
        crate::mont::trace::event(3);
        let (raw, a, b) = self.add_raw(p, q);
        let dbl = self.double(p);
        let p_inf = mask(is_zero_bit(&p.z));
        let q_inf = mask(is_zero_bit(&q.z));
        let same = mask(is_zero_bit(&b) & is_zero_bit(&a));
        let mut out = raw;
        Self::select_into(&mut out, same, &dbl);
        Self::select_into(&mut out, q_inf, p);
        Self::select_into(&mut out, p_inf, q);
        out
    }

    /// `out = src` when `m` is all-ones.
    fn select_into(out: &mut Ld<N>, m: u64, src: &Ld<N>) {
        for i in 0..N {
            out.x[i] = (src.x[i] & m) | (out.x[i] & !m);
            out.y[i] = (src.y[i] & m) | (out.y[i] & !m);
            out.z[i] = (src.z[i] & m) | (out.z[i] & !m);
        }
    }

    /// `[0 * p, 1 * p, ..., 15 * p]`; the sequence of operations does not depend on `p`.
    fn window_table(&self, p: &Ld<N>) -> [Ld<N>; 16] {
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

    /// `t[digit]` reading every entry, so the memory access pattern does not depend on `digit`.
    fn select_entry(t: &[Ld<N>; 16], digit: u64, out: &mut Ld<N>) {
        #[cfg(test)]
        crate::mont::trace::event(6);
        *out = Ld {
            x: [0; N],
            y: [0; N],
            z: [0; N],
        };
        for (i, e) in (0u64..).zip(t.iter()) {
            let m = mask((digit ^ i).wrapping_sub(1) >> 63);
            for j in 0..N {
                out.x[j] |= e.x[j] & m;
                out.y[j] |= e.y[j] & m;
                out.z[j] |= e.z[j] & m;
            }
        }
    }

    /// `k * p` for a plain-integer scalar `k` (little-endian limbs), which may be **secret**: fixed 4-bit windows over all
    /// `64 N` bits, most significant first; every window is four doublings, one constant-time select over the 16 entries
    /// and one complete addition.
    pub(crate) fn mul(&self, k: &[u64; N], p: &Ld<N>) -> Ld<N> {
        let table = self.window_table(p);
        let digit = |w: usize| (k[w / 16] >> (4 * (w % 16))) & 15;
        let top = 16 * N - 1;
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

    /// `u * p + v * q` for **public** scalars (Shamir's trick over 4-bit windows). Variable time: only signature
    /// verification and public-key validation use it.
    pub(crate) fn mul_add_vartime(
        &self,
        u: &[u64; N],
        p: &Ld<N>,
        v: &[u64; N],
        q: &Ld<N>,
    ) -> Ld<N> {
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

    /// Affine coordinates, or `None` for the identity.
    pub(crate) fn to_affine(&self, p: &Ld<N>) -> Option<([u64; N], [u64; N])> {
        let (mut x, mut y) = ([0; N], [0; N]);
        self.to_affine_into(p, &mut x, &mut y).map(|()| (x, y))
    }

    /// [`BinCurve::to_affine`] written into the caller's limbs, for coordinates that are secret. `None` for the identity,
    /// with `x` and `y` untouched.
    pub(crate) fn to_affine_into(
        &self,
        p: &Ld<N>,
        x: &mut [u64; N],
        y: &mut [u64; N],
    ) -> Option<()> {
        if is_zero_bit(&p.z) == 1 {
            return None;
        }
        let zi = Secret::new(self.finv(&p.z));
        *x = self.fmul(&p.x, &zi);
        let zi2 = Secret::new(self.fsqr(&zi));
        *y = self.fmul(&p.y, &zi2);
        Some(())
    }

    /// The point `-P = (x, x + y)`.
    #[cfg(test)]
    pub(crate) fn negate_affine(x: &[u64; N], y: &[u64; N]) -> [u64; N] {
        Self::fadd(x, y)
    }
}

/// Generates the key and ECDH API of one binary curve in the module that invokes it. The module must define
/// `CURVE: BinCurve<$n>`.
macro_rules! binary_curve_api {
    ($n:literal, $scalar_len:literal, $coord_len:literal, $name:literal, $top_mask:literal, $id:ident, $cofactor:literal) => {
        use crate::ct::Secret;
        use crate::error::Error;
        use crate::mont::{SecretLimbs, limbs_from_be, limbs_to_be, lt, wipe};

        /// The name of this curve for a [`crate::policy::Policy`].
        pub const CURVE_ID: crate::policy::Curve = crate::policy::Curve::$id;

        /// Length in octets of a private scalar: `ceil(len(n) / 8)`.
        pub const SCALAR_LEN: usize = $scalar_len;
        /// Length in octets of a field element (a coordinate, the ECDH shared secret): `ceil(m / 8)`.
        pub const COORD_LEN: usize = $coord_len;
        /// Length in octets of an uncompressed SEC1 point: `0x04 || X || Y`.
        pub const POINT_LEN: usize = 1 + 2 * $coord_len;
        /// Length in octets of a compressed SEC1 point: `0x02 or 0x03 || X`.
        pub const COMPRESSED_LEN: usize = 1 + $coord_len;
        /// Length in octets of the bare `X || Y` form.
        pub const XY_LEN: usize = 2 * $coord_len;
        /// The cofactor `h = #E / n` of the curve (SP 800-186 section 3.3): 4 for a Koblitz curve, 2 for a random one.
        /// [`ecdh_cofactor`] multiplies by it.
        pub const COFACTOR: u32 = $cofactor;

        /// The FIPS mode of this crate has no self-test for the binary curves, so it refuses them (SP 800-56A rev. 3 table 24
        /// lists them for key agreement; SP 800-186 section 3.3 deprecates them: `docs/notes/ec-binary.md`).
        #[cfg(feature = "fips-mode")]
        fn fips_ecdh_gate() -> Result<(), Error> {
            crate::fips::restrict(
                false,
                concat!(
                    "FIPS mode: ",
                    $name,
                    " has no known-answer self-test in this crate, so it is refused (SP 800-186 section 3.3 deprecates it)"
                ),
            )
        }

        /// [`fips_ecdh_gate`] for a function that cannot return an error.
        #[cfg(feature = "fips-mode")]
        fn fips_ecdh_assert() {
            crate::fips::forbid_unless(
                false,
                concat!("FIPS mode: ", $name, " has no known-answer self-test in this crate"),
            );
        }

        /// A private key: an integer `d` with `1 <= d <= n - 1`, held as big-endian octets.
        ///
        /// The value is never printed by `Debug` and is overwritten when dropped (best effort).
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
            /// [`Error::Truncated`] or [`Error::TooLong`] for a wrong length, [`Error::Invalid`] when the integer is zero
            /// or not below the group order.
            pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
                if bytes.len() < SCALAR_LEN {
                    return Err(Error::Truncated);
                }
                if bytes.len() > SCALAR_LEN {
                    return Err(Error::TooLong("private scalar"));
                }
                let d = SecretLimbs::<$n>::new(limbs_from_be::<$n>(bytes));
                if crate::mont::is_zero_bit(&d) == 1 || !lt(&d, CURVE.order()) {
                    return Err(Error::Invalid("private scalar outside [1, n-1]"));
                }
                let mut key = Self([0u8; SCALAR_LEN]);
                key.0.copy_from_slice(bytes);
                Ok(key)
            }

            /// Key generation by rejection sampling: the caller supplies [`SCALAR_LEN`] octets from a cryptographically
            /// secure source, the bits above the order's length are discarded, and the octets are the key when they fall in
            /// `[1, n - 1]`. For the curves whose order is close to a power of two this rejects rarely; for K-233 (an order
            /// just above `2^231` in 232 bits) about half of all draws. The caller draws fresh octets and calls again.
            ///
            /// # Errors
            ///
            /// [`Error::Invalid`] when the octets are out of range; never reuse rejected octets.
            pub fn from_random_octets(octets: &[u8]) -> Result<Self, Error> {
                #[cfg(feature = "fips-mode")]
                fips_ecdh_gate()?;
                Self::from_random_octets_unchecked(octets)
            }

            /// [`from_random_octets`](Self::from_random_octets) without the gate of the FIPS mode.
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

            /// [`public_key`](Self::public_key) without the gate of the FIPS mode.
            pub(crate) fn public_key_unchecked(&self) -> PublicKey {
                let q = Secret::new(CURVE.mul(&self.limbs(), &CURVE.generator()));
                let (x, y) = CURVE
                    .to_affine(&q)
                    .expect("d in [1, n-1] cannot give the identity");
                PublicKey::from_affine(&x, &y)
            }
        }

        /// A validated public key: an uncompressed point that is on the curve, is not the identity and has order `n`
        /// (full public-key validation, SP 800-186 D.1.4.2).
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub struct PublicKey([u8; POINT_LEN]);

        impl PublicKey {
            fn from_affine(x: &[u64; $n], y: &[u64; $n]) -> Self {
                let mut out = [0u8; POINT_LEN];
                out[0] = 4;
                let (xb, yb) = out[1..].split_at_mut(COORD_LEN);
                limbs_to_be(x, xb);
                limbs_to_be(y, yb);
                Self(out)
            }

            /// Full validation of affine coordinates: both are polynomials of degree below `m`, the point satisfies the
            /// curve equation, is not the identity and `n Q` is the identity. Variable time (a public point).
            fn validated(x: &[u64; $n], y: &[u64; $n]) -> Result<Self, Error> {
                if !CURVE.in_field(x) || !CURVE.in_field(y) {
                    return Err(Error::Invalid("coordinate not a polynomial of degree below m"));
                }
                if !CURVE.on_curve(x, y) {
                    return Err(Error::Invalid("point not on the curve"));
                }
                let q = BinCurve::<$n>::from_affine(x, y);
                let nq = CURVE.mul(CURVE.order(), &q);
                if crate::mont::is_zero_bit(&nq.z) != 1 {
                    return Err(Error::Invalid("point is not of order n"));
                }
                Ok(Self::from_affine(x, y))
            }

            /// Parses and validates a SEC1 uncompressed point.
            ///
            /// Checks, in order: exact length, the `0x04` form octet, both coordinates polynomials below `2^m`, the curve
            /// equation, and `n Q = infinity` (the cofactor is 2 or 4, so a point on the curve need not have order `n`).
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
                let x = limbs_from_be::<$n>(&bytes[1..=COORD_LEN]);
                let y = limbs_from_be::<$n>(&bytes[1 + COORD_LEN..]);
                Self::validated(&x, &y)
            }

            /// The SEC1 uncompressed encoding `0x04 || X || Y`.
            #[must_use]
            pub fn to_sec1_uncompressed(&self) -> [u8; POINT_LEN] {
                self.0
            }

            /// Parses and validates a SEC1 compressed point `0x02 || X` or `0x03 || X`, where the octet is `2 + t` and `t` is
            /// the lowest coefficient of `y / x` (SP 800-186 D.2.2; the octet mapping is SEC 1's, which is not served: see
            /// `docs/notes/ec-binary.md`). `x = 0` has `t = 0` only. Then the full validation of
            /// [`from_sec1_uncompressed`](Self::from_sec1_uncompressed).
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
                if !CURVE.in_field(&x) {
                    return Err(Error::Invalid("coordinate not a polynomial of degree below m"));
                }
                let Some(y) = CURVE.decompress_vartime(&x, u64::from(bytes[0] & 1)) else {
                    return Err(Error::Invalid("x is not the abscissa of a point"));
                };
                Self::validated(&x, &y)
            }

            /// Parses a SEC1 point in either form a public key travels in: `0x04` or `0x02`/`0x03`. The single octet
            /// `0x00` and the hybrid forms `0x06` and `0x07` are refused.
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

            /// The SEC1 compressed encoding `(2 + t) || X`, `t` the lowest coefficient of `y / x` (0 for `x = 0`).
            #[must_use]
            pub fn to_sec1_compressed(&self) -> [u8; COMPRESSED_LEN] {
                let x = limbs_from_be::<$n>(&self.0[1..=COORD_LEN]);
                let y = limbs_from_be::<$n>(&self.0[1 + COORD_LEN..]);
                let t = if crate::mont::is_zero_bit(&x) == 1 {
                    0
                } else {
                    CURVE.fmul(&y, &CURVE.finv(&x))[0] & 1
                };
                let mut out = [0u8; COMPRESSED_LEN];
                out[0] = 2 + u8::try_from(t).expect("one bit");
                out[1..].copy_from_slice(&self.0[1..=COORD_LEN]);
                out
            }

            /// Parses the bare `X || Y` form, [`XY_LEN`] octets with no form octet; validated as
            /// [`from_sec1_uncompressed`](Self::from_sec1_uncompressed) is.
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

            /// The bare `X || Y` form.
            #[must_use]
            pub fn to_xy(&self) -> [u8; XY_LEN] {
                let mut out = [0u8; XY_LEN];
                out.copy_from_slice(&self.0[1..]);
                out
            }

            /// Affine coordinates.
            pub(crate) fn affine(&self) -> ([u64; $n], [u64; $n]) {
                (
                    limbs_from_be::<$n>(&self.0[1..=COORD_LEN]),
                    limbs_from_be::<$n>(&self.0[1 + COORD_LEN..]),
                )
            }
        }

        /// The ECDH shared secret `Z`: the x-coordinate of the shared point as [`COORD_LEN`] octets, leading zeros kept. It
        /// is redacted from `Debug` and overwritten when dropped.
        pub struct SharedSecret([u8; COORD_LEN]);

        impl SharedSecret {
            /// The secret octets.
            #[must_use]
            pub fn as_bytes(&self) -> &[u8; COORD_LEN] {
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

        /// ECDH **without** cofactor multiplication: the x-coordinate of `d * Q`. The peer key is already fully validated by
        /// [`PublicKey`], so `Q` has order `n` and the result is never the identity for `d` in `[1, n - 1]`; that case is
        /// still checked.
        ///
        /// This is the primitive of SEC 1 section 3.3.1 (ECDH), not the cofactor primitive of SP 800-56A rev. 3 section
        /// 5.7.1.2 or SEC 1 section 3.3.2, which computes `h * d * Q` and which RFC 5656 section 4 requires for SSH.
        /// For a peer key of order `n`, as every [`PublicKey`] is, the two shared secrets differ (the second is the first
        /// multiplied by `h`, here 2 or 4), so two parties must use the same one: use [`ecdh_cofactor`] to interoperate
        /// with a peer that follows those documents.
        ///
        /// # Errors
        ///
        /// [`Error::Invalid`] if the product is the identity (unreachable for validated inputs); in the FIPS mode, a
        /// refusal.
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

        /// Cofactor ECDH: the x-coordinate of `h * d * Q`, `h` being [`COFACTOR`] (the ECC CDH primitive of SP 800-56A
        /// rev. 3 section 5.7.1.2; SEC 1 section 3.3.2, which RFC 5656 section 4 names for the SSH `ecdh-sha2-*` methods on
        /// these curves). The point `d * Q` is doubled `log2(h)` times, a public count, with the same complete doubling
        /// formula as the rest of the curve code, so nothing branches on a secret. The result is the identity only if
        /// `d * Q` is, which a validated peer key and `d` in `[1, n - 1]` exclude; the check is kept as the specification
        /// has it.
        ///
        /// Not the same value as [`ecdh`]: see there.
        ///
        /// # Errors
        ///
        /// [`Error::Invalid`] if `h * d * Q` is the identity (unreachable for validated inputs); in the FIPS mode, a
        /// refusal.
        pub fn ecdh_cofactor(secret: &SecretKey, peer: &PublicKey) -> Result<SharedSecret, Error> {
            #[cfg(feature = "fips-mode")]
            fips_ecdh_gate()?;
            ecdh_with_doublings(secret, peer, COFACTOR.trailing_zeros())
        }

        /// [`ecdh_cofactor`] after the rules of `policy`: ECDH allowed and this curve allowed.
        ///
        /// # Errors
        ///
        /// [`Error::Policy`] for a refusal; otherwise as [`ecdh_cofactor`].
        pub fn ecdh_cofactor_under_policy(
            secret: &SecretKey,
            peer: &PublicKey,
            policy: &crate::policy::Policy,
        ) -> Result<SharedSecret, Error> {
            policy.check_alg(crate::policy::Alg::Ecdh)?;
            policy.check_curve(CURVE_ID)?;
            ecdh_cofactor(secret, peer)
        }

        /// [`ecdh`] without the gate of the FIPS mode.
        pub(crate) fn ecdh_unchecked(
            secret: &SecretKey,
            peer: &PublicKey,
        ) -> Result<SharedSecret, Error> {
            ecdh_with_doublings(secret, peer, 0)
        }

        /// The x-coordinate of `2^doublings * d * Q`; `doublings` is a public constant of the curve or zero.
        fn ecdh_with_doublings(
            secret: &SecretKey,
            peer: &PublicKey,
            doublings: u32,
        ) -> Result<SharedSecret, Error> {
            let (x, y) = peer.affine();
            let mut shared = Secret::new(CURVE.mul(&secret.limbs(), &BinCurve::<$n>::from_affine(&x, &y)));
            for _ in 0..doublings {
                *shared = CURVE.double(&shared);
            }
            let mut sx = SecretLimbs::<$n>::new([0; $n]);
            let mut sy = SecretLimbs::<$n>::new([0; $n]);
            let Some(()) = CURVE.to_affine_into(&shared, &mut sx, &mut sy) else {
                return Err(Error::Invalid("shared point is the identity"));
            };
            let mut out = [0u8; COORD_LEN];
            limbs_to_be(&sx, &mut out);
            let shared_secret = SharedSecret(out);
            wipe(&mut out);
            Ok(shared_secret)
        }
    };
}

pub(crate) use binary_curve_api;

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;

    /// Every curve of the crate as `(name, closure over its checks)`: the tests below are generic in `N`, so each is run
    /// through this macro on all eight.
    macro_rules! on_all_curves {
        ($f:ident) => {{
            $f("K-233", &crate::sectk233::CURVE);
            $f("K-283", &crate::sectk283::CURVE);
            $f("K-409", &crate::sectk409::CURVE);
            $f("K-571", &crate::sectk571::CURVE);
            $f("B-233", &crate::sectb233::CURVE);
            $f("B-283", &crate::sectb283::CURVE);
            $f("B-409", &crate::sectb409::CURVE);
            $f("B-571", &crate::sectb571::CURVE);
        }};
    }

    /// A reference product: the wide carry-less product by bit shifts, then reduction by clearing the high bits one at a time
    /// from the top. Different structure from `fmul`, which folds the reduction into the shift.
    fn reference_mul<const N: usize>(c: &BinCurve<N>, x: &[u64; N], y: &[u64; N]) -> [u64; N] {
        let m = c.m;
        let mut wide = alloc::vec![0u64; 2 * N + 1];
        for i in 0..m {
            if (y[i / 64] >> (i % 64)) & 1 == 1 {
                for j in 0..N {
                    wide[(i / 64) + j] ^= x[j] << (i % 64);
                    if i % 64 != 0 {
                        wide[(i / 64) + j + 1] ^= x[j] >> (64 - i % 64);
                    }
                }
            }
        }
        for bit in (m..2 * m).rev() {
            if (wide[bit / 64] >> (bit % 64)) & 1 == 1 {
                // f(z) * z^(bit - m)
                for k in 0..=m {
                    if (c.poly[k / 64] >> (k % 64)) & 1 == 1 {
                        let at = k + bit - m;
                        wide[at / 64] ^= 1 << (at % 64);
                    }
                }
            }
        }
        let mut out = [0u64; N];
        out.copy_from_slice(&wide[..N]);
        out
    }

    /// A scrambled element of the field, from a counter.
    fn elem<const N: usize>(c: &BinCurve<N>, seed: u64) -> [u64; N] {
        let mut s = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15).wrapping_add(1);
        let mut out = [0u64; N];
        for l in &mut out {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            *l = s;
        }
        let m = c.mask_below_m();
        for i in 0..N {
            out[i] &= m[i];
        }
        out
    }

    fn field_laws<const N: usize>(name: &str, c: &BinCurve<N>) {
        let one = {
            let mut o = [0u64; N];
            o[0] = 1;
            o
        };
        for s in 1..6u64 {
            let (a, b, d) = (elem(c, s), elem(c, s + 100), elem(c, s + 200));
            assert_eq!(c.fmul(&a, &b), reference_mul(c, &a, &b), "{name} mul {s}");
            assert_eq!(c.fmul(&a, &b), c.fmul(&b, &a), "{name} commutes");
            assert_eq!(
                c.fmul(&a, &BinCurve::<N>::fadd(&b, &d)),
                BinCurve::<N>::fadd(&c.fmul(&a, &b), &c.fmul(&a, &d)),
                "{name} distributes"
            );
            assert_eq!(c.fmul(&a, &one), a, "{name} one");
            assert_eq!(c.fsqr(&a), reference_mul(c, &a, &a), "{name} sqr");
            if is_zero_bit(&a) == 0 {
                assert_eq!(c.fmul(&a, &c.finv(&a)), one, "{name} inverse {s}");
            }
            assert_eq!(c.fsqr(&c.fsqrt(&a)), a, "{name} sqrt");
            assert!(c.in_field(&a));
        }
        assert_eq!(c.finv(&[0; N]), [0; N], "{name} inverse of zero");
        // z^m = the tail of f
        let mut z = [0u64; N];
        z[0] = 2;
        let mut zm = one;
        for _ in 0..c.m {
            zm = c.fmul(&zm, &z);
        }
        let mut tail = c.poly;
        tail[c.m / 64] ^= 1 << (c.m % 64);
        assert_eq!(zm, tail, "{name}: z^m reduces to f - z^m");
        // a bit at m is outside the field
        let mut over = [0u64; N];
        over[c.m / 64] |= 1 << (c.m % 64);
        assert!(!c.in_field(&over));
    }

    #[test]
    fn the_field_arithmetic_agrees_with_a_reference_on_every_curve() {
        on_all_curves!(field_laws);
    }

    /// `Tr(x) = x + x^2 + ... + x^(2^(m-1))`, an element of GF(2) (SP 800-186 E.2).
    fn trace<const N: usize>(c: &BinCurve<N>, x: &[u64; N]) -> [u64; N] {
        let (mut t, mut tr) = (*x, *x);
        for _ in 1..c.m {
            t = c.fsqr(&t);
            tr = BinCurve::<N>::fadd(&tr, &t);
        }
        tr
    }

    /// The trace is GF(2)-linear, invariant under squaring, 0 or 1, is `m mod 2` on 1 (`m` is odd for every curve here),
    /// splits the field in halves that `alpha^2 + alpha = w` tells apart, and the inverse is a two-sided one.
    fn trace_and_inverse_identities<const N: usize>(name: &str, c: &BinCurve<N>) {
        let mut one = [0u64; N];
        one[0] = 1;
        assert_eq!(c.m % 2, 1);
        assert_eq!(trace(c, &one), one, "{name}: Tr(1) = m mod 2 = 1");
        assert_eq!(trace(c, &[0; N]), [0; N], "{name}: Tr(0) = 0");
        let (mut zeros, mut ones) = (0, 0);
        for s in 1..10u64 {
            let (a, b) = (elem(c, s), elem(c, s + 77));
            let (ta, tb) = (trace(c, &a), trace(c, &b));
            assert!(ta == [0; N] || ta == one, "{name}: Tr in GF(2)");
            assert_eq!(
                trace(c, &BinCurve::<N>::fadd(&a, &b)),
                BinCurve::<N>::fadd(&ta, &tb),
                "{name}: Tr(a + b) = Tr(a) + Tr(b)"
            );
            assert_eq!(trace(c, &c.fsqr(&a)), ta, "{name}: Tr(a^2) = Tr(a)");
            // a^2 + a has trace 0 and is solved by a, or by a + 1
            let w = BinCurve::<N>::fadd(&c.fsqr(&a), &a);
            assert_eq!(trace(c, &w), [0; N], "{name}: Tr(a^2 + a) = 0");
            let sol = c.solve_quadratic_vartime(&w).expect("trace 0");
            assert!(
                sol == a || sol == BinCurve::<N>::fadd(&a, &one),
                "{name}: the roots of alpha^2 + alpha = w"
            );
            if ta == one {
                ones += 1;
            } else {
                zeros += 1;
            }
            if is_zero_bit(&a) == 0 {
                let inv = c.finv(&a);
                assert_eq!(c.fmul(&inv, &a), one, "{name}: a^-1 * a = 1");
                assert_eq!(c.finv(&inv), a, "{name}: (a^-1)^-1 = a");
                assert_eq!(
                    c.fsqr(&inv),
                    c.finv(&c.fsqr(&a)),
                    "{name}: (a^2)^-1 = (a^-1)^2"
                );
            }
        }
        // an element of trace 1 has no solution
        if ones > 0 {
            let w = (1..10u64)
                .map(|s| elem(c, s))
                .find(|a| trace(c, a) == one)
                .expect("one");
            assert!(
                c.solve_quadratic_vartime(&w).is_none(),
                "{name}: trace 1 has no root"
            );
        }
        assert_eq!(zeros + ones, 9);
    }

    #[test]
    fn the_trace_is_linear_and_the_inverse_is_two_sided_on_every_curve() {
        on_all_curves!(trace_and_inverse_identities);
    }

    /// The affine group law of SP 800-186 A.2.1, written in the test on the field operations: the independent check of the
    /// projective formulas.
    fn affine_add<const N: usize>(
        c: &BinCurve<N>,
        p: Option<([u64; N], [u64; N])>,
        q: Option<([u64; N], [u64; N])>,
    ) -> Option<([u64; N], [u64; N])> {
        let (Some((x1, y1)), Some((x2, y2))) = (p, q) else {
            return p.or(q);
        };
        let add = BinCurve::<N>::fadd;
        if x1 == x2 {
            if y1 != y2 || is_zero_bit(&x1) == 1 {
                return None; // Q = -P (for equal x the y differ by x), or P of order 2
            }
            let lambda = add(&x1, &c.fmul(&y1, &c.finv(&x1)));
            let x3 = add(&add(&c.fsqr(&lambda), &lambda), &c.a());
            let y3 = add(&add(&c.fmul(&lambda, &add(&x1, &x3)), &x3), &y1);
            return Some((x3, y3));
        }
        let lambda = c.fmul(&add(&y1, &y2), &c.finv(&add(&x1, &x2)));
        let x3 = add(
            &add(&add(&c.fsqr(&lambda), &lambda), &c.a()),
            &add(&x1, &x2),
        );
        let y3 = add(&add(&c.fmul(&lambda, &add(&x1, &x3)), &x3), &y1);
        Some((x3, y3))
    }

    fn affine_mul<const N: usize>(
        c: &BinCurve<N>,
        k: u64,
        p: ([u64; N], [u64; N]),
    ) -> Option<([u64; N], [u64; N])> {
        let mut acc = None;
        let mut base = Some(p);
        let mut k = k;
        while k > 0 {
            if k & 1 == 1 {
                acc = affine_add(c, acc, base);
            }
            base = affine_add(c, base, base);
            k >>= 1;
        }
        acc
    }

    fn lift<const N: usize>(p: Option<([u64; N], [u64; N])>, c: &BinCurve<N>) -> Ld<N> {
        p.map_or_else(|| c.infinity(), |(x, y)| BinCurve::<N>::from_affine(&x, &y))
    }

    /// Rescales a projective point: `(X, Y, Z) -> (X l, Y l^2, Z l)`.
    fn rescale<const N: usize>(c: &BinCurve<N>, p: &Ld<N>, l: &[u64; N]) -> Ld<N> {
        Ld {
            x: c.fmul(&p.x, l),
            y: c.fmul(&p.y, &c.fsqr(l)),
            z: c.fmul(&p.z, l),
        }
    }

    fn group_law<const N: usize>(name: &str, c: &BinCurve<N>) {
        let g = (c.gx, c.gy);
        assert!(c.on_curve(&g.0, &g.1), "{name}: G on the curve");
        // multiples of G by the affine law: on the curve, and the projective formulas agree with them
        let mut pts = Vec::new();
        for k in 1..=9u64 {
            let p = affine_mul(c, k, g).expect("small multiple");
            assert!(c.on_curve(&p.0, &p.1), "{name}: {k} G on the curve");
            pts.push(p);
        }
        let l = elem(c, 7);
        for (i, p) in pts.iter().enumerate() {
            for (j, q) in pts.iter().enumerate() {
                let want = affine_add(c, Some(*p), Some(*q));
                let lp = rescale(c, &lift(Some(*p), c), &l);
                let sum = c.add(&lp, &lift(Some(*q), c));
                assert_eq!(c.to_affine(&sum), want, "{name}: P{} + P{}", i + 1, j + 1);
            }
            // doubling, by the doubling formula and by the complete addition
            let want = affine_add(c, Some(*p), Some(*p));
            let lp = rescale(c, &lift(Some(*p), c), &l);
            assert_eq!(c.to_affine(&c.double(&lp)), want, "{name}: 2 P{}", i + 1);
            // -P, the identity on either side
            let neg = (p.0, BinCurve::<N>::negate_affine(&p.0, &p.1));
            assert!(c.on_curve(&neg.0, &neg.1));
            assert!(c.to_affine(&c.add(&lp, &lift(Some(neg), c))).is_none());
            assert_eq!(c.to_affine(&c.add(&lp, &c.infinity())), Some(*p));
            assert_eq!(c.to_affine(&c.add(&c.infinity(), &lp)), Some(*p));
        }
        assert!(c.to_affine(&c.add(&c.infinity(), &c.infinity())).is_none());
        assert!(c.to_affine(&c.double(&c.infinity())).is_none());
        // scalar multiplication against the affine law, from the secret-path multiplier and the public one
        for k in [1u64, 2, 3, 15, 16, 17, 255, 1000] {
            let mut kl = [0u64; N];
            kl[0] = k;
            let want = affine_mul(c, k, g);
            assert_eq!(
                c.to_affine(&c.mul(&kl, &c.generator())),
                want,
                "{name}: [{k}]G"
            );
            let zero = [0u64; N];
            assert_eq!(
                c.to_affine(&c.mul_add_vartime(&kl, &c.generator(), &zero, &c.generator())),
                want,
                "{name}: vartime [{k}]G"
            );
        }
        // the order: n G is the identity and (n - 1) G = -G
        assert!(
            c.to_affine(&c.mul(c.order(), &c.generator())).is_none(),
            "{name}: n G"
        );
        let (nm1, _) = crate::mont::sub_n(c.order(), &{
            let mut o = [0u64; N];
            o[0] = 1;
            o
        });
        let got = c.to_affine(&c.mul(&nm1, &c.generator())).expect("point");
        assert_eq!(
            got,
            (g.0, BinCurve::<N>::negate_affine(&g.0, &g.1)),
            "{name}: (n-1) G = -G"
        );
        // the order is prime-order-subgroup sized: the cofactor kills 2 n G as well
        assert_eq!(
            c.to_affine(&c.mul_add_vartime(
                &nm1,
                &c.generator(),
                &{
                    let mut o = [0u64; N];
                    o[0] = 1;
                    o
                },
                &c.generator()
            )),
            None
        );
        // associativity on a few larger scalars
        let (k1, k2) = (elem(c, 11), elem(c, 12));
        let (mut k1, mut k2) = (k1, k2);
        // keep them below n so the products are meaningful
        k1[N - 1] &= (1u64 << 40) - 1;
        k2[N - 1] &= (1u64 << 40) - 1;
        let p1 = c.mul(&k1, &c.generator());
        let p2 = c.mul(&k2, &c.generator());
        let s1 = c.add(&p1, &p2);
        let s2 = c.add(&p2, &p1);
        assert_eq!(c.to_affine(&s1), c.to_affine(&s2), "{name}: commutes");
        let q = c.mul(&k1, &p2);
        let r = c.mul(&k2, &p1);
        assert_eq!(
            c.to_affine(&q),
            c.to_affine(&r),
            "{name}: [k1][k2]G both ways"
        );
    }

    #[test]
    fn the_projective_group_law_agrees_with_the_affine_law_of_the_specification_on_every_curve() {
        on_all_curves!(group_law);
    }

    fn decompression<const N: usize>(name: &str, c: &BinCurve<N>) {
        let (mut yes, mut no) = (0, 0);
        for s in 1..30u64 {
            let x = elem(c, s);
            for t in [0u64, 1] {
                match c.decompress_vartime(&x, t) {
                    Some(y) => {
                        yes += 1;
                        assert!(c.on_curve(&x, &y), "{name}: on the curve");
                        let ratio = c.fmul(&y, &c.finv(&x));
                        assert_eq!(ratio[0] & 1, t, "{name}: t is the low bit of y / x");
                    }
                    None => no += 1,
                }
            }
        }
        assert!(yes > 5 && no > 5, "{name}: {yes} {no}");
        // x = 0: y = sqrt(b), t must be 0
        let y = c.decompress_vartime(&[0; N], 0).expect("x = 0");
        assert_eq!(c.fsqr(&y), c.b);
        assert!(c.decompress_vartime(&[0; N], 1).is_none());
        // the generator decompresses to itself with t from its own y / x
        let t = c.fmul(&c.gy, &c.finv(&c.gx))[0] & 1;
        assert_eq!(c.decompress_vartime(&c.gx, t), Some(c.gy));
        let other = c.decompress_vartime(&c.gx, t ^ 1).expect("the other root");
        assert_eq!(other, BinCurve::<N>::fadd(&c.gx, &c.gy), "-G");
    }

    #[test]
    fn decompression_finds_the_point_with_the_asked_bit_on_every_curve() {
        on_all_curves!(decompression);
    }
}
