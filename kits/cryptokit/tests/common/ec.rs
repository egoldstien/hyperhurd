//! Test-only helpers: hex, SHA-256/384 and HMAC via the crate's own modules (for the RFC 6979 vectors), and a deliberately slow
//! from-the-definition big-integer and affine-curve reference. Nothing here is used by the library.
#![allow(
    dead_code,
    clippy::many_single_char_names,
    clippy::cast_possible_truncation
)]
// Same justification as the test crates that include this module.
#![allow(
    clippy::pedantic,
    clippy::type_complexity,
    clippy::nonminimal_bool,
    unknown_lints,
    clippy::manual_is_multiple_of,
    clippy::precedence
)]

use std::cmp::Ordering;

pub fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    assert!(digits.len() % 2 == 0, "odd hex length");
    digits
        .chunks(2)
        .map(|p| {
            let h = |c: u8| (c as char).to_digit(16).expect("hex digit") as u8;
            h(p[0]) << 4 | h(p[1])
        })
        .collect()
}

pub fn hex32(s: &str) -> [u8; 32] {
    hex(s).try_into().expect("32 octets")
}

pub struct Rng(pub u64);
impl Rng {
    pub fn next(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| (self.next() >> 24) as u8).collect()
    }
}

// ---------------------------------------------------------------- SHA-2 and HMAC (the crate's own modules)

pub fn sha256(data: &[u8]) -> Vec<u8> {
    use cryptokit::hash::Hash;
    cryptokit::sha2::Sha256::digest(data).as_bytes().to_vec()
}

pub fn sha384(data: &[u8]) -> Vec<u8> {
    use cryptokit::hash::Hash;
    cryptokit::sha2::Sha384::digest(data).as_bytes().to_vec()
}

/// `ecdsa::Hmac` over the crate's own `hmac` module.
pub struct HmacSha {
    pub bits: u32,
}

impl cryptokit::ecdsa::Hmac for HmacSha {
    fn output_len(&self) -> usize {
        (self.bits / 8) as usize
    }
    fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        use cryptokit::hmac::Hmac;
        use cryptokit::sha2::{Sha256, Sha384};
        if self.bits == 256 {
            let mut m = Hmac::<Sha256>::new(key);
            parts.iter().for_each(|p| m.update(p));
            m.finalize().as_bytes().to_vec()
        } else {
            let mut m = Hmac::<Sha384>::new(key);
            parts.iter().for_each(|p| m.update(p));
            m.finalize().as_bytes().to_vec()
        }
    }
}

// ---------------------------------------------------------------- slow big-integer reference

/// 448-bit little-endian integer, 14 x u32 limbs: enough for P-384 with room for one doubling.
pub type B = [u32; 14];

pub fn b_from_be(bytes: &[u8]) -> B {
    let mut out = [0u32; 14];
    for (i, b) in bytes.iter().rev().enumerate() {
        out[i / 4] |= u32::from(*b) << (8 * (i % 4));
    }
    out
}

pub fn b_to_be(x: &B, len: usize) -> Vec<u8> {
    (0..len)
        .rev()
        .map(|i| (x[i / 4] >> (8 * (i % 4))) as u8)
        .collect()
}

pub fn b_hex(s: &str) -> B {
    b_from_be(&hex(s))
}

pub fn cmp(a: &B, b: &B) -> Ordering {
    for i in (0..14).rev() {
        match a[i].cmp(&b[i]) {
            Ordering::Equal => {}
            o => return o,
        }
    }
    Ordering::Equal
}

pub fn is_zero(a: &B) -> bool {
    a.iter().all(|x| *x == 0)
}

pub fn add(a: &B, b: &B) -> B {
    let mut out = [0u32; 14];
    let mut c = 0u64;
    for i in 0..14 {
        let t = u64::from(a[i]) + u64::from(b[i]) + c;
        out[i] = t as u32;
        c = t >> 32;
    }
    assert_eq!(c, 0, "reference overflow");
    out
}

pub fn sub(a: &B, b: &B) -> B {
    let mut out = [0u32; 14];
    let mut br = 0i64;
    for i in 0..14 {
        let mut t = i64::from(a[i]) - i64::from(b[i]) - br;
        br = 0;
        if t < 0 {
            t += 1 << 32;
            br = 1;
        }
        out[i] = t as u32;
    }
    assert_eq!(br, 0, "reference underflow");
    out
}

pub fn shr1(a: &B) -> B {
    let mut out = [0u32; 14];
    for i in 0..14 {
        out[i] = a[i] >> 1 | if i + 1 < 14 { a[i + 1] << 31 } else { 0 };
    }
    out
}

pub fn bit(a: &B, i: usize) -> bool {
    (a[i / 32] >> (i % 32)) & 1 == 1
}

pub fn addmod(a: &B, b: &B, m: &B) -> B {
    let s = add(a, b);
    if cmp(&s, m) != Ordering::Less {
        sub(&s, m)
    } else {
        s
    }
}

pub fn submod(a: &B, b: &B, m: &B) -> B {
    if cmp(a, b) == Ordering::Less {
        sub(&add(a, m), b)
    } else {
        sub(a, b)
    }
}

/// Schoolbook shift-and-add multiplication modulo `m`: a deliberately different algorithm from the library's.
pub fn mulmod(a: &B, b: &B, m: &B) -> B {
    let mut r = [0u32; 14];
    for i in (0..448).rev() {
        r = addmod(&r, &r, m);
        if bit(b, i) {
            r = addmod(&r, a, m);
        }
    }
    r
}

pub fn invmod(a: &B, m: &B) -> B {
    let one = {
        let mut o = [0u32; 14];
        o[0] = 1;
        o
    };
    let halve = |x: &B| {
        if x[0] & 1 == 0 {
            shr1(x)
        } else {
            shr1(&add(x, m))
        }
    };
    let (mut u, mut v) = (*a, *m);
    let (mut x1, mut x2) = (one, [0u32; 14]);
    while u != one && v != one {
        while u[0] & 1 == 0 {
            u = shr1(&u);
            x1 = halve(&x1);
        }
        while v[0] & 1 == 0 {
            v = shr1(&v);
            x2 = halve(&x2);
        }
        if cmp(&u, &v) != Ordering::Less {
            u = sub(&u, &v);
            x1 = submod(&x1, &x2, m);
        } else {
            v = sub(&v, &u);
            x2 = submod(&x2, &x1, m);
        }
    }
    if u == one { x1 } else { x2 }
}

pub struct Ec {
    pub p: B,
    pub n: B,
    pub b: B,
    pub g: (B, B),
    pub len: usize,
}

pub type Pt = Option<(B, B)>;

pub fn p256() -> Ec {
    Ec {
        p: b_hex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff"),
        n: b_hex("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"),
        b: b_hex("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b"),
        g: (
            b_hex("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"),
            b_hex("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"),
        ),
        len: 32,
    }
}

pub fn p384() -> Ec {
    Ec {
        p: b_hex(
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
        ),
        n: b_hex(
            "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973",
        ),
        b: b_hex(
            "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
        ),
        g: (
            b_hex(
                "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
            ),
            b_hex(
                "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
            ),
        ),
        len: 48,
    }
}

impl Ec {
    /// Textbook affine chord-and-tangent addition with `a = -3`.
    pub fn add_pt(&self, p: &Pt, q: &Pt) -> Pt {
        let (Some((x1, y1)), Some((x2, y2))) = (p, q) else {
            return p.or(*q);
        };
        let m = &self.p;
        let lambda = if x1 == x2 {
            if addmod(y1, y2, m).iter().all(|l| *l == 0) {
                return None;
            }
            let three = {
                let mut t = [0u32; 14];
                t[0] = 3;
                t
            };
            let two = {
                let mut t = [0u32; 14];
                t[0] = 2;
                t
            };
            let x1sq = mulmod(x1, x1, m);
            let num = submod(
                &mulmod(&three, &x1sq, m),
                &mulmod(&three, &[1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], m),
                m,
            );
            mulmod(&num, &invmod(&mulmod(&two, y1, m), m), m)
        } else {
            mulmod(&submod(y2, y1, m), &invmod(&submod(x2, x1, m), m), m)
        };
        let x3 = submod(&submod(&mulmod(&lambda, &lambda, m), x1, m), x2, m);
        let y3 = submod(&mulmod(&lambda, &submod(x1, &x3, m), m), y1, m);
        Some((x3, y3))
    }

    pub fn mul_pt(&self, k: &B, p: &Pt) -> Pt {
        let mut acc: Pt = None;
        for i in (0..448).rev() {
            acc = self.add_pt(&acc, &acc);
            if bit(k, i) {
                acc = self.add_pt(&acc, p);
            }
        }
        acc
    }

    pub fn g(&self) -> Pt {
        Some(self.g)
    }

    pub fn on_curve(&self, x: &B, y: &B) -> bool {
        let m = &self.p;
        let lhs = mulmod(y, y, m);
        let x3 = mulmod(&mulmod(x, x, m), x, m);
        let mut three = [0u32; 14];
        three[0] = 3;
        let rhs = addmod(&submod(&x3, &mulmod(&three, x, m), m), &self.b, m);
        lhs == rhs
    }

    pub fn encode(&self, p: &Pt) -> Vec<u8> {
        let (x, y) = p.expect("not the identity");
        let mut v = vec![4];
        v.extend(b_to_be(&x, self.len));
        v.extend(b_to_be(&y, self.len));
        v
    }

    /// ECDSA verification straight from FIPS 186-5 6.4.2, over the slow arithmetic.
    pub fn verify(&self, q: &Pt, digest: &[u8], r: &B, s: &B) -> bool {
        let n = &self.n;
        if is_zero(r) || is_zero(s) || cmp(r, n) != Ordering::Less || cmp(s, n) != Ordering::Less {
            return false;
        }
        let d = if digest.len() > self.len {
            &digest[..self.len]
        } else {
            digest
        };
        let mut e = b_from_be(d);
        if cmp(&e, n) != Ordering::Less {
            e = sub(&e, n);
        }
        let w = invmod(s, n);
        let u1 = mulmod(&e, &w, n);
        let u2 = mulmod(r, &w, n);
        let pt = self.add_pt(&self.mul_pt(&u1, &self.g()), &self.mul_pt(&u2, q));
        match pt {
            None => false,
            Some((x, _)) => {
                let xr = if cmp(&x, n) != Ordering::Less {
                    sub(&x, n)
                } else {
                    x
                };
                xr == *r
            }
        }
    }
}

/// Reference X25519: the RFC 7748 ladder (the one published procedure) over the slow arithmetic mod 2^255 - 19.
pub fn x25519_ref(k: &[u8; 32], u: &[u8; 32]) -> [u8; 32] {
    let p = {
        let mut be = vec![0x7f];
        be.extend(std::iter::repeat_n(0xff, 30));
        be.push(0xed);
        b_from_be(&be)
    };
    let mut kc = *k;
    kc[0] &= 248;
    kc[31] &= 127;
    kc[31] |= 64;
    let mut ub = *u;
    ub[31] &= 127;
    let mut ube = ub;
    ube.reverse();
    let mut x1 = b_from_be(&ube);
    while cmp(&x1, &p) != Ordering::Less {
        x1 = sub(&x1, &p);
    }
    let small = |v: u32| {
        let mut t = [0u32; 14];
        t[0] = v;
        t
    };
    let (mut x2, mut z2, mut x3, mut z3) = (small(1), small(0), x1, small(1));
    let a24 = small(121_665);
    let mut swap = false;
    for t in (0..255).rev() {
        let kt = (kc[t / 8] >> (t % 8)) & 1 == 1;
        if swap != kt {
            std::mem::swap(&mut x2, &mut x3);
            std::mem::swap(&mut z2, &mut z3);
        }
        swap = kt;
        let a = addmod(&x2, &z2, &p);
        let aa = mulmod(&a, &a, &p);
        let b = submod(&x2, &z2, &p);
        let bb = mulmod(&b, &b, &p);
        let e = submod(&aa, &bb, &p);
        let c = addmod(&x3, &z3, &p);
        let d = submod(&x3, &z3, &p);
        let da = mulmod(&d, &a, &p);
        let cb = mulmod(&c, &b, &p);
        let s = addmod(&da, &cb, &p);
        x3 = mulmod(&s, &s, &p);
        let df = submod(&da, &cb, &p);
        z3 = mulmod(&x1, &mulmod(&df, &df, &p), &p);
        x2 = mulmod(&aa, &bb, &p);
        z2 = mulmod(&e, &addmod(&aa, &mulmod(&a24, &e, &p), &p), &p);
    }
    if swap {
        std::mem::swap(&mut x2, &mut x3);
        std::mem::swap(&mut z2, &mut z3);
    }
    let out = if is_zero(&z2) {
        [0u32; 14]
    } else {
        mulmod(&x2, &invmod(&z2, &p), &p)
    };
    let mut be = b_to_be(&out, 32);
    be.reverse();
    be.try_into().unwrap()
}

/// `a ^ e mod m` by square-and-multiply over the slow arithmetic; `e` is public here.
pub fn powmod(a: &B, e: &B, m: &B) -> B {
    let mut one = [0u32; 14];
    one[0] = 1;
    let mut r = one;
    for i in (0..448).rev() {
        r = mulmod(&r, &r, m);
        if bit(e, i) {
            r = mulmod(&r, a, m);
        }
    }
    r
}

impl Ec {
    /// The smallest `x >= 1` with a point on the curve, and one of its `y`. Both primes are 3 mod 4, so a square
    /// root is `rhs^((p+1)/4)`.
    pub fn small_x_point(&self) -> (B, B) {
        let m = &self.p;
        let mut one = [0u32; 14];
        one[0] = 1;
        let e = shr1(&shr1(&add(m, &one)));
        for xv in 1..500u32 {
            let mut x = [0u32; 14];
            x[0] = xv;
            let mut three = [0u32; 14];
            three[0] = 3;
            let rhs = addmod(
                &submod(
                    &mulmod(&mulmod(&x, &x, m), &x, m),
                    &mulmod(&three, &x, m),
                    m,
                ),
                &self.b,
                m,
            );
            let y = powmod(&rhs, &e, m);
            if mulmod(&y, &y, m) == rhs {
                return (x, y);
            }
        }
        panic!("no small x found");
    }
}
