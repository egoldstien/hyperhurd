//! NIST B-409 (sect409r1): key generation from caller-supplied octets, full public-key validation and ECDH over GF(2^409).
//!
//! The pseudorandom curve of NIST SP 800-186 section 3.3.2.4 (deprecated there, section 3.3): `y^2 + x y = x^3 + x^2 + b` with `a = 1`,
//! `h = 2`, `m = 409`, polynomial basis, `f(z) = z^409 + z^87 + 1`. The hex strings below are the
//! order, `b`, `Gx` and `Gy` of that section (polynomial basis), left-padded with zeros to 7 limbs. The arithmetic is
//! `crate::gf2m`. ECDSA over this curve is in [`crate::ecdsa::sectb409`]. The FIPS mode of this crate refuses the curve: it has no
//! self-test (`docs/notes/ec-binary.md`).

use crate::gf2m::{BinCurve, binary_curve_api};

pub(crate) const CURVE: BinCurve<7> = BinCurve::new(
    409,
    &[87],
    1,
    "000000000021a5c2c8ee9feb5c4b9a753b7b476b7fd6422ef1f3dd674761fa99d6ac27c8a9a197b272822f6cd57a55aa4f50ae317b13545f",
    "00000000010000000000000000000000000000000000000000000000000001e2aad6a612f33307be5fa47c3c9e052f838164cd37d9a21173",
    "00000000015d4860d088ddb3496b0c6064756260441cde4af1771d4db01ffe5b34e59703dc255a868a1180515603aeab60794e54bb7996a7",
    "000000000061b1cfab6be5f32bbfa78324ed106a7636b9c5a7bd198d0158aa4f5488d08f38514f1fdf4b4f40d2181b3681c364ba0273c706",
);

binary_curve_api!(7, 52, 52, "B-409", 0x01, SectB409, 2);
