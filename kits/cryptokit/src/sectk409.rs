//! NIST K-409 (sect409k1): key generation from caller-supplied octets, full public-key validation and ECDH over GF(2^409).
//!
//! The Koblitz curve of NIST SP 800-186 section 3.3.1.4 (deprecated there, section 3.3): `y^2 + x y = x^3 + b` with `a = 0`,
//! `h = 4`, `m = 409`, polynomial basis, `f(z) = z^409 + z^87 + 1`. The hex strings below are the
//! order, `b`, `Gx` and `Gy` of that section (polynomial basis), left-padded with zeros to 7 limbs. The arithmetic is
//! `crate::gf2m`. ECDSA over this curve is in [`crate::ecdsa::sectk409`]. The FIPS mode of this crate refuses the curve: it has no
//! self-test (`docs/notes/ec-binary.md`).

use crate::gf2m::{BinCurve, binary_curve_api};

pub(crate) const CURVE: BinCurve<7> = BinCurve::new(
    409,
    &[87],
    0,
    "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
    "00000000007ffffffffffffffffffffffffffffffffffffffffffffffffffe5f83b2d4ea20400ec4557d5ed3e3e7ca5b4b5c83b8e01e5fcf",
    "000000000060f05f658f49c1ad3ab1890f7184210efd0987e307c84c27accfb8f9f67cc2c460189eb5aaaa62ee222eb1b35540cfe9023746",
    "0000000001e369050b7c4e42acba1dacbf04299c3460782f918ea427e6325165e9ea10e3da5f6c42e9c55215aa9ca27a5863ec48d8e0286b",
);

binary_curve_api!(7, 51, 52, "K-409", 0x7f, SectK409, 4);
