//! NIST B-283 (sect283r1): key generation from caller-supplied octets, full public-key validation and ECDH over GF(2^283).
//!
//! The pseudorandom curve of NIST SP 800-186 section 3.3.2.3 (deprecated there, section 3.3): `y^2 + x y = x^3 + x^2 + b` with `a = 1`,
//! `h = 2`, `m = 283`, polynomial basis, `f(z) = z^283 + z^12 + z^7 + z^5 + 1`. The hex strings below are the
//! order, `b`, `Gx` and `Gy` of that section (polynomial basis), left-padded with zeros to 5 limbs. The arithmetic is
//! `crate::gf2m`. ECDSA over this curve is in [`crate::ecdsa::sectb283`]. The FIPS mode of this crate refuses the curve: it has no
//! self-test (`docs/notes/ec-binary.md`).

use crate::gf2m::{BinCurve, binary_curve_api};

pub(crate) const CURVE: BinCurve<5> = BinCurve::new(
    283,
    &[12, 7, 5],
    1,
    "00000000027b680ac8b8596da5a4af8a19a0303fca97fd7645309fa2a581485af6263e313b79a2f5",
    "0000000003ffffffffffffffffffffffffffffffffffef90399660fc938a90165b042a7cefadb307",
    "0000000005f939258db7dd90e1934f8c70b0dfec2eed25b8557eac9c80e2e198f8cdbecd86b12053",
    "0000000003676854fe24141cb98fe6d4b20d02b4516ff702350eddb0826779c813f0df45be8112f4",
);

binary_curve_api!(5, 36, 36, "B-283", 0x03, SectB283, 2);
