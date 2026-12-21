//! NIST P-224 (secp224r1): key generation from caller-supplied octets, public-key validation and ECDH.
//!
//! Domain parameters are those of NIST SP 800-186 section 3.2.1.2 (`a = -3`, `h = 1`); the hex strings below are
//! copied from that section and left-padded with zeros to four limbs. ECDSA over this curve is in
//! [`crate::ecdsa::p224`]. `p = 1 (mod 4)`, so point decompression needs the Tonelli-Shanks root of SP 800-186
//! E.3 (every other curve of this crate has `p = 3 (mod 4)`).

use crate::mont::is_zero_bit;
use crate::weier::{Curve, nist_curve_api};

pub(crate) const CURVE: Curve<4> = Curve::new(
    "00000000ffffffffffffffffffffffffffffffff000000000000000000000001",
    "00000000ffffffffffffffffffffffffffff16a2e0b8f03e13dd29455c5c2a3d",
    "00000000b4050a850c04b3abf54132565044b0b7d7bfd8ba270b39432355ffb4",
    "00000000b70e0cbd6bb4bf7f321390b94a03c1d356c21122343280d6115c1d21",
    "00000000bd376388b5f723fb4c22dfe6cd4375a05a07476444d5819985007e34",
);

nist_curve_api!(4, 28, 57, "P-224", 0xff, P224, fips_ecdh: true, fips_needs: crate::fips::needs::EC_SMALL);
