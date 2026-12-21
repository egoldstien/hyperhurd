//! NIST P-192 (secp192r1, prime192v1): key generation from caller-supplied octets, public-key validation and ECDH.
//!
//! **Legacy**: 96 bits of security. SP 800-186 section 3.2.1.1 says "This curve is for legacy-use only" and prints no
//! parameters (it refers to FIPS 186-4, which is not served), so the domain parameters here are those of RFC 5114
//! section 2.4 ("192-bit Random ECP Group": `a = p - 3`, `h` = 1, which is the curve of FIPS 186-4), the same
//! prime, coefficients, base point and order as FIPS 186-4's P-192. The feature `ecc-p192` is not on by default.
//! ECDSA over this curve is in [`crate::ecdsa::p192`].

use crate::mont::is_zero_bit;
use crate::weier::{Curve, nist_curve_api};

pub(crate) const CURVE: Curve<3> = Curve::new(
    "fffffffffffffffffffffffffffffffeffffffffffffffff",
    "ffffffffffffffffffffffff99def836146bc9b1b4d22831",
    "64210519e59c80e70fa7e9ab72243049feb8deecc146b9b1",
    "188da80eb03090f67cbf20eb43a18800f4ff0afd82ff1012",
    "07192b95ffc8da78631011ed6b24cdd573f977a11e794811",
);

nist_curve_api!(3, 24, 49, "P-192", 0xff, P192, fips_ecdh: false, fips_needs: crate::fips::needs::EC_SMALL);
