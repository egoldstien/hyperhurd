//! secp256k1: key generation from caller-supplied octets, public-key validation and ECDH.
//!
//! `y^2 = x^3 + 7` (`a = 0`, `h = 1`) over the field of `p = 2^256 - 2^32 - 977`. SEC 2, the specification of the curve, is
//! not served; the parameters come from served text instead (`docs/notes/ec-binary.md`, `tests/data/secp256k1_derive_g.py`):
//! `p` and the equation from RFC 9380 section 8.7, the order `n` from RFC 9591 section 6.5, and the base point `G`
//! **derived** as `G = s^-1 * (s G)` from five scalar and point pairs printed in RFC 9591 appendix E.5, all five giving the
//! same point. `a = 0` runs on the general-`a` complete formulas of the `weier` module. ECDSA over this curve is in
//! [`crate::ecdsa::secp256k1`]. SP 800-186 appendix H.2 allows the curve "for blockchain-related applications" only, so
//! the FIPS mode of this crate refuses it.

use crate::mont::is_zero_bit;
use crate::weier::{Curve, nist_curve_api};

pub(crate) const CURVE: Curve<4> = Curve::with_a(
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f",
    "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141",
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000007",
    "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
);

nist_curve_api!(4, 32, 65, "secp256k1", 0xff, Secp256k1, fips_ecdh: false, fips_needs: &[]);
