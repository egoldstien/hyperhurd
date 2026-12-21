//! brainpoolP224r1 (RFC 5639 section 3.3): key generation from caller-supplied octets, public-key validation
//! and ECDH.
//!
//! Domain parameters are those of RFC 5639 section 3.3 (`A`, `B`, `x`, `y` and the order `q`, `h = 1`); the hex strings
//! below are copied from that section, left-padded with zeros to four limbs. The coefficient `A` is not `-3`, so this curve uses the general-`a`
//! complete formulas of the `weier` module. ECDSA over this curve is in [`crate::ecdsa::bp224r1`]. SP 800-186 appendix H.1
//! allows the curve "for interoperability reasons"; the FIPS mode of this crate nevertheless refuses it
//! (`docs/notes/ec-curves.md`).

use crate::mont::is_zero_bit;
use crate::weier::{Curve, nist_curve_api};

pub(crate) const CURVE: Curve<4> = Curve::with_a(
    "00000000d7c134aa264366862a18302575d1d787b09f075797da89f57ec8c0ff",
    "00000000d7c134aa264366862a18302575d0fb98d116bc4b6ddebca3a5a7939f",
    "0000000068a5e62ca9ce6c1c299803a6c1530b514e182ad8b0042a59cad29f43",
    "000000002580f63ccfe44138870713b1a92369e33e2135d266dbb372386c400b",
    "000000000d9029ad2c7e5cf4340823b2a87dc68c9e4ce3174c1e6efdee12c07d",
    "0000000058aa56f772c0726f24c6b89e4ecdac24354b9e99caa3f6d3761402cd",
);

nist_curve_api!(4, 28, 57, "brainpoolP224r1", 0xff, BrainpoolP224r1, fips_ecdh: false, fips_needs: &[]);
