//! brainpoolP320r1 (RFC 5639 section 3.5): key generation from caller-supplied octets, public-key validation
//! and ECDH.
//!
//! Domain parameters are those of RFC 5639 section 3.5 (`A`, `B`, `x`, `y` and the order `q`, `h = 1`); the hex strings
//! below are copied from that section. The coefficient `A` is not `-3`, so this curve uses the general-`a`
//! complete formulas of the `weier` module. ECDSA over this curve is in [`crate::ecdsa::bp320r1`]. SP 800-186 appendix H.1
//! allows the curve "for interoperability reasons"; the FIPS mode of this crate nevertheless refuses it
//! (`docs/notes/ec-curves.md`).

use crate::mont::is_zero_bit;
use crate::weier::{Curve, nist_curve_api};

pub(crate) const CURVE: Curve<5> = Curve::with_a(
    "d35e472036bc4fb7e13c785ed201e065f98fcfa6f6f40def4f92b9ec7893ec28fcd412b1f1b32e27",
    "d35e472036bc4fb7e13c785ed201e065f98fcfa5b68f12a32d482ec7ee8658e98691555b44c59311",
    "3ee30b568fbab0f883ccebd46d3f3bb8a2a73513f5eb79da66190eb085ffa9f492f375a97d860eb4",
    "520883949dfdbc42d3ad198640688a6fe13f41349554b49acc31dccd884539816f5eb4ac8fb1f1a6",
    "43bd7e9afb53d8b85289bcc48ee5bfe6f20137d10a087eb6e7871e2a10a599c710af8d0d39e20611",
    "14fdd05545ec1cc8ab4093247f77275e0743ffed117182eaa9c77877aaac6ac7d35245d1692e8ee1",
);

nist_curve_api!(5, 40, 81, "brainpoolP320r1", 0xff, BrainpoolP320r1, fips_ecdh: false, fips_needs: &[]);
