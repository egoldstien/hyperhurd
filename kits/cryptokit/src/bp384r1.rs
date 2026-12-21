//! brainpoolP384r1 (RFC 5639 section 3.6): key generation from caller-supplied octets, public-key validation
//! and ECDH.
//!
//! Domain parameters are those of RFC 5639 section 3.6 (`A`, `B`, `x`, `y` and the order `q`, `h = 1`); the hex strings
//! below are copied from that section. The coefficient `A` is not `-3`, so this curve uses the general-`a`
//! complete formulas of the `weier` module. ECDSA over this curve is in [`crate::ecdsa::bp384r1`]. SP 800-186 appendix H.1
//! allows the curve "for interoperability reasons"; the FIPS mode of this crate nevertheless refuses it
//! (`docs/notes/ec-curves.md`).

use crate::mont::is_zero_bit;
use crate::weier::{Curve, nist_curve_api};

pub(crate) const CURVE: Curve<6> = Curve::with_a(
    "8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b412b1da197fb71123acd3a729901d1a71874700133107ec53",
    "8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b31f166e6cac0425a7cf3ab6af6b7fc3103b883202e9046565",
    "7bc382c63d8c150c3c72080ace05afa0c2bea28e4fb22787139165efba91f90f8aa5814a503ad4eb04a8c7dd22ce2826",
    "04a8c7dd22ce28268b39b55416f0447c2fb77de107dcd2a62e880ea53eeb62d57cb4390295dbc9943ab78696fa504c11",
    "1d1c64f068cf45ffa2a63a81b7c13f6b8847a3e77ef14fe3db7fcafe0cbd10e8e826e03436d646aaef87b2e247d4af1e",
    "8abe1d7520f9c2a45cb1eb8e95cfd55262b70b29feec5864e19c054ff99129280e4646217791811142820341263c5315",
);

nist_curve_api!(6, 48, 97, "brainpoolP384r1", 0xff, BrainpoolP384r1, fips_ecdh: false, fips_needs: &[]);
