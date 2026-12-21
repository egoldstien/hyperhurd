//! NIST K-571 (sect571k1): key generation from caller-supplied octets, full public-key validation and ECDH over GF(2^571).
//!
//! The Koblitz curve of NIST SP 800-186 section 3.3.1.5 (deprecated there, section 3.3): `y^2 + x y = x^3 + b` with `a = 0`,
//! `h = 4`, `m = 571`, polynomial basis, `f(z) = z^571 + z^10 + z^5 + z^2 + 1`. The hex strings below are the
//! order, `b`, `Gx` and `Gy` of that section (polynomial basis), left-padded with zeros to 9 limbs. The arithmetic is
//! `crate::gf2m`. ECDSA over this curve is in [`crate::ecdsa::sectk571`]. The FIPS mode of this crate refuses the curve: it has no
//! self-test (`docs/notes/ec-binary.md`).

use crate::gf2m::{BinCurve, binary_curve_api};

pub(crate) const CURVE: BinCurve<9> = BinCurve::new(
    571,
    &[10, 5, 2],
    0,
    "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000001",
    "020000000000000000000000000000000000000000000000000000000000000000000000131850e1f19a63e4b391a8db917f4138b630d84be5d639381e91deb45cfe778f637c1001",
    "026eb7a859923fbc82189631f8103fe4ac9ca2970012d5d46024804801841ca44370958493b205e647da304db4ceb08cbbd1ba39494776fb988b47174dca88c7e2945283a01c8972",
    "0349dc807f4fbf374f4aeade3bca95314dd58cec9f307a54ffc61efc006d8a2c9d4979c0ac44aea74fbebbb9f772aedcb620b01a7ba7af1b320430c8591984f601cd4c143ef1c7a3",
);

binary_curve_api!(9, 72, 72, "K-571", 0x03, SectK571, 4);
