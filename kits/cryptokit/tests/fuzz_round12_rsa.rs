//! Round 12: regressions found by the soak of the round-10 targets, pinned with their seeds. See
//! `docs/notes/fuzz-round12.md`. Slow under Miri: ignored there.
#![cfg(feature = "full")]
#![allow(
    dead_code,
    unused_imports,
    clippy::pedantic,
    clippy::too_many_lines,
    unknown_lints
)]

#[path = "common/fuzz.rs"]
mod fuzz;

use cryptokit::rsa::RsaPrivateKey;
use fuzz::{Rng, guard_within};
use std::time::Duration;

/// Defect 1 of round 12: `from_be_bytes_with_factors` (and `with_factors_recovered`) tried a hundred values of `g`, one full
/// exponentiation each, on an `(n, e, d)` that cannot be a key. Measured on junk with the top and bottom bits set, e = 65537:
/// 128 octets 0.08 s, 512 octets 3.9 s, 1024 octets 30 s, 2048 octets 276 s (a loaded machine, release profile). The
/// import is a one-time step, but a certificate-sized hostile input must not cost minutes. After the first value of `g`
/// that is a unit and fails to reach 1 the function stops: the cost is one exponentiation.
#[test]
#[cfg_attr(miri, ignore)]
fn factor_recovery_on_a_junk_d_costs_one_exponentiation_not_a_hundred() {
    let mut rng = Rng::new(0x12_0300);
    for bytes in [512usize, 1024] {
        let mut n = rng.bytes(bytes);
        n[0] |= 0x80;
        n[bytes - 1] |= 1;
        let mut d = rng.bytes(bytes);
        d[0] &= 0x7f;
        d[bytes - 1] |= 1;
        let e = [0x01, 0x00, 0x01];
        let r = guard_within("factors", Duration::from_secs(6), || {
            RsaPrivateKey::from_be_bytes_with_factors(&n, &e, &d)
        });
        assert!(r.is_err(), "junk key of {bytes} octets accepted");
    }
}
