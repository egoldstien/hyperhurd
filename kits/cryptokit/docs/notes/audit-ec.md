# Mutation audit of the EC modules

> Carried from `tlskit` `3e0632a` `docs/notes/audit-ec.md`. Carried whole. Branch names, commit ids, dates and file names are the original's and name `tlskit` history. A test named here runs in this crate only when a file under `tests/` or `src/` holds it.

Scope: `src/x25519.rs`, `p256.rs`, `p384.rs`, `ecdsa.rs`, `mont.rs`, `weier.rs` at main `6c5e5c5`. Method: one mutation at a
time, `cargo test --release --no-fail-fast` over `ec_nist`, `ec_ecdsa`, `ec_x25519` and the new `audit_ec` (the ignored
1,000,000-iteration X25519 test excluded), source restored with `git checkout` after each. 100 mutations ran; the driver
is not in the repository (scratch). "Hang" means the mutant made signing loop forever, which counts as killed.
New tests are in `tests/audit_ec.rs` (24 tests, both curves via a macro). No library source was changed; no genuine bug found.

## Decisions on the two known survivors

**(a) `sign_scalar`: the `s == 0` check.** Not equivalent. Reachable on the real curves: `r` depends only on the nonce, so
choose the digest `e = -r d mod n`; then `s = k^-1 (e + r d) = 0`. Killer: `nonce_giving_s_zero_is_refused` (P-256, P-384),
which also asserts the exact error and a control digest `e + 1`. Deleting the check now fails it.
The `r == 0` check is different: it needs `x(kG) = 0 mod n`, a discrete logarithm of a chosen point. Only a toy curve can
reach it and the curve type is crate-private, so that check (and the deterministic loop's retry on it) is **still an
unkilled survivor**: reviewed against FIPS 186-5 / RFC 6979 3.2 text, not mutation-proven.

**(b) `in_range` without `is_zero_bit(v) == 0`.** Outcome-equivalent, diagnostic-different. With `k = 0` signing still fails
(`0*G` is the identity, `to_affine` gives `None`, "nonce gives r or s equal to zero"). With `r = 0` in verify, `u G + 0 Q` has
`x mod n = 0` only if a point has x = 0 or x = n with known log: infeasible; `s = 0` gives `inv(0) = 0`, `u = v = 0`, identity,
rejected. In `sign_deterministic` a zero candidate is retried either way. So no signature outcome changes, but the check is the
*specified* one (range error before arithmetic, never reaching the inversion). Pinned by exact messages:
`nonce_range_is_checked_before_signing` ("nonce outside [1, n-1]") and `verify_range_errors_are_the_range_error`
("r or s outside [1, n-1]" versus "signature rejected"). Killed.

## Added tests (all pass; each one's mutation is in the table)

`verify_range_errors_are_the_range_error`, `nonce_range_is_checked_before_signing` (k = 0, n, n+1, 2^k-1, n-1, 1; x(-G) = x(G)),
`nonce_giving_s_zero_is_refused`, `digest_conversion` (bits2int: leftmost truncation, left zero extension, empty digest, one
subtraction of n for `n`, `n+t`, all-ones, in nonce signing, deterministic signing and verify), `rfc6979_retry_loop` (HMAC
scripted to return k = n, 0, 2^k-1 for 0..3 candidates, HMAC-256 and HMAC-384 on both curves so T needs one or two blocks;
expected k from a test transcription of RFC 6979 3.2 read this session, call counts compared), `verify_accepts_x_between_n_and_p`
(a constructed signature with `x(R) >= n`), `verify_identity_sum_is_rejected` (`e + r d = 0`, r = 1 and r = 0x1234),
`y_not_below_p_is_refused` (the previously untested accepting case: points `(x, y=5)` on P-256 and `(x, y=1)` on P-384, so `y + p`
fits; `y + p`, `p`, `p` in both coordinates and all-ones refused with the range message, `p-y` accepted),
`zero_coordinates_and_infinity_encodings` ((0,0), (x,0), (0,y) cross-checked with the reference, `[0x00]`, full-length 0x00 form,
(0,1), (0,p)), `private_scalars_n_and_n_plus_1` (also d = 1 and d = n-1 ECDH against the small-x point), `ecdh_random_leading_zero_octet`
(plus the small-x point, whose secret has 30 and 46 leading zero octets), `x25519_all_clamping_patterns` (32 patterns x 3 points x 2
keys, all equal to the reference of the clamped key; unclamped bits still matter), `x25519_secret_with_zero_xor_is_accepted`.

## Mutation table (name: result)

Killed by the old suite as well: all P-256/P-384 constant limb changes (p, n, b, gx, gy; 16), `adc`, `sbb`, `mac`, `add_n`, `sub_n`,
`dbl_mod` x2, `cswap`, `select`, `is_zero_bit` x2, `add`/`sub`/`reduce_once`/`pow`/`inv`/`n0`, `r2`, `mul` hi carry and final hi, Newton 4
iterations, `on_curve` x4, `mul` top bit / no select, `double`/`add` term, private-scalar checks x3, SEC1 form octet x2, `x`-range, `||`->`&&`,
on-curve skipped, TooLong skipped, all X25519 ladder/clamp/prime/a24 mutations except below, `u/v` swap, compare, RFC 6979 initial tag, V init,
digest source, nonce length, pack order.

Killed **only** by the new tests: `lt_vartime` as `<=`, SEC1 `y` range dropped, `in_range` zero check dropped, `in_range` as `<= n`,
`sign_scalar` s-zero check, digest `reduce_once` removed, `x_mod_n` reduction removed, RFC 6979 `T` loop `<=`, retry tag 0->1,
retry V update dropped, retry range check dropped, verify identity as `x = 1`, X25519 `|` -> `^` in the all-zero test.

Survivors, all judged equivalent or unreachable (not killable):

| Mutation | Why |
|---|---|
| `mont::mask` without `& 1` | every caller passes a 0/1 value |
| Newton loop 6 -> 5 iterations | 3 bits double each step: 96 correct bits after 5, 6 is redundant |
| `to_affine` identity check removed | identity then maps to (0,0): verify compares `0 == r` with `r >= 1`, same refusal; ECDH identity is unreachable (prime order) |
| ECDH identity error removed | unreachable: `d` in [1, n-1], valid point, cofactor 1 |
| X25519 `kc[31] &= 0x7f` removed | the ladder reads bits 0..254 only; bit 255 is never used |
| X25519 final `cswap` removed | after the loop `swap` is bit 0 of the clamped key, which is 0 |
| X25519 `fold(|)` as `max` | max of octets is 0 iff all zero |
| ECDSA digest `>` -> `>=` truncation | slicing `[..len]` of a `len`-octet digest is the identity |
| `sign_scalar` `r == 0` check removed; deterministic retry on `None` | needs a discrete log (see (a)); toy curves only |
| Hex digit offset, `p` last digit, `ed`->`ec` | build errors (constant modulus even); redone with odd variants, all killed |

## Not covered

`mont::mul` carry cases that need `hi = 1` are exercised only through random operands near `p`; no dedicated vector. DER parsing
is the `der-verify` agent's. The 1,000,000-iteration X25519 vector was not in the mutation runs.

## Sources read

RFC 6979 section 3.2, `cite: RFC6979§3.2` (read through `rfc_read`; the retry text, steps b-h). Nothing else.
The `y` constants for the two small-y points came from an outside script (oracles.md); each test re-checks them with the
independent reference.
