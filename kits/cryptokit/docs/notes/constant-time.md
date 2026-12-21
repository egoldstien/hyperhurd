# Constant-time measurement

> Carried from `tlskit` `3e0632a` `docs/notes/constant-time.md`. Rows of the CBC padding, TLS 1.2 record and TLS 1.3 record measurements are removed (their code did not move); counts in the prose ("All 38 measurements", "28") are the original's. **Every figure below was measured on `tlskit`, not on this crate**; what was run here is in `docs/notes/cross.md`. Branch names, commit ids, dates and file names are the original's and name `tlskit` history. A test named here runs in this crate only when a file under `tests/` or `src/` holds it.

An in-house statistical timing harness (`tests/constant_time.rs`, std only, no dependency) and what it measured. Nothing
here proves constant time. A timing run is evidence about one binary on one machine; the source review is
`docs/notes/secret-flow.md`, and the two are meant to be read together.

## Method

dudect-style (Reparaz, Balasch, Verbauwhede, "Dude, is my code constant time?", DATE 2017; the method is cited from
memory of the paper's abstract and structure, the paper itself was not fetched, and none of its code was used).

* **Two classes.** For every measurement a class (A or B) is drawn at random from an xorshift generator, so the order
  is interleaved and slow drift (frequency, thermal, a background task) lands on both classes alike. The inputs for the
  class are built outside the timed region (a fresh random input of the class each time, not one constant input, so
  that caching of a single value does not stand in for the code's behaviour).
* **Timing.** `std::time::Instant` around `reps` consecutive calls of the code under test (`reps` is chosen so that
  one timed region is long against the 100 ns clock tick: 20 000 for a 5 ns compare, 1 for a 50 microsecond scalar
  multiplication); the sample is nanoseconds per call. The first 200 measurements are discarded as warm-up.
* **Statistic.** Welch's t (unequal variances) on the two classes, computed on the whole sample and again after
  cropping the pooled sample at its 99th, 95th, 90th, 75th and 50th percentile (cropping removes the slow outliers
  that interrupts and the scheduler add, which otherwise dominate a mean and hide a real difference; a unit test shows
  a 1-unit difference hidden by 1e7 outliers is invisible uncropped and `|t| > 50` cropped). The result is the
  largest `|t|` of the six, as dudect does. No second-order (centred-product) test is done.
* **Noise baseline.** Before every real measurement the same code is measured with the same input class for both labels
  (a null run of the same length). Its largest `|t|` is the noise this machine produced at that moment.
* **Decision.** The target leaks if the real `max |t| >= max(10, 1.5 * null)`. dudect calls 4.5 "probably a leak" and
  10 "definitely"; the floor is the higher figure because this is a general-purpose machine with a scheduler and
  10 is where the null runs never reached (the largest null `|t|` over 28 measurements below is 3.1). The run also prints
  the smallest difference of means it could have resolved: `threshold * sd * sqrt(4 / n)`, with `sd` the pooled standard
  deviation of one measurement over the 90 percent crop. A "no leak seen" is only as strong as that number.
* **Positive control.** Every measurement test first runs a deliberately leaky comparison (stops at the first differing
  octet) with the mismatch in octet 0 against octet 4095 of 4096 and requires `max |t| > 50`; it was 190 to 15 315 in the
  runs below (the spread is the machine). An ordinary non-`#[ignore]`d test does the same and runs with `cargo test`,
  in debug or release: `constant_time::positive_control_detects_an_early_exit_comparison`.
* **Sizes.** `n` is the number of measurements per run, before the `CRYPTOKIT_CT_SCALE` multiplier. It is a compromise
  between the resolution wanted and the minutes spent: the whole run is about three minutes. The detectable difference
  of means shrinks as `1 / sqrt(n)`; see the mutation results for what that means in practice.

## How to run

```text
cargo test --release --test constant_time -- --ignored --nocapture --test-threads=1
CRYPTOKIT_CT_SCALE=6 cargo test --release --test constant_time -- --ignored --nocapture --test-threads=1   # 6 times the samples
```

On a quiet machine, release mode (debug is refused), one thread. The tests are `#[ignore]`d with the
`timing smoke test` prefix because a wall-clock test is flaky on a loaded machine; `tests/roadmap_rows.rs` exempts
that prefix. They are named by the ROADMAP row `constant_time::generated_code_has_no_secret_dependent_branch`, which is `[open]`
(the structural row `bignum::secret_operations_are_constant_time` is `[ok]` since `ctsend`; see "Operation traces" below).
The ordinary tests (`cargo test`): the statistic against hand-computed values, the cropping test, the null-population
test, the positive control, `ct::eq` against the early-exit effect, and `hmac_verify_hashes_the_same_amount_on_every_mismatch`
(a counting hash: `Hmac::verify` absorbs the same octets and finalises the same number of times for a correct tag,
a tag wrong in the first or last octet, all zero and all ones; it catches a `verify` that skips work, not an early-exit
compare).

## Machine

AMD Ryzen 9 9950X3D (16 cores, 32 threads), 125 GB, Windows 11 (10.0.26300), rustc 1.100.0, `cargo test --release`
(opt-level 3, default `codegen-units`, no LTO, no `target-cpu`), 2026-12-04. One test thread, but other agents were
building and testing on the same machine at times, which is why the figures differ by a few percent between runs
(the x25519 call was 64 microseconds in an earlier, busier run and 48 in this one).

## Results (one run, `n` as shown)

`diff` is (A - B) / B of the cropped means. `null` and `real` are the largest `|t|` over the six crops. `res` is the
smallest difference of means the run could resolve at its threshold, in nanoseconds. Every row: no leak seen.

| Target | Classes | n | reps | diff | null | real | sd (ns) | res (ns) |
|---|---|---|---|---|---|---|---|---|
| AEAD tag compare (ct::eq on 16 octets) | A first octet wrong, B last octet wrong | 40000 | 20000 | -0.074% | 2.2 | 1.3 | 0.6 | 0.06 |
| AES-128-GCM open_detached, 64-octet record, bad tag | A tag wrong in octet 0, B tag wrong in octet 15 | 200000 | 4 | +0.008% | 2.4 | 1.7 | 199.1 | 8.90 |
| AES-256-GCM open_detached, 64-octet record, bad tag | A tag wrong in octet 0, B tag wrong in octet 15 | 200000 | 4 | +0.031% | 2.0 | 1.4 | 237.3 | 10.61 |
| ChaCha20-Poly1305 open_detached, 64-octet record, bad tag | A tag wrong in octet 0, B tag wrong in octet 15 | 200000 | 4 | +0.024% | 1.8 | 0.8 | 25.4 | 1.13 |
| ct::eq, 12 octets | A mismatch in octet 0, B mismatch in the last octet | 40000 | 20000 | +0.193% | 1.3 | 1.7 | 0.6 | 0.06 |
| ct::eq, 16 octets | A mismatch in octet 0, B mismatch in the last octet | 40000 | 20000 | -0.028% | 1.7 | 1.2 | 0.5 | 0.05 |
| ct::eq, 32 octets | A mismatch in octet 0, B mismatch in the last octet | 40000 | 20000 | +0.029% | 2.3 | 0.5 | 0.5 | 0.05 |
| ct::eq, 48 octets | A mismatch in octet 0, B mismatch in the last octet | 40000 | 20000 | +0.239% | 0.8 | 2.0 | 0.9 | 0.09 |
| ct::eq, 4096 octets | A mismatch in octet 0, B mismatch in the last octet | 40000 | 2000 | -0.057% | 0.8 | 1.1 | 4.1 | 0.41 |
| ct::eq, 32 octets | A equal, B mismatch in the last octet | 40000 | 20000 | +0.080% | 1.3 | 1.6 | 0.4 | 0.04 |
| Finished verify, 12 octets, ct::eq after the length check | A body wrong in octet 0, B body wrong in octet last | 40000 | 20000 | +0.008% | 1.6 | 1.3 | 0.1 | 0.01 |
| Finished verify, 32 octets, ct::eq after the length check | A body wrong in octet 0, B body wrong in octet last | 40000 | 20000 | +0.199% | 1.2 | 2.2 | 0.4 | 0.04 |
| Finished verify, 48 octets, ct::eq after the length check | A body wrong in octet 0, B body wrong in octet last | 40000 | 20000 | +0.040% | 2.7 | 0.8 | 0.5 | 0.05 |
| HMAC-SHA-256 verify, 100-octet message | A expected wrong in octet 0, B in octet 31 | 40000 | 8 | +0.078% | 3.1 | 1.2 | 60.2 | 6.02 |
| HMAC-SHA-256 mac, 32-octet key | A key all 0x00, B key all 0xff | 40000 | 8 | -0.023% | 2.0 | 1.2 | 65.8 | 6.58 |
| HMAC-SHA-256 mac, fixed key, 100-octet message | A message all zero, B message random | 40000 | 8 | +0.208% | 1.9 | 3.6 | 94.5 | 9.45 |
| P-256 ecdh, fixed peer, private scalar size | A scalar below 2^32, B uniform 255-bit | 40000 | 1 | -0.122% | 1.3 | 5.5 | 9619.5 | 961.95 |
| P-256 ecdsa sign_deterministic, private key size | A key below 2^32, B uniform 255-bit | 30000 | 1 | -0.035% | 2.2 | 0.5 | 7970.0 | 920.29 |
| P-256 ecdsa sign_deterministic, digest | A digest all zero, B digest random | 30000 | 1 | +0.156% | 1.5 | 0.9 | 15237.6 | 1759.49 |
| RSA-1024 decrypt_pkcs1_v15_fixed | A conforming padded block (valid), B random block (invalid padding) | 15000 | 1 | -0.023% | 0.5 | 1.0 | 61043.8 | 9968.40 |
| RSA-1024 decrypt_pkcs1_v15_fixed, message octets | A message 0xff x 48, B message 0x00 x 48 | 15000 | 1 | -0.323% | 1.3 | 1.7 | 44634.2 | 7288.74 |
| x25519, fixed peer, scalar Hamming weight | A about 8 set bits, B about 246 set bits | 40000 | 1 | +0.002% | 2.2 | 0.8 | 2807.5 | 280.75 |
| x25519, fixed peer, conditional-swap predictability | A uniformly random scalar (unpredictable swaps), B constant bits (never swap), about 8 bits flipped in B | 40000 | 1 | +0.032% | 1.3 | 2.0 | 1061.4 | 106.14 |
| x25519, fixed peer, fixed scalar against random scalars | A one fixed scalar, B uniformly random | 40000 | 1 | +0.060% | 1.0 | 2.6 | 2315.7 | 231.57 |
| Uint::mod_exp_secret, 1024-bit modulus, exponent size | A exponent below 2^64, B uniform 1023-bit | 12000 | 1 | +0.008% | 1.3 | 2.3 | 11577.4 | 2113.74 |
| Uint::mod_exp_secret, 1024-bit modulus, exponent weight | A exponent 1 (every window digit zero), B exponent 2^1023 - 1 (every digit fifteen) | 12000 | 1 | +0.028% | 2.3 | 2.1 | 3701.3 | 675.76 |
| Uint::mod_exp_secret, 1024-bit modulus, base | A base 1, B uniform | 12000 | 1 | +0.080% | 1.6 | 3.2 | 4889.2 | 892.64 |
| P-384 ecdh, fixed peer, private scalar size | A scalar below 2^32, B uniform 383-bit | 20000 | 1 | -0.030% | 1.5 | 1.4 | 4150.4 | 586.96 |
| P-256 ecdsa sign_with_nonce, nonce | A nonce 1, B uniform 255-bit | 30000 | 1 | +0.035% | 0.8 | 1.7 | 1593.7 | 184.02 |
| P-384 ecdsa sign_with_nonce, nonce | A nonce 1, B uniform 383-bit | 15000 | 1 | -0.017% | 1.2 | 1.0 | 5593.1 | 913.34 |
| P-384 ecdsa sign_deterministic, private key size | A key below 2^32, B uniform 383-bit | 15000 | 1 | -0.000% | 2.7 | 1.3 | 2601.4 | 424.81 |
| RSA-1024 sign_pkcs1_v15, digest | A digest all zero, B digest random | 15000 | 1 | -0.051% | 0.6 | 3.1 | 9708.8 | 1585.45 |
| RSA-1024 decrypt_pkcs1_v15 (masked parse), separator position | A separator at octet 10, B at octet 126 (both valid) | 15000 | 1 | -0.097% | 2.3 | 2.3 | 24124.7 | 3939.54 |

All 38 measurements passed. The first 28 rows are from the first run: the largest real `max |t|` was 5.5 (P-256 ECDH, one
crop) and the largest null `max |t|` 3.1, against a threshold of 10 each time. The last ten rows were added on branch
`ctsend` (2026-12-04, the same machine, rustc and profile, other agents building at times) and are from a second full
run in which the first 28 passed again (their figures were not re-tabulated): the largest real `max |t|` of the ten
was 4.1 (the TLS 1.3 receiver) and the largest null 2.7. The RSA-1024 parse row cannot resolve the thing it is named
for: the masked scan costs about 0.1 microsecond against a private operation of 380 microseconds with a
standard deviation of 24, so the resolution is 3.9 microseconds. It is a regression guard for the work around
the parse, not evidence about the parse; the parse is argued from its source (`secret-flow.md` R3) and by the
equality test against a reference parse. The nonce class "1" is the value whose Montgomery form is the field's `one`,
the only class that exposes a shortcut in the modular inversion.
`tests/timing.rs` (ratio of medians, loose bounds) gave 0.997 to 1.006 for every target except X25519 low against high
weight, which gave 1.071 in a 21-round run: that is the noise of a median over 21 batches (the 40 000-measurement
test above has 0.002 percent), and it is why the ratio tests are smoke tests only.

Reading the table. `ct::eq`, the AEAD tag compare and the Finished check (the same function on 12, 32 and 48 octets) are
the sensitive measurements: nothing is hidden behind a cipher, and 0.01 to 0.09 ns is resolvable. The GCM, ChaCha20-Poly1305
and HMAC rows measure the whole operation, where the cipher is 99 percent of the time: they resolve 1 to 10 ns, which is
enough to see a naive compare of a 16-octet tag only at six times the sample count (below). The public-key rows resolve
0.1 to 2 percent of the operation.

## Mutation checks of the harness

Each mutation was made in a copy of the source outside the repository, the measurement run, and the copy discarded.

| Mutation | Test | Result |
|---|---|---|
| `ct::eq` returns at the first differing octet | `ct::eq` early against late, AEAD tag compare | **seen**, `|t|` 1134 to 1570 (threshold 10) |
| `gcm::Gcm::open` compares with a naive early-exit function (about 5 to 10 ns of difference inside a 1 microsecond open) | AES-128-GCM `open_detached` | **not seen at `n` = 30 000** (`|t|` 6.2, below 10); **seen at 6 times the samples** (`|t|` 14.6). Hence the AEAD open rows now use `n` = 200 000, and the compare is also measured alone. |
| `mont::cswap` does `if m != 0 { swap }` (a branch on the ladder's swap bit) | X25519, Hamming weight classes | **not seen** (`|t|` 0.9). Both classes swap almost never, and a branch predictor learns "never". |
| the same | X25519, alternating against constant scalars | **not seen** (`|t|` 4.1): both are perfectly predictable too |
| the same | X25519, uniformly random against constant scalars | **seen**, `|t|` 69.9. This is the class now in the test; fixed against random scalars saw it too (27.6 at `n` = 15 000). The lesson: classes must differ in predictability, not only in value. |
| `weier::Curve::mul` skips the addition when the window digit is zero | P-256 ECDH, scalar below 2^32 against uniform | **seen**, `|t|` 321 |
| `weier::Curve::select_entry` reads `t[digit]` directly (a table lookup indexed by the secret digit) | P-256 ECDH and ECDSA | **not seen** (`|t|` 1.6, 0.9, 1.9). The 16-entry table sits in L1, so the access pattern leaks nothing a wall-clock measurement in the same process can see. This is the known blind spot: a cache-timing leak of a small table. The source review is the only defence, and it says "no table indexed by a secret". |

Mutations added on `ctsend` (each in the working tree, the run made, the file restored with `git checkout`):

| Mutation | Test | Result |
|---|---|---|
| `secret_pow` skips the select and the multiplication when the window digit is zero | `measure_bignum_secret_exponentiation_classes` (size class) | **seen**, `|t|` 687.7 |
| `Field::inv` returns its input when it is one (a shortcut on one nonce value) | `measure_p384_and_ecdsa_nonce_inversion_classes` (P-256 nonce 1 against uniform) | **seen**, `|t|` 403.0 (the earlier class "nonce below 2^32" did not contain the value and would have missed it; the class was changed to exactly 1) |

The positive control and these mutations are the reason the "no leak seen" rows can be
read as "this harness could have seen a branch- or loop-shaped leak of the size above, and did not".

## What this cannot show

* **Anything about generated code in general.** One compiler, one optimisation level, one CPU (a Zen 5 core with a
  large cache and a good branch predictor); another target, a debug build, or a later compiler may differ. A masked
  select the optimiser turned into a branch shows only if the branch is unpredictable on the classes chosen.
* **Cache-line leaks of tables that fit in the cache** (the `select_entry` mutation above). The crate has no such table
  in its secret paths according to the review; the harness cannot confirm it.
* **Classes not tried.** Each target was run with the classes in the table. For ECDH and X25519 these are scalar size,
  Hamming weight, swap predictability and fixed against random; for RSA, a valid padded block against a random one and
  a message of all ones against all zeros; for the CBC record, padding length 0 against 255 and valid against invalid.
  Operands inside the field arithmetic (an intermediate that is zero, say) are not steered.
* **Small leaks.** The resolution column is the honest figure. A difference below it, such as a nanosecond in a
  microsecond-scale operation at the default `n`, is invisible; the GCM mutation shows one at this size being missed.
* **Second-order and multi-point leaks** (variance differences, leaks across several calls), and any remote or
  microarchitectural attacker (cache, branch-predictor sharing, port contention, speculative execution).
* **RSA at the sizes TLS uses.** The RSA runs use a 1024-bit key to bound the run (a 2048-bit decrypt costs about eight
  times as much); the code path is the same fixed-width ladder.
* **The multiply instruction.** `u64`/`u128` multiplication is assumed constant latency (true of this CPU).

A leak that this harness sees is a finding; a leak it does not see is not an absence.

## Operation traces (deterministic, in the default test run)

A timing run is flaky and has a resolution; a count is neither. `mont::trace` (`src/mont.rs`, `cfg(test)`) records, per
thread, the kind of every `Field` product, addition, subtraction and reduction, every window-table select (`weier`
`select_entry`, `bignum` `ct_select`), every Montgomery product and squaring of the big-integer ladder and every
constant-time swap, as a count and an FNV hash of the order. Unit tests assert that the trace is identical for every
secret of the shapes that matter:

* `bignum::tests::secret_exponentiation_performs_the_same_operations_for_every_secret`: eight exponents (0, 1, 2, 15,
  alternating bits, the top bit alone, all ones, a real RSA `d`) against five bases (0, 1, 2, `n - 1`, a scatter) through
  `mod_exp_secret`; `rsa_private_block` for four bases. The control is the public-exponent `mod_exp`, whose trace does
  differ for exponents 65537 and 2^32 - 1, so the probe can see a difference.
* `ecdsa::{p256,p384}::tests::secret_scalar_operations_perform_the_same_operations_for_every_secret`: seven scalar shapes
  (1, 2, `n - 1`, the top bit alone, 0x7f ff.., 0xa5 repeated, a scatter) as the ECDH scalar, the key (`public_key`) and
  the ECDSA nonce, every pair of key and nonce through `sign_with_nonce` (the nonce inversion included), and four digests;
  the control is `mul_add_vartime`.
* `rsa::tests::the_private_operation_performs_the_same_operations_for_every_block`: eight padded-block shapes (an
  eight-octet message, the separator at the minimum 10, at 9, at 2, at the last octet, a bad second octet, a bad first
  octet, no separator) through `decrypt_pkcs1_v15_fixed` and `decrypt_pkcs1_v15`, which must agree with each other, and two
  digests through `sign_pkcs1_v15`.

Mutations (each applied, the named test seen to fail, each reverted): `Curve::mul` adds only when the digit is non-zero
(P-256 and P-384 `ecdh` shape); `secret_pow` multiplies only when the digit is non-zero; `Field::inv` returns early for
an input of one (both curves, the nonce-1 shape); `rsa_private_block` returns before its re-check when the low bit of
the result is clear (the block that ends in a zero octet).

What a trace does not see: which operands an operation reads (a secret-indexed table read, a `select_entry` that indexes
`t[digit]`, still shows no change here, and the timing harness did not see it either), a branch that leaves the
operation sequence unchanged (the `cswap` that branches instead of masking), and anything the compiler does to the code.
Those are the contents of the open row `constant_time::generated_code_has_no_secret_dependent_branch`.

## P-521 and the finite-field groups (branch `groups`, 2026-12-05)

* `ecdsa::p521::tests::secret_scalar_operations_perform_the_same_operations_for_every_secret` is the macro test of the other
  curves instantiated for P-521 (its scalar shapes are masked to the 521-bit order: the top-bit shape is `0x01`).
* `ffdhe::tests::secret_exponentiation_performs_the_same_operations_for_every_exponent_and_peer`: six exponent shapes (the top
  bit is forced, so "all zero octets" is `0x80 00 ..`) as `public_key` and as the key of `agree` against peers `2`, `p - 2`
  and a scatter; the ladder length is the exponent width (232 bits for ffdhe2048), checked to be well below the modulus-width
  ladder; the control is the public-exponent `Uint::mod_exp`.
* `constant_time::measure_p521_and_ecdsa_nonce_inversion_classes` (`#[ignore]`d, run in release): P-521 ECDH scalar size, the nonce
  1 against uniform, the deterministic signing key size. See the run record in `tlskit`'s `docs/notes/mutations-groups.md` if one was made.

## Generic finite-field DH and DSA (2026-12-18)

* `dh::tests::secret_exponentiation_performs_the_same_operations_for_every_exponent_and_peer`: six exponent shapes (zero
  candidate, all ones masked, alternating, one, scatter) in the 1024/160 group of RFC 5114, as `public_key` and as the key of
  `agree` against three peers; the ladder walks the 160-bit exponent width, far below the modulus-width ladder; a 64-bit
  exponent is less work. Control: the public-exponent `Uint::mod_exp`.
* `bignum::tests::the_dsa_scalar_performs_the_same_operations_for_every_secret`: `k^-1 (h + x r) mod q` over six shapes of `k`
  and `x` and three of `(r, h)`: the Montgomery products, squarings and modular additions are identical (event kind 10 is the
  addition). `dsa::tests::signing_performs_the_same_operations_for_every_secret`: whole signatures over five keys, five nonces
  and four digests, nonce 1 and `q - 1` included, and deterministic signing: one trace.
* Timing: `tests/constant_time.rs` and `tests/timing.rs` have no case for these. `tests/timing_new.rs` has (DSA-1024/160 and
  the two finite-field groups; see "Extended timing harness (2026-12-19)" below, where DSA shows a difference that is explained
  by a variable-time reduction of a derived value, not a secret-dependent branch on the nonce or the key); beyond that, what is
  claimed is the trace and the source review in `docs/notes/secret-flow.md`.

## ML-DSA (branch `mldsa`, 2026-12-06)

* **Operation trace** (deterministic, in the default test run; `src/mldsa.rs`, `cfg(test)` module `trace`, in the manner of `mont::trace`): the kind of every NTT, inverse NTT, pointwise product, `Decompose`, `Power2Round`, `MakeHint`, norm check,
  `freeze`, `center` and `ExpandMask`, as a count and an FNV hash of the order, per segment (the prologue of the signer, then one segment per attempt of the rejection loop).
  `mldsa::tests::every_attempt_of_the_signing_loop_performs_the_same_operations_for_every_secret` runs the signing core for each of the three parameter sets over six shapes of the secret vectors (`s1 = s2 = 0`; all `+eta` with `t0` at `2^12`; all `-eta` with `t0` at `-(2^12-1)`;
  alternating `+-1`; `+eta` with `t0 = 0`; zero with `t0 = 2^12`) and three messages each, requires that some signature needed a second attempt, and asserts that the prologue and every attempt, whether it rejected or accepted, has the same
  segment, with the closed-form counts (`l + 1` forward NTTs, `(l + 2k) 256` norm checks, one `ExpandMask`). Control: `the_recorder_sees_data_dependent_work_when_there_is_some` (the sampler of the secret vectors draws a seed-dependent number of half-octets while every other count of key generation is seed independent; verification of a signature with an out-of-range `z`
  has a different trace from a valid one). Mutations (each applied, the named test seen to fail, each reverted; the whole record is `tlskit`'s `docs/notes/mutations-mldsa.md`): the `ct0` and hint work skipped when `z` failed (the early exit of the standard's pseudocode), and a `return` on the first `z` violation.
* **Timing** (`constant_time::measure_mldsa_sign_attempt_key_message_and_rnd_classes`, `#[ignore]`d, release, one thread, the machine of the table above, 2026-12-06): one attempt is measured with `sign_internal_bounded(.., 1)`, which does the prologue and one attempt and, on acceptance, packs the signature; both outcomes
  occur with the same probability whatever the key. The classes must vary the outcome inside each class: **the first design had a fixed message in one class, which fixed the outcome of that class (the packing of an accepted attempt costs about 0.4 microseconds), and the harness saw it (`max |t|` 32.0, ML-DSA-44, message class)**; the
  message classes are now "zero except four random octets" against "random", and every row has random messages.

| Target | Classes | n | reps | diff | null | real | sd (ns) | res (ns) |
|---|---|---|---|---|---|---|---|---|
| ML-DSA-44 sign_internal_bounded (one attempt), key | A one fixed key, B a fresh random key each time | 20000 | 1 | +0.199% | 1.8 | 1.2 | 10902.0 | 1541.78 |
| ML-DSA-44 sign_internal_bounded (one attempt), message | A message zero except 4 random octets, B message random | 20000 | 1 | +0.031% | 1.4 | 1.4 | 1159.7 | 164.01 |
| ML-DSA-44 sign_internal_bounded (one attempt), rnd | A rnd all zero (deterministic), B rnd random (hedged); random messages | 20000 | 1 | -0.106% | 1.1 | 1.5 | 8476.5 | 1198.75 |
| ML-DSA-87 sign_internal_bounded (one attempt), key | A one fixed key, B a fresh random key each time | 8000 | 1 | -0.054% | 0.3 | 2.1 | 2856.5 | 638.72 |
| ML-DSA-87 sign_internal_bounded (one attempt), message | A message zero except 4 random octets, B message random | 8000 | 1 | -0.046% | 0.8 | 1.0 | 19473.9 | 4354.51 |
| ML-DSA-87 sign_internal_bounded (one attempt), rnd | A rnd all zero (deterministic), B rnd random (hedged); random messages | 8000 | 1 | +0.003% | 1.7 | 1.5 | 1627.4 | 363.90 |

All six: no leak seen (largest real `max |t|` 2.1 against a threshold of 10; positive control 2695). An attempt costs about 80 microseconds for ML-DSA-44 and 190 for ML-DSA-87 on this machine in release. The resolution is a few hundred nanoseconds to a few microseconds, so this is a regression guard
against a gross key-dependent cost (an early exit, a secret-indexed table), not evidence about one cache line; the argument is the source review (`docs/notes/secret-flow.md`, "ML-DSA") and the trace.

## Block ciphers of round 8 (2026-12-19)

When this section was written nothing in it had been measured with a timing harness or a disassembler: the argument was the
source (no branch and no memory index on a key, state or data octet; `docs/notes/secret-flow.md`, "Block ciphers of round
8"), plus tests that each lookup helper equals plain indexing for every index (`src/sbox.rs`). "Extended timing harness
(2026-12-19)" below adds a timing table for these ciphers and a scan of the compiler's assembly for the block functions;
read it for what that does and does not establish (no difference seen at the stated resolution; the scan is a heuristic).

The rule of the crate for a table read at a secret index is the rule of `src/aes.rs`: do not. `src/sbox.rs` reads every
entry of the table for every lookup and keeps the one whose index matches by a mask, then passes the result through
`black_box` so that the scan is not turned back into an indexed load. It costs the table length per lookup, which is the
price of the choice; the numbers are in `docs/notes/blockciphers-round8.md`.

| Cipher | Secret-indexed table in the specification | What this crate does |
|---|---|---|
| Camellia | the 256-byte `SBOX1`, and `SBOX2` to `SBOX4`, which the RFC defines as `SBOX1` with a rotated output or input | scans `SBOX1` and rotates the result or the index (as the RFC does for the other three); the `FL` and `FLINV` functions and the P layer are XOR, AND, OR and fixed rotations |
| ARIA | four 256-byte S-boxes, two types of substitution layer | scans each of `SB1` to `SB4` (the layer type is public: it follows the round number); the diffusion `A` is XOR of fixed byte positions |
| SEED | `S0` and `S1`, 256 bytes each, and the `G` function built from them | scans both; the masks `m0` to `m3` of `G` are the RFC's |
| Kuznyechik | the 256-byte `Pi` and, in the RFC's reference text, a table or a GF(2^8) multiplication by the coefficients of `L` | scans `Pi` and `Pi^-1`; `L` and `L^-1` are 128 by 128 bit matrices built in constant evaluation and applied with a mask per input bit: no log table, no secret-dependent branch (`gmul` runs at compile time only) |
| Magma | eight 4-bit S-boxes `Pi_0` to `Pi_7` of 16 entries | `sbox::lookup_small` over each 16-entry box |
| RC2 | the 256-byte `PITABLE`, in the key schedule, and `K[j & 63]`, indexed by data in the mixing rounds | scans `PITABLE`; the data-indexed `K` word is picked by a local masked scan of the 64 words |
| CAST-128 | eight 256-word S-boxes, four of them per round function | scans the S-box (a 256-word scan per lookup, 16 rounds); the rotation amount of the round is a key-derived value applied with `rotate_left`, a hardware rotate by a variable amount |
| RC5 | none; the rotation amounts are data (`x <<< (y & 31)`) | `rotate_left` by a variable amount, a single hardware instruction on x86-64 and AArch64, constant time there; **on a CPU without a constant-time rotate this is not constant time**, and the cipher is legacy, `full` only |
| MGM | none; the multiplication in GF(2^n) | a fixed-count loop of n iterations that selects by mask, no branch on the bits; `ct::eq` for the tag |

The key schedules are covered by the same rule: Camellia's, ARIA's and SEED's use the cipher's own S-boxes (scanned),
Kuznyechik's uses the encryption function, RC2's mash step and CAST-128's `z` and `x` steps scan their tables. Intermediate
values and the schedule are held in `ct::Secret`, wiped on drop (`tests/noleak.rs` lists each type).

## Extended timing harness (2026-12-19)

`tests/timing_new.rs` measures the code added since `tests/timing.rs` was written. It is std only, no dependency, and every
measurement test is `#[ignore]`d because it needs `--release` and minutes of wall time:

    cargo test --release --all-features --test timing_new -- --ignored --nocapture --test-threads=1 timing_new

The output is a markdown table (name, the two classes, samples x calls per sample, mean ns of the timed region, the
difference of the class means, the null run's max |t|, the real runs' max |t| first run / repeats, verdict). One test is not
ignored and needs no timing (`rfc6979_rounds_vary_with_the_digest_on_curves_with_a_low_order`, below).

### Method

* **Statistic.** Welch's t between two classes, computed on the raw samples and again after cropping the pooled sample at its
  99th, 95th, 90th, 75th and 50th percentile; the statistic is the largest |t| of the six (as `tests/timing.rs` does).
  Classes are interleaved at random. One null run (both labels draw from class A) precedes the real runs and is printed, so a
  reader sees the machine's noise for that row.
* **Threshold.** |t| >= **4.5** flags a row (the conventional dudect figure; `tests/constant_time.rs` uses
  `max(10, 1.5 x null)`, a looser rule meant to run in CI). A flagged row is repeated **three** times with new seeds. If all
  three repeats are also >= 4.5 the verdict is `LEAK`; if not, `noise` (recorded, not failed). An unflagged row is `ok`.
  Passing means "no difference at this resolution", never "constant time": the table prints n and the mean so the resolution
  can be judged (below).
* **Calls per sample** are chosen so the timed region lasts at least 10 us, and the sample count from a time budget per row
  (`CRYPTOKIT_CT_SECS`, default 6; `CRYPTOKIT_CT_MIN_N`, default 1500 samples; at most 200000). The binary-curve rows
  (3.5 to 70 ms each) were run with `CRYPTOKIT_CT_SECS=10 CRYPTOKIT_CT_MIN_N=500`, i.e. 500 to 1900 samples.
* **Positive control.** Every test first measures an early-exit comparison against the constant-time one and asserts max |t| >
  50 (seen: 292 to 515), so a harness that cannot see a leak fails instead of printing a clean table.
* **Class choices** (what each row varies): key, scalar or seed all zero (a 1 in the last octet where a zero is not a key)
  against uniform; a low-Hamming-weight or below-2^32 scalar against uniform; message all zero against uniform with a fixed
  key; for MACs and AEADs the position of the first differing tag octet (first against last) on a fixed key; for padding,
  valid against random block and two different invalid shapes against each other (EM first octet nonzero against lHash
  mismatch; no separator against a wrong second octet); message empty against the maximum length; for the hybrids, a valid
  share against an ML-KEM ciphertext that was corrupted (the implicit-rejection path).
* Run on the machine of "Machine" above (the machine was shared with other test runs at times; the groups were run as
  separate processes, in parallel at some points, which raises noise on the slow rows). `fips-mode` is a runtime switch, so
  `--all-features` does not change what is timed.

### What was measured

271 distinct rows (a row measured in more than one run is counted once, from the later run; the per-group counts are approximate to within a few rows for that reason). "max |t|" is the largest first-run
statistic in the group; every row is `ok` unless listed under "Findings".

| Group (test) | Rows | max first-run \|t\| | Smallest samples | Notes |
|---|---|---|---|---|
| Block ciphers, 3 rows each: key schedule (key zero/uniform); 16 blocks enc+dec (key zero/uniform); fixed key, data zero/uniform. AES-128/256, Camellia-128/256, ARIA-128/256, SEED, Kuznyechik, Magma, GOST 28147 (CryptoPro-A), DES, 3DES, RC2-128 and RC2-40, RC5-32/12/16, CAST-128 (16- and 10-octet key) (`timing_new_block_ciphers`) | 54 | 3.5 (AES-128, data zero/uniform) | 4087 | the other cases 0.4 to 3.1 |
| AES-SIV (32 and 64 octets), AES-128/256-CMAC, Kuznyechik-CMAC, AES-XCBC: key, message, verify with the first/last tag octet wrong (`timing_new_siv_cmac_xcbc`) | 16 | 2.3 | | |
| AEAD, 4 rows each (open with the first/last tag octet wrong; key setup + seal, key zero/uniform; seal, message zero/uniform; open of a valid tag): AES-128/256-GCM, AES-128-OCB (tag 16), AES-256-OCB (tag 12), AES-128/256-GCM-SIV, AES-128-CCM, MGM over Kuznyechik (tag 16) and Magma (tag 8) (`timing_new_aead_modes`) | 36 | 3.2 (MGM/Kuznyechik, key setup + seal) | 17401 | |
| HMAC-SHA-384/512/SHA3-256 (key, message, verify), HKDF extract and expand, PBKDF2-HMAC-SHA-256 (64 iterations), TLS 1.2 PRF, SSH KDF, IKEv2 prf+, Argon2i/d/id (64 KiB, t=2), scrypt (N=256) (`timing_new_hmac_and_kdfs`) | 19 | 2.6 (PBKDF2) | 17701 | Argon2d, Argon2id and scrypt index memory by data on purpose; at 64 KiB and N=256 no difference showed; a memory-hard setting was not measured |
| RSA-640 and RSA-1024: OAEP-SHA-256 decrypt (valid/random block; EM first octet nonzero/zero; message empty/maximum), `decrypt_pkcs1_v15` (valid/random; two invalid shapes), `decrypt_pkcs1_v15_fixed` (two invalid shapes), `verify_pkcs1_v15` (digest differs in the first/last octet; valid/random signature; public data), `sign_pkcs1_v15` digest zero/uniform (`timing_new_rsa_oaep_and_pkcs1`) | 18 | 2.7 | 9116 | the 640-bit key is there because at 1024 bits the private operation is ~550 us and the unpadding after it is a small part of it; 640 bits makes it ~150 us. Neither resolves the unpadding by itself (see limits) |
| ECDSA and ECDH on P-192, P-224, secp256k1, brainpoolP224/256/320/384/512r1 (5 rows each: ECDH scalar below 2^32/uniform; `sign_deterministic` key size and key fixed with digest zero/uniform; `sign_with_nonce` key and nonce fixed with digest zero/uniform; nonce 1/uniform) (`timing_new_ec_prime_curves`) | 40 | 2.5 for 36 rows; 3 rows flagged, see Findings (brainpool `sign_deterministic`, fixed key) | 5460 | |
| ECDSA and ECDH on K-233/B-233, K-283/B-283, K-409/B-409, K-571/B-571, same five rows (`timing_new_ec_binary_curves`) | 40 | 3.1 (K-571) | 500 | slow rows (4 to 70 ms): only 500 to 1900 samples, differences of 1 to 4 % are inside the noise of the class means; see limits |
| GOST 34.10-2012 GC256A, GC256C, GC512A, GC512C (Edwards form for GC512C): public key, `shared_x_le`, `sign_with_nonce` nonce 1/uniform, key small/uniform (`timing_new_gost3410`) | 16 | 2.6 | 1500 | |
| Ed25519 and Ed448 (seed and message classes), X25519 and X448 (scalar zero/uniform, fixed peer; X448 low/high weight), ffdhe2048 and MODP-2048 `dh::agree` and `public_key` (exponent zero/uniform) (`timing_new_eddsa_and_montgomery`, `timing_new_dsa_and_dh`) | 13 | 3.6 (X448 scalar low/high weight, first run only; diff 1.3 %) | 1500 | |
| TLS X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024 decapsulation (key from a zero-ish/random generator; fixed key, valid/corrupted ML-KEM ciphertext) and the three SSH ML-KEM methods' `finish` (`timing_new_hybrids`) | 10 | 3.1 | 2634 | |
| SLH-DSA-SHAKE-128f and -SHA2-128f: `from_seeds` + `sign_deterministic` (seeds zero/uniform), `from_private_key_bytes`, sign with fixed key (message zero/uniform) (`timing_new_slhdsa`) | 6 | 2.0 | 1500 | one signature is ~44 ms; 128f only (the 's' sets and 192/256 were not run) |
| DSA-1024/160 (group from `tests/data/rfc6979_dsa.tsv`): public key, `sign_deterministic`, `sign_with_nonce` nonce 1/uniform, digest zero/uniform, four diagnosis rows, and (since 2026-12-19) the bare `Uint::rem_odd_fixed_width` row | 12 | 21.0 before the fix; 2.6 with `sign-verify` off | | **Findings**, item 1 |

Not measured: AES-OCB/GCM-SIV/CCM with a long message or associated data (the AEAD rows use one length), hash-to-curve,
the 's' and 192/256-bit SLH-DSA sets, ML-DSA and ML-KEM alone (see their sections), X25519/X448 beyond the rows above,
and any mode other than the one in the row name.

### Findings

The harness reproduced three differences. None is a branch or index on a key octet; each is explained, and the explanation was
tested by a second row that removes the cause.

1. **DSA-1024/160 `sign_with_nonce`, nonce 1 against uniform: |t| 17 to 36 in every run (21.0/17.3/19.4/19.5 in the last), the
   nonce-1 class about 1 to 2 % faster. FIXED 2026-12-19 in the signing core; the row still flags with the `sign-verify`
   feature on, for a public-data reason given below.** Diagnosis rows: nonce 1 against nonce 2: `ok` (|t| 1.9) in the first
   run; one *fixed* uniform nonce against fresh uniform nonces: `LEAK` (|t| 17.7 to 23.5), so the difference follows the
   repetition of the input, not the value; nonce below 2^32 against uniform: `ok` (|t| 1.0); a bare `Uint::rem` of a 1024-bit
   dividend by the 160-bit `q`, fixed against fresh: `LEAK` (|t| ~1400, -25 %). The cause was `w = g^k mod p` followed by
   `w.rem(&q)` (`src/dsa.rs`, `sign_scalar`): `Uint::rem` is a long division, variable time, and a constant `k` gives a
   constant `w`, so the same division runs on the same operands again and the branch predictor and caches predict it.
   `w` is a one-way function of the nonce and `r` is published, so this was not a branch on `k` or `x`, but it was a
   variable-time operation on a value derived from a secret, which the rule of the crate does not allow.
   **The change**: `Uint::mod_exp_secret_octets_rem` keeps `g^k mod p` as a fixed-width limb guard (no trimmed `Uint`) and
   reduces it modulo `q` with `Mont::reduce_wide`, the Horner pass over `k`-limb chunks in Montgomery arithmetic that the
   RSA CRT already used for a reduction modulo a secret prime (`src/bignum/crt.rs`), plus one product out of the domain
   (`Mont::rem_fixed`). The trip count is the width of `p` over the width of `q`; no division, no compare, no branch on a
   value. `k^-1` and `s = k^-1 (h + x r) mod q` were already Montgomery arithmetic (`Uint::dsa_sign_s`, Fermat with the
   public exponent `q - 2`) and are unchanged. The public method `Uint::rem_odd_fixed_width(m, limbs)` exposes the same
   reduction (for an odd `m`, a dividend zero-extended to `limbs` limbs) so that the harness can time it bare.
   Evidence (release, one thread, same machine; `tests/timing_new.rs`, `timing_new_dsa_and_dh`):

   | Row | before: first run / repeats, \|t\| | after, `sign-verify` off | after, default features |
   |---|---|---|---|
   | bare `Uint::rem`, 1024-bit dividend by 160-bit q, fixed / fresh | 1705.8 / 1636.1, 1593.9, 1618.9 | 1877.2 (kept as the control) | 1681.2 (control) |
   | bare `Uint::rem_odd_fixed_width`, same operands | not existing | **0.3** (diff -0.005 %) | 1.0 (diff -0.014 %) |
   | `sign_with_nonce`, nonce 1 / uniform | 31.5 / 44.7, 29.2, 7.9 | **1.1** (51114 samples) | 26.4 / 13.0, 16.4, 11.7 |
   | `sign_with_nonce`, nonce 1 / nonce 2 | 10.5 / 8.0, 16.0, 52.5 | **2.2** | 26.6 / 19.6, 31.1, 20.8 |
   | `sign_with_nonce`, one fixed uniform nonce / fresh | (earlier runs 17.7 to 23.5; 1.7 in this baseline) | **1.5** | 9.5 / 6.4, 2.7, 3.4: `noise` |
   | `sign_with_nonce`, nonce below 2^32 / uniform | 0.9 | 1.4 | 1.5 |
   | `sign_with_nonce`, digest zero / uniform (nonce 3) | 79.0 / 70.6, 81.6, 95.4 (-18.5 %) | **2.6** (+0.04 %) | 217.0 / 177.0, 178.1, 144.9 (-20.6 %) |

   The "after, `sign-verify` off" column was measured with `--no-default-features --features full` and the
   `sign-verify` entry removed from `full` in a scratch edit of `Cargo.toml` (not kept): every DSA row is `ok`, |t| 0.3 to
   2.6 over 5978 to 51114 samples, and a signature costs 117 us instead of 520 us. With the default feature the signature is
   verified before it is released (`self_check`), and `verify_scalar` is variable time (`Uint::mod_inverse`, `mod_mul`,
   `mod_exp` with the exponent `u1 = h w mod q`, which is zero for a zero digest: the -20 % of the digest row) on values
   that are all public (the digest, `r`, `s`, `y`). It differs between a repeated and a fresh input, which is what the
   fixed-against-random classes of the harness measure, and it does not depend on the nonce or the key beyond what the
   published signature already shows. So the DSA entry left the `KNOWN` list as a signing finding, and what remains is
   `dsa_self_check_artefact` in the harness: the `sign_with_nonce, fixed key` rows are accepted as known **only while the
   `sign-verify` feature is compiled in**; without it they must be clean, so a regression of the reduction fails a run
   made without the feature. The three-run rule of this note (all repeats below 4.5) is met by the `sign-verify`-off
   column (a flagged first run gets three repeats; none was flagged). Mutations of the new path (each applied, seen to
   fail, reverted): the carry of `Mont::add` dropped (`bignum::tests::the_dsa_scalar_matches_the_definition`,
   `the_fixed_width_reduction_matches_long_division`, `dsa::tests::a_faulty_signature_is_not_released` fail), the shift by `R`
   of `reduce_wide` skipped (`the_fixed_width_reduction_matches_long_division`, three CRT tests, `a_faulty_signature_is_not_released`
   fail), the product out of the Montgomery domain skipped in `rem_fixed` (`the_dsa_r_matches_the_definition`,
   `the_fixed_width_reduction_matches_long_division`, `signing_wipes_the_nonce_the_key_and_every_intermediate`,
   `a_faulty_signature_is_not_released` fail). Trace test `the_fixed_width_reduction_performs_the_same_operations_for_every_value`
   (same Montgomery operations for zero, all ones, a multiple of the modulus and random dividends, six moduli).
2. **brainpoolP256r1, P320r1 and P384r1 `sign_deterministic`, fixed key, digest all zero against uniform: first-run |t| 9.8,
   5.0 and 11.4 (repeats 8.2 to 9.0, 5.3 to 7.4, 8.5 to 11.6); in a second run 10.0, 6.8 (not reproduced: `noise`), 12.7.**
   brainpoolP224r1 (|t| 1.9) and P512r1 (1.7) are `ok`. Cause: RFC 6979 candidate generation draws until the candidate lies
   in [1, n-1], and these orders are well below 2^bits (about 0.66, 0.83 and 0.55 of it), so some digests need more HMAC
   rounds than others; a fixed digest gives a fixed round count, a uniform one a varying count. The non-ignored test
   `rfc6979_rounds_vary_with_the_digest_on_curves_with_a_low_order` counts the HMAC calls over 200 random digests on
   brainpoolP384r1 and sees `{6: 117, 10: 46, 14: 23, 18: 10, 22: 3, 34: 1}`. The row that fixes the key *and* the nonce and
   varies only the digest (`sign_with_nonce, fixed key and nonce`) is `ok` on all eight prime curves (|t| 0.3 to 2.1), so
   the ECDSA arithmetic does not depend on the digest. The retries leak the number of discarded candidates, which is a property
   of RFC 6979, whose candidates are discarded values, not the key. **Not changed, and not changeable without leaving the
   RFC; analysis in "RFC 6979 step h and the number of rounds" below.**
3. **X448 scalar multiplication, low against high Hamming weight: |t| 3.6, -1.3 %, below 4.5, not repeated.** Listed because
   it is the largest unflagged value in the groups of the table; the other X448 and X25519 rows are |t| 0.9 to 2.2.

### RFC 6979 step h and the number of rounds (2026-12-19)

Read through `rfc_read` (RFC 6979 section 3.2, 3.4, 3.6 and 4, as served). Step h: "Apply the following algorithm until a
proper value is found for k": set `T` empty; while `tlen < qlen`, `V = HMAC_K(V)`, `T = T || V`; `k = bits2int(T)`; "If that
value of k is within the [1,q-1] range, and is suitable for DSA or ECDSA (i.e., it results in an r value that is not 0 ...)
then the generation of k is finished. Otherwise, compute `K = HMAC_K(V || 0x00)`, `V = HMAC_K(V)` and loop". The text after
it states why: the result of `bits2int` "is compared to q, not reduced modulo q ... Performing a simple modular reduction
would induce biases that would be detrimental to signature security." Section 4, last paragraph: "The determinism of the
algorithms described in this note may be useful to an attacker in some forms of side-channel attacks, so implementations SHOULD
use defensive measures to avoid leaking the private key through a side channel." Section 3.6 lists variants (additional
input after `bits2octets(h1)`, a separate secret, a separate hash) and says each "ceases to be verifiable against the test
vectors"; none removes the loop. Section 3.4 concerns only `r = 0`.

What the count of rounds reveals. The number of candidates `J` tried before the accepted one is a function of `(x, h1)`
through HMAC_DRBG. Each rejected candidate is a block of the PRF output that was `>= q` (or zero); the accepted `k` is the
next block. Section 4 (paragraph 5) assumes HMAC_DRBG is indistinguishable from a random oracle; under that assumption the
blocks are independent, so conditioning on "the first `J` blocks were out of range" does not bias the next one, and `k` is
uniform on `[1, q-1]` whatever `J` is. So `J` carries no information about `k` (no bias to feed a lattice attack) and none
about `x` beyond the ability to *test a guess of `x`* (compute the chain for the guess and compare the count), which an
attacker who holds the public key can already do exactly by computing `g^x`. The size of the observation is the entropy of a
geometric variable with rejection probability `rho = 1 - n / 2^qlen`: `H_b(rho) / (1 - rho)` bits per signature, 1.8 bits
for brainpoolP384r1 (`rho` about 0.45), 1.1 for P256r1 (0.34) and 0.7 for P320r1 (0.17), against nothing for the NIST curves
(`rho` about 2^-128). The harness sees it as a difference for a fixed key and digest repeated against fresh digests, which is
the fixed-against-random artefact again, plus a real dependence of the running time on the digest.

The mitigation that would keep the outputs identical is to run a fixed number `N` of candidates for every signature (the
discard of a candidate and the step after an unsuitable `r` are the same two HMAC calls, so continuing the chain past the
accepted candidate computes exactly the candidates the RFC would use next), pick the first acceptable one with a mask, and
sign once. It was **not implemented**, for these reasons: (1) it does not remove the dependence, it moves it to "some signature
needs more than `N`", with `N` about 56 for a 2^-64 residue on brainpoolP384r1 (each candidate is 4 or more HMAC calls, so
about 200 more HMAC calls per signature), and the fallback loop must still exist; (2) it would have to be written three times
(`ecdsa.rs`, `ecdsa_binary.rs`, `dsa.rs`, whose loops are separate) and changes the guard counts that
`tests/noleak.rs` and the wipe tests assert; (3) the quantity it hides carries no information about `k` or `x` under the
assumption the RFC itself makes, so what it buys is the removal of a harness flag, not a security property. The three
brainpool rows therefore stay in the harness as `known_artefact`, and this section is their explanation. A caller who
wants a schedule independent of the digest on these curves can use `sign_with_nonce` with a nonce from a random source (the
nonce-fixed rows are `ok` on all eight prime curves), at the price of the randomness the RFC removes.

### Secret-dependent modular operations (2026-12-19)

Every place where a secret feeds a reduction, an inverse or a modular product, and whether the arithmetic is constant time
in the *value*. "Fixed width" means the trip count depends on widths and public exponents only, with masked final
subtractions; the evidence is the trace test or the harness row named. The harness and the traces say nothing about the
hardware (`u128` products, the compiler).

| Where | Secret operand | Operation | In the value | Evidence or reason |
|---|---|---|---|---|
| DSA `r = (g^k mod p) mod q` (`dsa::sign_scalar`) | `k` (and `g^k mod p`) | ladder, then `Mont::reduce_wide` mod `q` | **constant time** (was `Uint::rem`, variable) | `bignum::tests::the_fixed_width_reduction_*`; harness rows above |
| DSA `k^-1`, `s = k^-1 (h + x r) mod q` (`Uint::dsa_sign_s`) | `k`, `x` | Montgomery products, Fermat with public `q - 2`, `ct::eq` check | constant time | `the_dsa_scalar_performs_the_same_operations_for_every_secret` |
| DSA key range check, `private_candidate` | `x`, candidate | `ct_lt_be`, `ct_is_zero_be` | constant time (the refusal is visible) | `the_fixed_width_compare_agrees_with_the_order` |
| DSA `y = g^x mod p` | `x` | `mod_exp_secret_octets` | constant time | trace test; harness `public_key` row ok |
| DSA RFC 6979 `h`, digest reduction `z mod q` | none (the digest is public) | `Uint::rem` | variable time, public input | the digest is an input of the signature |
| DSA verify and the `sign-verify` self-check | none (digest, `r`, `s`, `y`) | `mod_inverse`, `mod_mul`, `mod_exp`, `rem` | variable time, public inputs | the cause of the remaining harness flag above |
| ECDSA prime curves (`ecdsa.rs`): `r = x mod n`, `k^-1`, `s` | `k`, `d` | `Fp::reduce_once` (one masked subtraction, `x < 2n`), Montgomery `f.inv` by `pow` over the public `n - 2`, `mul`, `add` | constant time | `mont::trace` tests; harness ECDSA rows ok (|t| 0.3 to 2.5; the brainpool `sign_deterministic` rows flag for the RFC 6979 round count, above) |
| ECDSA binary curves (`ecdsa_binary.rs`): `r = x mod n` | `k`, `d` | `to_mont` then `from_mont` (a field element is below `2^m`, any `x < 2^(64 N)` is accepted), `inv`, `mul`, `add` | constant time | same; harness binary rows ok |
| GOST 34.10-2012 sign (`gost3410.rs`): `r = x mod q`, `s = r d + k e` | `k`, `d` | `reduce_q` = `to_mont`/`from_mont`, `mul`, `add` | constant time | harness `gost3410` rows ok (|t| 2.6); `digest_scalar` is public input |
| GOST VKO (`vko_point`): `t = ukm d mod q` | `d` | Montgomery `mul`; the cofactor loop count is public | constant time | harness row `shared_x_le` ok; `ukm` is public |
| DH and FFDHE `public_key`, `agree`, `agree_confined` | exponent, shared secret | `mod_exp_secret_*` (fixed 4-bit windows, masked table, branch-free final subtraction); `ct::eq` against `1` and `p - 1` | constant time | `secret_exponentiation_performs_the_same_operations_for_every_secret`; harness ffdhe2048 and MODP-2048 rows ok |
| DH key generation (`private_candidate`) | candidate | `ct_lt_be` | constant time (the refusal is visible) | as DSA |
| RSA private operation (`rsa_private_block`, `rsa_crt_block`) | `d`, `p`, `q`, `dp`, `dq`, `qinv`, input mod secret prime | Montgomery, `Mont::reduce_wide` for the reduction mod a secret prime, public-exponent re-check | constant time | `bignum::crt::tests`, harness RSA rows ok |
| RSA key generation, `from_be_bytes_with_factors`, `from_derived`, `from_parts` | `p`, `q`, `d` | `rem`, `mod_inverse`, `gcd`, `divrem`, Miller-Rabin `mod_exp`, trial division | **variable time, secret** | **not changed**: one-time key construction, a limit named in the module documentation and in `docs/notes/secret-flow.md` ("RSA with Chinese-remainder keys"); a constant-time generator needs a different design (blinded or fixed-width primality test, binary-gcd inverse), not an edit |
| `Uint::{divrem, rem, mod_mul, mod_inverse, mod_exp}` | none by contract | variable time | variable | not reachable from a secret in the signing and agreement paths above; the exceptions are the RSA key-construction row |
| ML-KEM, ML-DSA, Ed25519/Ed448, X25519/X448 modular arithmetic | seeds, secrets | fixed-width field arithmetic (`mlkem`, `mldsa` with their own traces) | constant time by their own sections | see those sections; not touched here |

### What the table cannot show

* **Resolution.** The block-cipher, MAC, AEAD and KDF rows have 4000 to 200000 samples and differences of 0.2 % or less at
  the median, so a branch on a key octet that costs 1 % or more would have been seen; a cache-line effect of a table that
  fits in L1 (every table in the code is scanned entirely, so there is none to see) or an effect below ~0.1 % would not.
  The slow rows are worse: the binary-curve rows have 500 to 1900 samples and median |difference| 0.9 % (up to 4.1 %, with
  |t| below 4.5 because the per-sample spread is 25 to 30 %), so a leak under a few per cent of a 4 to 70 ms operation is not
  excluded. SLH-DSA (about 44 ms) and the RSA private operation (150 to 590 us) are in the same position.
* **RSA unpadding.** OAEP and PKCS#1 v1.5 unpadding are a few hundred ns after a private operation of ~150 (640 bits) or
  ~550 us (1024 bits). The 0.1 to 0.4 % differences between the classes are the resolution of the row; they would not show a
  data-dependent loop exit in the unpadding that costs less than that. The structural scan below is what addresses the
  unpadding, and the two together are still not a proof.
* **The classes are the ones listed.** Other correlated inputs (a key with a specific bit pattern in a table index, a
  message whose length crosses a block boundary, a tag whose mismatch is in a middle octet) were not tried.
* **Fixed against random is a weak test of data-indexed hardware effects and a strong test of repetition effects**; finding 1
  is the second kind. Variable-time code on a public or derived value (`Uint::rem` on `w`) is reported by it even when no
  secret is the cause, and the converse (a leak whose cost does not depend on repetition) is only seen if the two classes
  differ in mean.
* **RC5 and CAST-128 rotations by a variable amount** (`x <<< (y & 31)` in RC5, the key-derived `Kr` in CAST-128) are a
  hardware rotate on this x86-64 CPU and showed no difference here (|t| 1.7 and 2.0 to 2.3 respectively). That says nothing
  about a CPU without a constant-time rotate, which is the documented limit of those two ciphers.
* **Hardware.** One CPU (AMD Zen 5), one operating system, one compiler. The result for another microarchitecture, another
  target-cpu or another rustc is not implied.
* **The parallel groups.** To shorten the wall time the groups were run as separate processes, two or three at a time. The
  harness serialises measurements within a process, not across processes, so the printed null-run |t| (0.3 to 2.5) is the noise
  to compare against. The single command `-- --ignored timing_new` in one process was **not** run end to end; the tests
  were run in several processes (block ciphers and MACs, AEADs, HMAC and KDFs, the curve groups, GOST and EdDSA, the hybrids
  and SLH-DSA, DSA and RSA), the tables concatenated, and a few groups re-run after a fix to the harness (a superseded run is
  not in the figures above).

### Structural scan (heuristic, not a proof)

No `objdump` or `llvm-objdump` is installed on the machine (`dumpbin` is, and the `llvm-tools` rustup component is not, and
was not installed). So the scan is **not of the final binary**: `cargo rustc --release --lib --all-features -- --emit asm -C
llvm-args=-x86-asm-syntax=intel` produces the compiler's assembly for the same optimised code (one codegen unit of 13 MB), and a
script (kept outside the repository: it extracts each function by its mangled label, lists the conditional jumps with the
instruction that set the flags, counts `cmov` and `setcc`, lists memory operands whose index register is not a loop counter,
and lists variable-count shifts and rotates) was run over the leaf functions. The linker may still duplicate or reorder
code, and inlined callers are not seen. A conditional jump on a public length or a loop counter is normal and was read, not
counted as a finding.

| Function | What the assembly shows |
|---|---|
| `ct::eq`, `ct::select_bytes` | 89 instructions; every conditional jump is a length check or a loop counter; the body is an OR of XORs (vectorised), then `dec`/`shr`/`and` to a bool behind an `asm` barrier; no `cmov`, no index other than the counter |
| `sbox` scans, Camellia `f`, ARIA `sl`/`round`, SEED `g`, Kuznyechik, CAST-128 `step_x`/`step_z`/`crypt`, RC2 | the scan is a loop over the whole table with the index equal to the loop counter (vectorised as sequential 16-byte loads and `pcmpgtd`/`pand`/`por` against the broadcast secret); the `#APP`/`#NO_APP` barrier is present. No memory operand is indexed by anything but a loop counter or a round-key offset; Camellia `crypt` has two `xor r, [rcx+rax]` whose `rax` is the round offset, ARIA `crypt` has a chain of `cmp rbx, k; je` on the round number (public) |
| AES `sub_bytes`, `inv_sub_bytes`, `sub_word`, `encrypt_planes`, `decrypt_planes` | bitsliced: no table, no conditional jump in the S-box; the `[rbx + rax + k]` loads in `decrypt_planes` are the round-key planes (`rax` is `round << 7`, checked in the listing) |
| Magma `g`, blocks | no indexed operand at all; the 4-bit boxes are branch-free masks |
| DES `run`, 3DES `run` | 4 indexed operands (loop-indexed), one `cmov`, variable-count `shl` by a loop-derived amount |
| `gcm::gf_mul` | 583 instructions, 0 jumps, 0 indexed operands |
| `mgm::store`, `tag_block` | `cmov` for the masked selection (21 and 7 to 11), `shr`/`shrd` by cl where the shift count is the loop's; a few forward branches on lengths |
| `mont::sub_n`, `Field::add`, `Field::sub`, `Field::mul` (all instantiated widths) | no conditional jump in the arithmetic (`setcc` for the carries and borrow); `mul` has one counted loop |
| gf2m `fmul` (K/B-233, 283, 409, 571) | one counted loop and three forward jumps (a zero test, a width bound, a comparison against the loop counter); no data index; no `cmov` |
| `RsaPrivateKey::private_block` | 32 loops and 91 forward jumps (the exponentiation and CRT recombination, public sizes); not read line by line |
| `decrypt_oaep` (instantiated in a probe crate outside the repository, as it is generic over the hasher) | the unpadding loop over `db[hlen..]` has no conditional jump on the data: each octet is tested by `dec`/`shr`/`and` behind an `asm` barrier and combined with `and`/`xor`/`or`, and the separator index is chosen by a mask (`xor`/`and`/`xor` with a `neg`-ed flag). The jumps that remain after it are `test r13b,1` and `and al, [..]` (the combined `hash_ok & one & y_ok` condition, a branch on the overall result, which is the specified refusal) and the slice length arithmetic on the separator index (`sub rbx, rdi; jb`) taken on the success path only |
| `decrypt_pkcs1_v15_fixed` | one non-counter-indexed load, `movzx edx, byte [r14 + rcx - 1]`, which is `em[sep]` with `sep = k - l - 1` (public: the length of the fallback), not a secret index; the loop over the padding is vectorised with `paddd`/`pcmpeqd`; the result is selected by a mask |
| `decrypt_pkcs1_v15` (the generic form) | 15 forward jumps, none of them found inside the padding scan by the script; its own documentation says it is an oracle if misused (`src/rsa.rs`, module comment), so it is not the form to use on a peer's ciphertext and this row is not a claim for it; `_fixed` is the one with the substitution |
| RC5 blocks, CAST-128 `crypt` | `rol`/`ror ..., cl` with a data-dependent count: the documented hardware-rotate limit above |
| OCB `crypt` (78 forward jumps), CCM `cbc_mac` (53) | the jumps follow block counts and lengths (public); not read line by line, so this row says only that no `cmov`-free secret-dependent index was found by the script |

What this supports: in the functions above, the compiler did not turn the mask scans back into indexed loads or into
branches on the scanned value, and the S-box paths of AES, Camellia, ARIA, SEED, Kuznyechik, Magma, RC2 and CAST-128 contain no
load whose address register is a data or key register. What it does not: a function the script did not name (hashes, the
remaining modes, `decrypt_oaep` called from a caller that inlines it), the final binary, any other target, any other
compiler version, or timing of the memory system (a vectorised scan touches every cache line of the table, which is the
intent). The first `ct_asm_scan` run reported "OTHER-idx" operands in a few functions; each of those listed above was read
and is a round-key or schedule store/load at a public offset. A `cmp`/`jcc` pair on a register that holds a secret in a
function the script lists as having forward jumps would not be separated from a length test by the script: the forward-jump
lists were read for the functions in the table, not for every function in the crate.

## RC4 (round 12, 2026-12-19)

`rc4::Rc4` is **not constant time and does not pretend to be.** The generator indexes its 256-octet state `S` with secret
values (`S[i]`, `S[j]`, `S[S[i] + S[j]]`) and swaps by secret index, in the key schedule and in every output octet: the access
pattern depends on the key and on the stream, so it leaks through cache timing to an attacker who can observe the cache of
the same core (the class of attack that has been shown for table-driven AES). The 256-octet table is four cache lines on a
64-octet-line machine, which narrows the leak and does not remove it. No timing harness result is claimed for it; the module is
legacy, refused by `fips-mode` and `Policy::FIPS`, and meant for protocols that cannot avoid it (NTLM, RDP Standard Security,
Kerberos RC4-HMAC). The state is held in a `ct::Secret` and wiped on drop. The key length is public. A constant-time RC4 would scan
all 256 entries per access (about 256 times slower); it is not built.

## Round 13: SM4, Whirlpool, XTS, SM2 (2026-12-20)

No timing harness result is claimed for any of these; the table below is the design, and `tests/secret_flow.rs` pins the count of branches and `ct::eq` per file.

| Primitive | Table or secret-dependent operation | Treatment |
|---|---|---|
| SM4 | the 256-octet S-box, indexed by key- and data-dependent octets | `crate::sbox::lookup8`: a masked scan of all 256 entries per lookup (about 256 times slower than a direct index; the key schedule uses the same lookup) |
| Whirlpool | the 8-bit S-box | **no 256-entry table exists**: the box is evaluated from the three 16-entry mini-boxes `E`, `E^-1`, `R`, each read through `lookup_small` (a masked scan of 16 entries); the diffusion is `xtime` (a mask, polynomial 0x11d) |
| SM3, RIPEMD, XChaCha20 (HChaCha20) | none: 32-bit add, rotate, XOR and boolean functions | no secret-dependent branch or index |
| AES-XTS | the tweak doubling by alpha | a mask (`0x87 & -(msb)`), not a branch; the cipher is AES (see the AES entry); the data-unit length is public; the stealing branch depends on the length only |
| SM2 | scalar multiplication by `d` or the nonce; `(1 + d)^-1` | the `weier` engine's fixed-window constant-time `mul`; Montgomery products on guarded limbs; `1 + d` has no zero (checked when the key is made, in constant time on the limbs). Verification and `s G + t P` are variable time on public values. The check value `C3` is compared by `ct::eq` |
## Blowfish, bcrypt_pbkdf, Twofish, Serpent and IDEA (2026-12-19)

* **Blowfish (`blowfish`) and `bcrypt_pbkdf` are not constant time and do not pretend to be.** Every round indexes four 256-word
  tables by octets of the data (`F(x) = ((S0[a] + S1[b]) ^ S2[c]) + S3[d]`), and the key schedule does so by octets derived from
  the key, writing the tables it reads: a secret-dependent memory access in both directions, observable through the data cache
  by a process on the same core. The 4 KiB of tables is 64 cache lines of 64 octets, which narrows the leak and does not remove
  it. The scan-the-whole-table treatment that `camellia`, `cast128` and `rc2` get (`src/sbox.rs`) was **not applied** on
  purpose: it costs 256 reads for each of 64 lookups per block and 521 blocks per key schedule, and `bcrypt_pbkdf` (OpenSSH's
  private-key KDF, 16 rounds by default, each 129 key expansions) would go from about 0.1 s to minutes. bcrypt is *defined* by
  those data-dependent accesses (its cost to an attacker rests on them). No timing result is claimed. The tables are a
  `ct::Secret` and are wiped on drop. Use AES or ChaCha20 where the observer can share the machine.
* **Twofish (`twofish`)** is constant time in the sense of the other table ciphers: the only tables are the eight 4-bit
  permutations of `q0` and `q1`, read through `sbox::lookup_small` (a scan of 16 entries), and the GF(2^8) products by the MDS and
  RS matrices double the secret operand by a mask and test bits of the public matrix element. `h` is computed on every call, so
  there is **no key-dependent S-box table** to scan (the reference's fast form precomputes four 256-entry tables from the key,
  which this code does not). The price is speed: a few hundred masked operations per byte (no rate is claimed; `tests/timing_new.rs`
  has an ignored row for it). No timing harness result is claimed beyond that reading.
* **Serpent (`serpent`)** is bitsliced: the S-boxes are evaluated as the sum of minterms of their truth table over four 32-bit
  words, the linear transformation is rotations, shifts and XORs. No table is indexed by a secret and no branch is on data (the
  branches in `apply_box` are on the public table entries). Constant time on a CPU whose shifts and rotates are.
* **IDEA (`idea`)** has no table. The multiplication modulo 2^16 + 1 with the 0 = 2^16 rule is branch-free (a mask for the zero
  case, a mask for the final correction) and the inverse of a subkey is `x^65535` by a fixed square-and-multiply, so a key
  octet never reaches a branch or an address. Constant time on a CPU whose 32 and 64-bit multiplies are.
* The compiler caveat of `src/sbox.rs` applies: from safe Rust the shape cannot be guaranteed after optimisation.
