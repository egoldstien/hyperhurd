# Constant-time measurement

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
* **Sizes.** `n` is the number of measurements per run, before the `TLSKIT_CT_SCALE` multiplier. It is a compromise
  between the resolution wanted and the minutes spent: the whole run is about three minutes. The detectable difference
  of means shrinks as `1 / sqrt(n)`; see the mutation results for what that means in practice.

## How to run

```text
cargo test --release --test constant_time -- --ignored --nocapture --test-threads=1
TLSKIT_CT_SCALE=6 cargo test --release --test constant_time -- --ignored --nocapture --test-threads=1   # 6 times the samples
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
| cbc::check_tls12_padding, 512 octets, mac_len 32 | A padding length 0, B padding length 255 (both valid) | 40000 | 200 | +0.344% | 0.7 | 2.2 | 21.8 | 2.18 |
| cbc::check_tls12_padding, 512 octets, mac_len 32 | A valid padding (length 15), B invalid (claims 200, bytes differ) | 40000 | 200 | +0.141% | 1.5 | 1.3 | 28.8 | 2.88 |
| Tls12Receiver::read, AES-128-CBC-HMAC-SHA-256, 512-octet body | A valid record with padding length 0, B valid record with padding length 255 | 20000 | 1 | +0.168% | 1.1 | 1.6 | 15116.2 | 2137.76 |
| Tls12Receiver::read, AES-128-CBC-HMAC-SHA-256, 512-octet body | A valid record (padding length 15), B bad padding and bad MAC (claims 200) | 20000 | 1 | +0.091% | 1.3 | 0.8 | 8918.8 | 1261.30 |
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
| Tls13Receiver::read, ChaCha20-Poly1305, one 16 KiB record | A content 16384 and padding 0, B content 384 and padding 16000 | 6000 | 1 | -0.034% | 2.0 | 4.1 | 503.3 | 129.96 |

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
| `cbc::check_tls12_padding` stops scanning at the claimed padding length | padding length 0 against 255 | **seen**, `|t|` 1314 |
| `record_tls12::open_cbc` computes candidate MACs only up to the real length (the Lucky 13 shortcut) | `Tls12Receiver::read`, padding length 0 against 255 | **seen**, `|t|` 890 |

Mutations added on `ctsend` (each in the working tree, the run made, the file restored with `git checkout`):

| Mutation | Test | Result |
|---|---|---|
| `Tls13Receiver::read` finds the content type with `rposition` again (the pre-fix code) | `measure_tls13_record_padding_length` | **seen**, `|t|` 363.7, 2.9 microseconds (11.6 percent) of 22 |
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
  1 against uniform, the deterministic signing key size. See the run record in `docs/notes/mutations-groups.md` if one was made.

## ML-DSA (branch `mldsa`, 2026-12-06)

* **Operation trace** (deterministic, in the default test run; `src/mldsa.rs`, `cfg(test)` module `trace`, in the manner of `mont::trace`): the kind of every NTT, inverse NTT, pointwise product, `Decompose`, `Power2Round`, `MakeHint`, norm check,
  `freeze`, `center` and `ExpandMask`, as a count and an FNV hash of the order, per segment (the prologue of the signer, then one segment per attempt of the rejection loop).
  `mldsa::tests::every_attempt_of_the_signing_loop_performs_the_same_operations_for_every_secret` runs the signing core for each of the three parameter sets over six shapes of the secret vectors (`s1 = s2 = 0`; all `+eta` with `t0` at `2^12`; all `-eta` with `t0` at `-(2^12-1)`;
  alternating `+-1`; `+eta` with `t0 = 0`; zero with `t0 = 2^12`) and three messages each, requires that some signature needed a second attempt, and asserts that the prologue and every attempt, whether it rejected or accepted, has the same
  segment, with the closed-form counts (`l + 1` forward NTTs, `(l + 2k) 256` norm checks, one `ExpandMask`). Control: `the_recorder_sees_data_dependent_work_when_there_is_some` (the sampler of the secret vectors draws a seed-dependent number of half-octets while every other count of key generation is seed independent; verification of a signature with an out-of-range `z`
  has a different trace from a valid one). Mutations (each applied, the named test seen to fail, each reverted; the whole record is `docs/notes/mutations-mldsa.md`): the `ct0` and hint work skipped when `z` failed (the early exit of the standard's pseudocode), and a `return` on the first `z` violation.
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
