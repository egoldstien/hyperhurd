# Assurance runs: mutation testing and Miri

Both run weekly on GitHub and by hand, never on a push, with a read-only token and no secrets.

## Mutation testing

`.github/workflows/assurance-mutation.yml` runs cargo-mutants 27.1.0 over every source file in 24 shards, with the
features named in `.cargo/mutants.toml`. Surviving mutants are listed in the job summary and do not fail the job.
By hand: `cargo mutants --file src/<module>.rs`.

### First triage (2026-12-13)

All 4816 mutants of `54793cb` were run locally, split by file among six runs. No bug was found in `src/`.

| | caught | missed | timeout | unviable |
|---|---|---|---|---|
| with the tests as they were | 3932 | 183 | 95 | 606 |
| with `tests/mutants_*.rs`, five new unit tests and one `noleak` line | 4048 | 134 | 28 | 606 |

The counts are not those of one run of the final tree. To finish in hours, most groups built only the test targets
that reach their files and then re-ran survivors; not every mutant caught by a narrowed run was run against the whole
suite, and `tests/mutants_bignum.rs` mutants were re-run by file. The first scheduled run on GitHub is the first full
measurement.

Gaps the run found and these tests close include: an HSS `verify` that accepts everything was caught only by a test
that reads the source; broken PKCS #1 v1.5 padding checks in RSA decryption and the raw sign and verify pair had
survived; nothing checked that the SHA-384/512 state is wiped.

### What survives

* Equivalent mutants: mostly `|` replaced by `^` on disjoint bits, `>` by `>=` around a zero-length step, and
  arithmetic with the same residue or quotient.
* Inputs no test can build: GCM and ChaCha20 length limits (64 GiB and more), sampling bounds that no seed reaches.
* Wipes safe code cannot observe: `Drop` for `Sponge` and `Uint`, `mont::wipe`.
* Timeouts: the mutant loops forever, which is a detection. Some of them would also fail by assertion if the hanging
  test did not run first.

### What it does not cover

cargo-mutants does not mutate inside `macro_rules!`. **All of ECDSA** (`ecdsa_curve!`), the curve key handling and
ECDH (`nist_curve_api!` in `weier.rs`), the `sha2!` types and the round macro, `sha3_hash!`, `shake!`, the ML-KEM
`by_params!` and `gcm_type!` get no mutants. Their tests are the specification examples, Wycheproof and ACVP vectors.
The hand mutation records in `audit-*.md` cover some of `gcm_type!`.

### Hand mutation of the macro bodies

A second pass changed the macro bodies and their call-site arguments by hand, one change at a time (2026-12-13).

| Macros | Mutants | Caught before | Caught with the new tests | Unviable | Tests |
|---|---|---|---|---|---|
| `ecdsa_curve!`, `nist_curve_api!` | 192 | 161 | 176 | 1 | `tests/mutants_ecdsa.rs`, one unit test in `ecdsa.rs` |
| `sha1_*`, `sha2_*`, `sha3_hash!`, `shake!`, `gcm_type!`, `by_params!` | 220 | 205 | 209 | 0 | `tests/mutants_macros.rs` |

What survives: changes that cannot alter an output, two ECDSA cases no valid input reaches, and skipped wipes that safe
code cannot observe (11 in ECDSA and the curve code, 3 `forget`s in the hash finalizers). The pass predates the FIPS
mode and the wiping changes, and it is not repeated by the weekly run.

### Ed25519 (2026-12-13)

`src/ed25519.rs` of `120cf83` has 64 mutants and no `macro_rules!`: 49 caught, 15 unviable, none missed, before the new
tests and after. A second pass changed 26 things the tool does not (the range of `S`, the small-order refusal, the
cofactor, the decoding checks, clamping, the FIPS gates, the wipes):

| Hand mutants | Survived before | Survive with the new tests |
|---|---|---|
| 26 | 7 | 4 |

The three gaps: `S = L` was let through to the equation, and the decoder could drop or widen its `y < p` check. A
fourth, the refusal of a `y` with no point, was caught only by the test that reads the source. `tests/mutants_ed25519.rs`
and four unit tests close them; no bug was found. The four that survive are wipes safe code cannot observe: the table
entry in `Point::mul`, the seed, and the scalar and prefix in `Drop` (`tests/noleak.rs` sees that there is a wiping
`Drop`, not which fields it reaches).

### Ed448 (2026-12-16)

`src/ed448.rs` was **not** run through `cargo mutants`. Instead 20 hand mutants were made one at a time and the Ed448
tests run (`tests/mutants_ed448.rs`, the unit tests, `tests/public_key.rs`, Wycheproof, the differential test and
`tests/noleak.rs`): the range of `S` and its last octet, the spare bits and the `y < p` check, the square-root check,
the sign of `x` and `x = 0` with a sign, the cofactor 4 (as 2, and as no cofactor), the small-order key refusal, both
clamping steps, the context length in `dom4`, the nonce prefix half, the weight of the parts in `reduce_wide` (two
mutants), an `R` that fails to decode, and a plain value in place of the `entry` guard. 18 were caught. One did not
compile (a plain scalar field). One survives and cannot be caught by a functional test: the table lookup rewritten as
a branch on the digit (`signing_performs_the_same_operations_for_every_secret` counts field operations, which that
does not change). The first run of the `y < p` and spare-bit mutants showed "survived" only because a name filter had
left `tests/mutants_ed448.rs` out; run again with it, both were caught. Not covered: the FIPS gates and the wipes of
the table, the seed and the `Drop` fields, as for Ed25519.

## Miri

`.github/workflows/assurance-miri.yml` runs in 36 jobs: 34 shards of the main job and two jobs for other targets (below).
`cargo miri test --all-features -- --list` names 1733 tests (392 in the library, 1312 in the test targets, 29 doctests;
2026-12-19). 172 of the 1704 tests are `ignore`d under Miri by the tests themselves (all of `fuzz_*`, most of `crosscheck_*`,
`timing` and `timing_new`, the slowest SLH-DSA, scrypt and GOST vectors, and a few others); 891 run in the jobs, 641 are left
out, and 28 of the 29 doctests run (the `slhdsa` one does not). The counts of 2026-12-19 before this pass (1294 tests, 706 run,
534 left out) were stale again: the targets of round 9 had never been listed. Every `--exact` and `--skip` name in the workflow
is checked against the `--list` output by a script that expands each command (the check is not in the repository). The first
GitHub run (started by hand on `120cf83`, 2026-12-13) had all 16 jobs pass, the longest in 121 minutes.

A fourth pass on 2026-12-18 (6 processes at once, 15 minutes of CPU time per test) timed what no shard named. Passed:
the ten `ed448` unit tests that multiply a point (45 to 721 seconds, lib-slow-4 and lib-slow-5), the five `ed25519` ones
that the `lib` shard skips and that were in no shard (14 to 440 seconds, lib-slow-5), ten of the eleven `policy` tests
(0 to 144 seconds, tests-slow-5), `pq` mlkem (298 seconds) and `wycheproof_hmac_hkdf` hmac (439 seconds), both of which
read files (files-slow-2). Over 15 minutes, so left out: `differential_ed448`, all 19 of `fips_mode`, all 8 of
`pk_speed`, all 3 of `wipe`, all 4 of `xmss_sign`, `pq` lms, mldsa and xmss, `wycheproof_hmac_hkdf` hkdf, the `policy`
test `an_exponent_of_hundreds_of_bits_works_and_one_of_4096_bits_is_a_key`, and `ed448::tests::multiplication_agrees_with_repeated_addition`.
The new library tests that are not slow (policy, the in-place finishers, the self-test) run in `lib` by `--skip`.
The jobs added are estimated at 31, 34, 8 and 12 minutes of CPU, so under 70 minutes on a runner twice as slow; the
length of `lib` and of the older jobs was not remeasured. The `public_key` tests ed25519, ed448, modp and rsa, and
the tests the third pass left to be timed again, are still untimed.

A fifth pass on 2026-12-19 (16 processes at once with other builds running, 15 minutes of wall time per test, so the
times are pessimistic) timed the 314 tests that rounds 7 and 8 added to the 982 of the fourth pass. 16 are ignored under
Miri by their own attribute. 127 passed and are in five new jobs, `tests-r8-1` to `tests-r8-5` (49 minutes of CPU each, the
longest test 860 seconds): argon2, blockciphers, crc32, eddsa_variants, gcmsiv, gost3410, kerberos, modes_named, ntlm,
ocb, pbes, pkcs12, rdpsec, rsa_ext, scrypt, siv, slhdsa, sp80056c and streebog. 51 new library tests (2 to 440 seconds,
about 21 minutes in all) run in `lib` by its `--skip` form. Over 15 minutes, so left out: 83 of 84 `wycheproof_rsa` (44
timed, the 39 older ones were never timed) and all 4 of `wycheproof_siv` (both read files, and were rerun with the
isolation off), 16 of 27 `rsa_ext`, 11 of 23 `gost3410`, 8 of 20 `slhdsa`, 6 of 8 `streebog`, 4 of 12 `kerberos`, 4 of 12
`scrypt`, 3 of 24 `blockciphers`, 2 of 5 `ocb`, one each of `eddsa_variants`, `pbes` and `siv`, all 32 of `fips_mode`, six
library tests (two each in `rsa::keygen`, `slhdsa::tests` and `streebog::tests`, now skipped by `lib`) and the `slhdsa`
doctest, which ran for an hour without finishing (the doctest run is now `--doc -- mldsa`). `rsa_ext`, `slhdsa`,
`gost3410` and `streebog` are the large-integer, hash-based-signature and elliptic-curve work the earlier passes also
left out. A test that passed under isolation was not run again with it off.

A sixth pass on 2026-12-19 (12 to 16 processes at once with other builds running, so the times are those of a loaded machine, 15
minutes of wall time per test, one process per test) timed the 133 tests of rounds 10 and 11 that do not ignore themselves
(120 more ignore themselves: `fuzz_*` 71, `crosscheck_*` 35, `timing_new` 12, one library test, one `ascon` test) and the 274
of round 9 that no pass had timed. Rounds 10 and 11: 97 passed (`round10_open` 19 of 20, `umac` 6 of 9, `ascon` 6, `blake3` 5
of 6, `xaes` 2 of 4, `round10_fips`, `feature_matrix`, one `crosscheck_ed`, 27 doctests of 12 to 31 seconds, 26 library tests) and
are in `tests-r10`, `lib` (by its `--skip` form), `lib-slow-6` and `lib-slow-7` (the faulty-signature checks of seven curves and
Ed25519, 6 to 12 minutes each), `files` and `files-slow-2`; the doctest run is now `--doc -- --skip slhdsa`. 36 exceeded the
limit and are left out: 16 library tests (the faulty-signature check of thirteen more curves, DSA and Ed448, an Ascon sponge test),
`crosscheck_sym` (6), `crosscheck_ed` (3), the three new `fips_mode` tests, `umac` 3, `xaes` 2, `round10_open` 1, `blake3` 1,
`timing_new` 1. Round 9: 74 passed (`tests-r9-1` to `tests-r9-5`, `files-r9-1`, 40 to 50 minutes of CPU each), 83 exceeded the
limit (binary_curves 20, dh 8 of 10, dsa 7 of 13, the Wycheproof DSA files 8, brainpool 7, GOST symmetric 6 of 10,
kerberos_camellia 4 of 7, GOST TLS 1.3 4 of 5, and others), and 117 were **not timed**: they read files, fail under isolation,
and the rerun with it off was stopped by hand after 20 `binary_curves` and 7 `wycheproof_brainpool` tests had all timed out
(`binary_curves` 37 of 65, `ec_curves` 47 of 48, `wycheproof_brainpool` 15, `wycheproof_p224` 16, `wycheproof_modes` 2); they
stay left out until someone times them. Wall times of 600 to 840 seconds for some passed tests (composite, dsa, ec_x448,
gost28147, hybrid) are inflated by the load; no quiet-machine run was made.

Two jobs run a subset on other targets, both with `-Zmiri-strict-provenance`: `miri-bigendian` on `s390x-unknown-linux-gnu` and
`miri-32bit` on `i686-unknown-linux-gnu`. Miri interprets the target, so the runner needs no cross toolchain; `cargo miri
setup --target` builds the sysroot (about 3 minutes each). The subset is 46 tests: AES, GCM and ChaCha20-Poly1305 (all of
`aes`, `gcm`, `chacha`), five hash tests (BLAKE2, HKDF, HMAC, MD5, SHA-512/t), the SHA-2 and SHA-3 digests of "abc" from
`second_reader`, two X25519 vectors, the Ed25519ph vector of RFC 8032 section 7.3, and 16 unit tests (SHA-3 and SHA-2 constants,
the AES S-box, the GHASH multiply, the X25519 inversion, four Ed25519 tests). Each ran in about 30 minutes in a first run (they
share the machine with other work) and all passed on both targets. The SHA-1, SHA-2 and SHA-3 vector tests of `hash` exceeded 15
minutes on s390x and are not in the subset. The crate has no `unsafe` and no `from_ne_bytes` or pointer cast, so a divergence
was not expected and none was found; the value of the jobs is that a later native-endian or 64-bit-`usize` assumption fails.
`-Zmiri-many-seeds` was considered and not added: the library has no thread of its own and the unit tests have no atomic
ordering to explore (the only atomics are the FIPS mode flags in `fips.rs` and `selftest.rs`, exercised by `fips_mode`, which is
left out as too slow), so extra seeds would only repeat the same run with other addresses.

Left out are mostly RSA, finite-field and curve arithmetic, the post-quantum and hash-based suites, the Wycheproof
files and the `fips_mode` tests. Two `robustness` tests fail under Miri on their own 20 second wall-clock limit.
No undefined-behaviour report in any run.
A new test target is not picked up until a shard names it.
