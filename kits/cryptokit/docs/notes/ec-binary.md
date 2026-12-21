# secp256k1 and the binary-field curves

Round 9, 2026-12-19. Features `secp256k1` and `ecc-binary` (both in `default` and `full`); modules `secp256k1`, `gf2m`
(private), `sectk233`, `sectk283`, `sectk409`, `sectk571`, `sectb233`, `sectb283`, `sectb409`, `sectb571`, and the ECDSA of
the binary curves in `ecdsa::sectk233` and the rest (source `src/ecdsa_binary.rs`). Sources are in `docs/sources.md`
("secp256k1 and the binary-field curves"). **None of this is FIPS validated**, and the FIPS mode refuses every curve here.

## What is built and what is not

| Curve | Module | Field | `a` | Source of the parameters |
|---|---|---|---|---|
| secp256k1 | `secp256k1`, `ecdsa::secp256k1` | prime, `p = 2^256 - 2^32 - 977` | 0 (`b = 7`) | `p`, equation: RFC 9380 8.7; `n`: RFC 9591 6.5; `G`: **derived** (below) |
| K-233 = sect233k1 | `sectk233` | GF(2^233), `z^233 + z^74 + 1` | 0 (`b = 1`) | SP 800-186 3.3 |
| K-283 = sect283k1 | `sectk283` | GF(2^283), `z^283 + z^12 + z^7 + z^5 + 1` | 0 | SP 800-186 3.3 |
| K-409 = sect409k1 | `sectk409` | GF(2^409), `z^409 + z^87 + 1` | 0 | SP 800-186 3.3 |
| K-571 = sect571k1 | `sectk571` | GF(2^571), `z^571 + z^10 + z^5 + z^2 + 1` | 0 | SP 800-186 3.3 |
| B-233 = sect233r1 | `sectb233` | as K-233 | 1 | SP 800-186 3.3 |
| B-283 = sect283r1 | `sectb283` | as K-283 | 1 | SP 800-186 3.3 |
| B-409 = sect409r1 | `sectb409` | as K-409 | 1 | SP 800-186 3.3 |
| B-571 = sect571r1 | `sectb571` | as K-571 | 1 | SP 800-186 3.3 |

Each binary curve has ECDH (`ecdh`, `ecdh_under_policy`), ECDSA (`sign_with_nonce`, RFC 6979 `sign_deterministic` through the
`ecdsa::Hmac` trait, `verify`, `verify_der`, `parse_der`, `encode_der`, `*_under_policy`), SEC1 uncompressed (`04`),
compressed (`02`/`03`) and bare `X || Y` points, and a `SecretKey` with `from_bytes` and `from_random_octets` (rejection
sampling). The public API has the shape of the prime curves of `weier`; the shared secret is the x-coordinate as `ceil(m/8)`
octets.

**Two ECDH primitives.** `ecdh` computes the x coordinate of `d Q` (SEC 1 3.3.1). `ecdh_cofactor` computes that of `h d Q`, with
`h = COFACTOR` (4 for K, 2 for B): SP 800-56A rev. 3 5.7.1.2, and what RFC 5656 4 says SSH uses. Because every `PublicKey` here has
order `n`, the cofactor secret is the plain one multiplied by `h` (in the group), so the two peers must agree on which primitive they
run; they never agree by accident. `ecdh_cofactor` doubles the point `d Q` `log2(h)` times, no branch on a secret; its test data is
OpenSSL's (`tests/data/ossl_ecdh_cofactor_oracle.py`), including a row that states the identity `cofactor ECDH(d) = plain ECDH(h d mod n)`.
Mutation: `log2(h) - 1` doublings fails all eight curves. The prime curves have `h = 1`; sect163k1 (`nistk163`, RFC 5656 10.2) is not built.

**Not built, and why** (each is an `#[ignore]` stub or an open `ROADMAP.md` row):

* **sect163k1, sect163r1 (K-163, B-163).** SP 800-186 section 3.3.1.1 and 3.3.2.1 print no parameters ("legacy-use only. See
  FIPS 186-4", which is not served). RFC 6979 A.2.8 and A.2.13 print a key pair and the order but neither the field polynomial
  nor the base point, so the vectors cannot be used without parameters that are in no served text.
* **sect193r1, sect193r2, sect239k1.** Not in SP 800-186; their SEC 2 definitions are not served.
* **secp160r1, secp160r2, secp160k1, secp192k1, secp224k1.** No served text prints the parameters; searched again on
  2026-12-19 through the RFC, draft, C2SP, W3C, NIST and ISO tools (`rfc_*`, `draft_*`, `c2sp_*`, `w3c_*`, `nist_*`, `iso_*`).
* **Project Wycheproof for these curves.** `UPSTREAM.tsv` pins `ecdh_secp256k1_test`, `ecdh_secp256k1_webcrypto_test`, the
  eleven `ecdsa_secp256k1_*` files and `ecdh_sect283k1`, `283r1`, `409k1`, `409r1`, `571k1`, `571r1`. It lists no `ecdsa_sect*`
  file and no `ecdh_sect163` or `ecdh_sect233` file. None of them is vendored and no local copy exists (searched
  `D:\code` and `D:\reference`). Fetching them is a download that needs the owner's permission, which this task did not have, so
  they are **not run**; `manifest/*.tsv` keeps them `excluded`. The evidence below is therefore an own oracle plus RFC vectors
  (and, since 2026-12-19, a cross-check against OpenSSL 3.5.6: `docs/notes/crosscheck-pk.md`)
  and not the Wycheproof edge cases (invalid points of the sect curves, malformed signatures for secp256k1).

## secp256k1: where `G` comes from

SEC 2 is not served. Everything else is: RFC 9380 section 8.7 prints `p` as `2^256 - 2^32 - 2^9 - 2^8 - 2^7 - 2^6 - 2^4 - 1`
(which is `2^256 - 2^32 - 977`) and `y^2 = x^3 + 7`; RFC 9591 section 6.5 prints the order
`0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141`. RFC 9591 appendix E.5 (FROST(secp256k1, SHA-256)) prints
five pairs of a secret scalar `s` and the compressed point `s G`: the group secret and public key and four hiding and binding
nonces with their commitments. `tests/data/secp256k1_derive_g.py` computes `G = s^-1 (s G) mod n` from each pair: the five
results are equal, `[n]G` is the identity, and `(n - 1) G = -G`. The derived point begins `79be667e ... f81798`,
`483ada77 ... 10d4b8`. That is a derivation from a protocol's examples, not a copy from a curve specification; the two
independent facts that make it sound are that the five points are unrelated and that `n` came from a different place than the
points. Reading it back through the crate is a test (`tests/ec_curves.rs::secp256k1_generator_reproduces_the_rfc_9591_appendix_e_5_points`).
The `02`/`03` compressed-point octets of the five pairs are RFC 9591's; they are read here as the parity of `y` (the usual
SEC 1 reading), which SEC 1 (not served) would confirm. The five pairs, all of whose parities agree with the derived `G`, are
that confirmation within this derivation.

## The binary-field arithmetic

**Field** (`src/gf2m.rs`). Elements are `[u64; N]`. Addition is XOR. Multiplication is a bit-serial shift-add with the reduction
folded in: for each of the `m` bits of the multiplier, XOR the running `a z^i mod f` into the accumulator under a full-width
mask, then replace it by `a z^(i+1) mod f` (a one-bit shift and a masked XOR of the polynomial). The loop bound is the public
`m`, nothing indexes or branches on a value, and squaring is the same code, so it is slow and simple: a multiplication is
about `m N` word operations. Inversion is the power `x^(2^m - 2)` by an addition chain on the public exponent `m - 1`. Trace,
half-trace, square roots and decompression branch on values and take only public data (a public key being parsed).

**Points.** The group law is SP 800-186 appendix A.2.1 (affine). The served text of that appendix has garbled formula glyphs;
the content that was read from it is `x3 = lambda^2 + lambda + a + x1 + x2`, `y3 = lambda (x1 + x3) + x3 + y1`,
`lambda = (y1 + y2) / (x1 + x2)` for addition, `lambda = x1 + y1 / x1`, `x3 = lambda^2 + lambda + a`, `y3 = x1^2 + (lambda + 1) x3`
(equivalently `x1^2 + b / x1^2` for `x3`) for doubling, and `-P = (x, x + y)`. **No projective formula was read from any
source.** The Lopez-Dahab-style formulas in `gf2m.rs` (`x = X / Z`, `y = Y / Z^2`) were derived here by clearing the
denominators of the affine law and are proved the only way a derivation can be: by comparison with an independent affine
implementation of the specification's law, in the unit tests of `gf2m.rs` and `tests/binary_curves.rs`, on all eight curves,
for rescaled representatives, `P + (-P)`, the identity on either side, doubling through the addition entry, `[k]G` for the
secret and public-scalar multipliers, `[n]G` and `(n - 1) G`. A second, wholly separate check is `tests/data/binary_oracle.py`,
a big-integer GF(2^m) and affine curve implementation written from the definition (carry-less multiply and Euclid inversion on
polynomials, nothing shared with the Rust code, the curve constants transcribed by hand from SP 800-186), which produced
`tests/data/binary_curves_oracle.tsv`.

**Completeness.** The raw addition formula is wrong for `P = Q` (it gives `0 : 0 : 0`), for `P = -Q` (`Z3 = 0`, which is the
identity and so right) and for the identity. `BinCurve::add` computes the raw sum and the doubling of the first operand every
time, then selects with masks (`P = Q`: the doubling; either operand the identity: the other). The identity is any point with
`Z = 0`.

**Scalar multiplication** is a fixed 4-bit window over all `64 N` bits, a table of the sixteen multiples built by a fixed
sequence of doublings and additions, a constant-time select that reads every entry, four doublings and one complete addition
per window, as `weier` does. The verification path uses Shamir's trick over public scalars and skips zero windows.

**Validation (SP 800-186 D.1.4.2, full).** Both coordinates are polynomials of degree below `m` (the reduction-polynomial
alias of a coordinate is refused), the point is on the curve, and `n Q` is the identity. The last test matters: the cofactor is 4 for the K curves and 2 for the B curves (the orders are 232, 281, 407 and 570
bits for K-233, K-283, K-409 and K-571, and 233, 282, 409 and 570 bits for the B curves, in fields of `2^233` to `2^571`
elements, so the group of the curve has `h n` points with `h` = 4 and 2), so a point on the curve need not have order `n`. The oracle table has three points per curve that are on the curve and not of
order `n` (`lowpoint` rows, found by solving `z^2 + z = w` in Python with the half-trace); each is refused in the uncompressed
and in both compressed forms.

**ECDSA.** `r` is the x-coordinate of `k G` read as an integer (the polynomial-basis bit string as a number, as RFC 6979 does
for these curves) reduced modulo `n`; the coordinate is below `2^m` and `n` is at least `2^m / 4`, so `r` is reduced by the Montgomery conversion
of `crate::mont` (which accepts any `64 N`-bit input). `s`, the inverse of `k` and the arithmetic modulo `n` use the
`Field<N>` of `mont` (constant time). The hash is truncated to the leftmost `len(n)` bits as in FIPS 186-5 6.4.1 and
RFC 6979 2.3.2. Signing wipes the key copy, the nonce, its inverse and the intermediates with `ct::Secret` guards.

## FIPS decisions

* **secp256k1: refused** in the FIPS mode (every operation) and absent from `Policy::FIPS`. SP 800-186 appendix H.2 allows it
  "for blockchain-related applications" only.
* **The binary curves: refused** in the FIPS mode and absent from `Policy::FIPS`, with the message "has no known-answer
  self-test in this crate, so it is refused (SP 800-186 section 3.3 deprecates it)". What the standards say, so the decision
  is visible: SP 800-186 section 3.3 is titled "Curves Over Binary Fields (Deprecated)"; SP 800-56A rev. 3 appendix D table 24
  still lists K-233, K-283, K-409, K-571, B-233, B-283, B-409 and B-571 for key agreement; SP 800-131A rev. 2 table 2 would allow
  ECDSA generation for `len(n) >= 224` on curves of SP 800-186 and legacy verification for B-163 and K-163. So an approved
  ECDH on K/B-233 or larger is *possible*; this crate does not do it, because the mode approves only what carries a CAST
  (`src/selftest`) and adding eight known-answer tests to a deprecated family was not asked for. `legacy_verify_curves` does not
  list them either (K-163 and B-163 are legacy-verify in SP 800-131A, but those two are not built). Reversing the decision is a
  CAST and a row in `FIPS_CURVES`; the primitive does not change.
* **Outside the mode** nothing is refused: the TLS "discouraged" groups and the SSH `nistk`/`nistb` names are implemented as
  the owner's rule says; a `Policy` can narrow them.

TLS groups 1 to 14 and the SSH names: `docs/notes/protocol-coverage.md` has the rows. RFC 5656 section 10.2 names
`nistk233`, `nistb233`, `nistk283`, `nistk409`, `nistb409` and `nistt571`; sect283r1 and sect571r1 (B-283, B-571) are not in
that table. The TLS groups for sect163, sect193 and sect239 are not built (their curves are not).

## What was broken on purpose

43 hand mutations, one at a time, each run against the library tests, `tests/binary_curves.rs` and `tests/ec_curves.rs`
(`cargo test --features full --lib --test binary_curves --test ec_curves`), the file restored afterwards. The harness was a
script outside the repository. "Killed" means at least one test failed; the count is the number of failing tests.

| # | Mutation | Result |
|---|---|---|
| M01 | reduction: the carry taken from bit `m - 2` | killed (59) |
| M02 | reduction polynomial without the constant term | killed (59) |
| M03 | one tap one position off | killed (59) |
| M04 | `fmul` skips the top multiplier bit | killed (59) |
| M05 | `finv` without the last squaring | killed (51) |
| M06 | `finv` chain length bookkeeping | killed (51) |
| M07 | square-root exponent `m - 2` | killed (2: field and decompression unit tests) |
| M08 | `in_field` accepts bit `m` | killed (1: the field unit test; the integration tests refuse the point later, see M25) |
| M09 | no trace test in the quadratic solver | killed (1: decompression unit test) |
| M10 | half-trace one term short | killed (9) |
| M11 | decompression picks the other root | killed (17) |
| M12 | `x = 0` compression bit | killed (1: decompression unit test) |
| M13 | decompression `w` without the `a` term | killed (5, B curves) |
| M14 | doubling `Y3` without `S` | killed (57) |
| M15 | doubling `X3` without `b` | killed (29, the B curves; `b = 1` on K) |
| M16 | addition without the `a (BC)^2` term | killed (29, the B curves; `a = 0` on K) |
| M17 | addition `Y3` without the `X3 (BC)^2` term | killed (57) |
| M18 | the same-point test ignores `A` (so `P + (-P)` doubles) | killed (41) |
| M19 | `Q` at infinity not handled | killed (59) |
| M20 | `P` at infinity not handled | killed (65) |
| M21 | the table select drops `Z` | killed (65) |
| M22 | three doublings per window | killed (57) |
| M23 | verification uses `P`'s table for `v` | killed (24) |
| M24 | affine `y` divides by `Z` instead of `Z^2` | killed (49) |
| M25 | validation: the coordinate range check removed | **survived** (see below) |
| M26 | validation: `n Q = infinity` removed | killed (8: the low-order points) |
| M27 | validation: the curve-equation check removed | **survived** (see below) |
| M28 | compressed octet `3 - t` instead of `2 + t` | killed (16) |
| M29 | compressed form `03` refused | killed (8) |
| M30 | the inverse of `Z` unguarded (no wipe) | killed (8, wipe count) |
| M31 | the multiplier's accumulator unguarded | did not compile (the guard is dereferenced); not retried, M30 and M37 to M38 cover the wipe counts |
| M32 | `r = x` without reduction modulo `n` | killed (31) |
| M33 | digest without the excess-bit shift | killed (10) |
| M34 | verify compares `x` without reduction | killed (23) |
| M35 | range check of `r` and `s` without the upper bound | killed (4: RFC 6979 vectors of curves whose width exceeds `n`) |
| M36 | RFC 6979 candidate without the `bits2int` shift | killed (7) |
| M37 | the nonce inverse unguarded | killed (8, wipe count) |
| M38 | the key copy in deterministic signing unguarded | killed (1 per curve, wipe count) |
| M39 | DER: a redundant leading zero accepted | killed (8) |
| M40 | DER: a negative integer accepted | killed (8) |
| M41 | verify: `s` not range checked | **survived at first**; `r_and_s_outside_the_range_are_refused` was added (`s = 0` and `s = n` are refused by the inverse anyway, `s + n` is the case that matters); killed (8) after |
| M42 | the table select replaced by a direct index | **survived, by design of the test**: the trace counts operations and a direct index does the same operations; the access pattern is held by review (`docs/notes/secret-flow.md`), not by a test |
| M43 | an early return for a zero scalar in `mul` | **survived at first** (no test multiplied by zero); the trace test now compares the scalars `0` and `n - 1`; killed (8) after |

**M25 and M27 are redundant checks, not untested ones.** A coordinate with bit `m` or above, or a point off the curve, fails
the later checks too (the curve equation evaluated on an unreduced element, and `n Q = infinity` on a point that is not on the
curve, both reject the inputs the tests use). The range check and the curve-equation check are kept as the specification's steps
(SP 800-186 D.1.4.1 and D.1.4.2) and as cheap early rejections; no test input separates them from the `n Q` test, and no
attempt was made to construct one. M08 (the same range check inside `in_field`) is killed by the field unit test.



## Timings

One scalar multiplication by the base point (`public_key`), one signature with a given nonce, one verification and one
point parse (which includes the `n Q` validation, about one multiplication), in milliseconds, release build, on a machine that
was also running other work (the numbers wander by a factor of two between runs; run
`cargo test --release --features full --test binary_curves timings -- --ignored --nocapture`):

| Curve | public key | sign | verify | parse |
|---|---|---|---|---|
| K-233 | 17 | 5 | 7 | 5 |
| K-283 | 12 | 9 | 14 | 10 |
| K-409 | 27 | 23 | 36 | 24 |
| K-571 | 75 | 92 | 72 | 60 |
| B-233 | 5 | 23 | 10 | 5 |
| B-283 | 7 | 7 | 28 | 12 |
| B-409 | 25 | 24 | 27 | 24 |
| B-571 | 59 | 73 | 148 | 104 |

In the test profile (optimised, with debug assertions) the 57 tests of `tests/binary_curves.rs` take about 12 s and the unit
tests of `gf2m` about 9 s. The multiplier is bit-serial on purpose (constant time, no table): a field multiplication is `m`
masked shifts of an `N`-limb value.

## Not verified

* Project Wycheproof's secp256k1 and sect files: not vendored, **not run** (download needs permission). The oracle and RFC 6979
  vectors stand in. Wycheproof's invalid-point and signature-malleability cases for these curves have not been exercised.
* SEC 1 is not served: the `02`/`03` compressed-point octet for binary curves (`2 + t`) is SEC 1's convention, not SP 800-186's;
  SP 800-186 D.2.2 defines only the bit `t`. The oracle's compressed forms use the same convention, so they do not check it
  independently; RFC 5480 2.2 names the octets `02` and `03` without defining the mapping for binary curves.
  **Confirmed by OpenSSL 3.5.6 on 2026-12-19** (`tests/crosscheck_ec.rs`): `openssl pkey -ec_conv_form compressed` gives the
  same octet as `to_sec1_compressed` for 8 keys on each of the 8 curves, with both `02` and `03` on every curve, and cryptokit
  decompresses OpenSSL's points to OpenSSL's uncompressed ones. SEC 1 itself is still not read here.
* The projective formulas are derived and tested, not taken from a source, so there is no reference to compare their
  operation counts with. The identity of `Z = 0` points under the select is covered by tests for the cases listed, not proved
  for all inputs.
* Constant time is by construction and by operation-trace tests (the multiplier, the signer and the key derivation perform
  the same operation sequence for every secret tested). A direct table index in place of the masked scan keeps the trace, so the
  access pattern is held by review (`docs/notes/secret-flow.md`) and not by a test. No timing measurement was made on this
  machine for the binary curves.
* secp256k1's `G` is derived from RFC 9591 examples (above), not read from a curve specification.
* Miri was not run. Tests too slow for Miri: all of `tests/binary_curves.rs` (about 12 s in the test profile with the
  optimiser on; unoptimised under Miri each K-571 scalar multiplication would take many minutes), the unit tests of `gf2m`
  (`the_projective_group_law_agrees_with_the_affine_law_of_the_specification_on_every_curve`) and `ecdsa_binary::*::tests`.
