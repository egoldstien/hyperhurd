# The prime-field curves beyond P-256, P-384 and P-521, and X448

Written 2026-12-18 against `main` at `dff6b55`. Owner rule of 2026-12-16: **cryptokit is an implementation, not a
preference**; a curve a protocol uses is supported, and what a deployment refuses lives in `src/policy.rs` and
`fips-mode`. Every parameter and formula below was read through `primarysource` (`nist_*`, `rfc_*`), or from the served
corpus text those tools index, unless the list at the end says otherwise. `docs/sources.md` has the citations.

## What is built

| Module (feature) | Curve | Parameters read from | Used by |
|---|---|---|---|
| `p224` (`ecc`) | NIST P-224, secp224r1 | SP 800-186 section 3.2.1.2 | TLS group 21, IKE 26, DNSSEC-adjacent (X9.62) |
| `p192` (`ecc-p192`, not default) | NIST P-192, secp192r1 | RFC 5114 section 2.4 (SP 800-186 section 3.2.1.1 says "legacy-use only" and prints no parameters; FIPS 186-4 is not served) | TLS group 19, IKE 25, old X.509 |
| `bp224r1`, `bp256r1`, `bp320r1`, `bp384r1`, `bp512r1` (`brainpool`) | brainpoolP224r1 ... P512r1 | RFC 5639 sections 3.3 to 3.7 | TLS 1.2 (RFC 7027), TLS 1.3 signature schemes, SSH, IKE (224 to 512), X.509, CMS |
| `x448` (`x448`) | X448 | RFC 7748 sections 5, 5.2, 6.2 | TLS group 30, SSH, IKE 32, HPKE, CMS |

Each prime curve module has the surface of `p256`: `SecretKey` (`from_bytes`, `from_random_octets`, `public_key`),
`PublicKey`, `SharedSecret`, `ecdh`, `ecdh_under_policy`, `CURVE_ID`, and `ecdsa::<curve>` with `sign_with_nonce`,
`sign_deterministic` (RFC 6979), `verify`, `verify_der`, `parse_der`, `encode_der` and the `*_under_policy` variants.
brainpoolP160r1, P192r1 and the twisted `t1` curves are in RFC 5639 and are not built: no protocol read here uses them
(brainpoolP224r1 is built because SP 800-186 appendix H.1, IKE and Wycheproof all name it).

New on **every** prime curve, the three old ones included (the SEC1 and DNSSEC forms):

* `PublicKey::from_sec1_compressed`, `from_sec1` (accepts `04`, `02`, `03`), `to_sec1_compressed`;
* `PublicKey::from_xy` and `to_xy`: the bare `X || Y` that DNSSEC puts in a DNSKEY (RFC 6605 section 4);
* `COMPRESSED_LEN`, `XY_LEN`.

`from_sec1_uncompressed` is unchanged and still refuses a compressed point (TLS 1.3 and Wycheproof's `ecpoint` files
want that). The hybrid forms `06` and `07` and the single octet `00` are refused by `from_sec1`. The DNSSEC signature
form is the raw `r || s` that `sign_*` and `verify` already used (RFC 6605 section 4); both RFC 6605 examples verify
(`tests/ec_curves.rs`).

## `weier` for any `a`

`src/weier.rs` held only `a = -3`. It now takes any `a`: `Curve::with_a` (RFC 5639 prints `A`) next to `Curve::new`
(`a = p - 3`). The complete projective formulas of Renes, Costello and Batina (EUROCRYPT 2016) are used in both forms:
algorithms 4 and 6 (`a = -3`, as before, untouched) and algorithms 1 and 3 (any `a`, with `b3 = 3 b` precomputed in
Montgomery form at compile time). Which pair runs is `Curve::a_is_minus_3`, a constant fixed at compile time from the
curve parameters (public), so no secret reaches the branch. The conventions are unchanged: complete formulas, so no
special case for the identity or for equal points; the same sequence of field operations for every scalar (the existing
trace tests run on every new curve through the macros); a fixed 4-bit window with a constant-time table select.

**The formulas of algorithms 1 and 3 are unverified against the paper's text.** The paper is not in any served corpus
(`rg` found no copy; it is not an RFC). They were written from the published algorithm and are held by tests, not by a
reading:

* on P-256 and P-384, where both programs apply, algorithm 1 and 3 give the same affine point as 4 and 6 for every pair
  of a set that includes doubling through the addition formula, `P + (-P)`, the identity on either side and a
  rescaled projective representative (`weier::tests::general_a_formulas_agree_with_the_a_minus_3_formulas`);
* on all five Brainpool curves (`a != -3`, so only the general formulas run) addition is commutative and associative,
  `P + P = 2P`, `[k]G` equals `k` additions, `[n - 1]G = -G` and the order is therefore `n`
  (`the_group_law_holds_on_the_brainpool_curves_where_a_is_not_minus_3`);
* 70 ECDH and 70 ECDSA vectors and 209 scalar multiples computed by an independent Python implementation, and
  every Wycheproof file of those curves, agree (below).

Correctness of the formulas therefore rests on those tests. If the paper is later served, read algorithms 1 and 3 and
strike this paragraph.

`weier.rs` also gained `sqrt_vartime` (SP 800-186 E.3, Tonelli-Shanks, with the single exponentiation `w^((p+1)/4)` for
`p = 3 (mod 4)`), used only to decompress public points. `p = 1 (mod 4)` for P-224 alone, so P-224 is the only curve
that runs the general loop; `p = 3 (mod 4)` for P-192, P-256, P-384, P-521 and every Brainpool curve (checked
numerically). Decompression is variable-time on purpose: the point is public.

### Timing

`cargo run --release --example` (a throwaway, not kept), `ecdh`, `public_key`, `sign_with_nonce` and `verify`,
microseconds, minimum of repeated runs, on a Windows x86-64 machine that other builds were using at the same time:

| | before (main, quiet machine) | before, A/B on the loaded machine | after, same A/B |
|---|---|---|---|
| P-256 ecdh / pub / sign / verify | 89.7 / 90.5 / 95.9 / 108.9 | 97.9 to 108 / 105 / 98 / 110 | 97 to 104 / 110 / 97 / 124 |
| P-384 | 301 / 297 / 316 / 360 | 338 to 392 / 338 / 400 / 453 | 363 to 365 / 384 / 363 / 451 |
| P-521 | 811 / 813 / 868 / 876 | 1076 / 1089 / 1121 / 1139 | 1072 / 1072 / 1162 / 1185 |

Interleaved A/B runs (baseline built from `git archive HEAD` into a separate directory, each binary run in turn) give
after/before ratios of 0.93 to 1.04 for ECDH, public-key derivation and signing; a P-256 only run of six alternations
gives ratio of minima 1.005 (ecdh), 1.031 (public key), 0.978 (sign), 0.915 (verify) and of medians 1.016, 1.018,
1.09, 1.089. The machine was loaded (the same binary varied by 20 percent between runs), so **no slowdown beyond noise
could be shown and none larger than about 10 percent on the noisiest case (verify) can be excluded**. The code path of
the NIST curves is the same functions, one extra `bool` test per field-formula call.

## Decisions

* **Features.** P-224 is under `ecc` (an approved NIST curve, FIPS 186-5 table 1). P-192 is its own opt-in feature
  `ecc-p192`, like `sha1` and `md5`: 96 bits of security, "legacy-use only" in SP 800-186 section 3.2.1.1; it is in `full`
  and not in `default`. The Brainpool curves are the feature `brainpool` (which needs `ecc`), in `default` and `full`:
  protocols use them today. `x448` is a feature of its own, in `default` and `full`, and does not need SHAKE256
  (`ed448` does). Each new feature was built, linted, tested and documented alone.
* **P-192 parameters** come from RFC 5114 section 2.4, because SP 800-186 prints none. They are the FIPS 186-4 P-192
  values by every check that could be made here (`a = p - 3`, the generator is on the curve, `[n]G` is the identity: a
  separate Python implementation), but FIPS 186-4 itself was not read.
* **Brainpool and the FIPS mode.** SP 800-186 appendix H.1 says it "also allows" brainpoolP224r1, P256r1, P320r1, P384r1
  and P512r1 "for interoperability reasons" for ECDSA and key establishment. The FIPS mode of this crate refuses them
  all the same, and `Policy::FIPS` leaves them out: that is the instruction this change was built to, a decision of the
  owner's brief and not something SP 800-186 says. The refusal is one `restrict(false, ..)` per operation; permitting
  them later means setting the constants of the `ecdsa_curve!` and `nist_curve_api!` lines to `true` and giving the
  curves a self-test (see below). SP 800-56A rev. 3 appendix D table 24 lists P-224, P-256, P-384, P-521, K-233 to K-571
  and B-233 to B-571 for key agreement and no Brainpool curve.
* **P-192 and the FIPS mode.** SP 800-131A rev. 2 table 2: ECDSA signature generation needs `len(n) >= 224`, and
  verification with `160 <= len(n) < 224` is "legacy use". So the mode lets P-192 **verify** and refuses signing, key
  generation, public-key derivation and ECDH. `Policy` gets `legacy_verify_curves` for it (P-192 in `Policy::FIPS`,
  empty elsewhere); narrowing `Policy::curves` alone still narrows verification, as before.
* **P-224 and the FIPS mode** is approved for ECDSA (FIPS 186-5 table 1: `len(n)` 224 to 255) and ECDH (table 24). It has
  its own self-test, `Test::EcSmall`, one vector for four operations (P-224 ECDSA verify of RFC 6979 A.2.4, deterministic
  signing with the module's HMAC-SHA-256, an ECDH from Wycheproof, and, with `ecc-p192`, the P-192 verification of
  RFC 6979 A.2.3), which every P-224 and P-192 operation in the mode needs on top of the P-256 tests. P-256, P-384 and
  P-521 share one generic code path and one set of P-256 tests, as before. `fips::HmacSha224` is new, for 28-octet
  digests on P-224.
* **X448 and the FIPS mode** is refused like X25519 (`fips::forbid`, `Alg::X448` out of `Policy::FIPS`). SP 800-186
  specifies Curve448, but SP 800-56A rev. 3 does not list it in table 24, and no newer revision is served; the check
  mirrors X25519's. If a served revision approves it, give it a self-test and allow it.
* **ECDSA with a short hash on a long curve and the reverse** are as before: the digest is the caller's, leftmost bits
  taken (FIPS 186-5 6.4.1, RFC 6979 2.3.2).
* **No hybrid point forms** (`06`, `07`); not found in any protocol read.

## Skipped, with the evidence

**secp160r1, secp160r2, secp160k1, secp192k1, secp224k1.** The parameters are in no served specification (SEC 2 is
not served; SP 800-186 names none of them). They were searched for again on 2026-12-19 over the RFC mirror, the drafts,
C2SP, W3C, the NIST corpus and ISO, and found nowhere. They are `#[ignore]` stubs (`tests/ec_curves.rs::secp_small_koblitz_curves`)
and their Wycheproof files are listed as excluded with this reason.

**secp256k1 is built** (round 9, 2026-12-19) from text that is served: `p` and `y^2 = x^3 + 7` from RFC 9380 section 8.7, the
order `n` from RFC 9591 section 6.5, and the base point `G` **derived** by `tests/data/secp256k1_derive_g.py` as
`G = s^-1 (s G)` from the five (scalar, compressed point) pairs of RFC 9591 appendix E.5. The five agree, `n G` is the
identity, and the result begins with the words the previous version of this note searched for (79BE667E F9DCBBAC). Because the derivation uses a protocol's examples rather
than a curve specification, the evidence is stated as it is: the RFC computed its points with the real `G`, and a wrong `G`
would not reproduce five unrelated points. It is refused by the FIPS mode (SP 800-186 H.2: blockchain applications only) and by
`Policy::FIPS`. Project Wycheproof's secp256k1 files are in the pin and are not vendored (see `docs/notes/ec-binary.md`
"Not verified").

**GOST and SM2 curves**: not part of this request. The binary-field curves are in `docs/notes/ec-binary.md`.

## What was checked, and how

* Every parameter was extracted from the specification text by a script (`params` as printed, fixed width) and checked by
  an independent Python implementation: the generator is on the curve, `[n]G` is the identity, and `p`, `a` and
  `n` are as the text says; then again in the crate: the generator is accepted, `d = 1` returns it and `[n - 1]G = -G`
  (`the_domain_parameters_are_the_specifications`, per curve).
* RFC 6979 appendix A.2.3 to A.2.7, all 50 vectors (P-192, P-224, P-256, P-384, P-521; SHA-1, SHA-224, SHA-256, SHA-384 and
  SHA-512; "sample" and "test"): the RFC's nonce gives the RFC's signature, and the RFC 6979 derivation with the matching
  HMAC arrives at it, and it verifies. `tests/data/rfc6979_ecdsa.tsv` is copied by script from the RFC text.
* RFC 6605 section 6: both DNSSEC examples (algorithms 13 and 14) verify from the DNSKEY's bare `X || Y` and the RRSIG's raw `r || s`
  (`tests/data/rfc6605_dnssec.tsv`, the signed data built per RFC 4034 section 3.1.8.1).
* `tests/data/ec_curves_oracle.tsv`: 209 scalar multiples (with both encodings and both parities of `Y`), 70 ECDH, 70 ECDSA
  signatures with a given nonce, for P-224, P-192 and the five Brainpool curves, from a Python implementation fed the
  parameters. Nothing in it was produced by this crate.
* Project Wycheproof at `c0cfeee`, 35 more files run, every case: ECDSA secp224r1 (11 files, 4,521 cases), secp192r1 (2 files, 684),
  brainpoolP224r1 to P512r1 (15 files, 6,398); ECDH secp224r1 raw points (1 file, 458: the compressed
  `acceptable` case is refused by `from_sec1_uncompressed` and accepted by `from_sec1` with the file's shared secret,
  which runs Tonelli-Shanks for P-224), ECDH secp224r1 and brainpool through SPKI DER read by a small strict reader in the test
  (6 files, 5,264 cases); and `x448_test` (510). Files copied in CRLF form with the SHA-256 pins of
  `UPSTREAM.tsv` verified.
* RFC 7748: the two X448 vectors of section 5.2, the iterated 1, 1,000 and **1,000,000** (313 s in release; ignored in
  debug builds) results, the section 6.2 exchange.
* Invalid points per curve: off the curve, `(0, 0)`, `x = p`, `y = p`, `x = p + 1`, a valid coordinate shifted up by `p`
  (non-canonical, on every curve where it still fits the field width), every wrong form octet, wrong lengths, `x` that
  is not the abscissa of any point; and the private scalar `0`, `n`, `n + 1` and a wrong width.
* The existing wipe, guard-count and trace tests are macro-generated and now run on all seven new curves (the
  deterministic-signing count is exact for a digest that draws no RFC 6979 rejection; a Brainpool order is far below a
  power of two, so some digests reject their first nonce, which the test now allows and still catches a removed guard).
  `noleak`, `secret-flow` rows and the FIPS tests cover the new modules.

### What was broken on purpose

Each change below was applied by hand to the source (a script restored the file afterwards and the tree was diffed
against a copy taken before), the tests of the new curves, `weier`, X448, policy and the FIPS mode were run, and the
result recorded. 19 of 21 were caught; one is an equivalent mutant (the Tonelli–Shanks `s == 1` shortcut) and one was a no-op control that changes nothing.

| Mutation | Caught by |
|---|---|
| `add_any_a`: the `a * t4` product replaced by `3b * t4` | the Brainpool oracle, RFC-vector and Wycheproof tests (57 tests) |
| `a_is_minus_3` always true (Brainpool runs the wrong formulas) | the same (56) |
| `b3 = b` instead of `3 b` | the same (57) |
| `double_any_a`: `a * t2` replaced by `3b * t2` | the same (57) |
| decompression: the parity test inverted | the compressed-point oracle and the Wycheproof compressed case (44) |
| Tonelli-Shanks loop skipped for `p = 1 (mod 4)` | P-224 only: oracle, `ecpoint` Wycheproof, invalid-point test (16) |
| coordinate range check removed from `from_sec1_uncompressed` | the shifted-by-`p` test, on the Brainpool curves (5) |
| the same, from `from_sec1_compressed` | the same (6) |
| FIPS: the ECDH approval of a curve always true | the P-192 and Brainpool FIPS tests |
| FIPS: the signing approval always true | the P-192 and Brainpool FIPS tests |
| FIPS: the verification approval always true | the Brainpool FIPS test (P-192 verifies by design) |
| policy: `legacy_verify_curves` ignored | `policy` unit test and `fips_curves` |
| policy: `Policy::FIPS` allows every curve | the same |
| X448: `a24` 39082 | the RFC 7748 vectors |
| X448: the top bit of the scalar not forced | the clamping test and the RFC vectors |
| X448: one low bit cleared instead of two | the clamping test and the RFC vectors |
| P-224 `b` off by one | 27 tests: parameters, oracle, Wycheproof, wipe counts |
| brainpoolP384r1 order `q` off by two | the ECDSA oracle and Wycheproof (8) |
| self-test: the P-224 ECDH check dropped | `a_corrupted_public_key_vector_is_detected_and_latched` (the ECDH fields of the vector go uncorrupted-detected) |
| Tonelli-Shanks `s == 1` shortcut disabled | **survived**: for `p = 3 (mod 4)` the general loop returns the same root (an equivalent mutant; only the branch-count fingerprint of `tests/secret_flow.rs` notices) |
| a no-op rewrite of the P-192 self-test check (a control) | survived, as it must |

Not mutated: the DER parser and the RFC 6979 loop of the new curves are the macro the existing curves share, covered by
`tests/mutants_ecdsa.rs` for P-256. The wipe-count assertions (the removal of one guard) were not hand-mutated on the new
curves: the count is the same macro as P-256's; one P-224 run was exercised through the `b` mutation above, which fails them.

## Not verified

* **Algorithms 1 and 3 of Renes, Costello and Batina against the paper** (above).
* **FIPS 186-4**, the source of P-192 and of the legacy status, was not read; RFC 5114 section 2.4 gives the parameters.
* **SEC 2**, so every secp curve outside SP 800-186.
* **Constant time** is by construction and by the trace tests (the same sequence of field operations and table
  selects for every secret), not measured on these curves; the `timing` harness was not extended.
* The Brainpool-in-FIPS and X448-in-FIPS decisions rest on the table 24 of SP 800-56A rev. 3 and on the brief, not on a
  newer revision or an implementation guidance document, none of which is served.
* A new `fips-mode` build of these modules was exercised by the crate's tests, not by a laboratory.
* The 1.85 toolchain, the per-feature builds and the doc build: see the commit's gate list.
