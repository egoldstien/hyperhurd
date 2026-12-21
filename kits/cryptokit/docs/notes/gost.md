# GOST: Streebog and GOST R 34.10 (2026-12-19)

Features `streebog` and `gost3410`, in `default` and `full`; not in `fips-mode`. The owner's rule of 2026-12-16 (implement every
algorithm and parameter a protocol uses; refusals are policy) decides the scope. This note is the design, the decisions, the
measurements, the mutation table and the list of what is not built.

## What is built

* `streebog`: GOST R 34.11-2012, 256 and 512 bits, `Hash`, so `Hmac<Streebog256>` is `HMAC_GOSTR3411_2012_256` and PBKDF2, the
  TLS PRF and IKEv2 `prf+` take it. Tables generated from RFC 6986 by `tools/gen_gost_constants.py`.
* `gost3410`, over `weier` **unchanged** (the feature depends on `ecc`):
  * `ParamSet`: `Test` (RFC 4357 `TestParamSet`, the RFC 7091 section 7 curve), `Gc256A` (`id-tc26-gost-3410-2012-256-paramSetA`,
    twisted Edwards, cofactor 4), `Gc256B`, `Gc256C`, `Gc256D` (CryptoPro A, B, C; `XchA` is `A` and `XchB` is `C`, which the
    generator asserts against the text; RFC 9189 tables 2 and 9 name the same curves `id-tc26-gost-3410-2012-256-paramSetB`,
    `C`, `D`), `Gc512A`, `Gc512B`, `Gc512C` (twisted Edwards, cofactor 4). All constants come from the served RFC text.
  * `SecretKey`, `PublicKey` (validated: on the curve, coordinates below `p`, `q Q = O`), `Signature`, `SharedSecret`.
  * Signing takes the caller's nonce (`sign_with_nonce`); no deterministic mode exists in any GOST standard, and this crate
    holds no random source.
  * Wire forms: public key `x || y`, each little-endian (RFC 5933, RFC 9558, RFC 9385, RFC 9367) or big-endian (RFC 7091); the
    private key little-endian or big-endian; signatures `s || r` big-endian (RFC 4490, RFC 5933, RFC 9385, and the RFC 9558
    example, reproduced), `r || s` big-endian (the RFC 7091 vector) and `r || s` little-endian (RFC 9367 section 5.3, **no
    vector used**).
  * `vko_256`, `vko_512`, `shared_x_le` (the `x` of `((m/q) d) Q` of RFC 9385), `kdf_256`, `kdf_tree_256`, `keg`. VKO applies
    the verified errata of RFC 7836: `K = (m/q * (UKM * d mod q)) * Q` (errata 6198, 6199), a zero point is an error (6197), the
    peer's point is validated (6200, 6201).
* Policy: `Alg::Gost3410`, `HashId::{Streebog256, Streebog512}`, `Curve::{GostTest, Gost256A..D, Gost512A..C}`. The
  `bit_set!` sets were `u32` and are `u64` now (the sets passed 32 members). `Policy::FIPS` removes `Alg::Gost3410`;
  the `fips-mode` feature forbids Streebog in `finish` and every `gost3410` operation that returns a `Result` fails with
  `Error::Fips`. A `Streebog` hasher has `HashIdentity::Is(..)`, not the length pair, because 32 and 64 are SHA-256's and
  SHA-512's lengths.

## Decisions

1. **The hash is constant-time and slow.** Streebog's S-box is a 256-octet table; applied by index it would leak a key through
   the cache when HMAC absorbs the key block. Each octet is compared with every index and selected by mask, and `L` is 64
   masked XORs per word. **Measured** (this machine, 2026-12-19, `cargo test --release`): Streebog-512 over 1 MiB takes
   0.66 s (**about 1.5 MB/s**); in the test profile (`opt-level = 2`) 0.70 s. A table-driven hash is several times faster;
   it is deliberately not offered (a faster non-constant-time variant for public data is a later, separate decision).
2. **Cofactor-4 public keys are checked with affine arithmetic.** Found by `small_subgroup_public_keys_are_refused`
   on the first run: `weier`'s complete formulas are complete on groups with no point of order 2. `Gc256A` and `Gc512C`
   have such points, and `q P` computed through the engine for an order-2 point `P` came out as the all-zero triple,
   which is read as the zero point, so the order-2 point was **accepted** as a public key. The check for those two
   sets is now `in_subgroup_affine`: textbook affine double and add with each exceptional case spelled out, on the
   public point only (variable time is fine). Cost: `Gc256A` validation about 1.6 to 2.9 ms and `Gc512C` about 32 to 45 ms
   against 0.1 and 0.6 ms for the cofactor-1 sets. The same limit applies to anything else that multiplies an
   unvalidated point on a curve with a small subgroup through `weier` (none does today; the signing and agreement paths
   only multiply validated points, whose order is odd). `weier.rs` was not touched.
3. **Key agreement scales by the cofactor after the reduction**, not before (erratum 6198), and the zero point is an error.
4. **`from_random_octets`** clears the bits above the length of `q` and rejects out of range (no modular bias, caller draws
   again); it never reduces.
5. The ASN.1 forms are a parser's: the crate holds octets.

## Timings (release, this machine; one run each, not a benchmark)

| Operation | `Gc256A` | `Gc256B` | `Gc512A` | `Gc512C` |
|---|---|---|---|---|
| public key from a private key | 0.15 ms | 0.10 ms | 0.60 ms | 0.71 ms |
| sign | 0.11 ms | 0.09 ms | 0.59 ms | 0.68 ms |
| verify | 0.13 ms | 0.11 ms | 0.74 ms | 0.84 ms |
| validate a public key | 1.6 ms | 0.09 ms | 0.56 ms | 31.6 ms |

## Mutation table

Hand-made mutations of `src/streebog.rs` and `src/gost3410.rs`, one at a time, each run against the library unit tests and
`tests/streebog.rs` and `tests/gost3410.rs` (`cargo test --no-default-features --features
gost3410,bignum,tlsprf,ikeprf,hmac`). The harness is in the author's scratch directory, not in the repository. 39 mutations:
38 caught, 1 survived (an equivalent mutant).

| # | File | Mutation | Result |
|---|---|---|---|
| S1 | `streebog.rs` | s_layer mask shift 8 to 7 | caught: `rfc_6986_section_10_examples`, `rfc_7836_appendix_b_hmac`, `rfc_7836_appendix_b_tls_prf` |
| S2 | `streebog.rs` | L uses the rows in the wrong order | caught: `rfc_7836_appendix_b_hmac`, `rfc_7836_appendix_b_ikev2_prf_plus`, `rfc_7836_appendix_b_tls_prf` |
| S3 | `streebog.rs` | key schedule drops the round constant | caught: `rfc_7836_appendix_b_hmac`, `rfc_7836_appendix_b_ikev2_prf_plus`, `rfc_7836_appendix_b_tls_prf` |
| S4 | `streebog.rs` | padding bit 1 to 0 | caught: `rfc_6986_section_10_examples`, `rfc_7836_appendix_b_hmac`, `rfc_7836_appendix_b_tls_prf` |
| S5 | `streebog.rs` | final N counts half the bits | caught: `rfc_7836_appendix_b_hmac`, `rfc_7836_appendix_b_ikev2_prf_plus`, `rfc_7836_appendix_b_tls_prf` |
| S6 | `streebog.rs` | last block not added to Sigma | caught: `rfc_7836_appendix_b_hmac`, `rfc_7836_appendix_b_ikev2_prf_plus`, `rfc_7836_appendix_b_tls_prf` |
| S7 | `streebog.rs` | output is the low half, not the high | caught: `rfc_7836_appendix_b_hmac`, `rfc_7836_appendix_b_ikev2_prf_plus`, `rfc_7836_appendix_b_tls_prf` |
| S8 | `streebog.rs` | N advances by 511 per block | caught: `rfc_7836_appendix_b_hmac`, `rfc_7836_appendix_b_ikev2_prf_plus`, `rfc_7836_appendix_b_tls_prf` |
| S9 | `streebog.rs` | P layer reads the mirrored index | caught: `rfc_7836_appendix_b_hmac`, `rfc_7836_appendix_b_ikev2_prf_plus`, `rfc_7836_appendix_b_tls_prf` |
| S10 | `streebog.rs` | 256-bit identity says 512 | caught: `a_policy_that_allows_sha_256_does_not_allow_streebog_256` |
| S11 | `streebog.rs` | reset keeps N | caught: `finalize_reset_wipes_the_hasher_in_place` |
| S12 | `streebog.rs` | 256-bit IV is zero | caught: `rfc_7836_appendix_b_hmac`, `rfc_7836_appendix_b_ikev2_prf_plus`, `rfc_7836_appendix_b_tls_prf` |
| S13 | `streebog.rs` | update ignores a partly filled buffer's carry (used reset) | caught: `lengths_around_the_block_boundary_are_chunk_independent`, `update_in_pieces_equals_one_update` |
| G1 | `gost3410.rs` | digest read big-endian | caught: `agreement_and_zero_s_from_the_python_oracle`, `differential_table_from_the_python_oracle`, `digest_is_reduced_modulo_q` |
| G2 | `gost3410.rs` | zero digest becomes 2 | caught: `sign_and_verify_on_every_set` |
| G3 | `gost3410.rs` | in_range accepts zero | caught: `bad_inputs_are_refused`, `random_octets_clear_the_excess_bits` |
| G4 | `gost3410.rs` | in_range accepts q and above | caught: `bad_inputs_are_refused`, `random_octets_clear_the_excess_bits` |
| G5 | `gost3410.rs` | s = r d - k e | caught: `agreement_and_zero_s_from_the_python_oracle`, `differential_table_from_the_python_oracle`, `rfc_7091_section_7_example` |
| G6 | `gost3410.rs` | s = 0 not refused | caught: `agreement_and_zero_s_from_the_python_oracle` |
| G7 | `gost3410.rs` | verify z2 = r v (no negation) | caught: `agreement_and_zero_s_from_the_python_oracle`, `differential_table_from_the_python_oracle`, `policy_names_the_algorithm_and_the_curves` |
| G8 | `gost3410.rs` | verify compares x without reducing mod q | caught: `agreement_and_zero_s_from_the_python_oracle`, `differential_table_from_the_python_oracle`, `policy_names_the_algorithm_and_the_curves` |
| G9 | `gost3410.rs` | verify skips the range check of r | **survived: an equivalent mutant**, see below |
| G10 | `gost3410.rs` | VKO does not multiply by the cofactor | caught: `agreement_and_zero_s_from_the_python_oracle`, `rfc_9189_appendix_a_keg` |
| G11 | `gost3410.rs` | KEG UKM not byte-reversed | caught: `rfc_9189_appendix_a_keg` |
| G12 | `gost3410.rs` | KEG zero UKM becomes 2 | caught: `keg_with_a_zero_r_uses_ukm_one` |
| G13 | `gost3410.rs` | KDF trailer without the length octet | caught: `rfc_7836_appendix_b_kdf` |
| G14 | `gost3410.rs` | KDF_TREE L with leading zeros | caught: `rfc_7836_appendix_b_kdf`, `rfc_9189_appendix_a_keg` |
| G15 | `gost3410.rs` | cofactor-4 subgroup check through the engine | caught: `small_subgroup_public_keys_are_refused` |
| G16 | `gost3410.rs` | random octets: excess bits not cleared | caught: `random_octets_clear_the_excess_bits` |
| G17 | `gost3410.rs` | shared_x_le returns y | caught: `agreement_and_zero_s_from_the_python_oracle` |
| G18 | `gost3410.rs` | from_le_bytes does not reverse | caught: `agreement_and_zero_s_from_the_python_oracle`, `differential_table_from_the_python_oracle`, `rfc_7836_appendix_b_vko` |
| G19 | `gost3410.rs` | sign under policy skips the algorithm check | caught: `policy_names_the_algorithm_and_the_curves` |
| G20 | `gost3410.rs` | VKO does not compare sets | caught: `rfc_7836_appendix_b_vko` |
| G21 | `gost3410.rs` | nonce range not checked | caught: `bad_inputs_are_refused` |
| G22 | `gost3410.rs` | public key not checked on the curve | caught: `bad_inputs_are_refused` |
| G23 | `gost3410.rs` | coordinates not required below p | caught: `noncanonical_coordinates_are_refused` |
| G24 | `gost3410.rs` | affine subgroup check: doubling case dropped (y1 = -y2 test removed) | caught: `agreement_and_zero_s_from_the_python_oracle`, `differential_table_from_the_python_oracle`, `rfc_9189_appendix_a_keg` |
| G25 | `gost3410.rs` | verify uses the generator for both terms | caught: `agreement_and_zero_s_from_the_python_oracle`, `differential_table_from_the_python_oracle`, `policy_names_the_algorithm_and_the_curves` |
| G26 | `gost3410.rs` | kdf_256 first byte 0x01 to 0x02 | caught: `rfc_7836_appendix_b_kdf` |

**G9, the survivor, is an equivalent mutant in practice.** Without the `r` range check, verification still compares
`reduce_q(x(C)) == r`: the left side is below `q`, so any `r >= q` fails, and `r = 0` would need a point `C = z1 G` with
`x(C) = 0 mod q` for a `z1` the forger can compute, i.e. a known discrete logarithm of a point with such an `x`. The check is
kept because the standard orders it. No test could tell the two apart on any input that is not such a point.

One mutation survived the first run: G23 (`x + p` accepted as a coordinate), and `noncanonical_coordinates_are_refused` was
added and the mutation re-run (caught; S11 was also re-run after its pattern was corrected). The tests for G6 (a
digest with `s = 0`, the zero-`s` oracle rows) and G16 (a draw that is large only in the excess bits) were written before the
run because the mutations were foreseen. The subgroup defect of decision 2 was found by the first run of
`small_subgroup_public_keys_are_refused`, not by a mutation.

## Not built, and why

* **GOST R 34.11-94, GOST 28147-89, KExp15, KExp28147, CPDiversify, CTR-OMAC, CNT-IMIT, TLSTREE, KTREE**: built in round 9,
  see `docs/notes/gost-symmetric.md`. `tests/gost3410.rs::gost_r_34_11_94_and_28147_89` and `gost_key_export_and_ctr_omac`
  are now real one-vector tests (with the features of the new modules); the full vectors are in the new test files. The
  DNSSEC algorithm 12 example of RFC 5933 runs end to end (`tests/gost_dnssec.rs`).
* **The ASN.1 forms** of RFC 4491, RFC 5832 and RFC 9215.
* **SM2, SM3, SM4**: `gm_search("SM3 hash")` found nothing and `gm_search("SM2 elliptic curve public key")` only unrelated
  automotive documents; `gm_info` lists no GM/T or GB/T document (2026-12-19). **Round 13 built SM3, SM4, SM2 signature and SM2 encryption anyway**
  (`src/sm3.rs`, `src/sm4.rs`, `src/sm2.rs`), the owner's rule being that the library implements what protocols use: the curve is the one of RFC 8998 section 3.2.1 (served), the
  SM4-GCM and SM4-CCM vectors are RFC 8998 appendix A (served), and every other vector is an OpenSSL 3.5.6 oracle (`docs/sources.md`, round 13). The constants
  of SM3 and SM4 were typed from memory and **verified entry by entry against the oracle**. The SM2 key exchange is not built.
* Of the IKEv2 vectors of RFC 9385 appendix A only scenario 1, sub-scenario 1 (steps 1 to 37) was run in round 9; the rest of the appendix was not. The TLS 1.3 vectors of RFC 9367 appendix A were run (`tests/gost_tls13.rs`).
* In the FIPS mode the refusal of `sign_with_nonce`, `verify`, VKO and KEG is read, not run: no key can be made once the mode
  is on, the switch is one way and the `fips_mode` test binary is shared, so only the Streebog, the key-import and the
  public-key-validation refusals are exercised (`tests/fips_mode.rs::streebog_and_gost3410_are_refused`).
* Miri: `tests/gost3410.rs` (the signing tests, `every_parameter_set_is_a_curve_of_prime_order_subgroup`, which runs 40-round
  primality tests on 512-bit numbers, `small_subgroup_public_keys_are_refused` with the 32 ms affine check),
  `tests/streebog.rs` (every test hashes at 1.5 MB/s) and `src/streebog.rs`' unit tests are too slow for Miri.
