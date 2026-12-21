# Public-key tests: bignum, rsa, ffdhe, x25519, p256, p384, p521, ecdsa

The tests were carried from `tlskit` `3e0632a`. Vector sources named in the test headers are in that commit's
`docs/notes/` (`ec.md`, `ffdhe.md`).

## Files

| File | What |
|---|---|
| `tests/bignum.rs`, `rsa.rs`, `audit_rsa.rs`, `wipe.rs`, `ffdhe.rs` | integers, RSA, FFDHE |
| `tests/ec_ecdsa.rs`, `ec_nist.rs`, `ec_p521.rs`, `ec_x25519.rs`, `audit_der.rs`, `audit_ec.rs`, `pk_speed.rs` | curves |
| `tests/public_key.rs` | one test per built `pk.*` row; `modp` and `ed25519` stay ignored |
| `tests/wycheproof_{rsa,ecdsa,ecdh,x25519}.rs` | Project Wycheproof |
| `tests/common/public_key_{support,rfc8448,wycheproof}.rs` | helpers, RFC 8448 RSA vectors, the runner |

`tests/common/ec.rs` still names the crate `tlskit`; the files that include it declare
`extern crate cryptokit as tlskit;`.

No test case of the twelve carried files was dropped. The public-key parts of `tlskit`'s `wycheproof.rs` and all of
`wycheproof_extra.rs` are replaced by the JSON files, run whole; their decisions are kept below.

`ec_x25519::rfc7748_5_2_iterated_1000000` is ignored in a debug build, as before. It passed under `--release`.

## Wycheproof

`tests/data/wycheproof/manifest/public-key.tsv` lists the candidate files: 75 run (2026-12-18; eight of them DSA) and 53 excluded with the reason.
The run files are verbatim copies (SHA-256 checked against `UPSTREAM.tsv` when copied). The counts asserted are in
`RUN` in `tests/common/public_key_wycheproof.rs`.

| Kind | Files | valid | invalid | acceptable |
|---|---|---|---|---|
| ECDSA | 22 | 4672 | 4980 | 0 |
| ECDH (`ecpoint`) | 3 | 1733 | 70 | 3 |
| X25519 | 1 | 264 | 0 | 254 |
| RSA | 39 | 2027 | 3850 | 90 |
| DSA (2048/224, 2048/256, 3072/256) | 8 | 588 | 1364 | 4 |

`rsa_signature_*` files are run twice (both `DigestInfo` policies); the counts above are cases, not executions.

### Decisions for `acceptable`

| Class | Decision |
|---|---|
| ECDH, `CompressedPoint` | refused: only the uncompressed SEC1 form is parsed |
| DSA, `MissingZero` | refused: the DER parser is strict; the four cases are one per DER file |
| X25519, every class | the raw function gives the file's value; `diffie_hellman` refuses exactly the all-zero results (`ZeroSharedSecret`) and returns the value otherwise (twist, non-canonical `u`, edge cases) |
| RSA verify, `MissingNull` | refused by `RsaVerifyPolicy::Strict`, accepted by `AcceptMissingNullParameters`; both are run |
| RSA sign, `SmallModulus`, `WeakHash` (SHA-1), `SmallPublicKey` | signed, and the signature must equal the file's: the crate accepts 1024 bits, SHA-1 and `e = 3` |

ECDSA and RSASSA-PSS files have no `acceptable` case, and one would fail the run.

### The curves added on 2026-12-18 (`docs/notes/ec-curves.md`)

Thirty-six more files run, in their own test binaries so that each is built only with its feature: ECDSA secp224r1 (11
files), secp192r1 (2, feature `ecc-p192`), brainpoolP224r1 to P512r1 (15, feature `brainpool`); ECDH secp224r1 raw points
(1), ECDH secp224r1 and brainpool through SPKI DER (6), and `x448_test` (1, feature `x448`): 17,377 cases.
`ecdh_secp224r1_ecpoint_test` has one `acceptable` case, a compressed point, decided as for the other curves for
`from_sec1_uncompressed` (refused) and, new, accepted by `from_sec1` with the file's secret. In the SPKI ECDH files,
`acceptable` means keys with explicit parameters or loose encodings: the test's reader refuses them, or, if the point is
accepted, the secret must be the file's. The existing runners for P-256, P-384 and P-521 now name their curves in
`prefixes`, since `ecdsa_` and `ecdh_` matched the new files too. The 25 files for secp256k1, secp160, secp192k1 and
secp224k1 stay excluded, with the reason that SEC 2 is not served.

### Cases for a feature the crate does not have

Executed and asserted refused under every `HashAlg` the crate has: 54 cases in each of `rsa_pss_misc_test` and
`rsa_pss_misc_params_test` (SHA-224 as hash or MGF1 hash), and the 8 SHA-224 cases in each of the 1024, 1536 and 2048
bit `sig_gen` files. Keys carried only as DER, PEM or JWK are excluded. (Until 2026-12-19 the whole files for hashes
`rsa::HashAlg` lacked, and RSAES-OAEP, were excluded as well; the 44 files are now run, see `docs/notes/rsa-ext.md`.)

## Mutations

Made in a copy of the crate under the session scratch directory; `src/` here was not touched. Each was caught by the
row's test and by the fuller files.

| Row | Broken | Failed |
|---|---|---|
| `pk.bignum` | `secret_pow_bits` no longer refuses an unreduced base | `public_key::bignum`, `bignum::modexp_refusals` |
| `pk.bignum` | the secret ladder's window digit masked to 3 bits | `public_key::bignum`, 4 tests of `bignum` |
| `pk.rsa` | PKCS#1 v1.5 verify accepts any block | `public_key::rsa`, `wycheproof_rsa::sign_2048_sha256`, 8 tests of `rsa` |
| `pk.rsa` | PSS skips the `H` comparison | `public_key::rsa`, 5 `wycheproof_rsa::pss_2048_sha256*` |
| `pk.x25519` | the all-zero result is returned | `public_key::x25519`, `wycheproof_x25519::x25519_raw`, `ec_x25519::small_order_points_are_refused` |
| `pk.ecdh` | the curve equation is not checked | `public_key::ecdh`, 3 tests of `wycheproof_ecdh`, `ec_nist::invalid_public_points_are_refused` |
| `pk.ecdsa` | verify accepts any `r` | `public_key::ecdsa`, `wycheproof_ecdsa::p256_sha256_der`, `ec_ecdsa::verification_rejects_invalid_signatures` |
| `pk.ffdhe` | `p - 1` accepted as a public value | `public_key::ffdhe`, `ffdhe::peer_values_are_validated_as_rfc9846_4_3_8_1_requires` |

Added 2026-12-18 for the finite-field and DSA code (`dh`, `modp`, `dsa`, the `bignum` helpers; each applied by hand to a copy of
the file, the named tests run, the file restored and checked identical by hash; 25 mutations, 24 killed and one equivalent
mutant). The script is in the session scratch directory, not in the repository. A listed test is one of those that failed;
a mutation often failed several.

| Row | Broken | Failed |
|---|---|---|
| `pk.dh` | Accept y = 1 under the open interval | `peer_values_are_validated`, `tiny_groups_agree_with_the_definition_exhaustively`, `the_ffdhe_groups_agree_with_the_ffdhe_module` |
| `pk.dh` | No subgroup check | `peer_values_are_validated`, `tiny_groups_agree_with_the_definition_exhaustively` |
| `pk.dh` | Accept y = p - 1 under the open interval | `peer_values_are_validated`, `tiny_groups_agree_with_the_definition_exhaustively`, `the_ffdhe_groups_agree_with_the_ffdhe_module` |
| `pk.dh` | The shared secret of a degenerate peer is not refused | `shared_secrets_leading_zeros_and_confinement` |
| `pk.bignum` | Candidate bound M - 1 instead of M - 2 | `bignum::tests::a_private_candidate_is_masked_tested_and_incremented` |
| `pk.bignum` | Candidate not incremented | `keys_are_checked` |
| `pk.dsa` | S above q accepted | `a_tiny_group_agrees_with_the_definition_exhaustively` |
| `pk.dsa` | S = 0 is signed | `a_tiny_group_agrees_with_the_definition_exhaustively` |
| `pk.dsa` | Digest not cut to qlen bits | `deterministic_signing_matches_the_oracle_on_other_parameter_sets`, `a_tiny_group_agrees_with_the_definition_exhaustively`, `a_short_digest_is_extended_on_the_left_and_a_long_one_cut_on_the_right`, `rfc6979_dsa_vectors` |
| `pk.dsa` | Non-minimal DER INTEGER accepted | `raw_and_der_forms` |
| `pk.dsa` | Public key subgroup test removed | `keys_are_checked` |
| `pk.bignum` | The s * k self-check removed | `bignum::tests::the_dsa_scalar_matches_the_definition` |
| `pk.dsa` | Signing allowed in the FIPS mode | `dsa_only_verifies` |
| `pk.modp` | One digit of the 2048-bit prime changed | `group_exchange_rules`, `peer_values_are_validated`, `policy_wrappers`, `private_keys_follow_sp_800_56a` |
| `pk.bignum` | Miller-Rabin ignores the derived bases | `bignum::tests::miller_rabin_separates_primes_from_composites` |
| `pk.dsa` | FIPS may sign with DSA | `policy::tests::dsa_signing_is_refused_by_fips_and_verification_keeps_its_legacy_floor` |
| `pk.dh` | Closed interval accepts p | `peer_values_are_validated`, `tiny_groups_agree_with_the_definition_exhaustively` |
| `pk.dh` | The smallest group at least n is not preferred | `group_exchange_rules` |
| `pk.dsa` | DNS accepts T above 8 | `rfc2536_layouts` |
| `pk.bignum` | The compare reads the octets in the wrong order | `bignum::tests::a_private_candidate_is_masked_tested_and_incremented`, `bignum::tests::the_fixed_width_compare_agrees_with_the_order` |
| `pk.dh` | The shared secret not padded (leading zeros dropped) | `shared_secrets_leading_zeros_and_confinement` |
| `pk.modp` | IKE id of MODP 2048 changed | `the_named_groups_validate` |
| `pk.dh` | The private exponent keeps the bits above N | `private_keys_follow_sp_800_56a`, `tiny_groups_agree_with_the_definition_exhaustively`, `shared_secrets_leading_zeros_and_confinement` |
| `pk.dsa` | S computed without the hash term | `deterministic_signing_matches_the_oracle_on_other_parameter_sets`, `policy_wrappers`, `nonces_are_range_checked`, `raw_and_der_forms` |

The survivor, by construction: `r > q` instead of `r >= q` in `verify_scalar` (`r == q` passes the range check). It cannot change
a verdict, because `v = (...) mod q < q` never equals `r >= q`; the check stays because RFC 6955 5.3 step 4 asks for it. The
matching check on `s` is not equivalent (`s + q` reduces to a valid `s`) and is killed by the tiny group.


With `x25519_test.json` removed from the copy, `wycheproof_x25519` fails.

## Time

Debug build: the slowest test binaries are `wycheproof_rsa` (about 40 s), `pk_speed` (31 s), `ffdhe` (15 s) and
`ec_ecdsa` (12 s); the 17 public-key binaries take a little over two minutes in total.
