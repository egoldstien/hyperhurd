# Hybrid and composite key establishment and signatures (2026-12-19)

Features `hybrid` (`src/hybrid.rs`) and `composite` (`src/composite.rs`), both in `default` and `full`. Specification text
is cited in `docs/sources.md`; nothing here is from memory.

## Built

| What | Source | Evidence class |
|---|---|---|
| TLS 1.3 groups `X25519MLKEM768` (4588), `SecP256r1MLKEM768` (4587), `SecP384r1MLKEM1024` (4589): client and server shares, order of the halves, shared secret | RFC 10024 | **Independent for the three TLS groups since 2026-12-19: cross-checked against OpenSSL 3.5.6** (`tests/data/ossl_hybrid_oracle.py`, loopback handshakes in both roles, shares, order and secret confirmed through the TLS 1.3 key schedule and OpenSSL's key log; `docs/notes/crosscheck-pk.md`). Before that: self-consistency only. The RFC has no test vector; `tests/hybrid.rs` recomputes the shares and the secret from this crate's own ML-KEM, X25519, P-256 and P-384 with a scripted random source. It would not notice a misreading shared by both the code and the test. |
| SSH `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`: `C_INIT`, `S_REPLY`, `K = HASH(K_PQ \|\| K_CL)`, the exchange hash, compressed NIST points accepted, lengths checked first | RFC 10042 | **Self-consistency only** (no vector in the RFC; errata 9159 and 9160 read and not material). |
| OpenPGP composite KEMs ML-KEM-768+X25519 (algorithm 35) and ML-KEM-1024+X448 (36): key formats (ECDH secret, 64-octet ML-KEM seed), `multiKeyCombine`, encapsulation, decapsulation | RFC 9980 section 4 | **Independent**: the sample secret subkeys and PKESKs of appendices A.3 and A.4 decapsulate to the printed `mlkemKeyShare`, `ecdhKeyShare`, KEK and session key. The encapsulation side is self-consistency (round trip). |
| OpenPGP composite signatures ML-DSA-65+Ed25519 (30) and ML-DSA-87+Ed448 (31) | RFC 9980 section 5 | **Independent**: the A.3 and A.4 detached signatures verify, the secret keys expand to the published public keys. Our own signatures are checked by round trip and by the EdDSA half being equal to the RFC's (deterministic). |

## Not built, and why

Nothing served on 2026-12-19 (`c2sp_*`, `draft_*`, `rfc_*` searched): X-Wing, `sntrup761x25519-sha512` (RFC 9941 is only cited),
TLS `MLKEM512X25519`, `SecP256r1MLKEM512`, `MLKEM1024X448`, `curveSM2MLKEM768` (SM2 not served at all), IKEv2 ML-KEM,
`draft-ietf-lamps-pq-composite-sigs` (so no X.509 composites, no ML-DSA-44 composite, no RSA or ECDSA composite). RFC 9980 defines
only the 65+Ed25519 and 87+Ed448 pairs, and only those are built.

## Policy and the FIPS mode

* `Alg::HybridKem` and `Alg::CompositeSig` (the bit sets are `u128` now). A hybrid needs `HybridKem`, ML-KEM at its floor and the
  classical half's own member, so `Policy::FIPS` refuses the X25519 and X448 hybrids and keeps the NIST-curve ones. SP 800-227
  section 4.6.2 approves a combiner when one of the two secrets is approved; that wider allowance is not taken. `Policy::FIPS`
  removes `CompositeSig`. `Policy::CNSA2` is a documented stub that lists neither (no CNSA 2.0 text read allows them).
* `fips-mode`: no self-test was added. The NIST-curve TLS groups run on the components' own self-tests. Refused with an error
  (never a panic): the X25519 and X448 groups and methods (X25519 and X448 are not approved), the SSH combiner (RFC 10042 appendix B says
  the combiner only "appears" approved and SP 800-227 does not call it out), the OpenPGP keys (they are expanded from a seed,
  which the mode refuses, and the combiner is SHA3-256 over a layout no NIST text names) and every composite signature.
  `tests/hybrid_fips.rs`.

## Mutation table

Hand-made mutations of the new code, each run against `tests/hybrid.rs`, `tests/hybrid_rfc9980.rs`, `tests/composite.rs`,
`tests/composite_rfc9980.rs` and `tests/hybrid_fips.rs` with all features (script and log kept outside the repository). 38 mutants,
none equivalent; one survived the first run.

| Mutation | Result |
|---|---|
| M01 TLS: ML-KEM first for the NIST groups too | killed by tls_input_checks, the_nist_groups_put_the_curve_first |
| M02 TLS: curve first for X25519 as well | killed by x25519mlkem768_puts_mlkem_first_in_the_shares_and_the_secret, tls_input_checks |
| M03 TLS: ECDH x-coord compressed flag inverted | killed by ssh_accepts_compressed_points_and_checks_lengths_first |
| M04 TLS: code point 4588 | 4587 -> killed by tls_groups_have_the_rfc_10024_code_points_names_and_sizes |
| M05 TLS: no client share length check | killed by tls_input_checks |
| M06 TLS: no server share length check | killed by tls_input_checks |
| M07 SSH: K = HASH(K_CL || K_PQ) | killed by ssh_nist_methods_hash_with_sha256_and_sha384, ssh_mlkem768x25519_is_laid_out_and_hashed_as_rfc_10042_says |
| M08 SSH: SHA-256 for the 1024 method | killed by ssh_nist_methods_hash_with_sha256_and_sha384 |
| M09 SSH: hash_len 48 | 32 -> killed by ssh_methods_are_named_as_in_rfc_10042, ssh_nist_methods_hash_with_sha256_and_sha384 |
| M10 SSH: H without the length prefix | killed by ssh_mlkem768x25519_is_laid_out_and_hashed_as_rfc_10042_says |
| M11 SSH: C_INIT classical share must be uncompressed | killed by ssh_accepts_compressed_points_and_checks_lengths_first |
| M12 SSH: server reply compressed flag false | killed by ssh_accepts_compressed_points_and_checks_lengths_first |
| M13 PGP: algId left out of the combiner | killed by openpgp_combiner_is_sha3_256_over_the_rfc_9980_layout, rfc9980_samples_decapsulate_to_the_rfc_intermediate_values |
| M14 PGP: len(domSep) 21 | caught at compile time by the `const` assertion on the length of the domain separator (not run) |
| M15 PGP: ecdh ciphertext and public key swapped | killed by openpgp_combiner_is_sha3_256_over_the_rfc_9980_layout, rfc9980_samples_decapsulate_to_the_rfc_intermediate_values |
| M16 PGP: decapsulate uses the ciphertext as the public key | killed by openpgp_round_trip_and_sizes, rfc9980_samples_decapsulate_to_the_rfc_intermediate_values |
| M17 PGP: ML-KEM share not length-checked | killed by openpgp_combiner_is_sha3_256_over_the_rfc_9980_layout |
| M18 PGP: secret key = seed then ECDH (secret_key_len unchanged, parse order) | killed by rfc9980_samples_decapsulate_to_the_rfc_intermediate_values |
| M19 composite: both halves | either (or) -> killed by each_half_alone_is_not_enough, both_halves_must_verify_and_the_digest_must_be_long_enough |
| M20 composite: ML-DSA half ignored | killed by each_half_alone_is_not_enough, both_halves_must_verify_and_the_digest_must_be_long_enough |
| M21 composite: EdDSA half ignored | killed by each_half_alone_is_not_enough, both_halves_must_verify_and_the_digest_must_be_long_enough |
| M22 composite: minimum digest 32 | 31 -> killed by ids_and_lengths_are_those_of_tables_6_and_7, both_halves_must_verify_and_the_digest_must_be_long_enough |
| M23 composite: minimum digest 32 | 33 -> killed by ids_and_lengths_are_those_of_tables_6_and_7, a_key_of_one_scheme_does_not_verify_for_the_other_lengths, a_generated_key_signs_and_verifies_and_reloads ... |
| M24 composite: digest check skipped on sign | killed by both_halves_must_verify_and_the_digest_must_be_long_enough |
| M25 composite: digest check skipped on verify | SURVIVED first run; killed by `a_valid_signature_over_a_short_digest_is_refused_on_verify` (added) |
| M26 composite: signature of the context "x" | killed by composite_policy, each_half_alone_is_not_enough, a_generated_key_signs_and_verifies_and_reloads ... |
| M27 composite: sign with a context | killed by composite_policy, a_generated_key_signs_and_verifies_and_reloads, each_half_alone_is_not_enough ... |
| M28 composite: EdDSA signature first->last (layout) | killed by composite_policy, a_generated_key_signs_and_verifies_and_reloads, each_half_alone_is_not_enough ... |
| M29 policy: TLS check omits HybridKem | killed by tls_policy |
| M30 policy: classical component unchecked | killed by tls_policy, ssh_policy, openpgp_round_trip_and_sizes |
| M31 policy: composite omits CompositeSig | killed by composite_policy |
| M32 policy: composite omits the ML-DSA floor | killed by composite_policy |
| M33 sign under policy skips the check | killed by composite_policy |
| M34 tls_encapsulate_under_policy skips the check | killed by tls_policy |
| M35 ssh_server_reply_under_policy skips the check | killed by ssh_policy |
| M36 ML-KEM ek check skipped on the server (TLS) | killed by tls_input_checks |
| M37 secret in H not as string (to_ssh_string without length) | killed by ssh_mlkem768x25519_is_laid_out_and_hashed_as_rfc_10042_says |
| M38 PGP public key: ECDH key taken from the wrong half | killed by openpgp_round_trip_and_sizes, nothing_secret_reaches_debug, the_ssh_combiner_is_refused ... |

## Not verified

* The SSH layouts against any independent implementation or vector (none published, none served; OpenSSL has no SSH). The TLS
  layouts were checked against OpenSSL 3.5.6 on 2026-12-19 (`docs/notes/crosscheck-pk.md`).
* Constant-time behaviour: reviewed against the secret-flow questions only (`docs/notes/secret-flow.md` rows), not measured. The
  ML-KEM, X25519, X448, P-256, P-384, ML-DSA and EdDSA parts are the existing modules, unchanged.
* The composite signature hedging: ML-DSA signs with caller-supplied randomness (RFC 9980 asks for the hedged variant).
* Wiping is checked structurally by `tests/noleak.rs`, not observed.
