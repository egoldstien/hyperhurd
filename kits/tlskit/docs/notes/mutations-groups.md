# Mutation checks of the groups work (secp521r1, RFC 7919 groups)

Branch `groups`, 2026-12-05. One mutant at a time: a script (kept outside the repository) applied one substitution, ran the
named test target with a 120 s cap, recorded the outcome and restored the file from its backup. "Killed" means the named test
failed. Thirty-three mutants, all killed; two first attempts were bad mutants and were redone (M27 did not compile at first and
the first M28 survived, which led to the test `groups::a_key_share_of_the_wrong_length_is_illegal_parameter_for_the_new_groups`).

| # | Rule | Mutant | Killed by |
|---|---|---|---|
| M1 | P-521 random octets lose their seven high bits | `$top_mask` 0x01 changed to 0xff in `p521.rs` | `ec_p521::key_validation_and_random_octet_masking` |
| M2 | `bits2int` keeps the leftmost 521 bits (digest and RFC 6979 nonce) | the shift by `EXCESS_BITS` made a no-op | `ec_p521::digests_longer_than_the_order_keep_the_leftmost_521_bits`, `ec_p521::rfc6979_signatures_with_given_nonce_and_deterministic` |
| M3 | an input of exactly 66 octets is shifted | `digest.len() >= $len` changed to `>` | `ec_p521::digests_longer_than_the_order_keep_the_leftmost_521_bits` |
| M4 | the order has 521 bits | the P-521 instance given 528 bits | the same two tests |
| M5 | a DER long form below 128 is not minimal | the `der[2] < 0x80` refusal removed | `ec_p521::p521_der_uses_the_long_form_length_when_needed` |
| M6 | a P-521 `SEQUENCE` of 128 or more octets takes `81 LL` | the threshold moved to 0x8f | the same test and `ec_p521::rfc6979_signatures_with_given_nonce_and_deterministic` |
| M7 | the curve constants are those of SP 800-186 | one digit of `b` changed | `ec_p521::public_key_validation_refuses_what_the_rules_forbid`, `ec_p521::rfc6979_key_pair_public_key_matches`, `ec_p521::rfc6979_signatures_with_given_nonce_and_deterministic` |
| M8 | a hash weaker than SHA-512 on a P-521 key needs the legacy policy | the threshold 512 changed to 384 | `sigverify::p521_key_policy_curve_binding_and_weak_hash` |
| M9 | a 133-octet key is a P-521 key | the length arm removed | the same test and `sigverify::every_scheme_right_key_wrong_key_content_and_signature_shapes` |
| M10 | `ecdsa_secp521r1_sha512` hashes with SHA-512 | SHA-384 | the same two tests |
| M11 | TLS 1.2 accepts group 0x0019 | removed from the engine's group list | `groups::tls12_ecdhe_uses_secp521r1_and_refuses_the_finite_field_groups`, `groups::finite_field_groups_are_never_a_default_and_never_reach_tls12` |
| M12 | the TLS 1.2 client parses a P-521 `ServerKeyExchange` point | the arm renumbered | `groups::tls12_ecdhe_uses_secp521r1_and_refuses_the_finite_field_groups` |
| M13 | the TLS 1.2 server picks secp521r1 | the arm renumbered | the same test |
| M14 | `Y = p - 1` is refused | `y >= p - 1` changed to `>` | `ffdhe::peer_values_are_validated_as_rfc9846_4_3_8_1_requires` |
| M15 | `Y = 1` is refused | the `is_one` test removed | the same test |
| M16 | a peer value has exactly the length of `p` | both length checks removed | the same test |
| M17 | the exponent's top bit is forced | `x[0] \|= 0x80` removed | `ffdhe::exponent_octets_are_checked_and_the_top_bit_is_forced` |
| M18 | the exponent size is the RFC 7919 minimum rounded up | `div_ceil(8)` changed to `/ 8` | the same test |
| M19 | the primes are those of RFC 7919 | one hex digit of ffdhe2048 changed | `ffdhe::constants_have_the_rfc7919_structure_and_q_is_half_of_p_minus_one`, `ffdhe::primes_are_safe_primes_and_a_corrupted_digit_is_caught` |
| M20 | the shared secret keeps its leading zeros (RFC 9846 7.4.1) | leading zero octets stripped in `mod_exp_secret_block` | `ffdhe::the_shared_secret_keeps_its_leading_zero_octets` |
| M21 | the ladder length is the exponent width | the width of the modulus used | `ffdhe::tests::secret_exponentiation_performs_the_same_operations_for_every_exponent_and_peer` (library test) |
| M22 | prime lengths | ffdhe3072 given 383 octets | `ffdhe::constants_have_the_rfc7919_structure_and_q_is_half_of_p_minus_one` and two more |
| M23 | finite-field groups never reach a TLS 1.2 hello (RFC 10015) | the facade's filter removed | `groups::finite_field_groups_are_never_a_default_and_never_reach_tls12` |
| M24 | a TLS 1.2-ceiling configuration of only finite-field groups is `NoGroup` | the check made false | the same test |
| M25 | secp521r1 is in no default list | added to the facade default | the same test |
| M26 | a key-share group needs its secret | `ExtraSecrets::has` always true for secp521r1 | `groups::a_group_without_its_secret_is_refused_at_construction` |
| M27 | a finite-field share is validated by the engine (both roles, `Ephemeral::agree`) | the validation made to fall back to the server's own value | `groups::the_server_refuses_invalid_key_shares_of_the_new_groups_with_illegal_parameter`, `groups::a_key_share_of_the_wrong_length_is_illegal_parameter_for_the_new_groups` |
| M28 | a P-521 share of the wrong length is refused | the share truncated to 133 octets before parsing | `groups::a_key_share_of_the_wrong_length_is_illegal_parameter_for_the_new_groups` (the first version of the mutant survived: no test sent an oversized share; the test was added) |
| M29 | the client holds the new groups' secrets | `ExtraSecrets` dropped before the ephemerals are built | `groups::tls13_negotiates_secp521r1_and_every_finite_field_group_with_a_p521_signature` |
| M30 | the server holds them too | the same in `ServerHandshake` | the same test |
| M31 | a finite-field key and a peer value of another group are refused | the group comparison removed | `ffdhe::peer_values_are_validated_as_rfc9846_4_3_8_1_requires` |
| M32 | the P-521 multiplier does the same work for every scalar | `Curve::mul` skips the addition for a zero window | `ecdsa::p521::tests::secret_scalar_operations_perform_the_same_operations_for_every_secret` (library test) |
| M33 | the FFDHE ladder does the same work for every exponent | the multiplication skipped for a zero digit | `ffdhe::tests::secret_exponentiation_performs_the_same_operations_for_every_exponent_and_peer` (library test) |

Not mutated (reviewed only): the `ExtraSecrets` wipe on drop (the structural check in `tests/noleak.rs` asserts the `Drop`
exists and wipes), the ClientHello writer for the new key shares (the lengths are asserted by
`compliance_rfc9846::finite_field_groups_and_secp521r1_are_negotiated` and by the handshakes that read them back), and the
Wycheproof tallies (a changed accepting rule changes a tally).

## Timing run (release, one thread, a loaded machine)

`cargo test --release --test constant_time -- --ignored --nocapture --test-threads=1 measure_p521` on 2026-12-05, passed (threshold
10, null baselines 1.2 to 1.5): P-521 ECDH, fixed peer, scalar below 2^32 against uniform 511-bit, 8000 samples, real `max |t|` 1.4;
`sign_with_nonce`, nonce 1 against uniform, 6000 samples, real 2.6; `sign_deterministic`, key below 2^32 against uniform, 6000
samples, real 0.9. The positive control of the harness ran first. The machine was busy with other builds, so this is a smoke
result like the others in `docs/notes/constant-time.md`, not a proof. No timing run was made for FFDHE (the trace test is its evidence).
