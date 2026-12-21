# Review round 10: the open items of rounds 9 and 9b

Scope: every item marked "suspicion" or "not changed" in `review-round9.md` and `review-round9b.md`, as assigned. Each row has
a test that failed (or did not compile, for a new function) on the code of round 9. Tests are in `tests/round10_open.rs`,
`tests/round10_fips.rs` and the unit tests named below.

## Findings

| # | Item | What was wrong or open | Change | Test |
|---|---|---|---|---|
| 1 | `pbmac1_pkcs12`, PKCS #12 MAC, scrypt, Argon2: hostile `keyLength` and iteration count | `pbmac1_pkcs12` allocates `vec![0; keyLength]` from the file; no policy form of it or of `pkcs12::mac`; no iteration ceiling anywhere (the memory ceiling existed) | `Policy::kdf_max_iterations` and `kdf_max_output_len`, both in `check_kdf` (so every `*_under_policy` KDF has them; scrypt compares `N * p`, Argon2 `t`); new `pbes::pbmac1_pkcs12_under_policy`, `pbmac1_pkcs12_verify_under_policy`, `pkcs12::mac_under_policy`. `FIPS` and `CNSA2` cap the key at 1024 octets (operational, not from a spec); `PERMISSIVE` caps nothing. `pbes1_key_iv` has no policy form (no `Alg` for PBKDF1; legacy). | `untrusted_kdf_parameters::*` (with `usize::MAX` as `keyLength`: the check precedes the allocation), `memory_hard_iteration_ceiling::*` |
| 2 | `Uint::is_probable_prime` bases derived from the tested number | Bases were a stream seeded by the number: reproducible by whoever builds the number | `is_probable_prime(rounds)` now takes the bases 2, 3, 5, ..., 37 in order, then the stream; `rounds` is the number of bases. Documented: it proves nothing against an adversary (the worked example below). New `is_probable_prime_random(rounds, rng)` (FIPS 186-5 B.3.1: `bits(n)`-bit draws redrawn outside `(1, n - 1)`, error on a dead or constant source, no fall back), `dh::Group::validate_strong_random`, `dsa::Parameters::validate_strong_random`. `validate_strong` docs say what they do not prove. | `primality::*`: a table of strong pseudoprimes to the first k prime bases (computed, `docs/sources.md`): each is accepted by exactly the rounds up to k and refused by round k + 1; `318665857834031151167461 = 399165290221 * 798330580441` is accepted at 12 rounds (pinned as the known limit); the random form refuses all of them for four seeds at 8 rounds; DH and DSA examples; `bases_one_and_n_minus_one_are_redrawn` (a scripted source) |
| 3 | Verify-after-sign | ECDSA, DSA and EdDSA signed with no fault check (RSA has one) | Feature `sign-verify` (in `default` and `full`): `self_check` in ECDSA (prime and binary curves; both signing routes), DSA and Ed25519 and Ed448. ECDSA and DSA return `Error::Invalid("signature failed its self-check")`; the EdDSA `sign` functions return arrays, so they **panic** (documented under `# Panics`). RSA-PSS and PKCS#1 v1.5: already checked in `rsa_private_block` and the CRT path against the public exponent (`bignum::tests::the_private_block_reports_a_failed_self_check_and_bad_inputs`, `crt::tests::a_fault_in_either_half_is_an_error_and_releases_nothing`); nothing added. **Low-s normalisation is not added** and is documented in the `ecdsa` module doc (FIPS 186-5 6.4.2 requires only the ranges). | `a_faulty_signature_is_not_released` in `ecdsa.rs` (every curve, both routes), `ecdsa_binary.rs`, `dsa.rs`, `ed25519.rs`, `ed448.rs`, using the test-only fault flag of `src/fault.rs` (flips one bit of `s` or `S`); without the feature the same tests assert that the faulty signature comes out and does not verify |
| 4 | FIPS-mode ECDSA verify digest length | Accepted any length of 20 octets or more (so 21, 33, 100) | Accepts 20 (SHA-1: SP 800-131A rev. 2 table 8, verification "legacy use"), 28, 32, 48, 64 (the outputs of the approved functions; SHAKE at 256 and 512 bits, FIPS 186-5 6.4); refuses every other length with `Error::Fips`. A digest cannot say which function made it: stated as a limit. The signing gate (`>=` the curve length) is unchanged: SHA-1 cannot sign on P-256 and up by length, but lengths such as 33 are still not refused when signing (not in scope; noted). | `tests/round10_fips.rs` (every length 0 to 100) |
| 5 | `ntowf_v2` upper-casing | `str::to_uppercase`, full Unicode mapping (`\u{df}` becomes `SS`) | Read: MS-NLMP section 6 names no table, MS-UCODEREF is not served, MS-FSCC 5.3 names `$UpCase` without a table, MS-CFB 2.6.4 is a different protocol. So no table is added. The mapping is now the named `uppercase_user_unicode`, documented as not shown to be Windows's; `ntowf_v2_with_uppercased_user(password, &[u16], domain)` takes the caller's mapping. Behaviour of `ntowf_v2` unchanged. | `ntlm_uppercase::*` |
| 6a | `streebog::finish` | `n`, `sigma` and the output bytes of `h` were plain locals | `ct::Secret` guards | `streebog::tests::finish_wipes_its_copies_of_the_state` (0 guards before, 3 after) |
| 6b | `GcmWith::open_detached` gate | Asked the cipher about the **decrypt** direction. GCM calls `encrypt_blocks` only (`Gcm::ctr_xor`, the hash subkey), so for `Aes` in the FIPS mode an opening needed the AES-decrypt self-test it never uses and did not need the AES-encrypt one it does use. Not conservative: the wrong test was consulted. Other ciphers ignore the flag and refuse in the mode as before. | `mode_gate(false)` | `gcm_gate::opening_asks_for_the_forward_direction_only` (a spy cipher whose `decrypt_blocks` panics and which records the gate directions) |
| 6c | `AlgSet` width (round 9b suspicion 1) | Already resolved on `main`: the sets are `u128`, and `policy::tests::every_set_member_has_a_bit_in_the_mask` guards the limit. Nothing to do. | none | existing |
| 6d | Suspicions left as designed | scrypt `Integerify` and Argon2d memory indexing by secret values (design, `kdf-round8.md`), CAST-128 and RC5 data-dependent rotates (`constant-time.md`), RSA keygen and `d` variable time and no RSA blinding (documented), `decrypt_pkcs1_v15` and `decrypt_oaep` reveal the verdict and length (documented), validation of attacker-sized parameters is CPU the caller chooses (design) | none | |

## The cost of `sign-verify`

Measured on this machine (release build, one thread, average of 100 to 500 signings; `sign_with_nonce` for ECDSA, `sign` for EdDSA):

| Operation | Without | With | Ratio |
|---|---|---|---|
| ECDSA P-256 | 127 us | 454 us | 3.6 |
| ECDSA P-384 | 438 us | 1.42 ms | 3.2 |
| Ed25519 | 70 us | 239 us | 3.4 |
| Ed448 | 331 us | 1.11 ms | 3.3 |
| DSA | not measured: the check adds `g^x mod p` and a verification (three modular exponentiations) to the two of signing | | |

ECDSA pays one constant-time public-key derivation (`d * G`) and one verification. A cheaper check that does not recompute the
public key is possible (cache `Q` in the key) and was not done: it changes the key type. Whoever finds 3.5 times too much removes
`sign-verify` from the feature list (it is in `default` and `full` only); RSA keeps its check regardless.

## What the strong-pseudoprime table shows

For an odd composite `n`, at most a quarter of the bases in `[2, n - 2]` pass Miller-Rabin (Rabin's theorem; textbook, not read in a
served text). FIPS 186-5 B.3.1 draws the bases at random, and C.1 states `4^-t` for **randomly chosen candidates** and randomly
generated bases. A fixed or number-derived base sequence meets neither assumption when the candidate is chosen by an adversary:
`318665857834031151167461` passes the twelve prime bases 2 to 37 and is composite, and the table gives such numbers for every
shorter prefix. `is_probable_prime` is therefore for numbers nobody chose against it (a published group, a number you generated); for
a stranger's number use `is_probable_prime_random` with a source the stranger cannot predict (the bases are not secret).

## Mutations of the new code

Each applied, the named test run, then reverted:

| Mutation | Result |
|---|---|
| `check_kdf`: `iterations > max` to `>=` | caught (`a_hostile_iteration_count_is_refused`, `the_ceilings_reach_every_kdf_through_check_kdf`) |
| `check_kdf`: output ceiling removed | caught (the `FIPS` hostile-`keyLength` test, the ceilings test) |
| `pbmac1_pkcs12_under_policy`: MAC hash not checked | caught (`the_hash_of_the_mac_scheme_is_checked_too`) |
| `is_probable_prime`: fixed base 37 changed to 41 | caught (`the_deterministic_path_uses_the_prime_bases_in_order`) |
| `is_probable_prime_random`: range check `b < n - 1` dropped | **survived** the first set of tests; `bases_one_and_n_minus_one_are_redrawn` added and kills it |
| `self_check` of ECDSA (prime), ECDSA (binary), DSA, Ed25519, Ed448 each disabled | caught by `a_faulty_signature_is_not_released` (11, 8, 1, 1, 1 failing tests: every curve) |
| `approved_digest_len`: `20..=64` | caught (`ecdsa_verify_takes_only_digests_of_approved_hash_lengths`) |
| `GcmWith::open_detached`: gate direction back to `true` | caught (`opening_asks_for_the_forward_direction_only`) |
| `streebog::finish`: `sigma` back to a plain local | caught (`finish_wipes_its_copies_of_the_state`) |

Equivalent mutants: none found. Not mutated: the DH and DSA `validate_strong_random` wrappers beyond their two tests, the `Policy`
profile values (1024) of `FIPS` and `CNSA2`.

## Not verified

* The Windows upper-casing table: not served; no claim is made about it.
* Rabin's one-quarter bound and the claim that `318665857834031151167461` is the smallest strong pseudoprime to the first twelve
  prime bases: the first is textbook, the second was recalled and then checked only in the weaker sense that it is composite
  (the factorisation was computed) and passes bases 2 to 37 (computed). "Smallest" is not claimed in the code or the tests.
* The cost of the DSA check (not measured).
* The `fips-mode` build of the new code: `tests/round10_fips.rs` and `tests/fips_mode.rs` were run with `--all-features`.

## Slow under Miri

None added of note. `tests/round10_open.rs` is small; the unit tests of the fault check run a signature per curve (the existing
sign tests already do). The `a_faulty_signature_is_not_released` tests run ECDSA, Ed448 and DSA signings, as slow as the neighbouring tests.
