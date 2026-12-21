# RSA breadth: OAEP, CRT keys, key generation, the wider hash set, and the EdDSA variants (2026-12-19)

Owner rule of 2026-12-16: `cryptokit` is an implementation, not a preference. Everything below is built; what a deployment
refuses is in `policy` and in `fips-mode`, not in the primitives. The module is not FIPS validated and nothing here says
it is. Sources read are in `docs/sources.md` (section of the same date); vectors are in `docs/vectors.md`; the
constant-time review is in `docs/notes/secret-flow.md` ("RSA with Chinese-remainder keys, OAEP and key generation").

## What was built

| Item | Where | Evidence |
|---|---|---|
| RSAES-OAEP, any hash and MGF1 hash, labels | `src/rsa/encrypt.rs` | 24 Wycheproof OAEP files (21 two-prime, 3 three-prime) plus `rsa_oaep_misc_test`; OpenSSL oracle (decrypt, and re-encrypt from the recovered seed to the same octets); an independent EME-OAEP encoder in `tests/rsa_ext.rs` |
| One decryption error, no early exit (Manger) | `decrypt_oaep` | `every_malformed_oaep_block_gives_the_same_error` (ten kinds of wrong block, four hash pairs), `every_wrong_ciphertext_gives_the_same_error` (wrong length, `c >= n`, 0, 1, every one of 1024 bit flips); Wycheproof requires the single error value |
| Raw RSA (`encrypt_raw`, `decrypt_raw`) | same | round trip, range checks; refused in the FIPS mode and by `Policy::FIPS` |
| CRT private keys: from components, from `(n, e, d)` with factor recovery | `src/rsa/crt_key.rs`, `src/bignum/crt.rs` | CRT equals the plain path on edge inputs (`the_crt_path_equals_the_plain_path_on_edge_inputs`: 0, 1, 2, `n - 1`, multiples of each prime and their neighbours; `p < q` and `p > q`); every Wycheproof private key with `prime1` is also run as a CRT key; constructor rejections |
| Fault protection | `Uint::rsa_crt_block` | the result is re-encrypted with `e` and compared with `c` before it is released; `a_fault_in_either_half_is_an_error_and_releases_nothing` corrupts `dP`, `dQ` and `qInv` in turn |
| Constant-time CRT on the existing Montgomery code | same | trace equality across inputs and for the failing check; guard count 50 (`the_crt_block_wipes_every_intermediate`) |
| `Mont::new` no longer branches on its modulus | `src/bignum.rs` | needed because a prime of the CRT is secret; the doubling loop's conditional subtraction is masked. The existing guard counts (ladder 10, private block 17) are unchanged |
| Key generation | `src/rsa/keygen.rs` | FIPS 186-5 A.1.3; sizes 16 to 1024 bits at many odd and even sizes, `e` of 3, 9, 17, 65537 and 2^64 + 13; refusals; failing and constant random sources; determinism; a 2048-bit key signs, verifies, encrypts |
| PKCS #1 v1.5 and PSS with MD2, SHA-224, SHA-512/224, SHA-512/256, SHA3-*, and (PSS) SHAKE | `HashAlg` variants | Wycheproof (12 signature files, 7 PSS files), an independent `DigestInfo` built from the OIDs for both parameter forms, an OpenSSL oracle table for every hash it offers, a policy test that names each hash |
| Ed25519ctx, Ed25519ph, Ed448ph | `src/ed25519.rs`, `src/ed448.rs` | the RFC 8032 section 7.2, 7.3 and 7.5 vectors; separation of the instances; context of 0, 255 and 256 octets |
| Policy | `src/policy.rs` | `Alg::{RsaOaep, RsaNoPadding, Ed25519Ctx, Ed25519Ph, Ed448, Ed448Ph}`; `AlgSet` widened to `u64`; `Policy::FIPS` leaves out `RsaNoPadding` and `Ed25519Ctx` |
| `fips-mode` | `src/rsa/*.rs`, `src/ed*.rs`, `src/rsa.rs` | OAEP, raw RSA and the ph forms refused (no self-test); key generation allowed from 2048 bits with `2^16 < e < 2^256` and a pair-wise test; MD2 and MD5 no longer make PKCS #1 v1.5 signatures (SHA-1 was already refused); tests in `tests/fips_mode.rs` |

## Decisions

1. **OAEP is not given a self-test, so it is refused in the mode.** The brief allows either; a CAST would change the `TESTS`
   count of `tests/base.rs` and every sibling agent's merge. The refusal says so in its message.
2. **Raw RSA is a primitive** (`RsaNoPadding`), for protocols that pad elsewhere (RDP's proprietary certificate encryption,
   textbook exchanges). It is in `Policy::PERMISSIVE` and out of `Policy::FIPS`.
3. **RSAES-PKCS1-v1_5 implicit rejection is not a new function**: `decrypt_pkcs1_v15_fixed` already is that form. RFC 8017
   section 7.2 was not re-read.
4. **SHAKE in PKCS #1 v1.5: `Unsupported`.** RFC 8692 defines SHAKE for PSS (and ECDSA) only; no served text gives a
   `DigestInfo` for it.
5. **RIPEMD-160: not built.** No served text of the algorithm (the same finding as `protocol-coverage.md`), and RFC 8017
   gives no `DigestInfo` for it.
6. **Factor recovery uses `g = 2, 3, ..., 101` where SP 800-56B Rev. 2 C.1 says a random `g`.** The values need not be
   secret; for a modulus that is not a product of two primes, or an inconsistent `d`, no `g` works and the call fails.
7. **Key generation is variable time on the secret primes** (trial division, `gcd`, `mod_inverse`, `rem`, the retry loops);
   Miller-Rabin and `qInv` use the fixed-width ladder. This is stated in the module documentation and in
   `secret-flow.md`; nothing was measured.
8. **Rounds of Miller-Rabin:** table B.1 of FIPS 186-5 for 1024 bits and up (5 and 4); 16 below, where the table has no
   row. Bases come from the caller's `Random` (the standard says from a DRBG).
9. **`Policy::FIPS` leaves out `Ed25519Ctx`.** The reading: FIPS 186-5 section 7.1 and 7.8 name Ed25519, Ed448 and the two
   prehash forms; no context-string variant of Ed25519 was seen there. Section 7 was not read in full for it. If a reader
   finds Ed25519ctx approved, remove the `.without(Alg::Ed25519Ctx)` line.
10. **Encryption under a policy uses the verify-side size limit** (`rsa_min_verify_bits`, as the field's own documentation
    says), decryption uses the signing-side limit. So a 1024-bit key may encrypt under `Policy::FIPS` and may not decrypt.

## Mutations

Hand-made, one textual change at a time, run against the lib tests and the test targets `rsa_ext`, `eddsa_variants`, `rsa`,
`policy`, `fips_mode`, `noleak` and `audit_rsa` (`wycheproof_rsa` was not in the loop: it takes 44 s; it passed in the full
runs). The driver is a scratch script outside the repository. Three rounds: 50 mutants, then 44 after tests were added for
the survivors, then 4 (one did not apply: its text occurs four times), so 97 effective mutants. **At the end 4 survive;
none changes an observable result that a test could see**:

| Survivor | Why it survives |
|---|---|
| CRT: `high == 0` dropped from the verdict (`bignum/crt.rs`) | defence in depth: with `m = m2 + h q`, `h < p` and `m2 < q`, `m < p q = n` for every validated key, so the limbs above `n` are zero whenever the other terms hold. No input reaches it |
| keygen: the call-site test of `d` above `2^(bits / 2)` dropped | a filter on the distribution of generated keys with probability about `2^-(bits/2)`; `d` is never returned. The helper `d_is_large_enough` is tested at its boundary, and a mutant of the helper is caught |
| keygen: `|p - q| <= bound` changed to `<` | needs a candidate at the exact distance `2^156`; not constructible |
| keygen: the low bit of a candidate not set | equivalent: the sieve contains 2, so an even candidate is dropped by trial division; only the number of candidates drawn changes |

Caught, by area (round 1 survivors were closed by tests): the structural checks of the CRT
block (`c >= n`, `dp >= p`, `dq >= q`, `qInv >= p`, `dp` zero: tests now assert the message of each), the Garner
subtraction order, the carry of `m2 + h q`, the top bit of `e` in the re-check, the ladder width of each prime, the row
carry; every term of the OAEP verdict, the separator scan (four mutants), the start offset, the length checks, the message
maximum, the seed length, the `PS` length, each MGF1 hash role; MGF1 counter, truncation and the XOF length check; the
Miller-Rabin base range, the squaring count, the `-1` exits, the round counts of the three size bands, the small-prime
exception of the trial division, the `d` boundary, the `|p - q|` check, `gcd(p - 1, e)`, the top two bits, the `qInv`
exponent, the size and exponent limits; `Mont::new` mask and select, and the ladder width; the digest length, the
`hash_id` of three variants and the OID bytes of six prefix tables in both parameter forms; the FIPS refusal of MD2 and
MD5, `RsaNoPadding` and `Ed25519Ctx` in `Policy::FIPS`; the `dom2` and `dom4` flag and length octets, the flag of each
Ed25519ph and Ed448ph sign and verify function, the context in the hash inputs and the 64-octet prehash.

## What was not verified

* **No timing measurement** of the CRT block, OAEP decode or key generation was run. The constant-time evidence is the
  trace test (the sequence of Montgomery operations is the same for every input), the guard counts, and the source review in
  `secret-flow.md`. Generated code was not inspected.
* **The reduction of the public input modulo a secret prime** is a Montgomery Horner pass; its operation count depends on
  the widths of `c`, `p` and `q` only. The widths of `p` and `q` are visible (they are in every RSA key format).
* **FIPS 186-5 appendix A.1.2 and the provable-prime methods** are not built; the iteration limits of A.1.3 are, and `d`
  is checked above `2^(nlen / 2)`; `|p - q|` above `2^(nlen / 2 - 100)` is checked only for sizes above 200 bits.
* **RFC 8017 section 7.2 and section 3.2** were not re-read; the CRT form is verified by agreement with the plain path
  and with the OpenSSL oracle and Wycheproof.
* **The OpenSSL oracle** is a test aid, not a source. It refused OAEP with SHA-3 and SHA-512/t label hashes (51
  combinations in all); those hashes are covered by the independent encoder and by Wycheproof's SHA-512/224 and
  SHA-512/256 OAEP files.
* **Miri** was not run. The tests that are too slow for it: `tests/wycheproof_rsa.rs` (44 s native), `tests/rsa_ext.rs`
  (2048-bit key generation, 1024 bit flips, three keys of up to 2048 bits; 0.6 s native), the key generation cases of
  `tests/fips_mode.rs`, `bignum::crt::tests`, `rsa::keygen::tests::a_second_prime_close_to_the_first_is_refused`.
