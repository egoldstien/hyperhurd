# Review round 9b: public-key code of rounds 7 and 8

An independent read, not anchored on the authors' notes. Scope: `rsa*`, `bignum*`, `mont`, `weier`, `p224`/`p192`/`bp*`,
`x448`, `dh`, `modp`, `dsa`, `gost3410*`, `slhdsa`, `ed448`, `ed25519`, `ecdsa`, `policy`, `fips`.

## Findings (fixed, each with a test that failed first)

| # | Severity | Where | Finding | Test |
|---|----------|-------|---------|------|
| 1 | Low (validation gap) | `gost3410::SecretKey::from_le_bytes` | For the 512-bit sets the scratch buffer is 64 octets and only `min(len, 64)` octets were copied, so an input longer than the scalar was silently truncated and accepted. `from_be_bytes` refuses it. Now `Error::TooLong` (and the FIPS refusal first in the mode). | `tests/gost3410.rs` `from_le_bytes_refuses_an_input_longer_than_the_scalar_for_every_set` |

## New evidence, not a defect

* The Renes-Costello-Batina algorithms 1 and 3 (any `a`) and 4 and 6 (`a = -3`) were marked unverified. The paper is not
  served, so they were proven by exhaustion instead: `weier::tests::the_complete_formulas_are_exact_for_every_pair_on_tiny_curves`
  builds odd-order curves over p in {101, 103, 107, 109, 127} with a in {0, -3, -7, -1, 1, 5, -20}, lists every affine point,
  and for every ordered pair (two projective representatives each, plus two representatives of the identity) compares
  `add`, `add_any_a` and `add_a_minus_3` with an integer affine law, likewise doubling: P+P, P+(-P), identity on either
  side. Mutation: swapping one `mul(a, ..)` for `mul(b3, ..)` in `add_any_a` fails it. The "unverified against the text"
  wording of `docs/sources.md` can become "verified by exhaustion on tiny curves"; the text itself is still not read.
  Limit: the formulas are complete only for odd order, and the test curves are odd order by construction.
* `policy::tests::every_set_member_has_a_bit_in_the_mask` guards a latent hazard (see suspicions): `Alg` has 63 variants in
  a `u64` mask.

## Unconfirmed suspicions (not changed)

1. `AlgSet` is a `u64` with 63 `Alg` variants. A 64th variant makes `1u64 << 64` panic in debug and wrap to bit 0 in
   release (an alias of `Rsa`), turning a refusal into an allowance. A guard test was added; the type was not widened.
2. `Uint::is_probable_prime` draws its bases from a stream seeded by the number itself. Raising `rounds` does not
   defend against a composite built against that stream, which matters for `validate_strong` on untrusted DH or DSA
   parameters. Documented, but the doc does not say the adversarial case.
3. Validation of attacker-sized parameters (up to 16384 bits) is a CPU cost by design; the caller picks `rounds`.
4. RSA keygen `d`, `gcd`, trial division and `with_factors_recovered` are variable time on secrets (documented). There is
   no RSA blinding (documented); the CRT result is re-checked against `e`.
5. ECDSA and DSA do not re-verify after signing (only RSA has a fault check) and do not normalise `s` (malleable by
   design; docs claim range checks only).
6. FIPS-mode ECDSA verify accepts any digest of 20 octets or more, SHA-1 included.
7. `decrypt_pkcs1_v15` and `decrypt_oaep` reveal the message length and the verdict (documented).

## Read and found nothing

* `weier.rs`: window table (all 16 entries masked), fixed windows, `mul_add_vartime` public only, point validation (length,
  prefix, `x, y < p`, on curve, decompression, identity refused), ECDH wiping.
* `mont.rs`, `bignum.rs`, `bignum/crt.rs`: masked final subtractions, secret exponent ladders, input size capped at
  `MAX_BITS`, CRT with the `m^e == c` check, fixed-width secret results, `Debug` redacted.
* `ecdsa.rs`: RFC 6979 retry, bits2int, `r` and `r+n` match, `r, s` in `[1, n-1]`, strict DER (minimal lengths and INTEGERs).
* `rsa.rs`, `rsa/encrypt.rs`, `rsa/keygen.rs`, `rsa/crt_key.rs`: re-encode-and-compare verify, PSS bounds with saturating
  arithmetic, masked PKCS#1 v1.5 and OAEP unpadding with one error, keygen per 186-5 A.1.3, key consistency checks.
* `dh.rs`, `modp.rs`, `dsa.rs`: public value in `(1, p-1)` and the subgroup check where `q` is known, `g^q = 1`, DER with at
  most 3 length octets, RFC 2536 length arithmetic, FIPS gates.
* `ed25519.rs`, `ed448.rs`: cofactored check as documented, `S < L`, canonical `y`, small-order keys refused (stricter than
  RFC 8032, documented), context length <= 255, FIPS refusals of ctx and ph.
* `x448.rs`: clamping, all-zero output refused. `slhdsa.rs`: key and signature lengths checked before any split, ctx <= 255.
* `gost3410.rs`: on-curve, `< p`, subgroup (affine test for cofactor 4), VKO with UKM check, KDF tree bounds.
* `policy.rs`, `fips.rs`: gates are not inverted; `check_verify_curve` is the union with `legacy_verify_curves`.

## Not read

`selftest*.rs`, `p224`/`p192`/`bp*` beyond the shared `weier` macro, `gost3410_params.rs` constants, `ffdhe.rs`, and most of
`tests/`. Constants were not re-derived.

## Note kept in step

`docs/notes/secret-flow.md` File inventory: `src/gost3410.rs` 109 -> 112 branch sites. The three added are the length
comparison and FIPS gate of finding 1, on the public input length, not on the scalar's value.
