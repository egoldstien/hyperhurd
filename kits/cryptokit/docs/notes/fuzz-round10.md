# Round 10: the robustness and property-test layer (`tests/fuzz_*.rs`)

Dependency-free, deterministic, no `unsafe`. The harness is `tests/common/fuzz.rs`: a xorshift64* `Rng` with fixed seeds,
`mutate` (always differs from its input), `flip_bit`, `boundary_lens` (0, 1, block-1, block, block+1 and the 2^k edges),
`guard` (a panic is a failure with the label of the call; a call that returns after `CALL_LIMIT`, 20 s, is a failure), and
`iters(base)`.

## Running

    cargo test --all-features --test fuzz_aead --test fuzz_rsa --test fuzz_ec --test fuzz_pq --test fuzz_kdf \
        --test fuzz_props --test fuzz_misc

Long soak, any number of seeds (every count in every file is multiplied; the seed is xored into every fixed seed):

    CRYPTOKIT_FUZZ_ITERS=20 CRYPTOKIT_FUZZ_SEED=12345 cargo test --release --all-features --test fuzz_aead
    for s in 1 2 3 4 5 6 7 8; do CRYPTOKIT_FUZZ_SEED=$s CRYPTOKIT_FUZZ_ITERS=5 cargo test --all-features --test fuzz_ec; done

Run with seed 7 and a count of 3 on every target, seeds 8 and 9 on `fuzz_rsa`, and a count of 10 on `fuzz_aead`,
`fuzz_kdf`, `fuzz_misc` and `fuzz_pq`: the only failure was a test bug (`fb[1..]` of an empty message in `fuzz_rsa`), fixed.

## What each target covers

| Target | Tests | Covers |
|---|---|---|
| `fuzz_aead` | 11 | all 16 AEADs behind the `Aead` trait (AES-GCM 128/192/256, ChaCha20-Poly1305, AES-CCM and CCM-8, OCB, GCM-SIV, SIV), generic Ccm/Ocb/GcmWith over every parameter, GMAC, MGM over Magma and Kuznyechik, SIV with AD lists, key wrap and KWP, CTS (CS1 to CS3), CBC, CMAC, XCBC, HMAC verifiers. Bit, byte, truncation, extension, insertion, deletion; boundary lengths; short buffers; wrong nonce and tag lengths; the failed open leaves the buffer as it was; one error value for every authentication failure of an opener |
| `fuzz_rsa` | 8 | PKCS#1 v1.5 and PSS verify, hostile hashers, OAEP and v1.5 decryption (one error), key import (hostile n, e, d, p, q), small moduli, `from_components` mutation rejection, the max-cost public key, and every single-bit flip of the encoded message re-signed with the private exponent (v1.5 and PSS) |
| `fuzz_ec` | 23 | 19 curves (P-192/224/256/384/521, Brainpool, secp256k1, the sect K and B curves): SEC1 uncompressed and compressed parsers, scalar bounds, ECDH symmetry, ECDSA raw and DER, `parse_der`/`encode_der`; Ed25519, Ed448 (mutation, contexts, small-order keys), X25519, X448; DSA (RFC 6979 fixture, DER, the DNS key and signature formats of `dsa::dns`, hostile parameters); finite-field DH (public value checks, MODP, ffdhe) |
| `fuzz_pq` | 7 | ML-DSA (3 sets), ML-KEM (implicit rejection, `ek` modulus check, `dk` hash check), SLH-DSA (5 sets), LMS/HSS (one and two levels, hostile headers), XMSS, the hybrid TLS, SSH and OpenPGP KEMs, composite signatures |
| `fuzz_kdf` | 8 | scrypt and Argon2 parameter grids against the `*_bounded` forms, the policy iteration ceiling, PBKDF2 against a plain loop, `pbmac1_pkcs12` with a hostile `keyLength`, PKCS#12 derivation shapes, the output bounds of HKDF, `prf+`, KBKDF, the TLS PRF and the SSH KDF, and the Kerberos string-to-key under a policy |
| `fuzz_props` | 8 | streaming against one-shot at random split points for every `Hash` (Sha1, MD2, MD4, MD5, SHA-2 incl. 512/t, BLAKE2b/s of several sizes, Streebog, GOST R 34.11-94), SHA-3 and SHAKE (absorb and squeeze splits), HMAC, CMAC (AES, Kuznyechik, Magma), XCBC, Poly1305, CRC-32; every block cipher (AES, Camellia, ARIA, DES, 3DES, SEED, CAST5, RC2, RC5, Kuznyechik, Magma) round trip, batch against single block, ECB, CBC, CFB (segment and bit), OFB, CTR split and counter-width limit; constructor key lengths; `Uint` against a 32-bit-limb schoolbook reference (add, sub, mul, divrem, shl, shr, bit, padded encodings), `mod_mul`, `mod_exp`, `mod_exp_secret`, `mod_inverse`, `is_probable_prime` against trial division |
| `fuzz_misc` | 6 | Kerberos `encrypt`/`decrypt` for the five encryption types (every bit flip, truncation, extension, wrong IV and key length), camellia-cts-cmac, rc4-hmac framing, `nfold`, `dr`, `kdf_hmac_sha2` and `kdf_feedback_cmac` bounds; GOST 34.10 key, point and signature parsers for all 8 parameter sets, `verify`, `vko_256`/`vko_512` with hostile UKM; GOST 28147 key wrap, KExp15/KImp15, TLS 1.3 MGM records, KTREE |

## Bugs found, with the input class that exposes each

1. **`pbes::pbmac1_pkcs12` allocated an attacker-chosen `keyLength`.** The key length of a PBMAC1 `PBKDF2-params` comes
   from the file. Input class: `key_length` of `usize::MAX` gave `capacity overflow` (a panic); 2^47 to 2^62 are allocator
   aborts. Test (failing first): `fuzz_kdf::pbmac1_never_allocates_a_length_it_was_told_by_the_file`. Fix: `pbes::MAX_MAC_KEY_LEN`
   (65536) and `Error::TooLong("PBMAC1 keyLength over the bound")` before the allocation.
2. **`KtreeSa::open` took an ICV of any length from 4 octets to a block.** MGM accepts a tag of 4 octets to the block, and
   `KtreeSa::open` passed the caller's ICV on, so a 4-octet prefix of the right ICV (a 2^32 forgery) verified where RFC 9227
   section 4.5 fixes the ICV at 96 bits (Kuznyechik) and 64 bits (Magma). Input class: a valid ICV truncated to 4 or more
   octets. Test (failing first): `fuzz_misc::gost_symmetric_protocols_reject_every_mutation`. Fix: the length must be
   `KtreeCipher::icv_len()`, otherwise the same `authentication failed` error as a wrong ICV.
3. **Hostile KDF iteration counts could not be refused by a policy (a gap, not a crash).** `Policy` had minimum iteration
   counts only, so a count of 2^62 from a PBES2, PKCS#12 or Kerberos file header ran `pbkdf2` for ever even under
   `*_under_policy`. Added `Policy::kdf_max_iterations` (default `u64::MAX`, no change of behaviour), checked by `check_kdf`
   (for scrypt the count checked is `N*p`, for Argon2 `t`). The Kerberos string-to-key, whose four-octet parameter (up to
   2^32 iterations) comes from the KDC's reply, had no policy form: added `kerberos::aes_sha1_string_to_key_under_policy`,
   `kerberos::aes_sha2_string_to_key_under_policy` and `kerberos_camellia::string_to_key_under_policy`. Tests:
   `fuzz_kdf::a_hostile_iteration_count_is_refused_by_the_policy_ceiling` and
   `fuzz_kdf::kerberos_string_to_key_refuses_a_hostile_iteration_count_under_a_policy`. Honest note: both were written
   together with the API, so there was no run against the old code; the proof they test something is the mutation
   `policy-iter-ceiling` below (the ceiling disabled makes `fuzz_kdf` hang, which a timeout kills).

No decoder, verifier or opener of the AEADs, RSA, EC, EdDSA, DSA, DH, PQ, hybrid or composite code panicked, hung or accepted a
mutated authenticated input.

## Observations that are not bugs

* `RsaPrivateKey::from_be_bytes_with_factors` on 16384-bit junk n, e and d took about 22 s (about 100 modular
  exponentiations of 16384 bits); it is bounded. `fuzz_rsa` skips moduli over 520 octets for that path.
* An RSA public key at the maximum size with a 16376-bit public exponent verifies in about 2.1 s: the cost of a
  hostile certificate is bounded by `Uint::MAX_BITS`, which a caller can tighten before the import.
* `scrypt()` and `argon2()` allocate `Params::memory_bytes()` by documented design; `scrypt_bounded`, `argon2_bounded`
  and the `*_under_policy` forms refuse before allocating (tested over the parameter grid).
* `pkcs12::mac` and `pkcs12::mac_key` have no `under_policy` form; the iteration ceiling reaches them only through `check_kdf`
  called by the caller. Not changed here.
* CMAC, XCBC, GMAC and MGM accept a valid prefix of the tag (a truncated tag is a legitimate shorter tag); the caller
  fixes the length. Key wrap length errors differ by message from integrity errors because the length is public. A 1-octet
  OCB tag is forgeable by chance, as it must be. Kerberos uses its own error string
  (`Kerberos message integrity check failed`), the same for every failure of its function.
* The Kerberos decrypt of the `des3-cbc-hmac-sha1-kd` type returns the plaintext with the zero padding of its block.

## Allocation audit

No counting allocator is possible without `unsafe`, so unbounded allocation is looked for in two ways: huge declared lengths
(`usize::MAX`, 2^47 to 2^62, `u32::MAX`) are given to every parameter that comes from a file, and the call must return an
error inside `CALL_LIMIT`; and the `with_capacity` sites were scanned (57 in `src/`). The ones whose argument is not a
constant or a slice length were read: the lengths come from parameter sets (LMS, XMSS, SLH-DSA, ML-KEM, DSA), the key size
(RSA), the curve (GOST, ECDSA) or `MAX_DER_LEN`. The one length taken from input was the PBMAC1 `keyLength` (bug 1). The
`vec![_; n]` sites were not scanned one by one: that part rests on the tests.

## Mutation table

A hand-made mutation of the code under test, the test target run, the mutation reverted. "Killed" means the target failed
(or hung and was killed).

| Mutation | Target | Result |
|---|---|---|
| `gcm.rs` tag compare skipped | `fuzz_aead` | killed (2 tests) |
| `ccm.rs` tag compare inverted | `fuzz_aead` | killed (2 tests) |
| `chacha.rs` tag compare skipped | `fuzz_aead` | killed (2 tests) |
| `keywrap.rs` integrity register ignored | `fuzz_aead` | killed |
| `kerberos.rs` HMAC compare skipped | `fuzz_misc` | killed |
| `gostsym.rs` KTREE ICV length check removed | `fuzz_misc` | killed (bug 2) |
| `rsa.rs` v1.5 compare replaced by `true` | `fuzz_rsa` | killed |
| `rsa.rs` PSS `H` compare replaced by `true` | `fuzz_rsa` | killed |
| `rsa.rs` PSS `0xbc` trailer check removed | `fuzz_rsa` | **survived** the random mutations; killed by the re-signing test added for it |
| `rsa.rs` PSS `0x01` separator check removed | `fuzz_rsa` | killed by the re-signing test |
| `bignum.rs` `sub` underflow check removed | `fuzz_props` | killed |
| `mlkem.rs` implicit-rejection select forced to the real key | `fuzz_pq` | killed (2 tests) |
| `policy.rs` iteration ceiling disabled | `fuzz_kdf` | killed (the target hangs; a hostile count of 2^62 runs for ever) |
| `pbes.rs` `MAX_MAC_KEY_LEN` check removed | `fuzz_kdf` | killed (`capacity overflow`) |

Not mutated: the EC, EdDSA, DSA, DH, LMS, XMSS, SLH-DSA and ML-DSA verifiers (the existing `mutants_*` targets and
`docs/notes/second-reader.md` cover some of them; this round did not re-run those).

## Miri

Every test in `fuzz_*.rs` is `#[cfg_attr(miri, ignore)]`: all of them run seconds natively and would take hours under Miri.
Add the seven targets (`fuzz_aead`, `fuzz_rsa`, `fuzz_ec`, `fuzz_pq`, `fuzz_kdf`, `fuzz_props`, `fuzz_misc`) to a shard of
`assurance-miri.yml` only if the ignores are lifted; as they are, they are skipped there. The workflow was not edited.
