# ML-KEM (`mlkem`, FIPS 203), 2026-12-06

Second step of the CNSA 2.0 plan (`docs/notes/cnsa2.md`): the key-encapsulation mechanism NSA's CNSS Policy 15 names for key establishment (ML-KEM-1024), built first-party with all three parameter sets so the standard is implemented whole. Built on `sha3` (`docs/notes/sha3.md`). This is the final FIPS 203, not the round-3 Kyber submission (Appendix C of the standard lists the differences: the hashing of the message, the domain-separation byte `k` in `G(d || k)`, the implicit-rejection hash `J`); no draft Kyber variant is built.

## What was read

`nist_info fips203`: NIST FIPS 203, 2024-08, final, sha256 `fe1f12f32a7e44ec9fdebbf400cda843a40b506dee676725234dc6f7923b6cac`; `nist_cite fips203§7.3` gave the heading "ML-KEM Decapsulation". The text itself was read from the corpus file `D:/reference/nist/corpus/fips203.txt` (2701 lines; the `nist_read` text carries the same glyphs), so there are no `cite:` lines, only line ranges. The extraction loses the mathematical italics, so every index in the algorithms below was checked by a test vector, not by the glyphs.

| Source | Status | Facts used |
|---|---|---|
| section 4.1, lines 1283-1335 | read | `PRF_eta(s, b) = SHAKE256(s || b, 8 * 64 * eta)`; `H = SHA3-256`; `J(s) = SHAKE256(s, 8 * 32)`; `G = SHA3-512`; the SHAKE128 incremental interface |
| section 4.2.1, lines 1384-1530 | read | BitsToBytes and BytesToBits are little endian within a byte; `Compress_d(x) = round(2^d x / q) mod 2^d`, `Decompress_d(y) = round(q y / 2^d)`; ByteEncode and ByteDecode, and the reduction of ByteDecode12 modulo `q` |
| section 4.2.2, Algorithms 7 and 8, lines 1531-1610 | read | SampleNTT (two 12-bit candidates per 3 octets, accept below `q`, the second only while fewer than 256 are taken); SamplePolyCBD |
| section 4.3, Algorithms 9 to 12, lines 1697-1830 | read | the NTT with `k` from 1 and the inverse from 127, the final factor 3303 = `128^-1`, MultiplyNTTs and BaseCaseMultiply with `zeta^(2 BitRev7(i) + 1)` |
| section 5, Algorithms 13 to 15, lines 1871-2075 | read | K-PKE.KeyGen (`G(d || k)`, `A[i][j] = SampleNTT(rho || j || i)`, `N` runs on through `s` then `e`), K-PKE.Encrypt (`A^T`, `eta1` for `y`, `eta2` for `e1` and `e2`), K-PKE.Decrypt |
| section 6, Algorithms 16 to 18, lines 2076-2200 | read | KeyGen_internal (`dk = dk_PKE || ek || H(ek) || z`), Encaps_internal (`(K, r) = G(m || H(ek))`), Decaps_internal (`K-bar = J(z || c)`, compare, select) and the rule that the comparison flag is destroyed, never returned |
| section 7, Algorithms 19 to 21, lines 2208-2400 | read | the external forms, the encapsulation key check (type check, modulus check: `ByteEncode12(ByteDecode12(t)) == t`), the decapsulation key and ciphertext checks (types, `H(dk[384k : 768k + 32])`) |
| section 8, Tables 2 and 3, lines 2400-2460 | read | `(k, eta1, eta2, d_u, d_v)` = (2, 3, 2, 10, 4), (3, 2, 2, 10, 4), (4, 2, 2, 11, 5); `ek` 800, 1184, 1568; `dk` 1632, 2400, 3168; `c` 768, 1088, 1568; `K` 32 |
| Appendix A, lines 2575-2620 | read | the 128 values `zeta^BitRev7(i)` and the 128 values `zeta^(2 BitRev7(i) + 1)`; extracted by a script into the unit test `computed_tables_equal_appendix_a`, not typed |
| sections 1 to 3, 4.2.1 notes on floating point, Appendix B (loop bounds), Appendix C (differences from Kyber) | not read in full | Appendix B is cited only for the statement that the `SampleNTT` loop depends on public data; the library does not bound the loop (the stream is SHAKE128 output, the expected number of squeezes is about 3, and a bound would be a behaviour the standard makes optional) |

## Decisions

* **Constants are computed, not typed.** `ZETAS` and `GAMMAS` are `const` tables evaluated from `17^BitRev7(i)` and `17^(2 BitRev7(i) + 1)`; `computed_tables_equal_appendix_a` compares all 256 entries with the standard's.
* **Reduction without `%` on a runtime value.** `div_q(n) = (n * ceil(2^40 / q)) >> 40`, exact for `n < 2^28` (proof in the doc comment: the error term is below `n / 2^40 < 2^-12 < 1/q`); `reduce`, `Compress` (numerator `x 2^d + 1664`, a rounding the doc comment shows equal to the rational one because `q` is odd) and `Decompress` (a shift) use it. The boundary values `k q` and `k q - 1` for every `k` up to `2^28 / q` are tested (`division_by_q_is_exact_at_every_boundary`). Modular addition and subtraction use a mask from the borrow behind `black_box`. No Montgomery form is used: the multiply-shift is simpler to prove and the speed is not a goal (about 40 microseconds for a decapsulation at ML-KEM-768 in release on the development machine).
* **API.** Typed parameter set (`ParameterSet`), `EncapsulationKey` (checked on construction), `DecapsulationKey` (checked on construction; secret), `SharedSecret` (secret), `MlKemError` (typed, no input octet; converts to `Error::Invalid`). Free functions `generate`, `encapsulate`, `decapsulate` and the deterministic `generate_from_seed` (Algorithm 16) and `encapsulate_with_message` (Algorithm 17), which the standard says should not be offered to applications other than for testing and for re-expanding a stored seed (section 3.3); they are documented as such and are what the vectors need.
* **Randomness** comes through `tls::Random` (fallible `fill`), the crate's one seam; a failing source gives `MlKemError::RandomSource` and no key or ciphertext (Algorithms 19 and 20 return `⊥`). `d` and `z` are drawn in that order, then `m` for encapsulation (`round_trip_through_the_random_source_interface` pins the order).
* **Checks.** The type and modulus checks of section 7.2 are in `EncapsulationKey::from_bytes`, the type and hash checks of section 7.3 in `DecapsulationKey::from_bytes`, the ciphertext type check in `decapsulate`; a key that was not checked cannot be built. The hash check covers `ek` and `H(ek)` only, as the standard says: flipping `dk_PKE` or `z` is accepted (`decapsulation_key_hash_check_covers_exactly_ek_and_h` records that), as is any 32-octet `rho` (`encapsulation_key_modulus_check_boundary`). The pairwise-consistency check of section 7.1 is not built (it needs fresh randomness and is optional).
* **Stack.** `A` is built whole (up to 16 KiB at ML-KEM-1024) and the vectors are fixed-size arrays; nothing is allocated except the keys and the ciphertext. Tests run under the default 2 MiB test-thread stack.

## The interface the TLS key schedule uses

```rust
use tlskit::mlkem::{ParameterSet, EncapsulationKey, DecapsulationKey, generate, encapsulate, decapsulate};

// Client: the key_share is the encapsulation key.
let (ek, dk) = generate(ParameterSet::MlKem1024, &mut rng)?;   // rng: &mut dyn tls::Random
let key_share = ek.as_bytes();                                  // 1568 octets (group MLKEM1024, 0x0202)
// Server: check and encapsulate; the key_share answer is the ciphertext.
let ek = EncapsulationKey::from_bytes(ParameterSet::MlKem1024, peer_key_share)?;  // fails closed
let (ct, ss) = encapsulate(&ek, &mut rng)?;                     // ct: Vec<u8> of 1568 octets, ss: SharedSecret
// Client: decapsulate the server's key_share.
let ss = decapsulate(&dk, server_key_share)?;                   // Err only for a wrong length; any other ciphertext gives a pseudorandom ss
let secret: &[u8; 32] = ss.as_bytes();
```

Sizes (`ParameterSet::{encapsulation_key_len, decapsulation_key_len, ciphertext_len}`): 800 / 1632 / 768 (ML-KEM-512), 1184 / 2400 / 1088 (ML-KEM-768), 1568 / 3168 / 1568 (ML-KEM-1024); the shared secret is always 32 octets (`SHARED_SECRET_LEN`). For the TLS group code points (`MLKEM512` 0x0200, `MLKEM768` 0x0201, `MLKEM1024` 0x0202, hybrids 0x11EB to 0x11ED) see `docs/notes/cnsa2.md`; the TLS text (a draft for the pure groups) has not been read here and the TLS code is not touched. Two points the TLS agent must respect: an `ek` from the peer goes through `EncapsulationKey::from_bytes` (the modulus check is required by FIPS 203 section 7.2 and RFC-level text is expected to repeat it: unverified here), and a decapsulation never reports a failed re-encryption (implicit rejection), so a wrong ciphertext shows up as a failed Finished, not as an error from `decapsulate`. The decapsulation key is 2400 or 3168 octets of secret: keep it in the engine's `Secret` handling and drop it after use; `DecapsulationKey` wipes itself.

## Constant time and secrets

Source statement (decision D6) in `docs/notes/secret-flow.md` ("`mlkem`"): no branch or index on a secret; `SampleNTT` rejects on SHAKE128 output over the public `rho` and two indices; `ct::eq` compares the re-encrypted ciphertext and `ct::select_bytes` selects between `K'` and `J(z || c)`. Evidence, three kinds and their limits:

1. **Operation trace** (`mlkem::tests::decapsulation_performs_the_same_operations_for_valid_and_corrupted_ciphertexts`, a unit test: the trace is `cfg(test)` code): the sequence of 40 or more recorded operations (NTT, inverse NTT, multiply, compress, CBD, SampleNTT, hashes, compare, select) is identical for a valid ciphertext and for ciphertexts with one octet changed at the first, second, middle and last position and with three different flips, for all three parameter sets. It sees which operations run, not which operands they read; a branch-based select would not change it (the mutant `early-return-on-mismatch` shows an early return does).
2. **Timing** (`constant_time::measure_mlkem_decapsulation_and_encapsulation_classes`, `#[ignore]`d, release only): dudect-style Welch t on decapsulation of valid against one-octet-corrupted ciphertexts, on ciphertexts of `m = 0` against random `m`, and on encapsulation of the same two message classes, for ML-KEM-768 and ML-KEM-1024. Result on the development machine, 2026-12-06 (4000 samples per class, loaded desktop): max `|t|` 1.2 to 2.2 for every target against a threshold of 10 (null runs 1.0 to 3.5); the positive control showed `|t|` of 9621. This is one machine, one compiler, three input classes, no disassembly.
3. **Wipe** (`mlkem::tests::secrets_are_overwritten_when_dropped`): the shared secret, the decapsulation key and the intermediates of one decapsulation are `Secret` guards whose drop observed a non-zero value being cleared (best effort, as everywhere in this crate).

Not covered: the compiled code (no disassembly was read), second-order effects, the `Vec` growth of `dk` in `keygen_internal` (allocated at the final size), copies the compiler made in registers or on the stack. `SampleNTT` in key generation is variable-time in `rho`, which is derived from the secret `d` but published in `ek`.

## Evidence

* NIST ACVP (`tests/data/acvp/`, pinned commit `c719d09b...`): key generation for all three sets, encapsulation (and decapsulation of our ciphertext by the published `dk`), decapsulation including the ciphertexts the generator modified (the published `K` is the implicit-rejection value, which the test also recomputes as `SHAKE256(z || c)`), the encapsulation key check and the decapsulation key check. 24 + 24 + 30 + 30 + 30 cases.
* Project Wycheproof (`tests/data/wycheproof_mlkem/`, commit `c0cfeee0`): seed to key pair, decapsulation from a seed with random, bit-flipped, `Strcmp` and `MalleableCiphertext` ciphertexts and ciphertexts of the wrong length, encapsulation with keys that are not reduced, too short and too long, and the semi-expanded decapsulation key checks.
* One-time differential against OpenSSL 3.5.6 (Git for Windows): `docs/notes/oracles.md` and `docs/notes/interop.md`.
* Mutation record: `docs/notes/mutations-mlkem.md`.
* Not available: a third-party TLS peer using these groups in the dev set (decision invariant 10); nothing here claims TLS interoperability.

## Not built

The pairwise consistency test (section 7.1), the pure-draft Kyber, any bound on the `SampleNTT` loop, ML-KEM key serialisation (PKCS#8, SPKI: `pemkit` and `x509kit`, RFC 9935), the TLS groups.
