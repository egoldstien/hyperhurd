# Block ciphers of round 8 (2026-12-19)

What was added, what was not, how it was checked and what was not. Sources and errata are in `docs/sources.md`
("Block ciphers of round 8"), vectors in `docs/vectors.md`, the constant-time argument in `docs/notes/constant-time.md`
and the branch review in `docs/notes/secret-flow.md`.

## Built

| Feature | Module | Cipher | In `default` | Evidence |
|---|---|---|---|---|
| `camellia` | `camellia` | Camellia 128, 192, 256 (RFC 3713) | yes | appendix A (3), modes against oracle data |
| `aria` | `aria` | ARIA 128, 192, 256 (RFC 5794) | yes | appendix A (3) |
| `seed` | `seed` | SEED (RFC 4269) | yes | appendix B (4) with the round keys, modes against oracle data |
| `kuznyechik` | `kuznyechik` | Kuznyechik (RFC 7801, errata 6928 and 9234 applied) | yes | sections 5.1 to 5.5: S, R, L, constants, K1 to K10, encryption, decryption |
| `magma` | `magma` | Magma (RFC 8891) | yes | appendix A: t, g, round keys, encryption, decryption |
| `mgm` | `mgm` | MGM AEAD over a 64- or 128-bit `BlockCipher` (RFC 9058) | yes | appendix A (4 examples, both ciphers), rejection and tamper tests |
| `rc2` | `rc2` | RC2, keys 1 to 128 octets, effective length 1 to 1024 bits (RFC 2268) | no (legacy) | section 5 (8 vectors) |
| `cast128` | `cast128` | CAST-128, keys 5 to 16 octets (RFC 2144) | no (legacy) | appendix B.1 (3), B.2 maintenance test (1 000 000 iterations, run once) |
| `rc5` | `rc5` | RC5-32/R/b, 0 to 255 rounds, keys 1 to 255 octets (RFC 2040) | no (legacy) | section 9 (27 vectors), the CBC-Pad example |

Also: `gcm::GcmWith<C>` (GCM over any 128-bit `BlockCipher`; checked equal to the typed AES-GCM for every length around a
block boundary and against oracle data for Camellia and SEED), the `cbc` feature gate widened to the new ciphers,
`policy::Alg` variants (the bitset is `u64`: it was full at 32) with `new_under_policy` constructors, the `fips-mode`
refusals, `tests/noleak.rs` rows (Debug and error text carry no key), `docs/notes/secret-flow.md` rows.

## Not built, and why

| Item | Reason |
|---|---|
| RC4 | no served text of the algorithm: `rfc_search`, `rfc_grep` (RFC 6229, RFC 4757, RFC 7465) and `draft_search` give the keystream vectors and protocol uses only |
| KTREE and the external re-keying of RFC 9189 and RFC 9367 | not read in this change |
| Twofish, Serpent, IDEA, Blowfish | no source in the served corpus (`docs/notes/protocol-coverage.md`) |
| SM4 | GB/T 32907 is not served |
| RC5 with 64-bit words, RC5 with 16-bit words | RFC 2040 defines the algorithm for 32-bit words in detail; no vector for the others is served, so they would be untested |
| RC5 with a zero-length key | the RFC's reference code divides by zero for `b = 0`; refused with `Error::Invalid` |
| Kuznyechik and Magma CTR-ACPKM, OMAC (CMAC) of RFC 9189 | not read; the plain `ctr` and `cmac` modes run over both ciphers, but their GOST profiles (ACPKM, the OMAC key derivation) were not checked against RFC 9189 |

## Speed

Release build, one 1 MiB buffer of blocks encrypted twice, this machine, one run, `Aes` as the reference (it is not table
based, `src/aes.rs`). The scan-based lookups are slow by design: **a whole table read per lookup.**

| Cipher | MiB/s | ns per block |
|---|---|---|
| AES-128 | 112 | 136 |
| Camellia-128 / 256 | 2.9 / 1.9 | 5300 / 8050 |
| ARIA-128 / 256 | 2.9 / 1.3 | 5230 / 11900 |
| SEED | 2.1 | 7370 |
| Kuznyechik | 2.7 | 5570 |
| Magma | 15.0 | 509 |
| RC2-128 | 47.9 | 159 |
| CAST-128 | 3.8 | 2000 |
| RC5-32/12/16 | 1043 | 7.3 |
| Triple DES (for scale) | 22.0 | 347 |

These ciphers are for interoperability, not throughput; the numbers say what the constant-scan choice costs. Not
measured: a table-indexed variant (not built, by the crate's rule), or any timing of the secret independence
(`docs/notes/constant-time.md`: the argument is the source). The RFC 2144 B.2 maintenance test (1 000 000 iterations of
three block operations) took 54.9 s in release; it is `#[ignore]`d (`rfc2144_appendix_b2_maintenance`) and was run once.

## Mutation checks

Method: a script (`D:\temp\claude\s\326200613676\scratchpad\gen8b\mutate.py`, not in the repository) applies one
single-token change to a source line outside the `#[cfg(test)]` module and outside the constant tables, runs
`cargo test --lib --test blockciphers` with the cipher and mode features on, records the result and restores the file.
Operators: `^=` to `|=`, `^` to `|`, `&` to `|`, `|` to `&`, `+` to `-`, `*` to `+`, `%` to `/`, `<` to `<=`, `==` to
`!=`, `<<` and `>>` amounts and rotation amounts by one, `wrapping_add` and `wrapping_sub` swapped, any integer literal by
one. The candidates of a file were sampled at an even stride (30 per file, all of `magma` and `sbox`), so this is a sample of
the mutants, not all of them (`cast128` had 364 candidates, `aria` 215, `camellia` 164). 294 mutants: **224 caught, 29 did not
compile (invalid), 41 survived.**

| File | Sampled | Caught | Invalid | Survived | Of the survivors: text only | Equivalent | Wipe of a dead local | Fixed by a new test |
|---|---|---|---|---|---|---|---|---|
| camellia | 30 | 28 | 0 | 2 | 1 | 1 | 0 | 0 |
| aria | 30 | 27 | 2 | 1 | 1 | 0 | 0 | 0 |
| seed | 30 | 25 | 1 | 4 | 3 | 1 | 0 | 0 |
| kuznyechik | 30 | 16 | 11 | 3 | 1 | 1 | 1 | 0 |
| magma | 37 | 22 | 6 | 9 | 6 | 0 | 2 | 1 |
| mgm | 30 | 25 | 0 | 5 | 3 | 0 | 0 | 2 |
| rc2 | 30 | 23 | 4 | 3 | 2 | 1 | 0 | 0 |
| cast128 | 30 | 24 | 2 | 4 | 1 | 3 | 0 | 0 |
| rc5 | 30 | 25 | 1 | 4 | 3 | 0 | 1 | 0 |
| sbox | 17 | 9 | 2 | 6 | 4 | 2 | 0 | 0 |

Survivors, each classified:

* **Text only (25).** The `reason = "..."` of a lint `#![allow]`, the `NOT_APPROVED` message of the FIPS refusal, the
  MGM tag-length message: a changed literal inside a string. No behaviour.
* **Equivalent (9).** `rc2` line 64 and `sbox` line 25 (twice): the mask `(d - 1) >> 8 & 1` for `d` in 0 to 255 is 1 only for
  `d = 0`, and `>> 9` gives the same bit for every `d` of a byte. `seed::g`, `M[k % 4]` to `M[k % 5]`: `k` is 0 to 3.
  `camellia::SLOTS` 34 to 35: one unused array slot. `kuznyechik::gmul`, `while i < 8` to `i < 9`: the multiplier byte is
  zero after eight shifts. `cast128` line 375: the zero padding of the argument of `w`, which reads four octets only;
  `cast128` lines 457 and 472: `sb(9, ..)` reaches the `_ => S8` arm of `sb`, so it is `sb(8, ..)`.
* **Wipe of a dead local (4).** `a1 = 0; a0 = 0;` (`magma`), `a = 0;` (`rc5`), `a1 = 0;` (`kuznyechik`): the assignment
  that clears a temporary before `black_box`. Not observable from outside the function without reading the stack, so no
  test can fail on it; the wipe is there by construction (`docs/notes/secret-flow.md`), and the key schedules, which are
  what lives long, are `ct::Secret` and checked by `tests/noleak.rs`.
* **Survived and then tested (3).** `magma::KEY_LEN` 32 to 33 (nothing used the constant: the `key_lengths` tests now assert
  `KEY_LEN` for Magma, Kuznyechik and SEED); MGM's length bound `bits = (|A| + |C|) * 8 >= 2^(4n)` (two mutants of the
  expression survived because no test is close to 512 MiB: the bound is now `mgm::too_long`, with a unit test at both
  edges for both block sizes). All three are now caught, re-run one at a time.

Hand-made mutations of what the sample could miss, all caught (`targeted.jsonl`, `targeted2.jsonl` beside the script): MGM
nonce top-bit test, tag-length bounds (both ends), the empty-input rule, the tag comparison negated and truncated to four
octets, the nonce-length test; `GcmWith::open_detached` verifying nothing and verifying a fixed tag.

**What this does not show.** 30 of up to 364 candidates per file were run, so a mutant outside the sample may live. The
S-box and permutation tables are not mutated one entry at a time: they are checked by the vectors and by the
consistency asserts in the generator (permutation, inverse). The harness found no mutant that survived for a reason
other than those above.

## Run-time notes

* The new tests that would be slow under Miri: `modes_oracle::camellia_and_seed_modes_match_the_oracle` and
  `modes_oracle::cast128_modes_match_the_oracle` (151 oracle rows over scan-based ciphers, GCM and CCM included),
  `kuznyechik::rfc7801_section_5_5` and the `kuznyechik` unit tests (a 128 by 128 bit matrix applied per block), and
  `rc5::rfc2040_section_9` (27 vectors). Natively the whole `blockciphers` binary runs in under 0.1 s. No Miri run was made.
