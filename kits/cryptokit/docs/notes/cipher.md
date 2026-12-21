# Cipher family: tests carried from `tlskit`, Wycheproof, and what proves each row

Modules `aead`, `aes`, `cbc`, `gcm`, `chacha`. The tests were copied from `tlskit` 3e0632a. Modules added on 2026-12-18:
`blockcipher`, `des`, `ctr`, `cmac`, `ccm`, `keywrap`, `cts` (the last part of this note).

## Test files

| File | Tests | Source |
|---|---|---|
| `tests/aead.rs` | 6 | `tlskit` `tests/aead.rs` |
| `tests/aes.rs` | 6 | `tlskit` `tests/aes.rs`, without the padding cases |
| `tests/aes_speed.rs` | 3 | `tlskit` `tests/aes_speed.rs` |
| `tests/gcm.rs` | 3 | `tlskit` `tests/gcm.rs`, data `tests/data/rfc7714_gcm.txt` |
| `tests/chacha.rs` | 12 | `tlskit` `tests/chacha.rs` |
| `tests/audit_aead.rs` | 23 | `tlskit` `tests/audit_aead.rs`, without the padding cases |
| `tests/perf_diff.rs` | 3 | `tlskit` `tests/perf_diff.rs` |
| `tests/wycheproof_cipher.rs` | 5 | replaces the AEAD part of `tlskit` `tests/wycheproof.rs` |
| `tests/cipher.rs` | 4, and 3 stubs | the `cipher.*` rows |

Two sets of expected values are carried with the mark `tlskit` gave them, unverified source: the FIPS 197 appendix C
vectors of the 2001 edition (`aes.rs`) and the eight GCM specification cases (`gcm.rs`).

## Left in `tlskit`

The TLS 1.2 CBC padding functions did not move, so these cases are dropped:

- `aes.rs`: `tls12_padding_round_trip_every_length`, `tls12_padding_example_from_rfc_5246`,
  `tls12_padding_rejects_every_single_corruption`, `tls12_padding_full_range_255`.
- `audit_aead.rs`: `tls12_min_padding_len_is_minimal_and_aligns_for_every_input`,
  `tls12_write_padding_every_length_and_its_bounds`, `tls12_padding_check_every_padding_length_0_to_255`,
  `tls12_padding_check_ignores_octets_before_the_padding`, `tls12_padding_check_range_boundary_against_the_mac`,
  `tls12_padding_check_short_and_degenerate_records`, `tls12_padding_content_len_boundaries`,
  `tls12_padding_round_trip_through_cbc_for_every_padding_length`,
  `tls12_padding_check_two_equal_corruptions_do_not_cancel`,
  `tls12_padding_check_every_bit_of_every_padding_octet` (and the helper `tls_record`).

## Wycheproof

Commit `c0cfeee0654850a5f407628a00381e6e685227cd`; the five files are byte for byte the upstream ones. None has an
`acceptable` case, and the reader panics if one appears. "Refused" means the case asks for something the crate does
not have; it is executed and the refusal asserted, whatever its verdict.

| File | Computed valid / invalid | Refused valid / invalid | Why refused |
|---|---|---|---|
| `aes_gcm_test.json` (316) | 229 / 87 | 0 / 0 | none since 2026-12-16: every IV size and `AES-192` are computed (`Aes192Gcm` is new) |
| `aes_gmac_test.json` (414) | 90 / 324 | 0 / 0 | none since 2026-12-16 |
| `chacha20_poly1305_test.json` (325) | 256 / 60 | 0 / 9 | nonce not 96 bits |
| `chacha20_counter_test.json` (42) | 11 / 3 | 25 / 3 | `XChaCha20` |
| `aes_cbc_pkcs5_test.json` (216) | 72 / 144 | 0 / 0 | |

- **GMAC** is run as GCM with an empty plaintext and the message as additional data (SP 800-38D section 5.2).
- **`XChaCha20`** (192-bit nonce, 64-bit counter) cannot be expressed to `chacha20_xor`, whose parameters are typed
  `[u8; 12]` and `u32`. The refusal asserted is that the nonce does not convert and that the AEAD rejects it. No
  `XChaCha20` keystream is tested.
- **PKCS #5.** `cbc` is raw CBC, so the test pads and strips (RFC 8018 appendix B.2.5). A `valid` case must strip to
  `msg` and `pad(msg)` must encrypt to `ct`. An `invalid` case (bad or absent padding) must fail the strip, and its
  raw decryption must encrypt back to `ct`. The rejection of bad padding is therefore a property of the test's strip
  function, not of the crate; the crate has no padding function here and these cases say nothing about padding
  oracles.

## Rows and mutations

Each mutation was made in a copy of the crate outside the tree; the named test failed and the copy was restored.

| Row and test | Broken in the copy |
|---|---|
| `cipher.aes`, `tests/cipher.rs::aes` | `MixColumns` skipped in encryption; a `[u8; 256]` constant added to `src/aes.rs` |
| `cipher.cbc`, `tests/cipher.rs::cbc` | encryption does not chain; decryption chains on the IV only; decryption accepts a partial block |
| `cipher.gcm`, `tests/cipher.rs::gcm` | a bad tag decrypts before returning the error; decryption before verification; 15 tag octets compared |
| `cipher.chacha20poly1305`, `tests/cipher.rs::chacha20poly1305` | a bad tag decrypts before returning the error; decryption before verification; 15 tag octets compared; AAD length left out of the MAC |

Also broken, to show the Wycheproof tests can fail: 15 GCM tag octets compared (`aes_gcm`, `aes_gmac`), the `ChaCha20`
counter check loosened (`chacha20_counter`), CBC decryption chaining on the IV only (`aes_cbc_pkcs5`).

The "without secret-indexed tables" clause of `cipher.aes` is held only by the declared `BACKEND` and by the absence
of a 256-entry array outside the unit tests of `src/aes.rs`. A table spelled another way would pass it.

## Proof

`cargo test`, `cargo clippy -- -D warnings` and `rustfmt --check` on the nine test files above, with default features;
clippy also with `--no-default-features` and each of `aes`, `gcm`, `chacha`.

## The block cipher trait and the modes over it (2026-12-18)

Owner rule of 2026-12-16: if a protocol supports an algorithm, cryptokit supports it, and restrictions live in
`src/policy.rs` and the FIPS mode. The inventory (`docs/notes/protocol-coverage.md`) listed CTR, CMAC, CCM, key wrap,
CTS, DES and Triple DES as missing, each needing the `BlockCipher` trait first.

### What was built

| Feature | Module | What | Specification |
|---|---|---|---|
| (always) | `blockcipher` | `trait BlockCipher { const BLOCK_LEN; type Block; encrypt_blocks; decrypt_blocks; mode_gate }`, 8 or 16 octets, implemented for `Aes`, `Des`, `TripleDes` and for `&T` | |
| `aes` or `des` | `cbc` | the same two functions, now generic: `encrypt_in_place(&cipher, &iv, buf)`; a caller with `&Aes` and `&[u8; 16]` compiles unchanged | SP 800-38A 6.2 |
| `ctr` | `ctr` | `Ctr` (a stream over several calls) and `apply_in_place`; the counter is `counter_bits` wide, 1 to the block size; `rfc3686_counter_block` | SP 800-38A 6.5, B.1; RFC 3686; RFC 4344 |
| `des` (legacy: in `full`, not in `default`) | `des` | `Des`, `TripleDes` (16 or 24 octet keys) | FIPS 46-3; SP 800-67r2 |
| `cmac` | `cmac` | `Cmac` (one-shot, parts, `CmacStream`, `verify`, truncated tags), `aes_cmac_prf_128` | SP 800-38B; RFC 4493; RFC 4615 |
| `ccm` | `ccm` | `Ccm` over any 16-octet cipher, nonce 7 to 13 and tag 4 to 16 even per call; `AeadCcm<N, T>`, `AesCcm`, `AesCcm8` for the `Aead` trait | SP 800-38C; RFC 3610; RFC 5116 5.3; RFC 6655 |
| `kw` | `keywrap` | `wrap`, `unwrap`, the `_with_iv` forms, `wrap_with_padding`, `unwrap_with_padding` | SP 800-38F; RFC 3394; RFC 5649 |
| `cts` | `cts` | `encrypt_in_place`, `decrypt_in_place` with `Variant::{Cs1, Cs2, Cs3}`, `cs3_next_iv` | SP 800-38A addendum; RFC 3962 |

`ctr`, `cmac`, `ccm`, `kw` and `cts` are in `default` and `full`; each lists `aes` (as `gcm` does) and `ccm` lists `ctr`;
`des` alone makes DES, Triple DES and `cbc`. With `des` on, every mode works over DES and Triple DES (CTR and CMAC are
tested over Triple DES; CCM and key wrap need a 16-octet block).

### How DES is constant time, and what it costs

DES S-boxes are 64-entry tables, so a table-driven DES leaks the key through the cache. This one is bitsliced: 64 blocks in
64 `u64` planes; IP, E, P and IP-1 are re-indexing by public tables; each S-box is evaluated as a multiplexer tree over its
truth table (four output bits, a 64-entry constant mask table each, folded by the six input planes with
`lo ^ (sel & (lo ^ hi))`); the key mixing is an xor with a mask made from a round-key bit. No branch or address depends
on a key or data bit. A unit test proves the bitsliced S-boxes equal the tables for all 64 inputs of all eight boxes.

Cost: see "Timing" below. The S-box tree runs on all 64 lanes whatever the number of blocks, so a pass over one block
costs about half as much as a pass over 64; CBC encryption and CMAC, which are one block at a time, are the slow paths;
ECB, CTR and CBC decryption fill the lanes.

### Timing

Release build, this machine, 2026-12-18, one run of a scratch program outside the repository (median of repeated runs, no
isolation from other load, so read the ratios, not the digits):

| Operation | Time | Rate |
|---|---|---|
| AES-128 ECB 16 KiB (reference) | 60 us | 271 MB/s |
| DES, one block (one pass) | 5.7 us | 1.4 MB/s |
| DES, 64 blocks (one pass) | 10.2 us | 50 MB/s |
| 3DES, one block | 16.8 us | 0.48 MB/s |
| 3DES, 64 blocks | 21.4 us | 24 MB/s |
| 3DES-CBC encrypt 16 KiB | 34.2 ms | 0.48 MB/s |
| 3DES-CBC decrypt 16 KiB | 1.21 ms | 13.5 MB/s |
| 3DES-CTR 16 KiB | 1.23 ms | 13.3 MB/s |
| 3DES-CMAC 1 KiB | 2.12 ms | 0.48 MB/s |
| AES-CBC encrypt / decrypt 16 KiB (reference) | 491 us / 70 us | 33 / 236 MB/s |
| AES-CTR 16 KiB / 64 octets | 87 us / 0.6 us | 189 / 107 MB/s |
| AES-CMAC 16 KiB | 494 us | 33 MB/s |
| AES-CCM seal 16 KiB, tag 16 / 64 octets, tag 8 | 565 us / 4.1 us | 29 / 16 MB/s |
| AES key wrap, 32-octet key | 11.6 us | |
| AES key wrap with padding, 20 octets | 8.7 us | |
| AES-CTS (CS3) encrypt 16 KiB - 3 | 491 us | 33 MB/s |

The AES serial modes (CBC encrypt, CMAC, CCM) run at 33 MB/s because the constant-time AES is bitsliced across blocks like
DES; a mode that cannot batch pays for a whole pass per block. Single-block DES is therefore not a tenth of 64 blocks.

### Decisions

* **`BlockCipher` is a public, unsealed trait** so that a Camellia or SM4 in another crate can use the modes; it asks for
  a `BLOCK_LEN` of 8 or 16 (CMAC's `R_b` is defined for those two, SP 800-38B section 5.3) and an array block type.
* **`mode_gate`** is how a mode asks the cipher whether the FIPS mode allows it, so that `cbc::encrypt_in_place` returns
  `Error::Fips` for DES (and runs the AES self-test for AES) as before, without `cbc` naming either cipher.
* **Counter reuse is an error, not a wrap.** `Ctr` refuses a call that would need more than `2^counter_bits` blocks
  (SP 800-38A section 6.5, appendix B.1: unique counters within a message need `n <= 2^m`). A protocol that wants the
  wrap has no such protocol in the inventory.
* **CCM accepts an empty message** although SP 800-38C section 6.2 step 1 says `Clen <= Tlen` is INVALID: RFC 3610 allows
  `l(m) = 0` and 66 Wycheproof cases (valid) have it. The tag length is the length of the caller's buffer.
* **CCM open decrypts first** (the MAC is over the plaintext) and puts the ciphertext back by applying the keystream again
  when the tag is wrong, so a failed open leaves the buffer as it was, as `Aead::open_detached` promises.
* **Key wrap refuses a plaintext of 8 octets**: RFC 3394 section 2 says `n >= 2` and SP 800-38F section 5.3.1 gives 2
  semiblocks as the minimum for KW. Wycheproof marks wrapping 8 octets "by one block encryption" `acceptable`; refused here.
* **CTS takes any IV for one block** (the addendum) where RFC 3962 section 5 says one block is ECB; the same for the zero
  IV of every vector in the RFC. Input under one block is an error: the caller pads (RFC 3962 leaves the padding open).
* **TKW (SP 800-38F section 7) and Triple DES key wrap are not built.** CMAC over Triple DES is.
* **No weak-key, parity or `2^20`-block check in `des`**: protocols use keys with no parity (RDP, NTLM) and a policy can
  restrict. `Policy::FIPS` lacks `Alg::Des` and `Alg::TripleDes`.
* **RC4 is built (round 12) without its algorithm text.** No source `primarysource` serves states the key schedule and the
  generator (RFC 6229 has vectors only; RFC 7465 and RFC 4757 cite Schneier; MS-NLMP, MS-RDPELE and MS-RDPBCGR cite `[MSDN-RC4]`).
  The code is `rdpkit`'s copy (D6), held to all 252 RFC 6229 blocks, 312 OpenSSL rows and MS-NLMP 4.2.2.4. See
  `docs/notes/round12-kdf-rc4.md`; the cache-timing caveat is in `docs/notes/constant-time.md`.

### Tests

| File | Tests | What |
|---|---|---|
| `tests/cipher.rs` | `blockcipher`, `ctr`, `cmac`, `ccm`, `keywrap`, `cts`, `des` (and the old `aes`, `cbc`, `gcm`, `chacha20poly1305`) | the vector sets of `docs/vectors.md` |
| `tests/wycheproof_modes.rs` | 4 | `aes_ccm`, `aes_cmac`, `aes_kwp`, `aes_wrap`, every case |
| `src/des.rs` | 9 unit tests | table shape, S-boxes (permutation rows, equal to the bitsliced tree), pack and unpack, KATs, batch equals single, key lengths, parity bits ignored, wiped on drop |
| `src/selftest.rs` | five new tests | `cmac_aes`, `ccm_encrypt`, `ccm_decrypt`, `kw_wrap`, `kw_unwrap`, each corrupted in every field |
| `tests/fips_mode.rs`, `src/selftest/fips_tests.rs` | 2 and additions | DES and Triple DES refused (keys made before the mode too); CMAC, CCM, key wrap, CTR and CTS work and run their self-tests first; the error state blocks them |
| `tests/noleak.rs` | rows | `Cmac`, `CmacStream`, `Ctr`, `Des`, `TripleDes` in the inventory, `Debug` and errors checked, wiped through `ct::Secret` |

### Mutations

Each was made in the tree and reverted; every one was caught (2026-12-18). The key wrap check on 7 of 8 octets of the
integrity value was caught only by the Wycheproof `aes_wrap` file, so `tests/cipher.rs` now flips every one of the 64 IV
bits. The tests that caught the others: the self-test corruption sweep and the first-use test (CMAC `K2`, `R_b`, CCM Adata
flag); `cmac`, `aes_cmac`, `ccm`, `aes_ccm` (tag octet, failed open); `ctr` (tail reuse, carry, wrap); `aes_kwp` (padding,
range); `cts` (swap); the DES unit tests and KATs (S-box, shift, key order, 3DES middle step); `cbc`, `cts`, `des`
(CBC decrypt chaining); the SP 800-20 KAT through the drop assertion (boxed wipe). The list: CMAC `K2` replaced by `K1`; `R_b` never applied; the last tag octet not compared (CMAC,
CCM); a failed CCM open leaving plaintext; the CCM Adata flag; KW integrity value checked on 7 of 8 octets; KWP padding
or length check removed; the CTR carry dropped; the CTR wrap check removed; CBC-CS3 not swapped and CBC-CS2 always
swapped; a changed S-box entry and a changed key-schedule shift in DES; DES decryption in encryption order; the middle
step of Triple DES encrypting; the wipe of a boxed secret removed; CBC decryption not chaining.
