# AEAD and block-cipher primitives: obligations, sources, tests

Branch `aead`. Modules: `src/aes.rs`, `src/cbc.rs`, `src/gcm.rs`, `src/chacha.rs`, `src/aead.rs`, plus the shared
`src/ctutil.rs` (constant-time compare, best-effort wipe) and a minimal `src/error.rs` (created here because none
existed on this branch; the spine owns the final one). `src/lib.rs` is `#![no_std]` with `extern crate alloc;` and
the module lines. No dependency of any kind, no `unsafe`.

Unit tests are in the modules; published-vector and tamper tests are in `tests/aes.rs`, `tests/gcm.rs`, `tests/chacha.rs` and
`tests/aead.rs`.

## Sources read, with the tool's `cite:` line

RFC tools (`rfc_info`, `rfc_read`, `rfc_cite`) worked. Status confirmed with `rfc_info`: RFC 8439 INFORMATIONAL,
current (obsoletes RFC 7539); RFC 5116 PROPOSED STANDARD, current; RFC 5246 **OBSOLETE**, obsoleted by RFC 8446 and
RFC 9846 (the `rfc_cite` warning says to cite those instead; RFC 5246 section 6.2.3.2 is cited here because it is the
TLS 1.2 text the padding helper implements; RFC 9846 and RFC 8446 were not read, so
**unverified** whether either repeats the padding rule).

- RFC 8439 §2.1.1 "Test Vector for the ChaCha Quarter Round" — ChaCha20 and Poly1305 for IETF Protocols (2018-06, INFORMATIONAL, current), span sha256:5955e4c254c7ea2e
- RFC 8439 §2.2.1 "Test Vector for the Quarter Round on the ChaCha State" (same document), span sha256:7cd7bbfdc7bf61b1
- RFC 8439 §2.3.2 "Test Vector for the ChaCha20 Block Function", span sha256:c95203b88e4fa90e
- RFC 8439 §2.4.2 "Example and Test Vector for the ChaCha20 Cipher", span sha256:558e66eede964f61
- RFC 8439 §2.5.2 "Poly1305 Example and Test Vector", span sha256:f6d1065506ca8169. The tool flags **1 verified erratum on this
  section**; `rfc_errata` failed on the server ("cannot import name 'errata'"), so the erratum was **not read**. The test
  uses only the key, the message and the final tag from this section, and the code reproduces that tag; the erratum
  is presumed to concern an intermediate value. Unverified.
- RFC 8439 §2.6.2 "Poly1305 Key Generation Test Vector", span sha256:fc5b36cac4008a9d
- RFC 8439 §2.8 "AEAD Construction", span sha256:ec92aa9cec05b2de (construction, `P_MAX` 274,877,906,880, `A_MAX` 2^64-1, N = 12)
- RFC 8439 §2.8.2 "Example and Test Vector for AEAD_CHACHA20_POLY1305", span sha256:7e38d6e812e3b78a
- RFC 8439 §A.1 "The ChaCha20 Block Functions", span sha256:61c1839c41e6050e (vectors 1-5)
- RFC 8439 §A.3 "Poly1305 Message Authentication Code", span sha256:fc796d4e69687ea1 (vectors 1-11)
- RFC 8439 §A.4 "Poly1305 Key Generation Using ChaCha20", span sha256:b86e9d52471b3c59 (vectors 1-3)
- RFC 8439 §A.5 "ChaCha20-Poly1305 AEAD Decryption", span sha256:57c27b27eee1f486
- RFC 5116 §5.1 "AEAD_AES_128_GCM" — An Interface and Algorithms for Authenticated Encryption (2008-01, PROPOSED STANDARD, current), span sha256:296c3782e3e51afb
- RFC 5116 §5.2 "AEAD_AES_256_GCM" (same document), span sha256:608d8ac00fe9026f
- RFC 5246 §6.2.3.2 "CBC Block Cipher" — The Transport Layer Security (TLS) Protocol Version 1.2 (2008-08, PROPOSED STANDARD, OBSOLETE by RFC8446, RFC9846), span sha256:0e803fb57bdc89f1

NIST: the `nist_*` tools (`nist_info`, `nist_search`, `nist_cite`) all returned "Error executing tool" in this session, so
**no `cite:` line exists for them**. Per `AGENTS.md` item 2 the pinned text was read directly from
`D:\reference\nist\corpus\`:

- `fips197.txt`: FIPS 197, "Published November 26, 2001; Updated May 9, 2023". Read: §4.1 ({57} xor {83} = {d4}), §4.2
  (GF multiplication example {57}•{13} = {fe}; **{57}•{83} = {c1} is not in this edition**, it is from the 2001 text and
  only cross-checked by the unit test), §5.1.1 Table 4 (the S-box; embedded in `aes::tests::sbox_matches_fips_197_table_4`), Appendix B
- `fips197.txt`: FIPS 197, "Published November 26, 2001; Updated May 9, 2023". Read: §3.4 (state layout, Eq. 3.6-3.7), §4.2 (GF
  multiplication example {57}•{13} = {fe}, Eq. 4.7; **the {57}•{83} = {c1} example is not in this edition's text**, see
  `docs/notes/nist-b.md`), §5.1.1 Table 4 (the S-box; embedded in `aes::tests::sbox_matches_fips_197_table_4`), Appendix B
  (cipher example). **Appendix C of this edition holds no vectors** (it points to a NIST website; the 2001 vectors were
  removed), so the 2001 Appendix C vectors used in `aes_fips197_appendix_c_2001_edition_unverified_source` are not read
  from the pinned text. They are cross-checked against OpenSSL through Python (key 00..0f/00..17/00..1f, plaintext
  0011..ff). Unverified source.
- `sp800-38a.txt`: SP 800-38A, 2001 Edition. Read F.1.1-F.1.6 (ECB) and F.2.1-F.2.6 (CBC), all key sizes.
- `sp800-38d.txt`: SP 800-38D, November 2007. Read §5.2.1.1 (input limits: len(P) <= 2^39-256 bits, len(A) <= 2^64-1,
  1 <= len(IV) <= 2^64-1; recommendation to restrict IVs to 96 bits), §5.2.1.2 (tag lengths), §5.2.2 (decryption outputs P or FAIL; the
  steps are in §7.2, steps 1-8, with the tag verified before decryption permitted). Re-read through `nist_read` with
  cite lines on 2026-12-04, see `docs/notes/nist-b.md`. SP 800-38D contains **no test vectors**.
  The spec has no "all-zero" rejection rule for this profile (the coordinator's wording suggested one): the only
  failure is FAIL on tag mismatch.
- GCM test cases 1-4 and 13-16 (McGrew and Viega, "The Galois/Counter Mode of Operation", appendix B): that document is
  **not in the corpus**; RFC 5116 §5.1 only points at it. Inputs were typed from memory; outputs were produced and
  cross-checked with OpenSSL via Python (`cryptography` 46.0.7, scratch outside the repo). Test cases 5 and 6 (64-bit
  and 480-bit IVs) are out of this 96-bit profile and are tested only as rejected. **Unverified source.**
- RFC 5116 has no test vectors of its own and no appendix of vectors; the coordinator's "RFC 5116 appendix" item is
  covered by the §5.1/§5.2 parameters (`K_LEN`, `N_MIN`=`N_MAX`=12, tag 16) and the P_MAX discussion below.
- RFC 8439 Appendix A.2 (ChaCha20 encryption vectors 1-3) was **not read**; the 2.4.2 multi-block vector and the
  A.1 keystreams cover the same function. Unverified coverage.
- Limit difference noted: RFC 5116 §5.1 states `P_MAX` = 2^36 - 31; SP 800-38D gives 2^39 - 256 bits = 2^36 - 32 bytes.
  The code applies the NIST value (the tighter). `rfc_grep` hit: RFC5116§5.1¶3 L768.

## Side-channel stance per primitive

| Primitive | Stance |
|---|---|
| AES (`aes.rs`) | `Backend::BitslicedConstantTime`: four blocks as eight `u64` bit planes; the S-box is computed as x^254 in GF(2^8) (four bitsliced multiplications, constant-matrix squarings) plus the FIPS 197 affine map; ShiftRows and MixColumns are masks, shifts and XORs. No table, no secret-indexed address, no secret branch (branches are on public loop counters, the round count and constant matrices only). The key schedule uses the same S-box. A single block uses one of four lanes (4x cost); `encrypt_blocks`/`decrypt_blocks` fill the lanes. Compiler preservation of the shape is not guaranteed from safe Rust and is not measured. Measured: AES-128-GCM seal of 16 KiB, release build, 2.2 MB/s before, 53.5 MB/s after (std-only micro benchmark kept outside the repository). |
| CBC (`cbc.rs`) | Chaining is data-independent. `check_tls12_padding` scans a fixed 255 positions with masks (no branch on a padding byte or the claimed length; only the public record length bounds the scan). It does **not** fix Lucky13 (the HMAC length depends on the padding): the caller must compute the MAC over data-independent input and fold padding validity into the MAC verdict before one `bad_record_mac`. Documented in the module header. |
| GCM (`gcm.rs`) | AES as above, four counter blocks per pass; GHASH is a constant-time GF(2^128) multiply from 64-bit carry-less products (integer multiplications over operands masked to every fourth bit, Karatsuba, bit reversal for the high half, fixed shift-and-xor reduction; the `BearSSL` `ghash_ctmul64` technique). No H-indexed table, no branch. It assumes the CPU's 64-bit multiplier is operand-independent in time (true of current x86-64 and AArch64 cores; not guaranteed by Rust). Tag compare via `ct::eq`. Tag is verified before any decryption; on failure the buffer is untouched. Nonce uniqueness is the caller's. |
| ChaCha20/Poly1305 (`chacha.rs`) | ChaCha20: 32-bit add/rotate/xor only. Poly1305: 26-bit limbs, u64 products, masked final reduction; no branch or index on secrets. Tag compare constant-time; tag verified before decryption. |
| Wiping | `ct::zeroize` is best effort (`fill(0)` plus `black_box`); without `unsafe` there is no volatile write. Keys, round keys and the Poly1305 state are wiped on drop. |
| Debug and errors | Types holding keys print `<redacted>`; `Error` holds only static strings. Authentication failure and bad tag length use the same `Invalid` error class. |

## Mutation checks (break once, watch fail, revert)

All caught: AES S-box affine constant; `InvMixColumns` coefficient; CBC chaining; padding-byte check removed; GHASH
reduction polynomial; GCM tag verification skipped; ChaCha rotation 7 to 8; Poly1305 `c*5` reduction; ChaCha-AEAD AAD
dropped from the MAC; `ct_eq` ignoring the last byte.

Backend change (bitsliced AES, carry-less GHASH), each caught by `tests/aes_speed.rs`, `tests/aes.rs`, `tests/gcm.rs`
or the unit tests: S-box affine constant; plane `xtime` term; `InvMixColumns` pre-step removed; ShiftRows row-2 mask;
inversion chain exponent; bit-matrix transpose mask; GHASH reduction shift; Karatsuba middle term; carry-less high
half shift; CTR counter increment; carry-less operand mask. Differential reference: `tests/aes_speed.rs` holds the
previous per-byte S-box and bit-serial GHASH as a slow reference (random keys, all three key sizes, lengths 0..=300).

## Not tested

- `Error::TooLong` for GCM plaintext above 2^36-32 bytes and AAD above 2^61-1: needs a slice of that size.
  The bound check is in `Gcm::check`. ChaCha20's counter-wrap `TooLong` is tested.
- Timing behaviour itself (no measurement harness).

## Items (paste as ROADMAP rows: `Status | Obligation | Anchor | Test`)

Status is `[ ]` for rows the coordinator should add as open until reviewed; the code and tests exist on branch `aead`.
Each item lists its dependencies by id. The two `[unverified-source]` rows depend on vectors that could not be read
from the pinned corpus.

| Id | Status | Obligation | Anchor | Test | Depends on |
|---|---|---|---|---|---|
| AE-01 | [ ] | AES S-box computed from GF(2^8) inverse plus affine map, equals the published table, and inverts | FIPS 197 §5.1.1, §4.2 | `aes::tests::sbox_matches_fips_197_table_4`, `aes::tests::sbox_is_a_permutation_and_inverts`, `aes::tests::gf_multiplication_worked_example` | none |
| AE-02 | [ ] | AES-128/192/256 key expansion and block encrypt/decrypt match the cipher example | FIPS 197 §5.2, Appendix B | `aes_fips197_appendix_b`, `aes_sp800_38a_f1_ecb` | AE-01 |
| AE-03 | [ ] | AES key lengths other than 16/24/32 are rejected | FIPS 197 §5.2 | `aes::tests::rejects_bad_key_lengths` | AE-02 |
| AE-04 | [unverified-source] | AES Appendix C (2001 edition) vectors for 128/192/256 | FIPS 197 (2001), Appendix C; not in the 2023 text | `aes_fips197_appendix_c_2001_edition_unverified_source` | AE-02 |
| AE-05 | [ ] | AES has no secret-indexed lookup or secret branch; the backend is named | `aes::BACKEND` | none possible without a timing harness; design review only | AE-01 |
| CB-01 | [ ] | CBC encrypt and decrypt in place over caller buffers, all key sizes | SP 800-38A §6.2, F.2.1-F.2.6 | `cbc_sp800_38a_f2` | AE-02 |
| CB-02 | [ ] | CBC rejects a length that is not a whole number of blocks and leaves the buffer untouched | SP 800-38A §6.2 | `cbc_rejects_partial_blocks_and_accepts_empty` | CB-01 |
| CB-03 | [ ] | TLS 1.2 CBC padding is written (every byte equals the length) and the minimum length is computed | RFC 5246 §6.2.3.2 | `tls12_padding_round_trip_every_length`, `tls12_padding_example_from_rfc_5246`, `tls12_padding_full_range_255`, `cbc::tests::min_padding_lengths` | CB-01 |
| CB-04 | [ ] | TLS 1.2 padding check rejects every single-byte corruption, out-of-range length and short records, treats invalid padding as zero length, and is branch-free over the padding bytes | RFC 5246 §6.2.3.2 | `tls12_padding_rejects_every_single_corruption`, `cbc::tests::lt_mask_basics` | CB-03 |
| CB-05 | [ ] | Lucky13 limitation documented; the record layer must compute a data-independent MAC and merge verdicts | RFC 5246 §6.2.3.2 (implementation note) | none (documentation obligation); record-layer item must test it | CB-04 |
| GC-01 | [unverified-source] | AES-GCM seal and open match the GCM specification cases 1-4, 13-16 (96-bit IV, 16-byte tag, with and without AAD, empty and block-multiple and partial lengths) | SP 800-38D §7.1, §7.2 (algorithms); vectors from the GCM specification, not in the corpus | `gcm_spec_cases_seal_and_open` | AE-02 |
| GC-02 | [ ] | GCM accepts only a 12-byte nonce and a 16-byte tag, 16/32-byte keys; the plaintext bound is 2^36-32 and AAD bound 2^61-1 | SP 800-38D §5.2.1.1 (limits, 96-bit IV recommendation), §5.2.1.2 (tag lengths); RFC 5116 §5.1, §5.2 | `gcm_rejects_non_96_bit_ivs_and_bad_lengths`; bound itself untested (see Not tested) | GC-01 |
| GC-03 | [ ] | GCM verifies the tag in constant time before decrypting; failure leaves the buffer as ciphertext | SP 800-38D §7.2 step 8 (§5.2.2 has no steps) | `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected` | GC-01, TR-01 |
| GC-04 | [ ] | GHASH multiply is the GF(2^128) product in GCM bit order, identity block 0x80..00 | SP 800-38D §6.3 (product), §6.4 (GHASH) | `gcm::tests::gf_mul_identity_and_zero` and every GC-01 vector | none |
| CC-01 | [ ] | ChaCha quarter round | RFC 8439 §2.1.1, §2.2.1 | `chacha_quarter_round_vectors` | none |
| CC-02 | [ ] | ChaCha20 block function, five appendix vectors | RFC 8439 §2.3.2, A.1 | `chacha20_block_2_3_2`, `chacha20_block_a1` | CC-01 |
| CC-03 | [ ] | ChaCha20 stream encryption over multiple blocks; counter wrap beyond 2^32-1 blocks refused | RFC 8439 §2.4.2 | `chacha20_encrypt_2_4_2`, `chacha20_counter_wrap_is_refused` | CC-02 |
| CC-04 | [ ] | Poly1305 matches the example, the eleven appendix vectors (including the reduction edge cases), and incremental updates at every split | RFC 8439 §2.5.2 (erratum unread), A.3 | `poly1305_2_5_2`, `poly1305_a3`, `poly1305_incremental_matches_one_shot` | none |
| CC-05 | [ ] | Poly1305 one-time key generation from ChaCha20 block 0 | RFC 8439 §2.6.2, A.4 | `poly1305_key_generation` | CC-02 |
| CC-06 | [ ] | AEAD_CHACHA20_POLY1305 seal matches the example (AAD, padding, length block) | RFC 8439 §2.8, §2.8.2 | `chacha20_poly1305_2_8_2` | CC-03, CC-04, CC-05 |
| CC-07 | [ ] | AEAD_CHACHA20_POLY1305 open verifies a received tag, then decrypts | RFC 8439 §A.5 | `chacha20_poly1305_a5_decrypt` | CC-06 |
| CC-08 | [ ] | ChaCha20-Poly1305 requires a 32-byte key, 12-byte nonce, 16-byte tag; `P_MAX` 274,877,906,880 | RFC 8439 §2.8 | `chacha20_poly1305_length_and_key_checks` | CC-06 |
| TR-01 | [ ] | `Aead` trait: seal/open in place, detached and appended-tag forms, `key_len`/`nonce_len`/`tag_len`, implemented for AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305; short buffer is `Truncated` | RFC 5116 §2 (interface shape), §5.1, §5.2 | `aead_parameters`, `aead_round_trip_at_block_boundaries_and_empty` | GC-01, CC-06 |
| TR-02 | [ ] | Every single-bit flip in ciphertext, tag, AAD, and nonce, and a truncated or extended AAD, is rejected; empty plaintext is authenticated | RFC 5116 §2.2; SP 800-38D §5.2.2 | `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected`, `aead_empty_plaintext_is_authenticated` | TR-01 |
| TR-03 | [ ] | No key material in `Debug`, no secret in `Error` | project invariant 5 | `debug_never_prints_key_material`, `errors_carry_no_secret`, `aes_debug_does_not_show_key` | TR-01 |
| TR-04 | [ ] | Keys and Poly1305 state are wiped on drop (best effort) and the limitation is stated | `ct::zeroize` | `ctutil::tests::wipe_zeroes` (the wipe function only; drop-time wiping is not observable from safe Rust) | none |
