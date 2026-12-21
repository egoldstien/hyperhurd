# Round 9 review: the round-8 and late round-7 code, read again without the authors' claims

Scope: `ecb cfb ofb xcbc ocb siv gcmsiv camellia aria seed kuznyechik magma mgm rc2 rc5 cast128 sbox des ctr ccm cmac keywrap
cts blockcipher scrypt argon2 sp80056c pkcs12 pbes kerberos ntlm rdpsec streamcipher crc32 pbkdf2 kbkdf tlsprf sshkdf ikeprf
cshake blake2 streebog` and `gcm`. Questions: (a) wipes, (b) secret-dependent branches and indices, (c) edge-case
correctness, (d) fips and policy gates, (e) doc claims.

## Findings (fixed, each with a test written first)

| # | Sev | Area | Finding | Spec | Test |
|---|---|---|---|---|---|
| 1 | low | (c) | `cfb::encrypt_in_place` and `decrypt_in_place` with `Segment::Bit` computed `buf.len() * 8` unchecked. On a 32-bit target a buffer of 512 MiB or more wraps the count, so fewer bits than the buffer holds were encrypted and `Ok` returned, the rest left in plaintext. Now `bit_len` uses `checked_mul` and returns `Error::TooLong`. | SP 800-38A section 6.3 (CFB1 takes every bit); no number from memory | `cfb::tests::the_bit_count_of_a_huge_buffer_does_not_wrap` (failed to compile before the helper existed; it asserts the refusal at `usize::MAX / 8 + 1`) |
| 2 | medium for NTLM sealing, low elsewhere | (b) | `crc32::update` indexed a 256-entry table by `crc ^ message octet`. `ntlm::mac_legacy` and `seal_legacy` run it over the sealed plaintext, so the cache line touched leaks the plaintext. The module doc said "not a secret-dependent computation", which is false for that caller. Now bit by bit with a mask (`0xedb88320 & 0u32.wrapping_sub(c & 1)`), no table. | RFC 1952 appendix 8 (same polynomial and conditioning); MS-NLMP 4.2.2.4 vector unchanged | `tests/crc32.rs::the_crc_has_no_table_indexed_by_the_message` (failed on the old source) and `equals_a_table_driven_reference` (the old algorithm, written in the test, over lengths 0 to 300 and four seeds) |
| 3 | low | (b) | `kerberos::nfold` ended with `loop { ... if carry == 0 { break } }`: the number of end-around carry passes depended on the input, which for `des3_string_to_key` is the password and salt. Now a fixed `CARRY_PASSES = 8` (a pass with no carry changes nothing; limbs widened to `u64`). | RFC 3961 section 5.1 | `tests/kerberos.rs::nfold_has_a_fixed_number_of_carry_passes_and_equals_the_looping_reference` (failed on the old source scan; the reference is the old loop, over all-0xff and carry-chain inputs of 11 lengths and 8 output sizes) |
| 4 | low | (a) | `blake2` `update` and `finish` did `let block = self.buf;` and compressed the copy. In keyed mode the buffer holds the key block, so an unwiped copy of the key sat on the stack. Now `&self.buf` is passed (disjoint field borrows). No test can observe a stack copy; the existing vectors (`tests/hash.rs`, keyed vectors) pass. Recorded as hardening, not as a test-backed fix. | RFC 7693 | none possible; behaviour unchanged |
| 5 | doc | (e) | `AesSivAead` doc cited RFC 5297 section 6 for "AD then nonce precede the plaintext in the S2V vector". Section 6 says only that multiple AD inputs are marshalled into one string and gives the K_LEN and limits; the nonce-last rule is section 3. Doc corrected; the empty-AD-is-still-one-component reading is now stated as a reading checked against Wycheproof `aead_aes_siv_cmac_test.json` (`tests/wycheproof_siv.rs`), not as RFC text. | RFC 5297 sections 3 and 6 (read via `rfc_read`) | doc only |
| 6 | doc | (e) | `docs/notes/secret-flow.md` and `kdf-round8.md` said the CRC table is indexed by plaintext as a known limit. Updated to the new state. `secret-flow.md` file table: `cfb` 13 to 17 branch sites (the checked bit count and the segment test), `kerberos` 115 to 112. | | `tests/secret_flow.rs` |

## Suspicions, not fixed

* `pbes::pbmac1_pkcs12` allocates `vec![0u8; params.key_length]` from the encoded `keyLength` before PBKDF2's own limits
  apply, and `iterations` is likewise attacker-chosen in an untrusted PKCS#12 file. There is no `_under_policy` form of
  `pbmac1_pkcs12` or `pkcs12::mac` (only `pbes2_key_under_policy` and `pkcs12::derive_under_policy`). The design leaves
  caps to policy; the gap is that a caller of the PKCS#12 MAC path has no policy hook. Recommend a cap or a policy
  variant. Not changed: an owner decision.
* `ntlm::ntowf_v2` upper-cases the user name with Rust `str::to_uppercase` (full Unicode case mapping, `ß` becomes `SS`).
  MS-NLMP says "Uppercase" without a table; Windows maps per UTF-16 code unit. Names with such characters may derive a
  different key from a server. Unverified against a real server.
* `streebog::finish`: the locals `hb`, `n`, `sigma` are not all wiped (`block` and `m` are). They hold hash state of
  the message, which is secret only when Streebog keys an HMAC; not confirmed as a leak.
* `gcm::GcmWith::open_detached` takes `mode_gate(true)` although GCM uses only the forward cipher. Conservative, not a
  bug (a fips-mode refusal that a decrypt-only gate would not give for a cipher that forbids decrypt).
* `scrypt` `Integerify` and Argon2d / the second half of Argon2id index memory by secret-dependent values by design
  (already stated in round 8).
* CAST-128 and RC5 use `rotate_left` by a data-dependent amount (already documented in `constant-time.md`).

## What was checked, area by area

* (a) wipes: read every `Secret`, `Buf`, `Batch` use and each early-return path in `ocb siv gcmsiv gcm mgm ccm cfb ofb
  ecb ctr xcbc cts keywrap cmac scrypt argon2 pbkdf2 kbkdf tlsprf sshkdf ikeprf sp80056c pkcs12 pbes kerberos ntlm rdpsec
  streebog blake2 cshake rc2 rc5 cast128`. Open on failure: tag mismatch wipes the working buffer in `ocb`, `siv`,
  `gcmsiv`, `mgm`, `ccm`, `gcm` (plaintext not left behind). Only finding: #4, and the three suspicions above. Not read in
  full: the key schedules of `camellia`, `aria`, `seed`, `des`, `kuznyechik`, `magma` (constructors and wipes only).
* (b) branches and indices: S-box users go through `sbox::lookup8` / `lookup32` / `lookup_small` (`camellia`, `cast128`,
  `seed`, `aria`, `kuznyechik`, `magma`); tag and key comparisons use `ct::eq` (`ocb`, `siv`, `gcmsiv`, `mgm`, `ccm`,
  `keywrap`, `kerberos`, `pkcs12`, `pbes`, `ntlm`). Findings #2 and #3.
* (c) edge cases: zero length, block boundaries and partial last blocks in CFB/OFB/CTR/CTS/KW/KWP/OCB/SIV/GCM-SIV/CCM
  (all lengths 0, 1, 15, 16, 17, 31, 32, 33, 255, 512, 513), counter wrap in CTR and GCM, OCB nonce and tag-bit
  formatting, GCM J0 for a non-96-bit IV, CCM `L` and tag lengths 4 to 16, KWP padding check, SIV with empty AD,
  PKCS#12 KDF `u`, `v` and `Ij` loops, scrypt and Argon2 parameter ranges (RFC 9106 section 3.1, RFC 7914), SP 800-108
  counter limits, MS-RDPBCGR 5.3.5.2 key derivation. Finding #1.
  * Differential run (scratch, not committed) against the `cryptography` 46.0.7 package, labelled oracle data: 1,170
    AEAD cases (AES-OCB3 with nonce lengths 12 to 15 and keys 16 and 32; AES-SIV 32, 48, 64; AES-GCM-SIV 16 and 32; AES-CCM
    nonce 7 to 13 and tag 4 to 16, key 16, 24, 32), five Argon2id parameter sets with a secret and associated data and
    segment lengths above the RFC vectors (m up to 8192, p up to 4), eight scrypt parameter sets, AES-KW and KWP at every
    length around 8, Camellia CFB128 and OFB at 0 to 100 octets, CAST-128 key lengths 5 to 16, SEED-CBC, 3DES-CBC.
    Every case matched.
  * 32-bit: `cargo test --target i686-pc-windows-msvc --all-features` over the lib and the tests for `ocb siv gcmsiv gcm ntlm
    kerberos rdpsec pbes pkcs12 sp80056c blockciphers cipher streebog crc32 scrypt argon2`: all passed. No wrap bug that
    the vectors reach; #1 needs 512 MiB.
* (d) gates: read the `Alg` enum and the FIPS profile of `policy.rs`, `mode_gate` in `blockcipher.rs` and its use in each
  mode file, and the `_under_policy` functions of `keywrap`, `cfb`, `ntlm`, `kerberos`, `pbes`, `pkcs12`. No inverted gate
  found. Gaps: no policy variant of `pbmac1_pkcs12` / `pkcs12::mac` (suspicion above). Not re-verified: that every `Alg`
  member is in or out of `CNSA2` as the tests in `tests/fips_mode.rs` claim (grepped only).
* (e) docs: checked the doc comments of the files above and `docs/notes/{kdf-round8,blockciphers-round8,secret-flow,
  constant-time}.md` against the code. Mismatches: #2 (CRC doc), #5 (RFC 5297 section), #6. Nothing else found in the
  parts read.

## Mutation check of the new tests

Run, then reverted:

* `bit_len`: `checked_mul` replaced by `wrapping_mul`: the unit test fails.
* `crc32`: polynomial `0xedb8_8320` changed to `0xedb8_8321`: `ms_nlmp_example`, `check_values_and_streaming` and
  `equals_a_table_driven_reference` fail. The source scan failed on the old table source before the fix.
* `nfold`: `CARRY_PASSES = 1`: the reference comparison fails. The scan for `loop {` failed on the old source before the fix.

## Slow under Miri

None added. The CRC is eight iterations per byte, about 8 times the table cost; the NTLM tests are small.
