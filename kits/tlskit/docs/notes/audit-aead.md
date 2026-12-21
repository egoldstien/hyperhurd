# Mutation audit of `aes`, `cbc`, `gcm`, `chacha`, `aead`

Branch `audit-aead`, base `main` at `6c5e5c5`. New tests: `tests/audit_aead.rs` (33 tests). No source file was changed,
no bug was found. No protocol source was read for this audit: the reference implementations in the test file restate
the algorithms of SP 800-38D (GHASH, GCTR, `J0`), RFC 8439 sections 2.5 and 2.8 and RFC 5246 section 6.2.3.2 that
`docs/notes/aead.md` already cites; nothing new is claimed about a wire format.

## Method

271 single-edit mutants were applied one at a time to `src/aes.rs`, `src/cbc.rs`, `src/gcm.rs`, `src/chacha.rs` and
`src/aead.rs` (operators, constants, loop bounds, length checks, counter handling, padding masks, tag checks, nonce
and tag length checks, AAD and length-block encoding, limb shifts and masks in Poly1305). After each edit the
suites `--lib`, `aes`, `gcm`, `chacha` and `aead` were run with `cargo test --no-fail-fast`; a failing run is a kill,
a passing run a survivor, a compile error would be discarded (there were none). Survivors were then re-run against
`tests/audit_aead.rs` alone. Every edit was reverted after its run (the tree was clean at the end, `git diff src` is
empty). The mutant list and the runner are scratch files kept outside the repository.

Result: 243 killed by the existing suites; 28 survived them; 17 of those are killed by `tests/audit_aead.rs`; 6 are
equivalent mutants (one of them the deliberate no-op sanity mutant `chb16`); 5 are not killed, with the reason given
below.

## Extra obligations of the brief and the test that carries each

| Obligation | Test |
|---|---|
| GCM, lengths 0, 1, 15, 16, 17, 31, 32, 33 (and 47..200) crossed with AAD lengths of the same set, both key sizes, against an independent GHASH/GCTR | `gcm_matches_reference_at_every_boundary_length_and_aad_length` |
| GCM counter carrying out of the low octet and out of the low 16 bits | `gcm_counter_carries_out_of_the_low_octet`, `gcm_counter_carries_out_of_the_low_sixteen_bits` |
| GCM `J0` (counter 1) only masks the tag, data starts at counter 2 | `gcm_tag_mask_uses_counter_one_and_data_uses_counter_two` |
| AAD and ciphertext lengths are not interchangeable in the length block | `gcm_aad_and_ciphertext_are_not_interchangeable` |
| ChaCha20 across the 64-octet block (63, 64, 65, 127, 128, 129, 191..257) and counters 0, 1, 2, 255, 256, 65535, 2^24, near 2^32 | `chacha20_xor_matches_per_block_reference_at_every_boundary` |
| ChaCha20 counter window, exact boundaries | `chacha20_counter_window_is_exact` |
| ChaCha20 block depends on every key octet, nonce octet and counter bit | `chacha20_block_counter_nonce_and_key_positions` |
| Poly1305 across the 16-octet block, against a `bignum` reference, with all-ones and zero messages and extreme keys | `poly1305_matches_bignum_reference_on_every_length_up_to_80`, `poly1305_final_reduction_edge_cases` |
| Poly1305 buffering: every one-cut and two-cut split, octet by octet | `poly1305_incremental_at_every_split_point` |
| ChaCha20-Poly1305 AEAD, plaintext crossing 64 and 16, AAD longer than a block, against a spelled-out RFC 8439 section 2.8 | `chacha_aead_matches_reference_at_every_boundary_length_and_aad_length`, `poly1305_key_gen_is_the_first_half_of_block_zero` |
| All AEADs: wrong nonce and tag lengths 0..=24 / 0..=32 on seal and open, buffers untouched | `aead_rejects_every_wrong_nonce_and_tag_length_on_seal_and_open` |
| All AEADs: whole-buffer forms at the tag boundary (shorter than a tag, exactly a tag, one longer or shorter) | `aead_seal_and_open_whole_buffer_forms_at_the_tag_boundary` |
| All AEADs: failed open leaves the ciphertext; every bit of every tag octet is compared | `aead_open_failure_leaves_ciphertext_untouched_for_every_length`, `every_tag_octet_is_compared` |
| CBC against chained single-block encryption, 0..=9 blocks, 128/192/256-bit keys; decrypt chaining and IV use | `cbc_matches_chained_ecb_reference_for_every_key_size_and_block_count`, `cbc_decrypt_uses_previous_ciphertext_and_the_iv_for_the_first_block` |
| CBC refuses every length 0..=80 that is not a multiple of 16 and leaves the buffer | `cbc_refuses_every_length_that_is_not_a_block_multiple` |
| TLS padding, every padding length 0..=255, MAC lengths 0, 1, 20, 32, 48: accepted, `padding_len`, `content_len`, every padding octet and the length octet corrupted in turn | `tls12_padding_check_every_padding_length_0_to_255` |
| TLS padding, every bit of every octet; two equal corruptions; octets before the padding ignored; range against the MAC; short and degenerate records; `content_len` boundaries | `tls12_padding_check_every_bit_of_every_padding_octet`, `tls12_padding_check_two_equal_corruptions_do_not_cancel`, `tls12_padding_check_ignores_octets_before_the_padding`, `tls12_padding_check_range_boundary_against_the_mac`, `tls12_padding_check_short_and_degenerate_records`, `tls12_padding_content_len_boundaries` |
| TLS padding writer for every tail length 1..=256 and refusal outside; minimal padding for every length; write, CBC round trip and check for every padding length a record can carry | `tls12_write_padding_every_length_and_its_bounds`, `tls12_min_padding_len_is_minimal_and_aligns_for_every_input`, `tls12_padding_round_trip_through_cbc_for_every_padding_length` |
| AES key sizes, `key_len`, every key and block octet matters | `aes_every_key_size_round_trips_and_key_len_reports_the_key`, `aes_every_key_octet_and_every_block_octet_matters` |
| Limits pinned to the figures of their sources | `documented_length_limits_have_the_specified_values` |

## Survivors that are not killed

- `aes38`, `cbc18`, `cbc33`, `cha66`, `gcm44`: equivalent, reasons in the table. `gcm44` (`ctr + 1` for
  `wrapping_add(1)`) differs only on the increment after the final block of a maximum-length message, which no test
  can reach; the code as written is the safe one.
- `gcm21` and `gcm22` (`>=` for `>` at `MAX_PLAINTEXT_LEN` and `MAX_AAD_LEN`) and `chb07` (the same for ChaCha) need a
  buffer of exactly the limit (64 GiB, 2^61 octets, 256 GiB). The constants are pinned by
  `documented_length_limits_have_the_specified_values` (this kills `gcm23` and `chb08`); the comparison itself is
  not exercised. Owner decision if wanted: make the bound check a small pure function over a `u64` length and test
  that, which would need a source change in a file another agent is rewriting.
- `gcm31` (a 24-bit instead of a 32-bit counter) differs only from block 2^24 on, a 256 MiB message through a
  bit-serial GHASH and a computed S-box: hours of CPU. The 8-bit and 16-bit variants are killed.
- `cha75`: removes the second carry in the final reduction of Poly1305 (`h0 += c*5` followed by one more carry
  into `h1`). It differs only when the accumulator is `2^130 + h0` with `h0` in the top five values of 26 bits, a
  state that needs `h1 = 2^26` (reachable only through the wrap in `block`, which leaves `h0 < 5*c`) and
  `h2 = h3 = h4 = 2^26 - 1`. No input was found, the search space for the accumulator is about 2^100; the
  `poly1305_final_reduction_edge_cases` sweep (all-ones blocks, clamped `r` of 1..0xff, `s` near the top) does not
  reach it. A vector for it would have to come from the poly1305-donna test suite, which is not in a source this
  project may cite. Left open, not claimed covered.

## Mutant table

Mutants `aes*` are in `src/aes.rs`, `cbc*` in `src/cbc.rs`, `gcm*` in `src/gcm.rs`, `aead*` in `src/aead.rs`,
`cha*` and `chb*` in `src/chacha.rs`. "killed" names the first tests whose failure the run reported
(existing suites, `--lib` unit tests included); "survived the existing suites" names the tests of
`tests/audit_aead.rs` that fail.

| Id | File | Edit | Result | Killed by |
|---|---|---|---|---|
| aes01 | aes | `(0x1b & 0u8` -> `(0x1a & 0u8` | killed | `aes::tests::gf_multiplication_worked_example`, `aes::tests::sbox_is_a_permutation_and_inverts` (+7) |
| aes02 | aes | `(x << 1) ^ (0x1b` -> `(x << 2) ^ (0x1b` | killed | `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected`, `aes::tests::gf_multiplication_worked_example` (+5) |
| aes03 | aes | `(x >> 7))` -> `(x >> 6))` | killed | `aes::tests::gf_multiplication_worked_example`, `aes::tests::sbox_is_a_permutation_and_inverts` (+7) |
| aes04 | aes | `while i < 8 {` -> `while i < 7 {` | killed | `aes::tests::gf_multiplication_worked_example`, `aes::tests::sbox_is_a_permutation_and_inverts` (+7) |
| aes05 | aes | `r ^= a & 0u8` -> `r \|= a & 0u8` | killed | `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected`, `aes::tests::gf_multiplication_worked_example` (+5) |
| aes06 | aes | `b >>= 1;` -> `b >>= 2;` | killed | `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected`, `aes::tests::gf_multiplication_worked_example` (+5) |
| aes07 | aes | `while i < 6 {` -> `while i < 5 {` | killed | `aes::tests::sbox_is_a_permutation_and_inverts`, `aes::tests::sbox_matches_fips_197_table_4` (+6) |
| aes08 | aes | `r = gmul(r, s);` -> `r = gmul(r, x2);` | killed | `aes::tests::sbox_is_a_permutation_and_inverts`, `aes::tests::sbox_matches_fips_197_table_4` (+6) |
| aes09 | aes | `^ i.rotate_left(4) ^ 0x63` -> `^ 0x63` | killed | `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected`, `aes::tests::sbox_is_a_permutation_and_inverts` (+6) |
| aes10 | aes | `i.rotate_left(4) ^ 0x63` -> `i.rotate_left(4) ^ 0x62` | killed | `aes::tests::sbox_is_a_permutation_and_inverts`, `aes::tests::sbox_matches_fips_197_table_4` (+6) |
| aes11 | aes | `i.rotate_left(1) ^ i.rotate_left(2) ^ i.rotate_left(3)` -> `i.rotate_left(1) ^ i.rotate_left(2) ^ i.rotate_left(2)` | killed | `aes::tests::sbox_is_a_permutation_and_inverts`, `aes::tests::sbox_matches_fips_197_table_4` (+6) |
| aes12 | aes | `^ 0x05)` -> `^ 0x04)` | killed | `aes::tests::sbox_is_a_permutation_and_inverts`, `aes::tests::sbox_matches_fips_197_table_4` (+4) |
| aes13 | aes | `s.rotate_left(6) ^ 0x05` -> `s.rotate_left(5) ^ 0x05` | killed | `aes::tests::sbox_is_a_permutation_and_inverts`, `aes::tests::sbox_matches_fips_197_table_4` (+4) |
| aes14 | aes | `s.rotate_left(1) ^ s.rotate_left(3)` -> `s.rotate_left(1) ^ s.rotate_left(2)` | killed | `aes::tests::sbox_is_a_permutation_and_inverts`, `aes::tests::sbox_matches_fips_197_table_4` (+4) |
| aes15 | aes | `s[r + 4 * c] = t[r + 4 * ((c + r) % 4)];` -> `s[r + 4 * c] = t[r + 4 * ((c + r + 1) % 4)];` | killed | `aes_fips197_appendix_b`, `aes_fips197_appendix_c_2001_edition_unverified_source` (+3) |
| aes16 | aes | `s[r + 4 * ((c + r) % 4)] = t[r + 4 * c];` -> `s[r + 4 * ((c + r + 1) % 4)] = t[r + 4 * c];` | killed | `aes_fips197_appendix_b`, `aes_fips197_appendix_c_2001_edition_unverified_source` (+2) |
| aes17 | aes | `col[0] = xtime(a0) ^ (xtime(a1) ^ a1) ^ a2 ^ a3;` -> `col[0] = xtime(a0) ^ (xtime(a1) ^ a1) ^ a2;` | killed | `aes_fips197_appendix_b`, `aes_fips197_appendix_c_2001_edition_unverified_source` (+3) |
| aes18 | aes | `col[1] = a0 ^ xtime(a1) ^ (xtime(a2) ^ a2) ^ a3;` -> `col[1] = a0 ^ xtime(a1) ^ (xtime(a2) ^ a2);` | killed | `aes_fips197_appendix_b`, `aes_fips197_appendix_c_2001_edition_unverified_source` (+3) |
| aes19 | aes | `col[2] = a0 ^ a1 ^ xtime(a2) ^ (xtime(a3) ^ a3);` -> `col[2] = a0 ^ a1 ^ xtime(a2) ^ xtime(a3);` | killed | `aes_fips197_appendix_b`, `aes_fips197_appendix_c_2001_edition_unverified_source` (+3) |
| aes20 | aes | `col[3] = (xtime(a0) ^ a0) ^ a1 ^ a2 ^ xtime(a3);` -> `col[3] = (xtime(a0) ^ a0) ^ a1 ^ xtime(a3);` | killed | `aes_fips197_appendix_b`, `aes_fips197_appendix_c_2001_edition_unverified_source` (+3) |
| aes21 | aes | `(x8 ^ a, x8 ^ x2 ^ a, x8 ^ x4 ^ a, x8 ^ x4 ^ x2)` -> `(x8, x8 ^ x2 ^ a, x8 ^ x4 ^ a, x8 ^ x4 ^ x2)` | killed | `aes_fips197_appendix_b`, `aes_fips197_appendix_c_2001_edition_unverified_source` (+2) |
| aes22 | aes | `(x8 ^ a, x8 ^ x2 ^ a, x8 ^ x4 ^ a, x8 ^ x4 ^ x2)` -> `(x8 ^ a, x8 ^ x2, x8 ^ x4 ^ a, x8 ^ x4 ^ x2)` | killed | `aes_fips197_appendix_b`, `aes_fips197_appendix_c_2001_edition_unverified_source` (+2) |
| aes23 | aes | `(x8 ^ a, x8 ^ x2 ^ a, x8 ^ x4 ^ a, x8 ^ x4 ^ x2)` -> `(x8 ^ a, x8 ^ x2 ^ a, x8 ^ x4, x8 ^ x4 ^ x2)` | killed | `aes_fips197_appendix_b`, `aes_fips197_appendix_c_2001_edition_unverified_source` (+2) |
| aes24 | aes | `(x8 ^ a, x8 ^ x2 ^ a, x8 ^ x4 ^ a, x8 ^ x4 ^ x2)` -> `(x8 ^ a, x8 ^ x2 ^ a, x8 ^ x4 ^ a, x8 ^ x4)` | killed | `aes_fips197_appendix_b`, `aes_fips197_appendix_c_2001_edition_unverified_source` (+2) |
| aes25 | aes | `col[0] = n0.3 ^ n1.1 ^ n2.2 ^ n3.0;` -> `col[0] = n0.3 ^ n1.1 ^ n2.2 ^ n3.1;` | killed | `aes_fips197_appendix_b`, `aes_fips197_appendix_c_2001_edition_unverified_source` (+2) |
| aes26 | aes | `col[1] = n0.0 ^ n1.3 ^ n2.1 ^ n3.2;` -> `col[1] = n0.0 ^ n1.3 ^ n2.1 ^ n3.1;` | killed | `aes_fips197_appendix_b`, `aes_fips197_appendix_c_2001_edition_unverified_source` (+2) |
| aes27 | aes | `col[2] = n0.2 ^ n1.0 ^ n2.3 ^ n3.1;` -> `col[2] = n0.2 ^ n1.0 ^ n2.3 ^ n3.0;` | killed | `aes_fips197_appendix_b`, `aes_fips197_appendix_c_2001_edition_unverified_source` (+2) |
| aes28 | aes | `col[3] = n0.1 ^ n1.2 ^ n2.0 ^ n3.3;` -> `col[3] = n0.1 ^ n1.2 ^ n2.0 ^ n3.2;` | killed | `aes_fips197_appendix_b`, `aes_fips197_appendix_c_2001_edition_unverified_source` (+2) |
| aes29 | aes | `16 => 4,` -> `16 => 5,` | killed | `aes_fips197_appendix_b`, `aes_fips197_appendix_c_2001_edition_unverified_source` (+3) |
| aes30 | aes | `24 => 6,` -> `24 => 7,` | killed | `aes_fips197_appendix_c_2001_edition_unverified_source`, `aes_sp800_38a_f1_ecb` (+1) |
| aes31 | aes | `32 => 8,` -> `32 => 7,` | killed | `aes_fips197_appendix_c_2001_edition_unverified_source`, `aes_sp800_38a_f1_ecb` (+2) |
| aes32 | aes | `let rounds = nk + 6;` -> `let rounds = nk + 5;` | killed | `aes_fips197_appendix_b`, `aes_fips197_appendix_c_2001_edition_unverified_source` (+3) |
| aes33 | aes | `let words = 4 * (rounds + 1);` -> `let words = 4 * rounds;` | killed | `aes_fips197_appendix_b`, `aes_fips197_appendix_c_2001_edition_unverified_source` (+3) |
| aes34 | aes | `if i % nk == 0 {` -> `if i % nk == 1 {` | killed | `aes_fips197_appendix_b`, `aes_fips197_appendix_c_2001_edition_unverified_source` (+3) |
| aes35 | aes | `t.rotate_left(1);` -> `t.rotate_left(2);` | killed | `aes_fips197_appendix_b`, `aes_fips197_appendix_c_2001_edition_unverified_source` (+3) |
| aes36 | aes | `t[0] ^= rcon;` -> `t[1] ^= rcon;` | killed | `aes_fips197_appendix_b`, `aes_fips197_appendix_c_2001_edition_unverified_source` (+3) |
| aes37 | aes | `rcon = xtime(rcon);` -> `rcon = rcon;` | killed | `aes_fips197_appendix_b`, `aes_fips197_appendix_c_2001_edition_unverified_source` (+3) |
| aes38 | aes | `} else if nk > 6 && i % nk == 4 {` -> `} else if nk > 7 && i % nk == 4 {` | survives | equivalent: `nk` is only 4, 6 or 8, so `nk > 6` and `nk > 7` select the same keys |
| aes39 | aes | `} else if nk > 6 && i % nk == 4 {` -> `} else if nk > 5 && i % nk == 4 {` | killed | `aes_fips197_appendix_c_2001_edition_unverified_source`, `aes_sp800_38a_f1_ecb` (+1) |
| aes40 | aes | `} else if nk > 6 && i % nk == 4 {` -> `} else if nk > 6 && i % nk == 3 {` | killed | `aes_fips197_appendix_c_2001_edition_unverified_source`, `aes_sp800_38a_f1_ecb` (+2) |
| aes41 | aes | `let prev = w[i - nk];` -> `let prev = w[i - nk + 1];` | killed | `aes_fips197_appendix_b`, `aes_fips197_appendix_c_2001_edition_unverified_source` (+3) |
| aes42 | aes | `rk[4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);` -> `rk[4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c + 1]);` | killed | `aead_empty_plaintext_is_authenticated`, `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected` (+7) |
| aes43 | aes | `(self.rounds - 6) * 4` -> `(self.rounds - 6) * 3` | killed | `aes_fips197_appendix_c_2001_edition_unverified_source` |
| aes44 | aes | `for rk in &self.round_keys[1..self.rounds] {` -> `for rk in &self.round_keys[1..self.rounds - 1] {` | killed | `aes_fips197_appendix_b`, `aes_fips197_appendix_c_2001_edition_unverified_source` (+3) |
| aes45 | aes | `add_round_key(block, &self.round_keys[self.rounds]); } /// Decrypts` -> `add_round_key(block, &self.round_keys[self.rounds - 1]); } /// Decryp...` | killed | `aes_fips197_appendix_b`, `aes_fips197_appendix_c_2001_edition_unverified_source` (+3) |
| aes46 | aes | `add_round_key(block, &self.round_keys[0]); for rk` -> `add_round_key(block, &self.round_keys[1]); for rk` | killed | `aes_fips197_appendix_b`, `aes_fips197_appendix_c_2001_edition_unverified_source` (+3) |
| aes47 | aes | `for r in (1..self.rounds).rev() {` -> `for r in (2..self.rounds).rev() {` | killed | `aes_fips197_appendix_b`, `aes_fips197_appendix_c_2001_edition_unverified_source` (+2) |
| aes48 | aes | `add_round_key(block, &self.round_keys[r]); inv_mix_columns(block);` -> `add_round_key(block, &self.round_keys[r - 1]); inv_mix_columns(block);` | killed | `aes_fips197_appendix_b`, `aes_fips197_appendix_c_2001_edition_unverified_source` (+2) |
| aes49 | aes | `add_round_key(block, &self.round_keys[0]); } }` -> `add_round_key(block, &self.round_keys[1]); } }` | killed | `aes_fips197_appendix_b`, `aes_fips197_appendix_c_2001_edition_unverified_source` (+2) |
| aes50 | aes | `add_round_key(block, &self.round_keys[self.rounds]); for r in` -> `add_round_key(block, &self.round_keys[0]); for r in` | killed | `aes_fips197_appendix_b`, `aes_fips197_appendix_c_2001_edition_unverified_source` (+2) |
| cbc01 | cbc | `if buf.len() % BLOCK_LEN != 0 {` -> `if buf.len() % BLOCK_LEN == 0 {` | killed | `cbc_rejects_partial_blocks_and_accepts_empty`, `cbc_sp800_38a_f2` |
| cbc02 | cbc | `if buf.len() % BLOCK_LEN != 0 {` -> `if buf.len() % BLOCK_LEN == 0 {` | killed | `cbc_rejects_partial_blocks_and_accepts_empty`, `cbc_sp800_38a_f2` |
| cbc03 | cbc | `if buf.len() % BLOCK_LEN != 0 {` -> `if buf.len() % BLOCK_LEN > 1 {` | killed | `cbc_rejects_partial_blocks_and_accepts_empty` |
| cbc04 | cbc | `if buf.len() % BLOCK_LEN != 0 {` -> `if buf.len() % BLOCK_LEN > 1 {` | killed | `cbc_rejects_partial_blocks_and_accepts_empty` |
| cbc05 | cbc | `*b ^= p; } aes.encrypt_block` -> `*b \|= p; } aes.encrypt_block` | killed | `cbc_sp800_38a_f2` |
| cbc06 | cbc | `prev = block; } Ok(()) } /// CBC-decrypts` -> `prev = *iv; } Ok(()) } /// CBC-decrypts` | killed | `cbc_sp800_38a_f2` |
| cbc07 | cbc | `prev = cipher;` -> `prev = block;` | killed | `cbc_sp800_38a_f2` |
| cbc08 | cbc | `prev = cipher;` -> `prev = *iv;` | killed | `cbc_sp800_38a_f2` |
| cbc09 | cbc | `let mut prev = *iv; for chunk in buf.chunks_exact_mut(BLOCK_LEN) { le...` -> `let mut prev = [0u8; 16]; for chunk in buf.chunks_exact_mut(BLOCK_LEN...` | killed | `cbc_sp800_38a_f2` |
| cbc10 | cbc | `let mut prev = *iv; for chunk in buf.chunks_exact_mut(BLOCK_LEN) { le...` -> `let mut prev = [0u8; 16]; for chunk in buf.chunks_exact_mut(BLOCK_LEN...` | killed | `cbc_sp800_38a_f2` |
| cbc11 | cbc | `for (b, p) in block.iter_mut().zip(&prev) { *b ^= p; } chunk.copy_fro...` -> `chunk.copy_from_slice(&block); prev = cipher;` | killed | `cbc_sp800_38a_f2` |
| cbc12 | cbc | `let total = len_before_padding + 1;` -> `let total = len_before_padding;` | killed | `cbc::tests::min_padding_lengths`, `tls12_padding_example_from_rfc_5246` (+1) |
| cbc13 | cbc | `(block_len - total % block_len) % block_len` -> `block_len - total % block_len` | killed | `cbc::tests::min_padding_lengths` |
| cbc14 | cbc | `(block_len - total % block_len) % block_len` -> `(block_len - total % block_len) % (block_len + 1)` | killed | `cbc::tests::min_padding_lengths` |
| cbc15 | cbc | `!(1..=256).contains(&n)` -> `!(1..256).contains(&n)` | killed | `tls12_padding_full_range_255` |
| cbc16 | cbc | `!(1..=256).contains(&n)` -> `!(2..=256).contains(&n)` | survived the existing suites; killed by tests/audit_aead.rs | `tls12_padding_round_trip_through_cbc_for_every_padding_length`, `tls12_write_padding_every_length_and_its_bounds` |
| cbc17 | cbc | `!(1..=256).contains(&n)` -> `!(0..=256).contains(&n)` | killed | `tls12_padding_full_range_255` |
| cbc18 | cbc | `!(1..=256).contains(&n)` -> `!(1..=257).contains(&n)` | survives | equivalent: the upper bound is enforced twice; `u8::try_from(n - 1)` already refuses n = 257 with the same error |
| cbc19 | cbc | `u8::try_from(n - 1)` -> `u8::try_from(n)` | killed | `tls12_padding_full_range_255`, `tls12_padding_round_trip_every_length` |
| cbc20 | cbc | `tail.fill(value);` -> `tail[..n - 1].fill(value);` | killed | `tls12_padding_full_range_255`, `tls12_padding_round_trip_every_length` |
| cbc21 | cbc | `tail.fill(value);` -> `tail[1..].fill(value);` | killed | `tls12_padding_full_range_255`, `tls12_padding_round_trip_every_length` |
| cbc22 | cbc | `record_len .checked_sub(1 + self.padding_len)?` -> `record_len .checked_sub(self.padding_len)?` | killed | `tls12_padding_round_trip_every_length` |
| cbc23 | cbc | `.checked_sub(mac_len)` -> `.checked_sub(mac_len + 1)` | killed | `tls12_padding_round_trip_every_length` |
| cbc24 | cbc | `0usize.wrapping_sub(a.wrapping_sub(b) >> (usize::BITS - 1))` -> `0usize.wrapping_sub(a.wrapping_sub(b) >> (usize::BITS - 2))` | killed | `cbc::tests::lt_mask_basics`, `tls12_padding_example_from_rfc_5246` (+2) |
| cbc25 | cbc | `if n < mac_len.saturating_add(1) {` -> `if n <= mac_len.saturating_add(1) {` | survived the existing suites; killed by tests/audit_aead.rs | `tls12_padding_check_every_padding_length_0_to_255`, `tls12_padding_check_range_boundary_against_the_mac`, `tls12_padding_check_short_and_degenerate_records` |
| cbc26 | cbc | `if n < mac_len.saturating_add(1) {` -> `if n < mac_len {` | killed | `tls12_padding_rejects_every_single_corruption` |
| cbc27 | cbc | `let max_pad = n - 1 - mac_len;` -> `let max_pad = n - mac_len;` | survived the existing suites; killed by tests/audit_aead.rs | `tls12_padding_check_range_boundary_against_the_mac`, `tls12_padding_check_short_and_degenerate_records` |
| cbc28 | cbc | `let max_pad = n - 1 - mac_len;` -> `let max_pad = n - 2 - mac_len;` | killed | `tls12_padding_round_trip_every_length` |
| cbc29 | cbc | `let in_range = !lt_mask(max_pad, pad_len);` -> `let in_range = lt_mask(max_pad, pad_len);` | killed | `tls12_padding_example_from_rfc_5246`, `tls12_padding_full_range_255` (+2) |
| cbc30 | cbc | `let in_range = !lt_mask(max_pad, pad_len);` -> `let in_range = lt_mask(pad_len, max_pad);` | killed | `tls12_padding_round_trip_every_length` |
| cbc31 | cbc | `let in_range = !lt_mask(max_pad, pad_len);` -> `let in_range = usize::MAX;` | survived the existing suites; killed by tests/audit_aead.rs | `tls12_padding_check_range_boundary_against_the_mac`, `tls12_padding_check_short_and_degenerate_records` |
| cbc32 | cbc | `for i in 0..255usize {` -> `for i in 0..254usize {` | survived the existing suites; killed by tests/audit_aead.rs | `tls12_padding_check_every_bit_of_every_padding_octet`, `tls12_padding_check_every_padding_length_0_to_255` |
| cbc33 | cbc | `for i in 0..255usize {` -> `for i in 0..256usize {` | survives | equivalent: position 255 would be masked by `lt_mask(255, pad_len)`, and `pad_len` is at most 255, so the extra iteration adds nothing |
| cbc34 | cbc | `if i + 2 > n {` -> `if i + 2 >= n {` | survived the existing suites; killed by tests/audit_aead.rs | `tls12_padding_check_every_padding_length_0_to_255` |
| cbc35 | cbc | `if i + 2 > n {` -> `if i + 3 > n {` | survived the existing suites; killed by tests/audit_aead.rs | `tls12_padding_check_every_padding_length_0_to_255` |
| cbc36 | cbc | `let byte = plain[n - 2 - i];` -> `let byte = plain[n - 1 - i];` | killed | `tls12_padding_rejects_every_single_corruption` |
| cbc37 | cbc | `let in_pad = lt_mask(i, pad_len);` -> `let in_pad = lt_mask(i, pad_len + 1);` | killed | `tls12_padding_example_from_rfc_5246`, `tls12_padding_rejects_every_single_corruption` (+1) |
| cbc38 | cbc | `let in_pad = lt_mask(i, pad_len);` -> `let in_pad = lt_mask(i + 1, pad_len);` | killed | `tls12_padding_rejects_every_single_corruption` |
| cbc39 | cbc | `bad \|= in_pad8 & (byte ^ want);` -> `bad \|= in_pad8 & (byte \| want);` | killed | `tls12_padding_example_from_rfc_5246`, `tls12_padding_full_range_255` (+2) |
| cbc40 | cbc | `bad \|= in_pad8 & (byte ^ want);` -> `bad ^= in_pad8 & (byte ^ want);` | survived the existing suites; killed by tests/audit_aead.rs | `tls12_padding_check_every_padding_length_0_to_255`, `tls12_padding_check_two_equal_corruptions_do_not_cancel` |
| cbc41 | cbc | `bad \|= in_pad8 & (byte ^ want);` -> `bad = in_pad8 & (byte ^ want);` | killed | `tls12_padding_rejects_every_single_corruption` |
| cbc42 | cbc | `u8::try_from(in_pad & 0xff).unwrap_or(0)` -> `u8::try_from(in_pad & 0x7f).unwrap_or(0)` | survived the existing suites; killed by tests/audit_aead.rs | `tls12_padding_check_every_bit_of_every_padding_octet` |
| cbc43 | cbc | `let zero_mask = lt_mask(usize::from(bad), 1);` -> `let zero_mask = lt_mask(usize::from(bad), 2);` | killed | `tls12_padding_rejects_every_single_corruption` |
| cbc44 | cbc | `let ok = in_range & zero_mask;` -> `let ok = in_range \| zero_mask;` | killed | `tls12_padding_rejects_every_single_corruption` |
| cbc45 | cbc | `let ok = in_range & zero_mask;` -> `let ok = in_range;` | killed | `tls12_padding_rejects_every_single_corruption` |
| cbc46 | cbc | `let ok = in_range & zero_mask;` -> `let ok = zero_mask;` | survived the existing suites; killed by tests/audit_aead.rs | `tls12_padding_check_range_boundary_against_the_mac`, `tls12_padding_check_short_and_degenerate_records` |
| cbc47 | cbc | `padding_len: pad_len & ok,` -> `padding_len: pad_len,` | killed | `tls12_padding_rejects_every_single_corruption` |
| cbc48 | cbc | `valid: ok != 0,` -> `valid: ok == 0,` | killed | `tls12_padding_example_from_rfc_5246`, `tls12_padding_full_range_255` (+2) |
| cbc49 | cbc | `let pad_len = usize::from(plain[n - 1]);` -> `let pad_len = usize::from(plain[n - 1]) & 0x7f;` | killed | `tls12_padding_full_range_255` |
| gcm01 | gcm | `0xe1 << 120` -> `0xe0 << 120` | killed | `gcm_spec_cases_seal_and_open` |
| gcm02 | gcm | `for i in 0..128 {` -> `for i in 0..127 {` | killed | `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected`, `gcm_spec_cases_seal_and_open` |
| gcm03 | gcm | `(x >> (127 - i)) & 1` -> `(x >> i) & 1` | killed | `gcm::tests::gf_mul_identity_and_zero`, `gcm_spec_cases_seal_and_open` |
| gcm04 | gcm | `z ^= v & 0u128` -> `z \|= v & 0u128` | killed | `aead_empty_plaintext_is_authenticated`, `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected` (+1) |
| gcm05 | gcm | `v = (v >> 1) ^ (R` -> `v = (v >> 1) \| (R` | killed | `gcm_spec_cases_seal_and_open` |
| gcm06 | gcm | `let lsb = v & 1;` -> `let lsb = (v >> 1) & 1;` | killed | `gcm_spec_cases_seal_and_open` |
| gcm07 | gcm | `for chunk in data.chunks(16) {` -> `for chunk in data.chunks(15) {` | killed | `gcm_spec_cases_seal_and_open` |
| gcm08 | gcm | `for chunk in data.chunks(16) {` -> `for chunk in data.chunks(17) {` | killed | `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected`, `aead_round_trip_at_block_boundaries_and_empty` (+1) |
| gcm09 | gcm | `self.y = gf_mul(self.y ^ u128::from_be_bytes(block), self.h);` -> `self.y = gf_mul(self.y ^ u128::from_le_bytes(block), self.h);` | killed | `gcm_spec_cases_seal_and_open` |
| gcm10 | gcm | `self.y = gf_mul(self.y ^ u128::from_be_bytes(block), self.h);` -> `self.y = gf_mul(self.y ^ u128::from_be_bytes(block), self.y);` | killed | `aead_empty_plaintext_is_authenticated`, `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected` (+1) |
| gcm11 | gcm | `(u128::from(aad_len) * 8) << 64 \| (u128::from(ct_len) * 8)` -> `(u128::from(aad_len) * 8) << 64 \| (u128::from(ct_len) * 7)` | killed | `gcm_spec_cases_seal_and_open` |
| gcm12 | gcm | `(u128::from(aad_len) * 8) << 64 \| (u128::from(ct_len) * 8)` -> `(u128::from(aad_len) * 7) << 64 \| (u128::from(ct_len) * 8)` | killed | `gcm_spec_cases_seal_and_open` |
| gcm13 | gcm | `(u128::from(aad_len) * 8) << 64 \| (u128::from(ct_len) * 8)` -> `(u128::from(ct_len) * 8) << 64 \| (u128::from(aad_len) * 8)` | killed | `gcm_spec_cases_seal_and_open` |
| gcm14 | gcm | `(u128::from(aad_len) * 8) << 64 \| (u128::from(ct_len) * 8)` -> `(u128::from(aad_len) * 8) << 64 \| (u128::from(ct_len))` | killed | `gcm_spec_cases_seal_and_open` |
| gcm15 | gcm | `(u128::from(aad_len) * 8) << 64 \| (u128::from(ct_len) * 8)` -> `(u128::from(aad_len)) << 64 \| (u128::from(ct_len) * 8)` | killed | `gcm_spec_cases_seal_and_open` |
| gcm16 | gcm | `self.y = gf_mul(self.y ^ lens, self.h);` -> `self.y = gf_mul(self.y, self.h);` | killed | `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected`, `gcm_spec_cases_seal_and_open` |
| gcm17 | gcm | `if nonce.len() != NONCE_LEN {` -> `if nonce.len() < NONCE_LEN {` | killed | `gcm_rejects_non_96_bit_ivs_and_bad_lengths` |
| gcm18 | gcm | `if nonce.len() != NONCE_LEN {` -> `if nonce.len() > NONCE_LEN {` | killed | `gcm_rejects_non_96_bit_ivs_and_bad_lengths` |
| gcm19 | gcm | `if tag_len != TAG_LEN {` -> `if tag_len < TAG_LEN {` | killed | `gcm_rejects_non_96_bit_ivs_and_bad_lengths` |
| gcm20 | gcm | `if tag_len != TAG_LEN {` -> `if tag_len > TAG_LEN {` | killed | `gcm_rejects_non_96_bit_ivs_and_bad_lengths` |
| gcm21 | gcm | `if len_u64(data.len()) > MAX_PLAINTEXT_LEN {` -> `if len_u64(data.len()) >= MAX_PLAINTEXT_LEN {` | survives | not killed: needs a plaintext of exactly 2^36 - 32 octets (64 GiB) |
| gcm22 | gcm | `if len_u64(aad.len()) > MAX_AAD_LEN {` -> `if len_u64(aad.len()) >= MAX_AAD_LEN {` | survives | not killed: needs an AAD of 2^61 - 1 octets, beyond any address space |
| gcm23 | gcm | `pub const MAX_PLAINTEXT_LEN: u64 = (1 << 36) - 32;` -> `pub const MAX_PLAINTEXT_LEN: u64 = (1 << 36) - 31;` | survived the existing suites; killed by tests/audit_aead.rs | `documented_length_limits_have_the_specified_values` |
| gcm24 | gcm | `let mut ctr = 2u32;` -> `let mut ctr = 1u32;` | killed | `gcm_spec_cases_seal_and_open` |
| gcm25 | gcm | `let mut ctr = 2u32;` -> `let mut ctr = 3u32;` | killed | `gcm_spec_cases_seal_and_open` |
| gcm26 | gcm | `ctr = ctr.wrapping_add(1);` -> `ctr = ctr.wrapping_add(2);` | killed | `gcm_spec_cases_seal_and_open` |
| gcm27 | gcm | `ctr = ctr.wrapping_add(1);` -> `ctr = ctr;` | killed | `gcm_spec_cases_seal_and_open` |
| gcm28 | gcm | `block[12..].copy_from_slice(&ctr.to_be_bytes());` -> `block[12..].copy_from_slice(&ctr.to_le_bytes());` | killed | `gcm_spec_cases_seal_and_open` |
| gcm29 | gcm | `block[12..].copy_from_slice(&ctr.to_be_bytes());` -> `block[15] = ctr as u8;` | survived the existing suites; killed by tests/audit_aead.rs | `gcm_counter_carries_out_of_the_low_octet`, `gcm_counter_carries_out_of_the_low_sixteen_bits` |
| gcm30 | gcm | `block[12..].copy_from_slice(&ctr.to_be_bytes());` -> `block[14..].copy_from_slice(&(ctr as u16).to_be_bytes());` | survived the existing suites; killed by tests/audit_aead.rs | `gcm_counter_carries_out_of_the_low_sixteen_bits` |
| gcm31 | gcm | `block[12..].copy_from_slice(&ctr.to_be_bytes());` -> `block[13..].copy_from_slice(&(ctr & 0xff_ffff).to_be_bytes()[1..]);` | survives | not killed: a 24-bit counter differs only after 2^24 blocks (256 MiB); see below |
| gcm32 | gcm | `*d ^= k;` -> `*d = *k;` | killed | `aead_round_trip_at_block_boundaries_and_empty`, `gcm_spec_cases_seal_and_open` |
| gcm33 | gcm | `j0[15] = 1;` -> `j0[15] = 2;` | killed | `gcm_spec_cases_seal_and_open` |
| gcm34 | gcm | `gh.update_padded(aad); gh.update_padded(ct);` -> `gh.update_padded(ct); gh.update_padded(aad);` | killed | `gcm_spec_cases_seal_and_open` |
| gcm35 | gcm | `let s = gh.finish(len_u64(aad.len()), len_u64(ct.len()));` -> `let s = gh.finish(len_u64(ct.len()), len_u64(aad.len()));` | killed | `gcm_spec_cases_seal_and_open` |
| gcm36 | gcm | `(s ^ u128::from_be_bytes(j0)).to_be_bytes()` -> `s.to_be_bytes()` | killed | `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected`, `gcm_spec_cases_seal_and_open` |
| gcm37 | gcm | `self.ctr_xor(nonce, data); tag.copy_from_slice(&self.tag(nonce, aad, ...` -> `tag.copy_from_slice(&self.tag(nonce, aad, data)); self.ctr_xor(nonce,...` | killed | `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected`, `aead_round_trip_at_block_boundaries_and_empty` (+1) |
| gcm38 | gcm | `if !ct::eq(&expected, tag) {` -> `if ct::eq(&expected, tag) {` | killed | `aead_empty_plaintext_is_authenticated`, `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected` (+3) |
| gcm39 | gcm | `if !ct::eq(&expected, tag) {` -> `if !ct::eq(&expected[..15], &tag[..15]) {` | killed | `aead_empty_plaintext_is_authenticated`, `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected` |
| gcm40 | gcm | `if !ct::eq(&expected, tag) {` -> `if !ct::eq(&expected[1..], &tag[1..]) {` | killed | `aead_empty_plaintext_is_authenticated`, `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected` |
| gcm41 | gcm | `let expected = self.tag(nonce, aad, data); if` -> `let expected = self.tag(nonce, aad, &[]); if` | killed | `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected`, `aead_round_trip_at_block_boundaries_and_empty` (+1) |
| gcm42 | gcm | `block[..12].copy_from_slice(nonce); block[12..]` -> `block[..11].copy_from_slice(&nonce[..11]); block[12..]` | killed | `gcm_spec_cases_seal_and_open` |
| gcm43 | gcm | `let h = u128::from_be_bytes(zero);` -> `let h = u128::from_le_bytes(zero);` | killed | `gcm_spec_cases_seal_and_open` |
| gcm44 | gcm | `ctr = ctr.wrapping_add(1);` -> `ctr = ctr + 1;` | survives | equivalent in range: the counter reaches 2^32 only after the last permitted block, and `wrapping_add` is the safe spelling |
| gcm45 | gcm | `if key.len() != Self::KEY_LEN {` -> `if key.len() < Self::KEY_LEN {` | killed | `gcm_rejects_non_96_bit_ivs_and_bad_lengths` |
| gcm46 | gcm | `16 );` -> `24 );` | killed | `aead_empty_plaintext_is_authenticated`, `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected` (+6) |
| gcm47 | gcm | `fn nonce_len(&self) -> usize { NONCE_LEN` -> `fn nonce_len(&self) -> usize { 0` | killed | `aead_parameters` |
| gcm48 | gcm | `fn tag_len(&self) -> usize { TAG_LEN` -> `fn tag_len(&self) -> usize { 0` | killed | `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected`, `aead_parameters` (+3) |
| gcm49 | gcm | `fn key_len(&self) -> usize { Self::KEY_LEN` -> `fn key_len(&self) -> usize { 0` | killed | `aead_parameters` |
| gcm50 | gcm | `Self::check(nonce, aad, data, tag.len())?; self.ctr_xor` -> `Self::check(nonce, aad, data, TAG_LEN)?; self.ctr_xor` | killed | `gcm_rejects_non_96_bit_ivs_and_bad_lengths` |
| aead01 | aead | `.checked_sub(self.tag_len()) .ok_or(Error::Truncated)?; let (data, ta...` -> `.checked_sub(self.tag_len() + 1) .ok_or(Error::Truncated)?; let (data...` | killed | `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected`, `aead_round_trip_at_block_boundaries_and_empty` (+1) |
| aead02 | aead | `.checked_sub(self.tag_len()) .ok_or(Error::Truncated)?; let (data, ta...` -> `.checked_sub(self.tag_len() + 1) .ok_or(Error::Truncated)?; let (data...` | killed | `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected`, `aead_round_trip_at_block_boundaries_and_empty` (+1) |
| aead03 | aead | `Ok(n)` -> `Ok(n + 1)` | killed | `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected`, `aead_round_trip_at_block_boundaries_and_empty` (+1) |
| aead04 | aead | `Ok(n)` -> `Ok(0)` | killed | `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected`, `aead_round_trip_at_block_boundaries_and_empty` (+1) |
| aead05 | aead | `.checked_sub(self.tag_len()) .ok_or(Error::Truncated)?; let (data, ta...` -> `.checked_sub(self.tag_len()) .unwrap_or(0); let (data, tag) = buf.spl...` | killed | `chacha20_poly1305_length_and_key_checks`, `gcm_rejects_non_96_bit_ivs_and_bad_lengths` |
| aead06 | aead | `.checked_sub(self.tag_len()) .ok_or(Error::Truncated)?; let (data, ta...` -> `.checked_sub(self.tag_len()) .unwrap_or(0); let (data, tag) = buf.spl...` | killed | `chacha20_poly1305_length_and_key_checks`, `gcm_rejects_non_96_bit_ivs_and_bad_lengths` |
| aead07 | aead | `self.open_detached(nonce, aad, data, tag)?;` -> `let _ = self.open_detached(nonce, aad, data, tag);` | killed | `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected`, `errors_carry_no_secret` |
| cha01 | chacha | `s[0] = 0x6170_7865;` -> `s[0] = 0x6170_7866;` | killed | `chacha20_block_2_3_2`, `chacha20_block_a1` (+4) |
| cha02 | chacha | `s[1] = 0x3320_646e;` -> `s[1] = 0x3320_646f;` | killed | `chacha20_block_2_3_2`, `chacha20_block_a1` (+4) |
| cha03 | chacha | `s[2] = 0x7962_2d32;` -> `s[2] = 0x7962_2d33;` | killed | `chacha20_block_2_3_2`, `chacha20_block_a1` (+4) |
| cha04 | chacha | `s[3] = 0x6b20_6574;` -> `s[3] = 0x6b20_6575;` | killed | `chacha20_block_2_3_2`, `chacha20_block_a1` (+4) |
| cha05 | chacha | `for i in 0..8 { s[4 + i]` -> `for i in 0..7 { s[4 + i]` | killed | `chacha20_block_2_3_2`, `chacha20_block_a1` (+4) |
| cha06 | chacha | `s[4 + i] = le32(&key[4 * i..]);` -> `s[4 + i] = le32(&key[4 * i + 1..]);` | killed | `aead_empty_plaintext_is_authenticated`, `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected` (+8) |
| cha07 | chacha | `s[12] = counter;` -> `s[12] = counter.wrapping_add(1);` | killed | `chacha20_block_2_3_2`, `chacha20_block_a1` (+4) |
| cha08 | chacha | `for i in 0..3 { s[13 + i]` -> `for i in 0..2 { s[13 + i]` | killed | `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected`, `chacha20_block_a1` (+3) |
| cha09 | chacha | `s[13 + i] = le32(&nonce[4 * i..]);` -> `s[13 + i] = le32(&nonce[4 * i + 1..]);` | killed | `aead_empty_plaintext_is_authenticated`, `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected` (+8) |
| cha10 | chacha | `(s[d] ^ s[a]).rotate_left(16)` -> `(s[d] ^ s[a]).rotate_left(15)` | killed | `chacha20_block_2_3_2`, `chacha20_block_a1` (+5) |
| cha11 | chacha | `(s[b] ^ s[c]).rotate_left(12)` -> `(s[b] ^ s[c]).rotate_left(11)` | killed | `chacha20_block_2_3_2`, `chacha20_block_a1` (+5) |
| cha12 | chacha | `(s[d] ^ s[a]).rotate_left(8)` -> `(s[d] ^ s[a]).rotate_left(9)` | killed | `chacha20_block_2_3_2`, `chacha20_block_a1` (+5) |
| cha13 | chacha | `(s[b] ^ s[c]).rotate_left(7)` -> `(s[b] ^ s[c]).rotate_left(6)` | killed | `chacha20_block_2_3_2`, `chacha20_block_a1` (+5) |
| cha14 | chacha | `s[a] = s[a].wrapping_add(s[b]); s[d] = (s[d] ^ s[a]).rotate_left(16);` -> `s[a] = s[a] ^ s[b]; s[d] = (s[d] ^ s[a]).rotate_left(16);` | killed | `chacha20_block_2_3_2`, `chacha20_block_a1` (+5) |
| cha15 | chacha | `s[c] = s[c].wrapping_add(s[d]); s[b] = (s[b] ^ s[c]).rotate_left(12);` -> `s[c] = s[c].wrapping_add(s[b]); s[b] = (s[b] ^ s[c]).rotate_left(12);` | killed | `chacha20_block_2_3_2`, `chacha20_block_a1` (+5) |
| cha16 | chacha | `s[a] = s[a].wrapping_add(s[b]); s[d] = (s[d] ^ s[a]).rotate_left(8);` -> `s[a] = s[a].wrapping_add(s[c]); s[d] = (s[d] ^ s[a]).rotate_left(8);` | killed | `chacha20_block_2_3_2`, `chacha20_block_a1` (+5) |
| cha17 | chacha | `s[c] = s[c].wrapping_add(s[d]); s[b] = (s[b] ^ s[c]).rotate_left(7);` -> `s[c] = s[c].wrapping_add(s[a]); s[b] = (s[b] ^ s[c]).rotate_left(7);` | killed | `chacha20_block_2_3_2`, `chacha20_block_a1` (+5) |
| cha18 | chacha | `for _ in 0..10 {` -> `for _ in 0..9 {` | killed | `chacha20_block_2_3_2`, `chacha20_block_a1` (+4) |
| cha19 | chacha | `quarter_round(&mut s, 0, 5, 10, 15);` -> `quarter_round(&mut s, 0, 5, 10, 14);` | killed | `chacha20_block_2_3_2`, `chacha20_block_a1` (+4) |
| cha20 | chacha | `quarter_round(&mut s, 1, 6, 11, 12);` -> `quarter_round(&mut s, 1, 6, 11, 13);` | killed | `chacha20_block_2_3_2`, `chacha20_block_a1` (+4) |
| cha21 | chacha | `quarter_round(&mut s, 2, 7, 8, 13);` -> `quarter_round(&mut s, 2, 7, 9, 13);` | killed | `chacha20_block_2_3_2`, `chacha20_block_a1` (+4) |
| cha22 | chacha | `quarter_round(&mut s, 3, 4, 9, 14);` -> `quarter_round(&mut s, 3, 4, 9, 15);` | killed | `chacha20_block_2_3_2`, `chacha20_block_a1` (+4) |
| cha23 | chacha | `quarter_round(&mut s, 3, 7, 11, 15);` -> `quarter_round(&mut s, 3, 7, 11, 14);` | killed | `chacha20_block_2_3_2`, `chacha20_block_a1` (+4) |
| cha24 | chacha | `s[i].wrapping_add(init[i]).to_le_bytes()` -> `s[i].to_le_bytes()` | killed | `chacha20_block_2_3_2`, `chacha20_block_a1` (+4) |
| cha25 | chacha | `s[i].wrapping_add(init[i]).to_le_bytes()` -> `s[i].wrapping_add(init[i]).to_be_bytes()` | killed | `chacha20_block_2_3_2`, `chacha20_block_a1` (+4) |
| cha26 | chacha | `buf.len().div_ceil(64) as u64` -> `(buf.len() / 64) as u64` | killed | `chacha20_counter_wrap_is_refused` |
| cha27 | chacha | `if blocks > u64::from(u32::MAX) - u64::from(counter) + 1 {` -> `if blocks >= u64::from(u32::MAX) - u64::from(counter) + 1 {` | killed | `chacha20_counter_wrap_is_refused` |
| cha28 | chacha | `if blocks > u64::from(u32::MAX) - u64::from(counter) + 1 {` -> `if blocks > u64::from(u32::MAX) - u64::from(counter) {` | killed | `chacha20_counter_wrap_is_refused` |
| cha29 | chacha | `if blocks > u64::from(u32::MAX) - u64::from(counter) + 1 {` -> `if blocks > u64::from(u32::MAX) - u64::from(counter) + 2 {` | killed | `chacha20_counter_wrap_is_refused` |
| cha30 | chacha | `for chunk in buf.chunks_mut(64) {` -> `for chunk in buf.chunks_mut(63) {` | killed | `chacha20_encrypt_2_4_2`, `chacha20_poly1305_2_8_2` (+1) |
| cha31 | chacha | `ctr = ctr.wrapping_add(1); } Ok(()) } /// Incremental` -> `ctr = ctr.wrapping_add(2); } Ok(()) } /// Incremental` | killed | `chacha20_encrypt_2_4_2`, `chacha20_poly1305_2_8_2` (+1) |
| cha32 | chacha | `ctr = ctr.wrapping_add(1); } Ok(()) } /// Incremental` -> `} Ok(()) } /// Incremental` | killed | `chacha20_encrypt_2_4_2`, `chacha20_poly1305_2_8_2` (+1) |
| cha33 | chacha | `*b ^= k; } ct::zeroize(&mut ks);` -> `*b = *k; } ct::zeroize(&mut ks);` | killed | `aead_round_trip_at_block_boundaries_and_empty`, `chacha20_encrypt_2_4_2` (+2) |
| cha34 | chacha | `le32(&key[0..]) & 0x03ff_ffff,` -> `le32(&key[0..]) & 0x03ff_fffe,` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` (+2) |
| cha35 | chacha | `(le32(&key[3..]) >> 2) & 0x03ff_ff03,` -> `(le32(&key[3..]) >> 2) & 0x03ff_ff00,` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` (+2) |
| cha36 | chacha | `(le32(&key[3..]) >> 2) & 0x03ff_ff03,` -> `(le32(&key[3..]) >> 2) & 0x03ff_ffff,` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` (+2) |
| cha37 | chacha | `(le32(&key[6..]) >> 4) & 0x03ff_c0ff,` -> `(le32(&key[6..]) >> 4) & 0x03ff_ffff,` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` (+2) |
| cha38 | chacha | `(le32(&key[9..]) >> 6) & 0x03f0_3fff,` -> `(le32(&key[9..]) >> 6) & 0x03ff_ffff,` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` (+2) |
| cha39 | chacha | `(le32(&key[12..]) >> 8) & 0x000f_ffff,` -> `(le32(&key[12..]) >> 8) & 0x001f_ffff,` | killed | `poly1305_a3` |
| cha40 | chacha | `(le32(&key[12..]) >> 8) & 0x000f_ffff,` -> `(le32(&key[12..]) >> 8) & 0x0007_ffff,` | killed | `chacha20_poly1305_a5_decrypt`, `poly1305_2_5_2` (+1) |
| cha41 | chacha | `le32(&key[16..]),` -> `le32(&key[15..]),` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` (+2) |
| cha42 | chacha | `le32(&key[28..]),` -> `le32(&key[27..]),` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` (+2) |
| cha43 | chacha | `let (s1, s2, s3, s4) = (r1 * 5, r2 * 5, r3 * 5, r4 * 5);` -> `let (s1, s2, s3, s4) = (r1 * 5, r2 * 5, r3 * 5, r4 * 4);` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` (+2) |
| cha44 | chacha | `let h1 = self.h[1] + ((le32(&m[3..]) >> 2) & mask);` -> `let h1 = self.h[1] + ((le32(&m[3..]) >> 3) & mask);` | killed | `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected`, `chacha20_poly1305_2_8_2` (+3) |
| cha45 | chacha | `let h2 = self.h[2] + ((le32(&m[6..]) >> 4) & mask);` -> `let h2 = self.h[2] + ((le32(&m[6..]) >> 5) & mask);` | killed | `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected`, `chacha20_poly1305_2_8_2` (+3) |
| cha46 | chacha | `let h3 = self.h[3] + ((le32(&m[9..]) >> 6) & mask);` -> `let h3 = self.h[3] + ((le32(&m[9..]) >> 7) & mask);` | killed | `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected`, `chacha20_poly1305_2_8_2` (+3) |
| cha47 | chacha | `((le32(&m[12..]) >> 8) \| hibit)` -> `((le32(&m[12..]) >> 8) & !hibit)` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` (+2) |
| cha48 | chacha | `let h0 = self.h[0] + (le32(&m[0..]) & mask);` -> `let h0 = self.h[0] + (le32(&m[0..]) & 0x03ff_fffe);` | killed | `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected`, `chacha20_poly1305_2_8_2` (+3) |
| cha49 | chacha | `let mut d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s1;` -> `let mut d0 = h0 * r0 + h1 * s4 + h2 * s3 + h3 * s2 + h4 * s2;` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` (+2) |
| cha50 | chacha | `let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s2;` -> `let mut d1 = h0 * r1 + h1 * r0 + h2 * s4 + h3 * s3 + h4 * s3;` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` (+2) |
| cha51 | chacha | `let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s3;` -> `let mut d2 = h0 * r2 + h1 * r1 + h2 * r0 + h3 * s4 + h4 * s4;` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` (+2) |
| cha52 | chacha | `let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * s4;` -> `let mut d3 = h0 * r3 + h1 * r2 + h2 * r1 + h3 * r0 + h4 * r4;` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` (+2) |
| cha53 | chacha | `let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r0;` -> `let mut d4 = h0 * r4 + h1 * r3 + h2 * r2 + h3 * r1 + h4 * r1;` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` (+2) |
| cha54 | chacha | `d0 += c * 5;` -> `d0 += c * 4;` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` (+2) |
| cha55 | chacha | `c = d0 >> 26; d0 &= m26; d1 += c; // Every` -> `c = d0 >> 26; d0 &= m26; // Every` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` (+2) |
| cha56 | chacha | `c = d4 >> 26; d4 &= m26; d0 += c * 5;` -> `c = d4 >> 26; d4 &= m26; d0 += c;` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` (+2) |
| cha57 | chacha | `c = d1 >> 26; d1 &= m26; d2 += c;` -> `c = d1 >> 25; d1 &= m26; d2 += c;` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` (+2) |
| cha58 | chacha | `let take = (16 - self.fill).min(data.len());` -> `let take = (15 - self.fill).min(data.len());` | killed | `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected`, `chacha20_poly1305_2_8_2` (+2) |
| cha59 | chacha | `let take = (16 - self.fill).min(data.len());` -> `let take = 16 - self.fill;` | killed | `poly1305_incremental_matches_one_shot` |
| cha60 | chacha | `if self.fill < 16 { return;` -> `if self.fill <= 16 { return;` | killed | `aead_empty_plaintext_is_authenticated`, `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected` (+4) |
| cha61 | chacha | `if self.fill < 16 { return;` -> `if self.fill < 15 { return;` | survived the existing suites; killed by tests/audit_aead.rs | `poly1305_incremental_at_every_split_point` |
| cha62 | chacha | `self.block(&b, 1 << 24); self.fill = 0;` -> `self.block(&b, 0); self.fill = 0;` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` (+1) |
| cha63 | chacha | `self.block(&b, 1 << 24); } let rest` -> `self.block(&b, 1 << 25); } let rest` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` (+3) |
| cha64 | chacha | `let mut chunks = data.chunks_exact(16);` -> `let mut chunks = data.chunks_exact(32);` | killed | `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected`, `aead_round_trip_at_block_boundaries_and_empty` (+5) |
| cha65 | chacha | `self.fill = rest.len();` -> `self.fill = rest.len() % 15;` | killed | `poly1305_a3`, `poly1305_incremental_matches_one_shot` |
| cha66 | chacha | `self.fill = 0; } let mut chunks` -> `} let mut chunks` | survives | equivalent: `self.fill` is reassigned from `rest.len()` a few lines later on every path, so the dropped reset is dead |
| cha67 | chacha | `self.update(data); if self.fill > 0 {` -> `self.update(data); if self.fill > 1 {` | survived the existing suites; killed by tests/audit_aead.rs | `chacha_aead_matches_reference_at_every_boundary_length_and_aad_length` |
| cha68 | chacha | `let n = 16 - self.fill;` -> `let n = 15 - self.fill;` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` |
| cha69 | chacha | `self.update(data); if self.fill > 0 {` -> `self.update(data); if false {` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` |
| cha70 | chacha | `if self.fill > 0 { let mut b = [0u8; 16];` -> `if self.fill > 1 { let mut b = [0u8; 16];` | survived the existing suites; killed by tests/audit_aead.rs | `poly1305_incremental_at_every_split_point`, `poly1305_matches_bignum_reference_on_every_length_up_to_80` |
| cha71 | chacha | `b[self.fill] = 1; self.block(&b, 0);` -> `b[self.fill] = 1; self.block(&b, 1 << 24);` | killed | `poly1305_2_5_2`, `poly1305_a3` |
| cha72 | chacha | `b[self.fill] = 1;` -> `b[self.fill] = 0;` | killed | `poly1305_2_5_2`, `poly1305_a3` |
| cha73 | chacha | `b[..self.fill].copy_from_slice(&self.buf[..self.fill]);` -> `b[..self.fill - 1].copy_from_slice(&self.buf[..self.fill - 1]);` | killed | `poly1305_2_5_2`, `poly1305_a3` |
| cha74 | chacha | `let mut c = h1 >> 26; h1 &= m26;` -> `let mut c = h1 >> 25; h1 &= m26;` | killed | `chacha20_poly1305_2_8_2`, `poly1305_a3` |
| cha75 | chacha | `h0 += c * 5; c = h0 >> 26; h0 &= m26; h1 += c; // g` -> `h0 += c * 5; // g` | survives | not killed, argued unreachable (see below) |
| cha76 | chacha | `let mut g0 = h0 + 5;` -> `let mut g0 = h0 + 4;` | killed | `poly1305_a3` |
| cha77 | chacha | `let g4 = h4.wrapping_add(c).wrapping_sub(1 << 26);` -> `let g4 = h4.wrapping_add(c).wrapping_sub(1 << 25);` | killed | `poly1305_2_5_2`, `poly1305_a3` |
| cha78 | chacha | `let keep_g = (g4 >> 31).wrapping_sub(1);` -> `let keep_g = (g4 >> 30).wrapping_sub(1);` | killed | `poly1305_2_5_2`, `poly1305_a3` |
| cha79 | chacha | `let keep_h = !keep_g;` -> `let keep_h = keep_g;` | killed | `aead_empty_plaintext_is_authenticated`, `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected` (+4) |
| cha80 | chacha | `h4 = (h4 & keep_h) \| (g4 & keep_g);` -> `h4 = h4;` | killed | `poly1305_a3` |
| cha81 | chacha | `h0 = (h0 & keep_h) \| (g0 & keep_g);` -> `h0 = h0;` | killed | `poly1305_a3` |
| cha82 | chacha | `let w0 = h0 \| (h1 << 26);` -> `let w0 = h0 \| (h1 << 25);` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` (+2) |
| cha83 | chacha | `let w1 = (h1 >> 6) \| (h2 << 20);` -> `let w1 = (h1 >> 6) \| (h2 << 19);` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` (+2) |
| cha84 | chacha | `let w2 = (h2 >> 12) \| (h3 << 14);` -> `let w2 = (h2 >> 12) \| (h3 << 13);` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` (+2) |
| cha85 | chacha | `let w3 = (h3 >> 18) \| (h4 << 8);` -> `let w3 = (h3 >> 18) \| (h4 << 7);` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` (+2) |
| cha86 | chacha | `f = u64::from(w1) + u64::from(self.pad[1]) + (f >> 32);` -> `f = u64::from(w1) + u64::from(self.pad[1]);` | killed | `chacha20_poly1305_2_8_2`, `poly1305_a3` |
| cha87 | chacha | `f = u64::from(w2) + u64::from(self.pad[2]) + (f >> 32);` -> `f = u64::from(w2) + u64::from(self.pad[2]);` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` (+2) |
| cha88 | chacha | `f = u64::from(w3) + u64::from(self.pad[3]) + (f >> 32);` -> `f = u64::from(w3) + u64::from(self.pad[3]);` | killed | `poly1305_2_5_2`, `poly1305_a3` |
| cha89 | chacha | `let mut block = chacha20_block(key, 0, nonce);` -> `let mut block = chacha20_block(key, 1, nonce);` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` (+1) |
| cha90 | chacha | `out.copy_from_slice(&block[..32]);` -> `out.copy_from_slice(&block[32..]);` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` (+1) |
| cha91 | chacha | `mac.update_padded(aad); mac.update_padded(ct);` -> `mac.update_padded(ct); mac.update_padded(aad);` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` |
| cha92 | chacha | `mac.update_padded(aad);` -> `mac.update(aad);` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` |
| cha93 | chacha | `mac.update_padded(ct);` -> `mac.update(ct);` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` |
| cha94 | chacha | `mac.update(&(aad.len() as u64).to_le_bytes()); mac.update(&(ct.len() ...` -> `mac.update(&(ct.len() as u64).to_le_bytes()); mac.update(&(aad.len() ...` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` |
| cha95 | chacha | `(aad.len() as u64).to_le_bytes()` -> `(aad.len() as u64).to_be_bytes()` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` |
| cha96 | chacha | `(ct.len() as u64).to_le_bytes()` -> `(ct.len() as u64).to_be_bytes()` | killed | `chacha20_poly1305_2_8_2`, `chacha20_poly1305_a5_decrypt` |
| cha97 | chacha | `chacha20_xor(&self.key, 1, nonce, data)?; tag.copy_from_slice` -> `chacha20_xor(&self.key, 0, nonce, data)?; tag.copy_from_slice` | killed | `aead_round_trip_at_block_boundaries_and_empty`, `chacha20_poly1305_2_8_2` |
| cha98 | chacha | `chacha20_xor(&self.key, 1, nonce, data)?; tag.copy_from_slice` -> `chacha20_xor(&self.key, 2, nonce, data)?; tag.copy_from_slice` | killed | `aead_round_trip_at_block_boundaries_and_empty`, `chacha20_poly1305_2_8_2` |
| cha99 | chacha | `chacha20_xor(&self.key, 1, nonce, data)` -> `chacha20_xor(&self.key, 0, nonce, data)` | killed | `aead_round_trip_at_block_boundaries_and_empty`, `chacha20_poly1305_2_8_2` (+1) |
| chb01 | chacha | `chacha20_xor(&self.key, 1, nonce, data)?; tag.copy_from_slice(&self.t...` -> `tag.copy_from_slice(&self.tag(nonce, aad, data)); chacha20_xor(&self....` | killed | `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected`, `aead_round_trip_at_block_boundaries_and_empty` (+1) |
| chb02 | chacha | `if !ct::eq(&expected, tag) {` -> `if ct::eq(&expected, tag) {` | killed | `aead_empty_plaintext_is_authenticated`, `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected` (+3) |
| chb03 | chacha | `if !ct::eq(&expected, tag) {` -> `if !ct::eq(&expected[..15], &tag[..15]) {` | killed | `aead_empty_plaintext_is_authenticated`, `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected` |
| chb04 | chacha | `if !ct::eq(&expected, tag) {` -> `if !ct::eq(&expected[1..], &tag[1..]) {` | killed | `aead_empty_plaintext_is_authenticated`, `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected` |
| chb05 | chacha | `if tag_len != TAG_LEN {` -> `if tag_len < TAG_LEN {` | killed | `chacha20_poly1305_length_and_key_checks` |
| chb06 | chacha | `if tag_len != TAG_LEN {` -> `if tag_len > TAG_LEN {` | killed | `chacha20_poly1305_length_and_key_checks` |
| chb07 | chacha | `if u64::try_from(data.len()).unwrap_or(u64::MAX) > MAX_PLAINTEXT_LEN {` -> `if u64::try_from(data.len()).unwrap_or(u64::MAX) >= MAX_PLAINTEXT_LEN...` | survives | not killed: needs a plaintext of exactly (2^32 - 1) * 64 octets (256 GiB) |
| chb08 | chacha | `pub const MAX_PLAINTEXT_LEN: u64 = 274_877_906_880;` -> `pub const MAX_PLAINTEXT_LEN: u64 = 274_877_906_881;` | survived the existing suites; killed by tests/audit_aead.rs | `documented_length_limits_have_the_specified_values` |
| chb09 | chacha | `let nonce: &[u8; 12] = nonce .try_into()` -> `let nonce: &[u8; 12] = nonce[..12] .try_into()` | killed | `chacha20_poly1305_length_and_key_checks` |
| chb10 | chacha | `let expected = self.tag(nonce, aad, data); if` -> `let expected = self.tag(nonce, &[], data); if` | killed | `aead_empty_plaintext_is_authenticated`, `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected` (+3) |
| chb11 | chacha | `fn key_len(&self) -> usize { KEY_LEN` -> `fn key_len(&self) -> usize { 16` | killed | `aead_parameters` |
| chb12 | chacha | `fn nonce_len(&self) -> usize { NONCE_LEN` -> `fn nonce_len(&self) -> usize { 8` | killed | `aead_parameters` |
| chb13 | chacha | `pub const NONCE_LEN: usize = 12;` -> `pub const NONCE_LEN: usize = 8;` | killed | `aead_parameters` |
| chb14 | chacha | `pub const TAG_LEN: usize = 16;` -> `pub const TAG_LEN: usize = 15;` | killed | `aead_empty_plaintext_is_authenticated`, `aead_every_bit_flip_in_ciphertext_tag_aad_and_nonce_is_rejected` (+5) |
| chb15 | chacha | `pub const KEY_LEN: usize = 32;` -> `pub const KEY_LEN: usize = 31;` | killed | `aead_parameters` |
| chb16 | chacha | `let [r0, r1, r2, r3, r4] = self.r.map(u64::from);` -> `let [r0, r1, r2, r3, r4] = self.r.map(u64::from); let _ = 0;` | no-op | sanity mutant: a no-op edit, must survive (it did), proves the harness does not report false kills |
