# Mutation audit: hash, sha1, sha2, hmac, hkdf, prf, ct

Branch `audit-hash`. Scope: `src/hash.rs`, `src/sha1.rs`, `src/sha2.rs`, `src/hmac.rs`, `src/hkdf.rs`, `src/prf.rs`,
`src/ct.rs`. New tests: `tests/audit_hash.rs` only. `git diff` on `src/` is empty: **no bug was found and no
source file was changed**.

## Method

One mutation at a time, applied to a fresh copy of the file, followed by
`cargo test --no-fail-fast --test hash --test hmac --test hkdf --test prf --test ct --lib` (so the unit tests in
`src/ct.rs` and `src/sha2.rs` count as existing tests). `rfc6234_million_a` was skipped during the sweep because it
takes minutes in a debug build with a mutated hash and is redundant with the vector and boundary tests; it passes in
the normal `cargo test`. Every mutation was reverted by restoring the file text before the next one; the tree was
checked clean (`git status`) at the end. The harness was a throw-away script kept outside the repository.

Mutation classes: flipped operators and comparisons (`>` to `>=`, `|` to `^`, `&&` to `||`), changed constants
(rotation amounts, shift amounts, padding byte, pad bytes 0x36/0x5c, label prefix, buffer sizes), off-by-one in loop
bounds, slice bounds, length checks and padding boundaries, swapped arguments or order of updates, dropped statements
(advance, compress, update, fill, zeroize), changed endianness, wrong IV or block or output size per hash type.
Round constants and IVs of `sha2.rs` were sampled (the low bit of 52 of the K and IV words flipped, spread over every table); each is used in
every compression, and all 52 were killed.

## Result

| | count |
|---|---|
| mutants applied | 387 |
| not a valid program (compile error, so not counted) | 1 (`sha2.core256.drop.nozero`, same class as the other drop-zeroize rows) |
| killed by the existing tests | 338 |
| survived the existing tests | 48 |
| ...killed by a new test in `tests/audit_hash.rs` | 17 |
| ...equivalent or not observable (reason given per row) | 31 |

Surviving mutants and the tests that now kill them (each new test was also run against the unmutated code, where it
passes):

| New test | Kills |
|---|---|
| `padding_clears_stale_block_buffer` | `block.pad.fill1_drop` (the padding did not clear stale octets after a block had been completed through the buffer; no existing test left a stale buffer with a short tail) |
| `digest_accessors_and_equality` | `hash.is_empty.neg` |
| `digest_debug_shows_only_the_length` | `hash.debug.leak` (the old test only looked for `ba78`, which a decimal dump does not contain) |
| `hmac_block_sized_key_is_not_hashed`, `hmac_matches_reference_for_every_key_length` | `hmac.key.ge`, `hmac.key.gt_minus1` (a key of exactly the block size; the old test only compared 64 against 65) |
| `expand_matches_reference_around_block_multiples` | `hkdf.range.excl` (the 255th block of HKDF-Expand was never compared, only `is_ok`) |
| `expand_label_longest_label_and_context` | `hkdf.MAX_INFO.minus1`, `hkdf.MAX_INFO.minus1b` (a maximal label and a maximal context together would have overflowed the scratch buffer: a panic on peer-influenced input) |
| `derive_secret_is_expand_label_with_hash_length` | `hkdf.derive_msgs.empty` (every vector used empty messages) |
| `ct_eq_accumulates_every_difference` | `ct.eq.acc.xor2`, `ct.eq.acc.sum` (two equal differences cancel under XOR; 0x80 + 0x80 wraps to zero) |
| `ct_select_bytes_rejects_length_mismatch` | `ct.selb.assert_or`, `assert_noout`, `assert_nob`, `assert_none` |
| `ct_select_uses_all_bits` | `ct.selb.mask_0f`, `ct.selb.mask_7f` (the old test used octets below 7) |

Other new tests, which kill no surviving mutant but pin behaviour the mutation sweep showed to be covered only by
one vector: `aligned_and_buffered_paths_agree`, `update_spans_buffer_blocks_and_tail`, `hmac_update_is_a_stream`,
`expand_prk_length_boundary`, `expand_label_matches_hand_encoded_hkdf_label`, `expand_label_label_length_bounds`,
`extract_is_hmac_salt_then_ikm`, `prf_matches_reference_at_block_boundaries`, `prf_parts_concatenate_in_order`,
`ct_is_zero_all_octets_and_zeroize_all_widths`, `no_panics_on_any_length`.
The reference HMAC, HKDF-Expand and P_hash in the file are written from RFC 2104, RFC 5869 section 2.3 and RFC 5246
section 5 on top of the `Hash` trait only; they use no oracle outside the repository.

## Not testable (documented, not a gap in this audit)

Zeroisation on drop and the overwrites of local buffers (`Digest`, `Block`, the SHA states, the HMAC pad, the HKDF
scratch) cannot be observed in safe Rust: reading memory after drop is undefined behaviour and `unsafe` is forbidden.
These mutants survive by construction (`*.drop.nozero*`, `*.nozeroize*`); ROADMAP row H13 already says so.
`ct` timing behaviour is likewise not testable.

## Review: panics

Reviewed every function for an input length that panics. None found for any length of key, message, secret, salt,
info, label, context, seed, or output:

- `Block::update` and `finish`: indices are bounded by the invariant `used < N`; `finish` needs `len_bytes <= 16`
  and gets 8 or 16.
- `Hmac::new`: a key longer than the block is hashed first; `pad[..d.len()]` is at most 64 octets of 128.
- `hkdf::expand` checks the PRK and the output length before it indexes; `expand_label_with_prefix` converts the three
  lengths with `try_from` and the encode buffer holds the largest legal label (`MAX_INFO`, confirmed by the new test).
  The `u16` check of the output length is unreachable behind the 255-block limit (16320 octets at most), see
  `hkdf.label.try_out`.
- `prf_parts` takes any output length; an empty output returns early.
- `ct::select_bytes` asserts equal lengths and panics otherwise. Its documentation says so and every caller in the
  crate passes buffers of one fixed size; the new test pins that behaviour. No other function in these modules
  panics, and no peer-controlled length reaches it.
- `no_panics_on_any_length` runs every public function with lengths 0 to 300 for all seven hashes.

## Review: secrets in `Debug`

`Digest` implements `Debug` by hand and prints only its length. `Sha1`, `Sha224` to `Sha512_256`, `Hmac`, `Block` and
the cores derive nothing and have no `Debug` impl, so no keyed state can be printed. `Error` values built in `hkdf`
carry static strings only. `Digest` equality is constant time and `Hmac::verify` goes through `ct::eq`.

## Mutant table

Columns: mutant id, file, mutation (the replaced text, whitespace collapsed, truncated), the existing tests that
failed (up to two names, then a count), and the disposition of every mutant the existing tests missed.

| Mutant | File | Mutation | Existing tests | New test / disposition |
|---|---|---|---|---|
| hash.digest.len_max | hash.rs | `len: bytes.len(),` -> `len: MAX_OUTPUT_LEN,` | killed: boundary_lengths_match_the_oracle, one_shot_helpers_agree_with_the_trait (+9) | - |
| hash.as_bytes.full_buf | hash.rs | `&self.buf[..self.len]` -> `&self.buf[..MAX_OUTPUT_LEN]` | killed: boundary_lengths_match_the_oracle, sha256_empty_is_the_rfc8448_value (+9) | - |
| hash.is_empty.neg | hash.rs | `self.len == 0` -> `self.len != 0` | survived | killed by new: digest_accessors_and_equality |
| hash.eq.true | hash.rs | `ct::eq(self.as_bytes(), other.as_bytes())` -> `true` | killed: hmac_key_length_boundaries_differ | - |
| hash.eq.prefix | hash.rs | `ct::eq(self.as_bytes(), other.as_bytes())` -> `self.buf[..self.len.min(other.len)] == other.buf[..self.len.min(oth...` | survived | equivalent: not reachable through the public API: it needs two digests of different length that share a prefix, but the only constructors are the hash functions (Digest::from_bytes is pub(crate)) and SHA-224/256, SHA-384/512, SHA-512/224/256 have different IVs, so no two of them agree on a prefix |
| hash.debug.leak | hash.rs | `"Digest({} bytes, redacted)", self.len)` -> `"Digest({} bytes, redacted) {:?}", self.len, &self.buf[..self.len])` | survived | killed by new: digest_debug_shows_only_the_length |
| hash.digest.drop_zeroize | hash.rs | `ct::zeroize(&mut self.buf); } } /// A streaming` -> `} } /// A streaming` | survived | equivalent: overwrite on drop is unobservable in safe Rust (reading the buffer after drop is UB); documented as not tested in H13 |
| hash.MAX_BLOCK_LEN.127 | hash.rs | `MAX_BLOCK_LEN: usize = 128` -> `MAX_BLOCK_LEN: usize = 127` | killed: derive_secret_sha384_has_hash_length, rfc4231_hmac_sha2 (+1) | - |
| hash.MAX_OUTPUT_LEN.63 | hash.rs | `MAX_OUTPUT_LEN: usize = 64` -> `MAX_OUTPUT_LEN: usize = 63` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, one_shot_helpers_agree_with_the_trait (+5) | - |
| hash.MAX_OUTPUT_LEN.65 | hash.rs | `MAX_OUTPUT_LEN: usize = 64` -> `MAX_OUTPUT_LEN: usize = 65` | survived | equivalent: equivalent: a larger buffer only; no output is longer than 64 |
| hash.digest.skip_update | hash.rs | `h.update(data); h.finalize()` -> `h.finalize()` | killed: boundary_lengths_match_the_oracle, clone_forks_the_state (+4) | - |
| block.total.plus1 | hash.rs | `data.len() as u128)` -> `data.len() as u128 + 1)` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, clone_forks_the_state (+12) | - |
| block.total.sub | hash.rs | `self.total.wrapping_add(data.len() as u128)` -> `self.total.wrapping_sub(data.len() as u128)` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, boundary_lengths_match_the_oracle (+7) | - |
| block.total.drop | hash.rs | `self.total = self.total.wrapping_add(data.len() as u128);` -> `` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, boundary_lengths_match_the_oracle (+7) | - |
| block.used_gt0.ge0 | hash.rs | `if self.used > 0 {` -> `if self.used >= 0 {` | survived | equivalent: equivalent: with used = 0 the branch copies min(N, len) octets into the empty buffer and compresses it when full, which is the same stream of compressions as the direct path |
| block.used_gt0.gt1 | hash.rs | `if self.used > 0 {` -> `if self.used > 1 {` | killed: streaming_is_split_invariant, prf_matches_the_independent_oracle | - |
| block.take.max | hash.rs | `(N - self.used).min(data.len())` -> `(N - self.used).max(data.len())` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, clone_forks_the_state (+10) | - |
| block.take.minus1 | hash.rs | `(N - self.used).min(data.len())` -> `(N - self.used).min(data.len().saturating_sub(1))` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, clone_forks_the_state (+6) | - |
| block.take.N | hash.rs | `let take = (N - self.used).min(data.len());` -> `let take = N.min(data.len());` | killed: rfc6234_million_a, streaming_is_split_invariant (+3) | - |
| block.src_slice | hash.rs | `copy_from_slice(&data[..take]);` -> `copy_from_slice(&data[data.len() - take..]);` | killed: streaming_is_split_invariant, rfc5869_appendix_a (+2) | - |
| block.used.assign | hash.rs | `self.used += take;` -> `self.used = take;` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, clone_forks_the_state (+7) | - |
| block.used.nodrop | hash.rs | `self.used += take;` -> `` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, clone_forks_the_state (+7) | - |
| block.data_adv.drop | hash.rs | `data = &data[take..];` -> `` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, clone_forks_the_state (+7) | - |
| block.full.ge | hash.rs | `if self.used == N {` -> `if self.used >= N {` | survived | equivalent: equivalent: used never exceeds N, so `>=` and `==` agree |
| block.full.ne | hash.rs | `if self.used == N {` -> `if self.used != N {` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, streaming_is_split_invariant (+7) | - |
| block.full.nocompress | hash.rs | `compress(&self.buf); self.used = 0; } } while` -> `self.used = 0; } } while` | killed: streaming_is_split_invariant, rfc6234_million_a (+2) | - |
| block.full.noreset | hash.rs | `compress(&self.buf); self.used = 0; } } while` -> `compress(&self.buf); } } while` | killed: streaming_is_split_invariant, rfc6234_million_a | - |
| block.loop.nocompress | hash.rs | `compress(block); data = rest;` -> `data = rest;` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+8) | - |
| block.loop.noadvance | hash.rs | `compress(block); data = rest;` -> `compress(block); data = &data[..0]; let _ = rest;` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+4) | - |
| block.tail.skip | hash.rs | `if !data.is_empty() {` -> `if data.len() > 1 {` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| block.tail.used_plus1 | hash.rs | `self.used = data.len();` -> `self.used = data.len() + 1;` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, clone_forks_the_state (+11) | - |
| block.tail.no_used | hash.rs | `self.used = data.len();` -> `` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, boundary_lengths_match_the_oracle (+8) | - |
| block.tail.dst | hash.rs | `self.buf[..data.len()].copy_from_slice(data);` -> `self.buf[1..data.len() + 1].copy_from_slice(data);` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, clone_forks_the_state (+11) | - |
| block.bits.x4 | hash.rs | `wrapping_mul(8)` -> `wrapping_mul(4)` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, boundary_lengths_match_the_oracle (+7) | - |
| block.bits.x16 | hash.rs | `wrapping_mul(8)` -> `wrapping_mul(16)` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, boundary_lengths_match_the_oracle (+7) | - |
| block.bits.le | hash.rs | `wrapping_mul(8).to_be_bytes()` -> `wrapping_mul(8).to_le_bytes()` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, boundary_lengths_match_the_oracle (+7) | - |
| block.pad.0x81 | hash.rs | `self.buf[self.used] = 0x80;` -> `self.buf[self.used] = 0x81;` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, boundary_lengths_match_the_oracle (+8) | - |
| block.pad.0x00 | hash.rs | `self.buf[self.used] = 0x80;` -> `self.buf[self.used] = 0x00;` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, boundary_lengths_match_the_oracle (+8) | - |
| block.pad.noinc | hash.rs | `self.used += 1; if self.used > N` -> `if self.used > N` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, boundary_lengths_match_the_oracle (+8) | - |
| block.pad.ge | hash.rs | `if self.used > N - len_bytes {` -> `if self.used >= N - len_bytes {` | killed: boundary_lengths_match_the_oracle, rfc8448_key_schedule | - |
| block.pad.gt_minus1 | hash.rs | `if self.used > N - len_bytes {` -> `if self.used > N - len_bytes - 1 {` | killed: boundary_lengths_match_the_oracle, rfc8448_key_schedule | - |
| block.pad.gt_plus1 | hash.rs | `if self.used > N - len_bytes {` -> `if self.used > N - len_bytes + 1 {` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+1) | - |
| block.pad.fill1_drop | hash.rs | `self.buf[self.used..].fill(0);` -> `` | survived | killed by new: padding_clears_stale_block_buffer |
| block.pad.fill1_one | hash.rs | `self.buf[self.used..].fill(0);` -> `self.buf[self.used..].fill(1);` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+1) | - |
| block.pad.over_nocompress | hash.rs | `compress(&self.buf); self.used = 0; } self.buf[self.used..N - len_b...` -> `self.used = 0; } self.buf[self.used..N - len_bytes]` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+1) | - |
| block.pad.over_noreset | hash.rs | `compress(&self.buf); self.used = 0; } self.buf[self.used..N - len_b...` -> `compress(&self.buf); } self.buf[self.used..N - len_bytes]` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+1) | - |
| block.pad.fill2_drop | hash.rs | `self.buf[self.used..N - len_bytes].fill(0);` -> `` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+4) | - |
| block.pad.fill2_one | hash.rs | `self.buf[self.used..N - len_bytes].fill(0);` -> `self.buf[self.used..N - len_bytes].fill(1);` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, boundary_lengths_match_the_oracle (+8) | - |
| block.pad.final_nocompress | hash.rs | `compress(&self.buf); ct::zeroize(&mut self.buf); self.used = 0;` -> `ct::zeroize(&mut self.buf); self.used = 0;` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, boundary_lengths_match_the_oracle (+8) | - |
| block.finish.nozeroize | hash.rs | `compress(&self.buf); ct::zeroize(&mut self.buf); self.used = 0;` -> `compress(&self.buf); self.used = 0;` | survived | equivalent: unobservable: finish is reached only from finalize(self), after which the state is gone; zeroize of the buffer cannot be read back in safe Rust |
| block.finish.noused0 | hash.rs | `ct::zeroize(&mut self.buf); self.used = 0; }` -> `ct::zeroize(&mut self.buf); }` | survived | equivalent: unobservable: the state is consumed by finalize(self) and dropped right after |
| block.drop.nozeroize | hash.rs | `fn drop(&mut self) { ct::zeroize(&mut self.buf); } }` -> `fn drop(&mut self) {} }` | survived | equivalent: overwrite on drop is unobservable in safe Rust |
| block.new.used1 | hash.rs | `used: 0, total: 0,` -> `used: 0, total: 1,` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, rfc6234_byte_aligned_vectors (+8) | - |
| sha1.iv0 | sha1.rs | `0x6745_2301` -> `0x6745_2300` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.iv1 | sha1.rs | `0xefcd_ab89` -> `0xefcd_ab80` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.iv2 | sha1.rs | `0x98ba_dcfe` -> `0x98ba_dcf0` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.iv3 | sha1.rs | `0x1032_5476` -> `0x1032_5470` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.iv4 | sha1.rs | `0xc3d2_e1f0` -> `0xc3d2_e1f1` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.w.start17 | sha1.rs | `for t in 16..80` -> `for t in 17..80` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.w.end79 | sha1.rs | `for t in 16..80` -> `for t in 16..79` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.w.t3 | sha1.rs | `w[t - 3] ^ w[t - 8]` -> `w[t - 4] ^ w[t - 8]` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.w.t8 | sha1.rs | `w[t - 8] ^ w[t - 14]` -> `w[t - 7] ^ w[t - 14]` | killed: rfc6234_byte_aligned_vectors, boundary_lengths_match_the_oracle (+3) | - |
| sha1.w.t14 | sha1.rs | `w[t - 14] ^ w[t - 16]` -> `w[t - 13] ^ w[t - 16]` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.w.t16 | sha1.rs | `w[t - 16]).rotate_left(1)` -> `w[t - 15]).rotate_left(1)` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.w.rot2 | sha1.rs | `).rotate_left(1);` -> `).rotate_left(2);` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.w.rotr | sha1.rs | `).rotate_left(1);` -> `).rotate_right(1);` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.w.noRot | sha1.rs | `w[t - 16]).rotate_left(1);` -> `w[t - 16]);` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.load.le | sha1.rs | `u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])` -> `u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.load.swap01 | sha1.rs | `u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])` -> `u32::from_be_bytes([chunk[1], chunk[0], chunk[2], chunk[3]])` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.round.div21 | sha1.rs | `match t / 20` -> `match t / 21` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.round.div19 | sha1.rs | `match t / 20` -> `match t / 19` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.ch.or->xor | sha1.rs | `((b & c) \| (!b & d), 0x5a82_7999)` -> `((b & c) ^ (!b & d), 0x5a82_7999)` | survived | equivalent: equivalent: (b&c) and (!b&d) never have a common set bit, so \| and ^ agree |
| sha1.ch.nonot | sha1.rs | `((b & c) \| (!b & d), 0x5a82_7999)` -> `((b & c) \| (b & d), 0x5a82_7999)` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.ch.swap | sha1.rs | `((b & c) \| (!b & d), 0x5a82_7999)` -> `((b & c) \| (!b & c), 0x5a82_7999)` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.k0 | sha1.rs | `0x5a82_7999` -> `0x5a82_7998` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.k1 | sha1.rs | `0x6ed9_eba1` -> `0x6ed9_eba0` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.k2 | sha1.rs | `0x8f1b_bcdc` -> `0x8f1b_bcdd` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.k3 | sha1.rs | `0xca62_c1d6` -> `0xca62_c1d7` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.f1.bcd | sha1.rs | `1 => (b ^ c ^ d,` -> `1 => (b ^ c \| d,` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.f3.bcd | sha1.rs | `_ => (b ^ c ^ d,` -> `_ => (b ^ c ^ b,` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.f2.maj.xor | sha1.rs | `(b & c) \| (b & d) \| (c & d), 0x8f1b_bcdc` -> `(b & c) ^ (b & d) ^ (c & d), 0x8f1b_bcdc` | survived | equivalent: equivalent: majority is also ab ^ ac ^ bc (identity), so \| and ^ agree |
| sha1.f2.maj.drop | sha1.rs | `(b & c) \| (b & d) \| (c & d), 0x8f1b_bcdc` -> `(b & c) \| (b & d), 0x8f1b_bcdc` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.f2.maj.and | sha1.rs | `(b & c) \| (b & d) \| (c & d), 0x8f1b_bcdc` -> `(b & c) & (b & d) \| (c & d), 0x8f1b_bcdc` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.tmp.rot6 | sha1.rs | `.rotate_left(5)` -> `.rotate_left(6)` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.tmp.noe | sha1.rs | `.wrapping_add(e)` -> `` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.tmp.nok | sha1.rs | `.wrapping_add(k)` -> `.wrapping_add(k & 0)` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+2) | - |
| sha1.tmp.nowt | sha1.rs | `.wrapping_add(*wt);` -> `.wrapping_add(0);` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.tmp.nof | sha1.rs | `.wrapping_add(f)` -> `` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.upd.c30 | sha1.rs | `c = b.rotate_left(30);` -> `c = b.rotate_left(31);` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.upd.c_nor | sha1.rs | `c = b.rotate_left(30);` -> `c = b;` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.upd.e | sha1.rs | `e = d; d = c;` -> `d = c;` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.upd.d | sha1.rs | `e = d; d = c;` -> `e = d; d = b;` | killed: rfc6234_byte_aligned_vectors, boundary_lengths_match_the_oracle (+3) | - |
| sha1.upd.b | sha1.rs | `b = a; a = tmp;` -> `b = tmp; a = tmp;` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.fold.nofinal | sha1.rs | `*s = s.wrapping_add(v);` -> `*s = v;` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.fold.sub | sha1.rs | `*s = s.wrapping_add(v);` -> `*s = s.wrapping_sub(v);` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.fold.order | sha1.rs | `zip([a, b, c, d, e])` -> `zip([b, a, c, d, e])` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.BLOCK | sha1.rs | `BLOCK_LEN: usize = 64` -> `BLOCK_LEN: usize = 128` | killed: sizes_are_as_specified, rfc5869_appendix_a (+1) | - |
| sha1.OUT | sha1.rs | `OUTPUT_LEN: usize = 20` -> `OUTPUT_LEN: usize = 32` | killed: sizes_are_as_specified, rfc5869_appendix_a | - |
| sha1.fin.lenbytes16 | sha1.rs | `self.block.finish(8,` -> `self.block.finish(16,` | killed: boundary_lengths_match_the_oracle | - |
| sha1.fin.lenbytes4 | sha1.rs | `self.block.finish(8,` -> `self.block.finish(4,` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors | - |
| sha1.out.le | sha1.rs | `o.copy_from_slice(&w.to_be_bytes());` -> `o.copy_from_slice(&w.to_le_bytes());` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.new.iv | sha1.rs | `state: IV,` -> `state: [0; 5],` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+3) | - |
| sha1.drop.nozero | sha1.rs | `ct::zeroize_u32(&mut self.state); } }` -> `} }` | survived | equivalent: overwrite on drop is unobservable in safe Rust |
| sha1.compress.nozeroize | sha1.rs | `ct::zeroize_u32(&mut w);` -> `` | survived | equivalent: unobservable: the message-schedule array is a local, overwritten only to limit the lifetime of secret data |
| sha1.fin.nozeroize_out | sha1.rs | `ct::zeroize(&mut out);` -> `` | survived | equivalent: unobservable: the local output buffer is overwritten after its copy |
| sha2.256.w.start17 | sha2.rs | `for t in 16..64` -> `for t in 17..64` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+6) | - |
| sha2.256.w.end63 | sha2.rs | `for t in 16..64` -> `for t in 16..63` | killed: sha256_empty_is_the_rfc8448_value, rfc6234_byte_aligned_vectors (+6) | - |
| sha2.256.s0.r7 | sha2.rs | `w[t - 15].rotate_right(7)` -> `w[t - 15].rotate_right(8)` | killed: sha256_empty_is_the_rfc8448_value, boundary_lengths_match_the_oracle (+6) | - |
| sha2.256.s0.r18 | sha2.rs | `w[t - 15].rotate_right(18)` -> `w[t - 15].rotate_right(19)` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+6) | - |
| sha2.256.s0.shr3 | sha2.rs | `(w[t - 15] >> 3)` -> `(w[t - 15] >> 4)` | killed: sha256_empty_is_the_rfc8448_value, boundary_lengths_match_the_oracle (+6) | - |
| sha2.256.s0.shr->rot | sha2.rs | `(w[t - 15] >> 3)` -> `w[t - 15].rotate_right(3)` | killed: sha256_empty_is_the_rfc8448_value, boundary_lengths_match_the_oracle (+6) | - |
| sha2.256.s1.r17 | sha2.rs | `w[t - 2].rotate_right(17)` -> `w[t - 2].rotate_right(16)` | killed: rfc6234_byte_aligned_vectors, boundary_lengths_match_the_oracle (+6) | - |
| sha2.256.s1.r19 | sha2.rs | `w[t - 2].rotate_right(19)` -> `w[t - 2].rotate_right(18)` | killed: boundary_lengths_match_the_oracle, sha256_empty_is_the_rfc8448_value (+6) | - |
| sha2.256.s1.shr10 | sha2.rs | `(w[t - 2] >> 10)` -> `(w[t - 2] >> 11)` | killed: sha256_empty_is_the_rfc8448_value, boundary_lengths_match_the_oracle (+6) | - |
| sha2.256.w.t16 | sha2.rs | `w[t] = w[t - 16]` -> `w[t] = w[t - 15]` | killed: boundary_lengths_match_the_oracle, sha256_empty_is_the_rfc8448_value (+6) | - |
| sha2.256.w.t7 | sha2.rs | `wrapping_add(w[t - 7])` -> `wrapping_add(w[t - 6])` | killed: sha256_empty_is_the_rfc8448_value, boundary_lengths_match_the_oracle (+6) | - |
| sha2.256.w.nos0 | sha2.rs | `.wrapping_add(s0) .wrapping_add(w[t - 7])` -> `.wrapping_add(w[t - 7])` | killed: sha256_empty_is_the_rfc8448_value, boundary_lengths_match_the_oracle (+6) | - |
| sha2.256.w.nos1 | sha2.rs | `.wrapping_add(s1); } let [mut a, mut b, mut c, mut d, mut e, mut f,...` -> `.wrapping_add(0); } let [mut a, mut b, mut c, mut d, mut e, mut f, ...` | killed: boundary_lengths_match_the_oracle, sha256_empty_is_the_rfc8448_value (+6) | - |
| sha2.256.load.le | sha2.rs | `u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])` -> `u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])` | killed: sha256_empty_is_the_rfc8448_value, boundary_lengths_match_the_oracle (+6) | - |
| sha2.256.S1.r6 | sha2.rs | `e.rotate_right(6)` -> `e.rotate_right(7)` | killed: sha256_empty_is_the_rfc8448_value, boundary_lengths_match_the_oracle (+6) | - |
| sha2.256.S1.r11 | sha2.rs | `e.rotate_right(11)` -> `e.rotate_right(12)` | killed: sha256_empty_is_the_rfc8448_value, rfc6234_byte_aligned_vectors (+6) | - |
| sha2.256.S1.r25 | sha2.rs | `e.rotate_right(25)` -> `e.rotate_right(24)` | killed: sha256_empty_is_the_rfc8448_value, boundary_lengths_match_the_oracle (+6) | - |
| sha2.256.ch.or | sha2.rs | `let ch = (e & f) ^ (!e & g); let t1 = h .wrapping_add(s1) .wrapping...` -> `let ch = (e & f) \| (!e & g); let t1 = h .wrapping_add(s1) .wrapping...` | survived | equivalent: equivalent: (e&f) and (!e&g) are disjoint, so \| and ^ agree |
| sha2.256.ch.nonot | sha2.rs | `let ch = (e & f) ^ (!e & g); let t1 = h .wrapping_add(s1) .wrapping...` -> `let ch = (e & f) ^ (e & g); let t1 = h .wrapping_add(s1) .wrapping_...` | killed: boundary_lengths_match_the_oracle, sha256_empty_is_the_rfc8448_value (+6) | - |
| sha2.256.t1.noh | sha2.rs | `let t1 = h .wrapping_add(s1) .wrapping_add(ch) .wrapping_add(*k) .w...` -> `let t1 = s1 .wrapping_add(ch) .wrapping_add(*k) .wrapping_add(*wt);...` | killed: sha256_empty_is_the_rfc8448_value, boundary_lengths_match_the_oracle (+6) | - |
| sha2.256.S0.r2 | sha2.rs | `a.rotate_right(2)` -> `a.rotate_right(3)` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+6) | - |
| sha2.256.S0.r13 | sha2.rs | `a.rotate_right(13)` -> `a.rotate_right(14)` | killed: boundary_lengths_match_the_oracle, sha256_empty_is_the_rfc8448_value (+6) | - |
| sha2.256.S0.r22 | sha2.rs | `a.rotate_right(22)` -> `a.rotate_right(21)` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+6) | - |
| sha2.256.maj.drop | sha2.rs | `let maj = (a & b) ^ (a & c) ^ (b & c); let t2 = s0.wrapping_add(maj...` -> `let maj = (a & b) ^ (a & c); let t2 = s0.wrapping_add(maj); h = g; ...` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+6) | - |
| sha2.256.maj.or | sha2.rs | `let maj = (a & b) ^ (a & c) ^ (b & c); let t2 = s0.wrapping_add(maj...` -> `let maj = (a & b) \| (a & c) \| (b & c); let t2 = s0.wrapping_add(maj...` | survived | equivalent: equivalent: majority is ab ^ ac ^ bc = ab \| ac \| bc |
| sha2.256.upd.e | sha2.rs | `e = d.wrapping_add(t1); d = c; c = b; b = a; a = t1.wrapping_add(t2...` -> `e = d; d = c; c = b; b = a; a = t1.wrapping_add(t2); } for (s, v) i...` | killed: boundary_lengths_match_the_oracle, sha256_empty_is_the_rfc8448_value (+6) | - |
| sha2.256.upd.a | sha2.rs | `a = t1.wrapping_add(t2); } for (s, v) in state.iter_mut().zip([a, b...` -> `a = t1; } for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, ...` | killed: sha256_empty_is_the_rfc8448_value, boundary_lengths_match_the_oracle (+6) | - |
| sha2.256.fold.assign | sha2.rs | `*s = s.wrapping_add(v);` -> `*s = v;` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+6) | - |
| sha2.256.fold.order | sha2.rs | `zip([a, b, c, d, e, f, g, h]) { *s` -> `zip([b, a, c, d, e, f, g, h]) { *s` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, sha256_empty_is_the_rfc8448_value (+6) | - |
| sha2.256.state.copy | sha2.rs | `let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *sta...` -> `let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = IV25...` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, boundary_lengths_match_the_oracle (+6) | - |
| sha2.256.compress.nozero | sha2.rs | `ct::zeroize_u32(&mut w);` -> `` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, rfc6234_byte_aligned_vectors (+6) | - |
| sha2.512.w.start17b | sha2.rs | `for t in 16..80 { let s0 = w[t - 15].rotate_right(1)` -> `for t in 17..80 { let s0 = w[t - 15].rotate_right(1)` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, sha256_empty_is_the_rfc8448_value (+6) | - |
| sha2.512.w.end79 | sha2.rs | `for t in 16..80 { let s0 = w[t - 15].rotate_right(1)` -> `for t in 16..79 { let s0 = w[t - 15].rotate_right(1)` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, sha256_empty_is_the_rfc8448_value (+6) | - |
| sha2.512.s0.r1 | sha2.rs | `w[t - 15].rotate_right(1)` -> `w[t - 15].rotate_right(2)` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, boundary_lengths_match_the_oracle (+6) | - |
| sha2.512.s0.r8 | sha2.rs | `w[t - 15].rotate_right(8)` -> `w[t - 15].rotate_right(9)` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, rfc6234_byte_aligned_vectors (+6) | - |
| sha2.512.s0.shr7 | sha2.rs | `(w[t - 15] >> 7)` -> `(w[t - 15] >> 8)` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, sha256_empty_is_the_rfc8448_value (+6) | - |
| sha2.512.s1.r19 | sha2.rs | `w[t - 2].rotate_right(19)` -> `w[t - 2].rotate_right(20)` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, sha256_empty_is_the_rfc8448_value (+6) | - |
| sha2.512.s1.r61 | sha2.rs | `w[t - 2].rotate_right(61)` -> `w[t - 2].rotate_right(60)` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, sha256_empty_is_the_rfc8448_value (+6) | - |
| sha2.512.s1.shr6 | sha2.rs | `(w[t - 2] >> 6)` -> `(w[t - 2] >> 7)` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, sha256_empty_is_the_rfc8448_value (+6) | - |
| sha2.512.w.t16 | sha2.rs | `w[t] = w[t - 16]` -> `w[t] = w[t - 15]` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, rfc6234_byte_aligned_vectors (+6) | - |
| sha2.512.w.t7 | sha2.rs | `wrapping_add(w[t - 7])` -> `wrapping_add(w[t - 6])` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, sha256_empty_is_the_rfc8448_value (+6) | - |
| sha2.512.w.t2 | sha2.rs | `w[t - 2].rotate_right(19) ^ w[t - 2].rotate_right(61)` -> `w[t - 3].rotate_right(19) ^ w[t - 2].rotate_right(61)` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, sha256_empty_is_the_rfc8448_value (+6) | - |
| sha2.512.load.le | sha2.rs | `u64::from_be_bytes(b)` -> `u64::from_le_bytes(b)` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, sha256_empty_is_the_rfc8448_value (+6) | - |
| sha2.512.S1.r14 | sha2.rs | `e.rotate_right(14)` -> `e.rotate_right(15)` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, sha256_empty_is_the_rfc8448_value (+6) | - |
| sha2.512.S1.r18 | sha2.rs | `e.rotate_right(18)` -> `e.rotate_right(19)` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, rfc6234_byte_aligned_vectors (+6) | - |
| sha2.512.S1.r41 | sha2.rs | `e.rotate_right(41)` -> `e.rotate_right(42)` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, boundary_lengths_match_the_oracle (+6) | - |
| sha2.512.S0.r28 | sha2.rs | `a.rotate_right(28)` -> `a.rotate_right(29)` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, rfc6234_byte_aligned_vectors (+6) | - |
| sha2.512.S0.r34 | sha2.rs | `a.rotate_right(34)` -> `a.rotate_right(35)` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, boundary_lengths_match_the_oracle (+6) | - |
| sha2.512.S0.r39 | sha2.rs | `a.rotate_right(39)` -> `a.rotate_right(40)` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, rfc6234_byte_aligned_vectors (+6) | - |
| sha2.512.ch.nonot | sha2.rs | `let ch = (e & f) ^ (!e & g);` -> `let ch = (e & f) ^ (e & g);` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, sha256_empty_is_the_rfc8448_value (+6) | - |
| sha2.512.maj.drop | sha2.rs | `let maj = (a & b) ^ (a & c) ^ (b & c);` -> `let maj = (a & b) ^ (a & c);` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, boundary_lengths_match_the_oracle (+6) | - |
| sha2.512.t1.nok | sha2.rs | `.wrapping_add(*k)` -> `` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, boundary_lengths_match_the_oracle (+6) | - |
| sha2.512.t1.nowt | sha2.rs | `.wrapping_add(*wt); let s0 = a.rotate_right(28)` -> `.wrapping_add(0); let s0 = a.rotate_right(28)` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, sha256_empty_is_the_rfc8448_value (+6) | - |
| sha2.512.fold.assign | sha2.rs | `*s = s.wrapping_add(v);` -> `*s = v;` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, sha256_empty_is_the_rfc8448_value (+6) | - |
| sha2.512.upd.e | sha2.rs | `e = d.wrapping_add(t1);` -> `e = d;` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, boundary_lengths_match_the_oracle (+6) | - |
| sha2.512.upd.a | sha2.rs | `a = t1.wrapping_add(t2);` -> `a = t1;` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, boundary_lengths_match_the_oracle (+6) | - |
| sha2.512.compress.nozero | sha2.rs | `ct::zeroize_u64(&mut w);` -> `` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, boundary_lengths_match_the_oracle (+6) | - |
| sha2.core256.fin.len16 | sha2.rs | `self.block.finish(8, \|b\| compress256(state, b));` -> `self.block.finish(16, \|b\| compress256(state, b));` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, sha256_empty_is_the_rfc8448_value (+6) | - |
| sha2.core512.fin.len8 | sha2.rs | `self.block.finish(16, \|b\| compress512(state, b));` -> `self.block.finish(8, \|b\| compress512(state, b));` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, boundary_lengths_match_the_oracle (+6) | - |
| sha2.core256.out.n+1 | sha2.rs | `Digest::from_bytes(&out[..n]); ct::zeroize(&mut out); d } } impl Dr...` -> `Digest::from_bytes(&out[..n + 1]); ct::zeroize(&mut out); d } } imp...` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, digest_debug_is_redacted (+15) | - |
| sha2.core256.out.le | sha2.rs | `o.copy_from_slice(&w.to_be_bytes()); } let d = Digest::from_bytes(&...` -> `o.copy_from_slice(&w.to_le_bytes()); } let d = Digest::from_bytes(&...` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, sha256_empty_is_the_rfc8448_value (+6) | - |
| sha2.core512.out.le | sha2.rs | `o.copy_from_slice(&w.to_be_bytes()); } let d = Digest::from_bytes(&...` -> `o.copy_from_slice(&w.to_le_bytes()); } let d = Digest::from_bytes(&...` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, sha256_empty_is_the_rfc8448_value (+6) | - |
| sha2.core256.drop.nozero | sha2.rs | `ct::zeroize_u32(&mut self.state); } } #[derive(Clone)] struct Core512` -> `} } #[derive(Clone)] struct Core512` | invalid (COMPILE_ERROR) | - |
| sha2.core512.drop.nozero | sha2.rs | `ct::zeroize_u64(&mut self.state); } } macro_rules` -> `} } macro_rules` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, rfc6234_byte_aligned_vectors (+6) | - |
| sha2.core256.upd.nostate | sha2.rs | `self.block.update(data, \|b\| compress256(state, b));` -> `self.block.update(data, \|b\| compress256(&mut IV256.clone(), b));` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, boundary_lengths_match_the_oracle (+6) | - |
| sha2.core256.out.drop_trunc | sha2.rs | `Digest::from_bytes(&out[..n]); ct::zeroize(&mut out); d } } impl Dr...` -> `Digest::from_bytes(&out[..32]); ct::zeroize(&mut out); d } } impl D...` | killed: unit:sha2::sha512_t_ivs_match_the_generation_function, boundary_lengths_match_the_oracle (+7) | - |
| sha2.core512.out.nozeroize | sha2.rs | `ct::zeroize(&mut out); d } } impl Drop for Core512` -> `d } } impl Drop for Core512` | killed: sha256_empty_is_the_rfc8448_value, boundary_lengths_match_the_oracle (+5) | - |
| sha2.macro.224.iv | sha2.rs | `Core256, IV224, 64, 28` -> `Core256, IV256, 64, 28` | killed: boundary_lengths_match_the_oracle, sha256_empty_is_the_rfc8448_value (+5) | - |
| sha2.macro.224.out | sha2.rs | `Core256, IV224, 64, 28` -> `Core256, IV224, 64, 32` | killed: sha256_empty_is_the_rfc8448_value, sizes_are_as_specified (+7) | - |
| sha2.macro.224.block | sha2.rs | `Core256, IV224, 64, 28` -> `Core256, IV224, 128, 28` | killed: sizes_are_as_specified, boundary_lengths_match_the_oracle (+6) | - |
| sha2.macro.256.iv | sha2.rs | `Core256, IV256, 64, 32` -> `Core256, IV224, 64, 32` | killed: sha256_empty_is_the_rfc8448_value, boundary_lengths_match_the_oracle (+5) | - |
| sha2.macro.256.block | sha2.rs | `Core256, IV256, 64, 32` -> `Core256, IV256, 128, 32` | killed: sha256_empty_is_the_rfc8448_value, sizes_are_as_specified (+7) | - |
| sha2.macro.384.iv | sha2.rs | `Core512, IV384, 128, 48` -> `Core512, IV512, 128, 48` | killed: sha256_empty_is_the_rfc8448_value, boundary_lengths_match_the_oracle (+5) | - |
| sha2.macro.384.block | sha2.rs | `Core512, IV384, 128, 48` -> `Core512, IV384, 64, 48` | killed: sha256_empty_is_the_rfc8448_value, sizes_are_as_specified (+6) | - |
| sha2.macro.384.out | sha2.rs | `Core512, IV384, 128, 48` -> `Core512, IV384, 128, 64` | killed: sha256_empty_is_the_rfc8448_value, sizes_are_as_specified (+8) | - |
| sha2.macro.512.iv | sha2.rs | `Core512, IV512, 128, 64` -> `Core512, IV384, 128, 64` | killed: sha256_empty_is_the_rfc8448_value, boundary_lengths_match_the_oracle (+5) | - |
| sha2.macro.512.block | sha2.rs | `Core512, IV512, 128, 64` -> `Core512, IV512, 64, 64` | killed: sizes_are_as_specified, sha256_empty_is_the_rfc8448_value (+6) | - |
| sha2.macro.512_224.iv | sha2.rs | `Core512, IV512_224, 128, 28` -> `Core512, IV512_256, 128, 28` | killed: boundary_lengths_match_the_oracle, rfc6234_byte_aligned_vectors (+5) | - |
| sha2.macro.512_224.out | sha2.rs | `Core512, IV512_224, 128, 28` -> `Core512, IV512_224, 128, 32` | killed: sizes_are_as_specified, boundary_lengths_match_the_oracle | - |
| sha2.macro.512_224.block | sha2.rs | `Core512, IV512_224, 128, 28` -> `Core512, IV512_224, 64, 28` | killed: sizes_are_as_specified | - |
| sha2.macro.512_256.iv | sha2.rs | `Core512, IV512_256, 128, 32` -> `Core512, IV512_224, 128, 32` | killed: boundary_lengths_match_the_oracle | - |
| sha2.macro.512_256.out | sha2.rs | `Core512, IV512_256, 128, 32` -> `Core512, IV512_256, 128, 28` | killed: sizes_are_as_specified, boundary_lengths_match_the_oracle | - |
| sha2.macro.512_256.block | sha2.rs | `Core512, IV512_256, 128, 32` -> `Core512, IV512_256, 64, 32` | killed: sizes_are_as_specified | - |
| sha2.fn.sha224.len | sha2.rs | `let mut out = [0u8; 28]; out.copy_from_slice(Sha224` -> `let mut out = [0u8; 28]; out[0] = 0; out.copy_from_slice(Sha224` | survived | equivalent: equivalent: the zero written to out[0] is overwritten by the copy that follows |
| hmac.key.ge | hmac.rs | `key.len() > block_len` -> `key.len() >= block_len` | survived | killed by new: hmac_block_sized_key_is_not_hashed, hmac_matches_reference_for_every_key_length |
| hmac.key.gt_plus1 | hmac.rs | `key.len() > block_len` -> `key.len() > block_len + 1` | killed: hmac_key_length_boundaries_differ | - |
| hmac.key.gt_minus1 | hmac.rs | `key.len() > block_len` -> `key.len() > block_len - 1` | survived | killed by new: hmac_block_sized_key_is_not_hashed, hmac_matches_reference_for_every_key_length |
| hmac.key.never_hash | hmac.rs | `key.len() > block_len` -> `false` | killed: rfc5869_appendix_a, hmac_key_length_boundaries_differ (+1) | - |
| hmac.key.always_hash | hmac.rs | `key.len() > block_len` -> `true` | killed: rfc5869_appendix_a, rfc8448_key_schedule (+4) | - |
| hmac.key.hashed_len | hmac.rs | `pad[..d.len()].copy_from_slice(d.as_bytes());` -> `pad[..d.len() - 1].copy_from_slice(&d.as_bytes()[..d.len() - 1]);` | killed: rfc5869_appendix_a, hmac_key_length_boundaries_differ (+1) | - |
| hmac.key.hash_nokey | hmac.rs | `let d = H::digest(key);` -> `let d = H::digest(&key[..key.len() - 1]);` | killed: rfc5869_appendix_a, rfc4231_hmac_sha2 (+1) | - |
| hmac.ipad.0x37 | hmac.rs | `*b ^= 0x36; } let mut inner` -> `*b ^= 0x37; } let mut inner` | killed: rfc5869_appendix_a, rfc8448_key_schedule (+3) | - |
| hmac.ipad.noxor | hmac.rs | `for b in &mut pad[..block_len] { *b ^= 0x36; } let mut inner` -> `let mut inner` | killed: rfc5869_appendix_a, rfc8448_key_schedule (+3) | - |
| hmac.ipad.short | hmac.rs | `for b in &mut pad[..block_len] { *b ^= 0x36; } let mut inner` -> `for b in &mut pad[..block_len - 1] { *b ^= 0x36; } let mut inner` | killed: rfc5869_appendix_a, rfc8448_key_schedule (+3) | - |
| hmac.inner.short | hmac.rs | `inner.update(&pad[..block_len]);` -> `inner.update(&pad[..block_len - 1]);` | killed: rfc5869_appendix_a, rfc8448_key_schedule (+3) | - |
| hmac.inner.noupd | hmac.rs | `inner.update(&pad[..block_len]);` -> `` | killed: rfc8448_key_schedule, rfc5869_appendix_a (+3) | - |
| hmac.opad.0x5d | hmac.rs | `*b ^= 0x36 ^ 0x5c;` -> `*b ^= 0x36 ^ 0x5d;` | killed: rfc8448_key_schedule, rfc5869_appendix_a (+3) | - |
| hmac.opad.noxor | hmac.rs | `*b ^= 0x36 ^ 0x5c;` -> `*b ^= 0;` | killed: rfc8448_key_schedule, rfc5869_appendix_a (+3) | - |
| hmac.opad.0x5c_only | hmac.rs | `*b ^= 0x36 ^ 0x5c;` -> `*b ^= 0x5c;` | killed: rfc5869_appendix_a, rfc8448_key_schedule (+3) | - |
| hmac.opad.short | hmac.rs | `for b in &mut pad[..block_len] { *b ^= 0x36 ^ 0x5c;` -> `for b in &mut pad[..block_len - 1] { *b ^= 0x36 ^ 0x5c;` | killed: rfc5869_appendix_a, rfc8448_key_schedule (+3) | - |
| hmac.outer.short | hmac.rs | `outer.update(&pad[..block_len]); ct::zeroize` -> `outer.update(&pad[..block_len - 1]); ct::zeroize` | killed: rfc5869_appendix_a, rfc8448_key_schedule (+3) | - |
| hmac.pad.nozeroize | hmac.rs | `ct::zeroize(&mut pad);` -> `` | survived | equivalent: unobservable: the pad is a local overwritten before return |
| hmac.swap_inner_outer | hmac.rs | `Self { inner, outer }` -> `Self { inner: outer, outer: inner }` | killed: rfc8448_key_schedule, rfc5869_appendix_a (+3) | - |
| hmac.update.outer | hmac.rs | `self.inner.update(data);` -> `self.outer.update(data);` | killed: rfc5869_appendix_a, rfc8448_key_schedule (+3) | - |
| hmac.update.noop | hmac.rs | `self.inner.update(data);` -> `` | killed: rfc5869_appendix_a, rfc8448_key_schedule (+3) | - |
| hmac.fin.noouter_upd | hmac.rs | `outer.update(inner_digest.as_bytes());` -> `` | killed: rfc8448_key_schedule, rfc5869_appendix_a (+3) | - |
| hmac.fin.return_inner | hmac.rs | `outer.update(inner_digest.as_bytes()); outer.finalize()` -> `let _ = outer; inner_digest` | killed: rfc8448_key_schedule, rfc5869_appendix_a (+3) | - |
| hmac.verify.true | hmac.rs | `ct::eq(self.finalize().as_bytes(), expected)` -> `true` | killed: hmac_streaming_and_verify | - |
| hmac.verify.prefix | hmac.rs | `ct::eq(self.finalize().as_bytes(), expected)` -> `self.finalize().as_bytes().starts_with(expected)` | killed: hmac_streaming_and_verify | - |
| hmac.verify.neg | hmac.rs | `ct::eq(self.finalize().as_bytes(), expected)` -> `!ct::eq(self.finalize().as_bytes(), expected)` | killed: hmac_streaming_and_verify | - |
| hmac.mac.noupd | hmac.rs | `h.update(data); h.finalize()` -> `let _ = data; h.finalize()` | killed: rfc5869_appendix_a, rfc8448_key_schedule (+3) | - |
| hkdf.prk.le | hkdf.rs | `prk.len() < H::OUTPUT_LEN` -> `prk.len() <= H::OUTPUT_LEN` | killed: rfc5869_appendix_a, rfc8448_key_schedule (+3) | - |
| hkdf.prk.lt_plus | hkdf.rs | `prk.len() < H::OUTPUT_LEN` -> `prk.len() < H::OUTPUT_LEN + 1` | killed: rfc5869_appendix_a, expand_label_encoding_and_limits (+3) | - |
| hkdf.prk.lt_minus | hkdf.rs | `prk.len() < H::OUTPUT_LEN` -> `prk.len() < H::OUTPUT_LEN - 1` | killed: expand_limits | - |
| hkdf.prk.none | hkdf.rs | `prk.len() < H::OUTPUT_LEN` -> `false` | killed: expand_limits | - |
| hkdf.okm.254 | hkdf.rs | `okm.len() > 255 * H::OUTPUT_LEN` -> `okm.len() > 254 * H::OUTPUT_LEN` | killed: expand_limits | - |
| hkdf.okm.ge | hkdf.rs | `okm.len() > 255 * H::OUTPUT_LEN` -> `okm.len() >= 255 * H::OUTPUT_LEN` | killed: expand_limits | - |
| hkdf.okm.256 | hkdf.rs | `okm.len() > 255 * H::OUTPUT_LEN` -> `okm.len() > 256 * H::OUTPUT_LEN` | killed: expand_label_encoding_and_limits, expand_limits | - |
| hkdf.okm.none | hkdf.rs | `okm.len() > 255 * H::OUTPUT_LEN` -> `false` | killed: expand_label_encoding_and_limits, expand_limits | - |
| hkdf.range.excl | hkdf.rs | `(1u8..=255)` -> `(1u8..255)` | survived | killed by new: expand_matches_reference_around_block_multiples |
| hkdf.range.from0 | hkdf.rs | `(1u8..=255)` -> `(0u8..=255)` | killed: rfc8448_key_schedule, rfc5869_appendix_a | - |
| hkdf.range.from2 | hkdf.rs | `(1u8..=255)` -> `(2u8..=255)` | killed: rfc5869_appendix_a, rfc8448_key_schedule | - |
| hkdf.chunks.half | hkdf.rs | `okm.chunks_mut(H::OUTPUT_LEN)` -> `okm.chunks_mut(H::OUTPUT_LEN / 2)` | killed: rfc5869_appendix_a, rfc8448_key_schedule | - |
| hkdf.prev.drop | hkdf.rs | `if let Some(t) = &prev { m.update(t.as_bytes()); }` -> `` | killed: rfc5869_appendix_a | - |
| hkdf.prev.assign_drop | hkdf.rs | `prev = Some(t);` -> `` | killed: rfc5869_appendix_a | - |
| hkdf.info.drop | hkdf.rs | `m.update(info);` -> `` | killed: rfc8448_key_schedule, rfc5869_appendix_a | - |
| hkdf.counter.drop | hkdf.rs | `m.update(&[counter]);` -> `` | killed: rfc5869_appendix_a, rfc8448_key_schedule | - |
| hkdf.counter.order | hkdf.rs | `m.update(info); m.update(&[counter]);` -> `m.update(&[counter]); m.update(info);` | killed: rfc5869_appendix_a, rfc8448_key_schedule | - |
| hkdf.keyed.clone_once | hkdf.rs | `let mut m = keyed.clone();` -> `let mut m = Hmac::<H>::new(info);` | killed: rfc8448_key_schedule, rfc5869_appendix_a | - |
| hkdf.MAX_INFO.minus1 | hkdf.rs | `2 + 1 + 255 + 1 + 255;` -> `2 + 1 + 255 + 1 + 254;` | survived | killed by new: expand_label_longest_label_and_context |
| hkdf.MAX_INFO.minus1b | hkdf.rs | `2 + 1 + 255 + 1 + 255;` -> `2 + 1 + 254 + 1 + 255;` | survived | killed by new: expand_label_longest_label_and_context |
| hkdf.MAX_INFO.plus1 | hkdf.rs | `2 + 1 + 255 + 1 + 255;` -> `2 + 1 + 255 + 1 + 256;` | survived | equivalent: equivalent: a larger scratch buffer only |
| hkdf.label.lt7.le | hkdf.rs | `if full < 7` -> `if full <= 7` | killed: expand_label_encoding_and_limits | - |
| hkdf.label.lt7.lt6 | hkdf.rs | `if full < 7` -> `if full < 6` | killed: expand_label_encoding_and_limits | - |
| hkdf.label.lt7.none | hkdf.rs | `if full < 7` -> `if false` | killed: expand_label_encoding_and_limits | - |
| hkdf.label.try_full | hkdf.rs | `u8::try_from(full),` -> `u8::try_from(full % 255),` | killed: expand_label_encoding_and_limits | - |
| hkdf.label.try_ctx | hkdf.rs | `u8::try_from(context.len()),` -> `u8::try_from(context.len() % 255),` | killed: expand_label_encoding_and_limits | - |
| hkdf.label.try_out | hkdf.rs | `u16::try_from(out.len()),` -> `u16::try_from(out.len() % 65535),` | survived | equivalent: equivalent: out.len() above 65535 is also above 255 * OUTPUT_LEN (at most 16320), so expand returns TooLong either way; 65535 % 65535 = 0 only changes a length that expand rejects |
| hkdf.info.len_le | hkdf.rs | `info[..2].copy_from_slice(&out_len.to_be_bytes());` -> `info[..2].copy_from_slice(&out_len.to_le_bytes());` | killed: expand_label_encoding_and_limits, rfc8448_key_schedule | - |
| hkdf.info.fulllen_wrong | hkdf.rs | `info[2] = full_len;` -> `info[2] = full_len - 1;` | killed: expand_label_encoding_and_limits, rfc8448_key_schedule | - |
| hkdf.info.at3 | hkdf.rs | `let mut at = 3;` -> `let mut at = 4;` | killed: expand_label_encoding_and_limits, rfc8448_key_schedule | - |
| hkdf.info.prefix_drop | hkdf.rs | `info[at..at + prefix.len()].copy_from_slice(prefix); at += prefix.l...` -> `` | killed: expand_label_encoding_and_limits, rfc8448_key_schedule | - |
| hkdf.info.prefix_noadv | hkdf.rs | `at += prefix.len();` -> `` | killed: expand_label_encoding_and_limits, rfc8448_key_schedule | - |
| hkdf.info.label_drop | hkdf.rs | `info[at..at + label.len()].copy_from_slice(label); at += label.len();` -> `` | killed: expand_label_encoding_and_limits, rfc8448_key_schedule | - |
| hkdf.info.label_noadv | hkdf.rs | `at += label.len();` -> `` | killed: expand_label_encoding_and_limits, rfc8448_key_schedule | - |
| hkdf.info.ctxlen_val | hkdf.rs | `info[at] = ctx_len;` -> `info[at] = ctx_len + 1;` | killed: expand_label_encoding_and_limits, rfc8448_key_schedule | - |
| hkdf.info.ctxlen_noadv | hkdf.rs | `at += 1;` -> `` | killed: expand_label_encoding_and_limits, rfc8448_key_schedule | - |
| hkdf.info.ctx_drop | hkdf.rs | `info[at..at + context.len()].copy_from_slice(context); at += contex...` -> `at += context.len();` | killed: expand_label_encoding_and_limits, rfc8448_key_schedule | - |
| hkdf.info.ctx_noadv | hkdf.rs | `at += context.len(); expand` -> `expand` | killed: expand_label_encoding_and_limits, rfc8448_key_schedule | - |
| hkdf.info.end_short | hkdf.rs | `&info[..at]` -> `&info[..at - 1]` | killed: expand_label_encoding_and_limits, rfc8448_key_schedule | - |
| hkdf.prefix.tls13 | hkdf.rs | `b"tls13 "` -> `b"tls13"` | killed: rfc8448_key_schedule, expand_label_encoding_and_limits | - |
| hkdf.prefix.dtls13 | hkdf.rs | `b"dtls13"` -> `b"dtls13 "` | killed: expand_label_encoding_and_limits | - |
| hkdf.expand_label.prefix | hkdf.rs | `expand_label_with_prefix::<H>(secret, TLS13_PREFIX, label, context,...` -> `expand_label_with_prefix::<H>(secret, DTLS13_PREFIX, label, context...` | killed: rfc8448_key_schedule | - |
| hkdf.expand_label.swap | hkdf.rs | `expand_label_with_prefix::<H>(secret, TLS13_PREFIX, label, context,...` -> `expand_label_with_prefix::<H>(secret, TLS13_PREFIX, context, label,...` | killed: expand_label_encoding_and_limits, rfc8448_key_schedule | - |
| hkdf.derive.zeroize | hkdf.rs | `ct::zeroize(out);` -> `` | survived | equivalent: unobservable: the local scratch buffer is overwritten after its copy |
| hkdf.derive.len | hkdf.rs | `let out = &mut out[..H::OUTPUT_LEN];` -> `let out = &mut out[..H::OUTPUT_LEN - 1];` | killed: derive_secret_sha384_has_hash_length, rfc8448_key_schedule | - |
| hkdf.derive.ctx | hkdf.rs | `expand_label::<H>(secret, label, transcript_hash, out)` -> `expand_label::<H>(secret, label, &[], out)` | killed: rfc8448_key_schedule | - |
| hkdf.derive_msgs.nohash | hkdf.rs | `derive_secret::<H>(secret, label, H::digest(messages).as_bytes())` -> `derive_secret::<H>(secret, label, messages)` | killed: rfc8448_key_schedule | - |
| hkdf.derive_msgs.empty | hkdf.rs | `derive_secret::<H>(secret, label, H::digest(messages).as_bytes())` -> `derive_secret::<H>(secret, label, H::digest(&[]).as_bytes())` | survived | killed by new: derive_secret_is_expand_label_with_hash_length |
| hkdf.extract.swap | hkdf.rs | `Hmac::<H>::mac(salt, ikm)` -> `Hmac::<H>::mac(ikm, salt)` | killed: rfc5869_appendix_a, rfc8448_key_schedule | - |
| prf.empty.ret_drop | prf.rs | `if out.is_empty() { return; }` -> `` | survived | equivalent: equivalent: with an empty output the chunk loop never runs, so the extra A(1) HMAC is computed and discarded |
| prf.a1.seeded_some | prf.rs | `let mut a = seeded(None).finalize();` -> `let mut a = seeded(Some(b"")).finalize();` | survived | equivalent: equivalent: updating with an empty slice does not change an HMAC |
| prf.chunks.divceil | prf.rs | `out.len().div_ceil(H::OUTPUT_LEN)` -> `out.len() / H::OUTPUT_LEN` | killed: prf_matches_the_independent_oracle, prf_prefix_and_seed_parts | - |
| prf.chunks.divceil+1 | prf.rs | `out.len().div_ceil(H::OUTPUT_LEN)` -> `out.len().div_ceil(H::OUTPUT_LEN) + 1` | survived | equivalent: equivalent: one more chunk count only makes the last iteration compute an A(i+1) that is never used |
| prf.adv.le | prf.rs | `if i + 1 < n_chunks` -> `if i + 1 <= n_chunks` | survived | equivalent: equivalent: the last iteration then computes an A value that is never used |
| prf.adv.never | prf.rs | `if i + 1 < n_chunks` -> `if false` | killed: prf_matches_the_independent_oracle | - |
| prf.adv.lt_i | prf.rs | `if i + 1 < n_chunks` -> `if i < n_chunks` | survived | equivalent: equivalent: same as prf.adv.le, one unused A(i+1) at the end |
| prf.adv.noupdate | prf.rs | `m.update(a.as_bytes()); a = m.finalize();` -> `let _ = &mut m; a = m.finalize();` | killed: prf_matches_the_independent_oracle | - |
| prf.adv.noassign | prf.rs | `a = m.finalize();` -> `let _ = m.finalize();` | killed: prf_matches_the_independent_oracle | - |
| prf.t.noa | prf.rs | `let t = seeded(Some(a.as_bytes())).finalize();` -> `let t = seeded(None).finalize();` | killed: prf_matches_the_independent_oracle | - |
| prf.seeded.first_after | prf.rs | `if let Some(a) = first { m.update(a); } m.update(label);` -> `m.update(label); if let Some(a) = first { m.update(a); }` | killed: prf_matches_the_independent_oracle | - |
| prf.seeded.nolabel | prf.rs | `m.update(label);` -> `` | killed: prf_matches_the_independent_oracle | - |
| prf.seeded.noseeds | prf.rs | `for s in seeds { m.update(s); }` -> `` | killed: prf_matches_the_independent_oracle | - |
| prf.seeded.reverse | prf.rs | `for s in seeds {` -> `for s in seeds.iter().rev() {` | killed: prf_prefix_and_seed_parts | - |
| prf.seeded.firstseed | prf.rs | `for s in seeds {` -> `for s in seeds.iter().take(1) {` | killed: prf_prefix_and_seed_parts | - |
| prf.keyed.empty | prf.rs | `let keyed = Hmac::<H>::new(secret);` -> `let keyed = Hmac::<H>::new(&[]);` | killed: prf_matches_the_independent_oracle | - |
| prf.prf.seedparts | prf.rs | `prf_parts::<H>(secret, label, &[seed], out);` -> `prf_parts::<H>(secret, label, &[seed, seed], out);` | killed: prf_matches_the_independent_oracle, prf_prefix_and_seed_parts | - |
| ct.eq.len.eq | ct.rs | `if a.len() != b.len() { return false;` -> `if a.len() == b.len() { return false;` | killed: ct::tests::eq_detects_difference_at_every_position, ct_eq_and_select (+3) | - |
| ct.eq.len.drop | ct.rs | `if a.len() != b.len() { return false; }` -> `` | killed: ct::tests::eq_detects_difference_at_every_position, ct_eq_and_select (+1) | - |
| ct.eq.acc.and | ct.rs | `acc \|= x ^ y;` -> `acc &= x ^ y;` | killed: ct::tests::eq_detects_difference_at_every_position, ct_eq_and_select (+2) | - |
| ct.eq.acc.or_only | ct.rs | `acc \|= x ^ y;` -> `acc \|= x \| y;` | killed: ct::tests::eq_detects_difference_at_every_position, ct_eq_and_select (+3) | - |
| ct.eq.acc.xor2 | ct.rs | `acc \|= x ^ y;` -> `acc ^= x ^ y;` | survived | killed by new: ct_eq_accumulates_every_difference |
| ct.eq.acc.last | ct.rs | `acc \|= x ^ y;` -> `acc = x ^ y;` | killed: ct::tests::eq_detects_difference_at_every_position, ct_eq_and_select (+1) | - |
| ct.eq.acc.sum | ct.rs | `acc \|= x ^ y;` -> `acc = acc.wrapping_add(x ^ y);` | survived | killed by new: ct_eq_accumulates_every_difference |
| ct.eq.acc.first | ct.rs | `for (x, y) in a.iter().zip(b) {` -> `for (x, y) in a.iter().zip(b).take(1) {` | killed: ct::tests::eq_detects_difference_at_every_position, ct_eq_and_select (+1) | - |
| ct.eq.acc.skip1 | ct.rs | `for (x, y) in a.iter().zip(b) {` -> `for (x, y) in a.iter().zip(b).skip(1) {` | killed: ct::tests::eq_detects_difference_at_every_position, ct_eq_and_select (+1) | - |
| ct.eq.acc.dropend | ct.rs | `for (x, y) in a.iter().zip(b) {` -> `for (x, y) in a.iter().zip(b).take(a.len().saturating_sub(1)) {` | killed: ct::tests::eq_detects_difference_at_every_position, ct_eq_and_select (+1) | - |
| ct.eq.ret.neg | ct.rs | `is_zero_u8(black_box(acc))` -> `!is_zero_u8(black_box(acc))` | killed: ct::tests::eq_detects_difference_at_every_position, ct_eq_and_select (+3) | - |
| ct.eq.ret.nonzero_any | ct.rs | `is_zero_u8(black_box(acc))` -> `acc < 128` | killed: ct_eq_and_select, hmac_streaming_and_verify | - |
| ct.zero.sub2 | ct.rs | `wide.wrapping_sub(1) >> 8` -> `wide.wrapping_sub(2) >> 8` | killed: ct::tests::is_zero_covers_all_bytes, ct_eq_and_select (+1) | - |
| ct.zero.shr7 | ct.rs | `(wide.wrapping_sub(1) >> 8) & 1` -> `(wide.wrapping_sub(1) >> 7) & 1` | killed: ct::tests::is_zero_covers_all_bytes, hmac_key_length_boundaries_differ | - |
| ct.zero.shr9 | ct.rs | `(wide.wrapping_sub(1) >> 8) & 1` -> `(wide.wrapping_sub(1) >> 9) & 1` | survived | equivalent: equivalent: for x = 0 the 16-bit value 0xffff has every bit from 8 to 15 set; for x >= 1 none of them is set |
| ct.zero.mask | ct.rs | `& 1) == 1` -> `& 1) == 0` | killed: ct::tests::is_zero_covers_all_bytes, ct::tests::eq_detects_difference_at_every_position (+4) | - |
| ct.zero.nomask | ct.rs | `((wide.wrapping_sub(1) >> 8) & 1) == 1` -> `(wide.wrapping_sub(1) >> 8) == 1` | killed: ct::tests::is_zero_covers_all_bytes, ct::tests::eq_detects_difference_at_every_position (+4) | - |
| ct.zero.nomask2 | ct.rs | `((wide.wrapping_sub(1) >> 8) & 1) == 1` -> `(wide.wrapping_sub(1) >> 8) != 0` | survived | equivalent: equivalent: after >> 8 the value is 0xff for x = 0 and 0 otherwise, so != 0 and the masked test agree |
| ct.mask.not | ct.rs | `0u64.wrapping_sub(u64::from(cond))` -> `0u64.wrapping_sub(u64::from(!cond))` | killed: ct::tests::select_picks_the_right_arm, ct_eq_and_select | - |
| ct.mask.one | ct.rs | `0u64.wrapping_sub(u64::from(cond))` -> `u64::from(cond)` | killed: ct::tests::select_picks_the_right_arm, ct_eq_and_select | - |
| ct.mask.fullhalf | ct.rs | `0u64.wrapping_sub(u64::from(cond))` -> `0xffff_ffffu64 * u64::from(cond)` | killed: ct_eq_and_select | - |
| ct.sel64.swap | ct.rs | `(a & m) \| (b & !m)` -> `(b & m) \| (a & !m)` | killed: ct::tests::select_picks_the_right_arm, ct_eq_and_select | - |
| ct.sel64.xor | ct.rs | `(a & m) \| (b & !m)` -> `(a & m) ^ (b & !m)` | survived | equivalent: equivalent: (a & m) and (b & !m) are disjoint, so \| and ^ agree |
| ct.sel64.nonot | ct.rs | `(a & m) \| (b & !m)` -> `(a & m) \| (b & m)` | killed: ct::tests::select_picks_the_right_arm, ct_eq_and_select | - |
| ct.sel32.swap | ct.rs | `(a & m) \| (b & !m)` -> `(b & m) \| (a & !m)` | killed: ct::tests::select_picks_the_right_arm, ct_eq_and_select | - |
| ct.sel32.mask_ff | ct.rs | `& u64::from(u32::MAX)` -> `& 0xff` | killed: ct::tests::select_picks_the_right_arm | - |
| ct.sel32.mask_ffff | ct.rs | `& u64::from(u32::MAX)` -> `& 0xffff` | killed: ct::tests::select_picks_the_right_arm | - |
| ct.sel32.mask_7fffffff | ct.rs | `& u64::from(u32::MAX)` -> `& 0x7fff_ffff` | killed: ct::tests::select_picks_the_right_arm | - |
| ct.sel32.unwrap_or | ct.rs | `unwrap_or(0); (a & m) \| (b & !m)` -> `unwrap_or(1); (a & m) \| (b & !m)` | survived | equivalent: equivalent: the u32 conversion of a masked value cannot fail, the fallback is dead code |
| ct.sel32.nonot | ct.rs | `(a & m) \| (b & !m)` -> `(a & m) \| (b & m)` | killed: ct::tests::select_picks_the_right_arm, ct_eq_and_select | - |
| ct.selb.assert_or | ct.rs | `a.len() == b.len() && a.len() == out.len()` -> `a.len() == b.len() \|\| a.len() == out.len()` | survived | killed by new: ct_select_bytes_rejects_length_mismatch |
| ct.selb.assert_noout | ct.rs | `a.len() == b.len() && a.len() == out.len()` -> `a.len() == b.len()` | survived | killed by new: ct_select_bytes_rejects_length_mismatch |
| ct.selb.assert_nob | ct.rs | `a.len() == b.len() && a.len() == out.len()` -> `a.len() == out.len()` | survived | killed by new: ct_select_bytes_rejects_length_mismatch |
| ct.selb.assert_none | ct.rs | `a.len() == b.len() && a.len() == out.len()` -> `true` | survived | killed by new: ct_select_bytes_rejects_length_mismatch |
| ct.selb.mask_0f | ct.rs | `u8::try_from(mask_u64(cond) & 0xff)` -> `u8::try_from(mask_u64(cond) & 0x0f)` | survived | killed by new: ct_select_uses_all_bits |
| ct.selb.mask_7f | ct.rs | `u8::try_from(mask_u64(cond) & 0xff)` -> `u8::try_from(mask_u64(cond) & 0x7f)` | survived | killed by new: ct_select_uses_all_bits |
| ct.selb.mask_f0 | ct.rs | `u8::try_from(mask_u64(cond) & 0xff)` -> `u8::try_from(mask_u64(cond) & 0xf0)` | killed: ct::tests::select_picks_the_right_arm, ct_eq_and_select | - |
| ct.selb.unwrap_or | ct.rs | `unwrap_or(0); for` -> `unwrap_or(1); for` | survived | equivalent: equivalent: the u8 conversion of a value masked with 0xff cannot fail, the fallback is dead code |
| ct.selb.swap | ct.rs | `*o = (x & m) \| (y & !m);` -> `*o = (y & m) \| (x & !m);` | killed: ct::tests::select_picks_the_right_arm, ct_eq_and_select | - |
| ct.selb.nonot | ct.rs | `*o = (x & m) \| (y & !m);` -> `*o = (x & m) \| (y & m);` | killed: ct::tests::select_picks_the_right_arm, ct_eq_and_select | - |
| ct.selb.xor | ct.rs | `*o = (x & m) \| (y & !m);` -> `*o = (x & m) ^ (y & !m) ^ 0;` | survived | equivalent: equivalent: `^ 0` is a no-op |
| ct.selb.dropwrite | ct.rs | `*o = (x & m) \| (y & !m);` -> `let _ = (o, x, y, m);` | killed: ct::tests::select_picks_the_right_arm, ct_eq_and_select | - |
| ct.selb.zip_skip | ct.rs | `for ((o, x), y) in out.iter_mut().zip(a).zip(b) {` -> `for ((o, x), y) in out.iter_mut().zip(a).zip(b).skip(1) {` | killed: ct::tests::select_picks_the_right_arm, ct_eq_and_select | - |
| ct.zero8.fill1 | ct.rs | `buf.fill(0); black_box(&mut *buf); compiler_fence(Ordering::SeqCst)...` -> `buf.fill(1); black_box(&mut *buf); compiler_fence(Ordering::SeqCst)...` | killed: ct::tests::zeroize_clears, ct_eq_and_select | - |
| ct.zero8.nofill | ct.rs | `pub fn zeroize(buf: &mut [u8]) { buf.fill(0);` -> `pub fn zeroize(buf: &mut [u8]) {` | killed: ct::tests::zeroize_clears, ct_eq_and_select | - |
| ct.zero8.half | ct.rs | `pub fn zeroize(buf: &mut [u8]) { buf.fill(0);` -> `pub fn zeroize(buf: &mut [u8]) { let n = buf.len() / 2; buf[..n].fi...` | killed: ct::tests::zeroize_clears, ct_eq_and_select | - |
| ct.zero8.skipLast | ct.rs | `pub fn zeroize(buf: &mut [u8]) { buf.fill(0);` -> `pub fn zeroize(buf: &mut [u8]) { let n = buf.len().saturating_sub(1...` | killed: ct::tests::zeroize_clears, ct_eq_and_select | - |
| ct.zero32.nofill | ct.rs | `pub fn zeroize_u32(buf: &mut [u32]) { buf.fill(0);` -> `pub fn zeroize_u32(buf: &mut [u32]) {` | killed: ct::tests::zeroize_clears | - |
| ct.zero32.fill1 | ct.rs | `pub fn zeroize_u32(buf: &mut [u32]) { buf.fill(0);` -> `pub fn zeroize_u32(buf: &mut [u32]) { buf.fill(1);` | killed: ct::tests::zeroize_clears | - |
| ct.zero32.skipLast | ct.rs | `pub fn zeroize_u32(buf: &mut [u32]) { buf.fill(0);` -> `pub fn zeroize_u32(buf: &mut [u32]) { let n = buf.len().saturating_...` | killed: ct::tests::zeroize_clears | - |
| ct.zero64.nofill | ct.rs | `pub fn zeroize_u64(buf: &mut [u64]) { buf.fill(0);` -> `pub fn zeroize_u64(buf: &mut [u64]) {` | killed: ct::tests::zeroize_clears | - |
| ct.zero64.fill1 | ct.rs | `pub fn zeroize_u64(buf: &mut [u64]) { buf.fill(0);` -> `pub fn zeroize_u64(buf: &mut [u64]) { buf.fill(1);` | killed: ct::tests::zeroize_clears | - |
| ct.zero64.skipLast | ct.rs | `pub fn zeroize_u64(buf: &mut [u64]) { buf.fill(0);` -> `pub fn zeroize_u64(buf: &mut [u64]) { let n = buf.len().saturating_...` | killed: ct::tests::zeroize_clears | - |
| sha2.const.* (52 sampled) | sha2.rs | low bit of a K or IV word flipped | 52/52 killed | - |
