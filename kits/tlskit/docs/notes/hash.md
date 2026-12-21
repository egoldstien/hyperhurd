# Hash, MAC and KDF primitives: sources, vectors and items

Branch `hash`. Modules: `src/hash.rs` (trait, `Digest`, block buffering), `src/sha1.rs`, `src/sha2.rs`
(SHA-224/256/384/512, SHA-512/224, SHA-512/256), `src/hmac.rs`, `src/hkdf.rs`, `src/prf.rs`, `src/ct.rs`,
`src/error.rs` (replaced on merge by the spine's `Error` and `Alert`). Tests: unit tests in `src/ct.rs` and
`src/sha2.rs`; `tests/hash.rs`, `tests/hmac.rs`, `tests/hkdf.rs`, `tests/prf.rs`, `tests/ct.rs`; helpers in
`tests/common/mod.rs`. The ROADMAP rows supersede the Items list at the end of this note; test names in the rows
are the merged ones.

Oracle statement: some expected values (boundary-length digests, SHA-512/t, the TLS 1.2 PRF table) were produced
once by the Python 3 standard library (`hashlib`, `hmac`) outside the repository and pasted in as hex. That is not
a dependency of the crate, its tests or its build; where a published vector exists it is used instead.

No specification text is held here. Section numbers and values below were read through the `primarysource`
tools on 2026-12-04 unless marked unverified. Each `cite:` line is the one the tool returned.

## Sources read

- cite: RFC 6234 §8.5 "The Test Driver" (2011-05, INFORMATIONAL, current). https://www.rfc-editor.org/rfc/rfc6234.html#section-8.5
  errata: 1 VERIFIED on this section; `rfc_errata` failed on 2026-12-04 (tool error), so **that erratum was not
  read: unverified**. Every digest used from this section also matches the independent oracle or the
  byte-for-byte RFC 4231/8448 values, which limits the exposure.
- cite: RFC 4231 §4 "Test Vectors" (2005-12, PROPOSED STANDARD, current). https://www.rfc-editor.org/rfc/rfc4231.html#section-4
- cite: RFC 5869 §A.1 "Test Case 1" (2010-05, INFORMATIONAL, current); cases A.1 to A.7 read.
  https://www.rfc-editor.org/rfc/rfc5869.html#appendix-A.1
- cite: RFC 5869 §2.3 "Step 2: Expand" (2010-05, INFORMATIONAL, current). https://www.rfc-editor.org/rfc/rfc5869.html#section-2.3
- cite: RFC 5869 §2.2 "Step 1: Extract" (same edition). **Text not read**; the empty-salt rule rests on the wording
  of the A.7 vector ("salt not provided (defaults to HashLen zero octets)") and on RFC 2104 zero-padding.
- cite: RFC 2104 §2 "Definition of HMAC" (1997-02, INFORMATIONAL, current; updated by RFC 6151). https://www.rfc-editor.org/rfc/rfc2104.html#section-2
- cite: RFC 8448 §3 "Simple 1-RTT Handshake" (2019-01, INFORMATIONAL, current). https://www.rfc-editor.org/rfc/rfc8448.html#section-3
  errata: 0 verified (2 on file, not read).
- cite: RFC 9846 §7.1 "Key Schedule" (2026-07, PROPOSED STANDARD, current). https://www.rfc-editor.org/rfc/rfc9846.html#section-7.1
  `rfc_info` shows RFC 8446 OBSOLETE, obsoleted by RFC 9846; the HkdfLabel text read is RFC 9846's.
- cite: RFC 9147 §5.9 "Cryptographic Label Prefix" (2022-04, PROPOSED STANDARD, current). https://www.rfc-editor.org/rfc/rfc9147.html#section-5.9
- cite: RFC 5246 §5 "HMAC and the Pseudorandom Function" (2008-08, PROPOSED STANDARD, OBSOLETE by RFC 8446 and RFC 9846).
  https://www.rfc-editor.org/rfc/rfc5246.html#section-5 . The tool warns to cite RFC 8446/9846 instead, but the TLS 1.2
  PRF is defined only in RFC 5246; RFC 9846 §7.1 and its search for `P_hash` do not define it. Cited deliberately.

## Unverified claims

- **FIPS 180-4 was read afterwards** from `D:\reference\nist\corpus\fips180-4.txt` (August 2015 edition; the
  `nist_*` tools still error: index schema 1, tool wants 2), see `docs/notes/nist-a.md` for the file hash and the
  sections read. Verified against that text: the section numbers in code comments (one was wrong: SHA-512/224 is
  §6.6, not §6.7, now fixed), the padding rules (§5.1.1, §5.1.2), the message schedules and round functions
  (§6.1.2, §6.2.2, §6.4.2), the rotation and shift amounts (§4.1.1 to §4.1.3), the constants K (§4.2.2, §4.2.3,
  compared word by word by script) and every initial value (§5.3.1 to §5.3.6.2, compared word by word by script,
  including the two published SHA-512/t IVs). **Still unverified:** the operator glyphs (xor, and, or, not) are
  dropped by the text extraction of the corpus (the PDF text layer too), so xor in the sigma functions, in the
  §5.3.6 `a5a5...` step and in `Ch`/`Maj` is not shown by the text (the text only says the xor in Ch and Maj may be
  replaced by or); the vectors below are what pins those.
- SHA-512/224 and SHA-512/256 have no published digest vector read here. They rest on (a) Python 3 `hashlib` as an
  independent oracle and (b) a unit test that recomputes both IVs with the IV generation function (SHA-512 with
  IV xor 0xa5a5..., input "SHA-512/t"). The procedure (§5.3.6: IV of SHA-512 combined with `a5a5a5a5a5a5a5a5`, then
  SHA-512 of the ASCII string "SHA-512/t", t = 224 or 256) and both resulting IVs (§5.3.6.1, §5.3.6.2) were read; only
  the combining operator glyph is not visible in the text (xor assumed, supported by the recomputed IVs equalling
  the published ones).
- The TLS 1.2 PRF has no vector in RFC 5246 §5. Its table is from an independent `P_hash` written in Python
  (`hmac` module), not a published vector.
- DTLS 1.3 `dtls13` prefix: the construction is read (RFC 9147 §5.9) but no published vector exists; the test
  pins the encoding against a hand-built `HkdfLabel`.
- The bit-level cases of RFC 6234 §8.5 (tests 5, 7, 9) are not exercised: the API is octet-oriented.
- Constant-time behaviour of `src/ct.rs` is by construction only; no compiler output was inspected.
- RFC 6234 test 10 (long messages) and the RFC 6234 random-seed tests were not transcribed.

## Vector sources and tests

| Vector set | Source | Test |
| --- | --- | --- |
| SHA-1/224/256/384/512: "abc", two-block text, 640-octet repeat, one-octet, 16-octet messages | RFC 6234 §8.5 tests 1, 2, 4, 6, 8 | `rfc6234_byte_aligned_vectors` (tests/hash.rs) |
| Million 'a' for all five | RFC 6234 §8.5 test 3 | `rfc6234_million_a` |
| SHA-256("") | RFC 8448 §3 (the `hash` of the empty transcript) | `sha256_empty_is_the_rfc8448_value` |
| Lengths 0,1,55,56,57,63,64,65,111,112,119,120,127,128,129,300 for all seven hashes | Python 3 `hashlib` oracle, message byte i = (7i+3) mod 256 | `boundary_lengths_match_the_oracle` |
| Every split of a 300-octet message, byte-at-a-time, three pieces with empty updates | invariance | `streaming_is_split_invariant` |
| Clone forks state | property | `clone_forks_the_state` |
| SHA-512/t IVs | generation function | `sha2::tests::sha512_t_ivs_match_the_generation_function` |
| HMAC-SHA-224/256/384/512 cases 1 to 7 (case 5 as prefix) | RFC 4231 §4.2 to 4.8 | `rfc4231_hmac_sha2` |
| HMAC-SHA-1 cases 1, 2 | RFC 6234 §8.5 (HMAC table) | `rfc6234_hmac_sha1` |
| HMAC verify flips each tag byte; wrong length; key at block size vs hashed | property | `hmac_streaming_and_verify`, `hmac_key_length_boundaries_differ` |
| HKDF A.1 to A.7 (SHA-256 and SHA-1), explicit zero salt | RFC 5869 App. A | `rfc5869_appendix_a` |
| HKDF-Expand limits (255 blocks, short PRK, zero length) | RFC 5869 §2.3 | `expand_limits` |
| Early secret, `derived`, handshake secret, `c hs traffic`, `s hs traffic`, master secret, traffic key and IV, 49-octet `info` | RFC 8448 §3 | `rfc8448_key_schedule` |
| HkdfLabel field limits, `dtls13` prefix encoding | RFC 9846 §7.1, RFC 9147 §5.9 | `expand_label_encoding_and_limits`, `derive_secret_sha384_has_hash_length` |
| TLS 1.2 PRF, SHA-256 and SHA-384, labels and lengths | Python `hmac` oracle | `prf_matches_the_independent_oracle` |
| PRF prefix property, multi-part seed | property | `prf_prefix_and_seed_parts` |
| ct eq, zero test, select, zeroize | property | `ct::tests::*` |

Mutation checks done (broke the code, saw the named tests fail, reverted): SHA-256 rotation constant, SHA-512
round constant, padding boundary (`>` to `>=`), SHA-1 majority function, HMAC opad byte, HKDF label prefix,
HKDF T(i-1) chaining, PRF A(i) step, `ct::eq` accumulator.

## Items

Paste as ROADMAP rows (`Status | Obligation | Anchor | Test`). All are built and passing; Status `[ok]` once the
spine's matrix grammar is in place. "Depends" names other items.

1. **H1 Hash trait and Digest.** Anchor: none (design). Test: `sizes_are_as_specified`, `digest_debug_is_redacted`,
   `clone_forks_the_state`. Depends: none.
2. **H2 SHA-1.** Anchor: FIPS 180-4 §6.1, §5.3.1 (read from the corpus file); vectors RFC 6234 §8.5. Test:
   `rfc6234_byte_aligned_vectors`, `rfc6234_million_a`, `boundary_lengths_match_the_oracle`. Depends: H1.
3. **H3 SHA-224 and SHA-256.** Anchor: FIPS 180-4 §6.2, 6.3 (read from the corpus file); RFC 6234 §8.5. Test: as H2. Depends: H1.
4. **H4 SHA-384 and SHA-512.** Anchor: FIPS 180-4 §6.4, 6.5 (read from the corpus file); RFC 6234 §8.5. Test: as H2. Depends: H1.
5. **H5 SHA-512/224 and SHA-512/256.** Anchor: FIPS 180-4 §5.3.6.1, §5.3.6.2, §6.6, §6.7 (read from the corpus file). Test:
   `sha512_t_ivs_match_the_generation_function`, `boundary_lengths_match_the_oracle`. Depends: H4.
6. **H6 Streaming invariance and padding boundaries.** Anchor: RFC 6234 §4. Test: `streaming_is_split_invariant`,
   `boundary_lengths_match_the_oracle`. Depends: H2, H3, H4.
7. **H7 HMAC.** Anchor: RFC 2104 §2; vectors RFC 4231 §4, RFC 6234 §8.5. Test: `rfc4231_hmac_sha2`,
   `rfc6234_hmac_sha1`, `hmac_key_length_boundaries_differ`. Depends: H1, H2, H3, H4.
8. **H8 HMAC constant-time verify.** Anchor: none (design). Test: `hmac_streaming_and_verify`, `ct::tests::eq_detects_difference_at_every_position`.
   Depends: H7, H10.
9. **H9 HKDF extract and expand.** Anchor: RFC 5869 §2.2 (text unread), §2.3, Appendix A. Test: `rfc5869_appendix_a`,
   `expand_limits`. Depends: H7.
10. **H10 Constant-time and zeroize helpers.** Anchor: none (design; limits documented in `src/ct.rs`). Test: `ct::tests::*`.
    Depends: none.
11. **H11 HKDF-Expand-Label and Derive-Secret (TLS 1.3, DTLS 1.3 prefix).** Anchor: RFC 9846 §7.1, RFC 9147 §5.9;
    vectors RFC 8448 §3. Test: `rfc8448_key_schedule`, `expand_label_encoding_and_limits`. Depends: H9.
12. **H12 TLS 1.2 PRF (P_SHA256, P_SHA384).** Anchor: RFC 5246 §5 (obsolete; only definition). Test:
    `prf_matches_the_independent_oracle`, `prf_prefix_and_seed_parts`. Depends: H7.
13. **H13 Secret hygiene (best-effort zeroize on drop, redacted Debug, no secret in errors).** Anchor: AGENTS rule.
    Test: `digest_debug_is_redacted`, `ct::tests::zeroize_clears` (the overwrite on drop itself is not observable
    without `unsafe`; **not tested**). Depends: H1, H10.
