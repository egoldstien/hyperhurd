# Modes and AEADs added 2026-12-19: ECB, CFB, OFB, GMAC, XCBC, OCB, SIV, GCM-SIV

What was built, what was not, how each was checked, and what is still unverified. Sources read are in
`docs/sources.md` (section of 2026-12-19); vectors in `docs/vectors.md`.

## Not built

* **AES-XTS.** SP 800-38E (read in full) approves XTS-AES "as specified in" IEEE Std 1619-2007 and states only the
  2^20-block limit and the ordering convention for the last two blocks. IEEE 1619 is not served and no RFC describes the
  tweak update or the stealing order; the rule "no constant, layout or algorithm detail from memory" leaves nothing to
  build it from. `aes_xts_test.json` is left excluded. No `xts` feature or `Alg` variant was added.
* **XChaCha20-Poly1305** (no RFC; `draft_search` found no draft), **`chacha20-poly1305@openssh.com`** (text not served).
* **UMAC (RFC 4418):** not started for lack of time. The RFC is served; nothing is half-built.

## Rules recorded in code

OCB, SIV, GCM-SIV and XCBC are not approved (`Policy::FIPS`; `fips-mode` refuses the key). GMAC and ECB, CFB, OFB follow GCM
and the AES self-tests. GMAC generation under a caller's IV is refused in `fips-mode` (IG C.H, as for GCM); verification needs
a 128-bit tag. No new self-test (CAST) was added, so `selftest::TESTS` is unchanged; ECB, CFB and OFB over AES depend on
the AES known-answer tests only.

## Mutation table (hand-made, one at a time, 2026-12-19)

Each mutant was applied to the source, the targets `--lib`, `modes_named`, `ocb`, `siv`, `gcmsiv`, `wycheproof_siv` and
`wycheproof_cipher` were run with `--all-features`, and the source restored (checked by `diff` against a backup).

| Module | Mutation | Result |
|---|---|---|
| ocb | `double` reduction 0x87 to 0x86 | caught |
| ocb | `bottom` mask 0x3f to 0x1f | caught |
| ocb | nonce block first octet without the `<< 1` | caught |
| ocb | nonce low bits mask 0xc0 to 0x80 | caught |
| ocb | the 0x80 pad bit of the checksum dropped | caught |
| ocb | `L_$` replaced by `L_*` in the tag | caught |
| ocb | `ntz` as `trailing_ones` | caught |
| ocb | no re-encryption after a failed open | caught |
| ocb | tag compared over 1 octet | caught |
| siv | counter bit 63 not cleared | caught |
| siv | counter bit 31 not cleared | caught |
| siv | S2V pad bit 0x80 dropped | caught |
| siv | `>= 16` to `> 16` in the S2V ending | caught |
| siv | n = 0 value `<one>` as zero | caught |
| siv | 126 associated-data strings to 127 | caught |
| siv | tag compared over 4 octets | caught |
| gcmsiv | tag MSB not cleared | caught |
| gcmsiv | counter block MSB not set | caught |
| gcmsiv | length block (`aad` bits) 8 to 7 | caught |
| gcmsiv | 256-bit key derives 5 blocks | caught |
| gcmsiv | counter `wrapping_add` to `saturating_add` | caught (RFC 8452 C.3) |
| gcmsiv | `from_le_bytes` to `from_be_bytes` in the POLYVAL field map | caught |
| gcmsiv | `MAX_LEN` 2^36 to 2^37 | **survived, not testable**: a limit test needs a 2^36-octet buffer; the constant is read from RFC 8452 section 4 |
| xcbc | whole-block test `== 16` to `>= 15` | survived the RFC cases (none has length 15); **caught after adding `xcbc_lengths_around_a_block_oracle`** |
| xcbc | K2 constant 2 to 4 | caught |
| xcbc | pad bit 0x80 dropped | caught |
| xcbc | K2 and K3 swapped | caught |
| xcbc | `prf128` long key hashed over 16 octets only | caught |
| xcbc | `prf128` short key drops its last octet | caught |
| cfb | `shift_in` mask `(1 << bits) - 1` to `- 0` | caught |
| cfb | CFB1 feedback bit forced to 0 | caught |
| ecb | decrypt runs the encrypt direction | caught |
| ofb | keystream by decrypt instead of encrypt | caught |
| gcm | `gmac_nonce` IV placed at 3..11 | caught |

An intended mutant of `xcbc::prf128` (making the `Greater` arm unreachable) did not compile; it was replaced by the two
`prf128` rows above. No equivalent mutant was found in the table; none was hidden.

## Not verified

* The OCB patent position (RFC 7253 has no statement in the text read).
* SP 800-38A CFB1 beyond the first 11 ciphertext bits (served text garbled) and the CFB8, CFB1, OFB and CFB128 values at
  192 and 256 bits: **oracle** values only (Python `cryptography`, `openssl enc`).
* RFC 4543 test vectors (point to the GCM specification appendix B, not served); GMAC rests on the Wycheproof `aes_gmac`
  file and the differential against GCM.
* Constant-time behaviour of the compiled code (no disassembly, no timing test for the new modes).
* Miri: the Wycheproof test targets and the 128-iteration OCB test are slow; see the report.
