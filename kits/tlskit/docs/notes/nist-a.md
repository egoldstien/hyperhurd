# NIST reading note: FIPS 180-4 and FIPS 197

The `nist_search` tool errored on 2026-12-04 (`sections.sqlite` has schema version 1, the tool reads version 2; action:
`primarysource nist index`). The corpus text files were read directly (read-only). No `cite:` lines exist.

## Files

| File | Bytes | SHA-256 | Edition |
| --- | --- | --- | --- |
| `D:\reference\nist\corpus\fips180-4.txt` | 64160 | `1053a979023ee5c050dbbc3cafdfab9cd3af1ec4980c436bdebf5a1ec6a12600` | FIPS PUB 180-4, August 2015 |
| `D:\reference\nist\corpus\fips180-4.pdf` | 833315 | `0455b406d89648d20cbde375561e19c245b9815e894164c2670772e3d54deb82` | same (text layer checked for the xor glyph only) |
| `D:\reference\nist\corpus\fips197.txt` | 87058 | `2e94fd7b8805c45b353ff45841c6f9cd931e6cf7a76be20e787e6463ba999b75` | FIPS 197, published 2001-11-26, updated 2023-05-09 (upd1) |
| `D:\reference\nist\corpus\fips197.pdf` | 1184436 | `62c86eb567f13edb8f71826e985da870b04ef6381634f303cdb16e84d47becd1` | same (not read) |

## FIPS 180-4: read

- §4.1 (4.1.1 SHA-1 functions, 4.1.2 SHA-224/256 functions, 4.1.3 SHA-384/512 functions): rotation and shift amounts
  (256: 2,13,22 / 6,11,25 / 7,18,sh3 / 17,19,sh10; 512: 28,34,39 / 14,18,41 / 1,8,sh7 / 19,61,sh6) equal `src/sha2.rs`.
- §4.2.1 SHA-1 K, §4.2.2 (64 K words) and §4.2.3 (80 K words): K256 and K512 in `src/sha2.rs` equal the text word for
  word (script, scratch outside the repository); the SHA-1 K values in `src/sha1.rs` equal §4.2.1 by eye.
- §5.1.1 (448 mod 512, 64-bit length) and §5.1.2 (896 mod 1024, 128-bit length), §5.2.1, §5.2.2 (16-word blocks).
- §5.3.1 to §5.3.5: SHA-1, SHA-224, SHA-256, SHA-384, SHA-512 IVs equal the constants (script). §5.3.6 SHA-512/t IV
  generation function, t < 512 and t not 384, input the ASCII string "SHA-512/t"; §5.3.6.1 and §5.3.6.2 IVs equal
  `IV512_224` and `IV512_256` (script).
- §6.1 (6.1.1, 6.1.2: W schedule with ROTL1 of W[t-3],W[t-8],W[t-14],W[t-16]; T = ROTL5(a)+f+e+K+W; c = ROTL30(b)),
  §6.2 (6.2.1, 6.2.2: schedule 16..63, T1/T2, 64 rounds), §6.3 (SHA-224 = SHA-256 with §5.3.2 IV, left-most 224 bits),
  §6.4 (6.4.1, 6.4.2, 80 rounds), §6.5 SHA-384 (§5.3.4 IV, 384 bits), §6.6 SHA-512/224 (§5.3.6.1), §6.7 SHA-512/256
  (§5.3.6.2), §7 truncation.
- Code comment corrected: `Sha512_224` cited §6.7, the text has SHA-512/224 at §6.6.
- Not verifiable from the text: the operator glyphs (xor, and, or, not) are absent in both the corpus text and the PDF
  text layer. The §5.3.6 combining operator is therefore not shown; the unit test (recomputed IVs equal the published IVs)
  is the evidence for xor. SHA-224's IV is not described as derived from roots; the code types it from §5.3.2.
- Not read: §1 to §3, Appendix A (notes), Appendix B (versions); SHA-1 §6.1.3 (alternate method).

## FIPS 197 (2023 edition): read

- §3.4 and Eqs. 3.6, 3.7: s[r,c] = in[r+4c], out[r+4c] = s[r,c] (matches the `src/aes.rs` layout comment).
- §4.1 ({57} xor {83} = {d4}), §4.2 (m(x) = x^8+x^4+x^3+x+1, XTIMES, {57}•{13} = {fe}), §4.4 (inverse as b^254, Eq. 4.11).
  **{57}•{83} = {c1} does not appear in this edition**; the unit-test comment now says so.
- §5 Table 3 (Nk 4/6/8, Nr 10/12/14), §5.1 Alg. 1 CIPHER, §5.1.1 (inverse then affine, c = {01100011}, Eq. 5.2 to 5.4,
  Table 4 S-box and the {53} -> {ed} example), §5.2 (Table 5 Rcon 1..10, ROTWORD/SUBWORD, i mod Nk = 0, Nk > 6 and
  i mod Nk = 4, Alg. 2).
- Appendix A (A.1 128-bit, A.2 192-bit, A.3 256-bit key expansion examples): headings and A.1 key only. Appendix B:
  the input 32 43 f6 a8 ..., key 2b 7e 15 ..., round 1 start 19 a0 9a e9 and final output (39 25 84 1d, 02 dc 09 fb, dc 11
  85 97, 19 6a 0b 32) equal `aes_fips197_appendix_b`. Appendix C is only a pointer to a NIST website (no vectors).
  Appendix D is the change log.
- Not read in detail: §5.1.2 to §5.1.4, §5.3 (inverse cipher), §6, Appendix A.2/A.3 values; the S-box table was not
  re-compared by script here (the unit test `sbox_matches_fips_197_table_4` exists).
