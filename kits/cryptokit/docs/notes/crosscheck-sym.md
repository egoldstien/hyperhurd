# Cross-check of the symmetric, hash, MAC and KDF code against OpenSSL (round 11)

**Status: done 2026-12-19. 9 851 table rows over six tables, no disagreement in any output.** One difference of behaviour
(not of output) is recorded under "Findings". The tables are **oracle data, not published vectors**, and OpenSSL is never a
source of a constant, a layout or a rule (AGENTS.md invariant 4: no third-party implementation is wrapped, copied or
depended on). It is a second, independent implementation that answers "do both agree on these bytes".

## What was run

- Oracle: OpenSSL 3.5.6 (7 Apr 2026), `libcrypto-3-x64.dll` of the Git for Windows MinGW build, **default and legacy
  providers loaded**; `openssl version` and `openssl list -providers` give the same library as Python `cryptography` 46.0.7.
  The generator drives `libcrypto` through `ctypes` (`EVP_CipherInit_ex2`, `EVP_MAC_*`, `EVP_KDF_derive`, `EVP_Digest*`) because
  the `openssl enc`, `mac` and `kdf` CLIs take one case per process and cannot do AEAD tags, SIV, CTS or the legacy
  cipher parameters (`keybits`, `rounds`, `keylen`). Where the Python standard library has the same algorithm the
  generator **asserts** that it agrees with OpenSSL while writing the table (`hashlib` for the hashes, SHAKE, BLAKE2 and
  PBKDF2 and scrypt, `hmac`, `zlib.crc32`), so those rows have three implementations behind them.
- Generator: `tests/data/ossl_sym_oracle.py` (deterministic: running it again rewrites the six files byte for byte).
  Command: `python tests/data/ossl_sym_oracle.py "<path of libcrypto-3-x64.dll>" ciphers hashes macs crc kdfs ntlm`.
- Tables: `tests/data/ossl_sym_cipher.tsv`, `_hash.tsv`, `_mac.tsv`, `_kdf.tsv`, `_ntlm.tsv`, `_crc.tsv` (1.92 MB in all).
  A row stores a length and a seed, not the input: the script and the Rust test expand the same xorshift32 (`pat`).
  Keys, IVs, nonces and the output are in hex.
- Test: `tests/crosscheck_sym.rs` (six tests; reads only the tables; needs no OpenSSL). Run
  `cargo test --all-features --test crosscheck_sym -- --nocapture` for the per-row counts below (about 1 s in a debug build).
- Every row is checked in the direction of the table **and back** (decrypt gives the input, unwrap, open), AEAD rows also with
  a flipped tag bit (refused, data unchanged), CMAC rows with a flipped tag bit, and where the API streams
  (hashes, XOF absorb and squeeze, HMAC, CMAC, CTR, Poly1305, KMAC, BLAKE2, CRC-32) the input is also fed in pieces of
  1, 3, 7, 8, 9, 15, 16, 17, 31, 63, 64, 65 and 129 octets in a rotating pattern, crossing every block boundary.

## Results

| Area | Algorithm and parameters swept | Rows | Result |
|---|---|---|---|
| Ciphers, 16-octet block | AES, Camellia, ARIA (128/192/256-bit keys cycled with the length), SEED: ECB and CBC (10 block-multiple lengths up to 1024), CFB128, CFB8, CFB1 (byte lengths 0 to 19, 47 to 49, 63 to 65, 129, 130 and 14 bit counts through `encrypt_bits_in_place`, only the first n bits compared), OFB, CTR (whole 128-bit counter, including IVs `ff..ff` that wrap to zero inside the message) at lengths 0 to 40 and 47 to 50, 63 to 65, 79 to 81, 95 to 97, 111 to 113, 127 to 130, 255 to 257 and 1000 | 1074 | agree |
| CMAC | the four ciphers above and DES, 3DES, 2-key 3DES, RC2, RC5, CAST5 (64-bit blocks), every key size, lengths 0 to 40, 47 to 1000, streamed | 390 | agree |
| CBC-CS1, CS2, CS3 | AES and Camellia (OpenSSL has no ARIA or SEED CTS), `cts_mode` CS1/CS2/CS3, lengths 16 to 1000 including every partial last block | 294 | agree (CS2 on a whole number of blocks equals CS1, as the addendum says) |
| GCM | AES and ARIA, IV 1, 8, 12, 16, 20 and 60 octets, tags 4, 8, 12 to 16, AAD 0 to 100, lengths 0 to 1000 | 130 | agree |
| CCM | AES and ARIA, nonce 7 to 13, tag 4 to 16 (even), AAD 0 to 100 and 65 280, 65 535, 65 536, 70 000 (the three length encodings), lengths 0 to 1000 | 134 | agree |
| OCB3 | AES-128/192/256, nonce 1 to 15, tag 1, 4, 8, 12, 15, 16, AAD 0 to 100, lengths 0 to 1000 | 65 | agree |
| SIV (RFC 5297) | AES-128/192/256 (32, 48, 64-octet keys), 0 to 3 AD strings of 0 to 100 octets, lengths 0 to 1000; synthetic IV and body | 65 | agree (OpenSSL takes several AD strings, as `Siv::encrypt_detached`) |
| Key wrap, wrap with padding | AES-128/192/256, RFC 3394 with the default and a chosen 64-bit IV (16 to 1024 octets), RFC 5649 (1 to 1000 octets) | 66 | agree |
| ChaCha20, ChaCha20-Poly1305 | block counter 0, 1, 2, 65535, 2^31-1, 0xffffff00; AEAD AAD 0 to 129 | 130 | agree |
| 64-bit block ciphers | DES, 3DES (24-octet key), 2-key 3DES (16), RC2 (key 1 to 128 octets, effective bits 1, 8, 32, 40, 56, 64, 120, 128, 512, 700, 1000, 1024), RC5 (8, 12, 16 rounds, key 1 to 255 octets), CAST5 (key 5 to 16 octets): ECB, CBC (8 to 1024), CFB64, OFB (all), CFB8 and CFB1 (DES and 3DES) | 960 | agree |
| Hashes | MD4, MD5, SHA-1, SHA-224/256/384/512, SHA-512/224, SHA-512/256, SHA3-224/256/384/512: lengths 0 to 129, every 9th to 300, and 63 to 65, 71 to 73, 103 to 105, 127 to 129, 135 to 137, 143 to 145, 167 to 169, 255 to 257, 511 to 513, 1023 to 1025, 4095 to 4097, 1000, 10 000, 100 000, 1 000 003; one-shot, streamed, `finalize_reset` | 2879 | agree |
| SHAKE128, SHAKE256 | inputs as above, output 0, 1, 7, 16, 32, 64, 100, 135 to 137, 167 to 169, 200, 336, 500, 1000, 4097 octets, squeezed in pieces and in one call | 630 | agree |
| BLAKE2b, BLAKE2s | output 1 to 64 (b: 1, 16, 20, 32, 33, 48, 64; s: 1, 16, 20, 28, 32), key 0 to 64 (s: 0 to 32), lengths 0 to 4096; OpenSSL BLAKE2BMAC/BLAKE2SMAC and Python `hashlib` agree with each other and with `Blake2b<N>`, `Blake2s<N>` | 180 | agree |
| HMAC | the 13 hashes above, key 0, 1, B-1, B, B+1, 2B, 200 (B the block), messages 0 to 1000 (padding edges 55 to 56, 63 to 65, 119 to 120, 127 to 129); also streamed, `verify`, `verify_truncated` | 1274 | agree |
| KMAC128, KMAC256 | key 4 to 200, customization 0 to 168 octets, output 1 to 1000, messages 0 to 500 (rate edges 167 to 169), KMAC (length encoded) and KMACXOF, streamed; the custom string and XOF paths that no published vector covers | 528 | agree |
| Poly1305 | lengths 0 to 130, 255 to 257, 1000, 4096; one-shot and streamed | 136 | agree |
| GMAC | AES-128/192/256, IV 1, 8, 12, 16, 60 octets, AAD 0 to 69, 100, 255 and 1000, every tag length of `gcm::TAG_LENS` (prefix of the 16-octet tag) | 73 | agree |
| CRC-32 | `zlib.crc32` (not OpenSSL), lengths 0 to 79, 127 to 129, 255, 256, 1000, 4096, 100 000, 1 000 003, one-shot and streamed | 89 | agree |
| PBKDF2 | 12 hashes (MD5, SHA-1, SHA-2 family, SHA-3), password 0 to 200 octets, salt 0 to 64, 1 to 4096 iterations, output 1 to 200 octets | 120 | agree |
| HKDF | the 12 hashes, extract-and-expand, extract-only, expand-only, output 1 up to 255 x the hash length for SHA-1, SHA-256 and SHA-512 and 20 x for the others, empty to 200-octet salt | 241 | agree, short PRKs included (see Findings) |
| TLS PRF | P_SHA-256/384/512, SHA-224, SHA-1, MD5 (TLS 1.2 form) and MD5+SHA-1 (`prf_tls10`, TLS 1.0/1.1), secret 0 to 100, label and seed, output 1 to 300 | 49 | agree |
| SP 800-56C one-step | hash and HMAC (12 hashes, salt 0 to 129), KMAC128 and KMAC256 (salt 0 to 164, output 1 to 200, and 168/169 for the KMAC128 rate edge); OpenSSL makes one KMAC call of the whole output length, which is `block_len = out.len()` | 316 | agree |
| SP 800-108 KBKDF | counter and feedback, HMAC over six hashes and CMAC over AES-128/192/256, counter 8, 16, 24, 32 bits, `[L]` on and off, separator on and off, feedback IV of the PRF length | 96 | agree |
| SSH key derivation | SHA-1, SHA-224/256/384/512, letters A to F, output 1 to 300 | 150 | agree |
| Kerberos DR (RFC 3961 5.1; OpenSSL KRB5KDF) | AES-128/256, Camellia-128/256 (`dr`), 3DES (`dr`, `des3_dk` against the random-to-key of the same 21 octets), `aes_dk`, constants of 1 to one block | 25 | agree |
| RFC 6803 KDF-FEEDBACK-CMAC | `kerberos_camellia::kdf_feedback_cmac`, 128 and 256 bits, keys of 16 and 32 octets: equal to OpenSSL KBKDF feedback/CMAC/Camellia with a zero IV | 20 | agree |
| scrypt | N 2 to 1024, r 1 to 16, p 1 to 7, output 1 to 200 (Python `hashlib.scrypt` asserted equal too) | 9 | agree |
| Argon2d, i, id | version 0x13, memory 8 to 128 KiB, t 1 to 4, lanes 1 to 8, secret and associated data 0 to 32 octets, output 4 to 100 | 24 | agree |
| PKCS #12 KDF (RFC 7292 B.2) | ids 1, 2, 3; MD5, SHA-1, SHA-2 (224/256/384/512); password 0 to 130 octets, salt 0 to 129, 1 to 10 iterations, output 7 to 200 | 108 | agree |
| NTLM pieces | NT hash (MD4 of UTF-16LE, ASCII, Latin-1, CJK, an astral character), NTOWFv2 (HMAC-MD5 with upper-casing of ss, dotless I and umlauts), LM hash, `des_7`, `desl` | 226 | agree |

Total: 9 851 rows (3 308 + 3 059 + 2 011 + 89 + 1 158 + 226), all agree. Row counts are what `-- --nocapture` prints; the table above groups them.

Per cipher and mode (rows):

- aes: cbc 10, ccm 69, cfb 65, cfb1 28, cfb1bits 14, cfb8 51, cmac 65, ctr 56, ctr (counter wraps) 9, cts [CS1] 49, cts [CS2] 49, cts [CS3] 49, ecb 10, gcm 65, ocb 65, ofb 65, siv 65, wrap 10, wrappad 56
- aria: cbc 10, ccm 65, cfb 65, cfb1 28, cfb1bits 14, cfb8 51, cmac 65, ctr 56, ctr (counter wraps) 9, ecb 10, gcm 65, ofb 65
- camellia: cbc 10, cfb 65, cfb1 28, cfb1bits 14, cfb8 51, cmac 65, ctr 56, ctr (counter wraps) 9, cts [CS1] 49, cts [CS2] 49, cts [CS3] 49, ecb 10, ofb 65
- cast5: cbc 17, cfb 45, ecb 17, ofb 45
- chacha: aead 65, stream 65
- des: cbc 17, cfb 65, cfb1 23, cfb8 45, cmac 65, ecb 17, ofb 65
- des2: cbc 17, cfb 45, ecb 17, ofb 45
- des3: cbc 17, cfb 65, cfb1 23, cfb8 45, cmac 65, ecb 17, ofb 65
- rc2: cbc [bits=1000] 1, cbc [bits=1024] 2, cbc [bits=120] 1, cbc [bits=128] 2, cbc [bits=1] 1, cbc [bits=32] 1, cbc [bits=40] 2, cbc [bits=512] 1, cbc [bits=56] 2, cbc [bits=64] 2, cbc [bits=700] 1, cbc [bits=8] 1, cfb [bits=1000] 3, cfb [bits=1024] 4, cfb [bits=120] 3, cfb [bits=128] 4, cfb [bits=1] 4, cfb [bits=32] 4, cfb [bits=40] 4, cfb [bits=512] 3, cfb [bits=56] 4, cfb [bits=64] 4, cfb [bits=700] 4, cfb [bits=8] 4, ecb [bits=1000] 1, ecb [bits=1024] 2, ecb [bits=120] 1, ecb [bits=128] 2, ecb [bits=1] 1, ecb [bits=32] 1, ecb [bits=40] 2, ecb [bits=512] 1, ecb [bits=56] 2, ecb [bits=64] 2, ecb [bits=700] 1, ecb [bits=8] 1, ofb [bits=1000] 3, ofb [bits=1024] 4, ofb [bits=120] 3, ofb [bits=128] 4, ofb [bits=1] 4, ofb [bits=32] 4, ofb [bits=40] 4, ofb [bits=512] 3, ofb [bits=56] 4, ofb [bits=64] 4, ofb [bits=700] 4, ofb [bits=8] 4
- rc5: cbc [rounds=12] 6, cbc [rounds=16] 5, cbc [rounds=8] 6, cfb [rounds=12] 15, cfb [rounds=16] 15, cfb [rounds=8] 15, ecb [rounds=12] 6, ecb [rounds=16] 5, ecb [rounds=8] 6, ofb [rounds=12] 15, ofb [rounds=16] 15, ofb [rounds=8] 15
- seed: cbc 10, cfb 65, cmac 65, ecb 10, ofb 65

## Findings

1. **`hkdf::expand` refused a PRK shorter than the hash output; OpenSSL's `EXPAND_ONLY` accepts one. Resolved in round 12: they now agree.**
   RFC 5869 section 2.3 says "at least HashLen octets"; the check moved from the primitive into
   `hkdf::expand_under_policy` (`Policy::hkdf_prk_at_least_hash_len`, on in `Policy::FIPS`), and under `fips-mode` the plain
   `expand` still refuses. For the 37 rows with a short PRK the test now asserts that `expand` returns OpenSSL's bytes (and the
   RFC's `T(i) = HMAC(PRK, T(i-1) | info | i)` computed with `Hmac`) and that `expand_under_policy` with the RFC floor refuses.
2. No other disagreement. In particular CBC-CS1 and CS2 (which `docs/vectors.md` listed as checked against a construction from
   plain CBC only), the KMAC customization string and KMACXOF, the TLS 1.2 PRF, the TLS 1.0 PRF, ARIA in every mode OpenSSL has,
   RC2 with every effective key length, RC5 with 8, 12 and 16 rounds, CAST5 with 5 to 16-octet keys, OCB3 with short tags,
   SIV with several AD strings, the HKDF, PKCS #12 and scrypt corners, and Kerberos `DR` now have a second implementation.

## What OpenSSL does not have, so no cross-check was possible

- **MD2**: not in OpenSSL 3.5.6 (not in the legacy provider list). MD2 keeps its RFC 1319 vectors only.
- **SEED CFB1, CFB8, CTR, GCM, CCM and Camellia GCM, CCM**: not built into this OpenSSL (`SEED-CFB1`, `SEED-CFB8` do not exist).
  Those modes keep the constructed oracle of `tests/data/oracle_blockciphers_modes.tsv` (a Python GCM/CCM on the oracle ECB).
  ARIA GCM and CCM **are** in OpenSSL and are now cross-checked.
- **CTS over ARIA and SEED, DES-CTR, XTS**, SHA-512/t for t other than 224 and 256, BLAKE2 salt and personalization (this crate
  has no such parameters), cSHAKE and TupleHash directly (reached only through KMAC), AES-XCBC, AES-GCM-SIV, SipHash, UMAC,
  IKEv2 `prf+` and the two-step SP 800-56C (no OpenSSL KDF for them; they keep their independent Python composition).
- **X9.63 KDF and X9.42 ASN.1 KDF** exist in OpenSSL (`X963KDF`, `X942KDF-ASN1`; `X942KDF-CONCAT` is the same function as
  `X963KDF`, `H(Z || counter || info)`, not the one-step order of SP 800-56C). **cryptokit has neither**: a gap, listed here,
  not built in this round (ECIES and CMS ECDH of RFC 5753 use the X9.63 form).
- Not exercised by OpenSSL parameters: Argon2 version 0x10 (this crate implements 0x13 only, RFC 9106).

## Mutation check

The tests were shown to fail: one hex digit corrupted in each of the six tables (each time the matching test fails; the
tables were restored), and one code mutation (`src/crc32.rs`, the polynomial `0xedb88320` to `0xedb88321`) fails
`crc32_matches_zlib_and_streams`; reverted. The tests are table-driven over the public API, so a regression in any covered primitive
fails a row.

## Not verified

The table says "agree" for the parameter sets swept; it does not prove either side correct beyond them (both could share a
reading of a corner). The AEAD tag lengths and nonce lengths outside the swept sets, inputs over 1 000 octets for the ciphers
(large lengths were only swept for the hashes), and the timing and secret-wiping properties are not touched by this cross-check.
