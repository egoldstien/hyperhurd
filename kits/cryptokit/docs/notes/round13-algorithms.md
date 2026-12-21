# Round 13: XChaCha20-Poly1305, AES-XTS, SM2, SM3, SM4, RIPEMD, Whirlpool

What was built, the evidence for each, and the mutation checks. `docs/sources.md` (last section) has the sources; `ROADMAP.md` has the rows.

| Feature | Module | Evidence | Open |
|---|---|---|---|
| `xchacha` | `src/xchacha.rs` | oracle (OpenSSL ChaCha20 and ChaCha20-Poly1305 under an HChaCha20 derived from OpenSSL's pre-addition state) | the draft is not served |
| `xts` | `src/xts.rs` | oracle (OpenSSL AES-XTS, 142 units) | IEEE 1619 not served; the key-halves rule is policy |
| `sm3`, `sm4` | `src/sm3.rs`, `src/sm4.rs` | SM4-GCM and SM4-CCM of RFC 8998 appendix A (published); OpenSSL oracle | GB/T 32905 and 32907 not served |
| `sm2` | `src/sm2.rs` | OpenSSL oracle in both directions (42 rows); curve of RFC 8998 3.2.1 | key exchange not built; GB/T 32918 not served |
| `ripemd` | `src/ripemd.rs` | RFC 2286 (160 and 128, published); OpenSSL oracle (160) | RIPEMD-256 and -320: recalled digests only |
| `whirlpool` | `src/whirlpool.rs` | OpenSSL legacy-provider oracle | ISO/IEC 10118-3 not served |

## Mutation checks

Each line is one edit to the source, the tests run (`cargo test --lib` and the feature's integration test), and the result. All 38 were killed; the source was restored after each.

* xchacha: HChaCha20 reads word 11 for 12; the 24-octet nonce tail placed at the wrong offset; the AEAD takes the first 12 nonce octets.
* xts: reduction polynomial 0x86; stealing with the wrong tweak; the tweak not encrypted under the second key; the policy ignores equal halves; the data-unit limit off by one block.
* sm3: P1 rotation 15 to 14; GG uses `!f`; the round constant changed for j >= 16; padding length byte order.
* sm4: S-box entries 0xff and 0x80; the CK multiplier 7 to 5; L' rotation 13 to 12; decryption with the encryption key order.
* ripemd: one K' constant; one right-line S entry; the 128 final combination; the 320 register swap order; the 256 swap register; big-endian length.
* whirlpool: circulant entry 5 to 6; one mini-box R entry; reduction 0x1d to 0x1c; pi shifting rows instead of columns; the round constant row.
* sm2: Z_A without `b` (an extra `a`); `r = e - x1`; `s` without `1 + d`; verification `t = r - s`; KDF counter from 0; `C3` without `y2`; `C3` not compared; the two layouts swapped; the key range admitting `d = n - 1`.

The unit tests that use recalled vectors (the draft's A.3.1, the IEEE 1619 vector 1, SM3 "abc", the SM4 standard example, the RIPEMD and Whirlpool empty and "abc" digests) are a
second line: their expected values were typed from memory and **each was then reproduced by the oracle** before it was kept.

## Miri

The new test targets are in the `tests-r13` shard of `.github/workflows/assurance-miri.yml`. They were **not timed under Miri**. Skipped as certainly too slow: the SM3, RIPEMD-160 and Whirlpool oracle
tests (a million-octet message each), the SM4 2000-key ECB test and the XTS test that allocates 16 MiB.
