# SHA-3 and SHAKE (`sha3`, FIPS 202), 2026-12-06

First step of the CNSA 2.0 plan (`docs/notes/cnsa2.md`): ML-KEM (FIPS 203) and ML-DSA (FIPS 204) are built on SHAKE128, SHAKE256, SHA3-256 and SHA3-512 used incrementally.

## What was read

Through `primarysource` (`nist_info fips202`: NIST FIPS 202, 2015-08, final, sha256 `1592607831ff0908cc590632ce371c6c95e94025bb1a0c8ae90a4d0ec1ed025e`) and the same text in `D:/reference/nist/corpus/fips202.txt` (1458 lines, file sha256 `3b690db50b7bff483657b7c048e3fec25883268ff50ec549f61d8052c319f16a`). The tool's `nist_read` was not used for the text; the corpus file was read directly, so there are no `cite:` lines, only line ranges.

| Source | Status | Facts confirmed |
|---|---|---|
| FIPS 202 section 3.1.2, lines 592-700 | read | `A[x,y,z] = S[w(5y+x)+z]`: lane `x+5y`, bit `z` of the lane is string bit `64(5y+x)+z` |
| section 3.2.1 theta, lines 723-748 | read | `C[x]` column parity, `D[x,z] = C[x-1,z] xor C[x+1,z-1]` |
| section 3.2.2 rho, lines 750-797 (Algorithm 2, Table 2) | read | offsets `(t+1)(t+2)/2 mod w` along `(x,y) -> (y, 2x+3y)` from `(1,0)`; Table 2 (all 25) is compared in `sha3::tests::rho_offsets_are_table_2` |
| section 3.2.3 pi, lines 799-815 | read | `A'[x,y] = A[(x+3y) mod 5, x]` |
| section 3.2.4 chi, lines 817-834 | read | `A[x] xor (not A[x+1] and A[x+2])` |
| section 3.2.5 iota, Algorithms 5 and 6, lines 836-881 | read | LFSR `rc(t)` (taps R[0], R[4], R[5], R[6] with R[8]), `RC[2^j-1] = rc(j+7ir)` for `j` 0..=6 |
| section 3.3 Algorithm 7, lines 883-906 | read | rounds `12+2l-nr` to `12+2l-1`; `nr = 24`, `l = 6` is KECCAK-f[1600] |
| section 4 Algorithm 8, lines 925-977 | read | the sponge, squeeze by `Trunc_r` then `f` |
| section 5.1 Algorithm 9, lines 990-1003 | read | `pad10*1`: `1 || 0^j || 1`, `j = (-m-2) mod x` |
| section 6.1 and 6.2, lines 1031-1060 | read | suffix `01` for SHA3, `1111` for SHAKE; `c = 2d`, SHAKE `c = 256` and `512` |
| Appendix B.1 and B.2, Table 6, lines 1290-1406 | read | bits within a byte are least significant first; padded bytes `0x06 ... 0x80` (hash) and `0x1F ... 0x80` (XOF), `0x86` and `0x9F` when one byte remains |
| section 3.4, Appendix A (security, truncation), section 7, Appendix C | not read | |

## Decisions

* The round constants and rotation offsets are computed at compile time from Algorithms 5, 6 and 2, not typed in; nothing is from memory. The test compares the offsets with Table 2.
* Pad bytes and rates follow Table 6 and `r = 1600 - c`; the octet-aligned case only (no bit-granular messages).
* `Sha3_*` do not implement `hash::Hash` (its `MAX_BLOCK_LEN` is 128, SHA3-224 has rate 144); they have `new`, `update`, `finalize` returning an array, and one-shot functions. A `Hash` adapter can come with a consumer that needs one (HMAC-SHA3 is not needed by CNSA 2.0).
* `Shake128`/`Shake256`: `absorb`, `finalize_xof() -> Xof`, `Xof::squeeze(&mut [u8])` repeatable and `Clone`; one-shot `shake128`, `shake256`. Fixed-size state (200 octets plus two indices), no allocation.
* Not built: cSHAKE, KMAC, TupleHash, ParallelHash (SP 800-185), RawSHAKE.

## Constant time and secrets

No branch or index depends on message or state data: the permutation is fixed-index lane arithmetic; the only control flow depends on lengths and the block position, which are public. This is a source statement (D6), not a measurement; the timing harness was not extended. The state is wiped on drop (`ct::zeroize_u64`), `Debug` prints no state, and the wipe-on-drop itself is not observable from safe Rust (the unit test pins `wipe`).

## Evidence

FIPS 202 prints no example messages and digests, and its NIST example files are not in the local corpus, so `tests/data/sha3_oracle.txt` was produced once with Python `hashlib` (`docs/notes/oracles.md`). Wycheproof has no SHA-3 files. No third-party peer exists in the dev set. Mutation record: `docs/notes/mutations-sha3.md`.

## Open

* Known-answer values from the NIST CAVP SHA-3 files would be a better oracle than a hashlib run; they are not in the corpus.
* SHA-3 in TLS is not used by any suite; it is a primitive for ML-KEM and ML-DSA.
