# Throughput and handshake cost (`aes`, `gcm`, `chacha`, `record_tls13`)

Branch `perf`. Goal: sustained bulk transfer for RDP over TLS. No protocol text was read or needed: every change is an
internal rewrite checked against the code it replaced; the published vectors (`tests/aes.rs`, `gcm.rs`, `chacha.rs`,
`wycheproof.rs`) and the mutation audit (`tests/audit_aead.rs`) still pass unchanged.

## Method

A std-only benchmark outside the repository (`D:/temp/claude/perf-bench`, a path dependency on this crate; it reuses
the test peers of `tests/common`, `tls12_support`, `dtls_support` by `#[path]`). `--release` (default profile),
AMD Ryzen 9 9950X3D, Windows 11, rustc 1.100.0. Bulk: 100 MB per run in 16 KiB records (DTLS: 1200 B datagrams), client
seals through the engine, server opens, best of 3, timed separately around `send_application_data`+`take_output` and
`handle_input`+`poll_event`. Handshakes: both engines in one thread, per-side time of every engine call, best of 3
batches of 20. The machine is shared, so figures move by 10 to 20 percent between runs; the before and after below were
taken minutes apart on a quiet machine for the "after" column and a busy one for "before" (the primitive-level
micro-benchmarks, min of many short runs, agree: see the last table).

## Before and after, MB/s (seal / open)

| Suite | Before | After |
|---|---|---|
| TLS 1.3 AES-128-GCM | 42.7 / 41.6 | 159.9 / 159.5 |
| TLS 1.3 AES-256-GCM | 29.3 / 28.9 | 132.1 / 131.4 |
| TLS 1.3 ChaCha20-Poly1305 | 462.8 / 541.1 | 700.0 / 698.6 |
| TLS 1.2 ECDHE-ECDSA AES-128-GCM | 34.4 / 35.7 | 173.9 / 174.6 |
| TLS 1.2 ECDHE-ECDSA AES-256-GCM | 30.3 / 31.4 | 142.1 / 142.9 |
| TLS 1.2 ECDHE-RSA AES-128-GCM | 40.1 / 41.5 | 182.1 / 182.8 |
| TLS 1.2 ECDHE-RSA AES-256-GCM | 31.5 / 32.0 | 145.6 / 146.1 |
| TLS 1.2 ChaCha20-Poly1305 (RSA / ECDSA) | 535 / 488 (seal) | 662 / 617 (seal) |
| DTLS 1.2 AES-128-GCM | 42.5 / 43.1 | 158.8 / 146.1 |
| DTLS 1.2 ChaCha20-Poly1305 | 487.6 / 438.6 | 555.9 / 482.7 |

TLS 1.2 CBC-HMAC was not benchmarked through an engine (the CBC and HMAC code is untouched; its AES decrypt now uses
the same faster S-box, see below).

Handshakes (client + server CPU, one thread; public-key dominated, so unchanged within noise):

| Handshake | Total ms | per second |
|---|---|---|
| TLS 1.3 X25519 + ECDSA-P256 | 0.76 | 1324 |
| TLS 1.3 P-256 + ECDSA-P256 | 0.70 | 1418 |
| TLS 1.3 X25519 + RSA-PSS (1024-bit test key) | 0.88 | 1131 |
| TLS 1.3 resumption (psk_dhe_ke) | 0.30 | 3310 |
| TLS 1.2 ECDHE-ECDSA X25519 | 0.54 | 1848 |
| TLS 1.2 ECDHE-ECDSA P-256 | 0.80 | 1252 |
| TLS 1.2 ECDHE-RSA X25519 (1024-bit key) | 0.67 | 1497 |

Before: 0.76/0.82 ms (1.3 X25519, 1.2 ECDSA), i.e. the same. Nothing in a handshake is symmetric-cipher bound (the
RSA verify is on the client at 0.14 ms, the RSA sign on the server). No change was made there.

## Profile (primitives, MB/s on 16 KiB, min of many short runs)

| | Before | After |
|---|---|---|
| AES-128 encrypt_blocks | 50.6 | 273 |
| AES-256 encrypt_blocks | 37.7 | 204 |
| GHASH alone | about 220 (derived) | 768 |
| AES-128-GCM seal | 42.8 | 180 |
| ChaCha20 xor | 840 | 980 |
| Poly1305 | 2010 | 2800 |
| ChaCha20-Poly1305 seal | 606 | 725 |

AES was the bottleneck (the bitsliced S-box, `x^254` as four GF(2^8) multiplications, was most of the time), then
GHASH. ChaCha20 and Poly1305 were already above the 100 MB/s target.

## What changed

* `aes.rs`: the S-box is the 113-gate Boyar-Peralta circuit on the bit planes (32 AND, rest XOR/XNOR), replacing
  the arithmetic inversion; the circuit was written from memory and verified by the existing exhaustive 256-value
  FIPS 197 table 4 test (`sbox_matches_fips_197_table_4`) and the differential test, so no source is relied on. The
  inverse S-box is the inverse affine map, the forward circuit, the inverse affine map. `MixColumns` uses one
  rotation by 1 and one by 2 instead of three rotations; `ShiftRows` uses six shifted masks. Planes are `[u64; 2]`
  pairs (type `V`), so one pass processes eight blocks and the compiler can use 128-bit vector instructions
  (SSE2 baseline). Single-block calls cost one pass of eight.
* `gcm.rs`: the carry-less product uses widening 64x64 to 128 multiplications over the four bit classes (one
  product per class pair, 16 per 64x64 instead of 32 plus two bit reversals), with the top bit of each class of the
  hash-subkey operand split off (applied by masked shifts) so a column sum never exceeds 15 and cannot carry into
  the next kept bit. The subkey operands are prepared once per key. CTR runs eight blocks per AES pass and, when
  sealing, `E(K, J0)` rides in the first pass instead of costing one (opening still computes it first, because the
  tag is verified before anything is decrypted and the data is untouched on failure).
* `chacha.rs`: `chacha20_xor` computes four blocks per call with the state held as four-lane words (`W4`, plain
  array code the compiler vectorizes) while more than two blocks remain, single blocks for the tail.
  `chacha20_block` and Poly1305 are unchanged.
* `record_tls13.rs`: `write_padded`/`write_one` seal in place in the caller's output buffer (no staging vector, header
  vector or body vector); a failure cuts the output back to its length at entry, as before.

## Constant time

No secret-indexed table, no secret branch was introduced: every new function is straight-line integer code on
words; the loops are over public counts and constants. The Boyar-Peralta circuit is table-free. GHASH still assumes
operand-independent timing of the 64-bit multiplier (as stated in `gcm.rs`). The J0 fold changes only which
block shares a pass. The secret-flow branch-site counts did not change (`robustness::secret_dependent_branches_reviewed`).
Wipes: the plane arrays, the staging block arrays and the prepared hash-subkey operands are overwritten as before
(`wipe_planes`, `HKey::wipe`).

## Tests

`tests/perf_diff.rs` keeps the replaced code as slow references: a byte-wise AES with an `x^254` S-box (all key
sizes, 1 to 33 blocks, encrypt and decrypt), the previous reversal-based `gf_mul` and one-block-at-a-time CTR with a
separate `E(K, J0)` (lengths around the 112/128 byte group edges, several AAD lengths, tamper check leaves the data
untouched), and `chacha20_xor` against `chacha20_block`. Mutations tried, each failing at least one test: an S-box
gate `&` to `^`; `MixColumns` second rotation 2 to 1; dropping the class top-bit split in `Operand::new`; taking the
tag mask from block 1; the fourth ChaCha counter lane `+3` to `+2`. Unit tests in `aes.rs` and `gcm.rs` were adapted
to the 128-byte layout and the prepared operand.

## Not done, and why

ChaCha20 and AES are within about 2x of what safe scalar and SSE2-baseline Rust can do; further gains would need
platform intrinsics (forbidden by `unsafe_code = "forbid"`) or per-record work in the handshake engines (not mine).
GHASH aggregation over four blocks and a bitsliced CBC path were not attempted. TLS 1.2 CBC and DTLS CBC throughput
were not measured.

## Branch-site counts (`docs/notes/secret-flow.md`)

Re-read after the rewrite: `aes.rs` 15 to 11 (the arithmetic inversion and its constant-matrix loops are gone),
`chacha.rs` 21 to 23 and `gcm.rs` 18 to 23 (loops and `if`s over the public length, the public `with_mask` flag and
the public group position in `ctr_xor` and `keystream4`, and the loops of `Operand::new`/`clmul` over public
constants). No branch or index depends on a key, a state byte, the hash subkey or a tag.
