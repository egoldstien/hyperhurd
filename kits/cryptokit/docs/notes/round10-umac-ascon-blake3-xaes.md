# Round 10: UMAC, Ascon, BLAKE3 and XAES-256-GCM (2026-12-19)

What was built, how each part is checked, what was not, and the hand-made mutations of the new code. Sources are in
`docs/sources.md`; vector sets in `docs/vectors.md`; the algorithms that stayed unserved in
`docs/notes/protocol-coverage.md` (last section).

**None of this is FIPS validated.** UMAC, BLAKE3 and XAES-256-GCM are in no NIST publication and are refused by the FIPS
mode. Ascon is in SP 800-232, but this crate has no known-answer self-test for it (SP 800-232 prints no example), so the
FIPS mode refuses it with a message that says so. Refusals live in `src/policy.rs` and the FIPS gate, not in the
primitives (`Policy::FIPS` leaves out `Alg::Umac` and `Alg::Blake3`; `Policy::CNSA2` omits all three new variants).

## UMAC (`src/umac.rs`, feature `umac`)

RFC 4418: the tag is `UHASH xor PDF`. L1 is NH over 1024-octet chunks (message words little-endian, key words
big-endian), L2 is POLY over `2^64 - 59` and, past `2^17` octets of L1 output, over `2^128 - 159`, L3 is an inner product
modulo `2^36 - 5`; KDF and PDF are AES-128 counter constructions. 4-, 8-, 12- and 16-octet tags; nonces of 1 to 16
octets; `verify` demands the exact tag length (RFC 4418 section 6.5 warns against prefix verification).

* **Evidence.** Every row of the RFC's appendix for UMAC-32, -64 and -96 (eight messages up to `'a'` x 2^25); the
  appendix's derived keys and layer outputs for `'abc'` x 500; errata 3507's corrected `'a'` x 2^25 row (the printed row
  is wrong; the corrected tags exercise the 128-bit POLY path; the 32 MiB test takes a few seconds). UMAC-128 has no row
  in the appendix: it is checked as "its first 12 octets equal UMAC-96" (true by construction of the iterations) and
  through the layer arithmetic tests below.
* **Arithmetic** is checked beyond the vectors by transcriptions in the unit tests: reductions against `%` and
  double-and-add, POLY at and around `maxwordrange` (words no appendix message reaches), and L2 over every tail length
  past `2^17` octets against a byte-string transcription.
* **Side channels.** The POLY range test (`m >= maxwordrange`) is branch-free: the three candidate updates are computed
  and one is selected by a mask. Reductions are folds with a masked final subtraction. NH multiplies **secret key words
  by message words** with `u64` multiplication: constant time on x86-64 and AArch64 for the multiplier, but **not
  guaranteed on every small Arm core** (variable-latency multipliers exist), and the compiled code was not inspected.
  Lengths, the chunk count and the nonce are public. The tag compare is `ct::eq`.
* **Wiping.** The four derived-key buffers, the AES schedule of the PDF, the NH words, the padded last chunk, the layer
  outputs and the pad are in `ct::Secret` guards; a guard-count test asserts them (`src/umac.rs`).
* **Licence note.** RFC 4418 section 1 says no intellectual property claims are made by the authors; its Intellectual
  Property section is the IETF's no-position statement. Neither is a clearance, and the IETF IPR disclosures are not
  served. Not assessed.

## Ascon (`src/ascon.rs`, feature `ascon`)

Ascon-Hash256, Ascon-XOF128, Ascon-CXOF128 (customization up to 256 octets) and Ascon-AEAD128 (tags of 1 to 16 octets, and
the nonce-masking variant with a 32-octet key). The served text of SP 800-232 is readable (digits, tables and hexadecimal
intact; the mathematical symbols are garbled, so equation structure was cross-read against the tables).

* **Evidence, and its limit.** The SP prints **no example input and output**, and the CAVP vectors are not served. What
  checks the code: the S-box formula against Table 6 (all 32 inputs); `Ascon-p[12]` of the three initial states
  against **Table 12** (the published post-initialization states of Hash256, XOF128 and CXOF128, which pins the IVs of
  Table 14, the round constants of Table 5, the rotations and the byte order); the IV construction of Appendix B;
  and hash, XOFs and the AEAD against an independent **bit-string transcription of the pseudocode** that shares no code with
  the module. Table 12 does not cover the AEAD's initial state (a different layout), the padding of the last block or
  the finalization; those rest on the transcription, which is the same reading of the same text. **The AEAD therefore has
  no published vector here.** The Wycheproof file `ascon_sp800_232_aead128_test.json` (252 cases) is in `UPSTREAM.tsv` and
  not on disk; `tests/ascon.rs::wycheproof_ascon_sp800_232_aead128` is the `#[ignore]` stub that keeps the row open.
* **Side channels.** Only XOR, AND, NOT and rotation on the state; the S-box is the formula (no table). A failed open
  re-encrypts the buffer to put the ciphertext back (the verdict is public to the caller). Tag compare is `ct::eq`.
* **Wiping.** State, key words, masked nonce, rate bytes, tag and the sponge's buffer are guards.
* Ascon is not a `Hash` implementation: the crate's `Hash` trait carries a `HashId` that would conflate it by length.

## BLAKE3 (`src/blake3.rs`, feature `blake3`)

Hash, keyed hash, derive-key and the seekable XOF, streaming (`update`) with the stack of chaining values. The C2SP
specification at `09f3e51` was read in full.

* **Evidence.** The specification's two worked traces (single block "IETF"; keyed two-chunk with the block chaining
  values, the root parent output and the final hash), and `tests/data/blake3_oracle.tsv`: 84 rows (28 lengths, three modes) of 131 octets, from the python `blake3` 1.0.8 package. **That table is an oracle, not a source**:
  no constant came from it. Seeks past `2^32` blocks are checked against the same package.
* **Side channels.** Add, rotate, XOR; no table. The key words, chunk state, stack and root output are guards. There is no
  `ct::eq`: a keyed hash is compared by the caller.

## XAES-256-GCM (`src/xaes.rs`, feature `xaes`)

C2SP `XAES-256-GCM@09f3e51`: `K1` is the CMAC subkey of `AES-256(K, 0^16)`, `Kx = AES(M1 ^ K1) || AES(M2 ^ K1)` with
`M_i = 00 0i 58 00 || N[:12]`, then AES-256-GCM under `Kx` with the nonce `N[12:]`. The two single vectors and the 10 000-
and 1 000 000-iteration accumulated hashes pass (the million-iteration test takes about 25 s and is Miri-too-slow). The
CMAC subkey step was taken from the C2SP text; SP 800-38B was not re-read. The derived key is made, used and wiped in
each call.

## Mutations

Hand-made single edits of the new code, each run against the module's unit tests and its test file(s) (the commands are
in the scratchpad scripts, not in the tree: a mutation script that rewrites source files does not belong in `tests/`).
"Caught" means a test failed or the test binary did not terminate. Survivors were either given a test (and re-run) or are
labelled equivalent.

| Module | Mutants | Caught first run | Survived first run | Final |
|---|---|---|---|---|
| `umac` | 36 | 27 | 9 | 34 caught, 2 equivalent |
| `ascon` | 34 | 31 | 1 equivalent, 1 inert (re-made), 1 pattern error (re-made) | 33 caught (2 re-made), 1 equivalent |
| `blake3` | 29 | 27 (2 of them by non-termination) | 1 survivor, 1 pattern error (re-made) | 29 caught |
| `xaes` | 11 | 11 | 0 | 11 caught |

Survivors and what was done:

* `umac`: POLY marker `p - 1` off by one (both primes), the POLY offset (both), `maxwordrange` off by one (both) and the
  odd-tail `0x80` marker survived because no message of the appendix reaches those words. Added unit tests
  `poly_matches_a_transcription_at_the_word_range_boundary` and `l2_matches_a_byte_transcription_for_every_tail_length`;
  all now caught.
* `umac`, **equivalent**: `reduce36` with one fold instead of two (after one fold a 64-bit input is below `2 * (2^36 - 5)`,
  so the single conditional subtraction is enough; the test compares against `%` over 2000 values); the pad-index test
  `taglen <= 12` instead of `<= 8` (for 12 the index is `x % (16 / 12) = x % 1 = 0` and the XOR changes nothing).
* `ascon`, **equivalent**: the round constant `const_0` (0x3c): `Ascon-p` uses the last `rounds` entries of Table 5 and
  the largest permutation in use is 12 rounds, so entries 0 to 3 are never read (they are kept for the table's shape).
  A mutation that dropped the open-time tag-length check was first inert (the earlier check remained); the real deletion
  survived until `rejects_bad_parameters_and_tampering` gained opens with a longer, a shorter and an empty tag.
* `blake3`: dropping the high word of the block counter survived the 131-octet table; `seek_past_two_to_the_32_blocks`
  now catches it. Two mutants (closing a chunk or a block one octet early) make `update` loop forever; they were killed
  by hand in the first run and by a timeout in the script afterwards, and count as caught.

Not mutated: the policy wiring, the Debug text, the FIPS gating (covered by `tests/fips_mode.rs` and `tests/noleak.rs`),
and the conversions between byte strings and words other than the ones above.

## What was not verified

* No disassembly or `cargo asm`: every constant-time statement is about the source. The NH multiplication limit above stands.
* The Ascon AEAD against any published vector (none served, Wycheproof not vendored).
* The XAES CMAC subkey step against SP 800-38B; the BLAKE3 oracle against anything but the python package.
* Miri was not run. Miri-too-slow tests: `tests/umac.rs::rfc_4418_appendix_row_32_mebibytes_reaches_the_128_bit_poly`
  and `tests/xaes.rs::accumulated_randomized_test_1_000_000` (also `accumulated_randomized_test_10_000` is slow under Miri).
