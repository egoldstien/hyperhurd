# SLH-DSA (FIPS 205), `src/slhdsa.rs` (2026-12-19)

Feature `slhdsa` (needs `sha2`, `sha3`, `hmac`; in `default` and `full`). All twelve parameter sets of FIPS 205 Table 2, WOTS+,
XMSS, the hypertree, FORS, the address layout, and both hash families of section 11 (SHAKE256; SHA-256 and SHA-512 with HMAC and
MGF1). Pure and pre-hash signing, hedged (caller-supplied randomness, as `mldsa`) and deterministic, strict verification,
context strings of up to 255 octets, byte-exact private key (`SK.seed || SK.prf || PK.seed || PK.root`, 4n), public key (2n)
and signature (`(1 + k(1 + a) + h + d * len) * n`, 7,856 to 49,856 octets). **This module is not FIPS validated.**

## What the evidence is, and is not

* FIPS 205 has no examples, `tests/data/wycheproof/UPSTREAM.tsv` lists every file of `testvectors_v1` at the pin and none is
  SLH-DSA, no ACVP SLH-DSA file is vendored, and none of the `primarysource` corpora searched (`nist`, `c2sp`, `draft`) serves
  one. Nothing was fetched from the network.
* **RFC 9909 Appendix C** holds an SLH-DSA-SHA2-128s private key, its public key, and a self-signed certificate whose
  7,856-octet signature covers a 363-octet tbsCertificate. This is the one published vector. `tests/slhdsa.rs` regenerates the
  public key from the private key, verifies the signature, and flips every signature octet and every message octet in turn.
  It covers SHA2-128s verification only (and the key generation of that set).
* **An independent Python oracle**, `tests/data/slhdsa_oracle.py`, transcribes Algorithms 1 to 20 and section 11 on `hashlib`
  and `hmac`, with none of the Rust code's structure (no precomputed states, no in-place chains). `slhdsa_oracle.tsv` holds
  24 rows (12 sets, 2 keys each) and three signatures per row as SHA-256 of the signature: pure deterministic (empty context),
  pure hedged with a context, and pre-hash SHA-256 hedged. The Rust code reproduces all 72 bit for bit
  (`the_oracle_table_is_reproduced_bit_for_bit`). The oracle derives `PK.root` of the RFC 9909 key and verifies the certificate
  signature, which ties it to a published vector for one set.
* **A second implementation (2026-12-19).** `tests/crosscheck_slhdsa.rs` reads `tests/data/ossl_slhdsa.tsv`, made by OpenSSL
  3.5.6 (`tests/data/ossl_slhdsa_oracle.py`): for every one of the twelve sets, four signatures from a seed (deterministic, with a
  context, hedged with a given `opt_rand`, and `M'` handed to Algorithm 19) are reproduced bit for bit and the public keys are
  equal, and one whole signature per set verifies here. The other direction (cryptokit signs, OpenSSL verifies, 48 signatures) is
  recorded in `docs/notes/crosscheck-pk.md`. No disagreement. HashSLH-DSA is not in OpenSSL 3.5 and stays on the own oracle.
  The paragraph below was written before this and is kept as the account of the own oracle.
* **The limit of the own oracle.** The oracle and the Rust code were written by the same author from the same reading of the same text. Agreement
  rules out transcription and optimisation errors; it does not rule out a misreading shared by both. For eleven of the twelve
  sets there is no vector from anyone else. The glyphs of the math in the served FIPS 205 text are garbled (the algorithm
  structure, Table 2 and section 11 were legible), so the oracle's formulas for `m`, `len2` and the masks were checked
  against Table 2's numbers (`row` asserts `m` against the section 9 formula for every set at compile time, and `gen_len2` gives
  3 for n = 16, 24, 32).
* Structural checks (`tests/slhdsa.rs`, and `src/slhdsa.rs` unit tests): sizes against Table 2; verify(sign) for every set; a
  stride of single-bit flips through every signature (plus the ends of `R`, `SIG_FORS`, `SIG_HT`) rejected; wrong lengths
  rejected; a changed key, message or context rejected; pure and pre-hash do not verify as each other; the 12 pre-hash
  functions round-trip; OIDs (RFC 9909 section 3); chain splitting, XMSS for every leaf of a tree, the hypertree layers and FORS
  roots, each against its own public-key computation.
* **Not verified:** no NIST ACVP or CAVP value was compared; the rule that a pre-hash must have at least `16n` digest bits (used by
  `fips-mode`, and `PreHash::is_strong_enough_for`) is this crate's reading, not a sentence read in FIPS 205; the RFC 9909 OID
  table was read from the RFC, not from the NIST CSOR registry.

## Timings

`cargo test --no-default-features --features slhdsa --test slhdsa -- --ignored --nocapture timings`, the workspace test profile
(optimised, debug info), one core, 2026-12-19:

| Set | keygen | sign | verify |
|---|---|---|---|
| SLH-DSA-SHA2-128s | 227.6 ms | 863.7 ms | 0.58 ms |
| SLH-DSA-SHA2-128f | 1.15 ms | 43.5 ms | 1.63 ms |
| SLH-DSA-SHA2-192s | 168.2 ms | 1.52 s | 0.96 ms |
| SLH-DSA-SHA2-192f | 1.60 ms | 92.2 ms | 2.66 ms |
| SLH-DSA-SHA2-256s | 111.7 ms | 1.50 s | 1.20 ms |
| SLH-DSA-SHA2-256f | 4.30 ms | 124.5 ms | 2.43 ms |
| SLH-DSA-SHAKE-128s | 125.0 ms | 1.09 s | 0.81 ms |
| SLH-DSA-SHAKE-128f | 1.63 ms | 43.3 ms | 2.56 ms |
| SLH-DSA-SHAKE-192s | 193.2 ms | 1.95 s | 1.30 ms |
| SLH-DSA-SHAKE-192f | 3.97 ms | 79.0 ms | 3.63 ms |
| SLH-DSA-SHAKE-256s | 175.2 ms | 1.78 s | 1.83 ms |
| SLH-DSA-SHAKE-256f | 6.54 ms | 227.6 ms | 3.41 ms |

(One sample each, on a loaded machine; the order of magnitude is the claim.) The whole of `tests/slhdsa.rs` runs in about 40 s
in that profile; the oracle table (all 12 sets, 6 signatures each) is the largest part. Tests that sign with the `s` sets are
confined to the oracle table and the RFC 9909 vector; the other signing tests use the `f` sets. The `s` and `f` tests that
hash trees are `#[cfg_attr(miri, ignore)]`.

## Secrets

`SK.seed` and `SK.prf` are held in `Secret<Vec<u8>>` (the 4n-octet key), wiped on drop; the `PRF` output is a `Secret`; chain
temporaries and HMAC states are wiped. The secrets are used only as hash operands. **The FORS leaf indices, the WOTS+ digits and
the tree and leaf addresses are derived from `H_msg(R, PK.seed, PK.root, M)`, whose inputs are public** (`R` is released in the
signature; the verifier recomputes the same digits), so indexing and branching on them is not a leak. `docs/notes/secret-flow.md`
has the row and the inventory counts. The constant-time claim is structural; the timing harness was not run on a signer.

## Policy and the FIPS mode

`Alg::SlhDsa` and `Alg::HashSlhDsa` in `policy`: allowed by `Policy::FIPS`, **not listed by `Policy::CNSA2`** (CNSA 2.0 does not
list SLH-DSA; it lists LMS and XMSS). The policy bit sets were widened from `u32` to `u64` for it (`Alg` passed 32 variants).

`fips-mode`: four self-tests (`SlhDsaSign`, `SlhDsaVerify`, `SlhDsaShakeSign`, `SlhDsaShakeVerify`; SHA2 and SHAKE are separate
because they exercise different hashes), described in `docs/notes/fips-selftests.md`, and a pair-wise test on `generate`. In the
mode: key import from private-key octets and from seeds, `sign_internal`, caller-chosen `opt_rand` and a pre-hash weaker than
`16n` digest bits are refused (`tests/fips_mode.rs`).

## Mutation record

Hand-made mutations of `src/slhdsa.rs`, each applied alone, run against the unit tests and `tests/slhdsa.rs` with
`cargo test --no-default-features --features slhdsa --lib --test slhdsa` and reverted (scripts in the session scratchpad, not
kept). 54 mutations: **53 caught, 1 survived, and the survivor is an equivalent mutant.** No mutation compiled to an error.

| Area | Mutations (all caught unless marked) | Caught by |
|---|---|---|
| Address compression (Figure 18) | each of the four windows of `ADRS_c` shifted by one octet | `the_address_has_the_layout_of_figure_2_and_compresses_as_figure_18` |
| WOTS+ | checksum shift removed; checksum off by one; chain start offset; chain one step short; remaining steps in `pkFromSig` one too many; PRF address type; PRF key pair; `T_len` key pair; chain count | unit tests (checksum, round trip of every leaf), oracle table |
| MGF1 and `H_msg` | counter width; counter little-endian; seed dropped; `r` dropped; SHA-256 used for `n > 16` | `mgf1_counts_in_four_octets_and_truncates`, oracle table |
| Digest split (Algorithm 19) | tree mask width; leaf mask width; leaf offset; the 64-bit tree branch | `the_message_digest_is_split_as_algorithm_19_says` |
| Message formatting | domain byte of pure and of pre-hash `M'`; context limit 255 | `the_external_functions_build_the_message_of_algorithms_22_and_23`, `the_context_is_at_most_255_octets` |
| Section 11 hashes | `H` or `T_l` with the narrow hash; the `n > 16` switch; SHA-256 and SHA-512 pad lengths; the pad omitted for `n = 24`; `PRF_msg` with HMAC-SHA-256 for every `n`; SHAKE `PRF` operand order; `opt_rand` or `PK.root` dropped | oracle table, `the_sha2_functions_are_the_hashes_of_section_11_2` |
| XMSS | tree height; tree index; left and right computed in the other order; sibling index without the `^ 1` | `wots_xmss_hypertree_and_fors_lead_back_to_their_public_keys` |
| `climb` (Algorithm 11 and 17) | left/right swap; height; initial index | the same |
| Hypertree | leaf mask; layer not set in verification; last layer skipped | the same |
| FORS | PRF address type; leaf height; tree offset in signing; sibling offset; hash index in `pkFromSig`; roots address type and key pair | the same, and the oracle table |
| Top root | layer address | the same |
| `climb` odd branch: `(t - 1) / 2` replaced by `t / 2` | **survived: equivalent** (for odd `t`, integer division gives the same value) | none possible |

Several mutations were caught only by the unit tests that check each stage against its own public key, and not by the vectors
(for example the WOTS+ PRF key pair): the vectors are checked on one set at a time and some mutations change both signing and
verification consistently, and those are the ones the oracle table kills.
