# GOST 28147-89, GOST R 34.11-94, the GOST symmetric protocols and Camellia in Kerberos (round 9, 2026-12-19)

Modules: `src/gost28147.rs` (feature `gost28147`), `src/gost341194.rs` (`gost341194`, needs `gost28147`), `src/gostsym.rs` (`gostsym`,
needs Kuznyechik, Magma, MGM, CMAC, Streebog and HMAC) and `src/kerberos_camellia.rs` (`kerberos-camellia`, needs `kerberos` and
`camellia`). The first three are in `default` and `full`; GOST 28147-89 and GOST R 34.11-94 are legacy (RFC 9906 deprecates the
DNSSEC use) but are plain implementations: the refusal is policy (`Alg::Gost28147`, `HashId::Gost341194`, both outside
`Policy::FIPS`) and the FIPS mode (every key-taking entry point returns `Error::Fips`, and the hash and key-less derivations
panic like Streebog). `kerberos-camellia` is in `full` only, like `kerberos`, and is refused by `kerberos::check_policy` and the mode.

## What was found by running the vectors (each cost a failing test first)

* **RFC 9189 A.2.1, CNT with the CryptoPro meshing.** At each 1024-octet mesh point the key becomes `K := decryptECB (K, C)` and the
  counter registers `(N3, N4)` become `encryptECB (K', (N3, N4))`. The IMIT meshing is the key change alone.
* **RFC 9189 A.2.2.** The printed `K_EXP` is the VKO_256 output itself (UKM = the first 8 octets of `H`); the cipher key of `KExp28147`
  is `CPDivers (K_EXP, UKM)` with the TC26 set Z.
* **Magma is 28147-89 with set Z**: reverse each block, and reverse the key words within each 4-octet group. Tested as a differential.
* **TLS 1.2 record MAC (RFC 9189 CTR_OMAC).** The header length in the MAC input is the fragment length plus the MAC length.
* **RFC 9367.** The nonce is `iv` xor `seqnum` (the last 8 octets) with the first bit cleared; the record is the MGM ciphertext then the
  full-block tag; the signed content of `CertificateVerify` is 64 spaces, the context string, a zero octet and the transcript hash;
  the signature value is `r` then `s`, each little-endian, over the CryptoPro-A curve.
* **RFC 5831 erratum 2863** (`K[1]` of the second step of 7.3.2) is applied; the RFC prints numbers high-order octet first.
* **RFC 8645.** `OMAC-ACPKM-Master`'s section keys come from `ACPKM-Master` with `d = k + n`; the final-block subkey is the extra `n`
  octets of the last section's key material.

## Not verified, and why

* **RFC 4357 section 7 `cryptopro_diversify`** (the 40-octet blob diversification): the RFC prints no vector. It follows the text;
  tests check its arguments and determinism only. Marked unverified in the code and in `docs/sources.md`.
* **`OMAC-ACPKM-Master` over a partial final block**: no RFC vector (RFC 8645 prints AES-256 with a complete block). The tag is checked
  against a model written from the CMAC rule of SP 800-38B (`R_n` = `0x87` or `0x1b`) over the section keys of `acpkm_master`;
  the model and the code were written by the same reader.
* **RFC 8645 over Kuznyechik and Magma**: the RFC has only AES vectors. `CTR-ACPKM` over the two GOST ciphers is checked by the
  `CTR_OMAC` records of RFC 9189 A.1.2 (which cross one and two section boundaries); `OMAC-ACPKM-Master` over them is not
  checked by any published value.
* **RFC 9367 records**: seqnums 128 and 129 of example 2 and the middles of several ciphertexts are printed only in part, so only the
  printed heads and tails were compared; the complete record at seqnum 130 and all `TLSTREE` keys are compared in full. Two
  of the four suites' constants (`KUZNYECHIK_MGM_L`, `MAGMA_MGM_S`) have no record example; they are checked against the
  literals of table 1 only.
* **RFC 9385 appendix A**: scenario 1 sub-scenario 1 only (steps 1 to 37). The other sub-scenarios, rekeying and scenario 2 were not run.
  The PSK AUTH step (22 to 25) is a plain HMAC of the values above it and is compared as printed.
* **RFC 6803**: the PRF has no vector in the RFC (tested as the definition, with the crate's CMAC and key derivation). The
  usage numbers of the encryption samples are not printed (erratum 4326, "reported"): the test finds the one usage in 0 to 31
  that reproduces each sample.
* **GOST 28147-89 under the CryptoPro A to D sets**: no RFC vector uses them with the cipher; the tables are checked as permutations
  and against the printed columns of RFC 4357 section 11.1 by a unit test, not by an encryption value. The test set and set Z
  are checked by encryptions (RFC 5831 7.3, RFC 9189 A.2).
* Timing: nothing was measured for side channels beyond reading the code (`docs/notes/secret-flow.md`): the 4-bit S-boxes go through
  `sbox::lookup_small`, the counters and lengths are public.

## Mutation table (hand-made, 2026-12-19)

Each row changes one thing in the new code, runs `cargo test --no-default-features --features gostsym,gost3410,ikeprf,kerberos-camellia,gost28147,gost341194`
over the new test files and the library unit tests, and restores the file. Every mutant is caught by the test named (the first of
those that failed). The driver is not kept in the repository (scratch). No mutant is labelled equivalent.

The first run had **15 survivors and 4 mutations that did not apply** (a pattern that did not match the file). The survivors were:
the end-around carry of the `N4` adder and its plain-add variant (the RFC records are too short to wrap `N4`: closed by
`cnt_counter_arithmetic_matches_a_model_across_the_carry` and a unit test of the adder), the two `R_n` constants and the doubling
and padding of the partial `OMAC-ACPKM-Master` block (closed by `omac_acpkm_master_partial_final_block_follows_the_cmac_rule`), the
cleared first bit of the TLS 1.3 nonce (the example IVs have it clear already: closed by `the_nonce_clears_its_first_bit`), the five
`TLSTREE13_*` constants that no example exercises (closed by `rfc_9367_table_1_constants`), the default iteration count of
RFC 6803 (`the_default_iteration_count_is_32768`) and the PRF label (`the_prf_is_cmac_under_the_prf_key`); a mutation of
the CryptoPro-A S-box landed on a table no vector uses (caught by the unit tests, now listed with them). The table below is the
second, complete run.

| # | Mutation | Caught by |
|---|---|---|
| 1 | g28147 rotate 11->10 | `magma_is_gost_28147_with_param_z_and_big_endian_integers` (and others) |
| 2 | g28147 key order enc/first r%8 -> 7-r%8 | `rfc_9189_a2_1_records` (and others) |
| 3 | g28147 add mod 2^32 -> xor with key | `magma_is_gost_28147_with_param_z_and_big_endian_integers` (and others) |
| 4 | g28147 drop end-around carry | `gost28147::tests::the_adder_is_modulo_2_32_minus_1_with_end_around_carry` |
| 5 | g28147 CNT n3 step removed | `rfc_9189_a2_1_records` |
| 6 | g28147 CNT n4 plain add | `cnt_counter_arithmetic_matches_a_model_across_the_carry` |
| 7 | g28147 CNT meshing off | `rfc_9189_a2_1_records` |
| 8 | g28147 IMIT meshing off | `rfc_9189_a2_1_records` |
| 9 | g28147 CNT counter registers not re-encrypted at mesh | `rfc_9189_a2_1_records` |
| 10 | g28147 mesh uses encrypt | `rfc_9189_a2_1_records` |
| 11 | g28147 meshing period 1024->1032 | `rfc_9189_a2_1_records` |
| 12 | g28147 MESH_C octet | `rfc_9189_a2_1_records` |
| 13 | g28147 CryptoPro-A S-box nibble | `gost28147::tests::every_box_is_a_permutation` |
| 14 | g28147 CPDivers s1/s2 mask swapped | `rfc_9189_a2_2_keg_28147_and_kexp` |
| 15 | g341194 key step i==2 -> i==1 | `rfc_5831_section_7_3_1` (and others) |
| 16 | g341194 psi tap w12->w11 | `rfc_5831_section_7_3_1` (and others) |
| 17 | g341194 V = A(V) once | `rfc_5831_section_7_3_1` (and others) |
| 18 | g341194 A xors x1^x3 | `rfc_5831_section_7_3_2` (and others) |
| 19 | g341194 psi^61 -> psi^60 | `rfc_5831_section_7_3_2` (and others) |
| 20 | g341194 add256 no carry | `rfc_5933_ds_digest_type_3` |
| 21 | gostsym ACPKM D 0x80->0x81 | `rfc_8645_a2_1_ctr_acpkm_aes_256` (and others) |
| 22 | gostsym section boundary off by one | `rfc_9189_a1_2_2_kuznyechik_records` (and others) |
| 23 | gostsym counter +2 | `rfc_8645_a2_1_ctr_acpkm_aes_256` (and others) |
| 24 | gostsym R_n 0x1b->0x1a | `omac_acpkm_master_partial_final_block_follows_the_cmac_rule` |
| 25 | gostsym R_n 0x87->0x86 | `omac_acpkm_master_partial_final_block_follows_the_cmac_rule` |
| 26 | gostsym OMAC doubling unconditional | `omac_acpkm_master_partial_final_block_follows_the_cmac_rule` |
| 27 | gostsym OMAC pad 0x80->0x81 | `omac_acpkm_master_partial_final_block_follows_the_cmac_rule` |
| 28 | gostsym TLSTREE level2 uses C1 | `rfc_9189_a1_1_tlstree` |
| 29 | gostsym TLS13 nonce top bit kept | `the_nonce_clears_its_first_bit` |
| 30 | gostsym TLSTREE_MAGMA C3 | `rfc_9189_a1_1_tlstree` |
| 31 | gostsym TLSTREE13_KUZNYECHIK_S C1 | `rfc_9367_table_1_constants` |
| 32 | gostsym TLSTREE13_MAGMA_L C2 | `rfc_9367_table_1_constants` |
| 33 | gostsym TLSTREE13_KUZNYECHIK_L C2 | `rfc_9367_table_1_constants` |
| 34 | gostsym TLSTREE13_MAGMA_S C1 | `rfc_9367_table_1_constants` |
| 35 | gostsym TLSTREE13_MAGMA_S C3 | `rfc_9367_table_1_constants` |
| 36 | gostsym KImp15 check bypass | `rfc_9189_a1_3_kexp15` |
| 37 | gostsym KTREE level1 label byte | `rfc_9385_a1_1_ike_sa_init_and_protected_ike_auth` |
| 38 | gostsym KTREE nonce first octet | `rfc_9385_a1_1_ike_sa_init_and_protected_ike_auth` |
| 39 | gostsym KTREE pnum bound | `ktree_checks_its_arguments` |
| 40 | kcam KDF separator 0x00->0x01 | `rfc_6803_encryptions` (and others) |
| 41 | kcam default iterations 32768->4096 | `the_default_iteration_count_is_32768` |
| 42 | kcam saltp separator removed | `rfc_6803_string_to_key` |
| 43 | kcam CMAC under Kc not Ki | `rfc_6803_encryptions` |
| 44 | kcam decrypt skips MAC check | `rfc_6803_encryptions` |
| 45 | kcam usage tag 0x99->0x98 | `rfc_6803_key_derivation_usage_2` |
| 46 | kcam PRF label | `the_prf_is_cmac_under_the_prf_key` |
| 47 | kcam CTS variant in encrypt | `rfc_6803_encryptions` |
