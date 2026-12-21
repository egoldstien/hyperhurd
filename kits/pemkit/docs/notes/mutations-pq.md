# Mutants of the post-quantum key code (2026-12-06)

One at a time, `cargo test --test pq`, 120 s cap, file restored. 17 mutants, all killed (one needed a new assertion: the first run of the
"Debug leaks the seed" mutant survived because only the key's `Debug` was checked, not the secret's; `pq::debug_shows_no_key_material...`
now checks `PqSecret` too).

| Mutant | Killed by |
|---|---|
| ML-DSA-65 expanded 4032 to 4033; ML-KEM-1024 expanded 3168 to 3167; ML-DSA seed 32 to 33; ML-KEM seed 64 to 32 | `every_variant_of_every_ml_dsa_and_ml_kem_key_reads_and_round_trips` and the length tests |
| SLH-DSA `n` formula; arc range upper bound 46 to 47; hash index offset | `every_slh_dsa_key_is_the_raw_four_n_octets`, `the_oid_of_every_kind_is_the_one_of_the_rfc_and_round_trips` |
| ML-DSA-65 OID mapped to ML-DSA-44 | the round trip and OID tests |
| Raw allowed for ML-DSA; Expanded allowed for SLH-DSA | `the_writer_refuses_the_wrong_variant_or_length` |
| public key length exact to at-most | `parameters_must_be_absent_and_a_public_key_has_the_exact_length` |
| parameters-absent check removed | the same |
| CHOICE told by length instead of tag | `the_choice_is_told_by_the_tag_not_the_length_and_every_length_is_exact` |
| `both` members swapped | the round trip, the choice test |
| seed written as OCTET STRING instead of `[0]` | the RFC vector and the round trip |
| writer validation removed | `the_writer_refuses_the_wrong_variant_or_length` |
| `Debug` of the seed leaks | `debug_shows_no_key_material_and_a_cloned_key_equals_its_source` |
