# Post-quantum and hash-based signatures: tests carried from tlskit

Source: `tlskit` `3e0632a`, `tests/{mlkem,mldsa,lms,lms_sign,xmss,xmss_sign}.rs`, and `tests/data/{acvp,lms,xmss}`
byte for byte. The READMEs under `tests/data/` are tlskit's and still speak of that repository.

## Wycheproof

`C2SP/wycheproof` `c0cfeee`, the 21 ML-KEM and ML-DSA files of `testvectors_v1/`, unchanged, every case
(`tests/data/wycheproof/manifest/pq.tsv`). They replace tlskit's reduced copies.

| Set | Files | Valid | Invalid | Acceptable |
|---|---|---|---|---|
| ML-KEM | 12 | 1,207 | 518 | 0 |
| ML-DSA | 9 | 707 | 431 | 0 |

There is no `acceptable` class in these files, so there is nothing to decide; any other result string fails the run.

Two kinds of invalid case are refused by the type and not by a check of this crate, because the API takes an array:
an ML-KEM seed that is not 64 octets (`generate_from_seed`) and an ML-DSA seed that is not 32 octets (`from_seed`).

## Constant-time evidence

`the_constant_time_evidence_and_its_review_rows_exist` (`tests/mldsa.rs`) reads `src/mldsa.rs`,
`docs/notes/secret-flow.md`, `docs/notes/constant-time.md`, `tests/constant_time.rs` and `tests/noleak.rs`.

## What stayed in tlskit

- `mlkem.rs::tls13_mlkem_key_exchange_groups_are_not_built`: TLS code points (`tls13::NamedGroup`).
- `mldsa.rs::the_scheme_code_points_are_the_iana_values`, `the_scheme_must_fit_the_version_and_the_key` and
  `a_certificate_verify_signature_is_pure_ml_dsa_with_the_empty_context`: `sigverify`, `SignatureScheme`, TLS alerts.
  What the last one says about the primitive (another context, HashML-DSA, a changed or short signature and another
  message are refused) is held by the other tests of `tests/mldsa.rs`.

## Not run here

- `openssl_agrees_on_keys_and_signatures_in_both_directions` is `#[ignore]`d; it needs OpenSSL outputs in
  `CRYPTOKIT_MLDSA_INTEROP_DIR`. In tlskit it passed without doing anything when the variable was unset.
- The unreduced ACVP ML-DSA run (`CRYPTOKIT_ACVP_FULL`).
- The OpenSSL interop that the ignored test above stands for is replaced since 2026-12-19 by `tests/crosscheck_pq.rs` (a checked-in
  table from OpenSSL 3.5.6, runs in `cargo test`) and `tests/data/ossl_pq_oracle.py back` (cryptokit -> OpenSSL), for ML-KEM and
  ML-DSA: `docs/notes/crosscheck-pk.md`.
- Three stubs carried as `#[ignore]`d: a file-backed state store, LMS trees of height 25, outside XMSS signatures
  beyond the two of RFC 9802.
- Debug builds are slow where trees are built: `tests/pq.rs::xmss` takes about 90 s and `tests/xmss_sign.rs` 70 s.

## Proof of the rows (`tests/pq.rs`)

Each mutation was made in a copy of the crate and the named test failed.

| Row | Test | Mutation |
|---|---|---|
| `pq.mlkem` | `mlkem` | implicit rejection returns `K'` instead of `J(z, c)` |
| `pq.mlkem` | `mlkem` | the encapsulation key modulus check removed |
| `pq.mldsa` | `mldsa` | the pure domain separator 0 changed to 1 |
| `pq.mldsa` | `mldsa` | verification accepts any `c~` |
| `pq.lms` | `lms` | the LMS root comparison always true |
| `pq.lms` | `lms` | a failing store ignored (index 0 used) |
| `pq.lms` | `lms` | the randomizer drawn before the index is reserved |
| `pq.xmss` | `xmss` | the XMSS root comparison always true |
| `pq.xmss` | `xmss` | a failing store ignored |
| `pq.xmss` | `xmss` | the index not taken from the store |
