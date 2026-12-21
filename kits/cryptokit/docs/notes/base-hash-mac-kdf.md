# Base, hash, MAC and KDF tests

Modules `ct`, `error`, `random`, `hash`, `sha1`, `sha2`, `sha3`, `md5`, `hmac`, `hkdf`. Ported from `tlskit` `3e0632a` on
2026-12-12.

## Where the cases went

| `tlskit` file | Here |
|---|---|
| `tests/base.rs`, the `ct` tests of `tests/audit_hash.rs` | `tests/base.rs::ct` |
| `tests/base.rs` | `tests/base.rs::error` |
| `tests/hash.rs` | `tests/common/base_hash_mac_kdf_sha.rs`, run by `tests/hash.rs::sha1` and `::sha2` |
| `tests/hash.rs`, `tests/data/sha3_oracle.txt` | `tests/common/base_hash_mac_kdf_sha3.rs`, run by `tests/hash.rs::sha3` |
| `tests/hash.rs` | `tests/common/base_hash_mac_kdf_md5.rs`, run by `tests/hash.rs::md5` |
| `tests/hash.rs` | `tests/common/base_hash_mac_kdf_hmac.rs`, run by `tests/hash.rs::hmac` |
| `tests/hash.rs` | `tests/common/base_hash_mac_kdf_hkdf.rs`, run by `tests/hash.rs::hkdf` |
| `tests/audit_hash.rs` | `tests/audit_hash.rs`; `for_each_hash` now includes MD5 |
| `tests/hash_speed.rs` | `tests/hash_speed.rs` (the two CBC tests need `aes`) |
| HMAC and HKDF of `tlskit`'s `tests/wycheproof.rs` | `tests/wycheproof_hmac_hkdf.rs` |

Added: HMAC-MD5, RFC 2202 section 2 (read through `primarysource` `rfc_read`, `RFC2202§2`; `docs/sources.md` needs the
line); an assertion that a block-sized key is not hashed; the `base.error` and `base.random` tests.

## Left in `tlskit`

The TLS alert, the HKDF labels and the TLS 1.2 PRF did not move.

- `tests/base.rs`: `alert_code_points_match_the_rfc_9846_enumeration`,
  `every_octet_round_trips_and_unlisted_ones_are_unknown`, `only_close_notify_and_user_canceled_are_closure_alerts`, and
  the `Error::Alert` assertion of `error_text_names_the_rule_and_nothing_else`.
- `tests/hash.rs`: `expand_label_encoding_and_limits`, `derive_secret_sha384_has_hash_length`. In
  `rfc8448_key_schedule` the published values are kept, but `derive_secret`, `derive_secret_from_messages` and
  `expand_label` are replaced by `expand` over an `HkdfLabel` assembled in the test, so the assertions that those three
  agree are gone.
- `tests/audit_hash.rs`: `expand_label_matches_hand_encoded_hkdf_label`, `expand_label_longest_label_and_context`,
  `expand_label_label_length_bounds`, `derive_secret_is_expand_label_with_hash_length`,
  `prf_matches_reference_at_block_boundaries`, `prf_parts_concatenate_in_order`, and the label and PRF calls inside
  `no_panics_on_any_length`.

## Expected values that are not published vectors

`tests/data/sha3_oracle.txt`, the boundary-length and SHA-512/224 and SHA-512/256 tables and the MD5 padding edges are
Python `hashlib` output, produced once outside the repository (`tlskit` `docs/notes/oracles.md`).

## Wycheproof

Commit `c0cfeee`. 11 files run, 1,551 cases; 4 files excluded, 694 cases
(`tests/data/wycheproof/manifest/base-hash-mac-kdf.tsv`).

- HMAC, 7 files, 1,212 cases (462 valid, 750 invalid). HKDF, 4 files, 339 cases (327 valid, 12 invalid).
- No file has an `acceptable` case; the test fails on one.
- Truncated tags: the leading octets of `Hmac::mac` are compared with `ct::eq`. `Hmac::verify` must refuse every
  truncated tag, valid or not, which is the crate's documented behaviour.
- HKDF `SizeTooLarge`: `expand` must return `Error::TooLong`.
- HMAC-SHA3 (4 files) is excluded: the SHA-3 types do not implement `Hash`, so `Hmac` cannot be built over them.

`tlskit` ran four HMAC and four HKDF files; SHA-224, SHA-512/224 and SHA-512/256 HMAC are new, and its HKDF SHA-1,
SHA-384 and SHA-512 totals were each three valid cases short of upstream.

## Mutations

Each in a copy of the crate outside the repository.

| Row | What was broken | Tests that failed |
|---|---|---|
| `base.ct` | `ct::eq`: `acc \|=` to `acc =` | `base::ct` |
| `base.ct` | `select_u64` arms swapped | `base::ct` |
| `base.ct` | `zeroize` no longer fills | `base::ct` |
| `base.error` | `Truncated` display text | `base::error` |
| `base.error` | HKDF short-PRK error carries the PRK (leaked string) | `base::error` |
| `base.random` | ML-KEM `draw32` ignores the failure | `base::random` |
| `base.random` | LMS `sign` ignores the failure | `base::random` |
| `hash.sha1` | first round constant | `hash::sha1` (and `hmac`, `hkdf`) |
| `hash.sha2` | first SHA-512/256 initial value | `hash::sha2` |
| `hash.sha2` | first SHA-256 round constant | `hash::sha2` (and `sha3`, `hmac`, `hkdf`) |
| `hash.sha3` | SHA-3 suffix `0x06` to `0x07`; 23 rounds | `hash::sha3` |
| `hash.md5` | first round constant | `hash::md5` (and `hmac`) |
| `mac.hmac` | opad octet | `hash::hmac`, `hash::hkdf`, both Wycheproof tests |
| `mac.hmac` | `verify` accepts a prefix of the tag | `hash::hmac`, Wycheproof `hmac` |
| `mac.hmac` | a block-sized key is hashed | `hash::hmac`, two `audit_hash` tests |
| `kdf.hkdf` | `T(i-1)` not chained | `hash::hkdf`, Wycheproof `hkdf` |
| `kdf.hkdf` | limit of 256 blocks | `hash::hkdf`, Wycheproof `hkdf` |
| (buffering) | padding `>` to `>=` | `hash::sha1`, `sha2`, `hkdf`, five `hash_speed` tests |
