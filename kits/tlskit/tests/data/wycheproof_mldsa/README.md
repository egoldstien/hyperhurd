# Project Wycheproof ML-DSA vectors (subset)

Third-party test vectors from Project Wycheproof (C2SP), <https://github.com/C2SP/wycheproof>, `testvectors_v1/mldsa_*.json`, licensed Apache-2.0
(`../wycheproof/LICENSE-wycheproof-apache-2.0` is the licence text of that repository, copied unchanged; `tlskit` is Apache-2.0 too). They are DATA
used by `tests/mldsa.rs`, not a dependency. The vectors were written by `github/gendx` (the `source` member of each group) for Wycheproof; the
interface is described in the checkout's `doc/mldsa.md`.

## Provenance

* Source: the checkout of `git clone --depth 1 https://github.com/C2SP/wycheproof` on 2026-12-04 in `D:\reference\c2sp\wycheproof`, commit
  `c0cfeee0654850a5f407628a00381e6e685227cd` (the commit `tests/data/wycheproof/README.md` records).
* Modification notice (Apache-2.0 section 4): cases were left out and the JSON was rewritten without whitespace; no value was changed, and the member
  `sourceNumberOfTests` (the case count of the source file) was added. Script: `subset_wycheproof_mldsa.py` (outside the repository, SHA-256 `33c619f238cf7f0d691aedbdc6dd67d53e48fe3625421eb50d987b067421010b`,
  `D:\temp\claude\wt13\mldsa-tools\`), run as `python -I subset_wycheproof_mldsa.py D:\reference\c2sp\wycheproof tests/data/wycheproof_mldsa`.
  It keeps at most **3 cases of each distinct `(result, flags)` combination** in each file and the groups (keys) they need, so every kind of
  case of the source file is still present.

| File | SHA-256 of the source file | Cases in the source | Cases kept |
|---|---|---|---|
| `mldsa_44_verify_test.json` | `50865625ed694ff5dbe8cf6f0ced312b1688a9b0f2cbd5e695f22fd70b881e07` | 180 | 40 |
| `mldsa_44_sign_seed_test.json` | `f88004163109e9520f69803431fa4e8b7601129047b3061d7c7ddb5c8ef0fe9e` | 86 | 23 |
| `mldsa_44_sign_noseed_test.json` | `d566d25ef43b7f28c6b0a48cddd37cd6f793345eed507e1fcca828de9899683b` | 73 | 20 |
| `mldsa_65_verify_test.json` | `e65104539ed3d40451bc64e3a5ca05cac6374a5cac9d793642bbbcdec5773e13` | 210 | 40 |
| `mldsa_65_sign_seed_test.json` | `4a7ca1e7d3163547491f23880c3d448381db924ea870bd99b3819e6d195abd1b` | 105 | 26 |
| `mldsa_65_sign_noseed_test.json` | `6028bb1e07814de56114ba8840e473bd1a3412b3fb71abac3eed70a76641fbfb` | 78 | 21 |
| `mldsa_87_verify_test.json` | `3b873cdde659d46917eeab2e0078d34959ced836c68858fec42f53457f533cd1` | 241 | 42 |
| `mldsa_87_sign_seed_test.json` | `ee48dcb7a1d01f3da00a52364492cae544984795f2f6d71cc12aa8269bb4f228` | 96 | 26 |
| `mldsa_87_sign_noseed_test.json` | `eda51876f65192e5acd843a66027227b2fcf881af2b69fb7e56aa03a76e5202d` | 69 | 21 |

## The whole set

`TLSKIT_WYCHEPROOF_FULL=D:/reference/c2sp/wycheproof/testvectors_v1 cargo test --release --test mldsa wycheproof` runs every case of the nine files; it was run once
on 2026-12-06 and all passed (`docs/notes/oracles.md`).

## Reading of the cases

* `verify`: `pk` is the group's `publicKey`; `result` `valid` must verify (with `ctx` when present, else the empty context), `invalid` must not (including the length cases).
* `sign_seed`: the group gives a 32-octet `privateSeed` (a wrong length is refused before a key exists) and the `publicKey` to compare; `sign_noseed`: an expanded
  `privateKey` (a wrong length or an invalid key is refused by `MlDsaKey::from_private_key_bytes`). A `valid` case gives `msg` (and `ctx`, `rnd`) and the expected `sig`
  and `mu`; the cases flagged `Internal` give only `mu`. `InvalidContext` (more than 255 octets) must be refused by signing and by `compute_mu`.
