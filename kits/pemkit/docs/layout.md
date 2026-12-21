# Crate layout

A single crate: `Cargo.toml`, `src/`, `tests/`, `docs/`. `src/lib.rs` holds the crate documentation, the module
declarations and the re-exports; the crate is `#![no_std]` with `extern crate alloc`, `unsafe` is forbidden by the lint
table in the manifest, and the one dependency is the sibling crate `berkit` by path (`docs/notes/dependencies.md`).

- Library code lives under `src/`, one flat module per file. Unit tests, if any, sit beside the code in `#[cfg(test)]`
  modules (which may use `std`); the suite lives in `tests/` and uses only the public API.
- Lints are configured in the manifest (`[lints]`), not with `#![...]` attributes scattered in files.
- `ROADMAP.md` is the obligation matrix and the open owner decisions, `docs/sources.md` the specification spine,
  `docs/notes/<area>.md` the per-area record.

## Modules

| Module | Role | Tests |
|---|---|---|
| `base64` | strict RFC 4648 base64 | `tests/base64.rs` |
| `pem` | RFC 7468 text, many blocks per text, strict and lenient modes | `tests/pem.rs` |
| `label` | the labels with a meaning here | `tests/labels.rs` |
| `oids` | OID constants, `NamedCurve`, `CurveKind` (RFC 8410) | `tests/oids.rs` |
| `key` | PKCS 8, PKCS 1, SEC1 and the RFC 8410 curve keys into neutral structs, DER or BER | `tests/key.rs`, `tests/curve25519.rs` |
| `write` | the same containers back to DER and PEM | `tests/write.rs`, `tests/curve25519.rs` |
| `spki` | the stand-alone `SubjectPublicKeyInfo` and bare `RSAPublicKey` as neutral pieces, parse and write | `tests/spki.rs` |
| `zeroize` | best-effort wiping, the `Secret` buffer | `tests/noleak.rs` |
| `error` | `PemError`, `KeyError` | all |
| `der` | re-exports of the berkit types in public signatures (`Error`, `ErrorClass`, `Mode`); the helpers over berkit in it are `pub(crate)` | `der_reexport` |

The test files `roadmap_rows`, `nostd` and `docs_sync` are the spine; `hostile` holds the sweeps and `noleak` the secrecy
tests; `encrypted` holds the two core-side boundary tests of the decryption extra (the stubs that were there became the extra's tests); `spki` and `curve25519` were stubs and are now live suites;
`smoke` is the scaffold's.
`tests/support/mod.rs` has the RFC 7468 figures and the oracle values; `tests/data/` the fixtures.

## The extra package

`extras/pemkit-crypt` is a second package in this repository: its own `Cargo.toml` with an empty `[workspace]` table, `src/`
(`lib`, `pbes2`, `legacy`, `pbkdf2`, `md5`, `pad`, `oids`, `secret`, `error`), `tests/` (`vectors`, `oids`, `pbes2`, `legacy`,
`hostile`, `noleak`, `common/`) and `tests/data/` (the OpenSSL fixtures). It depends on `pemkit` (`../..`), `tlskit` and
`berkit` by relative path; the core knows nothing of it. A Test cell names its tests `pemkit-crypt/<file>::<test>`
(`tests/roadmap_rows.rs`). Gates: run from `extras/pemkit-crypt`, the same five as the core (fmt, clippy, test, doc, `cargo +1.85
build`); CI has an `extras` job. `docs/notes/pemkit-crypt.md` is the record.

## The command line package

`extras/pemkit-cli` is the third package: the binary `pemkit` (`src/main.rs`) over a library of the same code (`lib`, `args`,
`io`, `input`, `describe`, `inspect`, `check`, `fingerprint`, `convert`, `decrypt`), its own `Cargo.toml` with an empty
`[workspace]` table and `tests/` (`golden`, `secrets`, `hostile`, `common/`; it reads the fixtures of `tests/data` and of
`extras/pemkit-crypt/tests/data`, so it carries none). A Test cell names its tests `pemkit-cli/<file>::<test>`. `docs/cli.md`
is its manual, `docs/notes/mutations-cli.md` its mutation record, CI has a `cli` job. `docs/publishing.md` and
`docs/notes/packaging.md` describe the release setup (prepared, not run).

## Notes

Every file under `docs/notes` is listed here (`tests/docs_sync.rs` fails otherwise).

| Note | Area |
|---|---|
| `roadmap-rows.md` | what `projecthub` reads of the matrix, and what the matrix check enforces |
| `pem.md` | the PEM decisions: modes, label handling, strict base64, bounds |
| `encodings.md` | DER against BER for keys, the PKCS 8 EC parameters choice, what BER mode accepts |
| `secrets.md` | wiping, `Secret`, what is and is not covered |
| `dependencies.md` | the berkit sibling, how it is declared and checked out |
| `oracles.md` | the OpenSSL fixtures and the values taken from it |
| `robustness.md` | the sweeps and bounds |
| `mutation.md` | the mutation record |
| `audit.md` | the 2026-12-04 mutation audit (254 mutants, 17 survivors dispositioned); its tests are `tests/audit.rs` |
| `tlskit-der-move.md` | what moved from `tlskit-der`, what it must delete and keep |
| `spki.md` | the `SubjectPublicKeyInfo` decision: neutral container here, typed interpretation in `x509kit` |
| `curve25519.md` | the RFC 8410 private keys: what is read, refused and left to the consumer |
| `decryption.md` | the decryption analysis: the primitives it needs, what is an RFC and what is OpenSSL's format (the rows are now built, see the next row) |
| `pemkit-crypt.md` | the decryption extra `extras/pemkit-crypt`: design, API, refusals, wrong-password rule, iteration cap, what is and is not constant time |
| `mutations-crypt.md` | the mutation record of `extras/pemkit-crypt` (one mutant at a time, 120 s cap) |
| `mutations-cli.md` | the mutation record of `extras/pemkit-cli` (21 mutants, one at a time, 120 s cap) |
| `packaging.md` | the crates.io preparation: manifest fields, the `cargo package --list` of the core and the CLI, the path dependencies to convert and the publish order |

## Post-quantum (2026-12-06)

`src/pq.rs`: `PqKind`, `SlhDsaSet`, `PqSecret`, `PqPrivate` and `PrivateKey::Pq`; `spki::PublicKeyInfo::from_pq`. `tests/pq.rs`. Notes: `pq.md` (the shapes and the decision to add a variant) and `mutations-pq.md` (the mutants), under `docs/notes`.
