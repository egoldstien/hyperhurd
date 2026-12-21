# Instructions for coding agents

`pemkit` is a Rust library crate (edition 2024, MSRV 1.85): first-party `no_std` plus `alloc` PEM (RFC 7468) and private-key
container (PKCS 8, PKCS 1, SEC1) reading and writing, returning neutral typed structs. `PLAN.md` is the scope,
`ROADMAP.md` the obligation matrix and the open owner decisions, `docs/sources.md` the specification spine. This file takes
precedence over `D:\code\AGENTS.md` for work in this project. Read `docs/layout.md` before adding modules.

Status: PEM, base64, labels, the three key containers, their writers and the hostile-input and no-leak suites are built
and tested (ROADMAP M0 to M4), and so are the curve25519 keys, `SubjectPublicKeyInfo` and, as the separate package
`extras/pemkit-crypt` (M8), PBES2 decryption and legacy encrypted PEM decryption. No row is open. The command line `pemkit` is the third package, `extras/pemkit-cli` (M9, owner request relayed 2026-12-05,
`docs/cli.md`). Preparation for crates.io is written but **not run**: `docs/publishing.md`, `docs/notes/packaging.md`,
`.github/workflows/release.yml`; `publish = false` stays until the owner says otherwise (ROADMAP D4, D7).

## Commands

Run from this directory (or the worktree that holds it), never from `D:\code`:

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps          # with RUSTDOCFLAGS=-D warnings
    cargo build                  # the no_std library build
    cargo +1.85 build            # the MSRV build

The CLI is a third **separate package** (`extras/pemkit-cli`, run the same five gates from there; its tests run the built
binary, so `cargo test` there builds it). The decryption extra is a **separate package** (`extras/pemkit-crypt`, `docs/notes/pemkit-crypt.md`); run its gates from
`extras/pemkit-crypt`, never from here (the core's `cargo test` does not build it):

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps          # with RUSTDOCFLAGS=-D warnings
    cargo +1.85 build

## Sibling checkout

The one dependency is the first-party crate `berkit`, declared as `berkit = { path = "../berkit/crates/berkit" }`. It needs a
**sibling checkout**: `D:\code\berkit` next to `D:\code\pemkit`. A worktree of `pemkit` elsewhere needs a `berkit` directory
beside it (a clone of `b1tninja-labs/berkit` or a junction). CI checks `pemkit` and `berkit` out as siblings inside the
workspace and runs cargo with `working-directory: pemkit` (`docs/notes/dependencies.md`).

The extra also needs **`tlskit` checked out beside this repository** (`D:/code/tlskit`; a worktree needs a `tlskit` directory
or junction beside it, as for `berkit`). The core does not.

## Invariants

1. **First-party only (owner, 2026-12-04).** `[dependencies]` and `[dev-dependencies]` hold nothing but `berkit` by path. No
   crates.io crate, ever. **The `pemkit` core must not depend on `tlskit`**: it returns neutral structs, `tlskit-der` converts them.
   The one exception is the detached package `extras/pemkit-crypt` (owner decision 2026-12-05, ROADMAP D1): it depends on
   `pemkit`, `tlskit` and `berkit` by relative path only and has its own empty `[workspace]` table; nothing under `src/` or the
   root `Cargo.toml` may name it or `tlskit`, and no other package may be added under `extras/` without the owner. `extras/pemkit-cli` (owner request 2026-12-05) is the
   second such package: it depends on `pemkit`, `pemkit-crypt` and `tlskit` (SHA-256 for the fingerprint only) by relative path
   and has its own empty `[workspace]` table. The CLI never takes a password on the command line, never prints key material or
   an input octet, and writes a private key only to a file named by `--output` (`docs/cli.md`); keep those three true.
2. `no_std` plus `alloc`; `unsafe` is forbidden by the lint table in `Cargo.toml` and absent from `src`; do not relax it.
3. Protocol facts (RFC numbers, section numbers, OIDs, normative wording) come only from the `primarysource` tools
   (`rfc_read` and friends), never from memory. Record every source read, with its cite label, in `docs/sources.md`, and mark
   what was not read as unread or unverified.
4. Secrets: key structs wipe on drop (best effort, `docs/notes/secrets.md`), `Debug` shows no key material, errors carry no
   input octets. A change that adds a field holding secret octets adds it to the `Drop`, the `Debug` and the no-leak test.
5. Strict DER is the default for keys; BER only through `Encoding::Ber` (`docs/notes/encodings.md`). Do not widen the default.
6. A test that cannot fail is not a test: apply the mutant, watch it fail, revert (`docs/notes/mutation.md`). One mutant at a
   time, own `CARGO_TARGET_DIR` under `D:/temp`.
7. Every `ROADMAP.md` row names a test; open rows start with an `#[ignore = "not implemented ..."]` stub; do not reword the
   first 80 normalised characters of a row that has an issue (`docs/notes/roadmap-rows.md`).
8. Never run `cargo fmt` or `cargo clippy --fix` outside this directory. Write scratch output outside the repository.
9. Do not add a dependency without saying why in the commit message. Commit messages carry no AI attribution trailer.
10. Fixtures under `tests/data` come from Git's `openssl.exe` as an oracle (`docs/notes/oracles.md`): tiny throwaway keys only,
    and no test runs OpenSSL.
