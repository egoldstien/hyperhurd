# Instructions for coding agents

`pdbkit` is a single sans-I/O Rust crate (edition 2024, MSRV 1.85): symbol-store keys, PE `CodeView` identification and
PDB binding-key reading. It was split from `symkit` (now `symsrvkit`) on 2026-12-22.

## Commands

Run these from this directory; all four must pass before a change is done.

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

## Read first

`ROADMAP.md`. The protocol research (`docs/protocol.md`, `docs/sources.md`) lives in `symsrvkit`; a statement tagged `[U]`
there is `unconfirmed (from memory)`, and a row anchored on one is not `[ok]` until it is promoted. Do not fill the gap
from memory.

## Invariants

- The dependency direction is `symsrvkit` -> `pdbkit` -> `pekit`. This crate never depends on `symsrvkit`, and nothing
  here opens a file or a socket.
- `unsafe` is forbidden by the lint table in `Cargo.toml`.
- Test buffers are synthesised. Do not vendor a Microsoft PDB or binary (`row_pdb_synthesised` checks).
- Changes asked of a sibling library must be reusable features for its other users.
- No third-party dependency; a sibling crate by path needs a line in `ROADMAP.md` first.
- Do not raise `rust-version` without updating `clippy.toml`, `docs/msrv.md` and CI together.
- Never run `cargo fmt` or `cargo clippy --fix` outside this directory.
- Write scratch output outside the repository; `git add -A` will commit it.
- A test that cannot fail is not a test: break the code once, watch it fail, revert.
- Commit messages carry no AI attribution trailer.
