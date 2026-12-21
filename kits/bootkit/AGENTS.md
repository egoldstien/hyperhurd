# Instructions for coding agents

`bootkit` is a Rust crate (edition 2024, MSRV 1.85): a read-only, sans-I/O examiner of boot artifacts. `PLAN.md` is the
scope, `ROADMAP.md` the obligation matrix and open owner decisions, `docs/sources.md` the sources and what is
unverified. Read `docs/layout.md` before adding modules. Linux kernel images and UKIs are `vmlinuxkit`'s, not this crate's.

## Commands

Run these from this directory; all four must pass before a change is done.

    cargo fmt --all --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace
    cargo doc --workspace --no-deps

## Invariants

- `unsafe` is forbidden by the lint table in `Cargo.toml`; do not relax it to make something compile.
- Never run `cargo fmt` or `cargo clippy --fix` outside this directory.
- Do not raise `rust-version` without updating `clippy.toml`, `docs/msrv.md` and CI together.
- Do not add a dependency without saying why in the commit message.
- Write scratch output outside the repository; `git add -A` will commit it.
- A test that cannot fail is not a test: break the code once, watch it fail, revert.
- Commit messages carry no AI attribution trailer.
- No layout, number, GUID or section from memory; cite the source in `docs/sources.md` in the same change as the row.
  Most Linux and Windows boot sources are **web-read only** and came through a summarising tool: re-read them raw
  (`src.recheck`) before building a row on them.
- Rows are `Status | Obligation | Anchor | Test` in `ROADMAP.md`; tests for unbuilt rows are `#[ignore]` stubs whose
  reason starts with the row id. Fill them in, never delete them.
- Describe, never judge: parse and report; whether Secure Boot would allow an image is `sbkit`. Never boot, emulate or
  execute anything. A BCD row without a source says so rather than guessing a key layout.
- PE sections come through `pekit`, partition records through `diskkit`, BPBs through `fatkit` and `ntfskit`, UEFI
  variables through `efikit`; do not re-parse them here.
- Do not create a GitHub repository, push or change visibility without the owner's word in chat.
- The library is `no_std` with `alloc` (`tests/hostile.rs::hostile_noio` greps `src/` for `std::` and I/O names);
  everything that touches a file lives in `bootkit-cli`, a separate std-only crate with no dependency and
  hand-rolled argument parsing. `bootkit-cli` reads one bounded file, read-only; keep it that way.
- `publish = false` stays on both crates. Do not run `cargo publish`, not even a dry run.
