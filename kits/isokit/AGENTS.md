# Instructions for coding agents

`isokit` is a Rust crate (edition 2024, MSRV 1.85): a read-only, sans-I/O reader for ISO 9660 / ECMA-119 volumes. This
file takes precedence over `D:\code\AGENTS.md` for work in this project. Read `docs/layout.md` before adding modules.

Read in this order: `PLAN.md` (scope and boundaries), `ROADMAP.md` (the obligation matrix, the owner decisions and the real
inputs needed), `docs/sources.md` (every source and its state). The stack layout and the layering rule are in
`../diskkit/PLAN.md`. The project is not registered in `PORTFOLIO.md` or `projecthub`; the coordinator does that. The
Python reader `../iso9660` is a different project and is not edited from here.

As of 2026-12-05 M0 (sources, plan, roadmap) and M1 (primary volume descriptor, directory records, path lookup, bounded
reads) were done with 12 `[ok]` rows. Rock Ridge (over SUSP) was built on 2026-12-13, the multi-extent and El Torito
sector reads the same day; the M3 rows (dates, text fields, Joliet, path tables, boot record, system area) followed on
2026-12-19. `ROADMAP.md` has the current count: measure it, do not trust this sentence. The El Torito catalog is `bootkit`'s; do
not write a second parser here. Their documents are outside the repository, listed in
`docs/sources.md` (ROADMAP D2). Do not write parser code for a row whose source is unread.

## Commands

Run these from this directory; all four must pass before a change is done.

    cargo fmt --check
    cargo clippy --all-targets --all-features -- -D warnings
    cargo test --all-features
    RUSTDOCFLAGS="-D warnings" cargo doc --no-deps

Real ISOs are read only by ignored tests through `ISOKIT_REAL_ISO=<path>`. Never add an ISO, a kernel, an initrd or a
capture to the repository; `cargo package --list` must show text only.

## Invariants

- **No layout, number, magic or section from memory.** Every field offset, signature and value comes from a source
  recorded in `docs/sources.md`, and the row's Anchor cites it. ECMA-119 is read from
  `D:\reference\ecma\119-5.json` (ids like `9.4.1`); SUSP, Rock Ridge and El Torito are read from the files listed in
  `docs/sources.md`; Joliet is Annex C of ECMA-119.
- **Hostile input.** A volume is untrusted: no length, count or location from it sizes an allocation or a loop before it
  is checked against the volume space, the source length and a cap. Every read is bounded; every failure is an `Error`
  value; no panic, no `unwrap`, no unchecked indexing on input-derived offsets. `tests/hostile.rs` must keep passing.
- **Sans-I/O.** The caller supplies a `ByteSource`. The crate opens no file, writes nothing, mounts nothing, and never
  decompresses.
- **No dependencies, no `unsafe`**, `#![no_std]` with `alloc`. Do not relax the lint table to make something compile.
- **The matrix and the code agree.** `ROADMAP.md` rows are `Status | Obligation | Anchor | Test`; a row is `[ok]` only when
  the tests it names exist and would fail if the behaviour regressed (break the code once, watch it fail, revert).
  Tests for unbuilt rows are `#[ignore]` stubs under `tests/` whose reason names the row id; fill them in, never delete.
  Test volumes are built by `tests/common/mod.rs` from the standard's clauses, never by the reader's own code.
- Neighbours: `diskkit` (byte-source trait, partition tables), `vmlinuxkit` (reads the kernel bytes this crate hands over),
  `bootkit` (the El Torito catalog), `fatkit` (a FAT image inside an El Torito entry), `udfvol` (UDF, Python), `../iso9660` (the Python reader).
- Do not create a GitHub repository for another project, push elsewhere, change visibility, run `cargo publish` or push a
  `v*` tag. 0.1.0 is on crates.io; a later release is the owner's decision and the rdpkit session coordinates publishing.
- Never run `cargo fmt` or `cargo clippy --fix` outside this directory.
- Do not raise `rust-version` without updating `clippy.toml`, `docs/msrv.md` and CI together.
- Do not add a dependency without saying why in the commit message.
- Write scratch output outside the repository; `git add -A` will commit it.
- A test that cannot fail is not a test: break the code once, watch it fail, revert.
- Do not delete a markdown heading; the pre-commit hook refuses it.
- Commit messages carry no AI attribution trailer.
