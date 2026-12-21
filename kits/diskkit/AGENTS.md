# Instructions for coding agents

`diskkit` is a Rust library crate (edition 2024, MSRV 1.85): a sans-I/O disk layer. It holds the `ByteSource`
trait, `Slice`, partition-table readers (MBR, GPT, Apple Partition Map) and a probe, between a container (`vhdkit`) and
a file-system reader (`ntfskit`, planned). `PLAN.md` is the stack and the owner decisions, `ROADMAP.md` the obligation
matrix, `docs/sources.md` the specification spine and what is unverified. This file takes precedence over
`D:\code\AGENTS.md` for work in this project. Read `docs/layout.md` before adding modules. It is not registered in
`PORTFOLIO.md` or `projecthub`; the coordinator does that.

**State (2026-12-13): M0 to M2 are built; `vhdx.consumer` is the only `[open]` row.** `ByteSource` and `Slice` live in `src/source.rs`
(`PLAN.md` decision 1 settled by default, reversible). Built: `Guid`, GPT attributes, header, entries and overlap; MBR
with extended partitions; APM Driver Descriptor Record, entries and map; the probe; partition byte ranges; readers over `ByteSource` for MBR, APM and GPT (`src/readers.rs`); `FileSource` behind `std`. GPT byte order and the CRC-32 variant are
settled by a real Windows-written disk (`docs/sources.md`, Real-image check; test gated on `DISKKIT_REAL_GPT_DIR`). APM byte order
and block unit come from Apple's `IOApplePartitionScheme` source; no Apple-written image has been read.

## Commands

Run these from this directory; all four must pass before a change is done.

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps          # with RUSTDOCFLAGS=-D warnings

Run clippy, test and doc a second time with `--all-features`: `FileSource` and its test are behind `std`.

The command-line crates are separate: run the same four commands inside `diskkit-cli/` and `diskkit-vhdx-cli/`
(the second needs `D:\code\vhdkit` as a sibling directory, so it is not part of the default gates). `docs/cli.md` is their design.

`python -m projecthub shells verify --rust D:/code/diskkit` runs the gate set in one pass once the coordinator has
registered the project. `cargo test` reports the `#[ignore]` stubs as ignored; that is the expected state of `[open]` rows.

## Invariants

1. **No layout, field value or section number from memory.** Only UEFI is in the corpus
   (the `primarysource` `uefi_*` tools, UEFI 2.11 imported; rows cite 2.10 and `docs/sources.md` says which sections were
   re-read). Apple's Inside Macintosh: Devices and the MBR sources were read from the publishers' web pages and code
   (`docs/sources.md`). Cite the section in `docs/sources.md` in the same change as the row that uses it. A fact
   listed there as unverified blocks the row that needs it until a source states it. `D:\code\partwire`
   (the Python GPT reader) is a pointer, never the authority.
2. **Sans-I/O and read-only.** The caller supplies bytes through `ByteSource`; the crate never opens a file, repairs a
   table or writes a sector. The one exception to "never opens a file" is `FileSource` (`src/file.rs`): a read-only
   adapter behind the `std` feature, off by default (owner decision 3, settled 2026-12-13, reversible).
   `core::core_has_no_io_and_no_unsafe` holds the exception to that file.
3. **`unsafe` is forbidden** by the lint table in `Cargo.toml`; do not relax it to make something compile.
4. **Check before allocating.** No count, length or LBA read from an image sizes an allocation or a loop before it is
   checked against the source length and a cap (entry count times entry size, APM map size).
5. **The matrix and the code agree.** `ROADMAP.md` rows are `Status | Obligation | Anchor | Test`; a row is `[ok]` only
   when the tests it names exist and would fail if the behaviour regressed (break the code once, watch it fail, revert).
   Tests for unbuilt rows are `#[ignore]` stubs under `tests/` whose reason names the row id; fill them in, never delete
   them. A test that cannot fail is not a test.
6. **Test vectors say where they come from.** None of the specifications gives a test vector, so every image in a test is
   hand-built from `docs/sources.md` (say so in the test) or comes from a real image the owner supplies.
7. **A partition table never parses a file system, and a file system never parses a partition table** (`PLAN.md`).
   `diskkit` owns no container and no file system.
8. **Publishing is the owner's step.** The crates are publishable (owner decision, 2026-12-05); never run `cargo publish`
   or push a `v*` tag without the owner's say-so (`docs/publishing.md`).

## Rules

- Never run `cargo fmt`, `cargo clippy --fix` or a cache cleaner outside this directory, and never from `D:\code`.
- Do not raise `rust-version` without updating `clippy.toml`, `docs/msrv.md` and CI together.
- Do not add a dependency without saying why, with its licence, in the commit message. There is none today.
- Write scratch output outside the repository (the temp directory); `git add -A` will commit it.
- Do not delete a markdown heading; the pre-commit hook refuses it.
- Commit messages carry no AI attribution trailer.
