# Instructions for coding agents

`pekit` is a Rust crate (edition 2024, MSRV 1.85): a planned read-only, sans-I/O reader for PE/COFF images (`.efi`
applications, Windows binaries). `PLAN.md` is the scope and ladder, `ROADMAP.md` the obligation matrix and the open
owner decisions, `docs/sources.md` the specification spine and what is unverified. This file takes precedence over
`D:\code\AGENTS.md` for work in this project. Read `docs/layout.md` before adding modules. The stack layout is in
`../diskkit/PLAN.md`. The project is not registered in `PORTFOLIO.md` or `projecthub`; the coordinator does that.

State: M0 to M4 are built (see `ROADMAP.md`, "State"): the library reads headers, the section table, the data
directories and the certificate table (`Image`), and streams the Authenticode digest input as labelled ranges
(`Image::digest_update`), measured against 2,208 signed Windows files (`docs/sources.md`, "Real signed binaries").
`hostile.alloc` is proved by `pekit-allocprobe/` (separate crate; run `cargo test` there). `pekit-cli/` is the `pekit` command (a separate std-only crate; run the gates there too when it or the library API changes). Gated real-file tests run with
`PEKIT_REAL_DIR=<dir>` (for example `C:\Windows\System32`) and are skipped otherwise.

## Commands

Run these from this directory; all four must pass before a change is done.

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

## Invariants

1. **No layout, field value, number or section from memory.** The two documents were first read from the web, and are now in the
   `primarysource` corpus (`msdocs:pe-format`, `msdocs:authenticode-pe`; `docs/sources.md`, "How the corpus was reached" and "Re-checked against the corpus"): the
   Microsoft PE format page, <https://learn.microsoft.com/en-us/windows/win32/debug/pe-format>, and the Authenticode PE
   document, <https://download.microsoft.com/download/9/c/5/9c5b2167-8017-4bae-9fde-d599bac8184a/Authenticode_PE.docx>.
   Cite the fact number (`P7`, `A8`, ...) in the same change as the row that uses it. Anything marked unverified there
   (C4, the certificate table not being last; SHA-384/512 digests) stays marked until a real signed file settles it. UEFI 2.11 is in the corpus (`uefi:uefi-2.11`): state only what
   it says (`docs/sources.md`); it says nothing about section alignment, relocation types or required PE field values.
2. **Sans-I/O, no dependencies.** No `std::fs`, `std::net`, clock or randomness, no `unsafe` (the manifest's lint table
   forbids it), and no dependency without a stated licence reason. The digest function is caller-supplied; the crate names
   no hash algorithm.
3. **Extract, never verify.** The crate returns the `WIN_CERTIFICATE` blob and the ranges to hash. It never parses PKCS #7
   or SpcIndirectDataContent: `signeddata`, `x509kit` and `pkix` own that, and the inventory and policy are `pkgtrust`
   R209 to R215 (see `docs/sources.md`, "Already recorded elsewhere"). Do not duplicate them.
4. **Check before allocating.** No count, length or offset from the file sizes an allocation or a loop before it is
   checked against the buffer and a cap (`docs/sources.md`, "Hostile-input caps"). Arithmetic on file offsets is checked.
5. **The matrix and the code agree.** `ROADMAP.md` rows are `Status | Obligation | Anchor | Test`; a row is `[ok]` only
   when the tests it names exist and fail when the behaviour is broken once (break it, watch it fail, revert). Tests for
   unbuilt rows are `#[ignore]` stubs under `tests/` whose reason names the row id; fill them in, never delete them.
6. **No copied text.** The Authenticode document forbids reproduction and derivative works (`ROADMAP.md` D5): record facts
   and offsets in your own words; quote at most a short phrase.
7. **Read-only.** The reader never writes an image, recomputes a checksum into one, or strips a signature.

## Rules

- Never run a formatter, linter or cache cleaner from `D:\code`; never `cargo fmt` or `cargo clippy --fix` outside this
  directory. Never `cargo clean` from `D:\code`.
- Do not raise `rust-version` without updating `clippy.toml`, `docs/msrv.md` and CI together.
- Do not add a dependency without saying why in the commit message.
- Write scratch output outside the repository; `git add -A` will commit it. Real signed binaries used by gated tests
  (`PEKIT_REAL_DIR`) are never copied into the repository.
- Do not delete a markdown heading; the pre-commit hook refuses it.
- A test that cannot fail is not a test: break the code once, watch it fail, revert.
- Commit messages carry no AI attribution trailer.
