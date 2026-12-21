# Instructions for coding agents

`efikit` is a Rust crate (edition 2024, MSRV 1.85). Read `docs/layout.md` before adding modules. `PLAN.md` is the scope and the
boundaries, `ROADMAP.md` the obligation matrix
(`Status | Obligation | Anchor | Test`, all `[open]` at M0) and `docs/sources.md` the specification spine and what is
unverified. Neither project is registered in `PORTFOLIO.md` or `projecthub`; the coordinator does that.

## Commands

Run these from this directory; all four must pass before a change is done.

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

## Invariants

- `unsafe` is forbidden by the lint table in `Cargo.toml`; do not relax it to make something compile.
- Never run `cargo fmt` or `cargo clippy --fix` outside this directory.
- Do not raise `rust-version` without updating `clippy.toml`, `docs/msrv.md` and CI together.
- Do not add a dependency without saying why in the commit message.
- Write scratch output outside the repository; `git add -A` will commit it.
- A test that cannot fail is not a test: break the code once, watch it fail, revert.
- Commit messages carry no AI attribution trailer.
- No layout, number, GUID or path from memory. The UEFI and PI specifications are in the `uefi` collection of `primarysource` (`D:\reference\uefi`, tools
  `uefi_search` and `uefi_read`; restart the MCP server if they are absent); `docs/sources.md` records what was read and
  what is still unverified. Cite the section there in the same
  change as the row that uses it, and re-read any "summary" fact verbatim before building on it.
- **The variable store layout is not specified by UEFI or PI** (`docs/sources.md`, "Not found"). Do not write `store.*`
  from memory of EDK II; it is blocked until the source or a real NVRAM image is supplied.
- efikit extracts signature data and never verifies it: no hashing, no PKCS #7, no X.509 (`signeddata`, `x509kit`, `pkix`).
  PE/COFF is `pekit`, FAT is `fatkit`, the GPT type GUIDs are `diskkit`.
- Read-only and sans-I/O: the caller supplies bytes; never talk to firmware, `efivarfs` or the Windows API.
- GUIDs are stored with the first three fields little-endian (UEFI 2.11 Appendix A; confirmed on real signed data for type
  GUIDs and cert types).
- Every `[open]` row has an `#[ignore]` stub in `tests/` named for its id; fill it in, never delete it.
