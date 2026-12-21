# Instructions for coding agents

`symkit` is a Rust workspace (edition 2024, MSRV 1.85). Read `docs/layout.md` before adding modules.

## Commands

Run these from this directory; all four must pass before a change is done.

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

## Read first

`PLAN.md`, `ROADMAP.md` and `docs/protocol.md`. The symbol-store folder layout, pointer files and the license
terms are in `primarysource` `msdocs` (read 2026-12-20); the id text form, the `_` naming, `pingme.txt` and the public
server's redirect and user-agent behaviour are not: a statement tagged `[U]` in `docs/protocol.md` is
`unconfirmed (from memory)`, and a row anchored on one is not `[ok]` until the tag is promoted or a measurement is
recorded in `docs/sources.md`. Do not fill the gap from memory.

## symkit specifics

- No MCP tool input may name a host or a URL, and no tool returns file bytes (`docs/mcp.md` section 2). Do not add one.
- Never write to, or read the contents of, the cache another agent is filling at
  `D:\temp\claude\s\783438191693\scratchpad\symcache`, and never contact `msdl.microsoft.com` until `own.terms` is
  answered in `ROADMAP.md`.
- Test buffers are synthesised. Do not vendor a Microsoft PDB or binary.
- Changes asked of a sibling library must be reusable features for its other users, never symkit-only ones (owner,
  2026-12-20). If a need is only ours, it is written here.
- No third-party dependency; a sibling crate by path needs a line in `ROADMAP.md` first.

## Invariants

- `unsafe` is forbidden by the lint table in `Cargo.toml`; do not relax it to make something compile.
- Never run `cargo fmt` or `cargo clippy --fix` outside this directory.
- Do not raise `rust-version` without updating `clippy.toml`, `docs/msrv.md` and CI together.
- Do not add a dependency without saying why in the commit message.
- Write scratch output outside the repository; `git add -A` will commit it.
- A test that cannot fail is not a test: break the code once, watch it fail, revert.
- Commit messages carry no AI attribution trailer.
