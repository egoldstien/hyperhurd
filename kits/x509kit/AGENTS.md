# Instructions for coding agents

`x509kit` is a Rust crate (edition 2024, MSRV 1.85): a first-party X.509 certificate reader with typed extensions,
`no_std`, no allocation, no third-party dependency. Read `docs/layout.md` before adding modules and `ROADMAP.md`
before changing behaviour.

## Sibling checkout required

The only dependency is the portfolio's own `berkit`, by path: `berkit = { path = "../berkit/crates/berkit" }`. A fresh
clone needs `b1tninja-labs/berkit` checked out **beside** this repository, at `../berkit`, or `cargo` cannot resolve the
workspace. CI does that for every job (`actions/checkout` of `b1tninja-labs/berkit` into `berkit/`, this repository into
`x509kit/`). In a git worktree the sibling must sit beside the worktree directory. `berkit` is read-only from here: edit
it in its own repository. See `docs/notes/dependencies.md`.

## Commands

Run these from this directory; all of them must pass before a change is done.

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
    cargo build
    cargo +1.85 build

The command line is a separate package; run its gates from `extras/x509kit-cli` (`cargo fmt --check`, `cargo clippy
--all-targets -- -D warnings`, `cargo test`, `RUSTDOCFLAGS="-D warnings" cargo doc --no-deps`, `cargo +1.85 build`). It needs
`pemkit` and `berkit` checked out beside this repository. See `docs/cli.md`.

## Invariants

- `unsafe` is forbidden by the lint table in `Cargo.toml`; do not relax it to make something compile.
- The library is `no_std` and allocates nothing: no `alloc`, `Vec`, `String`, `Box` in `src` (`tests/nostd.rs`).
- Never run `cargo fmt` or `cargo clippy --fix` outside this directory.
- Do not raise `rust-version` without updating `clippy.toml`, `docs/msrv.md` and CI together.
- Do not add a dependency without saying why in the commit message; only first-party sibling crates by path are allowed.
- Protocol facts (RFC numbers, sections, object identifiers, tags) come from the `primarysource` tools, never from
  memory; `docs/sources.md` records what was read and what was not.
- Every row of `ROADMAP.md` names a test; `tests/roadmap_rows.rs` checks it. An open row's first test is an ignored stub.
- Output of `display` is for people and is never a comparison key or a security input.
- A test that cannot fail is not a test: break the code once, watch it fail, revert (one mutant at a time).
- Write scratch output outside the repository; `git add -A` will commit it.
- Commit messages carry no AI attribution trailer.
