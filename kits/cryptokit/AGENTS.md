# Instructions for coding agents

`cryptokit` is a Rust library crate (edition 2024, MSRV 1.85): cryptographic primitives, written from the published
specifications, that the sibling projects (`tlskit`, `sshkit`, `rdpkit`, the `pkix` family) take pieces of. `PLAN.md`
is the design and the ladder, `ROADMAP.md` the obligation matrix and the open owner decisions, `docs/sources.md` the
specification spine, `docs/inventory.md` where each primitive lived before the move. This file takes precedence over
`D:\code\AGENTS.md` for work in this project. Read `docs/layout.md` before adding modules.

## Commands

Run from this directory, never from `D:\code`:

    cargo fmt --check
    cargo clippy --all-targets --all-features -- -D warnings
    cargo test --all-features    # plain `cargo test` leaves out the SHA-1 and MD5 tests
    cargo doc --no-deps          # with RUSTDOCFLAGS=-D warnings
    cargo build                  # the no_std build

`python -m projecthub shells verify --rust D:/code/cryptokit` runs the gate set in one pass. CI also builds on Rust 1.85; the
gate runs default features only.

## Invariants

1. **The matrix and the code agree.** `ROADMAP.md` rows are `Status | Obligation | Anchor | Test`. A row is `[ok]` only
   when the test it names exists and would fail if the behaviour regressed. Tests for unbuilt rows are
   `#[ignore = "not implemented: ..."]` stubs under `tests/`; fill them in, never delete them.
   `tests/roadmap_rows.rs` checks this.
2. **No third-party dependency**, dev-dependencies included. `tests/smoke.rs` checks the manifest.
3. **No constant, layout or section number from memory.** Read it through `primarysource` (`rfc_*`, `nist_*`) and cite
   it in `docs/sources.md` in the same change. A claim you could not read is marked unverified.
4. **Third-party implementations are not wrapped and are not copied from.** Test vectors are cited by source and keep
   their licence file.
5. **Secret-dependent work is constant-time:** no branch or table index on a secret, no `==` on a MAC or tag.
6. **No secret in a log, `Debug`, `Display` or error.** Error payloads are `&'static str` and never carry input.
7. **`unsafe` is forbidden**; the crate is `no_std` with `alloc`.
8. **The caller supplies the randomness.** The crate draws none of its own and has no clock or I/O.
9. **A legacy primitive is opt-in.** MD4, MD5, SHA-1, RC4 and DES are never reached by a default feature.

## Rules

- `tlskit`'s tests read this crate's `src/`, unit tests included, from whichever copy cargo builds (the published one, or
  a checkout named by a local `[patch]`; `tlskit/tests/cryptokit_src`). Renaming or moving a source file or a unit test
  breaks `tlskit` when it takes that version. Change both together.
- Code moved from `tlskit` is moved, not rewritten, in one commit that names the source commit. Coordinate with the
  `tlskit` session first (`ROADMAP.md`, D5): two copies that drift are worse than one in the wrong place.
- Never run `cargo fmt` or `cargo clippy --fix` outside this directory.
- Do not raise `rust-version` without updating `clippy.toml`, `docs/msrv.md` and CI together.
- A test that cannot fail is not a test: break the code once, watch it fail, revert. `cargo mutants --file <path>`
  does this for a module.
- A new test target must be added to a shard of `.github/workflows/assurance-miri.yml`, or it does not run under Miri
  (`docs/notes/assurance.md`).
- Write scratch output outside the repository; `git add -A` will commit it.
- Commit messages carry no AI attribution trailer.
