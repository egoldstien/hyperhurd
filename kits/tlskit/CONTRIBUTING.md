# Contributing to tlskit

`AGENTS.md` holds the commands and invariants; read it first. `docs/layout.md` says where code goes.

## Rules

- No third-party dependency in any workspace member: not a dependency, not a dev-dependency, not a build-dependency.
  The core `tlskit` takes no dependency at all; the other members take `path` dependencies on workspace members only.
  `tests/smoke.rs` fails otherwise. Tests use the workspace's own primitives.
- No `unsafe`, except in `tlskit-io/src/os.rs`; no `std` in the core's `src` (it is `no_std` plus `alloc`; the other
  members use `std`). Do not relax the lint tables.
- Protocol facts (RFC numbers, sections, code points, wire layouts, test vectors) come only from the `primarysource`
  tools, never from memory. Record what you read in `docs/notes/<module>.md` and `docs/sources.md`, and mark whatever
  you did not read as unverified.
- Every input length from a peer is checked (use `wire::Reader` and `wire::Writer`); no panic on peer-controlled
  input; no secret in an `Error` or a `Debug` output; compare secrets with `ct::eq`.
- A test that cannot fail is not a test: break the code once, watch the test fail, revert. A `ROADMAP.md` row is
  `[ok]` only when its named test exists, passes and would fail on regression; otherwise it stays `[open]` with an
  `#[ignore = "not implemented: ..."]` stub that is the first test of the row.
- Commit messages say why and carry no AI attribution trailer. Write scratch output outside the repository.
- Say why in the commit message when you add anything to `Cargo.toml`.
- Documentation tells what is built now, without marketing. A new module goes in the tables of `src/lib.rs`,
  `docs/layout.md` and `README.md`, and a new `docs/notes/*.md` file gets one line in `docs/layout.md`
  (`tests/docs_sync.rs` fails otherwise). Examples are doctests, written against the real API (`cargo test` runs them,
  `docs/usage.md` included); keep `std::` out of `src`, since CI greps for it.

## Gates

Run these in the workspace root before a change is done; CI runs them too.

    cargo fmt --all --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace
    RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps
    cargo build --workspace
    cargo +1.85 build --workspace

The workspace builds the core with its `pki` feature on, so CI also runs clippy, the tests, doc and the builds for
`-p tlskit` without and with `--features pki` (`AGENTS.md`, Commands).

CI also builds the core package (`-p tlskit`) for `thumbv7em-none-eabi` and `x86_64-unknown-none` and runs the one-million-iteration X25519 vector in a release
build (`cargo test --release --test ec_x25519 rfc7748_5_2_iterated_1000000`); that test is ignored in debug builds.
The `--ignored` tests are `not implemented` stubs and are not part of CI.

Compatibility: the crate builds on Rust 1.85 and newer, so no let-chains. A change that needs a newer compiler is a
breaking decision recorded in `docs/msrv.md`.
