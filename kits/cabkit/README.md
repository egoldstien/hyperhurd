# cabkit

A bounded, sans-I/O reader for Microsoft cabinet (MSCF) files: MSZIP and LZX, in safe Rust

Status: scaffold. Nothing here is implemented beyond `name()`.

## Use

    cargo add cabkit    # after the first publish; the name is not yet reserved
    cargo run

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.
