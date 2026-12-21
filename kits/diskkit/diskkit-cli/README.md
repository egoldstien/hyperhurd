# diskkit-cli

A command-line front end of the `diskkit` library: a bounded, read-only look at the partition table (MBR, GPT or Apple
Partition Map) of one disk image file. It is a separate crate so `diskkit` itself does no I/O and keeps `unsafe`
forbidden. Version 0.1.0 is on crates.io (2026-12-05); the tree has changed since, and the next version is the owner's
decision. The contract (JSON fields, table, exit codes, limits) is in
`../docs/cli.md`.

    diskkit-cli inspect [--format table|json] [--max-array-bytes N] [--max-links N] <path>

Exit codes: 0 read; 1 usage or I/O error; 2 not a recognised partition table; 3 a table was refused or a cap was hit.
The file is opened read-only and read by position, never whole. No third-party dependencies.

## Build and test

Run from this directory (the root crate's gates are unaffected):

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    RUSTDOCFLAGS="-D warnings" cargo doc --no-deps

`tests/cli.rs` runs the binary over hand-built images; no real image is needed. Minimum supported Rust version 1.85.
