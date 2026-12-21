# diskkit-vhdx-cli

`diskkit-vhdx inspect <file.vhdx>` prints the partition table of the virtual disk inside one VHDX file: `diskkit-cli`'s
inspection and output over a `vhdkit` image. Read-only, bounded; a differencing VHDX (one with a parent) is refused with
exit 3. See `../docs/cli.md`.

**It needs `vhdkit` checked out as a sibling directory of `diskkit`** (`../../vhdkit` from this directory, for example
`D:\code\diskkit` and `D:\code\vhdkit`). It is a separate crate, outside the root package and the default gates, so a
clone without `vhdkit` still builds the root crate and `diskkit-cli`; only this crate fails to resolve.

    diskkit-vhdx inspect [--format table|json] [--max-array-bytes N] [--max-links N] <file.vhdx>

Run from this directory:

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    RUSTDOCFLAGS="-D warnings" cargo doc --no-deps

The tests build small VHDX files with `vhdkit`'s own test writer (included by path from the sibling checkout). Set
`DISKKIT_VHDX_TEST_IMAGE` to a VHDX file to also run the env-gated real-image test; unset, it is skipped.
