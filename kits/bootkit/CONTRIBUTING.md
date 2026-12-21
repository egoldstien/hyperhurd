# Contributing to bootkit

1. Install Rust with `rustup`; `rust-toolchain.toml` selects the stable channel and the components.
2. Make a change with a test that fails without it.
3. Run the four commands in `AGENTS.md`, then the same `cargo clippy` and `cargo test` again with `--all-features`
   (feature `mbr-records` pulls in the std-only `diskkit`, so the default run does not compile it). CI runs both,
   clippy also on 1.85, and builds the library for `x86_64-unknown-none` and `thumbv7em-none-eabi` to prove `no_std`.
4. Keep commits small, with a message that says why. Open a pull request against `main`.

Compatibility: the crate builds on Rust 1.85 and newer. A change that needs a newer compiler is a
breaking decision recorded in `docs/msrv.md`, not a drive-by.
