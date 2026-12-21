# Contributing to cryptokit

1. Install Rust with `rustup`; `rust-toolchain.toml` selects the stable channel and the components.
2. Make a change with a test that fails without it.
3. Run the commands in `AGENTS.md`. CI runs them, and also each feature on its own and the tests on Rust 1.85.
4. Keep commits small, with a message that says why. Open a pull request against `main`.

Compatibility: the crate builds on Rust 1.85 and newer. A change that needs a newer compiler is a
breaking decision recorded in `docs/msrv.md`, not a drive-by.
