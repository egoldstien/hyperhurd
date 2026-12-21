# MSRV policy

The minimum supported Rust version is **1.85**, declared as `rust-version` in the manifest and mirrored
in `clippy.toml` (`msrv`). It is the first release that supports edition 2024.

- CI runs clippy (`-D warnings`) and the tests on stable and on 1.85, each with default features and with
  `--all-features`, so the claim is tested, not asserted. Some lints fire only on one toolchain
  (`match_on_vec_items` fired only on 1.85). Locally: `cargo +1.85 clippy --workspace --all-targets [--all-features] -- -D warnings`.
- A separate CI job builds the library alone (`cargo build -p bootkit`, default features) for `x86_64-unknown-none`
  and `thumbv7em-none-eabi`, targets that have no std.
- Raising the MSRV is a minor-version change at best, announced in the changelog, and never silent.
- `rust-toolchain.toml` pins the channel `stable` for development only; it does not set the MSRV.
