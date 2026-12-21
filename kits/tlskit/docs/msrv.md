# MSRV policy

The minimum supported Rust version is **1.85**, declared as `rust-version` in the manifest and mirrored
in `clippy.toml` (`msrv`). It is the first release that supports edition 2024.

- The MSRV is one value for the whole workspace: `[workspace.package] rust-version` in the root manifest, inherited by every member (`tlskit`, `tlskit-io`, `tlskit-cli`, `tlskit-pki`).
- CI runs the tests on stable and `cargo build --workspace` plus `cargo test --workspace` on 1.85 (and builds the core alone, without and with `pki`) so the claim is tested, not asserted. Edition 2024 syntax up to 1.85 only: no let-chains.
- Raising the MSRV is a minor-version change at best, announced in the changelog, and never silent.
- `rust-toolchain.toml` pins the channel `stable` for development only; it does not set the MSRV.
- `core::error::Error` (used by `Error`) is stable since Rust 1.81, below the MSRV.
- The `no_std` job in CI builds the core package (`-p tlskit`; the other members use `std`) for `thumbv7em-none-eabi` and `x86_64-unknown-none` (the job installs the
  targets with `rustup`; a developer machine may only have `x86_64-unknown-none`) and greps `src` for `std::`, so an
  accidental `std` use fails there, not only in a downstream crate.
- The `release_vectors` job runs the RFC 7748 one-million-iteration X25519 test, which is ignored in debug builds.
