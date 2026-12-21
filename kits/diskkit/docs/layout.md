# Crate layout

Three crates, each with its own manifest and not members of one workspace: the library at the root (`Cargo.toml`,
`src/lib.rs`, `tests/`), `diskkit-cli/` and `diskkit-vhdx-cli/` (`docs/cli.md`). The rules below are for the library.

- Library code lives under `src/`; keep `lib.rs` to module declarations and re-exports.
- Integration tests live in `tests/` and use only the public API. Unit tests sit beside the code in
  `#[cfg(test)]` modules.
- Lints are configured in the manifest (`[lints]`), not with `#![...]` attributes scattered in files.
