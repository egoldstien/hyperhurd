# Crate layout

One crate at the repository root. `src/lib.rs` holds module declarations only; the modules are `key`, `pe` and `pdb`.
Integration tests live in `tests/` and use only the public API; unit tests sit beside the code in `#[cfg(test)]`
modules. Lints are configured in the manifest (`[lints]`), not with `#![...]` attributes.
