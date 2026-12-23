# Crate layout

A Cargo workspace. The root `Cargo.toml` holds shared package metadata and the lint table; each
member lives in `crates/<name>/` and inherits both with `workspace = true`. Add a crate by adding a
directory under `crates/`.

## Planned crates

The sans-I/O key, PE and PDB code is not here: it is the sibling `pdbkit` repository, which `crates/symsrvkit` depends on by path (`own.pdbkit`). The crates (`symsrvkit-py` is not created yet):

| Crate | Holds | Opens sockets |
|---|---|---|
| `symsrvkit` | store, cache, resolver, `binding::PdbKeyReader` (the store's adapter over `pdbkit`), net address checks | no |
| `symsrvkit-net` | the HTTP symbol-store server and the allow-listed upstream client | yes |
| `symsrvkit-mcp` | the MCP server over a byte-stream abstraction | no (the transport is injected) |
| `symsrvkit-cli` | the `symsrvkit` binary | via the crates above |
| `symsrvkit-py` | a PyO3 binding (`own.pybind`) | no |

- Library code lives under `src/`; keep `lib.rs` to module declarations and re-exports.
- Integration tests live in `tests/` and use only the public API. Unit tests sit beside the code in
  `#[cfg(test)]` modules.
- Lints are configured in the manifest (`[lints]`), not with `#![...]` attributes scattered in files.
