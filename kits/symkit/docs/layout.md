# Crate layout

A Cargo workspace. The root `Cargo.toml` holds shared package metadata and the lint table; each
member lives in `crates/<name>/` and inherits both with `workspace = true`. Add a crate by adding a
directory under `crates/`.

## Planned crates

Only `crates/symkit` exists. The others are created when their first row lands, not before (`PLAN.md`):

| Crate | Holds | Opens sockets |
|---|---|---|
| `symkit` | keys, PE CodeView reader, PDB binding-key reader, store, cache, resolver | no |
| `symkit-net` | the HTTP symbol-store server and the allow-listed upstream client | yes |
| `symkit-mcp` | the MCP server over a byte-stream abstraction | no (the transport is injected) |
| `symkit-cli` | the `symkit` binary | via the crates above |
| `symkit-py` | a PyO3 binding (`own.pybind`) | no |

- Library code lives under `src/`; keep `lib.rs` to module declarations and re-exports.
- Integration tests live in `tests/` and use only the public API. Unit tests sit beside the code in
  `#[cfg(test)]` modules.
- Lints are configured in the manifest (`[lints]`), not with `#![...]` attributes scattered in files.
