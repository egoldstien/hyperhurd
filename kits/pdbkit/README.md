# pdbkit

Sans-I/O symbol-store keys, PE `CodeView` identification and PDB binding-key reading, over bounded hostile input.

Status: in progress, unpublished (`publish = false`; the crates.io name is a 0.0.1 placeholder). Split out of `symkit`,
now `symsrvkit`, on 2026-12-22. `ROADMAP.md` lists what is open.

| Module | Holds |
|---|---|
| `key` | `FileName`, `SymbolId`, `SymbolKey`: the validated names a symbol file is stored under |
| `pe` | the `CodeView` `RSDS` record and the PE id of an image (built on `pekit`) |
| `pdb` | the Big MSF header, stream directory, PDB information stream and DBI age: the binding key; `ReadAt`, `SeekSource` |

Nothing here opens a file or a socket. The caching symbol-server proxy that uses it is `symsrvkit`
(`https://github.com/b1tninja-labs/symsrvkit`).

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.
