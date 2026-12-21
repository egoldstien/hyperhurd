# symkit

Caching symbol-server proxy with an MCP interface: resolves PDBs by GUID and age from local stores, a cache or an allow-listed upstream

Status: scaffold, plan and research only. Nothing here is implemented beyond `name()`.

A loopback symbol server (the `/<file>/<id>/<file>` store protocol WinDbg and Ghidra speak) that answers from local
indexed PDB directories, then an on-disk cache, then allow-listed upstreams, verifying every file against the key it was
asked for, with an MCP interface so a model can ask which PDB belongs to a binary and receive a verified answer without
supplying a URL. The Microsoft upstream ships disabled until its terms are read.

| Read this | For |
|---|---|
| [PLAN.md](PLAN.md) | scope, decisions, order of work |
| [ROADMAP.md](ROADMAP.md) | the obligation matrix and the open owner decisions |
| [docs/protocol.md](docs/protocol.md) | the symbol-store protocol, every statement tagged confirmed or unconfirmed |
| [docs/mcp.md](docs/mcp.md) | the MCP tools, resources, prompts and JSON schemas |
| [docs/architecture.md](docs/architecture.md) | layers, lookup order, cache, concurrency, threat model |
| [docs/sources.md](docs/sources.md) | what was read, and what `primarysource` does not hold |

## Use

    # not published: `symkit` is taken on crates.io (own.name in ROADMAP.md)
    cargo run -p symkit-cli -- serve --cache <dir> --index private=<dir>
    cargo run -p symkit-cli -- mcp --cache <dir> --allow-read <dir>

## Develop

    cargo fmt --check
    cargo clippy --all-targets -- -D warnings
    cargo test
    cargo doc --no-deps

Minimum supported Rust version: 1.85 (see `docs/msrv.md`). Contributing: `CONTRIBUTING.md`.
