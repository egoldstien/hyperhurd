# symsrvkit plan

Created 2026-12-20 at the owner's instruction: "a caching symbol server / proxy that looks up known symbols and redirects
to the correct symbol file, or passes through to the symsrv; the important part is that it will also have an MCP
interface." The first consumers are Ghidra and the `hvworker` reverse-engineering work on Microsoft binaries.

## What it is

A loopback server that answers the symbol-store request `/<file>/<id>/<file>` from, in order, local indexed PDB
directories, an on-disk cache, and allow-listed upstreams (the public Microsoft server, disabled until its terms are
read), writing through to the cache and verifying every file against the key it was asked for. The same core is exposed
over MCP so that a model can say "find the PDB for this binary" and receive a verified answer with provenance, without
ever supplying a URL.

## What it is not

An open proxy, a mirror, a symbol-store publisher, a PDB reader beyond the binding key, a `.ptr` follower. See the
non-goals table in [ROADMAP.md](ROADMAP.md).

## Decisions taken in this plan (the owner may overrule any)

1. **Rust, no third-party dependency**, a Cargo workspace scaffolded with `projecthub shells rust new` (edition 2024, MSRV
   1.85, `publish = false`), at the owner's word on 2026-12-20: the name `symsrvkit` is for the Rust libraries, with a Python
   binding (PyO3) possible later (`own.pybind`). A first Python shell was generated and discarded the same day.
   Planned crates, each created when its first row lands: `symsrvkit` (sans-I/O core; its key, PE and PDB parts moved to the sibling `pdbkit` on 2026-12-22, `own.pdbkit`), `symsrvkit-net` (sockets), `symsrvkit-mcp`,
   `symsrvkit-cli`, `symsrvkit-py`. Sibling candidates, none decided: `pekit` (PE), `tlskit` and `certpath` (upstream https),
   `httpkit`, `cryptokit` (SHA-256), and a Rust port of `cabread`.
   The owner's direction (2026-12-20) is to reuse these where they fit, and to generate a new projecthub shell in its own
   session when none does (a cabinet reader; a `pdbkit` once a real PDB has been examined).
2. **MCP first in design, HTTP first in build order**: M1 codecs, M2 store, M3 HTTP, M4 MCP, then the upstream (M5). The
   upstream comes after MCP so that the MCP surface and every security row are exercised offline against local indexes,
   and so that nothing contacts Microsoft before the terms are read.
3. **Provenance on every answer** (`docs/mcp.md` §2.4).
4. **No `[U]` row is built before its source is read or measured** (M0). The honest state of the protocol rows is in
   [docs/protocol.md](docs/protocol.md).
5. **The Microsoft upstream ships disabled.**
6. **The existing `symcache` is never written to.** It is evidence for the id and layout rows (M0) and a candidate local
   index; both are read-only uses and neither has happened.

## Order of work

M0 sources (no code) -> M1 keys, PE reader, PDB reader from synthesised buffers -> M2 store, cache, quarantine -> M3 HTTP server
-> M4 MCP over stdio -> M5 upstream -> M6 integrations, streamable HTTP, eviction scheduling, publication.

Each milestone is accepted by its rows turning `[ok]` with a named test, per [ROADMAP.md](ROADMAP.md).

## Documents

| File | Content |
|---|---|
| [docs/protocol.md](docs/protocol.md) | the symbol-store protocol with a confidence tag on every statement; terms of use (unread) |
| [docs/mcp.md](docs/mcp.md) | tool, resource and prompt design with JSON schemas |
| [docs/architecture.md](docs/architecture.md) | layers, lookup order, on-disk layout, concurrency, cache policy, threat model |
| [docs/sources.md](docs/sources.md) | what was read, where, and what was not found |
| [docs/rfc-map.md](docs/rfc-map.md) | RFC statuses |
| [docs/siblings.md](docs/siblings.md) | fit checks of the sibling libraries to reuse |
| [docs/layout.md](docs/layout.md) | crate layout, with the planned crates |

## Open owner decisions

Section 5 of [ROADMAP.md](ROADMAP.md) (twenty `own.*` rows; the ones that shape the design are `own.terms`, `own.name`,
`own.pybind`, `own.tls`, `own.json`, `own.cab`, `own.pe-reuse`, `own.mcp-rev`). None is answered here.
