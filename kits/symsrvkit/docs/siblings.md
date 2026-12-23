# Sibling libraries: fit checks

Read-only checks made on 2026-12-20 by subagents, at the owner's direction to reuse the workspace's own libraries. They
are reports of what the siblings' code and ROADMAPs said, **not verified by the author of this file** and not a
substitute for building against them. Paths are in `D:\code`; none of these crates is published, so each would be a
path or git dependency.

| Need | Sibling | Verdict | What is missing |
|---|---|---|---|
| PE headers, debug directory (`pe.*`) | `pekit` 0.1.0 (`no_std`, no dependencies, bounded by `Limits`) | fits with an extension | no COFF `TimeDateStamp` getter, no debug-directory entry parser or type constants, no RVA-to-offset helper. Extend `pekit`, do not fork. RSDS parsing stays in symsrvkit. Entry points: `Image::parse`, `Headers::size_of_image`, `Headers::directory(6)`. |
| HTTPS upstream (`up.client`) | `tlskit` 0.2.0 (unreleased; TLS 1.3 and 1.2 client engines, `tlskit-io::TcpDriver` blocking driver), `certpath` 0.1.0 (`validate`, `hostname::verify`), `extras/certpath-tlskit` | usable after glue | an `Authenticator` joining `certpath` to `tlskit` (no example found); a caller-supplied trust-anchor bundle (tlskit has no OS store; its platform rows are `[open]`). Interop was loopback only; nothing was tried against a public CDN. |
| HTTP server and plain-HTTP client (`http.*`) | `httpkit` (sans-I/O, no dependencies; `Session`, `FileProvider`, `evaluate_range`, `sanitize_path`, `ClientConnection`) | fits | the caller writes the blocking socket loop; server honours only the first `Range` and `res.range.dos` is `[open]`; client has no TLS, no redirects, no URL parsing, no streaming to disk, `max_body` defaults to 64 KiB (raise it), `exchange` has no deadline. |
| JSON for MCP (`mcp.framing`) | none | write one | no reusable JSON library crate exists. Seeds: `berkit/crates/berkit/tests/common/json.rs` (parser, test-only), `tlskit/tlskit-cli/src/json.rs` (encoder). Needs depth and size limits and strict RFC 8259. |
| SHA-256 for provenance | `cryptokit` 0.1.0, `cryptokit::sha2::sha256`, feature `sha2`, `[ok]` | use it | nothing |
| Cabinet reader for `_` files (`resolve.compressed`) | `wimkit/src/lzx.rs` has LZX for one cabinet chunk only | partial | MSCF parsing, LZX state across CFDATA blocks, MSZIP and inflate are unwritten in Rust; the workspace's full reader is the Python `cabread`. A new project (shell in its own session) when the row is reached. |
| ELF build-id | `vmlinuxkit/src/vmlinux.rs` `KnownNote::GnuBuildId` | lift or rewrite | thin note parser; `elfobjkit` has none |
| Mach-O UUID | none | write | no `LC_UUID` reader anywhere checked |

The search for Rust LZX, inflate and ELF/Mach-O code was per project because whole-workspace greps timed out: a sibling not
named above could still hold some.

## Sibling projects started from these checks (2026-12-20)

Reported by the sessions that did the work; **not verified by the author of this file** beyond the session's own gate
results. None is a dependency yet: a path or git dependency needs a line in `ROADMAP.md` first, and nothing may be pinned
to unpushed work.

| Project | State reported | Notes |
|---|---|---|
| `pekit` | commit `d63e177` in `D:\code\pekit`, **not pushed**: `Headers::time_date_stamp()`, `Image::rva_to_file_offset`, `Image::debug_directory()` with `Limits::max_debug_entries` (default 64), type constants. Four rows `[ok]`. | No CodeView or PDB parsing: RSDS stays in `symsrvkit`. Types 17 and 19 are "Undefined" on the Microsoft page and are named `DEBUG_TYPE_EMBEDDED_17` and `DEBUG_TYPE_SYMBOL_HASH_19`. |
| `cabkit` | private `b1tninja-labs/cabkit`, `main` at `b3b4ca4`; plan, 24 `[open]` rows, stub tests, no decoder. Registration `fe3fddf` on a projecthub worktree branch, not pushed (will conflict with the `symkit` one in `parser.py`). | MSZIP framing confirmed from `[MS-MCI]` §2; the cabinet header layouts and the 1997 LZX chapter are **not** in `primarysource`, so those rows cannot be `[ok]` until imported. Plans its own stateful LZX using wimkit's vectors as oracle. |
| `jsoncore` (`jsonkit` is taken on crates.io) | private `b1tninja-labs/jsoncore`, `main` at `b0c14e0`; 28 `[open]` rows, 6 `[no]`, no parser. Registration `3674382` on a projecthub worktree branch, not pushed. | Strict RFC 8259, limits before allocation, no `unsafe`, `unwrap`/`expect`/`panic`/indexing denied. Duplicate keys rejected by default; integers beyond `u64` an error unless opted in. `sync --check` and the projecthub tests were not run. |

Two projecthub registration branches (`symkit`, `cabkit`, `jsoncore`) edit the same lists and will conflict when merged; that
is the owner's merge to order.

## New `primarysource` sources (branch `symkit-sources`, not pushed)

The `ps-symbols` session reports (unverified here; the MCP server must be restarted from that branch, which is the owner's
step) a new `msdocs` family `symstore` (36 pages), a new `mcpspec` collection (revisions 2025-03-26, 2025-06-18, 2025-11-25,
2026-07-28) and a new `ghidrahelp` collection (tag `Ghidra_12.2_build`). Refs it gave: `ghidrahelp:LoadPDB§1.1` (PDB
directory form GUID plus age, `pingme.txt` and `000admin`, compressed `*.pd_`; this describes Ghidra, not a Microsoft
specification), `msdocs:symstore-transactions`, `msdocs:symstore-command-line-options` (`/compress [CAB|ZIP]`),
`msdocs:configuring-the-registry` (`widget.dl_|file.ptr`), `mcpspec:2025-06-18/basic/transports`, `.../basic/lifecycle`,
`.../server/tools`. **To do (M0 row):** read these myself and promote or strike the remaining `[U]` rows of
`docs/protocol.md`; the MCP revision to target stays `own.mcp-rev`.
