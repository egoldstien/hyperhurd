# Sources

What was read, through what, and when. "Held" means `primarysource` serves it. Today's date for every row is 2026-12-20.

| Document | What symkit takes from it | Held where |
|---|---|---|
| RFC 9110 HTTP Semantics (STD 97) | HEAD §9.3.2, Range §14.2, redirection §15.4, 404 §15.5.5 | `primarysource` `rfc_*`; `rfc_info` read; sections 9.3.2, 15.4, 15.5.5 located by search, 14.2 by search |
| RFC 9111 HTTP Caching (STD 98) | freshness §4.2.1, heuristic freshness §4.2.2 | `primarysource` `rfc_*`; 0 verified errata, 4 on file |
| RFC 9112 HTTP/1.1 (STD 99) | message framing for the server; updated by RFC 9931 | `primarysource` `rfc_*`; 2 verified errata |
| RFC 3986 URI | dot segments, percent-decoding | `primarysource` `rfc_*`; status not re-read today; errata counts taken from the sibling `asyncio-http` shell data data, same day |
| PE Format, Learn `pe-format` (ms.date 2026-09-10, retrieved 2026-12-05) | COFF header, optional header fields, debug directory, debug types | `primarysource` `msdocs:pe-format`. Its own warning: its load-configuration table disagrees with the files. |
| PDB / MSF pages from `microsoft/pdb-rs` (commit 2081a0dd, 2026-08-24, **non-authoritative**) | MSF header and magic, PDBI binding key, DBI age | `primarysource` `msdocs:pdb-msf`, `pdb-pdbi_stream`, `pdb-dbi_stream`. The MSF page warns its worked example disagrees with its structure. |
| Microsoft Cabinet Format (1997, `bb417343`), `[MS-MCI]` MSZIP, LZX | the `_` compressed symbol files | **Not held**; read by the sibling `cabread`, which records it in `cabread/docs/sources.md`. No `[MS-CAB]` exists as a current document (openspecs search 2026-12-20). |
| `msdocs:symbol-storage-format`, `symbol-store-folder-tree` (updated_at 2025-07-18), `symbol-path`, `microsoft-public-symbols` (2025-11-07), `http-symbol-stores` (2025-07-18), `microsoft-symbol-server-license-terms` (2024-03-18) | store layout, `file.ptr`, `refs.ptr`, two-tier `index2.txt`, `000Admin`, srv syntax, the msdl URL, TLS 1.2+, the license terms | `primarysource` `msdocs`, imported by the `ps-symbols` session; read 2026-12-20 (the first four and the terms page in full) |
| `symstore-transactions`, `symstore-command-line-options` (`/compress`), `other-symbol-stores`, `using-a-symbol-server`, `advanced-symsrv-use`, `configuring-the-registry` (SymProxy) | `000admin` files, compression switch, SymProxy | in `msdocs` per a review; **not re-read** here |
| Model Context Protocol specification | JSON-RPC methods, stdio framing, tool annotations, structured output | **Not held, not read.** `docs/mcp.md` rests on memory for these. |
| Ghidra documentation (symbol server directory, PDB loader) | the layout Ghidra expects | **Not held, not read.** |
| ECMA-335 portable PDB | managed PDBs | not read; out of the first release |

## Searches that found nothing in `primarysource` (2026-12-20)

These searches ran before the `ps-symbols` session's import landed and are **stale for the symbol-store pages** (see the
table above). Still true when run: no `[MS-CAB]` in `openspecs`; no RSDS record layout page in `msdocs`; the user-agent
string was not found by the review either. No MCP specification or Ghidra page was found; the `ps-symbols` session is
importing them and the status is unknown here.

**Still to close** (M0): the MCP specification, Ghidra's help, the PDB id text form and the `_` naming, `pingme.txt`, the
public server's redirect and user-agent behaviour, and measurements against the owner's `symcache` (not read).
## Measurements that would also close rows

The owner's other agent is populating `D:\temp\claude\s\783438191693\scratchpad\symcache` in a two-tier layout. Its
directory names and a sample of its `refs`/`index2`-style files are evidence for the id and layout rows. They were
**not** read or touched here, by instruction.
