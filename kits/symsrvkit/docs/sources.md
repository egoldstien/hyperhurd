# Sources

What was read, through what, and when. "Held" means `primarysource` serves it. Today's date for every row is 2026-12-20.

| Document | What symsrvkit takes from it | Held where |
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
| Ghidra documentation (symbol server directory, PDB loader) | the layout Ghidra expects | **Read 2026-12-21 from the installed Ghidra 12.0.4 source** (section below). |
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

## Measured: PDB ids and ages (2026-12-21)

27 public Windows PDBs (Hyper-V components and the kernel) that another session had downloaded, read in place and
read-only at that session's invitation; nothing was copied or changed. Each sat at `<name>/<GUID><age>/<name>`, the id
taken from the image's debug directory by the session that downloaded it.

- The folder GUID equalled the PDB information stream GUID written `u32`, `u16`, `u16` little-endian then 8 bytes: 27 of 27.
- The folder age was 1: 27 of 27. The DBI header age was 1: 27 of 27.
- The PDB information stream age was 3 (26 files) or 6 (`ntkrnlmp.pdb`). Keying a PDB by it found none of them.
- After keying by the DBI age, `symsrvkit serve` answered a `HEAD` for every PDB then in that folder: 31 of 31 (four had been added
  since the first run, `webauthn.pdb` among them).

## Measured: the public symbol server (2026-12-21)

Ten requests to `https://msdl.microsoft.com/download/symbols`, from symsrvkit's own client (TLS by `tlskit`, the chain
verified by `certpath` against the 150 anchors of Git for Windows' `ca-bundle.crt`), `User-Agent: symsrvkit/0.1.0`. No
redirect was followed and no file was downloaded; the storage hosts were never contacted.

| Request | Answer |
|---|---|
| `GET` of an id that does not exist (twice) | 404, `Content-Length: 0` |
| `GET` of `vmwp.pdb`, `ntdll.pdb`, `kernel32.pdb`, `ntkrnlmp.pdb` | 302, `Content-Length: 0`, `Location` over `https` port 443 |
| `HEAD` of `vmwp.pdb` | 302 |
| `HEAD` of `ntdll.pdb`, `kernel32.pdb`, `ntkrnlmp.pdb` | 405 |

The four `Location` hosts were `vsblobprodscussu5shard85`, `shard21`, `shard61` and `shard66` (same prefix), under
`.blob.core.windows.net`. The default redirect allow-list is that pattern with two digits and nothing else; another region would be
refused and the refused host named on standard error. symsrvkit sends only `GET`.

`msdocs_search` found no statement of a required `User-Agent` or of the redirect behaviour.

## Measured: first download through the upstream (2026-12-21)

The owner asked for `vmwp.pdb/85752295EA92963A5E5CF350E52748AD1` (the id read from their own `vmwp.exe`) to be fetched
through `serve --upstream msdl`. The redirect was followed, TLS to the blob host validated, the store accepted the file's
GUID and age, and the server returned 200 with 8712192 bytes; a second request was answered from the cache.


## Read: Ghidra's PDB symbol server code (2026-12-21)

Ghidra 12.0.4 PUBLIC, installed at `C:\ghidra_12.0.4_PUBLIC`, read-only, nothing executed. No `primarysource` collection
holds Ghidra material (`msdocs` and `chm` not searched for it beyond the 2026-12-20 search). The cited files are
`Ghidra/Features/PDB/lib/PDB-src.zip` (Java source, entries under `pdb/`), `docs/README_PDB.html` and
`Ghidra/Configurations/Public_Release/data/PDB_SYMBOL_SERVER_URLS.pdburl`. Tag: [C] read in the cited file, [U] not
confirmed.

- [C] An HTTP(S) symbol server is accepted: `HttpSymbolServer.isHttpSymbolServerLocation` matches `(!?)(http(s?)://.*)`;
  a leading `!` marks it trusted. Plain `http://127.0.0.1:<port>` matches. A trailing `/` is appended to the base.
- [C] Settings are Ghidra preferences, not a project option: `PdbSymbolServer.Symbol_Storage_Directory` (one local
  directory, the store that downloads are written to) and `PdbSymbolServer.Symbol_Search_Path` (servers joined by `;`),
  read and written through `Preferences` (`pdb/PdbPlugin.java`). The GUI is File, Load PDB File..., Config.
  `README_PDB.html` names File -> Load PDB File as the download entry.
- [C] An untrusted server is skipped unless the search passes `ALLOW_UNTRUSTED` (`SymbolServerService.find`), so the
  loopback server must be added trusted (`!http://127.0.0.1:<port>`) or the dialog must allow untrusted ones.
- [C] The path asked for is `<name>/<GUID uppercase, no dashes><age lowercase hex>/<name>`, then the same directory with
  the last extension character replaced by `_` (`foo.pd_`). Index level is read from the server: `HEAD index2.txt` gives
  level 2 (`<first two letters lowercase>/<name>/...`), anything else level 1 (`AbstractSymbolServer.detectStorageLevel`,
  `getFileDir`, `getUniqueFileDir`; `SymbolFileInfo.getUniqueDirName`). An old-style PDB id uses an 8-digit hex
  signature in place of the GUID.
- [C] Validity probe: `HEAD /` or `HEAD /pingme.txt`, either answered 200 (`HttpSymbolServer.isValid`). Lookups use
  `HEAD` (200 only counts) then `GET`; the user agent is `Ghidra_HttpSymbolServer_client`; 10 second timeouts.
  A server that answers `HEAD` with 405 or 404 is not found by Ghidra.
- [C] A local store (the Storage Directory) treats `000admin` (lowercase) and `pingme.txt` as the marks of an initialised
  directory, `index2.txt` as level 2, and guesses level 1 or 2 from `*.pdb` subdirectories when they are missing
  (`LocalSymbolStore`). Ghidra writes the three files itself when it creates a store. `000admin` content is not read.
- [C] `.ptr` is not mentioned anywhere under `pdb/symbolserver`: a `file.ptr` is not followed.
- [C] Well-known list shipped: `https://msdl.microsoft.com/download/symbols/` plus two others (`.pdburl` file).
- [U] Redirect handling (`ghidra.net.HttpClients`, in the Framework jar, not read) and proxy settings.
- [U] Whether the PDB analyser itself, as opposed to the Load PDB File dialog, consults the search path at import time
  without a click, and where `Preferences` stores the two values on this machine (the user settings directory).
- [U] Whether 12.0.4's parser needs `msdia140.dll` (`README_PDB.html` says the native `pdb.exe` does; it also says a
  pure Java reader is coming, and the source holds a `pdb2/pdbreader` package).

## Measured: Microsoft's own clients (2026-12-22)

`symsrvkit serve` (build `e92fe82`) on `127.0.0.1:8057`, an empty cache, the read-only `hv` index, no upstream. The clients were
pointed at a recording TCP relay on 8058 (the server keeps no request log; the relay rewrote `Host` to the bind address,
because `Host: 127.0.0.1:8058` is answered 400 by the rebind check, which is correct). Symbol path
`SRV*<empty dir>*http://127.0.0.1:8058`. Client build 10.0.28000.2270 (Windows Kits 10 Debuggers x64).

| Client | What it sent, in order | Result |
|---|---|---|
| `symchk C:\Windows\System32\vmwp.exe /s ...` | `GET /index2.txt` (404), then `GET /vmwp.pdb/85752295EA92963A5E5CF350E52748AD1/vmwp.pdb` | 200, 8712192 bytes saved under `vmwp.pdb\<id>\`; `PDB Matched: TRUE`. A zero-byte `pingme.txt` was created locally and never requested. |
| `cdb` on `hostname.exe`, `.reload /f vmwp.exe=140000000,38f000` | `GET /index2.txt` (404); `ntdll.pdb/<id>/ntdll.pdb`, then `ntdll.pd_`, then `file.ptr` (all three 404, ntdll is not in the index); then the `vmwp.pdb` GET as above | `lm` showed `(pdb symbols)` from the downloaded file; `x vmwp!*Main*` listed `__scrt_common_main_seh`. |

Every request was `GET`; no client sent `HEAD`, a `Range`, or a request for `pingme.txt`. Headers on each:
`Accept-Encoding: gzip`, `X-TFS-FedAuthRedirect: Suppress`, `Accept: application/msfz0, */*;q=0.9`,
`User-Agent: Microsoft-Symbol-Server/10.0.28000.2270`, `Connection: Keep-Alive`, `Cache-Control: no-cache`. Case was kept
as in the image's debug directory (upper-case id, lower-case `vmwp.pdb`). symsrvkit ignored `Accept` and `Accept-Encoding`
and served the plain PDB, which both clients accepted. A loopback `http` URL needed no TLS (promotes the `[U]` in
`docs/protocol.md` section 6, which this pass did not edit). The probe order for a missing PDB is `.pdb`, `.pd_`, `file.ptr`.

Not done: step 3 (no downloads from the public server). `vmms.pdb` and `vmcompute.pdb` are already in the index, so no
file was missing. Mismatches: the server has no request log (ROADMAP `cli.request-log`). `!lmi` printed "Cannot read Image
header" only because the module was a synthetic reload on a stand-in process, not a symsrvkit fault.
