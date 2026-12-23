# symsrvkit roadmap: the obligation matrix and the open decisions

Written 2026-12-20. `symsrvkit` (renamed from `symkit` on 2026-12-22) is a Rust workspace; the key, PE and PDB rows moved to `pdbkit` (`own.pdbkit`); `PLAN.md` holds the design and the ladder, `docs/sources.md` what was read
and what was not found. Rows are `Status | Obligation | Anchor | Test`, the grammar `projecthub sync` reads for Rust
projects. The offline core (store, lookup order; the PE and PDB readers are `pdbkit`) is partly built; there is an HTTP server and an MCP server
over stdio (protocol layer unconfirmed, `docs/mcp.md` section 8), and an `https` upstream client for PDBs that is off unless the
operator passes `--upstream msdl`. Parts of the symbol-store protocol are in no collection `primarysource` serves, so rows resting on an anchor tagged `[U]` (unconfirmed, from memory; see
`docs/protocol.md`) cannot be `[ok]` until M0 closes them.

Status:

- `[ok]` the named test exists and passed on the date given.
- `[open]` not built; the test cell names the `#[ignore]` stub, or says `none` for a row whose work is not code.
- `[no]` a deliberate non-goal, listed under Deliberate non-goals.

## Row identity

`projecthub` derives a row's id from the first 80 normalised characters of its Obligation cell. That id ties a row to
its GitHub issue, so do not reword the start of a row that has an issue; edit after the first 80 characters.

## Obligations

| Status | Obligation | Anchor | Test |
|---|---|---|---|
| [open] | Source import (partly done): the symbol-store Learn pages are now served by `primarysource` (the `ps-symbols` session); re-read the remaining ones (`symstore-transactions`, `symstore-command-line-options`, `other-symbol-stores`, `using-a-symbol-server`, `advanced-symsrv-use`, `configuring-the-registry`) and promote or strike every remaining [U] row of `docs/protocol.md` sections 1 to 4 (M0) | `docs/sources.md`; `docs/protocol.md` rows promoted 2026-12-20: 1, 2, 8 (shape), 14, 15 (partly), 16, 17 | none: review |
| [open] | Source import: the Model Context Protocol specification is served and read, and `docs/mcp.md` section 1 and the method names are checked against it (M0) | `docs/sources.md`; not served 2026-12-20 | none: review |
| [ok] | Source read: Ghidra's help for the symbol server directory and the PDB loader, and the layout it expects is recorded (M0) | `docs/sources.md` section "Read: Ghidra's PDB symbol server code" (Ghidra 12.0.4 source, [C]; redirects, preference file and analyser behaviour stay [U]); decision `own.ghidra-layout` | none: review |
| [open] | Terms: the owner decides whether this operator's use fits the license terms read 2026-12-20 (`docs/protocol.md` section 7); blocks every upstream row (M0) | `msdocs:microsoft-symbol-server-license-terms`; `own.terms` | none: owner decision, **answered 2026-12-21: yes**, for their own local use on loopback (`docs/protocol.md` section 7) |
| [open] | Measure the id formats, store layout, `.ptr` and redirect behaviour of a real server or of the owner's existing `symcache` (read-only) and record them in `docs/sources.md` (M0) | `docs/sources.md`; the owner's `symcache` was not read | none: review |
| [ok] | store.path-build: one function builds every path from validated parts; the result is resolved and proven inside the root; ADS, reserved names, trailing dots and reparse points are refused (M2) | `docs/architecture.md` sections 3 and 7 | `crates/symsrvkit/tests/store.rs` `row_store_path_build` (passed 2026-12-20) |
| [ok] | store.index: a local index of PDB directories keyed by GUID and age, symlink-safe, built by reading each file's binding key, never by file name (M2) | `docs/architecture.md` section 2; `docs/mcp.md` `local_index_add` | `crates/symsrvkit/tests/store.rs::row_store_index`, and with the real PDB reader `tests/binding.rs::store_and_index_read_keys_with_the_pdb_reader` (2026-12-20) |
| [ok] | store.atomic: temp file on the same volume, sync, rename; first writer wins; a reader never sees a partial file (M2) | `docs/architecture.md` section 4 | `crates/symsrvkit/tests/store.rs` `row_store_atomic` (passed 2026-12-20) |
| [ok] | store.verify: MSF magic and binding key before a file is visible; a mismatch is quarantined, never served, never cached under the key (M2) | `docs/protocol.md` section 5 | `crates/symsrvkit/tests/store.rs::row_store_verify`, and with the real PDB reader `tests/binding.rs::store_and_index_read_keys_with_the_pdb_reader` (2026-12-20) |
| [ok] | store.negative: negative entries with a TTL and a longer TTL after repeated 404s; 5xx and timeouts are not negative-cached (M2) | `docs/architecture.md` section 6; RFC 9111 section 4.2.2 [C] for the idea only; `own.neg-ttl` | `crates/symsrvkit/tests/store.rs` `row_store_negative` (passed 2026-12-20) |
| [ok] | store.evict: size cap by least-recently-used and age eviction on demand; never touches an index; skips files with an open reader (M2) | `docs/architecture.md` sections 5 and 6 | `crates/symsrvkit/tests/store.rs` `row_store_evict` (passed 2026-12-20) |
| [ok] | store.fsck: rebuild metadata from the tree (M2) | `docs/architecture.md` section 3 | `crates/symsrvkit/tests/store.rs` `row_store_fsck` (passed 2026-12-20) |
| [open] | store.elf-macho: ELF build-id and Mach-O UUID keys (later) (M2) | `own.non-pe`; ELF and Mach-O sources are served by `primarysource` (`elf_*`) and read at that time | `crates/symsrvkit/tests/store.rs` stub `row_store_elf_macho` (`#[ignore]`) |
| [ok] | resolve.order: negative cache, then local indexes, then cache, then upstreams, in that order, and a front end cannot reorder it (M2) | `docs/architecture.md` section 2 | `crates/symsrvkit/tests/resolver.rs` `row_resolve_order` (passed 2026-12-20) |
| [ok] | resolve.provenance: every answer carries its source, its checks and its times (M2) | `docs/mcp.md` section 2 rule 4 | `crates/symsrvkit/tests/resolver.rs` `row_resolve_provenance` (passed 2026-12-20) |
| [open] | resolve.compressed: the name, then the name with its last character replaced by an underscore, expanded and stored under the requested name (M2) | `docs/protocol.md` rows 11 to 13 [U]; `own.cab` | `crates/symsrvkit/tests/compressed.rs` `row_resolve_compressed` and `row_resolve_compressed_hostile_cabinets_are_refused` pass (2026-12-21; each failed once with its cap removed). Built on `cabkit` by path (`../cabkit/crates/cabkit`, `own.cab`). Open because rows 11 to 13 are `[U]` (no real `.pd_` was seen) and **LZX is not tested here**: no LZX cabinet is synthesised (`cabkit` has its own makecab vectors), so only MSZIP and stored folders are covered. Caps: 256 MiB compressed, 1 GiB expanded, one folder and one file; the member name is ignored; a refused cabinet is quarantined as a refusal, not stored. Opt-in: `Resolver::with_compressed`, wired in `symsrvkit-net` and `symsrvkit-mcp` |
| [ok] | http.get-head: GET and HEAD answer 200 with Content-Length, or 404; HEAD sends no content (M3) | RFC 9110 section 9.3.2 [C] | `crates/symsrvkit-net/tests/http.rs` `row_http_get_head` (passed 2026-12-20) |
| [ok] | http.range: a single byte range answers 206 with Content-Range; any other Range is ignored (M3) | RFC 9110 section 14.2 [C] | `crates/symsrvkit-net/tests/http.rs` `row_http_range` (passed 2026-12-20); an unsatisfiable range is ignored too (200, no 416) |
| [ok] | http.framing: HTTP/1.1 request parsing with a request-line cap, a header cap, a read timeout and no request bodies (M3) | RFC 9112 [C] | `crates/symsrvkit-net/tests/http.rs` `row_http_framing` (passed 2026-12-20) |
| [open] | http.redirect-mode: a 302 to an owner-configured base for a local-index hit, never to a path or an upstream; off by default (M3) | RFC 9110 section 15.4 [C]; `own.redirect-base` | `crates/symsrvkit-net/tests/http.rs` stub `row_http_redirect_mode` (`#[ignore]`) |
| [open] | http.admin-files: `/` and `/pingme.txt` answer 200 to GET and HEAD; the 000Admin marker is not needed (Ghidra never reads it) (M3) | `docs/sources.md` Ghidra section [C]; `docs/protocol.md` row 15 | `crates/symsrvkit-net/tests/http.rs` `row_http_admin_files` passes (2026-12-21); open until the test is seen failing with the answer removed and a real Ghidra run |
| [open] | http.no-ptr: a `.ptr` file is read and validated and never followed (M3) | `docs/protocol.md` row 14 [U] | `crates/symsrvkit-net/tests/http.rs` `row_http_no_ptr` passes on never following and never serving a `.ptr` (2026-12-20); open: a pointer is not read or validated |
| [open] | mcp.framing: JSON-RPC over stdio with stdout reserved for protocol messages and a first-party JSON codec (M4) | `docs/mcp.md` section 1; `own.mcp-rev`, `own.json` | `crates/symsrvkit-mcp/tests/mcp.rs` `row_mcp_framing` passes (2026-12-20); open until a specification is read (`docs/mcp.md` section 8) |
| [ok] | mcp.tools-offline: `symbol_lookup`, `pe_debug_info`, `pdb_info`, `cache_stats`, `local_index_list`, `upstream_status` and `client_config`, with the schemas of `docs/mcp.md` (M4) | `docs/mcp.md` section 4 | `crates/symsrvkit-mcp/tests/mcp.rs` `row_mcp_tools_offline` (passed 2026-12-20) |
| [ok] | mcp.tools-mutating: `cache_evict`, `local_index_add` and `local_index_remove`, dry run by default, disabled by `--read-only-mcp` (M4) | `docs/mcp.md` section 4 | `crates/symsrvkit-mcp/tests/mcp.rs` `row_mcp_tools_mutating` (passed 2026-12-20) |
| [ok] | mcp.tools-fetch: `find_pdb_for_binary` and `fetch_symbols` with one deadline and one byte budget (M4) | `docs/mcp.md` section 4; blocked by `own.terms` | `crates/symsrvkit-mcp/tests/mcp.rs` `row_mcp_tools_fetch` (passed 2026-12-21), over a fake upstream; 120 s and 512 MiB a call |
| [ok] | mcp.no-url: no tool input can name a host or a URL; a property test walks every input schema (M4) | `docs/mcp.md` section 2 rule 1 | `crates/symsrvkit-mcp/tests/mcp.rs` `row_mcp_no_url` (passed 2026-12-20) |
| [open] | mcp.paths: allow-read roots, symlink resolution and `E_PATH_DENIED`; `data_base64` capped at 8 MiB (M4) | `docs/mcp.md` section 2 rule 2 | `crates/symsrvkit-mcp/tests/mcp.rs` `row_mcp_paths` passes (2026-12-20); open: hard links on Windows and the final path from the handle (`docs/mcp.md` section 8) |
| [open] | mcp.resources-prompts: the five resources and three prompts (M4) | `docs/mcp.md` sections 5 and 6 | `crates/symsrvkit-mcp/tests/mcp.rs` `row_mcp_resources_prompts` passes (2026-12-20); open until the method names are checked against a specification |
| [open] | mcp.http: streamable HTTP transport on loopback with Origin and Host checks and a bearer token off loopback (M4) | `docs/mcp.md` section 1; `own.mcp-rev` | `crates/symsrvkit-mcp/tests/mcp.rs` stub `row_mcp_http` (`#[ignore]`) |
| [ok] | up.client: an allow-listed https upstream with the symbol-client user agent and no browser string; needs a TLS client (`own.tls`) (M5) | `docs/protocol.md` row 21 [U]; `tlskit` and `certpath` are the sibling candidates | `crates/symsrvkit-net/tests/upstream.rs` `row_up_client`, `row_up_client_certificates_fail_closed`, `row_up_client_framing` (passed 2026-12-21); the agent string is `symsrvkit/<version>`, what the server expects is unconfirmed |
| [ok] | up.redirect: follow a redirect only to an allow-listed host, over https, at most 3 hops, with no credentials (M5) | `docs/architecture.md` section 7 | `crates/symsrvkit-net/tests/upstream.rs` `row_up_redirect` (passed 2026-12-21); a numbered host entry: `crates/symsrvkit/tests/net.rs` `a_numbered_storage_host_matches_digits_only` |
| [ok] | up.single-flight: one fetch per key however many waiters; a failure resolves every waiter (M5) | `docs/architecture.md` section 5 | `crates/symsrvkit-net/tests/upstream.rs` `row_up_single_flight` (passed 2026-12-21) |
| [ok] | up.limits: token bucket, in-flight cap, circuit breaker, size cap, one deadline (M5) | `docs/architecture.md` section 5 | `crates/symsrvkit-net/tests/upstream.rs` `row_up_limits` (passed 2026-12-21) |
| [open] | up.write-through: fetch, expand, verify, atomic write, then answer (M5) | `docs/architecture.md` sections 2 and 4 | `crates/symsrvkit-net/tests/upstream.rs` `row_up_write_through` (passed 2026-12-21) for plain PDBs; `row_up_write_through_compressed` (passed 2026-12-21) fetches `name.pd_` after a 404, expands and stores it over the loopback TLS fake; open because `resolve.compressed` is open (`[U]` rows) and only PDBs are fetched; a 404 now costs two requests (two tokens of the bucket) |
| [ok] | up.disabled-default: the msdl upstream ships disabled until the terms row is closed (M5) | `own.terms` | `crates/symsrvkit-cli/src/main.rs` `row_up_disabled_default` and `crates/symsrvkit-net/tests/upstream.rs` `row_up_disabled_default`, `row_up_loopback_only` (passed 2026-12-21) |
| [ok] | sec.ssrf: no input names a host; after DNS resolution a loopback, link-local, private or multicast address is refused unless the upstream is configured local (M2) | `docs/architecture.md` section 7 | `crates/symsrvkit/tests/security.rs` `row_sec_ssrf` and `crates/symsrvkit-net/tests/upstream.rs` `row_sec_ssrf_addresses_are_checked_before_connecting` (passed 2026-12-21) |
| [open] | sec.loopback-rebind: bind loopback by default and check Host and Origin on both HTTP surfaces (M2) | `docs/architecture.md` section 7 | `crates/symsrvkit/tests/security.rs` stub `row_sec_loopback_rebind` (`#[ignore]`); the HTTP surface passes `crates/symsrvkit-net/tests/http.rs` `row_sec_loopback_rebind` (2026-12-20); open until the MCP HTTP surface does |
| [open] | sec.limits: header, body, decompression, queue and key-count caps, each with a hostile-input test (M2) | `docs/architecture.md` section 7 | `crates/symsrvkit/tests/security.rs` stub `row_sec_limits` (`#[ignore]`) |
| [open] | sec.inject-creds-errors: upstream and PDB text only in typed fields; no credentials or operator identity on upstream requests; store-relative paths only in errors (M2) | `docs/architecture.md` section 7 | `crates/symsrvkit/tests/security.rs` stub `row_sec_inject_creds_errors` (`#[ignore]`) |
| [ok] | int.windbg: `_NT_SYMBOL_PATH` with `srv*cache*http://127.0.0.1:port` exercised end to end with a real debugger, evidence recorded (M6) | `docs/protocol.md` section 6; Windows debugger | measured 2026-12-22, `docs/sources.md` "Measured: Microsoft's own clients": `symchk` 10.0.28000.2270 fetched `vmwp.pdb` (8712192 bytes) over plain `http` on loopback and reported the PDB matched; `cdb` of the same build loaded it and resolved `vmwp!__scrt_common_main_seh`. One module (`vmwp`) only; the `integration.rs` stub stays `#[ignore]` |
| [open] | cli.request-log: `symsrvkit serve` writes nothing about a request, so what a client sent cannot be read from the server; the 2026-12-22 measurement needed an external recording proxy that rewrote `Host` (the rebind check answers 400 for a `Host` that is not the bind address) | `docs/sources.md` "Measured: Microsoft's own clients" | open; a request line and status to standard error behind a flag would do (not done: src is not this row's to edit) |
| [open] | int.ghidra: a Ghidra symbol-server directory or loopback URL accepted by the PDB loader of the Ghidra in use (12.0.4 read 2026-12-21), evidence recorded (M6) | `own.ghidra-layout` | `crates/symsrvkit/tests/integration.rs` stub `row_int_ghidra` (`#[ignore]`) |
| [open] | int.hvworker: resolve the PDBs of the binaries analysed for `hvworker`; record the hit rate (M6) | `hvworker` | `crates/symsrvkit/tests/integration.rs` stub `row_int_hvworker` (`#[ignore]`) |
| [open] | int.python: a PyO3 binding (`symsrvkit-py`) exposing the codecs and the resolver to Python, built with maturin, abi3; decide the name and whether it publishes (M6) | `own.pybind` | `crates/symsrvkit/tests/integration.rs` stub `row_int_python` (`#[ignore]`) |

## Sibling dependencies

- `cryptokit`, by path (`../../../cryptokit`), for SHA-256. Its local `main` was ahead of its remote on 2026-12-20.
- `httpkit` (`symsrvkit-net`) and `jsoncore` (`symsrvkit-mcp`), by path (`own.http-base`, `own.json`).
- `pdbkit`, by path (`../../../pdbkit` from `crates/symsrvkit`), for the symbol keys, the PE `CodeView` reader and the PDB
  binding-key reader (`own.pdbkit`); it takes `pekit` by path itself (`own.pe-reuse`). CI, which checks out this repository
  alone, cannot build until `pdbkit` and `pekit` are fetchable (`own.publish`).
- `tlskit` and `tlskit-io` (`../../../tlskit`), `certpath` and `certpath-tlskit` (`../../../certpath`,
  `../../../certpath/extras/certpath-tlskit`), `x509kit` and `pemkit`, by path from `crates/symsrvkit-net`, for the upstream's
  TLS (`own.tls`). `tlskit` takes `cryptokit` 0.1.0 from crates.io while symsrvkit takes 0.2.0 by path, so two copies are
  built.

## Milestones

- M0 sources: the `[U]` rows closed by reading or measuring; the owner decisions below answered (no code)
- M1 `keys`, PE CodeView reader and PDB binding-key reader, from synthesised buffers
- M2 local store and cache with atomic writes, verification, quarantine, the resolver, the path and SSRF defences
- M3 HTTP server: GET, HEAD, Range, negative cache, redirect mode
- M4 MCP over stdio: the tool set of `docs/mcp.md`, offline; the two fetch tools use the upstream when one is enabled
- M5 allow-listed upstream pass-through with write-through caching and single flight (needs `own.terms` and `own.tls`)
- M6 Ghidra and WinDbg integration evidence, streamable HTTP, eviction scheduling, the Python binding

M4 precedes M5 on purpose: the MCP surface and every security row are exercised offline first, and nothing contacts
Microsoft before the terms are read.

## Errata watch

- RFC 9110 carries 6 verified errata and RFC 9112 carries 2 (rfc_info, 2026-12-20); RFC 9112 is updated by RFC 9931.
- RFC 9111 has 0 verified errata and 4 on file (rfc_info, 2026-12-20).
- The `microsoft/pdb-rs` pages behind `msdocs:pdb-*` are a non-authoritative collection, and `msdocs:pdb-msf` warns that
  its worked example disagrees with its structure.

## Deliberate non-goals

| Non-goal | Status | Revisit when |
|---|---|---|
| an open proxy: no upstream outside the allow-list, no fetch of an arbitrary URL, loopback by default | `[no]` | a named document requires it |
| a symbol store writer or publisher (SymStore's job), or a PDB reader beyond the binding key | `[no]` | a named document requires it |
| mirroring Microsoft's symbols wholesale | `[no]` | a named document requires it |
| following `file.ptr` to a UNC path or a URL | `[no]` | a source shows a client needing it and the owner accepts the NTLM and SSRF risk |
| a tool that takes a URL, or returns symbol file bytes, over MCP | `[no]` | never; a PDB value reader is a different project |
| reading PDB type or symbol streams (names, types, addresses) | `[no]` | a sibling PDB reader exists to depend on |
| portable (managed) PDBs and embedded debug data | `[no]` | a managed-code user asks; ECMA-335 would be read first |
| serving anything outside the cache root and the indexed roots | `[no]` | never |
| authentication, TLS termination, multi-user quotas | `[no]` | the server leaves loopback |

## Open questions

Owner decisions. An answered one says so; the others are listed, not answered. Each blocks the rows named.

| Id | Question | Blocks |
|---|---|---|
| `own.terms` | May a published symsrvkit, or this operator, contact `msdl.microsoft.com` at all, and with what limits (rate, volume, redistribution of a cache)? Terms **read 2026-12-20** (`docs/protocol.md` section 7): internal-network copies for debugging one's own software are permitted, publishing or sharing the items as an offering to others is not; whether this operator's use qualifies is the owner's call. **Answered by the owner 2026-12-21: yes,** proxy `https://msdl.microsoft.com/download/symbols` for their own local use on loopback. The upstream stays off unless the operator passes a flag, is refused with a non-loopback bind, and nothing redistributes. | answered |
| `own.name` | **Answered 2026-12-22 (owner):** `symkit` is taken on crates.io (0.6.1, measured 2026-12-20), so the project is renamed `symsrvkit` (the crates `symsrvkit`, `symsrvkit-net`, `-mcp`, `-cli`; the GitHub repository `b1tninja-labs/symsrvkit`) and the reusable key, PE and PDB code is `pdbkit`. Both crates.io names are 0.0.1 placeholders owned by the maintainer; nothing is published and every crate keeps `publish = false`. | answered; publication stays `own.publish` |
| `own.pybind` | A PyO3 binding (`symsrvkit-py`, maturin, abi3) published to PyPI: which name (`symsrvkit` is free on PyPI) and how much of the API. | `int.python` |
| `own.tls` | The upstream is https. First-party `tlskit` and `certpath` are the siblings; whether either serves a client of this kind was not checked. **Owner direction 2026-12-20: reuse our own libraries where possible;** so depend on `tlskit` and `certpath`. Fit check 2026-12-20 (`docs/siblings.md`): usable after glue (an `Authenticator` joining `certpath`; a caller-supplied anchor bundle); loopback interop only. **Done 2026-12-21:** the `Authenticator` is `crates/symsrvkit-net/src/trust.rs`, the anchors are a PEM file (`--ca-bundle`); the handshake with `msdl.microsoft.com` succeeded (`docs/sources.md`). Revocation is not checked. | answered |
| `own.json` | A first-party JSON codec (assumed, matching the no-third-party rule and the reuse direction: fit check 2026-12-20 found no reusable JSON crate; seeds are in `docs/siblings.md`) or `serde_json`? | `mcp.framing` |
| `own.cab` | A Rust cabinet reader (MSZIP and LZX) is needed for the compressed `_` files; the workspace's reader is the Python `cabread`. **Owner direction 2026-12-20: reuse, and generate a new projecthub shell (its own session) when no sibling fits:** a Rust cabinet reader would be a new `cabkit`-style project (port of `cabread`; `wimkit` has single-chunk LZX only, see `docs/siblings.md`), started when `resolve.compressed` is reached. **Done 2026-12-21:** the sibling `cabkit` (`D:\code\cabkit`, MSZIP and LZX, bounded) exists and `symsrvkit` depends on it by path (`crates/symsrvkit/Cargo.toml`); nothing was needed from it. | `resolve.compressed` |
| `own.pe-reuse` | **Owner direction 2026-12-20: reuse.** Depend on `pekit`. Fit check 2026-12-20: it lacks the COFF `TimeDateStamp`, a debug-directory entry parser and an RVA helper, so extend `pekit` (a change in that repository) and keep RSDS in `symsrvkit`. | `pe.*` |
| `own.mcp-rev` | Which MCP specification revision to target (none is served by `primarysource`). | `mcp.*` |
| `own.http-base` | **Owner direction 2026-12-20: reuse;** build on `httpkit`. Fit check 2026-12-20: fits; caller writes the socket loop; `res.range.dos` is `[open]`; client has no TLS or redirects. | `http.*` |
| `own.ghidra-layout` | One-tier or two-tier cache layout, and whether `000Admin` content is written. Recommendation, not a decision (`docs/sources.md`, Ghidra 12.0.4): Ghidra accepts an `http://` URL, so no directory is needed for the loopback server. Serve one tier (no `index2.txt`; Ghidra then assumes level 1), answer `HEAD` and `GET` with 200 for `/` or `/pingme.txt` and for the id paths, add the URL trusted (`!http://...`). Write `000admin` content only for a store Ghidra itself reads as a directory; it reads none. | `store.path-build`, `int.ghidra` |
| `own.redirect-base` | Is redirect mode wanted at all, and what is the base URL? | `http.redirect-mode` |
| `own.neg-ttl` | Negative TTL (1 hour then 24 hours proposed) and the 20 GiB size cap. | `store.negative`, `store.evict` |
| `own.age-policy` | Reject a PDB whose age is greater than the requested age (proposed) or accept it? | `store.verify` |
| `own.non-pe` | ELF build-id and Mach-O UUID stores: in scope for 0.1 or later? | `store.elf-macho` |
| `own.index-store` | Metadata as flat files (proposed, no dependency) or SQLite. | `store.negative`, `store.evict` |
| `own.config` | A first-party TOML subset reader, or flags only. | M3 |
| `own.cache-root` | Does symsrvkit's cache share a root with the existing `symcache`, or stay separate? (Proposed: separate; the existing cache is read through a local index.) | M2 |
| `own.tier` | Tier and wave: untiered and unsequenced, like the other Rust lab crates, until the owner sequences it. | `docs/plan.md` |
| `own.pdbkit` | **Done 2026-12-22 (owner approved the split):** `key`, `pdb` and `pe` moved to the sibling `pdbkit` (`D:\code\pdbkit`, private `b1tninja-labs/pdbkit`) with their tests, and the rows `proto.*`, `pe.*` and `pdb.*` moved to its ROADMAP. `symsrvkit` depends on it by path (`../../../pdbkit` from `crates/symsrvkit`); the one-way direction is `symsrvkit` -> `pdbkit` -> `pekit`. `PdbKeyReader` stayed here as `symsrvkit::binding::PdbKeyReader` because it implements the store's trait; `pdbkit::pdb::SeekSource` is the reusable half. **Open owner decision:** publishing `pdbkit` (and `pekit`, which it needs) so that CI, which checks out one repository, can build; until then CI of both repositories cannot resolve the path dependencies. | answered |
| `own.publish` | Publish at all, or stay a private repository? Also: publish `pdbkit` (and `pekit`) first, since `symsrvkit` needs them by path. No crate is published; the crates.io names `pdbkit` and `symsrvkit` are 0.0.1 placeholders. | publication |

## Publication checklist

- [ ] every `[open]` row above `[ok]` or moved to a named later milestone
- [ ] every `[U]` anchor promoted to a read source or struck
- [ ] interoperability evidence recorded in `docs/` against a real debugger and against Ghidra
- [ ] `own.terms`, `own.name`, `own.publish` answered
