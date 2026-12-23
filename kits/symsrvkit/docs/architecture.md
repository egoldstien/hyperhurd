# Architecture

Two front ends (the HTTP symbol store and MCP) over one sans-I/O-leaning core. Wire facts and their confidence are in
[protocol.md](protocol.md); the tool contracts are in [mcp.md](mcp.md).

## 1. Layers

```
  WinDbg / Ghidra / curl                      model / agent / IDE
        | HTTP (loopback)                            | MCP (stdio or loopback HTTP)
   +----v-----+                                +-----v-----+
   |  server  |                                |    mcp    |        front ends: parse, authorise, format
   +----+-----+                                +-----+-----+
        +---------------------+  +-------------------+
                         +----v--v----+
                         |  resolver  |   lookup order, policy, provenance   (pure decisions + effects via ports)
                         +--+-----+---+
          +------------------+     +--------------+
     +----v-----+         +----v-----+     +------v------+
     |  store   |         |  cache   |     |  upstream   |       ports with real implementations
     | (indexes)|         | (2-tier) |     | (allow-list)|
     +----+-----+         +----+-----+     +------+------+
          +----------+---------+                  |
               +-----v-----+              +-------v--------+
               | keys / pe |              | cab reader     |      pure codecs: no I/O, bytes in, values out
               |   / pdb   |              +----------------+
               +-----------+
```

- `keys`, `pe`, `pdb` (the sibling crate `pdbkit`, split out 2026-12-22, `own.pdbkit`; `symsrvkit` depends on it and never the reverse) are pure: bytes in, typed values out, every count bounds-checked against the buffer and a limit
  before it sizes a loop (the discipline of the workspace's `pekit`, which already reads PE headers in Rust and is the first thing to check before `symsrvkit` writes a second PE reader: `own.pe-reuse`). They can be fuzzed without a socket.
- `resolver` is the only place that knows the lookup order. Front ends call it and cannot reorder it.
- `store`, `cache`, `upstream` sit behind small protocols so that the resolver is tested with fakes and a fake clock
  (no sleeping, no network), as `docs/strategy.md` rule 2 requires.
- **Rust, no third-party dependency** (the workspace's first-party rule for the Rust protocol crates; the owner confirmed
  Rust on 2026-12-20). The sockets live in one crate only. The server is blocking `std::net` with a bounded worker pool:
  a loopback symbol server has a handful of clients, and a hand-written HTTP/1.1 reader to RFC 9112's framing rules with a
  hard cap on header size is smaller than an async runtime. Whether to build on the sibling `httpkit` instead is
  `own.http-base`. Planned crates (each created when its first row lands, not before): `symsrvkit` (the sans-I/O core: keys,
  PE and PDB readers, store, resolver), `symsrvkit-net` (HTTP server and upstream client, the only crate that opens
  sockets), `symsrvkit-mcp` (the MCP server over a byte-stream abstraction), `symsrvkit-cli` (the binary), and later `symsrvkit-py`
  (a PyO3 binding for Python callers; `own.pybind`).

## 2. Lookup order

For a request `(file, id)` after validation and canonicalisation:

1. **Negative cache** hit and not expired: answer 404 now (`source: negative-cache`). Skipped when the request is a
   `fetch_symbols` with `refresh: true`.
2. **Local indexes**, in configured order. A hit is re-verified against its binding key on first use after the process
   starts (the file is opened and the key re-read), and again whenever its size or mtime changed; size and mtime alone are
   never trusted, since a same-size swap leaves both plausible. A stale entry is dropped and the search continues.
3. **Cache** (the two-tier store under the cache root). Verified on write; trusted on read, with a periodic scrub.
4. **Upstreams**, in configured order, only if enabled and only through the single-flight gate (section 5). On success:
   expand if compressed, verify, write atomically, answer. On a 404 from every upstream: record a negative entry.
5. Otherwise 404.

A **compressed** variant is attempted per upstream as `name`, then `name` with the last character replaced by `_`
(`protocol.md` row 11). A `_` payload is expanded by a Rust cabinet reader (`own.cab`: the existing reader is the Python `cabread`, which has MSZIP and LZX;
it is a port or a binding, not a dependency) with the member size cap lowered to the configured size cap, and the member name is not trusted: the expanded bytes are stored under the *requested* name.

**Redirect mode versus proxy mode** (`server.mode`): in *proxy* mode symsrvkit returns the bytes with 200. In *redirect*
mode, for a hit in a local index it answers `302` with `Location` set to the configured public base URL of that index
(`own.redirect-base`), and never redirects to a file system path or to an upstream (a redirect to the upstream would
make the client contact a host the operator did not allow-list from the client's network). Redirect mode needs an
owner-chosen base URL and is off by default. `file.ptr` is not produced.

## 3. On-disk layout

Cache root `C/`:

```
C/
  000Admin/              # marker content, written only if the owner confirms the Ghidra layout (own.ghidra-layout)
  <file lower-cased>/<ID upper-cased>/<file as first requested>      # one-tier
  .tmp/                  # same file system as the above, so the rename is atomic
  .rejected/<sha256>.<reason>   # failed integrity, kept 7 days for diagnosis, never served
  .meta/<file>/<ID>.json        # source, fetched_at, sha256, size, last_access
  .negative/             # one small file per negative entry (key, expiry); see below
```

Two-tier (a first directory of the first two characters of the name, as Ghidra's symbol-server directories and
`index2.txt` imply, **[U]**) is a layout option decided by `own.ghidra-layout`; the code keeps path construction in one
function so that a change of layout is a change of one function and a migration command.

There is no database. Negative entries are one small file each under `.negative/` (expiry in the content, the file's
mtime as the sweep hint), and access times are the files' own atime-or-touched mtime recorded in `.meta/`. Eviction by
least-recently-used walks `.meta/` once per sweep, which is acceptable at the sizes in question (hundreds of thousands
of files) and avoids a SQLite dependency (`own.index-store` records the alternative). `.meta/*.json` is the recoverable
truth, and `symsrvkit cache fsck` rebuilds the rest from the tree.

## 4. Atomicity, integrity, quarantine

- Download into `.tmp/<random>`, `flush` + `File::sync_all`, verify, then `std::fs::rename` into place. Verification happens on the
  temp file, so a reader never sees a partial or unverified file at a final path.
- If the destination exists and is verified, the temp file is discarded (first writer wins; both are the same key).
- Disk and bomb limits: a free-space check before a fetch starts and a quota on `.tmp/`; for a compressed (`_`) file the
  expansion is capped by an output-size limit and an expansion-ratio limit, and expansion happens into `.tmp/` under the
  same quota; `.rejected/` has a size cap as well as the 7-day expiry. The 2 GiB cap times 4 fetches in flight bounds the
  worst case of plain files.
- Verification: size cap (default 2 GiB; the cap is checked against `Content-Length` and against bytes actually read, as a
  server may lie); MSF magic; PDBI GUID and age equal to the requested id (`protocol.md` rows 26 to 28). A file that
  passes the magic but fails the binding key moves to `.rejected/` and counts against the upstream's health.
- Age handling: the requested id's age must equal the DBI header age (the PDB information stream age when there is no
  DBI stream), because that is what the image's debug directory records; the information stream age can be ahead of it
  (measured, `sources.md`). A PDB whose PDBI age is greater than the requested age is
  recorded as a distinct reason (`age-newer`) and rejected in strict mode (default), so the policy is visible; whether to
  relax it is `own.age-policy`.
- A non-PDB file (an image, `.dbg`) has no binding key to check for the PDB case; images are verified by the PE header's
  `TimeDateStamp` and `SizeOfImage` against the id (`pe-codeview-match` is for the PDB-from-binary tool path).

## 5. Concurrency

- One process. A fixed worker pool of OS threads (default 8) serves connections; the eviction sweeper is one more thread.
- **Single flight**: a map from canonical key to a shared in-flight record (a mutex-guarded slot and a condition variable; the engine is blocking threads, not async futures). The first miss for a key starts the fetch; later requests for
  the same key await the same future, so a build farm asking for one PDB sixty times sends one upstream request. A
  failed fetch resolves every waiter with the same outcome and is removed from the map; a cancelled waiter does not
  cancel the fetch unless it was the last waiter.
- **Global limits**: at most 4 upstream fetches in flight (configurable), one token bucket per upstream, a bounded wait
  queue (beyond it, 503 with `Retry-After`; the MCP surface returns `E_RATE_LIMITED`).
- Local-index and cache lookups take no lock; the only writes are the atomic rename and the small metadata files.
- Eviction runs in the same process as a background task with the same single-flight discipline, never evicts an entry that
  has an in-flight reader (a reference count held by the response streamer), and never touches local indexes.

## 6. Cache policy

| Item | Default | Notes |
|---|---|---|
| Positive TTL | none | A key names immutable content (GUID plus age); it does not expire, only evicts. |
| Negative TTL | 1 hour, with 24 hours after three consecutive 404s from every upstream | A symbol may be published later (a build's symbols can lag its binaries), so a negative answer is a cache of "not yet", not "never". RFC 9111 §4.2.2 allows a cache its own heuristic; this is symsrvkit's. The values are `own.neg-ttl`. |
| Size cap | 20 GiB | Evict least-recently-accessed first when above the cap, down to 90 percent. |
| Age cap | none | `cache_evict older_than_days` on demand; a scheduled age cap is a row, not a default. |
| Upstream 5xx/timeouts | not negative-cached | Counted; three in a row trip a 60-second circuit breaker per upstream. |

## 7. Threat model

Assets: the operator's file system and credentials; the integrity of symbols a debugger will trust; the operator's
standing with the upstream; the model's context (prompt-injection surface).

| Threat | Vector | Defence | Row |
|---|---|---|---|
| Path traversal | `file` or `id` containing `..`, `/`, `\`, drive letters, `:` (an NTFS alternate data stream), trailing dot or space, reserved device names (`CON`, `NUL`) | Validate against a closed pattern before any path is built; build the path from validated parts; resolve and assert the result is inside the root; refuse symlinks and reparse points that leave the root | `sec.path` |
| SSRF | A model or HTTP client makes the server fetch an attacker-chosen URL, or a `.ptr` or redirect points inward (`169.254.169.254`, `127.0.0.1`, UNC) | No input names a host; upstreams are configuration; redirects are followed only to an allow-listed host on `https`, at most 3 hops; after DNS resolution the address is refused if loopback, link-local, private or multicast unless the upstream is configured as local; `.ptr` is never followed | `sec.ssrf` |
| Open proxy | Server bound to a non-loopback address | Bind loopback by default; a non-loopback bind needs an explicit flag and, for MCP over HTTP, a bearer token | `sec.loopback` |
| DNS rebinding | A web page reaches the loopback server through a rebound name | Validate `Host` and `Origin` against an allow-list on both HTTP surfaces | `sec.rebind` |
| Cache poisoning | A hostile or compromised upstream, a middlebox, or a mislabelled file | HTTPS only for upstreams; verify the binding key; quarantine mismatches; never serve unverified | `sec.poison` |
| Resource exhaustion | Huge files, slow clients, header floods, decompression bombs, millions of keys | Header and request-line caps, read timeouts, response size cap, `cabread` member size cap, bounded queues, bounded negative cache | `sec.limits` |
| Zip-slip / name confusion | A cabinet member whose name is a path | The member name is ignored; bytes are stored under the requested name | `sec.cab` |
| Prompt injection through data | A PDB path or upstream header text placed in a tool result | Data only in typed fields; no echo of upstream text into descriptions; lengths capped | `sec.inject` |
| Credential leak | NTLM or tokens sent to a pointer target; the owner's address in a request | No `.ptr` following; no credentials on upstream requests; a generic user agent; the operator's identity is never put in a header | `sec.creds` |
| Information disclosure through errors | Absolute paths in errors | Errors carry store-relative paths only (operator-configured roots excepted, `mcp.md` section 2 rule 5) | `sec.errors` |
| Terms-of-service breach | Bulk mirroring of the public server | Per-upstream rate limit, a request budget per day, no enumeration endpoint, `own.terms` gate | `own.terms` |

Out of scope: a malicious local user (the cache directory is as trustworthy as its permissions), TLS interception on
the operator's network, and the contents of a PDB being safe to parse in a debugger (symsrvkit reads only the binding key).

## 8. Configuration

A single TOML file and flags that override it. The standard library has no TOML parser, so the file is read by a small
first-party subset reader or replaced by flags only (`own.config`). Sketch:

```toml
[server]       bind = "127.0.0.1:8053"  mode = "proxy"      # or "redirect"
[store]        cache = "D:/symcache"   cache_max_bytes = 21474836480
[[index]]      name = "private"        root = "D:/build/symbols"
[[upstream]]   name = "msdl"           base = "https://msdl.microsoft.com/download/symbols"
               hosts = ["msdl.microsoft.com"]   user_agent = "symsrvkit/0.1.0"   enabled = false
[mcp]          allow_read = ["D:/build", "D:/targets"]   read_only = false
```

The `msdl` upstream is **off** unless `--upstream msdl` is passed, and only flags configure it (`--ca-bundle`,
`--redirect-host`); no TOML file is read yet. Built 2026-12-21 and different from sections 4 and 5: there is no
free-space check, eviction sweeper or worker pool (a thread per connection, up to a cap), only PDBs are fetched and no
`_` variant is expanded, and certificate revocation is not checked. The owner's existing cache
(`D:\temp\claude\s\783438191693\scratchpad\symcache`, filled by another agent) is not configured by default and is never
written to; pointing a local index at it is a read-only operation.

## 9. First run against Ghidra (owner steps, from `docs/sources.md`, Ghidra 12.0.4)

1. Start `symsrvkit serve` on loopback; it must answer `HEAD` as well as `GET`, and return 200 for `/pingme.txt`.
2. In Ghidra open a program, File, Load PDB File..., Config. Set the Symbol Storage Directory to an empty local folder.
3. Add the server `!http://127.0.0.1:<port>` (the `!` marks it trusted; otherwise it is skipped), then Load.
4. Read symsrvkit's request log: expect `HEAD /pingme.txt`, `HEAD /index2.txt` (404 is right), then `HEAD` and `GET` of
   `/<name>.pdb/<GUID><age>/<name>.pdb`, with user agent `Ghidra_HttpSymbolServer_client`.
