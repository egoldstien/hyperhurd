# The MCP interface

symsrvkit speaks the Model Context Protocol so that a model or a reverse-engineering tool can ask "which PDB belongs to this
binary, and do we have it" without being given a URL to fetch. This is the part of the project the owner asked to be
designed first; the HTTP symbol server is the other front end over the same core.

**Source status.** `primarysource` serves no MCP specification (collections list, 2026-12-20). Everything below about the
protocol itself (JSON-RPC 2.0, the method names, newline-delimited stdio framing, tool annotations, `structuredContent`)
is `unconfirmed (from memory)`; the revision of the specification to target is owner question `own.mcp-rev`; the JSON codec is first-party (`own.json`), since the Rust crates take no third-party
dependency. The tool
design is symsrvkit's own and does not depend on those details beyond: a tool has a name, a description, an input JSON
Schema and an optional output schema; a tool failure is a successful JSON-RPC response whose result has `isError: true`.

## 1. Transports

| Transport | Default | Notes |
|---|---|---|
| stdio | yes | `symsrvkit mcp` reads JSON-RPC messages on stdin and writes only protocol messages on stdout; logs go to stderr. A stray `println!` corrupts the session, so the MCP crate never uses the print macros and a lint (`clippy::print_stdout`) denies them there. |
| streamable HTTP | no | `symsrvkit mcp --http 127.0.0.1:PORT`. A bearer token is **always** required (other local users and non-browser clients can reach a loopback port); loopback only unless `--bind-nonloopback` is also given. Validates the `Origin` header against an allow-list, rejects a request with a mismatched `Host` (DNS-rebinding defence), and rejects a browser-style request with no `Origin`. The same listener never also serves the symbol store: the store is a different port. |

The server holds no per-session state that matters (the cache is the state), so stdio and HTTP share one dispatcher.

## 2. Design rules

1. **No tool takes a URL.** The model chooses *what* (a file name and an id, or a binary on an allowed path); the
   configuration chooses *where*. This removes the SSRF class from the model's reach.
2. **No tool takes an arbitrary filesystem path.** Paths are resolved against the allow-read roots (`--allow-read`), after
   symlink resolution; a path outside every root is `E_PATH_DENIED`. A tool that needs a binary the server cannot read
   accepts `data_base64` instead (at most 8 MiB decoded, canonical base64 only, no whitespace; the PE headers and debug
   directory are normally in the first few KiB). Path checks are made on the opened handle, not on the string: see
   section 7.
3. **Reads are free, network and writes are explicit.** `symbol_lookup`, `pdb_info`, `pe_debug_info`, `cache_stats`,
   `local_index_list` and `client_config` never touch the network and never write; `upstream_status` does not either unless `probe: true`, which sends one request to each enabled upstream's allow-listed host and writes nothing. `fetch_symbols` and
   `find_pdb_for_binary` (with `fetch: true`) may contact an allow-listed upstream and write the cache. `cache_evict`,
   `local_index_add` and `local_index_remove` mutate state and default to `dry_run: true`.
4. **Every answer carries provenance**: where it came from (`local`, `cache`, `upstream`, `negative-cache`), which checks
   passed, the size and the sha256. A tool never says "found" without saying how it knows.
5. **Bounded output.** No tool returns file content; they return metadata and a store-relative path. No tool returns an absolute path derived from input or from file contents; the only absolute paths returned are operator-configured roots (`client_config.store_root`, `local_index_list.root`), returned as configured. A result list is
   capped (default 200) and says when it truncated.
6. **Stable, machine-readable errors** in `structuredContent.error.code`; the text content is the same message for a
   human.
7. **Text is data.** Every string that originates outside the server's own code (a PDB path from a binary, an upstream
   error, a file name from an index) has a `maxLength`, is stripped of control characters and Unicode bidirectional
   controls before it is placed in a result, and appears in the text content only inside a quoted, labelled field (never
   as a bare sentence). The model is told, in the server's `instructions`, that such fields are untrusted.

Tool annotations: `symbol_lookup`, `pdb_info`, `pe_debug_info`, `cache_stats`, `local_index_list`, `upstream_status`,
`client_config` are `readOnlyHint: true`; `fetch_symbols` and `find_pdb_for_binary` are `readOnlyHint: false`,
`openWorldHint: true`, `idempotentHint: true`; `cache_evict` and `local_index_remove` are `destructiveHint: true`. Hints
are advisory to the client and are not a security control; the server enforces the rules above itself.

## 3. Shared definitions

Schemas are JSON Schema draft 2020-12 (`"$schema": "https://json-schema.org/draft/2020-12/schema"` is added to each
served schema). `#/$defs/...` resolves against the root of the schema it appears in, so **the server inlines this `$defs`
object into every `inputSchema` and `outputSchema` that refers to it** when it serves `tools/list`; the blocks below show
the shared object once and the tools without the copy. Every `inputSchema` root is `"type": "object"`.

```json
{
  "$defs": {
    "fileName": {
      "type": "string", "minLength": 1, "maxLength": 255,
      "pattern": "^(?!\\.)(?!.*[. ]$)(?!(?i:con|prn|aux|nul|com[1-9]|lpt[1-9])(\\.|$))[A-Za-z0-9._+@#,() -]+$",
      "description": "A bare file name. No separators, no colon, no leading dot (so no '..'), no trailing dot or space, no Windows device names. The pattern is documentation: the code makes the same checks by hand (a hand-written Rust matcher has no lookahead) and also compares names case-insensitively and NFC-normalised."
    },
    "symbolId": {
      "type": "string", "minLength": 9, "maxLength": 40,
      "pattern": "^[0-9A-Fa-f]{9,40}$",
      "description": "PDB id: 32 hex GUID digits then the age in hex. PE id: 8 hex TimeDateStamp digits then SizeOfImage in hex. Case-insensitive; returned canonicalised."
    },
    "idKind": { "enum": ["pdb", "pe", "auto"], "default": "auto" },
    "binaryRef": {
      "type": "object", "additionalProperties": false,
      "properties": {
        "path": { "type": "string", "maxLength": 4096, "description": "A path under an --allow-read root." },
        "data_base64": { "type": "string", "maxLength": 11200000, "description": "The binary, or its first part; at most 8 MiB decoded." }
      },
      "oneOf": [ { "required": ["path"] }, { "required": ["data_base64"] } ]
    },
    "provenance": {
      "type": "object",
      "required": ["source", "verified", "checks"],
      "properties": {
        "source": { "enum": ["local", "cache", "upstream", "negative-cache", "none"] },
        "index": { "type": "string", "description": "The local index root that held it, when source is local." },
        "upstream": { "type": "string", "description": "The configured upstream name, never a URL taken from input." },
        "verified": { "type": "boolean" },
        "checks": { "type": "array", "items": { "enum": ["msf-magic", "binding-key-match", "pe-codeview-match", "size-cap", "cab-expanded"] } },
        "fetched_at": { "type": "string", "format": "date-time" },
        "negative_until": { "type": "string", "format": "date-time" }
      }
    },
    "symbolRecord": {
      "type": "object",
      "required": ["file", "id", "found", "provenance"],
      "properties": {
        "file": { "$ref": "#/$defs/fileName" },
        "id": { "$ref": "#/$defs/symbolId" },
        "found": { "type": "boolean" },
        "relpath": { "type": "string", "description": "Path relative to the store root; never absolute." },
        "size": { "type": "integer", "minimum": 0 },
        "sha256": { "type": "string", "pattern": "^[0-9a-f]{64}$" },
        "provenance": { "$ref": "#/$defs/provenance" }
      }
    },
    "error": {
      "type": "object", "required": ["code", "message"],
      "properties": {
        "code": { "enum": ["E_BAD_ARGUMENT", "E_PATH_DENIED", "E_NOT_FOUND", "E_UPSTREAM_DENIED", "E_UPSTREAM_FAILED", "E_TOO_LARGE", "E_RATE_LIMITED", "E_INTEGRITY", "E_NOT_A_PE", "E_NOT_A_PDB", "E_DISABLED"] },
        "message": { "type": "string" },
        "retry_after_s": { "type": "integer" }
      }
    }
  }
}
```

## 4. Tools

### `symbol_lookup` (read-only, offline)

Is this file in the local indexes or the cache? Never fetches.

```json
{ "name": "symbol_lookup",
  "description": "Look up a symbol file by name and id in the local indexes and the cache. Does not contact any upstream.",
  "inputSchema": { "type": "object", "additionalProperties": false, "required": ["file", "id"],
    "properties": { "file": {"$ref": "#/$defs/fileName"}, "id": {"$ref": "#/$defs/symbolId"}, "kind": {"$ref": "#/$defs/idKind"} } },
  "outputSchema": { "$ref": "#/$defs/symbolRecord" } }
```

### `pe_debug_info` (read-only, offline)

Parses a PE image's debug directory and returns the CodeView binding and the symbol-server ids of the image.

```json
{ "name": "pe_debug_info",
  "description": "Read a PE image's headers and debug directory: PDB name, GUID, age, TimeDateStamp, SizeOfImage and the two symbol-server ids.",
  "inputSchema": { "type": "object", "additionalProperties": false, "required": ["binary"], "properties": { "binary": { "$ref": "#/$defs/binaryRef" } } },
  "outputSchema": { "type": "object", "required": ["pe_id", "machine", "debug_entries"],
    "properties": {
      "machine": { "type": "string" },
      "pe_id": { "$ref": "#/$defs/symbolId" },
      "time_date_stamp": { "type": "integer" }, "size_of_image": { "type": "integer" },
      "reproducible": { "type": "boolean", "description": "A debug entry of type 16 is present; the stamp is a hash, not a time." },
      "codeview": { "type": ["object", "null"],
        "properties": { "format": {"const": "RSDS"}, "pdb_name": {"type": "string", "maxLength": 260}, "pdb_file": {"$ref": "#/$defs/fileName"},
                        "guid": {"type": "string"}, "age": {"type": "integer"}, "pdb_id": {"$ref": "#/$defs/symbolId"} } },
      "debug_entries": { "type": "array", "items": { "type": "object", "properties": { "type": {"type": "integer"}, "size": {"type": "integer"} } } },
      "warnings": { "type": "array", "maxItems": 32, "items": {"type": "string", "maxLength": 200} } } } }
```

`pdb_file` is the final path component of the recorded PDB path, validated against `fileName`; the full recorded path is
returned as `pdb_name` for display only and is never used to open anything (it routinely contains the build machine's
paths).

### `pdb_info` (read-only, offline)

```json
{ "name": "pdb_info",
  "description": "Read a PDB's MSF header and PDB information stream: version, GUID, age, size. By store reference or by binary content.",
  "inputSchema": { "type": "object", "additionalProperties": false,
    "properties": { "file": {"$ref": "#/$defs/fileName"}, "id": {"$ref": "#/$defs/symbolId"},
                    "data_base64": {"type": "string", "maxLength": 11200000} },
    "oneOf": [ {"required": ["file", "id"]}, {"required": ["data_base64"]} ] },
  "outputSchema": { "type": "object", "required": ["msf"],
    "properties": { "msf": {"enum": ["big", "small", "invalid"]}, "page_size": {"type": "integer"}, "num_streams": {"type": "integer"},
                    "pdb_version": {"type": "integer"}, "guid": {"type": "string"}, "age": {"type": "integer"}, "pdb_id": {"$ref": "#/$defs/symbolId"},
                    "matches_requested": {"type": "boolean"} } } }
```

`pdb_info` reads a path-less store reference or uploaded bytes only. It deliberately has no `path` input: the
binary-on-disk entry point is `find_pdb_for_binary`.

### `find_pdb_for_binary`

The one tool most agents need: parse the binary, derive the PDB key, resolve it through the lookup order.

```json
{ "name": "find_pdb_for_binary",
  "description": "Parse a PE image's CodeView entry and resolve its PDB through the local indexes, the cache and, if fetch is true, the allow-listed upstreams.",
  "inputSchema": { "type": "object", "additionalProperties": false, "required": ["binary"],
    "properties": { "binary": {"$ref": "#/$defs/binaryRef"}, "fetch": {"type": "boolean", "default": true},
                    "also_image": {"type": "boolean", "default": false, "description": "Also resolve the image itself by pe_id (needs the image on an upstream)."} } },
  "outputSchema": { "type": "object", "required": ["pdb"],
    "properties": { "pdb": {"$ref": "#/$defs/symbolRecord"}, "image": {"$ref": "#/$defs/symbolRecord"}, "pe": {"type": "object"} } } }
```

### `fetch_symbols`

```json
{ "name": "fetch_symbols",
  "description": "Ensure symbol files are in the cache, fetching from allow-listed upstreams. Items are file name and id, or binaries to derive them from.",
  "inputSchema": { "type": "object", "additionalProperties": false,
    "properties": {
      "items": { "type": "array", "maxItems": 64, "items": { "type": "object", "additionalProperties": false, "required": ["file", "id"],
          "properties": {"file": {"$ref": "#/$defs/fileName"}, "id": {"$ref": "#/$defs/symbolId"}} } },
      "binaries": { "type": "array", "maxItems": 8, "items": {"$ref": "#/$defs/binaryRef"} },
      "refresh": { "type": "boolean", "default": false },
      "upstream": { "type": "string", "description": "A configured upstream name; default: all, in order." } },
    "anyOf": [ {"required": ["items"]}, {"required": ["binaries"]} ] },
  "outputSchema": { "type": "object", "required": ["results"],
    "properties": { "results": {"type": "array", "items": {"$ref": "#/$defs/symbolRecord"}}, "budget": {"type": "object", "properties": {"requested": {"type": "integer"}, "network": {"type": "integer"}, "bytes": {"type": "integer"}}} } } }
```

The whole request is capped at 16 MiB before it is parsed (so `binaries` of 8 MiB each cannot add up past that), `data_base64` is decoded into a bounded buffer, and the call has one wall-clock deadline and one byte budget (config; defaults 120 s, 512 MiB). `refresh: true` re-verifies a cached entry and clears a negative or rejected entry for that key before fetching; it is still bound by the rate limit. An item that would
exceed the budget returns `E_TOO_LARGE` for that item and the rest continue.

### `cache_stats`, `cache_evict`

```json
{ "name": "cache_stats", "description": "Entry count, bytes, hit and miss counters, negative-cache size, rejected-file count.",
  "inputSchema": {"type": "object", "additionalProperties": false, "properties": {}},
  "outputSchema": {"type": "object", "properties": {"entries": {"type":"integer"}, "bytes": {"type":"integer"}, "max_bytes": {"type":"integer"},
    "hits": {"type":"integer"}, "misses": {"type":"integer"}, "negative_entries": {"type":"integer"}, "rejected": {"type":"integer"}, "oldest": {"type":"string","format":"date-time"}}} }
```

```json
{ "name": "cache_evict", "description": "Evict cache entries by age or to a size. Dry run by default.",
  "inputSchema": {"type": "object", "additionalProperties": false,
    "properties": {"max_bytes": {"type":"integer","minimum":1}, "older_than_days": {"type":"integer","minimum":1},
                   "clear_negative": {"type":"boolean","default":false}, "clear_rejected": {"type":"boolean","default":false},
                   "dry_run": {"type":"boolean","default":true}},
    "anyOf": [{"required":["max_bytes"]},{"required":["older_than_days"]},{"required":["clear_negative"],"properties":{"clear_negative":{"const":true}}},{"required":["clear_rejected"],"properties":{"clear_rejected":{"const":true}}}]},
  "outputSchema": {"type":"object","properties":{"dry_run":{"type":"boolean"},"would_remove":{"type":"integer"},"removed":{"type":"integer"},"bytes_freed":{"type":"integer"}}} }
```

`cache_evict` never touches a local index; it only deletes inside the cache root. Emptying the cache entirely is a CLI action, not a tool call (`max_bytes` has a minimum of 1).

### `local_index_add`, `local_index_list`, `local_index_remove`

```json
{ "name": "local_index_add",
  "description": "Index a directory of PDBs (and optionally images) under an allowed root by reading each file's binding key. Does not copy files.",
  "inputSchema": {"type":"object","additionalProperties":false,"required":["dir"],
    "properties": {"dir": {"type":"string","maxLength":4096}, "name": {"type":"string","pattern":"^[a-z0-9][a-z0-9-]{0,31}$"},
                   "recursive": {"type":"boolean","default":true}, "max_files": {"type":"integer","default":200000,"maximum":2000000},
                   "dry_run": {"type":"boolean","default":true}}},
  "outputSchema": {"type":"object","properties":{"name":{"type":"string"},"scanned":{"type":"integer"},"indexed":{"type":"integer"},"skipped":{"type":"integer"},"errors":{"type":"array","maxItems":100,"items":{"type":"string","maxLength":200}}}} }
```

```json
{ "name": "local_index_list", "description": "Configured local indexes with entry counts and last scan time.",
  "inputSchema": {"type":"object","additionalProperties":false,"properties":{}},
  "outputSchema": {"type":"object","properties":{"indexes":{"type":"array","items":{"type":"object","properties":{"name":{"type":"string"},"root":{"type":"string"},"entries":{"type":"integer"},"scanned_at":{"type":"string","format":"date-time"}}}}}} }
```

```json
{ "name": "local_index_remove", "description": "Forget a local index (never deletes files). Dry run by default.",
  "inputSchema": {"type":"object","additionalProperties":false,"required":["name"],"properties":{"name":{"type":"string"},"dry_run":{"type":"boolean","default":true}}} }
```

`errors` entries are relative to the indexed root. An index maps `(lower-cased file, canonical id)` to a path inside the indexed root. Symlinks and junctions are not
followed out of the root; a file whose binding key cannot be read is skipped and counted, not indexed under a guess.

### `upstream_status` (read-only; network only with `probe`)

```json
{ "name": "upstream_status",
  "description": "The configured upstreams: name, allowed host, enabled, last success and failure, counters. With probe, one cheap request each.",
  "inputSchema": {"type":"object","additionalProperties":false,"properties":{"probe":{"type":"boolean","default":false}}},
  "outputSchema": {"type":"object","properties":{"upstreams":{"type":"array","items":{"type":"object",
    "properties":{"name":{"type":"string"},"host":{"type":"string"},"enabled":{"type":"boolean"},"user_agent":{"type":"string"},
                  "last_ok":{"type":"string","format":"date-time"},"last_error":{"type":"string","maxLength":200},"requests":{"type":"integer"},"negative_cached":{"type":"integer"}}}}}} }
```

### `client_config` (read-only, offline)

The "Ghidra helper": emits what a client needs to use this server or the cache directory.

```json
{ "name": "client_config",
  "description": "Produce client configuration: a WinDbg _NT_SYMBOL_PATH, or the layout and steps for adding the cache as a Ghidra symbol server directory.",
  "inputSchema": {"type":"object","additionalProperties":false,"required":["client"],
    "properties":{"client":{"enum":["windbg","ghidra","generic-http"]},"local_cache":{"type":"string","description":"The client's own cache directory, for windbg."}}},
  "outputSchema": {"type":"object","required":["client","text"],
    "properties":{"client":{"type":"string"},"text":{"type":"string"},"symbol_path":{"type":"string"},"store_root":{"type":"string"},
                  "layout":{"enum":["one-tier","two-tier"]},"notes":{"type":"array","items":{"type":"string"}},"unconfirmed":{"type":"array","items":{"type":"string"}}}} }
```

The `unconfirmed` array lists every statement in the answer that rests on `docs/protocol.md` rows tagged `[U]`, so that
an agent relaying the instructions can relay the doubt with them.

## 5. Resources

| URI | MIME | Content |
|---|---|---|
| `symsrvkit://cache/stats` | `application/json` | the `cache_stats` result |
| `symsrvkit://indexes` | `application/json` | the `local_index_list` result |
| `symsrvkit://upstreams` | `application/json` | the `upstream_status` result without a probe |
| `symsrvkit://symbol/{file}/{id}` | `application/json` | a `symbolRecord` for one key (template), offline; never the file bytes. `{file}` and `{id}` are URI-decoded once, then validated against `fileName` and `symbolId`; a decoded slash, backslash or NUL is `E_BAD_ARGUMENT` |
| `symsrvkit://docs/protocol` | `text/markdown` | this project's `docs/protocol.md` |

No resource returns a symbol file. A PDB is tens to hundreds of MiB, and an agent that needs a symbol *value* should be
given a tool that reads PDB streams, which is out of scope here (`Non-goals`).

## 6. Prompts

| Name | Arguments | Purpose |
|---|---|---|
| `resolve_symbols_for_binary` | `path` (checked against the allow-read roots; shown in the prompt only as a JSON-quoted string) | A short procedure: `pe_debug_info`, then `find_pdb_for_binary`, then report provenance and any `E_INTEGRITY`. |
| `setup_ghidra_symbols` | none | Calls `client_config` for `ghidra` and walks the user through it, repeating the `unconfirmed` list. |
| `explain_cache_state` | none | `cache_stats` and `upstream_status`, summarised, with eviction suggestions as a dry run. |

## 7. Security rules specific to this interface

- The server never forwards a model-supplied string into a URL, a command line, or a path outside a root.
- A path is checked on the opened handle. Before any resolution the server refuses `\\?\`, `\\.\`, UNC (`\\server\share`, which would trigger SMB authentication), alternate-data-stream (`name:stream`) and 8.3 short-name forms; it opens with no-follow semantics, takes the final path from the handle (`GetFinalPathNameByHandle` on Windows), requires it inside a root, and reads from that same handle. Reparse points and hard links are refused. An index entry is re-verified on first use by opening the file and re-checking its binding key; size and mtime alone are not trusted.
- Tool results quote file names from PDB paths and upstream responses; those are data. The server marks them as such
  (they are only ever in typed fields, never in `description` text) so that an instruction planted in a PDB path is not
  presented as server prose.
- A per-session and a global token bucket bound `fetch_symbols` (default 30 network fetches a minute, 4 in flight).
  A refused call returns `E_RATE_LIMITED` with `retry_after_s`.
- Mutating tools can be disabled wholesale with `--read-only-mcp`; they then return `E_DISABLED`.
- Nothing is logged that a caller supplied other than the (validated) file name, the id and the outcome; `data_base64` is never logged. Any string from an HTTP request line, `Host`, `Origin` or `User-Agent` is logged escaped (control characters and non-ASCII as `\xNN`) and truncated to 200 bytes.

## 8. Implementation state (2026-12-20)

`crates/symsrvkit-mcp` implements sections 2 to 6 over stdio. Its entry point is `symsrvkit_mcp::serve(config, input, output)`;
`symsrvkit mcp` calls it.

**Unconfirmed.** `primarysource` serves no MCP specification and no JSON-RPC specification (no `mcpspec` tools, and
`primarysource collections` lists neither). All of the following is from memory, targeting revision 2025-06-18 as a
proposal until `own.mcp-rev` is answered: newline-delimited framing; `initialize`, `notifications/initialized`, `ping`,
`tools/*`, `resources/*`, `prompts/*` and their parameter and result members; the capability object; error numbers
-32700, -32600, -32601, -32602 and -32002; `structuredContent`, `isError`, `instructions` and the annotations; that an
output schema does not apply to an error result (the `pdb_info`-style schemas do not describe `error`); and that batches
are not accepted. The server always answers its one revision and refuses `tools`, `resources` and `prompts` requests
before `initialize`.

**Where the build differs from the text above.**

- `find_pdb_for_binary` (with `fetch`) and `fetch_symbols` ask an upstream only when `symsrvkit mcp --upstream msdl`
  enabled one and the server is not read-only; otherwise they say `upstream_disabled`. A call has 120 s and 512 MiB; a
  record the upstream did not deliver carries `error` (`E_UPSTREAM_FAILED`, `E_RATE_LIMITED` with `retry_after_s`,
  `E_TOO_LARGE`, `E_INTEGRITY`). There is no daily request budget. `upstream_status` with `probe` sends nothing.
- Added result members: `dry_run` on the two index mutations, `truncated` on `local_index_list`, `errors` and
  `upstream_disabled` on `fetch_symbols`.
- Indexes added by `local_index_add` last as long as the process. Start-up indexes come from the configuration and need
  not be under an allow-read root.
- A tool path must be absolute. Hit and miss counters are those of the session. `symbol_lookup` hashes a local-index hit
  on each call, since an index records no hash.
- Path rule of section 7, not met in full (`mcp.paths`): the final path is resolved again from the path while the handle
  is held, not taken from the handle (Linux also reads `/proc/self/fd`), and `std` cannot count hard links on Windows
  without `unsafe`, so a hard link under a root is followed there. On Unix a file with more than one link is refused, but
  no test covers it yet. An index entry reached through a hard link is not refused on any system.
