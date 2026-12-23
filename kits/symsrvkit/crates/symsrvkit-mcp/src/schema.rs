//! The tool definitions of `docs/mcp.md` sections 3 and 4, with `$defs` inlined where a schema refers to them.

use jsoncore::{Options, Value};

use crate::text::{obj, push, s};

const DIALECT: &str = "https://json-schema.org/draft/2020-12/schema";

const DEFS: &str = r##"{
"fileName": {"type":"string","minLength":1,"maxLength":255,
 "pattern":"^(?!\\.)(?!.*[. ]$)(?!(?i:con|prn|aux|nul|com[1-9]|lpt[1-9])(\\.|$))[A-Za-z0-9._+@#,() -]+$",
 "description":"A bare file name. No separators, no colon, no leading dot, no trailing dot or space, no Windows device names."},
"symbolId": {"type":"string","minLength":9,"maxLength":40,"pattern":"^[0-9A-Fa-f]{9,40}$",
 "description":"PDB id: 32 hex GUID digits then the age in hex. PE id: 8 hex TimeDateStamp digits then SizeOfImage in hex. Case-insensitive; returned canonicalised."},
"idKind": {"enum":["pdb","pe","auto"],"default":"auto"},
"binaryRef": {"type":"object","additionalProperties":false,
 "properties":{"path":{"type":"string","maxLength":4096,"description":"An absolute path under an allow-read root."},
  "data_base64":{"type":"string","maxLength":11200000,"description":"The binary, or its first part; at most 8 MiB decoded."}},
 "oneOf":[{"required":["path"]},{"required":["data_base64"]}]},
"provenance": {"type":"object","required":["source","verified","checks"],"properties":{
 "source":{"enum":["local","cache","upstream","negative-cache","none"]},
 "index":{"type":"string"},"upstream":{"type":"string"},"verified":{"type":"boolean"},
 "checks":{"type":"array","items":{"enum":["msf-magic","binding-key-match","pe-codeview-match","size-cap","cab-expanded"]}},
 "fetched_at":{"type":"string","format":"date-time"},"negative_until":{"type":"string","format":"date-time"}}},
"symbolRecord": {"type":"object","required":["file","id","found","provenance"],"properties":{
 "file":{"$ref":"#/$defs/fileName"},"id":{"$ref":"#/$defs/symbolId"},"found":{"type":"boolean"},
 "relpath":{"type":"string","description":"Path relative to the store root; never absolute."},
 "size":{"type":"integer","minimum":0},"sha256":{"type":"string","pattern":"^[0-9a-f]{64}$"},
 "provenance":{"$ref":"#/$defs/provenance"},"error":{"$ref":"#/$defs/error"}}},
"error": {"type":"object","required":["code","message"],"properties":{
 "code":{"enum":["E_BAD_ARGUMENT","E_PATH_DENIED","E_NOT_FOUND","E_UPSTREAM_DENIED","E_UPSTREAM_FAILED","E_TOO_LARGE","E_RATE_LIMITED","E_INTEGRITY","E_NOT_A_PE","E_NOT_A_PDB","E_DISABLED"]},
 "message":{"type":"string"},"retry_after_s":{"type":"integer"}}}
}"##;

#[derive(Clone, Copy)]
enum Kind {
    Read,
    Fetch,
    Destructive,
    Add,
}

/// `(name, kind, description, input schema, output schema)`.
const TOOLS: &[(&str, Kind, &str, &str, &str)] = &[
    (
        "symbol_lookup",
        Kind::Read,
        "Look up a symbol file by name and id in the local indexes and the cache. Does not contact any upstream.",
        r##"{"type":"object","additionalProperties":false,"required":["file","id"],
"properties":{"file":{"$ref":"#/$defs/fileName"},"id":{"$ref":"#/$defs/symbolId"},"kind":{"$ref":"#/$defs/idKind"}}}"##,
        r##"{"$ref":"#/$defs/symbolRecord"}"##,
    ),
    (
        "pe_debug_info",
        Kind::Read,
        "Read a PE image's headers and debug directory: PDB name, GUID, age, TimeDateStamp, SizeOfImage and the two symbol-server ids.",
        r##"{"type":"object","additionalProperties":false,"required":["binary"],"properties":{"binary":{"$ref":"#/$defs/binaryRef"}}}"##,
        r##"{"type":"object","required":["pe_id","machine","debug_entries"],"properties":{
"machine":{"type":"string"},"pe_id":{"$ref":"#/$defs/symbolId"},
"time_date_stamp":{"type":"integer"},"size_of_image":{"type":"integer"},
"reproducible":{"type":"boolean","description":"A debug entry of type 16 is present; the stamp is a hash, not a time."},
"codeview":{"type":["object","null"],"properties":{"format":{"const":"RSDS"},"pdb_name":{"type":"string","maxLength":260},"pdb_file":{"$ref":"#/$defs/fileName"},"guid":{"type":"string"},"age":{"type":"integer"},"pdb_id":{"$ref":"#/$defs/symbolId"}}},
"debug_entries":{"type":"array","items":{"type":"object","properties":{"type":{"type":"integer"},"size":{"type":"integer"}}}},
"warnings":{"type":"array","maxItems":32,"items":{"type":"string","maxLength":200}}}}"##,
    ),
    (
        "pdb_info",
        Kind::Read,
        "Read a PDB's MSF header and PDB information stream: version, GUID, age, size. By store reference or by binary content.",
        r##"{"type":"object","additionalProperties":false,
"properties":{"file":{"$ref":"#/$defs/fileName"},"id":{"$ref":"#/$defs/symbolId"},"data_base64":{"type":"string","maxLength":11200000}},
"oneOf":[{"required":["file","id"]},{"required":["data_base64"]}]}"##,
        r##"{"type":"object","required":["msf"],"properties":{"msf":{"enum":["big","small","invalid"]},"page_size":{"type":"integer"},"num_streams":{"type":"integer"},
"pdb_version":{"type":"integer"},"guid":{"type":"string"},"age":{"type":"integer"},"pdb_id":{"$ref":"#/$defs/symbolId"},"matches_requested":{"type":"boolean"}}}"##,
    ),
    (
        "find_pdb_for_binary",
        Kind::Fetch,
        "Parse a PE image's CodeView entry and resolve its PDB through the local indexes, the cache and, if fetch is true and the operator enabled one, the upstream.",
        r##"{"type":"object","additionalProperties":false,"required":["binary"],
"properties":{"binary":{"$ref":"#/$defs/binaryRef"},"fetch":{"type":"boolean","default":true},
"also_image":{"type":"boolean","default":false,"description":"Also resolve the image itself by pe_id."}}}"##,
        r##"{"type":"object","required":["pdb"],"properties":{"pdb":{"$ref":"#/$defs/symbolRecord"},"image":{"$ref":"#/$defs/symbolRecord"},"pe":{"type":"object"},"upstream_disabled":{"type":"boolean"}}}"##,
    ),
    (
        "fetch_symbols",
        Kind::Fetch,
        "Ensure symbol files are held locally or in the cache, downloading PDBs from the upstream the operator enabled, if any. Items are file name and id, or binaries to derive them from.",
        r##"{"type":"object","additionalProperties":false,"properties":{
"items":{"type":"array","maxItems":64,"items":{"type":"object","additionalProperties":false,"required":["file","id"],"properties":{"file":{"$ref":"#/$defs/fileName"},"id":{"$ref":"#/$defs/symbolId"}}}},
"binaries":{"type":"array","maxItems":8,"items":{"$ref":"#/$defs/binaryRef"}},
"refresh":{"type":"boolean","default":false},
"upstream":{"type":"string","description":"A configured upstream name; default: all, in order."}},
"anyOf":[{"required":["items"]},{"required":["binaries"]}]}"##,
        r##"{"type":"object","required":["results"],"properties":{"results":{"type":"array","items":{"$ref":"#/$defs/symbolRecord"}},
"errors":{"type":"array","items":{"type":"object","properties":{"binary":{"type":"integer"},"error":{"$ref":"#/$defs/error"}}}},
"upstream_disabled":{"type":"boolean"},
"budget":{"type":"object","properties":{"requested":{"type":"integer"},"network":{"type":"integer"},"bytes":{"type":"integer"}}}}}"##,
    ),
    (
        "cache_stats",
        Kind::Read,
        "Entry count, bytes, hit and miss counters of this session, negative-cache size, rejected-file count.",
        r#"{"type":"object","additionalProperties":false,"properties":{}}"#,
        r#"{"type":"object","properties":{"entries":{"type":"integer"},"bytes":{"type":"integer"},"max_bytes":{"type":"integer"},
"hits":{"type":"integer"},"misses":{"type":"integer"},"negative_entries":{"type":"integer"},"rejected":{"type":"integer"},"oldest":{"type":"string","format":"date-time"}}}"#,
    ),
    (
        "cache_evict",
        Kind::Destructive,
        "Evict cache entries by age or to a size. Dry run by default.",
        r#"{"type":"object","additionalProperties":false,
"properties":{"max_bytes":{"type":"integer","minimum":1},"older_than_days":{"type":"integer","minimum":1},
"clear_negative":{"type":"boolean","default":false},"clear_rejected":{"type":"boolean","default":false},"dry_run":{"type":"boolean","default":true}},
"anyOf":[{"required":["max_bytes"]},{"required":["older_than_days"]},{"required":["clear_negative"],"properties":{"clear_negative":{"const":true}}},{"required":["clear_rejected"],"properties":{"clear_rejected":{"const":true}}}]}"#,
        r#"{"type":"object","properties":{"dry_run":{"type":"boolean"},"would_remove":{"type":"integer"},"removed":{"type":"integer"},"bytes_freed":{"type":"integer"}}}"#,
    ),
    (
        "local_index_add",
        Kind::Add,
        "Index a directory of PDBs under an allowed root by reading each file's binding key. Does not copy files. Dry run by default; the index lasts as long as the server.",
        r#"{"type":"object","additionalProperties":false,"required":["dir"],
"properties":{"dir":{"type":"string","maxLength":4096},"name":{"type":"string","pattern":"^[a-z0-9][a-z0-9-]{0,31}$"},
"recursive":{"type":"boolean","default":true},"max_files":{"type":"integer","default":200000,"maximum":2000000},"dry_run":{"type":"boolean","default":true}}}"#,
        r#"{"type":"object","properties":{"name":{"type":"string"},"dry_run":{"type":"boolean"},"scanned":{"type":"integer"},"indexed":{"type":"integer"},"skipped":{"type":"integer"},"errors":{"type":"array","maxItems":100,"items":{"type":"string","maxLength":200}}}}"#,
    ),
    (
        "local_index_list",
        Kind::Read,
        "Configured local indexes with entry counts and last scan time.",
        r#"{"type":"object","additionalProperties":false,"properties":{}}"#,
        r#"{"type":"object","properties":{"truncated":{"type":"boolean"},"indexes":{"type":"array","items":{"type":"object","properties":{"name":{"type":"string"},"root":{"type":"string"},"entries":{"type":"integer"},"scanned_at":{"type":"string","format":"date-time"}}}}}}"#,
    ),
    (
        "local_index_remove",
        Kind::Destructive,
        "Forget a local index (never deletes files). Dry run by default.",
        r#"{"type":"object","additionalProperties":false,"required":["name"],"properties":{"name":{"type":"string"},"dry_run":{"type":"boolean","default":true}}}"#,
        r#"{"type":"object","properties":{"name":{"type":"string"},"dry_run":{"type":"boolean"},"removed":{"type":"boolean"}}}"#,
    ),
    (
        "upstream_status",
        Kind::Read,
        "The configured upstreams: name, allowed host, enabled, requests sent. A probe sends nothing.",
        r#"{"type":"object","additionalProperties":false,"properties":{"probe":{"type":"boolean","default":false}}}"#,
        r#"{"type":"object","properties":{"upstream_disabled":{"type":"boolean"},"upstreams":{"type":"array","items":{"type":"object",
"properties":{"name":{"type":"string"},"host":{"type":"string"},"enabled":{"type":"boolean"},"user_agent":{"type":"string"},
"last_ok":{"type":"string","format":"date-time"},"last_error":{"type":"string","maxLength":200},"requests":{"type":"integer"},"negative_cached":{"type":"integer"}}}}}}"#,
    ),
    (
        "client_config",
        Kind::Read,
        "Produce client configuration: a WinDbg _NT_SYMBOL_PATH, or the layout and steps for adding the cache as a Ghidra symbol server directory.",
        r#"{"type":"object","additionalProperties":false,"required":["client"],
"properties":{"client":{"enum":["windbg","ghidra","generic-http"]},"local_cache":{"type":"string","description":"The client's own cache directory, for windbg."}}}"#,
        r#"{"type":"object","required":["client","text"],"properties":{"client":{"type":"string"},"text":{"type":"string"},"symbol_path":{"type":"string"},"store_root":{"type":"string"},
"layout":{"enum":["one-tier","two-tier"]},"notes":{"type":"array","items":{"type":"string"}},"unconfirmed":{"type":"array","items":{"type":"string"}}}}"#,
    ),
];

/// The schema texts are constants of this crate; a typo would give `null`, which the tests reject.
fn parse(text: &str) -> Value {
    jsoncore::parse(text.as_bytes(), &Options::default()).unwrap_or(Value::Null)
}

fn refers(value: &Value) -> bool {
    match value {
        Value::Object(m) => m.iter().any(|(k, v)| k == "$ref" || refers(v)),
        Value::Array(a) => a.iter().any(refers),
        _ => false,
    }
}

fn served(text: &str) -> Value {
    let mut schema = parse(text);
    let needs_defs = refers(&schema);
    push(&mut schema, "$schema", s(DIALECT));
    if needs_defs {
        push(&mut schema, "$defs", parse(DEFS));
    }
    schema
}

/// The argument names a tool accepts; `None` for no such tool.
pub(crate) fn arguments(tool: &str) -> Option<Vec<String>> {
    let (.., input, _) = TOOLS.iter().find(|t| t.0 == tool)?;
    let schema = parse(input);
    let properties = schema.get("properties").and_then(Value::as_object)?;
    Some(properties.iter().map(|(k, _)| k.clone()).collect())
}

fn annotations(kind: Kind) -> Value {
    let (yes, no) = (Value::Bool(true), Value::Bool(false));
    match kind {
        Kind::Read => obj([("readOnlyHint", yes)]),
        Kind::Fetch => obj([
            ("readOnlyHint", no),
            ("openWorldHint", yes.clone()),
            ("idempotentHint", yes),
        ]),
        Kind::Destructive => obj([("readOnlyHint", no), ("destructiveHint", yes)]),
        Kind::Add => obj([("readOnlyHint", no.clone()), ("destructiveHint", no)]),
    }
}

pub(crate) fn tools() -> Value {
    let tool = |&(name, kind, description, input, output): &(&str, Kind, &str, &str, &str)| {
        obj([
            ("name", s(name)),
            ("description", s(description)),
            ("inputSchema", served(input)),
            ("outputSchema", served(output)),
            ("annotations", annotations(kind)),
        ])
    };
    Value::Array(TOOLS.iter().map(tool).collect())
}
