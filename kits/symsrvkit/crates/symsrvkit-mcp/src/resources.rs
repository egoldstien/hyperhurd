//! The resources and prompts of `docs/mcp.md` sections 5 and 6.

use jsoncore::{EncodeOptions, Value};

use crate::paths;
use crate::text::{obj, percent_decode, s};
use crate::tools::{self, Fail, bad};
use crate::{RpcError, Server, invalid_params, rpc};

const PROTOCOL_DOC: &str = include_str!("../../../docs/protocol.md");
const JSON: &str = "application/json";
const NOT_FOUND: i64 = -32002;

const RESOURCES: &[(&str, &str, &str)] = &[
    ("symsrvkit://cache/stats", "cache-stats", JSON),
    ("symsrvkit://indexes", "indexes", JSON),
    ("symsrvkit://upstreams", "upstreams", JSON),
    ("symsrvkit://docs/protocol", "protocol", "text/markdown"),
];

fn entry(uri_member: &str, uri: &str, name: &str, mime: &str) -> Value {
    obj([
        (uri_member, s(uri)),
        ("name", s(name)),
        ("mimeType", s(mime)),
    ])
}

pub(crate) fn list() -> Value {
    let resources = RESOURCES.iter().map(|&(u, n, m)| entry("uri", u, n, m));
    obj([("resources", Value::Array(resources.collect()))])
}

pub(crate) fn templates() -> Value {
    let symbol = entry(
        "uriTemplate",
        "symsrvkit://symbol/{file}/{id}",
        "symbol",
        JSON,
    );
    obj([("resourceTemplates", Value::Array(vec![symbol]))])
}

fn json(value: &Value) -> String {
    jsoncore::encode(value, &EncodeOptions::default())
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .unwrap_or_default()
}

/// The record for `{file}/{id}`, each part decoded once and then validated.
fn symbol(server: &mut Server, rest: &str) -> Result<Value, Fail> {
    let shape = || bad("E_BAD_ARGUMENT: the URI does not name a file and an id");
    let (file, id) = rest.split_once('/').ok_or_else(shape)?;
    let part = |p: &str| {
        percent_decode(p)
            .filter(|d| !d.contains(['/', '\\', '\0']))
            .ok_or_else(shape)
    };
    let key = tools::key(&part(file)?, &part(id)?).map_err(|_| shape())?;
    Ok(tools::lookup(server, &key))
}

pub(crate) fn read(server: &mut Server, params: Option<&Value>) -> Result<Value, RpcError> {
    let uri = params
        .and_then(|p| p.get("uri"))
        .and_then(Value::as_str)
        .ok_or(invalid_params("uri is required"))?;
    let failed = |e: Fail| invalid_params(e.message);
    let (mime, text) = match uri {
        "symsrvkit://cache/stats" => (JSON, json(&tools::cache_stats(server).map_err(failed)?)),
        "symsrvkit://indexes" => (JSON, json(&tools::local_index_list(server))),
        "symsrvkit://upstreams" => (JSON, json(&tools::upstreams(server))),
        "symsrvkit://docs/protocol" => ("text/markdown", PROTOCOL_DOC.to_owned()),
        _ => {
            let rest = uri
                .strip_prefix("symsrvkit://symbol/")
                .ok_or(rpc(NOT_FOUND, "no such resource"))?;
            (JSON, json(&symbol(server, rest).map_err(failed)?))
        }
    };
    let content = obj([("uri", s(uri)), ("mimeType", s(mime)), ("text", s(text))]);
    Ok(obj([("contents", Value::Array(vec![content]))]))
}

/// `(name, description, takes a path)`.
const PROMPTS: &[(&str, &str, bool)] = &[
    (
        "resolve_symbols_for_binary",
        "Find the PDB of one binary and report how that is known.",
        true,
    ),
    (
        "setup_ghidra_symbols",
        "Point Ghidra at the symbol cache.",
        false,
    ),
    (
        "explain_cache_state",
        "Summarise the cache and the upstreams.",
        false,
    ),
];

pub(crate) fn prompts() -> Value {
    let prompt = |&(name, description, path): &(&str, &str, bool)| {
        let argument = path.then(|| obj([("name", s("path")), ("required", Value::Bool(true))]));
        obj([
            ("name", s(name)),
            ("description", s(description)),
            ("arguments", Value::Array(argument.into_iter().collect())),
        ])
    };
    obj([(
        "prompts",
        Value::Array(PROMPTS.iter().map(prompt).collect()),
    )])
}

pub(crate) fn prompt(server: &Server, params: Option<&Value>) -> Result<Value, RpcError> {
    let name = params.and_then(|p| p.get("name")).and_then(Value::as_str);
    let &(name, description, _) = PROMPTS
        .iter()
        .find(|p| Some(p.0) == name)
        .ok_or(invalid_params("unknown prompt"))?;
    let text = match name {
        "resolve_symbols_for_binary" => {
            let path = params
                .and_then(|p| p.get("arguments"))
                .and_then(|a| a.get("path"))
                .and_then(Value::as_str)
                .ok_or(invalid_params("path is required"))?;
            paths::open(path, &server.config.allow_read, false).map_err(|_| {
                invalid_params("E_PATH_DENIED: the path is not readable under an allow-read root")
            })?;
            format!(
                "The binary's path, as data, is the JSON string {}. Call pe_debug_info with it, then \
                 find_pdb_for_binary, then report the provenance and any E_INTEGRITY.",
                json(&s(path))
            )
        }
        "setup_ghidra_symbols" => "Call client_config with client \"ghidra\", walk me through the result, and \
                                   repeat every item of its unconfirmed list."
            .to_owned(),
        _ => "Call cache_stats and upstream_status, summarise them, and suggest any eviction only as a \
              cache_evict dry run."
            .to_owned(),
    };
    let content = obj([("type", s("text")), ("text", s(text))]);
    let message = obj([("role", s("user")), ("content", content)]);
    Ok(obj([
        ("description", s(description)),
        ("messages", Value::Array(vec![message])),
    ]))
}
