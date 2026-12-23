//! The twelve tools of `docs/mcp.md` section 4.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use jsoncore::{EncodeOptions, Value};
use pdbkit::key::{FileName, SymbolId, SymbolKey};
use pdbkit::pdb::{self, PdbError};
use pdbkit::pe;
use symsrvkit::binding::PdbKeyReader;
use symsrvkit::expand::CompressedLimits;
use symsrvkit::resolver::{
    Answer, Budget, Cache, Check, FetchError, Found, Index, Resolver, Source, Upstream,
};
use symsrvkit::store::{
    Config as StoreConfig, EvictRequest, LocalIndex, ScanOptions, Store, StoreError, SystemClock,
    sha256_hex,
};

use crate::paths::{self, PathError};
use crate::text::{base64, count, date_time, int, is_unsafe_char, obj, outside, push, s};
use crate::{Registered, RpcError, Server, invalid_params, schema};

/// The most bytes `data_base64` may decode to.
const MAX_DATA_BYTES: usize = 8 << 20;
/// The most entries a result list holds.
const MAX_LIST: usize = 200;
const MAX_INDEXES: usize = 32;

/// A tool failure: a successful response whose result has `isError`. The message is always this crate's own text.
pub(crate) struct Fail {
    pub(crate) code: &'static str,
    pub(crate) message: &'static str,
}

fn fail(code: &'static str, message: &'static str) -> Fail {
    Fail { code, message }
}

pub(crate) fn bad(message: &'static str) -> Fail {
    fail("E_BAD_ARGUMENT", message)
}

fn store_fail<E>(_: E) -> Fail {
    fail(
        "E_INTEGRITY",
        "the cache or an index could not be read or changed",
    )
}

fn path_fail(e: PathError) -> Fail {
    match e {
        PathError::Denied => fail(
            "E_PATH_DENIED",
            "the path is not readable under an allow-read root",
        ),
        PathError::NotFound => fail("E_NOT_FOUND", "no such file under the allow-read root"),
    }
}

fn failure(e: &Fail) -> Value {
    obj([("code", s(e.code)), ("message", s(e.message))])
}

/// `tools/call`.
pub(crate) fn call(server: &mut Server, params: Option<&Value>) -> Result<Value, RpcError> {
    let name = params
        .and_then(|p| p.get("name"))
        .and_then(Value::as_str)
        .ok_or(invalid_params("a tool name is required"))?;
    let known = schema::arguments(name).ok_or(invalid_params("unknown tool"))?;
    let empty = obj([]);
    let args = params.and_then(|p| p.get("arguments")).unwrap_or(&empty);
    let outcome = match args.as_object() {
        Some(members) if members.iter().all(|(k, _)| known.contains(k)) => run(server, name, args),
        _ => Err(bad(
            "arguments must be an object with only the properties of the input schema",
        )),
    };
    // Only the tool name, already matched against the fixed list, and the outcome are logged.
    eprintln!(
        "symsrvkit-mcp: {name}: {}",
        outcome.as_ref().map_or_else(|e| e.code, |_| "ok")
    );
    let (structured, text, is_error) = match outcome {
        Ok(value) => {
            let text = jsoncore::encode(&value, &EncodeOptions::default())
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .unwrap_or_default();
            (value, text, false)
        }
        Err(e) => (obj([("error", failure(&e))]), e.message.to_owned(), true),
    };
    let content = obj([("type", s("text")), ("text", s(text))]);
    Ok(obj([
        ("content", Value::Array(vec![content])),
        ("structuredContent", structured),
        ("isError", Value::Bool(is_error)),
    ]))
}

fn run(server: &mut Server, name: &str, args: &Value) -> Result<Value, Fail> {
    match name {
        "symbol_lookup" => symbol_lookup(server, args),
        "pe_debug_info" => describe(&binary_argument(server, args)?.0),
        "pdb_info" => pdb_info(server, args),
        "find_pdb_for_binary" => find_pdb_for_binary(server, args),
        "fetch_symbols" => fetch_symbols(server, args),
        "cache_stats" => cache_stats(server),
        "cache_evict" => cache_evict(server, args),
        "local_index_add" => local_index_add(server, args),
        "local_index_list" => Ok(local_index_list(server)),
        "local_index_remove" => local_index_remove(server, args),
        "upstream_status" => upstream_status(server, args),
        "client_config" => client_config(server, args),
        _ => Err(bad("unknown tool")),
    }
}

fn string<'a>(args: &'a Value, name: &str) -> Result<Option<&'a str>, Fail> {
    args.get(name)
        .map(|v| {
            v.as_str()
                .ok_or(bad("an argument that must be a string is not"))
        })
        .transpose()
}

fn boolean(args: &Value, name: &str, default: bool) -> Result<bool, Fail> {
    args.get(name).map_or(Ok(default), |v| {
        v.as_bool()
            .ok_or(bad("an argument that must be a boolean is not"))
    })
}

/// A whole number of at least 1.
fn positive(args: &Value, name: &str) -> Result<Option<u64>, Fail> {
    args.get(name)
        .map(|v| {
            v.as_u64()
                .filter(|n| *n >= 1)
                .ok_or(bad("an argument that must be a positive integer is not"))
        })
        .transpose()
}

pub(crate) fn key(file: &str, id: &str) -> Result<SymbolKey, Fail> {
    Ok(SymbolKey {
        file: FileName::new(file).map_err(|_| bad("file is not a bare symbol file name"))?,
        id: SymbolId::new(id).map_err(|_| bad("id is not 9 to 40 hex digits"))?,
    })
}

fn key_argument(args: &Value) -> Result<SymbolKey, Fail> {
    match (string(args, "file")?, string(args, "id")?) {
        (Some(file), Some(id)) => key(file, id),
        _ => Err(bad("file and id are required")),
    }
}

/// An index as the resolver sees it.
struct Shared(Arc<LocalIndex>);

impl Index for Shared {
    fn name(&self) -> &str {
        Index::name(&*self.0)
    }

    fn find(&self, key: &SymbolKey) -> Option<Found> {
        self.0.find(key)
    }
}

/// The cache as the resolver sees it: reading records nothing.
struct Offline(Arc<Store>);

impl Cache for Offline {
    fn find(&self, key: &SymbolKey) -> Option<Found> {
        self.0.peek(key).ok().flatten()
    }

    fn store(
        &self,
        key: &SymbolKey,
        content: &mut dyn Read,
        upstream: &str,
    ) -> Result<Found, StoreError> {
        Cache::store(&*self.0, key, content, upstream)
    }

    fn negative_until(&self, key: &SymbolKey) -> Option<SystemTime> {
        self.0.negative_until(key)
    }

    fn record_miss(&self, key: &SymbolKey) -> Option<SystemTime> {
        self.0.record_miss(key).ok()
    }

    fn refused(&self, key: &SymbolKey) -> bool {
        self.0.refused(key)
    }

    fn record_rejected(&self, key: &SymbolKey) {
        self.0.record_rejected(key);
    }

    fn clear_negative(&self, key: &SymbolKey) {
        Cache::clear_negative(&*self.0, key);
    }
}

/// What one fetch call may still spend on the upstream.
struct Spend {
    deadline: std::time::Instant,
    bytes_left: u64,
    requests_before: u64,
    fetched: u64,
}

/// The upstream the fetch tools may ask now.
fn upstream(server: &Server) -> Option<Arc<dyn symsrvkit::resolver::SharedUpstream>> {
    // Fetching writes the cache.
    server
        .config
        .upstream
        .clone()
        .filter(|_| !server.config.read_only)
}

fn spend(server: &Server) -> Spend {
    let budget = Budget::new(server.config.fetch_timeout, server.config.fetch_max_bytes);
    Spend {
        deadline: budget.deadline,
        bytes_left: budget.max_bytes,
        requests_before: upstream(server).map_or(0, |u| u.requests()),
        fetched: 0,
    }
}

/// Offline, or through the upstream within what `spend` has left.
fn resolve_spending(
    server: &mut Server,
    key: &SymbolKey,
    refresh: bool,
    spend: Option<&mut Spend>,
) -> Answer {
    let indexes = server
        .indexes
        .iter()
        .map(|r| Box::new(Shared(Arc::clone(&r.index))) as Box<dyn Index>)
        .collect();
    let cache = Box::new(Offline(Arc::clone(&server.store)));
    let upstreams = spend
        .as_ref()
        .and_then(|_| upstream(server))
        .map(|u| Box::new(u) as Box<dyn Upstream>)
        .into_iter()
        .collect();
    let mut resolver = Resolver::new(indexes, cache, upstreams, Box::new(SystemClock))
        .with_flights(Arc::clone(&server.flights))
        .with_compressed(CompressedLimits::default());
    if let Some(spend) = &spend {
        resolver = resolver.with_budget(Budget {
            deadline: spend.deadline,
            max_bytes: spend.bytes_left,
        });
    }
    let answer = resolver.resolve(key, refresh);
    if let (Some(spend), Source::Upstream, Some(found)) =
        (spend, answer.provenance.source, &answer.found)
    {
        spend.bytes_left = spend.bytes_left.saturating_sub(found.size);
        spend.fetched = spend.fetched.saturating_add(found.size);
    }
    if answer.found.is_some() {
        server.hits += 1;
    } else {
        server.misses += 1;
    }
    answer
}

fn resolve(server: &mut Server, key: &SymbolKey, refresh: bool) -> Answer {
    resolve_spending(server, key, refresh, None)
}

/// The `error` of a record whose upstream did not deliver.
fn fetch_failure(why: FetchError) -> Value {
    let (code, message) = match why {
        FetchError::Failed => (
            "E_UPSTREAM_FAILED",
            "the upstream could not be reached or did not answer properly",
        ),
        FetchError::RateLimited(_) => ("E_RATE_LIMITED", "the upstream is rate limited"),
        FetchError::TooLarge => (
            "E_TOO_LARGE",
            "the file is larger than the size cap or the remaining byte budget",
        ),
        FetchError::Rejected => (
            "E_INTEGRITY",
            "the upstream content failed verification and was quarantined",
        ),
    };
    let mut out = failure(&fail(code, message));
    if let FetchError::RateLimited(wait) = why {
        push(
            &mut out,
            "retry_after_s",
            int(wait.as_secs().saturating_add(1)),
        );
    }
    out
}

/// The `symbolRecord` of one answer. `matched` adds the check that the key came from the binary's `CodeView` record.
fn record(key: &SymbolKey, answer: Answer, matched: bool) -> Value {
    let p = answer.provenance;
    let source = match p.source {
        Source::Local => "local",
        Source::Cache => "cache",
        Source::Upstream => "upstream",
        Source::NegativeCache => "negative-cache",
        Source::None => "none",
    };
    let mut checks: Vec<Value> = p
        .checks
        .iter()
        .map(|c| {
            s(match c {
                Check::MsfMagic => "msf-magic",
                Check::BindingKeyMatch => "binding-key-match",
                Check::SizeCap => "size-cap",
            })
        })
        .collect();
    if matched && answer.found.is_some() {
        checks.push(s("pe-codeview-match"));
    }
    let mut provenance = obj([
        ("source", s(source)),
        ("verified", Value::Bool(p.verified)),
        ("checks", Value::Array(checks)),
    ]);
    if let Some(index) = &p.index {
        push(&mut provenance, "index", outside(index, 64));
    }
    if let Some(upstream) = &p.upstream {
        push(&mut provenance, "upstream", outside(upstream, 64));
    }
    if let Some(at) = p.fetched_at {
        push(&mut provenance, "fetched_at", date_time(at));
    }
    if let Some(until) = p.negative_until {
        push(&mut provenance, "negative_until", date_time(until));
    }
    let mut out = obj([
        ("file", s(key.file.as_str())),
        ("id", s(key.id.as_str())),
        ("found", Value::Bool(answer.found.is_some())),
        ("provenance", provenance),
    ]);
    if let Some(why) = answer.failure {
        push(&mut out, "error", fetch_failure(why));
    }
    if let Some(found) = answer.found {
        if let Some(relpath) = &found.relpath {
            push(&mut out, "relpath", outside(relpath, 1024));
        }
        push(&mut out, "size", int(found.size));
        // A local index records no hash, so it is taken from the handle that was just verified.
        let sha256 = found
            .sha256
            .or_else(|| sha256_hex(&mut found.content?.file).ok());
        if let Some(sha256) = sha256 {
            push(&mut out, "sha256", outside(&sha256, 64));
        }
    }
    out
}

fn symbol_lookup(server: &mut Server, args: &Value) -> Result<Value, Fail> {
    if !matches!(string(args, "kind")?, None | Some("pdb" | "pe" | "auto")) {
        return Err(bad("kind is pdb, pe or auto"));
    }
    let key = key_argument(args)?;
    Ok(lookup(server, &key))
}

/// One key, offline; also the symbol resource.
pub(crate) fn lookup(server: &mut Server, key: &SymbolKey) -> Value {
    let answer = resolve(server, key, false);
    record(key, answer, false)
}

fn decode(text: &str) -> Result<Vec<u8>, Fail> {
    let too_large = fail("E_TOO_LARGE", "data_base64 decodes to more than 8 MiB");
    if text.len() > MAX_DATA_BYTES.div_ceil(3) * 4 {
        return Err(too_large);
    }
    let data = base64(text).ok_or(bad("data_base64 is not canonical base64"))?;
    if data.len() > MAX_DATA_BYTES {
        return Err(too_large);
    }
    Ok(data)
}

/// The bytes of a `binaryRef`, and the file name when it came from a path.
fn binary(server: &Server, reference: &Value) -> Result<(Vec<u8>, Option<String>), Fail> {
    let shape = bad("a binary is an object with exactly one of path or data_base64");
    let Some([(name, value)]) = reference.as_object() else {
        return Err(shape);
    };
    let Some(text) = value.as_str() else {
        return Err(shape);
    };
    match name.as_str() {
        "data_base64" => Ok((decode(text)?, None)),
        "path" => {
            let mut allowed =
                paths::open(text, &server.config.allow_read, false).map_err(path_fail)?;
            let cap = server.config.max_binary_bytes;
            let mut data = Vec::new();
            (&mut allowed.file)
                .take(cap.saturating_add(1))
                .read_to_end(&mut data)
                .map_err(|_| fail("E_PATH_DENIED", "the file could not be read"))?;
            if data.len() as u64 > cap {
                return Err(fail(
                    "E_TOO_LARGE",
                    "the file is larger than the binary size cap",
                ));
            }
            let file = allowed.path.file_name().and_then(|n| n.to_str());
            Ok((data, file.map(str::to_owned)))
        }
        _ => Err(shape),
    }
}

fn binary_argument(server: &Server, args: &Value) -> Result<(Vec<u8>, Option<String>), Fail> {
    binary(server, args.get("binary").ok_or(bad("binary is required"))?)
}

fn not_a_pe<E>(_: E) -> Fail {
    fail("E_NOT_A_PE", "not a readable PE image")
}

fn machine(value: u16) -> String {
    match value {
        0x014c => "x86".to_owned(),
        0x8664 => "x64".to_owned(),
        0xaa64 => "arm64".to_owned(),
        0x01c4 => "armnt".to_owned(),
        other => format!("0x{other:04x}"),
    }
}

/// The `8-4-4-4-12` text of the GUID, in the field order of `pdbkit::pdb::pdb_id` (unconfirmed, protocol row 7).
fn guid_text(guid: [u8; 16]) -> Option<String> {
    let id = pdb::pdb_id(guid, 0).ok()?;
    let id = id.as_str();
    Some(format!(
        "{}-{}-{}-{}-{}",
        id.get(..8)?,
        id.get(8..12)?,
        id.get(12..16)?,
        id.get(16..20)?,
        id.get(20..32)?
    ))
}

fn describe(data: &[u8]) -> Result<Value, Fail> {
    let info = pe::read(data).map_err(not_a_pe)?;
    let summary = pe::debug_summary(data).map_err(not_a_pe)?;
    let mut warnings = Vec::new();
    let codeview = match info.codeview {
        None => Value::Null,
        Some(record) => {
            let path = String::from_utf8_lossy(record.path);
            let mut out = obj([
                ("format", s("RSDS")),
                ("pdb_name", outside(&path, 260)),
                ("age", int(u64::from(record.age))),
            ]);
            match record.pdb_file_name() {
                Ok(name) => push(&mut out, "pdb_file", s(name.as_str())),
                Err(_) => warnings.push(s(
                    "the recorded PDB path does not end in a usable file name",
                )),
            }
            if let Some(guid) = guid_text(record.guid) {
                push(&mut out, "guid", s(guid));
            }
            if let Ok(id) = record.pdb_id() {
                push(&mut out, "pdb_id", s(id.as_str()));
            }
            out
        }
    };
    if summary.entries.len() > MAX_LIST {
        warnings.push(s("the debug entry list is truncated"));
    }
    let entry = |&(kind, size): &(u32, u32)| {
        obj([
            ("type", int(u64::from(kind))),
            ("size", int(u64::from(size))),
        ])
    };
    Ok(obj([
        ("machine", s(machine(summary.machine))),
        ("pe_id", s(info.id().map_err(not_a_pe)?.as_str())),
        ("time_date_stamp", int(u64::from(info.time_date_stamp))),
        ("size_of_image", int(u64::from(info.size_of_image))),
        ("reproducible", Value::Bool(info.reproducible)),
        ("codeview", codeview),
        (
            "debug_entries",
            Value::Array(summary.entries.iter().take(MAX_LIST).map(entry).collect()),
        ),
        ("warnings", Value::Array(warnings)),
    ]))
}

fn pdb_from<R: pdb::ReadAt + ?Sized>(
    source: &R,
    requested: Option<&SymbolId>,
) -> Result<Value, Fail> {
    let malformed = fail("E_NOT_A_PDB", "the MSF structure could not be read");
    let binding = match pdb::read_binding_key(source) {
        Ok(binding) => binding,
        Err(PdbError::NotMsf) => return Ok(obj([("msf", s("invalid"))])),
        Err(PdbError::SmallMsf) => return Ok(obj([("msf", s("small"))])),
        Err(_) => return Err(malformed),
    };
    let Ok(info) = pdb::read_msf_info(source) else {
        return Err(malformed);
    };
    let mut out = obj([
        ("msf", s("big")),
        ("page_size", int(u64::from(info.page_size))),
        ("num_streams", int(u64::from(info.num_streams))),
        ("pdb_version", int(u64::from(binding.version))),
        ("age", int(u64::from(binding.age))),
    ]);
    if let Some(guid) = binding.guid.and_then(guid_text) {
        push(&mut out, "guid", s(guid));
    }
    let id = binding.id();
    if let Some(id) = &id {
        push(&mut out, "pdb_id", s(id.as_str()));
    }
    if let Some(requested) = requested {
        let matches = Value::Bool(id.as_ref() == Some(requested));
        push(&mut out, "matches_requested", matches);
    }
    Ok(out)
}

fn pdb_info(server: &mut Server, args: &Value) -> Result<Value, Fail> {
    let data = string(args, "data_base64")?;
    let reference = args.get("file").is_some() || args.get("id").is_some();
    match data {
        Some(data) if !reference => pdb_from(&decode(data)?.as_slice(), None),
        Some(_) => Err(bad("give file and id, or data_base64, not both")),
        None => {
            let key = key_argument(args)?;
            let content = resolve(server, &key, false)
                .found
                .and_then(|f| f.content)
                .ok_or(fail("E_NOT_FOUND", "not in the local indexes or the cache"))?;
            let mut file: File = content.file;
            file.seek(SeekFrom::Start(0)).map_err(store_fail)?;
            pdb_from(&file, Some(&key.id))
        }
    }
}

/// The PDB key an image names.
fn pdb_key(data: &[u8]) -> Result<SymbolKey, Fail> {
    let info = pe::read(data).map_err(not_a_pe)?;
    let record = info
        .codeview
        .ok_or(fail("E_NOT_FOUND", "the image names no PDB"))?;
    Ok(SymbolKey {
        file: record
            .pdb_file_name()
            .map_err(|_| bad("the recorded PDB path does not end in a usable file name"))?,
        id: record.pdb_id().map_err(not_a_pe)?,
    })
}

fn find_pdb_for_binary(server: &mut Server, args: &Value) -> Result<Value, Fail> {
    let fetch = boolean(args, "fetch", true)?;
    let also_image = boolean(args, "also_image", false)?;
    let (data, file) = binary_argument(server, args)?;
    let key = pdb_key(&data)?;
    let pe = describe(&data)?;
    let mut spent = spend(server);
    let answer = resolve_spending(server, &key, false, fetch.then_some(&mut spent));
    let missing = answer.found.is_none();
    let mut out = obj([("pdb", record(&key, answer, true))]);
    if also_image {
        // An image given as bytes has no name to be stored under.
        let id = pe.get("pe_id").and_then(Value::as_str);
        let image = file
            .and_then(|name| FileName::new(&name).ok())
            .zip(id.and_then(|id| SymbolId::new(id).ok()))
            .map(|(file, id)| SymbolKey { file, id });
        if let Some(image) = image {
            let answer = resolve(server, &image, false);
            push(&mut out, "image", record(&image, answer, false));
        }
    }
    push(&mut out, "pe", pe);
    if fetch && missing {
        push(
            &mut out,
            "upstream_disabled",
            Value::Bool(upstream(server).is_none()),
        );
    }
    Ok(out)
}

fn list<'a>(args: &'a Value, name: &str, max: usize) -> Result<&'a [Value], Fail> {
    let Some(value) = args.get(name) else {
        return Ok(&[]);
    };
    value.as_array().filter(|a| a.len() <= max).ok_or(bad(
        "an argument that must be a list is not, or is too long",
    ))
}

fn fetch_symbols(server: &mut Server, args: &Value) -> Result<Value, Fail> {
    if args.get("items").is_none() && args.get("binaries").is_none() {
        return Err(bad("items or binaries is required"));
    }
    let refresh = boolean(args, "refresh", false)?;
    if refresh && server.config.read_only {
        return Err(fail(
            "E_DISABLED",
            "refresh changes the cache and the server is read-only",
        ));
    }
    if let Some(upstream) = string(args, "upstream")? {
        if !server.config.upstreams.iter().any(|u| u.name == upstream) {
            return Err(fail(
                "E_UPSTREAM_DENIED",
                "no configured upstream has that name",
            ));
        }
    }
    let mut keys = Vec::new();
    for item in list(args, "items", 64)? {
        if item.as_object().is_none_or(|m| m.len() != 2) {
            return Err(bad("an item has exactly file and id"));
        }
        keys.push((key_argument(item)?, false));
    }
    let mut errors = Vec::new();
    for (position, reference) in list(args, "binaries", 8)?.iter().enumerate() {
        match binary(server, reference).and_then(|(data, _)| pdb_key(&data)) {
            Ok(key) => keys.push((key, true)),
            Err(e) => errors.push(obj([("binary", count(position)), ("error", failure(&e))])),
        }
    }
    let mut spent = spend(server);
    let results: Vec<Value> = keys
        .iter()
        .map(|(key, matched)| {
            let answer = resolve_spending(server, key, refresh, Some(&mut spent));
            record(key, answer, *matched)
        })
        .collect();
    let requests = upstream(server).map_or(0, |u| u.requests());
    let budget = obj([
        ("requested", count(results.len())),
        (
            "network",
            int(requests.saturating_sub(spent.requests_before)),
        ),
        ("bytes", int(spent.fetched)),
    ]);
    Ok(obj([
        ("results", Value::Array(results)),
        ("errors", Value::Array(errors)),
        ("budget", budget),
        ("upstream_disabled", Value::Bool(upstream(server).is_none())),
    ]))
}

pub(crate) fn cache_stats(server: &Server) -> Result<Value, Fail> {
    let stats = server.store.stats().map_err(store_fail)?;
    let mut out = obj([
        ("entries", count(stats.entries)),
        ("bytes", int(stats.bytes)),
        ("max_bytes", int(server.config.cache_max_bytes)),
        ("hits", int(server.hits)),
        ("misses", int(server.misses)),
        ("negative_entries", count(stats.negative_entries)),
        ("rejected", count(stats.rejected)),
    ]);
    if let Some(oldest) = stats.oldest {
        push(&mut out, "oldest", date_time(oldest));
    }
    Ok(out)
}

fn writable(server: &Server) -> Result<(), Fail> {
    if server.config.read_only {
        return Err(fail(
            "E_DISABLED",
            "mutating tools are disabled (read-only)",
        ));
    }
    Ok(())
}

fn cache_evict(server: &Server, args: &Value) -> Result<Value, Fail> {
    writable(server)?;
    let dry_run = boolean(args, "dry_run", true)?;
    let max_bytes = positive(args, "max_bytes")?;
    let older_than = positive(args, "older_than_days")?
        .map(|days| Duration::from_secs(days.saturating_mul(86_400)));
    let negative = boolean(args, "clear_negative", false)?;
    let rejected = boolean(args, "clear_rejected", false)?;
    if max_bytes.is_none() && older_than.is_none() && !negative && !rejected {
        return Err(bad(
            "say what to evict: max_bytes, older_than_days or a clear_ flag",
        ));
    }
    let (mut number, mut bytes) = (0, 0_u64);
    if max_bytes.is_some() || older_than.is_some() {
        let request = EvictRequest {
            max_bytes,
            older_than,
            dry_run,
        };
        let report = server.store.evict(request).map_err(store_fail)?;
        number += report.evicted.len();
        bytes = report.bytes;
    }
    if negative {
        number += server
            .store
            .clear_all_negative(dry_run)
            .map_err(store_fail)?;
    }
    if rejected {
        let (files, size) = server.store.clear_rejected(dry_run).map_err(store_fail)?;
        number += files;
        bytes = bytes.saturating_add(size);
    }
    Ok(obj([
        ("dry_run", Value::Bool(dry_run)),
        ("would_remove", count(number)),
        ("removed", count(if dry_run { 0 } else { number })),
        ("bytes_freed", int(if dry_run { 0 } else { bytes })),
    ]))
}

fn index_name_ok(name: &str) -> bool {
    let plain = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    name.len() <= 32
        && name.bytes().next().is_some_and(plain)
        && name.bytes().all(|b| plain(b) || b == b'-')
}

/// A free index name made from the directory's own.
fn derived_name(server: &Server, dir: &Path) -> String {
    let mut base: String = dir
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(28)
        .collect();
    if !index_name_ok(&base) {
        "index".clone_into(&mut base);
    }
    let mut name = base.clone();
    let mut n = 1;
    while server.indexes.iter().any(|r| r.name == name) {
        n += 1;
        name = format!("{base}-{n}");
    }
    name
}

fn local_index_add(server: &mut Server, args: &Value) -> Result<Value, Fail> {
    writable(server)?;
    let dry_run = boolean(args, "dry_run", true)?;
    let recursive = boolean(args, "recursive", true)?;
    let max_files = positive(args, "max_files")?.unwrap_or(200_000);
    if max_files > 2_000_000 {
        return Err(bad("max_files is above the maximum"));
    }
    let dir = string(args, "dir")?.ok_or(bad("dir is required"))?;
    let name = string(args, "name")?;
    if name.is_some_and(|n| !index_name_ok(n)) {
        return Err(bad("name does not match the index name pattern"));
    }
    if name.is_some_and(|n| server.indexes.iter().any(|r| r.name == n)) {
        return Err(bad("an index of that name exists"));
    }
    if server.indexes.len() >= MAX_INDEXES {
        return Err(fail("E_TOO_LARGE", "too many indexes"));
    }
    // The handle is held for the whole scan.
    let allowed = paths::open(dir, &server.config.allow_read, true).map_err(path_fail)?;
    let name = name.map_or_else(|| derived_name(server, &allowed.path), str::to_owned);
    let options = ScanOptions {
        max_file_bytes: StoreConfig::default().max_file_bytes,
        max_files: usize::try_from(max_files).unwrap_or(usize::MAX),
        recursive,
        max_errors: 100,
    };
    let (index, report) =
        LocalIndex::scan_with(&name, &allowed.path, options, Arc::new(PdbKeyReader))
            .map_err(store_fail)?;
    if !dry_run {
        server.indexes.push(Registered {
            name: name.clone(),
            root: dir.to_owned(),
            index: Arc::new(index),
            scanned_at: SystemTime::now(),
        });
    }
    let errors = report.errors.iter().map(|e| outside(e, 200)).collect();
    Ok(obj([
        ("name", s(name)),
        ("dry_run", Value::Bool(dry_run)),
        ("scanned", count(report.scanned)),
        ("indexed", count(report.indexed)),
        ("skipped", count(report.skipped)),
        ("errors", Value::Array(errors)),
    ]))
}

pub(crate) fn local_index_list(server: &Server) -> Value {
    let index = |r: &Registered| {
        obj([
            ("name", outside(&r.name, 64)),
            ("root", outside(&r.root, 4096)),
            ("entries", count(r.index.len())),
            ("scanned_at", date_time(r.scanned_at)),
        ])
    };
    let indexes = server.indexes.iter().take(MAX_LIST).map(index).collect();
    obj([
        ("indexes", Value::Array(indexes)),
        ("truncated", Value::Bool(server.indexes.len() > MAX_LIST)),
    ])
}

fn local_index_remove(server: &mut Server, args: &Value) -> Result<Value, Fail> {
    writable(server)?;
    let dry_run = boolean(args, "dry_run", true)?;
    let name = string(args, "name")?.ok_or(bad("name is required"))?;
    let position = server
        .indexes
        .iter()
        .position(|r| r.name == name)
        .ok_or(fail("E_NOT_FOUND", "no index of that name"))?;
    if !dry_run {
        server.indexes.remove(position);
    }
    Ok(obj([
        ("name", outside(name, 64)),
        ("dry_run", Value::Bool(dry_run)),
        ("removed", Value::Bool(!dry_run)),
    ]))
}

pub(crate) fn upstreams(server: &Server) -> Value {
    let active = upstream(server);
    let entry = |u: &crate::UpstreamConfig| {
        let enabled = active.as_ref().filter(|a| a.name() == u.name);
        obj([
            ("name", outside(&u.name, 64)),
            ("host", outside(&u.host, 253)),
            ("enabled", Value::Bool(enabled.is_some())),
            ("user_agent", outside(&u.user_agent, 200)),
            ("requests", int(enabled.map_or(0, Upstream::requests))),
        ])
    };
    let listed = server.config.upstreams.iter().take(MAX_LIST).map(entry);
    obj([
        ("upstreams", Value::Array(listed.collect())),
        ("upstream_disabled", Value::Bool(active.is_none())),
    ])
}

fn upstream_status(server: &Server, args: &Value) -> Result<Value, Fail> {
    // No probe is made: asking the status never contacts a host.
    boolean(args, "probe", false)?;
    Ok(upstreams(server))
}

fn client_config(server: &Server, args: &Value) -> Result<Value, Fail> {
    let client = string(args, "client")?.ok_or(bad("client is required"))?;
    let local = string(args, "local_cache")?;
    // `*` and `;` would change the meaning of the symbol path.
    if local.is_some_and(|l| {
        l.len() > 1024
            || l.chars()
                .any(|c| matches!(c, '*' | ';') || is_unsafe_char(c))
    }) {
        return Err(bad("local_cache is not a plain directory name"));
    }
    let root = server.config.cache_root.display().to_string();
    let texts = |items: &[&str]| Value::Array(items.iter().map(|t| s(*t)).collect());
    let ids = "the id text of a PDB and the case and padding of an image id (docs/protocol.md rows 6 to 8)";
    let (text, unconfirmed): (&str, &[&str]) = match client {
        "windbg" => (
            "Set _NT_SYMBOL_PATH to symbol_path. It names the cache directory as a symbol store; no HTTP server is involved.",
            &[
                ids,
                "that the debugger accepts this cache directory as a store has not been measured",
            ],
        ),
        "ghidra" => (
            "In the PDB symbol server settings, add store_root as a directory. The cache is one-tier.",
            &[
                ids,
                "the layout Ghidra expects (docs/protocol.md section 6); no Ghidra source was read",
            ],
        ),
        "generic-http" => (
            "No HTTP symbol server is built yet. Read files from store_root as <file>/<id>/<file>.",
            &[ids],
        ),
        _ => return Err(bad("client is windbg, ghidra or generic-http")),
    };
    let mut out = obj([
        ("client", s(client)),
        ("text", s(text)),
        ("store_root", s(root.clone())),
        ("layout", s("one-tier")),
        (
            "notes",
            texts(&["The cache holds only what was put in it; no upstream is contacted."]),
        ),
        ("unconfirmed", texts(unconfirmed)),
    ]);
    if client == "windbg" {
        let path = local.map_or_else(|| root.clone(), |local| format!("srv*{local}*{root}"));
        push(&mut out, "symbol_path", s(path));
    }
    Ok(out)
}
