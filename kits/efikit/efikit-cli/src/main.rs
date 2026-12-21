//! `efikit-cli`: read-only dumps of UEFI data, as one line of JSON or a human table.
//!
//! ```text
//! efikit-cli sigs <file>   [--table] [--limit N]   a db, dbx, KEK or PK payload (with or without an authentication descriptor)
//! efikit-cli dbs  <file>   [--table] [--limit N]   PK, KEK, db, dbx, dbt and dbr found in a variable store
//! efikit-cli vars <file>   [--table] [--limit N]   every variable of a store with its attributes
//! efikit-cli boot <file>   [--table] [--limit N]   BootOrder and the Boot#### options of a store, decoded
//! ```
//!
//! The file is read whole (at most 64 MiB), never written. **Nothing is verified**: no hash, no signature, no
//! certificate is checked or parsed, and the output says so (`"verified":false`). Hashes are printed as hex,
//! certificates only as lengths. Lists longer than `--limit` (default 1000) are cut and the output says so
//! (`"truncated":true`). Exit codes: 0 ok, 2 the input is not valid, 4 usage or I/O error.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use efikit::Error;
use efikit::auth::AuthV2;
use efikit::boot::{self, HardDrive, LoadOption, OptionKind};
use efikit::sig::{Database, SignatureList, SignatureType};
use efikit::var::{
    Attributes, EFI_GLOBAL_VARIABLE, EFI_IMAGE_SECURITY_DATABASE_GUID, VariableName,
};
use efikit::varstore::{self, Store, StoreKind, Variable};

const MAX_FILE: u64 = 64 * 1024 * 1024;
/// Entries up to this many bytes are printed as hex (every hash type fits).
const HEX_LIMIT: usize = 64;
const DEFAULT_LIMIT: usize = 1000;
/// The longest text a table cell or line shows; longer is cut and marked. A 64-byte hash is 128 characters.
const MAX_CELL: usize = 128;
const USAGE: &str = "usage: efikit-cli <sigs|dbs|vars|boot> <file> [--table] [--limit N]";
const NOTE: &str = "nothing is verified: hashes, signatures and certificates are listed as stored";

/// A JSON value, also rendered as a table.
enum V {
    Null,
    Bool(bool),
    Num(u64),
    Str(String),
    Arr(Vec<V>),
    Obj(Vec<(&'static str, V)>),
}

impl V {
    fn s(text: impl Into<String>) -> Self {
        Self::Str(text.into())
    }

    fn n(value: usize) -> Self {
        Self::Num(value as u64)
    }

    fn json(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::Num(n) => {
                let _ = write!(out, "{n}");
            }
            Self::Str(s) => json_str(s, out),
            Self::Arr(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.json(out);
                }
                out.push(']');
            }
            Self::Obj(fields) => {
                out.push('{');
                for (i, (key, value)) in fields.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    json_str(key, out);
                    out.push(':');
                    value.json(out);
                }
                out.push('}');
            }
        }
    }

    fn scalar(&self) -> Option<String> {
        match self {
            Self::Null => Some("-".into()),
            Self::Bool(b) => Some(b.to_string()),
            Self::Num(n) => Some(n.to_string()),
            Self::Str(s) => Some(printable(s)),
            Self::Arr(_) | Self::Obj(_) => None,
        }
    }

    /// Whether this is an object whose fields are all scalars (a table row).
    fn flat(&self) -> bool {
        matches!(self, Self::Obj(f) if f.iter().all(|(_, v)| v.scalar().is_some()))
    }

    fn table(&self, indent: usize, out: &mut String) {
        let pad = " ".repeat(indent);
        let Self::Obj(fields) = self else { return };
        for (key, value) in fields {
            if let Some(text) = value.scalar() {
                let _ = writeln!(out, "{pad}{key}: {text}");
                continue;
            }
            let Self::Arr(items) = value else {
                let _ = writeln!(out, "{pad}{key}:");
                value.table(indent + 2, out);
                continue;
            };
            let _ = writeln!(out, "{pad}{key}: ({} shown)", items.len());
            if items.iter().all(Self::flat) && !items.is_empty() {
                grid(items, indent + 2, out);
            } else {
                for (i, item) in items.iter().enumerate() {
                    if let Some(text) = item.scalar() {
                        let _ = writeln!(out, "{pad}  - {text}");
                    } else {
                        let _ = writeln!(out, "{pad}  [{i}]");
                        item.table(indent + 4, out);
                    }
                }
            }
        }
    }
}

fn grid(rows: &[V], indent: usize, out: &mut String) {
    let cells: Vec<Vec<(&str, String)>> = rows
        .iter()
        .filter_map(|r| match r {
            V::Obj(f) => Some(
                f.iter()
                    .map(|(k, v)| (*k, v.scalar().unwrap_or_default()))
                    .collect(),
            ),
            _ => None,
        })
        .collect();
    let Some(first) = cells.first() else { return };
    let widths: Vec<usize> = (0..first.len())
        .map(|c| {
            cells
                .iter()
                .filter_map(|r| r.get(c))
                .map(|(_, v)| v.chars().count())
                .chain([first[c].0.len()])
                .max()
                .unwrap_or(0)
        })
        .collect();
    let pad = " ".repeat(indent);
    let line = |out: &mut String, items: Vec<&str>| {
        let _ = write!(out, "{pad}");
        for (i, text) in items.iter().enumerate() {
            let _ = write!(out, "{text:<w$}  ", w = widths.get(i).copied().unwrap_or(0));
        }
        out.truncate(out.trim_end().len());
        out.push('\n');
    };
    line(out, first.iter().map(|(k, _)| *k).collect());
    for row in &cells {
        line(out, row.iter().map(|(_, v)| v.as_str()).collect());
    }
}

/// Characters that could act on a terminal: controls and the bidirectional formatting marks.
fn is_hazard(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Text from the input made safe for a table: hazards shown escaped, long text cut.
fn printable(s: &str) -> String {
    let mut out = String::new();
    for (n, c) in s.chars().enumerate() {
        if n == MAX_CELL {
            out.push_str("...");
            break;
        }
        if is_hazard(c) {
            let _ = write!(out, "\\u{{{:x}}}", c as u32);
        } else {
            out.push(c);
        }
    }
    out
}

fn json_str(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if is_hazard(c) => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Output limits shared by every command.
struct Ctx {
    limit: usize,
    truncated: bool,
}

impl Ctx {
    /// Collect at most `limit` items, noting a cut.
    fn cap<T, I: Iterator<Item = T>>(&mut self, items: I) -> Vec<T> {
        let mut v: Vec<T> = items.take(self.limit.saturating_add(1)).collect();
        if v.len() > self.limit {
            v.truncate(self.limit);
            self.truncated = true;
        }
        v
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn type_name(kind: SignatureType) -> String {
    match kind {
        SignatureType::Unknown(_) => "Unknown".to_string(),
        other => format!("{other:?}"),
    }
}

fn attribute_names(a: Attributes) -> String {
    let table = [
        (Attributes::NON_VOLATILE, "NV"),
        (Attributes::BOOTSERVICE_ACCESS, "BS"),
        (Attributes::RUNTIME_ACCESS, "RT"),
        (Attributes::HARDWARE_ERROR_RECORD, "HR"),
        (Attributes::TIME_BASED_AUTHENTICATED_WRITE_ACCESS, "AT"),
        (Attributes::APPEND_WRITE, "AW"),
        (Attributes::ENHANCED_AUTHENTICATED_ACCESS, "EA"),
    ];
    let mut names: Vec<String> = table
        .iter()
        .filter(|(bit, _)| a.contains(*bit))
        .map(|(_, n)| (*n).to_string())
        .collect();
    if a.unknown_bits() != 0 {
        names.push(format!("0x{:x}", a.unknown_bits()));
    }
    names.join("|")
}

fn name_of(v: &Variable<'_>) -> String {
    v.name.chars().collect()
}

// ---- sigs ----

fn list_v(l: &SignatureList<'_>, ctx: &mut Ctx) -> V {
    let entries = ctx.cap(l.signatures());
    let entries = entries
        .iter()
        .map(|s| {
            let mut f = vec![
                ("owner", V::s(s.owner.to_string())),
                ("data_len", V::n(s.data.len())),
            ];
            f.push((
                "data",
                if s.data.len() <= HEX_LIMIT {
                    V::s(hex(s.data))
                } else {
                    V::Null
                },
            ));
            V::Obj(f)
        })
        .collect();
    V::Obj(vec![
        ("type", V::s(type_name(l.kind()))),
        ("type_guid", V::s(l.kind().guid().to_string())),
        ("signature_size", V::n(l.signature_size())),
        ("count", V::n(l.len())),
        ("entries", V::Arr(entries)),
    ])
}

fn database_v(bytes: &[u8], ctx: &mut Ctx) -> Result<V, Error> {
    let lists = Database::new(bytes).collect::<Result<Vec<_>, _>>()?;
    let shown = ctx.cap(lists.iter());
    Ok(V::Arr(shown.into_iter().map(|l| list_v(l, ctx)).collect()))
}

/// A signature file is a database, optionally behind an `EFI_VARIABLE_AUTHENTICATION_2` descriptor.
fn sigs(bytes: &[u8], ctx: &mut Ctx) -> Result<V, Error> {
    let mut auth = V::Null;
    let mut body = bytes;
    if let Ok((a, value)) = AuthV2::parse(bytes) {
        let t = a.timestamp;
        auth = V::Obj(vec![
            (
                "timestamp",
                V::s(format!(
                    "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
                    t.year, t.month, t.day, t.hour, t.minute, t.second
                )),
            ),
            ("pkcs7_len", V::n(a.pkcs7.len())),
        ]);
        body = value;
    }
    Ok(V::Obj(vec![
        ("authentication", auth),
        ("lists", database_v(body, ctx)?),
    ]))
}

// ---- stores ----

struct Loaded<'a> {
    offset: usize,
    store: Store<'a>,
    vars: Vec<Variable<'a>>,
    store_error: Option<Error>,
}

fn load(bytes: &[u8]) -> Result<Loaded<'_>, Error> {
    let offset = varstore::locate(bytes, 0).ok_or(Error::Invalid("no variable store found"))?;
    let store = Store::parse(&bytes[offset..])?;
    let mut vars = Vec::new();
    let mut store_error = None;
    for v in store.variables() {
        match v {
            Ok(v) => vars.push(v),
            Err(e) => {
                store_error = Some(e);
                break;
            }
        }
    }
    Ok(Loaded {
        offset,
        store,
        vars,
        store_error,
    })
}

fn store_head(l: &Loaded<'_>) -> Vec<(&'static str, V)> {
    let kind = match l.store.kind {
        StoreKind::Plain => "plain",
        StoreKind::Authenticated => "authenticated",
        _ => "unknown",
    };
    vec![
        ("offset", V::n(l.offset)),
        ("kind", V::s(kind)),
        ("healthy", V::Bool(l.store.healthy)),
        (
            "store_error",
            l.store_error.map_or(V::Null, |e| V::s(e.to_string())),
        ),
    ]
}

fn vars(bytes: &[u8], ctx: &mut Ctx) -> Result<V, Error> {
    let l = load(bytes)?;
    let rows = ctx
        .cap(l.vars.iter())
        .into_iter()
        .map(|v| {
            let mut f = vec![
                ("name", V::s(name_of(v))),
                ("vendor", V::s(v.vendor.to_string())),
                ("attributes", V::s(attribute_names(v.attributes))),
                ("state", V::n(usize::from(v.state))),
                ("added", V::Bool(v.is_added())),
                ("data_len", V::n(v.data.len())),
            ];
            if let Some(a) = v.auth {
                f.push(("monotonic_count", V::Num(a.monotonic_count)));
                f.push(("pub_key_index", V::Num(u64::from(a.pub_key_index))));
            }
            V::Obj(f)
        })
        .collect();
    let mut root = store_head(&l);
    root.push(("count", V::n(l.vars.len())));
    root.push(("variables", V::Arr(rows)));
    Ok(V::Obj(root))
}

/// The Secure Boot databases, with the vendor GUID each lives under.
const DATABASES: [(&str, bool); 6] = [
    ("PK", true),
    ("KEK", true),
    ("db", false),
    ("dbx", false),
    ("dbt", false),
    ("dbr", false),
];

fn dbs(bytes: &[u8], ctx: &mut Ctx) -> Result<V, Error> {
    let l = load(bytes)?;
    let mut found = Vec::new();
    let mut seen = [false; DATABASES.len()];
    for v in l.vars.iter().filter(|v| v.is_added()) {
        let Some(name) = VariableName::new(v.name) else {
            continue;
        };
        for (i, (db, global)) in DATABASES.iter().enumerate() {
            let vendor = if *global {
                EFI_GLOBAL_VARIABLE
            } else {
                EFI_IMAGE_SECURITY_DATABASE_GUID
            };
            if v.vendor != vendor || !name.text().equals(db) {
                continue;
            }
            seen[i] = true;
            if found.len() == ctx.limit {
                ctx.truncated = true;
                continue;
            }
            let (lists, error) = match database_v(v.data, ctx) {
                Ok(lists) => (lists, V::Null),
                Err(e) => (V::Arr(Vec::new()), V::s(e.to_string())),
            };
            found.push(V::Obj(vec![
                ("name", V::s(*db)),
                ("vendor", V::s(vendor.to_string())),
                ("data_len", V::n(v.data.len())),
                ("error", error),
                ("lists", lists),
            ]));
        }
    }
    let missing = DATABASES
        .iter()
        .zip(seen)
        .filter(|(_, s)| !s)
        .map(|((n, _), _)| V::s(*n))
        .collect();
    let mut root = store_head(&l);
    root.push(("databases", V::Arr(found)));
    root.push(("missing", V::Arr(missing)));
    Ok(V::Obj(root))
}

// ---- boot ----

fn node_v(n: &boot::Node<'_>) -> V {
    let (kind, detail) = if let Ok(Some(hd)) = HardDrive::from_node(n) {
        let sig = hd
            .guid()
            .map_or_else(String::new, |g| format!(" signature={g}"));
        (
            "hard_drive",
            format!(
                "partition {} start {} size {}{sig}",
                hd.partition_number, hd.partition_start, hd.partition_size
            ),
        )
    } else if let Ok(Some(p)) = boot::file_path(n) {
        ("file_path", p.chars().collect())
    } else if n.is_end() {
        ("end", String::new())
    } else {
        (
            "other",
            format!(
                "type {} subtype {} len {}",
                n.node_type,
                n.sub_type,
                n.data.len() + 4
            ),
        )
    };
    V::Obj(vec![("kind", V::s(kind)), ("detail", V::s(detail))])
}

fn option_v(v: &Variable<'_>, number: u16, ctx: &mut Ctx) -> V {
    let head = [
        ("name", V::s(name_of(v))),
        ("number", V::Num(u64::from(number))),
    ];
    let Ok(o) = LoadOption::parse(v.data) else {
        return V::Obj(
            head.into_iter()
                .chain([("error", V::s("not a valid EFI_LOAD_OPTION"))])
                .collect(),
        );
    };
    let mut path_error = V::Null;
    let walk = boot::device_path(o.file_path_list)
        .map_while(|node| node.map_err(|e| path_error = V::s(e.to_string())).ok());
    let nodes: Vec<V> = ctx.cap(walk).iter().map(node_v).collect();
    let a = o.attributes;
    V::Obj(
        head.into_iter()
            .chain([
                ("active", V::Bool(a.0 & boot::LoadAttributes::ACTIVE != 0)),
                ("hidden", V::Bool(a.0 & boot::LoadAttributes::HIDDEN != 0)),
                ("category", V::Num(u64::from(a.category()))),
                (
                    "description",
                    V::s(o.description.chars().collect::<String>()),
                ),
                ("optional_data_len", V::n(o.optional_data.len())),
                ("path_error", path_error),
                ("path", V::Arr(nodes)),
            ])
            .collect(),
    )
}

fn boot_cmd(bytes: &[u8], ctx: &mut Ctx) -> Result<V, Error> {
    let l = load(bytes)?;
    let global: Vec<&Variable<'_>> = l
        .vars
        .iter()
        .filter(|v| v.is_added() && v.vendor == EFI_GLOBAL_VARIABLE)
        .collect();
    let find = |name: &str| global.iter().find(|v| v.name.equals(name)).copied();
    let u16_of = |name: &str| {
        find(name)
            .and_then(|v| boot::u16_value(v.data).ok())
            .map_or(V::Null, |n| V::Num(u64::from(n)))
    };
    let mut order_error = V::Null;
    let order = match find("BootOrder").map(|v| boot::u16_array(v.data)) {
        None => V::Null,
        Some(Ok(it)) => V::Arr(
            ctx.cap(it)
                .into_iter()
                .map(|n| V::Num(u64::from(n)))
                .collect(),
        ),
        Some(Err(e)) => {
            order_error = V::s(e.to_string());
            V::Null
        }
    };
    let mut options = Vec::new();
    for v in &global {
        if let Some(name) = VariableName::new(v.name) {
            if let Some((OptionKind::Boot, number)) = boot::option_name(&name) {
                options.push((number, *v));
            }
        }
    }
    options.sort_by_key(|(n, _)| *n);
    let options = ctx
        .cap(options.into_iter())
        .into_iter()
        .map(|(n, v)| option_v(v, n, ctx))
        .collect();
    let mut root = store_head(&l);
    root.extend([
        ("boot_order", order),
        ("boot_order_error", order_error),
        ("boot_next", u16_of("BootNext")),
        ("boot_current", u16_of("BootCurrent")),
        ("timeout", u16_of("Timeout")),
        ("options", V::Arr(options)),
    ]);
    Ok(V::Obj(root))
}

// ---- main ----

struct Args {
    command: String,
    path: PathBuf,
    table: bool,
    limit: usize,
}

fn parse_args(args: &[OsString]) -> Option<Args> {
    let command = args.first()?.to_str()?.to_owned();
    let path = PathBuf::from(args.get(1)?);
    let (mut table, mut limit) = (false, None);
    let mut rest = args[2..].iter();
    while let Some(flag) = rest.next() {
        match flag.to_str()? {
            "--table" if !table => table = true,
            "--limit" if limit.is_none() => {
                let n: usize = rest.next()?.to_str()?.parse().ok()?;
                if n == 0 {
                    return None;
                }
                limit = Some(n);
            }
            _ => return None,
        }
    }
    Some(Args {
        command,
        path,
        table,
        limit: limit.unwrap_or(DEFAULT_LIMIT),
    })
}

fn read_file(path: &Path) -> std::io::Result<Vec<u8>> {
    // The bytes actually read are bounded: a device or a pipe reports a length of zero.
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_FILE + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_FILE {
        return Err(std::io::Error::other(format!(
            "larger than {MAX_FILE} bytes"
        )));
    }
    Ok(bytes)
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let Some(a) = parse_args(&args) else {
        eprintln!("{USAGE}");
        return ExitCode::from(4);
    };
    if !["sigs", "dbs", "vars", "boot"].contains(&a.command.as_str()) {
        eprintln!("{USAGE}");
        return ExitCode::from(4);
    }
    let bytes = match read_file(&a.path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("efikit-cli: {}: {e}", a.path.display());
            return ExitCode::from(4);
        }
    };
    let mut ctx = Ctx {
        limit: a.limit,
        truncated: false,
    };
    let result = match a.command.as_str() {
        "sigs" => sigs(&bytes, &mut ctx),
        "dbs" => dbs(&bytes, &mut ctx),
        "vars" => vars(&bytes, &mut ctx),
        _ => boot_cmd(&bytes, &mut ctx),
    };
    match result {
        Ok(V::Obj(mut fields)) => {
            let mut root = vec![
                ("verified", V::Bool(false)),
                ("note", V::s(NOTE)),
                ("truncated", V::Bool(ctx.truncated)),
            ];
            root.append(&mut fields);
            let doc = V::Obj(root);
            let mut out = String::new();
            if a.table {
                doc.table(0, &mut out);
            } else {
                doc.json(&mut out);
                out.push('\n');
            }
            // A reader that stops early (`| head`) is not an error.
            match std::io::stdout().write_all(out.as_bytes()) {
                Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => {
                    eprintln!("efikit-cli: {e}");
                    ExitCode::from(4)
                }
                _ => ExitCode::SUCCESS,
            }
        }
        Ok(_) => ExitCode::from(2),
        Err(e) => {
            eprintln!("efikit-cli: invalid input: {e}");
            ExitCode::from(2)
        }
    }
}
