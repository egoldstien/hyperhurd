//! `fatkit-cli`: look inside a FAT12, FAT16 or FAT32 volume image without mounting it: a raw volume, or a partition of
//! a raw disk image or VHDX. Read-only: the image is opened for reading and nothing in it is ever changed. See
//! `README.md` for the plan and what exists.

/// `println!` that gives the failed write back instead of panicking: a closed pipe is an ordinary way to stop.
macro_rules! say {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        writeln!(std::io::stdout().lock(), $($arg)*).map_err(|e| e.to_string())?
    }};
}

/// `eprintln!` that does not panic: a message with nowhere to go is dropped and the work carries on.
macro_rules! warn {
    ($($arg:tt)*) => {{
        use std::io::Write as _;
        let _ = writeln!(std::io::stderr().lock(), $($arg)*);
    }};
}

mod args;
mod disk;
mod extract;
mod partitions;
mod render;
mod window;

use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

use args::{Args, DEFAULT_MAX_BYTES, USAGE};
use disk::Disk;
use diskkit::source::{ByteSource as _, Slice};
use fatkit::chain::chain_len;
use fatkit::dir::Entry;
use fatkit::volume::{DirRef, Volume};
use window::Window;

/// The most entries `ls` lists, so its output and memory stay bounded (policy).
const LS_MAX_ENTRIES: u64 = 100_000;

fn main() -> ExitCode {
    // `args` panics on an argument that is not Unicode
    let result = std::env::args_os()
        .skip(1)
        .map(|a| {
            a.into_string()
                .map_err(|a| format!("argument {a:?} is not valid Unicode"))
        })
        .collect::<Result<Vec<_>, _>>()
        .and_then(args::parse)
        .and_then(|a| run(&a));
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            warn!("fatkit-cli: {message}");
            ExitCode::FAILURE
        }
    }
}

fn open(a: &Args, image: &str) -> Result<Volume<Window>, String> {
    if let Some(number) = a.partition {
        return open_partition(image, number);
    }
    // With no window asked for, the volume is the whole disk, which for a VHDX is the virtual one.
    let disk = if a.offset.is_none() && a.length.is_none() {
        Disk::detect(image)?
    } else {
        Disk::raw(image)?
    };
    let offset = a.offset.unwrap_or(0);
    let available = disk
        .len()
        .checked_sub(offset)
        .ok_or("--offset is past the end of the image")?;
    let len = a.length.unwrap_or(available);
    if len > available {
        return Err("--length is past the end of the image".to_string());
    }
    let window = Slice::new(disk, offset, len).map_err(|e| e.to_string())?;
    Volume::open(Window(window)).map_err(|e| format!("not a FAT volume: {e}"))
}

fn open_partition(image: &str, number: usize) -> Result<Volume<Window>, String> {
    let disk = Disk::detect(image)?;
    let table = partitions::read(&disk).map_err(|e| format!("{image}: {e}"))?;
    note(image, &table);
    let range = partitions::select(&table, number)?;
    let window = Slice::from_range(disk, range).map_err(|e| e.to_string())?;
    Volume::open(Window(window)).map_err(|e| format!("partition {number}: not a FAT volume: {e}"))
}

fn note(image: &str, table: &partitions::Table) {
    for n in &table.notes {
        warn!("fatkit-cli: {image}: {n}");
    }
}

fn list_partitions(a: &Args, image: &str) -> Result<(), String> {
    if a.partition.is_some() || a.offset.is_some() || a.length.is_some() {
        return Err(
            "partitions reads the whole disk: no --partition, --offset or --length".to_string(),
        );
    }
    let disk = Disk::detect(image)?;
    let table = partitions::read(&disk).map_err(|e| format!("{image}: {e}"))?;
    note(image, &table);
    writeln!(
        std::io::stdout().lock(),
        "{}",
        partitions::render(&table, a.json)
    )
    .map_err(|e| e.to_string())
}

fn run(a: &Args) -> Result<(), String> {
    let p = &a.positional;
    let (Some(cmd), Some(image)) = (p.first(), p.get(1)) else {
        return Err(USAGE.to_string());
    };
    let rest = &p[2..];
    if cmd == "partitions" {
        if !rest.is_empty() {
            return Err(USAGE.to_string());
        }
        return list_partitions(a, image);
    }
    let vol = open(a, image)?;
    match (cmd.as_str(), rest) {
        ("info", []) => info(&vol, a.json),
        ("ls", []) => list(&vol, a, "/"),
        ("ls", [path]) => list(&vol, a, path),
        ("stat", [path]) => stat(&vol, a.json, path),
        ("cat", [path]) => cat(&vol, a, path),
        ("extract", [path, dest]) => extract_cmd(&vol, a, path, dest),
        _ => Err(USAGE.to_string()),
    }
}

fn is_root(path: &str) -> bool {
    path.trim_matches(['/', '\\']).is_empty()
}

fn find(vol: &Volume<Window>, path: &str) -> Result<Entry, String> {
    vol.resolve(path)
        .map_err(|e| format!("{path}: {e}"))?
        .ok_or_else(|| format!("{path}: not found"))
}

fn dir_of(vol: &Volume<Window>, path: &str) -> Result<DirRef, String> {
    if is_root(path) {
        Ok(vol.root())
    } else {
        find(vol, path)?
            .dir_ref()
            .map_err(|e| format!("{path}: {e}"))
    }
}

fn info(vol: &Volume<Window>, json: bool) -> Result<(), String> {
    let g = vol.geometry();
    let i = vol.info();
    let label = String::from_utf8_lossy(&i.volume_label)
        .trim_end()
        .to_string();
    let serial = i.volume_id.map(|v| format!("{v:08X}"));
    if json {
        say!(
            "{{\"type\": {}, \"bytes_per_sector\": {}, \"sectors_per_cluster\": {}, \"data_clusters\": {}, \"fats\": {}, \"serial\": {}, \"label\": {}}}",
            render::json_string(&format!("{:?}", g.kind)),
            g.bytes_per_sector,
            g.sectors_per_cluster,
            g.cluster_count,
            g.num_fats,
            serial
                .as_ref()
                .map_or_else(|| "null".to_string(), |s| render::json_string(s)),
            render::json_string(&label),
        );
    } else {
        say!("type            {:?}", g.kind);
        say!("bytes/sector    {}", g.bytes_per_sector);
        say!("sectors/cluster {}", g.sectors_per_cluster);
        say!("data clusters   {}", g.cluster_count);
        say!("fats            {}", g.num_fats);
        if let Some(s) = serial {
            say!("serial          {s}");
        }
        say!("label           {}", render::printable(&label));
    }
    Ok(())
}

fn list(vol: &Volume<Window>, a: &Args, path: &str) -> Result<(), String> {
    let dir = dir_of(vol, path)?;
    // Only the entries are held, each with its depth: the paths are built one at a time as they are written, so
    // that a deep tree costs no more memory than a flat one.
    let entries: Vec<(usize, Entry)> = if a.recursive {
        extract::collect_tree(vol, dir, LS_MAX_ENTRIES).map_err(|e| format!("{path}: {e}"))?
    } else {
        let mut entries = Vec::new();
        for (n, item) in vol
            .read_dir(dir)
            .map_err(|e| format!("{path}: {e}"))?
            .enumerate()
        {
            if n as u64 >= LS_MAX_ENTRIES {
                return Err(format!("{path}: more than {LS_MAX_ENTRIES} entries"));
            }
            let e = item.map_err(|e| format!("{path}: {e}"))?;
            // volume labels and invalid entries are not files or directories
            if matches!(
                e.class(),
                fatkit::dirent::ShortClass::File | fatkit::dirent::ShortClass::Directory
            ) {
                entries.push((0, e));
            }
        }
        entries
    };
    write_listing(&entries, a).map_err(|e| e.to_string())
}

fn write_listing(entries: &[(usize, Entry)], a: &Args) -> std::io::Result<()> {
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    let mut stack: Vec<String> = Vec::new();
    if a.json {
        write!(out, "[")?;
    }
    for (n, (depth, e)) in entries.iter().enumerate() {
        let rel = a.recursive.then(|| {
            stack.truncate(*depth);
            stack.push(e.name());
            stack.join("/")
        });
        let v = render::view(e);
        if a.json {
            let comma = if n == 0 { "" } else { ",\n " };
            write!(out, "{comma}{}", render::json_entry(rel.as_deref(), &v))?;
        } else {
            writeln!(out, "{}", render::human_line(rel.as_deref(), &v))?;
        }
    }
    if a.json {
        writeln!(out, "]")?;
    }
    out.flush()
}

fn stat(vol: &Volume<Window>, json: bool, path: &str) -> Result<(), String> {
    if is_root(path) {
        if json {
            say!("{{\"path\": \"/\", \"type\": \"directory\", \"root\": true}}");
        } else {
            say!(
                "path            /\ntype            directory (the root, which has no entry of its own)"
            );
        }
        return Ok(());
    }
    let e = find(vol, path)?;
    let v = render::view(&e);
    let geo = vol.geometry();
    let (clusters, mismatch): (Option<u32>, Option<(bool, bool)>) = if e.is_directory() {
        (chain_len(vol.source(), geo, e.first_cluster).ok(), None)
    } else {
        match vol.file_report(&e) {
            Ok(r) => (
                Some(r.chain_clusters),
                Some((r.size_exceeds_chain, r.chain_longer_than_size)),
            ),
            Err(_) => (None, None),
        }
    };
    if json {
        let base = render::json_entry(Some(path), &v);
        let extra = format!(
            ", \"chain_clusters\": {}, \"size_exceeds_chain\": {}, \"chain_longer_than_size\": {}",
            clusters.map_or_else(|| "null".to_string(), |c| c.to_string()),
            mismatch.map_or_else(|| "null".to_string(), |m| m.0.to_string()),
            mismatch.map_or_else(|| "null".to_string(), |m| m.1.to_string()),
        );
        say!("{}{extra}}}", &base[..base.len() - 1]);
    } else {
        say!("path            {}", render::printable(path));
        say!("name            {}", render::printable(&v.name));
        say!("short name      {}", render::printable(&v.short_name));
        say!(
            "long name       {}",
            if v.has_long_name { "yes" } else { "no" }
        );
        say!("type            {}", v.kind);
        say!("size            {}", v.size);
        say!(
            "attributes      {}",
            if v.attributes.is_empty() {
                "none".to_string()
            } else {
                v.attributes.join(", ")
            }
        );
        say!("first cluster   {}", v.first_cluster);
        say!("modified        {}", v.modified.as_deref().unwrap_or("-"));
        say!("created         {}", v.created.as_deref().unwrap_or("-"));
        say!("accessed        {}", v.accessed.as_deref().unwrap_or("-"));
        say!(
            "chain clusters  {}",
            clusters.map_or_else(|| "unreadable".to_string(), |c| c.to_string())
        );
        if let Some((exceeds, longer)) = mismatch {
            if exceeds {
                say!("warning         the size field claims more than the cluster chain holds");
            }
            if longer {
                say!("warning         the chain is longer than the size field needs");
            }
        }
    }
    Ok(())
}

fn cap(a: &Args) -> u64 {
    a.max_bytes.unwrap_or(DEFAULT_MAX_BYTES)
}

fn cat(vol: &Volume<Window>, a: &Args, path: &str) -> Result<(), String> {
    let entry = find(vol, path)?;
    if entry.is_directory() {
        return Err(format!("{path}: is a directory"));
    }
    let report = vol
        .file_report(&entry)
        .map_err(|e| format!("{path}: {e}"))?;
    let cap = cap(a);
    if u64::from(entry.size()) > cap {
        return Err(format!(
            "{path}: {} bytes is over the cap of {cap} bytes; raise it explicitly with --max-bytes",
            entry.size()
        ));
    }
    if report.size_exceeds_chain {
        warn!(
            "fatkit-cli: {path}: the size field claims more than the cluster chain holds; output is cut short"
        );
    }
    let mut out = std::io::stdout().lock();
    let mut buf = vec![0u8; 64 * 1024];
    let mut reader = vol
        .file_reader(&entry)
        .map_err(|e| format!("{path}: {e}"))?;
    loop {
        let n = reader.read(&mut buf).map_err(|e| format!("{path}: {e}"))?;
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n]).map_err(|e| e.to_string())?;
    }
    out.flush().map_err(|e| e.to_string())
}

fn extract_cmd(vol: &Volume<Window>, a: &Args, path: &str, dest: &str) -> Result<(), String> {
    let entry = if is_root(path) {
        None
    } else {
        Some(find(vol, path)?)
    };
    let s = extract::extract(vol, entry.as_ref(), Path::new(dest), cap(a))?;
    warn!(
        "extracted {} files and {} directories ({} bytes) to {dest}",
        s.files, s.directories, s.bytes
    );
    Ok(())
}
