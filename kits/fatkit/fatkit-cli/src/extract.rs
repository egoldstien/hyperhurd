//! `extract`: copy a file or a directory tree out of the volume onto this machine.
//!
//! Names come from an untrusted volume, so every component is cleaned before it touches the file system, nothing
//! is ever overwritten (files are created new), the total is checked against the cap before the first byte is
//! written, and the library's depth cap and cycle check bound the tree.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use fatkit::ByteSource;
use fatkit::dir::Entry;
use fatkit::dirent::ShortClass;
use fatkit::volume::{DirRef, Volume};

use crate::render;

/// The most entries one extraction handles (policy).
pub const MAX_EXTRACT_ENTRIES: u64 = 100_000;

/// Device names Windows may take for a device whatever follows the first dot, compared in ASCII upper case.
/// Which of them a given Windows release honours differs; prefixing one that it does not costs only the prefix.
const RESERVED: [&str; 32] = [
    "CON",
    "PRN",
    "AUX",
    "NUL",
    "CONIN$",
    "CONOUT$",
    "COM0",
    "COM1",
    "COM2",
    "COM3",
    "COM4",
    "COM5",
    "COM6",
    "COM7",
    "COM8",
    "COM9",
    "COM\u{b9}",
    "COM\u{b2}",
    "COM\u{b3}",
    "LPT0",
    "LPT1",
    "LPT2",
    "LPT3",
    "LPT4",
    "LPT5",
    "LPT6",
    "LPT7",
    "LPT8",
    "LPT9",
    "LPT\u{b9}",
    "LPT\u{b2}",
    "LPT\u{b3}",
];

/// One path component made safe to create on any common host file system. The result is never empty, `.` or `..`,
/// never contains a separator or a control character, never ends in a dot or a space and is never a device name.
pub fn clean_component(name: &str) -> String {
    let mut s: String = name
        .chars()
        .map(|c| {
            if c.is_control() || "<>:\"/\\|?*".contains(c) {
                '_'
            } else {
                c
            }
        })
        .collect();
    while s.ends_with('.') || s.ends_with(' ') {
        s.pop();
    }
    if s.is_empty() {
        return "_".to_string();
    }
    let stem = s.split('.').next().unwrap_or("").trim_end_matches(' ');
    if RESERVED.contains(&stem.to_ascii_uppercase().as_str()) {
        s.insert(0, '_');
    }
    s
}

/// What an extraction did.
pub struct Summary {
    pub files: u64,
    pub directories: u64,
    pub bytes: u64,
}

fn copy_file<S: ByteSource>(vol: &Volume<S>, entry: &Entry, dest: &Path) -> Result<u64, String> {
    let mut out = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(dest)
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                format!(
                    "{}: already exists (two names collide after cleaning); extract never overwrites",
                    dest.display()
                )
            } else {
                format!("{}: {e}", dest.display())
            }
        })?;
    // The file was created just above, so it is ours to remove: a part of a file must not be left looking whole.
    let copied = copy_data(vol, entry, &mut out, dest);
    drop(out);
    copied.inspect_err(|_| {
        let _ = fs::remove_file(dest);
    })
}

fn copy_data<S: ByteSource>(
    vol: &Volume<S>,
    entry: &Entry,
    out: &mut File,
    dest: &Path,
) -> Result<u64, String> {
    let mut buf = vec![0u8; 64 * 1024];
    let mut offset = 0u64;
    let mut reader = vol
        .file_reader(entry)
        .map_err(|e| format!("{}: {e}", render::printable(&entry.name())))?;
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("{}: {e}", render::printable(&entry.name())))?;
        if n == 0 {
            break;
        }
        out.write_all(&buf[..n])
            .map_err(|e| format!("{}: {e}", dest.display()))?;
        offset += n as u64;
    }
    if offset < u64::from(entry.size()) {
        warn!(
            "fatkit-cli: {}: the size field claims more than the cluster chain holds; the copy is cut short",
            render::printable(&entry.name())
        );
    }
    Ok(offset)
}

/// The files and directories below `dir` in walk order, each with its depth (0 for `dir`'s own entries). A
/// directory comes before what it holds. No paths are kept: see [`clean_component`] and the depths.
pub fn collect_tree<S: ByteSource>(
    vol: &Volume<S>,
    dir: DirRef,
    budget: u64,
) -> Result<Vec<(usize, Entry)>, fatkit::Error> {
    let mut items = Vec::new();
    vol.walk_dir_with_budget(dir, budget, &mut |w| {
        items.push((w.depth, w.entry.clone()));
        Ok(())
    })?;
    Ok(items)
}

/// Create the listed directories and files under `dest`.
fn write_tree<S: ByteSource>(
    vol: &Volume<S>,
    items: &[(usize, Entry)],
    dest: &Path,
    summary: &mut Summary,
) -> Result<(), String> {
    let mut stack: Vec<String> = Vec::new();
    for (depth, e) in items {
        stack.truncate(*depth);
        stack.push(clean_component(&e.name()));
        let mut path: PathBuf = dest.to_path_buf();
        path.extend(&stack);
        if e.is_directory() {
            fs::create_dir(&path).map_err(|err| {
                format!(
                    "{}: {err} (two names may collide after cleaning)",
                    path.display()
                )
            })?;
            summary.directories += 1;
        } else {
            summary.bytes += copy_file(vol, e, &path)?;
            summary.files += 1;
        }
    }
    Ok(())
}

/// Extract `entry` (a file, or a directory as `dir`) to `dest`, which must not exist.
pub fn extract<S: ByteSource>(
    vol: &Volume<S>,
    entry: Option<&Entry>,
    dest: &Path,
    max_bytes: u64,
) -> Result<Summary, String> {
    // not `exists`, which follows links: a dangling one is something at the destination too
    if dest.symlink_metadata().is_ok() {
        return Err(format!(
            "{}: already exists; extract never overwrites",
            dest.display()
        ));
    }
    let mut summary = Summary {
        files: 0,
        directories: 0,
        bytes: 0,
    };
    let dir: DirRef = match entry {
        None => vol.root(),
        Some(e) if e.is_directory() => e.dir_ref().map_err(|e| e.to_string())?,
        Some(e) => {
            if e.class() != ShortClass::File {
                return Err("not a file or directory".to_string());
            }
            if u64::from(e.size()) > max_bytes {
                return Err(too_big(u64::from(e.size()), max_bytes));
            }
            summary.bytes = copy_file(vol, e, dest)?;
            summary.files = 1;
            return Ok(summary);
        }
    };

    // Preflight: list the tree, sum the sizes, refuse before anything is written.
    let items = collect_tree(vol, dir, MAX_EXTRACT_ENTRIES)
        .map_err(|e| format!("listing the tree: {e}"))?;
    let total = items
        .iter()
        .filter(|(_, e)| !e.is_directory())
        .fold(0u64, |sum, (_, e)| sum.saturating_add(u64::from(e.size())));
    if total > max_bytes {
        return Err(too_big(total, max_bytes));
    }

    fs::create_dir(dest).map_err(|e| format!("{}: {e}", dest.display()))?;
    summary.directories += 1;
    write_tree(vol, &items, dest, &mut summary).map_err(|e| {
        format!(
            "{e}\nthe extraction is incomplete: what was written before this is left in {}",
            dest.display()
        )
    })?;
    Ok(summary)
}

fn too_big(size: u64, cap: u64) -> String {
    format!("{size} bytes is over the cap of {cap} bytes; raise it explicitly with --max-bytes")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn components_are_made_safe() {
        assert_eq!(clean_component("plain name.txt"), "plain name.txt");
        assert_eq!(
            clean_component("a/b\\c:d*e?f\"g<h>i|j"),
            "a_b_c_d_e_f_g_h_i_j"
        );
        assert_eq!(clean_component(".."), "_");
        assert_eq!(clean_component("."), "_");
        assert_eq!(clean_component(""), "_");
        assert_eq!(clean_component("trail. . "), "trail");
        assert_eq!(clean_component("esc\u{1b}[2J\n"), "esc_[2J_");
        for dev in ["CON", "con", "Nul.txt", "COM1", "lpt9.log", "AUX."] {
            assert!(clean_component(dev).starts_with('_'), "{dev}");
        }
        // the superscript digits, the console handles, port 0, and a space before the extension
        for dev in [
            "COM\u{b9}",
            "com\u{b2}.txt",
            "LPT\u{b3}",
            "COM0",
            "lpt0.log",
            "CONIN$",
            "conout$.txt",
            "NUL .txt",
            "CON  .tar.gz",
        ] {
            assert!(clean_component(dev).starts_with('_'), "{dev}");
        }
        assert_eq!(clean_component("CONSOLE"), "CONSOLE");
        for hostile in [
            "../../etc/passwd",
            "..\\..\\x",
            "C:\\Windows",
            "/abs",
            "\\\\server\\share",
        ] {
            let c = clean_component(hostile);
            assert!(
                !c.contains(['/', '\\', ':']) && c != "..",
                "{hostile} -> {c}"
            );
        }
    }
}
