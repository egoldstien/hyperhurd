//! The one door from a path in a message to an open handle (`docs/mcp.md` section 7).
//!
//! Limits of what `std` offers without `unsafe`, so the whole rule is not met (row `mcp.paths` stays open): the final
//! path is taken by resolving the path again while the handle is held, not from the handle itself (except on Linux), and
//! on Windows a hard link cannot be counted. Holding the handle without delete sharing keeps Windows from renaming or
//! replacing the file in the meantime.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

use crate::text::is_unsafe_char;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PathError {
    Denied,
    NotFound,
}

/// An open file or directory proven to be under a root. The handle is kept while the path is used.
pub(crate) struct Allowed {
    pub(crate) file: File,
    /// The resolved path, for the server's own use; never put in a result.
    pub(crate) path: PathBuf,
}

/// The components of an absolute path, or `None` for any refused form: relative, UNC, device, `\\?\`, an alternate data
/// stream, an 8.3 short name, `.` or `..`, a trailing dot or space, a device name, a control character.
fn components(text: &str) -> Option<Vec<&str>> {
    if text.len() > 4096 || text.chars().any(is_unsafe_char) {
        return None;
    }
    let windows = cfg!(windows);
    let mut parts = text.split(|c: char| c == '/' || (windows && c == '\\'));
    let first = parts.next()?;
    let drive = first.len() == 2
        && first.ends_with(':')
        && first.starts_with(|c: char| c.is_ascii_alphabetic());
    // A UNC or device path starts with a separator, so its first part is empty and is not a drive.
    if (windows && !drive) || (!windows && !first.is_empty()) {
        return None;
    }
    let mut out = if windows { vec![first] } else { Vec::new() };
    for part in parts.filter(|p| !p.is_empty()) {
        if part == "." || part == ".." {
            return None;
        }
        if windows
            && (part.ends_with(['.', ' '])
                || part.contains(':')
                || short_form(part)
                || device(part))
        {
            return None;
        }
        out.push(part);
    }
    Some(out)
}

fn short_form(part: &str) -> bool {
    part.as_bytes()
        .windows(2)
        .any(|w| matches!(w, [b'~', d] if d.is_ascii_digit()))
}

fn device(part: &str) -> bool {
    let stem = part.split('.').next().unwrap_or("").trim_end();
    let stem = stem.to_ascii_lowercase();
    matches!(
        stem.as_str(),
        "con" | "prn" | "aux" | "nul" | "conin$" | "conout$"
    ) || (stem.len() == 4
        && (stem.starts_with("com") || stem.starts_with("lpt"))
        && stem.ends_with(|c: char| c.is_ascii_digit()))
}

/// The parts of `path` below `root`, compared as text, so that nothing outside every root is ever touched.
fn below<'a>(path: &[&'a str], root: &str) -> Option<Vec<&'a str>> {
    let root = components(root.strip_prefix(r"\\?\").unwrap_or(root))?;
    let same = |(a, b): (&&str, &&str)| {
        if cfg!(windows) {
            a.to_lowercase() == b.to_lowercase()
        } else {
            a == b
        }
    };
    path.get(..root.len())?
        .iter()
        .zip(&root)
        .all(same)
        .then(|| path.get(root.len()..).unwrap_or_default().to_vec())
}

fn is_link(m: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // FILE_ATTRIBUTE_REPARSE_POINT
        if m.file_attributes() & 0x400 != 0 {
            return true;
        }
    }
    m.file_type().is_symlink()
}

/// Every component below `root` exists and is not a link.
fn walk(root: &Path, rest: &[&str]) -> Result<PathBuf, PathError> {
    let mut path = root.to_path_buf();
    for part in rest {
        path.push(part);
        match fs::symlink_metadata(&path) {
            Ok(m) if is_link(&m) => return Err(PathError::Denied),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Err(PathError::NotFound),
            Err(_) => return Err(PathError::Denied),
        }
    }
    Ok(path)
}

fn open_handle(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_SHARE_READ only; FILE_FLAG_OPEN_REPARSE_POINT and FILE_FLAG_BACKUP_SEMANTICS (for directories).
        options
            .share_mode(1)
            .custom_flags(0x0020_0000 | 0x0200_0000);
    }
    options.open(path)
}

/// Whether the open handle is what the resolved path still names, and a file has one name.
fn handle_is_sound(file: &File, path: &Path, m: &Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let Ok(named) = fs::symlink_metadata(path) else {
            return false;
        };
        if (named.dev(), named.ino()) != (m.dev(), m.ino()) || (m.is_file() && m.nlink() > 1) {
            return false;
        }
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let link = format!("/proc/self/fd/{}", file.as_raw_fd());
        if fs::read_link(link).ok().as_deref() != Some(path) {
            return false;
        }
    }
    let _ = (file, path, m);
    true
}

/// Opens `text` if it names a regular file (or, with `directory`, a directory) under one of `roots`.
pub(crate) fn open(text: &str, roots: &[PathBuf], directory: bool) -> Result<Allowed, PathError> {
    let parts = components(text).ok_or(PathError::Denied)?;
    for root in roots {
        let Ok(canonical) = fs::canonicalize(root) else {
            continue;
        };
        let Some(rest) = [root, &canonical]
            .iter()
            .find_map(|form| below(&parts, form.to_str()?))
        else {
            continue;
        };
        let path = walk(&canonical, &rest)?;
        let file = open_handle(&path).map_err(|_| PathError::Denied)?;
        let m = file.metadata().map_err(|_| PathError::Denied)?;
        let kind = if directory { m.is_dir() } else { m.is_file() };
        // Checked again with the handle held.
        let resolved = fs::canonicalize(&path).map_err(|_| PathError::Denied)?;
        walk(&canonical, &rest)?;
        if is_link(&m)
            || !kind
            || !resolved.starts_with(&canonical)
            || !handle_is_sound(&file, &resolved, &m)
        {
            return Err(PathError::Denied);
        }
        return Ok(Allowed {
            file,
            path: resolved,
        });
    }
    Err(PathError::Denied)
}
