//! `meta.uts-ns`: the search for `init_uts_ns`, the `struct new_utsname` a kernel image carries.
//!
//! The structure is six `char` arrays of `__NEW_UTS_LEN + 1` = 65 bytes: `sysname`, `nodename`, `release`,
//! `version`, `machine`, `domainname` (`include/uapi/linux/utsname.h`), initialised in `init/version-timestamp.c`
//! with `UTS_SYSNAME` (`"Linux"`), `CONFIG_DEFAULT_HOSTNAME`, `UTS_RELEASE`, `UTS_VERSION`, `UTS_MACHINE` and
//! `UTS_DOMAINNAME` (`"(none)"`, `include/linux/uts.h`). A static initialiser fills the rest of each array with
//! zeroes, which the search relies on. See `docs/sources.md`, "`init_uts_ns`, IKCONFIG and the version strings".

/// The size of one field, `__NEW_UTS_LEN + 1`.
pub const UTS_FIELD: usize = 65;

/// The size of the six fields together.
pub const UTS_NAME_LEN: usize = 6 * UTS_FIELD;

const SYSNAME: &[u8] = b"Linux\0";

/// One `struct new_utsname` found in an image. Every field is printable ASCII, without its NUL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct UtsName<'a> {
    /// Offset of `sysname` in the slice that was searched.
    pub offset: usize,
    /// `Linux`.
    pub sysname: &'a [u8],
    /// `CONFIG_DEFAULT_HOSTNAME`; can be empty.
    pub nodename: &'a [u8],
    /// `UTS_RELEASE`, what `uname -r` prints.
    pub release: &'a [u8],
    /// `UTS_VERSION`, from the `#`.
    pub version: &'a [u8],
    /// `UTS_MACHINE`, what `uname -m` prints.
    pub machine: &'a [u8],
    /// `(none)`.
    pub domainname: &'a [u8],
}

/// The text of one 65-byte field: printable ASCII, a NUL, then only zeroes.
fn field(d: &[u8], index: usize) -> Option<&[u8]> {
    let f = d.get(index * UTS_FIELD..(index + 1) * UTS_FIELD)?;
    let n = f.iter().position(|&b| b == 0)?;
    let (text, pad) = f.split_at_checked(n)?;
    let printable = text.iter().all(|b| (0x20..0x7f).contains(b));
    (printable && pad.iter().all(|&b| b == 0)).then_some(text)
}

impl<'a> UtsName<'a> {
    /// Reads the structure at the start of `d`, or `None` when the bytes do not have its shape: `sysname`
    /// `Linux`, a release that starts with a digit and holds a dot, a version that starts with `#`, a machine
    /// name without blanks, and `domainname` `(none)`.
    #[must_use]
    pub fn parse(d: &'a [u8]) -> Option<Self> {
        if !d.starts_with(SYSNAME) {
            return None;
        }
        let u = UtsName {
            offset: 0,
            sysname: field(d, 0)?,
            nodename: field(d, 1)?,
            release: field(d, 2)?,
            version: field(d, 3)?,
            machine: field(d, 4)?,
            domainname: field(d, 5)?,
        };
        let shaped = u.release.first().is_some_and(u8::is_ascii_digit)
            && u.release.contains(&b'.')
            && u.version.first() == Some(&b'#')
            && !u.machine.is_empty()
            && !u.machine.contains(&b' ')
            && u.domainname == b"(none)";
        shaped.then_some(u)
    }

    /// True when a build version follows the `#`: the structure of the final link, not the placeholder
    /// (`# SMP ...`) the kernel links first.
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.version.get(1).is_some_and(|&c| c != b' ')
    }
}

/// Every `struct new_utsname`-shaped run in an image, in file order: see [`find_uts_names`].
#[derive(Debug, Clone)]
pub struct UtsNames<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Iterator for UtsNames<'a> {
    type Item = UtsName<'a>;

    fn next(&mut self) -> Option<UtsName<'a>> {
        loop {
            let tail = self.data.get(self.pos..)?;
            let rel = tail.iter().position(|&b| b == b'L')?;
            let at = self.pos + rel;
            self.pos = at + 1;
            if let Some(mut u) = self.data.get(at..).and_then(UtsName::parse) {
                u.offset = at;
                self.pos = at + UTS_NAME_LEN;
                return Some(u);
            }
        }
    }
}

/// Iterates over every run of bytes in `d` that has the shape of `init_uts_ns`'s name (see [`UtsName::parse`]).
///
/// The work is bounded by the length of `d`: a position costs more than a few bytes only when it starts with
/// `Linux` and its NUL, and two such runs cannot overlap inside one field. It is a heuristic: an image can hold
/// more than one copy, and nothing here says which one the kernel uses.
#[must_use]
pub fn find_uts_names(d: &[u8]) -> UtsNames<'_> {
    UtsNames { data: d, pos: 0 }
}

/// The name of an image: the last one with a build version, or the last one at all.
///
/// A kernel image can hold the placeholder before the final structure, and an Alpine 7.3.7 `vmlinux` holds two
/// identical complete copies of which the later one is `init_uts_ns` in its `System.map`. `None` when nothing has
/// the shape.
#[must_use]
pub fn find_uts_name(d: &[u8]) -> Option<UtsName<'_>> {
    let mut last = None;
    let mut complete = None;
    for u in find_uts_names(d) {
        if u.is_complete() {
            complete = Some(u);
        }
        last = Some(u);
    }
    complete.or(last)
}
