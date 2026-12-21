//! Facts the library reads from the image bytes beyond what [`vmlinuxkit::identify`] puts in the `Report`:
//! the PE section table, `kernel_info`, and, for an ELF `vmlinux`, its program headers, notes and banner.

use vmlinuxkit::{
    Banner, Error, KernelInfo, Kind, KnownNote, PeImage, Report, Vmlinux, find_banner,
};

/// Everything gathered from one image; each part is `None` when the image does not have it.
pub struct Extra<'a> {
    pub pe: Option<PeImage<'a>>,
    pub kernel_info: Option<KernelInfo<'a>>,
    /// Why `kernel_info` could not be read, when the header names one.
    pub kernel_info_issue: Option<Error>,
    pub vmlinux: Option<Vmlinux<'a>>,
    /// The banner found by a search; it is a heuristic result, not a parsed field.
    pub banner: Option<Banner<'a>>,
}

impl<'a> Extra<'a> {
    pub fn gather(r: &Report<'a>, data: &'a [u8]) -> Self {
        let pe = r.efi_stub.and_then(|_| PeImage::parse(data).ok());
        let (kernel_info, kernel_info_issue) = match r.x86.as_ref().map(|x| x.kernel_info(data)) {
            Some(Ok(k)) => (k, None),
            Some(Err(e)) => (None, Some(e)),
            None => (None, None),
        };
        let vmlinux = if r.kind == Kind::Elf {
            Vmlinux::parse(data).ok()
        } else {
            None
        };
        let banner = if r.kind == Kind::Elf {
            find_banner(data)
        } else {
            None
        };
        Self {
            pe,
            kernel_info,
            kernel_info_issue,
            vmlinux,
            banner,
        }
    }
}

/// The most bytes of a build salt that are printed. The note says how long it is, up to the size of the file, and
/// escaping can print six characters for a byte; a `CONFIG_BUILD_SALT` is a short string.
pub const MAX_SALT: usize = 256;

/// The part of a build salt that is printed.
pub fn salt_shown(salt: &[u8]) -> &[u8] {
    salt.get(..MAX_SALT).unwrap_or(salt)
}

/// Lower-case hex of at most `cap` bytes.
pub fn hex(b: &[u8], cap: usize) -> String {
    use std::fmt::Write;
    let mut s = String::new();
    for x in b.iter().take(cap) {
        let _ = write!(s, "{x:02x}");
    }
    s
}

/// A short name for a note this crate decodes.
pub fn known_name(k: &KnownNote<'_>) -> &'static str {
    match k {
        KnownNote::XenPhys32Entry(_) => "xen-phys32-entry",
        KnownNote::XenPhys32Reloc { .. } => "xen-phys32-reloc",
        KnownNote::LinuxBuildSalt(_) => "linux-build-salt",
        KnownNote::GnuBuildId(_) => "gnu-build-id",
        _ => "unknown",
    }
}
