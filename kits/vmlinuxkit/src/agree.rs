//! `meta.version-agree`: do the places an image states its version say the same thing?
//!
//! The x86 `kernel_version` string is `UTS_RELEASE " (" LINUX_COMPILE_BY "@" LINUX_COMPILE_HOST ") " UTS_VERSION`
//! (`arch/x86/boot/version.c`), so it repeats parts of the banner (`init/version-timestamp.c`) and of
//! `init_uts_ns`. A unified kernel image's `.uname` section holds the release alone.

use crate::meta::Banner;
use crate::uts::UtsName;

/// Whether two sources agree.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Agreement {
    /// Every part both of them carry is the same.
    Agree,
    /// Some part both of them carry differs.
    Disagree,
    /// At least one of the two was not given.
    Absent,
}

/// The pairwise answer for the four places a version is stated. A field is named for the two it compares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct VersionAgreement {
    /// The setup header's `kernel_version` string and the banner.
    pub header_banner: Agreement,
    /// The `kernel_version` string and `init_uts_ns`.
    pub header_uts: Agreement,
    /// The `kernel_version` string and `.uname`.
    pub header_uname: Agreement,
    /// The banner and `init_uts_ns`.
    pub banner_uts: Agreement,
    /// The banner and `.uname`.
    pub banner_uname: Agreement,
    /// `init_uts_ns` and `.uname`.
    pub uts_uname: Agreement,
}

impl VersionAgreement {
    /// True when no pair disagrees. It does not say that any pair was compared.
    #[must_use]
    pub fn no_disagreement(&self) -> bool {
        ![
            self.header_banner,
            self.header_uts,
            self.header_uname,
            self.banner_uts,
            self.banner_uname,
            self.uts_uname,
        ]
        .contains(&Agreement::Disagree)
    }
}

/// The parts one source carries.
#[derive(Clone, Copy)]
struct Parts<'a> {
    release: &'a [u8],
    /// `user@host`, split at the last `@`.
    builder: Option<(&'a [u8], &'a [u8])>,
    version: Option<&'a [u8]>,
}

fn header_parts(s: &[u8]) -> Parts<'_> {
    let space = s.iter().position(|&b| b == b' ').unwrap_or(s.len());
    let mut parts = Parts {
        release: s.get(..space).unwrap_or(s),
        builder: None,
        version: None,
    };
    let Some(rest) = s.get(space..).and_then(|r| r.strip_prefix(b" (")) else {
        return parts;
    };
    let Some(close) = rest.windows(2).position(|w| w == b") ") else {
        return parts;
    };
    let by_host = rest.get(..close).unwrap_or(&[]);
    if let Some(at) = by_host.iter().rposition(|&c| c == b'@') {
        parts.builder = by_host.get(..at).zip(by_host.get(at + 1..));
    }
    parts.version = rest.get(close + 2..);
    parts
}

fn compare(a: Option<Parts<'_>>, b: Option<Parts<'_>>) -> Agreement {
    let (Some(a), Some(b)) = (a, b) else {
        return Agreement::Absent;
    };
    let builder = a.builder.zip(b.builder).is_none_or(|(x, y)| x == y);
    let version = a.version.zip(b.version).is_none_or(|(x, y)| x == y);
    if a.release == b.release && builder && version {
        Agreement::Agree
    } else {
        Agreement::Disagree
    }
}

/// Compares whichever of the four sources the caller has: the x86 `kernel_version` string
/// ([`crate::X86Setup::version_string`]), the banner found in the `vmlinux`, `init_uts_ns` and a UKI's `.uname`
/// (trailing NULs and newlines are ignored).
#[must_use]
pub fn version_agreement(
    header: Option<&[u8]>,
    banner: Option<&Banner<'_>>,
    uts: Option<&UtsName<'_>>,
    uname: Option<&[u8]>,
) -> VersionAgreement {
    let header = header.map(header_parts);
    let banner = banner.map(|b| Parts {
        release: b.release,
        builder: b.user.zip(b.host),
        version: b.uts_version,
    });
    let uts = uts.map(|u| Parts {
        release: u.release,
        builder: None,
        version: Some(u.version),
    });
    let uname = uname.map(|mut u| {
        while let [rest @ .., 0 | b'\n'] = u {
            u = rest;
        }
        Parts {
            release: u,
            builder: None,
            version: None,
        }
    });
    VersionAgreement {
        header_banner: compare(header, banner),
        header_uts: compare(header, uts),
        header_uname: compare(header, uname),
        banner_uts: compare(banner, uts),
        banner_uname: compare(banner, uname),
        uts_uname: compare(uts, uname),
    }
}
