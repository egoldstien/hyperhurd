//! The Linux version banner: `meta.banner-parse` (split a banner) and `meta.banner-find` (a search for it).
//!
//! The kernel emits `linux_banner` as `"Linux version " UTS_RELEASE " (" LINUX_COMPILE_BY "@" LINUX_COMPILE_HOST
//! ") (" LINUX_COMPILER ") " UTS_VERSION "\n"` (`init/version-timestamp.c`, v6.12), with `LINUX_COMPILER` the
//! compiler version, `", "` and the linker's first version line (`scripts/mkcompile_h`) and `UTS_VERSION`
//! the `#` build number, the `SMP` and preempt flags and the build timestamp, cut at 64 bytes (`init/Makefile`).
//! See `docs/sources.md`, "Banner and ELF notes re-verified".

use crate::Error;

/// The text every banner starts with.
const PREFIX: &[u8] = b"Linux version ";

/// The longest candidate banner looked at, newline included. The longest real banner is a few hundred bytes
/// (the compiler string is the long part); a candidate that has not ended by here is not taken.
pub const MAX_BANNER: usize = 1024;

/// The preemption flag in `UTS_VERSION`, from `CONFIG_PREEMPT_BUILD`, `CONFIG_PREEMPT_DYNAMIC` or
/// `CONFIG_PREEMPT_RT` (`init/Makefile`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Preempt {
    /// No preemption flag is in the version string.
    None,
    /// `PREEMPT`.
    Preempt,
    /// `PREEMPT_DYNAMIC`.
    Dynamic,
    /// `PREEMPT_RT`.
    Rt,
}

/// A Linux version banner split into its parts. Parts that do not match the documented shape are `None` and the
/// text from where matching stopped is in [`Banner::unparsed`]; nothing is guessed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Banner<'a> {
    /// Offset of the banner in the slice it was found in (0 for [`Banner::parse`]).
    pub offset: usize,
    /// The banner text without its final newline.
    pub text: &'a [u8],
    /// `UTS_RELEASE`, for example `6.6.87.2-microsoft-standard-WSL2`.
    pub release: &'a [u8],
    /// `LINUX_COMPILE_BY`.
    pub user: Option<&'a [u8]>,
    /// `LINUX_COMPILE_HOST`.
    pub host: Option<&'a [u8]>,
    /// `LINUX_COMPILER` as one string: compiler, `", "`, linker.
    pub compiler_string: Option<&'a [u8]>,
    /// The part of [`Banner::compiler_string`] before its last `", "`; the whole string when it has none.
    pub compiler: Option<&'a [u8]>,
    /// The part of [`Banner::compiler_string`] after its last `", "`. A compiler string that itself contains
    /// `", "` after the linker part would be split wrongly; the whole string is always in `compiler_string`.
    pub linker: Option<&'a [u8]>,
    /// `UTS_VERSION`, from the `#`.
    pub uts_version: Option<&'a [u8]>,
    /// The digits that follow `#`, when there are any and they fit. A distribution's build version may carry text
    /// after them (`#2-Alpine`), which stays in [`Banner::uts_version`].
    pub build_number: Option<u32>,
    /// The `SMP` flag.
    pub smp: bool,
    /// The preemption flag.
    pub preempt: Preempt,
    /// What follows the flags: the build timestamp, or a distribution's own text. Empty when absent.
    pub timestamp: &'a [u8],
    /// The text from the first part that did not match, empty when everything did.
    pub unparsed: &'a [u8],
}

impl<'a> Banner<'a> {
    /// Splits the banner at the start of `d`. The text ends at the first newline, or at the end of `d` or
    /// [`MAX_BANNER`] bytes.
    ///
    /// # Errors
    ///
    /// [`Error::BadMagic`] when `d` does not start with `Linux version `, [`Error::Malformed`] when the release
    /// is empty or does not start with a digit.
    pub fn parse(d: &'a [u8]) -> Result<Self, Error> {
        if !d.starts_with(PREFIX) {
            return Err(Error::BadMagic);
        }
        let window = d.get(..d.len().min(MAX_BANNER)).unwrap_or(d);
        let end = window
            .iter()
            .position(|&b| b == b'\n')
            .unwrap_or(window.len());
        let text = window.get(..end).unwrap_or(window);
        let body = text.get(PREFIX.len()..).unwrap_or(&[]);
        let rel_end = body.iter().position(|&b| b == b' ').unwrap_or(body.len());
        let release = body.get(..rel_end).unwrap_or(&[]);
        if !release.first().is_some_and(u8::is_ascii_digit) {
            return Err(Error::Malformed);
        }
        let mut b = Banner {
            offset: 0,
            text,
            release,
            user: None,
            host: None,
            compiler_string: None,
            compiler: None,
            linker: None,
            uts_version: None,
            build_number: None,
            smp: false,
            preempt: Preempt::None,
            timestamp: &[],
            unparsed: &[],
        };
        let rest = body.get(rel_end..).unwrap_or(&[]);
        b.parse_after_release(rest);
        Ok(b)
    }

    fn parse_after_release(&mut self, rest: &'a [u8]) {
        let Some(after_paren) = rest.strip_prefix(b" (") else {
            self.unparsed = rest;
            return;
        };
        let Some(by_host_end) = find(after_paren, b") (") else {
            self.unparsed = rest;
            return;
        };
        let by_host = after_paren.get(..by_host_end).unwrap_or(&[]);
        let Some(at) = by_host.iter().rposition(|&c| c == b'@') else {
            self.unparsed = rest;
            return;
        };
        self.user = by_host.get(..at);
        self.host = by_host.get(at + 1..);
        let from_compiler = after_paren.get(by_host_end + 3..).unwrap_or(&[]);
        let Some(comp_end) = find(from_compiler, b") #") else {
            self.unparsed = from_compiler;
            return;
        };
        let compiler_string = from_compiler.get(..comp_end).unwrap_or(&[]);
        self.compiler_string = Some(compiler_string);
        match rfind(compiler_string, b", ") {
            Some(i) => {
                self.compiler = compiler_string.get(..i);
                self.linker = compiler_string.get(i + 2..);
            }
            None => self.compiler = Some(compiler_string),
        }
        let uts = from_compiler.get(comp_end + 2..).unwrap_or(&[]);
        self.uts_version = Some(uts);
        self.parse_uts(uts);
    }

    /// `#` and the build version as one word, then the `SMP` and preempt flags in the order `init/Makefile` writes
    /// them, then the rest.
    fn parse_uts(&mut self, uts: &'a [u8]) {
        let after = uts.strip_prefix(b"#").unwrap_or(uts);
        let word_end = after.iter().position(|&c| c == b' ').unwrap_or(after.len());
        let mut rest = after.get(..word_end).unwrap_or(&[]);
        let digits = rest.iter().take_while(|c| c.is_ascii_digit()).count();
        let mut n: Option<u32> = None;
        if digits > 0 {
            n = Some(0);
            for &c in rest.get(..digits).unwrap_or(&[]) {
                n = n
                    .and_then(|v| v.checked_mul(10))
                    .and_then(|v| v.checked_add(u32::from(c - b'0')));
            }
        }
        self.build_number = n;
        rest = after.get(word_end..).unwrap_or(&[]);
        let mut flags_done = false;
        while !flags_done {
            let trimmed = trim_start(rest);
            let tok_end = trimmed
                .iter()
                .position(|&c| c == b' ')
                .unwrap_or(trimmed.len());
            let tok = trimmed.get(..tok_end).unwrap_or(&[]);
            match tok {
                b"SMP" if !self.smp && self.preempt == Preempt::None => self.smp = true,
                b"PREEMPT" if self.preempt == Preempt::None => self.preempt = Preempt::Preempt,
                b"PREEMPT_DYNAMIC" if self.preempt == Preempt::None => {
                    self.preempt = Preempt::Dynamic;
                }
                b"PREEMPT_RT" if self.preempt == Preempt::None => self.preempt = Preempt::Rt,
                _ => flags_done = true,
            }
            if !flags_done {
                rest = trimmed.get(tok_end..).unwrap_or(&[]);
            }
        }
        self.timestamp = trim_end(trim_start(rest));
    }

    /// True when a build version and a timestamp are both present: the banner of the final link. The kernel
    /// links a first banner with an empty `UTS_VERSION` placeholder (`# SMP PREEMPT_DYNAMIC `) before the
    /// final one, and an image can hold both; see [`find_banner`].
    #[must_use]
    pub fn is_complete(&self) -> bool {
        let versioned = self.uts_version.and_then(|v| v.get(1));
        self.unparsed.is_empty()
            && versioned.is_some_and(|&c| c != b' ')
            && !self.timestamp.is_empty()
    }

    /// True when every part of the documented shape matched.
    #[must_use]
    pub fn is_fully_parsed(&self) -> bool {
        self.unparsed.is_empty() && self.uts_version.is_some()
    }
}

fn trim_start(mut s: &[u8]) -> &[u8] {
    while let [b' ', rest @ ..] = s {
        s = rest;
    }
    s
}

fn trim_end(mut s: &[u8]) -> &[u8] {
    while let [rest @ .., b' '] = s {
        s = rest;
    }
    s
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn rfind(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).rposition(|w| w == needle)
}

/// Every banner-shaped string in an image, in file order: see [`find_banners`].
#[derive(Debug, Clone)]
pub struct Banners<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Iterator for Banners<'a> {
    type Item = Banner<'a>;

    fn next(&mut self) -> Option<Banner<'a>> {
        loop {
            let tail = self.data.get(self.pos..)?;
            let rel = tail.iter().position(|&b| b == b'L')?;
            let at = self.pos + rel;
            self.pos = at + 1;
            let Some(cand) = self.data.get(at..) else {
                continue;
            };
            if !cand.starts_with(PREFIX) {
                continue;
            }
            // The candidate is printable ASCII up to a newline inside the cap, and the release begins with
            // a digit and holds a dot (`Linux version ` followed by a dotted release).
            let window = cand.get(..cand.len().min(MAX_BANNER)).unwrap_or(cand);
            let Some(nl) = window.iter().position(|&b| !(0x20..0x7f).contains(&b)) else {
                continue;
            };
            if window.get(nl) != Some(&b'\n') {
                continue;
            }
            let Some(text) = window.get(..=nl) else {
                continue;
            };
            let Ok(mut b) = Banner::parse(text) else {
                continue;
            };
            if !b.release.contains(&b'.') || !b.is_fully_parsed() {
                continue;
            }
            b.offset = at;
            self.pos = at + nl + 1;
            return Some(b);
        }
    }
}

/// Iterates over every `Linux version <dotted release> (user@host) (compiler) #...` line in `d`, in file order.
///
/// A candidate is `Linux version ` followed by a digit, printable ASCII up to a newline within
/// [`MAX_BANNER`] bytes, and the documented shape all the way through. Each occurrence of `Linux version ` costs
/// a bounded number of bytes (a few times [`MAX_BANNER`]), so the work is linear in the length of `d`, though an
/// image made of such occurrences has each byte read many times. It is a heuristic: it finds strings that look like a banner, which is not proof they are the
/// kernel's `linux_banner`.
#[must_use]
pub fn find_banners(d: &[u8]) -> Banners<'_> {
    Banners { data: d, pos: 0 }
}

/// The banner of an image: the first one with a build version and a timestamp, or the first one at all.
///
/// A kernel links its banner twice; the first copy (`version.c`) has an empty `UTS_VERSION` and the second
/// (`version-timestamp.c`) the final one, and in a real `vmlinux` the placeholder came first. `None` when the
/// image holds no banner-shaped string.
#[must_use]
pub fn find_banner(d: &[u8]) -> Option<Banner<'_>> {
    let mut first = None;
    for b in find_banners(d) {
        if b.is_complete() {
            return Some(b);
        }
        first.get_or_insert(b);
    }
    first
}
