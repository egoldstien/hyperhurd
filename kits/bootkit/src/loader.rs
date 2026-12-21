//! `loader.conf` of systemd-boot, as text, and the names of the boot-loader interface variables.
//!
//! The variable names are read raw 2026-12-12 (`docs/sources.md`) from systemd's
//! `docs/BOOT_LOADER_INTERFACE.md`, the "EFI Variables" sections of `systemd-boot(7)` and
//! `systemd-stub(7)`, and, for spellings and `StubFeatures`, the sources under `src/boot/`. Only
//! names are here: reading a variable and decoding its value is not this crate's (`efikit`).
//!
//! Source: systemd `loader.conf(5)`, raw `man/loader.conf.xml` read 2026-12-05 (`docs/sources.md`):
//! UTF-8, lines separated by line feed, empty lines and lines starting with `#` ignored, every other
//! line is an option name, whitespace, and the option value. [`parse`] does not apply the value
//! grammars (booleans, `timeout`, `console-mode`, ...); [`interpret`] does.
//!
//! What the manual does not say is read as systemd-boot reads it (`docs/sources.md`): a carriage
//! return also ends a line; whitespace is the space or tab character, and it is dropped before the
//! name and at the end of the line; one pair of `"` or `'` around a value is removed (nothing inside
//! is escaped, and a value that is a single quote character becomes empty); nothing after the first
//! NUL byte is read. These are the rules of [`crate::bls`] except for the value itself: there the
//! Boot Loader Specification says the value is literal, so entries keep trailing white space and
//! quotes, and this manual says nothing.
//!
//! systemd-boot drops a line with no value. [`parse`] keeps it, as a name with an empty value.

use crate::lines;
use alloc::vec::Vec;

/// Options `loader.conf(5)` lists.
pub const KNOWN_OPTIONS: [&str; 14] = [
    "default",
    "timeout",
    "console-mode",
    "editor",
    "auto-entries",
    "auto-firmware",
    "auto-reboot",
    "auto-poweroff",
    "beep",
    "secure-boot-enroll",
    "secure-boot-enroll-action",
    "secure-boot-enroll-timeout-sec",
    "reboot-on-error",
    "log-level",
];

/// Why a file was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoaderError {
    /// The file is not valid UTF-8.
    NotUtf8,
}

/// One `name value` line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Option_<'a> {
    /// The option name as written.
    pub name: &'a str,
    /// The value, without the white space around it and one pair of surrounding quotes.
    pub value: &'a str,
    /// True when `name` is one `loader.conf(5)` lists.
    pub known: bool,
}

/// Parse `loader.conf` text into its lines, in file order.
///
/// # Errors
///
/// [`LoaderError::NotUtf8`] when `data` is not UTF-8.
pub fn parse(data: &[u8]) -> Result<Vec<Option_<'_>>, LoaderError> {
    let text = core::str::from_utf8(data).map_err(|_| LoaderError::NotUtf8)?;
    Ok(lines::lines(text)
        .map(|line| {
            let (name, value) = lines::fields(line.trim_end_matches(lines::BLANK));
            Option_ {
                name,
                value: unquote(value),
                known: KNOWN_OPTIONS.contains(&name),
            }
        })
        .collect())
}

/// `value` without its first and last character when both are the same quote.
fn unquote(value: &str) -> &str {
    match value.chars().next() {
        Some(quote @ ('"' | '\'')) if value.ends_with(quote) => {
            // A lone quote is both the first and the last character: the range is empty.
            value.get(1..value.len() - 1).unwrap_or("")
        }
        _ => value,
    }
}

/// A value read according to the option's grammar in `loader.conf(5)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Interpreted<'a> {
    /// A boolean: `yes/y/true/t/on/1` or `no/n/false/f/off/0`.
    Bool(bool),
    /// A whole number (seconds, or a console mode number).
    Number(u32),
    /// One of the words the manual lists for that option.
    Keyword(&'a str),
    /// Free text kept as written (`default` globs, unknown options).
    Text(&'a str),
    /// A value the option's grammar does not allow.
    Invalid,
}

fn parse_bool(v: &str) -> Option<bool> {
    match v {
        "yes" | "y" | "true" | "t" | "on" | "1" => Some(true),
        "no" | "n" | "false" | "f" | "off" | "0" => Some(false),
        _ => None,
    }
}

fn number_or_keyword<'a>(v: &'a str, words: &[&str]) -> Interpreted<'a> {
    if let Ok(n) = v.parse::<u32>() {
        Interpreted::Number(n)
    } else if let Some(w) = words.iter().find(|w| **w == v) {
        Interpreted::Keyword(&v[..w.len()])
    } else {
        Interpreted::Invalid
    }
}

fn keyword<'a>(v: &'a str, words: &[&str]) -> Interpreted<'a> {
    if words.contains(&v) {
        Interpreted::Keyword(v)
    } else {
        Interpreted::Invalid
    }
}

/// Read `opt.value` under the grammar the manual gives for `opt.name`; unknown options and
/// `default` stay [`Interpreted::Text`]. Case is significant: the manual does not say otherwise.
#[must_use]
pub fn interpret<'a>(opt: &Option_<'a>) -> Interpreted<'a> {
    let v = opt.value;
    match opt.name {
        "editor" | "auto-entries" | "auto-firmware" | "auto-reboot" | "auto-poweroff" | "beep" => {
            parse_bool(v).map_or(Interpreted::Invalid, Interpreted::Bool)
        }
        "timeout" => number_or_keyword(v, &["menu-disabled", "menu-hidden", "menu-force"]),
        "console-mode" => match v.parse::<u32>() {
            Ok(n @ 0..=2) => Interpreted::Number(n),
            Ok(_) => Interpreted::Invalid,
            Err(_) => keyword(v, &["auto", "max", "keep"]),
        },
        "secure-boot-enroll" => keyword(v, &["if-safe", "manual", "off", "force"]),
        "secure-boot-enroll-action" => keyword(v, &["reboot", "shutdown"]),
        "secure-boot-enroll-timeout-sec" => number_or_keyword(v, &["hidden"]),
        "reboot-on-error" => keyword(v, &["yes", "no", "auto"]),
        "log-level" => keyword(
            v,
            &[
                "emerg", "alert", "crit", "err", "warning", "notice", "info", "debug",
            ],
        ),
        _ => Interpreted::Text(v),
    }
}

/// Vendor GUID of the boot-loader interface variables, as printed text.
pub const VENDOR_GUID: &str = "4a67b082-0a4c-41cf-b6c7-440b29bb8c4f";

/// Start of the name of a `systemd-stub` trust-on-first-use record; the profile's token follows.
pub const STUB_TOFU_RECORD_PREFIX: &str = "StubTofuRecord-";

/// The name of one variable under [`VENDOR_GUID`], and what the sources say it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Variable {
    /// The variable name; [`STUB_TOFU_RECORD_PREFIX`] for the one name that carries a token.
    pub name: &'static str,
    /// A short description for people.
    pub label: &'static str,
}

const fn var(name: &'static str, label: &'static str) -> Variable {
    Variable { name, label }
}

/// Every fixed name the sources give under [`VENDOR_GUID`], in alphabetical order. The one name
/// with a token in it is [`STUB_TOFU_RECORD_PREFIX`] and is not listed.
pub const VARIABLES: [Variable; 40] = [
    var(
        "LoaderBootCountPath",
        "path of the entry that carries the boot counters",
    ),
    var(
        "LoaderBootSecret",
        "per-system secret, not accessible to the OS",
    ),
    var("LoaderConfigConsoleMode", "menu console mode"),
    var("LoaderConfigTimeout", "menu timeout"),
    var(
        "LoaderConfigTimeoutOneShot",
        "menu timeout for the next boot only",
    ),
    var(
        "LoaderDevicePartUUID",
        "partition UUID the boot loader was started from",
    ),
    var("LoaderDeviceURL", "URL the boot loader was downloaded from"),
    var(
        "LoaderEntries",
        "identifiers of the discovered boot entries",
    ),
    var("LoaderEntryDefault", "default boot entry"),
    var("LoaderEntryLastBooted", "boot entry last attempted"),
    var("LoaderEntryOneShot", "boot entry for the next boot only"),
    var(
        "LoaderEntryPreferred",
        "preferred boot entry, skipping entries marked bad",
    ),
    var("LoaderEntrySelected", "boot entry being booted"),
    var("LoaderEntrySysFail", "boot entry for a system failure"),
    var(
        "LoaderFactoryResetVariables",
        "request to erase the boot loader variables",
    ),
    var("LoaderFeatures", "feature flags of the boot loader"),
    var("LoaderFirmwareInfo", "firmware information"),
    var("LoaderFirmwareType", "firmware type information"),
    var(
        "LoaderImageIdentifier",
        "path of the boot loader executable",
    ),
    var("LoaderInfo", "boot loader version"),
    var(
        "LoaderKeyboardLayout",
        "keyboard layout reported by the firmware",
    ),
    var(
        "LoaderPcrSMBIOS",
        "PCR index SMBIOS structures were measured into",
    ),
    var("LoaderSysFailReason", "reason for a system failure"),
    var(
        "LoaderSystemToken",
        "secret data used to derive the OS seed",
    ),
    var(
        "LoaderTimeExecUSec",
        "time the boot loader finished, in microseconds",
    ),
    var(
        "LoaderTimeInitUSec",
        "time the boot loader started, in microseconds",
    ),
    var(
        "LoaderTimeMenuUSec",
        "boot loader menu time, in microseconds",
    ),
    var("LoaderTpm2ActivePcrBanks", "active TPM2 PCR banks"),
    var(
        "StubDevicePartUUID",
        "partition UUID the unified kernel image is on",
    ),
    var("StubDeviceURL", "URL the kernel image was downloaded from"),
    var("StubFeatures", "feature flags of the stub"),
    var("StubImageIdentifier", "path of the unified kernel image"),
    var("StubInfo", "stub version"),
    var(
        "StubPcrInitRDConfExts",
        "PCR index for initrd configuration extensions",
    ),
    var(
        "StubPcrInitRDSysExts",
        "PCR index for initrd system extensions",
    ),
    var("StubPcrKernelImage", "PCR index for the kernel image"),
    var(
        "StubPcrKernelParameters",
        "PCR index for the kernel command line",
    ),
    var("StubProfile", "index of the selected profile"),
    var("StubTofuAddons", "addons trusted on first use"),
    var("StubTofuState", "state of the record of trusted addons"),
];

const STUB_TOFU_RECORD: Variable = var(
    STUB_TOFU_RECORD_PREFIX,
    "record of addons trusted on first use",
);

/// Label a variable by its vendor GUID (printed form, any ASCII case) and name (exactly as
/// spelled in the sources). `None` for any other GUID or name.
#[must_use]
pub fn variable(vendor_guid: &str, name: &str) -> Option<Variable> {
    if !vendor_guid.eq_ignore_ascii_case(VENDOR_GUID) {
        return None;
    }
    if name
        .strip_prefix(STUB_TOFU_RECORD_PREFIX)
        .is_some_and(|token| !token.is_empty())
    {
        return Some(STUB_TOFU_RECORD);
    }
    VARIABLES.into_iter().find(|v| v.name == name)
}
