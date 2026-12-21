//! What the reader accepts. The default is strict DER.

use berkit::tlv::Limits;

/// The reader's choices. [`Policy::STRICT`] is the default and refuses everything a DER certificate must not
/// contain. Each flag lets one specific deviation through and changes nothing else.
///
/// The three flags exist because real encoders disagree with the standard in these three places (see
/// `docs/notes/policy.md`). Turning one on never makes the reader panic or read out of bounds; it only widens
/// what is returned as a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Policy {
    /// Accept a `version` integer outside `v1(0)`, `v2(1)`, `v3(2)` (returned as
    /// [`Version::Other`](crate::Version::Other)) and an encoded `v1(0)`, the default value X.690 11.5 says is
    /// not encoded. RFC 5280 4.1.2.1 says implementations should be prepared for any version.
    pub accept_any_version: bool,
    /// Accept the attributes of a multi-valued relative distinguished name in any order. DER sorts a `SET OF` by
    /// encoding (X.690 11.6) and OpenSSL 3.5 does not when it writes one; the strict default refuses it.
    pub accept_unordered_set_of: bool,
    /// Accept an extension whose `critical` is an encoded `FALSE`, the default value X.690 11.5 says is not
    /// encoded. The extension is then returned with `critical == false`; strict, it is
    /// [`Extension::Unparsed`](crate::Extension::Unparsed).
    pub accept_encoded_default_critical: bool,
    /// The most extensions one certificate may carry. The duplicate check compares each pair, so this bounds its
    /// cost.
    pub max_extensions: usize,
    /// berkit's nesting and length limits for every element read.
    pub limits: Limits,
}

impl Policy {
    /// Strict DER, at most 1024 extensions, berkit depth 32 and contents 16 MiB.
    pub const STRICT: Self = Self {
        accept_any_version: false,
        accept_unordered_set_of: false,
        accept_encoded_default_critical: false,
        max_extensions: 1024,
        limits: Limits {
            max_depth: 32,
            max_content_length: 1 << 24,
        },
    };

    /// The same limits with all three deviations accepted: what a display tool wants.
    pub const LENIENT: Self = Self {
        accept_any_version: true,
        accept_unordered_set_of: true,
        accept_encoded_default_critical: true,
        ..Self::STRICT
    };
}

impl Default for Policy {
    fn default() -> Self {
        Self::STRICT
    }
}
