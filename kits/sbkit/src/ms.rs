//! Naming a certificate and reporting its expiry, from what the caller supplies (ROADMAP.md rows `sb.ms.authorities`
//! and `sb.ms.expiry`; owner decision D1, the trait seam).
//!
//! sbkit holds **no** table of Microsoft authorities, names or dates: no imported primary source lists them
//! (`docs/sources.md`), and a built-in table from memory is exactly what the rows forbid. The caller passes the table
//! as `(name, DER)` pairs read from files it holds, and the library only compares bytes. The not-after time is read by
//! the caller (for example with `x509kit`) through [`NotAfterReader`]; sbkit parses no DER.

use crate::model::Time;

/// One entry of the caller's table: a name and the certificate it names, DER, never parsed here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NamedCertificate<'a> {
    /// The name the caller gives this certificate (a trace label; sbkit does not interpret it).
    pub name: &'a str,
    /// The certificate, DER.
    pub der: &'a [u8],
}

/// The name of `der` in the caller's `table`, when some entry is byte-equal to it. The first match wins. An empty
/// `der` is never named (an empty entry would otherwise name every empty input). No match is `None`: sbkit never
/// guesses a name.
#[must_use]
pub fn name_certificate<'a>(table: &[NamedCertificate<'a>], der: &[u8]) -> Option<&'a str> {
    if der.is_empty() {
        return None;
    }
    table.iter().find(|e| e.der == der).map(|e| e.name)
}

/// The caller's reader of a certificate's validity end (for example over `x509kit`). Object-safe.
pub trait NotAfterReader {
    /// The `notAfter` of one DER certificate as UTC calendar fields, or `None` when it cannot be read.
    fn not_after(&self, der: &[u8]) -> Option<Time>;
}

/// Where a certificate stands against a time the caller supplies. sbkit has no clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Expiry {
    /// `now` is not after the certificate's `notAfter`.
    NotExpired {
        /// The `notAfter` that was read.
        not_after: Time,
    },
    /// `now` is after the certificate's `notAfter`.
    Expired {
        /// The `notAfter` that was read.
        not_after: Time,
    },
    /// The reader gave no `notAfter`, or gave fields that are not a calendar time (all zero, month 0 or above 12, day 0
    /// or above 31, hour above 23, minute above 59, second above 60): no answer, and never "not expired".
    Unknown,
}

fn is_calendar(t: Time) -> bool {
    t.year != 0
        && (1..=12).contains(&t.month)
        && (1..=31).contains(&t.day)
        && t.hour <= 23
        && t.minute <= 59
        && t.second <= 60
}

/// Compare a caller-supplied `not_after` with a caller-supplied `now`, both UTC. The certificate is expired only when
/// `now` is strictly after `not_after`; this boundary is sbkit's reading and is not yet tied to a cited section.
#[must_use]
pub fn expiry(not_after: Option<Time>, now: Time) -> Expiry {
    match not_after {
        Some(n) if is_calendar(n) && is_calendar(now) => {
            if now > n {
                Expiry::Expired { not_after: n }
            } else {
                Expiry::NotExpired { not_after: n }
            }
        }
        _ => Expiry::Unknown,
    }
}

/// What a trace says about one certificate: its name from the caller's table, if any, and its expiry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthorityReport<'a> {
    /// The name from the table, or `None` for a certificate the table does not hold.
    pub name: Option<&'a str>,
    /// The expiry read through the caller's reader. Taken from the certificate, never from the table.
    pub expiry: Expiry,
}

/// Name `der` against `table` and report its expiry at `now` using `reader`.
#[must_use]
pub fn report<'a>(
    table: &[NamedCertificate<'a>],
    reader: &dyn NotAfterReader,
    der: &[u8],
    now: Time,
) -> AuthorityReport<'a> {
    AuthorityReport {
        name: name_certificate(table, der),
        expiry: expiry(reader.not_after(der), now),
    }
}
