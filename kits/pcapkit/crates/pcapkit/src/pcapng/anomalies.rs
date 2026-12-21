//! What an option list says against the option tables of the draft (3.5, 4.1, 4.2, 4.3, Appendix A): lengths an
//! option may not have, a single option given twice, and `opt_endofopt` given twice.

use super::{EnhancedPacket, OPT_END_OF_OPTIONS};
use super::{ErrorKind, InterfaceDescription, ObsoletePacket, Options, SectionHeader};

/// The length an option may have.
#[derive(Clone, Copy)]
enum Len {
    Any,
    Exactly(usize),
    AtLeast(usize),
}

/// One row of an option table: the code, its length and whether it may be repeated.
#[derive(Clone, Copy)]
pub(super) struct Rule(u16, Len, bool);

const fn rule(code: u16, len: Len, repeatable: bool) -> Rule {
    Rule(code, len, repeatable)
}

/// Table 1 (3.5): the options any block may carry. `opt_endofopt` is checked apart.
const COMMON: [Rule; 5] = [
    rule(1, Len::Any, true),
    rule(2988, Len::AtLeast(4), true),
    rule(2989, Len::AtLeast(4), true),
    rule(19372, Len::AtLeast(4), true),
    rule(19373, Len::AtLeast(4), true),
];

/// Table 2 (4.1).
pub(super) const SECTION: [Rule; 3] = [
    rule(2, Len::Any, false),
    rule(3, Len::Any, false),
    rule(4, Len::Any, false),
];

/// Table 3 (4.2).
pub(super) const INTERFACE: [Rule; 17] = [
    rule(2, Len::Any, false),
    rule(3, Len::Any, false),
    rule(4, Len::Exactly(8), true),
    rule(5, Len::Exactly(17), true),
    rule(6, Len::Exactly(6), false),
    rule(7, Len::Exactly(8), false),
    rule(8, Len::Exactly(8), false),
    rule(9, Len::Exactly(1), false),
    rule(10, Len::Exactly(4), false),
    rule(11, Len::AtLeast(1), false),
    rule(12, Len::Any, false),
    rule(13, Len::Exactly(1), false),
    rule(14, Len::Exactly(8), false),
    rule(15, Len::Any, false),
    rule(16, Len::Exactly(8), false),
    rule(17, Len::Exactly(8), false),
    rule(18, Len::Any, false),
];

/// Table 4 (4.3). The minimum of `epb_hash` and `epb_verdict` depends on a type octet, so one octet is all that is
/// asked here.
pub(super) const ENHANCED: [Rule; 7] = [
    rule(2, Len::Exactly(4), false),
    rule(3, Len::AtLeast(1), true),
    rule(4, Len::Exactly(8), false),
    rule(5, Len::Exactly(8), false),
    rule(6, Len::Exactly(4), false),
    rule(7, Len::AtLeast(1), true),
    rule(8, Len::Exactly(8), true),
];

/// Table 10 (Appendix A).
pub(super) const OBSOLETE: [Rule; 2] = [
    rule(2, Len::Exactly(4), false),
    rule(3, Len::AtLeast(1), true),
];

/// What the option list of a block says against the draft's option tables, without any of it being an error to a
/// lenient reader (3.5: a reader SHOULD report an option of invalid length, and MAY ignore it).
///
/// Codes the tables do not list (unknown, local-use and the Name Resolution or Statistics options of blocks that are
/// not interpreted) are never reported. A packet block cut short has no options, so reports none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct OptionAnomalies {
    /// Options whose length their table does not allow, as it names it (3.5).
    pub invalid_length: usize,
    /// The code of the first of them, in file order.
    pub first_invalid_length: Option<u16>,
    /// Options that the table allows once and that appear again: each copy after the first counts.
    pub repeated: usize,
    /// The code of the first such copy, in file order.
    pub first_repeated: Option<u16>,
    /// A second `opt_endofopt` follows the first (3.5: it MUST NOT be repeated).
    pub repeated_end: bool,
}

impl OptionAnomalies {
    /// Whether the list has none of the anomalies.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        *self == Self::default()
    }
}

/// The anomalies of `options` against `table`, and the error a strict reader makes of the first in file order.
pub(super) fn scan(options: &Options<'_>, table: &[Rule]) -> (OptionAnomalies, Option<ErrorKind>) {
    let mut found = OptionAnomalies::default();
    let mut first = None;
    let mut seen = 0u64;
    for option in options {
        let listed = table
            .iter()
            .enumerate()
            .find(|(_, Rule(code, ..))| *code == option.code)
            .or_else(|| {
                COMMON
                    .iter()
                    .enumerate()
                    .map(|(i, r)| (64 - COMMON.len() + i, r))
                    .find(|(_, Rule(code, ..))| *code == option.code)
            });
        let Some((slot, &Rule(_, len, repeatable))) = listed else {
            continue;
        };
        let length = option.value.len();
        let bad = ErrorKind::BadOption {
            code: option.code,
            length: u16::try_from(length).unwrap_or(u16::MAX),
        };
        let fits = match len {
            Len::Any => true,
            Len::Exactly(n) => length == n,
            Len::AtLeast(n) => length >= n,
        };
        if !fits {
            found.invalid_length += 1;
            found.first_invalid_length.get_or_insert(option.code);
            first.get_or_insert(bad);
        }
        if !repeatable {
            if seen & (1 << slot) != 0 {
                found.repeated += 1;
                found.first_repeated.get_or_insert(option.code);
                first.get_or_insert(bad);
            }
            seen |= 1 << slot;
        }
    }
    let trailing = options.trailing();
    if options.terminated() && trailing.get(..2) == Some(&[0, 0][..]) && trailing.len() >= 4 {
        found.repeated_end = true;
        first.get_or_insert(ErrorKind::BadOption {
            code: OPT_END_OF_OPTIONS,
            length: 0,
        });
    }
    (found, first)
}

impl SectionHeader<'_> {
    /// What this block's options say against Table 2 (4.1) and Table 1 (3.5).
    #[must_use]
    pub fn option_anomalies(&self) -> OptionAnomalies {
        scan(&self.options, &SECTION).0
    }
}

impl InterfaceDescription<'_> {
    /// What this block's options say against Table 3 (4.2) and Table 1 (3.5): a length such as an `if_fcslen` of two
    /// octets, an `if_speed` that is not eight, a second `if_name`, or a second `opt_endofopt`.
    #[must_use]
    pub fn option_anomalies(&self) -> OptionAnomalies {
        scan(&self.options, &INTERFACE).0
    }
}

impl EnhancedPacket<'_> {
    /// What this packet's options say against Table 4 (4.3) and Table 1 (3.5).
    ///
    /// For the packet of an obsolete Packet Block use [`ObsoletePacket::option_anomalies`], whose table is shorter.
    #[must_use]
    pub fn option_anomalies(&self) -> OptionAnomalies {
        scan(&self.options, &ENHANCED).0
    }
}

impl ObsoletePacket<'_> {
    /// What this packet's options say against Table 10 (Appendix A) and Table 1 (3.5).
    #[must_use]
    pub fn option_anomalies(&self) -> OptionAnomalies {
        scan(&self.packet.options, &OBSOLETE).0
    }
}
