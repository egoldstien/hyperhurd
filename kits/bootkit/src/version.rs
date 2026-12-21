//! Version order: the UAPI.10 Version Format Specification 1.0.
//!
//! Source: UAPI group, read raw 2026-12-12 (`docs/sources.md`). The specification gives the
//! comparison as a loop of eight numbered steps; [`compare`] runs them in that order.
//!
//! The reference implementation is systemd's (`strverscmp_improved`), read for its behaviour only
//! (`docs/sources.md`). This module follows it where the specification allows and the result is a
//! total order:
//!
//! - Step 3 follows step 2 in the same round, so `1~~` is higher than `1~` (one `~` is skipped on
//!   each side, then only the first string has characters left), although the text also says a
//!   tilde starts a suffix that always sorts lower. systemd does the same.
//! - A step that skips a `~`, `-`, `^` or `.` in both strings carries on with the next step, so a
//!   separator behind the mark still counts there: `1~_` is higher than `1~`, `-_^` is higher
//!   than `-^`, and `-_5` is lower than `-3` (an empty number against 3). systemd does the same.
//! - **One departure from the literal text.** Behind a mark, a separator reads as an empty number
//!   even when no digit stands on the other side: `-_B` equals `-B`, `-_C` is higher than `-B` and
//!   `-_5` is higher than `-b`. A literal reading and systemd put all three left-hand strings
//!   lower. Step 7 makes `-_B` and `-B` both equal to `-0B`, and `-_5` higher than `-0b`, so the
//!   literal text is not an order here.
//! - **systemd differs, the specification is kept.** Step 7 says an empty number evaluates as 0.
//!   systemd puts a string with digits, zeros included, above one without: there `a` is lower than
//!   `0`, `1.` lower than `1.0` and `-B` lower than `-0B`.
//! - The comparison works on bytes. Every byte of a non-ASCII character is outside the listed set.
//!   Where such a byte is what is left at step 3 (`1~é` against `1~`), the string holding it is
//!   higher, as the text says and as in systemd-boot; `systemd-analyze` on x86-64 says lower.
//! - The specification says which characters a version string must not use; a string that uses them
//!   is compared all the same, as step 1 describes.
//!
//! Numbers are compared as digit strings, so no length of digit run overflows. The work is linear
//! in the length of the two strings.

use core::cmp::Ordering;

/// Compare two version strings. [`Ordering::Greater`] means `a` is the higher (newer) version.
///
/// [`Ordering::Equal`] does not mean the strings are the same: `007` equals `7`, and `1_` equals
/// `1`.
#[must_use]
pub fn compare(a: &str, b: &str) -> Ordering {
    let (mut a, mut b) = (a.as_bytes(), b.as_bytes());
    loop {
        // Step 1.
        a = skip_others(a);
        b = skip_others(b);
        // Step 2.
        if let Some(order) = mark(&mut a, &mut b, b'~') {
            return order;
        }
        // Step 3.
        if a.is_empty() || b.is_empty() {
            return a.len().min(1).cmp(&b.len().min(1));
        }
        // Steps 4, 5 and 6.
        for m in *b"-^." {
            if let Some(order) = mark(&mut a, &mut b, m) {
                return order;
            }
        }
        // A separator can stand here only behind a mark; it reads as an empty number (module
        // docs).
        let number = |s: &[u8]| s.first().is_some_and(|c| c.is_ascii_digit() || !listed(*c));
        let order = if number(a) || number(b) {
            // Step 7: without leading zeros, the longer digit string is the bigger number.
            let x = take(&mut a, u8::is_ascii_digit);
            let y = take(&mut b, u8::is_ascii_digit);
            let (x, y) = (significant(x), significant(y));
            x.len().cmp(&y.len()).then_with(|| x.cmp(y))
        } else {
            // Step 8: ASCII order puts capitals first, and a prefix before the longer run.
            take(&mut a, u8::is_ascii_alphabetic).cmp(take(&mut b, u8::is_ascii_alphabetic))
        };
        if order != Ordering::Equal {
            return order;
        }
    }
}

/// Whether the specification lists `c`; every other byte is a separator.
fn listed(c: u8) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, b'-' | b'.' | b'~' | b'^')
}

fn skip_others(mut s: &[u8]) -> &[u8] {
    while let [first, rest @ ..] = s {
        if listed(*first) {
            break;
        }
        s = rest;
    }
    s
}

/// The shared shape of steps 2 and 4 to 6: the string that starts with `m` is lower; when both do,
/// both marks are skipped.
fn mark(a: &mut &[u8], b: &mut &[u8], m: u8) -> Option<Ordering> {
    match (a.first() == Some(&m), b.first() == Some(&m)) {
        (true, false) => Some(Ordering::Less),
        (false, true) => Some(Ordering::Greater),
        (true, true) => {
            *a = &a[1..];
            *b = &b[1..];
            None
        }
        (false, false) => None,
    }
}

/// Split off the leading run of bytes `of` accepts.
fn take<'a>(s: &mut &'a [u8], of: fn(&u8) -> bool) -> &'a [u8] {
    let n = s.iter().position(|c| !of(c)).unwrap_or(s.len());
    let (head, tail) = s.split_at(n);
    *s = tail;
    head
}

fn significant(digits: &[u8]) -> &[u8] {
    let zeros = digits.iter().take_while(|&&c| c == b'0').count();
    &digits[zeros..]
}
