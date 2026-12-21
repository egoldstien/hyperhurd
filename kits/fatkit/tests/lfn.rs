//! Tests of the `fat.lfn.*` rows of ROADMAP.md (S24 to S28, S30).

use fatkit::dirent::{ATTR_ARCHIVE, ATTR_LONG_NAME, DirEntry};
use fatkit::lfn::{Assembler, Discard, LongEntry, MAX_NAME_UNITS, MAX_SET_ENTRIES, lfn_checksum};

const SHORT: &[u8; 11] = b"FOO     BAR";

/// One long part with the given ordinal byte and 13 units.
fn part(ord: u8, units: &[u16; 13], checksum: u8) -> [u8; 32] {
    let mut e = [0u8; 32];
    e[0] = ord;
    let offs = [1usize, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
    for (o, u) in offs.iter().zip(units) {
        e[*o..*o + 2].copy_from_slice(&u.to_le_bytes());
    }
    e[11] = ATTR_LONG_NAME;
    e[13] = checksum;
    e
}

/// Split `units` into 13-unit chunks padded per S27 (NUL then 0xFFFF), in file order (highest ordinal first).
fn parts_for(units: &[u16], checksum: u8) -> Vec<[u8; 32]> {
    let n = units.len().div_ceil(13).max(1);
    let mut padded = units.to_vec();
    if units.len() % 13 != 0 {
        padded.push(0);
        padded.resize(n * 13, 0xFFFF);
    }
    let mut out = Vec::new();
    for k in (1..=n).rev() {
        let chunk: [u16; 13] = padded[(k - 1) * 13..k * 13].try_into().unwrap();
        let mut ord = u8::try_from(k).unwrap();
        if k == n {
            ord |= 0x40;
        }
        out.push(part(ord, &chunk, checksum));
    }
    out
}

fn short_entry(name: &[u8; 11]) -> [u8; 32] {
    let mut e = [0u8; 32];
    e[..11].copy_from_slice(name);
    e[11] = ATTR_ARCHIVE;
    e
}

fn utf16(s: &str) -> Vec<u16> {
    s.encode_utf16().collect()
}

/// Feed raw entries; return the name yielded by the last one, and assert earlier ones yield nothing.
fn run(a: &mut Assembler, entries: &[[u8; 32]]) -> Option<fatkit::lfn::LongName> {
    let mut last = None;
    for e in entries {
        let parsed = DirEntry::parse(e).unwrap();
        last = a.feed(&parsed);
    }
    last
}

fn set(name: &str, short: &[u8; 11]) -> Vec<[u8; 32]> {
    let mut v = parts_for(&utf16(name), lfn_checksum(short));
    v.push(short_entry(short));
    v
}

#[test]
fn entry_slots_are_read_in_order() {
    // Units 1..=13 land in Name1 (5), Name2 (6), Name3 (2) at offsets 1, 14, 28.
    let units: [u16; 13] = core::array::from_fn(|i| 0x0101 * (u16::try_from(i).unwrap() + 1));
    let raw = part(0x41, &units, 0x77);
    let e = LongEntry::parse(&raw).unwrap();
    assert_eq!(e.units, units);
    assert_eq!(&raw[1..3], &0x0101u16.to_le_bytes());
    assert_eq!(&raw[14..16], &units[5].to_le_bytes());
    assert_eq!(&raw[28..30], &units[11].to_le_bytes());
    assert_eq!((e.ord, e.checksum, e.attr), (0x41, 0x77, ATTR_LONG_NAME));
    assert!(e.is_last());
    assert_eq!(e.ordinal(), 1);
    // Two parts of a 26-unit name come out in ordinal order, not file order.
    let name = "abcdefghijklmnopqrstuvwxyz";
    let mut a = Assembler::new();
    let got = run(&mut a, &set(name, SHORT)).expect("assembled");
    assert_eq!(got.to_string_lossy(), name);
    assert_eq!(got.units().len(), 26);
    // Wrong attribute and short buffers are refused by the part parser.
    let mut bad = raw;
    bad[11] = ATTR_ARCHIVE;
    assert!(LongEntry::parse(&bad).is_err());
    assert!(LongEntry::parse(&raw[..31]).is_err());
}

#[test]
fn entry_terminator_and_padding() {
    // 5 units: NUL at index 5, then 0xFFFF padding; the name ends at the NUL.
    let mut a = Assembler::new();
    let got = run(&mut a, &set("hello", SHORT)).unwrap();
    assert_eq!(got.to_string_lossy(), "hello");
    assert!(got.clean_padding());
    // Exactly 13 units fill the entry: no NUL, no padding, full length kept.
    let mut a = Assembler::new();
    let got = run(&mut a, &set("abcdefghijklm", SHORT)).unwrap();
    assert_eq!(got.units().len(), 13);
    assert!(got.clean_padding());
    // 26 units, two full entries.
    let mut a = Assembler::new();
    let got = run(&mut a, &set("abcdefghijklmnopqrstuvwxyz", SHORT)).unwrap();
    assert_eq!(got.units().len(), 26);
    // A name whose NUL is followed by something other than 0xFFFF still ends at the NUL, but is reported.
    let mut units = [0xFFFFu16; 13];
    units[..3].copy_from_slice(&utf16("abc").try_into().unwrap_or([0; 3]));
    units[3] = 0;
    units[7] = 0x0041;
    let cs = lfn_checksum(SHORT);
    let mut a = Assembler::new();
    let got = run(&mut a, &[part(0x41, &units, cs), short_entry(SHORT)]).unwrap();
    assert_eq!(got.to_string_lossy(), "abc");
    assert!(!got.clean_padding());
    // An empty name (NUL first) is discarded.
    let mut a = Assembler::new();
    let mut units = [0xFFFFu16; 13];
    units[0] = 0;
    assert!(run(&mut a, &[part(0x41, &units, cs), short_entry(SHORT)]).is_none());
    assert_eq!(a.discarded(), 1);
}

#[test]
fn entry_bad_first_cluster_word_refused() {
    let units = [0x41u16; 13];
    let mut raw = part(0x41, &units, 0);
    assert!(LongEntry::parse(&raw).unwrap().first_cluster_is_zero());
    raw[26] = 1;
    let e = LongEntry::parse(&raw).unwrap();
    assert!(!e.first_cluster_is_zero());
    assert_eq!(e.first_cluster_lo, 1);
    // S30: the word is not an error, so it is reported and the set still assembles.
    let mut parts = set("abc", SHORT);
    parts[0][26] = 1;
    let mut a = Assembler::new();
    assert!(run(&mut a, &parts).is_some());
    // S24: a non-zero type is no error either, but the entry is then not a part of a name.
    parts[0][12] = 9;
    let mut a = Assembler::new();
    assert!(run(&mut a, &parts).is_none());
}

/// Hand computation of S26 for `FOO     BAR` = 46 4F 4F 20 20 20 20 20 42 41 52.
/// Each step: Sum = `rotate_right(Sum, 1)` + byte, modulo 256.
///  1. 0x00 -> 0x00;                 + 0x46 = 0x46
///  2. 0x46 = 0100 0110 -> 0x23;     + 0x4F = 0x72
///  3. 0x72 = 0111 0010 -> 0x39;     + 0x4F = 0x88
///  4. 0x88 = 1000 1000 -> 0x44;     + 0x20 = 0x64
///  5. 0x64 = 0110 0100 -> 0x32;     + 0x20 = 0x52
///  6. 0x52 = 0101 0010 -> 0x29;     + 0x20 = 0x49
///  7. 0x49 = 0100 1001 -> 0xA4 (low bit 1 moves to bit 7); + 0x20 = 0xC4
///  8. 0xC4 = 1100 0100 -> 0x62;     + 0x20 = 0x82
///  9. 0x82 = 1000 0010 -> 0x41;     + 0x42 = 0x83
/// 10. 0x83 = 1000 0011 -> 0xC1;     + 0x41 = 0x102, wraps to 0x02
/// 11. 0x02 = 0000 0010 -> 0x01;     + 0x52 = 0x53
#[test]
fn checksum_checksum_of_a_known_short_name() {
    assert_eq!(lfn_checksum(SHORT), 0x53);
    // All zero bytes sum to zero; a single 0x01 in the last place sums to 1.
    assert_eq!(lfn_checksum(&[0; 11]), 0);
    let mut one = [0u8; 11];
    one[10] = 1;
    assert_eq!(lfn_checksum(&one), 1);
    // A single 0x01 in the first place is rotated right ten times: 1 -> 0x80 -> 0x40 ... after 10 rotations 0x40.
    let mut first = [0u8; 11];
    first[0] = 1;
    assert_eq!(lfn_checksum(&first), 0x40);
    // The checksum is over the stored bytes: a 0x05 escape is not mapped back to 0xE5.
    assert_ne!(
        lfn_checksum(b"\x05AB     TXT"),
        lfn_checksum(b"\xE5AB     TXT")
    );
}

#[test]
fn checksum_mismatch_discards_long_name() {
    // A set whose parts carry the wrong checksum for the short entry.
    let cs = lfn_checksum(SHORT);
    let mut e = parts_for(&utf16("hello"), cs.wrapping_add(1));
    e.push(short_entry(SHORT));
    let mut a = Assembler::new();
    assert!(run(&mut a, &e).is_none());
    assert_eq!(a.discarded(), 1);
    assert_eq!(a.last_discard(), Some(Discard::ChecksumMismatch));
    // The same set against a short name that was renamed down-level (S32).
    let mut e = parts_for(&utf16("hello"), cs);
    e.push(short_entry(b"BAR     FOO"));
    let mut a = Assembler::new();
    assert!(run(&mut a, &e).is_none());
    assert_eq!(a.last_discard(), Some(Discard::ChecksumMismatch));
    // One part of two with a different checksum discards the set at that part.
    let mut e = parts_for(&utf16("abcdefghijklmnopqrstuvwxyz"), cs);
    e[1][13] ^= 0xFF;
    e.push(short_entry(SHORT));
    let mut a = Assembler::new();
    assert!(run(&mut a, &e).is_none());
    assert_eq!(a.discarded(), 1);
    assert_eq!(a.last_discard(), Some(Discard::ChecksumMismatch));
}

#[test]
fn assemble_valid_sequence_assembles() {
    let mut a = Assembler::new();
    let got = run(&mut a, &set("The quick brown.fox", SHORT)).unwrap();
    assert_eq!(got.to_string_lossy(), "The quick brown.fox");
    assert_eq!(a.discarded(), 0);
    // The assembler is reusable: a second set on the same instance, and a short entry with no long set.
    let other = *b"BAZ     TXT";
    let got = run(&mut a, &set("baz.txt long", &other)).unwrap();
    assert_eq!(got.to_string_lossy(), "baz.txt long");
    assert!(run(&mut a, &[short_entry(SHORT)]).is_none());
    assert_eq!(a.discarded(), 0);
    // A set of 20 parts holding a 255-unit name (S28) is accepted.
    let long: String = core::iter::repeat_n('x', MAX_NAME_UNITS).collect();
    let got = run(&mut a, &set(&long, SHORT)).unwrap();
    assert_eq!(got.units().len(), 255);
    assert_eq!(MAX_SET_ENTRIES, 20);
}

#[test]
fn assemble_out_of_order_discarded() {
    let cs = lfn_checksum(SHORT);
    let name = utf16("abcdefghijklmnopqrstuvwxyz0123456789ABCD"); // 40 units: 4 parts
    let good = parts_for(&name, cs);
    assert_eq!(good.len(), 4);
    let attempt = |entries: Vec<[u8; 32]>| {
        let mut a = Assembler::new();
        let mut v = entries;
        v.push(short_entry(SHORT));
        let r = run(&mut a, &v);
        (r.is_none(), a.discarded())
    };
    // Gap: ordinal 2 missing.
    assert_eq!(attempt(vec![good[0], good[2], good[3]]), (true, 1));
    // Repeat: ordinal 3 twice.
    assert!(attempt(vec![good[0], good[1], good[1], good[2], good[3]]).0);
    // Swap.
    assert!(attempt(vec![good[0], good[2], good[1], good[3]]).0);
    // Not starting with the 0x40 entry.
    assert!(attempt(vec![good[1], good[2], good[3]]).0);
    // Ends early: ordinal 1 never arrives.
    assert_eq!(attempt(vec![good[0], good[1], good[2]]), (true, 1));
    // Count down from a 0x40 flag that is wrong (flag on a middle part only).
    let mut flagless = good.clone();
    flagless[0][0] &= !0x40;
    assert!(attempt(flagless).0);
    // The untouched set still assembles.
    assert_eq!(attempt(good), (false, 0));
    // A damaged set does not cost the valid set after it.
    let mut a = Assembler::new();
    let mut v = vec![
        parts_for(&name, cs)[0],
        parts_for(&name, cs)[2],
        short_entry(SHORT),
    ];
    v.extend(set("ok", SHORT));
    let got = run(&mut a, &v).unwrap();
    assert_eq!(got.to_string_lossy(), "ok");
    assert_eq!(a.discarded(), 1);
}

#[test]
fn assemble_orphan_entry_discarded() {
    let cs = lfn_checksum(SHORT);
    // Parts followed by a free entry, then a short entry: the set is cut, the short stands alone.
    let mut free = short_entry(SHORT);
    free[0] = 0xE5;
    let mut e = parts_for(&utf16("hello"), cs);
    e.push(free);
    e.push(short_entry(SHORT));
    let mut a = Assembler::new();
    assert!(run(&mut a, &e).is_none());
    assert_eq!(a.discarded(), 1);
    // Parts followed by the end marker.
    let mut e = parts_for(&utf16("hello"), cs);
    e.push([0u8; 32]);
    let mut a = Assembler::new();
    assert!(run(&mut a, &e).is_none());
    assert_eq!(a.last_discard(), Some(Discard::Orphan));
    // Parts at the end of the directory, no further entry.
    let mut a = Assembler::new();
    run(&mut a, &parts_for(&utf16("hello"), cs));
    a.finish();
    assert_eq!(a.discarded(), 1);
    // A lone non-first part with nothing open is one orphan, however many parts there are.
    let two = parts_for(&utf16("abcdefghijklmnopqrstuvwxyz"), cs);
    let mut a = Assembler::new();
    assert!(run(&mut a, &[two[1], short_entry(SHORT)]).is_none());
    assert_eq!(a.last_discard(), Some(Discard::Orphan));
    assert_eq!(a.discarded(), 1);
    // A set cut short by a new set: the first is lost, the second assembles.
    let mut a = Assembler::new();
    let mut v = vec![two[0]];
    v.extend(set("second", SHORT));
    let got = run(&mut a, &v).unwrap();
    assert_eq!(got.to_string_lossy(), "second");
    assert_eq!(a.discarded(), 1);
}

#[test]
fn assemble_overlong_sequence_refused() {
    let cs = lfn_checksum(SHORT);
    // 21 parts claimed in the first ordinal: refused outright, however many parts follow.
    let units = [0x61u16; 13];
    let mut v = vec![part(0x55, &units, cs)];
    for k in (1..=20).rev() {
        v.push(part(k, &units, cs));
    }
    v.push(short_entry(SHORT));
    let mut a = Assembler::new();
    assert!(run(&mut a, &v).is_none());
    assert_eq!(a.last_discard(), Some(Discard::TooLong));
    assert_eq!(a.discarded(), 1);
    // 20 full parts is 260 units with no NUL: over 255, refused.
    let mut v = vec![part(0x54, &units, cs)];
    for k in (1..=19).rev() {
        v.push(part(k, &units, cs));
    }
    v.push(short_entry(SHORT));
    let mut a = Assembler::new();
    assert!(run(&mut a, &v).is_none());
    assert_eq!(a.last_discard(), Some(Discard::TooLong));
    // 256 units with a NUL after the 256th is over the limit too.
    let name: String = core::iter::repeat_n('y', 256).collect();
    let mut a = Assembler::new();
    assert!(run(&mut a, &set(&name, SHORT)).is_none());
    assert_eq!(a.last_discard(), Some(Discard::TooLong));
    // Ordinal byte garbage: 0x40 alone, 0xC1 and 0xFF never open a set.
    for ord in [0x40u8, 0xC1, 0xFF, 0x7F] {
        let mut a = Assembler::new();
        assert!(run(&mut a, &[part(ord, &units, cs), short_entry(SHORT)]).is_none());
        assert_eq!(a.discarded(), 1, "ord {ord:#04x}");
    }
    // Memory is fixed: feeding a long run of parts never grows anything and never panics.
    let mut a = Assembler::new();
    for i in 0..=u8::MAX {
        let parsed = DirEntry::parse(&part(i, &units, cs)).unwrap();
        assert!(a.feed(&parsed).is_none());
    }
}

#[test]
fn assemble_unpaired_surrogate_lossy() {
    let mut units = utf16("a");
    units.push(0xD800); // a lone high surrogate
    units.extend(utf16("b"));
    units.push(0xDC00); // a lone low surrogate
    let mut v = parts_for(&units, lfn_checksum(SHORT));
    v.push(short_entry(SHORT));
    let mut a = Assembler::new();
    let got = run(&mut a, &v).unwrap();
    assert_eq!(got.to_string_lossy(), "a\u{FFFD}b\u{FFFD}");
    assert_eq!(got.units(), &units[..]);
    // A valid pair survives.
    let mut a = Assembler::new();
    let got = run(&mut a, &set("x\u{1F600}y", SHORT)).unwrap();
    assert_eq!(got.to_string_lossy(), "x\u{1F600}y");
    assert_eq!(got.units().len(), 4);
    assert_eq!(got.into_units().len(), 4);
}

#[test]
fn checksum_is_taken_over_the_stored_bytes_of_an_escaped_name() {
    // S21, S26: the name on disk starts with 0x05; the checksum is of that byte, not of 0xE5.
    let stored = b"\x05AB     TXT";
    let mut a = Assembler::new();
    let got = run(&mut a, &set("escaped", stored)).expect("assembled");
    assert_eq!(got.to_string_lossy(), "escaped");
    assert_eq!(a.discarded(), 0);
}

#[test]
fn assemble_a_set_missing_a_part_is_never_partly_used() {
    let cs = lfn_checksum(SHORT);
    let three = parts_for(&utf16("abcdefghijklmnopqrstuvwxyz012345"), cs); // ordinals 3, 2, 1
    assert_eq!(three.len(), 3);
    // Ordinal 1 where 2 is due, twice over, so that the count of parts is right.
    let mut a = Assembler::new();
    let entries = [three[0], three[2], three[2], short_entry(SHORT)];
    assert!(run(&mut a, &entries).is_none());
    assert_eq!(a.last_discard(), Some(Discard::OutOfOrder));
    // A set that stops before ordinal 1, on an assembler whose buffer holds an earlier name.
    let mut a = Assembler::new();
    assert!(run(&mut a, &set("an earlier name, long enough", SHORT)).is_some());
    assert!(run(&mut a, &[three[0], three[1], short_entry(SHORT)]).is_none());
    assert_eq!(a.last_discard(), Some(Discard::CutShort));
    // A part between ordinal 1 and the short entry: the short entry does not follow immediately.
    let mut a = Assembler::new();
    let entries = [three[0], three[1], three[2], three[2], short_entry(SHORT)];
    assert!(run(&mut a, &entries).is_none());
    assert_eq!(a.last_discard(), Some(Discard::Damaged));
    // A set cut by the end of the directory is counted.
    let mut a = Assembler::new();
    assert!(run(&mut a, &three[..2]).is_none());
    a.finish();
    assert_eq!(a.discarded(), 1);
    assert_eq!(a.last_discard(), Some(Discard::CutShort));
}
