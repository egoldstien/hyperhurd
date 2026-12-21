//! The rows of `ROADMAP.md` that name `names_more`: the wide object identifier arcs, and the stubs of the rows that are
//! still open (fill a stub in when its row is built; never delete it).
#![allow(clippy::cast_possible_truncation, clippy::explicit_iter_loop)]

mod common;

use berkit::Mode;
use berkit::oid::ObjectIdentifier;
use x509kit::display::{MAX_ARC_OCTETS, Oid, Rfc4514};

/// Decimal strings are `Vec<u8>` of digits, least significant first. This is the test's own arithmetic, built the
/// other way round from the library's (decimal to base 128 here, base 128 to decimal there).
fn digits(s: &str) -> Vec<u8> {
    s.bytes().rev().map(|b| b - b'0').collect()
}

fn text(d: &[u8]) -> String {
    let mut s: String = d.iter().rev().map(|&x| char::from(b'0' + x)).collect();
    while s.len() > 1 && s.starts_with('0') {
        s.remove(0);
    }
    s
}

/// `d * 128 + add`.
fn mul128_add(d: &mut Vec<u8>, add: u32) {
    let mut carry = add;
    for x in d.iter_mut() {
        let v = u32::from(*x) * 128 + carry;
        *x = (v % 10) as u8;
        carry = v / 10;
    }
    while carry > 0 {
        d.push((carry % 10) as u8);
        carry /= 10;
    }
}

/// `d + n`.
fn add_small(s: &str, n: u32) -> String {
    let mut d = digits(s);
    let mut carry = n;
    for x in d.iter_mut() {
        let v = u32::from(*x) + carry;
        *x = (v % 10) as u8;
        carry = v / 10;
    }
    while carry > 0 {
        d.push((carry % 10) as u8);
        carry /= 10;
    }
    text(&d)
}

/// The subidentifier octets of the decimal value `s` (X.690 8.19.2): repeated division by 128 on the digits.
fn subidentifier(s: &str) -> Vec<u8> {
    let mut d: Vec<u8> = s.bytes().map(|b| b - b'0').collect(); // most significant first
    let mut groups = Vec::new();
    while !(d.is_empty() || d.iter().all(|&x| x == 0)) {
        let mut rem = 0u32;
        for x in d.iter_mut() {
            let cur = rem * 10 + u32::from(*x);
            *x = (cur / 128) as u8;
            rem = cur % 128;
        }
        groups.push(rem as u8);
        while d.first() == Some(&0) {
            d.remove(0);
        }
    }
    if groups.is_empty() {
        groups.push(0);
    }
    groups.reverse();
    let last = groups.len() - 1;
    groups
        .iter()
        .enumerate()
        .map(|(i, &g)| if i < last { g | 0x80 } else { g })
        .collect()
}

/// The value of subidentifier `octets` as decimal digits, by Horner's rule in base 10.
fn reference_decimal(octets: &[u8]) -> String {
    let mut d = vec![0u8];
    for &o in octets {
        mul128_add(&mut d, u32::from(o & 0x7f));
    }
    text(&d)
}

fn oid_text(contents: &[u8]) -> String {
    let oid = ObjectIdentifier::decode(contents, Mode::Der).unwrap();
    Oid(oid).to_string()
}

fn is_numericoid(s: &str) -> bool {
    // RFC 4512 1.4: numericoid = number 1*( DOT number ); number = DIGIT / ( LDIGIT 1*DIGIT ).
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() >= 2
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.bytes().all(|b| b.is_ascii_digit())
                && (*p == "0" || !p.starts_with('0'))
        })
}

/// `2^bits - 1` in decimal, by doubling.
fn two_pow_minus_one(bits: usize) -> String {
    let mut d = vec![1u8];
    for _ in 0..bits {
        let mut carry = 0u8;
        for x in d.iter_mut() {
            let v = *x * 2 + carry;
            *x = v % 10;
            carry = v / 10;
        }
        if carry > 0 {
            d.push(carry);
        }
    }
    // Subtract one: the number is a power of two, so its last digit is 2, 4, 6 or 8 and never 0.
    d[0] -= 1;
    text(&d)
}

fn oid_with(prefix: &[u8], sub: &[u8]) -> Vec<u8> {
    let mut v = prefix.to_vec();
    v.extend_from_slice(sub);
    v
}

#[test]
fn rfc_4514_arcs_above_128_bits() {
    // Values just above the 128-bit boundary and well past it, each built from its decimal text by dividing by
    // 128 and read back by the library; the third arc of 2.5.4.<arc>.
    let two_128 = "340282366920938463463374607431768211456";
    let ten_100 = format!("1{}", "0".repeat(100));
    let ten_1000 = format!("1{}", "0".repeat(1000));
    let nines = "9".repeat(500);
    for value in [
        two_128,
        &ten_100,
        &ten_1000,
        &nines,
        "12855504354071922204335696738729300820177623950262342682411007",
        "340282366920938463463374607431768211457",
    ] {
        let contents = oid_with(&[0x55, 0x04], &subidentifier(value));
        assert_eq!(oid_text(&contents), format!("2.5.4.{value}"), "{value:.40}");
    }
    // The octets themselves: 2^128 is the group 4 and eighteen zero groups.
    let mut octets = vec![0x84];
    octets.extend([0x80; 17]);
    octets.push(0x00);
    assert_eq!(subidentifier(two_128), octets);
    assert_eq!(
        oid_text(&oid_with(&[0x55, 0x04], &octets)),
        format!("2.5.4.{two_128}")
    );
    // The largest value that still fits 128 bits goes through the other path and agrees with the wide one.
    let max = u128::MAX.to_string();
    assert_eq!(
        oid_text(&oid_with(&[0x55, 0x04], &subidentifier(&max))),
        format!("2.5.4.{max}")
    );
}

#[test]
fn wide_second_arcs_under_arc_two_subtract_eighty() {
    // The first subidentifier is 40 * X + Y (X.690 8.19.4); with X = 2 a second arc Y of 2^128 or more is the
    // subidentifier minus 80. 45 nines is chosen so that adding and then subtracting 80 borrows across limbs.
    for y in [
        "340282366920938463463374607431768211456",
        "1361129467683753853853498429727072845824",
        &"9".repeat(45),
        &format!("1{}", "0".repeat(45)),
        &format!("1{}", "0".repeat(300)),
    ] {
        let contents = subidentifier(&add_small(y, 80));
        assert_eq!(oid_text(&contents), format!("2.{y}"), "{y:.50}");
        // The same followed by an arc of 3.
        let mut more = contents.clone();
        more.push(3);
        assert_eq!(oid_text(&more), format!("2.{y}.3"));
    }
    // Under 0 and 1 the second arc is below 40, whatever the subidentifier says: no wide second arc exists.
    assert_eq!(oid_text(&[0x28]), "1.0");
    assert_eq!(oid_text(&[0x4f]), "1.39");
}

#[test]
fn several_wide_arcs_and_the_numericoid_grammar() {
    let a = format!("1{}", "0".repeat(60));
    let b = format!("7{}", "1".repeat(80));
    let mut contents = vec![0x2b]; // 1.3
    contents.extend(subidentifier(&a));
    contents.push(0x07);
    contents.extend(subidentifier(&b));
    contents.extend([0x00, 0x7f]);
    let s = oid_text(&contents);
    assert_eq!(s, format!("1.3.{a}.7.{b}.0.127"));
    assert!(is_numericoid(&s));
    assert!(is_numericoid("1.3.0.10.200"));
    assert!(!is_numericoid("1.03"));
    assert!(!is_numericoid("1"));
    assert!(!is_numericoid("1..3"));
    assert!(!is_numericoid("1.3.<arc:FF>"));
}

#[test]
fn every_length_to_the_bound_matches_an_independent_conversion() {
    // A deterministic pseudo-random subidentifier of each length from 1 to MAX_ARC_OCTETS octets (the first group
    // non-zero, as DER requires), compared with the test's own decimal arithmetic.
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let lengths = (1..=40)
        .chain((41..=MAX_ARC_OCTETS).step_by(37))
        .chain([MAX_ARC_OCTETS]);
    for len in lengths {
        let mut sub: Vec<u8> = (0..len).map(|_| (next() >> 33) as u8 & 0x7f).collect();
        sub[0] |= 0x01;
        let last = len - 1;
        for o in &mut sub[..last] {
            *o |= 0x80;
        }
        let want = reference_decimal(&sub);
        // As the third arc: nothing is subtracted.
        let s = oid_text(&oid_with(&[0x55, 0x04], &sub));
        assert_eq!(s, format!("2.5.4.{want}"), "{len} octets");
        assert!(is_numericoid(&s), "{len} octets");
    }
}

#[test]
fn the_widest_convertible_arc_and_the_placeholder_beyond_it() {
    // 1024 octets of 0x7f is 2^7168 - 1, which fills the buffer.
    let mut sub = vec![0xff; MAX_ARC_OCTETS - 1];
    sub.push(0x7f);
    let want = two_pow_minus_one(7 * MAX_ARC_OCTETS);
    assert_eq!(want.len(), 2158);
    assert_eq!(
        oid_text(&oid_with(&[0x55, 0x04], &sub)),
        format!("2.5.4.{want}")
    );
    // One octet more: the hex placeholder, with the octets, and the rest of the identifier still printed.
    let mut over = vec![0xff; MAX_ARC_OCTETS];
    over.push(0x7f);
    let s = oid_text(&oid_with(&oid_with(&[0x55, 0x04], &over), &[0x01]));
    assert!(s.starts_with("2.5.4.<arc:FFFF"), "{}", &s[..30]);
    assert!(s.ends_with("7F>.1"), "{}", &s[s.len() - 10..]);
    assert_eq!(
        s.len(),
        "2.5.4.<arc:".len() + 2 * (MAX_ARC_OCTETS + 1) + ">.1".len()
    );
    // The second arc of 2.x beyond the bound is the placeholder as well.
    let s = oid_text(&over);
    assert!(s.starts_with("2.<arc:FF"), "{}", &s[..20]);
}

#[test]
fn wide_arcs_in_names_do_not_change_the_rest_of_the_rendering() {
    // An attribute type with a wide arc renders as its decimal arcs and the `#` form of the value.
    let value = "1".repeat(50);
    let contents = oid_with(&[0x55, 0x04], &subidentifier(&value));
    let attr = common::seq(&[&common::tlv(0x06, &contents), &common::utf8("x")]);
    let der = common::name(&[common::rdn_raw(&[attr])]);
    let name = x509kit::Name::decode(&der, &x509kit::Policy::STRICT).unwrap();
    assert_eq!(Rfc4514(name).to_string(), format!("2.5.4.{value}=#0C0178"));
}

#[test]
#[ignore = "not implemented: or address upper bounds"]
fn or_address_upper_bounds() {
    unimplemented!();
}

#[test]
#[ignore = "not implemented: teletex and legacy string mapping"]
fn teletex_and_legacy_string_mapping() {
    unimplemented!();
}

#[test]
fn profile_lint() {
    // The lint over the 40 real CA certificates of `tests/data/real` (provenance in docs/notes/oracles.md). The
    // findings below are what it reports and nothing else: the other 32 have none. Two were checked against
    // OpenSSL 3.5.6 (`openssl x509 -serial -dates`): 12 has serial 00, and 23 ends in 2046 and is a
    // GeneralizedTime. `docs/notes/profile.md` has the table and the sections.
    let expected: &[(&str, &[&str])] = &[
        (
            "09.der",
            &[
                "basic-constraints-not-critical",
                "key-usage-not-critical",
                "ca-without-subject-key-identifier",
                "missing-authority-key-identifier",
            ],
        ),
        ("10.der", &["end-entity-without-subject-key-identifier"]),
        (
            "11.der",
            &["ca-without-key-usage", "ca-without-subject-key-identifier"],
        ),
        ("12.der", &["serial-not-positive"]),
        (
            "13.der",
            &["ca-without-key-usage", "ca-without-subject-key-identifier"],
        ),
        ("20.der", &["key-usage-not-critical"]),
        ("23.der", &["validity-time-encoding"]),
        ("33.der", &["key-usage-not-critical"]),
    ];
    let mut seen = 0;
    for n in 1..=40 {
        let file = format!("{n:02}.der");
        let der = std::fs::read(format!(
            "{}/tests/data/real/{file}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let cert = x509kit::read(&der).unwrap();
        let found: Vec<&str> = x509kit::profile::lint(&cert)
            .iter()
            .map(x509kit::profile::Finding::id)
            .collect();
        let want: &[&str] = expected
            .iter()
            .find(|(f, _)| *f == file)
            .map_or(&[], |(_, w)| w);
        assert_eq!(found, want, "{file}");
        seen += 1;
    }
    assert_eq!(seen, 40);
}
