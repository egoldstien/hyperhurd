//! Tests for the `parse` group of `ROADMAP.md`.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::fmt::Write;

use jsoncore::{BigIntegers, DuplicateKeys, ErrorKind, Limits, Number, Options, Value, parse};

fn ok(input: &[u8]) -> Value {
    parse(input, &Options::default()).unwrap_or_else(|e| panic!("{input:?}: {e}"))
}

fn kind(input: &[u8]) -> ErrorKind {
    parse(input, &Options::default())
        .expect_err("must be refused")
        .kind
}

fn kind_at(input: &[u8]) -> (ErrorKind, usize) {
    let e = parse(input, &Options::default()).expect_err("must be refused");
    (e.kind, e.offset)
}

fn s(text: &str) -> Value {
    Value::String(text.to_owned())
}

#[test]
fn row_grammar_values() {
    assert_eq!(ok(b"null"), Value::Null);
    assert_eq!(ok(b"true"), Value::Bool(true));
    assert_eq!(ok(b"false"), Value::Bool(false));
    assert_eq!(ok(b"7"), Value::Number(Number::I64(7)));
    assert_eq!(ok(b"\"x\""), s("x"));
    assert_eq!(ok(b"[]"), Value::Array(vec![]));
    assert_eq!(ok(b"{}"), Value::Object(vec![]));
    assert_eq!(
        ok(br#"{"a":[1,true,null],"b":{"c":"d"}}"#),
        Value::Object(vec![
            (
                "a".into(),
                Value::Array(vec![
                    Value::Number(Number::I64(1)),
                    Value::Bool(true),
                    Value::Null
                ])
            ),
            ("b".into(), Value::Object(vec![("c".into(), s("d"))])),
        ])
    );
    // ws is exactly space, HT, LF, CR.
    assert_eq!(
        ok(b" \t\r\n[ \t\r\n1 \t\r\n, \t\r\n2 \t\r\n] \t\r\n"),
        Value::Array(vec![
            Value::Number(Number::I64(1)),
            Value::Number(Number::I64(2))
        ])
    );
    // Literals are lowercase only, and nothing else counts as ws.
    for bad in [&b"True"[..], b"NULL", b"False", b"nul", b"tru", b"truee"] {
        assert!(parse(bad, &Options::default()).is_err(), "{bad:?}");
    }
    for ws in [0x0B_u8, 0x0C, 0x00, 0xA0] {
        assert!(parse(&[ws, b'1'], &Options::default()).is_err(), "{ws:#x}");
    }
    // Member order is source order.
    let v = ok(br#"{"b":1,"a":2}"#);
    let names: Vec<&str> = v
        .as_object()
        .unwrap()
        .iter()
        .map(|(k, _)| k.as_str())
        .collect();
    assert_eq!(names, ["b", "a"]);
}

#[test]
fn row_reject_extensions() {
    let refused: &[&[u8]] = &[
        b"// c\n1",
        b"/* c */1",
        b"[1 /* c */]",
        b"[1,]",
        b"{\"a\":1,}",
        b"[,1]",
        b"[1 2]",
        b"{'a':1}",
        b"'a'",
        b"{a:1}",
        b"{\"a\" 1}",
        b"{\"a\":}",
        b"+1",
        b"01",
        b"-01",
        b"00",
        b".5",
        b"5.",
        b"1.e3",
        b"1e",
        b"1e+",
        b"NaN",
        b"Infinity",
        b"-Infinity",
        b"-",
        b"-x",
        b"0x10",
        b"1 2",
        b"1,",
        b"[1]]",
        b"{}x",
        b"null null",
        b"[",
        b"{",
        b"{\"a\"",
        b"\"abc",
    ];
    for bad in refused {
        assert!(
            parse(bad, &Options::default()).is_err(),
            "{:?}",
            String::from_utf8_lossy(bad)
        );
    }
    assert_eq!(kind(b"1 2"), ErrorKind::TrailingContent);
    assert_eq!(kind_at(b"[1,]"), (ErrorKind::UnexpectedByte, 3));
    assert_eq!(kind_at(b"01"), (ErrorKind::BadNumber, 1));
    assert_eq!(kind_at(b"5."), (ErrorKind::BadNumber, 2));
    assert_eq!(kind_at(b"-"), (ErrorKind::BadNumber, 1));
    assert_eq!(kind_at(b"NaN"), (ErrorKind::UnexpectedByte, 0));
    assert_eq!(kind_at(b"[1"), (ErrorKind::UnexpectedEnd, 2));
}

#[test]
fn row_empty_and_ws() {
    for empty in [&b""[..], b" ", b"\t\r\n  \n"] {
        assert_eq!(kind(empty), ErrorKind::UnexpectedEnd, "{empty:?}");
    }
    assert_eq!(ok(b" \n null \r\t"), Value::Null);
    assert_eq!(ok(b"\t[]\n"), Value::Array(vec![]));
}

#[test]
fn row_utf8_only() {
    // Valid multi-byte text passes through.
    assert_eq!(
        ok("\"h\u{e9}llo \u{20ac} \u{1f600}\"".as_bytes()),
        s("h\u{e9}llo \u{20ac} \u{1f600}")
    );
    let cases: &[(&[u8], usize)] = &[
        (b"\"a\xC0\x80\"", 2),        // overlong NUL
        (b"\"\xC1\xBF\"", 1),         // overlong
        (b"\"\xE0\x80\xAF\"", 1),     // overlong three byte
        (b"\"\xED\xA0\x80\"", 1),     // UTF-8 encoded surrogate U+D800
        (b"\"\xF4\x90\x80\x80\"", 1), // above U+10FFFF
        (b"\"\xF8\x88\x80\x80\x80\"", 1),
        (b"\"ab\xE2\x82\"", 3), // truncated sequence
        (b"\"\xE2\"", 1),       // truncated at the closing quote
        (b"\"\x80\"", 1),       // stray continuation
        (b"\"\xFF\"", 1),
    ];
    for (input, offset) in cases {
        assert_eq!(
            kind_at(input),
            (ErrorKind::InvalidUtf8, *offset),
            "{input:?}"
        );
    }
    // Invalid bytes outside a string are not grammar either.
    assert!(parse(b"\xFF", &Options::default()).is_err());
    // The BOM is refused.
    assert_eq!(kind_at(b"\xEF\xBB\xBF1"), (ErrorKind::ByteOrderMark, 0));
    assert_eq!(kind_at(b"\xEF\xBB\xBF"), (ErrorKind::ByteOrderMark, 0));
    // U+FEFF inside a string is just a character.
    assert_eq!(ok("\"\u{feff}\"".as_bytes()), s("\u{feff}"));
}

#[test]
fn row_string_escapes() {
    assert_eq!(ok(br#""\"\\\/\b\f\n\r\t""#), s("\"\\/\u{8}\u{c}\n\r\t"));
    assert_eq!(
        ok(br#""\u0041\u00e9\u00E9\u20AC\u0000""#),
        s("A\u{e9}\u{e9}\u{20ac}\0")
    );
    assert_eq!(ok(br#""a\u005Cb""#), s("a\\b"));
    // Raw solidus, DEL and U+2028 are allowed.
    assert_eq!(
        ok("\"/\u{7f}\u{2028}\u{2029}\"".as_bytes()),
        s("/\u{7f}\u{2028}\u{2029}")
    );
    // Names decode like values.
    assert_eq!(
        ok(br#"{"\u0061":1}"#).get("a"),
        Some(&Value::Number(Number::I64(1)))
    );
    // Refused.
    for (input, k, offset) in [
        (&br#""\x""#[..], ErrorKind::BadEscape, 2),
        (br#""\a""#, ErrorKind::BadEscape, 2),
        (br#""\U0041""#, ErrorKind::BadEscape, 2),
        (br#""\u12""#, ErrorKind::BadEscape, 5),
        (br#""\u12G4""#, ErrorKind::BadEscape, 5),
        (br#""\u""#, ErrorKind::BadEscape, 3),
        (br#""\"#, ErrorKind::UnexpectedEnd, 2),
        (br#""\u00"#, ErrorKind::UnexpectedEnd, 5),
    ] {
        assert_eq!(kind_at(input), (k, offset), "{input:?}");
    }
    for c in 0u8..0x20 {
        assert_eq!(
            kind_at(&[b'"', c, b'"']),
            (ErrorKind::ControlCharacter, 1),
            "{c:#x}"
        );
    }
}

#[test]
fn row_surrogates() {
    assert_eq!(ok(br#""\uD83D\uDE00""#), s("\u{1f600}"));
    assert_eq!(ok(br#""\ud834\udd1e""#), s("\u{1d11e}"));
    assert_eq!(ok(br#""\uDBFF\uDFFF""#), s("\u{10ffff}"));
    assert_eq!(ok(br#""\uD7FF\uE000""#), s("\u{d7ff}\u{e000}"));
    let bad: &[(&[u8], usize)] = &[
        (br#""\uD800""#, 1),       // lone high
        (br#""\uDC00""#, 1),       // lone low
        (br#""\uDE00\uD83D""#, 1), // reversed
        (br#""\uD83Dx""#, 1),      // high then plain char
        (br#""\uD83D\u0041""#, 7), // high then non-surrogate escape
        (br#""\uD83D\uD83D""#, 7), // high then high
        (br#""\uD83D\n""#, 1),     // high then other escape
    ];
    for (input, offset) in bad {
        assert_eq!(
            kind_at(input),
            (ErrorKind::BadSurrogate, *offset),
            "{input:?}"
        );
    }
}

#[test]
fn row_numbers_exact() {
    let n = |t: &str| ok(t.as_bytes());
    assert_eq!(n("0"), Value::Number(Number::I64(0)));
    assert_eq!(n("-5"), Value::Number(Number::I64(-5)));
    assert_eq!(
        n("9007199254740993"),
        Value::Number(Number::I64(9_007_199_254_740_993))
    );
    assert_eq!(
        n("9223372036854775807"),
        Value::Number(Number::I64(i64::MAX))
    );
    assert_eq!(
        n("-9223372036854775808"),
        Value::Number(Number::I64(i64::MIN))
    );
    assert_eq!(
        n("9223372036854775808"),
        Value::Number(Number::U64(1 << 63))
    );
    assert_eq!(
        n("18446744073709551615"),
        Value::Number(Number::U64(u64::MAX))
    );
    // -0 keeps its sign.
    match n("-0") {
        Value::Number(Number::F64(f)) => assert!(f == 0.0 && f.is_sign_negative()),
        other => panic!("{other:?}"),
    }
    assert_eq!(
        kind_at(b"18446744073709551616"),
        (ErrorKind::IntegerRange, 0)
    );
    assert_eq!(
        kind_at(b"[-9223372036854775809]"),
        (ErrorKind::IntegerRange, 1)
    );
    let lossy = Options {
        big_integers: BigIntegers::LossyF64,
        ..Options::default()
    };
    assert_eq!(
        parse(b"18446744073709551616", &lossy).unwrap(),
        Value::Number(Number::F64(18_446_744_073_709_551_616.0))
    );
    assert_eq!(
        parse(b"-9223372036854775809", &lossy).unwrap(),
        Value::Number(Number::F64(-9_223_372_036_854_775_809.0))
    );
    // Even lossy, an integer too large for f64 is a range error.
    let huge = format!("1{}", "0".repeat(63));
    assert_eq!(parse(huge.as_bytes(), &lossy).unwrap().as_f64(), Some(1e63));
    let limits = Limits {
        max_number_len: 400,
        ..Limits::default()
    };
    let beyond = Options { limits, ..lossy };
    let enormous = format!("1{}", "0".repeat(320));
    assert_eq!(
        parse(enormous.as_bytes(), &beyond).expect_err("inf").kind,
        ErrorKind::FloatRange
    );
}

#[test]
fn row_numbers_float() {
    let f = |t: &str| match ok(t.as_bytes()) {
        Value::Number(Number::F64(x)) => x,
        other => panic!("{t}: {other:?}"),
    };
    assert_eq!(f("1.5"), 1.5);
    assert_eq!(f("-1.5"), -1.5);
    assert_eq!(f("1e3"), 1000.0);
    assert_eq!(f("1E+3"), 1000.0);
    assert_eq!(f("25e-1"), 2.5);
    assert_eq!(f("0.1"), 0.1);
    assert_eq!(f("1e05"), 1e5);
    assert_eq!(f("5.0"), 5.0, "a fraction is F64 even when integral");
    assert_eq!(f("1.7976931348623157e308"), f64::MAX);
    assert_eq!(f("4.9e-324"), 5e-324);
    assert_eq!(f("9007199254740993.0"), 9_007_199_254_740_992.0);
    assert!(f("-0.0").is_sign_negative());
    assert!(f("-0e0").is_sign_negative());
    // Underflow to zero is accepted.
    assert_eq!(f("1e-400"), 0.0);
    // Overflow is an error.
    assert_eq!(kind_at(b"1e400"), (ErrorKind::FloatRange, 0));
    assert_eq!(kind_at(b"[-1E999]"), (ErrorKind::FloatRange, 1));
    assert_eq!(kind_at(b"1.8e308"), (ErrorKind::FloatRange, 0));
    // The lexeme length is capped before conversion.
    let long = format!("0.{}", "1".repeat(100));
    assert_eq!(
        kind_at(long.as_bytes()),
        (ErrorKind::Limit(jsoncore::LimitKind::NumberLen), 0)
    );
    let roomy = Options {
        limits: Limits {
            max_number_len: 200,
            ..Limits::default()
        },
        ..Options::default()
    };
    assert!(parse(long.as_bytes(), &roomy).is_ok());
    let exactly = "1".repeat(64);
    let at_cap = Options::default();
    assert_eq!(kind_at(exactly.as_bytes()).0, ErrorKind::IntegerRange);
    let over = "1".repeat(65);
    assert_eq!(
        parse(over.as_bytes(), &at_cap).expect_err("cap").kind,
        ErrorKind::Limit(jsoncore::LimitKind::NumberLen)
    );
}

#[test]
fn row_duplicate_keys() {
    let doc = br#"{"a":1,"b":2,"a":3}"#;
    let e = parse(doc, &Options::default()).expect_err("duplicate");
    assert_eq!((e.kind, e.offset), (ErrorKind::DuplicateKey, 13));
    let with = |policy| Options {
        duplicate_keys: policy,
        ..Options::default()
    };
    let pairs = |v: &Value| -> Vec<(String, i64)> {
        v.as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_i64().unwrap()))
            .collect()
    };
    let last = parse(doc, &with(DuplicateKeys::LastWins)).unwrap();
    assert_eq!(pairs(&last), [("a".into(), 3), ("b".into(), 2)]);
    let first = parse(doc, &with(DuplicateKeys::FirstWins)).unwrap();
    assert_eq!(pairs(&first), [("a".into(), 1), ("b".into(), 2)]);
    // Names compare after unescaping.
    let esc = br#"{"a\\b":1,"a\u005Cb":2}"#;
    assert_eq!(kind(esc), ErrorKind::DuplicateKey);
    assert_eq!(
        pairs(&parse(esc, &with(DuplicateKeys::LastWins)).unwrap()),
        [("a\\b".into(), 2)]
    );
    // Same name in different objects is fine.
    assert!(parse(br#"{"a":{"a":1},"b":{"a":2}}"#, &Options::default()).is_ok());
    // A large object (past the linear scan) still detects a repeat.
    let mut big = String::from("{");
    for i in 0..50 {
        write!(big, "\"k{i}\":{i},").unwrap();
    }
    big.push_str("\"k7\":0}");
    assert_eq!(kind(big.as_bytes()), ErrorKind::DuplicateKey);
    let v = parse(big.as_bytes(), &with(DuplicateKeys::FirstWins)).unwrap();
    assert_eq!(v.as_object().unwrap().len(), 50);
    assert_eq!(v.get("k7").and_then(Value::as_i64), Some(7));
    let v = parse(big.as_bytes(), &with(DuplicateKeys::LastWins)).unwrap();
    assert_eq!(v.get("k7").and_then(Value::as_i64), Some(0));
}
