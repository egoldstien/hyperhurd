//! The `encode` group of `ROADMAP.md`. Values are built by hand; no test calls the parser.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use jsoncore::{EncodeOptions, ErrorKind, LimitKind, Number, Value, encode};

fn enc(v: &Value) -> String {
    String::from_utf8(encode(v, &EncodeOptions::default()).unwrap()).unwrap()
}

fn s(x: &str) -> Value {
    Value::String(x.into())
}

fn f(x: f64) -> Value {
    Value::Number(Number::F64(x))
}

fn nested(depth: usize) -> Value {
    let mut v = Value::Null;
    for _ in 0..depth {
        v = Value::Array(vec![v]);
    }
    v
}

#[test]
fn row_encode_compact() {
    assert_eq!(enc(&Value::Null), "null");
    assert_eq!(enc(&Value::Bool(true)), "true");
    assert_eq!(enc(&Value::Bool(false)), "false");
    assert_eq!(enc(&Value::Array(vec![])), "[]");
    assert_eq!(enc(&Value::Object(vec![])), "{}");
    let v = Value::Object(vec![
        ("z".into(), Value::Array(vec![Value::Null, s("a")])),
        (
            "a".into(),
            Value::Object(vec![("k".into(), Value::Bool(true))]),
        ),
        ("z".into(), Value::Number(Number::I64(1))),
    ]);
    // Held order (duplicates included), no spaces, no trailing newline, same bytes every time.
    let want = r#"{"z":[null,"a"],"a":{"k":true},"z":1}"#;
    assert_eq!(enc(&v), want);
    assert_eq!(enc(&v), want);
}

#[test]
fn row_encode_escape() {
    assert_eq!(enc(&s("a\"b\\c")), r#""a\"b\\c""#);
    assert_eq!(enc(&s("\u{8}\u{c}\n\r\t")), r#""\b\f\n\r\t""#);
    assert_eq!(
        enc(&s("\u{0}\u{1}\u{b}\u{1f}")),
        r#""\u0000\u0001\u000b\u001f""#
    );
    assert_eq!(enc(&s("a/b")), r#""a/b""#);
    assert_eq!(enc(&s("\u{2028}\u{2029}")), r#""\u2028\u2029""#);
    // Everything else is raw UTF-8, including DEL, U+0080, non-BMP and U+2027/U+202A neighbours.
    assert_eq!(
        enc(&s("\u{7f}\u{80}\u{e9}\u{2027}\u{202a}\u{1f600}")),
        "\"\u{7f}\u{80}\u{e9}\u{2027}\u{202a}\u{1f600}\""
    );
    // Member names are escaped the same way.
    let o = Value::Object(vec![("k\"\n".into(), Value::Null)]);
    assert_eq!(enc(&o), r#"{"k\"\n":null}"#);
}

#[test]
fn row_encode_numbers() {
    assert_eq!(enc(&Value::Number(Number::I64(0))), "0");
    assert_eq!(
        enc(&Value::Number(Number::I64(i64::MIN))),
        "-9223372036854775808"
    );
    assert_eq!(
        enc(&Value::Number(Number::I64(i64::MAX))),
        "9223372036854775807"
    );
    assert_eq!(
        enc(&Value::Number(Number::U64(u64::MAX))),
        "18446744073709551615"
    );
    assert_eq!(enc(&f(1.0)), "1.0");
    assert_eq!(enc(&f(-0.0)), "-0.0");
    assert_eq!(enc(&f(0.0)), "0.0");
    assert_eq!(enc(&f(0.1)), "0.1");
    assert_eq!(enc(&f(1.5)), "1.5");
    assert_eq!(enc(&f(1e300)), "1e300");
    assert_eq!(enc(&f(1e-7)), "1e-7");
    assert_eq!(enc(&f(1e15)), "1000000000000000.0");
    for x in [
        f64::MAX,
        f64::MIN_POSITIVE,
        5e-324,
        -2.5e-9,
        123_456_789.123_456_79,
        0.1 + 0.2,
        1e16,
        9_007_199_254_740_993.0,
        -0.0,
        std::f64::consts::PI,
    ] {
        let t = enc(&f(x));
        assert!(t.contains(['.', 'e']), "{t} would re-parse as an integer");
        let back: f64 = t.parse().unwrap();
        assert_eq!(back.to_bits(), x.to_bits(), "{t}");
    }
    for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let e = encode(&Value::Array(vec![f(bad)]), &EncodeOptions::default()).unwrap_err();
        assert_eq!(e.kind, ErrorKind::NonFinite);
    }
}

#[test]
fn row_encode_sorted() {
    let v = Value::Object(vec![
        ("b".into(), Value::Number(Number::I64(1))),
        ("\u{1f600}".into(), Value::Null),
        (
            "a".into(),
            Value::Object(vec![("y".into(), Value::Null), ("x".into(), Value::Null)]),
        ),
        ("\u{ffff}".into(), Value::Null),
        ("B".into(), Value::Null),
        ("b".into(), Value::Number(Number::I64(2))),
    ]);
    let sorted = EncodeOptions {
        sort_keys: true,
        ..EncodeOptions::default()
    };
    // Code point order (U+FFFF before U+1F600, unlike UTF-16 order); duplicates keep their held order.
    let got = String::from_utf8(encode(&v, &sorted).unwrap()).unwrap();
    assert_eq!(
        got,
        "{\"B\":null,\"a\":{\"x\":null,\"y\":null},\"b\":1,\"b\":2,\"\u{ffff}\":null,\"\u{1f600}\":null}"
    );
    assert_eq!(encode(&v, &sorted).unwrap(), got.as_bytes());
    // Unsorted keeps held order.
    assert!(enc(&v).starts_with("{\"b\":1,\"\u{1f600}\""));

    let pretty = EncodeOptions {
        indent: Some(2),
        sort_keys: true,
        ..EncodeOptions::default()
    };
    let p = Value::Object(vec![
        (
            "b".into(),
            Value::Array(vec![Value::Number(Number::I64(1)), Value::Array(vec![])]),
        ),
        ("a".into(), Value::Object(vec![])),
    ]);
    let got = String::from_utf8(encode(&p, &pretty).unwrap()).unwrap();
    assert_eq!(got, "{\n  \"a\": {},\n  \"b\": [\n    1,\n    []\n  ]\n}");
    let four = EncodeOptions {
        indent: Some(4),
        ..EncodeOptions::default()
    };
    assert_eq!(
        String::from_utf8(encode(&nested(2), &four).unwrap()).unwrap(),
        "[\n    [\n        null\n    ]\n]"
    );
}

#[test]
fn row_encode_limits() {
    let opts = EncodeOptions {
        max_depth: 3,
        ..EncodeOptions::default()
    };
    assert_eq!(encode(&nested(3), &opts).unwrap(), b"[[[null]]]");
    let e = encode(&nested(4), &opts).unwrap_err();
    assert_eq!(e.kind, ErrorKind::Limit(LimitKind::Depth));
    // Objects count too; scalars at the top need no depth.
    let o = Value::Object(vec![(
        "a".into(),
        Value::Object(vec![("b".into(), Value::Array(vec![Value::Array(vec![])]))]),
    )]);
    assert_eq!(
        encode(&o, &opts).unwrap_err().kind,
        ErrorKind::Limit(LimitKind::Depth)
    );
    let zero = EncodeOptions {
        max_depth: 0,
        ..EncodeOptions::default()
    };
    assert_eq!(encode(&Value::Null, &zero).unwrap(), b"null");
    assert!(encode(&Value::Array(vec![]), &zero).is_err());
    // A deep value with a generous limit writes without overflowing the call stack (the writer is iterative).
    let deep = EncodeOptions {
        max_depth: 2_000,
        ..EncodeOptions::default()
    };
    let out = encode(&nested(2_000), &deep).unwrap();
    assert_eq!(out.len(), 2_000 * 2 + 4);
    // Dropping a deep value is still recursive, so the depth here stays modest; see the ROADMAP note.
}
