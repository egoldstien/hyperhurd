//! The `value` group of `ROADMAP.md`.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use jsoncore::{Number, Value};

#[test]
fn row_value_model() {
    let obj = Value::Object(vec![
        ("a".into(), Value::Number(Number::I64(-5))),
        ("a".into(), Value::Number(Number::U64(u64::MAX))),
        ("s".into(), Value::String("x".into())),
        ("b".into(), Value::Bool(true)),
        (
            "l".into(),
            Value::Array(vec![Value::Null, Value::Number(Number::F64(1.5))]),
        ),
    ]);
    // Object keeps order; get returns the first match; lookup of an absent name is None.
    assert_eq!(obj.as_object().map(<[_]>::len), Some(5));
    assert_eq!(obj.get("a").and_then(Value::as_i64), Some(-5));
    assert_eq!(obj.get("missing"), None);
    assert_eq!(obj.get("s").and_then(Value::as_str), Some("x"));
    assert_eq!(obj.get("b").and_then(Value::as_bool), Some(true));
    let list = obj.get("l").and_then(Value::as_array);
    assert_eq!(list.map(<[_]>::len), Some(2));
    assert_eq!(
        list.and_then(|l| l.get(1)).and_then(Value::as_f64),
        Some(1.5)
    );

    // Accessors on the wrong variant return None and never panic.
    for v in [
        Value::Null,
        Value::Bool(false),
        Value::String("s".into()),
        Value::Array(vec![]),
        Value::Object(vec![]),
        Value::Number(Number::F64(2.0)),
    ] {
        assert_eq!(Value::Null.get("k"), None);
        assert!(v.as_i64().is_none() && v.as_u64().is_none());
        if !matches!(v, Value::Number(_)) {
            assert!(v.as_f64().is_none());
        }
        if !matches!(v, Value::String(_)) {
            assert!(v.as_str().is_none());
        }
        if !matches!(v, Value::Bool(_)) {
            assert!(v.as_bool().is_none());
        }
        if !matches!(v, Value::Array(_)) {
            assert!(v.as_array().is_none());
        }
        if !matches!(v, Value::Object(_)) {
            assert!(v.as_object().is_none());
        }
    }

    // Integer accessors: sign and range.
    assert_eq!(Value::Number(Number::I64(7)).as_u64(), Some(7));
    assert_eq!(Value::Number(Number::I64(-1)).as_u64(), None);
    assert_eq!(
        Value::Number(Number::U64(u64::MAX)).as_u64(),
        Some(u64::MAX)
    );
    assert_eq!(Value::Number(Number::U64(u64::MAX)).as_i64(), None);
    assert_eq!(Value::Number(Number::I64(3)).as_f64(), Some(3.0));
    // Typing is canonical: the same integer in different variants is not equal.
    assert_ne!(
        Value::Number(Number::I64(1)),
        Value::Number(Number::F64(1.0))
    );
}
