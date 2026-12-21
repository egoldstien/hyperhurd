//! Tests for the `limits` group of `ROADMAP.md`.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use jsoncore::{ErrorKind, LimitKind, Limits, Options, Value, parse};

fn with(limits: Limits) -> Options {
    Options {
        limits,
        ..Options::default()
    }
}

#[test]
fn row_limit_input() {
    let opts = with(Limits {
        max_input_bytes: 4,
        ..Limits::default()
    });
    assert!(parse(b"[1,2", &opts).is_err());
    // Over the limit is refused before the first byte is read, even for garbage.
    let e = parse(b"\xFF\xFF\xFF\xFF\xFF", &opts).expect_err("limit");
    assert_eq!((e.kind, e.offset), (ErrorKind::Limit(LimitKind::Input), 0));
    let e = parse(b"[1,2]", &opts).expect_err("limit");
    assert_eq!(e.kind, ErrorKind::Limit(LimitKind::Input));
    assert_eq!(
        parse(b"[12]", &opts)
            .unwrap()
            .as_array()
            .map(<[Value]>::len),
        Some(1)
    );
    // A zero limit refuses even the empty input with the limit kind only when non-empty.
    let zero = with(Limits {
        max_input_bytes: 0,
        ..Limits::default()
    });
    assert_eq!(
        parse(b"1", &zero).expect_err("limit").kind,
        ErrorKind::Limit(LimitKind::Input)
    );
}

#[test]
fn row_limit_depth() {
    let at = |n: usize| format!("{}{}", "[".repeat(n), "]".repeat(n));
    let default = Options::default();
    assert!(parse(at(64).as_bytes(), &default).is_ok());
    let e = parse(at(65).as_bytes(), &default).expect_err("depth");
    assert_eq!((e.kind, e.offset), (ErrorKind::Limit(LimitKind::Depth), 64));
    // Objects count too.
    let mut obj = String::new();
    for _ in 0..65 {
        obj.push_str("{\"a\":");
    }
    obj.push('1');
    obj.push_str(&"}".repeat(65));
    assert_eq!(
        parse(obj.as_bytes(), &default).expect_err("depth").kind,
        ErrorKind::Limit(LimitKind::Depth)
    );
    // Depth zero admits scalars only.
    let flat = with(Limits {
        max_depth: 0,
        ..Limits::default()
    });
    assert!(parse(b"1", &flat).is_ok());
    assert!(parse(b"[]", &flat).is_err());
    // A million nested arrays on a 2 MiB stack: an error, not an overflow.
    let result = std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(|| {
            let input = vec![b'['; 1_000_000];
            let opts = Options {
                limits: Limits {
                    max_input_bytes: 2_000_000,
                    ..Limits::default()
                },
                ..Options::default()
            };
            parse(&input, &opts).map(|_| ())
        })
        .unwrap()
        .join()
        .unwrap();
    assert_eq!(
        result.expect_err("depth").kind,
        ErrorKind::Limit(LimitKind::Depth)
    );
    // The same with a raised depth limit that the stack can still honour.
    let result = std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(|| {
            let input = vec![b'['; 1_000_000];
            let opts = Options {
                limits: Limits {
                    max_input_bytes: 2_000_000,
                    max_depth: 1_000,
                    ..Limits::default()
                },
                ..Options::default()
            };
            parse(&input, &opts).map(|_| ())
        })
        .unwrap()
        .join()
        .unwrap();
    assert_eq!(
        result.expect_err("depth").kind,
        ErrorKind::Limit(LimitKind::Depth)
    );
}

#[test]
fn row_limit_string() {
    let opts = with(Limits {
        max_string_bytes: 4,
        ..Limits::default()
    });
    assert!(parse(b"\"abcd\"", &opts).is_ok());
    let e = parse(b"\"abcde\"", &opts).expect_err("limit");
    assert_eq!((e.kind, e.offset), (ErrorKind::Limit(LimitKind::String), 1));
    // Decoded bytes count, not source bytes: \u00e9 is two bytes.
    assert!(parse(br#""\u00e9\u00e9""#, &opts).is_ok());
    assert_eq!(
        parse(br#""\u00e9\u00e9x""#, &opts).expect_err("limit").kind,
        ErrorKind::Limit(LimitKind::String)
    );
    // An astral escape pair is four bytes.
    assert!(parse(br#""\uD83D\uDE00""#, &opts).is_ok());
    assert_eq!(
        parse(br#""a\uD83D\uDE00""#, &opts).expect_err("limit").kind,
        ErrorKind::Limit(LimitKind::String)
    );
    // Names are limited alike.
    assert_eq!(
        parse(br#"{"abcde":1}"#, &opts).expect_err("limit").kind,
        ErrorKind::Limit(LimitKind::String)
    );
    // An unterminated huge string stops at the limit rather than at the end of the input.
    let big = format!("\"{}", "x".repeat(10_000));
    let e = parse(big.as_bytes(), &opts).expect_err("limit");
    assert_eq!(e.kind, ErrorKind::Limit(LimitKind::String));
}

#[test]
fn row_limit_entries() {
    let arrays = with(Limits {
        max_array_len: 3,
        ..Limits::default()
    });
    assert!(parse(b"[1,1,1]", &arrays).is_ok());
    let e = parse(b"[1,1,1,1]", &arrays).expect_err("limit");
    assert_eq!(
        (e.kind, e.offset),
        (ErrorKind::Limit(LimitKind::ArrayLen), 7)
    );
    // A flood stops at the limit, not at the end of the input.
    let flood = format!("[{}", "1,".repeat(100_000));
    let e = parse(flood.as_bytes(), &arrays).expect_err("limit");
    assert_eq!(e.kind, ErrorKind::Limit(LimitKind::ArrayLen));
    assert!(e.offset < 10);
    let objects = with(Limits {
        max_object_len: 2,
        ..Limits::default()
    });
    assert!(parse(br#"{"a":1,"b":2}"#, &objects).is_ok());
    assert_eq!(
        parse(br#"{"a":1,"b":2,"c":3}"#, &objects)
            .expect_err("limit")
            .kind,
        ErrorKind::Limit(LimitKind::ObjectLen)
    );
    // Nodes bound the whole document: every value counts, including containers.
    let nodes = with(Limits {
        max_nodes: 4,
        ..Limits::default()
    });
    assert!(parse(b"[1,2,3]", &nodes).is_ok());
    let e = parse(b"[1,2,3,4]", &nodes).expect_err("limit");
    assert_eq!(e.kind, ErrorKind::Limit(LimitKind::Nodes));
    assert_eq!(
        parse(b"[[1],[2],[3]]", &nodes).expect_err("limit").kind,
        ErrorKind::Limit(LimitKind::Nodes)
    );
    // Many small arrays do not slip past the per-array limit.
    assert_eq!(
        parse(b"[[1,2],[1,2],[1,2],[1,2]]", &nodes)
            .expect_err("limit")
            .kind,
        ErrorKind::Limit(LimitKind::Nodes)
    );
}
