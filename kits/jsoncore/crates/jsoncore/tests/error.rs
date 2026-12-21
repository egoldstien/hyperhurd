//! Tests for the `error` group of `ROADMAP.md`.

#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use jsoncore::{Error, ErrorKind, Options, parse};

fn err(input: &[u8]) -> Error {
    parse(input, &Options::default()).expect_err("must be refused")
}

#[test]
fn row_error_offset() {
    // Byte offset, 1-based line and column.
    let e = err(b"[1,\n 2,\n  x]");
    assert_eq!(
        (e.kind, e.offset, e.line, e.column),
        (ErrorKind::UnexpectedByte, 10, 3, 3)
    );
    let e = err(b"@");
    assert_eq!((e.offset, e.line, e.column), (0, 1, 1));
    let e = err(b"[1,]");
    assert_eq!((e.offset, e.line, e.column), (3, 1, 4));
    // The first byte after a newline is column 1; the column counts bytes, not characters.
    let e = err("\n\"\u{e9}\u{e9}\x01\"".as_bytes());
    assert_eq!(
        (e.kind, e.offset, e.line, e.column),
        (ErrorKind::ControlCharacter, 6, 2, 6)
    );
    // Errors are Clone + Eq, the kind is an enum, and Display never echoes input text.
    let secret = br#"{"password-hunter2": tru}"#;
    let e = err(secret);
    assert_eq!(e.clone(), e);
    let shown = e.to_string();
    assert!(
        !shown.contains("hunter2") && !shown.contains("password"),
        "{shown}"
    );
    assert!(shown.contains(&e.offset.to_string()));
    let e2 = err(b"\"hunter2\x01\"");
    assert!(!e2.to_string().contains("hunter2"));
    // Offsets stay within the input for every prefix of a document.
    let doc = br#"{"a":[1,2.5e3,"x\u00e9",true,null],"b":{}}"#;
    for n in 0..doc.len() {
        let e = err(doc.get(..n).unwrap());
        assert!(e.offset <= n && e.line >= 1 && e.column >= 1, "{n}: {e}");
    }
}
