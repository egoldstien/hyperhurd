//! Findings of the independent review of 2026-12-05 that concern the command line tool. See `docs/notes/review-wave3.md`.

use tlskit_cli::names::printable;

/// RW3-4 (Low). The ALPN protocol the server answers is peer-controlled; `tlskit connect` printed it as lossy UTF-8, so a
/// hostile server could put an escape sequence (clear screen, retitle the window, move the cursor to overwrite the
/// lines of the report) on the operator's terminal. Peer text is printed with every control octet escaped.
#[test]
fn rw3_4_peer_text_is_printed_without_control_characters() {
    assert_eq!(printable(b"h2"), "h2");
    assert_eq!(printable(b"http/1.1"), "http/1.1");
    let hostile = b"h2\x1b[2J\x1b]0;pwned\x07\r\x7f\xc3\xa9\\";
    let shown = printable(hostile);
    assert!(shown.chars().all(|c| (' '..='~').contains(&c)), "{shown:?}");
    assert_eq!(
        shown, r"h2\x1b[2J\x1b]0;pwned\x07\x0d\x7f\xc3\xa9\x5c",
        "{shown:?}"
    );
    // What it prints can be told apart from what it escapes: the backslash is escaped too.
    assert_ne!(printable(br"\x41"), printable(b"A"));
}
