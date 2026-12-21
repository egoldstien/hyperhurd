//! Bounded, sanitised text output: nothing an input can say reaches the terminal as a control character, and no
//! input makes the output unbounded.

use std::fmt::{self, Display, Write};

/// The most octets one command writes to standard output.
pub const MAX_OUTPUT: usize = 1 << 20;
/// The most characters of one rendered value (a name, a URI).
pub const MAX_VALUE: usize = 1024;
/// The most items of one list (general names, policies, revoked entries per page of output).
pub const MAX_ITEMS: usize = 256;
/// The most octets of one hexadecimal dump.
pub const MAX_HEX: usize = 64;

/// Output being built line by line, up to a byte limit.
#[derive(Debug)]
pub struct Out {
    buf: String,
    limit: usize,
    truncated: bool,
}

impl Out {
    /// An output limited to [`MAX_OUTPUT`] octets.
    #[must_use]
    pub fn new() -> Self {
        Self::with_limit(MAX_OUTPUT)
    }

    /// An output limited to `limit` octets.
    #[must_use]
    pub fn with_limit(limit: usize) -> Self {
        Self {
            buf: String::new(),
            limit,
            truncated: false,
        }
    }

    /// Append one line at `depth` (two spaces per level). The text is sanitised: a control character, a line or
    /// paragraph separator or a bidirectional override becomes an escape, so a value cannot forge a line or
    /// move the cursor.
    pub fn line(&mut self, depth: usize, text: &str) {
        if self.truncated {
            return;
        }
        let clean = sanitise(text);
        if self.buf.len() + 2 * depth + clean.len() + 1 > self.limit {
            self.truncated = true;
            return;
        }
        for _ in 0..depth {
            self.buf.push_str("  ");
        }
        self.buf.push_str(&clean);
        self.buf.push('\n');
    }

    /// Append a line that already carries its indentation (the finished lines of another [`Out`]).
    pub fn line_raw(&mut self, text: &str) {
        if self.truncated {
            return;
        }
        let clean = sanitise(text);
        if self.buf.len() + clean.len() + 1 > self.limit {
            self.truncated = true;
            return;
        }
        self.buf.push_str(&clean);
        self.buf.push('\n');
    }

    /// True once a line was dropped for want of room.
    #[must_use]
    pub const fn is_truncated(&self) -> bool {
        self.truncated
    }

    /// The text, with a closing notice when it was cut.
    #[must_use]
    pub fn finish(mut self) -> String {
        if self.truncated {
            let note = format!("[output truncated at {} octets]\n", self.limit);
            self.buf.push_str(&note);
        }
        self.buf
    }
}

impl Default for Out {
    fn default() -> Self {
        Self::new()
    }
}

fn is_unsafe_char(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{2028}' | '\u{2029}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
}

/// Replace every character that could act on a terminal by `\u{XX}`.
#[must_use]
pub fn sanitise(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if is_unsafe_char(c) {
            let _ = write!(out, "\\u{{{:X}}}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    out
}

/// A writer that keeps at most `limit` characters and remembers that it dropped some.
struct Cap {
    text: String,
    chars: usize,
    limit: usize,
    dropped: usize,
}

impl Write for Cap {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for c in s.chars() {
            if self.chars < self.limit {
                self.text.push(c);
                self.chars += 1;
            } else {
                self.dropped = self.dropped.saturating_add(1);
            }
        }
        Ok(())
    }
}

/// Render `value` to text of at most `limit` characters, `...` and the count of dropped characters after a cut.
#[must_use]
pub fn show(value: &dyn Display, limit: usize) -> String {
    let mut cap = Cap {
        text: String::new(),
        chars: 0,
        limit,
        dropped: 0,
    };
    let _ = write!(cap, "{value}");
    if cap.dropped > 0 {
        let _ = write!(cap.text, "...(+{} chars)", cap.dropped);
    }
    cap.text
}

/// Render `value` with the default [`MAX_VALUE`] limit.
#[must_use]
pub fn show_value(value: &dyn Display) -> String {
    show(value, MAX_VALUE)
}

/// Octets as `AA:BB:CC`, at most [`MAX_HEX`] of them.
#[must_use]
pub fn colon_hex(bytes: &[u8]) -> String {
    let mut s = String::new();
    for (i, b) in bytes.iter().take(MAX_HEX).enumerate() {
        if i > 0 {
            s.push(':');
        }
        let _ = write!(s, "{b:02X}");
    }
    if bytes.len() > MAX_HEX {
        let _ = write!(s, ":... ({} octets)", bytes.len());
    }
    s
}

/// `text`, cut to `limit` characters.
#[must_use]
pub fn clip(text: &str, limit: usize) -> String {
    show(&text, limit)
}
