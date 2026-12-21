//! A tiny JSON value and writer, so the CLI needs no serialiser. Output size is bounded by the caps in `Limits`.

use std::fmt::Write;

/// A JSON value. Numbers are unsigned 64-bit; nothing else is needed.
pub enum J {
    Null,
    Bool(bool),
    Num(u64),
    Str(String),
    Arr(Vec<J>),
    Obj(Vec<(&'static str, J)>),
}

impl J {
    pub fn s(x: impl Into<String>) -> J {
        J::Str(x.into())
    }

    pub fn opt_s(x: Option<&str>) -> J {
        x.map_or(J::Null, J::s)
    }

    /// Pretty-printed with two-space indent and a trailing newline.
    pub fn render(&self) -> String {
        let mut o = String::new();
        self.write(&mut o, 0);
        o.push('\n');
        o
    }

    fn write(&self, o: &mut String, ind: usize) {
        match self {
            J::Null => o.push_str("null"),
            J::Bool(b) => o.push_str(if *b { "true" } else { "false" }),
            J::Num(n) => write!(o, "{n}").unwrap(),
            J::Str(s) => esc(o, s),
            J::Arr(v) if v.is_empty() => o.push_str("[]"),
            J::Arr(v) => {
                o.push_str("[\n");
                for (i, x) in v.iter().enumerate() {
                    o.push_str(&" ".repeat(ind + 2));
                    x.write(o, ind + 2);
                    o.push_str(if i + 1 < v.len() { ",\n" } else { "\n" });
                }
                o.push_str(&" ".repeat(ind));
                o.push(']');
            }
            J::Obj(v) => {
                o.push_str("{\n");
                for (i, (k, x)) in v.iter().enumerate() {
                    o.push_str(&" ".repeat(ind + 2));
                    esc(o, k);
                    o.push_str(": ");
                    x.write(o, ind + 2);
                    o.push_str(if i + 1 < v.len() { ",\n" } else { "\n" });
                }
                o.push_str(&" ".repeat(ind));
                o.push('}');
            }
        }
    }
}

fn esc(o: &mut String, s: &str) {
    o.push('"');
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (' '..='~').contains(&c) => o.push(c),
            c => {
                // ASCII-only output: no bidi override or line separator reaches a terminal as itself.
                for u in c.encode_utf16(&mut [0; 2]) {
                    write!(o, "\\u{u:04x}").unwrap();
                }
            }
        }
    }
    o.push('"');
}

pub fn hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, x| {
        write!(s, "{x:02x}").unwrap();
        s
    })
}

#[cfg(test)]
mod tests {
    use super::J;

    #[test]
    fn escapes_and_nests() {
        let j = J::Obj(vec![(
            "a\"b",
            J::Arr(vec![J::Num(1), J::s("x\n\u{1}"), J::Null, J::Bool(true)]),
        )]);
        assert_eq!(
            j.render(),
            "{\n  \"a\\\"b\": [\n    1,\n    \"x\\u000a\\u0001\",\n    null,\n    true\n  ]\n}\n"
        );
    }
}
