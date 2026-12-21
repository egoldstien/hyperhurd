//! A small std-only JSON reader for the checked-in vector files (NIST ACVP and Project Wycheproof). It accepts the
//! JSON those files use (objects, arrays, strings with the usual escapes, numbers, `true`, `false`, `null`) and
//! panics with the byte offset on anything else: a test data file is trusted input and a parse failure is a bug in the
//! file or in this reader, never a case to skip.
#![allow(dead_code, reason = "each test crate uses a different subset")]

use std::collections::BTreeMap;

#[derive(Debug, Clone, PartialEq)]
pub enum Json {
    Null,
    Bool(bool),
    /// The number as written (the files hold integers only).
    Num(String),
    Str(String),
    Arr(Vec<Json>),
    Obj(BTreeMap<String, Json>),
}

impl Json {
    pub fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(m) => m.get(key),
            _ => None,
        }
    }

    /// The member `key`; panics when absent.
    pub fn field(&self, key: &str) -> &Json {
        self.get(key)
            .unwrap_or_else(|| panic!("missing JSON member {key:?}"))
    }

    pub fn str(&self) -> &str {
        match self {
            Json::Str(s) => s,
            other => panic!("expected a JSON string, found {other:?}"),
        }
    }

    pub fn arr(&self) -> &[Json] {
        match self {
            Json::Arr(a) => a,
            other => panic!(
                "expected a JSON array, found {:?}",
                &format!("{other:?}")[..20.min(format!("{other:?}").len())]
            ),
        }
    }

    pub fn int(&self) -> i64 {
        match self {
            Json::Num(n) => n.parse().unwrap_or_else(|_| panic!("not an integer: {n}")),
            Json::Str(s) => s.parse().unwrap_or_else(|_| panic!("not an integer: {s}")),
            other => panic!("expected a JSON number, found {other:?}"),
        }
    }

    pub fn bool(&self) -> bool {
        match self {
            Json::Bool(b) => *b,
            Json::Str(s) if s == "True" || s == "true" => true,
            Json::Str(s) if s == "False" || s == "false" => false,
            other => panic!("expected a JSON boolean, found {other:?}"),
        }
    }

    /// A string member as bytes from hex; absent gives `None`.
    pub fn hex_opt(&self, key: &str) -> Option<Vec<u8>> {
        self.get(key).map(|v| unhex(v.str()))
    }

    pub fn hex(&self, key: &str) -> Vec<u8> {
        unhex(self.field(key).str())
    }
}

/// Hex to bytes (either case; the empty string is the empty vector).
pub fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() % 2 == 0, "odd hex length {}", s.len());
    s.as_bytes()
        .chunks(2)
        .map(|p| {
            let hi = (p[0] as char).to_digit(16).expect("hex digit");
            let lo = (p[1] as char).to_digit(16).expect("hex digit");
            u8::try_from(hi * 16 + lo).unwrap()
        })
        .collect()
}

pub fn parse(text: &str) -> Json {
    let mut p = Parser {
        b: text.as_bytes(),
        i: 0,
    };
    p.ws();
    let v = p.value();
    p.ws();
    assert_eq!(p.i, p.b.len(), "trailing data at byte {}", p.i);
    v
}

pub fn parse_file(path: &str) -> Json {
    let full = format!("{}/{path}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&full).unwrap_or_else(|e| panic!("{full}: {e}"));
    parse(&text)
}

struct Parser<'a> {
    b: &'a [u8],
    i: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.i < self.b.len() && matches!(self.b[self.i], b' ' | b'\n' | b'\r' | b'\t') {
            self.i += 1;
        }
    }

    fn eat(&mut self, c: u8) {
        assert!(
            self.i < self.b.len() && self.b[self.i] == c,
            "expected {:?} at byte {}",
            c as char,
            self.i
        );
        self.i += 1;
    }

    fn lit(&mut self, word: &str) {
        assert!(
            self.b[self.i..].starts_with(word.as_bytes()),
            "expected {word} at byte {}",
            self.i
        );
        self.i += word.len();
    }

    fn value(&mut self) -> Json {
        match self.b.get(self.i).copied() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => Json::Str(self.string()),
            Some(b't') => {
                self.lit("true");
                Json::Bool(true)
            }
            Some(b'f') => {
                self.lit("false");
                Json::Bool(false)
            }
            Some(b'n') => {
                self.lit("null");
                Json::Null
            }
            Some(b'-' | b'0'..=b'9') => {
                let start = self.i;
                while self.i < self.b.len()
                    && matches!(
                        self.b[self.i],
                        b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'
                    )
                {
                    self.i += 1;
                }
                Json::Num(String::from_utf8(self.b[start..self.i].to_vec()).unwrap())
            }
            other => panic!("unexpected {other:?} at byte {}", self.i),
        }
    }

    fn object(&mut self) -> Json {
        self.eat(b'{');
        let mut m = BTreeMap::new();
        self.ws();
        if self.b[self.i] == b'}' {
            self.i += 1;
            return Json::Obj(m);
        }
        loop {
            self.ws();
            let k = self.string();
            self.ws();
            self.eat(b':');
            self.ws();
            let v = self.value();
            assert!(m.insert(k, v).is_none(), "duplicate key at byte {}", self.i);
            self.ws();
            match self.b[self.i] {
                b',' => self.i += 1,
                b'}' => {
                    self.i += 1;
                    return Json::Obj(m);
                }
                c => panic!("unexpected {:?} in object at byte {}", c as char, self.i),
            }
        }
    }

    fn array(&mut self) -> Json {
        self.eat(b'[');
        let mut v = Vec::new();
        self.ws();
        if self.b[self.i] == b']' {
            self.i += 1;
            return Json::Arr(v);
        }
        loop {
            self.ws();
            v.push(self.value());
            self.ws();
            match self.b[self.i] {
                b',' => self.i += 1,
                b']' => {
                    self.i += 1;
                    return Json::Arr(v);
                }
                c => panic!("unexpected {:?} in array at byte {}", c as char, self.i),
            }
        }
    }

    fn string(&mut self) -> String {
        self.eat(b'"');
        let mut out = Vec::new();
        loop {
            let c = *self.b.get(self.i).expect("unterminated string");
            self.i += 1;
            match c {
                b'"' => return String::from_utf8(out).expect("UTF-8 in string"),
                b'\\' => {
                    let e = self.b[self.i];
                    self.i += 1;
                    let ch = match e {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let hex = std::str::from_utf8(&self.b[self.i..self.i + 4]).unwrap();
                            self.i += 4;
                            char::from_u32(u32::from_str_radix(hex, 16).unwrap())
                                .expect("a BMP scalar in \\u escape")
                        }
                        other => panic!("bad escape {:?} at byte {}", other as char, self.i),
                    };
                    let mut buf = [0u8; 4];
                    out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                }
                _ => out.push(c),
            }
        }
    }
}
