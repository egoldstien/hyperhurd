//! Turning entries into text: one human format and one JSON format, both built from the same [`View`].
//!
//! Names come from an untrusted volume. Human output escapes control characters (a name must not be able to
//! drive the terminal); JSON output escapes everything the format requires.

use fatkit::dir::Entry;
use fatkit::name::ShortName;
use fatkit::time::{decode_date, decode_timestamp};

/// Everything the volume records about one entry that the tool shows.
pub struct View {
    pub name: String,
    pub short_name: String,
    pub has_long_name: bool,
    pub is_dir: bool,
    pub kind: &'static str,
    pub size: u32,
    pub attributes: Vec<&'static str>,
    pub first_cluster: u32,
    pub modified: Option<String>,
    pub created: Option<String>,
    pub accessed: Option<String>,
}

fn stamp(date: u16, time: u16, tenths: u8) -> Option<String> {
    match decode_timestamp(date, time, tenths) {
        Ok(None) => None,
        Ok(Some(t)) => Some(format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            t.date.year, t.date.month, t.date.day, t.time.hour, t.time.minute, t.time.second
        )),
        Err(_) => Some("invalid".to_string()),
    }
}

pub fn view(e: &Entry) -> View {
    let s = &e.short;
    let mut attributes = Vec::new();
    for (on, name) in [
        (s.is_read_only(), "read-only"),
        (s.is_hidden(), "hidden"),
        (s.is_system(), "system"),
        (s.is_archive(), "archive"),
    ] {
        if on {
            attributes.push(name);
        }
    }
    let accessed = match decode_date(s.acc_date) {
        Ok(None) => None,
        Ok(Some(d)) => Some(format!("{:04}-{:02}-{:02}", d.year, d.month, d.day)),
        Err(_) => Some("invalid".to_string()),
    };
    View {
        name: e.name(),
        short_name: ShortName::from_raw(&s.name).to_ascii_lossy(),
        has_long_name: e.long.is_some(),
        is_dir: e.is_directory(),
        kind: if e.is_directory() {
            "directory"
        } else {
            "file"
        },
        size: e.size(),
        attributes,
        first_cluster: e.first_cluster,
        modified: stamp(s.wrt_date, s.wrt_time, 0),
        created: stamp(s.crt_date, s.crt_time, s.crt_time_tenth),
        accessed,
    }
}

/// A name made safe to print on a terminal: control characters become escapes.
pub fn printable(s: &str) -> String {
    s.chars()
        .flat_map(|c| {
            if c.is_control() {
                c.escape_default().collect::<Vec<_>>()
            } else {
                vec![c]
            }
        })
        .collect()
}

/// A JSON string literal, quotes included.
pub fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn json_opt(s: Option<&String>) -> String {
    s.map_or_else(|| "null".to_string(), |v| json_string(v))
}

/// One entry as a JSON object. `path` is given for recursive listings.
pub fn json_entry(path: Option<&str>, v: &View) -> String {
    let attrs: Vec<String> = v.attributes.iter().map(|a| json_string(a)).collect();
    let mut fields = Vec::new();
    if let Some(p) = path {
        fields.push(format!("\"path\": {}", json_string(p)));
    }
    fields.push(format!("\"name\": {}", json_string(&v.name)));
    fields.push(format!("\"short_name\": {}", json_string(&v.short_name)));
    fields.push(format!("\"has_long_name\": {}", v.has_long_name));
    fields.push(format!("\"type\": {}", json_string(v.kind)));
    fields.push(format!("\"size\": {}", v.size));
    fields.push(format!("\"attributes\": [{}]", attrs.join(", ")));
    fields.push(format!("\"first_cluster\": {}", v.first_cluster));
    fields.push(format!("\"modified\": {}", json_opt(v.modified.as_ref())));
    fields.push(format!("\"created\": {}", json_opt(v.created.as_ref())));
    fields.push(format!("\"accessed\": {}", json_opt(v.accessed.as_ref())));
    format!("{{{}}}", fields.join(", "))
}

/// One human listing line.
pub fn human_line(path: Option<&str>, v: &View) -> String {
    let attrs = format!(
        "{}{}{}{}",
        if v.attributes.contains(&"read-only") {
            'r'
        } else {
            '-'
        },
        if v.attributes.contains(&"hidden") {
            'h'
        } else {
            '-'
        },
        if v.attributes.contains(&"system") {
            's'
        } else {
            '-'
        },
        if v.attributes.contains(&"archive") {
            'a'
        } else {
            '-'
        },
    );
    let when = v.modified.as_deref().unwrap_or("-").replace('T', " ");
    let shown = printable(path.unwrap_or(&v.name));
    let short = if v.has_long_name {
        format!("  [{}]", printable(&v.short_name))
    } else {
        String::new()
    };
    format!(
        "{} {attrs} {:>10} {when:<19} {shown}{short}",
        if v.is_dir { 'd' } else { '-' },
        v.size
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_strings_escape_what_the_format_requires() {
        assert_eq!(json_string("a\"b\\c"), r#""a\"b\\c""#);
        assert_eq!(json_string("t\tn\nr\r"), r#""t\tn\nr\r""#);
        assert_eq!(json_string("\u{1b}[31m"), r#""\u001b[31m""#);
        assert_eq!(json_string("\u{7f}"), r#""\u007f""#);
        // the C1 controls may stand unescaped in JSON, but not on a terminal
        assert_eq!(json_string("\u{9b}2J\u{85}"), r#""\u009b2J\u0085""#);
        assert_eq!(json_string("café 日本"), "\"café 日本\"");
    }

    #[test]
    fn printable_names_cannot_drive_a_terminal() {
        assert_eq!(printable("ok name.txt"), "ok name.txt");
        let p = printable("evil\u{1b}[2J\r\nname");
        assert!(!p.chars().any(char::is_control), "{p:?}");
        assert!(p.contains("\\u{1b}"));
    }
}
