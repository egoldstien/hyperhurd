//! `x509kit lint`: the profile lint as a command.

use std::fmt::Write;

use x509kit::Certificate;
use x509kit::Policy;
use x509kit::profile::{Finding, Requirement, lint_with};

/// The result of linting one certificate.
#[derive(Debug, PartialEq, Eq)]
pub struct Report {
    /// The findings that count.
    pub findings: Vec<Finding>,
    /// The findings removed by `--waive`.
    pub waived: Vec<Finding>,
}

impl Report {
    /// The number of MUST findings that count.
    #[must_use]
    pub fn musts(&self) -> usize {
        self.findings
            .iter()
            .filter(|f| f.requirement() == Requirement::Must)
            .count()
    }
}

/// Lint `cert` under `policy`, setting aside the waived identifiers.
#[must_use]
pub fn report(cert: &Certificate<'_>, policy: &Policy, waive: &[String]) -> Report {
    let mut findings = Vec::new();
    let mut waived = Vec::new();
    for f in &lint_with(cert, policy) {
        if waive.iter().any(|w| w == f.id()) {
            waived.push(f);
        } else {
            findings.push(f);
        }
    }
    Report { findings, waived }
}

fn level(f: Finding) -> &'static str {
    match f.requirement() {
        Requirement::Must => "MUST",
        Requirement::Should => "SHOULD",
    }
}

/// One line per finding: `id MUST|SHOULD anchor: description`.
#[must_use]
pub fn text(index: usize, total: usize, r: &Report) -> String {
    let mut s = String::new();
    for f in &r.findings {
        let _ = writeln!(
            s,
            "certificate {index}/{total}: {} {} {}: {}",
            f.id(),
            level(*f),
            f.anchor(),
            f.description()
        );
    }
    for f in &r.waived {
        let _ = writeln!(s, "certificate {index}/{total}: {} waived", f.id());
    }
    if r.findings.is_empty() {
        let _ = writeln!(s, "certificate {index}/{total}: no findings");
    }
    s
}

/// A JSON string literal.
#[must_use]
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
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// One JSON object for a certificate.
#[must_use]
pub fn json(index: usize, r: &Report) -> String {
    let finding = |f: &Finding| {
        format!(
            "{{\"id\":{},\"requirement\":{},\"anchor\":{},\"description\":{}}}",
            json_string(f.id()),
            json_string(level(*f)),
            json_string(f.anchor()),
            json_string(f.description())
        )
    };
    let findings: Vec<String> = r.findings.iter().map(finding).collect();
    let waived: Vec<String> = r.waived.iter().map(|f| json_string(f.id())).collect();
    format!(
        "{{\"certificate\":{index},\"must\":{},\"findings\":[{}],\"waived\":[{}]}}",
        r.musts(),
        findings.join(","),
        waived.join(",")
    )
}
