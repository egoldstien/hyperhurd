//! `x509kit names`: the subject, the issuer and the subject alternative names.

use x509kit::display::TeletexDisplay;
use x509kit::oids;
use x509kit::{Certificate, Decoded, Extension, Policy};

use crate::exts;
use crate::out::Out;
use crate::render::name;

/// Write the names of one certificate.
pub fn names(out: &mut Out, cert: &Certificate<'_>, policy: &Policy, teletex: TeletexDisplay) {
    out.line(0, &format!("Subject: {}", name(cert.tbs.subject, teletex)));
    out.line(0, &format!("Issuer: {}", name(cert.tbs.issuer, teletex)));
    let mut found = false;
    for ext in &cert.tbs.extensions {
        let Extension::Parsed(p) = ext else { continue };
        if !oids::is(&p.oid, oids::SUBJECT_ALT_NAME) {
            continue;
        }
        found = true;
        match p.decode(policy) {
            Ok(Decoded::SubjectAltName(g)) => {
                out.line(0, "Subject Alternative Names:");
                exts::names(out, 1, &g, teletex);
            }
            Ok(_) => {}
            Err(e) => out.line(0, &format!("Subject Alternative Names: malformed ({e})")),
        }
    }
    if !found {
        out.line(0, "Subject Alternative Names: none");
    }
}
