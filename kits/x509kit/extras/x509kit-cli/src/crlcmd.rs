//! `x509kit crl`: a display of one CRL, with the revoked entries bounded.

use x509kit::crl::{CertificateList, CrlExtension, CrlReason};
use x509kit::display::TeletexDisplay;
use x509kit::{Extension, Policy};

use crate::exts;
use crate::out::Out;
use crate::render::{algorithm, integer, name, oid, signature, time, version};

/// The most revoked entries written for one CRL.
pub const MAX_ENTRIES: usize = 1000;

fn crl_extension(out: &mut Out, ext: &Extension<'_>, policy: &Policy, t: TeletexDisplay) {
    let Extension::Parsed(p) = ext else {
        if let Extension::Unparsed { encoding } = ext {
            out.line(1, &format!("Unparsed extension: {} octets", encoding.len()));
        }
        return;
    };
    let critical = if p.critical { " critical" } else { "" };
    let dotted = oid(p.oid);
    let decoded = match CrlExtension::decode(p, policy) {
        Ok(d) => d,
        Err(e) => {
            out.line(1, &format!("{dotted}{critical}: malformed value ({e})"));
            return;
        }
    };
    match decoded {
        CrlExtension::CrlNumber(n) => {
            out.line(1, &format!("CRL Number ({dotted}){critical}:"));
            out.line(2, &integer(n.magnitude()));
        }
        CrlExtension::DeltaCrlIndicator(n) => {
            out.line(1, &format!("Delta CRL Indicator ({dotted}){critical}:"));
            out.line(2, &format!("Base CRL number {}", integer(n.magnitude())));
        }
        CrlExtension::AuthorityKeyIdentifier(a) => {
            out.line(
                1,
                &format!("Authority Key Identifier ({dotted}){critical}:"),
            );
            exts::authority_key_id(out, 2, &a, t);
        }
        CrlExtension::IssuerAltName(g) => {
            out.line(1, &format!("Issuer Alternative Name ({dotted}){critical}:"));
            exts::names(out, 2, &g, t);
        }
        CrlExtension::IssuingDistributionPoint(i) => {
            out.line(
                1,
                &format!("Issuing Distribution Point ({dotted}){critical}:"),
            );
            if let Some(x509kit::extvals::DistributionPointName::FullName(g)) = i.distribution_point
            {
                out.line(2, "Full name:");
                exts::names(out, 3, &g, t);
            }
            for (flag, text) in [
                (i.only_contains_user_certs, "Only user certificates"),
                (i.only_contains_ca_certs, "Only CA certificates"),
                (i.indirect_crl, "Indirect CRL"),
                (
                    i.only_contains_attribute_certs,
                    "Only attribute certificates",
                ),
            ] {
                if flag {
                    out.line(2, text);
                }
            }
            if let Some(r) = i.only_some_reasons {
                out.line(2, &format!("Only some reasons: {}", exts::reasons(&r)));
            }
        }
        _ => {
            // Raw, a freshest CRL or an authority information access: the identifier and the length.
            out.line(
                1,
                &format!(
                    "{} ({dotted}){critical}: {} octets",
                    x509kit::oids::name(&p.oid).unwrap_or("extension"),
                    p.value.len()
                ),
            );
        }
    }
}

fn reason_text(r: Result<Option<CrlReason>, x509kit::Error>) -> Option<String> {
    match r {
        Ok(Some(r)) => Some(r.name().to_owned()),
        Ok(None) => None,
        Err(e) => Some(format!("malformed ({e})")),
    }
}

/// Write the display of one CRL.
pub fn crl(out: &mut Out, list: &CertificateList<'_>, policy: &Policy, teletex: TeletexDisplay) {
    let t = &list.tbs;
    out.line(0, &format!("Version: {}", version(t.version)));
    out.line(
        0,
        &format!("Signature Algorithm: {}", algorithm(&t.signature)),
    );
    out.line(0, &format!("Issuer: {}", name(t.issuer, teletex)));
    out.line(0, &format!("This Update: {}", time(t.this_update)));
    match t.next_update {
        Some(n) => out.line(0, &format!("Next Update: {}", time(n))),
        None => out.line(0, "Next Update: (absent)"),
    }
    let count = t.extensions.iter().count();
    if count == 0 {
        out.line(0, "Extensions: none");
    } else {
        out.line(0, &format!("Extensions ({count}):"));
        for ext in &t.extensions {
            crl_extension(out, &ext, policy, teletex);
        }
    }
    let total = t.revoked.len();
    out.line(0, &format!("Revoked certificates: {total}"));
    for (i, entry) in t.revoked.iter().enumerate() {
        if i >= MAX_ENTRIES {
            out.line(
                1,
                &format!("... {} more entries not shown", total - MAX_ENTRIES),
            );
            break;
        }
        out.line(
            1,
            &format!("Serial Number: {}", integer(entry.serial_number)),
        );
        out.line(
            2,
            &format!("Revocation Date: {}", time(entry.revocation_date)),
        );
        if let Some(r) = reason_text(entry.reason_code(policy)) {
            out.line(2, &format!("Reason: {r}"));
        }
        match entry.invalidity_date(policy) {
            Ok(Some(d)) => out.line(2, &format!("Invalidity Date: {}", time(d))),
            Err(e) => out.line(2, &format!("Invalidity Date: malformed ({e})")),
            Ok(None) => {}
        }
        match entry.certificate_issuer(policy) {
            Ok(Some(g)) => {
                out.line(2, "Certificate Issuer:");
                exts::names(out, 3, &g, teletex);
            }
            Err(e) => out.line(2, &format!("Certificate Issuer: malformed ({e})")),
            Ok(None) => {}
        }
    }
    let sig = list.signature_algorithm;
    out.line(0, &format!("Signature Algorithm: {}", algorithm(&sig)));
    out.line(
        0,
        &format!(
            "Signature Value: {}",
            signature(list.signature_value.bit_len(), list.signature_value.data())
        ),
    );
}
