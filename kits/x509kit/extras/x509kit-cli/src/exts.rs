//! The typed display of certificate and CRL extensions.

use std::fmt::Write;

use x509kit::BitString;
use x509kit::display::TeletexDisplay;
use x509kit::extvals::{
    AccessDescription, AuthorityInfoAccess, AuthorityKeyIdentifier, CrlDistributionPoints,
    DistributionPointName, GeneralSubtrees, KeyUsageBit,
};
use x509kit::extvals_more::{DisplayText, Qualifier};
use x509kit::{Decoded, Extension, GeneralNames, ParsedExtension, Policy};

use crate::out::{MAX_ITEMS, Out, colon_hex};
use crate::render::{general_name, integer, oid, oid_named, time};

/// Write a capped list: at most [`MAX_ITEMS`] items, then a count of the rest.
pub fn capped<T>(
    out: &mut Out,
    depth: usize,
    items: impl Iterator<Item = T>,
    mut each: impl FnMut(&mut Out, T),
) {
    let mut shown = 0usize;
    let mut more = 0usize;
    for item in items {
        if shown < MAX_ITEMS {
            each(out, item);
            shown += 1;
        } else {
            more += 1;
        }
    }
    if more > 0 {
        out.line(depth, &format!("... {more} more not shown"));
    }
}

/// The names of a `GeneralNames`, one line each.
pub fn names(out: &mut Out, depth: usize, gns: &GeneralNames<'_>, teletex: TeletexDisplay) {
    capped(out, depth, gns.iter(), |o, gn| {
        o.line(depth, &general_name(&gn, teletex));
    });
}

fn subtrees(
    out: &mut Out,
    depth: usize,
    title: &str,
    set: &GeneralSubtrees<'_>,
    t: TeletexDisplay,
) {
    out.line(depth, title);
    capped(out, depth + 1, set.iter(), |o, st| {
        let mut s = general_name(&st.base, t);
        if st.minimum != 0 {
            let _ = write!(s, " minimum {}", st.minimum);
        }
        if let Some(max) = st.maximum {
            let _ = write!(s, " maximum {max}");
        }
        o.line(depth + 1, &s);
    });
}

fn bit_names(bits: &BitString<'_>, names: &[&str]) -> String {
    let set: Vec<&str> = names
        .iter()
        .enumerate()
        .filter(|(i, _)| bits.bit(*i) == Some(true))
        .map(|(_, n)| *n)
        .collect();
    if set.is_empty() {
        String::from("(none)")
    } else {
        set.join(", ")
    }
}

/// The reason flags of RFC 5280 4.2.1.13, bit 0 unused.
const REASONS: &[&str] = &[
    "unused",
    "keyCompromise",
    "cACompromise",
    "affiliationChanged",
    "superseded",
    "cessationOfOperation",
    "certificateHold",
    "privilegeWithdrawn",
    "aACompromise",
];

/// The named bits of a reasons bit string.
#[must_use]
pub fn reasons(bits: &BitString<'_>) -> String {
    bit_names(bits, REASONS)
}

fn distribution_points(
    out: &mut Out,
    depth: usize,
    dps: &CrlDistributionPoints<'_>,
    t: TeletexDisplay,
) {
    capped(out, depth, dps.iter(), |o, dp| {
        o.line(depth, "Distribution point:");
        match dp.distribution_point {
            Some(DistributionPointName::FullName(gns)) => {
                o.line(depth + 1, "Full name:");
                names(o, depth + 2, &gns, t);
            }
            Some(DistributionPointName::NameRelativeToCrlIssuer(rdn)) => {
                o.line(
                    depth + 1,
                    &format!(
                        "Name relative to the CRL issuer: {} attribute(s)",
                        rdn.attributes().count()
                    ),
                );
            }
            _ => {}
        }
        if let Some(r) = dp.reasons {
            o.line(depth + 1, &format!("Reasons: {}", reasons(&r)));
        }
        if let Some(issuer) = dp.crl_issuer {
            o.line(depth + 1, "CRL issuer:");
            names(o, depth + 2, &issuer, t);
        }
    });
}

fn access(out: &mut Out, depth: usize, aia: &AuthorityInfoAccess<'_>, t: TeletexDisplay) {
    capped(out, depth, aia.iter(), |o, d: AccessDescription<'_>| {
        o.line(
            depth,
            &format!(
                "{} - {}",
                oid_named(d.access_method),
                general_name(&d.access_location, t)
            ),
        );
    });
}

/// The authority key identifier of a certificate or a CRL.
pub fn authority_key_id(
    out: &mut Out,
    depth: usize,
    aki: &AuthorityKeyIdentifier<'_>,
    t: TeletexDisplay,
) {
    if let Some(k) = aki.key_identifier {
        out.line(depth, &format!("Key identifier: {}", colon_hex(k)));
    }
    if let Some(issuer) = aki.authority_cert_issuer {
        out.line(depth, "Authority certificate issuer:");
        names(out, depth + 1, &issuer, t);
    }
    if let Some(serial) = aki.authority_cert_serial_number {
        out.line(
            depth,
            &format!("Authority certificate serial: {}", integer(serial)),
        );
    }
}

fn display_text(d: &DisplayText<'_>) -> String {
    match d {
        DisplayText::Ia5(s) | DisplayText::Visible(s) | DisplayText::Utf8(s) => {
            crate::out::clip(s, crate::out::MAX_VALUE)
        }
        DisplayText::Bmp(b) => format!("(BMPString, {} octets)", b.len()),
        _ => String::from("(text of an unknown type)"),
    }
}

const KEY_USAGE_BITS: &[(KeyUsageBit, &str)] = &[
    (KeyUsageBit::DigitalSignature, "Digital Signature"),
    (KeyUsageBit::NonRepudiation, "Non Repudiation"),
    (KeyUsageBit::KeyEncipherment, "Key Encipherment"),
    (KeyUsageBit::DataEncipherment, "Data Encipherment"),
    (KeyUsageBit::KeyAgreement, "Key Agreement"),
    (KeyUsageBit::KeyCertSign, "Certificate Sign"),
    (KeyUsageBit::CrlSign, "CRL Sign"),
    (KeyUsageBit::EncipherOnly, "Encipher Only"),
    (KeyUsageBit::DecipherOnly, "Decipher Only"),
];

/// The friendly name and the body of a decoded certificate extension value.
#[allow(clippy::too_many_lines)] // one arm per extension type
fn body(
    out: &mut Out,
    depth: usize,
    decoded: &Decoded<'_>,
    policy: &Policy,
    t: TeletexDisplay,
) -> Option<&'static str> {
    Some(match decoded {
        Decoded::BasicConstraints(bc) => {
            out.line(
                depth,
                &format!("CA: {}", if bc.ca { "TRUE" } else { "FALSE" }),
            );
            if let Some(n) = bc.path_len_constraint {
                out.line(depth, &format!("Path length: {n}"));
            }
            "Basic Constraints"
        }
        Decoded::KeyUsage(ku) => {
            let set: Vec<&str> = KEY_USAGE_BITS
                .iter()
                .filter(|(b, _)| ku.has(*b))
                .map(|(_, n)| *n)
                .collect();
            out.line(depth, &set.join(", "));
            "Key Usage"
        }
        Decoded::ExtendedKeyUsage(eku) => {
            capped(out, depth, eku.iter(), |o, p| o.line(depth, &oid_named(p)));
            "Extended Key Usage"
        }
        Decoded::SubjectAltName(g) => {
            names(out, depth, g, t);
            "Subject Alternative Name"
        }
        Decoded::IssuerAltName(g) => {
            names(out, depth, g, t);
            "Issuer Alternative Name"
        }
        Decoded::SubjectKeyIdentifier(k) => {
            out.line(depth, &colon_hex(k));
            "Subject Key Identifier"
        }
        Decoded::AuthorityKeyIdentifier(aki) => {
            authority_key_id(out, depth, aki, t);
            "Authority Key Identifier"
        }
        Decoded::NameConstraints(nc) => {
            if let Some(p) = &nc.permitted {
                subtrees(out, depth, "Permitted:", p, t);
            }
            if let Some(e) = &nc.excluded {
                subtrees(out, depth, "Excluded:", e, t);
            }
            "Name Constraints"
        }
        Decoded::CertificatePolicies(cp) => {
            capped(out, depth, cp.iter(), |o, pi| {
                o.line(
                    depth,
                    &format!("Policy: {}", oid_named(pi.policy_identifier)),
                );
                capped(o, depth + 1, pi.qualifiers(), |o, q| {
                    match q.typed(policy) {
                        Ok(Qualifier::CpsUri(u)) => {
                            o.line(
                                depth + 1,
                                &format!("CPS: {}", crate::out::clip(u, crate::out::MAX_VALUE)),
                            );
                        }
                        Ok(Qualifier::UserNotice(n)) => {
                            let text = n
                                .explicit_text
                                .as_ref()
                                .map_or_else(String::new, |d| format!(": {}", display_text(d)));
                            o.line(depth + 1, &format!("User notice{text}"));
                        }
                        Ok(_) => o.line(
                            depth + 1,
                            &format!(
                                "Qualifier {}: {} octets",
                                oid_named(q.id),
                                q.qualifier.len()
                            ),
                        ),
                        Err(e) => o.line(
                            depth + 1,
                            &format!("Qualifier {}: malformed ({e})", oid(q.id)),
                        ),
                    }
                });
            });
            "Certificate Policies"
        }
        Decoded::CrlDistributionPoints(dps) => {
            distribution_points(out, depth, dps, t);
            "CRL Distribution Points"
        }
        Decoded::FreshestCrl(dps) => {
            distribution_points(out, depth, dps, t);
            "Freshest CRL"
        }
        Decoded::AuthorityInfoAccess(aia) => {
            access(out, depth, aia, t);
            "Authority Information Access"
        }
        Decoded::SubjectInfoAccess(aia) => {
            access(out, depth, aia, t);
            "Subject Information Access"
        }
        Decoded::PolicyMappings(pm) => {
            capped(out, depth, pm.iter(), |o, m| {
                o.line(
                    depth,
                    &format!(
                        "{} -> {}",
                        oid_named(m.issuer_domain_policy),
                        oid_named(m.subject_domain_policy)
                    ),
                );
            });
            "Policy Mappings"
        }
        Decoded::PolicyConstraints(pc) => {
            if let Some(n) = pc.require_explicit_policy {
                out.line(depth, &format!("Require explicit policy: {n}"));
            }
            if let Some(n) = pc.inhibit_policy_mapping {
                out.line(depth, &format!("Inhibit policy mapping: {n}"));
            }
            "Policy Constraints"
        }
        Decoded::InhibitAnyPolicy(i) => {
            out.line(depth, &format!("Skip certificates: {}", i.skip_certs));
            "Inhibit Any Policy"
        }
        Decoded::PrivateKeyUsagePeriod(p) => {
            if let Some(t) = p.not_before {
                out.line(depth, &format!("Not before: {}", time(t)));
            }
            if let Some(t) = p.not_after {
                out.line(depth, &format!("Not after: {}", time(t)));
            }
            "Private Key Usage Period"
        }
        Decoded::SubjectDirectoryAttributes(sda) => {
            capped(out, depth, sda.iter(), |o, a| {
                o.line(
                    depth,
                    &format!("{}: {} value(s)", oid_named(a.oid), a.values().count()),
                );
            });
            "Subject Directory Attributes"
        }
        Decoded::NoRevAvail(_) => {
            out.line(depth, "present");
            "No Revocation Available"
        }
        _ => return None,
    })
}

/// Write one extension of a certificate: its name, identifier and criticality, then its typed value.
pub fn extension(
    out: &mut Out,
    depth: usize,
    ext: &Extension<'_>,
    policy: &Policy,
    t: TeletexDisplay,
) {
    let parsed: &ParsedExtension<'_> = match ext {
        Extension::Parsed(p) => p,
        Extension::Unparsed { encoding } => {
            out.line(
                depth,
                &format!("Unparsed extension: {} octets", encoding.len()),
            );
            return;
        }
    };
    let critical = if parsed.critical { " critical" } else { "" };
    let dotted = oid(parsed.oid);
    let mut inner = Out::with_limit(crate::out::MAX_OUTPUT);
    let title = match parsed.decode(policy) {
        Ok(decoded) => body(&mut inner, depth + 1, &decoded, policy, t),
        Err(e) => {
            inner.line(depth + 1, &format!("malformed value: {e}"));
            Some(x509kit::oids::name(&parsed.oid).unwrap_or("Extension"))
        }
    };
    if let Some(title) = title {
        out.line(depth, &format!("{title} ({dotted}){critical}:"));
    } else {
        // Not decoded here: a known identifier keeps its registered name, an unknown one is the identifier and
        // the length of the value only.
        let line = match x509kit::oids::name(&parsed.oid) {
            Some(n) => format!(
                "{n} ({dotted}){critical}: {} octets, not decoded",
                parsed.value.len()
            ),
            None => format!(
                "Unknown extension ({dotted}){critical}: {} octets",
                parsed.value.len()
            ),
        };
        out.line(depth, &line);
    }
    let text = inner.finish();
    for l in text.lines() {
        out.line_raw(l);
    }
}
