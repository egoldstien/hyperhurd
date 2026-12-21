//! `x509kit dump`: an `openssl x509 -text` style display of one certificate.

use x509kit::display::TeletexDisplay;
use x509kit::{Certificate, KeyKind, Policy, SubjectPublicKeyInfo};

use crate::exts;
use crate::out::{Out, colon_hex};
use crate::render::{algorithm, integer, name, oid, oid_named, signature, time, version};

/// The bit length of a big-endian magnitude: the position of its highest set bit.
#[must_use]
pub fn bits_of(magnitude: &[u8]) -> usize {
    match magnitude.first() {
        Some(&b) => magnitude.len() * 8 - b.leading_zeros() as usize,
        None => 0,
    }
}

fn exponent(magnitude: &[u8]) -> String {
    if magnitude.len() <= 8 {
        let v = magnitude.iter().fold(0u64, |a, &b| (a << 8) | u64::from(b));
        format!("{v} (0x{v:x})")
    } else {
        colon_hex(magnitude)
    }
}

/// A key of an algorithm outside RSA and EC: DSA, RSASSA-PSS, the raw keys, or one this tool cannot classify.
fn other_key(out: &mut Out, depth: usize, spki: &SubjectPublicKeyInfo<'_>) {
    if let Ok(k) = spki.dsa_public_key() {
        let bits = k
            .parameters
            .map_or_else(|| bits_of(k.y), |p| bits_of(strip(p.p)));
        out.line(depth, &format!("DSA public key: {bits} bits"));
    } else if let Ok(k) = spki.rsa_pss_public_key() {
        out.line(
            depth,
            &format!(
                "RSASSA-PSS public key: {} bits",
                bits_of(k.key.modulus_magnitude())
            ),
        );
        out.line(
            depth,
            &format!("Exponent: {}", exponent(k.key.exponent_magnitude())),
        );
    } else if let Ok(k) = spki.raw_public_key() {
        out.line(
            depth,
            &format!("{:?} public key: {} bits", k.kind, k.key.len() * 8),
        );
    } else {
        out.line(
            depth,
            &format!(
                "public key: {} bits, an algorithm this tool does not classify",
                spki.public_key.bit_len()
            ),
        );
    }
}

/// An `INTEGER`'s contents without the sign pad octet.
fn strip(contents: &[u8]) -> &[u8] {
    match contents {
        [0, rest @ ..] if !rest.is_empty() => rest,
        _ => contents,
    }
}

/// The key lines of a `SubjectPublicKeyInfo`: what the algorithm is and the size.
pub fn public_key(out: &mut Out, depth: usize, spki: &SubjectPublicKeyInfo<'_>) {
    out.line(
        depth,
        &format!("Public Key Algorithm: {}", oid_named(spki.algorithm.oid)),
    );
    match spki.kind() {
        KeyKind::Rsa => match spki.rsa_public_key() {
            Ok(k) => {
                out.line(
                    depth,
                    &format!("RSA public key: {} bits", bits_of(k.modulus_magnitude())),
                );
                out.line(
                    depth,
                    &format!("Exponent: {}", exponent(k.exponent_magnitude())),
                );
            }
            Err(e) => out.line(depth, &format!("RSA public key: malformed ({e})")),
        },
        KeyKind::Ec { .. } => match spki.ec_public_key() {
            Ok(k) => {
                let curve = match k.curve.name() {
                    Some(n) => n.to_owned(),
                    None => match k.curve {
                        x509kit::Curve::Unknown(o) => oid(o),
                        _ => String::from("unknown"),
                    },
                };
                let size = k
                    .curve
                    .field_bits()
                    .map_or_else(String::new, |b| format!(", {b} bits"));
                out.line(depth, &format!("EC public key: curve {curve}{size}"));
                out.line(depth, &format!("Point form: {:?}", k.form));
            }
            Err(e) => out.line(depth, &format!("EC public key: malformed ({e})")),
        },
        _ => other_key(out, depth, spki),
    }
}

/// Write the display of one certificate.
pub fn certificate(
    out: &mut Out,
    cert: &Certificate<'_>,
    policy: &Policy,
    teletex: TeletexDisplay,
) {
    let t = &cert.tbs;
    out.line(0, &format!("Version: {}", version(t.version)));
    out.line(0, &format!("Serial Number: {}", integer(t.serial_number)));
    out.line(
        0,
        &format!("Signature Algorithm: {}", algorithm(&t.signature)),
    );
    out.line(0, &format!("Issuer: {}", name(t.issuer, teletex)));
    out.line(0, "Validity");
    out.line(1, &format!("Not Before: {}", time(t.validity.not_before)));
    out.line(1, &format!("Not After : {}", time(t.validity.not_after)));
    out.line(0, &format!("Subject: {}", name(t.subject, teletex)));
    out.line(0, "Subject Public Key Info:");
    public_key(out, 1, &t.spki);
    if let Some(id) = t.issuer_unique_id {
        out.line(0, &format!("Issuer Unique ID: {} octets", id.len()));
    }
    if let Some(id) = t.subject_unique_id {
        out.line(0, &format!("Subject Unique ID: {} octets", id.len()));
    }
    let count = t.extensions.iter().count();
    if count == 0 {
        out.line(0, "Extensions: none");
    } else {
        out.line(0, &format!("Extensions ({count}):"));
        for ext in &t.extensions {
            exts::extension(out, 1, &ext, policy, teletex);
        }
    }
    out.line(
        0,
        &format!(
            "Signature Algorithm: {}",
            algorithm(&cert.signature_algorithm)
        ),
    );
    out.line(
        0,
        &format!(
            "Signature Value: {}",
            signature(cert.signature_value.bit_len(), cert.signature_value.data())
        ),
    );
}
