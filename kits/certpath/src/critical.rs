//! Extension recognition and critical extension handling. RFC 5280 4.2 paragraph 1, 6.1.4 (o), 6.1.5 (f).
//!
//! The recognised set is declared once, in [`classify`]. A critical extension outside it fails the path; a
//! recognised extension whose value does not decode fails the path whatever its criticality; an extension x509kit
//! could not parse fails the path because its criticality is unknown. The extensions whose processing is **not
//! built** fail the path whether critical or not: accepting them unprocessed would make the checks they carry
//! silently absent. None is outstanding: the key identifiers and cRLDistributionPoints are decoded and have no effect
//! on the path (the CRL checker reads the latter); name constraints are processed by [`crate::name_constraints`] and the policy
//! extensions (certificate policies, policy mappings, policy constraints, inhibit anyPolicy) by [`crate::policy`]; both
//! are decoded here as well.

use crate::reader::CertView;
use crate::result::Reason;
use x509kit::{Extension, oids};

/// Where the certificate sits in the path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Position {
    /// Certificates 1 to n-1 (6.1.4 (o)).
    Intermediate,
    /// The target, certificate n (6.1.5 (f)).
    Target,
}

/// How this crate treats an extension OID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// Recognised and processed.
    Processed,
    /// Recognised, but its processing is not built: refused.
    NotBuilt,
    /// Not recognised: ignored when non-critical, fatal when critical.
    Unrecognised,
}

/// The recognised set, in one place.
#[must_use]
pub fn classify(oid: &x509kit::ObjectIdentifier<'_>, _position: Position) -> Class {
    let is = |arcs: &[u64]| oids::is(oid, arcs);
    if is(oids::BASIC_CONSTRAINTS)
        || is(oids::KEY_USAGE)
        || is(oids::EXT_KEY_USAGE)
        || is(oids::SUBJECT_ALT_NAME)
        || is(oids::CERTIFICATE_POLICIES)
        || is(oids::POLICY_MAPPINGS)
        || is(oids::POLICY_CONSTRAINTS)
        || is(oids::INHIBIT_ANY_POLICY)
    {
        // The policy extensions are processed by `policy` (RFC 9618), whose steps read them; they must decode here too.
        Class::Processed
    } else if is(oids::SUBJECT_KEY_IDENTIFIER)
        || is(oids::AUTHORITY_KEY_IDENTIFIER)
        || is(oids::CRL_DISTRIBUTION_POINTS)
    {
        // RFC 5280 4.2 paragraph 5: applications should recognise the key identifiers. They are decoded and have no
        // effect on the path, except under `Inputs::strict_profile` (`profile::key_identifier_mismatch`). A critical
        // one is judged by its decoding, not refused as unrecognised. cRLDistributionPoints is read by the CRL
        // checker (`crl`) when the caller uses it; here it only has to decode.
        Class::Processed
    } else if is(oids::NAME_CONSTRAINTS) {
        // Processed by `name_constraints` in an intermediate (6.1.4 (g)); a target's constrain nothing (step (g)
        // runs for certificates 1 to n-1 only), but must still decode.
        Class::Processed
    } else {
        Class::Unrecognised
    }
}

/// Process every extension of the certificate for 6.1.4 (o) or 6.1.5 (f).
///
/// # Errors
/// [`Reason::UnparsedExtension`], [`Reason::UnrecognisedCriticalExtension`], [`Reason::UndecodableExtension`] or
/// [`Reason::UnsupportedExtension`].
pub fn check(cert: &CertView<'_>, position: Position) -> Result<(), Reason> {
    for e in &cert.extensions() {
        let Extension::Parsed(p) = e else {
            return Err(Reason::UnparsedExtension);
        };
        match classify(&p.oid, position) {
            Class::Processed => {
                cert.decoded_extension(&p)
                    .map_err(|_| Reason::UndecodableExtension)?;
            }
            Class::NotBuilt => return Err(Reason::UnsupportedExtension),
            Class::Unrecognised if p.critical => return Err(Reason::UnrecognisedCriticalExtension),
            Class::Unrecognised => {}
        }
    }
    Ok(())
}
