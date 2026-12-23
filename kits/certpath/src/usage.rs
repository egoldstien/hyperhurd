//! The opt-in purpose check on the target. Not part of RFC 5280 section 6; RFC 5280 4.2.1.12 applies.
//!
//! No `extKeyUsage` chain rule is built: an intermediate's extended key usage does not limit the leaves below it.

use crate::basic::extension;
use crate::inputs::Purpose;
use crate::reader::CertView;
use crate::result::Reason;
use x509kit::{Decoded, oids};

/// Both extensions apply independently: when `purpose` names a key usage bit and the certificate has `keyUsage`,
/// the bit must be set; when it names a purpose and the certificate has `extKeyUsage`, it must list the purpose (or
/// `anyExtendedKeyUsage` when allowed). An absent extension places no restriction.
///
/// # Errors
/// [`Reason::PurposeNotPermitted`] or an extension reading reason.
pub fn check_purpose(cert: &CertView<'_>, purpose: &Purpose<'_>) -> Result<(), Reason> {
    if let Some(bit) = purpose.key_usage {
        if let Some((_, Decoded::KeyUsage(ku))) =
            cert.decoded(oids::KEY_USAGE).map_err(extension)?
        {
            if !ku.has(bit) {
                return Err(Reason::PurposeNotPermitted);
            }
        }
    }
    if let Some(arcs) = purpose.extended_key_usage {
        if let Some((_, Decoded::ExtendedKeyUsage(eku))) =
            cert.decoded(oids::EXT_KEY_USAGE).map_err(extension)?
        {
            let listed = eku.iter().any(|o| {
                oids::is(&o, arcs)
                    || (purpose.allow_any_extended_key_usage
                        && oids::is(&o, oids::ANY_EXTENDED_KEY_USAGE))
            });
            if !listed {
                return Err(Reason::PurposeNotPermitted);
            }
        }
    }
    Ok(())
}
