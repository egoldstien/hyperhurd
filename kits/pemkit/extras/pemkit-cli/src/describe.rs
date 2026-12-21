//! What a key block is, in words that carry no key material: algorithm, curve, modulus size.

use pemkit::key::{self, Encoding};
use pemkit::oids::{self, CurveKind, NamedCurve};
use pemkit::spki::{self, PublicKeyInfo};
use pemkit::{KeyError, Label, PrivateKey};

fn curve_name(oid: &[u8]) -> String {
    match NamedCurve::from_oid(oid) {
        Some(NamedCurve::Secp192r1) => "P-192 (secp192r1)".to_owned(),
        Some(NamedCurve::Secp224r1) => "P-224 (secp224r1)".to_owned(),
        Some(NamedCurve::Secp256r1) => "P-256 (secp256r1)".to_owned(),
        Some(NamedCurve::Secp384r1) => "P-384 (secp384r1)".to_owned(),
        Some(NamedCurve::Secp521r1) => "P-521 (secp521r1)".to_owned(),
        Some(_) => "a named curve".to_owned(),
        None => format!(
            "OID {}",
            oids::dotted(oid).unwrap_or_else(|| "?".to_owned())
        ),
    }
}

fn bits(n: &[u8]) -> usize {
    let lead = n.iter().take_while(|&&b| b == 0).count();
    match n.get(lead) {
        Some(&top) => (n.len() - lead) * 8 - top.leading_zeros() as usize,
        None => 0,
    }
}

fn private(k: &PrivateKey) -> String {
    match k {
        PrivateKey::Rsa(r) => format!("RSA private key, {}-bit modulus", r.modulus_bits()),
        PrivateKey::Ec(e) => format!("EC private key, curve {}", curve_name(&e.curve_oid)),
        PrivateKey::Curve(c) => format!("{} private key", c.kind.name()),
        PrivateKey::Other(o) => format!(
            "private key, algorithm OID {}",
            oids::dotted(&o.algorithm_oid).unwrap_or_else(|| "?".to_owned())
        ),
        _ => "private key".to_owned(),
    }
}

fn public(info: &PublicKeyInfo) -> String {
    if info.algorithm_oid == oids::RSA_ENCRYPTION {
        return match spki::parse_rsa_public(&info.key_bits, Encoding::Der) {
            Ok(r) => format!("RSA public key, {}-bit modulus", bits(&r.n)),
            Err(_) => "RSA public key, unreadable key bits".to_owned(),
        };
    }
    if info.algorithm_oid == oids::EC_PUBLIC_KEY {
        // The parameters are a whole OBJECT IDENTIFIER element (tag 06, short-form length).
        return match info.parameters.as_deref() {
            Some([0x06, len, rest @ ..]) if usize::from(*len) == rest.len() => {
                format!("EC public key, curve {}", curve_name(rest))
            }
            _ => "EC public key, curve not named".to_owned(),
        };
    }
    if let Some(kind) = CurveKind::from_oid(&info.algorithm_oid) {
        return format!("{} public key", kind.name());
    }
    format!(
        "public key, algorithm OID {}",
        oids::dotted(&info.algorithm_oid).unwrap_or_else(|| "?".to_owned())
    )
}

/// Which key structure a DER input is, found by trying the readers (none of them reports input octets).
pub(crate) fn sniff_der(data: &[u8]) -> Option<Label> {
    match key::parse_pkcs8(data, Encoding::Der) {
        Ok(_) => return Some(Label::PrivateKey),
        Err(KeyError::Encrypted) => return Some(Label::EncryptedPrivateKey),
        Err(_) => {}
    }
    if key::parse_rsa_pkcs1(data, Encoding::Der).is_ok() {
        return Some(Label::RsaPrivateKey);
    }
    if key::parse_ec_sec1(data, Encoding::Der, None).is_ok() {
        return Some(Label::EcPrivateKey);
    }
    if spki::parse_der(data, Encoding::Der).is_ok() {
        return Some(Label::PublicKey);
    }
    if spki::parse_rsa_public(data, Encoding::Der).is_ok() {
        return Some(Label::RsaPublicKey);
    }
    None
}

/// The one-line description of a block, `None` for a label that is not a key (certificates and the rest are opaque
/// here: their parsing belongs to `x509kit`). An unreadable key is described by the typed error, which carries no
/// input octets.
pub(crate) fn describe(label: Label, data: &[u8]) -> Option<String> {
    Some(match label {
        Label::PrivateKey => match key::parse_pkcs8(data, Encoding::Der) {
            Ok(k) => private(&k),
            Err(KeyError::Encrypted) => {
                "encrypted structure under the PRIVATE KEY label".to_owned()
            }
            Err(e) => format!("unreadable private key: {e}"),
        },
        Label::RsaPrivateKey => match key::parse_rsa_pkcs1(data, Encoding::Der) {
            Ok(r) => format!("RSA private key, {}-bit modulus", r.modulus_bits()),
            Err(e) => format!("unreadable RSA private key: {e}"),
        },
        Label::EcPrivateKey => match key::parse_ec_sec1(data, Encoding::Der, None) {
            Ok(e) => format!("EC private key, curve {}", curve_name(&e.curve_oid)),
            Err(e) => format!("unreadable EC private key: {e}"),
        },
        Label::EncryptedPrivateKey => match key::parse_pkcs8(data, Encoding::Der) {
            Err(KeyError::Encrypted) => "encrypted private key, not decrypted".to_owned(),
            _ => "unreadable encrypted private key".to_owned(),
        },
        Label::PublicKey => match spki::parse_der(data, Encoding::Der) {
            Ok(i) => public(&i),
            Err(e) => format!("unreadable public key: {e}"),
        },
        Label::RsaPublicKey => match spki::parse_rsa_public(data, Encoding::Der) {
            Ok(r) => format!("RSA public key, {}-bit modulus", bits(&r.n)),
            Err(e) => format!("unreadable RSA public key: {e}"),
        },
        _ => return None,
    })
}
